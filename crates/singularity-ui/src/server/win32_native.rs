use super::windows_state::BrowserWindowState;
use super::*;
use tao::platform::windows::WindowExtWindows;
use tao::window::{Window, WindowId};

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct WinPoint {
    pub(super) x: i32,
    pub(super) y: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct WinRect {
    pub(super) left: i32,
    pub(super) top: i32,
    pub(super) right: i32,
    pub(super) bottom: i32,
}

#[link(name = "user32")]
extern "system" {
    pub(super) fn GetAsyncKeyState(vkey: i32) -> i16;
    pub(super) fn GetCursorPos(lp_point: *mut WinPoint) -> i32;
    pub(super) fn SetForegroundWindow(hwnd: *mut core::ffi::c_void) -> i32;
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
        let p_rtl = GetProcAddress(h_ntdll, c"RtlGetVersion".as_ptr().cast());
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

/// Queries a child process's command line via `ntdll!NtQueryInformationProcess`
/// (`ProcessCommandLineInformation = 60`), requiring only `PROCESS_QUERY_LIMITED_INFORMATION`.
fn query_win32_process_cmdline(h_process: *mut core::ffi::c_void) -> Option<String> {
    if h_process.is_null() {
        return None;
    }
    #[repr(C)]
    struct UnicodeString {
        length: u16,
        _maximum_length: u16,
        buffer: *const u16,
    }
    type NtQueryInformationProcessFn = unsafe extern "system" fn(
        *mut core::ffi::c_void,
        u32,
        *mut core::ffi::c_void,
        u32,
        *mut u32,
    ) -> i32;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> *mut core::ffi::c_void;
        fn GetProcAddress(
            h_module: *mut core::ffi::c_void,
            lp_proc_name: *const u8,
        ) -> *mut core::ffi::c_void;
    }
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
    const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
    const MAX_CMDLINE_BUF_BYTES: usize = 65_536;

    static NT_QUERY_INFO_PROC: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let fn_addr = *NT_QUERY_INFO_PROC.get_or_init(|| unsafe {
        let mut dll: Vec<u16> = "ntdll.dll".encode_utf16().collect();
        dll.push(0);
        let h_ntdll = GetModuleHandleW(dll.as_ptr());
        if h_ntdll.is_null() {
            return 0;
        }
        let proc = GetProcAddress(h_ntdll, c"NtQueryInformationProcess".as_ptr().cast());
        proc as usize
    });
    if fn_addr == 0 {
        return None;
    }
    let nt_query: NtQueryInformationProcessFn = unsafe { core::mem::transmute(fn_addr) };

    let mut words = vec![0usize; 256];
    let mut ret_len: u32 = 0;
    let byte_cap = (words.len() * core::mem::size_of::<usize>()) as u32;
    let mut status = unsafe {
        nt_query(
            h_process,
            PROCESS_COMMAND_LINE_INFORMATION,
            words.as_mut_ptr().cast(),
            byte_cap,
            &mut ret_len,
        )
    };
    if (status == STATUS_INFO_LENGTH_MISMATCH
        || status == STATUS_BUFFER_TOO_SMALL
        || status == STATUS_BUFFER_OVERFLOW)
        && (ret_len as usize) > (byte_cap as usize)
        && (ret_len as usize) <= MAX_CMDLINE_BUF_BYTES
    {
        let needed_words = (ret_len as usize).div_ceil(core::mem::size_of::<usize>());
        words.resize(needed_words, 0);
        let next_cap = (words.len() * core::mem::size_of::<usize>()) as u32;
        status = unsafe {
            nt_query(
                h_process,
                PROCESS_COMMAND_LINE_INFORMATION,
                words.as_mut_ptr().cast(),
                next_cap,
                &mut ret_len,
            )
        };
    }
    let buf_bytes_len = words.len() * core::mem::size_of::<usize>();
    if status < 0 || buf_bytes_len < core::mem::size_of::<UnicodeString>() {
        return None;
    }
    let us = unsafe { core::ptr::read_unaligned(words.as_ptr().cast::<UnicodeString>()) };
    if us.buffer.is_null() || us.length == 0 || !(us.length as usize).is_multiple_of(2) {
        return None;
    }
    let buf_start = words.as_ptr() as usize;
    let buf_end = buf_start.saturating_add(buf_bytes_len);
    let str_start = us.buffer as usize;
    let str_end = str_start.checked_add(us.length as usize)?;
    if str_start < buf_start.saturating_add(core::mem::size_of::<UnicodeString>())
        || str_end > buf_end
    {
        return None;
    }
    let buf_bytes = unsafe { core::slice::from_raw_parts(words.as_ptr().cast::<u8>(), buf_bytes_len) };
    let offset = str_start - buf_start;
    let bytes = buf_bytes.get(offset..offset.checked_add(us.length as usize)?)?;
    let utf16: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_ne_bytes(*c))
        .collect();
    Some(String::from_utf16_lossy(&utf16))
}

/// Engages or releases Windows 10/11 Process EcoQoS (`PROCESS_POWER_THROTTLING_EXECUTION_SPEED`)
/// across the browser process AND its descendant process tree (CEF renderers, network/utility
/// subprocesses, and hybrid DRM WebView2 child processes), while explicitly exempting Chromium's
/// real-time `AudioService` and `gpu-process` subprocesses when enabling EcoQoS so WASAPI audio
/// playback never hits `AUDIO_RENDERER_ERROR` and Viz frame presentation never stalls on restore.
pub(super) fn set_win32_process_eco_qos(enabled: bool) -> bool {
    #[repr(C)]
    struct ProcessPowerThrottlingState {
        version: u32,
        control_mask: u32,
        state_mask: u32,
    }
    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn GetCurrentProcessId() -> u32;
        fn SetProcessInformation(
            h_process: *mut core::ffi::c_void,
            process_information_class: i32,
            process_information: *mut core::ffi::c_void,
            process_information_size: u32,
        ) -> i32;
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut core::ffi::c_void;
        fn Process32FirstW(
            h_snapshot: *mut core::ffi::c_void,
            lppe: *mut ProcessEntry32W,
        ) -> i32;
        fn Process32NextW(
            h_snapshot: *mut core::ffi::c_void,
            lppe: *mut ProcessEntry32W,
        ) -> i32;
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut core::ffi::c_void;
        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
    }
    const PROCESS_POWER_THROTTLING_CLASS: i32 = 4;
    const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
    const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const INVALID_HANDLE_VALUE: *mut core::ffi::c_void = -1isize as *mut core::ffi::c_void;
    const PROCESS_SET_INFORMATION: u32 = 0x0200;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    let mut state = ProcessPowerThrottlingState {
        version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        control_mask: if enabled {
            PROCESS_POWER_THROTTLING_EXECUTION_SPEED
        } else {
            0
        },
        state_mask: if enabled {
            PROCESS_POWER_THROTTLING_EXECUTION_SPEED
        } else {
            0
        },
    };
    let state_size = core::mem::size_of::<ProcessPowerThrottlingState>() as u32;
    let self_ok = unsafe {
        SetProcessInformation(
            GetCurrentProcess(),
            PROCESS_POWER_THROTTLING_CLASS,
            (&mut state as *mut ProcessPowerThrottlingState).cast(),
            state_size,
        ) != 0
    };

    // Offload descendant `CreateToolhelp32Snapshot` + `OpenProcess` + `NtQueryInformationProcess`
    // sweep onto a single debounced background thread so toggling EcoQoS never stalls the Win32
    // UI thread, while keeping real-time AudioService and GPU processes exempt when enabling EcoQoS.
    let root_pid = unsafe { GetCurrentProcessId() };
    static PENDING_ECO_QOS: std::sync::OnceLock<std::sync::Mutex<Option<bool>>> =
        std::sync::OnceLock::new();
    static ECO_QOS_WORKER_ACTIVE: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    let slot = PENDING_ECO_QOS.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(enabled);
    }
    if ECO_QOS_WORKER_ACTIVE
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_ok()
    {
        let spawned = std::thread::Builder::new()
            .name("sg-eco-qos".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                loop {
                    let next_enabled = {
                        let slot = PENDING_ECO_QOS.get_or_init(|| std::sync::Mutex::new(None));
                        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
                        match guard.take() {
                            Some(val) => val,
                            None => {
                                ECO_QOS_WORKER_ACTIVE
                                    .store(false, std::sync::atomic::Ordering::Release);
                                break;
                            }
                        }
                    };
                    let mut child_state = ProcessPowerThrottlingState {
                        version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                        control_mask: if next_enabled {
                            PROCESS_POWER_THROTTLING_EXECUTION_SPEED
                        } else {
                            0
                        },
                        state_mask: if next_enabled {
                            PROCESS_POWER_THROTTLING_EXECUTION_SPEED
                        } else {
                            0
                        },
                    };
                    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
                    if !snap.is_null() && snap != INVALID_HANDLE_VALUE {
                        let mut children_by_ppid: std::collections::HashMap<u32, Vec<u32>> =
                            std::collections::HashMap::with_capacity(256);
                        let mut entry = ProcessEntry32W {
                            dw_size: core::mem::size_of::<ProcessEntry32W>() as u32,
                            cnt_usage: 0,
                            th32_process_id: 0,
                            th32_default_heap_id: 0,
                            th32_module_id: 0,
                            cnt_threads: 0,
                            th32_parent_process_id: 0,
                            pc_pri_class_base: 0,
                            dw_flags: 0,
                            sz_exe_file: [0u16; 260],
                        };
                        if unsafe { Process32FirstW(snap, &mut entry) != 0 } {
                            loop {
                                if entry.th32_process_id != 0 {
                                    children_by_ppid
                                        .entry(entry.th32_parent_process_id)
                                        .or_default()
                                        .push(entry.th32_process_id);
                                }
                                entry.dw_size = core::mem::size_of::<ProcessEntry32W>() as u32;
                                if unsafe { Process32NextW(snap, &mut entry) == 0 } {
                                    break;
                                }
                            }
                        }
                        unsafe {
                            let _ = CloseHandle(snap);
                        }

                        let mut visited: HashSet<u32> = HashSet::new();
                        let mut queue: VecDeque<u32> = VecDeque::new();
                        visited.insert(root_pid);
                        queue.push_back(root_pid);
                        while let Some(parent_pid) = queue.pop_front() {
                            if let Some(children) = children_by_ppid.get(&parent_pid) {
                                for &pid in children {
                                    if visited.insert(pid) {
                                        queue.push_back(pid);
                                        unsafe {
                                            let desired_access = if next_enabled {
                                                PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION
                                            } else {
                                                PROCESS_SET_INFORMATION
                                            };
                                            let h_child = OpenProcess(desired_access, 0, pid);
                                            if !h_child.is_null() {
                                                // Fail closed when enabling EcoQoS: if we cannot inspect a child's
                                                // command line, skip throttling it rather than risking AudioService/GPU.
                                                // Disabling (`enabled == false`) always clears EcoQoS unconditionally.
                                                #[allow(clippy::unnecessary_map_or)]
                                                let skip_child = next_enabled
                                                    && query_win32_process_cmdline(h_child).map_or(true, |cmd| {
                                                        crate::common::should_skip_child_process_eco_qos(&cmd)
                                                    });
                                                if !skip_child {
                                                    let _ = SetProcessInformation(
                                                        h_child,
                                                        PROCESS_POWER_THROTTLING_CLASS,
                                                        (&mut child_state as *mut ProcessPowerThrottlingState).cast(),
                                                        state_size,
                                                    );
                                                }
                                                let _ = CloseHandle(h_child);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            });
        if spawned.is_err() {
            ECO_QOS_WORKER_ACTIVE.store(false, std::sync::atomic::Ordering::Release);
        }
    }

    self_ok
}

/// Gives extension processes the CPU priority of a visible page.
///
/// Chromium launches them as background processes: idle priority plus EcoQoS. While a heavy page
/// loads they get almost no CPU, so a service worker could take 5 to 16 seconds to start. Until it
/// answers, content scripts wait for it (Dark Reader keeps its opaque placeholder over the page).
/// Only processes started with `--extension-process` are touched.
pub(crate) fn boost_extension_processes() {
    use std::sync::atomic::{AtomicU64, Ordering};
    // The process may start after its worker is announced, and Chromium lowers the priority during
    // launch, so look again a few times.
    const DELAYS_MS: [u64; 9] = [0, 30, 60, 120, 250, 500, 1000, 2000, 3000];
    static REQUESTS: AtomicU64 = AtomicU64::new(0);

    if REQUESTS.fetch_add(1, Ordering::AcqRel) != 0 {
        return; // The running thread sees the new request and starts its rounds again.
    }
    let spawned = std::thread::Builder::new()
        .name("sg-ext-priority".into())
        .stack_size(256 * 1024)
        .spawn(|| {
            let mut is_extension: std::collections::HashMap<u32, bool> =
                std::collections::HashMap::new();
            loop {
                let seen = REQUESTS.load(Ordering::Acquire);
                for delay in DELAYS_MS {
                    std::thread::sleep(std::time::Duration::from_millis(delay));
                    boost_extension_processes_once(&mut is_extension);
                    if REQUESTS.load(Ordering::Acquire) != seen {
                        break;
                    }
                }
                if REQUESTS
                    .compare_exchange(seen, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return;
                }
            }
        });
    if spawned.is_err() {
        REQUESTS.store(0, Ordering::Release);
    }
}

fn boost_extension_processes_once(is_extension: &mut std::collections::HashMap<u32, bool>) {
    use core::ffi::c_void;
    #[repr(C)]
    struct PowerThrottling {
        version: u32,
        control_mask: u32,
        state_mask: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn SetPriorityClass(process: *mut c_void, class: u32) -> i32;
        fn SetProcessInformation(
            process: *mut c_void,
            class: i32,
            info: *mut c_void,
            size: u32,
        ) -> i32;
    }
    const PROCESS_SET_AND_QUERY_LIMITED: u32 = 0x0200 | 0x1000;
    const NORMAL_PRIORITY_CLASS: u32 = 0x20;
    const PROCESS_POWER_THROTTLING_CLASS: i32 = 4;
    const EXECUTION_SPEED: u32 = 0x1;

    let children = direct_child_pids();
    is_extension.retain(|pid, _| children.contains(pid));
    for pid in children {
        if is_extension.get(&pid) == Some(&false) {
            continue;
        }
        let process = unsafe { OpenProcess(PROCESS_SET_AND_QUERY_LIMITED, 0, pid) };
        if process.is_null() {
            continue;
        }
        // An unreadable command line may just be a process still starting: ask again next round.
        let known = is_extension.get(&pid).copied().or_else(|| {
            query_win32_process_cmdline(process)
                .map(|cmd| crate::common::is_extension_process_cmdline(&cmd))
        });
        if let Some(known) = known {
            is_extension.insert(pid, known);
        }
        if known == Some(true) {
            let mut full_speed = PowerThrottling {
                version: 1,
                control_mask: EXECUTION_SPEED,
                state_mask: 0,
            };
            unsafe {
                SetPriorityClass(process, NORMAL_PRIORITY_CLASS);
                SetProcessInformation(
                    process,
                    PROCESS_POWER_THROTTLING_CLASS,
                    (&mut full_speed as *mut PowerThrottling).cast(),
                    core::mem::size_of::<PowerThrottling>() as u32,
                );
            }
        }
        unsafe {
            CloseHandle(process);
        }
    }
}

fn direct_child_pids() -> Vec<u32> {
    use core::ffi::c_void;
    #[repr(C)]
    struct ProcessEntry32W {
        size: u32,
        usage: u32,
        pid: u32,
        heap_id: usize,
        module_id: u32,
        threads: u32,
        parent_pid: u32,
        base_priority: i32,
        flags: u32,
        exe_file: [u16; 260],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
        fn Process32FirstW(snapshot: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    const TH32CS_SNAPPROCESS: u32 = 0x2;

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot.is_null() || snapshot as isize == -1 {
        return Vec::new();
    }
    let own_pid = std::process::id();
    let mut pids = Vec::new();
    let mut entry: ProcessEntry32W = unsafe { core::mem::zeroed() };
    entry.size = core::mem::size_of::<ProcessEntry32W>() as u32;
    let mut more = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while more {
        if entry.parent_pid == own_pid {
            pids.push(entry.pid);
        }
        more = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    unsafe {
        CloseHandle(snapshot);
    }
    pids
}

static HIGH_RES_TIMER_ENABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Requests or releases the Windows 1 ms multimedia timer resolution (`timeBeginPeriod(1)` /
/// `timeEndPeriod(1)`), strictly paired 1:1 via an atomic guard so every successful
/// `timeBeginPeriod(1)` is matched by at most one `timeEndPeriod(1)`.
pub(crate) fn set_win32_high_res_timer_enabled(enabled: bool) {
    #[link(name = "winmm")]
    extern "system" {
        fn timeBeginPeriod(u_period: u32) -> u32;
        fn timeEndPeriod(u_period: u32) -> u32;
    }
    const TIMERR_NOERROR: u32 = 0;
    if enabled {
        if HIGH_RES_TIMER_ENABLED
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
            && unsafe { timeBeginPeriod(1) } != TIMERR_NOERROR
        {
            HIGH_RES_TIMER_ENABLED.store(false, std::sync::atomic::Ordering::Release);
        }
    } else if HIGH_RES_TIMER_ENABLED
        .compare_exchange(
            true,
            false,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_ok()
    {
        let _ = unsafe { timeEndPeriod(1) };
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
        let w = rc.right.saturating_sub(rc.left).clamp(0, 4096);
        let h = rc.bottom.saturating_sub(rc.top).clamp(0, 4096);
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

/// Returns `(monitor_x, monitor_y, monitor_w, monitor_h)` for the FULL monitor bounds
/// (`rcMonitor`, including the taskbar region — NOT `rcWork`) containing `hwnd`.
pub(super) fn get_win32_monitor_full_rect(
    hwnd: *mut core::ffi::c_void,
) -> Option<(i32, i32, i32, i32)> {
    if hwnd.is_null() {
        return None;
    }
    #[repr(C)]
    struct MonitorInfo {
        cb_size: u32,
        rc_monitor: WinRect,
        _rc_work: WinRect,
        _dw_flags: u32,
    }
    #[link(name = "user32")]
    extern "system" {
        fn MonitorFromWindow(
            hwnd: *mut core::ffi::c_void,
            dw_flags: u32,
        ) -> *mut core::ffi::c_void;
        fn GetMonitorInfoW(hmonitor: *mut core::ffi::c_void, lpmi: *mut MonitorInfo) -> i32;
    }
    const MONITOR_DEFAULTTONEAREST: u32 = 2;
    let mut mi = MonitorInfo {
        cb_size: core::mem::size_of::<MonitorInfo>() as u32,
        rc_monitor: WinRect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        },
        _rc_work: WinRect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        },
        _dw_flags: 0,
    };
    unsafe {
        let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if hmon.is_null() || GetMonitorInfoW(hmon, &mut mi) == 0 {
            return None;
        }
    }
    let w = mi.rc_monitor.right.saturating_sub(mi.rc_monitor.left);
    let h = mi.rc_monitor.bottom.saturating_sub(mi.rc_monitor.top);
    if w <= 0 || h <= 0 {
        return None;
    }
    Some((mi.rc_monitor.left, mi.rc_monitor.top, w, h))
}

/// Notifies Windows Explorer via COM `ITaskbarList2::MarkFullscreenWindow` so `Shell_TrayWnd`
/// (and any auto-hide taskbar strip at the bottom) is demoted beneath true borderless fullscreen
/// windows and restored cleanly on exit.
pub(super) fn mark_win32_taskbar_fullscreen(hwnd: *mut core::ffi::c_void, fullscreen: bool) {
    if hwnd.is_null() {
        return;
    }
    #[repr(C)]
    struct ComGuid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }
    #[repr(C)]
    struct ITaskbarList2Vtbl {
        // IUnknown (0..=2)
        _query_interface: unsafe extern "system" fn(
            this: *mut core::ffi::c_void,
            riid: *const ComGuid,
            ppv: *mut *mut core::ffi::c_void,
        ) -> i32,
        _add_ref: unsafe extern "system" fn(this: *mut core::ffi::c_void) -> u32,
        release: unsafe extern "system" fn(this: *mut core::ffi::c_void) -> u32,
        // ITaskbarList (3..=7)
        hr_init: unsafe extern "system" fn(this: *mut core::ffi::c_void) -> i32,
        _add_tab: unsafe extern "system" fn(
            this: *mut core::ffi::c_void,
            hwnd: *mut core::ffi::c_void,
        ) -> i32,
        _delete_tab: unsafe extern "system" fn(
            this: *mut core::ffi::c_void,
            hwnd: *mut core::ffi::c_void,
        ) -> i32,
        _activate_tab: unsafe extern "system" fn(
            this: *mut core::ffi::c_void,
            hwnd: *mut core::ffi::c_void,
        ) -> i32,
        _set_active_alt: unsafe extern "system" fn(
            this: *mut core::ffi::c_void,
            hwnd: *mut core::ffi::c_void,
        ) -> i32,
        // ITaskbarList2 (8)
        mark_fullscreen_window: unsafe extern "system" fn(
            this: *mut core::ffi::c_void,
            hwnd: *mut core::ffi::c_void,
            f_fullscreen: i32,
        ) -> i32,
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoCreateInstance(
            rclsid: *const ComGuid,
            p_unk_outer: *mut core::ffi::c_void,
            dw_cls_context: u32,
            riid: *const ComGuid,
            ppv: *mut *mut core::ffi::c_void,
        ) -> i32;
    }
    // CLSID_TaskbarList = {56FDF344-FD6D-11d0-958A-006097C9A090}
    const CLSID_TASKBAR_LIST: ComGuid = ComGuid {
        data1: 0x56FD_F344,
        data2: 0xFD6D,
        data3: 0x11D0,
        data4: [0x95, 0x8A, 0x00, 0x60, 0x97, 0xC9, 0xA0, 0x90],
    };
    // IID_ITaskbarList2 = {602D4995-B13A-429B-A66E-1935E44F4317}
    const IID_ITASKBAR_LIST2: ComGuid = ComGuid {
        data1: 0x602D_4995,
        data2: 0xB13A,
        data3: 0x429B,
        data4: [0xA6, 0x6E, 0x19, 0x35, 0xE4, 0x4F, 0x43, 0x17],
    };
    const CLSCTX_INPROC_SERVER: u32 = 0x1;

    unsafe {
        // COM is already initialized (STA) on the main tao thread; if CoCreateInstance
        // returns an error (including CO_E_NOTINITIALIZED), skip gracefully.
        let mut raw_ptr: *mut core::ffi::c_void = core::ptr::null_mut();
        let hr = CoCreateInstance(
            &CLSID_TASKBAR_LIST,
            core::ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_ITASKBAR_LIST2,
            &mut raw_ptr,
        );
        if hr < 0 || raw_ptr.is_null() {
            return;
        }
        let vtbl_ptr = *(raw_ptr as *const *const ITaskbarList2Vtbl);
        if !vtbl_ptr.is_null() {
            let vtbl = &*vtbl_ptr;
            if (vtbl.hr_init)(raw_ptr) >= 0 {
                let _ = (vtbl.mark_fullscreen_window)(
                    raw_ptr,
                    hwnd,
                    if fullscreen { 1 } else { 0 },
                );
            }
            let _ = (vtbl.release)(raw_ptr);
        }
    }
}

/// Enforces true edge-to-edge borderless fullscreen on Win32 after `tao::Window::set_fullscreen`:
/// clears any residual `WS_MAXIMIZE` / frame / edge styles while setting `WS_CLIPCHILDREN |
/// WS_CLIPSIBLINGS`, disables Windows 11 corner rounding, brings the window to foreground,
/// synchronously positions it over the full `rcMonitor` bounds with `SWP_FRAMECHANGED`, and
/// finally marks it fullscreen via `ITaskbarList2::MarkFullscreenWindow(hwnd, TRUE)`.
pub(super) fn enforce_fullscreen_enter_win32(hwnd: *mut core::ffi::c_void) -> Option<(u32, u32)> {
    if hwnd.is_null() {
        return None;
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetWindowLongPtrW(hwnd: *mut core::ffi::c_void, n_index: i32) -> isize;
        fn SetWindowLongPtrW(
            hwnd: *mut core::ffi::c_void,
            n_index: i32,
            dw_new_long: isize,
        ) -> isize;
        fn IsZoomed(hwnd: *mut core::ffi::c_void) -> i32;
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
    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: *mut core::ffi::c_void,
            dw_attribute: u32,
            pv_attribute: *const core::ffi::c_void,
            cb_attribute: u32,
        ) -> i32;
    }
    const GWL_STYLE: i32 = -16;
    const GWL_EXSTYLE: i32 = -20;
    const WS_MINIMIZE: isize = 0x2000_0000;
    const WS_VISIBLE: isize = 0x1000_0000;
    const WS_CLIPSIBLINGS: isize = 0x0400_0000;
    const WS_CLIPCHILDREN: isize = 0x0200_0000;
    const WS_MAXIMIZE: isize = 0x0100_0000;
    const WS_CAPTION: isize = 0x00C0_0000;
    const WS_BORDER: isize = 0x0080_0000;
    const WS_DLGFRAME: isize = 0x0040_0000;
    const WS_SYSMENU: isize = 0x0008_0000;
    const WS_THICKFRAME: isize = 0x0004_0000;
    const WS_MINIMIZEBOX: isize = 0x0002_0000;
    const WS_MAXIMIZEBOX: isize = 0x0001_0000;
    const WS_EX_DLGMODALFRAME: isize = 0x0000_0001;
    const WS_EX_WINDOWEDGE: isize = 0x0000_0100;
    const WS_EX_CLIENTEDGE: isize = 0x0000_0200;
    const WS_EX_STATICEDGE: isize = 0x0002_0000;
    const SW_RESTORE: i32 = 9;
    const HWND_TOP: isize = 0;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    const SWP_SHOWWINDOW: u32 = 0x0040;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_DONOTROUND: u32 = 1;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;

    unsafe {
        let mon_rect = get_win32_monitor_full_rect(hwnd);
        if IsZoomed(hwnd) != 0 {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        let new_style = (style
            & !(WS_CAPTION
                | WS_THICKFRAME
                | WS_BORDER
                | WS_DLGFRAME
                | WS_SYSMENU
                | WS_MINIMIZEBOX
                | WS_MAXIMIZEBOX
                | WS_MAXIMIZE
                | WS_MINIMIZE))
            | WS_VISIBLE
            | WS_CLIPCHILDREN
            | WS_CLIPSIBLINGS;
        if new_style != style {
            let _ = SetWindowLongPtrW(hwnd, GWL_STYLE, new_style);
        }
        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let new_ex = ex_style
            & !(WS_EX_DLGMODALFRAME
                | WS_EX_WINDOWEDGE
                | WS_EX_CLIENTEDGE
                | WS_EX_STATICEDGE);
        if new_ex != ex_style {
            let _ = SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);
        }
        let corner_pref: u32 = DWMWCP_DONOTROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &corner_pref as *const u32 as *const core::ffi::c_void,
            core::mem::size_of::<u32>() as u32,
        );
        let no_border: u32 = DWMWA_COLOR_NONE;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            &no_border as *const u32 as *const core::ffi::c_void,
            core::mem::size_of::<u32>() as u32,
        );

        let _ = SetForegroundWindow(hwnd);

        let Some((mx, my, mw, mh)) = mon_rect.or_else(|| get_win32_monitor_full_rect(hwnd)) else {
            mark_win32_taskbar_fullscreen(hwnd, true);
            return None;
        };
        let _ = SetWindowPos(
            hwnd,
            HWND_TOP as *mut core::ffi::c_void,
            mx,
            my,
            mw,
            mh,
            SWP_FRAMECHANGED | SWP_SHOWWINDOW,
        );
        mark_win32_taskbar_fullscreen(hwnd, true);
        Some((mw as u32, mh as u32))
    }
}

/// Restores taskbar fullscreen state, default DWM corner rounding, and (for non-maximized
/// windows) the exact pre-fullscreen window rect after exiting borderless fullscreen.
pub(super) fn restore_fullscreen_exit_win32(
    hwnd: *mut core::ffi::c_void,
    saved_normal_rect: Option<(i32, i32, i32, i32)>,
) {
    if hwnd.is_null() {
        return;
    }
    #[link(name = "user32")]
    extern "system" {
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
    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: *mut core::ffi::c_void,
            dw_attribute: u32,
            pv_attribute: *const core::ffi::c_void,
            cb_attribute: u32,
        ) -> i32;
    }
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_DEFAULT: u32 = 0;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;

    mark_win32_taskbar_fullscreen(hwnd, false);
    unsafe {
        let corner_pref: u32 = DWMWCP_DEFAULT;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &corner_pref as *const u32 as *const core::ffi::c_void,
            core::mem::size_of::<u32>() as u32,
        );
        if let Some((x, y, w, h)) = saved_normal_rect {
            if w > 0 && h > 0 {
                let _ = SetWindowPos(
                    hwnd,
                    core::ptr::null_mut(),
                    x,
                    y,
                    w,
                    h,
                    SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                );
            }
        }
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
    let fallback_name = format!("{} ({}_{}){}", stem, unix_now(), std::process::id(), ext);
    let fallback_path = downloads_dir.join(&fallback_name);
    (fallback_path, fallback_name)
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

fn encode_wide_nul(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

fn has_verbatim_unc_prefix(s: &str) -> bool {
    s.len() >= 8 && s.as_bytes()[..8].eq_ignore_ascii_case(br"\\?\UNC\")
}

fn shell_execute_open(
    file: impl AsRef<std::ffi::OsStr>,
    params: Option<&std::ffi::OsStr>,
    dir: Option<&std::ffi::OsStr>,
) -> isize {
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
    const OP_OPEN_W: [u16; 5] = [b'o' as u16, b'p' as u16, b'e' as u16, b'n' as u16, 0];
    let file_w = encode_wide_nul(file);
    let params_w = params.map(encode_wide_nul);
    let dir_w = dir.filter(|d| !d.is_empty()).map(encode_wide_nul);
    unsafe {
        ShellExecuteW(
            core::ptr::null_mut(),
            OP_OPEN_W.as_ptr(),
            file_w.as_ptr(),
            params_w.as_ref().map_or(core::ptr::null(), Vec::as_ptr),
            dir_w.as_ref().map_or(core::ptr::null(), Vec::as_ptr),
            1, // SW_SHOWNORMAL
        )
    }
}

fn verify_local_path_no_symlinks_or_reparse(
    raw_path: &str,
    expect_file: bool,
) -> Result<std::path::PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed.bytes().any(|b| b <= 0x1f || b == 0x7f || b == b'"')
        || trimmed.starts_with("\\\\")
        || trimmed.starts_with("//")
    {
        return Err("Invalid or disallowed download path.".to_string());
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return Err("Path traversal is not permitted.".to_string());
    }
    let target = std::path::Path::new(trimmed);
    if !target.is_absolute() {
        return Err("Download path must be absolute.".to_string());
    }
    for comp in target.components() {
        match comp {
            std::path::Component::ParentDir => {
                return Err("Path traversal is not permitted.".to_string());
            }
            std::path::Component::Prefix(pref) => {
                if !matches!(pref.kind(), std::path::Prefix::Disk(_)) {
                    return Err("Only local drive paths are permitted.".to_string());
                }
            }
            std::path::Component::Normal(seg) if seg.to_string_lossy().contains(':') => {
                return Err("Alternate data streams are not permitted.".to_string());
            }
            _ => {}
        }
    }

    let meta = std::fs::symlink_metadata(target)
        .map_err(|_| "Downloaded file no longer exists on disk.".to_string())?;
    let expected_kind_ok = if expect_file {
        meta.file_type().is_file()
    } else {
        meta.file_type().is_dir()
    };
    if crate::api_v3::is_unsafe_symlink_or_reparse(target, &meta) || !expected_kind_ok {
        return Err(if expect_file {
            "Download target must be an existing regular file.".to_string()
        } else {
            "Allowed download root must be an existing directory.".to_string()
        });
    }
    for anc in target.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc.parent().is_none() {
            break;
        }
        let ameta = std::fs::symlink_metadata(anc)
            .map_err(|_| "Download parent directory not accessible.".to_string())?;
        if crate::api_v3::is_unsafe_symlink_or_reparse(anc, &ameta) {
            return Err("Symbolic links or unsafe reparse points in download path are not permitted.".to_string());
        }
    }

    let canon = std::fs::canonicalize(target)
        .map_err(|_| "Unable to resolve canonical download path.".to_string())?;
    let canon_str = canon.to_string_lossy();
    if has_verbatim_unc_prefix(&canon_str) {
        return Err("UNC network paths are not permitted.".to_string());
    }
    Ok(canon)
}

fn validate_allowed_download_path(
    raw_path: &str,
    allowed_dirs: &[String],
    tracked_paths: &[String],
    require_tracked_only: bool,
) -> Result<std::path::PathBuf, String> {
    let canon_target = verify_local_path_no_symlinks_or_reparse(raw_path, true)?;

    // 1. Exact match against a tracked download record path — verifying every tracked path
    //    against symlinks & Windows reparse points BEFORE canonicalizing so a replaced symlink
    //    or junction in `tracked_paths` can never authorize an arbitrary host binary.
    for tracked in tracked_paths {
        if let Ok(canon_tracked) = verify_local_path_no_symlinks_or_reparse(tracked, true) {
            if canon_tracked == canon_target {
                return Ok(canon_target);
            }
        }
    }

    if require_tracked_only {
        return Err("Only tracked downloaded files may be opened directly.".to_string());
    }

    // 2. For Explorer reveal ONLY: containment inside OS default downloads dir or a configured
    //    allowed dir, verifying each root directory against symlinks & reparse points BEFORE
    //    canonicalization.
    let mut allowed_roots = Vec::with_capacity(allowed_dirs.len() + 1);
    let default_dir = resolve_user_downloads_dir();
    if let Ok(canon_default) =
        verify_local_path_no_symlinks_or_reparse(&default_dir.to_string_lossy(), false)
    {
        allowed_roots.push(canon_default);
    }
    for dir in allowed_dirs {
        if let Ok(canon_dir) = verify_local_path_no_symlinks_or_reparse(dir, false) {
            allowed_roots.push(canon_dir);
        }
    }

    if allowed_roots
        .iter()
        .any(|root| canon_target.starts_with(root))
    {
        return Ok(canon_target);
    }

    Err("Target file is outside permitted download locations.".to_string())
}

fn strip_win32_verbatim_prefix(canon: &std::path::Path) -> Result<String, String> {
    let canon_str = canon.to_string_lossy();
    if has_verbatim_unc_prefix(&canon_str) {
        return Err("UNC network paths are not permitted.".to_string());
    }
    let clean = canon_str.strip_prefix("\\\\?\\").unwrap_or(&canon_str);
    if clean.is_empty()
        || clean.starts_with("\\\\")
        || clean.starts_with("//")
        || clean
            .bytes()
            .any(|b| b <= 0x1f || b == 0x7f || b == b'"')
    {
        return Err("Resolved download path failed safety checks.".to_string());
    }
    Ok(clean.to_string())
}

/// Safely opens a strictly tracked, non-dangerous downloaded file using the OS shell association
/// (`ShellExecuteW("open", ...)`). Rejects untracked files, symlinks/reparse points, and all
/// Windows executable / script / NTLM-leak extensions.
pub fn open_download_file(
    path: &str,
    allowed_dirs: &[String],
    tracked_paths: &[String],
) -> Result<(), String> {
    let canon_target = validate_allowed_download_path(path, allowed_dirs, tracked_paths, true)?;
    let clean_path = strip_win32_verbatim_prefix(&canon_target)?;
    if singularity_core::is_blocked_open_download_path(path)
        || singularity_core::is_blocked_open_download_path(&clean_path)
    {
        return Err(
            "Opening executable or potentially dangerous file types directly is blocked; use Show in Folder instead."
                .to_string(),
        );
    }
    let parent_dir = std::path::Path::new(&clean_path)
        .parent()
        .map(std::path::Path::as_os_str);
    let res = shell_execute_open(&clean_path, None, parent_dir);
    if res > 32 {
        Ok(())
    } else {
        Err(format!("Failed to open downloaded file (ShellExecuteW code {}).", res))
    }
}

/// Safely reveals a verified downloaded file in Windows Explorer (`/select,"<path>"`),
/// supporting user-configured download folders (`download_dir`) and `Save As` tracked destinations.
pub fn reveal_download_in_explorer_with_allowed(
    path: &str,
    allowed_dirs: &[String],
    tracked_paths: &[String],
) -> Result<(), String> {
    let canon_target = validate_allowed_download_path(path, allowed_dirs, tracked_paths, false)?;
    let explorer_path = strip_win32_verbatim_prefix(&canon_target)?;
    let (explorer_exe, win_dir) = resolve_system_explorer_exe()
        .ok_or_else(|| "Unable to locate system explorer.exe.".to_string())?;
    let params_str = format!("/select,\"{}\"", explorer_path);
    let res = shell_execute_open(
        &explorer_exe,
        Some(std::ffi::OsStr::new(&params_str)),
        Some(win_dir.as_os_str()),
    );
    if res > 32 {
        Ok(())
    } else {
        Err(format!("Failed to reveal file in Explorer (code {}).", res))
    }
}

/// Safely opens the user's configured or default Downloads folder in Windows Explorer.
pub fn open_downloads_folder(custom_dir: Option<&str>) -> Result<(), String> {
    let dir_path = custom_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(resolve_user_downloads_dir);
    let canon = verify_local_path_no_symlinks_or_reparse(&dir_path.to_string_lossy(), false)?;
    let clean_dir = strip_win32_verbatim_prefix(&canon)?;
    let (explorer_exe, win_dir) = resolve_system_explorer_exe()
        .ok_or_else(|| "Unable to locate system explorer.exe.".to_string())?;
    let params_str = format!("\"{}\"", clean_dir);
    let res = shell_execute_open(
        &explorer_exe,
        Some(std::ffi::OsStr::new(&params_str)),
        Some(win_dir.as_os_str()),
    );
    if res > 32 {
        Ok(())
    } else {
        Err(format!("Failed to open Downloads folder (code {}).", res))
    }
}

fn query_friendly_app_name_shlwapi(scheme: &str) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    const ASSOCF_INIT_IGNOREUNKNOWN: u32 = 0x0000_0400;
    const ASSOCSTR_FRIENDLYAPPNAME: u32 = 4;

    #[link(name = "shlwapi")]
    extern "system" {
        fn AssocQueryStringW(
            flags: u32,
            str_kind: u32,
            psz_assoc: *const u16,
            psz_extra: *const u16,
            psz_out: *mut u16,
            pcch_out: *mut u32,
        ) -> i32;
    }

    let assoc_w: Vec<u16> = std::ffi::OsStr::new(scheme)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut buf: Vec<u16> = vec![0u16; 260];
    let mut len: u32 = buf.len() as u32;
    let hr = unsafe {
        AssocQueryStringW(
            ASSOCF_INIT_IGNOREUNKNOWN,
            ASSOCSTR_FRIENDLYAPPNAME,
            assoc_w.as_ptr(),
            core::ptr::null(),
            buf.as_mut_ptr(),
            &mut len,
        )
    };
    if hr == 0 && len > 1 {
        let end = (len as usize)
            .min(buf.len())
            .saturating_sub(1);
        let raw = String::from_utf16_lossy(&buf[..end]);
        let trimmed = raw.trim().trim_end_matches('\0').trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn read_reg_default_string(hkey: *mut core::ffi::c_void) -> Option<String> {
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    #[link(name = "advapi32")]
    extern "system" {
        fn RegQueryValueExW(
            hkey: *mut core::ffi::c_void,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
    }
    let mut reg_type: u32 = 0;
    let mut buf = [0u8; 512];
    let mut cb: u32 = buf.len() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            core::ptr::null(),
            core::ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr(),
            &mut cb,
        )
    };
    if rc != 0 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) || cb < 2 {
        return None;
    }
    let byte_len = (cb as usize).min(buf.len());
    let u16s: Vec<u16> = buf[..byte_len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&w| w != 0)
        .collect();
    let s = String::from_utf16_lossy(&u16s);
    let cleaned = s.trim();
    let cleaned = if cleaned.len() >= 4 && cleaned.as_bytes()[..4].eq_ignore_ascii_case(b"url:") {
        cleaned[4..].trim()
    } else {
        cleaned
    };
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

fn title_case_scheme(scheme: &str) -> String {
    let mut chars = scheme.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

/// Checks whether `scheme` is a registered Windows URL Protocol handler (`HKCR\<scheme>\URL Protocol`
/// or `HKCU\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\<scheme>\UserChoice`),
/// returning the friendly application display name when installed.
pub(super) fn lookup_windows_external_protocol_app(scheme: &str) -> Option<String> {
    let norm = scheme.trim().to_ascii_lowercase();
    if norm.is_empty()
        || norm.len() > 64
        || !norm.as_bytes()[0].is_ascii_alphabetic()
        || !norm
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }

    use std::os::windows::ffi::OsStrExt;
    type Hkey = *mut core::ffi::c_void;
    const HKEY_CLASSES_ROOT: Hkey = 0x8000_0000usize as Hkey;
    const HKEY_CURRENT_USER: Hkey = 0x8000_0001usize as Hkey;
    const KEY_READ: u32 = 0x20019;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: Hkey,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut Hkey,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: Hkey,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: Hkey) -> i32;
    }

    let scheme_w: Vec<u16> = std::ffi::OsStr::new(&norm)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let url_proto_w: Vec<u16> = std::ffi::OsStr::new("URL Protocol")
        .encode_wide()
        .chain(Some(0))
        .collect();

    // 1. Standard Win32/HKCU/HKLM URL protocol registration (`HKCR\<scheme>\URL Protocol`).
    let mut hkey: Hkey = core::ptr::null_mut();
    let open_rc = unsafe {
        RegOpenKeyExW(
            HKEY_CLASSES_ROOT,
            scheme_w.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if open_rc == 0 && !hkey.is_null() {
        let mut reg_type: u32 = 0;
        let mut cb: u32 = 0;
        let has_url_proto = unsafe {
            RegQueryValueExW(
                hkey,
                url_proto_w.as_ptr(),
                core::ptr::null_mut(),
                &mut reg_type,
                core::ptr::null_mut(),
                &mut cb,
            ) == 0
        };
        let fallback_desc = if has_url_proto {
            read_reg_default_string(hkey)
        } else {
            None
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if has_url_proto {
            return query_friendly_app_name_shlwapi(&norm)
                .or(fallback_desc)
                .or_else(|| Some(title_case_scheme(&norm)));
        }
    }

    // 2. UWP / MSIX Windows 10/11 UserChoice URL association fallback.
    let user_choice_subkey = format!(
        "Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\{norm}\\UserChoice"
    );
    let uc_w: Vec<u16> = std::ffi::OsStr::new(&user_choice_subkey)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let prog_id_w: Vec<u16> = std::ffi::OsStr::new("ProgId")
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut uc_hkey: Hkey = core::ptr::null_mut();
    let uc_rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            uc_w.as_ptr(),
            0,
            KEY_READ,
            &mut uc_hkey,
        )
    };
    if uc_rc == 0 && !uc_hkey.is_null() {
        let mut reg_type: u32 = 0;
        let mut cb: u32 = 0;
        let has_prog_id = unsafe {
            RegQueryValueExW(
                uc_hkey,
                prog_id_w.as_ptr(),
                core::ptr::null_mut(),
                &mut reg_type,
                core::ptr::null_mut(),
                &mut cb,
            ) == 0
                && cb > 2
        };
        unsafe {
            let _ = RegCloseKey(uc_hkey);
        }
        if has_prog_id {
            return query_friendly_app_name_shlwapi(&norm)
                .or_else(|| Some(title_case_scheme(&norm)));
        }
    }

    None
}

/// Safely launches an external protocol URI (`roblox-player:`, `antigravity://`, `vscode://`,
/// `discord://`, `steam://`, `mailto:`, etc.) via Win32 `ShellExecuteW("open", url)` after
/// re-verifying the scheme denylist and Windows URL Protocol registry registration.
pub(super) fn launch_external_protocol_url_win32(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    let scheme = match crate::server::classify_external_protocol_url(trimmed) {
        crate::server::ExternalProtocolVerdict::External { scheme } => scheme,
        _ => return Err("Blocked or unsupported external protocol URL.".to_string()),
    };
    if lookup_windows_external_protocol_app(&scheme).is_none() {
        return Err(format!(
            "No Windows application is registered for '{scheme}:'."
        ));
    }

    let res = shell_execute_open(trimmed, None, None);
    if res > 32 {
        Ok(())
    } else {
        Err(format!(
            "Failed to launch external application (ShellExecuteW code {res})."
        ))
    }
}

/// Read-only local detection of the desktop Mullvad VPN application on the host PC.
pub fn detect_local_mullvad_vpn() -> (bool, Option<String>) {
    let mut bases: Vec<std::path::PathBuf> = Vec::with_capacity(3);
    if let Ok(pf) = std::env::var("ProgramFiles") {
        if !pf.trim().is_empty() {
            bases.push(std::path::PathBuf::from(pf));
        }
    }
    if bases.is_empty() {
        bases.push(std::path::PathBuf::from(r"C:\Program Files"));
    }
    if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
        if !pf86.trim().is_empty() {
            bases.push(std::path::PathBuf::from(pf86));
        }
    }
    for base in bases {
        let cli = base.join("Mullvad VPN").join("resources").join("mullvad.exe");
        if cli.is_file() {
            return (true, Some(cli.to_string_lossy().into_owned()));
        }
        let gui = base.join("Mullvad VPN").join("Mullvad VPN.exe");
        if gui.is_file() {
            return (true, Some(gui.to_string_lossy().into_owned()));
        }
    }
    (false, None)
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

fn wide_buf_to_nonempty_string(buf: &[u16]) -> Option<String> {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    (len > 0).then(|| String::from_utf16_lossy(&buf[..len]))
}

/// Opens the native Windows file chooser filtered for `manifest.json`, `.crx`, and `.zip`.
/// Runs with a null owner HWND on a worker thread to avoid cross-thread modal input deadlocks.
pub(super) fn pick_win32_extension_file() -> Option<String> {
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

    if unsafe { GetOpenFileNameW(&mut ofn) } == 0 {
        return None;
    }
    wide_buf_to_nonempty_string(&file_buf)
}

/// Opens the native Windows Save As dialog (`GetSaveFileNameW`) with the specified default filename,
/// filter label/pattern, and default extension. Always runs on a worker thread with a null owner
/// HWND so it never blocks the Win32/tao message loop or creates cross-thread modal deadlocks.
pub(super) fn pick_save_file_dialog(
    default_name: &str,
    filter_label: &str,
    filter_pattern: &str,
    default_ext: &str,
) -> Option<String> {
    #[link(name = "comdlg32")]
    extern "system" {
        fn GetSaveFileNameW(lpofn: *mut OpenFileNameW) -> i32;
    }
    const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_EXPLORER: u32 = 0x0008_0000;

    let clean_label: String = filter_label.chars().filter(|&c| c != '\0').collect();
    let clean_pattern: String = filter_pattern.chars().filter(|&c| c != '\0').collect();
    let filter: Vec<u16> = format!("{}\0{}\0\0", clean_label, clean_pattern)
        .encode_utf16()
        .collect();

    let clean_ext: String = default_ext
        .trim()
        .trim_start_matches('.')
        .chars()
        .filter(|&c| c != '\0')
        .collect();
    let def_ext_w: Vec<u16> = clean_ext.encode_utf16().chain(Some(0)).collect();
    let title: Vec<u16> = "Save As\0".encode_utf16().collect();

    let dl_dir = resolve_user_downloads_dir();
    let initial_dir_w: Option<Vec<u16>> = if dl_dir.is_dir() {
        Some(
            dl_dir
                .to_string_lossy()
                .chars()
                .filter(|&c| c != '\0')
                .collect::<String>()
                .encode_utf16()
                .chain(Some(0))
                .collect(),
        )
    } else {
        None
    };

    let mut file_buf = vec![0u16; 4096];
    let default_wide: Vec<u16> = default_name
        .chars()
        .filter(|&c| c != '\0' && !c.is_control())
        .collect::<String>()
        .encode_utf16()
        .take(240)
        .collect();
    file_buf[..default_wide.len()].copy_from_slice(&default_wide);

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
        lpstr_initial_dir: initial_dir_w
            .as_ref()
            .map_or(std::ptr::null(), Vec::as_ptr),
        lpstr_title: title.as_ptr(),
        flags: OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR,
        n_file_offset: 0,
        n_file_extension: 0,
        lpstr_def_ext: if clean_ext.is_empty() {
            std::ptr::null()
        } else {
            def_ext_w.as_ptr()
        },
        l_cust_data: 0,
        lpfn_hook: std::ptr::null(),
        lp_template_name: std::ptr::null(),
        pv_reserved: std::ptr::null_mut(),
        dw_reserved: 0,
        flags_ex: 0,
    };

    if unsafe { GetSaveFileNameW(&mut ofn) } == 0 {
        return None;
    }
    wide_buf_to_nonempty_string(&file_buf)
}

#[repr(C)]
struct Win32BrowseInfoW {
    hwnd_owner: *mut core::ffi::c_void,
    pidl_root: *const core::ffi::c_void,
    psz_display_name: *mut u16,
    lpsz_title: *const u16,
    ul_flags: u32,
    lpfn: Option<unsafe extern "system" fn(*mut core::ffi::c_void, u32, isize, isize) -> i32>,
    lparam: isize,
    i_image: i32,
}

fn run_win32_browse_for_folder(bi: &mut Win32BrowseInfoW) -> Option<String> {
    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *mut core::ffi::c_void, dw_co_init: u32) -> i32;
        fn CoTaskMemFree(pv: *mut core::ffi::c_void);
        fn CoUninitialize();
    }
    #[link(name = "shell32")]
    extern "system" {
        fn SHBrowseForFolderW(lpbi: *mut Win32BrowseInfoW) -> *mut core::ffi::c_void;
        fn SHGetPathFromIDListW(
            pidl: *const core::ffi::c_void,
            psz_path: *mut u16,
        ) -> i32;
    }
    const COINIT_APARTMENTTHREADED: u32 = 0x2;

    let hr = unsafe { CoInitializeEx(std::ptr::null_mut(), COINIT_APARTMENTTHREADED) };
    let com_inited = hr == 0 || hr == 1;

    let result = unsafe {
        let pidl = SHBrowseForFolderW(bi);
        if pidl.is_null() {
            None
        } else {
            let mut path_buf = vec![0u16; 1024];
            let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr());
            CoTaskMemFree(pidl);
            if ok != 0 {
                wide_buf_to_nonempty_string(&path_buf)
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

/// Opens the native Windows folder chooser for an unpacked Chrome extension directory.
pub(super) fn pick_win32_extension_folder() -> Option<String> {
    const BIF_RETURNONLYFSDIRS: u32 = 0x0001;
    const BIF_NEWDIALOGSTYLE: u32 = 0x0040;
    const BIF_NONEWFOLDERBUTTON: u32 = 0x0200;

    let title: Vec<u16> =
        "Select Unpacked Chrome Extension Folder (containing manifest.json)\0"
            .encode_utf16()
            .collect();
    let mut display_buf = [0u16; 260];
    let mut bi = Win32BrowseInfoW {
        hwnd_owner: std::ptr::null_mut(),
        pidl_root: std::ptr::null(),
        psz_display_name: display_buf.as_mut_ptr(),
        lpsz_title: title.as_ptr(),
        ul_flags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_NONEWFOLDERBUTTON,
        lpfn: None,
        lparam: 0,
        i_image: 0,
    };
    run_win32_browse_for_folder(&mut bi)
}

/// Opens the full native Windows folder browser for selecting or creating a download directory
/// (`BIF_NEWDIALOGSTYLE | BIF_RETURNONLYFSDIRS | BIF_EDITBOX`, with the New Folder button enabled).
/// Runs with a null owner HWND on a worker thread to avoid cross-thread modal input-queue
/// deadlocks and `IsWindow` TOCTOU races.
pub fn pick_win32_downloads_folder(
    _owner_hwnd: isize,
    initial_dir: Option<&str>,
) -> Option<String> {
    #[link(name = "user32")]
    extern "system" {
        fn SendMessageW(
            hwnd: *mut core::ffi::c_void,
            msg: u32,
            wparam: usize,
            lparam: isize,
        ) -> isize;
    }

    const BIF_RETURNONLYFSDIRS: u32 = 0x0001;
    const BIF_EDITBOX: u32 = 0x0010;
    const BIF_NEWDIALOGSTYLE: u32 = 0x0040;
    const BFFM_INITIALIZED: u32 = 1;
    const BFFM_SETSELECTIONW: u32 = 0x0467;

    unsafe extern "system" fn browse_init_cb(
        hwnd: *mut core::ffi::c_void,
        u_msg: u32,
        _lparam: isize,
        lp_data: isize,
    ) -> i32 {
        if u_msg == BFFM_INITIALIZED && lp_data != 0 {
            let _ = SendMessageW(hwnd, BFFM_SETSELECTIONW, 1, lp_data);
        }
        0
    }

    let title: Vec<u16> = "Select Downloads Folder\0".encode_utf16().collect();
    let initial_wide: Option<Vec<u16>> = initial_dir
        .map(str::trim)
        .filter(|s| !s.is_empty() && std::path::Path::new(s).is_dir())
        .map(|s| s.encode_utf16().chain(Some(0)).collect());

    let mut display_buf = [0u16; 260];
    let mut bi = Win32BrowseInfoW {
        // Always pass a null owner HWND on a worker thread: attaching a modal Win32 dialog
        // to an HWND owned by the main UI thread links input queues and can deadlock, and
        // validating a foreign HWND with `IsWindow` beforehand is a TOCTOU race.
        hwnd_owner: std::ptr::null_mut(),
        pidl_root: std::ptr::null(),
        psz_display_name: display_buf.as_mut_ptr(),
        lpsz_title: title.as_ptr(),
        ul_flags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX,
        lpfn: initial_wide.as_ref().map(|_| browse_init_cb as _),
        lparam: initial_wide.as_ref().map_or(0, |v| v.as_ptr() as isize),
        i_image: 0,
    };
    run_win32_browse_for_folder(&mut bi)
}

// ============================================================================
// Native Win32 Layered Floating Toast Overlay (Bottom-Right, 60Hz only when active)
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum ToastPhase {
    Hidden,
    Entering,
    Visible,
    Exiting,
}

static TOAST_CLICK_FLAGS: OnceLock<Mutex<HashMap<isize, Arc<AtomicBool>>>> = OnceLock::new();
static TOAST_CLASS_REGISTERED: OnceLock<bool> = OnceLock::new();

fn toast_click_map() -> &'static Mutex<HashMap<isize, Arc<AtomicBool>>> {
    TOAST_CLICK_FLAGS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[repr(C)]
struct ToastWndClassExW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: Option<
        unsafe extern "system" fn(*mut core::ffi::c_void, u32, usize, isize) -> isize,
    >,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: *mut core::ffi::c_void,
    h_icon: *mut core::ffi::c_void,
    h_cursor: *mut core::ffi::c_void,
    hbr_background: *mut core::ffi::c_void,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: *mut core::ffi::c_void,
}

#[repr(C)]
struct ToastSize {
    cx: i32,
    cy: i32,
}

#[repr(C)]
struct ToastBlendFunction {
    blend_op: u8,
    blend_flags: u8,
    source_constant_alpha: u8,
    alpha_format: u8,
}

#[repr(C)]
struct ToastBitmapInfoHeader {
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

#[repr(C)]
struct ToastBitmapInfo {
    bmi_header: ToastBitmapInfoHeader,
    bmi_colors: [u32; 1],
}

#[repr(C)]
struct ToastMonitorInfo {
    cb_size: u32,
    rc_monitor: WinRect,
    rc_work: WinRect,
    dw_flags: u32,
}

unsafe extern "system" fn toast_overlay_wnd_proc(
    hwnd: *mut core::ffi::c_void,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    #[link(name = "user32")]
    extern "system" {
        fn DefWindowProcW(
            hwnd: *mut core::ffi::c_void,
            msg: u32,
            wparam: usize,
            lparam: isize,
        ) -> isize;
    }
    const WM_ERASEBKGND: u32 = 0x0014;
    const WM_MOUSEACTIVATE: u32 = 0x0021;
    const MA_NOACTIVATE: isize = 3;
    const WM_NCHITTEST: u32 = 0x0084;
    const HTCLIENT: isize = 1;
    const WM_LBUTTONUP: u32 = 0x0202;

    match msg {
        WM_MOUSEACTIVATE => MA_NOACTIVATE,
        WM_ERASEBKGND => 1,
        WM_NCHITTEST => HTCLIENT,
        WM_LBUTTONUP => {
            if let Ok(map) = toast_click_map().lock() {
                if let Some(flag) = map.get(&(hwnd as isize)) {
                    flag.store(true, Ordering::Release);
                }
            }
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn ensure_toast_window_class_registered() -> bool {
    *TOAST_CLASS_REGISTERED.get_or_init(|| {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetModuleHandleW(lp_module_name: *const u16) -> *mut core::ffi::c_void;
        }
        #[link(name = "user32")]
        extern "system" {
            fn LoadCursorW(
                h_instance: *mut core::ffi::c_void,
                lp_cursor_name: *const u16,
            ) -> *mut core::ffi::c_void;
            fn RegisterClassExW(lpwcx: *const core::ffi::c_void) -> u16;
        }
        const IDC_ARROW: usize = 32512;
        let class_name: Vec<u16> = "SingularityNativeToastOverlay\0".encode_utf16().collect();
        unsafe {
            let hinst = GetModuleHandleW(core::ptr::null());
            let cursor = LoadCursorW(core::ptr::null_mut(), IDC_ARROW as *const u16);
            let wc = ToastWndClassExW {
                cb_size: core::mem::size_of::<ToastWndClassExW>() as u32,
                style: 0,
                lpfn_wnd_proc: Some(toast_overlay_wnd_proc),
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinst,
                h_icon: core::ptr::null_mut(),
                h_cursor: cursor,
                hbr_background: core::ptr::null_mut(),
                lpsz_menu_name: core::ptr::null(),
                lpsz_class_name: class_name.as_ptr(),
                h_icon_sm: core::ptr::null_mut(),
            };
            RegisterClassExW(&wc as *const ToastWndClassExW as *const core::ffi::c_void) != 0
        }
    })
}

fn get_win32_window_dpi_scale(hwnd: *mut core::ffi::c_void) -> f64 {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> *mut core::ffi::c_void;
        fn GetProcAddress(
            hmodule: *mut core::ffi::c_void,
            lp_proc_name: *const u8,
        ) -> *mut core::ffi::c_void;
    }
    if hwnd.is_null() {
        return 1.0;
    }
    const USER32_W: [u16; 11] = [
        b'u' as u16, b's' as u16, b'e' as u16, b'r' as u16, b'3' as u16, b'2' as u16,
        b'.' as u16, b'd' as u16, b'l' as u16, b'l' as u16, 0,
    ];
    static GET_DPI_FOR_WINDOW: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    #[allow(clippy::manual_c_str_literals)]
    let fn_addr = *GET_DPI_FOR_WINDOW.get_or_init(|| unsafe {
        let hmod = GetModuleHandleW(USER32_W.as_ptr());
        if hmod.is_null() {
            0
        } else {
            GetProcAddress(hmod, b"GetDpiForWindow\0".as_ptr()) as usize
        }
    });
    if fn_addr == 0 {
        return 1.0;
    }
    unsafe {
        let get_dpi: unsafe extern "system" fn(*mut core::ffi::c_void) -> u32 =
            core::mem::transmute(fn_addr);
        let dpi = get_dpi(hwnd);
        if (96..=480).contains(&dpi) {
            (dpi as f64) / 96.0
        } else {
            1.0
        }
    }
}

#[inline]
fn rounded_rect_sdf(px: f32, py: f32, half_w: f32, half_h: f32, radius: f32) -> f32 {
    let qx = px.abs() - (half_w - radius);
    let qy = py.abs() - (half_h - radius);
    let out_x = qx.max(0.0);
    let out_y = qy.max(0.0);
    (out_x * out_x + out_y * out_y).sqrt() + qx.max(qy).min(0.0) - radius
}

#[inline]
fn premultiply_bgra(r: u8, g: u8, b: u8, a: u8) -> u32 {
    let af = a as u32;
    let pr = ((r as u32) * af + 127) / 255;
    let pg = ((g as u32) * af + 127) / 255;
    let pb = ((b as u32) * af + 127) / 255;
    (af << 24) | (pr << 16) | (pg << 8) | pb
}

#[inline]
fn blend_src_over_pm(dst_pm: u32, src_r: u8, src_g: u8, src_b: u8, src_a: u8) -> u32 {
    if src_a == 0 {
        return dst_pm;
    }
    let sa = src_a as u32;
    let inv_sa = 255 - sa;
    let da = (dst_pm >> 24) & 0xFF;
    let dr = (dst_pm >> 16) & 0xFF;
    let dg = (dst_pm >> 8) & 0xFF;
    let db = dst_pm & 0xFF;

    let sr_pm = ((src_r as u32) * sa + 127) / 255;
    let sg_pm = ((src_g as u32) * sa + 127) / 255;
    let sb_pm = ((src_b as u32) * sa + 127) / 255;

    let out_a = (sa + (da * inv_sa + 127) / 255).min(255);
    let out_r = (sr_pm + (dr * inv_sa + 127) / 255).min(out_a);
    let out_g = (sg_pm + (dg * inv_sa + 127) / 255).min(out_a);
    let out_b = (sb_pm + (db * inv_sa + 127) / 255).min(out_a);
    (out_a << 24) | (out_r << 16) | (out_g << 8) | out_b
}

#[cfg(target_os = "windows")]
struct CachedToastBitmap {
    message: String,
    surface_mode: String,
    width: i32,
    height: i32,
    scale_bits: u64,
    mem_dc: *mut core::ffi::c_void,
    dib: *mut core::ffi::c_void,
    old_bmp: *mut core::ffi::c_void,
    bits_ptr: *mut core::ffi::c_void,
    bar_y_start_row: i32,
    bar_y_start: f32,
    bar_base_rows: Vec<u32>,
    bar_shape_cov: Vec<f32>,
    last_fill_px: i32,
}

#[cfg(target_os = "windows")]
impl Drop for CachedToastBitmap {
    fn drop(&mut self) {
        #[link(name = "gdi32")]
        extern "system" {
            fn SelectObject(
                hdc: *mut core::ffi::c_void,
                h: *mut core::ffi::c_void,
            ) -> *mut core::ffi::c_void;
            fn DeleteObject(ho: *mut core::ffi::c_void) -> i32;
            fn DeleteDC(hdc: *mut core::ffi::c_void) -> i32;
        }
        unsafe {
            if !self.mem_dc.is_null() && !self.old_bmp.is_null() {
                let _ = SelectObject(self.mem_dc, self.old_bmp);
            }
            if !self.dib.is_null() {
                let _ = DeleteObject(self.dib);
            }
            if !self.mem_dc.is_null() {
                let _ = DeleteDC(self.mem_dc);
            }
        }
        self.mem_dc = core::ptr::null_mut();
        self.dib = core::ptr::null_mut();
        self.old_bmp = core::ptr::null_mut();
        self.bits_ptr = core::ptr::null_mut();
    }
}

/// Native Win32 layered floating toast overlay anchored bottom-right of the browser window.
/// Renders with a cached premultiplied 32-bit ARGB DIB + `UpdateLayeredWindow` without ever
/// stealing focus or forcing global topmost z-order, features a smooth `#FFFFFF` 3px bottom
/// progress bar, 180ms ease-out slide/fade-in, 220ms ease-in slide/fade-out, cursor hover pause,
/// and clickable action support.
#[cfg(target_os = "windows")]
pub struct NativeToastOverlay {
    hwnd: *mut core::ffi::c_void,
    click_flag: Arc<AtomicBool>,
    phase: ToastPhase,
    message: String,
    surface_mode: String,
    duration_ms: u64,
    elapsed_ms: f64,
    phase_started_at: Instant,
    last_tick_at: Instant,
    action: Option<(String, String)>,
    pending_clicked_action: Option<(String, String)>,
    owner_minimized: bool,
    last_rect: (i32, i32, i32, i32), // (x, y, w, h)
    last_scale: f64,
    cached_bitmap: Option<CachedToastBitmap>,
    bitmap_gen: u64,
    last_presented: Option<(i32, i32, i32, i32, u8, i32, u64)>,
}

#[cfg(target_os = "windows")]
impl NativeToastOverlay {
    const ENTER_MS: f64 = 180.0;
    const EXIT_MS: f64 = 220.0;
    const LOGICAL_WIDTH: f64 = 330.0;
    const LOGICAL_HEIGHT: f64 = 58.0;
    const LOGICAL_MARGIN: f64 = 18.0;

    pub fn new(owner_hwnd: isize) -> Self {
        let click_flag = Arc::new(AtomicBool::new(false));
        let hwnd = Self::create_layered_hwnd(owner_hwnd, Arc::clone(&click_flag));
        let now = Instant::now();
        Self {
            hwnd,
            click_flag,
            phase: ToastPhase::Hidden,
            message: String::new(),
            surface_mode: "oled".to_string(),
            duration_ms: 3500,
            elapsed_ms: 0.0,
            phase_started_at: now,
            last_tick_at: now,
            action: None,
            pending_clicked_action: None,
            owner_minimized: false,
            last_rect: (0, 0, 330, 58),
            last_scale: 1.0,
            cached_bitmap: None,
            bitmap_gen: 0,
            last_presented: None,
        }
    }

    fn create_layered_hwnd(
        owner_hwnd: isize,
        click_flag: Arc<AtomicBool>,
    ) -> *mut core::ffi::c_void {
        if !ensure_toast_window_class_registered() {
            return core::ptr::null_mut();
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetModuleHandleW(lp_module_name: *const u16) -> *mut core::ffi::c_void;
        }
        #[link(name = "user32")]
        extern "system" {
            fn CreateWindowExW(
                dw_ex_style: u32,
                lp_class_name: *const u16,
                lp_window_name: *const u16,
                dw_style: u32,
                x: i32,
                y: i32,
                n_width: i32,
                n_height: i32,
                hwnd_parent: *mut core::ffi::c_void,
                h_menu: *mut core::ffi::c_void,
                h_instance: *mut core::ffi::c_void,
                lp_param: *mut core::ffi::c_void,
            ) -> *mut core::ffi::c_void;
        }
        const WS_POPUP: u32 = 0x8000_0000;
        const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
        const WS_EX_LAYERED: u32 = 0x0008_0000;
        const WS_EX_NOACTIVATE: u32 = 0x0800_0000;

        let class_name: Vec<u16> = "SingularityNativeToastOverlay\0".encode_utf16().collect();
        let win_title: Vec<u16> = "\0".encode_utf16().collect();
        let owner_ptr = if owner_hwnd != 0 {
            let p = owner_hwnd as *mut core::ffi::c_void;
            if unsafe { IsWindow(p) != 0 } {
                p
            } else {
                core::ptr::null_mut()
            }
        } else {
            core::ptr::null_mut()
        };

        // Owned WS_POPUP stays cleanly above its browser owner window without global topmost
        // z-order, so browser toasts never intrude over fullscreen games or unrelated apps.
        let hwnd = unsafe {
            let hinst = GetModuleHandleW(core::ptr::null());
            CreateWindowExW(
                WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                class_name.as_ptr(),
                win_title.as_ptr(),
                WS_POPUP,
                0,
                0,
                330,
                58,
                owner_ptr,
                core::ptr::null_mut(),
                hinst,
                core::ptr::null_mut(),
            )
        };
        if !hwnd.is_null() {
            if let Ok(mut map) = toast_click_map().lock() {
                map.insert(hwnd as isize, click_flag);
            }
        }
        hwnd
    }

    pub fn show(
        &mut self,
        msg: &str,
        duration_ms: u64,
        surface_mode: &str,
        action: Option<(String, String)>,
    ) {
        let now = Instant::now();
        self.message = msg
            .chars()
            .filter(|&c| c != '\0' && (!c.is_control() || c == '\n'))
            .take(240)
            .collect();
        self.surface_mode = surface_mode.trim().to_ascii_lowercase();
        self.duration_ms = duration_ms.clamp(900, 30_000);
        self.elapsed_ms = 0.0;
        self.phase = ToastPhase::Entering;
        self.phase_started_at = now;
        self.last_tick_at = now;
        self.action = action;
        self.last_presented = None;
        self.click_flag.store(false, Ordering::Release);
    }

    pub fn is_active(&self) -> bool {
        self.phase != ToastPhase::Hidden
    }

    pub fn dismiss(&mut self) {
        self.phase = ToastPhase::Hidden;
        self.action = None;
        self.cached_bitmap = None;
        self.last_presented = None;
        self.click_flag.store(false, Ordering::Release);
        if !self.hwnd.is_null() {
            const SW_HIDE: i32 = 0;
            unsafe {
                let _ = ShowWindow(self.hwnd, SW_HIDE);
            }
        }
    }

    pub fn take_clicked_action(&mut self) -> Option<(String, String)> {
        if self.click_flag.swap(false, Ordering::AcqRel) {
            if let Some(act) = self.action.take() {
                self.pending_clicked_action = Some(act);
            }
            self.dismiss();
        }
        self.pending_clicked_action.take()
    }

    pub fn set_owner_minimized(&mut self, minimized: bool) {
        self.owner_minimized = minimized;
        if minimized {
            self.last_presented = None;
            if !self.hwnd.is_null() {
                const SW_HIDE: i32 = 0;
                unsafe {
                    let _ = ShowWindow(self.hwnd, SW_HIDE);
                }
            }
        }
    }

    pub fn reposition(&mut self, owner_hwnd: isize) {
        if !self.is_active() || self.owner_minimized {
            return;
        }
        let (x, y, w, h, scale) = self.compute_anchor_rect(owner_hwnd, 0, None);
        self.last_rect = (x, y, w, h);
        self.last_scale = scale;
        let progress = (self.elapsed_ms / (self.duration_ms.max(1) as f64)).clamp(0.0, 1.0);
        let alpha = match self.phase {
            ToastPhase::Hidden => 0u8,
            ToastPhase::Entering => {
                let t = (self.phase_started_at.elapsed().as_secs_f64() * 1000.0 / Self::ENTER_MS)
                    .clamp(0.0, 1.0);
                let ease = 1.0 - (1.0 - t).powi(3);
                (ease * 255.0).round() as u8
            }
            ToastPhase::Visible => 255u8,
            ToastPhase::Exiting => {
                let t = (self.phase_started_at.elapsed().as_secs_f64() * 1000.0 / Self::EXIT_MS)
                    .clamp(0.0, 1.0);
                let ease = 1.0 - t.powi(3);
                (ease * 255.0).round() as u8
            }
        };
        self.render_and_present(x, y, w, h, scale, progress, alpha);
    }

    /// Advances toast animations and progress bar. Returns `true` while active/animating
    /// so `windows_loop` runs at 60Hz ONLY while a toast is visible and returns to 0Hz at rest.
    pub fn tick(&mut self, owner_hwnd: isize) -> bool {
        if self.phase == ToastPhase::Hidden {
            return false;
        }

        if self.click_flag.swap(false, Ordering::AcqRel) {
            if let Some(act) = self.action.take() {
                self.pending_clicked_action = Some(act);
            }
            self.dismiss();
            return false;
        }

        let owner_ptr = owner_hwnd as *mut core::ffi::c_void;
        let iconic = !owner_ptr.is_null() && unsafe { IsWindow(owner_ptr) != 0 && IsIconic(owner_ptr) != 0 };
        if self.owner_minimized || iconic {
            if !self.hwnd.is_null() {
                const SW_HIDE: i32 = 0;
                unsafe {
                    let _ = ShowWindow(self.hwnd, SW_HIDE);
                }
            }
            self.last_tick_at = Instant::now();
            return true;
        }

        let now = Instant::now();
        let dt_ms = (now.saturating_duration_since(self.last_tick_at).as_secs_f64() * 1000.0)
            .clamp(0.0, 100.0);
        self.last_tick_at = now;

        let scale = if !owner_ptr.is_null() {
            get_win32_window_dpi_scale(owner_ptr)
        } else {
            self.last_scale
        };
        self.last_scale = scale;

        let (slide_px, opacity, progress) = match self.phase {
            ToastPhase::Hidden => return false,
            ToastPhase::Entering => {
                let t = (now.saturating_duration_since(self.phase_started_at).as_secs_f64()
                    * 1000.0
                    / Self::ENTER_MS)
                    .clamp(0.0, 1.0);
                let ease_out = 1.0 - (1.0 - t).powi(3);
                let slide = ((1.0 - ease_out) * 36.0 * scale).round() as i32;
                if t >= 1.0 {
                    self.phase = ToastPhase::Visible;
                    self.phase_started_at = now;
                }
                (slide, ease_out, 0.0)
            }
            ToastPhase::Visible => {
                let (cx, cy) = get_win32_cursor_pos();
                let (rx, ry, rw, rh) = self.last_rect;
                let hovered = cx >= rx && cx <= rx + rw && cy >= ry && cy <= ry + rh;
                if !hovered {
                    self.elapsed_ms += dt_ms;
                }
                let prog = (self.elapsed_ms / (self.duration_ms.max(1) as f64)).clamp(0.0, 1.0);
                if prog >= 1.0 {
                    self.phase = ToastPhase::Exiting;
                    self.phase_started_at = now;
                }
                (0, 1.0, prog)
            }
            ToastPhase::Exiting => {
                let t = (now.saturating_duration_since(self.phase_started_at).as_secs_f64()
                    * 1000.0
                    / Self::EXIT_MS)
                    .clamp(0.0, 1.0);
                let ease_in = t.powi(3);
                let slide = (ease_in * 44.0 * scale).round() as i32;
                let op = (1.0 - ease_in).clamp(0.0, 1.0);
                if t >= 1.0 {
                    self.dismiss();
                    return false;
                }
                (slide, op, 1.0)
            }
        };

        let (x, y, w, h, _) = self.compute_anchor_rect(owner_hwnd, slide_px, Some(scale));
        self.last_rect = (x, y, w, h);
        let alpha_byte = (opacity * 255.0).round().clamp(0.0, 255.0) as u8;
        self.render_and_present(x, y, w, h, scale, progress, alpha_byte);
        true
    }

    fn compute_anchor_rect(
        &self,
        owner_hwnd: isize,
        slide_offset_x: i32,
        scale_hint: Option<f64>,
    ) -> (i32, i32, i32, i32, f64) {
        #[link(name = "user32")]
        extern "system" {
            fn MonitorFromWindow(
                hwnd: *mut core::ffi::c_void,
                dw_flags: u32,
            ) -> *mut core::ffi::c_void;
            fn GetMonitorInfoW(
                h_monitor: *mut core::ffi::c_void,
                lpmi: *mut ToastMonitorInfo,
            ) -> i32;
        }
        const MONITOR_DEFAULTTOPRIMARY: u32 = 1;
        const MONITOR_DEFAULTTONEAREST: u32 = 2;

        let owner_ptr = owner_hwnd as *mut core::ffi::c_void;
        let has_owner = !owner_ptr.is_null() && unsafe { IsWindow(owner_ptr) != 0 };
        let scale = match scale_hint {
            Some(s) => s,
            None if has_owner => get_win32_window_dpi_scale(owner_ptr),
            None => 1.0,
        };
        let w = (Self::LOGICAL_WIDTH * scale).round().clamp(120.0, 2048.0) as i32;
        let h = (Self::LOGICAL_HEIGHT * scale).round().clamp(24.0, 512.0) as i32;
        let margin = (Self::LOGICAL_MARGIN * scale).round().clamp(4.0, 128.0) as i32;

        let mut work_rc: Option<WinRect> = None;
        let hmon = unsafe {
            MonitorFromWindow(
                if has_owner {
                    owner_ptr
                } else {
                    core::ptr::null_mut()
                },
                if has_owner {
                    MONITOR_DEFAULTTONEAREST
                } else {
                    MONITOR_DEFAULTTOPRIMARY
                },
            )
        };
        if !hmon.is_null() {
            let mut mi = ToastMonitorInfo {
                cb_size: core::mem::size_of::<ToastMonitorInfo>() as u32,
                rc_monitor: WinRect {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                },
                rc_work: WinRect {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                },
                dw_flags: 0,
            };
            if unsafe { GetMonitorInfoW(hmon, &mut mi) != 0 } {
                work_rc = Some(mi.rc_work);
            }
        }

        let mut anchor_rc = work_rc.unwrap_or(WinRect {
            left: 0,
            top: 0,
            right: 1280,
            bottom: 720,
        });
        if has_owner {
            let mut wr = WinRect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if unsafe { GetWindowRect(owner_ptr, &mut wr) != 0 }
                && wr.right.saturating_sub(wr.left) >= w
                && wr.bottom.saturating_sub(wr.top) >= h
            {
                anchor_rc = wr;
            }
        }

        let mut base_x = anchor_rc.right.saturating_sub(w).saturating_sub(margin);
        let mut base_y = anchor_rc.bottom.saturating_sub(h).saturating_sub(margin);
        if let Some(work) = work_rc {
            let min_x = work.left.saturating_add(margin);
            let max_x = work
                .right
                .saturating_sub(w)
                .saturating_sub(margin)
                .max(min_x);
            let min_y = work.top.saturating_add(margin);
            let max_y = work
                .bottom
                .saturating_sub(h)
                .saturating_sub(margin)
                .max(min_y);
            base_x = base_x.clamp(min_x, max_x);
            base_y = base_y.clamp(min_y, max_y);
        }
        let x = base_x.saturating_add(slide_offset_x);
        let y = base_y;
        (x, y, w, h, scale)
    }

    #[allow(clippy::too_many_arguments)]
    fn render_and_present(
        &mut self,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        scale: f64,
        progress: f64,
        master_alpha: u8,
    ) {
        if self.hwnd.is_null() || w <= 0 || h <= 0 || w > 4096 || h > 4096 {
            return;
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetDC(hwnd: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
            fn ReleaseDC(hwnd: *mut core::ffi::c_void, hdc: *mut core::ffi::c_void) -> i32;
            fn UpdateLayeredWindow(
                hwnd: *mut core::ffi::c_void,
                hdc_dst: *mut core::ffi::c_void,
                ppt_dst: *const WinPoint,
                psize: *const ToastSize,
                hdc_src: *mut core::ffi::c_void,
                ppt_src: *const WinPoint,
                cr_key: u32,
                pblend: *const ToastBlendFunction,
                dw_flags: u32,
            ) -> i32;
            fn DrawTextW(
                hdc: *mut core::ffi::c_void,
                lpch_text: *const u16,
                cch_text: i32,
                lprc: *mut WinRect,
                format: u32,
            ) -> i32;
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
        #[link(name = "gdi32")]
        extern "system" {
            fn CreateCompatibleDC(hdc: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
            fn CreateDIBSection(
                hdc: *mut core::ffi::c_void,
                pbmi: *const ToastBitmapInfo,
                usage: u32,
                ppv_bits: *mut *mut core::ffi::c_void,
                h_section: *mut core::ffi::c_void,
                offset: u32,
            ) -> *mut core::ffi::c_void;
            fn CreateFontW(
                c_height: i32,
                c_width: i32,
                c_escapement: i32,
                c_orientation: i32,
                c_weight: i32,
                b_italic: u32,
                b_underline: u32,
                b_strike_out: u32,
                i_char_set: u32,
                i_out_precision: u32,
                i_clip_precision: u32,
                i_quality: u32,
                i_pitch_and_family: u32,
                psz_face_name: *const u16,
            ) -> *mut core::ffi::c_void;
            fn SelectObject(
                hdc: *mut core::ffi::c_void,
                h: *mut core::ffi::c_void,
            ) -> *mut core::ffi::c_void;
            fn DeleteObject(ho: *mut core::ffi::c_void) -> i32;
            fn DeleteDC(hdc: *mut core::ffi::c_void) -> i32;
            fn SetBkMode(hdc: *mut core::ffi::c_void, mode: i32) -> i32;
            fn SetTextColor(hdc: *mut core::ffi::c_void, color: u32) -> u32;
        }

        const BI_RGB: u32 = 0;
        const DIB_RGB_COLORS: u32 = 0;
        const AC_SRC_OVER: u8 = 0;
        const AC_SRC_ALPHA: u8 = 1;
        const ULW_ALPHA: u32 = 0x0000_0002;
        const TRANSPARENT: i32 = 1;
        const DEFAULT_CHARSET: u32 = 1;
        const OUT_DEFAULT_PRECIS: u32 = 0;
        const CLIP_DEFAULT_PRECIS: u32 = 0;
        const ANTIALIASED_QUALITY: u32 = 4;
        const FF_SWISS: u32 = 2 << 4;
        const DT_LEFT: u32 = 0x0000_0000;
        const DT_WORDBREAK: u32 = 0x0000_0010;
        const DT_CALCRECT: u32 = 0x0000_0400;
        const DT_NOPREFIX: u32 = 0x0000_0800;
        const DT_EDITCONTROL: u32 = 0x0000_2000;
        const DT_END_ELLIPSIS: u32 = 0x0000_8000;
        const SW_SHOWNOACTIVATE: i32 = 4;
        const SWP_NOSIZE: u32 = 0x0001;
        const SWP_NOMOVE: u32 = 0x0002;
        const SWP_NOZORDER: u32 = 0x0004;
        const SWP_NOACTIVATE: u32 = 0x0010;
        const SWP_SHOWWINDOW: u32 = 0x0040;

        let scale_bits = scale.to_bits();
        let cache_valid = self.cached_bitmap.as_ref().is_some_and(|c| {
            c.width == w
                && c.height == h
                && c.scale_bits == scale_bits
                && c.message == self.message
                && c.surface_mode == self.surface_mode
        });
        let expected_fill_px = ((progress as f32).clamp(0.0, 1.0) * (w as f32)).round() as i32;
        if cache_valid
            && self.last_presented
                == Some((x, y, w, h, master_alpha, expected_fill_px, self.bitmap_gen))
            && unsafe { IsWindowVisible(self.hwnd) != 0 }
        {
            return;
        }

        unsafe {
            let screen_dc = GetDC(core::ptr::null_mut());
            if screen_dc.is_null() {
                return;
            }

            if !cache_valid {
                // Drop any stale cached DIB before rasterizing the new toast content once.
                self.cached_bitmap = None;

                let is_soft_grey = matches!(
                    self.surface_mode.as_str(),
                    "soleil_dark"
                        | "soleil_light"
                        | "soft_grey"
                        | "soft_gray"
                        | "grey"
                        | "gray"
                        | "slate"
                        | "graphite"
                        | "mist"
                        | "light_grey"
                );
                let (bg_r, bg_g, bg_b, bg_a) = if self.surface_mode == "soleil_light" {
                    (48u8, 50u8, 58u8, 242u8)
                } else if is_soft_grey {
                    (36u8, 38u8, 44u8, 244u8)
                } else {
                    (14u8, 14u8, 18u8, 240u8)
                };
                let (border_r, border_g, border_b, border_a) = if is_soft_grey {
                    (255u8, 255u8, 255u8, 44u8)
                } else {
                    (255u8, 255u8, 255u8, 34u8)
                };

                let bmi = ToastBitmapInfo {
                    bmi_header: ToastBitmapInfoHeader {
                        bi_size: core::mem::size_of::<ToastBitmapInfoHeader>() as u32,
                        bi_width: w,
                        bi_height: -h, // top-down 32-bit BGRA
                        bi_planes: 1,
                        bi_bit_count: 32,
                        bi_compression: BI_RGB,
                        bi_size_image: 0,
                        bi_x_pels_per_meter: 0,
                        bi_y_pels_per_meter: 0,
                        bi_clr_used: 0,
                        bi_clr_important: 0,
                    },
                    bmi_colors: [0],
                };

                let mem_dc = CreateCompatibleDC(screen_dc);
                if mem_dc.is_null() {
                    let _ = ReleaseDC(core::ptr::null_mut(), screen_dc);
                    return;
                }
                let mut bits_ptr: *mut core::ffi::c_void = core::ptr::null_mut();
                let dib = CreateDIBSection(
                    mem_dc,
                    &bmi,
                    DIB_RGB_COLORS,
                    &mut bits_ptr,
                    core::ptr::null_mut(),
                    0,
                );
                if dib.is_null() || bits_ptr.is_null() {
                if !dib.is_null() {
                    let _ = DeleteObject(dib);
                }
                    let _ = DeleteDC(mem_dc);
                    let _ = ReleaseDC(core::ptr::null_mut(), screen_dc);
                    return;
                }
                let old_bmp = SelectObject(mem_dc, dib);

                let pixel_count = (w as usize) * (h as usize);
                let pixels = core::slice::from_raw_parts_mut(bits_ptr as *mut u32, pixel_count);

                let wf = w as f32;
                let hf = h as f32;
                let half_w = wf * 0.5;
                let half_h = hf * 0.5;
                let max_r = (half_h - 1.0).max(1.0);
                let min_r = 8.0f32.min(max_r);
                let radius = (12.0 * scale as f32).clamp(min_r, max_r);
                let bar_h = (3.0 * scale as f32).round().max(3.0);
                let bar_y_start = hf - bar_h;
                let bar_y_start_row = (bar_y_start.floor() as i32).clamp(0, h);
                let bar_rows_count = ((h - bar_y_start_row).max(0) as usize) * (w as usize);
                let mut bar_shape_cov = vec![0.0f32; bar_rows_count];

                // Left indicator geometry (subtle circular dot badge)
                let dot_cx = (21.0 * scale as f32).round();
                let dot_cy = (hf - bar_h) * 0.5;
                let ring_r = 7.5 * scale as f32;
                let core_r = 3.2 * scale as f32;

                for py in 0..h {
                    let yf = py as f32 + 0.5;
                    let cy = yf - half_h;
                    let row = (py as usize) * (w as usize);
                    for px in 0..w {
                        let xf = px as f32 + 0.5;
                        let cx = xf - half_w;
                        let d = rounded_rect_sdf(cx, cy, half_w - 0.5, half_h - 0.5, radius);
                        if d >= 0.75 {
                            pixels[row + px as usize] = 0;
                            continue;
                        }
                        let shape_cov = (0.75 - d).clamp(0.0, 1.0);
                        if py >= bar_y_start_row {
                            let b_idx = ((py - bar_y_start_row) as usize) * (w as usize)
                                + (px as usize);
                            bar_shape_cov[b_idx] = shape_cov;
                        }
                        let eff_bg_a = ((bg_a as f32) * shape_cov).round() as u8;
                        let mut col = premultiply_bgra(bg_r, bg_g, bg_b, eff_bg_a);

                        // Subtle 1px hairline border around the card perimeter
                        if d > -1.35 && d < 0.35 {
                            let b_cov =
                                (1.0 - ((d + 0.5).abs() / 0.85)).clamp(0.0, 1.0) * shape_cov;
                            let ba = ((border_a as f32) * b_cov).round() as u8;
                            col = blend_src_over_pm(col, border_r, border_g, border_b, ba);
                        }

                        // Bottom 3px progress bar track (fill is updated incrementally per tick)
                        if yf >= bar_y_start {
                            let track_a = (24.0 * shape_cov).round() as u8;
                            col = blend_src_over_pm(col, 255, 255, 255, track_a);
                        }

                        // Discreet left status indicator badge (ring + inner dot)
                        let dx = xf - dot_cx;
                        let dy = yf - dot_cy;
                        let dist = (dx * dx + dy * dy).sqrt();
                        if dist <= ring_r + 1.0 {
                            let ring_cov = (ring_r + 0.5 - dist).clamp(0.0, 1.0) * shape_cov;
                            let ra = (30.0 * ring_cov).round() as u8;
                            col = blend_src_over_pm(col, 255, 255, 255, ra);
                            if dist <= core_r + 1.0 {
                                let core_cov = (core_r + 0.5 - dist).clamp(0.0, 1.0) * shape_cov;
                                let ca = (235.0 * core_cov).round() as u8;
                                col = blend_src_over_pm(col, 255, 255, 255, ca);
                            }
                        }

                        pixels[row + px as usize] = col;
                    }
                }

                // Render crisp Unicode text via GDI DrawTextW into an offscreen mask DIB once,
                // then composite with Porter-Duff SRC_OVER so GDI never zeroes the layered alpha.
                let txt_dc = CreateCompatibleDC(screen_dc);
                if !txt_dc.is_null() {
                    let mut txt_bits_ptr: *mut core::ffi::c_void = core::ptr::null_mut();
                    let txt_dib = CreateDIBSection(
                        txt_dc,
                        &bmi,
                        DIB_RGB_COLORS,
                        &mut txt_bits_ptr,
                        core::ptr::null_mut(),
                        0,
                    );
                    if !txt_dib.is_null() && !txt_bits_ptr.is_null() {
                        let old_txt_bmp = SelectObject(txt_dc, txt_dib);
                        let txt_pixels =
                            core::slice::from_raw_parts_mut(txt_bits_ptr as *mut u32, pixel_count);
                        txt_pixels.fill(0);

                        const FONT_FACE_W: [u16; 9] = [
                            b'S' as u16, b'e' as u16, b'g' as u16, b'o' as u16, b'e' as u16,
                            b' ' as u16, b'U' as u16, b'I' as u16, 0,
                        ];
                        let font_height = -((13.5 * scale).round() as i32).max(12);
                        let hfont = CreateFontW(
                            font_height,
                            0,
                            0,
                            0,
                            500, // Medium weight for crisp UI legibility
                            0,
                            0,
                            0,
                            DEFAULT_CHARSET,
                            OUT_DEFAULT_PRECIS,
                            CLIP_DEFAULT_PRECIS,
                            ANTIALIASED_QUALITY,
                            FF_SWISS,
                            FONT_FACE_W.as_ptr(),
                        );
                        let old_font = if !hfont.is_null() {
                            SelectObject(txt_dc, hfont)
                        } else {
                            core::ptr::null_mut()
                        };
                        let _ = SetBkMode(txt_dc, TRANSPARENT);
                        let _ = SetTextColor(txt_dc, 0x00FF_FFFF); // Pure white mask on black

                        let wide_msg: Vec<u16> = self.message.encode_utf16().collect();
                        let pad_left = (38.0 * scale).round() as i32;
                        let pad_right = (14.0 * scale).round() as i32;
                        let usable_h = h - (bar_h.round() as i32) - (8.0 * scale).round() as i32;
                        let max_text_h = usable_h.max(16);

                        let mut calc_rc = WinRect {
                            left: pad_left,
                            top: 0,
                            right: (w - pad_right).max(pad_left + 16),
                            bottom: max_text_h,
                        };
                        let measured_h = if !wide_msg.is_empty() {
                            DrawTextW(
                                txt_dc,
                                wide_msg.as_ptr(),
                                wide_msg.len() as i32,
                                &mut calc_rc,
                                DT_LEFT | DT_WORDBREAK | DT_NOPREFIX | DT_EDITCONTROL | DT_CALCRECT,
                            )
                        } else {
                            0
                        };
                        let clamped_h = measured_h.clamp(1, max_text_h);
                        let top_y = (((h - bar_h.round() as i32) - clamped_h) / 2).max(4);
                        let mut draw_rc = WinRect {
                            left: pad_left,
                            top: top_y,
                            right: (w - pad_right).max(pad_left + 16),
                            bottom: (top_y + clamped_h).min(h - bar_h.round() as i32 - 2),
                        };
                        if !wide_msg.is_empty() {
                            let _ = DrawTextW(
                                txt_dc,
                                wide_msg.as_ptr(),
                                wide_msg.len() as i32,
                                &mut draw_rc,
                                DT_LEFT
                                    | DT_WORDBREAK
                                    | DT_NOPREFIX
                                    | DT_EDITCONTROL
                                    | DT_END_ELLIPSIS,
                            );
                        }

                        // Composite anti-aliased text coverage mask over card pixels
                        for (dst, &m) in pixels.iter_mut().zip(txt_pixels.iter()) {
                            if m != 0 {
                                let cov = (((m >> 16) & 0xFF) as u8)
                                    .max(((m >> 8) & 0xFF) as u8)
                                    .max((m & 0xFF) as u8);
                                if cov > 0 {
                                    *dst = blend_src_over_pm(*dst, 246, 246, 249, cov);
                                }
                            }
                        }

                        if !old_font.is_null() {
                            let _ = SelectObject(txt_dc, old_font);
                        }
                        if !hfont.is_null() {
                            let _ = DeleteObject(hfont);
                        }
                        let _ = SelectObject(txt_dc, old_txt_bmp);
                        let _ = DeleteObject(txt_dib);
                } else if !txt_dib.is_null() {
                    let _ = DeleteObject(txt_dib);
                }
                    let _ = DeleteDC(txt_dc);
                }

                let bar_offset = (bar_y_start_row as usize) * (w as usize);
                let bar_base_rows = pixels[bar_offset..pixel_count].to_vec();

                self.bitmap_gen = self.bitmap_gen.wrapping_add(1);
                self.cached_bitmap = Some(CachedToastBitmap {
                    message: self.message.clone(),
                    surface_mode: self.surface_mode.clone(),
                    width: w,
                    height: h,
                    scale_bits,
                    mem_dc,
                    dib,
                    old_bmp,
                    bits_ptr,
                    bar_y_start_row,
                    bar_y_start,
                    bar_base_rows,
                    bar_shape_cov,
                    last_fill_px: -1,
                });
            }

            // Fast path for 60Hz slide/fade animation frames: reuse cached DIB and only patch
            // the bottom ~3px progress bar strip when `fill_px` actually changes.
            if let Some(ref mut cache) = self.cached_bitmap {
                let fill_x_end = (progress as f32).clamp(0.0, 1.0) * (cache.width as f32);
                let fill_px = fill_x_end.round() as i32;
                if fill_px != cache.last_fill_px && !cache.bits_ptr.is_null() {
                    cache.last_fill_px = fill_px;
                    let pixel_count = (cache.width as usize) * (cache.height as usize);
                    let pixels =
                        core::slice::from_raw_parts_mut(cache.bits_ptr as *mut u32, pixel_count);
                    let w_usize = cache.width as usize;
                    for py in cache.bar_y_start_row..cache.height {
                        let yf = py as f32 + 0.5;
                        let row = (py as usize) * w_usize;
                        let b_row = ((py - cache.bar_y_start_row) as usize) * w_usize;
                        for px in 0..cache.width {
                            let idx = b_row + (px as usize);
                            let mut col = cache.bar_base_rows[idx];
                            if yf >= cache.bar_y_start {
                                let shape_cov = cache.bar_shape_cov[idx];
                                if shape_cov > 0.0 {
                                    let xf = px as f32 + 0.5;
                                    if xf <= fill_x_end + 0.5 {
                                        let edge_cov =
                                            (fill_x_end + 0.5 - xf).clamp(0.0, 1.0) * shape_cov;
                                        let bar_a = (255.0 * edge_cov).round() as u8;
                                        col = blend_src_over_pm(col, 255, 255, 255, bar_a);
                                    }
                                }
                            }
                            pixels[row + (px as usize)] = col;
                        }
                    }
                }

                let dst_pt = WinPoint { x, y };
                let src_pt = WinPoint { x: 0, y: 0 };
                let size = ToastSize {
                    cx: cache.width,
                    cy: cache.height,
                };
                let blend = ToastBlendFunction {
                    blend_op: AC_SRC_OVER,
                    blend_flags: 0,
                    source_constant_alpha: master_alpha,
                    alpha_format: AC_SRC_ALPHA,
                };

                let _ = UpdateLayeredWindow(
                    self.hwnd,
                    screen_dc,
                    &dst_pt,
                    &size,
                    cache.mem_dc,
                    &src_pt,
                    0,
                    &blend,
                    ULW_ALPHA,
                );
                self.last_presented = Some((
                    x,
                    y,
                    cache.width,
                    cache.height,
                    master_alpha,
                    fill_px,
                    self.bitmap_gen,
                ));
                if IsWindowVisible(self.hwnd) == 0 {
                    let _ = ShowWindow(self.hwnd, SW_SHOWNOACTIVATE);
                    let _ = SetWindowPos(
                        self.hwnd,
                        core::ptr::null_mut(),
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW,
                    );
                }
            }

            let _ = ReleaseDC(core::ptr::null_mut(), screen_dc);
        }
    }
}

impl Drop for NativeToastOverlay {
    fn drop(&mut self) {
        self.cached_bitmap = None;
        if !self.hwnd.is_null() {
            if let Ok(mut map) = toast_click_map().lock() {
                map.remove(&(self.hwnd as isize));
            }
            #[link(name = "user32")]
            extern "system" {
                fn DestroyWindow(hwnd: *mut core::ffi::c_void) -> i32;
            }
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = DestroyWindow(self.hwnd);
                }
            }
            self.hwnd = core::ptr::null_mut();
        }
    }
}

/// Clamps a detached window's target top-left Y coordinate against the Win32 virtual screen top
/// (`GetSystemMetrics(SM_YVIRTUALSCREEN)`) instead of hardcoded `0`, supporting secondary monitors
/// positioned above the primary display (`y < 0`).
pub(super) fn clamp_detach_y_to_virtual_screen(raw_y: i32) -> i32 {
    #[link(name = "user32")]
    extern "system" {
        fn GetSystemMetrics(n_index: i32) -> i32;
    }
    const SM_YVIRTUALSCREEN: i32 = 77;
    const SM_CYVIRTUALSCREEN: i32 = 79;
    let (vtop, vheight) = unsafe {
        (
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
        )
    };
    if vheight > 0 {
        let vmax = vtop.saturating_add(vheight).saturating_sub(64).max(vtop);
        raw_y.clamp(vtop, vmax)
    } else {
        raw_y.max(vtop)
    }
}

/// Returns `true` when the left mouse button is down inside the window's top chrome strip
/// (tab strip + toolbar + bookmarks/split bar via `top_chrome_logical_px`) or left sidebar
/// (`left_sidebar_logical_px`), preventing window activation from stealing focus into the web tab.
pub(super) fn is_cursor_clicking_top_bar(
    window: &Window,
    top_chrome_logical_px: f64,
    left_sidebar_logical_px: u32,
) -> bool {
    const VK_LBUTTON: i32 = 0x01;
    let lbutton_down = unsafe { ((GetAsyncKeyState(VK_LBUTTON) as u16) & 0x8000) != 0 };
    if !lbutton_down {
        return false;
    }
    let Ok(inner_pos) = window.inner_position() else {
        return false;
    };
    let size = window.inner_size();
    let win_w = size.width.min(i32::MAX as u32) as i32;
    let win_h = size.height.min(i32::MAX as u32) as i32;
    let raw_scale = window.scale_factor();
    let scale = if raw_scale.is_finite() && raw_scale > 0.0 {
        raw_scale.clamp(0.5, 6.0)
    } else {
        1.0
    };
    let (cx, cy) = get_win32_cursor_pos();
    if cx < inner_pos.x
        || cx > inner_pos.x.saturating_add(win_w)
        || cy < inner_pos.y
        || cy > inner_pos.y.saturating_add(win_h)
    {
        return false;
    }
    let bar_h = if top_chrome_logical_px > 0.0 {
        ((top_chrome_logical_px * scale).round() as i32).max(1)
    } else {
        0
    };
    if bar_h > 0 && cy < inner_pos.y.saturating_add(bar_h) {
        return true;
    }
    let left_w = ((left_sidebar_logical_px as f64 * scale).round() as i32).max(0);
    left_w > 0 && cx < inner_pos.x.saturating_add(left_w)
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
        if ok
            && px >= r.left.saturating_sub(8)
            && px <= r.right.saturating_add(8)
            && py >= r.top.saturating_sub(28)
            && py <= r.bottom.saturating_add(8)
        {
            return Some(wid);
        }
    }
    None
}

/// Walks `GW_HWNDPREV` above `hwnd` and returns `true` if another opaque,
/// visible, non-iconic, non-cloaked top-level window completely covers `hwnd`'s rect.
pub(super) fn is_win32_window_fully_occluded(hwnd: *mut core::ffi::c_void) -> bool {
    if hwnd.is_null() {
        return false;
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetWindow(hwnd: *mut core::ffi::c_void, u_cmd: u32) -> *mut core::ffi::c_void;
        fn GetWindowLongPtrW(hwnd: *mut core::ffi::c_void, n_index: i32) -> isize;
        fn GetLayeredWindowAttributes(
            hwnd: *mut core::ffi::c_void,
            pcr_key: *mut u32,
            pb_alpha: *mut u8,
            pdw_flags: *mut u32,
        ) -> i32;
    }
    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmGetWindowAttribute(
            hwnd: *mut core::ffi::c_void,
            dw_attribute: u32,
            pv_attribute: *mut core::ffi::c_void,
            cb_attribute: u32,
        ) -> i32;
    }
    const GW_HWNDPREV: u32 = 3;
    const GWL_EXSTYLE: i32 = -20;
    const WS_EX_TOOLWINDOW: isize = 0x0000_0080;
    const WS_EX_TRANSPARENT: isize = 0x0000_0020;
    const WS_EX_LAYERED: isize = 0x0008_0000;
    const LWA_ALPHA: u32 = 0x0000_0002;
    const LWA_COLORKEY: u32 = 0x0000_0001;
    const DWMWA_CLOAKED: u32 = 14;
    const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;

    unsafe {
        if IsWindow(hwnd) == 0 || IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
            return false;
        }
        let mut target_rc = WinRect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        if GetWindowRect(hwnd, &mut target_rc) == 0
            || target_rc.right <= target_rc.left
            || target_rc.bottom <= target_rc.top
        {
            return false;
        }
        let mut prev = GetWindow(hwnd, GW_HWNDPREV);
        let mut walked = 0u32;
        while !prev.is_null() && walked < 512 {
            walked += 1;
            let cur = prev;
            prev = GetWindow(cur, GW_HWNDPREV);
            if IsWindowVisible(cur) == 0 || IsIconic(cur) != 0 {
                continue;
            }
            let ex = GetWindowLongPtrW(cur, GWL_EXSTYLE);
            if (ex & (WS_EX_TOOLWINDOW | WS_EX_TRANSPARENT)) != 0 {
                continue;
            }
            if (ex & WS_EX_LAYERED) != 0 {
                let mut alpha: u8 = 255;
                let mut flags: u32 = 0;
                if GetLayeredWindowAttributes(cur, core::ptr::null_mut(), &mut alpha, &mut flags)
                    == 0
                {
                    continue;
                }
                if (flags & LWA_COLORKEY) != 0 || ((flags & LWA_ALPHA) != 0 && alpha < 255) {
                    continue;
                }
            }
            let mut cloaked: u32 = 0;
            if DwmGetWindowAttribute(
                cur,
                DWMWA_CLOAKED,
                &mut cloaked as *mut u32 as *mut core::ffi::c_void,
                core::mem::size_of::<u32>() as u32,
            ) == 0
                && cloaked != 0
            {
                continue;
            }
            let mut rc = WinRect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            let got_rc = DwmGetWindowAttribute(
                cur,
                DWMWA_EXTENDED_FRAME_BOUNDS,
                &mut rc as *mut WinRect as *mut core::ffi::c_void,
                core::mem::size_of::<WinRect>() as u32,
            ) == 0
                || GetWindowRect(cur, &mut rc) != 0;
            if got_rc
                && rc.left <= target_rc.left
                && rc.top <= target_rc.top
                && rc.right >= target_rc.right
                && rc.bottom >= target_rc.bottom
            {
                return true;
            }
        }
    }
    false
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

    #[test]
    fn test_s4_open_download_strictly_requires_tracked_and_blocks_dangerous_exts() {
        let dir = std::env::temp_dir().join(format!(
            "singularity-s4-win32-dl-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let tracked_pdf = dir.join("tracked.pdf");
        let untracked_pdf = dir.join("untracked.pdf");
        let tracked_exe = dir.join("tracked.exe");
        let tracked_url = dir.join("tracked.url");
        std::fs::write(&tracked_pdf, b"%PDF-1.4").unwrap();
        std::fs::write(&untracked_pdf, b"%PDF-1.4").unwrap();
        std::fs::write(&tracked_exe, b"MZ").unwrap();
        std::fs::write(&tracked_url, b"[InternetShortcut]").unwrap();

        let allowed_dirs = vec![dir.to_string_lossy().into_owned()];
        let tracked_paths = vec![
            tracked_pdf.to_string_lossy().into_owned(),
            tracked_exe.to_string_lossy().into_owned(),
            tracked_url.to_string_lossy().into_owned(),
        ];

        // Untracked file in allowed_dir must be REJECTED when require_tracked_only == true
        assert!(
            super::validate_allowed_download_path(
                &untracked_pdf.to_string_lossy(),
                &allowed_dirs,
                &tracked_paths,
                true,
            )
            .is_err(),
            "open_download_file must reject untracked files even inside allowed_dirs"
        );
        // Tracked safe PDF passes require_tracked_only validation
        assert!(
            super::validate_allowed_download_path(
                &tracked_pdf.to_string_lossy(),
                &allowed_dirs,
                &tracked_paths,
                true,
            )
            .is_ok()
        );
        // open_download_file must block dangerous .exe and .url even when strictly tracked
        assert!(
            super::open_download_file(
                &tracked_exe.to_string_lossy(),
                &allowed_dirs,
                &tracked_paths,
            )
            .is_err()
        );
        assert!(
            super::open_download_file(
                &tracked_url.to_string_lossy(),
                &allowed_dirs,
                &tracked_paths,
            )
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

