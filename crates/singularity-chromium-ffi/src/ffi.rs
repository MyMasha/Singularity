//! Safe Rust wrappers & `#[repr(C)]` C-ABI bindings to `libchromiumcontent` / `cef-rs`.

use crate::hardening::{
    apply_deterministic_canvas_noise, compute_letterboxed_viewport, HardeningContext,
    HardeningFlags, HardeningPipeline, LetterboxGeometry,
};
use std::collections::HashSet;
use std::ffi::{c_char, CString};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

const MAX_FFI_URL_BYTES: usize = 65_536;
const MAX_FFI_ORIGIN_BYTES: usize = 2_048;

/// C-ABI configuration struct passed across the FFI boundary into `singularity_chromium_init`.
/// Boolean flags use `u8` (`0` = false, non-zero = true) to avoid C-ABI `bool` invalid-bit-pattern UB.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CChromiumInitParams {
    pub sandbox_level: u32,
    pub strict_site_isolation: u8,
    pub v8_sparkplug_enabled: u8,
    pub v8_maglev_enabled: u8,
    pub v8_turbofan_enabled: u8,
    pub v8_jitless_mode: u8,
    pub webrtc_disable_non_proxied_udp: u8,
    pub target_frame_rate_hz: u32,
}

impl CChromiumInitParams {
    /// Validates FFI parameter bounds before crossing the C-ABI boundary.
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=4).contains(&self.sandbox_level) {
            return Err(format!(
                "Invalid sandbox_level {} (expected 1..=4)",
                self.sandbox_level
            ));
        }
        if !(1..=1000).contains(&self.target_frame_rate_hz) {
            return Err(format!(
                "Invalid target_frame_rate_hz {} (expected 1..=1000)",
                self.target_frame_rate_hz
            ));
        }
        Ok(())
    }

    /// Derives the corresponding [`HardeningFlags`] represented by these initialization parameters.
    pub fn to_hardening_flags(&self) -> HardeningFlags {
        let mut flags = HardeningFlags::mullvad_default();
        if self.strict_site_isolation == 0 {
            flags.remove(HardeningFlags::STRICT_SITE_ISOLATION);
        }
        if self.webrtc_disable_non_proxied_udp == 0 {
            flags.remove(HardeningFlags::WEBRTC_DISABLE_NON_PROXIED_UDP);
        }
        if self.v8_jitless_mode != 0 {
            flags.insert(HardeningFlags::V8_JITLESS_MODE);
        }
        flags
    }
}

/// Opaque C handle representing an isolated Chromium `WebContents` / CEF browser view.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CBrowserViewHandle {
    pub view_id: u64,
    pub os_process_id: u32,
}

struct EngineLifecycleState {
    initialized: bool,
    bridge_refs: usize,
    shim_refs: usize,
    active_params: Option<CChromiumInitParams>,
    #[cfg(not(linked_external_chromium))]
    shim_live_views: Option<HashSet<(u64, u32)>>,
}

impl EngineLifecycleState {
    #[cfg(not(linked_external_chromium))]
    fn ensure_shim_views_cleared(&mut self) {
        if let Some(views) = self.shim_live_views.as_mut() {
            views.clear();
        } else {
            self.shim_live_views = Some(HashSet::new());
        }
    }
}

static ENGINE_INITIALIZED: AtomicBool = AtomicBool::new(false);
static ENGINE_STATE: Mutex<EngineLifecycleState> = Mutex::new(EngineLifecycleState {
    initialized: false,
    bridge_refs: 0,
    shim_refs: 0,
    active_params: None,
    #[cfg(not(linked_external_chromium))]
    shim_live_views: None,
});
static NEXT_VIEW_ID: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
pub(crate) static TEST_ENGINE_LOCK: Mutex<()> = Mutex::new(());

fn is_allowed_view_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return true;
    }
    let rest = trimmed
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("https://"))
        .map(|_| &trimmed[8..])
        .or_else(|| {
            trimmed
                .get(..7)
                .filter(|p| p.eq_ignore_ascii_case("http://"))
                .map(|_| &trimmed[7..])
        });
    let Some(after_scheme) = rest else {
        return false;
    };
    let authority = after_scheme
        .split(&['/', '?', '#'][..])
        .next()
        .unwrap_or("");
    !authority.is_empty()
}

// Self-contained C-ABI implementation exported when not linking external prebuilt libchromiumcontent.so
#[cfg(not(linked_external_chromium))]
pub mod c_abi_shim {
    use super::*;

    const INVALID_VIEW_HANDLE: CBrowserViewHandle = CBrowserViewHandle {
        view_id: 0,
        os_process_id: 0,
    };

    unsafe fn validate_c_str_bounded(ptr: *const c_char, max_len: usize) -> bool {
        if ptr.is_null() {
            return false;
        }
        let mut len = 0usize;
        let mut found_nul = false;
        for i in 0..=max_len {
            if *ptr.add(i) == 0 {
                len = i;
                found_nul = true;
                break;
            }
        }
        if !found_nul || len == 0 {
            return false;
        }
        let bytes = std::slice::from_raw_parts(ptr as *const u8, len);
        if bytes.iter().any(|&b| b < 0x20 || b == 0x7F) {
            return false;
        }
        std::str::from_utf8(bytes)
            .is_ok_and(|s| !s.trim().is_empty() && !s.chars().any(char::is_control))
    }

    pub(super) fn shim_init_locked(
        state: &mut EngineLifecycleState,
        init_params: &CChromiumInitParams,
    ) -> i32 {
        if init_params.validate().is_err() {
            return -2;
        }
        if state.initialized {
            if state.active_params.as_ref() != Some(init_params) {
                return -3;
            }
            return 0;
        }
        state.initialized = true;
        state.active_params = Some(*init_params);
        state.ensure_shim_views_cleared();
        ENGINE_INITIALIZED.store(true, Ordering::SeqCst);
        0
    }

    pub(super) fn shim_shutdown_locked(state: &mut EngineLifecycleState) {
        if state.bridge_refs > 0 || state.shim_refs > 0 {
            return;
        }
        state.initialized = false;
        state.active_params = None;
        state.ensure_shim_views_cleared();
        ENGINE_INITIALIZED.store(false, Ordering::SeqCst);
    }

    /// Initializes the C-ABI Chromium engine shim.
    ///
    /// # Safety
    ///
    /// `params` must be either null (in which case `-1` is returned) or a valid,
    /// properly aligned, non-dangling pointer to an initialized [`CChromiumInitParams`].
    #[no_mangle]
    pub unsafe extern "C" fn singularity_chromium_init(params: *const CChromiumInitParams) -> i32 {
        if params.is_null()
            || !(params as usize).is_multiple_of(std::mem::align_of::<CChromiumInitParams>())
        {
            return -1;
        }
        let init_params = &*params;
        if init_params.validate().is_err() {
            return -2;
        }
        let Ok(mut state) = ENGINE_STATE.lock() else {
            return -4;
        };
        let next_shim_refs = match state.shim_refs.checked_add(1) {
            Some(n) => n,
            None => return -4,
        };
        let rc = shim_init_locked(&mut state, init_params);
        if rc == 0 {
            state.shim_refs = next_shim_refs;
        }
        rc
    }

    /// Creates a new isolated browser view handle in the C-ABI shim.
    ///
    /// # Safety
    ///
    /// `initial_url` and `isolated_origin` must be either null (rejected with `view_id == 0`)
    /// or valid NUL-terminated C strings for the duration of the call.
    #[no_mangle]
    pub unsafe extern "C" fn singularity_chromium_create_view(
        initial_url: *const c_char,
        isolated_origin: *const c_char,
    ) -> CBrowserViewHandle {
        if !validate_c_str_bounded(initial_url, MAX_FFI_URL_BYTES)
            || !validate_c_str_bounded(isolated_origin, MAX_FFI_ORIGIN_BYTES)
        {
            return INVALID_VIEW_HANDLE;
        }
        let Ok(mut state) = ENGINE_STATE.lock() else {
            return INVALID_VIEW_HANDLE;
        };
        if !state.initialized {
            return INVALID_VIEW_HANDLE;
        }
        let mut id = NEXT_VIEW_ID.fetch_add(1, Ordering::SeqCst);
        if id == 0 {
            // Skip sentinel 0 on u64 wrap-around
            id = NEXT_VIEW_ID.fetch_add(1, Ordering::SeqCst);
            if id == 0 {
                return INVALID_VIEW_HANDLE;
            }
        }
        let pid = 10000u32.wrapping_add(id as u32).max(1);
        let handle = CBrowserViewHandle {
            view_id: id,
            os_process_id: pid,
        };
        state
            .shim_live_views
            .get_or_insert_with(HashSet::new)
            .insert((handle.view_id, handle.os_process_id));
        handle
    }

    /// Freezes a browser view handle in the C-ABI shim.
    ///
    /// # Safety
    ///
    /// `handle` must be a handle previously returned by [`singularity_chromium_create_view`]
    /// that has not yet been destroyed.
    #[no_mangle]
    pub unsafe extern "C" fn singularity_chromium_freeze_view(handle: CBrowserViewHandle) -> i32 {
        if handle.view_id == 0 {
            return -1;
        }
        let Ok(state) = ENGINE_STATE.lock() else {
            return -1;
        };
        if !state.initialized
            || !state
                .shim_live_views
                .as_ref()
                .is_some_and(|v| v.contains(&(handle.view_id, handle.os_process_id)))
        {
            return -1;
        }
        0
    }

    /// Resumes a frozen browser view handle in the C-ABI shim.
    ///
    /// # Safety
    ///
    /// `handle` must be a handle previously returned by [`singularity_chromium_create_view`]
    /// that has not yet been destroyed.
    #[no_mangle]
    pub unsafe extern "C" fn singularity_chromium_resume_view(handle: CBrowserViewHandle) -> i32 {
        if handle.view_id == 0 {
            return -1;
        }
        let Ok(state) = ENGINE_STATE.lock() else {
            return -1;
        };
        if !state.initialized
            || !state
                .shim_live_views
                .as_ref()
                .is_some_and(|v| v.contains(&(handle.view_id, handle.os_process_id)))
        {
            return -1;
        }
        0
    }

    /// Destroys a browser view handle in the C-ABI shim.
    ///
    /// # Safety
    ///
    /// `handle` must be a valid handle previously returned by [`singularity_chromium_create_view`]
    /// (or have `view_id == 0`, in which case `-1` is returned) and must not be used afterward.
    #[no_mangle]
    pub unsafe extern "C" fn singularity_chromium_destroy_view(handle: CBrowserViewHandle) -> i32 {
        if handle.view_id == 0 {
            return -1;
        }
        let Ok(mut state) = ENGINE_STATE.lock() else {
            return -1;
        };
        if !state.initialized
            || !state
                .shim_live_views
                .as_mut()
                .is_some_and(|v| v.remove(&(handle.view_id, handle.os_process_id)))
        {
            return -1;
        }
        0
    }

    /// Shuts down the C-ABI Chromium engine shim.
    /// Refuses to tear down initialized state or clear live views while any bridge or shim
    /// reference remains active.
    ///
    /// # Safety
    ///
    /// Caller must ensure no concurrent engine calls or active views depend on
    /// initialized engine state while shutting down.
    #[no_mangle]
    pub unsafe extern "C" fn singularity_chromium_shutdown() {
        let mut state = ENGINE_STATE.lock().unwrap_or_else(|e| e.into_inner());
        if state.shim_refs > 0 {
            state.shim_refs -= 1;
        }
        shim_shutdown_locked(&mut state);
    }
}

#[cfg(not(linked_external_chromium))]
use c_abi_shim::*;

#[cfg(linked_external_chromium)]
extern "C" {
    pub fn singularity_chromium_init(params: *const CChromiumInitParams) -> i32;
    pub fn singularity_chromium_create_view(
        initial_url: *const c_char,
        isolated_origin: *const c_char,
    ) -> CBrowserViewHandle;
    pub fn singularity_chromium_freeze_view(handle: CBrowserViewHandle) -> i32;
    pub fn singularity_chromium_resume_view(handle: CBrowserViewHandle) -> i32;
    pub fn singularity_chromium_destroy_view(handle: CBrowserViewHandle) -> i32;
    pub fn singularity_chromium_shutdown();
}

/// Safe, memory-isolated Rust orchestrator around the Chromium C-FFI layer.
pub struct ChromiumEngineBridge {
    params: CChromiumInitParams,
    cli_switches: Vec<String>,
    session_seed: String,
    live_views: RwLock<HashSet<(u64, u32)>>,
}

impl ChromiumEngineBridge {
    pub fn initialize(
        params: CChromiumInitParams,
        cli_switches: Vec<String>,
        session_seed: String,
    ) -> Result<Self, String> {
        params.validate()?;
        let mut state = ENGINE_STATE
            .lock()
            .map_err(|_| "ChromiumEngineBridge lifecycle mutex poisoned".to_string())?;
        let next_refs = state
            .bridge_refs
            .checked_add(1)
            .ok_or_else(|| "ChromiumEngineBridge reference count overflow".to_string())?;
        if state.initialized {
            if state.active_params != Some(params) {
                return Err(
                    "ChromiumEngineBridge init params mismatch against active engine instance"
                        .to_string(),
                );
            }
        } else {
            #[cfg(not(linked_external_chromium))]
            let rc = shim_init_locked(&mut state, &params);
            #[cfg(linked_external_chromium)]
            let rc = unsafe { singularity_chromium_init(&params as *const CChromiumInitParams) };
            if rc != 0 {
                return Err(format!("singularity_chromium_init failed with error code {}", rc));
            }
            state.initialized = true;
            state.active_params = Some(params);
            ENGINE_INITIALIZED.store(true, Ordering::SeqCst);
        }
        state.bridge_refs = next_refs;
        Ok(Self {
            params,
            cli_switches,
            session_seed,
            live_views: RwLock::new(HashSet::new()),
        })
    }

    pub fn spawn_isolated_view(&self, url: &str, origin_domain: &str) -> Result<CBrowserViewHandle, String> {
        if url.trim().is_empty() || url.len() > MAX_FFI_URL_BYTES {
            return Err("Invalid URL length for isolated view".into());
        }
        if origin_domain.trim().is_empty() || origin_domain.len() > MAX_FFI_ORIGIN_BYTES {
            return Err("Invalid origin domain length for isolated view".into());
        }
        if url.chars().any(char::is_control) || origin_domain.chars().any(char::is_control) {
            return Err("Control characters are forbidden in view URL or origin".into());
        }
        if !is_allowed_view_url(url) {
            return Err("Disallowed URL scheme for isolated view (expected http://, https://, or about:blank)".into());
        }
        let c_url = CString::new(url).map_err(|e| e.to_string())?;
        let c_origin = CString::new(origin_domain).map_err(|e| e.to_string())?;
        let mut live = self
            .live_views
            .write()
            .map_err(|_| "ChromiumEngineBridge live_views lock poisoned".to_string())?;
        // SAFETY: `c_url` and `c_origin` are valid NUL-terminated C strings live for the duration
        // of the call, and `self.live_views` is held exclusively to synchronize view insertion.
        let handle = unsafe { singularity_chromium_create_view(c_url.as_ptr(), c_origin.as_ptr()) };
        if handle.view_id == 0 {
            return Err("singularity_chromium_create_view returned invalid handle (view_id=0)".into());
        }
        live.insert((handle.view_id, handle.os_process_id));
        Ok(handle)
    }

    pub fn freeze_view(&self, handle: CBrowserViewHandle) -> bool {
        if handle.view_id == 0 {
            return false;
        }
        let Ok(live) = self.live_views.read() else {
            return false;
        };
        if !live.contains(&(handle.view_id, handle.os_process_id)) {
            return false;
        }
        // SAFETY: Holding the shared read lock guarantees no concurrent `destroy_view` or `Drop`
        // can destroy `handle` while the C call is executing.
        (unsafe { singularity_chromium_freeze_view(handle) }) == 0
    }

    pub fn resume_view(&self, handle: CBrowserViewHandle) -> bool {
        if handle.view_id == 0 {
            return false;
        }
        let Ok(live) = self.live_views.read() else {
            return false;
        };
        if !live.contains(&(handle.view_id, handle.os_process_id)) {
            return false;
        }
        // SAFETY: Holding the shared read lock guarantees no concurrent `destroy_view` or `Drop`
        // can destroy `handle` while the C call is executing.
        (unsafe { singularity_chromium_resume_view(handle) }) == 0
    }

    pub fn destroy_view(&self, handle: CBrowserViewHandle) -> bool {
        if handle.view_id == 0 {
            return false;
        }
        let Ok(mut live) = self.live_views.write() else {
            return false;
        };
        if !live.contains(&(handle.view_id, handle.os_process_id)) {
            return false;
        }
        // SAFETY: Holding the exclusive write lock guarantees no concurrent freeze/resume/destroy
        // touches `handle` during the C call. Only remove on success so failures remain tracked.
        let ok = (unsafe { singularity_chromium_destroy_view(handle) }) == 0;
        if ok {
            live.remove(&(handle.view_id, handle.os_process_id));
        }
        ok
    }

    pub fn scrub_canvas_readback(&self, rgba_buffer: &mut [u8], origin: &str) {
        apply_deterministic_canvas_noise(rgba_buffer, origin, &self.session_seed);
    }

    pub fn calculate_letterbox(&self, window_w: u32, window_h: u32) -> LetterboxGeometry {
        compute_letterboxed_viewport(window_w, window_h, 200, 100)
    }

    pub fn active_cli_switches(&self) -> &[String] {
        &self.cli_switches
    }

    pub fn current_params(&self) -> CChromiumInitParams {
        self.params
    }

    /// Evaluates a composable [`HardeningPipeline`] against this bridge's active parameters
    /// and CLI switches.
    pub fn evaluate_hardening_pipeline(&self, pipeline: &HardeningPipeline) -> HardeningContext {
        let mut ctx = HardeningContext {
            flags: self.params.to_hardening_flags(),
            cli_switches: self.cli_switches.clone(),
            ..HardeningContext::default()
        };
        pipeline.apply_to(&mut ctx);
        ctx
    }
}

impl Drop for ChromiumEngineBridge {
    fn drop(&mut self) {
        {
            let mut live = self.live_views.write().unwrap_or_else(|e| e.into_inner());
            let pending: Vec<(u64, u32)> = live.drain().collect();
            for (view_id, os_process_id) in pending {
                // SAFETY: `self.live_views` is exclusively held (and `&mut self` proves no
                // concurrent bridge calls exist); destroy remaining views before decrementing refs.
                let _ = unsafe {
                    singularity_chromium_destroy_view(CBrowserViewHandle {
                        view_id,
                        os_process_id,
                    })
                };
            }
        }
        let mut state = ENGINE_STATE.lock().unwrap_or_else(|e| e.into_inner());
        if state.bridge_refs > 0 {
            state.bridge_refs -= 1;
            if state.bridge_refs == 0 && state.shim_refs == 0 {
                #[cfg(not(linked_external_chromium))]
                shim_shutdown_locked(&mut state);
                #[cfg(linked_external_chromium)]
                {
                    unsafe {
                        singularity_chromium_shutdown();
                    }
                    state.initialized = false;
                    state.active_params = None;
                    ENGINE_INITIALIZED.store(false, Ordering::SeqCst);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_params() -> CChromiumInitParams {
        CChromiumInitParams {
            sandbox_level: 3,
            strict_site_isolation: 1,
            v8_sparkplug_enabled: 1,
            v8_maglev_enabled: 0,
            v8_turbofan_enabled: 0,
            v8_jitless_mode: 1,
            webrtc_disable_non_proxied_udp: 1,
            target_frame_rate_hz: 60,
        }
    }

    #[test]
    fn test_refcounted_bridge_lifecycle_and_destroy_view() {
        let _guard = TEST_ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let b1 = ChromiumEngineBridge::initialize(test_params(), vec![], "seed1".into())
            .expect("first bridge init");
        let b2 = ChromiumEngineBridge::initialize(test_params(), vec![], "seed2".into())
            .expect("second bridge init");
        assert!(ENGINE_INITIALIZED.load(Ordering::SeqCst));

        // Second init with mismatched security params must fail closed
        let mut stricter = test_params();
        stricter.sandbox_level = 4;
        assert!(ChromiumEngineBridge::initialize(stricter, vec![], "seed3".into()).is_err());

        // Stray C shutdown while bridges remain active must be rejected
        unsafe {
            singularity_chromium_shutdown();
        }
        assert!(ENGINE_INITIALIZED.load(Ordering::SeqCst));

        let handle = b1
            .spawn_isolated_view("https://example.org", "example.org")
            .expect("valid handle");
        assert!(handle.view_id > 0);
        assert!(b1.freeze_view(handle));
        assert!(b1.resume_view(handle));
        assert!(b1.destroy_view(handle));
        assert!(!b1.destroy_view(CBrowserViewHandle {
            view_id: 0,
            os_process_id: 0,
        }));

        // Spawn a view left alive across bridge Drop; it must be destroyed cleanly
        let leaked_guard = b1
            .spawn_isolated_view("https://example.org/drop", "example.org")
            .expect("valid handle before drop");
        drop(b1);
        // Second bridge is still alive: engine must remain initialized, dropped view gone
        assert!(ENGINE_INITIALIZED.load(Ordering::SeqCst));
        unsafe {
            assert_eq!(singularity_chromium_freeze_view(leaked_guard), -1);
        }
        let handle2 = b2
            .spawn_isolated_view("https://mullvad.net", "mullvad.net")
            .expect("valid handle2");
        assert!(b2.destroy_view(handle2));
        drop(b2);
        assert!(!ENGINE_INITIALIZED.load(Ordering::SeqCst));
    }

    #[test]
    fn test_shim_rejects_zero_view_id_for_freeze_resume_destroy() {
        let invalid = CBrowserViewHandle {
            view_id: 0,
            os_process_id: 0,
        };
        unsafe {
            assert_eq!(singularity_chromium_freeze_view(invalid), -1);
            assert_eq!(singularity_chromium_resume_view(invalid), -1);
            assert_eq!(singularity_chromium_destroy_view(invalid), -1);
        }
    }

    #[test]
    fn test_ffi_null_pointers_param_bounds_and_invalid_urls_rejected() {
        let _guard = TEST_ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Null params pointer returns -1
        unsafe {
            assert_eq!(singularity_chromium_init(std::ptr::null()), -1);
        }

        // Invalid sandbox_level / target_frame_rate_hz rejected by both Rust wrapper & C shim
        let mut bad_params = test_params();
        bad_params.sandbox_level = 0;
        assert!(ChromiumEngineBridge::initialize(bad_params, vec![], "seed".into()).is_err());
        unsafe {
            assert_eq!(
                singularity_chromium_init(&bad_params as *const CChromiumInitParams),
                -2
            );
        }

        bad_params.sandbox_level = 4;
        bad_params.target_frame_rate_hz = 0;
        assert!(ChromiumEngineBridge::initialize(bad_params, vec![], "seed".into()).is_err());

        // Initialize valid bridge and verify null/empty/control-char/scheme URL rejections
        let bridge = ChromiumEngineBridge::initialize(test_params(), vec![], "seed-ok".into())
            .expect("valid bridge");
        unsafe {
            let valid_c = CString::new("https://example.org").unwrap();
            let null_url = singularity_chromium_create_view(std::ptr::null(), valid_c.as_ptr());
            assert_eq!(null_url.view_id, 0);
            let null_origin = singularity_chromium_create_view(valid_c.as_ptr(), std::ptr::null());
            assert_eq!(null_origin.view_id, 0);
        }
        assert!(bridge.spawn_isolated_view("", "example.org").is_err());
        assert!(bridge
            .spawn_isolated_view("https://example.org", "   ")
            .is_err());
        assert!(bridge
            .spawn_isolated_view("https://example.org\r\nInjected", "example.org")
            .is_err());
        assert!(bridge
            .spawn_isolated_view("https://example.org/\tbad", "example.org")
            .is_err());
        assert!(bridge
            .spawn_isolated_view("javascript:alert(1)", "example.org")
            .is_err());
        assert!(bridge
            .spawn_isolated_view("file:///etc/passwd", "example.org")
            .is_err());
        assert!(bridge
            .spawn_isolated_view("chrome://settings", "example.org")
            .is_err());
        let about_view = bridge
            .spawn_isolated_view("about:blank", "example.org")
            .expect("about:blank allowed");
        assert!(bridge.destroy_view(about_view));

        // Verify HardeningPipeline integration on bridge
        let ctx = bridge.evaluate_hardening_pipeline(&HardeningPipeline::mullvad_default());
        assert!(ctx.cli_switches.contains(&"--js-flags=--jitless".to_string()));
    }
}
