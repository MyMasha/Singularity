//! Zero-dependency Windows WASAPI Loopback audio capture for Chrome Extension `chrome.tabCapture`.
//!
//! Captures the active system/browser audio output stream (`AUDCLNT_STREAMFLAGS_LOOPBACK`) via
//! standard Windows COM (`IMMDeviceEnumerator` -> `IMMDevice` -> `IAudioClient` -> `IAudioCaptureClient`)
//! without muting tab playback and without requiring any microphone or external crate.
//!
//! Used by Singularity's CEF 150 Alloy `chrome.tabCapture` bridge so audio-fingerprinting and
//! recording extensions (such as Shazam) receive real-time PCM audio in their `MediaStream`.

#[cfg(target_os = "windows")]
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
#[cfg(target_os = "windows")]
use std::collections::HashMap;
#[cfg(target_os = "windows")]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(target_os = "windows")]
use std::sync::{Arc, Mutex, OnceLock};

/// Safety ceiling for any single capture session (90 seconds) so forgotten streams never leak CPU.
#[cfg(target_os = "windows")]
const MAX_CAPTURE_DURATION_SECS: u64 = 90;
/// Target PCM chunk duration (~40ms) sent to the extension `AudioContext` scheduler.
#[cfg(target_os = "windows")]
const TARGET_CHUNK_MS: u32 = 40;
/// Maximum concurrent WASAPI loopback sessions allowed (caps resource usage cleanly).
#[cfg(target_os = "windows")]
const MAX_CONCURRENT_SESSIONS: usize = 4;

/// Decoded WASAPI sample format extracted from `WAVEFORMATEX` / `WAVEFORMATEXTENSIBLE`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WasapiSampleEncoding {
    Float32,
    Pcm16,
    Pcm24,
    Pcm32,
}

/// Converts raw WASAPI loopback frames into interleaved 16-bit signed stereo PCM bytes (little-endian).
/// Pure cross-platform helper so PCM conversion & downmixing are unit-tested on Linux and Windows.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn convert_wasapi_frames_to_i16_stereo(
    raw: &[u8],
    frames: usize,
    channels: u16,
    encoding: WasapiSampleEncoding,
    silent: bool,
    out_bytes: &mut Vec<u8>,
) {
    if frames == 0 || channels == 0 {
        return;
    }
    let ch = channels as usize;
    let needed_out = frames.saturating_mul(4); // 2 channels * 2 bytes (i16 LE)
    out_bytes.reserve(needed_out);
    if silent {
        out_bytes.resize(out_bytes.len() + needed_out, 0);
        return;
    }

    let bytes_per_sample = match encoding {
        WasapiSampleEncoding::Float32 | WasapiSampleEncoding::Pcm32 => 4usize,
        WasapiSampleEncoding::Pcm24 => 3usize,
        WasapiSampleEncoding::Pcm16 => 2usize,
    };
    let stride = ch.saturating_mul(bytes_per_sample);
    if stride == 0 {
        return;
    }
    let avail_frames = frames.min(raw.len() / stride);

    #[inline]
    fn f32_to_i16(v: f32) -> i16 {
        if !v.is_finite() {
            return 0;
        }
        let clamped = v.clamp(-1.0, 1.0);
        (clamped * 32767.0).round() as i16
    }

    #[inline]
    fn read_sample_f32(frame: &[u8], ch_idx: usize, encoding: WasapiSampleEncoding) -> f32 {
        match encoding {
            WasapiSampleEncoding::Float32 => {
                let off = ch_idx * 4;
                if off + 4 <= frame.len() {
                    f32::from_le_bytes([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]])
                } else {
                    0.0
                }
            }
            WasapiSampleEncoding::Pcm16 => {
                let off = ch_idx * 2;
                if off + 2 <= frame.len() {
                    let s = i16::from_le_bytes([frame[off], frame[off + 1]]);
                    (s as f32) / 32768.0
                } else {
                    0.0
                }
            }
            WasapiSampleEncoding::Pcm24 => {
                let off = ch_idx * 3;
                if off + 3 <= frame.len() {
                    let sign_ext = if (frame[off + 2] & 0x80) != 0 {
                        0xFFu8
                    } else {
                        0x00u8
                    };
                    let val = i32::from_le_bytes([
                        frame[off],
                        frame[off + 1],
                        frame[off + 2],
                        sign_ext,
                    ]);
                    (val as f32) / 8_388_608.0
                } else {
                    0.0
                }
            }
            WasapiSampleEncoding::Pcm32 => {
                let off = ch_idx * 4;
                if off + 4 <= frame.len() {
                    let val = i32::from_le_bytes([
                        frame[off],
                        frame[off + 1],
                        frame[off + 2],
                        frame[off + 3],
                    ]);
                    (val as f32) / 2_147_483_648.0
                } else {
                    0.0
                }
            }
        }
    }

    for f in 0..avail_frames {
        let frame = &raw[f * stride..(f + 1) * stride];
        let (l_f, r_f) = if ch == 1 {
            let m = read_sample_f32(frame, 0, encoding);
            (m, m)
        } else if ch == 2 {
            (
                read_sample_f32(frame, 0, encoding),
                read_sample_f32(frame, 1, encoding),
            )
        } else {
            // Standard multi-channel (5.1/7.1) folddown: FL + 0.707*FC + 0.5*surround
            let fl = read_sample_f32(frame, 0, encoding);
            let fr = read_sample_f32(frame, 1, encoding);
            let fc = if ch > 2 {
                read_sample_f32(frame, 2, encoding) * std::f32::consts::FRAC_1_SQRT_2
            } else {
                0.0
            };
            let mut sl = 0.0f32;
            let mut sr = 0.0f32;
            // Skip LFE (channel 3); fold remaining even/odd surround pairs
            let mut idx = 4;
            while idx < ch {
                sl += read_sample_f32(frame, idx, encoding) * 0.5;
                if idx + 1 < ch {
                    sr += read_sample_f32(frame, idx + 1, encoding) * 0.5;
                }
                idx += 2;
            }
            (fl + fc + sl, fr + fc + sr)
        };
        let l = f32_to_i16(l_f);
        let r = f32_to_i16(r_f);
        out_bytes.extend_from_slice(&l.to_le_bytes());
        out_bytes.extend_from_slice(&r.to_le_bytes());
    }
}

/// Callback invoked for each captured ~40ms PCM chunk: `(sample_rate, channels, base64_i16_le)`.
/// Returning `false` stops the capture session immediately.
#[cfg(target_os = "windows")]
pub(crate) type WasapiPcmChunkCallback = Arc<dyn Fn(u32, u16, String) -> bool + Send + Sync>;

#[cfg(target_os = "windows")]
struct ActiveCaptureEntry {
    stop_flag: Arc<AtomicBool>,
    started_seq: u64,
}

#[cfg(target_os = "windows")]
static NEXT_CAPTURE_SEQ: AtomicU64 = AtomicU64::new(1);
#[cfg(target_os = "windows")]
static ACTIVE_CAPTURES: OnceLock<Mutex<HashMap<String, ActiveCaptureEntry>>> = OnceLock::new();

#[cfg(target_os = "windows")]
fn active_captures_map() -> &'static Mutex<HashMap<String, ActiveCaptureEntry>> {
    ACTIVE_CAPTURES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns whether any WASAPI tab-capture session is currently running.
#[cfg(target_os = "windows")]
#[allow(dead_code)]
pub(crate) fn has_active_tab_capture() -> bool {
    active_captures_map()
        .lock()
        .map(|m| !m.is_empty())
        .unwrap_or(false)
}

/// Stops an active capture session by `session_id`.
#[cfg(target_os = "windows")]
pub(crate) fn stop_wasapi_loopback_capture(session_id: &str) {
    let entry = active_captures_map()
        .lock()
        .ok()
        .and_then(|mut m| m.remove(session_id));
    if let Some(e) = entry {
        e.stop_flag.store(true, Ordering::Release);
    }
}

/// Stops all active capture sessions (invoked during window shutdown / cleanup).
#[cfg(target_os = "windows")]
pub(crate) fn stop_all_wasapi_loopback_captures() {
    let entries: Vec<ActiveCaptureEntry> = active_captures_map()
        .lock()
        .ok()
        .map(|mut m| m.drain().map(|(_, e)| e).collect())
        .unwrap_or_default();
    for e in entries {
        e.stop_flag.store(true, Ordering::Release);
    }
}

/// Starts a background Windows WASAPI loopback capture session identified by `session_id`.
/// Any previous capture with the same `session_id` is stopped cleanly before starting.
#[cfg(target_os = "windows")]
pub(crate) fn start_wasapi_loopback_capture(
    session_id: String,
    on_chunk: WasapiPcmChunkCallback,
) -> Result<(), String> {
    if session_id.is_empty() || session_id.len() > 128 {
        return Err("Invalid capture session ID".to_string());
    }
    let stop_flag = Arc::new(AtomicBool::new(false));
    let seq = NEXT_CAPTURE_SEQ.fetch_add(1, Ordering::AcqRel);
    {
        let mut map = active_captures_map()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = map.remove(&session_id) {
            prev.stop_flag.store(true, Ordering::Release);
        }
        // Evict oldest session if we hit MAX_CONCURRENT_SESSIONS
        while map.len() >= MAX_CONCURRENT_SESSIONS {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, e)| e.started_seq)
                .map(|(k, _)| k.clone())
            {
                if let Some(evicted) = map.remove(&oldest_key) {
                    evicted.stop_flag.store(true, Ordering::Release);
                }
            } else {
                break;
            }
        }
        map.insert(
            session_id.clone(),
            ActiveCaptureEntry {
                stop_flag: Arc::clone(&stop_flag),
                started_seq: seq,
            },
        );
    }

    let sid_thread = session_id.clone();
    std::thread::Builder::new()
        .name(format!("sg-wasapi-cap-{}", seq))
        .spawn(move || {
            let _ = run_wasapi_loopback_thread(&stop_flag, &on_chunk);
            if let Ok(mut map) = active_captures_map().lock() {
                if map
                    .get(&sid_thread)
                    .is_some_and(|e| e.started_seq == seq)
                {
                    map.remove(&sid_thread);
                }
            }
        })
        .map_err(|e| format!("Failed spawning WASAPI capture thread: {}", e))?;

    Ok(())
}

#[cfg(target_os = "windows")]
fn run_wasapi_loopback_thread(
    stop_flag: &AtomicBool,
    on_chunk: &WasapiPcmChunkCallback,
) -> Result<(), String> {
    use core::ffi::c_void;

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C, packed)]
    #[derive(Clone, Copy)]
    struct WaveFormatEx {
        w_format_tag: u16,
        n_channels: u16,
        n_samples_per_sec: u32,
        n_avg_bytes_per_sec: u32,
        n_block_align: u16,
        w_bits_per_sample: u16,
        cb_size: u16,
    }

    #[repr(C)]
    struct IUnknownVtbl {
        query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    #[repr(C)]
    struct IMMDeviceEnumeratorVtbl {
        base: IUnknownVtbl,
        enum_audio_endpoints:
            unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32,
        get_default_audio_endpoint:
            unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32,
    }

    #[repr(C)]
    struct IMMDeviceVtbl {
        base: IUnknownVtbl,
        activate: unsafe extern "system" fn(
            *mut c_void,
            *const Guid,
            u32,
            *mut c_void,
            *mut *mut c_void,
        ) -> i32,
    }

    #[repr(C)]
    struct IAudioClientVtbl {
        base: IUnknownVtbl,
        initialize: unsafe extern "system" fn(
            *mut c_void,
            u32,
            u32,
            i64,
            i64,
            *const WaveFormatEx,
            *const Guid,
        ) -> i32,
        get_buffer_size: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
        get_stream_latency: unsafe extern "system" fn(*mut c_void, *mut i64) -> i32,
        get_current_padding: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
        is_format_supported: unsafe extern "system" fn(
            *mut c_void,
            u32,
            *const WaveFormatEx,
            *mut *mut WaveFormatEx,
        ) -> i32,
        get_mix_format: unsafe extern "system" fn(*mut c_void, *mut *mut WaveFormatEx) -> i32,
        get_device_period: unsafe extern "system" fn(*mut c_void, *mut i64, *mut i64) -> i32,
        start: unsafe extern "system" fn(*mut c_void) -> i32,
        stop: unsafe extern "system" fn(*mut c_void) -> i32,
        reset: unsafe extern "system" fn(*mut c_void) -> i32,
        set_event_handle: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
        get_service: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    }

    #[repr(C)]
    struct IAudioCaptureClientVtbl {
        base: IUnknownVtbl,
        get_buffer: unsafe extern "system" fn(
            *mut c_void,
            *mut *mut u8,
            *mut u32,
            *mut u32,
            *mut u64,
            *mut u64,
        ) -> i32,
        release_buffer: unsafe extern "system" fn(*mut c_void, u32) -> i32,
        get_next_packet_size: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
        fn CoUninitialize();
        fn CoCreateInstance(
            rclsid: *const Guid,
            p_unk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32;
        fn CoTaskMemFree(pv: *mut c_void);
    }

    const COINIT_MULTITHREADED: u32 = 0x0;
    const CLSCTX_ALL: u32 = 0x17;
    const E_RENDER: u32 = 0;
    const E_CONSOLE: u32 = 0;
    const AUDCLNT_SHAREMODE_SHARED: u32 = 0;
    const AUDCLNT_STREAMFLAGS_LOOPBACK: u32 = 0x0002_0000;
    const AUDCLNT_BUFFERFLAGS_SILENT: u32 = 0x0000_0002;
    const WAVE_FORMAT_PCM: u16 = 0x0001;
    const WAVE_FORMAT_IEEE_FLOAT: u16 = 0x0003;
    const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;
    const REFTIMES_PER_SEC: i64 = 10_000_000;

    const CLSID_MM_DEVICE_ENUMERATOR: Guid = Guid {
        data1: 0xBCDE_0395,
        data2: 0xE52F,
        data3: 0x467C,
        data4: [0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E],
    };
    const IID_IMM_DEVICE_ENUMERATOR: Guid = Guid {
        data1: 0xA956_64D2,
        data2: 0x9614,
        data3: 0x4F35,
        data4: [0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6],
    };
    const IID_IAUDIO_CLIENT: Guid = Guid {
        data1: 0x1CB9_AD4C,
        data2: 0xDBFA,
        data3: 0x4C32,
        data4: [0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2],
    };
    const IID_IAUDIO_CAPTURE_CLIENT: Guid = Guid {
        data1: 0xC8AD_BD64,
        data2: 0xE71E,
        data3: 0x48A0,
        data4: [0xA4, 0xDE, 0x18, 0x5C, 0x39, 0x5C, 0xD3, 0x17],
    };
    const KSDATAFORMAT_SUBTYPE_IEEE_FLOAT: Guid = Guid {
        data1: 0x0000_0003,
        data2: 0x0000,
        data3: 0x0010,
        data4: [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
    };
    const KSDATAFORMAT_SUBTYPE_PCM: Guid = Guid {
        data1: 0x0000_0001,
        data2: 0x0000,
        data3: 0x0010,
        data4: [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
    };

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    struct ComPtr(*mut c_void);
    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let vtbl = *(self.0 as *const *const IUnknownVtbl);
                    if !vtbl.is_null() {
                        ((*vtbl).release)(self.0);
                    }
                }
                self.0 = core::ptr::null_mut();
            }
        }
    }

    struct CoTaskMemPtr(*mut c_void);
    impl Drop for CoTaskMemPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CoTaskMemFree(self.0);
                }
                self.0 = core::ptr::null_mut();
            }
        }
    }

    let co_hr = unsafe { CoInitializeEx(core::ptr::null_mut(), COINIT_MULTITHREADED) };
    let _com_guard = ComGuard(co_hr >= 0);

    let mut raw_enum: *mut c_void = core::ptr::null_mut();
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_MM_DEVICE_ENUMERATOR,
            core::ptr::null_mut(),
            CLSCTX_ALL,
            &IID_IMM_DEVICE_ENUMERATOR,
            &mut raw_enum,
        )
    };
    if hr < 0 || raw_enum.is_null() {
        return Err(format!("CoCreateInstance(MMDeviceEnumerator) failed: 0x{:08X}", hr as u32));
    }
    let enumerator = ComPtr(raw_enum);

    let mut raw_device: *mut c_void = core::ptr::null_mut();
    let hr = unsafe {
        let vtbl = *(enumerator.0 as *const *const IMMDeviceEnumeratorVtbl);
        ((*vtbl).get_default_audio_endpoint)(enumerator.0, E_RENDER, E_CONSOLE, &mut raw_device)
    };
    if hr < 0 || raw_device.is_null() {
        return Err(format!("GetDefaultAudioEndpoint failed: 0x{:08X}", hr as u32));
    }
    let device = ComPtr(raw_device);

    let mut raw_client: *mut c_void = core::ptr::null_mut();
    let hr = unsafe {
        let vtbl = *(device.0 as *const *const IMMDeviceVtbl);
        ((*vtbl).activate)(
            device.0,
            &IID_IAUDIO_CLIENT,
            CLSCTX_ALL,
            core::ptr::null_mut(),
            &mut raw_client,
        )
    };
    if hr < 0 || raw_client.is_null() {
        return Err(format!("IMMDevice::Activate(IAudioClient) failed: 0x{:08X}", hr as u32));
    }
    let audio_client = ComPtr(raw_client);

    let mut raw_fmt: *mut WaveFormatEx = core::ptr::null_mut();
    let hr = unsafe {
        let vtbl = *(audio_client.0 as *const *const IAudioClientVtbl);
        ((*vtbl).get_mix_format)(audio_client.0, &mut raw_fmt)
    };
    if hr < 0 || raw_fmt.is_null() {
        return Err(format!("IAudioClient::GetMixFormat failed: 0x{:08X}", hr as u32));
    }
    let _fmt_guard = CoTaskMemPtr(raw_fmt.cast());

    let fmt = unsafe { core::ptr::read_unaligned(raw_fmt) };
    let fmt_tag = fmt.w_format_tag;
    let channels = fmt.n_channels;
    let sample_rate = fmt.n_samples_per_sec;
    let bits_per_sample = fmt.w_bits_per_sample;
    let block_align = fmt.n_block_align as usize;
    let cb_size = fmt.cb_size;

    if channels == 0 || !(8_000..=384_000).contains(&sample_rate) || block_align == 0 {
        return Err("Unsupported WASAPI mix format geometry".to_string());
    }

    let encoding = if fmt_tag == WAVE_FORMAT_IEEE_FLOAT && bits_per_sample == 32 {
        WasapiSampleEncoding::Float32
    } else if fmt_tag == WAVE_FORMAT_PCM && bits_per_sample == 16 {
        WasapiSampleEncoding::Pcm16
    } else if fmt_tag == WAVE_FORMAT_PCM && bits_per_sample == 24 {
        WasapiSampleEncoding::Pcm24
    } else if fmt_tag == WAVE_FORMAT_PCM && bits_per_sample == 32 {
        WasapiSampleEncoding::Pcm32
    } else if fmt_tag == WAVE_FORMAT_EXTENSIBLE && cb_size >= 22 {
        // WAVEFORMATEXTENSIBLE layout: WaveFormatEx (18 bytes) + Samples (2) + dwChannelMask (4) + SubFormat (16)
        let sub_fmt = unsafe {
            let sub_ptr = (raw_fmt as *const u8).add(24) as *const Guid;
            core::ptr::read_unaligned(sub_ptr)
        };
        if sub_fmt == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT && bits_per_sample == 32 {
            WasapiSampleEncoding::Float32
        } else if sub_fmt == KSDATAFORMAT_SUBTYPE_PCM && bits_per_sample == 16 {
            WasapiSampleEncoding::Pcm16
        } else if sub_fmt == KSDATAFORMAT_SUBTYPE_PCM && bits_per_sample == 24 {
            WasapiSampleEncoding::Pcm24
        } else if sub_fmt == KSDATAFORMAT_SUBTYPE_PCM && bits_per_sample == 32 {
            WasapiSampleEncoding::Pcm32
        } else {
            return Err(format!("Unsupported WAVEFORMATEXTENSIBLE bits={}", bits_per_sample));
        }
    } else {
        return Err(format!(
            "Unsupported WASAPI format tag={} bits={}",
            fmt_tag, bits_per_sample
        ));
    };

    // 200ms shared loopback buffer
    let buf_duration = REFTIMES_PER_SEC / 5;
    let hr = unsafe {
        let vtbl = *(audio_client.0 as *const *const IAudioClientVtbl);
        ((*vtbl).initialize)(
            audio_client.0,
            AUDCLNT_SHAREMODE_SHARED,
            AUDCLNT_STREAMFLAGS_LOOPBACK,
            buf_duration,
            0,
            raw_fmt,
            core::ptr::null(),
        )
    };
    if hr < 0 {
        return Err(format!("IAudioClient::Initialize(LOOPBACK) failed: 0x{:08X}", hr as u32));
    }

    let mut raw_cap: *mut c_void = core::ptr::null_mut();
    let hr = unsafe {
        let vtbl = *(audio_client.0 as *const *const IAudioClientVtbl);
        ((*vtbl).get_service)(audio_client.0, &IID_IAUDIO_CAPTURE_CLIENT, &mut raw_cap)
    };
    if hr < 0 || raw_cap.is_null() {
        return Err(format!(
            "IAudioClient::GetService(IAudioCaptureClient) failed: 0x{:08X}",
            hr as u32
        ));
    }
    let capture_client = ComPtr(raw_cap);

    let hr = unsafe {
        let vtbl = *(audio_client.0 as *const *const IAudioClientVtbl);
        ((*vtbl).start)(audio_client.0)
    };
    if hr < 0 {
        return Err(format!("IAudioClient::Start failed: 0x{:08X}", hr as u32));
    }

    let chunk_frames = ((sample_rate as u64 * TARGET_CHUNK_MS as u64) / 1000).max(256) as usize;
    let chunk_target_bytes = chunk_frames * 4; // stereo i16 LE
    let mut pcm_accum: Vec<u8> = Vec::with_capacity(chunk_target_bytes * 2);
    let started = std::time::Instant::now();
    let max_dur = std::time::Duration::from_secs(MAX_CAPTURE_DURATION_SECS);
    let mut last_emit = std::time::Instant::now();

    while !stop_flag.load(Ordering::Acquire) && started.elapsed() < max_dur {
        let mut drained_any = false;
        loop {
            let mut packet_frames: u32 = 0;
            let hr = unsafe {
                let vtbl = *(capture_client.0 as *const *const IAudioCaptureClientVtbl);
                ((*vtbl).get_next_packet_size)(capture_client.0, &mut packet_frames)
            };
            if hr < 0 || packet_frames == 0 {
                break;
            }
            let mut data_ptr: *mut u8 = core::ptr::null_mut();
            let mut frames_read: u32 = 0;
            let mut flags: u32 = 0;
            let hr = unsafe {
                let vtbl = *(capture_client.0 as *const *const IAudioCaptureClientVtbl);
                ((*vtbl).get_buffer)(
                    capture_client.0,
                    &mut data_ptr,
                    &mut frames_read,
                    &mut flags,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                )
            };
            if hr < 0 {
                break;
            }
            if frames_read > 0 {
                drained_any = true;
                let is_silent = (flags & AUDCLNT_BUFFERFLAGS_SILENT) != 0 || data_ptr.is_null();
                let byte_len = (frames_read as usize).saturating_mul(block_align);
                let raw_slice = if is_silent {
                    &[][..]
                } else {
                    unsafe { core::slice::from_raw_parts(data_ptr, byte_len) }
                };
                convert_wasapi_frames_to_i16_stereo(
                    raw_slice,
                    frames_read as usize,
                    channels,
                    encoding,
                    is_silent,
                    &mut pcm_accum,
                );
            }
            unsafe {
                let vtbl = *(capture_client.0 as *const *const IAudioCaptureClientVtbl);
                let _ = ((*vtbl).release_buffer)(capture_client.0, frames_read);
            }

            if pcm_accum.len() >= chunk_target_bytes {
                let b64 = BASE64.encode(&pcm_accum);
                pcm_accum.clear();
                last_emit = std::time::Instant::now();
                if !on_chunk(sample_rate, 2, b64) {
                    stop_flag.store(true, Ordering::Release);
                    break;
                }
            }
        }

        // When Windows Audio Engine is completely idle (no active render streams), WASAPI loopback
        // delivers 0 packets. Keep the extension's MediaStreamAudioTrack clock smoothly advancing
        // with periodic silent PCM chunks so recognizers don't stall before playback starts.
        if !stop_flag.load(Ordering::Acquire)
            && !drained_any
            && last_emit.elapsed() >= std::time::Duration::from_millis(80)
        {
            let silent_bytes = vec![0u8; chunk_target_bytes];
            let b64 = BASE64.encode(&silent_bytes);
            last_emit = std::time::Instant::now();
            if !on_chunk(sample_rate, 2, b64) {
                stop_flag.store(true, Ordering::Release);
                break;
            }
        }

        if !stop_flag.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(12));
        }
    }

    unsafe {
        let vtbl = *(audio_client.0 as *const *const IAudioClientVtbl);
        let _ = ((*vtbl).stop)(audio_client.0);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_convert_wasapi_float32_stereo_and_silent() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&0.5f32.to_le_bytes());
        raw.extend_from_slice(&(-0.5f32).to_le_bytes());
        raw.extend_from_slice(&1.5f32.to_le_bytes()); // clamped to +1.0
        raw.extend_from_slice(&f32::NAN.to_le_bytes()); // sanitized to 0

        let mut out = Vec::new();
        convert_wasapi_frames_to_i16_stereo(
            &raw,
            2,
            2,
            WasapiSampleEncoding::Float32,
            false,
            &mut out,
        );
        assert_eq!(out.len(), 8);
        let l0 = i16::from_le_bytes([out[0], out[1]]);
        let r0 = i16::from_le_bytes([out[2], out[3]]);
        let l1 = i16::from_le_bytes([out[4], out[5]]);
        let r1 = i16::from_le_bytes([out[6], out[7]]);
        assert!((l0 - 16384).abs() <= 1);
        assert!((r0 + 16384).abs() <= 1);
        assert_eq!(l1, 32767);
        assert_eq!(r1, 0);

        let mut silent_out = Vec::new();
        convert_wasapi_frames_to_i16_stereo(
            &[],
            4,
            2,
            WasapiSampleEncoding::Float32,
            true,
            &mut silent_out,
        );
        assert_eq!(silent_out, vec![0u8; 16]);
    }

    #[test]
    fn test_convert_wasapi_mono_pcm16_and_surround() {
        let mut raw_mono = Vec::new();
        raw_mono.extend_from_slice(&16384i16.to_le_bytes());
        let mut out = Vec::new();
        convert_wasapi_frames_to_i16_stereo(
            &raw_mono,
            1,
            1,
            WasapiSampleEncoding::Pcm16,
            false,
            &mut out,
        );
        assert_eq!(out.len(), 4);
        let l = i16::from_le_bytes([out[0], out[1]]);
        let r = i16::from_le_bytes([out[2], out[3]]);
        assert_eq!(l, r);
        assert!((l - 16384).abs() <= 2);

        // 5.1 surround (6 channels: FL, FR, FC, LFE, SL, SR)
        let mut raw_51 = Vec::new();
        for v in [0.25f32, -0.25f32, 0.0f32, 1.0f32, 0.2f32, -0.2f32] {
            raw_51.extend_from_slice(&v.to_le_bytes());
        }
        let mut out51 = Vec::new();
        convert_wasapi_frames_to_i16_stereo(
            &raw_51,
            1,
            6,
            WasapiSampleEncoding::Float32,
            false,
            &mut out51,
        );
        assert_eq!(out51.len(), 4);
        let l51 = i16::from_le_bytes([out51[0], out51[1]]);
        let r51 = i16::from_le_bytes([out51[2], out51[3]]);
        // FL(0.25) + 0.5*SL(0.2) = 0.35 -> ~11468; LFE ignored
        assert!((l51 - 11468).abs() <= 2);
        assert!((r51 + 11468).abs() <= 2);
    }

    #[test]
    fn test_convert_wasapi_pcm24_and_pcm32() {
        // 24-bit signed stereo: +0.5 (0x400000) and -0.5 (0xC00000)
        let raw24 = [0x00u8, 0x00, 0x40, 0x00, 0x00, 0xC0];
        let mut out24 = Vec::new();
        convert_wasapi_frames_to_i16_stereo(
            &raw24,
            1,
            2,
            WasapiSampleEncoding::Pcm24,
            false,
            &mut out24,
        );
        assert_eq!(out24.len(), 4);
        let l24 = i16::from_le_bytes([out24[0], out24[1]]);
        let r24 = i16::from_le_bytes([out24[2], out24[3]]);
        assert!((l24 - 16384).abs() <= 2);
        assert!((r24 + 16384).abs() <= 2);

        // 32-bit signed stereo: +0.5 and -0.5
        let mut raw32 = Vec::new();
        raw32.extend_from_slice(&(i32::MAX / 2).to_le_bytes());
        raw32.extend_from_slice(&(-(i32::MAX / 2)).to_le_bytes());
        let mut out32 = Vec::new();
        convert_wasapi_frames_to_i16_stereo(
            &raw32,
            1,
            2,
            WasapiSampleEncoding::Pcm32,
            false,
            &mut out32,
        );
        assert_eq!(out32.len(), 4);
        let l32 = i16::from_le_bytes([out32[0], out32[1]]);
        let r32 = i16::from_le_bytes([out32[2], out32[3]]);
        assert!((l32 - 16384).abs() <= 2);
        assert!((r32 + 16384).abs() <= 2);
    }
}
