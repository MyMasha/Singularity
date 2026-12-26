//! Direct Lossless Stream Downloader & Recorder (MSE / HLS / DASH / WebM / MP4 / WAV).
//!
//! Supports both bounded in-memory recording and unlimited disk-streaming via `BufWriter<File>`:
//! - EBML/Matroska (`0x1A45DFA3` + Segment/Info/Tracks/Cluster/SimpleBlock) for MKV & WebM (Video or Opus Audio-Only)
//! - ISO BMFF (`ftyp` + `mdat` + `moov` with `mvhd`/`trak`/`stbl` sample tables & dynamic PTS/DTS) for MP4
//! - RIFF/WAVE (`RIFF` + `WAVE` + `fmt ` + `data`) for lossless PCM Audio-Only recordings
//! - DRM protection guard (`drm_protected_tab_guard`) blocking capture on protected EME/DRM tabs

use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::File;
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Maximum RAM buffer cap per in-memory recording session (256 MiB) to prevent OOM exhaustion.
/// Disk streaming mode (`start_file_recording`) bypasses this ceiling via `BufWriter<File>`.
pub const MAX_RECORDING_BYTES: usize = 256 * 1024 * 1024;

/// Conservative per-packet heap allocator overhead added to `size_of::<RamPacket>()`
/// when accounting RAM recording capacity (covers malloc chunk metadata / alignment).
const RAM_PACKET_ALLOC_OVERHEAD_BYTES: usize = 16;

/// Maximum PCM payload size representable in a standard 32-bit RIFF/WAVE container (`u32::MAX - 36`).
const MAX_WAV_DATA_BYTES: u64 = (u32::MAX - 36) as u64;

#[cfg(windows)]
fn is_windows_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_windows_reparse_point(_meta: &std::fs::Metadata) -> bool {
    false
}

fn validate_output_ancestors(parent: &Path) -> Result<(), RecorderError> {
    for anc in parent.ancestors() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        #[cfg(target_os = "macos")]
        if matches!(
            anc,
            p if p == Path::new("/var") || p == Path::new("/tmp") || p == Path::new("/etc")
        ) {
            continue;
        }
        match std::fs::symlink_metadata(anc) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || is_windows_reparse_point(&meta)
                    || !meta.file_type().is_dir()
                {
                    return Err(RecorderError::InvalidParameters(
                        "Refused symlinked, reparse-point, or non-directory output ancestor path"
                            .into(),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(RecorderError::InvalidParameters(format!(
                    "Failed to inspect output ancestor path: {}",
                    e
                )));
            }
        }
    }
    Ok(())
}

/// Maximum buffered cluster size in RAM during EBML disk streaming before flushing to disk.
const DISK_EBML_CLUSTER_FLUSH_BYTES: usize = 64 * 1024;

/// Maximum number of MP4 sample index records held in RAM during disk-streaming MP4 recording
/// (~6 MiB cap at 24 bytes/record) to guarantee bounded memory usage.
const MAX_MP4_DISK_SAMPLES: usize = 250_000;

/// Default frame timestamp increment (ms) when packets are ingested without explicit PTS/DTS.
const DEFAULT_FRAME_STEP_MS: u64 = 33;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamContainerFormat {
    MatroskaMkvLossless,
    FragmentedMp4,
    WebmOpusVp9,
    WebmOpusAudioOnly,
    WavPcmAudioOnly,
}

impl StreamContainerFormat {
    pub fn container_tag(&self) -> &'static [u8] {
        match self {
            Self::MatroskaMkvLossless => b"MKV",
            Self::FragmentedMp4 => b"MP4",
            Self::WebmOpusVp9 | Self::WebmOpusAudioOnly => b"WEBM",
            Self::WavPcmAudioOnly => b"WAV",
        }
    }

    pub fn file_extension(&self) -> &'static str {
        match self {
            Self::MatroskaMkvLossless => "mkv",
            Self::FragmentedMp4 => "mp4",
            Self::WebmOpusVp9 | Self::WebmOpusAudioOnly => "webm",
            Self::WavPcmAudioOnly => "wav",
        }
    }

    pub fn is_audio_only(&self) -> bool {
        matches!(self, Self::WebmOpusAudioOnly | Self::WavPcmAudioOnly)
    }
}

/// Errors produced by stream recording, disk streaming, or DRM protection guards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecorderError {
    /// Capture refused because the active browser tab contains DRM-protected (EME/Widevine/PlayReady) media.
    DrmProtectedContentBlocked { tab_id: Option<u64>, reason: String },
    /// Filesystem or `BufWriter<File>` I/O error.
    IoError(String),
    /// Operation requires an active recording session.
    NotRecording,
    /// Invalid recording parameters (e.g. empty path or unsupported geometry).
    InvalidParameters(String),
}

impl fmt::Display for RecorderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DrmProtectedContentBlocked { tab_id, reason } => match tab_id {
                Some(id) => write!(f, "DRM guard blocked recording on tab {}: {}", id, reason),
                None => write!(f, "DRM guard blocked recording: {}", reason),
            },
            Self::IoError(msg) => write!(f, "Recorder I/O error: {}", msg),
            Self::NotRecording => write!(f, "Recorder is not currently active"),
            Self::InvalidParameters(msg) => write!(f, "Invalid recorder parameters: {}", msg),
        }
    }
}

impl std::error::Error for RecorderError {}

/// Standalone DRM guard refusing recording on DRM-protected browser tabs (Widevine/PlayReady/FairPlay).
pub fn drm_protected_tab_guard(
    is_drm_protected: bool,
    tab_id: Option<u64>,
) -> Result<(), RecorderError> {
    if is_drm_protected {
        Err(RecorderError::DrmProtectedContentBlocked {
            tab_id,
            reason: "Stream recording is prohibited on DRM/EME protected media tabs".into(),
        })
    } else {
        Ok(())
    }
}

/// Per-packet timing and keyframe metadata for dynamic PTS/DTS muxing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedPacketMeta {
    pub pts_ms: u64,
    pub dts_ms: u64,
    pub is_keyframe: bool,
}

/// Summary returned upon finalizing a disk-streamed recording session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingSummary {
    pub path: PathBuf,
    pub format: StreamContainerFormat,
    pub total_payload_bytes: u64,
    pub total_file_bytes: u64,
    pub packet_count: u64,
    pub duration_ms: u64,
    pub width: u32,
    pub height: u32,
    pub audio_only: bool,
}

#[derive(Debug, Clone, Copy)]
struct Mp4DiskSampleRecord {
    size: u32,
    pts_ms: u64,
    dts_ms: u64,
}

#[derive(Debug)]
enum DiskFormatState {
    Ebml {
        segment_size_offset: u64,
        segment_body_start: u64,
        cluster_base_ts_ms: u64,
        cluster_opened: bool,
        current_cluster_body: Vec<u8>,
    },
    Mp4 {
        mdat_slot_offset: u64,
        mdat_payload_offset: u64,
        samples: Vec<Mp4DiskSampleRecord>,
    },
    Wav,
}

#[derive(Debug)]
struct DiskStreamSink {
    path: PathBuf,
    writer: BufWriter<File>,
    format: StreamContainerFormat,
    state: DiskFormatState,
}

#[derive(Debug, Clone)]
struct RamPacket {
    data: Vec<u8>,
    meta: RecordedPacketMeta,
}

/// Captures demuxed elementary stream packets directly from the browser media pipeline
/// in either bounded RAM mode (`start_recording`) or unlimited disk-streaming mode
/// (`start_file_recording` using `BufWriter<File>`), muxing valid binary Matroska/WebM/MP4/WAV containers.
#[derive(Debug)]
pub struct DirectStreamRecorder {
    is_recording: bool,
    target_format: Option<StreamContainerFormat>,
    captured_packets: Vec<RamPacket>,
    total_bytes_captured: usize,
    total_payload_bytes_u64: u64,
    packet_count: u64,
    first_pts_ms: Option<u64>,
    last_pts_ms: u64,
    max_capacity_bytes: usize,
    video_width: u32,
    video_height: u32,
    audio_sample_rate_hz: u32,
    audio_channels: u16,
    audio_bits_per_sample: u16,
    audio_only: bool,
    explicit_audio_only: bool,
    tab_id: Option<u64>,
    drm_protected_tab: bool,
    disk_sink: Option<DiskStreamSink>,
    last_error: Option<RecorderError>,
}

impl Default for DirectStreamRecorder {
    fn default() -> Self {
        Self::new()
    }
}

impl DirectStreamRecorder {
    pub fn new() -> Self {
        Self::with_capacity_limit(MAX_RECORDING_BYTES)
    }

    pub fn with_capacity_limit(max_capacity_bytes: usize) -> Self {
        Self {
            is_recording: false,
            target_format: None,
            captured_packets: Vec::new(),
            total_bytes_captured: 0,
            total_payload_bytes_u64: 0,
            packet_count: 0,
            first_pts_ms: None,
            last_pts_ms: 0,
            max_capacity_bytes: max_capacity_bytes.max(1024),
            video_width: 1920,
            video_height: 1080,
            audio_sample_rate_hz: 48_000,
            audio_channels: 2,
            audio_bits_per_sample: 16,
            audio_only: false,
            explicit_audio_only: false,
            tab_id: None,
            drm_protected_tab: false,
            disk_sink: None,
            last_error: None,
        }
    }

    fn reset_session_counters(&mut self) {
        self.captured_packets.clear();
        self.captured_packets.shrink_to_fit();
        self.total_bytes_captured = 0;
        self.total_payload_bytes_u64 = 0;
        self.packet_count = 0;
        self.first_pts_ms = None;
        self.last_pts_ms = 0;
    }

    #[inline]
    fn record_packet_stats(&mut self, len: usize, pts_ms: u64) {
        self.total_bytes_captured = self.total_bytes_captured.saturating_add(len);
        self.total_payload_bytes_u64 = self.total_payload_bytes_u64.saturating_add(len as u64);
        self.packet_count = self.packet_count.saturating_add(1);
        self.first_pts_ms = Some(self.first_pts_ms.map_or(pts_ms, |f| f.min(pts_ms)));
        self.last_pts_ms = self.last_pts_ms.max(pts_ms);
    }

    #[inline]
    fn track_params(&self) -> TrackStreamParams {
        TrackStreamParams {
            width: self.video_width,
            height: self.video_height,
            audio_only: self.audio_only,
            sample_rate_hz: self.audio_sample_rate_hz,
            channels: self.audio_channels,
        }
    }

    /// Associates this recorder with a browser tab and its DRM/EME protection state.
    pub fn set_tab_context(&mut self, tab_id: Option<u64>, is_drm_protected: bool) {
        self.tab_id = tab_id;
        self.drm_protected_tab = is_drm_protected;
        if is_drm_protected {
            // Immediately halt capture and purge any buffered RAM or disk media whenever DRM
            // becomes active (even if recording already paused/stopped on a capacity cap).
            self.is_recording = false;
            self.captured_packets.clear();
            if let Some(sink) = self.disk_sink.take() {
                let path = sink.path;
                if let Ok(file) = sink.writer.into_inner() {
                    let _ = file.set_len(0);
                    drop(file);
                }
                let _ = std::fs::remove_file(&path);
            }
            self.reset_session_counters();
        }
    }

    /// Sets whether the currently bound tab contains DRM-protected media.
    pub fn set_drm_protected_tab(&mut self, is_drm_protected: bool) {
        self.set_tab_context(self.tab_id, is_drm_protected);
    }

    pub fn is_drm_protected_tab(&self) -> bool {
        self.drm_protected_tab
    }

    /// Enforces the DRM protection guard for the recorder's bound tab.
    pub fn drm_protected_tab_guard(&self) -> Result<(), RecorderError> {
        drm_protected_tab_guard(self.drm_protected_tab, self.tab_id)
    }

    /// Configures dynamic video dimensions and audio-only mode for subsequent muxing.
    pub fn configure_stream_geometry(&mut self, width: u32, height: u32, audio_only: bool) {
        self.audio_only = audio_only;
        self.explicit_audio_only = audio_only;
        if !audio_only {
            self.video_width = width.clamp(16, 15360);
            self.video_height = height.clamp(16, 8640);
        } else {
            self.video_width = 0;
            self.video_height = 0;
        }
    }

    /// Configures audio track parameters (used for WAV PCM and WebM/MKV Opus headers).
    pub fn configure_audio_params(
        &mut self,
        sample_rate_hz: u32,
        channels: u16,
        bits_per_sample: u16,
    ) {
        self.audio_sample_rate_hz = sample_rate_hz.clamp(8_000, 384_000);
        self.audio_channels = channels.clamp(1, 8);
        self.audio_bits_per_sample = match bits_per_sample {
            8 | 16 | 24 | 32 => bits_per_sample,
            _ => 16,
        };
    }

    /// Starts an in-memory bounded recording session (up to `max_capacity_bytes`).
    /// Silently refuses activation if `drm_protected_tab` is set.
    pub fn start_recording(&mut self, format: StreamContainerFormat) {
        if self.drm_protected_tab {
            self.is_recording = false;
            return;
        }
        if let Some(active_path) = self.disk_sink.as_ref().map(|s| s.path.clone()) {
            if self.stop_and_finalize_file().is_err() {
                let _ = std::fs::remove_file(active_path);
            }
        }
        self.disk_sink = None;
        self.last_error = None;
        self.is_recording = true;
        self.target_format = Some(format);
        self.audio_only = self.explicit_audio_only || format.is_audio_only();
        if !self.audio_only && (self.video_width == 0 || self.video_height == 0) {
            self.video_width = 1920;
            self.video_height = 1080;
        }
        self.reset_session_counters();
    }

    /// Checked variant of [`start_recording`](Self::start_recording) returning a [`RecorderError`]
    /// if the DRM tab guard blocks capture.
    pub fn start_recording_checked(
        &mut self,
        format: StreamContainerFormat,
    ) -> Result<(), RecorderError> {
        self.drm_protected_tab_guard()?;
        self.start_recording(format);
        Ok(())
    }

    /// Starts a disk-streaming recording session writing packets incrementally via `BufWriter<File>`,
    /// lifting the 256 MiB RAM cap for arbitrarily long recordings.
    ///
    /// Refuses to open or create the output file if the bound tab is DRM-protected, if the path
    /// contains parent directory traversal (`..`), mismatches the container extension, traverses
    /// a symlinked parent, or points to an existing file or symlink.
    pub fn start_file_recording<P: AsRef<Path>>(
        &mut self,
        path: P,
        container: StreamContainerFormat,
        width: u32,
        height: u32,
        audio_only: bool,
    ) -> Result<(), RecorderError> {
        self.drm_protected_tab_guard()?;

        let path_buf = path.as_ref().to_path_buf();
        if path_buf.as_os_str().is_empty() {
            return Err(RecorderError::InvalidParameters(
                "Output file path cannot be empty".into(),
            ));
        }
        if path_buf
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(RecorderError::InvalidParameters(
                "Output file path must not contain parent directory traversal ('..')".into(),
            ));
        }
        let expected_ext = container.file_extension();
        let has_valid_ext = path_buf
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case(expected_ext));
        if !has_valid_ext {
            return Err(RecorderError::InvalidParameters(format!(
                "Output file extension must match container format '.{}'",
                expected_ext
            )));
        }
        if let Some(parent) = path_buf.parent().filter(|p| !p.as_os_str().is_empty()) {
            validate_output_ancestors(parent)?;
        }
        match std::fs::symlink_metadata(&path_buf) {
            Ok(_) => {
                return Err(RecorderError::InvalidParameters(
                    "Refused to overwrite existing file or symlink at recording destination"
                        .into(),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(RecorderError::InvalidParameters(format!(
                    "Failed to inspect recording destination: {}",
                    e
                )));
            }
        }

        let effective_audio_only = audio_only || container.is_audio_only();
        let eff_w = if effective_audio_only {
            0
        } else {
            width.clamp(16, 15360)
        };
        let eff_h = if effective_audio_only {
            0
        } else {
            height.clamp(16, 8640)
        };
        let params = TrackStreamParams {
            width: eff_w,
            height: eff_h,
            audio_only: effective_audio_only,
            sample_rate_hz: self.audio_sample_rate_hz,
            channels: self.audio_channels,
        };

        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path_buf)
            .map_err(|e| RecorderError::IoError(format!("Failed to create output file: {}", e)))?;
        let fmeta = match file.metadata() {
            Ok(meta) => meta,
            Err(e) => {
                drop(file);
                let _ = std::fs::remove_file(&path_buf);
                return Err(RecorderError::IoError(format!(
                    "Failed to inspect created output file: {}",
                    e
                )));
            }
        };
        if !fmeta.file_type().is_file() || is_windows_reparse_point(&fmeta) {
            drop(file);
            let _ = std::fs::remove_file(&path_buf);
            return Err(RecorderError::InvalidParameters(
                "Refused non-regular or reparse-point output file handle".into(),
            ));
        }
        let mut writer = BufWriter::with_capacity(128 * 1024, file);

        let init_res: Result<DiskFormatState, RecorderError> = match container {
            StreamContainerFormat::MatroskaMkvLossless
            | StreamContainerFormat::WebmOpusVp9
            | StreamContainerFormat::WebmOpusAudioOnly => (|| {
                let (doc_type, codec_id) = ebml_doc_and_codec(container, effective_audio_only);
                let ebml_header = build_ebml_header_element(doc_type);
                writer.write_all(&ebml_header).map_err(io_err)?;

                // Segment ID + 8-byte unknown-size VINT placeholder (patched on finalize)
                writer.write_all(&[0x18, 0x53, 0x80, 0x67]).map_err(io_err)?;
                let segment_size_offset = writer.stream_position().map_err(io_err)?;
                writer
                    .write_all(&[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
                    .map_err(io_err)?;
                let segment_body_start = segment_size_offset + 8;

                let info_and_tracks = build_ebml_info_and_tracks(codec_id, params);
                writer.write_all(&info_and_tracks).map_err(io_err)?;

                Ok(DiskFormatState::Ebml {
                    segment_size_offset,
                    segment_body_start,
                    cluster_base_ts_ms: 0,
                    cluster_opened: false,
                    current_cluster_body: Vec::with_capacity(DISK_EBML_CLUSTER_FLUSH_BYTES + 1024),
                })
            })(),
            StreamContainerFormat::FragmentedMp4 => (|| {
                let ftyp = build_mp4_ftyp_box();
                writer.write_all(&ftyp).map_err(io_err)?;
                let mdat_slot_offset = writer.stream_position().map_err(io_err)?;
                // Reserve 16 bytes: [8-byte `free` box] + [8-byte `mdat` header], upgradeable in-place
                // to a single 16-byte 64-bit `mdat` box if payload exceeds 4 GiB.
                let mut mdat_placeholder = [0u8; 16];
                mdat_placeholder[0..4].copy_from_slice(&8u32.to_be_bytes());
                mdat_placeholder[4..8].copy_from_slice(b"free");
                mdat_placeholder[8..12].copy_from_slice(&8u32.to_be_bytes());
                mdat_placeholder[12..16].copy_from_slice(b"mdat");
                writer.write_all(&mdat_placeholder).map_err(io_err)?;

                Ok(DiskFormatState::Mp4 {
                    mdat_slot_offset,
                    mdat_payload_offset: mdat_slot_offset + 16,
                    samples: Vec::with_capacity(1024),
                })
            })(),
            StreamContainerFormat::WavPcmAudioOnly => (|| {
                let header = build_wav_header(
                    0,
                    self.audio_sample_rate_hz,
                    self.audio_channels,
                    self.audio_bits_per_sample,
                );
                writer.write_all(&header).map_err(io_err)?;
                Ok(DiskFormatState::Wav)
            })(),
        };

        let state = match init_res {
            Ok(state) => state,
            Err(err) => {
                drop(writer);
                let _ = std::fs::remove_file(&path_buf);
                return Err(err);
            }
        };

        // Finalize any already-active disk recording before replacing `self.disk_sink` so its
        // container headers are patched and no open/truncated file descriptor is leaked.
        if self.disk_sink.is_some() {
            if let Err(err) = self.stop_and_finalize_file() {
                drop(writer);
                let _ = std::fs::remove_file(&path_buf);
                self.last_error = Some(err.clone());
                return Err(err);
            }
        }

        self.video_width = eff_w;
        self.video_height = eff_h;
        self.audio_only = effective_audio_only;
        self.explicit_audio_only = false;
        self.target_format = Some(container);
        self.last_error = None;
        self.reset_session_counters();
        self.disk_sink = Some(DiskStreamSink {
            path: path_buf,
            writer,
            format: container,
            state,
        });
        self.is_recording = true;
        Ok(())
    }

    /// Ingests an elementary stream packet using automatic monotonic timestamps (`+33 ms`/packet).
    /// In RAM mode returns `false` if `max_capacity_bytes` would be exceeded.
    /// In disk-streaming mode streams directly to `BufWriter<File>` without RAM ceiling.
    pub fn ingest_stream_segment(&mut self, packet_bytes: &[u8]) -> bool {
        let auto_ts = self.packet_count.saturating_mul(DEFAULT_FRAME_STEP_MS);
        self.ingest_timed_packet(packet_bytes, auto_ts, auto_ts, true)
    }

    /// Ingests an elementary stream packet with explicit PTS/DTS timestamps (ms) and keyframe flag.
    pub fn ingest_timed_packet(
        &mut self,
        packet_bytes: &[u8],
        pts_ms: u64,
        dts_ms: u64,
        is_keyframe: bool,
    ) -> bool {
        if !self.is_recording || self.drm_protected_tab {
            self.is_recording = false;
            return false;
        }

        if self.disk_sink.is_some() {
            let current_payload_bytes = self.total_payload_bytes_u64;
            let mut reject_reason: Option<String> = None;
            let write_res: std::io::Result<()> = {
                let sink = self.disk_sink.as_mut().expect("checked is_some");
                match &mut sink.state {
                    DiskFormatState::Ebml {
                        cluster_base_ts_ms,
                        cluster_opened,
                        current_cluster_body,
                        ..
                    } => (|| {
                        if !*cluster_opened {
                            *cluster_base_ts_ms = pts_ms;
                            current_cluster_body.clear();
                            push_ebml_uint(current_cluster_body, &[0xE7], *cluster_base_ts_ms);
                            *cluster_opened = true;
                        } else if pts_ms < *cluster_base_ts_ms
                            || pts_ms.saturating_sub(*cluster_base_ts_ms) > i16::MAX as u64
                            || current_cluster_body.len() >= DISK_EBML_CLUSTER_FLUSH_BYTES
                        {
                            write_ebml_element_to(
                                &mut sink.writer,
                                &[0x1F, 0x43, 0xB6, 0x75],
                                current_cluster_body,
                            )?;
                            current_cluster_body.clear();
                            *cluster_base_ts_ms = pts_ms;
                            push_ebml_uint(current_cluster_body, &[0xE7], *cluster_base_ts_ms);
                        }

                        let rel_i16 =
                            pts_ms.saturating_sub(*cluster_base_ts_ms).min(i16::MAX as u64) as i16;
                        push_ebml_simple_block(
                            current_cluster_body,
                            rel_i16,
                            is_keyframe,
                            packet_bytes,
                        );
                        Ok(())
                    })(),
                    DiskFormatState::Mp4 { samples, .. } => {
                        match u32::try_from(packet_bytes.len()) {
                            Err(_) => {
                                reject_reason =
                                    Some("MP4 sample size exceeds u32::MAX stsz limit".into());
                                Ok(())
                            }
                            Ok(_) if samples.len() >= MAX_MP4_DISK_SAMPLES => {
                                reject_reason = Some("MP4 disk sample index cap reached".into());
                                Ok(())
                            }
                            Ok(sample_size) => {
                                let res = sink.writer.write_all(packet_bytes);
                                if res.is_ok() {
                                    samples.push(Mp4DiskSampleRecord {
                                        size: sample_size,
                                        pts_ms,
                                        dts_ms,
                                    });
                                }
                                res
                            }
                        }
                    }
                    DiskFormatState::Wav => {
                        if current_payload_bytes.saturating_add(packet_bytes.len() as u64)
                            > MAX_WAV_DATA_BYTES
                        {
                            reject_reason = Some(
                                "WAV payload exceeds 4 GiB RIFF/WAVE size limit".into(),
                            );
                            Ok(())
                        } else {
                            sink.writer.write_all(packet_bytes)
                        }
                    }
                }
            };

            if let Some(reason) = reject_reason {
                // Pre-write rejection: previous bytes remain consistent, so finalize headers and
                // close the file descriptor cleanly before reporting the error.
                self.is_recording = false;
                let _ = self.stop_and_finalize_file();
                self.last_error = Some(RecorderError::InvalidParameters(reason));
                return false;
            }

            if let Err(err) = write_res {
                // Real I/O write error: close the active file descriptor immediately without
                // writing further corrupt cluster/header data and preserve the root error.
                self.is_recording = false;
                self.disk_sink.take();
                self.reset_session_counters();
                self.last_error = Some(io_err(err));
                return false;
            }

            self.record_packet_stats(packet_bytes.len(), pts_ms);
            return true;
        }

        // Bounded RAM recording mode
        if self.target_format == Some(StreamContainerFormat::FragmentedMp4)
            && u32::try_from(packet_bytes.len()).is_err()
        {
            self.is_recording = false;
            self.last_error = Some(RecorderError::InvalidParameters(
                "MP4 sample size exceeds u32::MAX stsz limit".into(),
            ));
            return false;
        }
        let limit = if self.max_capacity_bytes == 0 {
            MAX_RECORDING_BYTES
        } else {
            self.max_capacity_bytes
        };
        let packet_cost = std::mem::size_of::<RamPacket>()
            .saturating_add(RAM_PACKET_ALLOC_OVERHEAD_BYTES)
            .saturating_add(packet_bytes.len());
        if self.total_bytes_captured.saturating_add(packet_cost) > limit {
            self.is_recording = false;
            return false;
        }
        self.total_bytes_captured = self.total_bytes_captured.saturating_add(packet_cost);
        self.total_payload_bytes_u64 = self
            .total_payload_bytes_u64
            .saturating_add(packet_bytes.len() as u64);
        self.packet_count = self.packet_count.saturating_add(1);
        self.first_pts_ms = Some(self.first_pts_ms.map_or(pts_ms, |f| f.min(pts_ms)));
        self.last_pts_ms = self.last_pts_ms.max(pts_ms);
        self.captured_packets.push(RamPacket {
            data: packet_bytes.to_vec(),
            meta: RecordedPacketMeta {
                pts_ms,
                dts_ms,
                is_keyframe,
            },
        });
        true
    }

    /// Finalizes an active disk-streaming recording, patching container headers/indices
    /// (`Segment` VINT size, MP4 `mdat` + `moov`, or WAV `RIFF`/`data` sizes) and flushing to disk.
    pub fn stop_and_finalize_file(&mut self) -> Result<RecordingSummary, RecorderError> {
        self.is_recording = false;
        if self.drm_protected_tab {
            self.captured_packets.clear();
            if let Some(sink) = self.disk_sink.take() {
                let path = sink.path;
                if let Ok(file) = sink.writer.into_inner() {
                    let _ = file.set_len(0);
                    drop(file);
                }
                let _ = std::fs::remove_file(&path);
            }
            self.reset_session_counters();
            self.drm_protected_tab_guard()?;
        }
        let Some(mut sink) = self.disk_sink.take() else {
            return Err(RecorderError::NotRecording);
        };

        let payload_bytes = self.total_payload_bytes_u64;
        let packet_count = self.packet_count;
        let duration_ms = match self.first_pts_ms {
            Some(first) => self
                .last_pts_ms
                .saturating_sub(first)
                .saturating_add(DEFAULT_FRAME_STEP_MS),
            None => 0,
        };
        let params = self.track_params();
        self.reset_session_counters();

        match &mut sink.state {
            DiskFormatState::Ebml {
                segment_size_offset,
                segment_body_start,
                cluster_opened,
                current_cluster_body,
                ..
            } => {
                if !*cluster_opened {
                    // Emit empty initial cluster so container always has valid Cluster element
                    push_ebml_uint(current_cluster_body, &[0xE7], 0);
                }
                write_ebml_element_to(
                    &mut sink.writer,
                    &[0x1F, 0x43, 0xB6, 0x75],
                    current_cluster_body,
                )
                .map_err(io_err)?;
                current_cluster_body.clear();
                sink.writer.flush().map_err(io_err)?;

                let end_pos = sink.writer.stream_position().map_err(io_err)?;
                let seg_body_len = end_pos.saturating_sub(*segment_body_start);
                if seg_body_len < 0x00FF_FFFF_FFFF_FFFF {
                    sink.writer
                        .seek(SeekFrom::Start(*segment_size_offset))
                        .map_err(io_err)?;
                    let patched_vint = (0x0100_0000_0000_0000u64 | seg_body_len).to_be_bytes();
                    sink.writer.write_all(&patched_vint).map_err(io_err)?;
                    sink.writer.seek(SeekFrom::End(0)).map_err(io_err)?;
                }
            }
            DiskFormatState::Mp4 {
                mdat_slot_offset,
                mdat_payload_offset,
                samples,
            } => {
                sink.writer.flush().map_err(io_err)?;
                let mdat_end = sink.writer.stream_position().map_err(io_err)?;
                let mdat_payload_len = mdat_end.saturating_sub(*mdat_payload_offset);

                // Patch mdat header in-place (32-bit after 8-byte free box, or 64-bit largesize if >4 GiB)
                if 8u64.saturating_add(mdat_payload_len) <= u32::MAX as u64 {
                    let box_sz = (8u64 + mdat_payload_len) as u32;
                    sink.writer
                        .seek(SeekFrom::Start(*mdat_slot_offset + 8))
                        .map_err(io_err)?;
                    sink.writer.write_all(&box_sz.to_be_bytes()).map_err(io_err)?;
                    sink.writer.write_all(b"mdat").map_err(io_err)?;
                } else {
                    let largesize = 16u64.saturating_add(mdat_payload_len);
                    sink.writer
                        .seek(SeekFrom::Start(*mdat_slot_offset))
                        .map_err(io_err)?;
                    sink.writer.write_all(&1u32.to_be_bytes()).map_err(io_err)?;
                    sink.writer.write_all(b"mdat").map_err(io_err)?;
                    sink.writer
                        .write_all(&largesize.to_be_bytes())
                        .map_err(io_err)?;
                }

                // Append moov box at end of file
                sink.writer.seek(SeekFrom::End(0)).map_err(io_err)?;
                let moov = build_mp4_moov_box(samples, *mdat_payload_offset, params);
                sink.writer.write_all(&moov).map_err(io_err)?;
            }
            DiskFormatState::Wav => {
                sink.writer.flush().map_err(io_err)?;
                if payload_bytes > MAX_WAV_DATA_BYTES {
                    return Err(RecorderError::InvalidParameters(format!(
                        "WAV payload ({} bytes) exceeds 4 GiB RIFF/WAVE limit ({} bytes)",
                        payload_bytes, MAX_WAV_DATA_BYTES
                    )));
                }
                let data_u32 = payload_bytes as u32;
                let riff_size = data_u32.saturating_add(36);
                sink.writer.seek(SeekFrom::Start(4)).map_err(io_err)?;
                sink.writer
                    .write_all(&riff_size.to_le_bytes())
                    .map_err(io_err)?;
                sink.writer.seek(SeekFrom::Start(40)).map_err(io_err)?;
                sink.writer
                    .write_all(&data_u32.to_le_bytes())
                    .map_err(io_err)?;
                sink.writer.seek(SeekFrom::End(0)).map_err(io_err)?;
            }
        }

        sink.writer.flush().map_err(io_err)?;
        let total_file_bytes = sink.writer.stream_position().map_err(io_err)?;

        Ok(RecordingSummary {
            path: sink.path,
            format: sink.format,
            total_payload_bytes: payload_bytes,
            total_file_bytes,
            packet_count,
            duration_ms,
            width: self.video_width,
            height: self.video_height,
            audio_only: self.audio_only,
        })
    }

    /// Finalizes the in-memory recording into a valid binary media container matching `target_format`:
    /// - `MatroskaMkvLossless` -> EBML/Matroska (`0x1A45DFA3`, DocType `"matroska"`, Segment/Tracks/Cluster/SimpleBlock)
    /// - `WebmOpusVp9` / `WebmOpusAudioOnly` -> EBML/WebM (`0x1A45DFA3`, DocType `"webm"`, Segment/Tracks/Cluster/SimpleBlock)
    /// - `FragmentedMp4` -> ISO BMFF (`ftyp` + `mdat` + `moov`)
    /// - `WavPcmAudioOnly` -> RIFF/WAVE PCM (`RIFF` + `WAVE` + `fmt ` + `data`)
    ///
    /// If a disk-streaming recording is active, finalizes and flushes the file cleanly and returns an empty `Vec`.
    pub fn stop_and_finalize(&mut self) -> Vec<u8> {
        if self.drm_protected_tab {
            self.is_recording = false;
            self.captured_packets.clear();
            if let Some(sink) = self.disk_sink.take() {
                let path = sink.path;
                if let Ok(file) = sink.writer.into_inner() {
                    let _ = file.set_len(0);
                    drop(file);
                }
                let _ = std::fs::remove_file(&path);
            }
            self.reset_session_counters();
            return Vec::new();
        }
        if self.disk_sink.is_some() {
            if let Err(err) = self.stop_and_finalize_file() {
                self.last_error = Some(err);
            }
            return Vec::new();
        }

        self.is_recording = false;
        let packets: Vec<RamPacket> = std::mem::take(&mut self.captured_packets);
        let params = self.track_params();
        self.reset_session_counters();

        match self.target_format {
            Some(
                fmt @ (StreamContainerFormat::MatroskaMkvLossless
                | StreamContainerFormat::WebmOpusVp9
                | StreamContainerFormat::WebmOpusAudioOnly),
            ) => {
                let effective_audio_only = params.audio_only || fmt.is_audio_only();
                let eff_params = if effective_audio_only {
                    TrackStreamParams {
                        width: 0,
                        height: 0,
                        audio_only: true,
                        ..params
                    }
                } else {
                    params
                };
                let (doc_type, codec_id) = ebml_doc_and_codec(fmt, effective_audio_only);
                mux_ebml_matroska_container(&packets, doc_type, codec_id, eff_params)
            }
            Some(StreamContainerFormat::FragmentedMp4) => {
                mux_iso_bmff_mp4_container(&packets, params)
            }
            Some(StreamContainerFormat::WavPcmAudioOnly) => mux_wav_pcm_container(
                &packets,
                self.audio_sample_rate_hz,
                self.audio_channels,
                self.audio_bits_per_sample,
            ),
            None => Vec::new(),
        }
    }

    pub fn target_format(&self) -> Option<StreamContainerFormat> {
        self.target_format
    }

    pub fn is_recording(&self) -> bool {
        self.is_recording
    }

    pub fn is_file_streaming(&self) -> bool {
        self.disk_sink.is_some()
    }

    pub fn total_bytes_captured(&self) -> usize {
        self.total_bytes_captured
    }

    pub fn total_payload_bytes(&self) -> u64 {
        self.total_payload_bytes_u64
    }

    pub fn packet_count(&self) -> u64 {
        self.packet_count
    }

    pub fn video_dimensions(&self) -> (u32, u32) {
        (self.video_width, self.video_height)
    }

    pub fn is_audio_only(&self) -> bool {
        self.audio_only
    }

    /// Returns the most recent disk write or finalization error recorded on a non-`Result` path.
    pub fn last_error(&self) -> Option<&RecorderError> {
        self.last_error.as_ref()
    }
}

#[derive(Debug, Clone, Copy)]
struct TrackStreamParams {
    width: u32,
    height: u32,
    audio_only: bool,
    sample_rate_hz: u32,
    channels: u16,
}

fn ebml_doc_and_codec(
    format: StreamContainerFormat,
    audio_only: bool,
) -> (&'static [u8], &'static [u8]) {
    match (format, audio_only) {
        (StreamContainerFormat::MatroskaMkvLossless, false) => (b"matroska", b"V_AV1"),
        (StreamContainerFormat::MatroskaMkvLossless, true) => (b"matroska", b"A_OPUS"),
        (_, true) => (b"webm", b"A_OPUS"),
        (_, false) => (b"webm", b"V_VP9"),
    }
}

fn io_err(err: std::io::Error) -> RecorderError {
    RecorderError::IoError(err.to_string())
}

// ============================================================================
// EBML / Matroska / WebM Binary Muxer (RFC 8794 / Matroska v4)
// ============================================================================

fn encode_ebml_vint_size_stack(size: u64) -> ([u8; 8], usize) {
    let mut buf = [0u8; 8];
    if size < 0x7F {
        buf[0] = 0x80 | (size as u8);
        (buf, 1)
    } else if size < 0x3FFF {
        let v = (0x4000u16 | (size as u16)).to_be_bytes();
        buf[0..2].copy_from_slice(&v);
        (buf, 2)
    } else if size < 0x1F_FFFF {
        let b = (0x20_0000u32 | (size as u32)).to_be_bytes();
        buf[0..3].copy_from_slice(&b[1..4]);
        (buf, 3)
    } else if size < 0x0FFF_FFFF {
        let v = (0x1000_0000u32 | (size as u32)).to_be_bytes();
        buf[0..4].copy_from_slice(&v);
        (buf, 4)
    } else {
        let v = (0x0100_0000_0000_0000u64 | size).to_be_bytes();
        buf.copy_from_slice(&v);
        (buf, 8)
    }
}

fn ebml_vint_size_len(size: u64) -> usize {
    if size < 0x7F {
        1
    } else if size < 0x3FFF {
        2
    } else if size < 0x1F_FFFF {
        3
    } else if size < 0x0FFF_FFFF {
        4
    } else {
        8
    }
}

fn ebml_uint_element_len(id_len: usize, value: u64) -> usize {
    let val_len = if value == 0 {
        1
    } else {
        8 - (value.leading_zeros() as usize / 8)
    };
    id_len + ebml_vint_size_len(val_len as u64) + val_len
}

fn ebml_simple_block_len(packet_len: usize) -> usize {
    let payload_len = 4usize.saturating_add(packet_len);
    1 + ebml_vint_size_len(payload_len as u64) + payload_len
}

fn push_ebml_vint_size(out: &mut Vec<u8>, size: u64) {
    let (buf, len) = encode_ebml_vint_size_stack(size);
    out.extend_from_slice(&buf[..len]);
}

fn write_ebml_element_to<W: Write>(writer: &mut W, id: &[u8], payload: &[u8]) -> std::io::Result<()> {
    let (vint, vint_len) = encode_ebml_vint_size_stack(payload.len() as u64);
    let mut header = [0u8; 16];
    let id_len = id.len();
    if id_len + vint_len <= header.len() {
        header[..id_len].copy_from_slice(id);
        header[id_len..id_len + vint_len].copy_from_slice(&vint[..vint_len]);
        writer.write_all(&header[..id_len + vint_len])?;
    } else {
        writer.write_all(id)?;
        writer.write_all(&vint[..vint_len])?;
    }
    writer.write_all(payload)
}

fn push_ebml_element(out: &mut Vec<u8>, id: &[u8], payload: &[u8]) {
    out.extend_from_slice(id);
    push_ebml_vint_size(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

fn push_ebml_simple_block(out: &mut Vec<u8>, rel_i16: i16, is_keyframe: bool, packet_bytes: &[u8]) {
    let payload_len = 4usize.saturating_add(packet_bytes.len());
    let (vint, vint_len) = encode_ebml_vint_size_stack(payload_len as u64);
    out.reserve(1 + vint_len + payload_len);
    out.push(0xA3); // SimpleBlock ID
    out.extend_from_slice(&vint[..vint_len]);
    out.push(0x81); // Track Number 1 as VINT
    out.extend_from_slice(&rel_i16.to_be_bytes());
    out.push(if is_keyframe { 0x80 } else { 0x00 });
    out.extend_from_slice(packet_bytes);
}

fn push_ebml_uint(out: &mut Vec<u8>, id: &[u8], value: u64) {
    if value == 0 {
        push_ebml_element(out, id, &[0u8]);
        return;
    }
    let be = value.to_be_bytes();
    let first_non_zero = be.iter().position(|&b| b != 0).unwrap_or(7);
    push_ebml_element(out, id, &be[first_non_zero..]);
}

fn build_ebml_header_element(doc_type: &[u8]) -> Vec<u8> {
    let mut ebml_body = Vec::with_capacity(64);
    push_ebml_uint(&mut ebml_body, &[0x42, 0x86], 1); // EBMLVersion
    push_ebml_uint(&mut ebml_body, &[0x42, 0xF7], 1); // EBMLReadVersion
    push_ebml_uint(&mut ebml_body, &[0x42, 0xF2], 4); // EBMLMaxIDLength
    push_ebml_uint(&mut ebml_body, &[0x42, 0xF3], 8); // EBMLMaxSizeLength
    push_ebml_element(&mut ebml_body, &[0x42, 0x82], doc_type); // DocType
    push_ebml_uint(&mut ebml_body, &[0x42, 0x87], 4); // DocTypeVersion
    push_ebml_uint(&mut ebml_body, &[0x42, 0x85], 2); // DocTypeReadVersion

    let mut out = Vec::with_capacity(ebml_body.len() + 12);
    push_ebml_element(&mut out, &[0x1A, 0x45, 0xDF, 0xA3], &ebml_body);
    out
}

fn build_ebml_info_and_tracks(codec_id: &[u8], params: TrackStreamParams) -> Vec<u8> {
    // Segment Info (ID 0x1549A966)
    let mut info_body = Vec::with_capacity(96);
    push_ebml_uint(&mut info_body, &[0x2A, 0xD7, 0xB1], 1_000_000); // TimestampScale = 1ms
    push_ebml_element(&mut info_body, &[0x4D, 0x80], b"Singularity DirectStreamRecorder"); // MuxingApp
    push_ebml_element(&mut info_body, &[0x57, 0x41], b"Singularity Browser"); // WritingApp

    // Tracks (ID 0x1654AE6B) -> TrackEntry (ID 0xAE)
    let mut track_entry_body = Vec::with_capacity(64);
    push_ebml_uint(&mut track_entry_body, &[0xD7], 1); // TrackNumber = 1
    push_ebml_uint(&mut track_entry_body, &[0x73, 0xC5], 1); // TrackUID = 1
    if params.audio_only {
        push_ebml_uint(&mut track_entry_body, &[0x83], 2); // TrackType = 2 (audio)
        push_ebml_element(&mut track_entry_body, &[0x86], codec_id); // CodecID (e.g. A_OPUS)
        let mut audio_body = Vec::with_capacity(16);
        let sr_f32 = (params.sample_rate_hz.max(8000) as f32).to_be_bytes();
        push_ebml_element(&mut audio_body, &[0xB5], &sr_f32); // SamplingFrequency (float32)
        push_ebml_uint(&mut audio_body, &[0x9F], params.channels.max(1) as u64); // Channels
        push_ebml_element(&mut track_entry_body, &[0xE1], &audio_body); // Audio
    } else {
        push_ebml_uint(&mut track_entry_body, &[0x83], 1); // TrackType = 1 (video)
        push_ebml_element(&mut track_entry_body, &[0x86], codec_id); // CodecID
        let mut video_body = Vec::with_capacity(16);
        push_ebml_uint(&mut video_body, &[0xB0], params.width.max(16) as u64); // PixelWidth
        push_ebml_uint(&mut video_body, &[0xBA], params.height.max(16) as u64); // PixelHeight
        push_ebml_element(&mut track_entry_body, &[0xE0], &video_body); // Video
    }

    let mut tracks_body = Vec::with_capacity(track_entry_body.len() + 8);
    push_ebml_element(&mut tracks_body, &[0xAE], &track_entry_body);

    let mut out = Vec::with_capacity(info_body.len() + tracks_body.len() + 24);
    push_ebml_element(&mut out, &[0x15, 0x49, 0xA9, 0x66], &info_body);
    push_ebml_element(&mut out, &[0x16, 0x54, 0xAE, 0x6B], &tracks_body);
    out
}

struct EbmlClusterSpan {
    start_idx: usize,
    end_idx: usize,
    base_ts_ms: u64,
    body_len: usize,
}

fn mux_ebml_matroska_container(
    packets: &[RamPacket],
    doc_type: &[u8],
    codec_id: &[u8],
    params: TrackStreamParams,
) -> Vec<u8> {
    let ebml_header = build_ebml_header_element(doc_type);
    let info_and_tracks = build_ebml_info_and_tracks(codec_id, params);

    // Pass 1: O(packets.len()) cluster partitioning and exact byte-length accounting
    let mut clusters: Vec<EbmlClusterSpan> = Vec::with_capacity(1);
    let mut cur_start = 0usize;
    let mut cur_base_ts_ms: u64 = packets.first().map(|p| p.meta.pts_ms).unwrap_or(0);
    let mut cur_body_len = ebml_uint_element_len(1, cur_base_ts_ms);

    for (idx, pkt) in packets.iter().enumerate() {
        let abs_ts_ms = pkt.meta.pts_ms;
        if abs_ts_ms < cur_base_ts_ms
            || abs_ts_ms.saturating_sub(cur_base_ts_ms) > i16::MAX as u64
        {
            clusters.push(EbmlClusterSpan {
                start_idx: cur_start,
                end_idx: idx,
                base_ts_ms: cur_base_ts_ms,
                body_len: cur_body_len,
            });
            cur_start = idx;
            cur_base_ts_ms = abs_ts_ms;
            cur_body_len = ebml_uint_element_len(1, cur_base_ts_ms);
        }
        cur_body_len = cur_body_len.saturating_add(ebml_simple_block_len(pkt.data.len()));
    }
    clusters.push(EbmlClusterSpan {
        start_idx: cur_start,
        end_idx: packets.len(),
        base_ts_ms: cur_base_ts_ms,
        body_len: cur_body_len,
    });

    let mut segment_body_len = info_and_tracks.len();
    for cluster in &clusters {
        segment_body_len = segment_body_len
            .saturating_add(4)
            .saturating_add(ebml_vint_size_len(cluster.body_len as u64))
            .saturating_add(cluster.body_len);
    }
    let total_len = ebml_header
        .len()
        .saturating_add(4)
        .saturating_add(ebml_vint_size_len(segment_body_len as u64))
        .saturating_add(segment_body_len);

    // Pass 2: Single exact-capacity allocation and direct write of EBML + Segment + Clusters
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&ebml_header);
    out.extend_from_slice(&[0x18, 0x53, 0x80, 0x67]); // Segment ID
    push_ebml_vint_size(&mut out, segment_body_len as u64);
    out.extend_from_slice(&info_and_tracks);

    for cluster in &clusters {
        out.extend_from_slice(&[0x1F, 0x43, 0xB6, 0x75]); // Cluster ID
        push_ebml_vint_size(&mut out, cluster.body_len as u64);
        let body_start = out.len();
        push_ebml_uint(&mut out, &[0xE7], cluster.base_ts_ms);
        for pkt in &packets[cluster.start_idx..cluster.end_idx] {
            let rel_i16 = pkt
                .meta
                .pts_ms
                .saturating_sub(cluster.base_ts_ms)
                .min(i16::MAX as u64) as i16;
            push_ebml_simple_block(&mut out, rel_i16, pkt.meta.is_keyframe, &pkt.data);
        }
        debug_assert_eq!(out.len() - body_start, cluster.body_len);
    }
    debug_assert_eq!(out.len(), total_len);
    out
}

// ============================================================================
// RIFF / WAVE Lossless PCM Audio-Only Binary Muxer
// ============================================================================

fn build_wav_header(
    data_len: u32,
    sample_rate_hz: u32,
    channels: u16,
    bits_per_sample: u16,
) -> [u8; 44] {
    let sr = sample_rate_hz.max(8_000);
    let ch = channels.max(1);
    let bps = match bits_per_sample {
        8 | 16 | 24 | 32 => bits_per_sample,
        _ => 16,
    };
    let block_align = ch.saturating_mul(bps / 8);
    let byte_rate = sr.saturating_mul(block_align as u32);
    let riff_size = data_len.saturating_add(36);

    let mut hdr = [0u8; 44];
    hdr[0..4].copy_from_slice(b"RIFF");
    hdr[4..8].copy_from_slice(&riff_size.to_le_bytes());
    hdr[8..12].copy_from_slice(b"WAVE");
    hdr[12..16].copy_from_slice(b"fmt ");
    hdr[16..20].copy_from_slice(&16u32.to_le_bytes());
    hdr[20..22].copy_from_slice(&1u16.to_le_bytes()); // PCM linear
    hdr[22..24].copy_from_slice(&ch.to_le_bytes());
    hdr[24..28].copy_from_slice(&sr.to_le_bytes());
    hdr[28..32].copy_from_slice(&byte_rate.to_le_bytes());
    hdr[32..34].copy_from_slice(&block_align.to_le_bytes());
    hdr[34..36].copy_from_slice(&bps.to_le_bytes());
    hdr[36..40].copy_from_slice(b"data");
    hdr[40..44].copy_from_slice(&data_len.to_le_bytes());
    hdr
}

fn mux_wav_pcm_container(
    packets: &[RamPacket],
    sample_rate_hz: u32,
    channels: u16,
    bits_per_sample: u16,
) -> Vec<u8> {
    let total_data: usize = packets
        .iter()
        .fold(0usize, |acc, p| acc.saturating_add(p.data.len()));
    if (total_data as u64) > MAX_WAV_DATA_BYTES {
        return Vec::new();
    }
    let data_u32 = total_data as u32;
    let header = build_wav_header(data_u32, sample_rate_hz, channels, bits_per_sample);

    let mut out = Vec::with_capacity(44usize.saturating_add(total_data));
    out.extend_from_slice(&header);
    for pkt in packets {
        out.extend_from_slice(&pkt.data);
    }
    out
}

// ============================================================================
// ISO BMFF / MP4 Binary Muxer (ISO/IEC 14496-12: ftyp + mdat + moov)
// ============================================================================

fn write_mp4_box<F: FnOnce(&mut Vec<u8>)>(out: &mut Vec<u8>, box_type: &[u8; 4], write_payload: F) {
    let start = out.len();
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(box_type);
    write_payload(out);
    let box_size_u64 = (out.len() - start) as u64;
    if box_size_u64 <= u32::MAX as u64 {
        out[start..start + 4].copy_from_slice(&(box_size_u64 as u32).to_be_bytes());
    } else {
        // ISO/IEC 14496-12 Section 4.2: 64-bit largesize box (`size == 1`, followed by 8-byte largesize)
        let large_size = box_size_u64.saturating_add(8);
        out[start..start + 4].copy_from_slice(&1u32.to_be_bytes());
        let payload_start = start + 8;
        let old_len = out.len();
        out.resize(old_len + 8, 0);
        out.copy_within(payload_start..old_len, payload_start + 8);
        out[payload_start..payload_start + 8].copy_from_slice(&large_size.to_be_bytes());
    }
}

fn write_mp4_full_box<F: FnOnce(&mut Vec<u8>)>(
    out: &mut Vec<u8>,
    box_type: &[u8; 4],
    version: u8,
    flags: u32,
    write_body: F,
) {
    write_mp4_box(out, box_type, |out| {
        out.push(version);
        out.push(((flags >> 16) & 0xFF) as u8);
        out.push(((flags >> 8) & 0xFF) as u8);
        out.push((flags & 0xFF) as u8);
        write_body(out);
    });
}

fn build_mp4_ftyp_box() -> Vec<u8> {
    let mut out = Vec::with_capacity(28);
    write_mp4_box(&mut out, b"ftyp", |out| {
        out.extend_from_slice(b"isom"); // major_brand
        out.extend_from_slice(&0x0000_0200u32.to_be_bytes()); // minor_version
        out.extend_from_slice(b"isom");
        out.extend_from_slice(b"iso2");
        out.extend_from_slice(b"mp41");
    });
    out
}

fn push_unity_matrix(buf: &mut Vec<u8>) {
    for &word in &[
        0x0001_0000u32,
        0,
        0,
        0,
        0x0001_0000u32,
        0,
        0,
        0,
        0x4000_0000u32,
    ] {
        buf.extend_from_slice(&word.to_be_bytes());
    }
}

fn build_mp4_moov_box(
    samples: &[Mp4DiskSampleRecord],
    mdat_data_offset: u64,
    params: TrackStreamParams,
) -> Vec<u8> {
    let sample_count = samples.len().min(u32::MAX as usize) as u32;

    // Build run-length encoded stts entries from dynamic DTS deltas
    let mut stts_runs: Vec<(u32, u32)> = Vec::new();
    let mut total_duration_ms: u64 = 0;
    if !samples.is_empty() {
        let mut last_delta = DEFAULT_FRAME_STEP_MS as u32;
        for i in 0..samples.len() {
            let delta = if i + 1 < samples.len() {
                let d = samples[i + 1].dts_ms.saturating_sub(samples[i].dts_ms);
                let clamped = d.clamp(1, u32::MAX as u64) as u32;
                last_delta = clamped;
                clamped
            } else {
                last_delta
            };
            total_duration_ms = total_duration_ms.saturating_add(delta as u64);
            if let Some(last) = stts_runs.last_mut() {
                if last.1 == delta {
                    last.0 += 1;
                    continue;
                }
            }
            stts_runs.push((1, delta));
        }
    }
    let duration_ms_u32 = total_duration_ms.min(u32::MAX as u64) as u32;

    // Check if any sample has PTS != DTS requiring a Composition Time-to-Sample (`ctts`) box
    let has_composition_offsets = samples.iter().any(|s| s.pts_ms != s.dts_ms);
    let mut ctts_runs: Vec<(u32, i32)> = Vec::new();
    if has_composition_offsets {
        for s in samples {
            let diff = (s.pts_ms as i128 - s.dts_ms as i128)
                .clamp(i32::MIN as i128, i32::MAX as i128) as i32;
            if let Some(last) = ctts_runs.last_mut() {
                if last.1 == diff {
                    last.0 += 1;
                    continue;
                }
            }
            ctts_runs.push((1, diff));
        }
    }

    let eff_w = if params.audio_only {
        0
    } else {
        params.width.max(16)
    };
    let eff_h = if params.audio_only {
        0
    } else {
        params.height.max(16)
    };

    let estimated_cap = 768usize
        .saturating_add(stts_runs.len().saturating_mul(8))
        .saturating_add(if has_composition_offsets {
            16usize.saturating_add(ctts_runs.len().saturating_mul(8))
        } else {
            0
        })
        .saturating_add(samples.len().saturating_mul(4));
    let mut out = Vec::with_capacity(estimated_cap);

    write_mp4_box(&mut out, b"moov", |out| {
        // mvhd (version 0)
        write_mp4_full_box(out, b"mvhd", 0, 0, |out| {
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&1000u32.to_be_bytes()); // timescale = 1000 Hz
            out.extend_from_slice(&duration_ms_u32.to_be_bytes());
            out.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // rate 1.0
            out.extend_from_slice(&0x0100u16.to_be_bytes()); // volume 1.0
            out.extend_from_slice(&[0u8; 10]);
            push_unity_matrix(out);
            out.extend_from_slice(&[0u8; 24]);
            out.extend_from_slice(&2u32.to_be_bytes()); // next_track_ID
        });

        write_mp4_box(out, b"trak", |out| {
            // tkhd (version 0, flags = 0x000003 enabled | in_movie)
            write_mp4_full_box(out, b"tkhd", 0, 0x0000_0003, |out| {
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&1u32.to_be_bytes()); // track_ID
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&duration_ms_u32.to_be_bytes());
                out.extend_from_slice(&[0u8; 8]);
                out.extend_from_slice(&0u16.to_be_bytes()); // layer
                out.extend_from_slice(&0u16.to_be_bytes()); // alternate_group
                out.extend_from_slice(
                    &(if params.audio_only { 0x0100u16 } else { 0u16 }).to_be_bytes(),
                );
                out.extend_from_slice(&0u16.to_be_bytes());
                push_unity_matrix(out);
                out.extend_from_slice(&(eff_w.min(u16::MAX as u32) << 16).to_be_bytes()); // width 16.16
                out.extend_from_slice(&(eff_h.min(u16::MAX as u32) << 16).to_be_bytes()); // height 16.16
            });

            write_mp4_box(out, b"mdia", |out| {
                // mdhd (version 0)
                write_mp4_full_box(out, b"mdhd", 0, 0, |out| {
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&1000u32.to_be_bytes());
                    out.extend_from_slice(&duration_ms_u32.to_be_bytes());
                    out.extend_from_slice(&0x55C4u16.to_be_bytes()); // "und"
                    out.extend_from_slice(&0u16.to_be_bytes());
                });

                // hdlr
                write_mp4_full_box(out, b"hdlr", 0, 0, |out| {
                    out.extend_from_slice(&0u32.to_be_bytes());
                    if params.audio_only {
                        out.extend_from_slice(b"soun");
                        out.extend_from_slice(&[0u8; 12]);
                        out.extend_from_slice(b"Singularity Audio\0");
                    } else {
                        out.extend_from_slice(b"vide");
                        out.extend_from_slice(&[0u8; 12]);
                        out.extend_from_slice(b"Singularity Video\0");
                    }
                });

                write_mp4_box(out, b"minf", |out| {
                    // vmhd / smhd
                    if params.audio_only {
                        write_mp4_full_box(out, b"smhd", 0, 0, |out| {
                            out.extend_from_slice(&[0u8; 4]);
                        });
                    } else {
                        write_mp4_full_box(out, b"vmhd", 0, 1, |out| {
                            out.extend_from_slice(&[0u8; 8]);
                        });
                    }

                    // dinf -> dref -> url (flags = 1 self-contained)
                    write_mp4_box(out, b"dinf", |out| {
                        write_mp4_full_box(out, b"dref", 0, 0, |out| {
                            out.extend_from_slice(&1u32.to_be_bytes());
                            write_mp4_full_box(out, b"url ", 0, 1, |_| {});
                        });
                    });

                    write_mp4_box(out, b"stbl", |out| {
                        // stsd (AudioSampleEntry `Opus` or VisualSampleEntry `av01` with dynamic dimensions)
                        write_mp4_full_box(out, b"stsd", 0, 0, |out| {
                            out.extend_from_slice(&1u32.to_be_bytes());
                            if params.audio_only {
                                write_mp4_box(out, b"Opus", |out| {
                                    out.extend_from_slice(&[0u8; 6]); // reserved
                                    out.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
                                    out.extend_from_slice(&[0u8; 8]); // reserved
                                    out.extend_from_slice(&params.channels.max(1).to_be_bytes());
                                    out.extend_from_slice(&16u16.to_be_bytes()); // sample size
                                    out.extend_from_slice(&0u32.to_be_bytes()); // pre_defined + reserved
                                    out.extend_from_slice(
                                        &(params.sample_rate_hz.clamp(8_000, u16::MAX as u32)
                                            << 16)
                                            .to_be_bytes(),
                                    );
                                });
                            } else {
                                write_mp4_box(out, b"av01", |out| {
                                    out.extend_from_slice(&[0u8; 6]);
                                    out.extend_from_slice(&1u16.to_be_bytes());
                                    out.extend_from_slice(&[0u8; 16]);
                                    out.extend_from_slice(
                                        &(eff_w.min(u16::MAX as u32) as u16).to_be_bytes(),
                                    );
                                    out.extend_from_slice(
                                        &(eff_h.min(u16::MAX as u32) as u16).to_be_bytes(),
                                    );
                                    out.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // 72 dpi
                                    out.extend_from_slice(&0x0048_0000u32.to_be_bytes());
                                    out.extend_from_slice(&0u32.to_be_bytes());
                                    out.extend_from_slice(&1u16.to_be_bytes()); // frame_count
                                    out.extend_from_slice(&[0u8; 32]);
                                    out.extend_from_slice(&0x0018u16.to_be_bytes()); // depth
                                    out.extend_from_slice(&(-1i16).to_be_bytes());
                                });
                            }
                        });

                        // stts (Time-to-Sample)
                        write_mp4_full_box(out, b"stts", 0, 0, |out| {
                            out.extend_from_slice(&(stts_runs.len() as u32).to_be_bytes());
                            for (count, delta) in stts_runs {
                                out.extend_from_slice(&count.to_be_bytes());
                                out.extend_from_slice(&delta.to_be_bytes());
                            }
                        });

                        // Optional ctts (Composition Time-to-Sample, version 1 signed offsets)
                        if has_composition_offsets {
                            write_mp4_full_box(out, b"ctts", 1, 0, |out| {
                                out.extend_from_slice(&(ctts_runs.len() as u32).to_be_bytes());
                                for (count, offset) in ctts_runs {
                                    out.extend_from_slice(&count.to_be_bytes());
                                    out.extend_from_slice(&offset.to_be_bytes());
                                }
                            });
                        }

                        // stsc (Sample-to-Chunk)
                        write_mp4_full_box(out, b"stsc", 0, 0, |out| {
                            if sample_count > 0 {
                                out.extend_from_slice(&1u32.to_be_bytes());
                                out.extend_from_slice(&1u32.to_be_bytes());
                                out.extend_from_slice(&sample_count.to_be_bytes());
                                out.extend_from_slice(&1u32.to_be_bytes());
                            } else {
                                out.extend_from_slice(&0u32.to_be_bytes());
                            }
                        });

                        // stsz (Sample Sizes)
                        write_mp4_full_box(out, b"stsz", 0, 0, |out| {
                            out.extend_from_slice(&0u32.to_be_bytes());
                            out.extend_from_slice(&sample_count.to_be_bytes());
                            for s in samples {
                                out.extend_from_slice(&s.size.to_be_bytes());
                            }
                        });

                        // stco (32-bit Chunk Offset) or co64 (64-bit Chunk Offset for >4 GiB recordings)
                        if mdat_data_offset <= u32::MAX as u64 {
                            write_mp4_full_box(out, b"stco", 0, 0, |out| {
                                if sample_count > 0 {
                                    out.extend_from_slice(&1u32.to_be_bytes());
                                    out.extend_from_slice(&(mdat_data_offset as u32).to_be_bytes());
                                } else {
                                    out.extend_from_slice(&0u32.to_be_bytes());
                                }
                            });
                        } else {
                            write_mp4_full_box(out, b"co64", 0, 0, |out| {
                                if sample_count > 0 {
                                    out.extend_from_slice(&1u32.to_be_bytes());
                                    out.extend_from_slice(&mdat_data_offset.to_be_bytes());
                                } else {
                                    out.extend_from_slice(&0u32.to_be_bytes());
                                }
                            });
                        }
                    });
                });
            });
        });
    });

    out
}

fn mux_iso_bmff_mp4_container(packets: &[RamPacket], params: TrackStreamParams) -> Vec<u8> {
    let ftyp = build_mp4_ftyp_box();

    let mut total_payload: usize = 0;
    let mut records = Vec::with_capacity(packets.len());
    for pkt in packets {
        let Ok(sample_size) = u32::try_from(pkt.data.len()) else {
            return Vec::new();
        };
        total_payload = total_payload.saturating_add(pkt.data.len());
        records.push(Mp4DiskSampleRecord {
            size: sample_size,
            pts_ms: pkt.meta.pts_ms,
            dts_ms: pkt.meta.dts_ms,
        });
    }
    let total_payload_u64 = total_payload as u64;
    let use_64bit_mdat = 8u64.saturating_add(total_payload_u64) > u32::MAX as u64;
    let mdat_header_len: u64 = if use_64bit_mdat { 16 } else { 8 };
    let mdat_data_offset = (ftyp.len() as u64).saturating_add(mdat_header_len);

    let moov = build_mp4_moov_box(&records, mdat_data_offset, params);

    let mut out = Vec::with_capacity(
        ftyp.len()
            .saturating_add(mdat_header_len as usize)
            .saturating_add(total_payload)
            .saturating_add(moov.len()),
    );
    out.extend_from_slice(&ftyp);
    if use_64bit_mdat {
        let large_size = 16u64.saturating_add(total_payload_u64);
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(b"mdat");
        out.extend_from_slice(&large_size.to_be_bytes());
    } else {
        let box_size = (8u64 + total_payload_u64) as u32;
        out.extend_from_slice(&box_size.to_be_bytes());
        out.extend_from_slice(b"mdat");
    }
    for pkt in packets {
        out.extend_from_slice(&pkt.data);
    }
    out.extend_from_slice(&moov);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_ebml_vint_size(data: &[u8]) -> (u64, usize) {
        let first = data[0];
        let width = first.leading_zeros() as usize + 1;
        let mask = if width >= 8 { 0 } else { 0xFFu8 >> width };
        let mut val = (first & mask) as u64;
        for &b in &data[1..width] {
            val = (val << 8) | (b as u64);
        }
        (val, width)
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    fn temp_test_file(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "singularity_media_test_{}_{}",
            std::process::id(),
            name
        ));
        p
    }

    #[test]
    fn test_ebml_matroska_and_webm_valid_binary_containers() {
        for (fmt, expected_doctype) in [
            (
                StreamContainerFormat::MatroskaMkvLossless,
                b"matroska".as_slice(),
            ),
            (StreamContainerFormat::WebmOpusVp9, b"webm".as_slice()),
        ] {
            let mut rec = DirectStreamRecorder::with_capacity_limit(4096);
            rec.start_recording(fmt);
            assert!(rec.ingest_stream_segment(b"FRAME_ALPHA_01"));
            assert!(rec.ingest_stream_segment(b"FRAME_BETA_02"));
            let data = rec.stop_and_finalize();

            // Must start with valid EBML magic 0x1A45DFA3 (NOT ASCII SINGULARITY-MUX)
            assert_eq!(&data[0..4], &[0x1A, 0x45, 0xDF, 0xA3]);
            assert!(!data.starts_with(b"SINGULARITY-MUX:"));

            let (ebml_len, ebml_vint_w) = decode_ebml_vint_size(&data[4..]);
            let ebml_end = 4 + ebml_vint_w + (ebml_len as usize);
            let ebml_body = &data[4 + ebml_vint_w..ebml_end];
            assert!(find_subslice(ebml_body, expected_doctype).is_some());

            // Followed directly by Segment (0x18538067) whose size matches exact remainder
            assert_eq!(&data[ebml_end..ebml_end + 4], &[0x18, 0x53, 0x80, 0x67]);
            let (seg_len, seg_vint_w) = decode_ebml_vint_size(&data[ebml_end + 4..]);
            let seg_start = ebml_end + 4 + seg_vint_w;
            assert_eq!(seg_start + (seg_len as usize), data.len());
            let seg_body = &data[seg_start..];

            // Segment contains Info (0x1549A966), Tracks (0x1654AE6B), Cluster (0x1F43B675), and SimpleBlocks
            assert!(find_subslice(seg_body, &[0x15, 0x49, 0xA9, 0x66]).is_some());
            assert!(find_subslice(seg_body, &[0x16, 0x54, 0xAE, 0x6B]).is_some());
            assert!(find_subslice(seg_body, &[0x1F, 0x43, 0xB6, 0x75]).is_some());
            assert!(find_subslice(seg_body, b"FRAME_ALPHA_01").is_some());
            assert!(find_subslice(seg_body, b"FRAME_BETA_02").is_some());
        }
    }

    #[test]
    fn test_iso_bmff_mp4_valid_ftyp_mdat_moov_structure() {
        let mut rec = DirectStreamRecorder::with_capacity_limit(4096);
        rec.start_recording(StreamContainerFormat::FragmentedMp4);
        assert!(rec.ingest_stream_segment(b"NALU_IDR_FRAME"));
        assert!(rec.ingest_stream_segment(b"NALU_P_FRAME_2"));
        let mp4 = rec.stop_and_finalize();

        assert!(!mp4.starts_with(b"SINGULARITY-MUX:"));

        // Walk top-level ISO BMFF boxes and verify exact sizes and box order: ftyp -> mdat -> moov
        let mut pos = 0usize;
        let mut box_types = Vec::new();
        let mut mdat_payload = Vec::new();
        while pos < mp4.len() {
            assert!(pos + 8 <= mp4.len());
            let sz = u32::from_be_bytes([mp4[pos], mp4[pos + 1], mp4[pos + 2], mp4[pos + 3]])
                as usize;
            assert!(sz >= 8 && pos + sz <= mp4.len());
            let btype = &mp4[pos + 4..pos + 8];
            box_types.push(btype.to_vec());
            if btype == b"mdat" {
                mdat_payload.extend_from_slice(&mp4[pos + 8..pos + sz]);
            }
            pos += sz;
        }
        assert_eq!(pos, mp4.len());
        assert_eq!(
            box_types,
            vec![b"ftyp".to_vec(), b"mdat".to_vec(), b"moov".to_vec()]
        );
        assert_eq!(mdat_payload, b"NALU_IDR_FRAMENALU_P_FRAME_2");

        // Verify moov contains mvhd, trak, mdia, stbl, stsz, stco
        assert!(find_subslice(&mp4, b"mvhd").is_some());
        assert!(find_subslice(&mp4, b"trak").is_some());
        assert!(find_subslice(&mp4, b"stsz").is_some());
        assert!(find_subslice(&mp4, b"stco").is_some());
    }

    #[test]
    fn test_disk_streaming_bypasses_ram_cap_and_writes_valid_mkv_and_wav() {
        // Set tiny 1024-byte RAM cap and verify file streaming writes >100 KiB cleanly
        let mkv_path = temp_test_file("stream_bypass.mkv");
        let mut rec = DirectStreamRecorder::with_capacity_limit(1024);
        rec.start_file_recording(
            &mkv_path,
            StreamContainerFormat::MatroskaMkvLossless,
            2560,
            1440,
            false,
        )
        .expect("start_file_recording mkv");
        assert!(rec.is_file_streaming());

        let chunk = vec![0xABu8; 4096];
        for i in 0..30u64 {
            assert!(rec.ingest_timed_packet(&chunk, i * 16, i * 16, i % 10 == 0));
        }
        let summary = rec.stop_and_finalize_file().expect("finalize mkv");
        assert_eq!(summary.total_payload_bytes, 30 * 4096);
        assert_eq!(summary.width, 2560);
        assert_eq!(summary.height, 1440);
        assert!(!summary.audio_only);

        let bytes = std::fs::read(&mkv_path).expect("read streamed mkv");
        let _ = std::fs::remove_file(&mkv_path);
        assert_eq!(&bytes[0..4], &[0x1A, 0x45, 0xDF, 0xA3]);
        let (ebml_len, ebml_w) = decode_ebml_vint_size(&bytes[4..]);
        let seg_off = 4 + ebml_w + (ebml_len as usize);
        assert_eq!(&bytes[seg_off..seg_off + 4], &[0x18, 0x53, 0x80, 0x67]);
        let (seg_len, seg_w) = decode_ebml_vint_size(&bytes[seg_off + 4..]);
        assert_eq!(seg_off + 4 + seg_w + (seg_len as usize), bytes.len());
        // Verify dynamic PixelWidth=2560 (0x0A00) and PixelHeight=1440 (0x05A0) encoded in Tracks
        assert!(find_subslice(&bytes[seg_off..seg_off + 256], &[0xB0, 0x82, 0x0A, 0x00]).is_some());
        assert!(find_subslice(&bytes[seg_off..seg_off + 256], &[0xBA, 0x82, 0x05, 0xA0]).is_some());

        // Audio-only WAV disk streaming
        let wav_path = temp_test_file("audio_only.wav");
        rec.configure_audio_params(48_000, 2, 16);
        rec.start_file_recording(
            &wav_path,
            StreamContainerFormat::WavPcmAudioOnly,
            0,
            0,
            true,
        )
        .expect("start_file_recording wav");
        let pcm_chunk = vec![0x11u8; 2048];
        assert!(rec.ingest_stream_segment(&pcm_chunk));
        assert!(rec.ingest_stream_segment(&pcm_chunk));
        let wav_summary = rec.stop_and_finalize_file().expect("finalize wav");
        assert!(wav_summary.audio_only);
        assert_eq!(wav_summary.total_payload_bytes, 4096);
        assert_eq!(wav_summary.total_file_bytes, 44 + 4096);

        let wav = std::fs::read(&wav_path).expect("read wav");
        let _ = std::fs::remove_file(&wav_path);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(&wav[36..40], b"data");
        assert_eq!(u32::from_le_bytes([wav[40], wav[41], wav[42], wav[43]]), 4096);
    }

    #[test]
    fn test_drm_protected_tab_guard_blocks_recording() {
        assert!(drm_protected_tab_guard(false, Some(7)).is_ok());
        assert!(matches!(
            drm_protected_tab_guard(true, Some(7)),
            Err(RecorderError::DrmProtectedContentBlocked { tab_id: Some(7), .. })
        ));

        let blocked_path = temp_test_file("should_never_exist.mkv");
        let _ = std::fs::remove_file(&blocked_path);

        let mut rec = DirectStreamRecorder::new();
        rec.set_tab_context(Some(42), true);
        let err = rec
            .start_file_recording(
                &blocked_path,
                StreamContainerFormat::MatroskaMkvLossless,
                1920,
                1080,
                false,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            RecorderError::DrmProtectedContentBlocked { tab_id: Some(42), .. }
        ));
        assert!(!blocked_path.exists());
        assert!(!rec.is_recording());
    }

    #[test]
    fn test_start_file_recording_rejects_traversal_bad_ext_and_overwrite() {
        let mut rec = DirectStreamRecorder::new();

        // Parent dir traversal rejected
        let traversal = std::env::temp_dir().join("..").join("escape.mkv");
        assert!(matches!(
            rec.start_file_recording(
                &traversal,
                StreamContainerFormat::MatroskaMkvLossless,
                1920,
                1080,
                false,
            ),
            Err(RecorderError::InvalidParameters(_))
        ));

        // Mismatched extension rejected
        let wrong_ext = temp_test_file("mismatch.exe");
        let _ = std::fs::remove_file(&wrong_ext);
        assert!(matches!(
            rec.start_file_recording(
                &wrong_ext,
                StreamContainerFormat::MatroskaMkvLossless,
                1920,
                1080,
                false,
            ),
            Err(RecorderError::InvalidParameters(_))
        ));
        assert!(!wrong_ext.exists());

        // Existing destination must not be overwritten
        let existing = temp_test_file("no_overwrite.mkv");
        std::fs::write(&existing, b"EXISTING_DATA").unwrap();
        assert!(matches!(
            rec.start_file_recording(
                &existing,
                StreamContainerFormat::MatroskaMkvLossless,
                1920,
                1080,
                false,
            ),
            Err(RecorderError::InvalidParameters(_))
        ));
        assert_eq!(std::fs::read(&existing).unwrap(), b"EXISTING_DATA");
        let _ = std::fs::remove_file(&existing);
    }

    #[test]
    fn test_audio_only_not_sticky_and_mid_session_drm_deletes_partial_file() {
        // 1. audio_only from an audio-only session must NOT stick to a subsequent video session
        let mut rec = DirectStreamRecorder::new();
        rec.start_recording(StreamContainerFormat::WavPcmAudioOnly);
        assert!(rec.is_audio_only());
        let _ = rec.stop_and_finalize();

        rec.start_recording(StreamContainerFormat::MatroskaMkvLossless);
        assert!(!rec.is_audio_only());
        assert_eq!(rec.video_dimensions(), (1920, 1080));
        let _ = rec.stop_and_finalize();

        // Explicit audio-only geometry is still honored
        rec.configure_stream_geometry(0, 0, true);
        rec.start_recording(StreamContainerFormat::MatroskaMkvLossless);
        assert!(rec.is_audio_only());
        let _ = rec.stop_and_finalize();

        // 2. Mid-session DRM activation deletes the partial file on disk
        let partial_path = temp_test_file("drm_partial_deleted.mkv");
        let _ = std::fs::remove_file(&partial_path);
        let mut disk_rec = DirectStreamRecorder::new();
        disk_rec
            .start_file_recording(
                &partial_path,
                StreamContainerFormat::MatroskaMkvLossless,
                1280,
                720,
                false,
            )
            .expect("start disk recording");
        assert!(disk_rec.ingest_stream_segment(b"SENSITIVE_DRM_FRAME"));
        assert!(partial_path.exists());

        disk_rec.set_tab_context(Some(99), true);
        assert!(!disk_rec.is_recording());
        assert!(!disk_rec.is_file_streaming());
        assert!(!partial_path.exists());
    }

    #[test]
    fn test_mp4_opus_samplerate_high_hz_clamped_without_overflow() {
        for (sr_hz, expected_fixed_16_16) in [
            (44_100u32, 44_100u32 << 16),
            (48_000u32, 48_000u32 << 16),
            (65_536u32, (u16::MAX as u32) << 16),
            (96_000u32, (u16::MAX as u32) << 16),
        ] {
            let mut rec = DirectStreamRecorder::with_capacity_limit(4096);
            rec.configure_audio_params(sr_hz, 2, 16);
            rec.configure_stream_geometry(0, 0, true);
            rec.start_recording(StreamContainerFormat::FragmentedMp4);
            assert!(rec.ingest_stream_segment(b"OPUS_AUDIO_PKT"));
            let mp4 = rec.stop_and_finalize();

            let opus_pos = find_subslice(&mp4, b"Opus").expect("Opus box missing in MP4 moov");
            let sr_bytes = &mp4[opus_pos + 28..opus_pos + 32];
            let encoded_sr = u32::from_be_bytes([sr_bytes[0], sr_bytes[1], sr_bytes[2], sr_bytes[3]]);
            assert_ne!(encoded_sr, 0, "samplerate must never wrap to 0 for {} Hz", sr_hz);
            assert_ne!(
                encoded_sr,
                30_464u32 << 16,
                "samplerate must never wrap to 30464<<16 for {} Hz",
                sr_hz
            );
            assert_eq!(encoded_sr, expected_fixed_16_16, "unexpected 16.16 samplerate for {} Hz", sr_hz);
        }
    }

    #[test]
    fn test_ebml_multi_cluster_timestamps_and_rollback_exact_structure() {
        let mut rec = DirectStreamRecorder::with_capacity_limit(1024 * 1024);
        rec.start_recording(StreamContainerFormat::MatroskaMkvLossless);
        // Cluster 0: base=100, second packet at 10_100 (rel=+10_000)
        assert!(rec.ingest_timed_packet(b"PKT_0", 100, 100, true));
        assert!(rec.ingest_timed_packet(b"PKT_1", 10_100, 10_100, false));
        // Cluster 1: jump > i16::MAX (> 40_000 ms) forces new cluster at base=45_000
        assert!(rec.ingest_timed_packet(b"PKT_2_JUMP", 45_000, 45_000, true));
        assert!(rec.ingest_timed_packet(b"PKT_3_CONT", 50_000, 50_000, false));
        // Cluster 2: timestamp rollback < 45_000 forces new cluster at base=12_345
        assert!(rec.ingest_timed_packet(b"PKT_4_ROLLBACK", 12_345, 12_345, true));
        // Cluster 3: another > 40_000 jump to base=90_000
        assert!(rec.ingest_timed_packet(b"PKT_5_HIGH", 90_000, 90_000, false));
        let data = rec.stop_and_finalize();

        // Parse top-level EBML + Segment
        assert_eq!(&data[0..4], &[0x1A, 0x45, 0xDF, 0xA3]);
        let (ebml_len, ebml_w) = decode_ebml_vint_size(&data[4..]);
        let seg_off = 4 + ebml_w + (ebml_len as usize);
        assert_eq!(&data[seg_off..seg_off + 4], &[0x18, 0x53, 0x80, 0x67]);
        let (seg_len, seg_w) = decode_ebml_vint_size(&data[seg_off + 4..]);
        let seg_body_start = seg_off + 4 + seg_w;
        assert_eq!(seg_body_start + (seg_len as usize), data.len());

        // Walk all children of Segment: Info, Tracks, then 4 Clusters
        let mut pos = seg_body_start;
        // Skip Info (0x1549A966)
        assert_eq!(&data[pos..pos + 4], &[0x15, 0x49, 0xA9, 0x66]);
        let (info_len, info_w) = decode_ebml_vint_size(&data[pos + 4..]);
        pos += 4 + info_w + (info_len as usize);
        // Skip Tracks (0x1654AE6B)
        assert_eq!(&data[pos..pos + 4], &[0x16, 0x54, 0xAE, 0x6B]);
        let (tracks_len, tracks_w) = decode_ebml_vint_size(&data[pos + 4..]);
        pos += 4 + tracks_w + (tracks_len as usize);

        let mut cluster_timestamps: Vec<u64> = Vec::new();
        let mut extracted_blocks: Vec<(u64, bool, Vec<u8>)> = Vec::new();
        while pos < data.len() {
            assert_eq!(&data[pos..pos + 4], &[0x1F, 0x43, 0xB6, 0x75]);
            let (cl_len, cl_w) = decode_ebml_vint_size(&data[pos + 4..]);
            let cl_start = pos + 4 + cl_w;
            let cl_end = cl_start + (cl_len as usize);
            assert!(cl_end <= data.len());

            // First element in cluster must be Timestamp (0xE7)
            let mut cpos = cl_start;
            assert_eq!(data[cpos], 0xE7);
            let (ts_len, ts_w) = decode_ebml_vint_size(&data[cpos + 1..]);
            cpos += 1 + ts_w;
            let mut base_ts = 0u64;
            for &b in &data[cpos..cpos + (ts_len as usize)] {
                base_ts = (base_ts << 8) | (b as u64);
            }
            cpos += ts_len as usize;
            cluster_timestamps.push(base_ts);

            while cpos < cl_end {
                assert_eq!(data[cpos], 0xA3); // SimpleBlock
                let (sb_len, sb_w) = decode_ebml_vint_size(&data[cpos + 1..]);
                let sb_start = cpos + 1 + sb_w;
                let sb_end = sb_start + (sb_len as usize);
                assert!(sb_end <= cl_end);
                assert_eq!(data[sb_start], 0x81); // Track 1
                let rel_ts = i16::from_be_bytes([data[sb_start + 1], data[sb_start + 2]]);
                let is_kf = (data[sb_start + 3] & 0x80) != 0;
                let payload = data[sb_start + 4..sb_end].to_vec();
                extracted_blocks.push((base_ts + (rel_ts as u64), is_kf, payload));
                cpos = sb_end;
            }
            assert_eq!(cpos, cl_end);
            pos = cl_end;
        }
        assert_eq!(pos, data.len());
        assert_eq!(cluster_timestamps, vec![100, 45_000, 12_345, 90_000]);
        assert_eq!(extracted_blocks.len(), 6);
        assert_eq!(extracted_blocks[0], (100, true, b"PKT_0".to_vec()));
        assert_eq!(extracted_blocks[1], (10_100, false, b"PKT_1".to_vec()));
        assert_eq!(extracted_blocks[2], (45_000, true, b"PKT_2_JUMP".to_vec()));
        assert_eq!(extracted_blocks[3], (50_000, false, b"PKT_3_CONT".to_vec()));
        assert_eq!(
            extracted_blocks[4],
            (12_345, true, b"PKT_4_ROLLBACK".to_vec())
        );
        assert_eq!(extracted_blocks[5], (90_000, false, b"PKT_5_HIGH".to_vec()));
    }

    #[test]
    fn test_mp4_2048_samples_with_ctts_structural_box_tree_validation() {
        const SAMPLE_COUNT: usize = 2_048;
        let mut rec = DirectStreamRecorder::with_capacity_limit(1024 * 1024);
        rec.configure_stream_geometry(1920, 1080, false);
        rec.start_recording(StreamContainerFormat::FragmentedMp4);

        let mut expected_mdat = Vec::with_capacity(SAMPLE_COUNT * 16);
        for i in 0..SAMPLE_COUNT {
            let dts = (i as u64) * 33;
            // Periodic B-frame reordering producing both positive and zero/negative PTS-DTS offsets
            let pts = match i % 4 {
                0 => dts + 66,
                1 => dts.saturating_sub(33),
                2 => dts + 33,
                _ => dts,
            };
            let pkt_len = 8 + (i % 13);
            let pkt = vec![(i & 0xFF) as u8; pkt_len];
            expected_mdat.extend_from_slice(&pkt);
            assert!(rec.ingest_timed_packet(&pkt, pts, dts, i % 60 == 0));
        }

        let mp4 = rec.stop_and_finalize();

        fn parse_boxes(slice: &[u8]) -> Vec<([u8; 4], usize, usize)> {
            let mut pos = 0usize;
            let mut boxes = Vec::new();
            while pos < slice.len() {
                assert!(pos + 8 <= slice.len(), "truncated box header at {}", pos);
                let sz = u32::from_be_bytes([
                    slice[pos],
                    slice[pos + 1],
                    slice[pos + 2],
                    slice[pos + 3],
                ]) as usize;
                assert!(sz >= 8 && pos + sz <= slice.len(), "invalid box size {} at {}", sz, pos);
                let mut fourcc = [0u8; 4];
                fourcc.copy_from_slice(&slice[pos + 4..pos + 8]);
                boxes.push((fourcc, pos, sz));
                pos += sz;
            }
            assert_eq!(pos, slice.len(), "container boxes must tile parent exactly");
            boxes
        }

        let top = parse_boxes(&mp4);
        assert_eq!(top.len(), 3);
        assert_eq!(&top[0].0, b"ftyp");
        assert_eq!(&top[1].0, b"mdat");
        assert_eq!(&top[2].0, b"moov");

        let mdat_payload_offset = top[1].1 + 8;
        assert_eq!(&mp4[mdat_payload_offset..top[1].1 + top[1].2], expected_mdat.as_slice());

        // Recursively validate moov -> mvhd + trak -> tkhd + mdia -> mdhd + hdlr + minf -> vmhd + dinf + stbl
        let moov_body = &mp4[top[2].1 + 8..top[2].1 + top[2].2];
        let moov_children = parse_boxes(moov_body);
        assert_eq!(moov_children.len(), 2);
        assert_eq!(&moov_children[0].0, b"mvhd");
        assert_eq!(&moov_children[1].0, b"trak");

        let trak_body = &moov_body[moov_children[1].1 + 8..moov_children[1].1 + moov_children[1].2];
        let trak_children = parse_boxes(trak_body);
        assert_eq!(trak_children.len(), 2);
        assert_eq!(&trak_children[0].0, b"tkhd");
        assert_eq!(&trak_children[1].0, b"mdia");

        let mdia_body = &trak_body[trak_children[1].1 + 8..trak_children[1].1 + trak_children[1].2];
        let mdia_children = parse_boxes(mdia_body);
        assert_eq!(mdia_children.len(), 3);
        assert_eq!(&mdia_children[0].0, b"mdhd");
        assert_eq!(&mdia_children[1].0, b"hdlr");
        assert_eq!(&mdia_children[2].0, b"minf");

        let minf_body = &mdia_body[mdia_children[2].1 + 8..mdia_children[2].1 + mdia_children[2].2];
        let minf_children = parse_boxes(minf_body);
        assert_eq!(minf_children.len(), 3);
        assert_eq!(&minf_children[0].0, b"vmhd");
        assert_eq!(&minf_children[1].0, b"dinf");
        assert_eq!(&minf_children[2].0, b"stbl");

        let dinf_body = &minf_body[minf_children[1].1 + 8..minf_children[1].1 + minf_children[1].2];
        let dinf_children = parse_boxes(dinf_body);
        assert_eq!(dinf_children.len(), 1);
        assert_eq!(&dinf_children[0].0, b"dref");

        let stbl_body = &minf_body[minf_children[2].1 + 8..minf_children[2].1 + minf_children[2].2];
        let stbl_children = parse_boxes(stbl_body);
        let stbl_types: Vec<[u8; 4]> = stbl_children.iter().map(|b| b.0).collect();
        assert_eq!(
            stbl_types,
            vec![*b"stsd", *b"stts", *b"ctts", *b"stsc", *b"stsz", *b"stco"]
        );

        // Verify stsz entry count == 2048 and exact byte size
        let stsz_slice = &stbl_body[stbl_children[4].1..stbl_children[4].1 + stbl_children[4].2];
        let stsz_count = u32::from_be_bytes([
            stsz_slice[16],
            stsz_slice[17],
            stsz_slice[18],
            stsz_slice[19],
        ]) as usize;
        assert_eq!(stsz_count, SAMPLE_COUNT);
        assert_eq!(stsz_slice.len(), 20 + SAMPLE_COUNT * 4);

        // Verify stco chunk offset equals mdat_payload_offset
        let stco_slice = &stbl_body[stbl_children[5].1..stbl_children[5].1 + stbl_children[5].2];
        let chunk_offset = u32::from_be_bytes([
            stco_slice[16],
            stco_slice[17],
            stco_slice[18],
            stco_slice[19],
        ]) as usize;
        assert_eq!(chunk_offset, mdat_payload_offset);
    }

    #[test]
    fn regression_bframe_reordered_pts_tracks_min_pts_for_duration() {
        let path = temp_test_file("bframe_duration.mp4");
        let _ = std::fs::remove_file(&path);
        let mut rec = DirectStreamRecorder::new();
        rec.start_file_recording(&path, StreamContainerFormat::FragmentedMp4, 1280, 720, false)
            .expect("start mp4");
        // IDR arrives first with PTS=66, followed by B-frame with PTS=33, then P-frame with PTS=132
        assert!(rec.ingest_timed_packet(b"IDR", 66, 0, true));
        assert!(rec.ingest_timed_packet(b"BFRAME", 33, 33, false));
        assert!(rec.ingest_timed_packet(b"PFRAME", 132, 66, false));
        let summary = rec.stop_and_finalize_file().expect("finalize");
        let _ = std::fs::remove_file(&path);
        assert_eq!(summary.duration_ms, (132 - 33) + DEFAULT_FRAME_STEP_MS);
    }
}
