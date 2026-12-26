//! Real-Time Local Live Captions Frontend (16 kHz PCM Voice Activity Detection,
//! Circular Transcript Segment Buffer, Live Overlay Slicing, and `.srt`/`.txt` Exporters).

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fmt::Write as _;

/// Standard sample rate (Hz) expected by local Whisper/ASR speech recognition models.
pub const VAD_SAMPLE_RATE_HZ: u32 = 16_000;

/// Default circular buffer capacity (number of retained caption segments).
pub const DEFAULT_CAPTION_BUFFER_CAPACITY: usize = 500;

/// Local on-device speech recognition model footprint tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum CaptionModelSize {
    Tiny,
    #[default]
    Base,
    Small,
    Medium,
}

impl CaptionModelSize {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Tiny => "tiny",
            Self::Base => "base",
            Self::Small => "small",
            Self::Medium => "medium",
        }
    }

    /// Approximate RAM/VRAM footprint in MiB for the quantized local ASR model.
    pub const fn approx_memory_mib(&self) -> u32 {
        match self {
            Self::Tiny => 75,
            Self::Base => 145,
            Self::Small => 465,
            Self::Medium => 1_500,
        }
    }
}

/// Configuration for local real-time Live Captions & OLED overlay presentation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveCaptionsConfig {
    pub enabled: bool,
    /// Source spoken language ISO code (e.g. `"auto"`, `"en"`, `"fr"`).
    pub language: String,
    pub model_size: CaptionModelSize,
    /// Optional target language for live translation (`None` = original language only).
    pub translate_target_lang: Option<String>,
    /// Overlay font size in pixels (`12..=72`).
    pub font_size_px: u32,
    /// OLED overlay pill background opacity percentage (`0..=100`).
    pub bg_opacity_pct: u8,
    /// Maximum number of caption lines shown simultaneously (`1..=8`).
    pub max_lines: u8,
}

impl Default for LiveCaptionsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            language: "auto".into(),
            model_size: CaptionModelSize::Base,
            translate_target_lang: None,
            font_size_px: 22,
            bg_opacity_pct: 85,
            max_lines: 3,
        }
    }
}

impl LiveCaptionsConfig {
    /// Returns a clamped copy with safe UI bounds.
    pub fn sanitized(mut self) -> Self {
        let trimmed_lang = self.language.trim();
        if trimmed_lang.is_empty() {
            self.language = "auto".into();
        } else if trimmed_lang.len() != self.language.len() {
            self.language = trimmed_lang.to_string();
        }
        self.font_size_px = self.font_size_px.clamp(12, 72);
        self.bg_opacity_pct = self.bg_opacity_pct.min(100);
        self.max_lines = self.max_lines.clamp(1, 8);
        self.translate_target_lang = self.translate_target_lang.and_then(|lang| {
            let t = lang.trim();
            if t.is_empty() {
                None
            } else if t.len() == lang.len() {
                Some(lang)
            } else {
                Some(t.to_string())
            }
        });
        self
    }
}

/// A single recognized (and optionally translated) live caption segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptionSegment {
    pub index: u64,
    pub start_ms: u64,
    pub end_ms: u64,
    pub text: String,
    pub translated_text: Option<String>,
}

impl CaptionSegment {
    /// Returns the translated text when present and non-empty, otherwise the original transcript.
    pub fn display_text(&self) -> &str {
        self.translated_text
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.text)
    }
}

/// Decision emitted by [`VoiceActivityDetector`] for a single 16 kHz PCM frame.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct VadFrameDecision {
    pub is_speech: bool,
    pub rms: f32,
    pub db_fs: f32,
    pub speech_started: bool,
    pub speech_ended: bool,
}

/// Lightweight pure-Rust RMS-energy Voice Activity Detector (VAD) tuned for 16 kHz mono float32 PCM.
#[derive(Debug, Clone)]
pub struct VoiceActivityDetector {
    sample_rate_hz: u32,
    energy_threshold_rms: f32,
    hangover_frames: usize,
    min_speech_frames: usize,
    speech_active: bool,
    consecutive_above: usize,
    hangover_remaining: usize,
    last_rms: f32,
    last_db_fs: f32,
}

impl Default for VoiceActivityDetector {
    fn default() -> Self {
        Self::new(VAD_SAMPLE_RATE_HZ, 0.015)
    }
}

impl VoiceActivityDetector {
    pub fn new(sample_rate_hz: u32, energy_threshold_rms: f32) -> Self {
        let safe_sr = sample_rate_hz.clamp(8_000, 48_000);
        let safe_thresh = if energy_threshold_rms.is_finite() {
            energy_threshold_rms.clamp(1e-5, 0.95)
        } else {
            0.015
        };
        Self {
            sample_rate_hz: safe_sr,
            energy_threshold_rms: safe_thresh,
            hangover_frames: 8,
            min_speech_frames: 1,
            speech_active: false,
            consecutive_above: 0,
            hangover_remaining: 0,
            last_rms: 0.0,
            last_db_fs: -120.0,
        }
    }

    pub fn with_hangover_frames(mut self, frames: usize) -> Self {
        self.hangover_frames = frames;
        self
    }

    pub fn with_min_speech_frames(mut self, frames: usize) -> Self {
        self.min_speech_frames = frames.max(1);
        self
    }

    pub fn sample_rate_hz(&self) -> u32 {
        self.sample_rate_hz
    }

    pub fn energy_threshold_rms(&self) -> f32 {
        self.energy_threshold_rms
    }

    pub fn set_energy_threshold_rms(&mut self, threshold_rms: f32) {
        if threshold_rms.is_finite() {
            self.energy_threshold_rms = threshold_rms.clamp(1e-5, 0.95);
        }
    }

    /// Computes sanitized Root-Mean-Square (RMS) energy of a mono float32 PCM frame.
    pub fn compute_rms(pcm_mono: &[f32]) -> f32 {
        if pcm_mono.is_empty() {
            return 0.0;
        }
        let mut sum_sq = 0.0_f64;
        for &sample in pcm_mono {
            if sample.is_finite() {
                let s = sample as f64;
                sum_sq += s * s;
            }
        }
        let rms = (sum_sq / (pcm_mono.len() as f64)).sqrt() as f32;
        if rms.is_finite() {
            rms
        } else {
            0.0
        }
    }

    /// Evaluates one 16 kHz mono float32 PCM frame and updates speech/hangover state.
    pub fn process_frame(&mut self, pcm_16khz_mono: &[f32]) -> VadFrameDecision {
        let rms = Self::compute_rms(pcm_16khz_mono);
        let db_fs = if rms > 1e-6 {
            20.0 * rms.log10()
        } else {
            -120.0
        };
        self.last_rms = rms;
        self.last_db_fs = db_fs;

        let was_active = self.speech_active;
        if rms >= self.energy_threshold_rms {
            self.consecutive_above = self.consecutive_above.saturating_add(1);
            if self.consecutive_above >= self.min_speech_frames {
                self.speech_active = true;
                self.hangover_remaining = self.hangover_frames;
            }
        } else {
            self.consecutive_above = 0;
            if self.speech_active {
                if self.hangover_remaining > 0 {
                    self.hangover_remaining -= 1;
                } else {
                    self.speech_active = false;
                }
            }
        }

        VadFrameDecision {
            is_speech: self.speech_active,
            rms,
            db_fs,
            speech_started: !was_active && self.speech_active,
            speech_ended: was_active && !self.speech_active,
        }
    }

    /// Convenience helper returning `true` when the processed frame is classified as speech.
    pub fn is_speech_frame(&mut self, pcm_16khz_mono: &[f32]) -> bool {
        self.process_frame(pcm_16khz_mono).is_speech
    }

    pub fn is_speech_active(&self) -> bool {
        self.speech_active
    }

    pub fn last_rms(&self) -> f32 {
        self.last_rms
    }

    pub fn last_db_fs(&self) -> f32 {
        self.last_db_fs
    }

    pub fn reset(&mut self) {
        self.speech_active = false;
        self.consecutive_above = 0;
        self.hangover_remaining = 0;
        self.last_rms = 0.0;
        self.last_db_fs = -120.0;
    }
}

const MIN_SRC_SAMPLE_RATE_HZ: u32 = 8_000;
const MAX_SRC_SAMPLE_RATE_HZ: u32 = 384_000;
const MAX_DOWNSAMPLED_MONO_FRAMES: usize = (VAD_SAMPLE_RATE_HZ as usize) * 600; // 10 min cap (~38 MiB)

#[inline]
fn stereo_frame_to_mono(frame: [f32; 2]) -> f32 {
    let l = if frame[0].is_finite() {
        frame[0] as f64
    } else {
        0.0
    };
    let r = if frame[1].is_finite() {
        frame[1] as f64
    } else {
        0.0
    };
    let mono = (0.5 * (l + r)) as f32;
    if mono.is_finite() {
        mono
    } else {
        0.0
    }
}

/// Mixes interleaved stereo PCM at `src_sample_rate_hz` down to 16 kHz mono float32 PCM
/// using linear interpolation suitable for feeding [`VoiceActivityDetector`] / local ASR.
pub fn downsample_interleaved_stereo_to_16khz_mono(
    pcm_stereo: &[f32],
    src_sample_rate_hz: u32,
) -> Vec<f32> {
    let chunks = pcm_stereo.as_chunks::<2>().0;
    let stereo_frames = chunks.len();
    if stereo_frames == 0
        || !(MIN_SRC_SAMPLE_RATE_HZ..=MAX_SRC_SAMPLE_RATE_HZ).contains(&src_sample_rate_hz)
    {
        return Vec::new();
    }

    if src_sample_rate_hz == VAD_SAMPLE_RATE_HZ {
        let out_len = stereo_frames.min(MAX_DOWNSAMPLED_MONO_FRAMES);
        let mut out = Vec::with_capacity(out_len);
        for &frame in &chunks[..out_len] {
            out.push(stereo_frame_to_mono(frame));
        }
        return out;
    }

    // Exact integer downsampling fast path (e.g., 48 kHz -> 16 kHz = 3:1, 32 kHz -> 16 kHz = 2:1)
    // with a symmetric triangular (Bartlett) anti-aliasing low-pass FIR filter before decimation
    // so energy above the 8 kHz Nyquist limit does not alias into the speech band.
    if src_sample_rate_hz.is_multiple_of(VAD_SAMPLE_RATE_HZ) {
        let step = (src_sample_rate_hz / VAD_SAMPLE_RATE_HZ) as usize;
        let out_len = (stereo_frames / step).min(MAX_DOWNSAMPLED_MONO_FRAMES);
        let mut out = Vec::with_capacity(out_len);
        let radius = step.saturating_sub(1);
        for i in 0..out_len {
            let center = i * step + step / 2;
            let win_start = center.saturating_sub(radius);
            let win_end = (center + radius).min(stereo_frames - 1);
            let mut acc = 0.0f64;
            let mut weight_sum = 0.0f64;
            for (idx, &frame) in chunks[win_start..=win_end].iter().enumerate() {
                let abs_idx = win_start + idx;
                let dist = abs_idx.abs_diff(center);
                let w = (step.saturating_sub(dist)) as f64;
                acc += (stereo_frame_to_mono(frame) as f64) * w;
                weight_sum += w;
            }
            let filtered = if weight_sum > 0.0 {
                (acc / weight_sum) as f32
            } else {
                0.0
            };
            out.push(if filtered.is_finite() { filtered } else { 0.0 });
        }
        return out;
    }

    // General rational resampling directly from interleaved stereo without an intermediate mono Vec
    let ratio = (src_sample_rate_hz as f64) / (VAD_SAMPLE_RATE_HZ as f64);
    let raw_out_len = ((stereo_frames as f64) / ratio).floor();
    if !raw_out_len.is_finite() || raw_out_len <= 0.0 {
        return Vec::new();
    }
    let out_len = (raw_out_len as usize).min(MAX_DOWNSAMPLED_MONO_FRAMES);
    let last_idx = stereo_frames - 1;
    let mut out = Vec::with_capacity(out_len);
    for i in 0..out_len {
        let src_pos = (i as f64) * ratio;
        let idx = src_pos as usize;
        let frac = src_pos - (idx as f64);
        let idx0 = idx.min(last_idx);
        let idx1 = (idx + 1).min(last_idx);
        let s0 = stereo_frame_to_mono(chunks[idx0]) as f64;
        let s1 = if idx1 == idx0 {
            s0
        } else {
            stereo_frame_to_mono(chunks[idx1]) as f64
        };
        let interpolated = (s0 + (s1 - s0) * frac) as f32;
        out.push(if interpolated.is_finite() {
            interpolated
        } else {
            0.0
        });
    }
    out
}

static EMPTY_CAPTION_SEGMENT: CaptionSegment = CaptionSegment {
    index: 0,
    start_ms: 0,
    end_ms: 0,
    text: String::new(),
    translated_text: None,
};

/// Real-time Live Captions engine combining [`LiveCaptionsConfig`], [`VoiceActivityDetector`],
/// a bounded circular buffer of [`CaptionSegment`] entries, and `.srt`/`.txt` exporters.
#[derive(Debug, Clone)]
pub struct LiveCaptionsEngine {
    pub config: LiveCaptionsConfig,
    pub vad: VoiceActivityDetector,
    segments: VecDeque<CaptionSegment>,
    max_segments: usize,
    next_index: u64,
}

impl Default for LiveCaptionsEngine {
    fn default() -> Self {
        Self::new(LiveCaptionsConfig::default(), DEFAULT_CAPTION_BUFFER_CAPACITY)
    }
}

impl LiveCaptionsEngine {
    pub fn new(config: LiveCaptionsConfig, max_segments: usize) -> Self {
        let cap = max_segments.max(1);
        Self {
            config: config.sanitized(),
            vad: VoiceActivityDetector::default(),
            segments: VecDeque::new(),
            max_segments: cap,
            next_index: 1,
        }
    }

    /// Appends a recognized caption segment to the circular buffer, evicting the oldest segment
    /// once `max_segments` is reached.
    pub fn push_segment(
        &mut self,
        start_ms: u64,
        end_ms: u64,
        text: impl Into<String>,
        translated_text: Option<String>,
    ) -> &CaptionSegment {
        let index = self.next_index;
        self.next_index = self.next_index.saturating_add(1);

        if self.segments.len() >= self.max_segments {
            self.segments.pop_front();
        }
        let mut text_owned = text.into();
        let trimmed_text = text_owned.trim();
        if trimmed_text.len() != text_owned.len() {
            text_owned = trimmed_text.to_string();
        }
        let translated_clean = translated_text.and_then(|mut s| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.len() == s.len() {
                Some(s)
            } else {
                s = trimmed.to_string();
                Some(s)
            }
        });

        self.segments.push_back(CaptionSegment {
            index,
            start_ms,
            end_ms: end_ms.max(start_ms),
            text: text_owned,
            translated_text: translated_clean,
        });
        self.segments.back().unwrap_or(&EMPTY_CAPTION_SEGMENT)
    }

    /// Returns all currently buffered segments in chronological order.
    pub fn segments(&self) -> &VecDeque<CaptionSegment> {
        &self.segments
    }

    /// Returns up to `config.max_lines` most recent segments for the live OLED caption overlay.
    pub fn visible_lines(&self) -> Vec<&CaptionSegment> {
        let limit = (self.config.max_lines as usize).max(1);
        let skip = self.segments.len().saturating_sub(limit);
        self.segments.iter().skip(skip).collect()
    }

    pub fn len(&self) -> usize {
        self.segments.len()
    }

    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.max_segments
    }

    pub fn clear(&mut self) {
        self.segments.clear();
        self.segments.shrink_to_fit();
        self.next_index = 1;
        self.vad.reset();
    }

    /// Exports all buffered caption segments in standard SubRip (`.srt`) format.
    pub fn export_srt(&self) -> String {
        format_captions_as_srt(self.segments.iter())
    }

    /// Exports all buffered caption segments as a clean plain-text `.txt` transcript.
    pub fn export_txt(&self) -> String {
        format_captions_as_txt(self.segments.iter())
    }

    /// Exports all buffered caption segments as a timestamped `[HH:MM:SS] ...` `.txt` transcript.
    pub fn export_timestamped_txt(&self) -> String {
        let mut out = String::with_capacity(self.segments.len().saturating_mul(48));
        for seg in &self.segments {
            let text = seg.display_text().trim();
            if text.is_empty() {
                continue;
            }
            let h = seg.start_ms / 3_600_000;
            let m = (seg.start_ms % 3_600_000) / 60_000;
            let s = (seg.start_ms % 60_000) / 1_000;
            let _ = writeln!(out, "[{:02}:{:02}:{:02}] {}", h, m, s, text);
        }
        out
    }
}

fn write_srt_timestamp(out: &mut String, ms: u64) {
    crate::write_hms_ms_timestamp(out, ms, ',');
}

/// Formats an iterator of [`CaptionSegment`] references into a spec-compliant `.srt` document.
pub fn format_captions_as_srt<'a, I>(segments: I) -> String
where
    I: IntoIterator<Item = &'a CaptionSegment>,
{
    let iter = segments.into_iter();
    let (lower, _) = iter.size_hint();
    let mut out = String::with_capacity(lower.saturating_mul(64));
    let mut cue_num: u64 = 1;
    for seg in iter {
        let mut lines = seg
            .display_text()
            .lines()
            .map(|l| l.trim_end_matches('\r').trim_end())
            .filter(|l| !l.trim().is_empty());
        let Some(first_line) = lines.next() else {
            continue;
        };
        let _ = writeln!(out, "{}", cue_num);
        write_srt_timestamp(&mut out, seg.start_ms);
        out.push_str(" --> ");
        write_srt_timestamp(&mut out, seg.end_ms);
        out.push('\n');
        out.push_str(first_line.trim_start());
        for line in lines {
            out.push('\n');
            out.push_str(line);
        }
        out.push_str("\n\n");
        cue_num += 1;
    }
    out
}

/// Formats an iterator of [`CaptionSegment`] references into a clean newline-separated `.txt` transcript.
pub fn format_captions_as_txt<'a, I>(segments: I) -> String
where
    I: IntoIterator<Item = &'a CaptionSegment>,
{
    let iter = segments.into_iter();
    let (lower, _) = iter.size_hint();
    let mut out = String::with_capacity(lower.saturating_mul(40));
    for seg in iter {
        let body = seg.display_text().trim();
        if !body.is_empty() {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(body);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f32::consts::PI;

    #[test]
    fn test_vad_16khz_rms_speech_vs_silence_and_hangover() {
        let mut vad = VoiceActivityDetector::new(VAD_SAMPLE_RATE_HZ, 0.02).with_hangover_frames(2);
        let silence = vec![0.001f32; 480]; // 30 ms @ 16 kHz
        let d0 = vad.process_frame(&silence);
        assert!(!d0.is_speech);
        assert!(!d0.speech_started);

        // 30 ms voiced 300 Hz sine @ 0.25 peak (~0.177 RMS)
        let speech: Vec<f32> = (0..480)
            .map(|i| 0.25 * (2.0 * PI * 300.0 * (i as f32) / 16000.0).sin())
            .collect();
        let d1 = vad.process_frame(&speech);
        assert!(d1.is_speech);
        assert!(d1.speech_started);
        assert!(d1.rms > 0.15);

        // Hangover keeps speech active for 2 silent frames, then ends on 3rd
        assert!(vad.process_frame(&silence).is_speech);
        assert!(vad.process_frame(&silence).is_speech);
        let d_end = vad.process_frame(&silence);
        assert!(!d_end.is_speech);
        assert!(d_end.speech_ended);
    }

    #[test]
    fn test_circular_caption_buffer_and_srt_txt_exporters() {
        let cfg = LiveCaptionsConfig {
            enabled: true,
            language: "en".into(),
            model_size: CaptionModelSize::Small,
            translate_target_lang: Some("fr".into()),
            font_size_px: 24,
            bg_opacity_pct: 90,
            max_lines: 2,
        };
        let mut engine = LiveCaptionsEngine::new(cfg, 3);
        engine.push_segment(0, 1500, "Dropped oldest", None);
        engine.push_segment(2000, 4250, "Hello world", Some("Bonjour le monde".into()));
        engine.push_segment(5000, 7500, "Singularity live", Some("Singularity en direct".into()));
        engine.push_segment(8000, 10200, "Third retained", None);

        // Circular buffer retained only the 3 most recent segments
        assert_eq!(engine.len(), 3);
        assert_eq!(engine.segments().front().unwrap().start_ms, 2000);
        assert_eq!(engine.visible_lines().len(), 2);

        let srt = engine.export_srt();
        assert!(srt.contains("1\n00:00:02,000 --> 00:00:04,250\nBonjour le monde\n"));
        assert!(srt.contains("2\n00:00:05,000 --> 00:00:07,500\nSingularity en direct\n"));
        assert!(srt.contains("3\n00:00:08,000 --> 00:00:10,200\nThird retained\n"));
        assert!(!srt.contains("Dropped oldest"));

        let txt = engine.export_txt();
        assert_eq!(txt, "Bonjour le monde\nSingularity en direct\nThird retained");
    }

    #[test]
    fn test_downsample_48khz_stereo_to_16khz_mono() {
        // 480 stereo frames (10 ms @ 48 kHz) -> 160 mono frames (10 ms @ 16 kHz)
        let stereo = vec![0.5f32; 480 * 2];
        let mono_16k = downsample_interleaved_stereo_to_16khz_mono(&stereo, 48_000);
        assert_eq!(mono_16k.len(), 160);
        assert!((mono_16k[0] - 0.5).abs() < 1e-5);
    }

    #[test]
    fn test_downsample_rejects_out_of_range_sample_rates() {
        let stereo = vec![0.25f32; 64 * 2];
        assert!(downsample_interleaved_stereo_to_16khz_mono(&stereo, 0).is_empty());
        assert!(downsample_interleaved_stereo_to_16khz_mono(&stereo, 1).is_empty());
        assert!(downsample_interleaved_stereo_to_16khz_mono(&stereo, 7_999).is_empty());
        assert!(downsample_interleaved_stereo_to_16khz_mono(&stereo, 384_001).is_empty());

        // Valid boundaries (8 kHz upsample and 16 kHz passthrough)
        let up = downsample_interleaved_stereo_to_16khz_mono(&stereo, 8_000);
        assert_eq!(up.len(), 128);
        let pass = downsample_interleaved_stereo_to_16khz_mono(&stereo, 16_000);
        assert_eq!(pass.len(), 64);
    }

    #[test]
    fn test_downsample_extreme_f32_max_odd_buffers_and_srt_blank_lines_unicode() {
        // f32::MAX stereo pair and rational resampling must never overflow to Inf/NaN
        let extreme = vec![f32::MAX, f32::MAX, -f32::MAX, -f32::MAX, f32::NAN, f32::INFINITY, 0.5];
        for sr in [16_000u32, 44_100, 48_000] {
            let mono = downsample_interleaved_stereo_to_16khz_mono(&extreme, sr);
            for &s in &mono {
                assert!(s.is_finite(), "Non-finite downsampled sample at {sr} Hz: {s}");
            }
        }

        // Single odd sample returns empty cleanly without panic
        assert!(downsample_interleaved_stereo_to_16khz_mono(&[0.5], 48_000).is_empty());

        // VAD handles NaN/Inf and empty slices cleanly
        let mut vad = VoiceActivityDetector::default();
        let d = vad.process_frame(&[f32::NAN, f32::INFINITY, f32::NEG_INFINITY]);
        assert!(d.rms.is_finite() && d.db_fs.is_finite());

        // SRT export strips blank internal lines and preserves multibyte UTF-8 text
        let mut engine = LiveCaptionsEngine::new(LiveCaptionsConfig::default(), 4);
        let seg = engine.push_segment(100, 900, "  日本語テスト\r\n\r\n🔥 Deuxième ligne  ", None);
        assert_eq!(seg.index, 1);
        let srt = engine.export_srt();
        assert!(srt.contains("日本語テスト\n🔥 Deuxième ligne\n\n"));
        assert!(!srt.contains('\r'));
    }
}
