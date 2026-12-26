//! 10-Band Parametric Biquad Audio Equalizer, 600% Soft-Knee Volume Booster,
//! ITU-R BS.1770-4 / EBU R128 Loudness Normalizer, Dynamic Range Compressor,
//! Built-in Acoustic Presets, and Per-Tab Audio DSP Routing Manager in pure Rust.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::f64::consts::PI;

/// Center frequencies (Hz) for the 10 ISO octave bands in Singularity's audio engine.
pub const ISO_10_BAND_FREQUENCIES_HZ: [f64; 10] = [
    31.25, 62.5, 125.0, 250.0, 500.0, 1000.0, 2000.0, 4000.0, 8000.0, 16000.0,
];

/// Upper bound of the volume boost percentage (`600.0%` = `+15.56 dB`) guarded by the
/// hyperbolic tangent soft-knee brickwall limiter.
pub const MAX_VOLUME_BOOST_PERCENT: f64 = 600.0;

/// Standard EBU R128 / streaming integrated loudness target (`-14.0 LUFS`).
pub const LUFS_TARGET_STREAMING: f64 = -14.0;

/// Standard podcast / mobile spoken-word loudness target (`-16.0 LUFS`).
pub const LUFS_TARGET_PODCAST: f64 = -16.0;

/// Natural log of 10 divided by 20 for fast dB -> linear gain conversion via `.exp()`.
const DB_TO_LN_SCALE: f64 = std::f64::consts::LN_10 / 20.0;

/// Control-rate block size (stereo frames) for loudness & compressor gain updates (~0.67 ms @ 48 kHz).
const DSP_BLOCK_FRAMES: usize = 32;

/// Equalizer biquad processing block size (stereo frames) keeping filter state in registers.
const EQ_BLOCK_FRAMES: usize = 64;

#[inline]
fn db_to_linear(db: f64) -> f64 {
    if !db.is_finite() {
        return 1.0;
    }
    (db.clamp(-180.0, 60.0) * DB_TO_LN_SCALE).exp()
}

/// ITU-R BS.1770-4 absolute silence gate threshold (`-70.0 LUFS`).
const EBU_R128_ABSOLUTE_GATE_LUFS: f64 = -70.0;

/// Fixed number of inline energy sub-buckets spanning the 400 ms momentary loudness window.
const LOUDNESS_WINDOW_BUCKETS: usize = 64;

#[inline]
fn compute_smoothing_coeffs(
    attack_ms: f64,
    release_ms: f64,
    sample_rate_hz: f64,
) -> (f64, f64, f64, f64) {
    let safe_sr = sanitize_sample_rate(sample_rate_hz);
    let safe_attack_ms = clamp_finite(attack_ms, 0.1, 10_000.0, 10.0);
    let safe_release_ms = clamp_finite(release_ms, 0.1, 10_000.0, 150.0);
    let attack_coeff_sample = (-1.0 / ((safe_attack_ms / 1000.0) * safe_sr)).exp();
    let release_coeff_sample = (-1.0 / ((safe_release_ms / 1000.0) * safe_sr)).exp();
    let attack_coeff_full = attack_coeff_sample.powi(DSP_BLOCK_FRAMES as i32);
    let release_coeff_full = release_coeff_sample.powi(DSP_BLOCK_FRAMES as i32);
    (
        attack_coeff_sample,
        release_coeff_sample,
        attack_coeff_full,
        release_coeff_full,
    )
}

/// Configuration for a single parametric equalizer band.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ParametricBandConfig {
    pub center_freq_hz: f64,
    pub gain_db: f64,
    pub q_factor: f64,
}

/// Six built-in acoustic presets for the 10-band ISO parametric equalizer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum EqualizerPreset {
    #[default]
    Flat,
    EventHorizonSubBass,
    HarmanOverEar2018,
    VocalPodcast,
    Cinema,
    Gaming,
}

impl EqualizerPreset {
    /// Returns all 6 built-in presets in UI display order.
    pub const fn all() -> &'static [EqualizerPreset] {
        &[
            Self::Flat,
            Self::EventHorizonSubBass,
            Self::HarmanOverEar2018,
            Self::VocalPodcast,
            Self::Cinema,
            Self::Gaming,
        ]
    }

    /// Human-readable display label for the preset selector UI.
    pub const fn display_name(&self) -> &'static str {
        match self {
            Self::Flat => "Flat (Reference)",
            Self::EventHorizonSubBass => "Event Horizon Sub-Bass",
            Self::HarmanOverEar2018 => "Harman Over-Ear 2018",
            Self::VocalPodcast => "Vocal / Podcast",
            Self::Cinema => "Cinema",
            Self::Gaming => "Gaming",
        }
    }

    /// Returns the 10 ISO band gains in dB (`31.25 Hz` .. `16 kHz`) for this preset.
    pub const fn band_gains_db(&self) -> [f64; 10] {
        match self {
            Self::Flat => [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            Self::EventHorizonSubBass => [7.5, 6.0, 3.5, 1.0, -1.0, 0.0, 1.0, 2.0, 2.5, 3.0],
            Self::HarmanOverEar2018 => [4.5, 4.0, 2.0, 0.0, -0.5, 0.0, 2.0, 3.5, 1.5, 0.5],
            Self::VocalPodcast => [-4.0, -2.5, -1.0, 0.5, 1.5, 3.0, 4.0, 3.5, 1.0, -1.0],
            Self::Cinema => [5.0, 4.0, 2.0, 0.0, -1.5, 1.5, 2.5, 3.0, 2.5, 2.0],
            Self::Gaming => [1.5, 1.0, -1.0, -0.5, 0.5, 2.0, 4.5, 5.0, 3.5, 2.0],
        }
    }
}

/// Normalized Direct Form II Transposed Biquad Filter state.
#[derive(Debug, Clone, Copy, Default)]
struct BiquadFilter {
    b0: f64,
    b1: f64,
    b2: f64,
    a1: f64,
    a2: f64,
    z1_left: f64,
    z2_left: f64,
    z1_right: f64,
    z2_right: f64,
}

impl BiquadFilter {
    /// Computes peaking EQ biquad coefficients per Robert Bristow-Johnson's Audio EQ Cookbook,
    /// clamping center frequency strictly below Nyquist to guarantee filter stability.
    fn compute_coefficients(
        sample_rate_hz: f64,
        freq_hz: f64,
        gain_db: f64,
        q: f64,
    ) -> (f64, f64, f64, f64, f64) {
        let safe_sr = sanitize_sample_rate(sample_rate_hz);
        let nyquist_cap = (safe_sr * 0.45).max(100.0);
        let safe_freq = if freq_hz.is_finite() {
            freq_hz.clamp(20.0, nyquist_cap)
        } else {
            1000.0
        };
        let safe_gain = if gain_db.is_finite() {
            gain_db.clamp(-24.0, 24.0)
        } else {
            0.0
        };
        let safe_q = if q.is_finite() { q.clamp(0.2, 12.0) } else { 1.414 };

        let a = 10.0_f64.powf(safe_gain / 40.0);
        let omega = 2.0 * PI * (safe_freq / safe_sr);
        let sn = omega.sin();
        let cs = omega.cos();
        let alpha = sn / (2.0 * safe_q);

        let b0 = 1.0 + alpha * a;
        let b1 = -2.0 * cs;
        let b2 = 1.0 - alpha * a;
        let a0 = 1.0 + alpha / a;
        let a1 = -2.0 * cs;
        let a2 = 1.0 - alpha / a;
        if !a0.is_finite() || a0.abs() < 1e-12 {
            return (1.0, 0.0, 0.0, 0.0, 0.0);
        }

        (b0 / a0, b1 / a0, b2 / a0, a1 / a0, a2 / a0)
    }

    fn from_peaking_eq(sample_rate_hz: f64, freq_hz: f64, gain_db: f64, q: f64) -> Self {
        let (b0, b1, b2, a1, a2) = Self::compute_coefficients(sample_rate_hz, freq_hz, gain_db, q);
        Self {
            b0,
            b1,
            b2,
            a1,
            a2,
            z1_left: 0.0,
            z2_left: 0.0,
            z1_right: 0.0,
            z2_right: 0.0,
        }
    }

    /// ITU-R BS.1770-4 K-weighting Stage 1 (pre-filter acoustic head high-shelf, ~+4 dB @ 1682 Hz).
    fn k_weighting_stage1(sample_rate_hz: f64) -> Self {
        let sr = sanitize_sample_rate(sample_rate_hz);
        const F0: f64 = 1681.974450955533;
        const G_DB: f64 = 3.999843853973347;
        const Q: f64 = 0.7071752369554196;

        let k = (PI * F0 / sr).tan();
        let vh = 10.0_f64.powf(G_DB / 20.0);
        let vb = vh.powf(0.4996667741545416);
        let a0 = 1.0 + k / Q + k * k;
        if !a0.is_finite() || a0.abs() < 1e-12 {
            return Self {
                b0: 1.0,
                ..Self::default()
            };
        }

        Self {
            b0: (vh + vb * k / Q + k * k) / a0,
            b1: 2.0 * (k * k - vh) / a0,
            b2: (vh - vb * k / Q + k * k) / a0,
            a1: 2.0 * (k * k - 1.0) / a0,
            a2: (1.0 - k / Q + k * k) / a0,
            z1_left: 0.0,
            z2_left: 0.0,
            z1_right: 0.0,
            z2_right: 0.0,
        }
    }

    /// ITU-R BS.1770-4 K-weighting Stage 2 (Revised Low-frequency B-curve high-pass @ 38.14 Hz).
    fn k_weighting_stage2(sample_rate_hz: f64) -> Self {
        let sr = sanitize_sample_rate(sample_rate_hz);
        const F0: f64 = 38.13547087602444;
        const Q: f64 = 0.5003270373238773;

        let k = (PI * F0 / sr).tan();
        let a0 = 1.0 + k / Q + k * k;
        if !a0.is_finite() || a0.abs() < 1e-12 {
            return Self {
                b0: 1.0,
                ..Self::default()
            };
        }

        Self {
            b0: 1.0,
            b1: -2.0,
            b2: 1.0,
            a1: 2.0 * (k * k - 1.0) / a0,
            a2: (1.0 - k / Q + k * k) / a0,
            z1_left: 0.0,
            z2_left: 0.0,
            z1_right: 0.0,
            z2_right: 0.0,
        }
    }

    /// Updates biquad coefficients in-place while preserving delay registers to avoid clicks/pops.
    fn update_peaking_eq(&mut self, sample_rate_hz: f64, freq_hz: f64, gain_db: f64, q: f64) {
        let (b0, b1, b2, a1, a2) = Self::compute_coefficients(sample_rate_hz, freq_hz, gain_db, q);
        self.b0 = b0;
        self.b1 = b1;
        self.b2 = b2;
        self.a1 = a1;
        self.a2 = a2;
    }

    fn reset(&mut self) {
        self.z1_left = 0.0;
        self.z2_left = 0.0;
        self.z1_right = 0.0;
        self.z2_right = 0.0;
    }

    #[inline]
    fn is_unity_idle(&self) -> bool {
        (self.b0 - 1.0).abs() < 1e-12
            && (self.b1 - self.a1).abs() < 1e-12
            && (self.b2 - self.a2).abs() < 1e-12
            && self.z1_left == 0.0
            && self.z2_left == 0.0
            && self.z1_right == 0.0
            && self.z2_right == 0.0
    }

    #[inline]
    fn process_channel(samples: &mut [f64], c: [f64; 5], z1: &mut f64, z2: &mut f64) {
        let [b0, b1, b2, a1, a2] = c;
        if !z1.is_finite() || !z2.is_finite() {
            *z1 = 0.0;
            *z2 = 0.0;
        }
        let mut s1 = *z1;
        let mut s2 = *z2;
        for sample in samples.iter_mut() {
            let x = *sample;
            let y = b0 * x + s1;
            s1 = b1 * x - a1 * y + s2;
            s2 = b2 * x - a2 * y;
            *sample = y;
        }
        if s1.is_finite() && s2.is_finite() {
            *z1 = flush_denormal(s1);
            *z2 = flush_denormal(s2);
        } else {
            *z1 = 0.0;
            *z2 = 0.0;
            samples.fill(0.0);
        }
    }

    #[inline]
    fn process_stereo_block(&mut self, left: &mut [f64], right: &mut [f64]) {
        debug_assert_eq!(left.len(), right.len());
        let coeffs = [self.b0, self.b1, self.b2, self.a1, self.a2];
        Self::process_channel(left, coeffs, &mut self.z1_left, &mut self.z2_left);
        Self::process_channel(right, coeffs, &mut self.z1_right, &mut self.z2_right);
    }
}

#[inline]
fn clamp_finite(v: f64, min: f64, max: f64, default: f64) -> f64 {
    if v.is_finite() {
        v.clamp(min, max)
    } else {
        default
    }
}

#[inline]
fn sanitize_f32(v: f32) -> f64 {
    if v.is_finite() {
        v as f64
    } else {
        0.0
    }
}

#[inline]
fn select_block_coeff(
    decreasing: bool,
    n: usize,
    attack_sample: f64,
    release_sample: f64,
    attack_full: f64,
    release_full: f64,
) -> f64 {
    if decreasing {
        if n == DSP_BLOCK_FRAMES {
            attack_full
        } else {
            attack_sample.powi(n as i32)
        }
    } else if n == DSP_BLOCK_FRAMES {
        release_full
    } else {
        release_sample.powi(n as i32)
    }
}

#[inline]
fn apply_gain_ramp(
    block: &mut [[f32; 2]],
    orig_l: &[f64],
    orig_r: &[f64],
    prev_linear_gain: f64,
    next_linear_gain: f64,
) {
    if block.is_empty() {
        return;
    }
    let start_gain = if prev_linear_gain.is_finite() {
        prev_linear_gain
    } else {
        1.0
    };
    let end_gain = if next_linear_gain.is_finite() {
        next_linear_gain
    } else {
        1.0
    };
    let gain_step = (end_gain - start_gain) / (block.len() as f64);
    for (i, frame) in block.iter_mut().enumerate() {
        let linear_gain = start_gain + gain_step * ((i + 1) as f64);
        frame[0] = soft_clip_sample(orig_l[i] * linear_gain) as f32;
        frame[1] = soft_clip_sample(orig_r[i] * linear_gain) as f32;
    }
}

#[inline]
fn sanitize_sample_rate(sample_rate_hz: f64) -> f64 {
    if !sample_rate_hz.is_finite() || sample_rate_hz <= 0.0 {
        48000.0
    } else {
        sample_rate_hz.clamp(8000.0, 384000.0)
    }
}

#[inline]
fn flush_denormal(v: f64) -> f64 {
    if v.abs() < 1e-30 {
        0.0
    } else {
        v
    }
}

/// Smooth soft-knee brickwall limiter guaranteeing output strictly within `[-1.0, 1.0]`,
/// remaining transparent below `0.90` amplitude and smoothly saturating peaks up to `600%`
/// (`+15.6 dB`) boost using a C1-continuous Padé `[3/2]` rational approximation of `tanh`.
#[inline]
pub fn soft_clip_sample(x: f64) -> f64 {
    if !x.is_finite() {
        return 0.0;
    }
    let ax = x.abs();
    if ax <= 0.90 {
        return x;
    }
    let u = (ax - 0.90) * 10.0;
    let sat = if u >= 3.0 {
        1.0
    } else {
        let u2 = u * u;
        u * (27.0 + u2) / (27.0 + 9.0 * u2)
    };
    let mag = (0.90 + 0.10 * sat).min(1.0);
    mag.copysign(x)
}

/// 10-Band Parametric Equalizer and 0%–600% (`+15.6 dB`) Volume Boost DSP Processor.
#[derive(Debug, Clone)]
pub struct TenBandParametricEqualizer {
    sample_rate_hz: f64,
    bands: [ParametricBandConfig; 10],
    filters: [BiquadFilter; 10],
    volume_boost_percent: f64,
    enabled: bool,
}

impl Default for TenBandParametricEqualizer {
    fn default() -> Self {
        Self::new(48000.0)
    }
}

impl TenBandParametricEqualizer {
    pub fn new(sample_rate_hz: f64) -> Self {
        let safe_sr = sanitize_sample_rate(sample_rate_hz);
        let mut bands = [ParametricBandConfig {
            center_freq_hz: 1000.0,
            gain_db: 0.0,
            q_factor: 1.414,
        }; 10];
        let mut filters = [BiquadFilter::default(); 10];

        for (i, &freq) in ISO_10_BAND_FREQUENCIES_HZ.iter().enumerate() {
            bands[i].center_freq_hz = freq;
            filters[i] = BiquadFilter::from_peaking_eq(safe_sr, freq, 0.0, 1.414);
        }

        Self {
            sample_rate_hz: safe_sr,
            bands,
            filters,
            volume_boost_percent: 100.0,
            enabled: true,
        }
    }

    /// Clears all internal biquad delay registers (e.g. on track seek or stream switch).
    pub fn reset(&mut self) {
        for filter in &mut self.filters {
            filter.reset();
        }
    }

    /// Enables or bypasses the 10-band biquad EQ stage (volume boost & soft limiter remain active).
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Applies one of the 6 built-in acoustic [`EqualizerPreset`] curves smoothly in-place.
    pub fn apply_preset(&mut self, preset: EqualizerPreset) {
        let gains = preset.band_gains_db();
        for (idx, &gain_db) in gains.iter().enumerate() {
            self.set_band_gain_db(idx, gain_db, 1.414);
        }
    }

    /// Dynamically updates the DSP sample rate (Hz) and recalculates all 10 biquad filter
    /// coefficients for the new Nyquist frequency.
    pub fn set_sample_rate(&mut self, sample_rate_hz: u32) {
        let safe_sr = sanitize_sample_rate(sample_rate_hz as f64);
        if (self.sample_rate_hz - safe_sr).abs() < f64::EPSILON {
            return;
        }
        self.sample_rate_hz = safe_sr;
        for (i, filter) in self.filters.iter_mut().enumerate() {
            let band = self.bands[i];
            filter.update_peaking_eq(safe_sr, band.center_freq_hz, band.gain_db, band.q_factor);
            filter.reset();
        }
    }

    pub fn sample_rate_hz(&self) -> f64 {
        self.sample_rate_hz
    }

    /// Updates the gain (-24.0 dB to +24.0 dB) and Q-factor of one of the 10 bands (0..10).
    pub fn set_band_gain_db(&mut self, band_index: usize, gain_db: f64, q_factor: f64) {
        if band_index < 10 && gain_db.is_finite() && q_factor.is_finite() {
            let clamped_gain = gain_db.clamp(-24.0, 24.0);
            let clamped_q = q_factor.clamp(0.2, 12.0);
            self.bands[band_index].gain_db = clamped_gain;
            self.bands[band_index].q_factor = clamped_q;
            self.filters[band_index].update_peaking_eq(
                self.sample_rate_hz,
                self.bands[band_index].center_freq_hz,
                clamped_gain,
                clamped_q,
            );
        }
    }

    /// Sets the volume boost percentage (`0.0%` to `600.0%`, up to `+15.56 dB`).
    pub fn set_volume_boost_percent(&mut self, percent: f64) {
        if percent.is_finite() {
            self.volume_boost_percent = percent.clamp(0.0, MAX_VOLUME_BOOST_PERCENT);
        }
    }

    pub fn volume_boost_percent(&self) -> f64 {
        self.volume_boost_percent
    }

    /// Returns the equivalent volume boost gain in decibels (`-inf` at `0%`, `+15.56 dB` at `600%`).
    pub fn volume_boost_db(&self) -> f64 {
        if self.volume_boost_percent <= 0.0 {
            f64::NEG_INFINITY
        } else {
            20.0 * (self.volume_boost_percent / 100.0).log10()
        }
    }

    pub fn bands(&self) -> &[ParametricBandConfig; 10] {
        &self.bands
    }

    /// Processes an interleaved stereo float32 PCM buffer through all 10 biquad bands
    /// and applies the 0%–600% volume booster with a soft-knee limiter.
    /// Sanitizes any non-finite (`NaN`/`±Inf`) input samples to `0.0` so filter state is never poisoned.
    pub fn process_interleaved_stereo_pcm(&mut self, pcm_stereo: &mut [f32]) {
        let linear_gain = self.volume_boost_percent / 100.0;
        let (stereo_chunks, remainder) = pcm_stereo.as_chunks_mut::<2>();
        let any_active_band = self.enabled && self.filters.iter().any(|f| !f.is_unity_idle());

        if !any_active_band {
            for frame in stereo_chunks {
                frame[0] = soft_clip_sample(sanitize_f32(frame[0]) * linear_gain) as f32;
                frame[1] = soft_clip_sample(sanitize_f32(frame[1]) * linear_gain) as f32;
            }
        } else {
            let mut buf_l = [0.0f64; EQ_BLOCK_FRAMES];
            let mut buf_r = [0.0f64; EQ_BLOCK_FRAMES];

            for block in stereo_chunks.chunks_mut(EQ_BLOCK_FRAMES) {
                let n = block.len();
                for (i, frame) in block.iter().enumerate() {
                    buf_l[i] = sanitize_f32(frame[0]);
                    buf_r[i] = sanitize_f32(frame[1]);
                }

                let slice_l = &mut buf_l[..n];
                let slice_r = &mut buf_r[..n];
                for filter in &mut self.filters {
                    if !filter.is_unity_idle() {
                        filter.process_stereo_block(slice_l, slice_r);
                    }
                }

                for (i, frame) in block.iter_mut().enumerate() {
                    // Soft-knee saturation limiter above 0.90 amplitude to prevent harsh digital clipping up to 600% boost
                    frame[0] = soft_clip_sample(buf_l[i] * linear_gain) as f32;
                    frame[1] = soft_clip_sample(buf_r[i] * linear_gain) as f32;
                }
            }
        }

        // Sanitize trailing odd sample if buffer length is not a multiple of 2
        if let Some(last) = remainder.first_mut() {
            *last = soft_clip_sample(sanitize_f32(*last) * linear_gain) as f32;
        }
    }
}

// ============================================================================
// ITU-R BS.1770-4 / EBU R128 Sliding-Window Loudness Normalizer
// ============================================================================

/// Real-time ITU-R BS.1770-4 / EBU R128 Loudness Normalizer with 2-stage K-weighting,
/// 400 ms sliding momentary loudness window, `-70 LUFS` silence gate, and smoothed
/// attack/release makeup gain targeting `-14.0 LUFS` (streaming) or `-16.0 LUFS` (podcasts).
#[derive(Debug, Clone)]
pub struct LoudnessNormalizer {
    sample_rate_hz: f64,
    enabled: bool,
    target_lufs: f64,
    max_gain_db: f64,
    min_gain_db: f64,
    attack_ms: f64,
    release_ms: f64,
    attack_coeff_sample: f64,
    release_coeff_sample: f64,
    attack_coeff_full: f64,
    release_coeff_full: f64,
    stage1_pre: BiquadFilter,
    stage2_rlb: BiquadFilter,
    bucket_energies: [f64; LOUDNESS_WINDOW_BUCKETS],
    bucket_frames: [u32; LOUDNESS_WINDOW_BUCKETS],
    frames_per_bucket: u32,
    bucket_pos: usize,
    partial_energy: f64,
    partial_frames: u32,
    filled_frames: usize,
    running_energy_sum: f64,
    current_loudness_lufs: f64,
    current_gain_db: f64,
}

impl Default for LoudnessNormalizer {
    fn default() -> Self {
        Self::new(48000.0, LUFS_TARGET_STREAMING)
    }
}

impl LoudnessNormalizer {
    /// Creates a new EBU R128 loudness normalizer with a 400 ms sliding window.
    pub fn new(sample_rate_hz: f64, target_lufs: f64) -> Self {
        let safe_sr = sanitize_sample_rate(sample_rate_hz);
        let safe_target = clamp_finite(target_lufs, -36.0, -5.0, LUFS_TARGET_STREAMING);
        let window_frames = ((safe_sr * 0.400).round() as usize).max(1);
        let frames_per_bucket = (window_frames / LOUDNESS_WINDOW_BUCKETS).max(1) as u32;
        let attack_ms = 40.0;
        let release_ms = 250.0;
        let (attack_coeff_sample, release_coeff_sample, attack_coeff_full, release_coeff_full) =
            compute_smoothing_coeffs(attack_ms, release_ms, safe_sr);

        Self {
            sample_rate_hz: safe_sr,
            enabled: true,
            target_lufs: safe_target,
            max_gain_db: 18.0,
            min_gain_db: -24.0,
            attack_ms,
            release_ms,
            attack_coeff_sample,
            release_coeff_sample,
            attack_coeff_full,
            release_coeff_full,
            stage1_pre: BiquadFilter::k_weighting_stage1(safe_sr),
            stage2_rlb: BiquadFilter::k_weighting_stage2(safe_sr),
            bucket_energies: [0.0; LOUDNESS_WINDOW_BUCKETS],
            bucket_frames: [0; LOUDNESS_WINDOW_BUCKETS],
            frames_per_bucket,
            bucket_pos: 0,
            partial_energy: 0.0,
            partial_frames: 0,
            filled_frames: 0,
            running_energy_sum: 0.0,
            current_loudness_lufs: -120.0,
            current_gain_db: 0.0,
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Sets the target loudness in LUFS (e.g. `-14.0` for streaming or `-16.0` for podcasts).
    pub fn set_target_lufs(&mut self, target_lufs: f64) {
        if target_lufs.is_finite() {
            self.target_lufs = target_lufs.clamp(-36.0, -5.0);
        }
    }

    pub fn target_lufs(&self) -> f64 {
        self.target_lufs
    }

    /// Limits maximum positive makeup gain (dB) applied to quiet passages.
    pub fn set_max_gain_db(&mut self, max_gain_db: f64) {
        if max_gain_db.is_finite() {
            self.max_gain_db = max_gain_db.clamp(0.0, 24.0);
        }
    }

    pub fn max_gain_db(&self) -> f64 {
        self.max_gain_db
    }

    /// Updates sample rate, recomputes K-weighting biquads, and retunes the 400 ms sliding window
    /// without heap allocation.
    pub fn set_sample_rate(&mut self, sample_rate_hz: u32) {
        let safe_sr = sanitize_sample_rate(sample_rate_hz as f64);
        if (self.sample_rate_hz - safe_sr).abs() < f64::EPSILON {
            return;
        }
        self.sample_rate_hz = safe_sr;
        self.stage1_pre = BiquadFilter::k_weighting_stage1(safe_sr);
        self.stage2_rlb = BiquadFilter::k_weighting_stage2(safe_sr);
        let window_frames = ((safe_sr * 0.400).round() as usize).max(1);
        self.frames_per_bucket = (window_frames / LOUDNESS_WINDOW_BUCKETS).max(1) as u32;
        let (attack_coeff_sample, release_coeff_sample, attack_coeff_full, release_coeff_full) =
            compute_smoothing_coeffs(self.attack_ms, self.release_ms, safe_sr);
        self.attack_coeff_sample = attack_coeff_sample;
        self.release_coeff_sample = release_coeff_sample;
        self.attack_coeff_full = attack_coeff_full;
        self.release_coeff_full = release_coeff_full;
        self.reset();
    }

    pub fn sample_rate_hz(&self) -> f64 {
        self.sample_rate_hz
    }

    /// Clears K-weighting delay registers, sliding energy window, and smoothed gain state.
    pub fn reset(&mut self) {
        self.stage1_pre.reset();
        self.stage2_rlb.reset();
        self.bucket_energies.fill(0.0);
        self.bucket_frames.fill(0);
        self.bucket_pos = 0;
        self.partial_energy = 0.0;
        self.partial_frames = 0;
        self.filled_frames = 0;
        self.running_energy_sum = 0.0;
        self.current_loudness_lufs = -120.0;
        self.current_gain_db = 0.0;
    }

    /// Most recently measured K-weighted momentary loudness in LUFS.
    pub fn current_loudness_lufs(&self) -> f64 {
        self.current_loudness_lufs
    }

    /// Currently active smoothed makeup gain in decibels.
    pub fn current_gain_db(&self) -> f64 {
        self.current_gain_db
    }

    /// Measures K-weighted momentary loudness over a stereo buffer and applies smoothed
    /// EBU R128 normalization gain in-place when enabled.
    pub fn process_interleaved_stereo_pcm(&mut self, pcm_stereo: &mut [f32]) {
        if !self.enabled {
            return;
        }

        let frames_per_bucket = self.frames_per_bucket.max(1);

        let mut orig_l = [0.0f64; DSP_BLOCK_FRAMES];
        let mut orig_r = [0.0f64; DSP_BLOCK_FRAMES];
        let mut kw_l = [0.0f64; DSP_BLOCK_FRAMES];
        let mut kw_r = [0.0f64; DSP_BLOCK_FRAMES];
        let mut prev_linear_gain = db_to_linear(self.current_gain_db);
        let (stereo_chunks, remainder) = pcm_stereo.as_chunks_mut::<2>();

        for block in stereo_chunks.chunks_mut(DSP_BLOCK_FRAMES) {
            let n = block.len();
            for (i, frame) in block.iter().enumerate() {
                let l = sanitize_f32(frame[0]);
                let r = sanitize_f32(frame[1]);
                orig_l[i] = l;
                orig_r[i] = r;
                kw_l[i] = l;
                kw_r[i] = r;
            }

            // 1. ITU-R BS.1770-4 2-stage K-weighting (block-pipelined)
            self.stage1_pre
                .process_stereo_block(&mut kw_l[..n], &mut kw_r[..n]);
            self.stage2_rlb
                .process_stereo_block(&mut kw_l[..n], &mut kw_r[..n]);

            // 2. Fixed 64-bucket inline 400 ms mean-square energy ring buffer with exact resummation
            for i in 0..n {
                let raw_energy = kw_l[i] * kw_l[i] + kw_r[i] * kw_r[i];
                // Cap stereo K-weighted energy symmetrically at 32.0 (4.0^2 + 4.0^2, matching
                // DynamicRangeCompressor's +12 dBFS per-channel peak ceiling) so extreme finite
                // transients (e.g. f32::MAX) cannot wind up the 400 ms window and mute audio.
                let frame_energy = if raw_energy.is_finite() {
                    raw_energy.min(32.0)
                } else {
                    0.0
                };
                self.partial_energy += frame_energy;
                self.partial_frames += 1;
                if self.partial_frames >= frames_per_bucket {
                    let committed_energy = if self.partial_energy.is_finite() {
                        self.partial_energy
                    } else {
                        0.0
                    };
                    let committed_frames = self.partial_frames;
                    let evicted_energy = self.bucket_energies[self.bucket_pos];
                    let evicted_frames = self.bucket_frames[self.bucket_pos] as usize;
                    self.bucket_energies[self.bucket_pos] = committed_energy;
                    self.bucket_frames[self.bucket_pos] = committed_frames;
                    self.filled_frames = self
                        .filled_frames
                        .saturating_sub(evicted_frames)
                        .saturating_add(committed_frames as usize);
                    self.partial_energy = 0.0;
                    self.partial_frames = 0;
                    self.bucket_pos += 1;
                    if self.bucket_pos >= LOUDNESS_WINDOW_BUCKETS {
                        self.bucket_pos = 0;
                        self.running_energy_sum =
                            self.bucket_energies.iter().sum::<f64>().max(0.0);
                    } else {
                        self.running_energy_sum =
                            (self.running_energy_sum - evicted_energy + committed_energy).max(0.0);
                    }
                    if !self.running_energy_sum.is_finite() {
                        self.running_energy_sum = 0.0;
                    }
                }
            }

            // 3. Decimated control-rate loudness + smoothed makeup gain (1x per 32 frames)
            let total_frames = self.filled_frames + (self.partial_frames as usize);
            let mean_square = if total_frames > 0 {
                let total_e = (self.running_energy_sum + self.partial_energy).max(0.0);
                if total_e.is_finite() {
                    total_e / (total_frames as f64)
                } else {
                    0.0
                }
            } else {
                0.0
            };
            let measured_lufs = if mean_square > 1e-12 && mean_square.is_finite() {
                -0.691 + 10.0 * mean_square.log10()
            } else {
                -120.0
            };
            self.current_loudness_lufs = measured_lufs;

            let target_gain_db = if measured_lufs <= EBU_R128_ABSOLUTE_GATE_LUFS {
                0.0
            } else {
                (self.target_lufs - measured_lufs).clamp(self.min_gain_db, self.max_gain_db)
            };

            let coeff = select_block_coeff(
                target_gain_db < self.current_gain_db,
                n,
                self.attack_coeff_sample,
                self.release_coeff_sample,
                self.attack_coeff_full,
                self.release_coeff_full,
            );
            let next_gain_db = coeff * self.current_gain_db + (1.0 - coeff) * target_gain_db;
            self.current_gain_db = if next_gain_db.is_finite() {
                next_gain_db.clamp(self.min_gain_db, self.max_gain_db)
            } else {
                0.0
            };

            let next_linear_gain = db_to_linear(self.current_gain_db);
            apply_gain_ramp(block, &orig_l, &orig_r, prev_linear_gain, next_linear_gain);
            prev_linear_gain = next_linear_gain;
        }

        // Sanitize and scale trailing odd sample if buffer length is not a multiple of 2
        if let Some(last) = remainder.first_mut() {
            *last = soft_clip_sample(sanitize_f32(*last) * prev_linear_gain) as f32;
        }
    }
}

// ============================================================================
// Dynamic Range Compressor (Night Mode / Vocal Clarity)
// ============================================================================

/// Serializable configuration for the [`DynamicRangeCompressor`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CompressorConfig {
    pub enabled: bool,
    /// Compression threshold in dBFS (`-60.0..=0.0`).
    pub threshold_db: f64,
    /// Compression ratio (`1.0..=20.0`, e.g., `4.0` = 4:1).
    pub ratio: f64,
    /// Attack time constant in milliseconds (`0.5..=200.0`).
    pub attack_ms: f64,
    /// Release time constant in milliseconds (`10.0..=2000.0`).
    pub release_ms: f64,
    /// Post-compression makeup gain in dB (`-12.0..=24.0`).
    pub makeup_gain_db: f64,
    /// Soft-knee transition width in dB (`0.0..=24.0`).
    pub knee_db: f64,
}

impl Default for CompressorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold_db: -18.0,
            ratio: 4.0,
            attack_ms: 10.0,
            release_ms: 150.0,
            makeup_gain_db: 3.0,
            knee_db: 6.0,
        }
    }
}

impl CompressorConfig {
    /// Night Mode preset: tames loud explosions while lifting whispers for late-night listening.
    pub fn night_mode() -> Self {
        Self {
            enabled: true,
            threshold_db: -24.0,
            ratio: 6.0,
            attack_ms: 5.0,
            release_ms: 180.0,
            makeup_gain_db: 6.0,
            knee_db: 6.0,
        }
    }

    /// Vocal Clarity preset: gentle compression keeping speech intelligible above music/SFX.
    pub fn vocal_clarity() -> Self {
        Self {
            enabled: true,
            threshold_db: -20.0,
            ratio: 3.5,
            attack_ms: 8.0,
            release_ms: 120.0,
            makeup_gain_db: 3.5,
            knee_db: 4.0,
        }
    }

    /// Clamps all numeric fields to safe DSP ranges, replacing non-finite values with defaults.
    pub fn sanitized(self) -> Self {
        let def = Self::default();
        Self {
            enabled: self.enabled,
            threshold_db: clamp_finite(self.threshold_db, -60.0, 0.0, def.threshold_db),
            ratio: clamp_finite(self.ratio, 1.0, 20.0, def.ratio),
            attack_ms: clamp_finite(self.attack_ms, 0.5, 200.0, def.attack_ms),
            release_ms: clamp_finite(self.release_ms, 10.0, 2000.0, def.release_ms),
            makeup_gain_db: clamp_finite(self.makeup_gain_db, -12.0, 24.0, def.makeup_gain_db),
            knee_db: clamp_finite(self.knee_db, 0.0, 24.0, def.knee_db),
        }
    }
}

/// Stereo-linked feed-forward Dynamic Range Compressor (Night Mode & Vocal Clarity).
#[derive(Debug, Clone)]
pub struct DynamicRangeCompressor {
    sample_rate_hz: f64,
    config: CompressorConfig,
    attack_coeff_sample: f64,
    release_coeff_sample: f64,
    attack_coeff_full: f64,
    release_coeff_full: f64,
    smoothed_gain_reduction_db: f64,
}

impl Default for DynamicRangeCompressor {
    fn default() -> Self {
        Self::new(48000.0)
    }
}

impl DynamicRangeCompressor {
    pub fn new(sample_rate_hz: f64) -> Self {
        Self::with_config(sample_rate_hz, CompressorConfig::default())
    }

    pub fn with_config(sample_rate_hz: f64, config: CompressorConfig) -> Self {
        let safe_sr = sanitize_sample_rate(sample_rate_hz);
        let safe_cfg = config.sanitized();
        let (attack_coeff_sample, release_coeff_sample, attack_coeff_full, release_coeff_full) =
            compute_smoothing_coeffs(safe_cfg.attack_ms, safe_cfg.release_ms, safe_sr);
        Self {
            sample_rate_hz: safe_sr,
            config: safe_cfg,
            attack_coeff_sample,
            release_coeff_sample,
            attack_coeff_full,
            release_coeff_full,
            smoothed_gain_reduction_db: 0.0,
        }
    }

    #[inline]
    fn recompute_smoothing_coeffs(&mut self) {
        let (attack_coeff_sample, release_coeff_sample, attack_coeff_full, release_coeff_full) =
            compute_smoothing_coeffs(
                self.config.attack_ms,
                self.config.release_ms,
                self.sample_rate_hz,
            );
        self.attack_coeff_sample = attack_coeff_sample;
        self.release_coeff_sample = release_coeff_sample;
        self.attack_coeff_full = attack_coeff_full;
        self.release_coeff_full = release_coeff_full;
    }

    /// Creates a pre-configured Night Mode compressor.
    pub fn night_mode(sample_rate_hz: f64) -> Self {
        Self::with_config(sample_rate_hz, CompressorConfig::night_mode())
    }

    /// Creates a pre-configured Vocal Clarity compressor.
    pub fn vocal_clarity(sample_rate_hz: f64) -> Self {
        Self::with_config(sample_rate_hz, CompressorConfig::vocal_clarity())
    }

    pub fn config(&self) -> CompressorConfig {
        self.config
    }

    pub fn apply_config(&mut self, config: CompressorConfig) {
        self.config = config.sanitized();
        self.recompute_smoothing_coeffs();
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.config.enabled = enabled;
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn set_threshold_db(&mut self, threshold_db: f64) {
        if threshold_db.is_finite() {
            self.config.threshold_db = threshold_db.clamp(-60.0, 0.0);
        }
    }

    pub fn set_ratio(&mut self, ratio: f64) {
        if ratio.is_finite() {
            self.config.ratio = ratio.clamp(1.0, 20.0);
        }
    }

    pub fn set_attack_ms(&mut self, attack_ms: f64) {
        if attack_ms.is_finite() {
            self.config.attack_ms = attack_ms.clamp(0.5, 200.0);
            self.recompute_smoothing_coeffs();
        }
    }

    pub fn set_release_ms(&mut self, release_ms: f64) {
        if release_ms.is_finite() {
            self.config.release_ms = release_ms.clamp(10.0, 2000.0);
            self.recompute_smoothing_coeffs();
        }
    }

    pub fn set_makeup_gain_db(&mut self, makeup_gain_db: f64) {
        if makeup_gain_db.is_finite() {
            self.config.makeup_gain_db = makeup_gain_db.clamp(-12.0, 24.0);
        }
    }

    pub fn set_sample_rate(&mut self, sample_rate_hz: u32) {
        self.sample_rate_hz = sanitize_sample_rate(sample_rate_hz as f64);
        self.recompute_smoothing_coeffs();
    }

    pub fn sample_rate_hz(&self) -> f64 {
        self.sample_rate_hz
    }

    /// Returns the instantaneous smoothed gain reduction in dB (`<= 0.0`, e.g. `-8.5 dB`).
    pub fn last_gain_reduction_db(&self) -> f64 {
        self.smoothed_gain_reduction_db
    }

    pub fn reset(&mut self) {
        self.smoothed_gain_reduction_db = 0.0;
    }

    /// Processes interleaved stereo float32 PCM through the stereo-linked soft-knee compressor.
    pub fn process_interleaved_stereo_pcm(&mut self, pcm_stereo: &mut [f32]) {
        if !self.config.enabled {
            return;
        }

        let threshold = self.config.threshold_db;
        let inv_ratio_minus_one = (1.0 / self.config.ratio) - 1.0;
        let knee = self.config.knee_db;
        let half_knee = knee * 0.5;
        let inv_two_knee = if knee > 0.0 { 1.0 / (2.0 * knee) } else { 0.0 };
        let makeup = self.config.makeup_gain_db;

        let mut orig_l = [0.0f64; DSP_BLOCK_FRAMES];
        let mut orig_r = [0.0f64; DSP_BLOCK_FRAMES];
        let mut prev_linear_gain = db_to_linear(self.smoothed_gain_reduction_db + makeup);
        let (stereo_chunks, remainder) = pcm_stereo.as_chunks_mut::<2>();

        for block in stereo_chunks.chunks_mut(DSP_BLOCK_FRAMES) {
            let n = block.len();
            let mut peak = 0.0f64;
            for (i, frame) in block.iter().enumerate() {
                let l = sanitize_f32(frame[0]);
                let r = sanitize_f32(frame[1]);
                orig_l[i] = l;
                orig_r[i] = r;
                peak = peak.max(l.abs().max(r.abs()));
            }

            // Bound detector peak ceiling (+12 dBFS) so extreme finite transients (e.g. f32::MAX)
            // cannot wind up the gain-reduction envelope and mute subsequent normal audio.
            let clamped_peak = peak.min(4.0);
            let level_db = if clamped_peak > 1e-9 && clamped_peak.is_finite() {
                20.0 * clamped_peak.log10()
            } else {
                -180.0
            };

            // Static soft-knee gain reduction curve (<= 0.0 dB)
            let overshoot = level_db - threshold;
            let target_gr_db = if knee > 0.0 && overshoot > -half_knee && overshoot < half_knee {
                let x = overshoot + half_knee;
                inv_ratio_minus_one * (x * x) * inv_two_knee
            } else if overshoot >= half_knee {
                overshoot * inv_ratio_minus_one
            } else {
                0.0
            }
            .clamp(-48.0, 0.0);

            // Smooth gain reduction at control block rate (1x per 32 frames)
            let coeff = select_block_coeff(
                target_gr_db < self.smoothed_gain_reduction_db,
                n,
                self.attack_coeff_sample,
                self.release_coeff_sample,
                self.attack_coeff_full,
                self.release_coeff_full,
            );
            let next_gr = coeff * self.smoothed_gain_reduction_db + (1.0 - coeff) * target_gr_db;
            self.smoothed_gain_reduction_db = if next_gr.is_finite() {
                next_gr.clamp(-48.0, 0.0)
            } else {
                0.0
            };

            let next_linear_gain = db_to_linear(self.smoothed_gain_reduction_db + makeup);
            apply_gain_ramp(block, &orig_l, &orig_r, prev_linear_gain, next_linear_gain);
            prev_linear_gain = next_linear_gain;
        }

        // Sanitize and scale trailing odd sample if buffer length is not a multiple of 2
        if let Some(last) = remainder.first_mut() {
            *last = soft_clip_sample(sanitize_f32(*last) * prev_linear_gain) as f32;
        }
    }
}

// ============================================================================
// Per-Tab & Global Audio DSP Profile Manager
// ============================================================================

/// Complete audio DSP processing chain for either the global default or an individual browser tab.
#[derive(Debug, Clone)]
pub struct TabAudioDspProfile {
    pub equalizer: TenBandParametricEqualizer,
    pub loudness_normalizer: LoudnessNormalizer,
    pub compressor: DynamicRangeCompressor,
    pub active_preset: EqualizerPreset,
    /// Optional per-tab audio output sink identifier (e.g. headphones vs speakers).
    pub output_device_id: Option<String>,
    pub muted: bool,
}

impl Default for TabAudioDspProfile {
    fn default() -> Self {
        Self::new(48000.0)
    }
}

impl TabAudioDspProfile {
    pub fn new(sample_rate_hz: f64) -> Self {
        let mut loudness = LoudnessNormalizer::new(sample_rate_hz, LUFS_TARGET_STREAMING);
        loudness.set_enabled(false);
        Self {
            equalizer: TenBandParametricEqualizer::new(sample_rate_hz),
            loudness_normalizer: loudness,
            compressor: DynamicRangeCompressor::new(sample_rate_hz),
            active_preset: EqualizerPreset::Flat,
            output_device_id: None,
            muted: false,
        }
    }

    pub fn apply_preset(&mut self, preset: EqualizerPreset) {
        self.active_preset = preset;
        self.equalizer.apply_preset(preset);
    }

    pub fn set_sample_rate(&mut self, sample_rate_hz: u32) {
        self.equalizer.set_sample_rate(sample_rate_hz);
        self.loudness_normalizer.set_sample_rate(sample_rate_hz);
        self.compressor.set_sample_rate(sample_rate_hz);
    }

    pub fn reset(&mut self) {
        self.equalizer.reset();
        self.loudness_normalizer.reset();
        self.compressor.reset();
    }

    /// Runs the full DSP chain: EBU R128 normalization -> Dynamic Range Compressor ->
    /// 10-band Parametric EQ + 0%–600% Volume Boost + Final Soft-Knee Limiter.
    pub fn process_interleaved_stereo_pcm(&mut self, pcm_stereo: &mut [f32]) {
        if self.muted {
            pcm_stereo.fill(0.0);
            return;
        }
        self.loudness_normalizer
            .process_interleaved_stereo_pcm(pcm_stereo);
        self.compressor.process_interleaved_stereo_pcm(pcm_stereo);
        self.equalizer.process_interleaved_stereo_pcm(pcm_stereo);
    }
}

/// Maximum number of per-tab DSP profiles retained in memory (LRU evicted).
pub const MAX_TAB_DSP_PROFILES: usize = 256;

/// Manages global and per-tab (`tab_id`) audio EQ, volume boost (0–600%), loudness normalization,
/// dynamic range compression, and audio output device routing.
#[derive(Debug, Clone)]
pub struct PerTabAudioDspManager {
    sample_rate_hz: f64,
    global_profile: TabAudioDspProfile,
    tab_profiles: HashMap<u64, TabAudioDspProfile>,
    lru_order: VecDeque<u64>,
    last_touched_tab: Option<u64>,
}

impl Default for PerTabAudioDspManager {
    fn default() -> Self {
        Self::new(48000.0)
    }
}

impl PerTabAudioDspManager {
    pub fn new(sample_rate_hz: f64) -> Self {
        let safe_sr = sanitize_sample_rate(sample_rate_hz);
        Self {
            sample_rate_hz: safe_sr,
            global_profile: TabAudioDspProfile::new(safe_sr),
            tab_profiles: HashMap::new(),
            lru_order: VecDeque::new(),
            last_touched_tab: None,
        }
    }

    #[inline]
    fn touch_lru(&mut self, tab_id: u64) {
        if self.last_touched_tab == Some(tab_id) {
            return;
        }
        self.lru_order.retain(|&id| id != tab_id);
        self.lru_order.push_back(tab_id);
        self.last_touched_tab = Some(tab_id);
    }

    pub fn global(&self) -> &TabAudioDspProfile {
        &self.global_profile
    }

    pub fn global_mut(&mut self) -> &mut TabAudioDspProfile {
        &mut self.global_profile
    }

    /// Returns an existing per-tab profile or clones the global profile as the tab's initial baseline.
    /// Bounded to [`MAX_TAB_DSP_PROFILES`] using LRU eviction.
    pub fn get_or_create_tab(&mut self, tab_id: u64) -> &mut TabAudioDspProfile {
        if !self.tab_profiles.contains_key(&tab_id) {
            while self.tab_profiles.len() >= MAX_TAB_DSP_PROFILES {
                if let Some(evicted) = self.lru_order.pop_front() {
                    self.tab_profiles.remove(&evicted);
                    if self.last_touched_tab == Some(evicted) {
                        self.last_touched_tab = None;
                    }
                } else {
                    break;
                }
            }
            let mut cloned = self.global_profile.clone();
            cloned.reset();
            self.tab_profiles.insert(tab_id, cloned);
        }
        self.touch_lru(tab_id);
        self.tab_profiles.entry(tab_id).or_insert_with(|| {
            let mut cloned = self.global_profile.clone();
            cloned.reset();
            cloned
        })
    }

    pub fn get_tab(&self, tab_id: u64) -> Option<&TabAudioDspProfile> {
        self.tab_profiles.get(&tab_id)
    }

    pub fn remove_tab(&mut self, tab_id: u64) -> Option<TabAudioDspProfile> {
        let removed = self.tab_profiles.remove(&tab_id);
        if removed.is_some() {
            self.lru_order.retain(|&id| id != tab_id);
            if self.last_touched_tab == Some(tab_id) {
                self.last_touched_tab = None;
            }
        }
        removed
    }

    pub fn set_tab_preset(&mut self, tab_id: u64, preset: EqualizerPreset) {
        self.get_or_create_tab(tab_id).apply_preset(preset);
    }

    pub fn set_tab_volume_boost(&mut self, tab_id: u64, boost_percent: f64) {
        self.get_or_create_tab(tab_id)
            .equalizer
            .set_volume_boost_percent(boost_percent);
    }

    pub fn set_tab_loudness_normalization(
        &mut self,
        tab_id: u64,
        enabled: bool,
        target_lufs: f64,
    ) {
        let tab = self.get_or_create_tab(tab_id);
        tab.loudness_normalizer.set_enabled(enabled);
        tab.loudness_normalizer.set_target_lufs(target_lufs);
    }

    pub fn set_tab_compressor(&mut self, tab_id: u64, config: CompressorConfig) {
        self.get_or_create_tab(tab_id)
            .compressor
            .apply_config(config);
    }

    pub fn set_tab_output_device(&mut self, tab_id: u64, output_device_id: Option<String>) {
        self.get_or_create_tab(tab_id).output_device_id = output_device_id;
    }

    /// Resolves the effective audio output device for `tab_id`, falling back to the global device.
    pub fn effective_output_device(&self, tab_id: u64) -> Option<&str> {
        self.tab_profiles
            .get(&tab_id)
            .and_then(|p| p.output_device_id.as_deref())
            .or(self.global_profile.output_device_id.as_deref())
    }

    /// Processes stereo PCM for `tab_id` using its dedicated override profile if registered,
    /// or the global profile otherwise.
    pub fn process_tab_pcm(&mut self, tab_id: u64, pcm_stereo: &mut [f32]) {
        if self.tab_profiles.contains_key(&tab_id) {
            self.touch_lru(tab_id);
            if let Some(profile) = self.tab_profiles.get_mut(&tab_id) {
                profile.process_interleaved_stereo_pcm(pcm_stereo);
            }
        } else {
            self.global_profile
                .process_interleaved_stereo_pcm(pcm_stereo);
        }
    }

    pub fn active_tab_ids(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self.tab_profiles.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    pub fn sample_rate_hz(&self) -> f64 {
        self.sample_rate_hz
    }

    /// Dynamically updates the sample rate across the global profile and all per-tab profiles.
    pub fn set_sample_rate(&mut self, sample_rate_hz: u32) {
        let safe_sr = sanitize_sample_rate(sample_rate_hz as f64);
        self.sample_rate_hz = safe_sr;
        self.global_profile.set_sample_rate(safe_sr as u32);
        for profile in self.tab_profiles.values_mut() {
            profile.set_sample_rate(safe_sr as u32);
        }
    }
}

// ============================================================================
// Composable AudioProcessor Trait & Dynamic DSP Stage Chain
// ============================================================================

/// Composable stereo float32 PCM DSP stage interface for chaining audio processors
/// (equalizers, loudness normalizers, dynamic range compressors, and future custom effects).
pub trait AudioProcessor: Send {
    /// Stable human-readable processor stage identifier (e.g. `"ten_band_parametric_eq"`).
    fn name(&self) -> &'static str;

    /// Returns `true` when this stage actively processes audio (`false` = bypassed).
    fn is_enabled(&self) -> bool {
        true
    }

    /// Processes an interleaved stereo float32 PCM buffer (`[L0, R0, L1, R1, ...]`) in-place.
    /// Implementations must sanitize non-finite samples and handle odd-length buffers safely.
    fn process_stereo(&mut self, pcm_stereo: &mut [f32]);

    /// Updates the stage sample rate in Hz and recalculates rate-dependent DSP coefficients.
    fn set_sample_rate(&mut self, sample_rate_hz: u32);

    /// Resets internal filter/envelope delay state (e.g. on seek or stream switch).
    fn reset(&mut self);
}

impl AudioProcessor for TenBandParametricEqualizer {
    fn name(&self) -> &'static str {
        "ten_band_parametric_eq"
    }

    fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn process_stereo(&mut self, pcm_stereo: &mut [f32]) {
        self.process_interleaved_stereo_pcm(pcm_stereo);
    }

    fn set_sample_rate(&mut self, sample_rate_hz: u32) {
        TenBandParametricEqualizer::set_sample_rate(self, sample_rate_hz);
    }

    fn reset(&mut self) {
        TenBandParametricEqualizer::reset(self);
    }
}

impl AudioProcessor for LoudnessNormalizer {
    fn name(&self) -> &'static str {
        "ebu_r128_loudness_normalizer"
    }

    fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn process_stereo(&mut self, pcm_stereo: &mut [f32]) {
        self.process_interleaved_stereo_pcm(pcm_stereo);
    }

    fn set_sample_rate(&mut self, sample_rate_hz: u32) {
        LoudnessNormalizer::set_sample_rate(self, sample_rate_hz);
    }

    fn reset(&mut self) {
        LoudnessNormalizer::reset(self);
    }
}

impl AudioProcessor for DynamicRangeCompressor {
    fn name(&self) -> &'static str {
        "dynamic_range_compressor"
    }

    fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    fn process_stereo(&mut self, pcm_stereo: &mut [f32]) {
        self.process_interleaved_stereo_pcm(pcm_stereo);
    }

    fn set_sample_rate(&mut self, sample_rate_hz: u32) {
        DynamicRangeCompressor::set_sample_rate(self, sample_rate_hz);
    }

    fn reset(&mut self) {
        DynamicRangeCompressor::reset(self);
    }
}

impl AudioProcessor for TabAudioDspProfile {
    fn name(&self) -> &'static str {
        "tab_audio_dsp_profile"
    }

    fn is_enabled(&self) -> bool {
        !self.muted
    }

    fn process_stereo(&mut self, pcm_stereo: &mut [f32]) {
        self.process_interleaved_stereo_pcm(pcm_stereo);
    }

    fn set_sample_rate(&mut self, sample_rate_hz: u32) {
        TabAudioDspProfile::set_sample_rate(self, sample_rate_hz);
    }

    fn reset(&mut self) {
        TabAudioDspProfile::reset(self);
    }
}

/// Ordered chain of composable [`AudioProcessor`] DSP stages executing in sequence.
#[derive(Default)]
pub struct AudioDspChain {
    stages: Vec<Box<dyn AudioProcessor>>,
}

impl AudioDspChain {
    pub fn new() -> Self {
        Self { stages: Vec::new() }
    }

    /// Appends a DSP processor stage to the end of the processing chain.
    pub fn push_stage<P: AudioProcessor + 'static>(&mut self, processor: P) -> &mut Self {
        self.stages.push(Box::new(processor));
        self
    }

    /// Appends a pre-boxed DSP processor stage to the end of the processing chain.
    pub fn push_boxed(&mut self, processor: Box<dyn AudioProcessor>) -> &mut Self {
        self.stages.push(processor);
        self
    }

    pub fn len(&self) -> usize {
        self.stages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.stages.is_empty()
    }

    pub fn stage_names(&self) -> Vec<&'static str> {
        self.stages.iter().map(|s| s.name()).collect()
    }
}

impl AudioProcessor for AudioDspChain {
    fn name(&self) -> &'static str {
        "audio_dsp_chain"
    }

    fn is_enabled(&self) -> bool {
        self.stages.iter().any(|s| s.is_enabled())
    }

    fn process_stereo(&mut self, pcm_stereo: &mut [f32]) {
        for stage in &mut self.stages {
            stage.process_stereo(pcm_stereo);
        }
    }

    fn set_sample_rate(&mut self, sample_rate_hz: u32) {
        for stage in &mut self.stages {
            stage.set_sample_rate(sample_rate_hz);
        }
    }

    fn reset(&mut self) {
        for stage in &mut self.stages {
            stage.reset();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nan_and_inf_sanitization_never_poisons_biquad_state() {
        let mut eq = TenBandParametricEqualizer::default();
        assert_eq!(eq.sample_rate_hz(), 48000.0);
        eq.set_band_gain_db(5, 12.0, 2.0);
        eq.set_volume_boost_percent(200.0);

        // Inject NaN, +Inf, -Inf followed by normal audio frames
        let mut buf = vec![
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::NAN,
            0.25,
            -0.25,
            0.30,
            -0.30,
        ];
        eq.process_interleaved_stereo_pcm(&mut buf);

        for (i, &s) in buf.iter().enumerate() {
            assert!(s.is_finite(), "Sample {} became non-finite: {}", i, s);
            assert!((-1.0..=1.0).contains(&s), "Sample {} out of range: {}", i, s);
        }
        // Subsequent valid frames must produce real non-zero audio (state not poisoned)
        assert!(buf[4].abs() > 0.1);
        assert!(buf[5].abs() > 0.1);
    }

    #[test]
    fn test_dynamic_sample_rate_recalculates_coefficients_and_reset_and_bypass() {
        let mut eq = TenBandParametricEqualizer::default();
        eq.set_band_gain_db(5, 9.0, 1.5);
        let b0_48k = eq.filters[5].b0;

        // Switching sample rate dynamically recalculates biquad coefficients
        eq.set_sample_rate(44100);
        assert_eq!(eq.sample_rate_hz(), 44100.0);
        assert_ne!(eq.filters[5].b0, b0_48k);

        // Process audio so delay state is non-zero, then reset() clears state cleanly
        let mut frames = vec![0.5f32, -0.5f32, 0.25f32, -0.25f32];
        eq.process_interleaved_stereo_pcm(&mut frames);
        eq.reset();
        for f in &eq.filters {
            assert_eq!(f.z1_left, 0.0);
            assert_eq!(f.z2_left, 0.0);
            assert_eq!(f.z1_right, 0.0);
            assert_eq!(f.z2_right, 0.0);
        }

        // Bypass mode passes unity-gain samples unmodified (when volume boost = 100%)
        eq.set_enabled(false);
        assert!(!eq.is_enabled());
        let mut bypass_buf = vec![0.4f32, -0.3f32];
        eq.process_interleaved_stereo_pcm(&mut bypass_buf);
        assert!((bypass_buf[0] - 0.4).abs() < 1e-6);
        assert!((bypass_buf[1] + 0.3).abs() < 1e-6);
    }

    #[test]
    fn test_600_percent_volume_boost_and_presets() {
        let mut eq = TenBandParametricEqualizer::new(48000.0);
        eq.set_volume_boost_percent(999.0);
        assert_eq!(eq.volume_boost_percent(), 600.0);
        assert!((eq.volume_boost_db() - 15.563).abs() < 0.05);

        eq.apply_preset(EqualizerPreset::EventHorizonSubBass);
        assert_eq!(eq.bands()[0].gain_db, 7.5);
        assert_eq!(EqualizerPreset::all().len(), 6);

        // Extreme full-scale input at 600% boost + heavy sub-bass boost must remain strictly within [-1, 1]
        let mut hot = vec![0.95f32, -0.95f32, 1.0f32, -1.0f32, 0.85f32, -0.85f32];
        eq.process_interleaved_stereo_pcm(&mut hot);
        for &s in &hot {
            assert!(s.is_finite() && (-1.0..=1.0).contains(&s));
        }
    }

    #[test]
    fn test_ebu_r128_loudness_normalizer_converges_quiet_and_loud() {
        let sr = 48000.0;
        // Generate 1.2s stereo 1 kHz sine at -28 dBFS peak (~0.04 amplitude)
        let n_frames = (sr * 1.2) as usize;
        let mut quiet_buf = Vec::with_capacity(n_frames * 2);
        for i in 0..n_frames {
            let s = (0.04 * (2.0 * PI * 1000.0 * (i as f64) / sr).sin()) as f32;
            quiet_buf.push(s);
            quiet_buf.push(s);
        }

        let mut norm = LoudnessNormalizer::new(sr, LUFS_TARGET_STREAMING);
        norm.process_interleaved_stereo_pcm(&mut quiet_buf);
        // Should have measured roughly -28 LUFS and applied positive makeup gain
        assert!(
            norm.current_loudness_lufs() > -31.0 && norm.current_loudness_lufs() < -25.0,
            "Unexpected measured LUFS: {}",
            norm.current_loudness_lufs()
        );
        assert!(
            norm.current_gain_db() > 10.0,
            "Expected positive makeup gain, got {} dB",
            norm.current_gain_db()
        );
        for &s in &quiet_buf {
            assert!(s.is_finite() && (-1.0..=1.0).contains(&s));
        }

        // Loud signal near 0 dBFS should be attenuated down toward -16 LUFS
        let mut loud_buf = Vec::with_capacity(n_frames * 2);
        for i in 0..n_frames {
            let s = (0.90 * (2.0 * PI * 1000.0 * (i as f64) / sr).sin()) as f32;
            loud_buf.push(s);
            loud_buf.push(s);
        }
        let mut norm_podcast = LoudnessNormalizer::new(sr, LUFS_TARGET_PODCAST);
        norm_podcast.process_interleaved_stereo_pcm(&mut loud_buf);
        assert!(
            norm_podcast.current_gain_db() < -10.0,
            "Expected attenuation for loud signal, got {} dB",
            norm_podcast.current_gain_db()
        );
    }

    #[test]
    fn test_dynamic_range_compressor_reduces_peaks() {
        let sr = 48000.0;
        let mut comp = DynamicRangeCompressor::night_mode(sr);
        comp.set_makeup_gain_db(0.0); // isolate pure gain reduction

        let n_frames = (sr * 0.1) as usize;
        let mut loud = Vec::with_capacity(n_frames * 2);
        for i in 0..n_frames {
            let s = (0.9 * (2.0 * PI * 440.0 * (i as f64) / sr).sin()) as f32;
            loud.push(s);
            loud.push(s);
        }
        comp.process_interleaved_stereo_pcm(&mut loud);
        assert!(
            comp.last_gain_reduction_db() < -10.0,
            "Expected heavy night-mode gain reduction, got {} dB",
            comp.last_gain_reduction_db()
        );
        // Steady-state tail peak should be substantially reduced below 0.9
        let tail_peak = loud[loud.len() - 2000..]
            .iter()
            .fold(0.0f32, |acc, &x| acc.max(x.abs()));
        assert!(tail_peak < 0.35, "Expected compressed tail peak < 0.35, got {}", tail_peak);
    }

    #[test]
    fn test_per_tab_audio_dsp_manager_isolation_and_output_routing() {
        let mut mgr = PerTabAudioDspManager::new(48000.0);
        mgr.global_mut().output_device_id = Some("speakers-main".into());
        mgr.set_tab_preset(10, EqualizerPreset::VocalPodcast);
        mgr.set_tab_volume_boost(10, 500.0);
        mgr.set_tab_output_device(10, Some("usb-dac-headphones".into()));

        mgr.set_tab_preset(20, EqualizerPreset::Gaming);
        mgr.set_tab_compressor(20, CompressorConfig::night_mode());

        assert_eq!(mgr.effective_output_device(10), Some("usb-dac-headphones"));
        assert_eq!(mgr.effective_output_device(20), Some("speakers-main"));
        assert_eq!(mgr.effective_output_device(99), Some("speakers-main"));
        assert_eq!(mgr.active_tab_ids(), vec![10, 20]);

        let mut tab10_pcm = vec![0.1f32, -0.1f32, 0.1f32, -0.1f32];
        let mut tab99_pcm = tab10_pcm.clone();
        mgr.process_tab_pcm(10, &mut tab10_pcm);
        mgr.process_tab_pcm(99, &mut tab99_pcm);
        assert!(tab10_pcm[0].abs() > tab99_pcm[0].abs() * 2.0);
    }

    #[test]
    fn test_loudness_normalizer_inline_size_fragmented_buffers_and_sample_rate_switches() {
        assert!(
            std::mem::size_of::<LoudnessNormalizer>() < 2048,
            "LoudnessNormalizer inline size too large: {} bytes",
            std::mem::size_of::<LoudnessNormalizer>()
        );

        let mut norm = LoudnessNormalizer::new(48000.0, LUFS_TARGET_STREAMING);
        // Process 1.0s of 1 kHz sine in tiny fragmented 7-frame callbacks (14 f32 samples/call)
        let sr = 48000.0;
        let total_frames = 48_000usize;
        let mut frame_idx = 0usize;
        let mut chunk = [0.0f32; 14];
        while frame_idx < total_frames {
            let n = (total_frames - frame_idx).min(7);
            for i in 0..n {
                let s = (0.04 * (2.0 * PI * 1000.0 * ((frame_idx + i) as f64) / sr).sin()) as f32;
                chunk[i * 2] = s;
                chunk[i * 2 + 1] = s;
            }
            norm.process_interleaved_stereo_pcm(&mut chunk[..n * 2]);
            for &s in &chunk[..n * 2] {
                assert!(s.is_finite() && (-1.0..=1.0).contains(&s));
            }
            frame_idx += n;
        }
        assert!(
            norm.current_loudness_lufs() > -31.0 && norm.current_loudness_lufs() < -25.0,
            "Fragmented 48 kHz measured LUFS out of range: {}",
            norm.current_loudness_lufs()
        );
        assert!(
            norm.current_gain_db() > 10.0,
            "Fragmented 48 kHz expected positive gain, got {} dB",
            norm.current_gain_db()
        );

        // Switch sample rates dynamically: 48000 -> 96000 -> 384000 (0 heap allocations)
        for next_sr in [96_000u32, 384_000u32] {
            norm.set_sample_rate(next_sr);
            assert_eq!(norm.sample_rate_hz(), next_sr as f64);
            let expected_fpb =
                ((((next_sr as f64) * 0.400).round() as usize).max(1) / LOUDNESS_WINDOW_BUCKETS)
                    .max(1) as u32;
            assert_eq!(norm.frames_per_bucket, expected_fpb);

            // Feed 0.6s of steady -28 dBFS 1 kHz sine at the new sample rate and check convergence
            let sr_f = next_sr as f64;
            let frames = (sr_f * 0.6) as usize;
            let mut buf = Vec::with_capacity(frames * 2);
            for i in 0..frames {
                let s = (0.04 * (2.0 * PI * 1000.0 * (i as f64) / sr_f).sin()) as f32;
                buf.push(s);
                buf.push(s);
            }
            norm.process_interleaved_stereo_pcm(&mut buf);
            assert!(
                norm.current_loudness_lufs() > -31.0 && norm.current_loudness_lufs() < -25.0,
                "Measured LUFS at {} Hz out of range: {}",
                next_sr,
                norm.current_loudness_lufs()
            );
            assert!(
                norm.current_gain_db() > 8.0,
                "Expected positive makeup gain at {} Hz, got {} dB",
                next_sr,
                norm.current_gain_db()
            );
        }

        // Verify cached smoothing coefficients update on DynamicRangeCompressor parameter mutations
        let mut comp = DynamicRangeCompressor::night_mode(48000.0);
        let c_orig = (comp.attack_coeff_full, comp.release_coeff_full);
        comp.set_attack_ms(50.0);
        comp.set_release_ms(500.0);
        assert_ne!(comp.attack_coeff_full, c_orig.0);
        assert_ne!(comp.release_coeff_full, c_orig.1);
        let c_48k = (comp.attack_coeff_full, comp.release_coeff_full);
        comp.set_sample_rate(96_000);
        assert_ne!(comp.attack_coeff_full, c_48k.0);
        assert_ne!(comp.release_coeff_full, c_48k.1);
    }

    #[test]
    fn test_dsp_edge_cases_zero_sample_rate_odd_buffers_extreme_gains_and_audio_processor_chain() {
        // 1. sample_rate = 0 / NaN / negative falls back to safe 48 kHz with zero div-by-zero
        let mut eq = TenBandParametricEqualizer::new(0.0);
        assert_eq!(eq.sample_rate_hz(), 48000.0);
        eq.set_sample_rate(0);
        assert_eq!(eq.sample_rate_hz(), 48000.0);
        eq.set_band_gain_db(0, 9999.0, 0.0); // extreme gain + tiny Q clamped safely
        eq.set_band_gain_db(1, f64::NAN, f64::INFINITY); // non-finite ignored safely
        assert_eq!(eq.bands()[0].gain_db, 24.0);
        assert_eq!(eq.bands()[0].q_factor, 0.2);

        let mut norm = LoudnessNormalizer::new(0.0, f64::NAN);
        assert_eq!(norm.sample_rate_hz(), 48000.0);
        assert_eq!(norm.target_lufs(), LUFS_TARGET_STREAMING);

        let mut comp = DynamicRangeCompressor::with_config(
            f64::NEG_INFINITY,
            CompressorConfig {
                enabled: true,
                threshold_db: f64::NAN,
                ratio: 0.0,
                attack_ms: 0.0,
                release_ms: -5.0,
                makeup_gain_db: f64::INFINITY,
                knee_db: f64::NAN,
            },
        );
        assert_eq!(comp.sample_rate_hz(), 48000.0);

        // 2. Odd-length PCM buffers with trailing NaN/Inf and extreme finite values
        let mut odd_norm = vec![0.25f32, -0.25, f32::MAX, -f32::MAX, f32::NAN];
        norm.process_interleaved_stereo_pcm(&mut odd_norm);
        for &s in &odd_norm {
            assert!(s.is_finite() && (-1.0..=1.0).contains(&s), "odd norm sample: {s}");
        }

        let mut odd_comp = vec![0.5f32, -0.5, f32::INFINITY];
        comp.process_interleaved_stereo_pcm(&mut odd_comp);
        for &s in &odd_comp {
            assert!(s.is_finite() && (-1.0..=1.0).contains(&s), "odd comp sample: {s}");
        }

        // 3. PerTabAudioDspManager::set_sample_rate propagates to global and per-tab profiles
        let mut mgr = PerTabAudioDspManager::new(48000.0);
        mgr.set_tab_preset(7, EqualizerPreset::Cinema);
        mgr.set_sample_rate(96_000);
        assert_eq!(mgr.sample_rate_hz(), 96_000.0);
        assert_eq!(mgr.global().equalizer.sample_rate_hz(), 96_000.0);
        assert_eq!(mgr.get_tab(7).unwrap().equalizer.sample_rate_hz(), 96_000.0);

        // 4. Composable AudioProcessor + AudioDspChain
        struct HalfGainStage;
        impl AudioProcessor for HalfGainStage {
            fn name(&self) -> &'static str {
                "half_gain_custom"
            }
            fn process_stereo(&mut self, pcm_stereo: &mut [f32]) {
                for s in pcm_stereo.iter_mut() {
                    *s = if s.is_finite() { *s * 0.5 } else { 0.0 };
                }
            }
            fn set_sample_rate(&mut self, _sample_rate_hz: u32) {}
            fn reset(&mut self) {}
        }

        let mut chain = AudioDspChain::new();
        chain
            .push_stage(LoudnessNormalizer::new(48000.0, LUFS_TARGET_STREAMING))
            .push_stage(DynamicRangeCompressor::vocal_clarity(48000.0))
            .push_stage(TenBandParametricEqualizer::new(48000.0))
            .push_stage(HalfGainStage);
        assert_eq!(
            chain.stage_names(),
            vec![
                "ebu_r128_loudness_normalizer",
                "dynamic_range_compressor",
                "ten_band_parametric_eq",
                "half_gain_custom",
            ]
        );
        chain.set_sample_rate(44_100);
        chain.reset();
        let mut chain_buf = vec![0.4f32, -0.4, f32::NAN];
        chain.process_stereo(&mut chain_buf);
        for &s in &chain_buf {
            assert!(s.is_finite() && (-1.0..=1.0).contains(&s));
        }
    }
}
