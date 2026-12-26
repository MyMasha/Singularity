//! Anti-fingerprinting hardening hooks inspired by Mullvad Browser:
//! - Dynamic `200x100` viewport letterboxing
//! - Deterministic aperiodic per-origin Canvas2D RGBA sub-LSB noise injection (ChaCha20 CTR)
//! - Deterministic aperiodic AudioContext float frequency noise injection (ChaCha20 CTR)
//! - Uniform WebGL, User-Agent, Timezone (UTC), and Locale (`en-US`) spoofing

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Computed letterboxed viewport geometry with OLED `#000000` matte margins.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LetterboxGeometry {
    pub raw_window_width: u32,
    pub raw_window_height: u32,
    pub spoofed_inner_width: u32,
    pub spoofed_inner_height: u32,
    pub margin_left_px: u32,
    pub margin_top_px: u32,
}

/// Quantizes the physical window size to Mullvad-style steps (default `200px` x `100px`)
/// so `window.innerWidth` and `window.innerHeight` fall into a large anonymity bucket.
pub fn compute_letterboxed_viewport(
    raw_width: u32,
    raw_height: u32,
    step_w: u32,
    step_h: u32,
) -> LetterboxGeometry {
    let sw = step_w.max(1);
    let sh = step_h.max(1);

    let spoofed_w = if raw_width < sw {
        raw_width
    } else {
        (raw_width / sw) * sw
    };
    let spoofed_h = if raw_height < sh {
        raw_height
    } else {
        (raw_height / sh) * sh
    };

    let margin_left = raw_width.saturating_sub(spoofed_w) / 2;
    let margin_top = raw_height.saturating_sub(spoofed_h) / 2;

    LetterboxGeometry {
        raw_window_width: raw_width,
        raw_window_height: raw_height,
        spoofed_inner_width: spoofed_w,
        spoofed_inner_height: spoofed_h,
        margin_left_px: margin_left,
        margin_top_px: margin_top,
    }
}

fn derive_origin_base_key(domain_sep: &[u8], first_party_origin: &str, session_master_seed: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain_sep);
    hasher.update((session_master_seed.len() as u64).to_le_bytes());
    hasher.update(session_master_seed.as_bytes());
    hasher.update(b":");
    hasher.update((first_party_origin.len() as u64).to_le_bytes());
    hasher.update(first_party_origin.as_bytes());
    hasher.finalize().into()
}

const CHACHA20_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline(always)]
fn chacha20_quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

#[inline]
fn key_to_words(key: &[u8; 32]) -> [u32; 8] {
    let mut words = [0u32; 8];
    for (dst, chunk) in words.iter_mut().zip(key.as_chunks::<4>().0) {
        *dst = u32::from_le_bytes(*chunk);
    }
    words
}

/// Pure-Rust RFC 8439 Section 2.3 ChaCha20 block function producing 64 keystream bytes.
#[inline]
fn chacha20_block_from_words(key_words: &[u32; 8], counter: u32, nonce: [u32; 3]) -> [u8; 64] {
    let initial: [u32; 16] = [
        CHACHA20_CONSTANTS[0],
        CHACHA20_CONSTANTS[1],
        CHACHA20_CONSTANTS[2],
        CHACHA20_CONSTANTS[3],
        key_words[0],
        key_words[1],
        key_words[2],
        key_words[3],
        key_words[4],
        key_words[5],
        key_words[6],
        key_words[7],
        counter,
        nonce[0],
        nonce[1],
        nonce[2],
    ];
    let mut working = initial;

    for _ in 0..10 {
        // Column rounds
        chacha20_quarter_round(&mut working, 0, 4, 8, 12);
        chacha20_quarter_round(&mut working, 1, 5, 9, 13);
        chacha20_quarter_round(&mut working, 2, 6, 10, 14);
        chacha20_quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        chacha20_quarter_round(&mut working, 0, 5, 10, 15);
        chacha20_quarter_round(&mut working, 1, 6, 11, 12);
        chacha20_quarter_round(&mut working, 2, 7, 8, 13);
        chacha20_quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for (i, dst) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let word = working[i].wrapping_add(initial[i]).to_le_bytes();
        dst.copy_from_slice(&word);
    }
    out
}

/// Derives an independent aperiodic 64-byte ChaCha20 keystream block for `(key_words, block_counter)`.
#[inline]
fn derive_ctr_keystream_block(key_words: &[u32; 8], block_counter: u64) -> [u8; 64] {
    chacha20_block_from_words(
        key_words,
        block_counter as u32,
        [(block_counter >> 32) as u32, 0, 0],
    )
}

/// Applies deterministic, aperiodic, per-origin keyed sub-LSB noise to a Canvas2D RGBA buffer (`getImageData`).
/// Identical calls from the same first-party origin within a session produce consistent noise
/// (defeating multi-read statistical averaging), while differing across origins, sessions, and
/// every pixel coordinate without periodic artifacts.
pub fn apply_deterministic_canvas_noise(
    rgba_pixels: &mut [u8],
    first_party_origin: &str,
    session_master_seed: &str,
) {
    if rgba_pixels.len() < 4 {
        return;
    }

    let base_key = derive_origin_base_key(
        b"SINGULARITY_CANVAS_NOISE_V3_CTR:",
        first_party_origin,
        session_master_seed,
    );
    let key_words = key_to_words(&base_key);

    // 1 ChaCha20 block (64 bytes = 128 nibbles) covers 128 RGBA pixels (512 bytes).
    for (block_idx, pixel_block) in rgba_pixels.chunks_mut(512).enumerate() {
        let block = derive_ctr_keystream_block(&key_words, block_idx as u64);
        for (lane, chunk) in pixel_block.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let byte = block[lane >> 1];
            let nibble = if (lane & 1) == 0 {
                byte & 0x0F
            } else {
                byte >> 4
            };
            // Perturb exact 25% of pixels (4/16 nibbles) by +/- 1 LSB in a deterministic RGB channel (alpha untouched)
            if (nibble & 0b0011) == 0b0001 {
                let c = (nibble >> 2) & 0x03;
                let channel = if c == 3 { 0 } else { c as usize };
                chunk[channel] ^= 0x01;
            }
        }
    }
}

/// Applies deterministic, aperiodic micro-perturbation to WebAudio `AnalyserNode::getFloatFrequencyData` buffers.
pub fn apply_audiocontext_frequency_noise(
    freq_bins_db: &mut [f32],
    first_party_origin: &str,
    session_master_seed: &str,
    noise_floor_db: f32,
) {
    if freq_bins_db.is_empty() {
        return;
    }

    let base_key = derive_origin_base_key(
        b"SINGULARITY_AUDIO_NOISE_V3_CTR:",
        first_party_origin,
        session_master_seed,
    );
    let key_words = key_to_words(&base_key);

    let safe_floor = if noise_floor_db.is_finite() {
        noise_floor_db.clamp(-120.0, -40.0)
    } else {
        -90.0
    };
    let scale = 10.0_f32.powf(safe_floor / 20.0);

    // 1 ChaCha20 block (64 bytes = 32 u16 words) covers 32 frequency bins.
    for (block_idx, sample_block) in freq_bins_db.chunks_mut(32).enumerate() {
        let block = derive_ctr_keystream_block(&key_words, block_idx as u64);
        for (pair_idx, sample) in sample_block.iter_mut().enumerate() {
            if sample.is_finite() {
                let word = u16::from_le_bytes([block[pair_idx * 2], block[pair_idx * 2 + 1]]);
                let unit = (word as f32 / 65535.0) - 0.5;
                let perturbed = *sample + unit * scale;
                if perturbed.is_finite() {
                    *sample = perturbed;
                }
            }
        }
    }
}

/// Uniform hardened browser identity exposed to Blink/V8 DOM bindings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MullvadAntiFingerprintProfile {
    pub user_agent: String,
    pub platform: String,
    pub accept_language: String,
    pub timezone_iana: String,
    pub hardware_concurrency: u32,
    pub device_memory_gb: u32,
    pub webgl_vendor: String,
    pub webgl_renderer: String,
    pub webrtc_policy: String,
}

impl Default for MullvadAntiFingerprintProfile {
    fn default() -> Self {
        Self {
            user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36".into(),
            platform: "Win32".into(),
            accept_language: "en-US,en;q=0.9".into(),
            timezone_iana: "Etc/UTC".into(),
            hardware_concurrency: 4,
            device_memory_gb: 8,
            webgl_vendor: "Google Inc. (Generic)".into(),
            webgl_renderer: "ANGLE (Generic, Vulkan 1.3.0)".into(),
            webrtc_policy: "disable_non_proxied_udp".into(),
        }
    }
}

// ============================================================================
// Extensible Hardening Policy Flags & Composable HardeningRule Pipeline
// ============================================================================

/// Extensible 64-bit policy flag set controlling Chromium & anti-fingerprinting hardening rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct HardeningFlags(u64);

impl HardeningFlags {
    pub const LETTERBOXING: Self = Self(1 << 0);
    pub const CANVAS_NOISE: Self = Self(1 << 1);
    pub const AUDIO_CONTEXT_NOISE: Self = Self(1 << 2);
    pub const WEBGL_SPOOFING: Self = Self(1 << 3);
    pub const WEBRTC_DISABLE_NON_PROXIED_UDP: Self = Self(1 << 4);
    pub const TIMEZONE_UTC_NORMALIZATION: Self = Self(1 << 5);
    pub const LOCALE_EN_US_NORMALIZATION: Self = Self(1 << 6);
    pub const STRICT_SITE_ISOLATION: Self = Self(1 << 7);
    pub const V8_JITLESS_MODE: Self = Self(1 << 8);

    /// Empty flag set with no hardening flags enabled.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Creates a flag set directly from raw bit representation (supports future/custom bits).
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// Returns the raw 64-bit bitmask.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Singularity's default Mullvad-aligned anti-fingerprinting policy flags.
    pub const fn mullvad_default() -> Self {
        Self(
            Self::LETTERBOXING.0
                | Self::CANVAS_NOISE.0
                | Self::AUDIO_CONTEXT_NOISE.0
                | Self::WEBGL_SPOOFING.0
                | Self::WEBRTC_DISABLE_NON_PROXIED_UDP.0
                | Self::TIMEZONE_UTC_NORMALIZATION.0
                | Self::LOCALE_EN_US_NORMALIZATION.0
                | Self::STRICT_SITE_ISOLATION.0,
        )
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

/// Mutable evaluation context passed through a [`HardeningPipeline`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardeningContext {
    pub profile: MullvadAntiFingerprintProfile,
    pub flags: HardeningFlags,
    pub letterbox_step: (u32, u32),
    pub cli_switches: Vec<String>,
}

impl Default for HardeningContext {
    fn default() -> Self {
        Self {
            profile: MullvadAntiFingerprintProfile::default(),
            flags: HardeningFlags::mullvad_default(),
            letterbox_step: (200, 100),
            cli_switches: Vec::new(),
        }
    }
}

impl HardeningContext {
    /// Appends a Chromium CLI switch if not already present.
    /// When `switch` is a `--js-flags=...` argument and one already exists, merges unique
    /// whitespace-separated V8 flags into the existing switch so Chromium honors all of them.
    pub fn push_unique_switch(&mut self, switch: impl Into<String>) {
        let s = switch.into();
        if let Some(new_js_flags) = s.strip_prefix("--js-flags=") {
            if let Some(existing) = self
                .cli_switches
                .iter_mut()
                .find(|entry| entry.starts_with("--js-flags="))
            {
                let mut merged: Vec<String> = existing["--js-flags=".len()..]
                    .split_whitespace()
                    .map(str::to_string)
                    .collect();
                for flag in new_js_flags.split_whitespace() {
                    if !merged.iter().any(|f| f == flag) {
                        merged.push(flag.to_string());
                    }
                }
                *existing = format!("--js-flags={}", merged.join(" "));
                return;
            }
        }
        if !self.cli_switches.iter().any(|existing| existing == &s) {
            self.cli_switches.push(s);
        }
    }
}

/// Composable anti-fingerprinting and Chromium hardening policy rule.
/// New browser mitigations can implement this trait and plug directly into [`HardeningPipeline`].
pub trait HardeningRule: Send + Sync {
    /// Stable machine-readable rule identifier (e.g. `"mullvad.webrtc.no_non_proxied_udp"`).
    fn id(&self) -> &'static str;

    /// Returns `true` when this rule should execute for the active [`HardeningFlags`].
    fn is_enabled(&self, flags: HardeningFlags) -> bool {
        let _ = flags;
        true
    }

    /// Applies this rule's profile mutations and/or Chromium CLI switches to `ctx`.
    fn apply(&self, ctx: &mut HardeningContext);
}

/// Enforces Mullvad-style WebRTC non-proxied UDP blocking to prevent local IP leaks.
#[derive(Debug, Default, Clone, Copy)]
pub struct WebRtcIpLeakRule;

impl HardeningRule for WebRtcIpLeakRule {
    fn id(&self) -> &'static str {
        "mullvad.webrtc.disable_non_proxied_udp"
    }

    fn is_enabled(&self, flags: HardeningFlags) -> bool {
        flags.contains(HardeningFlags::WEBRTC_DISABLE_NON_PROXIED_UDP)
    }

    fn apply(&self, ctx: &mut HardeningContext) {
        ctx.profile.webrtc_policy = "disable_non_proxied_udp".into();
        ctx.push_unique_switch("--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
    }
}

/// Normalizes timezone (`Etc/UTC`) and locale (`en-US`) to reduce fingerprinting entropy.
#[derive(Debug, Default, Clone, Copy)]
pub struct TimezoneLocaleUniformityRule;

impl HardeningRule for TimezoneLocaleUniformityRule {
    fn id(&self) -> &'static str {
        "mullvad.timezone_locale_uniformity"
    }

    fn is_enabled(&self, flags: HardeningFlags) -> bool {
        flags.contains(HardeningFlags::TIMEZONE_UTC_NORMALIZATION)
            || flags.contains(HardeningFlags::LOCALE_EN_US_NORMALIZATION)
    }

    fn apply(&self, ctx: &mut HardeningContext) {
        if ctx.flags.contains(HardeningFlags::TIMEZONE_UTC_NORMALIZATION) {
            ctx.profile.timezone_iana = "Etc/UTC".into();
        }
        if ctx.flags.contains(HardeningFlags::LOCALE_EN_US_NORMALIZATION) {
            ctx.profile.accept_language = "en-US,en;q=0.9".into();
            ctx.push_unique_switch("--lang=en-US");
        }
    }
}

/// Normalizes WebGL vendor/renderer strings to a uniform generic ANGLE identity.
#[derive(Debug, Default, Clone, Copy)]
pub struct WebGlFingerprintUniformityRule;

impl HardeningRule for WebGlFingerprintUniformityRule {
    fn id(&self) -> &'static str {
        "mullvad.webgl.generic_renderer"
    }

    fn is_enabled(&self, flags: HardeningFlags) -> bool {
        flags.contains(HardeningFlags::WEBGL_SPOOFING)
    }

    fn apply(&self, ctx: &mut HardeningContext) {
        ctx.profile.webgl_vendor = "Google Inc. (Generic)".into();
        ctx.profile.webgl_renderer = "ANGLE (Generic, Vulkan 1.3.0)".into();
    }
}

/// Enforces V8 JIT-less execution when [`HardeningFlags::V8_JITLESS_MODE`] is requested.
#[derive(Debug, Default, Clone, Copy)]
pub struct V8JitlessHardeningRule;

impl HardeningRule for V8JitlessHardeningRule {
    fn id(&self) -> &'static str {
        "security.v8.jitless_mode"
    }

    fn is_enabled(&self, flags: HardeningFlags) -> bool {
        flags.contains(HardeningFlags::V8_JITLESS_MODE)
    }

    fn apply(&self, ctx: &mut HardeningContext) {
        ctx.push_unique_switch("--js-flags=--jitless");
    }
}

/// Enforces Chromium strict site isolation (`--site-per-process`) when
/// [`HardeningFlags::STRICT_SITE_ISOLATION`] is requested.
#[derive(Debug, Default, Clone, Copy)]
pub struct StrictSiteIsolationRule;

impl HardeningRule for StrictSiteIsolationRule {
    fn id(&self) -> &'static str {
        "security.site_isolation.strict"
    }

    fn is_enabled(&self, flags: HardeningFlags) -> bool {
        flags.contains(HardeningFlags::STRICT_SITE_ISOLATION)
    }

    fn apply(&self, ctx: &mut HardeningContext) {
        ctx.push_unique_switch("--site-per-process");
    }
}

/// Ordered pipeline of composable [`HardeningRule`] policies.
#[derive(Default)]
pub struct HardeningPipeline {
    rules: Vec<Box<dyn HardeningRule>>,
}

impl HardeningPipeline {
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Creates a pipeline preloaded with Singularity's default Mullvad hardening rules.
    ///
    /// Note: [`HardeningFlags::LETTERBOXING`], [`HardeningFlags::CANVAS_NOISE`], and
    /// [`HardeningFlags::AUDIO_CONTEXT_NOISE`] are data-plane runtime hooks enforced by
    /// [`compute_letterboxed_viewport`], [`apply_deterministic_canvas_noise`], and
    /// [`apply_audiocontext_frequency_noise`] respectively rather than CLI/profile rules.
    pub fn mullvad_default() -> Self {
        let mut p = Self::new();
        p.add_rule(WebRtcIpLeakRule)
            .add_rule(TimezoneLocaleUniformityRule)
            .add_rule(WebGlFingerprintUniformityRule)
            .add_rule(StrictSiteIsolationRule)
            .add_rule(V8JitlessHardeningRule);
        p
    }

    pub fn add_rule<R: HardeningRule + 'static>(&mut self, rule: R) -> &mut Self {
        self.rules.push(Box::new(rule));
        self
    }

    pub fn add_boxed_rule(&mut self, rule: Box<dyn HardeningRule>) -> &mut Self {
        self.rules.push(rule);
        self
    }

    pub fn rule_ids(&self) -> Vec<&'static str> {
        self.rules.iter().map(|r| r.id()).collect()
    }

    /// Evaluates all enabled rules in order against a fresh [`HardeningContext`] for `flags`.
    pub fn evaluate(&self, flags: HardeningFlags) -> HardeningContext {
        let mut ctx = HardeningContext {
            flags,
            ..HardeningContext::default()
        };
        self.apply_to(&mut ctx);
        ctx
    }

    /// Evaluates all enabled rules in order directly into an existing [`HardeningContext`].
    pub fn apply_to(&self, ctx: &mut HardeningContext) {
        for rule in &self.rules {
            if rule.is_enabled(ctx.flags) {
                rule.apply(ctx);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_canvas_noise_is_deterministic_and_aperiodic_across_32_pixel_blocks() {
        let mut buf_a = vec![128u8; 256 * 4]; // 256 pixels = 8 blocks of 32 pixels
        let mut buf_b = vec![128u8; 256 * 4];
        apply_deterministic_canvas_noise(&mut buf_a, "https://example.org", "session-seed-99");
        apply_deterministic_canvas_noise(&mut buf_b, "https://example.org", "session-seed-99");
        assert_eq!(buf_a, buf_b);

        // Consecutive 32-pixel (128-byte) blocks MUST NOT repeat periodically
        let block0 = &buf_a[0..128];
        let block1 = &buf_a[128..256];
        let block2 = &buf_a[256..384];
        assert_ne!(block0, block1);
        assert_ne!(block1, block2);
        assert_ne!(block0, block2);

        // Alpha channel (every 4th byte) must remain untouched
        for chunk in buf_a.as_chunks::<4>().0 {
            assert_eq!(chunk[3], 128);
        }
    }

    #[test]
    fn test_audiocontext_noise_is_deterministic_and_aperiodic() {
        let mut bins_a = vec![-60.0f32; 128];
        let mut bins_b = vec![-60.0f32; 128];
        let mut bins_other = vec![-60.0f32; 128];

        apply_audiocontext_frequency_noise(&mut bins_a, "https://example.org", "seed-x", -80.0);
        apply_audiocontext_frequency_noise(&mut bins_b, "https://example.org", "seed-x", -80.0);
        apply_audiocontext_frequency_noise(&mut bins_other, "https://other.org", "seed-x", -80.0);

        assert_eq!(bins_a, bins_b);
        assert_ne!(bins_a, bins_other);
        // Must not repeat with period 32
        assert_ne!(&bins_a[0..32], &bins_a[32..64]);
        assert_ne!(&bins_a[32..64], &bins_a[64..96]);
    }

    #[test]
    fn test_chacha20_rfc8439_section_2_3_2_vector() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let nonce_bytes: [u8; 12] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let nonce = [
            u32::from_le_bytes([nonce_bytes[0], nonce_bytes[1], nonce_bytes[2], nonce_bytes[3]]),
            u32::from_le_bytes([nonce_bytes[4], nonce_bytes[5], nonce_bytes[6], nonce_bytes[7]]),
            u32::from_le_bytes([nonce_bytes[8], nonce_bytes[9], nonce_bytes[10], nonce_bytes[11]]),
        ];
        let key_words = key_to_words(&key);
        let actual = chacha20_block_from_words(&key_words, 1, nonce);
        let expected: [u8; 64] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a,
            0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2,
            0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
            0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
        ];
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_canvas_noise_1080p_distribution_alpha_and_origin_isolation() {
        const PIXELS: usize = 1920 * 1080;
        let mut buf = vec![128u8; PIXELS * 4];
        apply_deterministic_canvas_noise(&mut buf, "https://canvas.example", "seed-1080p");

        let mut perturbed = 0usize;
        let mut channel_hits = [0usize; 3];
        for chunk in buf.as_chunks::<4>().0 {
            assert_eq!(chunk[3], 128, "alpha channel must never be modified");
            let mut changed_in_pixel = 0usize;
            for ch in 0..3 {
                let diff = chunk[ch] ^ 128;
                if diff != 0 {
                    assert_eq!(diff, 0x01, "perturbation must be strictly +/- 1 LSB");
                    changed_in_pixel += 1;
                    channel_hits[ch] += 1;
                }
            }
            assert!(changed_in_pixel <= 1);
            if changed_in_pixel == 1 {
                perturbed += 1;
            }
        }

        let ratio = perturbed as f64 / PIXELS as f64;
        assert!(
            (0.245..=0.255).contains(&ratio),
            "expected ~25% perturbed pixels on 1080p canvas, got {:.5}",
            ratio
        );
        // Channel 0 gets c==0 and c==3 (50% of perturbed), channels 1 and 2 get 25% each
        assert!(channel_hits[0] > 0 && channel_hits[1] > 0 && channel_hits[2] > 0);
        // Consecutive 128-pixel (512-byte) ChaCha20 blocks must not repeat
        assert_ne!(&buf[0..512], &buf[512..1024]);
        assert_ne!(&buf[512..1024], &buf[1024..1536]);

        // Deterministic XOR involution: applying the same key twice restores the original buffer
        apply_deterministic_canvas_noise(&mut buf, "https://canvas.example", "seed-1080p");
        assert!(buf.iter().all(|&b| b == 128));

        // Origin and session isolation
        let mut a = vec![64u8; 512];
        let mut b = vec![64u8; 512];
        let mut c = vec![64u8; 512];
        apply_deterministic_canvas_noise(&mut a, "https://a.example", "seed-1");
        apply_deterministic_canvas_noise(&mut b, "https://b.example", "seed-1");
        apply_deterministic_canvas_noise(&mut c, "https://a.example", "seed-2");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
    }

    #[test]
    fn test_audiocontext_noise_preserves_non_finite_and_bounds_amplitude() {
        let mut bins = vec![-50.0f32; 97]; // 3 full 32-bin blocks + 1 tail bin
        bins[0] = f32::NEG_INFINITY;
        bins[33] = f32::NAN;
        bins[96] = f32::INFINITY;

        apply_audiocontext_frequency_noise(&mut bins, "https://audio.example", "seed-a", -80.0);
        assert_eq!(bins[0], f32::NEG_INFINITY);
        assert!(bins[33].is_nan());
        assert_eq!(bins[96], f32::INFINITY);

        let max_delta = 0.5 * 10.0_f32.powf(-80.0 / 20.0) + 1e-7;
        for (i, &val) in bins.iter().enumerate() {
            if i == 0 || i == 33 || i == 96 {
                continue;
            }
            assert!((val - (-50.0)).abs() <= max_delta, "bin {} delta too large", i);
        }
    }

    #[test]
    fn test_hardening_flags_and_composable_hardening_rule_pipeline() {
        let mut flags = HardeningFlags::mullvad_default();
        assert!(flags.contains(HardeningFlags::WEBRTC_DISABLE_NON_PROXIED_UDP));
        assert!(!flags.contains(HardeningFlags::V8_JITLESS_MODE));
        flags.insert(HardeningFlags::V8_JITLESS_MODE);
        assert!(flags.contains(HardeningFlags::V8_JITLESS_MODE));

        // Custom rule plugging cleanly into HardeningPipeline
        struct StrictHardwareConcurrencyRule;
        impl HardeningRule for StrictHardwareConcurrencyRule {
            fn id(&self) -> &'static str {
                "custom.hardware_concurrency_cap"
            }
            fn apply(&self, ctx: &mut HardeningContext) {
                ctx.profile.hardware_concurrency = 2;
                ctx.push_unique_switch("--singularity-hw-cap=2");
            }
        }

        let mut pipeline = HardeningPipeline::mullvad_default();
        pipeline.add_rule(StrictHardwareConcurrencyRule);
        let ctx = pipeline.evaluate(flags);
        assert_eq!(ctx.profile.hardware_concurrency, 2);
        assert!(ctx
            .cli_switches
            .contains(&"--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string()));
        assert!(ctx.cli_switches.contains(&"--js-flags=--jitless".to_string()));
        assert!(ctx
            .cli_switches
            .contains(&"--singularity-hw-cap=2".to_string()));

        // Extreme f32::MAX bin must remain finite after audio noise perturbation
        let mut extreme = vec![f32::MAX, -f32::MAX];
        apply_audiocontext_frequency_noise(&mut extreme, "https://a.example", "seed", -40.0);
        assert!(extreme[0].is_finite() && extreme[1].is_finite());
    }
}
