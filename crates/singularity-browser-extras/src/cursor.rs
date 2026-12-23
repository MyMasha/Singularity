//! Custom Cursor Engine supporting `.cur`, `.ani` (RIFF ACON), `.png`, `.svg`, and animated WGPU Shaders,
//! plus Global & Per-Domain Website CSS Cursor Override Injection.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CursorFormatError {
    #[error("Invalid .cur binary header (expected reserved=0, type=2)")]
    InvalidCurHeader,
    #[error("Invalid .ani RIFF/ACON animated cursor container")]
    InvalidAniContainer,
    #[error("Unsupported cursor asset format")]
    UnsupportedFormat,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CursorAssetFormat {
    WindowsCur {
        width: u16,
        height: u16,
        hotspot_x: u16,
        hotspot_y: u16,
    },
    AnimatedAni {
        frame_count: u32,
        jif_rate_60hz: u32,
    },
    PngBitmap,
    VectorSvg,
    WgpuShader {
        wgsl_entrypoint: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CursorTrailSample {
    pub x_px: f32,
    pub y_px: f32,
    pub timestamp_ms: f64,
}

/// Maximum number of per-domain custom cursor overrides retained in memory.
pub const MAX_DOMAIN_CURSOR_OVERRIDES: usize = 512;

/// Manages custom cursor packs, binary `.cur`/`.ani` decoding, per-domain CSS cursor overrides,
/// and 200Hz+ WGPU particle trail kinematics.
pub struct CustomCursorEngine {
    pub global_override_website_css: bool,
    pub scale_multiplier: f32,
    pub hotspot_offset: (i32, i32),
    pub trail_enabled: bool,
    per_domain_overrides: HashMap<String, String>,
    override_order: VecDeque<String>,
    trail_ring_buffer: VecDeque<CursorTrailSample>,
}

impl Default for CustomCursorEngine {
    fn default() -> Self {
        Self {
            global_override_website_css: true,
            scale_multiplier: 1.0,
            hotspot_offset: (4, 4),
            trail_enabled: true,
            per_domain_overrides: HashMap::new(),
            override_order: VecDeque::new(),
            trail_ring_buffer: VecDeque::with_capacity(64),
        }
    }
}

#[inline]
fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let arr: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

#[inline]
fn normalize_cursor_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl CustomCursorEngine {
    /// Parses a binary Windows `.cur` file header and extracts dimensions and native hotspot coordinates.
    pub fn parse_cur_header(bytes: &[u8]) -> Result<CursorAssetFormat, CursorFormatError> {
        // ICONDIR header: [reserved: u16 = 0, type: u16 = 2 (CUR), count: u16 >= 1]
        // ICONDIRENTRY:   [width: u8, height: u8, color_count: u8, reserved: u8, hotspot_x: u16, hotspot_y: u16, ...]
        if bytes.len() < 22 {
            return Err(CursorFormatError::InvalidCurHeader);
        }
        let reserved = u16::from_le_bytes([bytes[0], bytes[1]]);
        let ico_type = u16::from_le_bytes([bytes[2], bytes[3]]);
        let count = u16::from_le_bytes([bytes[4], bytes[5]]);
        if reserved != 0 || ico_type != 2 || count == 0 {
            return Err(CursorFormatError::InvalidCurHeader);
        }
        let Some(min_dir_len) = usize::from(count)
            .checked_mul(16)
            .and_then(|v| v.checked_add(6))
        else {
            return Err(CursorFormatError::InvalidCurHeader);
        };
        if bytes.len() < min_dir_len {
            return Err(CursorFormatError::InvalidCurHeader);
        }

        let width = if bytes[6] == 0 { 256 } else { u16::from(bytes[6]) };
        let height = if bytes[7] == 0 { 256 } else { u16::from(bytes[7]) };
        let hotspot_x = u16::from_le_bytes([bytes[10], bytes[11]]);
        let hotspot_y = u16::from_le_bytes([bytes[12], bytes[13]]);
        if hotspot_x > width || hotspot_y > height {
            return Err(CursorFormatError::InvalidCurHeader);
        }

        Ok(CursorAssetFormat::WindowsCur {
            width,
            height,
            hotspot_x,
            hotspot_y,
        })
    }

    /// Parses a RIFF `ACON` (`.ani`) animated cursor header and extracts `anih` chunk metadata.
    pub fn parse_ani_header(bytes: &[u8]) -> Result<CursorAssetFormat, CursorFormatError> {
        if bytes.len() < 16 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"ACON" {
            return Err(CursorFormatError::InvalidAniContainer);
        }
        let Some(riff_size) = read_u32_le(bytes, 4) else {
            return Err(CursorFormatError::InvalidAniContainer);
        };
        if riff_size < 4 {
            return Err(CursorFormatError::InvalidAniContainer);
        }
        let Some(riff_end) = 8usize.checked_add(riff_size as usize) else {
            return Err(CursorFormatError::InvalidAniContainer);
        };
        if riff_end > bytes.len() {
            return Err(CursorFormatError::InvalidAniContainer);
        }
        // Locate the `anih` sub-chunk strictly within the declared RIFF ACON container bounds
        let mut pos = 12usize;
        while pos <= riff_end.saturating_sub(4) {
            if &bytes[pos..pos + 4] == b"anih" {
                let rem = riff_end - pos;
                // Minimal 16-byte RIFF/ACON/anih header marker (no chunk payload following tag)
                if rem == 4 {
                    return Ok(CursorAssetFormat::AnimatedAni {
                        frame_count: 1,
                        jif_rate_60hz: 1,
                    });
                }
                // Full ANIHEADER chunk: 4B tag + 4B chunk_size + >=36B struct
                // struct { cbSize(0), cFrames(4), cSteps(8), cx(12), cy(16), cBitCount(20), cPlanes(24), iDispRate(28), bfAttributes(32) }
                let Some(chunk_size) = read_u32_le(bytes, pos + 4) else {
                    return Err(CursorFormatError::InvalidAniContainer);
                };
                if chunk_size < 36 {
                    return Err(CursorFormatError::InvalidAniContainer);
                }
                let Some(chunk_end) = pos
                    .checked_add(8)
                    .and_then(|b| b.checked_add(chunk_size as usize))
                else {
                    return Err(CursorFormatError::InvalidAniContainer);
                };
                if chunk_end > riff_end {
                    return Err(CursorFormatError::InvalidAniContainer);
                }
                let base = pos + 8;
                let (Some(frame_count_raw), Some(jif_rate_raw)) =
                    (read_u32_le(bytes, base + 4), read_u32_le(bytes, base + 28))
                else {
                    return Err(CursorFormatError::InvalidAniContainer);
                };
                return Ok(CursorAssetFormat::AnimatedAni {
                    frame_count: frame_count_raw.max(1),
                    jif_rate_60hz: jif_rate_raw.max(1),
                });
            }
            let Some(chunk_len_u32) = read_u32_le(bytes, pos + 4) else {
                break;
            };
            let chunk_len = chunk_len_u32 as usize;
            let Some(step) = 8usize
                .checked_add(chunk_len)
                .and_then(|v| v.checked_add(chunk_len & 1))
            else {
                break;
            };
            let Some(next_pos) = pos.checked_add(step) else {
                break;
            };
            if next_pos > bytes.len() {
                break;
            }
            pos = next_pos;
        }
        Err(CursorFormatError::InvalidAniContainer)
    }

    fn is_safe_cursor_uri(uri: &str) -> bool {
        if uri.is_empty() || uri.len() > 2048 {
            return false;
        }
        if uri.chars().any(|c| {
            matches!(
                c,
                '<' | '>' | '\'' | '"' | '(' | ')' | '\\' | '{' | '}' | '\r' | '\n' | '\0'
            ) || c.is_control()
                || c.is_whitespace()
        }) {
            return false;
        }
        if crate::starts_with_ascii_ci(uri, "data:image/") {
            const ALLOWED_DATA_PREFIXES: &[&str] = &[
                "data:image/png;base64,",
                "data:image/svg+xml;base64,",
                "data:image/webp;base64,",
                "data:image/x-icon;base64,",
                "data:image/gif;base64,",
                "data:image/jpeg;base64,",
            ];
            let Some(prefix) = ALLOWED_DATA_PREFIXES
                .iter()
                .find(|p| crate::starts_with_ascii_ci(uri, p))
            else {
                return false;
            };
            let payload = &uri[prefix.len()..];
            return !payload.is_empty()
                && payload
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=');
        }
        let scheme_len = if crate::starts_with_ascii_ci(uri, "singularity://") {
            "singularity://".len()
        } else if crate::starts_with_ascii_ci(uri, "https://") {
            "https://".len()
        } else {
            return false;
        };
        uri.len() > scheme_len && !uri.contains(';')
    }

    /// Registers a per-domain custom cursor override rule (rejects unsafe CSS-injectable URIs).
    pub fn set_domain_cursor_override(&mut self, domain: &str, cursor_asset_uri: &str) {
        let norm_domain = normalize_cursor_domain(domain);
        if norm_domain.is_empty() {
            return;
        }
        if Self::is_safe_cursor_uri(cursor_asset_uri) {
            if self.per_domain_overrides.contains_key(&norm_domain) {
                self.override_order.retain(|d| d != &norm_domain);
            } else {
                while self.per_domain_overrides.len() >= MAX_DOMAIN_CURSOR_OVERRIDES {
                    if let Some(oldest) = self.override_order.pop_front() {
                        self.per_domain_overrides.remove(&oldest);
                    } else {
                        break;
                    }
                }
            }
            self.override_order.push_back(norm_domain.clone());
            self.per_domain_overrides
                .insert(norm_domain, cursor_asset_uri.trim().to_string());
        }
    }

    /// Removes a per-domain custom cursor override rule, returning `true` if one existed.
    pub fn remove_domain_cursor_override(&mut self, domain: &str) -> bool {
        let norm_domain = normalize_cursor_domain(domain);
        if norm_domain.is_empty() {
            return false;
        }
        let removed = self.per_domain_overrides.remove(&norm_domain).is_some();
        if removed {
            self.override_order.retain(|d| d != &norm_domain);
        }
        removed
    }

    /// Generates the high-specificity CSS stylesheet injected into Blink frames to override
    /// website-defined `cursor:` declarations globally or per-domain.
    pub fn generate_css_cursor_override_sheet(&self, current_domain: &str) -> Option<String> {
        let hx = self.hotspot_offset.0.clamp(-512, 512);
        let hy = self.hotspot_offset.1.clamp(-512, 512);
        if !self.per_domain_overrides.is_empty() {
            let trimmed = current_domain.trim().trim_end_matches('.');
            let domain_lookup: std::borrow::Cow<'_, str> =
                if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
                    std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
                } else {
                    std::borrow::Cow::Borrowed(trimmed)
                };
            if let Some(uri) = self.per_domain_overrides.get(domain_lookup.as_ref()) {
                if Self::is_safe_cursor_uri(uri) {
                    return Some(format!(
                        "*, *::before, *::after {{ cursor: url('{}') {} {}, auto !important; }}",
                        uri, hx, hy
                    ));
                }
            }
        }
        if self.global_override_website_css {
            return Some(format!(
                "html, body, *, a, button, [role='button'] {{ cursor: url('singularity://cursors/active.svg') {} {}, auto !important; }}",
                hx, hy
            ));
        }
        None
    }

    /// Records a 200Hz+ raw pointer sample into the WGPU accretion trail ring buffer.
    pub fn record_pointer_motion(&mut self, x_px: f32, y_px: f32, timestamp_ms: f64) {
        if !x_px.is_finite() || !y_px.is_finite() || !timestamp_ms.is_finite() {
            return;
        }
        if self.trail_ring_buffer.len() >= 64 {
            self.trail_ring_buffer.pop_front();
        }
        self.trail_ring_buffer.push_back(CursorTrailSample {
            x_px,
            y_px,
            timestamp_ms,
        });
    }

    pub fn clear_trail(&mut self) {
        self.trail_ring_buffer.clear();
    }

    pub fn trail_samples(&self) -> &VecDeque<CursorTrailSample> {
        &self.trail_ring_buffer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_safe_cursor_uri_rejects_css_injection_and_whitespace() {
        // Valid URIs
        assert!(CustomCursorEngine::is_safe_cursor_uri(
            "https://cdn.example.com/cursors/pointer_v2.cur"
        ));
        assert!(CustomCursorEngine::is_safe_cursor_uri(
            "singularity://cursors/active.svg"
        ));
        assert!(CustomCursorEngine::is_safe_cursor_uri(
            "data:image/png;base64,iVBORw0KGgo="
        ));

        // Forbidden characters in https:// and singularity:// URIs
        for bad in [
            "https://example.com/a<b.cur",
            "https://example.com/a>b.cur",
            "https://example.com/a\"b.cur",
            "https://example.com/a'b.cur",
            "https://example.com/a\\b.cur",
            "https://example.com/a(b.cur",
            "https://example.com/a)b.cur",
            "https://example.com/a;b.cur",
            "https://example.com/a b.cur",
            "https://example.com/a\tb.cur",
            "https://example.com/a\u{00A0}b.cur",
            "https://example.com/a\u{3000}b.cur",
            " https://example.com/a.cur",
            "singularity://cursors/a<style>.svg",
            "singularity://cursors/a>b.svg",
            "singularity://cursors/a;b.svg",
            "singularity://cursors/a b.svg",
            "singularity://cursors/a\u{2003}b.svg",
            "singularity://cursors/a\"b.svg",
            "singularity://cursors/a'b.svg",
            "singularity://cursors/a\\b.svg",
            "singularity://cursors/a(b).svg",
        ] {
            assert!(
                !CustomCursorEngine::is_safe_cursor_uri(bad),
                "URI must be rejected: {:?}",
                bad
            );
        }
    }

    #[test]
    fn test_parse_ani_header_handles_overflowing_chunk_lengths() {
        // Malformed RIFF ACON with a huge u32::MAX chunk_len must fail cleanly without overflow panic
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"RIFF");
        bytes.extend_from_slice(&100u32.to_le_bytes());
        bytes.extend_from_slice(b"ACON");
        bytes.extend_from_slice(b"JUNK");
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 32]);
        assert_eq!(
            CustomCursorEngine::parse_ani_header(&bytes),
            Err(CursorFormatError::InvalidAniContainer)
        );
    }

    #[test]
    fn test_parse_cur_and_ani_reject_malformed_and_truncated_headers() {
        // .cur claiming count=5 in a 22-byte buffer must be rejected
        let mut bad_count = [0u8; 22];
        bad_count[2] = 2; // type = CUR
        bad_count[4] = 5; // count = 5 (needs 6 + 80 = 86 bytes)
        bad_count[6] = 32;
        bad_count[7] = 32;
        assert_eq!(
            CustomCursorEngine::parse_cur_header(&bad_count),
            Err(CursorFormatError::InvalidCurHeader)
        );

        // .cur with out-of-bounds hotspot (500 > 32) must be rejected
        let mut bad_hotspot = [0u8; 22];
        bad_hotspot[2] = 2;
        bad_hotspot[4] = 1;
        bad_hotspot[6] = 32;
        bad_hotspot[7] = 32;
        bad_hotspot[10..12].copy_from_slice(&500u16.to_le_bytes());
        assert_eq!(
            CustomCursorEngine::parse_cur_header(&bad_hotspot),
            Err(CursorFormatError::InvalidCurHeader)
        );

        // Truncated anih chunk (declares 36 bytes but only 8 bytes present) must fail cleanly
        let mut trunc_ani = Vec::new();
        trunc_ani.extend_from_slice(b"RIFF");
        trunc_ani.extend_from_slice(&40u32.to_le_bytes());
        trunc_ani.extend_from_slice(b"ACON");
        trunc_ani.extend_from_slice(b"anih");
        trunc_ani.extend_from_slice(&36u32.to_le_bytes());
        trunc_ani.extend_from_slice(&[0u8; 8]);
        assert_eq!(
            CustomCursorEngine::parse_ani_header(&trunc_ani),
            Err(CursorFormatError::InvalidAniContainer)
        );

        // Bare schemes rejected; FQDN trailing dot normalized; NaN motion samples ignored
        assert!(!CustomCursorEngine::is_safe_cursor_uri("https://"));
        assert!(!CustomCursorEngine::is_safe_cursor_uri("singularity://"));
        let mut eng = CustomCursorEngine {
            global_override_website_css: false,
            ..Default::default()
        };
        eng.set_domain_cursor_override("Example.COM.", "https://cdn.example.com/p.cur");
        assert!(eng.generate_css_cursor_override_sheet("example.com").is_some());
        assert!(eng.remove_domain_cursor_override("example.com."));
        assert!(eng.generate_css_cursor_override_sheet("example.com").is_none());

        eng.record_pointer_motion(f32::NAN, 10.0, 1.0);
        eng.record_pointer_motion(10.0, 20.0, f64::INFINITY);
        assert!(eng.trail_samples().is_empty());
        eng.record_pointer_motion(10.0, 20.0, 1.0);
        assert_eq!(eng.trail_samples().len(), 1);
    }
}
