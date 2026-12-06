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

/// Manages custom cursor packs, binary `.cur`/`.ani` decoding, per-domain CSS cursor overrides,
/// and 200Hz+ WGPU particle trail kinematics.
pub struct CustomCursorEngine {
    pub global_override_website_css: bool,
    pub scale_multiplier: f32,
    pub hotspot_offset: (i32, i32),
    pub trail_enabled: bool,
    per_domain_overrides: HashMap<String, String>,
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
            trail_ring_buffer: VecDeque::with_capacity(64),
        }
    }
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

        let width = if bytes[6] == 0 { 256 } else { u16::from(bytes[6]) };
        let height = if bytes[7] == 0 { 256 } else { u16::from(bytes[7]) };
        let hotspot_x = u16::from_le_bytes([bytes[10], bytes[11]]);
        let hotspot_y = u16::from_le_bytes([bytes[12], bytes[13]]);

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
        // Locate the `anih` sub-chunk inside the RIFF ACON container
        let mut pos = 12usize;
        while pos <= bytes.len().saturating_sub(4) {
            if &bytes[pos..pos + 4] == b"anih" {
                // Full ANIHEADER chunk: 4B tag + 4B chunk_size + 36B struct
                // struct { cbSize(0), cFrames(4), cSteps(8), cx(12), cy(16), cBitCount(20), cPlanes(24), iDispRate(28), bfAttributes(32) }
                if bytes.len() - pos >= 44 {
                    let chunk_size =
                        u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap());
                    if chunk_size >= 36 {
                        let base = pos + 8;
                        let frame_count =
                            u32::from_le_bytes(bytes[base + 4..base + 8].try_into().unwrap())
                                .max(1);
                        let jif_rate_60hz =
                            u32::from_le_bytes(bytes[base + 28..base + 32].try_into().unwrap())
                                .max(1);
                        return Ok(CursorAssetFormat::AnimatedAni {
                            frame_count,
                            jif_rate_60hz,
                        });
                    }
                }
                // Minimal 16-byte RIFF/ACON/anih header marker
                return Ok(CursorAssetFormat::AnimatedAni {
                    frame_count: 1,
                    jif_rate_60hz: 1,
                });
            }
            if bytes.len() - pos < 8 {
                break;
            }
            let chunk_len = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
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

    #[inline]
    fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
        s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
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
        if Self::starts_with_ascii_ci(uri, "data:image/") {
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
                .find(|p| Self::starts_with_ascii_ci(uri, p))
            else {
                return false;
            };
            let payload = &uri[prefix.len()..];
            return !payload.is_empty()
                && payload
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=');
        }
        let allowed_scheme = Self::starts_with_ascii_ci(uri, "singularity://")
            || Self::starts_with_ascii_ci(uri, "https://");
        allowed_scheme && !uri.contains(';')
    }

    /// Registers a per-domain custom cursor override rule (rejects unsafe CSS-injectable URIs).
    pub fn set_domain_cursor_override(&mut self, domain: &str, cursor_asset_uri: &str) {
        if Self::is_safe_cursor_uri(cursor_asset_uri) {
            self.per_domain_overrides.insert(
                domain.to_ascii_lowercase(),
                cursor_asset_uri.trim().to_string(),
            );
        }
    }

    /// Generates the high-specificity CSS stylesheet injected into Blink frames to override
    /// website-defined `cursor:` declarations globally or per-domain.
    pub fn generate_css_cursor_override_sheet(&self, current_domain: &str) -> Option<String> {
        if !self.per_domain_overrides.is_empty() {
            let domain_lookup: std::borrow::Cow<'_, str> =
                if current_domain.bytes().any(|b| b.is_ascii_uppercase()) {
                    std::borrow::Cow::Owned(current_domain.to_ascii_lowercase())
                } else {
                    std::borrow::Cow::Borrowed(current_domain)
                };
            if let Some(uri) = self.per_domain_overrides.get(domain_lookup.as_ref()) {
                if Self::is_safe_cursor_uri(uri) {
                    return Some(format!(
                        "*, *::before, *::after {{ cursor: url('{}') {} {}, auto !important; }}",
                        uri, self.hotspot_offset.0, self.hotspot_offset.1
                    ));
                }
            }
        }
        if self.global_override_website_css {
            return Some(format!(
                "html, body, *, a, button, [role='button'] {{ cursor: url('singularity://cursors/active.svg') {} {}, auto !important; }}",
                self.hotspot_offset.0, self.hotspot_offset.1
            ));
        }
        None
    }

    /// Records a 200Hz+ raw pointer sample into the WGPU accretion trail ring buffer.
    pub fn record_pointer_motion(&mut self, x_px: f32, y_px: f32, timestamp_ms: f64) {
        if self.trail_ring_buffer.len() >= 64 {
            self.trail_ring_buffer.pop_front();
        }
        self.trail_ring_buffer.push_back(CursorTrailSample {
            x_px,
            y_px,
            timestamp_ms,
        });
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
}
