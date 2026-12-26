//! Unified Visual Appearance Engine: Hot-Reloadable OLED Pure Black Theme Tokens
//! and Hardware-Accelerated WGPU / WGSL Shaders.

/// Hot-Reloadable TOML/JSON OLED Pure Black (`#000000`) Theme & Token Engine.
pub mod theme {
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;

    pub const OLED_PURE_BLACK: &str = "#000000";
    pub const OLED_ELEVATED_SURFACE: &str = "#0C0D12";
    pub const OLED_BAR_BACKGROUND: &str = "#0B0C10";
    pub const OBSIDIAN_BORDER: &str = "#1A1B20";
    pub const ACCRETION_GOLD: &str = "#F0B254";
    pub const ACCRETION_GOLD_BRIGHT: &str = "#FFDF9E";
    pub const ACCRETION_VIOLET: &str = "#B975FF";
    pub const ACCRETION_CYAN: &str = "#38D9F5";
    pub const TOP_BAR_HEIGHT_PX: u32 = 46;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub enum TabBarPlacement {
        TopCompact,
        TopTwoRow,
        BottomHorizontal,
        VerticalLeftCollapsible,
        VerticalRightCollapsible,
        HiddenZeroChrome,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
    pub enum ThemeColorScheme {
        #[default]
        OledPureBlack,
        Dark,
        Light,
        AutoOs,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
    pub enum UiDensity {
        Compact,
        #[default]
        Normal,
        Touch,
    }

    impl UiDensity {
        pub fn top_bar_height_px(self) -> u32 {
            match self {
                Self::Compact => 38,
                Self::Normal => TOP_BAR_HEIGHT_PX,
                Self::Touch => 56,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
    pub enum WindowBackdropMaterial {
        #[default]
        OpaqueOled,
        Mica,
        MicaAlt,
        Acrylic,
        OsBlur,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
    pub enum ReaderThemePreset {
        #[default]
        OledBlack,
        SlateDark,
        Sepia,
        Light,
        HighContrast,
    }

    impl ReaderThemePreset {
        pub fn palette(self) -> (&'static str, &'static str, &'static str) {
            match self {
                Self::OledBlack => ("#000000", "#E2E4E9", "#F0B254"),
                Self::SlateDark => ("#12151C", "#DCE1EC", "#7CC4FA"),
                Self::Sepia => ("#F5ECD7", "#3A2F22", "#8C5A2B"),
                Self::Light => ("#FAF9F6", "#1C1E21", "#1B6EF3"),
                Self::HighContrast => ("#000000", "#FFFFFF", "#FFE600"),
            }
        }
    }

    fn default_corner_radius() -> u8 {
        10
    }
    fn default_acrylic_opacity() -> u8 {
        85
    }

    /// Complete hot-reloadable theme manifest for the Singularity UI shell.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct SingularityThemeManifest {
        pub theme_name: String,
        pub background_oled_hex: String,
        pub surface_elevated_hex: String,
        pub border_obsidian_hex: String,
        pub accent_violet_hex: String,
        pub accent_cyan_hex: String,
        pub text_primary_hex: String,
        pub text_muted_hex: String,
        pub ui_font_family: String,
        pub mono_font_family: String,
        pub target_refresh_rate_hz: u32,
        pub tab_bar_placement: TabBarPlacement,
        pub black_hole_schwarzschild_radius: f32,
        pub black_hole_kerr_spin: f32,
        #[serde(default)]
        pub color_scheme: ThemeColorScheme,
        #[serde(default)]
        pub ui_density: UiDensity,
        #[serde(default = "default_corner_radius")]
        pub corner_radius_px: u8,
        #[serde(default)]
        pub backdrop_material: WindowBackdropMaterial,
        #[serde(default = "default_acrylic_opacity")]
        pub acrylic_opacity_percent: u8,
        #[serde(default)]
        pub adaptive_site_accent: bool,
        #[serde(default)]
        pub address_bar_bottom: bool,
        #[serde(default)]
        pub custom_tokens: BTreeMap<String, String>,
    }

    impl Default for SingularityThemeManifest {
        fn default() -> Self {
            Self {
                theme_name: "Singularity Event Horizon OLED".into(),
                background_oled_hex: OLED_PURE_BLACK.into(),
                surface_elevated_hex: OLED_ELEVATED_SURFACE.into(),
                border_obsidian_hex: OBSIDIAN_BORDER.into(),
                accent_violet_hex: ACCRETION_VIOLET.into(),
                accent_cyan_hex: ACCRETION_CYAN.into(),
                text_primary_hex: "#F5F3EE".into(),
                text_muted_hex: "#5C5E65".into(),
                ui_font_family: "-apple-system, BlinkMacSystemFont, \"SF Pro Text\", \"Segoe UI Variable Display\", \"Segoe UI\", system-ui, sans-serif".into(),
                mono_font_family: "\"SF Mono\", \"Cascadia Code\", \"Consolas\", ui-monospace, monospace".into(),
                target_refresh_rate_hz: 60,
                tab_bar_placement: TabBarPlacement::TopCompact,
                black_hole_schwarzschild_radius: 1.0,
                black_hole_kerr_spin: 0.94,
                color_scheme: ThemeColorScheme::OledPureBlack,
                ui_density: UiDensity::Normal,
                corner_radius_px: default_corner_radius(),
                backdrop_material: WindowBackdropMaterial::OpaqueOled,
                acrylic_opacity_percent: default_acrylic_opacity(),
                adaptive_site_accent: false,
                address_bar_bottom: false,
                custom_tokens: BTreeMap::new(),
            }
        }
    }

    impl SingularityThemeManifest {
        pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
            toml::to_string_pretty(self)
        }

        pub fn from_toml(raw: &str) -> Result<Self, toml::de::Error> {
            toml::from_str(raw)
        }

        pub fn to_json(&self) -> Result<String, serde_json::Error> {
            serde_json::to_string_pretty(self)
        }

        pub fn from_json(raw: &str) -> Result<Self, serde_json::Error> {
            serde_json::from_str(raw)
        }

        pub fn effective_top_bar_height_px(&self) -> u32 {
            match self.tab_bar_placement {
                TabBarPlacement::TopTwoRow => self.ui_density.top_bar_height_px().saturating_add(32),
                TabBarPlacement::HiddenZeroChrome => 0,
                _ => self.ui_density.top_bar_height_px(),
            }
        }

        /// Clamps numeric visual parameters and resets malformed CSS hex colors/tokens
        /// to safe defaults so untrusted persisted manifests cannot inject CSS or NaN uniforms.
        pub fn sanitize(&mut self) {
            let defaults = Self::default();
            for (field, fallback) in [
                (&mut self.background_oled_hex, defaults.background_oled_hex.as_str()),
                (&mut self.surface_elevated_hex, defaults.surface_elevated_hex.as_str()),
                (&mut self.border_obsidian_hex, defaults.border_obsidian_hex.as_str()),
                (&mut self.accent_violet_hex, defaults.accent_violet_hex.as_str()),
                (&mut self.accent_cyan_hex, defaults.accent_cyan_hex.as_str()),
                (&mut self.text_primary_hex, defaults.text_primary_hex.as_str()),
                (&mut self.text_muted_hex, defaults.text_muted_hex.as_str()),
            ] {
                if !is_valid_hex_color(field) {
                    *field = fallback.to_string();
                }
            }
            self.target_refresh_rate_hz = self.target_refresh_rate_hz.clamp(30, 500);
            self.corner_radius_px = self.corner_radius_px.min(32);
            self.acrylic_opacity_percent = self.acrylic_opacity_percent.min(100);
            self.black_hole_schwarzschild_radius = if self.black_hole_schwarzschild_radius.is_finite() {
                self.black_hole_schwarzschild_radius.clamp(0.25, 4.0)
            } else {
                defaults.black_hole_schwarzschild_radius
            };
            self.black_hole_kerr_spin = if self.black_hole_kerr_spin.is_finite() {
                self.black_hole_kerr_spin.clamp(0.0, 0.999)
            } else {
                defaults.black_hole_kerr_spin
            };
            let has_unsafe_css_token = |s: &str| -> bool {
                let lower = s.to_ascii_lowercase();
                lower.contains("url(")
                    || lower.contains("expression(")
                    || lower.contains("@import")
                    || lower.contains("/*")
                    || lower.contains("*/")
            };

            self.theme_name = self
                .theme_name
                .chars()
                .filter(|c| !c.is_control() && !matches!(c, '<' | '>'))
                .take(128)
                .collect::<String>()
                .trim()
                .to_string();
            if self.theme_name.is_empty() {
                self.theme_name = defaults.theme_name;
            }

            for (font_field, fallback) in [
                (&mut self.ui_font_family, defaults.ui_font_family.as_str()),
                (&mut self.mono_font_family, defaults.mono_font_family.as_str()),
            ] {
                let trimmed = font_field.trim();
                let invalid = trimmed.is_empty()
                    || trimmed.len() > 256
                    || trimmed.chars().any(|c| {
                        c.is_control() || matches!(c, '{' | '}' | ';' | '<' | '>' | '\\' | '(' | ')')
                    })
                    || has_unsafe_css_token(trimmed);
                if invalid {
                    *font_field = fallback.to_string();
                } else if trimmed.len() != font_field.len() {
                    *font_field = trimmed.to_string();
                }
            }

            self.custom_tokens.retain(|k, v| {
                !k.is_empty()
                    && k.len() <= 64
                    && k.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    && is_safe_css_token_value(v)
            });
        }
    }

    fn is_safe_css_number_or_dimension(token: &str) -> bool {
        let s = token.strip_prefix(['-', '+']).unwrap_or(token);
        if s.is_empty() {
            return false;
        }
        let split_at = s
            .bytes()
            .position(|b| !(b.is_ascii_digit() || b == b'.'))
            .unwrap_or(s.len());
        let (num, unit) = s.split_at(split_at);
        if num.is_empty() || num == "." || num.bytes().filter(|&b| b == b'.').count() > 1 {
            return false;
        }
        let unit_low = unit.to_ascii_lowercase();
        matches!(
            unit_low.as_str(),
            "" | "px"
                | "rem"
                | "em"
                | "ch"
                | "ex"
                | "vw"
                | "vh"
                | "vmin"
                | "vmax"
                | "%"
                | "deg"
                | "rad"
                | "turn"
                | "s"
                | "ms"
                | "fr"
        )
    }

    fn is_safe_css_color_fn(raw: &str) -> bool {
        let lower = raw.to_ascii_lowercase();
        let Some(rest) = lower
            .strip_prefix("rgba(")
            .or_else(|| lower.strip_prefix("rgb("))
            .or_else(|| lower.strip_prefix("hsla("))
            .or_else(|| lower.strip_prefix("hsl("))
        else {
            return false;
        };
        let Some(args) = rest.strip_suffix(')') else {
            return false;
        };
        if args.trim().is_empty() {
            return false;
        }
        args.split([',', '/']).all(|part| {
            let trimmed = part.trim();
            !trimmed.is_empty()
                && trimmed
                    .split_ascii_whitespace()
                    .all(is_safe_css_number_or_dimension)
        })
    }

    fn is_safe_css_keyword(token: &str) -> bool {
        if token.is_empty() || token.len() > 40 {
            return false;
        }
        let bytes = token.as_bytes();
        (bytes[0].is_ascii_alphabetic() || bytes[0] == b'-')
            && bytes[1..]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    }

    /// Strict allowlist for `custom_tokens` CSS values (hex colors, numeric/dimension tokens,
    /// numeric-only `rgb`/`rgba`/`hsl`/`hsla` functions, and simple CSS identifier keywords).
    /// Blocks `url(...)`, `image-set(...)`, `image(...)`, `cross-fade(...)`, quotes, and escapes.
    fn is_safe_css_token_value(raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || trimmed.chars().any(char::is_control)
        {
            return false;
        }
        if is_valid_hex_color(trimmed) || is_safe_css_color_fn(trimmed) {
            return true;
        }
        let mut count = 0usize;
        for part in trimmed.split_ascii_whitespace() {
            count += 1;
            if count > 8 {
                return false;
            }
            if !(is_valid_hex_color(part)
                || is_safe_css_number_or_dimension(part)
                || is_safe_css_keyword(part))
            {
                return false;
            }
        }
        count > 0
    }

    /// Returns `true` when `raw` is a strict CSS hex color (`#RGB`, `#RGBA`, `#RRGGBB`, or `#RRGGBBAA`).
    pub fn is_valid_hex_color(raw: &str) -> bool {
        let Some(hex) = raw.strip_prefix('#') else {
            return false;
        };
        matches!(hex.len(), 3 | 4 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit())
    }
}

/// Hardware-Accelerated WGPU / WGSL Shaders (Schwarzschild Gargantua + 200Hz Cursor Trail).
pub mod shaders {
    /// WGSL Fragment Shader for the `singularity://newtab` Schwarzschild Gargantua
    /// Black Hole Gravitational Lensing background on an OLED Pure Black (`#000000`) canvas.
    pub const BLACK_HOLE_LENSING_WGSL_SHADER: &str = r#"
    struct SingularityUniforms {
        resolution: vec2<f32>,
        cursor_uv: vec2<f32>,
        time_seconds: f32,
        schwarzschild_radius: f32,
        kerr_spin: f32,
        accretion_intensity: f32,
    };

    @group(0) @binding(0)
    var<uniform> u: SingularityUniforms;

    fn geodesic_accel(p: vec3<f32>, h2: f32) -> vec3<f32> {
        let r2 = max(dot(p, p), 0.04);
        let r = sqrt(r2);
        return (-1.5 * h2 / (r2 * r2 * r)) * p;
    }

    @fragment
    fn fs_main(@builtin(position) frag_coord: vec4<f32>) -> @location(0) vec4<f32> {
        let min_dim = max(min(u.resolution.x, u.resolution.y), 1.0);
        var uv = (frag_coord.xy - 0.5 * u.resolution) / min_dim;
        uv.x = uv.x - 0.14;

        let cam_dist = 15.6 / max(u.schwarzschild_radius, 0.25);
        let elev = 0.176 + (u.cursor_uv.y - 0.5) * 0.08;
        let azim = u.time_seconds * 0.032 + (u.cursor_uv.x - 0.5) * 0.14;

        let ro = vec3<f32>(
            cam_dist * cos(elev) * sin(azim),
            cam_dist * sin(elev),
            cam_dist * cos(elev) * cos(azim),
        );
        let forward = normalize(-ro);
        let right0 = normalize(cross(forward, vec3<f32>(0.0, 1.0, 0.0)));
        let up0 = cross(right0, forward);
        let roll = -0.155;
        let right = right0 * cos(roll) + up0 * sin(roll);
        let up = -right0 * sin(roll) + up0 * cos(roll);
        let rd = normalize(forward * 1.56 + uv.x * right + uv.y * up);

        var pos = ro;
        var vel = rd;
        let h_vec = cross(pos, vel);
        let h2 = dot(h_vec, h_vec);

        var accum = vec3<f32>(0.0);
        var trans = 1.0;
        var captured = false;
        var closest_r = 100.0;

        let c_hot = vec3<f32>(1.44, 1.28, 0.98);
        let c_gold = vec3<f32>(1.08, 0.65, 0.22);
        let c_copper = vec3<f32>(0.58, 0.18, 0.04);

        for (var i: i32 = 0; i < 48; i = i + 1) {
            let r = length(pos);
            closest_r = min(closest_r, r);
            if (r <= 1.015) {
                captured = true;
                break;
            }
            if (r > 26.0 && i > 8) {
                break;
            }

            let dt = clamp(0.165 * (r - 0.90), 0.055, 0.95);
            let a1 = geodesic_accel(pos, h2);
            let mid_pos = pos + vel * (0.5 * dt);
            let mid_vel = vel + a1 * (0.5 * dt);
            let a2 = geodesic_accel(mid_pos, h2);

            let prev_pos = pos;
            pos = pos + mid_vel * dt;
            vel = normalize(vel + a2 * dt);

            if (prev_pos.y * pos.y <= 0.0) {
                let frac = abs(prev_pos.y) / (abs(prev_pos.y) + abs(pos.y) + 1e-6);
                let hit = mix(prev_pos, pos, frac);
                let hr = length(hit.xz);
                if (hr >= 1.82 && hr <= 9.60) {
                    let norm_r = clamp((hr - 1.82) / 7.78, 0.0, 1.0);
                    let tangent = normalize(vec3<f32>(-hit.z, 0.0, hit.x));
                    let beta = clamp(0.66 / sqrt(max(hr - 0.85, 0.40)), 0.0, 0.78);
                    let cos_t = dot(tangent, -vel);
                    let gamma = inverseSqrt(max(1.0 - beta * beta, 0.12));
                    let doppler = 1.0 / max(gamma * (1.0 - beta * cos_t), 0.24);
                    let beaming = pow(clamp(doppler, 0.28, 2.35), 2.50);

                    let rings = 0.55 + 0.45 * sin(hr * 11.5 - u.time_seconds * 0.6);
                    let density = smoothstep(1.82, 2.38, hr) * pow(1.0 - norm_r, 1.95) * rings;
                    var base_col = mix(c_hot, c_gold, smoothstep(0.0, 0.35, norm_r));
                    base_col = mix(base_col, c_copper, smoothstep(0.33, 0.94, norm_r));

                    let alpha = clamp(density * (0.42 + 0.50 * beaming), 0.0, 0.96);
                    accum = accum + base_col * density * beaming * 1.10 * trans * u.accretion_intensity;
                    trans = trans * (1.0 - alpha);
                    if (trans < 0.025) {
                        break;
                    }
                }
            }
        }

        if (!captured) {
            let photon_glow = exp(-max(closest_r - 1.50, 0.0) * 8.4);
            accum = accum + vec3<f32>(1.18, 0.88, 0.52) * photon_glow * 0.42 * trans;
        }

        let x = max(vec3<f32>(0.0), accum);
        let mapped = (x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14);
        return vec4<f32>(pow(clamp(mapped, vec3<f32>(0.0), vec3<f32>(1.0)), vec3<f32>(0.92)), 1.0);
    }
    "#;

    /// WGSL Shader for the 200Hz+ Custom Cursor Accretion Glow & Trail renderer.
    pub const CURSOR_ACCRETION_TRAIL_WGSL_SHADER: &str = r#"
    struct CursorTrailPoint {
        pos_px: vec2<f32>,
        age_norm: f32,
        scale: f32,
    };

    @fragment
    fn fs_cursor_glow(@location(0) local_uv: vec2<f32>, @location(1) age_norm: f32) -> @location(0) vec4<f32> {
        let dist = length(local_uv - vec2<f32>(0.5, 0.5)) * 2.0;
        let alpha = (1.0 - smoothstep(0.0, 1.0, dist)) * (1.0 - age_norm);
        let cream = vec3<f32>(1.0, 0.92, 0.74);
        let amber = vec3<f32>(0.94, 0.62, 0.24);
        let color = mix(cream, amber, age_norm);
        return vec4<f32>(color * alpha, alpha);
    }
    "#;
}

pub use shaders::*;
pub use theme::*;

#[cfg(test)]
mod tests {
    use super::theme::{is_valid_hex_color, SingularityThemeManifest};

    #[test]
    fn test_theme_manifest_sanitize_clamps_values_and_strips_css_injection() {
        assert!(is_valid_hex_color("#000"));
        assert!(is_valid_hex_color("#000000"));
        assert!(is_valid_hex_color("#F0B254FF"));
        assert!(!is_valid_hex_color("000000"));
        assert!(!is_valid_hex_color("#000000; background:url(x)"));
        assert!(!is_valid_hex_color("#GGGGGG"));

        let mut manifest = SingularityThemeManifest {
            background_oled_hex: "red; } body { display:none".into(),
            target_refresh_rate_hz: 0,
            corner_radius_px: 250,
            acrylic_opacity_percent: 250,
            black_hole_schwarzschild_radius: f32::NAN,
            black_hole_kerr_spin: 5.0,
            ..Default::default()
        };
        manifest
            .custom_tokens
            .insert("valid-token".into(), "#123456".into());
        manifest
            .custom_tokens
            .insert("bad;token".into(), "#123456".into());
        manifest
            .custom_tokens
            .insert("evil_val".into(), "1px; color:red".into());

        manifest.sanitize();

        assert_eq!(manifest.background_oled_hex, "#000000");
        assert_eq!(manifest.target_refresh_rate_hz, 30);
        assert_eq!(manifest.corner_radius_px, 32);
        assert_eq!(manifest.acrylic_opacity_percent, 100);
        assert!((manifest.black_hole_schwarzschild_radius - 1.0).abs() < f32::EPSILON);
        assert!((manifest.black_hole_kerr_spin - 0.999).abs() < 1e-6);
        assert_eq!(manifest.custom_tokens.len(), 1);
        assert_eq!(
            manifest.custom_tokens.get("valid-token").map(String::as_str),
            Some("#123456")
        );
    }
}
