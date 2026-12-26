//! Core schema definitions for the Singularity 2,000+ Settings Registry.

use crate::ascii_util::{
    ascii_lower_cow, ends_with_ignore_ascii_case, starts_with_ignore_ascii_case,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// The 9 mandatory power-user configuration categories in `singularity://settings` & `singularity://flags`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SettingCategory {
    SecurityHardening,
    PrivacyAntiFingerprinting,
    NetworkDnsHttp3,
    MullvadWireGuard,
    RenderingGpuPerformance,
    PasswordManagerCrypto,
    MediaAudioVideo,
    ThemesCursorsUiUx,
    ExtensionsPwaEcosystem,
}

impl SettingCategory {
    pub const ALL: [SettingCategory; 9] = [
        SettingCategory::SecurityHardening,
        SettingCategory::PrivacyAntiFingerprinting,
        SettingCategory::NetworkDnsHttp3,
        SettingCategory::MullvadWireGuard,
        SettingCategory::RenderingGpuPerformance,
        SettingCategory::PasswordManagerCrypto,
        SettingCategory::MediaAudioVideo,
        SettingCategory::ThemesCursorsUiUx,
        SettingCategory::ExtensionsPwaEcosystem,
    ];

    /// Returns all registered setting categories in canonical display order.
    pub fn all() -> &'static [SettingCategory] {
        &Self::ALL
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::SecurityHardening => "1. Security & Hardening",
            Self::PrivacyAntiFingerprinting => "2. Privacy & Anti-Fingerprinting",
            Self::NetworkDnsHttp3 => "3. Network, DNS & HTTP/3 Optimization",
            Self::MullvadWireGuard => "4. Mullvad VPN & WireGuard Tuning",
            Self::RenderingGpuPerformance => "5. Rendering, GPU & Performance",
            Self::PasswordManagerCrypto => "6. Password Manager & Cryptography",
            Self::MediaAudioVideo => "7. Media, Audio & Video Engine",
            Self::ThemesCursorsUiUx => "8. Themes, Cursors & UI/UX Customization",
            Self::ExtensionsPwaEcosystem => "9. Extensions, Userscripts & PWA Ecosystem",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            Self::SecurityHardening => "Process sandboxing, V8 JIT hardening, CSP/CORS policies, and DevTools CDP isolation.",
            Self::PrivacyAntiFingerprinting => "Anti-fingerprinting guards, Shields, GPC headers, forgetful browsing, and site permissions.",
            Self::NetworkDnsHttp3 => "QUIC/HTTP3, encrypted DNS, download manager, and zero-knowledge cross-device sync.",
            Self::MullvadWireGuard => "Integrated Mullvad WireGuard tunnel, DAITA padding, multihop relays, and killswitch.",
            Self::RenderingGpuPerformance => "WebGPU/Vulkan compositor, 200Hz+ frame pacing, tab freezing, resource limiters, and energy saver.",
            Self::PasswordManagerCrypto => "Argon2id vault encryption, passkeys, biometric/PIN unlock, payments, and email aliases.",
            Self::MediaAudioVideo => "Hardware video decode, 10-band EQ, PiP, built-in PDF viewer, reader mode, capture, and print.",
            Self::ThemesCursorsUiUx => "OLED themes, custom cursors, sidebar/split-view, omnibox, bookmarks, translate, and accessibility.",
            Self::ExtensionsPwaEcosystem => "MV2/MV3 extension runtime, native userscripts engine, and Progressive Web App host.",
        }
    }

    pub fn slug(&self) -> &'static str {
        match self {
            Self::SecurityHardening => "security",
            Self::PrivacyAntiFingerprinting => "privacy",
            Self::NetworkDnsHttp3 => "network",
            Self::MullvadWireGuard => "mullvad",
            Self::RenderingGpuPerformance => "rendering",
            Self::PasswordManagerCrypto => "vault",
            Self::MediaAudioVideo => "media",
            Self::ThemesCursorsUiUx => "ui",
            Self::ExtensionsPwaEcosystem => "extensions",
        }
    }

    /// Parses a [`SettingCategory`] from its canonical slug (case-insensitive).
    pub fn from_slug(slug: &str) -> Option<Self> {
        let trimmed = slug.trim();
        Self::ALL
            .iter()
            .copied()
            .find(|cat| cat.slug().eq_ignore_ascii_case(trimmed))
    }

    #[inline]
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::SecurityHardening => 0,
            Self::PrivacyAntiFingerprinting => 1,
            Self::NetworkDnsHttp3 => 2,
            Self::MullvadWireGuard => 3,
            Self::RenderingGpuPerformance => 4,
            Self::PasswordManagerCrypto => 5,
            Self::MediaAudioVideo => 6,
            Self::ThemesCursorsUiUx => 7,
            Self::ExtensionsPwaEcosystem => 8,
        }
    }
}

impl fmt::Display for SettingCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

/// Target internal browser subsystem notified on live hot-reload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TargetSubsystem {
    ChromiumSandbox,
    V8Engine,
    BlinkFingerprintingGuard,
    RustNetworkPool,
    MullvadWireGuardTunnel,
    GpuCompositor,
    Argon2Vault,
    MediaPipeline,
    OledThemeEngine,
    CustomCursorEngine,
    ExtensionRuntime,
    UserscriptEngine,
    PwaHost,
    SyncEngine,
    TranslateEngine,
    AccessibilityEngine,
    DevToolsEngine,
}

impl TargetSubsystem {
    pub const ALL: [TargetSubsystem; 17] = [
        Self::ChromiumSandbox,
        Self::V8Engine,
        Self::BlinkFingerprintingGuard,
        Self::RustNetworkPool,
        Self::MullvadWireGuardTunnel,
        Self::GpuCompositor,
        Self::Argon2Vault,
        Self::MediaPipeline,
        Self::OledThemeEngine,
        Self::CustomCursorEngine,
        Self::ExtensionRuntime,
        Self::UserscriptEngine,
        Self::PwaHost,
        Self::SyncEngine,
        Self::TranslateEngine,
        Self::AccessibilityEngine,
        Self::DevToolsEngine,
    ];

    pub fn slug(&self) -> &'static str {
        match self {
            Self::ChromiumSandbox => "chromium_sandbox",
            Self::V8Engine => "v8_engine",
            Self::BlinkFingerprintingGuard => "blink_fingerprinting_guard",
            Self::RustNetworkPool => "rust_network_pool",
            Self::MullvadWireGuardTunnel => "mullvad_wireguard_tunnel",
            Self::GpuCompositor => "gpu_compositor",
            Self::Argon2Vault => "argon2_vault",
            Self::MediaPipeline => "media_pipeline",
            Self::OledThemeEngine => "oled_theme_engine",
            Self::CustomCursorEngine => "custom_cursor_engine",
            Self::ExtensionRuntime => "extension_runtime",
            Self::UserscriptEngine => "userscript_engine",
            Self::PwaHost => "pwa_host",
            Self::SyncEngine => "sync_engine",
            Self::TranslateEngine => "translate_engine",
            Self::AccessibilityEngine => "accessibility_engine",
            Self::DevToolsEngine => "devtools_engine",
        }
    }

    /// Parses a [`TargetSubsystem`] from its canonical slug (case-insensitive).
    pub fn from_slug(slug: &str) -> Option<Self> {
        let trimmed = slug.trim();
        Self::ALL
            .iter()
            .copied()
            .find(|sub| sub.slug().eq_ignore_ascii_case(trimmed))
    }
}

/// Strongly-typed configuration value supporting booleans, integers, floats, strings, and RGBA hex tokens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", deny_unknown_fields)]
pub enum SettingValue {
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    ColorHex(String),
}

impl SettingValue {
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_float(&self) -> Option<f64> {
        match self {
            Self::Float(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) | Self::ColorHex(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn matches_type(&self, other: &Self) -> bool {
         matches!(
            (self, other),
            (Self::Bool(_), Self::Bool(_))
                | (Self::Int(_), Self::Int(_))
                | (Self::Float(_), Self::Float(_))
                | (Self::Text(_), Self::Text(_))
                | (Self::ColorHex(_), Self::ColorHex(_))
        )
    }
}

impl fmt::Display for SettingValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool(b) => write!(f, "{}", b),
            Self::Int(i) => write!(f, "{}", i),
            Self::Float(fl) => write!(f, "{:.4}", fl),
            Self::Text(s) => write!(f, "\"{}\"", s),
            Self::ColorHex(c) => write!(f, "{}", c),
        }
    }
}

/// Explicit endpoint URI class used by [`ValueConstraint::EndpointUri`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EndpointKind {
    Https,
    Dns,
    Proxy,
    MullvadApi,
}

/// Optional numeric or enum constraint validation rules for a setting.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ValueConstraint {
    Unconstrained,
    IntRange { min: i64, max: i64 },
    FloatRange { min: f64, max: f64 },
    AllowedValues(Vec<String>),
    HexColorFormat,
    MullvadAccountNumber,
    RelayHostname,
    PowerOfTwoInt { min: i64, max: i64 },
    EndpointUri { kind: EndpointKind },
}

/// Placeholder string emitted when redacting sensitive settings in diff exports.
pub const REDACTED_SECRET_PLACEHOLDER: &str = "[REDACTED]";

/// Returns `true` for known secret/credential setting keys that must be omitted or redacted
/// from default TOML, JSON, diff JSON, and SQLite exports.
pub fn is_sensitive_setting_key(key: &str) -> bool {
    matches!(
        key,
        "mullvad.account.number_16_digit" | "privacy.canvas.session_master_seed"
    )
}

fn is_valid_mullvad_account_number(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_relay_hostname(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 3 || bytes.len() > 63 {
        return false;
    }
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' || s.contains("--") {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'.')
    {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty() && !label.starts_with('-') && !label.ends_with('-')
    }) && s.contains('-')
}

const MAX_SETTING_TEXT_LEN: usize = 4096;

/// Chromium switches whose legitimate string values contain internal ASCII spaces.
const SPACE_ALLOWED_CHROMIUM_SWITCHES: &[&str] = &[
    "user-agent",
    "webgl-spoof-vendor",
    "webgl-spoof-renderer",
    "singularity-global-csp",
];

/// Maximum allowed byte length for a hierarchical setting key.
const MAX_SETTING_KEY_LEN: usize = 256;

/// Validates that a hierarchical setting key obeys the strict catalog key format:
/// non-empty, `<= 256` bytes, ASCII lowercase/digits/`_`/`.`, no leading/trailing `.`, and no `..`.
pub fn is_valid_setting_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_SETTING_KEY_LEN
        && !key.starts_with('.')
        && !key.ends_with('.')
        && !key.contains("..")
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
}

#[inline]
fn contains_control_or_nul(s: &str) -> bool {
    // Note: `'\0'.is_control()` is `true`, so a single pass detects both NUL and all control chars.
    s.chars().any(char::is_control)
}

fn is_valid_hex_color(c: &str) -> bool {
    c.starts_with('#')
        && (c.len() == 7 || c.len() == 9)
        && c[1..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_chromium_switch_name(switch: &str) -> bool {
    !switch.is_empty()
        && !switch.starts_with('-')
        && !switch.contains("--")
        && switch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_safe_csp_value(value: &str) -> bool {
    const ALLOWED_QUOTED: &[&str] = &[
        "'none'",
        "'self'",
        "'unsafe-inline'",
        "'unsafe-eval'",
        "'wasm-unsafe-eval'",
        "'strict-dynamic'",
        "'report-sample'",
        "'unsafe-hashes'",
    ];
    for directive in value.split(';') {
        for tok in directive.split_whitespace() {
            if tok.contains('\'') && !ALLOWED_QUOTED.contains(&tok) {
                return false;
            }
        }
    }
    true
}

fn is_safe_cli_value(switch: &str, value: &str) -> bool {
    if contains_control_or_nul(value) || value.len() > MAX_SETTING_TEXT_LEN {
        return false;
    }
    if value.is_empty() {
        return true;
    }
    if value.starts_with('-')
        || value.contains("--")
        || value
            .bytes()
            .any(|b| matches!(b, b'"' | b'`' | b'\\' | b'|' | b'&' | b'$'))
    {
        return false;
    }

    if SPACE_ALLOWED_CHROMIUM_SWITCHES
        .iter()
        .any(|allowed| switch.eq_ignore_ascii_case(allowed))
    {
        if value != value.trim() {
            return false;
        }
        if value.chars().any(|c| c.is_whitespace() && c != ' ') {
            return false;
        }
        if value.split(' ').any(|tok| tok.starts_with('-')) {
            return false;
        }
        if switch.eq_ignore_ascii_case("singularity-global-csp") {
            return is_safe_csp_value(value);
        }
        if switch.eq_ignore_ascii_case("user-agent") {
            return !value.contains('\'');
        }
        !value.chars().any(|c| matches!(c, '\'' | ';'))
    } else {
        !value
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '\'' | ';'))
    }
}

fn is_reserved_windows_device_name(segment: &str) -> bool {
    let trimmed = segment.trim_end_matches([' ', '.']);
    let stem = trimmed.split('.').next().unwrap_or("");
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn has_reserved_device_segment(path: &str) -> bool {
    path.split(['/', '\\'])
        .filter(|seg| !seg.is_empty())
        .any(is_reserved_windows_device_name)
}

fn is_path_sensitive_key(key_lower: &str) -> bool {
    if key_lower.starts_with("ui.keybind.") {
        return false;
    }
    key_lower.contains("path")
        || key_lower.contains("dir")
        || key_lower.contains("file")
        || key_lower.contains("folder")
        || key_lower.contains("cursor")
        || key_lower.contains("theme")
        || key_lower.contains("vault")
}

fn is_single_component_path_key(key_lower: &str) -> bool {
    key_lower.ends_with(".default_folder") || key_lower.ends_with(".filename_template")
}

fn has_unsafe_path(key_lower: &str, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    if value != value.trim() {
        return true;
    }
    let starts_with_file_scheme = starts_with_ignore_ascii_case(value, "file:");
    if value.contains("..")
        || value.starts_with("\\\\")
        || value.starts_with("//")
        || starts_with_file_scheme
    {
        return true;
    }
    if value.as_bytes().contains(&b'%') {
        let lower = ascii_lower_cow(value);
        if lower.contains("%2e%2e")
            || lower.contains("%2e.")
            || lower.contains(".%2e")
            || lower.contains("%2f")
            || lower.contains("%5c")
            || lower.contains("%00")
            || lower.contains("%252e")
            || lower.contains("%252f")
            || lower.contains("%255c")
            || lower.contains("%2500")
        {
            return true;
        }
    }

    if is_single_component_path_key(key_lower) {
        return value == "."
            || value.contains('/')
            || value.contains('\\')
            || value.contains(':')
            || is_reserved_windows_device_name(value);
    }

    if starts_with_ignore_ascii_case(value, "builtin://") {
        let rest = &value[10..];
        let allow_builtin = key_lower.contains("cursor") || key_lower.contains("theme");
        return !allow_builtin
            || rest.is_empty()
            || rest.contains('\\')
            || rest.contains(':')
            || rest.starts_with('/')
            || has_reserved_device_segment(rest);
    }

    // Refuse raw absolute POSIX/Windows paths, drive-relative paths (`C:...`), Windows ADS (`foo:stream`),
    // reserved DOS device names (`CON`, `NUL`, etc.), and `~otheruser/`
    if value.starts_with('/') || value.starts_with('\\') || value.contains(':') {
        return true;
    }
    if has_reserved_device_segment(value) {
        return true;
    }
    if let Some(after_tilde) = value.strip_prefix('~') {
        if !after_tilde.is_empty() && !after_tilde.starts_with('/') && !after_tilde.starts_with('\\')
        {
            return true;
        }
    }
    false
}

fn is_endpoint_like_key(key_lower: &str, constraint: &ValueConstraint) -> bool {
    if matches!(constraint, ValueConstraint::AllowedValues(_)) {
        return false;
    }
    if key_lower.starts_with("ui.keybind.") {
        return false;
    }
    key_lower.contains("endpoint")
        || key_lower.contains("url")
        || key_lower.contains("proxy")
        || key_lower.contains("dns")
}

fn is_allowed_mullvad_tunnel_dns_ip(ip: std::net::IpAddr) -> bool {
    matches!(
        ip,
        std::net::IpAddr::V4(v4)
            if v4 == std::net::Ipv4Addr::new(100, 64, 0, 7)
                || v4 == std::net::Ipv4Addr::new(10, 64, 0, 1)
    )
}

#[cfg(test)]
fn is_forbidden_ip(ip: std::net::IpAddr, allow_private_proxy: bool) -> bool {
    is_forbidden_ip_for_context(ip, allow_private_proxy, false)
}

fn is_forbidden_ip_for_context(
    ip: std::net::IpAddr,
    allow_private_proxy: bool,
    is_dns_endpoint: bool,
) -> bool {
    if is_dns_endpoint && is_allowed_mullvad_tunnel_dns_ip(ip) {
        return false;
    }
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            let is_link_local = a == 169 && b == 254;
            let is_private =
                a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168);
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            let is_reserved_future = a >= 240;
            if a == 0
                || v4.is_unspecified()
                || is_link_local
                || v4.is_multicast()
                || v4.is_broadcast()
                || is_reserved_future
            {
                return true;
            }
            if !allow_private_proxy && (v4.is_loopback() || is_private || is_cgnat) {
                return true;
            }
            false
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            let is_ula = (seg[0] & 0xfe00) == 0xfc00;
            let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
            let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
            let is_local_nat64 = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001;
            let is_6to4 = seg[0] == 0x2002;
            let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
            if v6.is_unspecified() || is_link_local || v6.is_multicast() {
                return true;
            }
            if !allow_private_proxy
                && (v6.is_loopback()
                    || is_ula
                    || is_site_local
                    || is_local_nat64
                    || is_6to4
                    || is_teredo)
            {
                return true;
            }
            // RFC 3056 6to4 embeds IPv4 in seg[1..=2]
            if is_6to4 {
                let mapped = std::net::Ipv4Addr::new(
                    (seg[1] >> 8) as u8,
                    (seg[1] & 0xff) as u8,
                    (seg[2] >> 8) as u8,
                    (seg[2] & 0xff) as u8,
                );
                return is_forbidden_ip_for_context(
                    std::net::IpAddr::V4(mapped),
                    allow_private_proxy,
                    false,
                );
            }
            // RFC 4380 Teredo (2001:0000::/32): server IPv4 in seg[2..=3],
            // obfuscated client IPv4 (XOR 0xffff) in seg[6..=7].
            if is_teredo {
                let server = std::net::Ipv4Addr::new(
                    (seg[2] >> 8) as u8,
                    (seg[2] & 0xff) as u8,
                    (seg[3] >> 8) as u8,
                    (seg[3] & 0xff) as u8,
                );
                let c6 = !seg[6];
                let c7 = !seg[7];
                let client = std::net::Ipv4Addr::new(
                    (c6 >> 8) as u8,
                    (c6 & 0xff) as u8,
                    (c7 >> 8) as u8,
                    (c7 & 0xff) as u8,
                );
                return is_forbidden_ip_for_context(
                    std::net::IpAddr::V4(client),
                    allow_private_proxy,
                    false,
                ) || is_forbidden_ip_for_context(
                    std::net::IpAddr::V4(server),
                    allow_private_proxy,
                    false,
                );
            }
            // Check IPv4-mapped (::ffff:a.b.c.d), deprecated IPv4-compatible (::a.b.c.d, excluding :: and ::1),
            // IPv4-translated (::ffff:0:a.b.c.d), NAT64 well-known (64:ff9b::a.b.c.d), and local-use NAT64 (64:ff9b:1::a.b.c.d)
            let has_embedded_v4 = (seg[0..5] == [0, 0, 0, 0, 0]
                && (seg[5] == 0xffff || (seg[5] == 0 && (seg[6] != 0 || seg[7] > 1))))
                || (seg[0..4] == [0, 0, 0, 0] && seg[4] == 0xffff && seg[5] == 0)
                || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0])
                || (is_local_nat64 && seg[3..6] == [0, 0, 0]);
            if has_embedded_v4 {
                let mapped = std::net::Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    (seg[6] & 0xff) as u8,
                    (seg[7] >> 8) as u8,
                    (seg[7] & 0xff) as u8,
                );
                return is_forbidden_ip_for_context(
                    std::net::IpAddr::V4(mapped),
                    allow_private_proxy,
                    false,
                );
            }
            false
        }
    }
}

fn is_ambiguous_numeric_host(host: &str) -> bool {
    if host.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if host.starts_with("0x") || host.starts_with("0X") {
        return true;
    }
    let mut label_count = 0usize;
    let mut all_non_empty_digits = true;
    let mut all_non_empty_hex_or_x = true;
    let mut any_leading_zero_or_hex = false;
    for l in host.split('.') {
        label_count += 1;
        if l.is_empty() {
            all_non_empty_digits = false;
            all_non_empty_hex_or_x = false;
            continue;
        }
        if all_non_empty_digits && !l.bytes().all(|b| b.is_ascii_digit()) {
            all_non_empty_digits = false;
        }
        if all_non_empty_hex_or_x
            && !l
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'x' || b == b'X')
        {
            all_non_empty_hex_or_x = false;
        }
        if !any_leading_zero_or_hex
            && ((l.len() > 1 && l.starts_with('0'))
                || l.starts_with("0x")
                || l.starts_with("0X"))
        {
            any_leading_zero_or_hex = true;
        }
    }
    // Shorthand IPv4 literals (e.g., `127.1`, `169.254.43518`) have < 4 all-numeric labels.
    if label_count <= 3 && all_non_empty_digits {
        return true;
    }
    if label_count <= 4 && all_non_empty_hex_or_x && any_leading_zero_or_hex {
        return true;
    }
    false
}

fn is_valid_host_port(host_port: &str, kind: EndpointKind) -> bool {
    let is_proxy = kind == EndpointKind::Proxy;
    let is_dns = kind == EndpointKind::Dns;
    let is_mullvad_api = kind == EndpointKind::MullvadApi;
    if host_port.is_empty() {
        return false;
    }
    let (host, port_opt) = if let Some(rest) = host_port.strip_prefix('[') {
        let Some((ipv6, after_bracket)) = rest.split_once(']') else {
            return false;
        };
        let Ok(addr) = ipv6.parse::<std::net::Ipv6Addr>() else {
            return false;
        };
        if is_forbidden_ip_for_context(std::net::IpAddr::V6(addr), is_proxy, is_dns) {
            return false;
        }
        let port = if after_bracket.is_empty() {
            None
        } else {
            let Some(p) = after_bracket.strip_prefix(':') else {
                return false;
            };
            Some(p)
        };
        (ipv6, port)
    } else {
        match host_port.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (host_port, None),
        }
    };

    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || !port_str.parse::<u16>().is_ok_and(|p| p > 0)
        {
            return false;
        }
    }

    if !host_port.starts_with('[') {
        if host.is_empty()
            || host.starts_with('.')
            || host.ends_with('.')
            || host.starts_with('-')
            || host.ends_with('-')
            || host.contains("..")
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return false;
        }
        if is_ambiguous_numeric_host(host) {
            return false;
        }
        if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
            if is_forbidden_ip_for_context(std::net::IpAddr::V4(v4), is_proxy, is_dns) {
                return false;
            }
        } else if !is_proxy
            && (host.eq_ignore_ascii_case("localhost")
                || ends_with_ignore_ascii_case(host, ".localhost")
                || host.eq_ignore_ascii_case("localhost.localdomain")
                || host.eq_ignore_ascii_case("metadata.google.internal")
                || host.eq_ignore_ascii_case("metadata.goog"))
        {
            return false;
        }
        if is_mullvad_api
            && !host.eq_ignore_ascii_case("api.mullvad.net")
            && !ends_with_ignore_ascii_case(host, ".mullvad.net")
        {
            return false;
        }
    } else if is_mullvad_api {
        return false;
    }

    true
}

fn infer_endpoint_kind(key_lower: &str) -> EndpointKind {
    if key_lower == "mullvad.api.endpoint_url" {
        EndpointKind::MullvadApi
    } else if key_lower.contains("proxy") {
        EndpointKind::Proxy
    } else if key_lower.contains("dns") {
        EndpointKind::Dns
    } else {
        EndpointKind::Https
    }
}

fn is_valid_endpoint_uri_kind(kind: EndpointKind, value: &str, allow_empty: bool) -> bool {
    if value.is_empty() {
        return allow_empty;
    }
    if contains_control_or_nul(value)
        || value.chars().any(char::is_whitespace)
        || value.contains("--")
        || value
            .bytes()
            .any(|b| matches!(b, b'"' | b'\'' | b'`' | b'<' | b'>' | b';' | b'|' | b'\\'))
    {
        return false;
    }

    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    let is_proxy = kind == EndpointKind::Proxy;
    let allowed_schemes: &[&str] = match kind {
        EndpointKind::Proxy => &["socks5h", "socks5", "https"],
        EndpointKind::Dns => &["https", "quic", "tls", "h3"],
        EndpointKind::Https | EndpointKind::MullvadApi => &["https"],
    };
    if !allowed_schemes
        .iter()
        .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
    {
        return false;
    }

    if rest.is_empty() || rest.contains("..") || rest.contains("%00") {
        return false;
    }

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return false;
    }

    let host_port = if let Some((userinfo, hp)) = authority.rsplit_once('@') {
        if !is_proxy || userinfo.is_empty() || userinfo.contains('@') {
            return false;
        }
        hp
    } else {
        authority
    };

    is_valid_host_port(host_port, kind)
}

fn is_valid_endpoint_uri(key_lower: &str, value: &str, default_is_empty: bool) -> bool {
    let kind = infer_endpoint_kind(key_lower);
    let allow_empty = default_is_empty || key_lower.contains("proxy") || key_lower.contains("fallback");
    is_valid_endpoint_uri_kind(kind, value, allow_empty)
}

fn strip_uri_credentials(uri: &str) -> String {
    let Some((scheme, rest)) = uri.split_once("://") else {
        return uri.to_string();
    };
    let auth_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(auth_end);
    if let Some((_, host_port)) = authority.rsplit_once('@') {
        format!("{}://{}{}", scheme, host_port, suffix)
    } else {
        uri.to_string()
    }
}

impl ValueConstraint {
    pub fn validate(&self, val: &SettingValue) -> bool {
        match val {
            SettingValue::Float(v) if !v.is_finite() => return false,
            SettingValue::Text(s) => {
                if contains_control_or_nul(s) || s.len() > MAX_SETTING_TEXT_LEN {
                    return false;
                }
            }
            SettingValue::ColorHex(c)
                if (contains_control_or_nul(c) || !is_valid_hex_color(c)) => {
                    return false;
                }
            _ => {}
        }

        match (self, val) {
            (Self::Unconstrained, _) => true,
            (Self::IntRange { min, max }, SettingValue::Int(v)) => min <= max && v >= min && v <= max,
            (Self::FloatRange { min, max }, SettingValue::Float(v)) => {
                min.is_finite() && max.is_finite() && min <= max && v >= min && v <= max
            }
            (Self::AllowedValues(allowed), SettingValue::Text(s)) => allowed.contains(s),
            (Self::HexColorFormat, SettingValue::ColorHex(c)) => is_valid_hex_color(c),
            (Self::MullvadAccountNumber, SettingValue::Text(s)) => {
                is_valid_mullvad_account_number(s)
            }
            (Self::RelayHostname, SettingValue::Text(s)) => is_valid_relay_hostname(s),
            (Self::PowerOfTwoInt { min, max }, SettingValue::Int(v)) => {
                min <= max && v >= min && v <= max && *v > 0 && (*v as u64).is_power_of_two()
            }
            (Self::EndpointUri { kind }, SettingValue::Text(s)) => {
                is_valid_endpoint_uri_kind(*kind, s, true)
            }
            _ => false,
        }
    }
}

/// Complete schema definition and active state for a single setting in `singularity://settings`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingEntry {
    pub id: usize,
    pub key: String,
    pub category: SettingCategory,
    pub subsystem: TargetSubsystem,
    pub title: String,
    pub description: String,
    pub default_value: SettingValue,
    pub current_value: SettingValue,
    pub constraint: ValueConstraint,
    pub chromium_switch: Option<String>,
    pub hot_reloadable: bool,
    /// When `true`, the setting holds secret/credential material and is omitted or redacted
    /// from default TOML, JSON, diff JSON, and SQLite exports.
    #[serde(default)]
    pub sensitive: bool,
    /// When `true`, the setting is not yet wired to a live runtime consumer and is surfaced
    /// explicitly as experimental so users are not misled.
    #[serde(default)]
    pub experimental: bool,
}

impl SettingEntry {
    pub fn is_modified(&self) -> bool {
        self.current_value != self.default_value
    }

    /// Returns `true` if this entry contains secret material requiring export redaction/omission.
    pub fn is_sensitive(&self) -> bool {
        self.sensitive || is_sensitive_setting_key(&self.key)
    }

    /// Returns `true` if this entry is experimental / not yet wired to a runtime subsystem.
    pub fn is_experimental(&self) -> bool {
        self.experimental
    }

    /// Validates both type/constraint compliance and security invariants (control chars/NUL,
    /// CLI switch argument injection, path traversal, and endpoint/URL/proxy/DNS scheme safety).
    pub fn validate_value(&self, val: &SettingValue) -> bool {
        if !self.default_value.matches_type(val) || !self.constraint.validate(val) {
            return false;
        }

        if let SettingValue::Text(s) = val {
            if let Some(ref switch) = self.chromium_switch {
                if !is_valid_chromium_switch_name(switch) || !is_safe_cli_value(switch, s) {
                    return false;
                }
            }

            let key_lower = ascii_lower_cow(&self.key);
            if let ValueConstraint::EndpointUri { kind } = self.constraint {
                let default_is_empty = self.default_value.as_str() == Some("");
                let allow_empty = default_is_empty
                    || kind == EndpointKind::Proxy
                    || key_lower.contains("fallback");
                if !is_valid_endpoint_uri_kind(kind, s, allow_empty) {
                    return false;
                }
            } else if is_endpoint_like_key(&key_lower, &self.constraint) {
                let default_is_empty = self.default_value.as_str() == Some("");
                if !is_valid_endpoint_uri(&key_lower, s, default_is_empty) {
                    return false;
                }
            } else if is_path_sensitive_key(&key_lower) && has_unsafe_path(&key_lower, s) {
                return false;
            }
        }

        true
    }

    fn switch_expects_bytes_from_mib(&self, switch: &str) -> bool {
        let sw_lower = ascii_lower_cow(switch);
        if sw_lower == "disk-cache-size" || sw_lower == "media-cache-size" {
            return true;
        }
        let key_lower = ascii_lower_cow(&self.key);
        let key_is_mib = key_lower.ends_with("_mb")
            || key_lower.ends_with("_mib")
            || key_lower.contains("_mb_")
            || key_lower.contains("_mib_");
        let switch_is_bytes = !sw_lower.ends_with("-mb")
            && !sw_lower.ends_with("-mib")
            && !sw_lower.ends_with("-gb")
            && !sw_lower.ends_with("-kb");
        key_is_mib && switch_is_bytes
    }

    /// Formats the corresponding Chromium command-line switch or gn feature override if mapped.
    pub fn to_chromium_cli_arg(&self) -> Option<String> {
        let switch = self.chromium_switch.as_ref()?;
        if !is_valid_chromium_switch_name(switch) {
            return None;
        }

        match &self.current_value {
            SettingValue::Bool(true) => Some(format!("--{}", switch)),
            SettingValue::Bool(false) => None,
            SettingValue::Int(v) => {
                if self.switch_expects_bytes_from_mib(switch) {
                    if *v < 0 {
                        return None;
                    }
                    let bytes = v.saturating_mul(1024 * 1024);
                    Some(format!("--{}={}", switch, bytes))
                } else {
                    Some(format!("--{}={}", switch, v))
                }
            }
            SettingValue::Float(v) => {
                if !v.is_finite() {
                    return None;
                }
                Some(format!("--{}={:.4}", switch, v))
            }
            SettingValue::Text(s) => {
                if s.trim().is_empty() {
                    return None;
                }
                if !is_safe_cli_value(switch, s) || !self.validate_value(&self.current_value) {
                    return None;
                }
                // Strip any proxy credentials so secrets never leak into `/proc/<pid>/cmdline` or OS process listings.
                // Note: returned strings are argv elements only and must never be interpolated into a shell command.
                if switch.eq_ignore_ascii_case("proxy-server") {
                    let sanitized = strip_uri_credentials(s);
                    Some(format!("--{}={}", switch, sanitized))
                } else {
                    Some(format!("--{}={}", switch, s))
                }
            }
            SettingValue::ColorHex(c) => {
                if c.trim().is_empty() || !is_valid_hex_color(c) || !is_safe_cli_value(switch, c) {
                    return None;
                }
                Some(format!("--{}={}", switch, c))
            }
        }
    }
}

/// Event emitted to live subsystem hooks whenever a setting is mutated at runtime.
#[derive(Debug, Clone)]
pub struct HotReloadEvent {
    pub key: String,
    pub category: SettingCategory,
    pub subsystem: TargetSubsystem,
    pub old_value: SettingValue,
    pub new_value: SettingValue,
    pub chromium_cli_arg: Option<String>,
    pub requires_restart: bool,
}

/// Alias for [`SettingEntry`] representing the full metadata descriptor of a setting.
pub type SettingDescriptor = SettingEntry;

/// Serializable diff row describing a single modified setting relative to its factory default.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingDiffRow {
    pub id: usize,
    pub key: String,
    pub category: SettingCategory,
    pub subsystem: TargetSubsystem,
    pub title: String,
    pub default_value: SettingValue,
    pub current_value: SettingValue,
    pub hot_reloadable: bool,
    pub locked_by_policy: bool,
}

/// Extensible catalog provider trait allowing new setting domains, subsystems, or plugins
/// to contribute typed [`SettingEntry`] descriptors to a [`crate::SettingsRegistry`] without
/// modifying core registry internals.
pub trait SettingsCatalogProvider: Send + Sync {
    /// Unique identifier for this catalog provider (e.g. `"builtin.catalog"`, `"plugin.ai"`).
    fn provider_id(&self) -> &str;

    /// Appends this provider's setting entries into `out`.
    /// Sequential entry IDs are normalized automatically during registration.
    fn register_entries(&self, out: &mut Vec<SettingEntry>);
}

/// Lightweight closure-backed [`SettingsCatalogProvider`] so new setting domains can be
/// plugged in cleanly in a few lines without boilerplate struct definitions.
pub struct FnCatalogProvider<F>
where
    F: Fn(&mut Vec<SettingEntry>) + Send + Sync,
{
    id: String,
    builder: F,
}

impl<F> FnCatalogProvider<F>
where
    F: Fn(&mut Vec<SettingEntry>) + Send + Sync,
{
    pub fn new(id: impl Into<String>, builder: F) -> Self {
        Self {
            id: id.into(),
            builder,
        }
    }
}

impl<F> SettingsCatalogProvider for FnCatalogProvider<F>
where
    F: Fn(&mut Vec<SettingEntry>) + Send + Sync,
{
    fn provider_id(&self) -> &str {
        &self.id
    }

    fn register_entries(&self, out: &mut Vec<SettingEntry>) {
        (self.builder)(out);
    }
}

/// Extensible runtime validator evaluated by [`crate::SettingsRegistry`] whenever a setting
/// value is mutated, batch-applied, imported, or enforced via enterprise policy.
pub trait SettingValidator: Send + Sync {
    /// Human-readable validator rule name surfaced in [`crate::RegistryError::ValidationRejected`].
    fn name(&self) -> &str;

    /// Fast predicate indicating whether this validator applies to `entry`.
    fn applies_to(&self, entry: &SettingEntry) -> bool {
        let _ = entry;
        true
    }

    /// Validates `candidate` for `entry`, returning `Ok(())` if permitted or `Err(reason)` if rejected.
    fn validate(&self, entry: &SettingEntry, candidate: &SettingValue) -> Result<(), String>;
}

/// Zero-allocation static compile-time representation of [`SettingValue`] stored in `.rodata`.
#[derive(Debug, Clone, Copy)]
pub(crate) enum StaticSettingValue {
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(&'static str),
    ColorHex(&'static str),
}

impl StaticSettingValue {
    #[inline]
    pub(crate) fn to_setting_value(self) -> SettingValue {
        match self {
            Self::Bool(v) => SettingValue::Bool(v),
            Self::Int(v) => SettingValue::Int(v),
            Self::Float(v) => SettingValue::Float(v),
            Self::Text(s) => SettingValue::Text(s.to_string()),
            Self::ColorHex(s) => SettingValue::ColorHex(s.to_string()),
        }
    }
}

/// Zero-allocation static compile-time representation of [`ValueConstraint`] stored in `.rodata`.
#[derive(Debug, Clone, Copy)]
pub(crate) enum StaticValueConstraint {
    Unconstrained,
    IntRange { min: i64, max: i64 },
    FloatRange { min: f64, max: f64 },
    AllowedValues(&'static [&'static str]),
    HexColorFormat,
    MullvadAccountNumber,
    RelayHostname,
    PowerOfTwoInt { min: i64, max: i64 },
    EndpointUri { kind: EndpointKind },
}

impl StaticValueConstraint {
    #[inline]
    pub(crate) fn to_value_constraint(self) -> ValueConstraint {
        match self {
            Self::Unconstrained => ValueConstraint::Unconstrained,
            Self::IntRange { min, max } => ValueConstraint::IntRange { min, max },
            Self::FloatRange { min, max } => ValueConstraint::FloatRange { min, max },
            Self::AllowedValues(vals) => {
                ValueConstraint::AllowedValues(vals.iter().map(|&s| s.to_string()).collect())
            }
            Self::HexColorFormat => ValueConstraint::HexColorFormat,
            Self::MullvadAccountNumber => ValueConstraint::MullvadAccountNumber,
            Self::RelayHostname => ValueConstraint::RelayHostname,
            Self::PowerOfTwoInt { min, max } => ValueConstraint::PowerOfTwoInt { min, max },
            Self::EndpointUri { kind } => ValueConstraint::EndpointUri { kind },
        }
    }
}

/// Compact static compile-time descriptor for a single catalog setting entry stored in `.rodata`.
/// Positional fields: `(key, title, description, default_value, constraint, chromium_switch, hot_reloadable)`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StaticSettingSpec(
    pub(crate) &'static str,
    pub(crate) &'static str,
    pub(crate) &'static str,
    pub(crate) StaticSettingValue,
    pub(crate) StaticValueConstraint,
    pub(crate) Option<&'static str>,
    pub(crate) bool,
);

/// Static compile-time batch of settings sharing a category and target subsystem.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StaticSettingBatch {
    pub(crate) category: SettingCategory,
    pub(crate) subsystem: TargetSubsystem,
    pub(crate) entries: &'static [StaticSettingSpec],
}

/// Default value generator for an axis inside a [`StaticMatrixSpec`].
#[derive(Debug, Clone, Copy)]
pub(crate) enum StaticMatrixDefault {
    Static(StaticSettingValue),
    RankIndexPlusOne,
    FormattedText {
        prefix: &'static str,
        suffix: &'static str,
    },
    SecondaryItemText,
}

/// Static descriptor for a single parameter axis inside a [`StaticMatrixSpec`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct StaticMatrixAxis {
    pub(crate) suffix: &'static str,
    pub(crate) title_prefix: &'static str,
    pub(crate) title_suffix: &'static str,
    pub(crate) desc_prefix: &'static str,
    pub(crate) desc_suffix: &'static str,
    pub(crate) default_value: StaticMatrixDefault,
    pub(crate) constraint: StaticValueConstraint,
    pub(crate) switch_prefix: Option<&'static str>,
    pub(crate) hot_reloadable: bool,
}

/// Item list for a [`StaticMatrixSpec`], either single keys or `(key, default_text)` pairs.
#[derive(Debug, Clone, Copy)]
pub(crate) enum StaticMatrixItems {
    Single(&'static [&'static str]),
    Paired(&'static [(&'static str, &'static str)]),
}

/// Static compile-time descriptor for a parameter-matrix setting family.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StaticMatrixSpec {
    pub(crate) category: SettingCategory,
    pub(crate) subsystem: TargetSubsystem,
    pub(crate) key_prefix: &'static str,
    pub(crate) items: StaticMatrixItems,
    pub(crate) axes: &'static [StaticMatrixAxis],
}

/// Ordered section entry inside the static settings catalog table.
#[derive(Debug, Clone, Copy)]
pub(crate) enum StaticCatalogSection {
    Batch(&'static StaticSettingBatch),
    Matrix(&'static StaticMatrixSpec),
}

fn concat_with_item(prefix: &str, item: &str, suffix: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + item.len() + suffix.len());
    out.push_str(prefix);
    out.push_str(item);
    out.push_str(suffix);
    out
}

fn hydrate_static_batch(entries: &mut Vec<SettingEntry>, batch: &StaticSettingBatch) {
    for spec in batch.entries {
        let id = entries.len() + 1;
        let default_value = spec.3.to_setting_value();
        entries.push(SettingEntry {
            id,
            key: spec.0.to_string(),
            category: batch.category,
            subsystem: batch.subsystem,
            title: spec.1.to_string(),
            description: spec.2.to_string(),
            current_value: default_value.clone(),
            default_value,
            constraint: spec.4.to_value_constraint(),
            chromium_switch: spec.5.map(str::to_string),
            hot_reloadable: spec.6,
            sensitive: is_sensitive_setting_key(spec.0),
            experimental: false,
        });
    }
}

fn push_matrix_row(
    entries: &mut Vec<SettingEntry>,
    spec: &StaticMatrixSpec,
    item_idx: usize,
    item: &str,
    secondary: Option<&str>,
) {
    for axis in spec.axes {
        let id = entries.len() + 1;
        let mut key =
            String::with_capacity(spec.key_prefix.len() + item.len() + 1 + axis.suffix.len());
        key.push_str(spec.key_prefix);
        key.push_str(item);
        key.push('.');
        key.push_str(axis.suffix);

        let default_value = match axis.default_value {
            StaticMatrixDefault::Static(v) => v.to_setting_value(),
            StaticMatrixDefault::RankIndexPlusOne => SettingValue::Int((item_idx + 1) as i64),
            StaticMatrixDefault::FormattedText { prefix, suffix } => {
                SettingValue::Text(concat_with_item(prefix, item, suffix))
            }
            StaticMatrixDefault::SecondaryItemText => {
                SettingValue::Text(secondary.unwrap_or_default().to_string())
            }
        };

        let chromium_switch = axis.switch_prefix.map(|pfx| {
            let mut sw = String::with_capacity(pfx.len() + item.len());
            sw.push_str(pfx);
            sw.push_str(item);
            sw
        });

        let is_sens = is_sensitive_setting_key(&key);
        entries.push(SettingEntry {
            id,
            key,
            category: spec.category,
            subsystem: spec.subsystem,
            title: concat_with_item(axis.title_prefix, item, axis.title_suffix),
            description: concat_with_item(axis.desc_prefix, item, axis.desc_suffix),
            current_value: default_value.clone(),
            default_value,
            constraint: axis.constraint.to_value_constraint(),
            chromium_switch,
            hot_reloadable: axis.hot_reloadable,
            sensitive: is_sens,
            experimental: false,
        });
    }
}

fn hydrate_static_matrix(entries: &mut Vec<SettingEntry>, spec: &StaticMatrixSpec) {
    match spec.items {
        StaticMatrixItems::Single(items) => {
            for (idx, &item) in items.iter().enumerate() {
                push_matrix_row(entries, spec, idx, item, None);
            }
        }
        StaticMatrixItems::Paired(items) => {
            for (idx, &(item, secondary)) in items.iter().enumerate() {
                push_matrix_row(entries, spec, idx, item, Some(secondary));
            }
        }
    }
}

fn section_entry_count(section: &StaticCatalogSection) -> usize {
    match section {
        StaticCatalogSection::Batch(batch) => batch.entries.len(),
        StaticCatalogSection::Matrix(matrix) => {
            let item_count = match matrix.items {
                StaticMatrixItems::Single(items) => items.len(),
                StaticMatrixItems::Paired(items) => items.len(),
            };
            item_count * matrix.axes.len()
        }
    }
}

/// Hydrates ordered slices of static catalog sections into a single exact-capacity `Vec<SettingEntry>`.
pub(crate) fn hydrate_static_catalog(groups: &[&[StaticCatalogSection]]) -> Vec<SettingEntry> {
    let total_entries: usize = groups
        .iter()
        .flat_map(|sections| sections.iter())
        .map(section_entry_count)
        .sum();
    let mut entries = Vec::with_capacity(total_entries);
    for &sections in groups {
        for section in sections {
            match section {
                StaticCatalogSection::Batch(batch) => hydrate_static_batch(&mut entries, batch),
                StaticCatalogSection::Matrix(matrix) => hydrate_static_matrix(&mut entries, matrix),
            }
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(
        key: &str,
        default_value: SettingValue,
        constraint: ValueConstraint,
        chromium_switch: Option<&str>,
    ) -> SettingEntry {
        SettingEntry {
            id: 1,
            key: key.to_string(),
            category: SettingCategory::SecurityHardening,
            subsystem: TargetSubsystem::ChromiumSandbox,
            title: "Test".into(),
            description: "Test".into(),
            current_value: default_value.clone(),
            default_value,
            constraint,
            chromium_switch: chromium_switch.map(str::to_string),
            hot_reloadable: true,
            sensitive: is_sensitive_setting_key(key),
            experimental: false,
        }
    }

    #[test]
    fn test_value_constraint_rejects_control_nul_and_non_finite() {
        assert!(!ValueConstraint::Unconstrained.validate(&SettingValue::Text("abc\0def".into())));
        assert!(!ValueConstraint::Unconstrained.validate(&SettingValue::Text("abc\ndef".into())));
        assert!(!ValueConstraint::Unconstrained.validate(&SettingValue::Text("abc\rdef".into())));
        assert!(!ValueConstraint::Unconstrained.validate(&SettingValue::Text("abc\x1bdef".into())));
        assert!(!ValueConstraint::Unconstrained.validate(&SettingValue::Float(f64::NAN)));
        assert!(!ValueConstraint::Unconstrained.validate(&SettingValue::Float(f64::INFINITY)));
        assert!(!ValueConstraint::HexColorFormat.validate(&SettingValue::ColorHex("#000000\n".into())));
        assert!(ValueConstraint::HexColorFormat.validate(&SettingValue::ColorHex("#6E00FFFF".into())));
    }

    #[test]
    fn test_validate_value_blocks_cli_injection_path_traversal_and_unsafe_schemes() {
        // CLI flag injection on switch-backed settings
        let proxy = sample_entry(
            "network.proxy.global_socks5_endpoint",
            SettingValue::Text(String::new()),
            ValueConstraint::Unconstrained,
            Some("proxy-server"),
        );
        assert!(proxy.validate_value(&SettingValue::Text(String::new())));
        assert!(proxy.validate_value(&SettingValue::Text("socks5h://10.64.0.1:1080".into())));
        assert!(!proxy.validate_value(&SettingValue::Text("socks5h://10.64.0.1:1080 --no-sandbox".into())));
        assert!(!proxy.validate_value(&SettingValue::Text("--no-sandbox".into())));
        assert!(!proxy.validate_value(&SettingValue::Text("javascript:alert(1)".into())));
        assert!(!proxy.validate_value(&SettingValue::Text("file:///etc/passwd".into())));
        assert!(!proxy.validate_value(&SettingValue::Text("http://127.0.0.1:8080".into())));

        // Space-bearing descriptive switch still blocks CLI option injection & control chars
        let ua = sample_entry(
            "privacy.user_agent.uniform_frozen_string",
            SettingValue::Text("Mozilla/5.0 (Windows NT 10.0)".into()),
            ValueConstraint::Unconstrained,
            Some("user-agent"),
        );
        assert!(ua.validate_value(&SettingValue::Text("Mozilla/5.0 (Windows NT 10.0)".into())));
        assert!(!ua.validate_value(&SettingValue::Text("Mozilla/5.0 --no-sandbox".into())));
        assert!(!ua.validate_value(&SettingValue::Text("Mozilla/5.0 -disable-gpu".into())));
        assert!(!ua.validate_value(&SettingValue::Text("Mozilla/5.0\n--no-sandbox".into())));
        assert!(!ua.validate_value(&SettingValue::Text("Mozilla/5.0\0evil".into())));

        // Path traversal on path/dir/file/cursor/theme/vault keys
        for key in [
            "vault.storage.file_path",
            "ui.theme.hot_reload_toml_path",
            "ui.cursor.active_pack_path",
            "ui.cursor_role.default_arrow.asset_path",
            "custom.cache_dir",
        ] {
            let entry = sample_entry(
                key,
                SettingValue::Text("~/.config/singularity/safe.toml".into()),
                ValueConstraint::Unconstrained,
                None,
            );
            assert!(entry.validate_value(&SettingValue::Text("~/.config/singularity/safe.toml".into())));
            assert!(!entry.validate_value(&SettingValue::Text("../../etc/passwd".into())));
            assert!(!entry.validate_value(&SettingValue::Text("~/.config/singularity/../../etc/shadow".into())));
            assert!(!entry.validate_value(&SettingValue::Text("builtin://cursors/%2e%2e/secret".into())));
            assert!(!entry.validate_value(&SettingValue::Text("\\\\attacker\\share\\theme.toml".into())));
        }

        // Endpoint / URL / DNS scheme validation
        let dns = sample_entry(
            "network.dns.primary_doq_endpoint",
            SettingValue::Text("quic://adblock.dns.mullvad.net:853".into()),
            ValueConstraint::Unconstrained,
            Some("doh-server-uri"),
        );
        assert!(dns.validate_value(&SettingValue::Text("quic://adblock.dns.mullvad.net:853".into())));
        assert!(dns.validate_value(&SettingValue::Text("https://base.dns.mullvad.net/dns-query".into())));
        assert!(dns.validate_value(&SettingValue::Text("tls://dns.quad9.net:853".into())));
        assert!(!dns.validate_value(&SettingValue::Text("http://insecure.dns.example/dns-query".into())));
        assert!(!dns.validate_value(&SettingValue::Text("javascript:alert(1)".into())));
        assert!(!dns.validate_value(&SettingValue::Text("https://api.mullvad.net@evil.example/dns".into())));
        assert!(!dns.validate_value(&SettingValue::Text("https://base.dns.mullvad.net/dns-query --no-sandbox".into())));
        assert!(!dns.validate_value(&SettingValue::Text(String::new())));
    }

    #[test]
    fn test_path_traversal_hardening_folder_unc_absolute_and_templates() {
        let folder = sample_entry(
            "notes.storage.default_folder",
            SettingValue::Text("Inbox".into()),
            ValueConstraint::Unconstrained,
            None,
        );
        assert!(folder.validate_value(&SettingValue::Text("WorkNotes".into())));
        assert!(!folder.validate_value(&SettingValue::Text("../../../../etc/cron.d".into())));
        assert!(!folder.validate_value(&SettingValue::Text("sub/folder".into())));
        assert!(!folder.validate_value(&SettingValue::Text("sub\\folder".into())));
        assert!(!folder.validate_value(&SettingValue::Text("C:evil".into())));

        let tmpl = sample_entry(
            "capture.storage.filename_template",
            SettingValue::Text("singularity_{date}_{time}_{host}".into()),
            ValueConstraint::Unconstrained,
            None,
        );
        assert!(tmpl.validate_value(&SettingValue::Text("shot_{date}".into())));
        assert!(!tmpl.validate_value(&SettingValue::Text("sub/shot_{date}".into())));
        assert!(!tmpl.validate_value(&SettingValue::Text("sub\\shot_{date}".into())));

        let scripts_dir = sample_entry(
            "userscripts.storage.scripts_dir",
            SettingValue::Text("~/.config/singularity/userscripts".into()),
            ValueConstraint::Unconstrained,
            None,
        );
        assert!(scripts_dir.validate_value(&SettingValue::Text("~/.config/singularity/userscripts".into())));
        assert!(!scripts_dir.validate_value(&SettingValue::Text("//attacker/share/scripts".into())));
        assert!(!scripts_dir.validate_value(&SettingValue::Text("//?/C:/Windows/System32".into())));
        assert!(!scripts_dir.validate_value(&SettingValue::Text("/etc/shadow".into())));
        assert!(!scripts_dir.validate_value(&SettingValue::Text("C:\\Windows\\System32".into())));
        assert!(!scripts_dir.validate_value(&SettingValue::Text("file:///etc/passwd".into())));
        assert!(!scripts_dir.validate_value(&SettingValue::Text("~root/.ssh".into())));
        assert!(!scripts_dir.validate_value(&SettingValue::Text("builtin://scripts/evil".into())));

        let cursor = sample_entry(
            "ui.cursor.active_pack_path",
            SettingValue::Text("builtin://cursors/singularity-event-horizon-svg".into()),
            ValueConstraint::Unconstrained,
            None,
        );
        assert!(cursor.validate_value(&SettingValue::Text("builtin://cursors/event_horizon/arrow.svg".into())));
        assert!(!cursor.validate_value(&SettingValue::Text("builtin:///etc/passwd".into())));
    }

    #[test]
    fn test_has_unsafe_path_blocks_leading_whitespace_and_uppercase_builtin() {
        let scripts_dir = sample_entry(
            "userscripts.storage.scripts_dir",
            SettingValue::Text("~/.config/singularity/userscripts".into()),
            ValueConstraint::Unconstrained,
            None,
        );
        for malicious in [
            " /etc/shadow",
            " C:\\Windows\\System32",
            " \\\\attacker\\share\\vault",
            " //attacker/share/scripts",
            " file:///etc/passwd",
            " ~root/.ssh",
            "~/.config/singularity/userscripts ",
            "BUILTIN:///etc/passwd",
            "Builtin://scripts/evil",
        ] {
            assert!(
                !scripts_dir.validate_value(&SettingValue::Text(malicious.into())),
                "Expected unsafe path to be rejected for scripts_dir: {:?}",
                malicious
            );
        }

        let cursor = sample_entry(
            "ui.cursor.active_pack_path",
            SettingValue::Text("builtin://cursors/singularity-event-horizon-svg".into()),
            ValueConstraint::Unconstrained,
            None,
        );
        assert!(!cursor.validate_value(&SettingValue::Text("BUILTIN:///etc/passwd".into())));
        assert!(!cursor.validate_value(&SettingValue::Text(" Builtin://cursors/arrow.svg".into())));
        assert!(cursor.validate_value(&SettingValue::Text("BUILTIN://cursors/event_horizon/arrow.svg".into())));

        let folder = sample_entry(
            "bookmarks.capture.default_folder",
            SettingValue::Text("Inbox".into()),
            ValueConstraint::Unconstrained,
            None,
        );
        assert!(!folder.validate_value(&SettingValue::Text(".".into())));
        assert!(!folder.validate_value(&SettingValue::Text(" Inbox".into())));
        assert!(folder.validate_value(&SettingValue::Text("Inbox".into())));
    }

    #[test]
    fn test_ssrf_and_endpoint_redirect_protection() {
        let translate_ep = sample_entry(
            "translate.engine.custom_endpoint_url",
            SettingValue::Text(String::new()),
            ValueConstraint::Unconstrained,
            None,
        );
        assert!(translate_ep.validate_value(&SettingValue::Text("https://translate.example.org/v2".into())));
        // Non-HTTPS schemes must be rejected on REST endpoints
        assert!(!translate_ep.validate_value(&SettingValue::Text("quic://translate.example.org".into())));
        assert!(!translate_ep.validate_value(&SettingValue::Text("tls://translate.example.org:443".into())));
        // SSRF targets: loopback, cloud metadata, RFC1918, IPv6, IPv4-mapped, non-canonical numeric IPs
        for ssrf_url in [
            "https://127.0.0.1/admin",
            "https://169.254.169.254/latest/meta-data",
            "https://0.0.0.0/",
            "https://[::1]/admin",
            "https://[::ffff:127.0.0.1]/admin",
            "https://10.0.0.1/internal",
            "https://172.16.0.5/internal",
            "https://192.168.1.1/router",
            "https://100.64.0.1/cgnat",
            "https://localhost/api",
            "https://sub.localhost/api",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://2130706433/",
            "https://0177.0.0.1/",
            "https://0x7f000001/",
            "https://127.1/",
        ] {
            assert!(
                !translate_ep.validate_value(&SettingValue::Text(ssrf_url.into())),
                "Expected SSRF URL to be rejected: {}",
                ssrf_url
            );
        }

        // Mullvad API endpoint must remain pinned to api.mullvad.net / *.mullvad.net
        let mullvad_ep = sample_entry(
            "mullvad.api.endpoint_url",
            SettingValue::Text("https://api.mullvad.net/app/v1".into()),
            ValueConstraint::Unconstrained,
            None,
        );
        assert!(mullvad_ep.validate_value(&SettingValue::Text("https://api.mullvad.net/app/v1".into())));
        assert!(mullvad_ep.validate_value(&SettingValue::Text("https://eu.api.mullvad.net/app/v1".into())));
        assert!(!mullvad_ep.validate_value(&SettingValue::Text("https://evil.example/app/v1".into())));
        assert!(!mullvad_ep.validate_value(&SettingValue::Text("https://notmullvad.net/app/v1".into())));
        assert!(!mullvad_ep.validate_value(&SettingValue::Text("https://[2606:4700::1]/app/v1".into())));
    }

    #[test]
    fn test_to_chromium_cli_arg_fixes() {
        // Bool(false) must return None; Bool(true) emits --<switch>
        let mut jitless = sample_entry(
            "security.v8.jitless_strict_mode",
            SettingValue::Bool(false),
            ValueConstraint::Unconstrained,
            Some("jitless"),
        );
        assert_eq!(jitless.to_chromium_cli_arg(), None);
        jitless.current_value = SettingValue::Bool(true);
        assert_eq!(jitless.to_chromium_cli_arg(), Some("--jitless".into()));

        // Empty or whitespace-only Text must return None
        let mut proxy = sample_entry(
            "network.proxy.global_socks5_endpoint",
            SettingValue::Text(String::new()),
            ValueConstraint::Unconstrained,
            Some("proxy-server"),
        );
        assert_eq!(proxy.to_chromium_cli_arg(), None);
        proxy.current_value = SettingValue::Text("   ".into());
        assert_eq!(proxy.to_chromium_cli_arg(), None);
        proxy.current_value = SettingValue::Text("socks5h://10.64.0.1:1080".into());
        assert_eq!(
            proxy.to_chromium_cli_arg(),
            Some("--proxy-server=socks5h://10.64.0.1:1080".into())
        );

        // Injection or control chars directly mutated on entry must be refused
        proxy.current_value = SettingValue::Text("socks5h://10.64.0.1:1080 --no-sandbox".into());
        assert_eq!(proxy.to_chromium_cli_arg(), None);
        proxy.current_value = SettingValue::Text("socks5h://10.64.0.1:1080\n--no-sandbox".into());
        assert_eq!(proxy.to_chromium_cli_arg(), None);
        proxy.current_value = SettingValue::Text("socks5h://10.64.0.1:1080\0".into());
        assert_eq!(proxy.to_chromium_cli_arg(), None);

        // MiB-to-bytes conversion for disk-cache-size and *_mib keys
        let mut cache = sample_entry(
            "network.cache.ram_disk_max_size_mb",
            SettingValue::Int(1024),
            ValueConstraint::IntRange { min: 64, max: 16384 },
            Some("disk-cache-size"),
        );
        assert_eq!(
            cache.to_chromium_cli_arg(),
            Some("--disk-cache-size=1073741824".into())
        );
        cache.current_value = SettingValue::Int(i64::MAX);
        assert_eq!(
            cache.to_chromium_cli_arg(),
            Some(format!("--disk-cache-size={}", i64::MAX))
        );
        cache.current_value = SettingValue::Int(-1);
        assert_eq!(cache.to_chromium_cli_arg(), None);

        let custom_mib = sample_entry(
            "network.cache.custom_limit_mib",
            SettingValue::Int(64),
            ValueConstraint::IntRange { min: 1, max: 4096 },
            Some("custom-cache-bytes"),
        );
        assert_eq!(
            custom_mib.to_chromium_cli_arg(),
            Some("--custom-cache-bytes=67108864".into())
        );
    }

    #[test]
    fn test_zone04_ipv6_nat64_ssrf_and_percent_nul_path_rejection() {
        let ep = sample_entry(
            "translate.engine.custom_endpoint_url",
            SettingValue::Text(String::new()),
            ValueConstraint::Unconstrained,
            None,
        );
        for ssrf in [
            "https://[64:ff9b::169.254.169.254]/latest",
            "https://[64:ff9b::127.0.0.1]/admin",
            "https://[::ffff:0:127.0.0.1]/admin",
            "https://[::ffff:0:169.254.169.254]/meta",
        ] {
            assert!(
                !ep.validate_value(&SettingValue::Text(ssrf.into())),
                "Expected embedded-IPv4 IPv6 SSRF URL to be rejected: {ssrf}"
            );
        }
        // Public NAT64 destination (e.g. 93.184.216.34) remains valid
        assert!(ep.validate_value(&SettingValue::Text(
            "https://[64:ff9b::93.184.216.34]/v2".into()
        )));

        let path_entry = sample_entry(
            "vault.storage.file_path",
            SettingValue::Text("~/.config/singularity/vault.db".into()),
            ValueConstraint::Unconstrained,
            None,
        );
        assert!(!path_entry.validate_value(&SettingValue::Text(
            "~/.config/singularity/vault%00.db".into()
        )));
    }

    #[test]
    fn test_schema_slug_parsing_key_validation_and_endpoint_path_separation() {
        for cat in SettingCategory::ALL {
            assert_eq!(SettingCategory::from_slug(cat.slug()), Some(cat));
            assert_eq!(
                SettingCategory::from_slug(&cat.slug().to_ascii_uppercase()),
                Some(cat)
            );
        }
        assert_eq!(SettingCategory::from_slug("unknown_cat"), None);

        for sub in TargetSubsystem::ALL {
            assert_eq!(TargetSubsystem::from_slug(sub.slug()), Some(sub));
        }
        assert_eq!(TargetSubsystem::from_slug("nonexistent"), None);

        assert!(is_valid_setting_key("domain.feature.flag_1"));
        assert!(!is_valid_setting_key(""));
        assert!(!is_valid_setting_key(".leading.dot"));
        assert!(!is_valid_setting_key("trailing.dot."));
        assert!(!is_valid_setting_key("double..dot"));
        assert!(!is_valid_setting_key("Upper.Case"));
        assert!(!is_valid_setting_key("has space"));

        // vault.alias.api_endpoint is an endpoint key, not a local path key
        let vault_ep = sample_entry(
            "vault.alias.api_endpoint",
            SettingValue::Text(String::new()),
            ValueConstraint::Unconstrained,
            None,
        );
        assert!(vault_ep.validate_value(&SettingValue::Text(
            "https://app.simplelogin.io/api/v2?next=a%2Fb".into()
        )));
        assert!(!vault_ep.validate_value(&SettingValue::Text(
            "https://app.simplelogin.io/api/v2%00".into()
        )));
        assert!(!vault_ep.validate_value(&SettingValue::Text(
            "https://metadata.goog/computeMetadata/v1".into()
        )));
        assert!(!vault_ep.validate_value(&SettingValue::Text(
            "https://localhost.localdomain/admin".into()
        )));
        assert!(!vault_ep.validate_value(&SettingValue::Text(
            "https://[fec0::1]/internal".into()
        )));
        assert!(!vault_ep.validate_value(&SettingValue::Text(
            "https://[64:ff9b:1::10.0.0.1]/internal".into()
        )));
        assert!(!vault_ep.validate_value(&SettingValue::Text(
            "https://240.0.0.1/reserved".into()
        )));

        // Proxy userinfo must reject unencoded duplicate '@' authority confusion
        let proxy = sample_entry(
            "network.proxy.global_socks5_endpoint",
            SettingValue::Text(String::new()),
            ValueConstraint::Unconstrained,
            Some("proxy-server"),
        );
        assert!(proxy.validate_value(&SettingValue::Text(
            "socks5h://user:pass@10.64.0.1:1080".into()
        )));
        assert_eq!(proxy.to_chromium_cli_arg(), None);
        let mut proxy_with_creds = proxy.clone();
        proxy_with_creds.current_value =
            SettingValue::Text("socks5h://user:pass@10.64.0.1:1080".into());
        assert_eq!(
            proxy_with_creds.to_chromium_cli_arg(),
            Some("--proxy-server=socks5h://10.64.0.1:1080".into())
        );
        assert!(!proxy.validate_value(&SettingValue::Text(
            "socks5h://user@evil@10.64.0.1:1080".into()
        )));

        // Teredo (2001:0000::/32) SSRF decoding & Mullvad tunnel DNS allowlist
        let dns_ep = sample_entry(
            "network.dns.primary_doq_endpoint",
            SettingValue::Text("quic://adblock.dns.mullvad.net:853".into()),
            ValueConstraint::EndpointUri {
                kind: EndpointKind::Dns,
            },
            Some("doh-server-uri"),
        );
        assert!(dns_ep.validate_value(&SettingValue::Text("https://100.64.0.7/dns-query".into())));
        assert!(dns_ep.validate_value(&SettingValue::Text("tls://10.64.0.1:853".into())));
        assert!(!dns_ep.validate_value(&SettingValue::Text("https://10.0.0.5/dns-query".into())));
        assert!(!dns_ep.validate_value(&SettingValue::Text("https://100.64.0.8/dns-query".into())));
        // Teredo embedding 127.0.0.1 (~0x7f00 = 0x80ff, ~0x0001 = 0xfffe) and 169.254.169.254 (~0xa9fe = 0x5601)
        assert!(is_forbidden_ip(
            "2001:0000:4136:e378:8000:63bf:80ff:fffe".parse().unwrap(),
            false
        ));
        assert!(is_forbidden_ip(
            "2001:0000:4136:e378:8000:63bf:5601:5601".parse().unwrap(),
            true
        ));
        assert!(!vault_ep.validate_value(&SettingValue::Text(
            "https://[2001:0000:4136:e378:8000:63bf:5601:5601]/latest".into()
        )));
        // Windows ADS, DOS reserved device names, and double-encoded traversal
        let path_entry = sample_entry(
            "vault.storage.file_path",
            SettingValue::Text("~/.config/singularity/vault.db".into()),
            ValueConstraint::Unconstrained,
            None,
        );
        for bad in [
            "foo.toml:stream",
            "CON",
            "sub/nul.txt",
            "dir\\COM1.json",
            "a/%252e%252e/b",
        ] {
            assert!(
                !path_entry.validate_value(&SettingValue::Text(bad.into())),
                "Expected unsafe path to be rejected: {bad}"
            );
        }
        // New strict constraints
        assert!(ValueConstraint::MullvadAccountNumber
            .validate(&SettingValue::Text("1234567890123456".into())));
        assert!(!ValueConstraint::MullvadAccountNumber
            .validate(&SettingValue::Text("not-16-digits".into())));
        assert!(ValueConstraint::RelayHostname
            .validate(&SettingValue::Text("se-got-wg-001".into())));
        assert!(!ValueConstraint::RelayHostname
            .validate(&SettingValue::Text("bad host!".into())));
        assert!(ValueConstraint::PowerOfTwoInt { min: 1, max: 8 }
            .validate(&SettingValue::Int(4)));
        assert!(!ValueConstraint::PowerOfTwoInt { min: 1, max: 8 }
            .validate(&SettingValue::Int(3)));
        assert!(!ValueConstraint::PowerOfTwoInt { min: 1, max: 8 }
            .validate(&SettingValue::Int(6)));
    }
}
