//! Experimental feature flags engine powering `browser://flags` and `singularity://flags`.
//!
//! Manages both upstream Chromium Blink/Skia/Net experiment flags and native Singularity Rust
//! subsystem flags, compiling modified flags into `--enable-features`, `--disable-features`,
//! and extra Chromium command-line switches.

use crate::ascii_util::{
    ascii_lower_cow, contains_ascii_lower, starts_with_ignore_ascii_case,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// Origin runtime that owns and interprets an experimental flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FlagOrigin {
    Chromium,
    SingularityRust,
}

impl FlagOrigin {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Chromium => "Chromium",
            Self::SingularityRust => "Singularity Rust",
        }
    }
}

/// Complete definition and runtime state of an experimental flag shown in `browser://flags`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperimentFlag {
    pub id: String,
    pub title: String,
    pub description: String,
    pub origin: FlagOrigin,
    pub platforms: Vec<String>,
    pub options: Vec<String>,
    pub default_index: usize,
    pub current_index: usize,
    pub chromium_enable_feature: Option<String>,
    pub chromium_disable_feature: Option<String>,
    pub chromium_switch: Option<String>,
}

impl ExperimentFlag {
    /// Returns `true` when the flag has been changed from its built-in default option.
    pub fn is_modified(&self) -> bool {
        self.current_index != self.default_index
    }

    /// Returns the currently selected option label.
    pub fn current_option(&self) -> &str {
        self.options
            .get(self.current_index)
            .map(String::as_str)
            .unwrap_or("Default")
    }

    /// Returns the default option label.
    pub fn default_option(&self) -> &str {
        self.options
            .get(self.default_index)
            .map(String::as_str)
            .unwrap_or("Default")
    }
}

#[derive(Serialize)]
struct FlagsTomlSnapshotRef<'a> {
    version: &'static str,
    overrides: BTreeMap<&'a str, usize>,
}

/// Diagnostic report returned by [`FlagsStore::import_toml_with_report`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlagsImportReport {
    pub applied: usize,
    pub version: Option<String>,
    pub skipped_keys: Vec<String>,
    pub corrupted_keys: Vec<String>,
}

fn is_safe_flag_token(token: &str) -> bool {
    !token.is_empty()
        && !token.starts_with('-')
        && !token.contains("--")
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '/' | '.'))
}

fn verified_chromium_feature_override(
    flag_id: &str,
    feat: &str,
    opt_raw: &str,
) -> (Option<String>, Option<&'static str>) {
    match (flag_id, feat, opt_raw) {
        ("enable-force-dark", "WebContentsForceDark", "Enabled (Simple HSL)") => (
            Some("WebContentsForceDark:inversion_method/hsl_based".to_string()),
            None,
        ),
        ("enable-force-dark", "WebContentsForceDark", "Enabled (CIELAB Selective)") => (
            Some(
                "WebContentsForceDark:inversion_method/cielab_based/image_behavior/selective"
                    .to_string(),
            ),
            None,
        ),
        ("back-forward-cache", "BackForwardCache", "Enabled (Ignore Cache-Control)") => (
            Some("BackForwardCache".to_string()),
            Some("CacheControlNoStoreEnterBackForwardCache"),
        ),
        _ => (Some(feat.to_string()), None),
    }
}

fn sanitize_mode_slug(raw: &str) -> Option<String> {
    let inner = raw
        .split_once('(')
        .and_then(|(_, rest)| rest.strip_suffix(')'))
        .map(str::trim)?;
    if inner.is_empty() {
        return None;
    }
    let mut slug = String::with_capacity(inner.len());
    let mut last_dash = false;
    for ch in inner.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        None
    } else {
        Some(slug)
    }
}

fn push_unique_str(target: &mut Vec<String>, value: &str) {
    if !target.iter().any(|existing| existing == value) {
        target.push(value.to_string());
    }
}

fn normalize_use_angle_backend(raw: &str) -> Option<&'static str> {
    match raw {
        "d3d11" => Some("d3d11"),
        "d3d11on12" => Some("d3d11on12"),
        "gl" => Some("gl"),
        "gl-egl" => Some("gl-egl"),
        "opengl" => Some("opengl"),
        "opengles" => Some("opengles"),
        "vulkan" => Some("vulkan"),
        "swiftshader" => Some("swiftshader"),
        "swiftshader-webgl" => Some("swiftshader-webgl"),
        "metal" => Some("metal"),
        "warp" => Some("warp"),
        _ => None,
    }
}

/// Persistent in-memory store for `browser://flags` with search, pinning, TOML persistence,
/// restart tracking, and Chromium CLI compilation.
#[derive(Debug, Clone)]
pub struct FlagsStore {
    flags: Vec<ExperimentFlag>,
    id_to_index: HashMap<String, usize>,
    boot_indices: Vec<usize>,
}

impl Default for FlagsStore {
    fn default() -> Self {
        Self::new()
    }
}

impl FlagsStore {
    /// Creates a new `FlagsStore` pre-populated with Chromium and Singularity Rust experiment flags.
    pub fn new() -> Self {
        let flags = build_default_flags_catalog();
        let mut id_to_index = HashMap::with_capacity(flags.len());
        let mut boot_indices = Vec::with_capacity(flags.len());
        for (idx, flag) in flags.iter().enumerate() {
            id_to_index.insert(flag.id.clone(), idx);
            boot_indices.push(flag.current_index);
        }
        Self {
            flags,
            id_to_index,
            boot_indices,
        }
    }

    /// Total number of registered experiment flags.
    pub fn len(&self) -> usize {
        self.flags.len()
    }

    /// Returns `true` if no flags are registered.
    pub fn is_empty(&self) -> bool {
        self.flags.is_empty()
    }

    /// Returns all flags in catalog order.
    pub fn all_flags(&self) -> &[ExperimentFlag] {
        &self.flags
    }

    /// Looks up a flag by its unique kebab-case identifier in O(1) time.
    pub fn get(&self, id: &str) -> Option<&ExperimentFlag> {
        let &idx = self.id_to_index.get(id)?;
        self.flags.get(idx)
    }

    /// Returns the number of flags currently differing from their factory default.
    pub fn modified_count(&self) -> usize {
        self.flags.iter().filter(|f| f.is_modified()).count()
    }

    /// Filters flags by optional multi-token search query and `modified_only`,
    /// always pinning modified flags at the top of the result list.
    pub fn list_filtered(&self, query: &str, modified_only: bool) -> Vec<&ExperimentFlag> {
        let trimmed = query.trim();
        let mut results: Vec<&ExperimentFlag> =
            Vec::with_capacity(if modified_only { 8 } else { self.flags.len() });

        if trimmed.is_empty() {
            for flag in &self.flags {
                if !modified_only || flag.is_modified() {
                    results.push(flag);
                }
            }
        } else {
            let q = ascii_lower_cow(trimmed);
            let tokens: Vec<&str> = q.split_whitespace().collect();
            for flag in &self.flags {
                if modified_only && !flag.is_modified() {
                    continue;
                }
                let origin_label = flag.origin.label();
                let feat_en = flag.chromium_enable_feature.as_deref().unwrap_or("");
                let feat_dis = flag.chromium_disable_feature.as_deref().unwrap_or("");
                let switch_s = flag.chromium_switch.as_deref().unwrap_or("");

                let all_match = tokens.iter().all(|&tok| {
                    contains_ascii_lower(&flag.id, tok)
                        || contains_ascii_lower(&flag.title, tok)
                        || contains_ascii_lower(&flag.description, tok)
                        || contains_ascii_lower(origin_label, tok)
                        || flag
                            .platforms
                            .iter()
                            .any(|p| contains_ascii_lower(p, tok))
                        || contains_ascii_lower(feat_en, tok)
                        || contains_ascii_lower(feat_dis, tok)
                        || contains_ascii_lower(switch_s, tok)
                });
                if all_match {
                    results.push(flag);
                }
            }
        }

        // Stable partition: modified flags pinned first, preserving catalog order within each group.
        results.sort_by_key(|flag| !flag.is_modified());
        results
    }

    /// Sets the active option index of a flag by ID, validating bounds.
    pub fn set_flag(&mut self, id: &str, option_index: usize) -> Result<(), String> {
        let &idx = self
            .id_to_index
            .get(id)
            .ok_or_else(|| format!("Unknown experiment flag: '{}'", id))?;
        let flag = &mut self.flags[idx];
        if option_index >= flag.options.len() {
            return Err(format!(
                "Option index {} out of range for flag '{}' (options: {})",
                option_index,
                id,
                flag.options.len()
            ));
        }
        flag.current_index = option_index;
        Ok(())
    }

    /// Direct index-based setter used internally by `PolicyEngine::enforce_on_flags_store`.
    pub(crate) fn set_flag_by_index(&mut self, idx: usize, option_index: usize) -> bool {
        let Some(flag) = self.flags.get_mut(idx) else {
            return false;
        };
        if option_index >= flag.options.len() {
            return false;
        }
        flag.current_index = option_index;
        true
    }

    /// Resets a single flag back to its default option index.
    pub fn reset_flag(&mut self, id: &str) -> Result<(), String> {
        let &idx = self
            .id_to_index
            .get(id)
            .ok_or_else(|| format!("Unknown experiment flag: '{}'", id))?;
        let flag = &mut self.flags[idx];
        flag.current_index = flag
            .default_index
            .min(flag.options.len().saturating_sub(1));
        Ok(())
    }

    /// Resets all modified flags back to their factory defaults and returns how many were changed.
    pub fn reset_all(&mut self) -> usize {
        let mut count = 0usize;
        for flag in &mut self.flags {
            if flag.current_index != flag.default_index {
                flag.current_index = flag.default_index;
                count += 1;
            }
        }
        count
    }

    /// Returns `true` if any flag differs from the state active at browser boot/last restart.
    pub fn has_pending_restart(&self) -> bool {
        self.flags
            .iter()
            .zip(self.boot_indices.iter())
            .any(|(flag, &boot_idx)| boot_idx != flag.current_index)
    }

    /// Marks the current flag configuration as applied after a browser restart.
    pub fn clear_pending_restart(&mut self) {
        for (flag, boot_idx) in self.flags.iter().zip(self.boot_indices.iter_mut()) {
            *boot_idx = flag.current_index;
        }
    }

    /// Exports all modified flags to a deterministic TOML document.
    pub fn export_toml(&self) -> Result<String, String> {
        let mut overrides = BTreeMap::new();
        for flag in &self.flags {
            if flag.is_modified() {
                overrides.insert(flag.id.as_str(), flag.current_index);
            }
        }
        let snapshot = FlagsTomlSnapshotRef {
            version: "1.0.0",
            overrides,
        };
        toml::to_string_pretty(&snapshot)
            .map_err(|e| format!("Failed to serialize flags TOML: {}", e))
    }

    /// Imports flag overrides from a TOML snapshot, replacing prior modified flags with the
    /// snapshot's state, validating `version`, skipping unknown IDs / out-of-range indices /
    /// corrupted entries, and returning the number of valid flags applied.
    pub fn import_toml(&mut self, toml_str: &str) -> Result<usize, String> {
        self.import_toml_with_report(toml_str, true)
            .map(|report| report.applied)
    }

    /// Imports flag overrides from a TOML snapshot with explicit merge-vs-replace semantics,
    /// `version` validation, and a detailed [`FlagsImportReport`].
    pub fn import_toml_with_report(
        &mut self,
        toml_str: &str,
        replace_existing: bool,
    ) -> Result<FlagsImportReport, String> {
        const MAX_FLAGS_TOML_BYTES: usize = 2 * 1024 * 1024;
        const EXPECTED_FLAGS_VERSION: &str = "1.0.0";
        if toml_str.len() > MAX_FLAGS_TOML_BYTES {
            return Err(format!(
                "Flags TOML exceeds maximum allowed size ({} bytes)",
                MAX_FLAGS_TOML_BYTES
            ));
        }
        let root: toml::Value = toml::from_str(toml_str)
            .map_err(|e| format!("Failed to parse flags TOML: {}", e))?;
        let Some(table) = root.as_table() else {
            return Err("Flags TOML root must be a table".to_string());
        };
        if !table.contains_key("version") && !table.contains_key("overrides") {
            return Err("Flags TOML snapshot missing 'version' and 'overrides' fields".to_string());
        }

        let version = match table.get("version") {
            Some(v) => {
                let Some(ver_str) = v.as_str() else {
                    return Err("Flags TOML 'version' field must be a string".to_string());
                };
                if ver_str != EXPECTED_FLAGS_VERSION {
                    return Err(format!(
                        "Unsupported flags TOML snapshot version '{}' (expected '{}')",
                        ver_str, EXPECTED_FLAGS_VERSION
                    ));
                }
                Some(ver_str.to_string())
            }
            None => None,
        };

        let overrides_table = match table.get("overrides") {
            Some(overrides_val) => match overrides_val.as_table() {
                Some(t) => Some(t),
                None => {
                    return Err("Flags TOML 'overrides' field must be a table".to_string());
                }
            },
            None => None,
        };

        let mut staged: Vec<(usize, usize)> = Vec::new();
        let mut skipped_keys = Vec::new();
        let mut corrupted_keys = Vec::new();

        if let Some(overrides_table) = overrides_table {
            for (id, raw_val) in overrides_table {
                let Some(raw_int) = raw_val.as_integer() else {
                    corrupted_keys.push(id.clone());
                    continue;
                };
                let Ok(option_index) = usize::try_from(raw_int) else {
                    corrupted_keys.push(id.clone());
                    continue;
                };
                let Some(&idx) = self.id_to_index.get(id) else {
                    skipped_keys.push(id.clone());
                    continue;
                };
                if option_index >= self.flags[idx].options.len() {
                    skipped_keys.push(id.clone());
                    continue;
                }
                staged.push((idx, option_index));
            }
        }

        if replace_existing {
            self.reset_all();
        }
        let mut applied = 0usize;
        for (idx, option_index) in staged {
            if self.set_flag_by_index(idx, option_index) {
                applied += 1;
            }
        }
        Ok(FlagsImportReport {
            applied,
            version,
            skipped_keys,
            corrupted_keys,
        })
    }

    /// True when the user turned `id` on.
    pub fn is_enabled(&self, id: &str) -> bool {
        self.get(id).is_some_and(|flag| {
            starts_with_ignore_ascii_case(flag.current_option(), "enabled")
        })
    }

    /// Compiles modified flags into `(enable_features, disable_features, extra_switches)`
    /// suitable for constructing Chromium launch flags (`--enable-features=...`,
    /// `--disable-features=...`, plus individual switches).
    pub fn compile_chromium_args(&self) -> (Vec<String>, Vec<String>, Vec<String>) {
        let mut enable_features = Vec::new();
        let mut disable_features = Vec::new();
        let mut extra_switches = Vec::new();

        for flag in &self.flags {
            if !flag.is_modified() {
                continue;
            }

            let opt_raw = flag.current_option();
            let is_enabled = starts_with_ignore_ascii_case(opt_raw, "enabled");
            let is_disabled = !is_enabled && starts_with_ignore_ascii_case(opt_raw, "disabled");

            if is_enabled || is_disabled {
                let (primary_target, inverse_target) = if is_enabled {
                    (&mut enable_features, &mut disable_features)
                } else {
                    (&mut disable_features, &mut enable_features)
                };
                let mode_slug = if is_enabled {
                    sanitize_mode_slug(opt_raw)
                } else {
                    None
                };
                if let Some(ref feat) = flag.chromium_enable_feature {
                    if is_safe_flag_token(feat) {
                        if is_enabled {
                            let (primary_feat, extra_feat) =
                                verified_chromium_feature_override(&flag.id, feat, opt_raw);
                            if let Some(ref pf) = primary_feat {
                                push_unique_str(primary_target, pf);
                            }
                            if let Some(ef) = extra_feat {
                                push_unique_str(primary_target, ef);
                            }
                        } else {
                            push_unique_str(primary_target, feat);
                        }
                    }
                }
                if let Some(ref dis_feat) = flag.chromium_disable_feature {
                    if flag.chromium_enable_feature.as_deref() != Some(dis_feat.as_str())
                        && is_safe_flag_token(dis_feat)
                    {
                        push_unique_str(inverse_target, dis_feat);
                    }
                }
                if is_enabled {
                    if let Some(ref sw) = flag.chromium_switch {
                        if is_safe_flag_token(sw) {
                            let arg = if sw == "use-angle" {
                                let Some(backend) =
                                    mode_slug.as_deref().and_then(normalize_use_angle_backend)
                                else {
                                    continue;
                                };
                                format!("--use-angle={}", backend)
                            } else if let Some(ref slug) = mode_slug {
                                format!("--{}={}", sw, slug)
                            } else {
                                format!("--{}", sw)
                            };
                            if !extra_switches.contains(&arg) {
                                extra_switches.push(arg);
                            }
                        }
                    }
                } else if is_disabled
                    && flag.chromium_enable_feature.is_none()
                    && flag.chromium_disable_feature.is_none()
                {
                    if let Some(ref sw) = flag.chromium_switch {
                        if is_safe_flag_token(sw) && sw != "use-angle" {
                            let arg = if let Some(rest) = sw.strip_prefix("enable-") {
                                format!("--disable-{}", rest)
                            } else {
                                format!("--{}=0", sw)
                            };
                            if !extra_switches.contains(&arg) {
                                extra_switches.push(arg);
                            }
                        }
                    }
                }
            }
        }

        (enable_features, disable_features, extra_switches)
    }
}

/// Also records refused `fetch`/XHR requests, which is how most video players load their streams.
pub const MEDIA_DIAGNOSTICS_FLAG: &str = "singularity-media-diagnostics";

const ALL_DESKTOP: &[&str] = &["Windows", "Linux", "macOS"];
const LINUX_WINDOWS: &[&str] = &["Linux", "Windows"];
const LINUX_ONLY: &[&str] = &["Linux"];
const TRI_STATE: &[&str] = &["Default", "Enabled", "Disabled"];

#[derive(Clone, Copy)]
struct StaticFlagSpec(
    &'static str,
    &'static str,
    &'static str,
    FlagOrigin,
    &'static [&'static str],
    &'static [&'static str],
    Option<&'static str>,
    Option<&'static str>,
    Option<&'static str>,
);

static DEFAULT_FLAGS_SPECS: &[StaticFlagSpec] = &[
    // --- Chromium Graphics, Rendering & Hardware Acceleration ---
    StaticFlagSpec(
        "enable-unsafe-webgpu",
        "WebGPU Experimental Compute & Rendering API",
        "Exposes the WebGPU API backed by Dawn/Vulkan/DX12/Metal for GPU compute shaders and next-gen 3D pipelines.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("WebGPU"),
        None,
        Some("enable-unsafe-webgpu"),
    ),
    StaticFlagSpec(
        "enable-skia-graphite",
        "Skia Graphite Dawn Compositor",
        "Switches 2D canvas and browser UI rasterization from legacy Skia Ganesh to the modern Dawn-backed Skia Graphite backend.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("SkiaGraphite"),
        None,
        None,
    ),
    StaticFlagSpec(
        "enable-vulkan",
        "Vulkan Graphics Backend",
        "Uses Vulkan as the primary low-overhead GPU command queue for compositing and OOP rasterization.",
        FlagOrigin::Chromium,
        LINUX_WINDOWS,
        TRI_STATE,
        Some("Vulkan"),
        None,
        None,
    ),
    StaticFlagSpec(
        "enable-accelerated-video-decode",
        "Hardware-Accelerated Video Decode",
        "Offloads AV1, HEVC, VP9, and H.264 video bitstream decoding to NVDEC/VA-API/DXVA/VideoToolbox silicon.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        #[cfg(target_os = "linux")]
        Some("VaapiVideoDecodeLinuxGL"),
        #[cfg(not(target_os = "linux"))]
        None,
        None,
        Some("enable-accelerated-video-decode"),
    ),
    StaticFlagSpec(
        "smooth-scrolling",
        "Smooth Scrolling Physics",
        "Animates wheel and keyboard scrolling smoothly at native 120Hz-240Hz display refresh intervals.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("SmoothScrolling"),
        None,
        None,
    ),
    StaticFlagSpec(
        "enable-zero-copy",
        "Zero-Copy GPU Texture Rasterizer",
        "Writes rasterized tile bitmaps directly into GPU DMA-BUF / shared textures without CPU staging copies.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        Some("enable-zero-copy"),
    ),
    StaticFlagSpec(
        "enable-gpu-rasterization",
        "GPU Tile Rasterization",
        "Uses GPU shaders to rasterize web content tiles instead of CPU software Skia threads.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        Some("enable-gpu-rasterization"),
    ),
    StaticFlagSpec(
        "use-angle",
        "ANGLE Graphics Backend",
        "Selects the ANGLE rendering backend used by WebGL, canvas, and GPU compositing.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        &[
            "Default",
            "Enabled (d3d11)",
            "Enabled (d3d11on12)",
            "Enabled (gl)",
            "Enabled (vulkan)",
            "Enabled (swiftshader)",
        ],
        None,
        None,
        Some("use-angle"),
    ),
    StaticFlagSpec(
        "enable-force-dark",
        "Auto Dark Mode for Web Contents (WebContentsForceDark)",
        "Automatically inverts light websites into OLED-friendly dark themes using selectable perceptual color algorithms.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        &[
            "Default",
            "Enabled",
            "Enabled (Simple HSL)",
            "Enabled (CIELAB Selective)",
            "Disabled",
        ],
        Some("WebContentsForceDark"),
        None,
        None,
    ),
    StaticFlagSpec(
        "ozone-wayland-explicit-sync",
        "Wayland Explicit DMA-BUF Sync & Per-Surface Scale",
        "Enables explicit GPU fence synchronization and fractional per-monitor scaling under Wayland Ozone.",
        FlagOrigin::Chromium,
        LINUX_ONLY,
        TRI_STATE,
        Some("WaylandPerSurfaceScale"),
        None,
        None,
    ),
    // --- Chromium Networking, Navigation & Downloads ---
    StaticFlagSpec(
        "enable-parallel-downloading",
        "Parallel Multi-Segment Downloading",
        "Splits large file downloads into concurrent HTTP range-request segments to saturate high-bandwidth links.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("ParallelDownloading"),
        None,
        None,
    ),
    StaticFlagSpec(
        "partitioned-cookies",
        "Partitioned Cookies (CHIPS)",
        "Partitions third-party cookies by top-level site origin to eliminate cross-site tracking while keeping embedded logins functional.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("PartitionedCookies"),
        None,
        None,
    ),
    StaticFlagSpec(
        "back-forward-cache",
        "Back-Forward Cache (BackForwardCache)",
        "Keeps recently navigated pages frozen in memory for instant 0ms back/forward history restoration.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        &[
            "Default",
            "Enabled",
            "Enabled (Ignore Cache-Control)",
            "Disabled",
        ],
        Some("BackForwardCache"),
        None,
        None,
    ),
    StaticFlagSpec(
        "prerender2",
        "Speculative Prerender2 Navigation Engine",
        "Prerenders high-confidence omnibox and Speculation Rules links in isolated hidden WebContents.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("Prerender2"),
        None,
        None,
    ),
    StaticFlagSpec(
        "encrypted-client-hello",
        "TLS 1.3 Encrypted Client Hello (ECH)",
        "Encrypts the TLS SNI hostname inside the ClientHello handshake using DNS HTTPS records.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("EncryptedClientHello"),
        None,
        None,
    ),
    StaticFlagSpec(
        "enable-zstd-content-encoding",
        "Zstandard (zstd) HTTP Content-Encoding",
        "Advertises `zstd` in Accept-Encoding for faster, tighter HTTP response decompression than Brotli/Gzip.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("ZstdContentEncoding"),
        None,
        None,
    ),
    StaticFlagSpec(
        "enable-quic",
        "Experimental QUIC / HTTP/3 Transport",
        "Enables UDP-based HTTP/3 QUIC transport with 0-RTT connection resumption and loss recovery.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("QuicTransport"),
        None,
        Some("enable-quic"),
    ),
    StaticFlagSpec(
        "tls13-post-quantum-mlkem",
        "TLS 1.3 Post-Quantum Key Agreement (X25519MLKEM768)",
        "Protects TLS 1.3 handshakes against harvest-now-decrypt-later quantum attacks via hybrid ML-KEM768.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("UseMLKEM"),
        None,
        None,
    ),
    StaticFlagSpec(
        "dns-httpssvc-alpn",
        "DNS HTTPS/SVCB Record Resolution",
        "Queries DNS HTTPS resource records to discover HTTP/3 ALPN endpoints and ECH configs in one round-trip.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("UseDnsHttpsSvcb"),
        None,
        None,
    ),
    // --- Chromium Security, Privacy, Extensions & Platform ---
    StaticFlagSpec(
        "extension-manifest-v2",
        "Extension Manifest V2 Compatibility (ExtensionManifestV2)",
        "Preserves full Manifest V2 extension support including blocking webRequest APIs alongside Manifest V3.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("AllowLegacyMV2Extensions"),
        Some("ExtensionManifestV2Unsupported"),
        None,
    ),
    StaticFlagSpec(
        "strict-origin-isolation",
        "Strict Origin Isolation",
        "Enforces process-per-origin (scheme + host + port) isolation rather than site-level eTLD+1 grouping.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("StrictOriginIsolation"),
        None,
        Some("strict-origin-isolation"),
    ),
    StaticFlagSpec(
        "block-insecure-private-network-requests",
        "Block Insecure Private Network Requests",
        "Prevents public websites from making unauthenticated CSRF requests to localhost or RFC1918 LAN devices.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("BlockInsecurePrivateNetworkRequests"),
        None,
        None,
    ),
    StaticFlagSpec(
        "pwa-window-controls-overlay",
        "PWA Window Controls Overlay (PwaWindowControlsOverlay)",
        "Allows installed Progressive Web Apps to render custom titlebar UI into the native window caption region.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("WebAppWindowControlsOverlay"),
        None,
        None,
    ),
    StaticFlagSpec(
        "pwa-tabbed-application-mode",
        "PWA Tabbed Desktop Window Mode",
        "Permits installed PWAs with `display_override: [\"tabbed\"]` to host multiple document tabs inside one app window.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("DesktopPWAsTabStrip"),
        None,
        None,
    ),
    StaticFlagSpec(
        "pdf-ocr-local-extraction",
        "Built-In PDF Local OCR Text Extraction",
        "Runs on-device OCR on scanned PDF images to make text selectable and screen-reader accessible.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("PdfOcr"),
        None,
        None,
    ),
    StaticFlagSpec(
        "tab-groups-save-v2",
        "Persistent Tab Groups & Workspace Snapshots V2",
        "Persists named tab groups and workspace layouts across restarts and zero-knowledge sync.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("TabGroupsSaveV2"),
        None,
        None,
    ),
    StaticFlagSpec(
        "enable-hardware-media-key-handling",
        "OS Hardware Media Keys & MPRIS Integration",
        "Routes keyboard Play/Pause/Next/Previous keys and OS media session overlays to active browser playback.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("HardwareMediaKeyHandling"),
        None,
        None,
    ),
    StaticFlagSpec(
        "enable-experimental-web-platform-features",
        "Experimental Web Platform Features",
        "Enables upcoming W3C/WHATWG CSS, WebAssembly, and DOM APIs currently in Chromium origin trials.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        Some("enable-experimental-web-platform-features"),
    ),
    StaticFlagSpec(
        "web-bluetooth-new-permissions",
        "Web Bluetooth Persistent Permissions Backend",
        "Uses the hardened per-origin device permission store when Web Bluetooth is explicitly allowed.",
        FlagOrigin::Chromium,
        ALL_DESKTOP,
        TRI_STATE,
        Some("WebBluetoothNewPermissionsBackend"),
        None,
        None,
    ),
    // --- Singularity Native Rust Engine Flags ---
    StaticFlagSpec(
        "singularity-wgpu-shaders-200hz",
        "Singularity WGPU 200Hz+ Black-Hole & Cursor Shaders (WgpuShaders200Hz)",
        "Drives the Singularity OLED UI effects, accretion disk NTP, and custom cursor trails via a dedicated 200Hz+ wgpu pass.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        &["Default", "Enabled", "Enabled (240Hz VRR)", "Disabled"],
        None,
        None,
        Some("singularity-wgpu-shaders-200hz"),
    ),
    StaticFlagSpec(
        "singularity-hover-preconnect-0rtt",
        "Hover Preconnect & 0-RTT Speculative Dialer (HoverPreconnect0Rtt)",
        "Triggers Rust QUIC 0-RTT handshakes and DoQ DNS resolution after 65ms of intentional cursor hover on links.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        Some("singularity-hover-preconnect-0rtt"),
    ),
    StaticFlagSpec(
        "singularity-aggressive-tab-freezer",
        "Aggressive Zstd Tab Freezer & Memory Discarder (AggressiveTabFreezer)",
        "Suspends idle background renderers and compresses DOM/scroll checkpoints with Zstd to cut RAM usage by 70%+.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        &["Default", "Enabled", "Enabled (Ultra-Low RAM)", "Disabled"],
        None,
        None,
        Some("singularity-aggressive-tab-freezer"),
    ),
    StaticFlagSpec(
        "singularity-cname-unmasking-strict",
        "Strict Rust DNS CNAME Cloaking Unmasking (CnameUnmaskingStrict)",
        "Inspects live DNS CNAME chains inside the Rust resolver to block disguised first-party analytics subdomains.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        Some("singularity-cname-unmasking-strict"),
    ),
    StaticFlagSpec(
        "singularity-daita-experimental",
        "Mullvad DAITA Experimental Traffic-Analysis Defense (DaitaExperimental)",
        "Enables adaptive Maybenot state-machine packet padding and decoy frames over the embedded WireGuard tunnel.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        &["Default", "Enabled", "Enabled (Constant-Rate)", "Disabled"],
        None,
        None,
        Some("singularity-daita-experimental"),
    ),
    StaticFlagSpec(
        "singularity-local-translate-offline",
        "Offline On-Device Neural Page Translation (LocalTranslateOffline)",
        "Translates web pages locally with quantized Bergamot/Wasm models with zero external cloud telemetry.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        Some("singularity-local-translate-offline"),
    ),
    StaticFlagSpec(
        "singularity-zero-knowledge-sync",
        "Zero-Knowledge E2EE Sync Chain (ZeroKnowledgeSync)",
        "Synchronizes bookmarks, tabs, vault records, and settings across devices using BIP-39 derived XChaCha20-Poly1305 keys.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        Some("singularity-zero-knowledge-sync"),
    ),
    StaticFlagSpec(
        "singularity-native-userscripts",
        "Native Rust Userscripts Runtime (NativeUserscripts)",
        "Executes Tampermonkey/Violentmonkey-compatible `GM_*` userscripts natively in isolated Blink worlds.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        Some("singularity-native-userscripts"),
    ),
    StaticFlagSpec(
        "singularity-remote-debugging-pipe-mux",
        "CDP Remote Debugging Pipe Multiplexer (RemoteDebuggingPipeMux)",
        "Multiplexes DevTools Protocol clients over a hardened loopback pipe with per-target capability filtering.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        Some("singularity-cdp-pipe-mux"),
    ),
    StaticFlagSpec(
        "singularity-split-view-tiling",
        "Native Multi-Pane Split View Tiling",
        "Displays 2 to 4 live Chromium WebContents side-by-side inside a single Singularity tab with synchronized scroll.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        Some("singularity-split-view-tiling"),
    ),
    StaticFlagSpec(
        "singularity-command-chains-macro",
        "Command Chains & Macro Automation Engine",
        "Allows chaining multiple browser actions, URL opens, and tiling layouts into a single shortcut or palette item.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        Some("singularity-command-chains-macro"),
    ),
    StaticFlagSpec(
        "singularity-mouse-gestures-wgpu",
        "Hardware-Accelerated Mouse Gestures Overlay",
        "Renders low-latency stroke trails and executes directional mouse & rocker gestures natively.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        Some("singularity-mouse-gestures-wgpu"),
    ),
    StaticFlagSpec(
        "singularity-boosts-injector",
        "Per-Site Boosts CSS/JS & Element Zapper",
        "Applies persistent per-domain typography, OLED color overrides, and element zap rules on navigation.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        Some("singularity-boosts-injector"),
    ),
    StaticFlagSpec(
        "singularity-forgetful-browsing",
        "Forgetful Browsing Automatic Storage Purge",
        "Automatically wipes cookies, LocalStorage, and IndexedDB for tagged origins shortly after closing their last tab.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        Some("singularity-forgetful-browsing"),
    ),
    StaticFlagSpec(
        "singularity-live-captions-offline",
        "Offline On-Device Live Captions ASR",
        "Transcribes browser audio streams locally in real time for accessibility without sending audio to cloud APIs.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        Some("singularity-live-captions-offline"),
    ),
    StaticFlagSpec(
        MEDIA_DIAGNOSTICS_FLAG,
        "Detailed Video Error Log",
        "Records the server name and status of refused video requests, never the address, and nothing in private windows.",
        FlagOrigin::SingularityRust,
        ALL_DESKTOP,
        TRI_STATE,
        None,
        None,
        None,
    ),
];

fn build_default_flags_catalog() -> Vec<ExperimentFlag> {
    let mut out = Vec::with_capacity(DEFAULT_FLAGS_SPECS.len());
    for spec in DEFAULT_FLAGS_SPECS {
        out.push(ExperimentFlag {
            id: spec.0.to_string(),
            title: spec.1.to_string(),
            description: spec.2.to_string(),
            origin: spec.3,
            platforms: spec.4.iter().map(|&s| s.to_string()).collect(),
            options: spec.5.iter().map(|&s| s.to_string()).collect(),
            default_index: 0,
            current_index: 0,
            chromium_enable_feature: spec.6.map(str::to_string),
            chromium_disable_feature: spec.7.map(str::to_string),
            chromium_switch: spec.8.map(str::to_string),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_flags_catalog_richness_and_uniqueness() {
        let store = FlagsStore::new();
        assert!(
            store.len() >= 35,
            "Expected >= 35 experiment flags, got {}",
            store.len()
        );
        let mut ids = HashSet::new();
        for flag in store.all_flags() {
            assert!(ids.insert(flag.id.as_str()), "Duplicate flag id: {}", flag.id);
            assert!(!flag.options.is_empty());
            assert!(flag.default_index < flag.options.len());
            assert_eq!(flag.current_index, flag.default_index);
            assert!(!flag.is_modified());
        }
        assert!(!store.has_pending_restart());
    }

    #[test]
    fn test_flags_pinning_filter_restart_and_toml_roundtrip() {
        let mut store = FlagsStore::new();
        store.set_flag("singularity-daita-experimental", 2).unwrap();
        store.set_flag("enable-vulkan", 1).unwrap();
        assert!(store.has_pending_restart());
        assert_eq!(store.modified_count(), 2);

        // Modified flags must be pinned at the top of list_filtered
        let all_listed = store.list_filtered("", false);
        assert!(all_listed[0].is_modified());
        assert!(all_listed[1].is_modified());
        assert!(!all_listed[2].is_modified());

        // modified_only filter returns strictly the 2 modified flags
        let mod_only = store.list_filtered("", true);
        assert_eq!(mod_only.len(), 2);

        // Search query matches across title/id/description/origin
        let search_res = store.list_filtered("daita", false);
        assert_eq!(search_res.len(), 1);
        assert_eq!(search_res[0].id, "singularity-daita-experimental");

        // Out-of-bounds option index and unknown flag return errors
        assert!(store.set_flag("enable-vulkan", 99).is_err());
        assert!(store.set_flag("nonexistent-flag", 1).is_err());

        // Export & import TOML roundtrip
        let toml_out = store.export_toml().expect("Export flags TOML");
        assert!(toml_out.contains("singularity-daita-experimental"));
        assert!(toml_out.contains("enable-vulkan"));

        let mut store2 = FlagsStore::new();
        let imported = store2.import_toml(&toml_out).expect("Import flags TOML");
        assert_eq!(imported, 2);
        assert_eq!(
            store2.get("singularity-daita-experimental").unwrap().current_index,
            2
        );
        assert_eq!(store2.get("enable-vulkan").unwrap().current_index, 1);
        assert!(store2.has_pending_restart());

        // Reset single flag and reset all
        store2.reset_flag("enable-vulkan").unwrap();
        assert_eq!(store2.modified_count(), 1);
        let reset_count = store2.reset_all();
        assert_eq!(reset_count, 1);
        assert_eq!(store2.modified_count(), 0);
        assert!(!store2.has_pending_restart());
    }

    #[test]
    fn test_flags_compile_chromium_args() {
        let mut store = FlagsStore::new();
        store.set_flag("enable-skia-graphite", 1).unwrap(); // Enabled
        store.set_flag("prerender2", 2).unwrap(); // Disabled
        store.set_flag("extension-manifest-v2", 1).unwrap(); // Enables AllowLegacyMV2Extensions, disables ExtensionManifestV2Unsupported
        store.set_flag("singularity-wgpu-shaders-200hz", 2).unwrap(); // Enabled (240Hz VRR)

        let (enable_feats, disable_feats, switches) = store.compile_chromium_args();
        assert!(enable_feats.contains(&"SkiaGraphite".to_string()));
        assert!(enable_feats.contains(&"AllowLegacyMV2Extensions".to_string()));
        assert!(disable_feats.contains(&"Prerender2".to_string()));
        assert!(disable_feats.contains(&"ExtensionManifestV2Unsupported".to_string()));
        assert!(switches.contains(&"--singularity-wgpu-shaders-200hz=240hz-vrr".to_string()));
    }

    #[test]
    fn test_zone04_flags_import_toml_rejects_oversized_input() {
        let mut store = FlagsStore::new();
        let oversized = " ".repeat(2 * 1024 * 1024 + 16);
        let err = store
            .import_toml(&oversized)
            .expect_err("oversized flags TOML must be rejected");
        assert!(err.contains("maximum allowed size"));
    }

    #[test]
    fn test_flags_import_toml_recovers_from_single_corrupted_entry() {
        let mut store = FlagsStore::new();
        let corrupted = r#"
version = "1.0.0"

[overrides]
"enable-vulkan" = 1
"smooth-scrolling" = -5
"prerender2" = "corrupted_string"
"enable-quic" = 2
"#;
        let applied = store
            .import_toml(corrupted)
            .expect("valid TOML with corrupted individual entries must recover");
        assert_eq!(applied, 2);
        assert_eq!(store.get("enable-vulkan").unwrap().current_index, 1);
        assert_eq!(store.get("enable-quic").unwrap().current_index, 2);
        assert_eq!(store.get("smooth-scrolling").unwrap().current_index, 0);
        assert_eq!(store.get("prerender2").unwrap().current_index, 0);

        // Unrelated non-snapshot TOML still returns Err
        assert!(store.import_toml("foo = 123\n").is_err());
    }

    #[test]
    fn test_chromium_150_flag_mappings() {
        let mut store = FlagsStore::new();
        store.set_flag("enable-accelerated-video-decode", 1).unwrap();
        store.set_flag("enable-gpu-rasterization", 1).unwrap();
        store.set_flag("use-angle", 1).unwrap(); // d3d11

        let (enable_feats, _disable_feats, switches) = store.compile_chromium_args();
        assert!(!enable_feats.contains(&"GpuRasterization".to_string()));
        assert!(switches.contains(&"--enable-gpu-rasterization".to_string()));
        assert!(switches.contains(&"--enable-accelerated-video-decode".to_string()));
        assert!(switches.contains(&"--use-angle=d3d11".to_string()));

        #[cfg(target_os = "linux")]
        assert!(enable_feats.contains(&"VaapiVideoDecodeLinuxGL".to_string()));
        #[cfg(not(target_os = "linux"))]
        assert!(!enable_feats.contains(&"VaapiVideoDecodeLinuxGL".to_string()));

        // Invalid ANGLE value must never be emitted
        assert!(normalize_use_angle_backend("bogus-backend").is_none());
        assert_eq!(normalize_use_angle_backend("d3d11on12"), Some("d3d11on12"));
        assert_eq!(normalize_use_angle_backend("vulkan"), Some("vulkan"));
        assert_eq!(normalize_use_angle_backend("swiftshader"), Some("swiftshader"));
    }
}
