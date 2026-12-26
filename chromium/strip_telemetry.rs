//! Standalone & Build-Time Chromium Telemetry Stripper and Privacy Patcher (`strip_telemetry.rs`)
//!
//! Neutralizes all Google telemetry endpoints, UMA/UKM collection, FieldTrials,
//! RLZ tracking, SafeBrowsing background pings, and Crashpad upload hooks inside
//! a Chromium source checkout before compiling `libchromiumcontent`.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Sinkhole hostname used to neutralize hardcoded Google telemetry endpoints.
pub const NEUTERED_TELEMETRY_HOST: &str = "0.0.0.0.invalid";

/// Represents a deterministic C++ source transformation applied to the Chromium tree.
#[derive(Debug, Clone)]
pub struct SourcePatch {
    pub relative_path: &'static str,
    pub description: &'static str,
    pub target_pattern: &'static str,
    pub replacement: &'static str,
}

/// Complete catalog of Google telemetry domains neutered to `0.0.0.0.invalid`.
pub const TELEMETRY_DOMAINS_BLACKLIST: &[&str] = &[
    "clients1.google.com",
    "clients2.google.com",
    "clients3.google.com",
    "clients4.google.com",
    "clients5.google.com",
    "clients6.google.com",
    // NOTE: `clients2.googleusercontent.com` (CRX downloads) and `apis.google.com` (OAuth/API endpoints)
    // remain cataloged here for strict privacy stripping; file scanning restricts replacements to
    // runtime URL/exact-host string literals outside comments and test trees.
    "clients2.googleusercontent.com",
    "update.googleapis.com",
    "safebrowsing.googleapis.com",
    "safebrowsingohttpgateway.googleapis.com",
    "sb-ssl.google.com",
    "clientservices.googleapis.com",
    "clientmetrics-pa.googleapis.com",
    "optimizationguide-pa.googleapis.com",
    "content-autofill.googleapis.com",
    "crashreports.google.com",
    "crash2.googleapis.com",
    "www.google-analytics.com",
    "ssl.google-analytics.com",
    "apis.google.com",
    "chromesync.googleapis.com",
    "chromevariations.googleapis.com",
    "pagead2.googlesyndication.com",
];

/// Known Chromium telemetry, reporting, updater, SafeBrowsing, RLZ, crashpad, and Google API
/// source subtrees recursively scanned and scrubbed beyond the targeted C++ behavior patches.
pub const TELEMETRY_SCAN_SUBDIRS: &[&str] = &[
    "components/metrics",
    "components/ukm",
    "components/variations",
    "components/component_updater",
    "components/safe_browsing",
    "components/rlz",
    "components/crash",
    "components/optimization_guide",
    "components/autofill",
    "components/domain_reliability",
    "components/reporting",
    "components/sync",
    "components/feedback",
    "components/gcm_driver",
    "components/rappor",
    "google_apis",
    "chrome/browser/metrics",
    "chrome/browser/safe_browsing",
    "chrome/browser/net",
    "chrome/browser/component_updater",
    "chrome/browser/rlz",
    "chrome/browser/feedback",
    "services/network",
    "third_party/crashpad",
    "third_party/blink/renderer/modules/canvas",
    "third_party/blink/renderer/modules/webgl",
    "third_party/blink/renderer/modules/peerconnection",
];

const SCANNABLE_EXTENSIONS: &[&str] = &[
    "cc", "cpp", "c", "h", "hh", "hpp", "mm", "m", "json", "py", "js", "ts",
];

const CANVAS2D_PATCH_PATH: &str =
    "third_party/blink/renderer/modules/canvas/canvas2d/base_rendering_context_2d.cc";
const CANVAS2D_TARGET_PATTERN: &str = "BaseRenderingContext2D::getImageDataInternal(";
const CANVAS2D_PATCH_MARKER: &str =
    "// [SINGULARITY] deterministic per-session per-origin Canvas2D sub-LSB noise";
const CANVAS2D_RAND_UTIL_INCLUDE: &str = "#include \"base/rand_util.h\"";

const MAX_SCANNABLE_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Hardened C++ source patches applied across Chromium subsystems.
pub const CHROMIUM_SOURCE_PATCHES: &[SourcePatch] = &[
    SourcePatch {
        relative_path: "components/metrics/metrics_service.cc",
        description: "Disable UMA MetricsService recording and transmission loop",
        target_pattern: "void MetricsService::Start() {",
        replacement: "void MetricsService::Start() {\n  // [SINGULARITY] UMA stripped\n  return;",
    },
    SourcePatch {
        relative_path: "components/ukm/ukm_service.cc",
        description: "Disable URL-Keyed Metrics (UKM) collection and reporting",
        target_pattern: "void UkmService::EnableRecording() {",
        replacement: "void UkmService::EnableRecording() {\n  // [SINGULARITY] UKM recording disabled\n  return;",
    },
    SourcePatch {
        relative_path: "components/variations/service/variations_service.cc",
        description: "Eliminate Finch FieldTrial seed fetching from chromevariations.googleapis.com",
        target_pattern: "bool VariationsService::DoActualFetch() {",
        replacement: "bool VariationsService::DoActualFetch() {\n  // [SINGULARITY] Finch seed fetch disabled\n  return false;",
    },
    SourcePatch {
        relative_path: "components/component_updater/component_updater_service.cc",
        description: "Disable automatic background component updater pings to update.googleapis.com",
        target_pattern: "bool CrxUpdateService::Start() {",
        replacement: "bool CrxUpdateService::Start() {\n  // [SINGULARITY] Component updater disabled\n  return false;",
    },
    SourcePatch {
        relative_path: "chrome/browser/net/system_network_context_manager.cc",
        description: "Disable built-in DNS probe and captive portal detector",
        target_pattern: "network_context_params->enable_referrers = true;",
        replacement: "network_context_params->enable_referrers = false; // [SINGULARITY] minimize network leakage",
    },
    SourcePatch {
        relative_path: CANVAS2D_PATCH_PATH,
        description: "Inject deterministic per-session per-origin sub-LSB noise into Canvas2D getImageData",
        target_pattern: CANVAS2D_TARGET_PATTERN,
        replacement: concat!(
            "if (image_data && image_data->data()) {\n",
            "    // [SINGULARITY] deterministic per-session per-origin Canvas2D sub-LSB noise\n",
            "    static const uint64_t kSingularitySessionSeed = base::RandUint64();\n",
            "    uint8_t* rgba = image_data->data()->Data();\n",
            "    const size_t byte_len = image_data->data()->length();\n",
            "    uint64_t state = kSingularitySessionSeed ^ 0x9E3779B97F4A7C15ULL ^ static_cast<uint64_t>(byte_len);\n",
            "    if (const ExecutionContext* ctx = GetTopExecutionContext()) {\n",
            "      if (const SecurityOrigin* origin = ctx->GetSecurityOrigin()) {\n",
            "        const String origin_str = origin->ToString();\n",
            "        if (const StringImpl* impl = origin_str.Impl()) {\n",
            "          state ^= static_cast<uint64_t>(impl->GetHash());\n",
            "        }\n",
            "      }\n",
            "    }\n",
            "    for (size_t i = 0; i + 3 < byte_len; i += 4) {\n",
            "      state += 0x9E3779B97F4A7C15ULL;\n",
            "      uint64_t z = state;\n",
            "      z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;\n",
            "      z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;\n",
            "      z = z ^ (z >> 31);\n",
            "      if ((z & 0x03ULL) == 0x01ULL) {\n",
            "        rgba[i + static_cast<size_t>((z >> 2) % 3ULL)] ^= 0x01U;\n",
            "      }\n",
            "    }\n",
            "  }\n",
            "  return image_data;"
        ),
    },
    SourcePatch {
        relative_path: "third_party/blink/renderer/modules/webgl/webgl_rendering_context_base.cc",
        description: "Spoof WebGL UNMASKED_VENDOR_WEBGL to uniform generic profile",
        target_pattern: "case WebGLDebugRendererInfo::kUnmaskedVendorWebgl:",
        replacement: "case WebGLDebugRendererInfo::kUnmaskedVendorWebgl: /* [SINGULARITY_VENDOR] */ return WebGLAny(script_state, String(\"Google Inc. (Generic)\"));",
    },
    SourcePatch {
        relative_path: "third_party/blink/renderer/modules/webgl/webgl_rendering_context_base.cc",
        description: "Spoof WebGL UNMASKED_RENDERER_WEBGL to uniform generic profile",
        target_pattern: "case WebGLDebugRendererInfo::kUnmaskedRendererWebgl:",
        replacement: "case WebGLDebugRendererInfo::kUnmaskedRendererWebgl: /* [SINGULARITY] */ return WebGLAny(script_state, String(\"ANGLE (Generic, Vulkan 1.3.0)\"));",
    },
    SourcePatch {
        relative_path: "third_party/blink/renderer/modules/peerconnection/rtc_peer_connection.cc",
        description: "Enforce strict WebRTC relay-only ICE transport policy to prevent local LAN/VPN IP leaks",
        target_pattern: "configuration->type = webrtc::PeerConnectionInterface::kAll;",
        replacement: "// [SINGULARITY] enforce relay-only ICE transport policy\n  configuration->type = webrtc::PeerConnectionInterface::kRelay;",
    },
];

/// Execution options for [`apply_chromium_telemetry_strip_with_options`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StripTelemetryOptions {
    /// When `true`, scans and computes all patches and URL neutralizations without writing to disk.
    pub dry_run: bool,
}

/// Summary report returned after running the telemetry stripper over a Chromium source root.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StripTelemetryReport {
    pub files_scanned: usize,
    pub patches_applied: usize,
    pub urls_neutered: usize,
}

impl StripTelemetryReport {
    /// Returns `true` when no patches or telemetry URL neutralizations were needed.
    pub fn is_clean(&self) -> bool {
        self.patches_applied == 0 && self.urls_neutered == 0
    }
}

impl fmt::Display for StripTelemetryReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "scanned {} file(s), applied {} patch(es), neutered {} telemetry URL(s)",
            self.files_scanned, self.patches_applied, self.urls_neutered
        )
    }
}

/// Detailed diagnostic report returned by [`apply_chromium_telemetry_strip_with_options`] and
/// [`dry_run_chromium_telemetry_strip`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StripTelemetryDetailedReport {
    pub summary: StripTelemetryReport,
    pub dry_run: bool,
    pub applied_patches: Vec<String>,
    pub modified_files: Vec<PathBuf>,
    pub skipped_symlinks: usize,
    pub skipped_oversized: usize,
    pub skipped_non_utf8: usize,
}

impl fmt::Display for StripTelemetryDetailedReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = if self.dry_run { "DRY-RUN" } else { "APPLIED" };
        writeln!(f, "[{mode}] {}", self.summary)?;
        if self.skipped_symlinks > 0 || self.skipped_oversized > 0 || self.skipped_non_utf8 > 0 {
            writeln!(
                f,
                "  skipped: {} symlink(s), {} oversized file(s), {} non-UTF-8 file(s)",
                self.skipped_symlinks, self.skipped_oversized, self.skipped_non_utf8
            )?;
        }
        if !self.applied_patches.is_empty() {
            writeln!(f, "  patches ({}):", self.applied_patches.len())?;
            for desc in &self.applied_patches {
                writeln!(f, "    - {desc}")?;
            }
        }
        if !self.modified_files.is_empty() {
            let verb = if self.dry_run {
                "would modify"
            } else {
                "modified"
            };
            writeln!(f, "  {verb} {} file(s):", self.modified_files.len())?;
            for rel in &self.modified_files {
                writeln!(f, "    - {}", rel.display())?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SafePathReject {
    Traversal,
    Symlink,
}

fn is_scannable_source_file(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    if !SCANNABLE_EXTENSIONS
        .iter()
        .any(|&allowed| ext.eq_ignore_ascii_case(allowed))
    {
        return false;
    }
    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
        let lower = stem.to_ascii_lowercase();
        if lower == "test"
            || lower.ends_with("_test")
            || lower.ends_with("_unittest")
            || lower.ends_with("_browsertest")
            || lower.ends_with("_perftest")
            || lower.ends_with("_test_support")
            || lower.ends_with("_fuzzer")
        {
            return false;
        }
    }
    true
}

fn scrub_mode_for_path(path: &Path) -> ScrubMode {
    match path.extension().and_then(|e| e.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("py") => ScrubMode::PythonStringLiteral,
        _ => ScrubMode::RuntimeStringLiteral,
    }
}

fn is_ascii_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Scans C/C++ source and yields `(start, end, is_string_literal)` spans while excluding
/// `//` line comments and `/* ... */` block comments. Handles escaped quotes and raw strings
/// `R"delim(...)delim"`. When `single_quote_is_string` is false (C/C++), `'...'` is kept as
/// code rather than a string literal.
fn collect_c_like_spans(hay: &[u8], single_quote_is_string: bool) -> Vec<(usize, usize, bool)> {
    let mut spans = Vec::new();
    let len = hay.len();
    let mut i = 0usize;
    let mut code_start = 0usize;

    while i < len {
        let b = hay[i];
        // Line comment //
        if b == b'/' && i + 1 < len && hay[i + 1] == b'/' {
            if i > code_start {
                spans.push((code_start, i, false));
            }
            i += 2;
            while i < len && hay[i] != b'\n' {
                i += 1;
            }
            code_start = i;
            continue;
        }
        // Block comment /* ... */
        if b == b'/' && i + 1 < len && hay[i + 1] == b'*' {
            if i > code_start {
                spans.push((code_start, i, false));
            }
            i += 2;
            while i + 1 < len && !(hay[i] == b'*' && hay[i + 1] == b'/') {
                i += 1;
            }
            i = if i + 1 < len { i + 2 } else { len };
            code_start = i;
            continue;
        }
        // C++ raw string literal R"delim(...)delim"
        if b == b'R'
            && i + 1 < len
            && hay[i + 1] == b'"'
            && (i == 0 || !is_ascii_ident_byte(hay[i - 1]))
        {
            let delim_start = i + 2;
            let mut d = delim_start;
            while d < len && d - delim_start <= 16 && hay[d] != b'(' && hay[d] != b'\\' && !hay[d].is_ascii_whitespace() {
                d += 1;
            }
            if d < len && hay[d] == b'(' {
                let delim = &hay[delim_start..d];
                let inner_start = d + 1;
                let mut scan = inner_start;
                let mut close_pos = None;
                while scan < len {
                    if hay[scan] == b')'
                        && scan + 1 + delim.len() < len
                        && &hay[scan + 1..scan + 1 + delim.len()] == delim
                        && hay[scan + 1 + delim.len()] == b'"'
                    {
                        close_pos = Some(scan);
                        break;
                    }
                    scan += 1;
                }
                if let Some(inner_end) = close_pos {
                    if i > code_start {
                        spans.push((code_start, i, false));
                    }
                    if inner_end > inner_start {
                        spans.push((inner_start, inner_end, true));
                    }
                    i = inner_end + 1 + delim.len() + 1;
                    code_start = i;
                    continue;
                }
            }
        }
        // Double-quoted or single-quoted literal (skip C++14 digit separators like 1'000'000)
        if b == b'"' || b == b'\'' {
            if b == b'\''
                && i > 0
                && i + 1 < len
                && hay[i - 1].is_ascii_digit()
                && hay[i + 1].is_ascii_digit()
            {
                i += 1;
                continue;
            }
            let quote = b;
            let is_str = quote == b'"' || single_quote_is_string;
            if i > code_start {
                spans.push((code_start, i, false));
            }
            let inner_start = i + 1;
            i += 1;
            while i < len {
                if hay[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if hay[i] == quote {
                    break;
                }
                i += 1;
            }
            let inner_end = i;
            if i < len {
                i += 1;
            }
            if is_str && inner_end > inner_start {
                spans.push((inner_start, inner_end, true));
            }
            code_start = i;
            continue;
        }
        i += 1;
    }

    if code_start < len {
        spans.push((code_start, len, false));
    }
    spans
}

/// Scans Python source and yields `(start, end, is_string_literal)` spans while excluding
/// `#` line comments. Handles single/double and triple-quoted strings with backslash escapes.
fn collect_python_spans(hay: &[u8]) -> Vec<(usize, usize, bool)> {
    let mut spans = Vec::new();
    let len = hay.len();
    let mut i = 0usize;
    let mut code_start = 0usize;

    while i < len {
        let b = hay[i];
        if b == b'#' {
            if i > code_start {
                spans.push((code_start, i, false));
            }
            while i < len && hay[i] != b'\n' {
                i += 1;
            }
            code_start = i;
            continue;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            let triple = i + 2 < len && hay[i + 1] == quote && hay[i + 2] == quote;
            if i > code_start {
                spans.push((code_start, i, false));
            }
            if triple {
                let inner_start = i + 3;
                i += 3;
                while i < len {
                    if hay[i] == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if i + 2 < len && hay[i] == quote && hay[i + 1] == quote && hay[i + 2] == quote {
                        break;
                    }
                    i += 1;
                }
                let inner_end = i;
                i = if i + 2 < len { i + 3 } else { len };
                if inner_end > inner_start {
                    spans.push((inner_start, inner_end, true));
                }
            } else {
                let inner_start = i + 1;
                i += 1;
                while i < len {
                    if hay[i] == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if hay[i] == quote || hay[i] == b'\n' {
                        break;
                    }
                    i += 1;
                }
                let inner_end = i;
                if i < len && hay[i] == quote {
                    i += 1;
                }
                if inner_end > inner_start {
                    spans.push((inner_start, inner_end, true));
                }
            }
            code_start = i;
            continue;
        }
        i += 1;
    }

    if code_start < len {
        spans.push((code_start, len, false));
    }
    spans
}

fn find_cpp_function_body(src: &str, signature_anchor: &str) -> Option<(usize, usize)> {
    let hay = src.as_bytes();
    let spans = collect_c_like_spans(hay, false);
    let anchor_bytes = signature_anchor.as_bytes();

    let mut search_from = 0usize;
    while let Some(rel) = src[search_from..].find(signature_anchor) {
        let sig_pos = search_from + rel;
        search_from = sig_pos + anchor_bytes.len();

        // Ensure signature anchor sits in real code (not inside a comment or string literal)
        let in_code = spans
            .iter()
            .any(|&(s, e, is_str)| !is_str && sig_pos >= s && sig_pos + anchor_bytes.len() <= e);
        if !in_code {
            continue;
        }

        // Balance parameter list parentheses (signature_anchor ends with '(')
        let mut idx = sig_pos + anchor_bytes.len();
        let mut paren_depth = 1usize;
        let mut found_paren_close = false;
        while idx < hay.len() {
            if let Some((_, e, _)) = spans.iter().find(|&&(s, e, is_str)| is_str && idx >= s && idx < e) {
                idx = *e;
                continue;
            }
            let in_code_byte = spans
                .iter()
                .any(|&(s, e, is_str)| !is_str && idx >= s && idx < e);
            if !in_code_byte {
                idx += 1;
                continue;
            }
            match hay[idx] {
                b'(' => paren_depth += 1,
                b')' => {
                    paren_depth -= 1;
                    if paren_depth == 0 {
                        idx += 1;
                        found_paren_close = true;
                        break;
                    }
                }
                _ => {}
            }
            idx += 1;
        }
        if !found_paren_close {
            continue;
        }

        // Locate opening '{' (skip forward declarations ending with ';')
        let mut body_open = None;
        while idx < hay.len() {
            let in_code_byte = spans
                .iter()
                .any(|&(s, e, is_str)| !is_str && idx >= s && idx < e);
            if !in_code_byte {
                idx += 1;
                continue;
            }
            match hay[idx] {
                b'{' => {
                    body_open = Some(idx);
                    break;
                }
                b';' => break,
                _ => idx += 1,
            }
        }
        let Some(open_brace) = body_open else {
            continue;
        };

        // Locate matching closing '}'
        let mut brace_depth = 1usize;
        let mut scan = open_brace + 1;
        while scan < hay.len() {
            let in_code_byte = spans
                .iter()
                .any(|&(s, e, is_str)| !is_str && scan >= s && scan < e);
            if !in_code_byte {
                scan += 1;
                continue;
            }
            match hay[scan] {
                b'{' => brace_depth += 1,
                b'}' => {
                    brace_depth -= 1;
                    if brace_depth == 0 {
                        return Some((open_brace + 1, scan));
                    }
                }
                _ => {}
            }
            scan += 1;
        }
        return None;
    }
    None
}

fn ensure_cpp_include(src: &str, include_line: &str) -> String {
    let spans = collect_c_like_spans(src.as_bytes(), false);
    let already_included = src.line_indices_and_text().any(|(start, line)| {
        let trimmed = line.trim();
        let in_code = spans
            .iter()
            .any(|&(s, e, is_str)| !is_str && start >= s && start < e);
        in_code
            && (trimmed == include_line
                || trimmed == "#include <base/rand_util.h>")
    });
    if already_included {
        return src.to_string();
    }

    let mut insert_at = 0usize;
    let mut found_include = false;
    for (start, line) in src.line_indices_and_text() {
        let in_code = spans
            .iter()
            .any(|&(s, e, is_str)| !is_str && start >= s && start < e);
        let trimmed = line.trim_start();
        if in_code && trimmed.starts_with("#include ") {
            let end = start + line.len();
            insert_at = if src.as_bytes().get(end) == Some(&b'\n') {
                end + 1
            } else {
                end
            };
            found_include = true;
        }
    }

    let mut out = String::with_capacity(src.len() + include_line.len() + 2);
    if found_include {
        out.push_str(&src[..insert_at]);
        if !out.ends_with('\n') && !out.is_empty() {
            out.push('\n');
        }
        out.push_str(include_line);
        out.push('\n');
        out.push_str(&src[insert_at..]);
    } else {
        out.push_str(include_line);
        out.push('\n');
        out.push_str(src);
    }
    out
}

trait LineIndicesExt {
    fn line_indices_and_text(&self) -> LineIndicesIter<'_>;
}

struct LineIndicesIter<'a> {
    src: &'a str,
    offset: usize,
}

impl<'a> Iterator for LineIndicesIter<'a> {
    type Item = (usize, &'a str);

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset >= self.src.len() {
            return None;
        }
        let start = self.offset;
        let rest = &self.src[start..];
        let (line, next_offset) = match rest.find('\n') {
            Some(pos) => (&rest[..pos], start + pos + 1),
            None => (rest, self.src.len()),
        };
        self.offset = next_offset;
        Some((start, line))
    }
}

impl LineIndicesExt for str {
    fn line_indices_and_text(&self) -> LineIndicesIter<'_> {
        LineIndicesIter {
            src: self,
            offset: 0,
        }
    }
}

fn apply_canvas2d_get_image_data_patch(src: &str, replacement: &str) -> Option<String> {
    let (body_start, body_end) = find_cpp_function_body(src, CANVAS2D_TARGET_PATTERN)?;
    if src[body_start..body_end].contains(CANVAS2D_PATCH_MARKER) {
        return None;
    }

    let hay = src.as_bytes();
    let code_spans = collect_c_like_spans(hay, false);
    let target = b"return image_data;";
    let mut matches = Vec::new();
    for &(span_start, span_end, is_str) in &code_spans {
        if is_str {
            continue;
        }
        let lo = span_start.max(body_start);
        let hi = span_end.min(body_end);
        if hi < lo || hi - lo < target.len() {
            continue;
        }
        let mut pos = lo;
        while pos + target.len() <= hi {
            if let Some(rel) = hay[pos..hi]
                .windows(target.len())
                .position(|w| w == target)
            {
                let start = pos + rel;
                let left_ok = start == 0 || !is_ascii_ident_byte(hay[start - 1]);
                if left_ok {
                    matches.push((start, start + target.len()));
                }
                pos = start + target.len();
            } else {
                break;
            }
        }
    }

    if matches.is_empty() {
        return None;
    }

    let mut patched = String::with_capacity(src.len() + matches.len() * replacement.len());
    let mut cursor = 0usize;
    for (start, end) in matches {
        patched.push_str(&src[cursor..start]);
        patched.push_str(replacement);
        cursor = end;
    }
    patched.push_str(&src[cursor..]);
    Some(ensure_cpp_include(&patched, CANVAS2D_RAND_UTIL_INCLUDE))
}

/// Resolves a strictly relative subpath inside `canon_root`, rejecting path traversal (`..`, root,
/// prefix, `.`) lexically before any filesystem access, and rejecting any intermediate or leaf
/// symlinks before canonicalization.
fn resolve_safe_subpath(
    canon_root: &Path,
    relative: &str,
) -> Result<Option<(PathBuf, fs::Metadata)>, SafePathReject> {
    if relative.is_empty() {
        return Err(SafePathReject::Traversal);
    }

    let rel_path = Path::new(relative);
    if rel_path.is_absolute() {
        return Err(SafePathReject::Traversal);
    }

    // 1. Validate every component lexically first so malformed/traversal paths never touch the FS.
    let mut parts = Vec::new();
    for component in rel_path.components() {
        match component {
            Component::Normal(part) => parts.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) | Component::CurDir => {
                return Err(SafePathReject::Traversal);
            }
        }
    }
    if parts.is_empty() {
        return Err(SafePathReject::Traversal);
    }

    // 2. Walk downward checking symlink_metadata at every intermediate and leaf segment.
    let mut current = canon_root.to_path_buf();
    let mut last_meta: Option<fs::Metadata> = None;
    for part in parts {
        current.push(part);
        let meta = match fs::symlink_metadata(&current) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Ok(None),
        };
        if meta.file_type().is_symlink() {
            return Err(SafePathReject::Symlink);
        }
        last_meta = Some(meta);
    }

    let Some(meta) = last_meta else {
        return Err(SafePathReject::Traversal);
    };

    let Ok(canonical) = fs::canonicalize(&current) else {
        return Ok(None);
    };
    if !canonical.starts_with(canon_root) {
        return Err(SafePathReject::Traversal);
    }

    Ok(Some((canonical, meta)))
}

/// Atomically writes `bytes` to `path` via a unique sibling temp file + rename so an interrupted
/// strip run never leaves a partially written Chromium source file.
fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("strip_telemetry");
    let tmp = path.with_file_name(format!(".{stem}.singularity-tmp.{}.{seq}", std::process::id()));
    let existing_perms = fs::metadata(path).ok().map(|m| m.permissions());

    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        if let Err(err) = file.write_all(bytes) {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        if let Some(perms) = existing_perms {
            if let Err(err) = file.set_permissions(perms) {
                drop(file);
                let _ = fs::remove_file(&tmp);
                return Err(err);
            }
        }
    }

    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn record_modified_path(report: &mut StripTelemetryDetailedReport, canon_root: &Path, path: &Path) {
    let display_path = path
        .strip_prefix(canon_root)
        .map(Path::to_path_buf)
        .unwrap_or_else(|_| path.to_path_buf());
    report.modified_files.push(display_path);
}

fn scrub_file_telemetry_domains(
    path: &Path,
    file_len: u64,
    canon_root: &Path,
    options: StripTelemetryOptions,
    visited: &mut HashSet<PathBuf>,
    report: &mut StripTelemetryDetailedReport,
) -> io::Result<()> {
    if !is_scannable_source_file(path) {
        return Ok(());
    }
    if file_len > MAX_SCANNABLE_FILE_BYTES {
        report.skipped_oversized = report.skipped_oversized.saturating_add(1);
        return Ok(());
    }
    let Ok(canonical) = fs::canonicalize(path) else {
        return Ok(());
    };
    if !canonical.starts_with(canon_root) {
        return Ok(());
    }
    if !visited.insert(canonical.clone()) {
        return Ok(());
    }

    let content = match fs::read_to_string(&canonical) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            // Skip non-UTF-8 binary files gracefully
            report.skipped_non_utf8 = report.skipped_non_utf8.saturating_add(1);
            return Ok(());
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    report.summary.files_scanned = report.summary.files_scanned.saturating_add(1);

    if let Some((scrubbed, count)) = scrub_source_with_mode(&content, scrub_mode_for_path(&canonical)) {
        report.summary.urls_neutered = report.summary.urls_neutered.saturating_add(count);
        if !options.dry_run {
            atomic_write_bytes(&canonical, scrubbed.as_bytes())?;
        }
        record_modified_path(report, canon_root, &canonical);
    }
    Ok(())
}

/// Iteratively traverses `start_dir` (immune to stack overflow and mount/symlink cycles) and
/// scrubs telemetry domains from every scannable regular file inside `canon_root`.
fn walk_dir_scrub(
    start_dir: &Path,
    canon_root: &Path,
    options: StripTelemetryOptions,
    visited_files: &mut HashSet<PathBuf>,
    visited_dirs: &mut HashSet<PathBuf>,
    report: &mut StripTelemetryDetailedReport,
) -> io::Result<()> {
    let mut stack = vec![start_dir.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let meta = match fs::symlink_metadata(&dir) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            report.skipped_symlinks = report.skipped_symlinks.saturating_add(1);
            continue;
        }
        if !meta.is_dir() {
            continue;
        }
        let Ok(canon_dir) = fs::canonicalize(&dir) else {
            continue;
        };
        if !canon_dir.starts_with(canon_root) || !visited_dirs.insert(canon_dir.clone()) {
            continue;
        }

        let entries = match fs::read_dir(&canon_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };

        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let entry_meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if entry_meta.file_type().is_symlink() {
                report.skipped_symlinks = report.skipped_symlinks.saturating_add(1);
                continue;
            }
            if entry_meta.is_dir() {
                let skip = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| {
                        matches!(
                            name,
                            ".git" | "out" | "target" | "node_modules" | "test" | "tests" | "testing" | "unittests"
                        )
                    });
                if !skip {
                    stack.push(path);
                }
            } else if entry_meta.is_file() {
                scrub_file_telemetry_domains(
                    &path,
                    entry_meta.len(),
                    canon_root,
                    options,
                    visited_files,
                    report,
                )?;
            }
        }
    }
    Ok(())
}

/// Applies all targeted C++ source patches AND recursively scrubs telemetry domains across
/// all known Chromium telemetry target subtrees under `chromium_src_root`, honoring `options`
/// (including `dry_run`) and returning a detailed diagnostic report.
pub fn apply_chromium_telemetry_strip_with_options(
    chromium_src_root: &Path,
    options: StripTelemetryOptions,
) -> io::Result<StripTelemetryDetailedReport> {
    let canon_root = fs::canonicalize(chromium_src_root)?;
    if !canon_root.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Chromium source root is not a directory: {}",
                canon_root.display()
            ),
        ));
    }

    let mut report = StripTelemetryDetailedReport {
        dry_run: options.dry_run,
        ..Default::default()
    };
    let mut visited_files: HashSet<PathBuf> = HashSet::new();
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();

    // 1. Group C++ behavior patches by relative path so multi-patch files (e.g. WebGL) are read,
    //    patched, scrubbed, and written at most once (guaranteeing dry-run count parity).
    let mut grouped_patches: BTreeMap<&'static str, Vec<&'static SourcePatch>> = BTreeMap::new();
    for patch in CHROMIUM_SOURCE_PATCHES {
        grouped_patches
            .entry(patch.relative_path)
            .or_default()
            .push(patch);
    }

    for (relative_path, patches) in grouped_patches {
        let resolved = match resolve_safe_subpath(&canon_root, relative_path) {
            Ok(Some(res)) => res,
            Ok(None) => continue,
            Err(SafePathReject::Symlink) => {
                report.skipped_symlinks = report.skipped_symlinks.saturating_add(1);
                continue;
            }
            Err(SafePathReject::Traversal) => continue,
        };
        let (canon_path, meta) = resolved;
        if !meta.is_file() {
            continue;
        }
        if meta.len() > MAX_SCANNABLE_FILE_BYTES {
            report.skipped_oversized = report.skipped_oversized.saturating_add(1);
            continue;
        }
        if !visited_files.insert(canon_path.clone()) {
            continue;
        }

        let content = match fs::read_to_string(&canon_path) {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                report.skipped_non_utf8 = report.skipped_non_utf8.saturating_add(1);
                continue;
            }
            Err(e) => return Err(e),
        };
        report.summary.files_scanned = report.summary.files_scanned.saturating_add(1);

        let mut modified = std::borrow::Cow::Borrowed(content.as_str());
        let mut changed = false;

        for patch in patches {
            if patch.relative_path == CANVAS2D_PATCH_PATH && patch.target_pattern == CANVAS2D_TARGET_PATTERN {
                if let Some(patched) = apply_canvas2d_get_image_data_patch(&modified, patch.replacement) {
                    modified = std::borrow::Cow::Owned(patched);
                    report.summary.patches_applied = report.summary.patches_applied.saturating_add(1);
                    report.applied_patches.push(patch.description.to_string());
                    changed = true;
                }
            } else if modified.contains(patch.target_pattern) && !modified.contains(patch.replacement) {
                modified = std::borrow::Cow::Owned(modified.replacen(
                    patch.target_pattern,
                    patch.replacement,
                    1,
                ));
                report.summary.patches_applied = report.summary.patches_applied.saturating_add(1);
                report.applied_patches.push(patch.description.to_string());
                changed = true;
            }
        }

        if let Some((scrubbed, count)) = scrub_source_with_mode(&modified, scrub_mode_for_path(&canon_path)) {
            modified = std::borrow::Cow::Owned(scrubbed);
            report.summary.urls_neutered = report.summary.urls_neutered.saturating_add(count);
            changed = true;
        }

        if changed {
            if !options.dry_run {
                atomic_write_bytes(&canon_path, modified.as_bytes())?;
            }
            record_modified_path(&mut report, &canon_root, &canon_path);
        }
    }

    // 2. Iteratively scrub all known Chromium telemetry target subtrees beyond the hardcoded patches
    for &subdir in TELEMETRY_SCAN_SUBDIRS {
        let resolved = match resolve_safe_subpath(&canon_root, subdir) {
            Ok(Some(res)) => res,
            Ok(None) => continue,
            Err(SafePathReject::Symlink) => {
                report.skipped_symlinks = report.skipped_symlinks.saturating_add(1);
                continue;
            }
            Err(SafePathReject::Traversal) => continue,
        };
        let (canon_dir, meta) = resolved;
        if !meta.is_dir() {
            continue;
        }
        walk_dir_scrub(
            &canon_dir,
            &canon_root,
            options,
            &mut visited_files,
            &mut visited_dirs,
            &mut report,
        )?;
    }

    Ok(report)
}

/// Runs a non-mutating dry-run of the telemetry stripper over `chromium_src_root` and returns a
/// detailed report of every patch and URL neutralization that would be applied.
pub fn dry_run_chromium_telemetry_strip(
    chromium_src_root: &Path,
) -> io::Result<StripTelemetryDetailedReport> {
    apply_chromium_telemetry_strip_with_options(
        chromium_src_root,
        StripTelemetryOptions { dry_run: true },
    )
}

/// Applies all targeted C++ source patches AND recursively scrubs telemetry domains across
/// all known Chromium telemetry target subtrees under `chromium_src_root`.
pub fn apply_chromium_telemetry_strip(chromium_src_root: &Path) -> io::Result<StripTelemetryReport> {
    apply_chromium_telemetry_strip_with_options(
        chromium_src_root,
        StripTelemetryOptions { dry_run: false },
    )
    .map(|detailed| detailed.summary)
}

const TELEMETRY_DOMAIN_ANCHOR: &[u8] = b".google";

/// Pre-split `(prefix, suffix)` around `".google"` matching every entry in
/// [`TELEMETRY_DOMAINS_BLACKLIST`], allowing single-pass zero-lowercase-copy scrubbing.
const TELEMETRY_DOMAIN_PARTS: &[(&[u8], &[u8])] = &[
    (b"clients1", b".com"),
    (b"clients2", b".com"),
    (b"clients3", b".com"),
    (b"clients4", b".com"),
    (b"clients5", b".com"),
    (b"clients6", b".com"),
    (b"clients2", b"usercontent.com"),
    (b"update", b"apis.com"),
    (b"safebrowsing", b"apis.com"),
    (b"safebrowsingohttpgateway", b"apis.com"),
    (b"sb-ssl", b".com"),
    (b"clientservices", b"apis.com"),
    (b"clientmetrics-pa", b"apis.com"),
    (b"optimizationguide-pa", b"apis.com"),
    (b"content-autofill", b"apis.com"),
    (b"crashreports", b".com"),
    (b"crash2", b"apis.com"),
    (b"www", b"-analytics.com"),
    (b"ssl", b"-analytics.com"),
    (b"apis", b".com"),
    (b"chromesync", b"apis.com"),
    (b"chromevariations", b"apis.com"),
    (b"pagead2", b"syndication.com"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScrubMode {
    /// Direct buffer API: skips C/C++/JS comments, enforces strict `.` hostname boundaries.
    Buffer,
    /// Runtime source files (C/C++/JS/TS/JSON): skips comments and matches only URL/exact-host string literals.
    RuntimeStringLiteral,
    /// Python source files: skips `#` comments and matches only URL/exact-host string literals.
    PythonStringLiteral,
}

#[inline]
fn is_hostname_boundary_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'
}

fn contains_google_anchor(hay: &[u8]) -> bool {
    let anchor_len = TELEMETRY_DOMAIN_ANCHOR.len();
    if hay.len() < anchor_len {
        return false;
    }
    let search_limit = hay.len() - (anchor_len - 1);
    let mut scan_pos = 0usize;
    while scan_pos < search_limit {
        let Some(rel_dot) = hay[scan_pos..search_limit].iter().position(|&b| b == b'.') else {
            return false;
        };
        let dot_pos = scan_pos + rel_dot;
        if (hay[dot_pos + 1] | 0x20) == b'g'
            && hay[dot_pos..dot_pos + anchor_len].eq_ignore_ascii_case(TELEMETRY_DOMAIN_ANCHOR)
        {
            return true;
        }
        scan_pos = dot_pos + 1;
    }
    false
}

/// Scrubs telemetry endpoints within code/string spans while excluding comments and enforcing
/// strict hostname boundaries (including `.`, preventing partial subdomain/superdomain rewrites).
/// Returns `None` with zero heap allocation on clean files.
fn scrub_source_with_mode(source: &str, mode: ScrubMode) -> Option<(String, usize)> {
    let hay = source.as_bytes();
    let anchor_len = TELEMETRY_DOMAIN_ANCHOR.len();
    if !contains_google_anchor(hay) {
        return None;
    }

    let spans = match mode {
        ScrubMode::Buffer => collect_c_like_spans(hay, true),
        ScrubMode::RuntimeStringLiteral => collect_c_like_spans(hay, true),
        ScrubMode::PythonStringLiteral => collect_python_spans(hay),
    };

    let require_url_or_exact_host = matches!(
        mode,
        ScrubMode::RuntimeStringLiteral | ScrubMode::PythonStringLiteral
    );

    let mut cursor = 0usize;
    let mut total_replaced = 0usize;
    let mut out: Option<String> = None;

    for (span_start, span_end, is_str) in spans {
        if require_url_or_exact_host && !is_str {
            continue;
        }
        if span_end - span_start < anchor_len {
            continue;
        }

        let search_limit = span_end - (anchor_len - 1);
        let mut scan_pos = span_start;

        while scan_pos < search_limit {
            let Some(rel_dot) = hay[scan_pos..search_limit]
                .iter()
                .position(|&b| b == b'.')
            else {
                break;
            };
            let dot_pos = scan_pos + rel_dot;
            if (hay[dot_pos + 1] | 0x20) != b'g'
                || !hay[dot_pos..dot_pos + anchor_len].eq_ignore_ascii_case(TELEMETRY_DOMAIN_ANCHOR)
            {
                scan_pos = dot_pos + 1;
                continue;
            }

            let after_anchor = dot_pos + anchor_len;
            let mut matched_span: Option<(usize, usize)> = None;
            for &(prefix, suffix) in TELEMETRY_DOMAIN_PARTS {
                let Some(start) = dot_pos.checked_sub(prefix.len()) else {
                    continue;
                };
                if start < span_start || start < cursor {
                    continue;
                }
                let Some(end) = after_anchor.checked_add(suffix.len()) else {
                    continue;
                };
                if end > span_end {
                    continue;
                }
                let valid_left = start == 0 || !is_hostname_boundary_byte(hay[start - 1]);
                let valid_right = end == hay.len() || !is_hostname_boundary_byte(hay[end]);
                if !valid_left || !valid_right {
                    continue;
                }
                if require_url_or_exact_host {
                    let left_url_or_start = start == span_start
                        || (start >= span_start + 3 && &hay[start - 3..start] == b"://");
                    let right_url_or_end = end == span_end
                        || matches!(hay[end], b'/' | b':' | b'?' | b'#');
                    if !left_url_or_start || !right_url_or_end {
                        continue;
                    }
                }
                if hay[start..dot_pos].eq_ignore_ascii_case(prefix)
                    && hay[after_anchor..end].eq_ignore_ascii_case(suffix)
                {
                    matched_span = Some((start, end));
                    break;
                }
            }

            if let Some((start, end)) = matched_span {
                let buf = out.get_or_insert_with(|| String::with_capacity(source.len()));
                buf.push_str(&source[cursor..start]);
                buf.push_str(NEUTERED_TELEMETRY_HOST);
                cursor = end;
                scan_pos = end;
                total_replaced = total_replaced.saturating_add(1);
            } else {
                scan_pos = dot_pos + 1;
            }
        }
    }

    out.map(|mut buf| {
        buf.push_str(&source[cursor..]);
        (buf, total_replaced)
    })
}

/// Scrubs telemetry endpoints in a single pass anchored on `b".google"` (present in every
/// blacklisted domain), returning `None` with zero heap allocation on clean files.
fn scrub_source_buffer_if_matched(source: &str) -> Option<(String, usize)> {
    scrub_source_with_mode(source, ScrubMode::Buffer)
}

/// Scrubs an arbitrary C++ source buffer of all Google telemetry endpoints in-memory (case-insensitive).
pub fn scrub_source_buffer(source: &str) -> (String, usize) {
    match scrub_source_buffer_if_matched(source) {
        Some(res) => res,
        None => (source.to_string(), 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_root(label: &str) -> PathBuf {
        static TEST_SEQ: AtomicU64 = AtomicU64::new(0);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "singularity_strip_telemetry_{label}_{}_{nonce}_{seq}",
            std::process::id(),
        ));
        let _ = fs::remove_dir_all(&root);
        root
    }

    #[test]
    fn test_canvas2d_and_webrtc_patches_are_valid_cpp_and_recursive_strip_scans_beyond_8_files() {
        let root = unique_temp_root("test");

        // 1. Canvas2D source file
        let canvas_path = root.join(
            "third_party/blink/renderer/modules/canvas/canvas2d/base_rendering_context_2d.cc",
        );
        fs::create_dir_all(canvas_path.parent().expect("canvas parent")).expect("mkdir canvas");
        fs::write(
            &canvas_path,
            "ImageData* BaseRenderingContext2D::getImageDataInternal() {\n  ImageData* image_data = MakeImageData();\n  return image_data;\n}\n",
        )
        .expect("write canvas");

        // 2. WebRTC source file
        let webrtc_path = root.join(
            "third_party/blink/renderer/modules/peerconnection/rtc_peer_connection.cc",
        );
        fs::create_dir_all(webrtc_path.parent().expect("webrtc parent")).expect("mkdir webrtc");
        fs::write(
            &webrtc_path,
            "void ParseConfiguration(RTCConfiguration* configuration) {\n  configuration->type = webrtc::PeerConnectionInterface::kAll;\n}\n",
        )
        .expect("write webrtc");

        // 3. Additional nested telemetry files OUTSIDE the 8 hardcoded patch paths
        let sb_path = root.join("components/safe_browsing/core/db/v4_urls.cc");
        fs::create_dir_all(sb_path.parent().expect("sb parent")).expect("mkdir sb");
        fs::write(
            &sb_path,
            "const char kSb[] = \"https://safebrowsing.googleapis.com/v4\";\n",
        )
        .expect("write sb");

        let gaia_path = root.join("google_apis/gaia/telemetry_ping.cc");
        fs::create_dir_all(gaia_path.parent().expect("gaia parent")).expect("mkdir gaia");
        fs::write(
            &gaia_path,
            "const char kClients[] = \"https://clients4.google.com/chrome-sync\";\nconst char kOpt[] = \"https://optimizationguide-pa.googleapis.com/v1\";\n",
        )
        .expect("write gaia");

        let report = apply_chromium_telemetry_strip(&root).expect("strip telemetry");
        assert_eq!(report.files_scanned, 4);
        assert_eq!(report.patches_applied, 2);
        assert_eq!(report.urls_neutered, 3);
        assert!(!report.is_clean());

        // Verify Canvas2D patch injects real C++ noise loop (balanced braces, executable statements)
        let canvas_after = fs::read_to_string(&canvas_path).expect("read canvas");
        assert!(canvas_after.contains("image_data->data()->Data()"));
        assert!(canvas_after.contains("^= 0x01U;"));
        assert_eq!(
            canvas_after.matches('{').count(),
            canvas_after.matches('}').count()
        );

        // Verify WebRTC patch produces valid C++ statement with kRelay and no dangling comment bug
        let webrtc_after = fs::read_to_string(&webrtc_path).expect("read webrtc");
        assert!(webrtc_after.contains("configuration->type = webrtc::PeerConnectionInterface::kRelay;"));
        assert!(!webrtc_after.contains("setIceTransportPolicy(\"relay\"); // overridden:"));
        assert_eq!(
            webrtc_after.matches('{').count(),
            webrtc_after.matches('}').count()
        );

        // Verify nested files outside the 8 hardcoded paths were recursively scrubbed
        let sb_after = fs::read_to_string(&sb_path).expect("read sb");
        assert!(!sb_after.contains("safebrowsing.googleapis.com"));
        assert!(sb_after.contains(NEUTERED_TELEMETRY_HOST));

        let gaia_after = fs::read_to_string(&gaia_path).expect("read gaia");
        assert!(!gaia_after.contains("clients4.google.com"));
        assert!(!gaia_after.contains("optimizationguide-pa.googleapis.com"));

        // Verify idempotency on second pass
        let report2 = apply_chromium_telemetry_strip(&root).expect("strip telemetry 2nd pass");
        assert_eq!(report2.patches_applied, 0);
        assert_eq!(report2.urls_neutered, 0);
        assert!(report2.is_clean());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_canvas2d_nullsafe_csprng_webgl_vendor_and_case_insensitive_scrub() {
        let root = unique_temp_root("sec");

        let canvas_path = root.join(
            "third_party/blink/renderer/modules/canvas/canvas2d/base_rendering_context_2d.cc",
        );
        fs::create_dir_all(canvas_path.parent().expect("canvas parent")).expect("mkdir canvas");
        fs::write(
            &canvas_path,
            "ImageData* BaseRenderingContext2D::getImageDataInternal() {\n  return image_data;\n}\n",
        )
        .expect("write canvas");

        let webgl_path = root.join(
            "third_party/blink/renderer/modules/webgl/webgl_rendering_context_base.cc",
        );
        fs::create_dir_all(webgl_path.parent().expect("webgl parent")).expect("mkdir webgl");
        fs::write(
            &webgl_path,
            "switch (pname) {\n  case WebGLDebugRendererInfo::kUnmaskedVendorWebgl:\n    return v;\n  case WebGLDebugRendererInfo::kUnmaskedRendererWebgl:\n    return r;\n}\n",
        )
        .expect("write webgl");

        let report = apply_chromium_telemetry_strip(&root).expect("strip telemetry");
        assert_eq!(report.files_scanned, 2);
        assert_eq!(report.patches_applied, 3);

        let canvas_after = fs::read_to_string(&canvas_path).expect("read canvas");
        assert!(canvas_after.contains("base::RandUint64()"));
        assert!(canvas_after.contains("if (const StringImpl* impl = origin_str.Impl())"));

        let webgl_after = fs::read_to_string(&webgl_path).expect("read webgl");
        assert!(webgl_after.contains("[SINGULARITY_VENDOR]"));
        assert!(webgl_after.contains("Google Inc. (Generic)"));
        assert!(webgl_after.contains("ANGLE (Generic, Vulkan 1.3.0)"));

        let report2 = apply_chromium_telemetry_strip(&root).expect("2nd pass");
        assert_eq!(report2.patches_applied, 0);

        // Case-insensitive scrubbing preserving non-ASCII UTF-8 comments
        let (scrubbed, count) = scrub_source_buffer(
            "// résumé\nconst char* a = \"HTTPS://SAFEBROWSING.GOOGLEAPIS.COM/v4\";\nconst char* b = \"Clients4.Google.Com\";\n",
        );
        assert_eq!(count, 2);
        assert!(scrubbed.contains("résumé"));
        assert!(!scrubbed.to_ascii_lowercase().contains("safebrowsing.googleapis.com"));
        assert!(!scrubbed.to_ascii_lowercase().contains("clients4.google.com"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_single_pass_anchor_table_parity_mixed_case_boundaries_and_clean_fast_reject() {
        // 1. Exact 1-for-1 parity between TELEMETRY_DOMAINS_BLACKLIST and TELEMETRY_DOMAIN_PARTS
        assert_eq!(TELEMETRY_DOMAINS_BLACKLIST.len(), TELEMETRY_DOMAIN_PARTS.len());
        for (&domain, &(prefix, suffix)) in TELEMETRY_DOMAINS_BLACKLIST
            .iter()
            .zip(TELEMETRY_DOMAIN_PARTS.iter())
        {
            assert!(domain.contains(".google"), "domain '{}' missing .google", domain);
            let reconstructed = format!(
                "{}.google{}",
                std::str::from_utf8(prefix).expect("ascii prefix"),
                std::str::from_utf8(suffix).expect("ascii suffix")
            );
            assert_eq!(reconstructed, domain);
        }

        // 2. Clean files (with "google" or non-blacklisted ".google") return None with zero copy
        assert!(scrub_source_buffer_if_matched("// Copyright 2026 Google LLC\nint google = 1;").is_none());
        assert!(scrub_source_buffer_if_matched("https://www.google.com/search?q=rust").is_none());
        assert!(scrub_source_buffer_if_matched(".google").is_none());
        assert!(scrub_source_buffer_if_matched("clients1.google").is_none());
        assert!(scrub_source_buffer_if_matched("").is_none());

        // 3. Every blacklisted domain matches at exact start/end boundaries and in mixed case
        for &domain in TELEMETRY_DOMAINS_BLACKLIST {
            let mixed: String = domain
                .chars()
                .enumerate()
                .map(|(i, ch)| if i % 2 == 0 { ch.to_ascii_uppercase() } else { ch })
                .collect();
            let (out, count) = scrub_source_buffer_if_matched(&mixed)
                .unwrap_or_else(|| panic!("expected match for '{}'", mixed));
            assert_eq!(count, 1);
            assert_eq!(out, NEUTERED_TELEMETRY_HOST);
        }

        // 4. Multiple mixed-case domains with non-hostname separator and adjacent multi-byte UTF-8
        let packed = "ééClients2.GoogleUserContent.Com,UPDATE.GOOGLEAPIS.COMéé";
        let (scrubbed, count) = scrub_source_buffer_if_matched(packed).expect("packed match");
        assert_eq!(count, 2);
        assert_eq!(scrubbed, "éé0.0.0.0.invalid,0.0.0.0.invalidéé");
    }

    #[test]
    fn test_dry_run_parity_non_mutation_and_reporting_display() {
        let root = unique_temp_root("dryrun");

        let webgl_path = root.join(
            "third_party/blink/renderer/modules/webgl/webgl_rendering_context_base.cc",
        );
        let webgl_original = concat!(
            "const char* kPing = \"https://clientmetrics-pa.googleapis.com/v1\";\n",
            "switch (pname) {\n",
            "  case WebGLDebugRendererInfo::kUnmaskedVendorWebgl:\n    return v;\n",
            "  case WebGLDebugRendererInfo::kUnmaskedRendererWebgl:\n    return r;\n",
            "}\n",
        );
        fs::create_dir_all(webgl_path.parent().expect("webgl parent")).expect("mkdir webgl");
        fs::write(&webgl_path, webgl_original).expect("write webgl");

        // Non-UTF-8 binary file inside scanned subtree must be skipped gracefully
        let bin_path = root.join("components/metrics/raw_blob.cc");
        fs::create_dir_all(bin_path.parent().expect("bin parent")).expect("mkdir bin");
        fs::write(&bin_path, [0xFFu8, 0xFE, 0x00, 0x80]).expect("write bin");

        // Dry run computes exact counts without touching disk
        let dry = dry_run_chromium_telemetry_strip(&root).expect("dry run");
        assert!(dry.dry_run);
        assert_eq!(dry.summary.files_scanned, 1);
        assert_eq!(dry.summary.patches_applied, 2);
        assert_eq!(dry.summary.urls_neutered, 1);
        assert_eq!(dry.skipped_non_utf8, 1);
        assert_eq!(dry.applied_patches.len(), 2);
        assert_eq!(dry.modified_files.len(), 1);
        assert_eq!(
            fs::read_to_string(&webgl_path).expect("read webgl after dry run"),
            webgl_original
        );

        let dry_display = dry.to_string();
        assert!(dry_display.contains("[DRY-RUN]"));
        assert!(dry_display.contains("would modify 1 file(s)"));
        assert!(dry_display.contains("1 non-UTF-8 file(s)"));

        // Real run matches dry-run summary identically and mutates disk
        let applied = apply_chromium_telemetry_strip_with_options(
            &root,
            StripTelemetryOptions { dry_run: false },
        )
        .expect("real run");
        assert!(!applied.dry_run);
        assert_eq!(applied.summary, dry.summary);
        assert_eq!(applied.modified_files, dry.modified_files);
        assert!(applied.to_string().contains("[APPLIED]"));
        assert!(applied.to_string().contains("modified 1 file(s)"));

        let webgl_after = fs::read_to_string(&webgl_path).expect("read webgl after apply");
        assert!(!webgl_after.contains("clientmetrics-pa.googleapis.com"));
        assert!(webgl_after.contains(NEUTERED_TELEMETRY_HOST));

        // Second pass is strictly clean and idempotent
        let second = apply_chromium_telemetry_strip_with_options(
            &root,
            StripTelemetryOptions { dry_run: false },
        )
        .expect("second pass");
        assert!(second.summary.is_clean());
        assert!(second.modified_files.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_path_traversal_non_directory_root_and_symlink_rejection() {
        let root = unique_temp_root("traversal");
        fs::create_dir_all(&root).expect("mkdir root");

        // 1. Non-directory root must return InvalidInput error
        let file_as_root = root.join("not_a_dir.txt");
        fs::write(&file_as_root, "hello").expect("write file_as_root");
        let err = apply_chromium_telemetry_strip(&file_as_root)
            .expect_err("file root must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // 2. resolve_safe_subpath rejects traversal, absolute, and dot components
        let canon_root = fs::canonicalize(&root).expect("canon root");
        for bad_path in [
            "../etc/passwd",
            "components/../../outside",
            "/etc/passwd",
            "./components/metrics",
            "",
        ] {
            assert_eq!(
                resolve_safe_subpath(&canon_root, bad_path).err(),
                Some(SafePathReject::Traversal),
                "expected traversal rejection for '{bad_path}'"
            );
        }

        // 3. Symlinked intermediate directory pointing outside root is rejected and untouched
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = unique_temp_root("outside");
            fs::create_dir_all(&outside).expect("mkdir outside");
            let secret_file = outside.join("metrics_service.cc");
            let secret_original =
                "void MetricsService::Start() {\n  const char* u = \"https://update.googleapis.com\";\n}\n";
            fs::write(&secret_file, secret_original).expect("write outside secret");

            let components_dir = root.join("components");
            fs::create_dir_all(&components_dir).expect("mkdir components");
            symlink(&outside, components_dir.join("metrics")).expect("create symlink");

            let detailed = apply_chromium_telemetry_strip_with_options(
                &root,
                StripTelemetryOptions { dry_run: false },
            )
            .expect("strip with symlink");
            assert_eq!(detailed.summary.files_scanned, 0);
            assert_eq!(detailed.summary.patches_applied, 0);
            assert_eq!(detailed.summary.urls_neutered, 0);
            assert!(detailed.skipped_symlinks >= 1);
            assert_eq!(
                fs::read_to_string(&secret_file).expect("read outside secret"),
                secret_original,
                "symlink target outside root must never be modified"
            );

            let _ = fs::remove_dir_all(&outside);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_canvas2d_function_scoping_header_insertion_and_boundary_safety() {
        let root = unique_temp_root("canvas_boundary");

        let canvas_path = root.join(CANVAS2D_PATCH_PATH);
        fs::create_dir_all(canvas_path.parent().expect("canvas parent")).expect("mkdir canvas");
        let original = concat!(
            "#include \"third_party/blink/renderer/modules/canvas/canvas2d/base_rendering_context_2d.h\"\n\n",
            "ImageData* UnrelatedHelper() {\n",
            "  ImageData* image_data = nullptr;\n",
            "  return image_data;\n",
            "}\n\n",
            "ImageData* BaseRenderingContext2D::getImageDataInternal(int sx, int sy) {\n",
            "  // literal braces in comment { } return image_data;\n",
            "  const char* msg = \"return image_data;\";\n",
            "  (void)msg;\n",
            "  ImageData* image_data = MakeImageData(sx, sy);\n",
            "  return image_data;\n",
            "}\n",
        );
        fs::write(&canvas_path, original).expect("write canvas");

        // Subdomain, superdomain, comment, prose, test file, and .gn/.txt must be untouched
        let sb_dir = root.join("components/metrics");
        fs::create_dir_all(sb_dir.join("test")).expect("mkdir test");
        let runtime_file = sb_dir.join("runtime_urls.cc");
        let runtime_src = concat!(
            "// https://safebrowsing.googleapis.com/v4\n",
            "/* https://update.googleapis.com/v2 */\n",
            "const char* kSub = \"https://foo.apis.google.com/v1\";\n",
            "const char* kSup = \"https://apis.google.com.evil/v1\";\n",
            "const char* kProse = \"mentions apis.google.com in text\";\n",
            "const char* kReal = \"https://update.googleapis.com/v1\";\n",
        );
        fs::write(&runtime_file, runtime_src).expect("write runtime");
        fs::write(sb_dir.join("metrics_unittest.cc"), "const char* u = \"https://update.googleapis.com\";\n").expect("write unittest");
        fs::write(sb_dir.join("test/helper.cc"), "const char* u = \"https://update.googleapis.com\";\n").expect("write test helper");
        fs::write(sb_dir.join("BUILD.gn"), "url = \"https://update.googleapis.com\"\n").expect("write gn");
        fs::write(sb_dir.join("notes.txt"), "https://update.googleapis.com\n").expect("write txt");

        let report = apply_chromium_telemetry_strip(&root).expect("strip");
        assert_eq!(report.patches_applied, 1);
        assert_eq!(report.urls_neutered, 1);

        let canvas_after = fs::read_to_string(&canvas_path).expect("read canvas");
        assert_eq!(canvas_after.matches(CANVAS2D_RAND_UTIL_INCLUDE).count(), 1);
        let helper_end = canvas_after.find("BaseRenderingContext2D::getImageDataInternal").expect("sig");
        assert!(!canvas_after[..helper_end].contains(CANVAS2D_PATCH_MARKER));
        assert!(canvas_after[helper_end..].contains(CANVAS2D_PATCH_MARKER));
        assert!(canvas_after.contains("const char* msg = \"return image_data;\";"));

        let runtime_after = fs::read_to_string(&runtime_file).expect("read runtime");
        assert!(runtime_after.contains("// https://safebrowsing.googleapis.com/v4"));
        assert!(runtime_after.contains("/* https://update.googleapis.com/v2 */"));
        assert!(runtime_after.contains("foo.apis.google.com"));
        assert!(runtime_after.contains("apis.google.com.evil"));
        assert!(runtime_after.contains("mentions apis.google.com in text"));
        assert!(runtime_after.contains("const char* kReal = \"https://0.0.0.0.invalid/v1\";"));

        assert!(fs::read_to_string(sb_dir.join("metrics_unittest.cc")).unwrap().contains("update.googleapis.com"));
        assert!(fs::read_to_string(sb_dir.join("test/helper.cc")).unwrap().contains("update.googleapis.com"));
        assert!(fs::read_to_string(sb_dir.join("BUILD.gn")).unwrap().contains("update.googleapis.com"));
        assert!(fs::read_to_string(sb_dir.join("notes.txt")).unwrap().contains("update.googleapis.com"));

        // Direct buffer check rejects subdomain/superdomain boundaries and comments
        assert!(scrub_source_buffer_if_matched("foo.apis.google.com").is_none());
        assert!(scrub_source_buffer_if_matched("apis.google.com.evil").is_none());
        assert!(scrub_source_buffer_if_matched("*.apis.google.com").is_none());
        assert!(scrub_source_buffer_if_matched("// https://safebrowsing.googleapis.com/v4").is_none());

        // Second pass must be strictly idempotent
        let report2 = apply_chromium_telemetry_strip(&root).expect("2nd pass");
        assert!(report2.is_clean());

        let _ = fs::remove_dir_all(&root);
    }
}
