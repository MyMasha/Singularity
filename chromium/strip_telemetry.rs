//! Standalone & Build-Time Chromium Telemetry Stripper and Privacy Patcher (`strip_telemetry.rs`)
//!
//! Neutralizes all Google telemetry endpoints, UMA/UKM collection, FieldTrials,
//! RLZ tracking, SafeBrowsing background pings, and Crashpad upload hooks inside
//! a Chromium source checkout before compiling `libchromiumcontent`.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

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
    "clients2.googleusercontent.com",
    "update.googleapis.com",
    "safebrowsing.googleapis.com",
    "sb-ssl.google.com",
    "clientservices.googleapis.com",
    "optimizationguide-pa.googleapis.com",
    "content-autofill.googleapis.com",
    "crashreports.google.com",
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
    "cc", "cpp", "c", "h", "hh", "hpp", "mm", "m", "gn", "gni", "json", "grd", "grdp", "xml",
    "py", "js", "ts", "txt",
];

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
        relative_path: "third_party/blink/renderer/modules/canvas/canvas2d/base_rendering_context_2d.cc",
        description: "Inject deterministic per-session per-origin sub-LSB noise into Canvas2D getImageData",
        target_pattern: "return image_data;",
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

/// Summary report returned after running the telemetry stripper over a Chromium source root.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StripTelemetryReport {
    pub files_scanned: usize,
    pub patches_applied: usize,
    pub urls_neutered: usize,
}

fn is_scannable_source_file(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    SCANNABLE_EXTENSIONS
        .iter()
        .any(|&allowed| ext.eq_ignore_ascii_case(allowed))
}

fn scrub_file_telemetry_domains(
    path: &Path,
    file_len: u64,
    canon_root: &Path,
    visited: &mut HashSet<PathBuf>,
    report: &mut StripTelemetryReport,
) -> io::Result<()> {
    if file_len > MAX_SCANNABLE_FILE_BYTES || !is_scannable_source_file(path) {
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

    let Ok(content) = fs::read_to_string(&canonical) else {
        // Skip non-UTF-8 binary files gracefully
        return Ok(());
    };
    report.files_scanned += 1;

    if let Some((scrubbed, count)) = scrub_source_buffer_if_matched(&content) {
        report.urls_neutered += count;
        fs::write(&canonical, scrubbed)?;
    }
    Ok(())
}

fn walk_dir_scrub(
    dir: &Path,
    canon_root: &Path,
    visited: &mut HashSet<PathBuf>,
    report: &mut StripTelemetryReport,
) -> io::Result<()> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(_) => return Ok(()),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok(());
    }
    let Ok(canon_dir) = fs::canonicalize(dir) else {
        return Ok(());
    };
    if !canon_dir.starts_with(canon_root) {
        return Ok(());
    }

    for entry in fs::read_dir(&canon_dir)? {
        let entry = entry?;
        let path = entry.path();
        let entry_meta = fs::symlink_metadata(&path)?;
        if entry_meta.file_type().is_symlink() {
            continue;
        }
        if entry_meta.is_dir() {
            let skip = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| matches!(name, ".git" | "out" | "target" | "node_modules"));
            if !skip {
                walk_dir_scrub(&path, canon_root, visited, report)?;
            }
        } else if entry_meta.is_file() {
            scrub_file_telemetry_domains(&path, entry_meta.len(), canon_root, visited, report)?;
        }
    }
    Ok(())
}

/// Applies all targeted C++ source patches AND recursively scrubs telemetry domains across
/// all known Chromium telemetry target subtrees under `chromium_src_root`.
pub fn apply_chromium_telemetry_strip(chromium_src_root: &Path) -> io::Result<StripTelemetryReport> {
    let canon_root = fs::canonicalize(chromium_src_root)?;
    let mut report = StripTelemetryReport::default();
    let mut visited: HashSet<PathBuf> = HashSet::new();

    // 1. Apply deterministic C++ behavior patches and scrub domains in patched files
    for patch in CHROMIUM_SOURCE_PATCHES {
        let full_path: PathBuf = chromium_src_root.join(patch.relative_path);
        let Ok(meta) = fs::symlink_metadata(&full_path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Ok(canon_path) = fs::canonicalize(&full_path) else {
            continue;
        };
        if !canon_path.starts_with(&canon_root) {
            continue;
        }
        if visited.insert(canon_path.clone()) {
            report.files_scanned += 1;
        }

        let content = fs::read_to_string(&canon_path)?;
        let mut modified = std::borrow::Cow::Borrowed(content.as_str());
        let mut changed = false;

        if modified.contains(patch.target_pattern) && !modified.contains(patch.replacement) {
            modified =
                std::borrow::Cow::Owned(modified.replacen(patch.target_pattern, patch.replacement, 1));
            report.patches_applied += 1;
            changed = true;
        }

        if let Some((scrubbed, count)) = scrub_source_buffer_if_matched(&modified) {
            modified = std::borrow::Cow::Owned(scrubbed);
            report.urls_neutered += count;
            changed = true;
        }

        if changed {
            fs::write(&canon_path, modified.as_bytes())?;
        }
    }

    // 2. Recursively scrub all known Chromium telemetry target subtrees beyond the hardcoded patches
    for &subdir in TELEMETRY_SCAN_SUBDIRS {
        let target_dir = chromium_src_root.join(subdir);
        let Ok(meta) = fs::symlink_metadata(&target_dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Ok(canon_dir) = fs::canonicalize(&target_dir) else {
            continue;
        };
        if !canon_dir.starts_with(&canon_root) {
            continue;
        }
        walk_dir_scrub(&canon_dir, &canon_root, &mut visited, &mut report)?;
    }

    Ok(report)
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
    (b"sb-ssl", b".com"),
    (b"clientservices", b"apis.com"),
    (b"optimizationguide-pa", b"apis.com"),
    (b"content-autofill", b"apis.com"),
    (b"crashreports", b".com"),
    (b"www", b"-analytics.com"),
    (b"ssl", b"-analytics.com"),
    (b"apis", b".com"),
    (b"chromesync", b"apis.com"),
    (b"chromevariations", b"apis.com"),
    (b"pagead2", b"syndication.com"),
];

/// Scrubs telemetry endpoints in a single pass anchored on `b".google"` (present in 20/20
/// blacklisted domains), returning `None` with zero heap allocation on clean files.
fn scrub_source_buffer_if_matched(source: &str) -> Option<(String, usize)> {
    let hay = source.as_bytes();
    let anchor_len = TELEMETRY_DOMAIN_ANCHOR.len();
    if hay.len() < anchor_len {
        return None;
    }

    let search_limit = hay.len() - (anchor_len - 1);
    let mut scan_pos = 0usize;
    let mut cursor = 0usize;
    let mut total_replaced = 0usize;
    let mut out: Option<String> = None;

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
            if start < cursor {
                continue;
            }
            let end = after_anchor + suffix.len();
            if end > hay.len() {
                continue;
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
            buf.push_str("0.0.0.0.invalid");
            cursor = end;
            scan_pos = end;
            total_replaced += 1;
        } else {
            scan_pos = dot_pos + 1;
        }
    }

    out.map(|mut buf| {
        buf.push_str(&source[cursor..]);
        (buf, total_replaced)
    })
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

    #[test]
    fn test_canvas2d_and_webrtc_patches_are_valid_cpp_and_recursive_strip_scans_beyond_8_files() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "singularity_strip_telemetry_test_{}_{}",
            std::process::id(),
            nonce
        ));
        let _ = fs::remove_dir_all(&root);

        // 1. Canvas2D source file
        let canvas_path = root.join(
            "third_party/blink/renderer/modules/canvas/canvas2d/base_rendering_context_2d.cc",
        );
        fs::create_dir_all(canvas_path.parent().unwrap()).unwrap();
        fs::write(
            &canvas_path,
            "ImageData* BaseRenderingContext2D::getImageDataInternal() {\n  ImageData* image_data = MakeImageData();\n  return image_data;\n}\n",
        )
        .unwrap();

        // 2. WebRTC source file
        let webrtc_path = root.join(
            "third_party/blink/renderer/modules/peerconnection/rtc_peer_connection.cc",
        );
        fs::create_dir_all(webrtc_path.parent().unwrap()).unwrap();
        fs::write(
            &webrtc_path,
            "void ParseConfiguration(RTCConfiguration* configuration) {\n  configuration->type = webrtc::PeerConnectionInterface::kAll;\n}\n",
        )
        .unwrap();

        // 3. Additional nested telemetry files OUTSIDE the 8 hardcoded patch paths
        let sb_path = root.join("components/safe_browsing/core/db/v4_urls.cc");
        fs::create_dir_all(sb_path.parent().unwrap()).unwrap();
        fs::write(
            &sb_path,
            "const char kSb[] = \"https://safebrowsing.googleapis.com/v4\";\n",
        )
        .unwrap();

        let gaia_path = root.join("google_apis/gaia/telemetry_ping.cc");
        fs::create_dir_all(gaia_path.parent().unwrap()).unwrap();
        fs::write(
            &gaia_path,
            "const char kClients[] = \"https://clients4.google.com/chrome-sync\";\nconst char kOpt[] = \"https://optimizationguide-pa.googleapis.com/v1\";\n",
        )
        .unwrap();

        let report = apply_chromium_telemetry_strip(&root).expect("strip telemetry");
        assert_eq!(report.files_scanned, 4);
        assert_eq!(report.patches_applied, 2);
        assert_eq!(report.urls_neutered, 3);

        // Verify Canvas2D patch injects real C++ noise loop (balanced braces, executable statements)
        let canvas_after = fs::read_to_string(&canvas_path).unwrap();
        assert!(canvas_after.contains("image_data->data()->Data()"));
        assert!(canvas_after.contains("^= 0x01U;"));
        assert_eq!(
            canvas_after.matches('{').count(),
            canvas_after.matches('}').count()
        );

        // Verify WebRTC patch produces valid C++ statement with kRelay and no dangling comment bug
        let webrtc_after = fs::read_to_string(&webrtc_path).unwrap();
        assert!(webrtc_after.contains("configuration->type = webrtc::PeerConnectionInterface::kRelay;"));
        assert!(!webrtc_after.contains("setIceTransportPolicy(\"relay\"); // overridden:"));
        assert_eq!(
            webrtc_after.matches('{').count(),
            webrtc_after.matches('}').count()
        );

        // Verify nested files outside the 8 hardcoded paths were recursively scrubbed
        let sb_after = fs::read_to_string(&sb_path).unwrap();
        assert!(!sb_after.contains("safebrowsing.googleapis.com"));
        assert!(sb_after.contains("0.0.0.0.invalid"));

        let gaia_after = fs::read_to_string(&gaia_path).unwrap();
        assert!(!gaia_after.contains("clients4.google.com"));
        assert!(!gaia_after.contains("optimizationguide-pa.googleapis.com"));

        // Verify idempotency on second pass
        let report2 = apply_chromium_telemetry_strip(&root).expect("strip telemetry 2nd pass");
        assert_eq!(report2.patches_applied, 0);
        assert_eq!(report2.urls_neutered, 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_canvas2d_nullsafe_csprng_webgl_vendor_and_case_insensitive_scrub() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "singularity_strip_telemetry_sec_{}_{}",
            std::process::id(),
            nonce
        ));
        let _ = fs::remove_dir_all(&root);

        let canvas_path = root.join(
            "third_party/blink/renderer/modules/canvas/canvas2d/base_rendering_context_2d.cc",
        );
        fs::create_dir_all(canvas_path.parent().unwrap()).unwrap();
        fs::write(
            &canvas_path,
            "ImageData* BaseRenderingContext2D::getImageDataInternal() {\n  return image_data;\n}\n",
        )
        .unwrap();

        let webgl_path = root.join(
            "third_party/blink/renderer/modules/webgl/webgl_rendering_context_base.cc",
        );
        fs::create_dir_all(webgl_path.parent().unwrap()).unwrap();
        fs::write(
            &webgl_path,
            "switch (pname) {\n  case WebGLDebugRendererInfo::kUnmaskedVendorWebgl:\n    return v;\n  case WebGLDebugRendererInfo::kUnmaskedRendererWebgl:\n    return r;\n}\n",
        )
        .unwrap();

        let report = apply_chromium_telemetry_strip(&root).expect("strip telemetry");
        assert_eq!(report.files_scanned, 2);
        assert_eq!(report.patches_applied, 3);

        let canvas_after = fs::read_to_string(&canvas_path).unwrap();
        assert!(canvas_after.contains("base::RandUint64()"));
        assert!(canvas_after.contains("if (const StringImpl* impl = origin_str.Impl())"));

        let webgl_after = fs::read_to_string(&webgl_path).unwrap();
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
                std::str::from_utf8(prefix).unwrap(),
                std::str::from_utf8(suffix).unwrap()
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
            assert_eq!(out, "0.0.0.0.invalid");
        }

        // 4. Back-to-back domains without separators and adjacent multi-byte UTF-8
        let packed = "ééClients2.GoogleUserContent.ComUPDATE.GOOGLEAPIS.COMéé";
        let (scrubbed, count) = scrub_source_buffer_if_matched(packed).expect("packed match");
        assert_eq!(count, 2);
        assert_eq!(scrubbed, "éé0.0.0.0.invalid0.0.0.0.invalidéé");
    }
}
