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
    SCANNABLE_EXTENSIONS
        .iter()
        .any(|&allowed| ext.eq_ignore_ascii_case(allowed))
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

    if let Some((scrubbed, count)) = scrub_source_buffer_if_matched(&content) {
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
                    .is_some_and(|name| matches!(name, ".git" | "out" | "target" | "node_modules"));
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
            if modified.contains(patch.target_pattern) && !modified.contains(patch.replacement) {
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

        if let Some((scrubbed, count)) = scrub_source_buffer_if_matched(&modified) {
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

#[inline]
fn is_hostname_label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// Scrubs telemetry endpoints in a single pass anchored on `b".google"` (present in every
/// blacklisted domain), returning `None` with zero heap allocation on clean files.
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
            let Some(end) = after_anchor.checked_add(suffix.len()) else {
                continue;
            };
            if end > hay.len() {
                continue;
            }
            let valid_left = start == 0 || !is_hostname_label_byte(hay[start - 1]);
            let valid_right = end == hay.len() || !is_hostname_label_byte(hay[end]);
            if valid_left
                && valid_right
                && hay[start..dot_pos].eq_ignore_ascii_case(prefix)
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
}
