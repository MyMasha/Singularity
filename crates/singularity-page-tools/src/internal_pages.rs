//! Unified Internal Browser Pages Registry (`browser://`, `singularity://`, `chrome://`)
//! and Hardened OLED Pure Black (`#000000`) Interactive HTML Renderer.
//!
//! 100% pure Rust, zero external network assets, strict HTML/JS escaping, CSP-enforced,
//! bilingual EN/FR, with live local filtering, JSON copy/export, and `X-Singularity-Token`
//! authenticated `/api/...` actions.

pub use crate::html_escape;
use crate::{html_escape_into, starts_with_ascii_ci, HtmlEscaped};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt::Write as FmtWrite;
use std::sync::OnceLock;

// ============================================================================
// 1. Internal Page Registry & Canonical URL Normalization
// ============================================================================

/// High-level grouping displayed on `browser://urls`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InternalPageCategory {
    Settings,
    Diagnostics,
    Security,
    Productivity,
    Media,
    Developer,
    Errors,
}

impl InternalPageCategory {
    pub fn label_en(&self) -> &'static str {
        match self {
            Self::Settings => "Settings & Configuration",
            Self::Diagnostics => "Diagnostics & Telemetry",
            Self::Security => "Security & Privacy",
            Self::Productivity => "Productivity & Library",
            Self::Media => "Reader & Media Tools",
            Self::Developer => "Developer & Extensions",
            Self::Errors => "Security Interstitials",
        }
    }

    pub fn label_fr(&self) -> &'static str {
        match self {
            Self::Settings => "Paramètres & Configuration",
            Self::Diagnostics => "Diagnostics & Télémétrie",
            Self::Security => "Sécurité & Vie Privée",
            Self::Productivity => "Productivité & Bibliothèque",
            Self::Media => "Lecture & Outils Média",
            Self::Developer => "Développeur & Extensions",
            Self::Errors => "Pages d'alerte sécurité",
        }
    }
}

/// Specification of a canonical internal browser page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InternalPageSpec {
    pub slug: &'static str,
    pub category: InternalPageCategory,
    pub title_en: &'static str,
    pub title_fr: &'static str,
    pub description_en: &'static str,
    pub description_fr: &'static str,
    pub aliases: &'static [&'static str],
}

/// Complete registry of all 36 internal pages accessible via `browser://<slug>`,
/// `singularity://<slug>`, or `chrome://<slug>`.
pub const INTERNAL_PAGE_REGISTRY: &[InternalPageSpec] = &[
    InternalPageSpec {
        slug: "settings",
        category: InternalPageCategory::Settings,
        title_en: "Settings",
        title_fr: "Paramètres",
        description_en: "Virtualized 2,165+ engine preferences, privacy shield, VPN, and appearance.",
        description_fr: "2 165+ paramètres moteur, bouclier vie privée, VPN et apparence.",
        aliases: &["preferences", "options", "config"],
    },
    InternalPageSpec {
        slug: "flags",
        category: InternalPageCategory::Settings,
        title_en: "Experimental Flags",
        title_fr: "Options Expérimentales (Flags)",
        description_en: "Toggle experimental engine features, GPU pipelines, and hardening overrides.",
        description_fr: "Activer les fonctionnalités expérimentales, pipelines GPU et durcissements.",
        aliases: &["experiments"],
    },
    InternalPageSpec {
        slug: "urls",
        category: InternalPageCategory::Diagnostics,
        title_en: "Internal Browser URLs",
        title_fr: "URLs Internes du Navigateur",
        description_en: "Directory of all built-in diagnostic, settings, productivity, and developer pages.",
        description_fr: "Annuaire de toutes les pages de diagnostic, paramètres et outils développeur.",
        aliases: &["about", "about-urls", "browser-urls", "chrome-urls"],
    },
    InternalPageSpec {
        slug: "version",
        category: InternalPageCategory::Diagnostics,
        title_en: "About Version",
        title_fr: "À propos de la version",
        description_en: "Singularity build metadata, runtime engine version, OS, profile & binary paths.",
        description_fr: "Métadonnées de compilation Singularity, moteur, OS, profil et exécutable.",
        aliases: &["about-version", "info"],
    },
    InternalPageSpec {
        slug: "gpu",
        category: InternalPageCategory::Diagnostics,
        title_en: "GPU & 200Hz Compositor",
        title_fr: "GPU & Compositeur 200Hz",
        description_en: "Hardware acceleration status, WebGPU/WGSL shaders, display refresh & decoder status.",
        description_fr: "Accélération matérielle, shaders WebGPU/WGSL, fréquence d'affichage et décodeurs.",
        aliases: &["gpu-internals"],
    },
    InternalPageSpec {
        slug: "process-manager",
        category: InternalPageCategory::Diagnostics,
        title_en: "Browser Process Manager",
        title_fr: "Gestionnaire de Processus",
        description_en: "Live CPU, private RAM, GPU memory and tab hibernation controls per process.",
        description_fr: "CPU, RAM privée, mémoire GPU et mise en veille par processus en direct.",
        aliases: &["task-manager", "tasks", "processes"],
    },
    InternalPageSpec {
        slug: "net-internals",
        category: InternalPageCategory::Diagnostics,
        title_en: "Network Internals",
        title_fr: "Diagnostics Réseau",
        description_en: "DoH/DoQ resolver cache, Mullvad WireGuard routing, sockets, and TLS sessions.",
        description_fr: "Cache DNS DoH/DoQ, routage Mullvad WireGuard, sockets et sessions TLS.",
        aliases: &["network", "dns", "sockets"],
    },
    InternalPageSpec {
        slug: "crashes",
        category: InternalPageCategory::Diagnostics,
        title_en: "Crash Reports",
        title_fr: "Rapports de Plantage",
        description_en: "Local-only crash guard journal and session recovery dumps (zero telemetry upload).",
        description_fr: "Journal local Crash Guard et sauvegardes de récupération (zéro télémétrie).",
        aliases: &["crash-reports"],
    },
    InternalPageSpec {
        slug: "components",
        category: InternalPageCategory::Diagnostics,
        title_en: "Components & Lists",
        title_fr: "Composants & Listes",
        description_en: "Adblock filter lists, HSTS preload, Widevine CDM, dictionaries, and updater signatures.",
        description_fr: "Listes de blocage, HSTS preload, Widevine CDM, dictionnaires et signatures.",
        aliases: &["updates"],
    },
    InternalPageSpec {
        slug: "sandbox",
        category: InternalPageCategory::Security,
        title_en: "Sandbox & Process Isolation",
        title_fr: "Bac à Sable & Isolation",
        description_en: "OS sandbox layers, Site Isolation, seccomp/JobObject restrictions, and token hardening.",
        description_fr: "Couches sandbox OS, Site Isolation, restrictions et durcissement IPC.",
        aliases: &["security-sandbox"],
    },
    InternalPageSpec {
        slug: "media-internals",
        category: InternalPageCategory::Diagnostics,
        title_en: "Media Internals",
        title_fr: "Diagnostics Média",
        description_en: "Active AV1/HEVC/VP9 pipelines, audio sinks, hardware decode, and DRM playback status.",
        description_fr: "Pipelines AV1/HEVC/VP9, sorties audio, décodage matériel et état DRM.",
        aliases: &["media"],
    },
    InternalPageSpec {
        slug: "policy",
        category: InternalPageCategory::Security,
        title_en: "Enterprise & Hardening Policies",
        title_fr: "Politiques de Durcissement",
        description_en: "Active security policies, locked preferences, and zero-telemetry enforcement.",
        description_fr: "Politiques de sécurité actives, préférences verrouillées et zéro télémétrie.",
        aliases: &["policies"],
    },
    InternalPageSpec {
        slug: "tracing",
        category: InternalPageCategory::Developer,
        title_en: "Performance Tracing",
        title_fr: "Traçage de Performances",
        description_en: "Capture frame-time traces, IPC latency spans, and export Chrome Trace JSON.",
        description_fr: "Capturer les traces frame-time, latences IPC et exporter en JSON.",
        aliases: &["trace", "profiler"],
    },
    InternalPageSpec {
        slug: "histograms",
        category: InternalPageCategory::Diagnostics,
        title_en: "Local Histograms",
        title_fr: "Histogrammes Locaux",
        description_en: "In-memory latency distributions for startup, tab switch, and shield filtering.",
        description_fr: "Distributions locales de latence au démarrage, changement d'onglet et filtrage.",
        aliases: &["metrics"],
    },
    InternalPageSpec {
        slug: "discards",
        category: InternalPageCategory::Diagnostics,
        title_en: "Tab Discards & RAM Saver",
        title_fr: "Veille d'Onglets & Économie RAM",
        description_en: "Inspect tab hibernation eligibility, memory reclaimed, and trigger manual unload.",
        description_fr: "Inspecter la mise en veille des onglets, la RAM libérée et décharger à la demande.",
        aliases: &["tab-discards", "memory-saver"],
    },
    InternalPageSpec {
        slug: "system",
        category: InternalPageCategory::Diagnostics,
        title_en: "System Diagnostics",
        title_fr: "Diagnostics Système",
        description_en: "Hardware, OS environment, display DPI, and storage directory summary.",
        description_fr: "Matériel, environnement OS, DPI d'écran et répertoires de stockage.",
        aliases: &["sysinfo"],
    },
    InternalPageSpec {
        slug: "credits",
        category: InternalPageCategory::Settings,
        title_en: "Open-Source Credits & Licenses",
        title_fr: "Crédits Open-Source & Licences",
        description_en: "MPL-2.0 Singularity license and third-party Rust & Chromium open-source notices.",
        description_fr: "Licence MPL-2.0 Singularity et mentions open-source Rust & Chromium.",
        aliases: &["licenses", "oss"],
    },
    InternalPageSpec {
        slug: "omnibox",
        category: InternalPageCategory::Developer,
        title_en: "Omnibox Ranking Debugger",
        title_fr: "Débogueur de Classement Omnibox",
        description_en: "Inspect URL autocomplete scoring, bang shortcuts, and local history frecency.",
        description_fr: "Inspecter le scoring d'autocomplétion URL, bangs et fréquences locales.",
        aliases: &["omnibox-debug"],
    },
    InternalPageSpec {
        slug: "inspect",
        category: InternalPageCategory::Developer,
        title_en: "Inspect DevTools Targets",
        title_fr: "Inspecter les Cibles DevTools",
        description_en: "Inspect pages, WebWorkers, ServiceWorkers, extensions, and installed PWAs.",
        description_fr: "Inspecter pages, WebWorkers, ServiceWorkers, extensions et PWA installées.",
        aliases: &["devtools-inspect", "targets"],
    },
    InternalPageSpec {
        slug: "performance",
        category: InternalPageCategory::Diagnostics,
        title_en: "Performance & 200Hz Monitor",
        title_fr: "Moniteur Performances & 200Hz",
        description_en: "Real-time frame pacing, RSS memory budget, active timers, and battery mode.",
        description_fr: "Frame pacing en temps réel, budget mémoire RSS, timers actifs et mode batterie.",
        aliases: &["perf", "fps"],
    },
    InternalPageSpec {
        slug: "logger",
        category: InternalPageCategory::Developer,
        title_en: "Shield & Network Logger",
        title_fr: "Journal Bouclier & Réseau",
        description_en: "Live filter log of blocked trackers, cosmetic rules, CSP upgrades, and script events.",
        description_fr: "Journal en direct des traqueurs bloqués, règles cosmétiques et requêtes.",
        aliases: &["logs", "console-log", "shield-log"],
    },
    InternalPageSpec {
        slug: "diff",
        category: InternalPageCategory::Settings,
        title_en: "Modified Settings Diff",
        title_fr: "Diff des Paramètres Modifiés",
        description_en: "Compare every user-customized preference against hardened defaults with one-click reset.",
        description_fr: "Comparer chaque préférence modifiée aux valeurs par défaut avec réinitialisation.",
        aliases: &["settings-diff", "changes"],
    },
    InternalPageSpec {
        slug: "apps",
        category: InternalPageCategory::Developer,
        title_en: "Installed Web Apps (PWAs)",
        title_fr: "Applications Web Installées (PWA)",
        description_en: "Manage installed PWAs, standalone window launch, protocol/file handlers, and shortcuts.",
        description_fr: "Gérer les PWA installées, fenêtres dédiées, gestionnaires de protocoles et raccourcis.",
        aliases: &["pwa", "web-apps"],
    },
    InternalPageSpec {
        slug: "userscripts",
        category: InternalPageCategory::Developer,
        title_en: "Userscripts Manager",
        title_fr: "Gestionnaire de Userscripts",
        description_en: "Manage isolated-world GM_* userscripts, security risk badges, and JSON/ZIP backups.",
        description_fr: "Gérer les scripts GM_* isolés, badges de risque sécurité et sauvegardes JSON/ZIP.",
        aliases: &["scripts", "grease"],
    },
    InternalPageSpec {
        slug: "bookmarks",
        category: InternalPageCategory::Productivity,
        title_en: "Bookmarks Manager",
        title_fr: "Gestionnaire de Favoris",
        description_en: "Organize folders, tags, Netscape HTML import/export, and deduplication.",
        description_fr: "Organiser dossiers, étiquettes, import/export HTML et déduplication.",
        aliases: &["favorites", "favoris"],
    },
    InternalPageSpec {
        slug: "history",
        category: InternalPageCategory::Productivity,
        title_en: "Browsing History",
        title_fr: "Historique de Navigation",
        description_en: "Search local browsing history with time-range and domain purge controls.",
        description_fr: "Rechercher l'historique local avec suppression par période ou domaine.",
        aliases: &["historique"],
    },
    InternalPageSpec {
        slug: "downloads",
        category: InternalPageCategory::Productivity,
        title_en: "Downloads",
        title_fr: "Téléchargements",
        description_en: "Monitor active downloads, SHA-256 verification, and open downloaded files.",
        description_fr: "Suivre les téléchargements, vérifications SHA-256 et fichiers locaux.",
        aliases: &["telechargements"],
    },
    InternalPageSpec {
        slug: "collections",
        category: InternalPageCategory::Productivity,
        title_en: "Collections",
        title_fr: "Collections",
        description_en: "Curated web clippings, links, and project boards.",
        description_fr: "Extraits web, liens organisés et tableaux de projet.",
        aliases: &["spaces"],
    },
    InternalPageSpec {
        slug: "notes",
        category: InternalPageCategory::Productivity,
        title_en: "Markdown Notes",
        title_fr: "Notes Markdown",
        description_en: "Encrypted local notes linked to pages and screenshots.",
        description_fr: "Notes locales chiffrées liées aux pages et captures d'écran.",
        aliases: &["notepad"],
    },
    InternalPageSpec {
        slug: "reading-list",
        category: InternalPageCategory::Productivity,
        title_en: "Reading List",
        title_fr: "Liste de Lecture",
        description_en: "Offline articles saved for distraction-free reading.",
        description_fr: "Articles hors ligne enregistrés pour une lecture sans distraction.",
        aliases: &["read-later"],
    },
    InternalPageSpec {
        slug: "sessions",
        category: InternalPageCategory::Productivity,
        title_en: "Session & Workspace Manager",
        title_fr: "Gestionnaire de Sessions",
        description_en: "Restore named snapshots, inspect workspaces, and reopen recently closed tabs.",
        description_fr: "Restaurer des sessions nommées, espaces de travail et onglets fermés.",
        aliases: &["session-manager"],
    },
    InternalPageSpec {
        slug: "reader",
        category: InternalPageCategory::Media,
        title_en: "Reader Mode",
        title_fr: "Mode Lecture",
        description_en: "Distraction-free OLED typography view with Read Aloud (TTS) controls.",
        description_fr: "Vue typographique OLED sans distraction avec lecture vocale (TTS).",
        aliases: &["reader-mode"],
    },
    InternalPageSpec {
        slug: "pdf",
        category: InternalPageCategory::Media,
        title_en: "Native PDF Viewer",
        title_fr: "Visionneuse PDF Native",
        description_en: "Sandboxed OLED PDF reader with outline, search, and dark-page inversion.",
        description_fr: "Lecteur PDF isolé avec sommaire, recherche et inversion OLED.",
        aliases: &["pdf-viewer"],
    },
    InternalPageSpec {
        slug: "capture-editor",
        category: InternalPageCategory::Media,
        title_en: "Screenshot Annotation Editor",
        title_fr: "Éditeur d'Annotation de Capture",
        description_en: "Crop, blur sensitive regions, draw arrows, and export PNG/WebP captures.",
        description_fr: "Recadrer, flouter les zones sensibles, annoter et exporter en PNG/WebP.",
        aliases: &["screenshot", "capture"],
    },
    InternalPageSpec {
        slug: "cert-error",
        category: InternalPageCategory::Errors,
        title_en: "TLS Certificate Error",
        title_fr: "Erreur de Certificat TLS",
        description_en: "Hardened interstitial warning for expired, mismatched, or untrusted TLS certificates.",
        description_fr: "Page d'alerte durcie pour certificats TLS expirés, invalides ou non approuvés.",
        aliases: &["ssl-error", "tls-error"],
    },
    InternalPageSpec {
        slug: "https-warning",
        category: InternalPageCategory::Errors,
        title_en: "HTTPS-Only Mode Warning",
        title_fr: "Avertissement Mode HTTPS-Only",
        description_en: "Interstitial blocking plaintext HTTP navigation unless explicitly permitted.",
        description_fr: "Interstitiel bloquant la navigation HTTP en clair sans autorisation explicite.",
        aliases: &["insecure-warning", "http-warning"],
    },
];

/// Looks up a page specification by canonical slug or any registered alias (case-insensitive).
pub fn find_internal_page(slug_or_alias: &str) -> Option<&'static InternalPageSpec> {
    let key = slug_or_alias.trim();
    if key.is_empty() {
        return None;
    }
    INTERNAL_PAGE_REGISTRY.iter().find(|spec| {
        spec.slug.eq_ignore_ascii_case(key)
            || spec.aliases.iter().any(|&alias| alias.eq_ignore_ascii_case(key))
    })
}

fn parse_internal_parts(raw: &str) -> Option<(&'static InternalPageSpec, &str)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return None;
    }

    let prefix_len = if starts_with_ascii_ci(trimmed, "browser://") {
        "browser://".len()
    } else if starts_with_ascii_ci(trimmed, "singularity://") {
        "singularity://".len()
    } else if starts_with_ascii_ci(trimmed, "chrome://") {
        "chrome://".len()
    } else {
        return None;
    };

    let rest = &trimmed[prefix_len..];
    if rest.is_empty() {
        return None;
    }

    // Separate page slug from optional `/subpath`, `?query`, or `#fragment`
    let delim_pos = rest.find(['/', '?', '#']);
    let (raw_slug, suffix) = match delim_pos {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    let spec = find_internal_page(raw_slug)?;

    // Reject path traversal segments in optional suffix
    if suffix.contains("..") {
        return None;
    }

    let clean_suffix = if suffix == "/" { "" } else { suffix };
    Some((spec, clean_suffix))
}

/// Unifies `browser://<page>`, `singularity://<page>`, and `chrome://<page>` into
/// `browser://<canonical_slug>` (preserving optional safe subpaths/queries/fragments).
///
/// Returns `None` for non-internal schemes, unknown slugs, or malformed/control input.
pub fn normalize_internal_url(raw: &str) -> Option<String> {
    let (spec, clean_suffix) = parse_internal_parts(raw)?;
    let mut out = String::with_capacity("browser://".len() + spec.slug.len() + clean_suffix.len());
    out.push_str("browser://");
    out.push_str(spec.slug);
    out.push_str(clean_suffix);
    Some(out)
}

/// Extracts `(canonical_slug, optional_suffix)` from an internal URL.
pub fn extract_internal_slug(raw: &str) -> Option<(&'static str, Option<String>)> {
    let (spec, clean_suffix) = parse_internal_parts(raw)?;
    let suffix_opt = if clean_suffix.is_empty() {
        None
    } else {
        Some(clean_suffix.to_string())
    };
    Some((spec.slug, suffix_opt))
}

// ============================================================================
// 2. Render Context Models
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlagEntry {
    pub id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub default_enabled: bool,
    pub category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuDiagnosticInfo {
    pub vendor: String,
    pub renderer: String,
    pub api_backend: String,
    pub refresh_rate_hz: u32,
    pub hardware_video_decode: bool,
    pub webgpu_enabled: bool,
    pub wgsl_black_hole_active: bool,
    pub oled_pure_black_verified: bool,
}

impl Default for GpuDiagnosticInfo {
    fn default() -> Self {
        Self {
            vendor: "Hardware Compositor".into(),
            renderer: "Singularity DirectComposition / Vulkan".into(),
            api_backend: "WebGPU / WGSL".into(),
            refresh_rate_hz: 200,
            hardware_video_decode: true,
            webgpu_enabled: true,
            wgsl_black_hole_active: true,
            oled_pure_black_verified: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub kind: String,
    pub title: String,
    pub cpu_percent: f32,
    pub memory_mb: f64,
    pub gpu_mb: f64,
    pub hibernated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetDiagnosticEntry {
    pub timestamp: String,
    pub protocol: String,
    pub host: String,
    pub status: String,
    pub latency_ms: u32,
    pub via_mullvad: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashReportEntry {
    pub id: String,
    pub timestamp: String,
    pub process_kind: String,
    pub reason: String,
    pub recovered_tabs: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentEntry {
    pub id: String,
    pub name: String,
    pub version: String,
    pub status: String,
    pub signature_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxLayerEntry {
    pub layer: String,
    pub enabled: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaStreamEntry {
    pub tab_title: String,
    pub codec: String,
    pub resolution: String,
    pub hardware_decoded: bool,
    pub drm_system: Option<String>,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyEntry {
    pub key: String,
    pub value: String,
    pub source: String,
    pub mandatory: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceEventEntry {
    pub name: String,
    pub category: String,
    pub duration_ms: f64,
    pub ts_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistogramEntry {
    pub name: String,
    pub samples: u64,
    pub mean_ms: f64,
    pub p95_ms: f64,
    pub max_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TabDiscardEntry {
    pub tab_id: String,
    pub title: String,
    pub url: String,
    pub memory_mb: f64,
    pub idle_seconds: u64,
    pub discarded: bool,
    pub auto_discardable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectTargetEntry {
    pub id: String,
    pub target_type: String,
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceSnapshot {
    pub fps_current: f32,
    pub fps_target: u32,
    pub frame_time_ms: f32,
    pub total_rss_mb: f64,
    pub active_tabs: usize,
    pub hibernated_tabs: usize,
    pub shield_blocked_session: u64,
}

impl Default for PerformanceSnapshot {
    fn default() -> Self {
        Self {
            fps_current: 200.0,
            fps_target: 200,
            frame_time_ms: 5.0,
            total_rss_mb: 184.0,
            active_tabs: 1,
            hibernated_tabs: 0,
            shield_blocked_session: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: String,
    pub source: String,
    pub target: String,
    pub rule: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingDiffEntry {
    pub key: String,
    pub default_value: String,
    pub current_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PwaSummaryEntry {
    pub id: String,
    pub name: String,
    pub start_url: String,
    pub scope: String,
    pub open_in_window: bool,
    pub is_synthetic: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserscriptSummaryEntry {
    pub id: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub matches: Vec<String>,
    pub risk_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertErrorContext {
    pub target_url: String,
    pub host: String,
    pub error_code: String,
    pub issuer: String,
    pub valid_range: String,
    pub spki_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpsWarningContext {
    pub target_url: String,
    pub host: String,
    pub reason: String,
}

/// Runtime data bag passed into [`render_internal_page_html`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPageContext {
    pub language: String,
    pub api_token: String,
    pub api_base_url: String,
    pub app_version: String,
    pub engine_version: String,
    pub os_info: String,
    pub arch: String,
    pub profile_path: String,
    pub executable_path: String,
    pub flags: Vec<FlagEntry>,
    pub gpu_info: GpuDiagnosticInfo,
    pub processes: Vec<ProcessEntry>,
    pub net_events: Vec<NetDiagnosticEntry>,
    pub crashes: Vec<CrashReportEntry>,
    pub components: Vec<ComponentEntry>,
    pub sandbox_layers: Vec<SandboxLayerEntry>,
    pub media_streams: Vec<MediaStreamEntry>,
    pub policies: Vec<PolicyEntry>,
    pub trace_events: Vec<TraceEventEntry>,
    pub histograms: Vec<HistogramEntry>,
    pub tab_discards: Vec<TabDiscardEntry>,
    pub system_kv: Vec<(String, String)>,
    pub inspect_targets: Vec<InspectTargetEntry>,
    pub perf_metrics: PerformanceSnapshot,
    pub log_entries: Vec<LogEntry>,
    pub diff_entries: Vec<SettingDiffEntry>,
    pub pwa_apps: Vec<PwaSummaryEntry>,
    pub userscripts: Vec<UserscriptSummaryEntry>,
    pub cert_error: Option<CertErrorContext>,
    pub https_warning: Option<HttpsWarningContext>,
    /// Explicit per-response CSP nonce passed directly to `<meta>` and `<script>` tags
    /// (preferred over global `__CSP_NONCE__` string replacement).
    #[serde(default)]
    pub csp_nonce: Option<String>,
    /// When `true`, omits `api_token` from the rendered HTML so sandboxed iframe pages
    /// rely strictly on the parent `postMessage` relay (`sg-internal-api`).
    #[serde(default)]
    pub sandboxed_iframe_relay: bool,
}

impl Default for InternalPageContext {
    fn default() -> Self {
        Self {
            language: "en".into(),
            api_token: String::new(),
            api_base_url: String::new(),
            app_version: env!("CARGO_PKG_VERSION").into(),
            engine_version: "Chromium/CEF + Singularity Rust Core".into(),
            os_info: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            profile_path: "~/.singularity/profiles/default".into(),
            executable_path: "singularity".into(),
            flags: vec![
                FlagEntry {
                    id: "oled.pure_black_force".into(),
                    name: "OLED Pure Black (#000000) Surface Lock".into(),
                    description: "Forces pure zero-nit black surfaces across internal chrome and dark reader.".into(),
                    enabled: true,
                    default_enabled: true,
                    category: "Rendering".into(),
                },
                FlagEntry {
                    id: "net.https_only_strict".into(),
                    name: "Strict HTTPS-Only Upgrade Mode".into(),
                    description: "Upgrades all top-level requests to HTTPS and shows browser://https-warning on fallback.".into(),
                    enabled: true,
                    default_enabled: true,
                    category: "Security".into(),
                },
                FlagEntry {
                    id: "privacy.canvas_noise_per_origin".into(),
                    name: "Deterministic Per-Origin Canvas Fingerprint Noise".into(),
                    description: "Injects subtle session-seeded canvas/WebGL/AudioContext noise per eTLD+1.".into(),
                    enabled: true,
                    default_enabled: true,
                    category: "Privacy".into(),
                },
            ],
            gpu_info: GpuDiagnosticInfo::default(),
            processes: Vec::new(),
            net_events: Vec::new(),
            crashes: Vec::new(),
            components: vec![
                ComponentEntry {
                    id: "singularity-shield-lists".into(),
                    name: "Singularity Privacy Shield Filter Lists".into(),
                    version: "2026.11".into(),
                    status: "Up-to-date".into(),
                    signature_verified: true,
                },
                ComponentEntry {
                    id: "hsts-preload".into(),
                    name: "HSTS Preload List".into(),
                    version: "2026.11".into(),
                    status: "Active".into(),
                    signature_verified: true,
                },
                ComponentEntry {
                    id: "ed25519-updater-pubkey".into(),
                    name: "Ed25519 Signed Release Verifier".into(),
                    version: env!("CARGO_PKG_VERSION").into(),
                    status: "Pinned".into(),
                    signature_verified: true,
                },
            ],
            sandbox_layers: vec![
                SandboxLayerEntry {
                    layer: "Renderer Process Sandbox".into(),
                    enabled: true,
                    detail: "Restricted token / seccomp-bpf isolation active".into(),
                },
                SandboxLayerEntry {
                    layer: "Strict Site Isolation (OOPIF)".into(),
                    enabled: true,
                    detail: "Each eTLD+1 origin isolated into its own renderer process".into(),
                },
                SandboxLayerEntry {
                    layer: "Constant-Time IPC Token Guard".into(),
                    enabled: true,
                    detail: "X-Singularity-Token verified in constant time per session".into(),
                },
                SandboxLayerEntry {
                    layer: "Zero-Knowledge Argon2id + XChaCha20 Vault".into(),
                    enabled: true,
                    detail: "Master key zeroized on lock; never exposed to page JS".into(),
                },
            ],
            media_streams: Vec::new(),
            policies: vec![
                PolicyEntry {
                    key: "telemetry.upload_enabled".into(),
                    value: "false".into(),
                    source: "Hardened Built-in".into(),
                    mandatory: true,
                },
                PolicyEntry {
                    key: "webrtc.ip_handling_policy".into(),
                    value: "disable_non_proxied_udp".into(),
                    source: "Privacy Default".into(),
                    mandatory: false,
                },
            ],
            trace_events: Vec::new(),
            histograms: Vec::new(),
            tab_discards: Vec::new(),
            system_kv: vec![
                ("OS".into(), std::env::consts::OS.into()),
                ("Architecture".into(), std::env::consts::ARCH.into()),
                ("Family".into(), std::env::consts::FAMILY.into()),
                ("Singularity Version".into(), env!("CARGO_PKG_VERSION").into()),
            ],
            inspect_targets: Vec::new(),
            perf_metrics: PerformanceSnapshot::default(),
            log_entries: Vec::new(),
            diff_entries: Vec::new(),
            pwa_apps: Vec::new(),
            userscripts: Vec::new(),
            cert_error: None,
            https_warning: None,
            csp_nonce: None,
            sandboxed_iframe_relay: false,
        }
    }
}

// ============================================================================
// 3. Escaping & OLED Pure Black HTML Page Generator
// ============================================================================

/// Escapes a JSON string in a single pass so it can be embedded safely inside an inline `<script>`
/// tag and neutralizes the legacy `__CSP_NONCE__` placeholder marker (zero-copy when clean).
fn safe_json_for_script<'a>(json: &'a str) -> Cow<'a, str> {
    const MARKER: &[u8] = b"__CSP_NONCE__";
    let bytes = json.as_bytes();
    let mut out: Option<String> = None;
    let mut last = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let (replacement, step) = match bytes[i] {
            b'<' => ("\\u003C", 1),
            b'>' => ("\\u003E", 1),
            b'&' => ("\\u0026", 1),
            0xE2 if i + 2 < bytes.len() && bytes[i + 1] == 0x80 && bytes[i + 2] == 0xA8 => {
                ("\\u2028", 3)
            }
            0xE2 if i + 2 < bytes.len() && bytes[i + 1] == 0x80 && bytes[i + 2] == 0xA9 => {
                ("\\u2029", 3)
            }
            b'_' if i + MARKER.len() <= bytes.len() && &bytes[i..i + MARKER.len()] == MARKER => {
                ("\\u005F_CSP_NONCE__", MARKER.len())
            }
            _ => {
                i += 1;
                continue;
            }
        };
        let buf = out.get_or_insert_with(|| String::with_capacity(json.len() + 16));
        if i > last {
            buf.push_str(&json[last..i]);
        }
        buf.push_str(replacement);
        i += step;
        last = i;
    }
    match out {
        None => Cow::Borrowed(json),
        Some(mut buf) => {
            if last < bytes.len() {
                buf.push_str(&json[last..]);
            }
            Cow::Owned(buf)
        }
    }
}

fn sanitize_csp_nonce(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty()
        || t.len() > 128
        || !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'='))
    {
        return None;
    }
    Some(t.to_string())
}

fn neutralize_csp_marker_html<'a>(html: &'a str) -> Cow<'a, str> {
    if html.contains("__CSP_NONCE__") {
        Cow::Owned(html.replace("__CSP_NONCE__", "&#95;_CSP_NONCE__"))
    } else {
        Cow::Borrowed(html)
    }
}

#[inline]
fn tr<'a>(is_fr: bool, fr: &'a str, en: &'a str) -> &'a str {
    if is_fr { fr } else { en }
}

#[inline]
fn finite_f64(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

#[inline]
fn finite_f32(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

/// Renders a complete, self-contained, OLED Pure Black (`#000000`) interactive HTML document
/// for any of the 27 supported diagnostic, management, and security-interstitial internal pages.
///
/// Accepts either a canonical slug (`"process-manager"`), an alias (`"task-manager"`), or a
/// full internal URL (`"chrome://gpu"`, `"singularity://flags"`). Returns `None` for unknown
/// slugs or pages handled directly by the native shell chrome.
pub fn render_internal_page_html(slug_or_url: &str, ctx: &InternalPageContext) -> Option<String> {
    let canonical = if slug_or_url.contains("://") {
        extract_internal_slug(slug_or_url)?.0
    } else {
        find_internal_page(slug_or_url)?.slug
    };
    let spec = find_internal_page(canonical)?;
    let lang_trim = ctx.language.trim();
    let is_fr = lang_trim.len() >= 2 && lang_trim.as_bytes()[..2].eq_ignore_ascii_case(b"fr");

    let (body_html, export_json, page_script): (Cow<'_, str>, Cow<'_, str>, Cow<'_, str>) =
        match canonical {
            "urls" => {
                let (b, e, s) = cached_static_page(StaticPage::Urls, is_fr);
                (Cow::Borrowed(b), Cow::Borrowed(e), Cow::Borrowed(s))
            }
            "version" => own_triple(render_version_body(ctx, is_fr)),
            "flags" => own_triple(render_flags_body(ctx, is_fr)),
            "gpu" => own_triple(render_gpu_body(ctx, is_fr)),
            "process-manager" => own_triple(render_process_manager_body(ctx, is_fr)),
            "net-internals" => own_triple(render_net_internals_body(ctx, is_fr)),
            "crashes" => own_triple(render_crashes_body(ctx, is_fr)),
            "components" => own_triple(render_components_body(ctx, is_fr)),
            "sandbox" => own_triple(render_sandbox_body(ctx, is_fr)),
            "media-internals" => own_triple(render_media_internals_body(ctx, is_fr)),
            "policy" => own_triple(render_policy_body(ctx, is_fr)),
            "tracing" => own_triple(render_tracing_body(ctx, is_fr)),
            "histograms" => own_triple(render_histograms_body(ctx, is_fr)),
            "discards" => own_triple(render_discards_body(ctx, is_fr)),
            "system" => own_triple(render_system_body(ctx, is_fr)),
            "credits" => {
                let (b, e, s) = cached_static_page(StaticPage::Credits, is_fr);
                (Cow::Borrowed(b), Cow::Borrowed(e), Cow::Borrowed(s))
            }
            "omnibox" => {
                let (b, e, s) = cached_static_page(StaticPage::Omnibox, is_fr);
                (Cow::Borrowed(b), Cow::Borrowed(e), Cow::Borrowed(s))
            }
            "inspect" => own_triple(render_inspect_body(ctx, is_fr)),
            "performance" => own_triple(render_performance_body(ctx, is_fr)),
            "logger" => own_triple(render_logger_body(ctx, is_fr)),
            "diff" => own_triple(render_diff_body(ctx, is_fr)),
            "apps" => own_triple(render_apps_body(ctx, is_fr)),
            "userscripts" => own_triple(render_userscripts_body(ctx, is_fr)),
            "history" => {
                let (b, e, s) = cached_static_page(StaticPage::History, is_fr);
                (Cow::Borrowed(b), Cow::Borrowed(e), Cow::Borrowed(s))
            }
            "downloads" => {
                let (b, e, s) = cached_static_page(StaticPage::Downloads, is_fr);
                (Cow::Borrowed(b), Cow::Borrowed(e), Cow::Borrowed(s))
            }
            "cert-error" => own_triple(render_cert_error_body(ctx, is_fr)),
            "https-warning" => own_triple(render_https_warning_body(ctx, is_fr)),
            _ => return None,
        };

    Some(wrap_oled_shell(
        spec,
        &body_html,
        &export_json,
        &page_script,
        ctx,
        is_fr,
    ))
}

#[derive(Clone, Copy)]
enum StaticPage {
    Urls,
    Credits,
    Omnibox,
    History,
    Downloads,
}

#[inline]
fn own_triple(t: (String, String, String)) -> (Cow<'static, str>, Cow<'static, str>, Cow<'static, str>) {
    (Cow::Owned(t.0), Cow::Owned(t.1), Cow::Owned(t.2))
}

fn cached_static_page(page: StaticPage, is_fr: bool) -> (&'static str, &'static str, &'static str) {
    static URLS_EN: OnceLock<(String, String, String)> = OnceLock::new();
    static URLS_FR: OnceLock<(String, String, String)> = OnceLock::new();
    static CREDITS_EN: OnceLock<(String, String, String)> = OnceLock::new();
    static CREDITS_FR: OnceLock<(String, String, String)> = OnceLock::new();
    static OMNIBOX_EN: OnceLock<(String, String, String)> = OnceLock::new();
    static OMNIBOX_FR: OnceLock<(String, String, String)> = OnceLock::new();
    static HISTORY_EN: OnceLock<(String, String, String)> = OnceLock::new();
    static HISTORY_FR: OnceLock<(String, String, String)> = OnceLock::new();
    static DOWNLOADS_EN: OnceLock<(String, String, String)> = OnceLock::new();
    static DOWNLOADS_FR: OnceLock<(String, String, String)> = OnceLock::new();

    let res = match (page, is_fr) {
        (StaticPage::Urls, false) => URLS_EN.get_or_init(|| render_urls_body(false)),
        (StaticPage::Urls, true) => URLS_FR.get_or_init(|| render_urls_body(true)),
        (StaticPage::Credits, false) => CREDITS_EN.get_or_init(|| render_credits_body(false)),
        (StaticPage::Credits, true) => CREDITS_FR.get_or_init(|| render_credits_body(true)),
        (StaticPage::Omnibox, false) => OMNIBOX_EN.get_or_init(|| render_omnibox_body(false)),
        (StaticPage::Omnibox, true) => OMNIBOX_FR.get_or_init(|| render_omnibox_body(true)),
        (StaticPage::History, false) => HISTORY_EN.get_or_init(|| render_history_body(false)),
        (StaticPage::History, true) => HISTORY_FR.get_or_init(|| render_history_body(true)),
        (StaticPage::Downloads, false) => DOWNLOADS_EN.get_or_init(|| render_downloads_body(false)),
        (StaticPage::Downloads, true) => DOWNLOADS_FR.get_or_init(|| render_downloads_body(true)),
    };
    (res.0.as_str(), res.1.as_str(), res.2.as_str())
}

fn wrap_oled_shell(
    spec: &InternalPageSpec,
    body_html: &str,
    export_json: &str,
    page_script: &str,
    ctx: &InternalPageContext,
    is_fr: bool,
) -> String {
    let slug = spec.slug;
    let title = tr(is_fr, spec.title_fr, spec.title_en);
    let description = tr(is_fr, spec.description_fr, spec.description_en);
    let lang = tr(is_fr, "fr", "en");
    let filter_ph = tr(is_fr, "Filtrer cette page...", "Filter this page...");
    let back_nav_lbl = tr(is_fr, "← Retour", "← Back");
    let home_nav_lbl = tr(is_fr, "Accueil", "Start Page");
    let copy_lbl = tr(is_fr, "Copier JSON", "Copy JSON");
    let export_lbl = tr(is_fr, "Exporter JSON", "Export JSON");
    let all_urls_lbl = tr(is_fr, "Toutes les URLs", "All URLs");
    let dismiss_lbl = tr(is_fr, "Fermer", "Dismiss");
    let no_filter_match_lbl = tr(
        is_fr,
        "Aucun élément ne correspond au filtre actuel.",
        "No items match the current filter.",
    );
    let clear_filter_lbl = tr(is_fr, "Effacer le filtre", "Clear filter");
    let token_to_embed = if ctx.sandboxed_iframe_relay {
        ""
    } else {
        ctx.api_token.as_str()
    };
    let sandboxed_relay_js = if ctx.sandboxed_iframe_relay {
        "true"
    } else {
        "false"
    };
    let token_raw = serde_json::to_string(token_to_embed).unwrap_or_else(|_| "\"\"".into());
    let token_json = safe_json_for_script(&token_raw);
    let api_base_raw = serde_json::to_string(&ctx.api_base_url).unwrap_or_else(|_| "\"\"".into());
    let api_base_json = safe_json_for_script(&api_base_raw);
    let export_payload_js = safe_json_for_script(export_json);
    let safe_body_html = neutralize_csp_marker_html(body_html);
    let csp_nonce: Cow<'_, str> = ctx
        .csp_nonce
        .as_deref()
        .and_then(sanitize_csp_nonce)
        .map(Cow::Owned)
        .unwrap_or(Cow::Borrowed("__CSP_NONCE__"));

    let toast_copied_json = serde_json::to_string(tr(is_fr, "JSON copié", "JSON copied"))
        .unwrap_or_else(|_| "\"JSON copied\"".into());
    let toast_clip_unavail = serde_json::to_string(tr(
        is_fr,
        "Presse-papiers indisponible",
        "Clipboard unavailable",
    ))
    .unwrap_or_else(|_| "\"Clipboard unavailable\"".into());
    let toast_exported_prefix = serde_json::to_string(tr(
        is_fr,
        "Exporté : singularity-",
        "Exported singularity-",
    ))
    .unwrap_or_else(|_| "\"Exported singularity-\"".into());
    let toast_timeout_prefix = serde_json::to_string(tr(
        is_fr,
        "Délai API dépassé : ",
        "API timeout: ",
    ))
    .unwrap_or_else(|_| "\"API timeout: \"".into());
    let toast_error_prefix = serde_json::to_string(tr(is_fr, "Erreur API : ", "API error: "))
        .unwrap_or_else(|_| "\"API error: \"".into());

    // Table builders emit `<div class="sg-table-wrap"><table class="sg-table">...</table></div>` directly.

    format!(
        r#"<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'self' 'nonce-{csp_nonce}'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none';">
<title>browser://{slug} — {title}</title>
<style>
:root,
:root[data-theme="trou_noir"] {{
  color-scheme: dark;
  --bg: #000000;
  --surface: #0C0D12;
  --surface-hover: #13151D;
  --border: #1A1B20;
  --text: #F5F3EE;
  --muted: #8E919B;
  --gold: #F0B254;
  --cyan: #38D9F5;
  --violet: #B975FF;
  --ok: #22C55E;
  --warn: #F59E0B;
  --danger: #EF4444;
}}
:root[data-theme="soleil"] {{
  --bg: #130C06;
  --surface: #1B0F06;
  --surface-hover: #26160A;
  --border: rgba(255, 176, 59, 0.24);
  --text: #FFF5E6;
  --muted: #BFA382;
  --gold: #FF9F2E;
  --cyan: #FFD07A;
  --violet: #FFBE6B;
}}
:root[data-theme="pulsar"] {{
  --bg: #040A12;
  --surface: #07101B;
  --surface-hover: #0B1624;
  --border: rgba(56, 217, 245, 0.24);
  --text: #ECFAFF;
  --muted: #87A8BA;
  --gold: #38D9F5;
  --cyan: #A8F3FF;
  --violet: #67E8F9;
}}
:root[data-theme="nebuleuse"] {{
  --bg: #0B0614;
  --surface: #110A1C;
  --surface-hover: #160E24;
  --border: rgba(185, 117, 255, 0.24);
  --text: #F6EEFF;
  --muted: #A694BE;
  --gold: #B975FF;
  --cyan: #E4C7FF;
  --violet: #C88FFF;
}}
:root[data-theme="eclipse"] {{
  --bg: #120507;
  --surface: #16080B;
  --surface-hover: #1C0B0F;
  --border: rgba(255, 77, 94, 0.26);
  --text: #FFF0F2;
  --muted: #B89197;
  --gold: #FF4D5E;
  --cyan: #FFADB6;
  --violet: #FF6B79;
}}
:root[data-theme="aurore"] {{
  --bg: #040F0C;
  --surface: #07140F;
  --surface-hover: #0A1B14;
  --border: rgba(52, 211, 153, 0.24);
  --text: #ECFDF5;
  --muted: #86AE9F;
  --gold: #34D399;
  --cyan: #A7F3D0;
  --violet: #5EEAD4;
}}
:root[data-theme="foret"] {{
  --bg: #050E08;
  --surface: #09150D;
  --surface-hover: #0D1D12;
  --border: rgba(74, 222, 128, 0.24);
  --text: #EFFDF4;
  --muted: #8BB297;
  --gold: #4ADE80;
  --cyan: #BBF7D0;
  --violet: #86EFAC;
}}
:root[data-theme="ocean"] {{
  --bg: #040A14;
  --surface: #081322;
  --surface-hover: #0C1B30;
  --border: rgba(56, 189, 248, 0.26);
  --text: #F0F9FF;
  --muted: #8AA9C2;
  --gold: #38BDF8;
  --cyan: #BAE6FD;
  --violet: #7DD3FC;
}}
:root[data-theme="riviere"] {{
  --bg: #041011;
  --surface: #08181A;
  --surface-hover: #0C2123;
  --border: rgba(45, 212, 191, 0.26);
  --text: #F0FDFA;
  --muted: #85B0AE;
  --gold: #2DD4BF;
  --cyan: #99F6E4;
  --violet: #5EEAD4;
}}
:root[data-theme="montagnes"] {{
  --bg: #0A0B12;
  --surface: #121521;
  --surface-hover: #181C2C;
  --border: rgba(165, 180, 252, 0.26);
  --text: #F2F4FF;
  --muted: #98A0C0;
  --gold: #818CF8;
  --cyan: #E0E7FF;
  --violet: #A5B4FC;
}}
:root[data-surface="soleil_dark"] {{
  color-scheme: dark;
  --bg: #202124;
  --surface: #2B2D31;
  --surface-hover: #35363A;
  --border: rgba(255, 255, 255, 0.12);
  --text: #F1F3F4;
  --muted: #9AA0A6;
}}
:root[data-surface="soleil_light"] {{
  color-scheme: light;
  --bg: #F3F4F6;
  --surface: #FFFFFF;
  --surface-hover: #EEF0F4;
  --border: rgba(15, 23, 42, 0.13);
  --text: #181A20;
  --muted: #5B6475;
  --gold: #D97706;
  --cyan: #0284C7;
  --violet: #7C3AED;
  --ok: #15803D;
  --warn: #B45309;
  --danger: #DC2626;
}}
* {{ box-sizing: border-box; }}
html, body {{
  margin: 0; padding: 0;
  background: var(--bg); color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif;
  font-size: 14px; line-height: 1.5;
}}
a {{ color: var(--cyan); text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
code, pre {{
  font-family: "SF Mono", "Cascadia Code", Consolas, ui-monospace, monospace;
}}
.sg-wrap {{ max-width: 1180px; margin: 0 auto; padding: 28px 24px 64px; }}
.sg-header {{
  display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between;
  gap: 16px; padding-bottom: 18px; border-bottom: 1px solid var(--border); margin-bottom: 22px;
}}
.sg-badge {{
  display: inline-block; padding: 3px 9px; border-radius: 999px;
  font-size: 11px; font-weight: 600; letter-spacing: 0.04em;
  background: rgba(240,178,84,0.12); color: var(--gold); border: 1px solid rgba(240,178,84,0.32);
}}
.sg-badge.ok {{ background: rgba(34,197,94,0.12); color: var(--ok); border-color: rgba(34,197,94,0.35); }}
.sg-badge.warn {{ background: rgba(245,158,11,0.12); color: var(--warn); border-color: rgba(245,158,11,0.35); }}
.sg-badge.danger {{ background: rgba(239,68,68,0.14); color: var(--danger); border-color: rgba(239,68,68,0.4); }}
.sg-badge.cyan {{ background: rgba(56,217,245,0.12); color: var(--cyan); border-color: rgba(56,217,245,0.35); }}
h1 {{ margin: 8px 0 4px; font-size: 24px; font-weight: 700; letter-spacing: -0.02em; }}
.sg-desc {{ margin: 0; color: var(--muted); font-size: 13px; }}
.sg-toolbar {{
  display: flex; flex-wrap: wrap; align-items: center; gap: 10px;
}}
.sg-input {{
  background: var(--surface); color: var(--text);
  border: 1px solid var(--border); border-radius: 8px;
  padding: 8px 12px; min-width: 240px; outline: none;
}}
.sg-input:focus {{ border-color: var(--gold); }}
.sg-btn {{
  background: var(--surface); color: var(--text);
  border: 1px solid var(--border); border-radius: 8px;
  padding: 8px 13px; cursor: pointer; font-size: 12.5px; font-weight: 600;
}}
.sg-btn:hover {{ background: var(--surface-hover); border-color: var(--gold); }}
.sg-btn.primary {{ background: rgba(240,178,84,0.16); border-color: var(--gold); color: var(--gold); }}
.sg-btn.danger {{ background: rgba(239,68,68,0.16); border-color: var(--danger); color: var(--danger); }}
.sg-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 14px; }}
.sg-card {{
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 12px; padding: 16px; min-width: 0; overflow: hidden;
}}
.sg-card h2, .sg-card h3 {{ margin: 0 0 8px; font-size: 15px; }}
.sg-table-wrap {{ width: 100%; max-width: 100%; overflow-x: auto; border-radius: 12px; border: 1px solid var(--border); background: var(--surface); }}
.sg-table {{ width: 100%; border-collapse: collapse; background: var(--surface); border-radius: 12px; overflow: hidden; border: none; }}
.sg-table th, .sg-table td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); font-size: 13px; word-break: break-word; overflow-wrap: anywhere; }}
.sg-table th {{ color: var(--muted); font-weight: 600; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.05em; }}
.sg-table tr:hover td {{ background: var(--surface-hover); }}
.sg-toast {{
  position: fixed; bottom: 20px; right: 20px;
  background: var(--surface); color: var(--gold); border: 1px solid var(--gold);
  padding: 9px 14px; border-radius: 10px; font-size: 12.5px; display: none; z-index: 99;
}}
.sg-interstitial {{
  max-width: 680px; margin: 36px auto; background: var(--surface);
  border: 1px solid var(--danger); border-radius: 14px; padding: 28px;
}}
.sg-muted {{ color: var(--muted); }}
.sg-kv {{ display: grid; grid-template-columns: 220px 1fr; gap: 8px 16px; }}
.sg-kv dt {{ color: var(--muted); font-weight: 600; }}
.sg-kv dd {{ margin: 0; word-break: break-all; }}
.sg-error-banner {{
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  padding: 11px 14px; margin-bottom: 16px; border-radius: 10px;
  background: rgba(239,68,68,0.12); border: 1px solid rgba(239,68,68,0.42);
  color: var(--text); font-size: 13px;
}}
.sg-error-banner[hidden], .sg-filter-empty[hidden] {{ display: none; }}
.sg-filter-empty {{
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  margin-bottom: 16px;
}}
</style>
</head>
<body data-page="{slug}">
<div class="sg-wrap">
  <header class="sg-header">
    <div>
      <span class="sg-badge">browser://{slug}</span>
      <h1>{title}</h1>
      <p class="sg-desc">{description}</p>
    </div>
    <nav class="sg-toolbar" aria-label="Internal page controls">
      <button id="sg-nav-back" class="sg-btn" type="button" data-action="history-back">{back_nav_lbl}</button>
      <button id="sg-nav-home" class="sg-btn" type="button" data-action="go-start">{home_nav_lbl}</button>
      <input id="sg-filter" class="sg-input" type="search" placeholder="{filter_ph}" autocomplete="off">
      <button id="sg-copy-json" class="sg-btn" type="button">{copy_lbl}</button>
      <button id="sg-export-json" class="sg-btn" type="button">{export_lbl}</button>
      <a class="sg-btn" href="browser://urls">{all_urls_lbl}</a>
    </nav>
  </header>
  <div id="sg-error-banner" class="sg-error-banner" role="alert" hidden>
    <span id="sg-error-text"></span>
    <button class="sg-btn" type="button" data-action="dismiss-error">{dismiss_lbl}</button>
  </div>
  <div id="sg-filter-empty" class="sg-card sg-muted sg-filter-empty" role="status" hidden>
    <span>{no_filter_match_lbl}</span>
    <button class="sg-btn" type="button" data-action="clear-filter">{clear_filter_lbl}</button>
  </div>
  <main id="sg-main">
    {body_html}
  </main>
</div>
<div id="sg-toast" class="sg-toast" role="status"></div>
<script nonce="{csp_nonce}">
(function() {{
  "use strict";
  const SG_TOKEN = {token_json};
  const SG_SANDBOXED_RELAY = {sandboxed_relay_js};
  const SG_API_BASE = {api_base_json};
  const SG_TOAST_COPIED = {toast_copied_json};
  const SG_TOAST_CLIP_UNAVAIL = {toast_clip_unavail};
  const SG_TOAST_EXPORTED_PREFIX = {toast_exported_prefix};
  const SG_TOAST_TIMEOUT_PREFIX = {toast_timeout_prefix};
  const SG_TOAST_ERROR_PREFIX = {toast_error_prefix};
  const SG_API_ORIGIN = (function() {{
    if (!SG_API_BASE) return "";
    try {{
      const u = new URL(SG_API_BASE);
      if ((u.protocol === "http:" || u.protocol === "https:") && u.origin !== "null") return u.origin;
    }} catch (_) {{}}
    return "";
  }})();
  function hasValidRelayOrigin() {{
    return Boolean(SG_API_ORIGIN && SG_API_ORIGIN !== "null");
  }}
  const SG_SLUG = "{slug}";
  const SG_DATA = {export_payload_js};

  function showToast(msg) {{
    const el = document.getElementById("sg-toast");
    if (!el) return;
    el.textContent = String(msg);
    el.style.display = "block";
    clearTimeout(el.__t);
    el.__t = setTimeout(() => {{ el.style.display = "none"; }}, 2600);
  }}

  function showErrorBanner(msg) {{
    const banner = document.getElementById("sg-error-banner");
    const textEl = document.getElementById("sg-error-text");
    if (!banner || !textEl) return;
    textEl.textContent = String(msg || "");
    banner.hidden = !msg;
  }}

  function clearErrorBanner() {{
    const banner = document.getElementById("sg-error-banner");
    if (banner) banner.hidden = true;
  }}

  function navigateInternalSlug(slug) {{
    const clean = String(slug || "").replace(/^(browser|singularity|chrome):\/\//i, "").replace(/^\/+/, "");
    if (!clean) return;
    if (window.parent && window.parent !== window && (SG_SANDBOXED_RELAY || window.origin === "null" || window.location.origin === "null")) {{
      if (!hasValidRelayOrigin()) {{
        showErrorBanner("Refused postMessage relay: missing trusted parent origin");
        return;
      }}
      window.parent.postMessage({{ type: "sg-open-internal", slug: clean }}, SG_API_ORIGIN);
    }} else {{
      window.location.href = "browser://" + clean;
    }}
  }}

  const __sgPendingReqs = new Map();
  let __sgReqSeq = 0;

  window.addEventListener("message", (ev) => {{
    if (!ev || ev.source !== window.parent) return;
    if (!SG_API_ORIGIN || ev.origin !== SG_API_ORIGIN) return;
    const msg = ev.data;
    if (!msg || msg.type !== "sg-internal-api-reply" || !msg.reqId) return;
    const entry = __sgPendingReqs.get(msg.reqId);
    if (!entry) return;
    __sgPendingReqs.delete(msg.reqId);
    clearTimeout(entry.timer);
    entry.resolve(msg);
  }});

  window.sgInternalApi = async function(method, path, payload, opts) {{
    const m = (method || "GET").toUpperCase();
    const quiet = Boolean(opts && opts.quiet);
    const useParentRelay = Boolean(
      window.parent
      && window.parent !== window
      && (SG_SANDBOXED_RELAY || window.origin === "null" || window.location.origin === "null")
    );
    if (useParentRelay) {{
      if (!hasValidRelayOrigin()) {{
        const errMsg = "Refused postMessage relay: missing trusted parent origin";
        if (!quiet) {{
          showToast(errMsg);
          showErrorBanner(errMsg);
        }}
        return {{ ok: false, status: 403, text: errMsg, data: null }};
      }}
      const reqId = "sg-" + (++__sgReqSeq) + "-" + Date.now();
      const targetOrigin = SG_API_ORIGIN;
      return new Promise((resolve) => {{
        const timer = setTimeout(() => {{
          __sgPendingReqs.delete(reqId);
          if (!quiet) {{
            showToast(SG_TOAST_TIMEOUT_PREFIX + path);
            showErrorBanner(SG_TOAST_TIMEOUT_PREFIX + path);
          }}
          resolve({{ ok: false, status: 504, text: "Request timed out", data: null }});
        }}, 15000);
        __sgPendingReqs.set(reqId, {{
          timer,
          resolve: (reply) => {{
            const ok = Boolean(reply.ok);
            const status = typeof reply.status === "number" ? reply.status : (ok ? 200 : 500);
            let data = reply.data;
            let txt = "";
            if (reply.error) {{
              txt = String(reply.error);
            }} else if (typeof data === "string") {{
              txt = data;
              try {{ data = data ? JSON.parse(data) : null; }} catch (_) {{}}
            }} else if (data !== undefined) {{
              txt = JSON.stringify(data);
            }}
            if (ok) {{
              clearErrorBanner();
            }} else if (!quiet) {{
              const errMsg = "HTTP " + status + ": " + txt.slice(0, 120);
              showToast(errMsg);
              showErrorBanner(errMsg);
            }}
            resolve({{ ok, status, text: txt, data }});
          }},
        }});
        window.parent.postMessage(
          {{ type: "sg-internal-api", reqId, method: m, path, body: payload }},
          targetOrigin
        );
      }});
    }}
    const headers = {{ "Content-Type": "application/json" }};
    if (SG_TOKEN) headers["X-Singularity-Token"] = SG_TOKEN;
    try {{
      const res = await fetch(SG_API_BASE + path, {{
        method: m,
        headers,
        credentials: "same-origin",
        body: (m !== "GET" && payload !== undefined) ? JSON.stringify(payload) : undefined,
      }});
      const txt = await res.text();
      let data = null;
      try {{ data = txt ? JSON.parse(txt) : null; }} catch (_) {{ data = null; }}
      if (res.ok) {{
        clearErrorBanner();
      }} else if (!quiet) {{
        const errMsg = "HTTP " + res.status + ": " + txt.slice(0, 120);
        showToast(errMsg);
        showErrorBanner(errMsg);
      }}
      return {{ ok: res.ok, status: res.status, text: txt, data }};
    }} catch (err) {{
      if (!quiet) {{
        const errMsg = SG_TOAST_ERROR_PREFIX + String(err);
        showToast(errMsg);
        showErrorBanner(errMsg);
      }}
      return {{ ok: false, status: 0, text: String(err), data: null }};
    }}
  }};
  const sgInternalApi = window.sgInternalApi;

  window.sgApi = async function(path, method, payload) {{
    const res = await sgInternalApi(method || "POST", path, payload, {{ quiet: false }});
    if (res.ok) showToast("OK: " + path);
    return res;
  }};

  (function syncTheme() {{
    const applyThemeAttrs = (themeVal, surfaceVal) => {{
      if (typeof themeVal === "string") {{
        const cleanTheme = themeVal.trim().toLowerCase();
        if (cleanTheme && cleanTheme !== "dark" && cleanTheme !== "blackhole" && cleanTheme !== "singularity") {{
          document.documentElement.setAttribute("data-theme", cleanTheme);
        }} else {{
          document.documentElement.removeAttribute("data-theme");
        }}
      }}
      if (typeof surfaceVal === "string") {{
        const cleanSurf = surfaceVal.trim().toLowerCase();
        if (cleanSurf === "soleil_light" || cleanSurf === "soleil_dark") {{
          document.documentElement.setAttribute("data-surface", cleanSurf);
        }} else {{
          document.documentElement.removeAttribute("data-surface");
        }}
      }}
    }};
    try {{
      const qs = new URLSearchParams(window.location.search);
      const parentDoc = (window.parent && window.parent !== window && window.parent.document) ? window.parent.document.documentElement : null;
      const t = qs.get("theme") || (parentDoc && parentDoc.getAttribute("data-theme"));
      const s = qs.get("surface") || qs.get("surface_mode") || (parentDoc && parentDoc.getAttribute("data-surface"));
      if (t) applyThemeAttrs(t, null);
      if (s) applyThemeAttrs(null, s);
    }} catch (_) {{}}
    window.addEventListener("message", (ev) => {{
      if (!ev || ev.source !== window.parent) return;
      if (!SG_API_ORIGIN || ev.origin !== SG_API_ORIGIN) return;
      const msg = ev.data;
      if (msg && msg.type === "sg-theme") {{
        applyThemeAttrs(
          typeof msg.theme === "string" ? msg.theme : null,
          typeof msg.surface_mode === "string" ? msg.surface_mode : (typeof msg.surface === "string" ? msg.surface : null)
        );
      }}
    }});
  }})();

  const filterEl = document.getElementById("sg-filter");
  const filterEmptyEl = document.getElementById("sg-filter-empty");
  function applyPageFilter() {{
    if (!filterEl) return;
    const q = filterEl.value.trim().toLowerCase();
    const nodes = document.querySelectorAll("[data-filterable]");
    let visibleCount = 0;
    nodes.forEach((node) => {{
      const hay = (node.getAttribute("data-filterable") || node.textContent || "").toLowerCase();
      const show = !q || hay.includes(q);
      node.style.display = show ? "" : "none";
      if (show) visibleCount += 1;
    }});
    if (filterEmptyEl) {{
      filterEmptyEl.hidden = !(q && nodes.length > 0 && visibleCount === 0);
    }}
  }}
  if (filterEl) {{
    filterEl.addEventListener("input", applyPageFilter);
    filterEl.addEventListener("keydown", (ev) => {{
      if (ev.key === "Escape" && filterEl.value) {{
        filterEl.value = "";
        applyPageFilter();
      }}
    }});
  }}

  const copyBtn = document.getElementById("sg-copy-json");
  if (copyBtn) {{
    copyBtn.addEventListener("click", async () => {{
      const txt = JSON.stringify(SG_DATA, null, 2);
      try {{
        await navigator.clipboard.writeText(txt);
        showToast(SG_TOAST_COPIED);
      }} catch (_) {{
        showToast(SG_TOAST_CLIP_UNAVAIL);
      }}
    }});
  }}

  const exportBtn = document.getElementById("sg-export-json");
  if (exportBtn) {{
    exportBtn.addEventListener("click", () => {{
      const blob = new Blob([JSON.stringify(SG_DATA, null, 2)], {{ type: "application/json" }});
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "singularity-" + SG_SLUG + ".json";
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast(SG_TOAST_EXPORTED_PREFIX + SG_SLUG + ".json");
    }});
  }}

  document.addEventListener("click", (ev) => {{
    const targetEl = ev.target && ev.target.closest ? ev.target : (ev.target && ev.target.parentElement ? ev.target.parentElement : null);
    if (!targetEl) return;
    const internalLink = targetEl.closest("a[href^=\"browser://\"], a[href^=\"singularity://\"], a[href^=\"chrome://\"]");
    if (internalLink && window.parent && window.parent !== window && (SG_SANDBOXED_RELAY || window.origin === "null" || window.location.origin === "null")) {{
      ev.preventDefault();
      navigateInternalSlug(internalLink.getAttribute("href") || "");
      return;
    }}
    const actionEl = targetEl.closest("[data-action]");
    if (actionEl) {{
      const act = actionEl.getAttribute("data-action");
      if (act === "history-back") {{
        if (window.history.length > 1) {{
          history.back();
        }} else {{
          navigateInternalSlug("urls");
        }}
        return;
      }}
      if (act === "go-start") {{
        if (window.parent && window.parent !== window && (SG_SANDBOXED_RELAY || window.origin === "null" || window.location.origin === "null")) {{
          if (hasValidRelayOrigin()) {{
            window.parent.postMessage({{ type: "sg-open-internal", slug: "start" }}, SG_API_ORIGIN);
          }} else {{
            showErrorBanner("Refused postMessage relay: missing trusted parent origin");
          }}
        }} else {{
          navigateInternalSlug("urls");
        }}
        return;
      }}
      if (act === "dismiss-error") {{
        clearErrorBanner();
        return;
      }}
      if (act === "clear-filter") {{
        if (filterEl) {{
          filterEl.value = "";
          applyPageFilter();
          filterEl.focus();
        }}
        return;
      }}
    }}
    const btn = targetEl.closest("[data-api-action]");
    if (!btn) return;
    const path = btn.getAttribute("data-api-action");
    const method = btn.getAttribute("data-api-method") || "POST";
    const rawPayload = btn.getAttribute("data-api-payload");
    let payload = undefined;
    if (method.toUpperCase() !== "GET" && rawPayload) {{
      try {{ payload = JSON.parse(rawPayload); }} catch (_) {{ payload = rawPayload; }}
    }}
    window.sgApi(path, method, payload);
  }});

  {page_script}
}})();
</script>
</body>
</html>
"#,
        lang = lang,
        slug = HtmlEscaped(slug),
        title = HtmlEscaped(title),
        description = HtmlEscaped(description),
        back_nav_lbl = HtmlEscaped(back_nav_lbl),
        home_nav_lbl = HtmlEscaped(home_nav_lbl),
        filter_ph = HtmlEscaped(filter_ph),
        copy_lbl = HtmlEscaped(copy_lbl),
        export_lbl = HtmlEscaped(export_lbl),
        all_urls_lbl = HtmlEscaped(all_urls_lbl),
        dismiss_lbl = HtmlEscaped(dismiss_lbl),
        no_filter_match_lbl = HtmlEscaped(no_filter_match_lbl),
        clear_filter_lbl = HtmlEscaped(clear_filter_lbl),
        body_html = safe_body_html,
        csp_nonce = csp_nonce,
        token_json = token_json,
        sandboxed_relay_js = sandboxed_relay_js,
        api_base_json = api_base_json,
        toast_copied_json = toast_copied_json,
        toast_clip_unavail = toast_clip_unavail,
        toast_exported_prefix = toast_exported_prefix,
        toast_timeout_prefix = toast_timeout_prefix,
        toast_error_prefix = toast_error_prefix,
        export_payload_js = export_payload_js,
        page_script = page_script,
    )
}

// --- Per-page Body Builders ---

fn json_str_kv(key: &str, val: &str) -> String {
    let encoded_key = serde_json::to_string(key).unwrap_or_else(|_| "\"\"".into());
    let encoded_val = serde_json::to_string(val).unwrap_or_else(|_| "\"\"".into());
    format!("{{{}:{}}}", encoded_key, encoded_val)
}

fn render_urls_body(is_fr: bool) -> (String, String, String) {
    let mut cards = String::with_capacity(INTERNAL_PAGE_REGISTRY.len() * 320 + 64);
    cards.push_str("<div class=\"sg-grid\">");
    let mut export_list = Vec::with_capacity(INTERNAL_PAGE_REGISTRY.len());
    for spec in INTERNAL_PAGE_REGISTRY {
        let title = tr(is_fr, spec.title_fr, spec.title_en);
        let desc = tr(is_fr, spec.description_fr, spec.description_en);
        let cat = if is_fr {
            spec.category.label_fr()
        } else {
            spec.category.label_en()
        };
        cards.push_str("<div class=\"sg-card\" data-filterable=\"");
        html_escape_into(&mut cards, spec.slug);
        cards.push(' ');
        html_escape_into(&mut cards, title);
        cards.push(' ');
        html_escape_into(&mut cards, desc);
        for alias in spec.aliases {
            cards.push(' ');
            html_escape_into(&mut cards, alias);
        }
        let _ = write!(
            cards,
            "\">\
             <span class=\"sg-badge cyan\">{cat}</span>\
             <h3><a href=\"browser://{slug}\">browser://{slug}</a></h3>\
             <div style=\"font-weight:600;margin-bottom:4px\">{title}</div>\
             <p class=\"sg-desc\">{desc}</p>\
             </div>",
            cat = HtmlEscaped(cat),
            slug = HtmlEscaped(spec.slug),
            title = HtmlEscaped(title),
            desc = HtmlEscaped(desc),
        );
        export_list.push(serde_json::json!({
            "url": format!("browser://{}", spec.slug),
            "title": title,
            "category": cat,
            "aliases": spec.aliases,
        }));
    }
    cards.push_str("</div>");
    (cards, serde_json::json!(export_list).to_string(), String::new())
}

fn render_version_body(ctx: &InternalPageContext, is_fr: bool) -> (String, String, String) {
    let rows = [
        ("Singularity", ctx.app_version.as_str()),
        (tr(is_fr, "Moteur", "Engine"), ctx.engine_version.as_str()),
        ("OS", ctx.os_info.as_str()),
        ("Arch", ctx.arch.as_str()),
        (tr(is_fr, "Profil actif", "Profile Path"), ctx.profile_path.as_str()),
        (tr(is_fr, "Exécutable", "Executable"), ctx.executable_path.as_str()),
        ("License", "MPL-2.0 (100% Zero-Telemetry)"),
    ];
    let mut html = String::with_capacity(1024);
    html.push_str("<div class=\"sg-card\"><dl class=\"sg-kv\">");
    for (k, v) in rows {
        let _ = write!(
            html,
            "<dt data-filterable=\"{k} {v}\">{k}</dt><dd data-filterable=\"{k} {v}\"><code>{v}</code></dd>",
            k = HtmlEscaped(k),
            v = HtmlEscaped(v),
        );
    }
    html.push_str("</dl></div>");
    let export = serde_json::json!({
        "app_version": ctx.app_version,
        "engine_version": ctx.engine_version,
        "os": ctx.os_info,
        "arch": ctx.arch,
        "profile_path": ctx.profile_path,
        "executable_path": ctx.executable_path,
    })
    .to_string();
    (html, export, String::new())
}

fn render_flags_body(ctx: &InternalPageContext, is_fr: bool) -> (String, String, String) {
    let reset_lbl = tr(is_fr, "Tout réinitialiser par défaut", "Reset All Flags to Default");
    let mut html = String::with_capacity(ctx.flags.len() * 448 + 256);
    let _ = write!(
        html,
        "<div style=\"margin-bottom:14px\">\
         <button class=\"sg-btn danger\" data-api-action=\"/api/flags/reset_all\" data-api-payload=\"{{}}\">{}</button>\
         </div><div class=\"sg-grid\">",
        HtmlEscaped(reset_lbl)
    );
    for flag in &ctx.flags {
        let next_idx: u64 = u64::from(!flag.enabled);
        let id_json = serde_json::to_string(&flag.id).unwrap_or_else(|_| "\"\"".into());
        let payload = format!("{{\"id\":{},\"option_index\":{}}}", id_json, next_idx);
        let state_badge = if flag.enabled {
            "<span class=\"sg-badge ok\">ENABLED</span>"
        } else {
            "<span class=\"sg-badge warn\">DISABLED</span>"
        };
        let toggle_lbl = if flag.enabled {
            tr(is_fr, "Désactiver", "Disable")
        } else {
            tr(is_fr, "Activer", "Enable")
        };
        let _ = write!(
            html,
            "<div class=\"sg-card\" data-filterable=\"{id} {name} {desc} {cat}\">\
             <div style=\"display:flex;justify-content:space-between;align-items:center;gap:8px\">\
             <span class=\"sg-badge cyan\">{cat}</span>{state_badge}</div>\
             <h3 style=\"margin-top:8px\">{name}</h3>\
             <p class=\"sg-desc\" style=\"margin-bottom:10px\">{desc}</p>\
             <div style=\"display:flex;justify-content:space-between;align-items:center\">\
             <code class=\"sg-muted\">{id}</code>\
             <button class=\"sg-btn primary\" data-api-action=\"/api/flags/set\" data-api-payload=\"{payload}\">{toggle_lbl}</button>\
             </div></div>",
            id = HtmlEscaped(&flag.id),
            name = HtmlEscaped(&flag.name),
            desc = HtmlEscaped(&flag.description),
            cat = HtmlEscaped(&flag.category),
            state_badge = state_badge,
            payload = HtmlEscaped(&payload),
            toggle_lbl = HtmlEscaped(toggle_lbl),
        );
    }
    if ctx.flags.is_empty() {
        html.push_str("<div class=\"sg-card sg-muted\">No experimental flags registered.</div>");
    }
    html.push_str("</div>");
    let export = serde_json::to_string(&ctx.flags).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_gpu_body(ctx: &InternalPageContext, _is_fr: bool) -> (String, String, String) {
    let g = &ctx.gpu_info;
    let bool_badge = |ok: bool| {
        if ok {
            "<span class=\"sg-badge ok\">ACTIVE</span>"
        } else {
            "<span class=\"sg-badge warn\">SOFTWARE</span>"
        }
    };
    let html = format!(
        "<div class=\"sg-card\"><dl class=\"sg-kv\">\
         <dt>Vendor</dt><dd>{vendor}</dd>\
         <dt>Renderer</dt><dd>{renderer}</dd>\
         <dt>Backend API</dt><dd>{api}</dd>\
         <dt>Target Refresh Rate</dt><dd><strong>{hz} Hz</strong></dd>\
         <dt>Hardware Video Decode</dt><dd>{hwdec}</dd>\
         <dt>WebGPU Pipeline</dt><dd>{webgpu}</dd>\
         <dt>WGSL Black Hole Shader</dt><dd>{wgsl}</dd>\
         <dt>OLED Pure Black (#000000)</dt><dd>{oled}</dd>\
         </dl></div>",
        vendor = HtmlEscaped(&g.vendor),
        renderer = HtmlEscaped(&g.renderer),
        api = HtmlEscaped(&g.api_backend),
        hz = g.refresh_rate_hz,
        hwdec = bool_badge(g.hardware_video_decode),
        webgpu = bool_badge(g.webgpu_enabled),
        wgsl = bool_badge(g.wgsl_black_hole_active),
        oled = bool_badge(g.oled_pure_black_verified),
    );
    let export = serde_json::to_string(g).unwrap_or_else(|_| "{}".into());
    (html, export, String::new())
}

fn render_process_manager_body(ctx: &InternalPageContext, is_fr: bool) -> (String, String, String) {
    let mut html = String::with_capacity(ctx.processes.len() * 384 + 256);
    html.push_str(
        "<div class=\"sg-table-wrap\"><table class=\"sg-table\"><thead><tr>\
         <th>PID</th><th>Type</th><th>Title</th><th>CPU %</th><th>RAM (MB)</th><th>GPU (MB)</th><th>Actions</th>\
         </tr></thead><tbody>",
    );
    let sleep_lbl = tr(is_fr, "Veille", "Hibernate");
    let kill_lbl = tr(is_fr, "Terminer", "End Process");
    for p in &ctx.processes {
        let _ = write!(
            html,
            "<tr data-filterable=\"{pid} {kind} {title}\">\
             <td><code>{pid}</code></td>\
             <td><span class=\"sg-badge cyan\">{kind}</span></td>\
             <td>{title}</td>\
             <td>{cpu:.1}%</td>\
             <td>{ram:.1}</td>\
             <td>{gpu:.1}</td>\
             <td>\
               <button class=\"sg-btn\" data-api-action=\"/api/process/action\" data-api-payload=\"{{&quot;action&quot;:&quot;hibernate&quot;,&quot;pid&quot;:{pid}}}\">{sleep_lbl}</button> \
               <button class=\"sg-btn danger\" data-api-action=\"/api/process/action\" data-api-payload=\"{{&quot;action&quot;:&quot;terminate&quot;,&quot;pid&quot;:{pid}}}\">{kill_lbl}</button>\
             </td></tr>",
            pid = p.pid,
            kind = HtmlEscaped(&p.kind),
            title = HtmlEscaped(&p.title),
            cpu = finite_f32(p.cpu_percent),
            ram = finite_f64(p.memory_mb),
            gpu = finite_f64(p.gpu_mb),
            sleep_lbl = HtmlEscaped(sleep_lbl),
            kill_lbl = HtmlEscaped(kill_lbl),
        );
    }
    if ctx.processes.is_empty() {
        html.push_str("<tr><td colspan=\"7\" class=\"sg-muted\">No live child processes reported yet.</td></tr>");
    }
    html.push_str("</tbody></table></div>");
    let export = serde_json::to_string(&ctx.processes).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_net_internals_body(ctx: &InternalPageContext, is_fr: bool) -> (String, String, String) {
    let flush_lbl = tr(is_fr, "Vider le cache DNS", "Flush DNS Cache");
    let mut html = String::with_capacity(ctx.net_events.len() * 224 + 320);
    let _ = write!(
        html,
        "<div style=\"margin-bottom:14px\">\
         <button class=\"sg-btn primary\" data-api-action=\"/api/dns/clear_cache\" data-api-payload=\"{{}}\">{}</button>\
         </div>\
         <div class=\"sg-table-wrap\"><table class=\"sg-table\"><thead><tr>\
         <th>Time</th><th>Protocol</th><th>Host</th><th>Status</th><th>Latency</th><th>Mullvad</th>\
         </tr></thead><tbody>",
        HtmlEscaped(flush_lbl)
    );
    for e in &ctx.net_events {
        let vpn = if e.via_mullvad {
            "<span class=\"sg-badge ok\">WIREGUARD</span>"
        } else {
            "<span class=\"sg-badge\">DIRECT</span>"
        };
        let _ = write!(
            html,
            "<tr data-filterable=\"{proto} {host} {status}\">\
             <td><code>{ts}</code></td><td>{proto}</td><td><code>{host}</code></td>\
             <td>{status}</td><td>{lat} ms</td><td>{vpn}</td></tr>",
            ts = HtmlEscaped(&e.timestamp),
            proto = HtmlEscaped(&e.protocol),
            host = HtmlEscaped(&e.host),
            status = HtmlEscaped(&e.status),
            lat = e.latency_ms,
            vpn = vpn,
        );
    }
    if ctx.net_events.is_empty() {
        html.push_str("<tr><td colspan=\"6\" class=\"sg-muted\">No recent network socket events recorded.</td></tr>");
    }
    html.push_str("</tbody></table></div>");
    let export = serde_json::to_string(&ctx.net_events).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_crashes_body(ctx: &InternalPageContext, _is_fr: bool) -> (String, String, String) {
    let mut html = String::with_capacity(ctx.crashes.len() * 224 + 320);
    html.push_str(
        "<div style=\"margin-bottom:14px\">\
         <button class=\"sg-btn danger\" data-api-action=\"/api/crashes/purge\" data-api-payload=\"{}\">Clear Local Crash Journal</button>\
         </div><div class=\"sg-table-wrap\"><table class=\"sg-table\"><thead><tr>\
         <th>ID</th><th>Timestamp</th><th>Process</th><th>Reason</th><th>Recovered Tabs</th>\
         </tr></thead><tbody>",
    );
    for c in &ctx.crashes {
        let _ = write!(
            html,
            "<tr data-filterable=\"{id} {proc} {reason}\">\
             <td><code>{id}</code></td><td>{ts}</td><td>{proc}</td><td>{reason}</td><td>{tabs}</td></tr>",
            id = HtmlEscaped(&c.id),
            ts = HtmlEscaped(&c.timestamp),
            proc = HtmlEscaped(&c.process_kind),
            reason = HtmlEscaped(&c.reason),
            tabs = c.recovered_tabs,
        );
    }
    if ctx.crashes.is_empty() {
        html.push_str("<tr><td colspan=\"5\" class=\"sg-muted\">Zero crashes recorded. Local-only Crash Guard active.</td></tr>");
    }
    html.push_str("</tbody></table></div>");
    let export = serde_json::to_string(&ctx.crashes).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_components_body(ctx: &InternalPageContext, _is_fr: bool) -> (String, String, String) {
    let mut html = String::with_capacity(ctx.components.len() * 320 + 64);
    html.push_str("<div class=\"sg-grid\">");
    for c in &ctx.components {
        let sig = if c.signature_verified {
            "<span class=\"sg-badge ok\">ED25519 VERIFIED</span>"
        } else {
            "<span class=\"sg-badge warn\">UNVERIFIED</span>"
        };
        let _ = write!(
            html,
            "<div class=\"sg-card\" data-filterable=\"{id} {name} {ver}\">\
             <div style=\"display:flex;justify-content:space-between;align-items:center\">\
             <span class=\"sg-badge cyan\">v{ver}</span>{sig}</div>\
             <h3 style=\"margin-top:8px\">{name}</h3>\
             <p class=\"sg-desc\">Status: {status}</p>\
             <button class=\"sg-btn\" style=\"margin-top:10px\" data-api-action=\"/api/internal/components\" data-api-method=\"GET\">Check Update</button>\
             </div>",
            id = HtmlEscaped(&c.id),
            name = HtmlEscaped(&c.name),
            ver = HtmlEscaped(&c.version),
            sig = sig,
            status = HtmlEscaped(&c.status),
        );
    }
    if ctx.components.is_empty() {
        html.push_str("<div class=\"sg-card sg-muted\">No managed browser components reported.</div>");
    }
    html.push_str("</div>");
    let export = serde_json::to_string(&ctx.components).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_sandbox_body(ctx: &InternalPageContext, _is_fr: bool) -> (String, String, String) {
    let mut html = String::with_capacity(ctx.sandbox_layers.len() * 224 + 64);
    html.push_str("<div class=\"sg-grid\">");
    for s in &ctx.sandbox_layers {
        let badge = if s.enabled {
            "<span class=\"sg-badge ok\">ENFORCED</span>"
        } else {
            "<span class=\"sg-badge danger\">DISABLED</span>"
        };
        let _ = write!(
            html,
            "<div class=\"sg-card\" data-filterable=\"{layer} {detail}\">\
             {badge}<h3 style=\"margin-top:8px\">{layer}</h3><p class=\"sg-desc\">{detail}</p></div>",
            badge = badge,
            layer = HtmlEscaped(&s.layer),
            detail = HtmlEscaped(&s.detail),
        );
    }
    if ctx.sandbox_layers.is_empty() {
        html.push_str("<div class=\"sg-card sg-muted\">No sandbox layer diagnostics reported.</div>");
    }
    html.push_str("</div>");
    let export = serde_json::to_string(&ctx.sandbox_layers).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_media_internals_body(ctx: &InternalPageContext, _is_fr: bool) -> (String, String, String) {
    let mut html = String::with_capacity(ctx.media_streams.len() * 224 + 256);
    html.push_str(
        "<div class=\"sg-table-wrap\"><table class=\"sg-table\"><thead><tr>\
         <th>Tab</th><th>Codec</th><th>Resolution</th><th>HW Decode</th><th>DRM</th><th>State</th>\
         </tr></thead><tbody>",
    );
    for m in &ctx.media_streams {
        let hw = if m.hardware_decoded { "GPU" } else { "CPU" };
        let drm = m.drm_system.as_deref().unwrap_or("None");
        let _ = write!(
            html,
            "<tr data-filterable=\"{tab} {codec} {drm}\">\
             <td>{tab}</td><td><code>{codec}</code></td><td>{res}</td><td>{hw}</td><td>{drm}</td><td>{state}</td></tr>",
            tab = HtmlEscaped(&m.tab_title),
            codec = HtmlEscaped(&m.codec),
            res = HtmlEscaped(&m.resolution),
            hw = hw,
            drm = HtmlEscaped(drm),
            state = HtmlEscaped(&m.state),
        );
    }
    if ctx.media_streams.is_empty() {
        html.push_str("<tr><td colspan=\"6\" class=\"sg-muted\">No active audio/video playback pipelines.</td></tr>");
    }
    html.push_str("</tbody></table></div>");
    let export = serde_json::to_string(&ctx.media_streams).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_policy_body(ctx: &InternalPageContext, _is_fr: bool) -> (String, String, String) {
    let mut html = String::with_capacity(ctx.policies.len() * 224 + 256);
    html.push_str(
        "<div class=\"sg-table-wrap\"><table class=\"sg-table\"><thead><tr>\
         <th>Policy Key</th><th>Value</th><th>Source</th><th>Enforcement</th>\
         </tr></thead><tbody>",
    );
    for p in &ctx.policies {
        let enf = if p.mandatory {
            "<span class=\"sg-badge ok\">MANDATORY</span>"
        } else {
            "<span class=\"sg-badge cyan\">RECOMMENDED</span>"
        };
        let _ = write!(
            html,
            "<tr data-filterable=\"{k} {v} {s}\">\
             <td><code>{k}</code></td><td><code>{v}</code></td><td>{s}</td><td>{enf}</td></tr>",
            k = HtmlEscaped(&p.key),
            v = HtmlEscaped(&p.value),
            s = HtmlEscaped(&p.source),
            enf = enf,
        );
    }
    if ctx.policies.is_empty() {
        html.push_str("<tr><td colspan=\"4\" class=\"sg-muted\">No active enterprise or hardening policies reported.</td></tr>");
    }
    html.push_str("</tbody></table></div>");
    let export = serde_json::to_string(&ctx.policies).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_tracing_body(ctx: &InternalPageContext, is_fr: bool) -> (String, String, String) {
    let start_lbl = tr(is_fr, "Démarrer Trace", "Start Trace");
    let stop_lbl = tr(is_fr, "Arrêter Trace", "Stop Trace");
    let mut html = String::with_capacity(ctx.trace_events.len() * 192 + 384);
    let _ = write!(
        html,
        "<div style=\"margin-bottom:14px;display:flex;gap:10px\">\
         <button class=\"sg-btn primary\" data-api-action=\"/api/tracing/toggle\" data-api-payload='{{\"active\":true}}'>{start}</button>\
         <button class=\"sg-btn\" data-api-action=\"/api/tracing/toggle\" data-api-payload='{{\"active\":false}}'>{stop}</button>\
         </div><div class=\"sg-table-wrap\"><table class=\"sg-table\"><thead><tr>\
         <th>Event</th><th>Category</th><th>Duration (ms)</th><th>Timestamp (us)</th>\
         </tr></thead><tbody>",
        start = HtmlEscaped(start_lbl),
        stop = HtmlEscaped(stop_lbl),
    );
    for t in &ctx.trace_events {
        let _ = write!(
            html,
            "<tr data-filterable=\"{n} {c}\"><td>{n}</td><td>{c}</td><td>{d:.3}</td><td><code>{ts}</code></td></tr>",
            n = HtmlEscaped(&t.name),
            c = HtmlEscaped(&t.category),
            d = finite_f64(t.duration_ms),
            ts = t.ts_us,
        );
    }
    if ctx.trace_events.is_empty() {
        html.push_str("<tr><td colspan=\"4\" class=\"sg-muted\">Click Start Trace to record local frame & IPC spans.</td></tr>");
    }
    html.push_str("</tbody></table></div>");
    let export = serde_json::to_string(&ctx.trace_events).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_histograms_body(ctx: &InternalPageContext, _is_fr: bool) -> (String, String, String) {
    let mut html = String::with_capacity(ctx.histograms.len() * 192 + 256);
    html.push_str(
        "<div class=\"sg-table-wrap\"><table class=\"sg-table\"><thead><tr>\
         <th>Histogram</th><th>Samples</th><th>Mean (ms)</th><th>P95 (ms)</th><th>Max (ms)</th>\
         </tr></thead><tbody>",
    );
    for h in &ctx.histograms {
        let _ = write!(
            html,
            "<tr data-filterable=\"{n}\"><td><code>{n}</code></td><td>{s}</td><td>{m:.2}</td><td>{p95:.2}</td><td>{max:.2}</td></tr>",
            n = HtmlEscaped(&h.name),
            s = h.samples,
            m = finite_f64(h.mean_ms),
            p95 = finite_f64(h.p95_ms),
            max = finite_f64(h.max_ms),
        );
    }
    if ctx.histograms.is_empty() {
        html.push_str("<tr><td colspan=\"5\" class=\"sg-muted\">No local histogram samples collected yet.</td></tr>");
    }
    html.push_str("</tbody></table></div>");
    let export = serde_json::to_string(&ctx.histograms).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_discards_body(ctx: &InternalPageContext, is_fr: bool) -> (String, String, String) {
    let discard_lbl = tr(is_fr, "Mettre en veille", "Discard Now");
    let mut html = String::with_capacity(ctx.tab_discards.len() * 320 + 256);
    html.push_str(
        "<div class=\"sg-table-wrap\"><table class=\"sg-table\"><thead><tr>\
         <th>Tab</th><th>RAM (MB)</th><th>Idle (s)</th><th>State</th><th>Action</th>\
         </tr></thead><tbody>",
    );
    for d in &ctx.tab_discards {
        let payload = json_str_kv("tab_id", &d.tab_id);
        let badge = if d.discarded {
            "<span class=\"sg-badge ok\">HIBERNATED</span>"
        } else {
            "<span class=\"sg-badge cyan\">ACTIVE</span>"
        };
        let _ = write!(
            html,
            "<tr data-filterable=\"{t} {u}\">\
             <td><div>{t}</div><code class=\"sg-muted\">{u}</code></td>\
             <td>{mem:.1}</td><td>{idle}</td><td>{badge}</td>\
             <td><button class=\"sg-btn\" data-api-action=\"/api/tabs/discard\" data-api-payload=\"{payload}\">{lbl}</button></td></tr>",
            t = HtmlEscaped(&d.title),
            u = HtmlEscaped(&d.url),
            mem = finite_f64(d.memory_mb),
            idle = d.idle_seconds,
            badge = badge,
            payload = HtmlEscaped(&payload),
            lbl = HtmlEscaped(discard_lbl),
        );
    }
    if ctx.tab_discards.is_empty() {
        html.push_str("<tr><td colspan=\"5\" class=\"sg-muted\">All open tabs are currently active.</td></tr>");
    }
    html.push_str("</tbody></table></div>");
    let export = serde_json::to_string(&ctx.tab_discards).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_system_body(ctx: &InternalPageContext, _is_fr: bool) -> (String, String, String) {
    let mut html = String::with_capacity(ctx.system_kv.len() * 160 + 64);
    html.push_str("<div class=\"sg-card\"><dl class=\"sg-kv\">");
    for (k, v) in &ctx.system_kv {
        let _ = write!(
            html,
            "<dt data-filterable=\"{k} {v}\">{k}</dt><dd data-filterable=\"{k} {v}\"><code>{v}</code></dd>",
            k = HtmlEscaped(k),
            v = HtmlEscaped(v),
        );
    }
    if ctx.system_kv.is_empty() {
        html.push_str("<dt class=\"sg-muted\">Status</dt><dd class=\"sg-muted\">No system diagnostic fields reported.</dd>");
    }
    html.push_str("</dl></div>");
    let export = serde_json::to_string(&ctx.system_kv).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_credits_body(_is_fr: bool) -> (String, String, String) {
    let components = [
        ("Singularity Browser", "MPL-2.0", "Pure-Rust OLED privacy shell, Vault, Mullvad WireGuard & Shield"),
        ("Chromium / CEF", "BSD-3-Clause", "Web rendering engine and sandboxing runtime"),
        ("serde / serde_json / toml", "MIT OR Apache-2.0", "Zero-copy Rust serialization"),
        ("RustCrypto (sha2, chacha20poly1305, argon2)", "MIT OR Apache-2.0", "Authenticated encryption and KDF primitives"),
        ("dalek-cryptography (ed25519-dalek, x25519-dalek)", "BSD-3-Clause", "Signed updates and WireGuard key exchange"),
        ("zip-rs", "MIT", "Pure-Rust ZIP/CRX archive extraction"),
    ];
    let mut html = String::with_capacity(components.len() * 256 + 64);
    html.push_str("<div class=\"sg-grid\">");
    let mut json_items = Vec::with_capacity(components.len());
    for (name, lic, desc) in components {
        let _ = write!(
            html,
            "<div class=\"sg-card\" data-filterable=\"{name} {lic} {desc}\">\
             <span class=\"sg-badge\">{lic}</span><h3 style=\"margin-top:8px\">{name}</h3>\
             <p class=\"sg-desc\">{desc}</p></div>",
            name = HtmlEscaped(name),
            lic = HtmlEscaped(lic),
            desc = HtmlEscaped(desc),
        );
        json_items.push(serde_json::json!({ "name": name, "license": lic, "description": desc }));
    }
    html.push_str("</div>");
    (html, serde_json::json!(json_items).to_string(), String::new())
}

fn render_omnibox_body(is_fr: bool) -> (String, String, String) {
    let lbl = tr(
        is_fr,
        "Tester une requête Omnibox (ex. !ddg rust, browser://gpu)",
        "Probe an Omnibox input (e.g. !ddg rust, browser://gpu)",
    );
    let html = format!(
        "<div class=\"sg-card\">\
         <div style=\"display:flex;gap:10px;margin-bottom:14px\">\
         <input id=\"omni-probe\" class=\"sg-input\" style=\"flex:1\" placeholder=\"{lbl}\">\
         <button id=\"omni-run\" class=\"sg-btn primary\" type=\"button\">Analyze</button>\
         </div><pre id=\"omni-out\" class=\"sg-muted\">Ready.</pre></div>",
        lbl = HtmlEscaped(lbl),
    );
    let script = r#"
const probeIn = document.getElementById("omni-probe");
const probeBtn = document.getElementById("omni-run");
const probeOut = document.getElementById("omni-out");
if (probeBtn && probeIn && probeOut) {
  probeBtn.addEventListener("click", async () => {
    const q = probeIn.value.trim();
    const res = await window.sgApi("/api/omnibox/suggest?q=" + encodeURIComponent(q), "GET");
    probeOut.textContent = res.text || JSON.stringify({ query: q, ok: res.ok }, null, 2);
  });
}
"#;
    (html, r#"{"tool":"omnibox-debugger"}"#.into(), script.into())
}

fn render_inspect_body(ctx: &InternalPageContext, _is_fr: bool) -> (String, String, String) {
    let mut html = String::with_capacity(ctx.inspect_targets.len() * 320 + 64);
    html.push_str("<div class=\"sg-grid\">");
    for t in &ctx.inspect_targets {
        let payload = json_str_kv("target_id", &t.id);
        let _ = write!(
            html,
            "<div class=\"sg-card\" data-filterable=\"{ty} {title} {url}\">\
             <span class=\"sg-badge cyan\">{ty}</span>\
             <h3 style=\"margin-top:8px\">{title}</h3>\
             <p class=\"sg-desc\"><code>{url}</code></p>\
             <button class=\"sg-btn primary\" style=\"margin-top:10px\" data-api-action=\"/api/devtools/inspect\" data-api-payload=\"{payload}\">Inspect</button>\
             </div>",
            ty = HtmlEscaped(&t.target_type),
            title = HtmlEscaped(&t.title),
            url = HtmlEscaped(&t.url),
            payload = HtmlEscaped(&payload),
        );
    }
    if ctx.inspect_targets.is_empty() {
        html.push_str("<div class=\"sg-card sg-muted\">No active inspectable DevTools targets.</div>");
    }
    html.push_str("</div>");
    let export = serde_json::to_string(&ctx.inspect_targets).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_performance_body(ctx: &InternalPageContext, _is_fr: bool) -> (String, String, String) {
    let m = &ctx.perf_metrics;
    let html = format!(
        "<div class=\"sg-grid\">\
         <div class=\"sg-card\"><span class=\"sg-badge ok\">FRAME PACING</span>\
         <h2 style=\"font-size:28px;margin-top:10px\">{fps:.1} FPS</h2>\
         <p class=\"sg-desc\">Target: {target} Hz · Frame time: {ft:.2} ms</p></div>\
         <div class=\"sg-card\"><span class=\"sg-badge cyan\">MEMORY RSS</span>\
         <h2 style=\"font-size:28px;margin-top:10px\">{rss:.1} MB</h2>\
         <p class=\"sg-desc\">Active tabs: {act} · Hibernated: {hib}</p></div>\
         <div class=\"sg-card\"><span class=\"sg-badge\">SHIELD BLOCKED</span>\
         <h2 style=\"font-size:28px;margin-top:10px\">{blk}</h2>\
         <p class=\"sg-desc\">Trackers & ads neutralized in current session</p></div>\
         </div>",
        fps = finite_f32(m.fps_current),
        target = m.fps_target,
        ft = finite_f32(m.frame_time_ms),
        rss = finite_f64(m.total_rss_mb),
        act = m.active_tabs,
        hib = m.hibernated_tabs,
        blk = m.shield_blocked_session,
    );
    let export = serde_json::to_string(m).unwrap_or_else(|_| "{}".into());
    (html, export, String::new())
}

fn render_logger_body(ctx: &InternalPageContext, _is_fr: bool) -> (String, String, String) {
    let mut html = String::with_capacity(ctx.log_entries.len() * 256 + 320);
    html.push_str(
        "<div style=\"margin-bottom:14px\">\
         <button class=\"sg-btn\" data-api-action=\"/api/shields/logger_toggle\" data-api-payload='{\"enabled\":true,\"clear\":true}'>Clear Log</button>\
         </div><div class=\"sg-table-wrap\"><table class=\"sg-table\"><thead><tr>\
         <th>Time</th><th>Level</th><th>Source</th><th>Target</th><th>Rule</th><th>Action</th>\
         </tr></thead><tbody>",
    );
    for l in &ctx.log_entries {
        let _ = write!(
            html,
            "<tr data-filterable=\"{lvl} {src} {tgt} {rule} {act}\">\
             <td><code>{ts}</code></td><td><span class=\"sg-badge\">{lvl}</span></td>\
             <td>{src}</td><td><code>{tgt}</code></td><td><code>{rule}</code></td><td>{act}</td></tr>",
            ts = HtmlEscaped(&l.timestamp),
            lvl = HtmlEscaped(&l.level),
            src = HtmlEscaped(&l.source),
            tgt = HtmlEscaped(&l.target),
            rule = HtmlEscaped(&l.rule),
            act = HtmlEscaped(&l.action),
        );
    }
    if ctx.log_entries.is_empty() {
        html.push_str("<tr><td colspan=\"6\" class=\"sg-muted\">No shield or network log entries recorded yet.</td></tr>");
    }
    html.push_str("</tbody></table></div>");
    let export = serde_json::to_string(&ctx.log_entries).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_diff_body(ctx: &InternalPageContext, is_fr: bool) -> (String, String, String) {
    let reset_lbl = tr(is_fr, "Réinitialiser", "Reset");
    let mut html = String::with_capacity(ctx.diff_entries.len() * 256 + 256);
    html.push_str(
        "<div class=\"sg-table-wrap\"><table class=\"sg-table\"><thead><tr>\
         <th>Setting Key</th><th>Default</th><th>Current Override</th><th>Action</th>\
         </tr></thead><tbody>",
    );
    for d in &ctx.diff_entries {
        let payload = json_str_kv("key", &d.key);
        let _ = write!(
            html,
            "<tr data-filterable=\"{k} {def} {cur}\">\
             <td><code>{k}</code></td><td class=\"sg-muted\"><code>{def}</code></td>\
             <td><code style=\"color:var(--gold)\">{cur}</code></td>\
             <td><button class=\"sg-btn\" data-api-action=\"/api/settings/reset_key\" data-api-payload=\"{payload}\">{lbl}</button></td></tr>",
            k = HtmlEscaped(&d.key),
            def = HtmlEscaped(&d.default_value),
            cur = HtmlEscaped(&d.current_value),
            payload = HtmlEscaped(&payload),
            lbl = HtmlEscaped(reset_lbl),
        );
    }
    if ctx.diff_entries.is_empty() {
        html.push_str("<tr><td colspan=\"4\" class=\"sg-muted\">All 2,165+ settings match hardened defaults.</td></tr>");
    }
    html.push_str("</tbody></table></div>");
    let export = serde_json::to_string(&ctx.diff_entries).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_apps_body(ctx: &InternalPageContext, is_fr: bool) -> (String, String, String) {
    let launch_lbl = tr(is_fr, "Lancer", "Launch");
    let remove_lbl = tr(is_fr, "Désinstaller", "Uninstall");
    let mut html = String::with_capacity(ctx.pwa_apps.len() * 384 + 64);
    html.push_str("<div class=\"sg-grid\">");
    for a in &ctx.pwa_apps {
        let id_payload = json_str_kv("id", &a.id);
        let kind_badge = if a.is_synthetic {
            "<span class=\"sg-badge cyan\">SITE APP</span>"
        } else {
            "<span class=\"sg-badge ok\">PWA MANIFEST</span>"
        };
        let _ = write!(
            html,
            "<div class=\"sg-card\" data-filterable=\"{name} {url} {id}\">\
             {kind_badge}<h3 style=\"margin-top:8px\">{name}</h3>\
             <p class=\"sg-desc\"><code>{url}</code></p>\
             <div style=\"margin-top:12px;display:flex;gap:8px\">\
             <button class=\"sg-btn primary\" data-api-action=\"/api/pwa/launch\" data-api-payload=\"{id_p}\">{launch_lbl}</button>\
             <button class=\"sg-btn danger\" data-api-action=\"/api/pwa/uninstall\" data-api-payload=\"{id_p}\">{remove_lbl}</button>\
             </div></div>",
            kind_badge = kind_badge,
            name = HtmlEscaped(&a.name),
            url = HtmlEscaped(&a.start_url),
            id = HtmlEscaped(&a.id),
            id_p = HtmlEscaped(&id_payload),
            launch_lbl = HtmlEscaped(launch_lbl),
            remove_lbl = HtmlEscaped(remove_lbl),
        );
    }
    if ctx.pwa_apps.is_empty() {
        html.push_str("<div class=\"sg-card sg-muted\">No Web Apps installed yet.</div>");
    }
    html.push_str("</div>");
    let export = serde_json::to_string(&ctx.pwa_apps).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_userscripts_body(ctx: &InternalPageContext, is_fr: bool) -> (String, String, String) {
    let mut html = String::with_capacity(ctx.userscripts.len() * 448 + 64);
    html.push_str("<div class=\"sg-grid\">");
    for s in &ctx.userscripts {
        let id_json = serde_json::to_string(&s.id).unwrap_or_else(|_| "\"\"".into());
        let toggle_p = format!("{{\"enabled\":{},\"id\":{}}}", !s.enabled, id_json);
        let del_p = format!("{{\"id\":{}}}", id_json);
        let toggle_lbl = if s.enabled {
            tr(is_fr, "Désactiver", "Disable")
        } else {
            tr(is_fr, "Activer", "Enable")
        };
        let risk_cls = if s.risk_level.eq_ignore_ascii_case("critical")
            || s.risk_level.eq_ignore_ascii_case("high")
        {
            "danger"
        } else if s.risk_level.eq_ignore_ascii_case("medium") {
            "warn"
        } else {
            "ok"
        };
        let risk_lbl = tr(is_fr, "RISQUE", "RISK");
        let remove_lbl = tr(is_fr, "Supprimer", "Remove");
        let matches_joined = s.matches.join(", ");
        let _ = write!(
            html,
            "<div class=\"sg-card\" data-filterable=\"{name} {matches} {risk}\">\
             <div style=\"display:flex;justify-content:space-between;gap:8px\">\
             <span class=\"sg-badge cyan\">v{ver}</span>\
             <span class=\"sg-badge {risk_cls}\">{risk_lbl}: {risk}</span></div>\
             <h3 style=\"margin-top:8px\">{name}</h3>\
             <p class=\"sg-desc\"><code style=\"word-break:break-all\">{matches}</code></p>\
             <div style=\"margin-top:12px;display:flex;gap:8px\">\
             <button class=\"sg-btn primary\" data-api-action=\"/api/userscripts/toggle\" data-api-payload=\"{toggle_p}\">{toggle_lbl}</button>\
             <button class=\"sg-btn danger\" data-api-action=\"/api/userscripts/delete\" data-api-payload=\"{del_p}\">{remove_lbl}</button>\
             </div></div>",
            name = HtmlEscaped(&s.name),
            ver = HtmlEscaped(&s.version),
            risk_lbl = HtmlEscaped(risk_lbl),
            risk = HtmlEscaped(&s.risk_level),
            risk_cls = risk_cls,
            matches = HtmlEscaped(&matches_joined),
            toggle_p = HtmlEscaped(&toggle_p),
            del_p = HtmlEscaped(&del_p),
            toggle_lbl = HtmlEscaped(toggle_lbl),
            remove_lbl = HtmlEscaped(remove_lbl),
        );
    }
    if ctx.userscripts.is_empty() {
        let empty_lbl = tr(
            is_fr,
            "Aucun userscript installé.",
            "No userscripts installed.",
        );
        let _ = write!(
            html,
            "<div class=\"sg-card sg-muted\">{}</div>",
            HtmlEscaped(empty_lbl)
        );
    }
    html.push_str("</div>");
    let export = serde_json::to_string(&ctx.userscripts).unwrap_or_else(|_| "[]".into());
    (html, export, String::new())
}

fn render_history_body(is_fr: bool) -> (String, String, String) {
    let brand_lbl = tr(is_fr, "Historique Singularity", "Singularity History");
    let all_hist_lbl = tr(is_fr, "Tout l'historique", "All history");
    let del_5m_lbl = tr(is_fr, "Supprimer les 5 dernières min", "Delete last 5 min");
    let del_15m_lbl = tr(is_fr, "Supprimer les 15 dernières min", "Delete last 15 min");
    let del_60m_lbl = tr(is_fr, "Dernière heure (60 min)", "Last hour (60 min)");
    let del_1440m_lbl = tr(is_fr, "Dernières 24 heures (1440 min)", "Last 24 hours (1440 min)");
    let del_10080m_lbl = tr(is_fr, "7 derniers jours (10080 min)", "Last 7 days (10080 min)");
    let clear_data_lbl = tr(is_fr, "Supprimer les données de navigation", "Clear browsing data");
    let search_ph = tr(is_fr, "Rechercher par mot-clé ou site...", "Search by keyword or site...");
    let del_filtered_lbl = tr(is_fr, "Supprimer les résultats filtrés", "Delete filtered results");
    let loading_lbl = tr(is_fr, "Chargement de l'historique...", "Loading browsing history...");
    let del_sel_lbl = tr(is_fr, "Supprimer la sélection", "Delete selected");
    let sel_all_lbl = tr(is_fr, "Tout sélectionner", "Select all");
    let cancel_lbl = tr(is_fr, "Annuler", "Cancel");
    let confirm_lbl = tr(is_fr, "Confirmer", "Confirm");

    let mut html = String::from(
        r#"<style>
.sg-hist-layout {
  display: grid;
  grid-template-columns: 248px minmax(0, 1fr);
  gap: 24px;
  align-items: start;
}
.sg-hist-sidebar {
  position: sticky;
  top: 20px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 16px 12px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.sg-hist-brand {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 4px 10px 12px;
  margin-bottom: 4px;
  border-bottom: 1px solid var(--border);
  font-size: 14.5px;
  font-weight: 700;
  letter-spacing: -0.01em;
  color: var(--text);
}
.sg-hist-brand svg { color: var(--gold); flex: 0 0 auto; }
.sg-hist-nav-btn {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 9px 11px;
  border-radius: 10px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--text);
  font-size: 13px;
  font-weight: 600;
  text-align: left;
  cursor: pointer;
  transition: background 130ms ease, border-color 130ms ease, color 130ms ease;
}
.sg-hist-nav-btn .sg-hist-nav-l {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
}
.sg-hist-nav-btn svg { flex: 0 0 auto; color: var(--muted); }
.sg-hist-nav-btn:hover {
  background: var(--surface-hover);
  border-color: var(--border);
}
.sg-hist-nav-btn.is-active {
  background: rgba(240, 178, 84, 0.13);
  border-color: rgba(240, 178, 84, 0.34);
  color: var(--gold);
}
.sg-hist-nav-btn.is-active svg { color: var(--gold); }
.sg-hist-nav-btn.is-danger { color: var(--danger); }
.sg-hist-nav-btn.is-danger svg { color: var(--danger); }
.sg-hist-nav-btn.is-danger:hover {
  background: rgba(239, 68, 68, 0.12);
  border-color: rgba(239, 68, 68, 0.38);
}
.sg-hist-sep {
  height: 1px;
  background: var(--border);
  margin: 6px 8px;
}
.sg-hist-pill {
  font-size: 11px;
  font-weight: 700;
  color: var(--muted);
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 2px 8px;
  font-variant-numeric: tabular-nums;
}
.sg-hist-main {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 18px;
}
.sg-hist-topbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: center;
  gap: 10px;
  padding: 12px 14px;
  border-radius: 14px;
  background: var(--surface);
  border: 1px solid var(--border);
}
.sg-hist-search-wrap {
  position: relative;
  flex: 1 1 320px;
  max-width: 560px;
  display: flex;
  align-items: center;
}
.sg-hist-search-icon {
  position: absolute;
  left: 13px;
  width: 16px;
  height: 16px;
  color: var(--muted);
  pointer-events: none;
}
.sg-hist-search {
  width: 100%;
  background: var(--bg);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 9px 34px 9px 38px;
  font-size: 13.5px;
  outline: none;
  transition: border-color 140ms ease;
}
.sg-hist-search:focus { border-color: var(--gold); }
.sg-hist-search-clear {
  position: absolute;
  right: 9px;
  width: 22px;
  height: 22px;
  border-radius: 999px;
  border: none;
  background: var(--surface-hover);
  color: var(--muted);
  cursor: pointer;
  display: none;
  align-items: center;
  justify-content: center;
  font-size: 14px;
  line-height: 1;
}
.sg-hist-search-clear.is-visible { display: inline-flex; }
.sg-hist-search-clear:hover { color: var(--text); }
.sg-hist-groups {
  display: flex;
  flex-direction: column;
  gap: 16px;
  padding-bottom: 72px;
}
.sg-hist-day {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  overflow: hidden;
}
.sg-hist-day-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 13px 16px;
  border-bottom: 1px solid var(--border);
  background: rgba(255, 255, 255, 0.015);
}
.sg-hist-day-title {
  font-size: 14px;
  font-weight: 700;
  color: var(--text);
  letter-spacing: -0.01em;
}
.sg-hist-day-count {
  font-size: 11.5px;
  font-weight: 600;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}
.sg-hist-list {
  display: flex;
  flex-direction: column;
}
.sg-hist-row {
  display: grid;
  grid-template-columns: 22px 50px 24px minmax(0, 1fr) auto auto;
  align-items: center;
  gap: 12px;
  padding: 10px 16px;
  border-bottom: 1px solid var(--border);
  transition: background 120ms ease;
}
.sg-hist-row:last-child { border-bottom: none; }
.sg-hist-row:hover { background: var(--surface-hover); }
.sg-hist-row.is-selected {
  background: rgba(240, 178, 84, 0.10);
}
.sg-hist-cb {
  width: 16px;
  height: 16px;
  margin: 0;
  accent-color: var(--gold);
  cursor: pointer;
}
.sg-hist-time {
  font-size: 12px;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
  font-family: "SF Mono", "Cascadia Code", Consolas, ui-monospace, monospace;
}
.sg-hist-fav {
  width: 22px;
  height: 22px;
  border-radius: 6px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  overflow: hidden;
  border: 1px solid var(--border);
  background: var(--bg);
  color: var(--gold);
  flex: 0 0 22px;
}
.sg-hist-fav img {
  width: 16px;
  height: 16px;
  object-fit: contain;
  display: block;
}
.sg-hist-title-cell {
  min-width: 0;
  display: flex;
  align-items: baseline;
  gap: 8px;
  overflow: hidden;
}
.sg-hist-link {
  color: var(--text);
  font-size: 13.5px;
  font-weight: 550;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 100%;
}
.sg-hist-link:hover { color: var(--gold); text-decoration: underline; }
.sg-hist-domain {
  font-size: 12px;
  color: var(--muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 240px;
}
.sg-hist-row-actions {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}
.sg-hist-row-del,
.sg-hist-row-del-site {
  width: 26px;
  height: 26px;
  border-radius: 7px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--muted);
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  opacity: 0.35;
  transition: opacity 120ms ease, color 120ms ease, background 120ms ease, border-color 120ms ease;
}
.sg-hist-row:hover .sg-hist-row-del,
.sg-hist-row-del:focus-visible,
.sg-hist-row:hover .sg-hist-row-del-site,
.sg-hist-row-del-site:focus-visible { opacity: 1; }
.sg-hist-row-del:hover,
.sg-hist-row-del-site:hover {
  color: var(--danger);
  background: rgba(239, 68, 68, 0.14);
  border-color: rgba(239, 68, 68, 0.36);
}
.sg-hist-empty {
  text-align: center;
  padding: 52px 24px;
  border-radius: 14px;
  background: var(--surface);
  border: 1px dashed var(--border);
  color: var(--muted);
}
.sg-hist-empty strong {
  display: block;
  color: var(--text);
  font-size: 15px;
  margin-bottom: 6px;
}
.sg-hist-more-wrap {
  display: flex;
  justify-content: center;
  padding-top: 6px;
}
.sg-hist-floatbar {
  position: fixed;
  left: 50%;
  bottom: 24px;
  transform: translateX(-50%);
  display: none;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  padding: 10px 16px;
  border-radius: 14px;
  background: var(--surface);
  border: 1px solid var(--gold);
  box-shadow: 0 14px 36px rgba(0, 0, 0, 0.72);
  z-index: 80;
  max-width: calc(100vw - 32px);
}
.sg-hist-floatbar.is-visible { display: flex; }
.sg-hist-float-count {
  font-size: 13px;
  font-weight: 700;
  color: var(--gold);
  font-variant-numeric: tabular-nums;
  padding-right: 4px;
}
.sg-hist-float-sep { color: var(--muted); }
.sg-hist-modal-bg {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.76);
  display: none;
  align-items: center;
  justify-content: center;
  padding: 20px;
  z-index: 95;
}
.sg-hist-modal-bg.is-open { display: flex; }
.sg-hist-modal {
  width: 100%;
  max-width: 440px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 22px;
  box-shadow: 0 20px 54px rgba(0, 0, 0, 0.85);
}
.sg-hist-modal h3 { margin: 0 0 8px; font-size: 16px; color: var(--text); }
.sg-hist-modal p { margin: 0 0 18px; font-size: 13px; color: var(--muted); line-height: 1.5; }
.sg-hist-modal-actions { display: flex; justify-content: flex-end; gap: 10px; }
@media (max-width: 820px) {
  .sg-hist-layout { grid-template-columns: 1fr; }
  .sg-hist-sidebar { position: static; }
  .sg-hist-row {
    grid-template-columns: 20px 44px 22px minmax(0, 1fr) auto;
  }
  .sg-hist-domain { display: none; }
}
</style>
"#,
    );

    html.push_str(&format!(
        r#"<div class="sg-hist-layout">
  <aside class="sg-hist-sidebar" aria-label="{brand_lbl}">
    <div class="sg-hist-brand">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline>
      </svg>
      <span>{brand_lbl}</span>
    </div>
    <button id="sg-hist-nav-all" class="sg-hist-nav-btn is-active" type="button">
      <span class="sg-hist-nav-l">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <line x1="8" y1="6" x2="21" y2="6"></line><line x1="8" y1="12" x2="21" y2="12"></line><line x1="8" y1="18" x2="21" y2="18"></line>
          <line x1="3" y1="6" x2="3.01" y2="6"></line><line x1="3" y1="12" x2="3.01" y2="12"></line><line x1="3" y1="18" x2="3.01" y2="18"></line>
        </svg>
        <span>{all_hist_lbl}</span>
      </span>
      <span id="sg-hist-total-pill" class="sg-hist-pill">0</span>
    </button>
    <div class="sg-hist-sep"></div>
    <button id="sg-hist-del-5m" class="sg-hist-nav-btn" type="button" data-hist-purge-mins="5">
      <span class="sg-hist-nav-l">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <polyline points="1 4 1 10 7 10"></polyline><path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10"></path>
        </svg>
        <span>{del_5m_lbl}</span>
      </span>
    </button>
    <button id="sg-hist-del-15m" class="sg-hist-nav-btn" type="button" data-hist-purge-mins="15">
      <span class="sg-hist-nav-l">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <polyline points="1 4 1 10 7 10"></polyline><path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10"></path>
        </svg>
        <span>{del_15m_lbl}</span>
      </span>
    </button>
    <button id="sg-hist-del-60m" class="sg-hist-nav-btn" type="button" data-hist-purge-mins="60">
      <span class="sg-hist-nav-l">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline>
        </svg>
        <span>{del_60m_lbl}</span>
      </span>
    </button>
    <button id="sg-hist-del-1440m" class="sg-hist-nav-btn" type="button" data-hist-purge-mins="1440">
      <span class="sg-hist-nav-l">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline>
        </svg>
        <span>{del_1440m_lbl}</span>
      </span>
    </button>
    <button id="sg-hist-del-10080m" class="sg-hist-nav-btn" type="button" data-hist-purge-mins="10080">
      <span class="sg-hist-nav-l">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <rect x="3" y="4" width="18" height="18" rx="2" ry="2"></rect><line x1="16" y1="2" x2="16" y2="6"></line><line x1="8" y1="2" x2="8" y2="6"></line><line x1="3" y1="10" x2="21" y2="10"></line>
        </svg>
        <span>{del_10080m_lbl}</span>
      </span>
    </button>
    <div class="sg-hist-sep"></div>
    <button id="sg-hist-clear-all" class="sg-hist-nav-btn is-danger" type="button">
      <span class="sg-hist-nav-l">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <polyline points="3 6 5 6 21 6"></polyline><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"></path>
          <path d="M10 11v6"></path><path d="M14 11v6"></path>
        </svg>
        <span>{clear_data_lbl}</span>
      </span>
    </button>
  </aside>

  <section class="sg-hist-main">
    <div class="sg-hist-topbar">
      <div class="sg-hist-search-wrap">
        <svg class="sg-hist-search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line>
        </svg>
        <input id="sg-hist-search" class="sg-hist-search" type="search" placeholder="{search_ph}" autocomplete="off">
        <button id="sg-hist-search-clear" class="sg-hist-search-clear" type="button" aria-label="Clear">&times;</button>
      </div>
      <button id="sg-hist-del-filtered" class="sg-btn danger" type="button" disabled>{del_filtered_lbl}</button>
    </div>

    <div id="sg-hist-root" class="sg-hist-groups">
      <div class="sg-hist-empty">{loading_lbl}</div>
    </div>
  </section>
</div>

<div id="sg-hist-floatbar" class="sg-hist-floatbar" role="region" aria-live="polite">
  <span id="sg-hist-float-count" class="sg-hist-float-count">0</span>
  <span class="sg-hist-float-sep" aria-hidden="true">&mdash;</span>
  <button id="sg-hist-float-delete" class="sg-btn danger" type="button">{del_sel_lbl}</button>
  <button id="sg-hist-float-select-all" class="sg-btn" type="button">{sel_all_lbl}</button>
  <button id="sg-hist-float-cancel" class="sg-btn" type="button">{cancel_lbl}</button>
</div>

<div id="sg-hist-modal-bg" class="sg-hist-modal-bg" role="dialog" aria-modal="true" aria-labelledby="sg-hist-modal-title">
  <div class="sg-hist-modal">
    <h3 id="sg-hist-modal-title"></h3>
    <p id="sg-hist-modal-desc"></p>
    <div class="sg-hist-modal-actions">
      <button id="sg-hist-modal-cancel" class="sg-btn" type="button">{cancel_lbl}</button>
      <button id="sg-hist-modal-confirm" class="sg-btn danger" type="button">{confirm_lbl}</button>
    </div>
  </div>
</div>"#,
        brand_lbl = html_escape(brand_lbl),
        all_hist_lbl = html_escape(all_hist_lbl),
        del_5m_lbl = html_escape(del_5m_lbl),
        del_15m_lbl = html_escape(del_15m_lbl),
        del_60m_lbl = html_escape(del_60m_lbl),
        del_1440m_lbl = html_escape(del_1440m_lbl),
        del_10080m_lbl = html_escape(del_10080m_lbl),
        clear_data_lbl = html_escape(clear_data_lbl),
        search_ph = html_escape(search_ph),
        del_filtered_lbl = html_escape(del_filtered_lbl),
        loading_lbl = html_escape(loading_lbl),
        del_sel_lbl = html_escape(del_sel_lbl),
        sel_all_lbl = html_escape(sel_all_lbl),
        cancel_lbl = html_escape(cancel_lbl),
        confirm_lbl = html_escape(confirm_lbl),
    ));

    let mut script = String::from(if is_fr {
        "const SG_HIST_IS_FR = true;\n"
    } else {
        "const SG_HIST_IS_FR = false;\n"
    });
    script.push_str(
        r##"(function() {
  const IS_FR = SG_HIST_IS_FR;
  const T = IS_FR ? {
    today: "Aujourd'hui",
    yesterday: "Hier",
    emptyTitle: "Aucun historique",
    emptySub: "Les pages que vous visitez apparaîtront ici, groupées par jour.",
    noMatchTitle: "Aucun résultat",
    noMatchSub: "Aucune entrée d'historique ne correspond à votre recherche.",
    selectedSingular: "sélectionné",
    selectedPlural: "sélectionnés",
    visitSingular: "visite",
    visitPlural: "visites",
    loadMore: "Charger plus",
    deleteItem: "Supprimer cette entrée",
    selectItem: "Sélectionner",
    deletedToast: "entrée(s) supprimée(s)",
    clearedToast: "Données de navigation supprimées",
    purged5m: "Historique des 5 dernières minutes supprimé",
    purged15m: "Historique des 15 dernières minutes supprimé",
    purged60m: "Historique de la dernière heure supprimé",
    purged1440m: "Historique des dernières 24 heures supprimé",
    purged10080m: "Historique des 7 derniers jours supprimé",
    deleteSite: "Supprimer tout de ce site",
    purgedSite: "Historique supprimé pour {domain}",
    confirmDeleteSiteTitle: "Supprimer tout de ce site ?",
    confirmDeleteSiteDesc: "Toutes les entrées d'historique enregistrées pour {domain} seront définitivement supprimées.",
    confirmClearTitle: "Supprimer les données de navigation ?",
    confirmClearDesc: "Tout l'historique local de navigation sera définitivement effacé.",
    confirmFilteredTitle: "Supprimer les résultats filtrés ?",
    confirmFilteredDesc: "Toutes les entrées affichées correspondant à la recherche actuelle seront supprimées de l'historique.",
    deleteFilteredBase: "Supprimer les résultats filtrés",
  } : {
    today: "Today",
    yesterday: "Yesterday",
    emptyTitle: "No browsing history",
    emptySub: "Pages you visit will appear here, grouped by full date.",
    noMatchTitle: "No matching history",
    noMatchSub: "Try another keyword, title, or site domain.",
    selectedSingular: "selected",
    selectedPlural: "selected",
    visitSingular: "visit",
    visitPlural: "visits",
    loadMore: "Load more",
    deleteItem: "Delete this entry",
    selectItem: "Select",
    deletedToast: "entry(ies) removed",
    clearedToast: "Browsing data cleared",
    purged5m: "Deleted last 5 minutes of history",
    purged15m: "Deleted last 15 minutes of history",
    purged60m: "Deleted last hour of history",
    purged1440m: "Deleted last 24 hours of history",
    purged10080m: "Deleted last 7 days of history",
    deleteSite: "Delete all from this site",
    purgedSite: "Deleted history for {domain}",
    confirmDeleteSiteTitle: "Delete all from this site?",
    confirmDeleteSiteDesc: "All recorded browsing history entries for {domain} will be permanently removed.",
    confirmClearTitle: "Clear browsing data?",
    confirmClearDesc: "All local browsing history entries will be permanently removed.",
    confirmFilteredTitle: "Delete filtered results?",
    confirmFilteredDesc: "All currently displayed entries matching your search query will be deleted from history.",
    deleteFilteredBase: "Delete filtered results",
  };

  const rootEl = document.getElementById("sg-hist-root");
  const searchEl = document.getElementById("sg-hist-search");
  const searchClearEl = document.getElementById("sg-hist-search-clear");
  const headerFilterEl = document.getElementById("sg-filter");
  const totalPillEl = document.getElementById("sg-hist-total-pill");
  const delFilteredBtn = document.getElementById("sg-hist-del-filtered");
  const navAllBtn = document.getElementById("sg-hist-nav-all");
  const del5mBtn = document.getElementById("sg-hist-del-5m");
  const del15mBtn = document.getElementById("sg-hist-del-15m");
  const del60mBtn = document.getElementById("sg-hist-del-60m");
  const del1440mBtn = document.getElementById("sg-hist-del-1440m");
  const del10080mBtn = document.getElementById("sg-hist-del-10080m");
  const clearAllBtn = document.getElementById("sg-hist-clear-all");
  const floatBarEl = document.getElementById("sg-hist-floatbar");
  const floatCountEl = document.getElementById("sg-hist-float-count");
  const floatDeleteBtn = document.getElementById("sg-hist-float-delete");
  const floatSelectAllBtn = document.getElementById("sg-hist-float-select-all");
  const floatCancelBtn = document.getElementById("sg-hist-float-cancel");
  const modalBgEl = document.getElementById("sg-hist-modal-bg");
  const modalTitleEl = document.getElementById("sg-hist-modal-title");
  const modalDescEl = document.getElementById("sg-hist-modal-desc");
  const modalCancelBtn = document.getElementById("sg-hist-modal-cancel");
  const modalConfirmBtn = document.getElementById("sg-hist-modal-confirm");
  if (!rootEl) return;

  const PAGE_SIZE = 200;
  let items = [];
  let totalMatches = 0;
  let hasMore = false;
  let searchQuery = "";
  let searchDebounce = null;
  let fetchSeq = 0;
  let lastCheckedIdx = -1;
  let pendingConfirmAction = null;
  const selectedKeys = new Set();

  function itemKey(it) {
    return String(it.visit_id != null ? it.visit_id : (it.url + "@" + (it.visit_time_unix || 0)));
  }

  function toMillis(ts) {
    const n = Number(ts);
    if (!Number.isFinite(n) || n <= 0) return Date.now();
    return n < 1e12 ? n * 1000 : n;
  }

  let fullDayFmt = null;
  try {
    fullDayFmt = new Intl.DateTimeFormat(IS_FR ? "fr-FR" : "en-US", {
      weekday: "long",
      day: "numeric",
      month: "long",
      year: "numeric",
    });
  } catch (_) {
    fullDayFmt = null;
  }
  const dayHeaderCache = new Map();
  let cachedTodayStart = -1;

  function formatFullDayHeader(ts, todayStart, yestStart) {
    const d = new Date(toMillis(ts));
    const dayStart = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
    const cached = dayHeaderCache.get(dayStart);
    if (cached) return cached;
    let fullDate = "";
    try {
      fullDate = fullDayFmt ? fullDayFmt.format(d) : d.toISOString().slice(0, 10);
    } catch (_) {
      fullDate = d.toISOString().slice(0, 10);
    }
    let label;
    if (dayStart === todayStart) {
      label = T.today + " — " + fullDate;
    } else if (dayStart === yestStart) {
      label = T.yesterday + " — " + fullDate;
    } else {
      label = fullDate ? (fullDate.charAt(0).toUpperCase() + fullDate.slice(1)) : "";
    }
    const info = { key: String(dayStart), sortTs: dayStart, label };
    dayHeaderCache.set(dayStart, info);
    return info;
  }

  function formatHHMM(ts) {
    const d = new Date(toMillis(ts));
    const hh = String(d.getHours()).padStart(2, "0");
    const mm = String(d.getMinutes()).padStart(2, "0");
    return hh + ":" + mm;
  }

  function domainFromItem(it) {
    if (it && typeof it.domain === "string" && it.domain.trim()) {
      return it.domain.trim();
    }
    try {
      return new URL(it.url || "").hostname.replace(/^www\./i, "");
    } catch (_) {
      return "";
    }
  }

  function isSafeHttpUrl(raw) {
    return typeof raw === "string" && /^https?:\/\//i.test(raw.trim());
  }

  function isSafeLocalFavicon(raw) {
    if (typeof raw !== "string") return false;
    const t = raw.trim();
    return t.startsWith("data:image/") || (t.startsWith("/") && !t.startsWith("//"));
  }

  function accentColorForDomain(dom) {
    const palette = ["#F0B254", "#38D9F5", "#B975FF", "#22C55E", "#F59E0B", "#EC4899"];
    let h = 0;
    for (let i = 0; i < dom.length; i += 1) {
      h = ((h << 5) - h + dom.charCodeAt(i)) | 0;
    }
    return palette[Math.abs(h) % palette.length];
  }

  function buildFaviconBadge(it, dom) {
    const wrap = document.createElement("span");
    wrap.className = "sg-hist-fav";
    const initial = (dom || it.title || "?").trim().charAt(0).toUpperCase() || "?";
    const accent = accentColorForDomain(dom || initial);
    const showInitial = () => {
      wrap.textContent = initial;
      wrap.style.color = accent;
    };
    if (isSafeLocalFavicon(it.favicon_url)) {
      const img = document.createElement("img");
      img.alt = "";
      img.src = it.favicon_url.trim();
      img.addEventListener("error", showInitial, { once: true });
      wrap.appendChild(img);
    } else {
      showInitial();
    }
    return wrap;
  }

  function updateSelectionUi(skipRows) {
    const count = selectedKeys.size;
    if (floatBarEl) {
      floatBarEl.classList.toggle("is-visible", count >= 1);
    }
    if (floatCountEl) {
      const word = count === 1 ? T.selectedSingular : T.selectedPlural;
      floatCountEl.textContent = count + " " + word;
    }
    if (!skipRows) {
      rootEl.querySelectorAll(".sg-hist-row").forEach((row) => {
        const key = row.getAttribute("data-hist-key") || "";
        const checked = selectedKeys.has(key);
        row.classList.toggle("is-selected", checked);
        const cb = row.querySelector(".sg-hist-cb");
        if (cb && cb.checked !== checked) cb.checked = checked;
      });
    }
  }

  function updateTopControls() {
    if (totalPillEl) totalPillEl.textContent = String(totalMatches || items.length);
    if (searchClearEl) {
      searchClearEl.classList.toggle("is-visible", searchQuery.trim().length > 0);
    }
    if (delFilteredBtn) {
      const hasFiltered = items.length > 0 && searchQuery.trim().length > 0;
      delFilteredBtn.disabled = !hasFiltered;
      delFilteredBtn.textContent = hasFiltered
        ? (T.deleteFilteredBase + " (" + items.length + ")")
        : T.deleteFilteredBase;
    }
  }

  function render() {
    const validKeys = new Set(items.map(itemKey));
    for (const k of Array.from(selectedKeys)) {
      if (!validKeys.has(k)) selectedKeys.delete(k);
    }
    updateTopControls();

    if (items.length === 0) {
      const empty = document.createElement("div");
      empty.className = "sg-hist-empty";
      const h = document.createElement("strong");
      h.textContent = searchQuery.trim() ? T.noMatchTitle : T.emptyTitle;
      const p = document.createElement("span");
      p.textContent = searchQuery.trim() ? T.noMatchSub : T.emptySub;
      empty.appendChild(h);
      empty.appendChild(p);
      rootEl.replaceChildren(empty);
      updateSelectionUi(true);
      return;
    }

    const now = new Date();
    const todayStart = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
    if (todayStart !== cachedTodayStart) {
      dayHeaderCache.clear();
      cachedTodayStart = todayStart;
    }
    const yestStart = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1).getTime();

    const groupsMap = new Map();
    items.forEach((it, idx) => {
      const g = formatFullDayHeader(it.visit_time_unix, todayStart, yestStart);
      if (!groupsMap.has(g.key)) {
        groupsMap.set(g.key, { label: g.label, sortTs: g.sortTs, rows: [] });
      }
      groupsMap.get(g.key).rows.push({ it, idx });
    });

    const frag = document.createDocumentFragment();
    const groups = Array.from(groupsMap.values()).sort((a, b) => b.sortTs - a.sortTs);
    groups.forEach((group) => {
      const card = document.createElement("section");
      card.className = "sg-hist-day";

      const head = document.createElement("div");
      head.className = "sg-hist-day-head";
      const titleEl = document.createElement("span");
      titleEl.className = "sg-hist-day-title";
      titleEl.textContent = group.label;
      const cntEl = document.createElement("span");
      cntEl.className = "sg-hist-day-count";
      const vWord = group.rows.length === 1 ? T.visitSingular : T.visitPlural;
      cntEl.textContent = group.rows.length + " " + vWord;
      head.appendChild(titleEl);
      head.appendChild(cntEl);
      card.appendChild(head);

      const listEl = document.createElement("div");
      listEl.className = "sg-hist-list";

      group.rows.forEach(({ it, idx }) => {
        const key = itemKey(it);
        const dom = domainFromItem(it);
        const isSelected = selectedKeys.has(key);
        const row = document.createElement("div");
        row.className = "sg-hist-row" + (isSelected ? " is-selected" : "");
        row.setAttribute("data-hist-key", key);
        row.setAttribute("data-hist-idx", String(idx));

        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.className = "sg-hist-cb";
        cb.checked = isSelected;
        cb.setAttribute("data-hist-check", key);
        cb.setAttribute("data-hist-idx", String(idx));
        cb.setAttribute("aria-label", T.selectItem + " " + (it.title || it.url || ""));
        row.appendChild(cb);

        const timeEl = document.createElement("span");
        timeEl.className = "sg-hist-time";
        timeEl.textContent = formatHHMM(it.visit_time_unix);
        row.appendChild(timeEl);

        row.appendChild(buildFaviconBadge(it, dom));

        const titleCell = document.createElement("div");
        titleCell.className = "sg-hist-title-cell";
        const displayTitle = (it.title && it.title.trim()) ? it.title.trim() : (dom || it.url || "");
        if (isSafeHttpUrl(it.url)) {
          const link = document.createElement("a");
          link.className = "sg-hist-link";
          link.href = it.url.trim();
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          link.textContent = displayTitle;
          link.title = it.url;
          titleCell.appendChild(link);
        } else {
          const span = document.createElement("span");
          span.className = "sg-hist-link";
          span.textContent = displayTitle;
          span.title = it.url || "";
          titleCell.appendChild(span);
        }
        row.appendChild(titleCell);

        const domEl = document.createElement("span");
        domEl.className = "sg-hist-domain";
        domEl.textContent = dom;
        domEl.title = it.url || dom;
        row.appendChild(domEl);

        const actionsEl = document.createElement("div");
        actionsEl.className = "sg-hist-row-actions";

        if (dom) {
          const siteDelBtn = document.createElement("button");
          siteDelBtn.type = "button";
          siteDelBtn.className = "sg-hist-row-del-site";
          siteDelBtn.setAttribute("data-hist-del-site", dom);
          const siteLbl = T.deleteSite + " (" + dom + ")";
          siteDelBtn.setAttribute("aria-label", siteLbl);
          siteDelBtn.title = siteLbl;
          const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
          svg.setAttribute("width", "13");
          svg.setAttribute("height", "13");
          svg.setAttribute("viewBox", "0 0 24 24");
          svg.setAttribute("fill", "none");
          svg.setAttribute("stroke", "currentColor");
          svg.setAttribute("stroke-width", "2");
          svg.setAttribute("stroke-linecap", "round");
          svg.setAttribute("stroke-linejoin", "round");
          svg.setAttribute("aria-hidden", "true");
          const c = document.createElementNS("http://www.w3.org/2000/svg", "circle");
          c.setAttribute("cx", "12");
          c.setAttribute("cy", "12");
          c.setAttribute("r", "10");
          const l = document.createElementNS("http://www.w3.org/2000/svg", "line");
          l.setAttribute("x1", "4.93");
          l.setAttribute("y1", "4.93");
          l.setAttribute("x2", "19.07");
          l.setAttribute("y2", "19.07");
          svg.appendChild(c);
          svg.appendChild(l);
          siteDelBtn.appendChild(svg);
          actionsEl.appendChild(siteDelBtn);
        }

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "sg-hist-row-del";
        delBtn.setAttribute("data-hist-del-one", key);
        delBtn.setAttribute("aria-label", T.deleteItem);
        delBtn.title = T.deleteItem;
        delBtn.textContent = "×";
        actionsEl.appendChild(delBtn);
        row.appendChild(actionsEl);

        listEl.appendChild(row);
      });

      card.appendChild(listEl);
      frag.appendChild(card);
    });

    if (hasMore) {
      const moreWrap = document.createElement("div");
      moreWrap.className = "sg-hist-more-wrap";
      const moreBtn = document.createElement("button");
      moreBtn.type = "button";
      moreBtn.className = "sg-btn";
      moreBtn.setAttribute("data-hist-load-more", "1");
      moreBtn.textContent = T.loadMore;
      moreWrap.appendChild(moreBtn);
      frag.appendChild(moreWrap);
    }

    rootEl.replaceChildren(frag);
    updateSelectionUi(true);
  }

  async function loadHistory(append) {
    const seq = ++fetchSeq;
    const offset = append ? items.length : 0;
    const qs = new URLSearchParams();
    if (searchQuery.trim()) qs.set("q", searchQuery.trim());
    qs.set("limit", String(PAGE_SIZE));
    qs.set("offset", String(offset));
    const res = await sgInternalApi("GET", "/api/history/query?" + qs.toString(), undefined, { quiet: true });
    if (seq !== fetchSeq) return;
    if (res && res.ok && res.data && typeof res.data === "object") {
      const batch = Array.isArray(res.data.items) ? res.data.items : [];
      items = append ? items.concat(batch) : batch;
      totalMatches = Number(res.data.total_matches != null ? res.data.total_matches : items.length);
      hasMore = Boolean(res.data.has_more);
      if (SG_DATA && typeof SG_DATA === "object") {
        SG_DATA.items = items;
      }
      render();
    } else if (!append) {
      items = [];
      totalMatches = 0;
      hasMore = false;
      render();
    }
  }

  async function deleteBatchEntries(targetItems) {
    if (!targetItems || targetItems.length === 0) return;
    const urlsSet = new Set();
    const visitIds = [];
    targetItems.forEach((it) => {
      if (it.url) urlsSet.add(String(it.url));
      if (typeof it.visit_id === "number" && Number.isFinite(it.visit_id)) {
        visitIds.push(it.visit_id);
      }
    });
    const payload = {
      urls: Array.from(urlsSet),
      visit_ids: visitIds,
    };
    const res = await sgInternalApi("POST", "/api/history/delete_batch", payload);
    if (res && res.ok) {
      const removed = (res.data && typeof res.data.removed === "number") ? res.data.removed : targetItems.length;
      selectedKeys.clear();
      lastCheckedIdx = -1;
      showToast(removed + " " + T.deletedToast);
      await loadHistory(false);
    }
  }

  function purgeToastForMinutes(minutes) {
    if (minutes === 5) return T.purged5m;
    if (minutes === 15) return T.purged15m;
    if (minutes === 60) return T.purged60m;
    if (minutes === 1440) return T.purged1440m;
    if (minutes === 10080) return T.purged10080m;
    return T.clearedToast;
  }

  async function purgeLastMinutes(minutes) {
    const nowUnix = Math.floor(Date.now() / 1000);
    const cutoffUnix = Math.max(0, nowUnix - minutes * 60);
    let res = await sgInternalApi("POST", "/api/history/delete_range", {
      minutes,
    });
    if (res && !res.ok && res.status === 404) {
      res = await sgInternalApi("POST", "/api/history/delete", {
        since_unix: cutoffUnix,
        until_unix: nowUnix + 60,
      });
    }
    if (res && res.ok) {
      selectedKeys.clear();
      lastCheckedIdx = -1;
      showToast(purgeToastForMinutes(minutes));
      await loadHistory(false);
    }
  }

  async function deleteSiteHistory(domain) {
    const dom = String(domain || "").trim();
    if (!dom) return;
    const res = await sgInternalApi("POST", "/api/history/delete", {
      domain: dom,
    });
    if (res && res.ok) {
      const removed = (res.data && typeof res.data.removed === "number") ? res.data.removed : 0;
      selectedKeys.clear();
      lastCheckedIdx = -1;
      showToast(T.purgedSite.replace("{domain}", dom) + (removed > 0 ? (" (" + removed + ")") : ""));
      await loadHistory(false);
    }
  }

  function openConfirmModal(title, desc, onConfirm) {
    if (!modalBgEl || !modalTitleEl || !modalDescEl) return;
    modalTitleEl.textContent = title;
    modalDescEl.textContent = desc;
    pendingConfirmAction = onConfirm;
    modalBgEl.classList.add("is-open");
  }

  function closeConfirmModal() {
    if (!modalBgEl) return;
    modalBgEl.classList.remove("is-open");
    pendingConfirmAction = null;
  }

  rootEl.addEventListener("click", async (ev) => {
    const targetEl = ev.target && ev.target.closest ? ev.target : (ev.target && ev.target.parentElement ? ev.target.parentElement : null);
    if (!targetEl) return;
    const moreBtn = targetEl.closest("[data-hist-load-more]");
    if (moreBtn) {
      moreBtn.disabled = true;
      try {
        await loadHistory(true);
      } finally {
        if (moreBtn.isConnected) moreBtn.disabled = false;
      }
      return;
    }
    const delSiteBtn = targetEl.closest("[data-hist-del-site]");
    if (delSiteBtn) {
      const dom = (delSiteBtn.getAttribute("data-hist-del-site") || "").trim();
      if (dom) {
        openConfirmModal(
          T.confirmDeleteSiteTitle,
          T.confirmDeleteSiteDesc.replace("{domain}", dom),
          async () => { await deleteSiteHistory(dom); }
        );
      }
      return;
    }
    const delBtn = targetEl.closest("[data-hist-del-one]");
    if (delBtn) {
      const key = delBtn.getAttribute("data-hist-del-one") || "";
      const target = items.find((it) => itemKey(it) === key);
      if (target) await deleteBatchEntries([target]);
      return;
    }
    const cb = targetEl.closest("[data-hist-check]");
    if (cb) {
      const key = cb.getAttribute("data-hist-check") || "";
      const idx = Number(cb.getAttribute("data-hist-idx"));
      const checked = Boolean(cb.checked);
      if (ev.shiftKey && lastCheckedIdx >= 0 && Number.isFinite(idx)) {
        const lo = Math.min(lastCheckedIdx, idx);
        const hi = Math.max(lastCheckedIdx, idx);
        for (let i = lo; i <= hi && i < items.length; i += 1) {
          const k = itemKey(items[i]);
          if (checked) selectedKeys.add(k);
          else selectedKeys.delete(k);
        }
      } else {
        if (checked) selectedKeys.add(key);
        else selectedKeys.delete(key);
      }
      if (Number.isFinite(idx)) lastCheckedIdx = idx;
      updateSelectionUi();
    }
  });

  if (floatDeleteBtn) {
    floatDeleteBtn.addEventListener("click", async () => {
      const chosen = items.filter((it) => selectedKeys.has(itemKey(it)));
      await deleteBatchEntries(chosen);
    });
  }

  if (floatSelectAllBtn) {
    floatSelectAllBtn.addEventListener("click", () => {
      items.forEach((it) => selectedKeys.add(itemKey(it)));
      updateSelectionUi();
    });
  }

  if (floatCancelBtn) {
    floatCancelBtn.addEventListener("click", () => {
      selectedKeys.clear();
      lastCheckedIdx = -1;
      updateSelectionUi();
    });
  }

  if (del5mBtn) {
    del5mBtn.addEventListener("click", () => purgeLastMinutes(5));
  }
  if (del15mBtn) {
    del15mBtn.addEventListener("click", () => purgeLastMinutes(15));
  }
  if (del60mBtn) {
    del60mBtn.addEventListener("click", () => purgeLastMinutes(60));
  }
  if (del1440mBtn) {
    del1440mBtn.addEventListener("click", () => purgeLastMinutes(1440));
  }
  if (del10080mBtn) {
    del10080mBtn.addEventListener("click", () => purgeLastMinutes(10080));
  }

  if (navAllBtn) {
    navAllBtn.addEventListener("click", () => {
      searchQuery = "";
      if (searchEl) searchEl.value = "";
      if (headerFilterEl) headerFilterEl.value = "";
      selectedKeys.clear();
      lastCheckedIdx = -1;
      loadHistory(false);
    });
  }

  if (clearAllBtn) {
    clearAllBtn.addEventListener("click", () => {
      openConfirmModal(T.confirmClearTitle, T.confirmClearDesc, async () => {
        let res = await sgInternalApi("POST", "/api/history/clear", {});
        if (res && !res.ok && res.status === 404) {
          res = await sgInternalApi("POST", "/api/history/delete_batch", { clear_all: true });
        }
        if (res && res.ok) {
          selectedKeys.clear();
          lastCheckedIdx = -1;
          showToast(T.clearedToast);
          await loadHistory(false);
        }
      });
    });
  }

  if (delFilteredBtn) {
    delFilteredBtn.addEventListener("click", () => {
      if (items.length === 0 || !searchQuery.trim()) return;
      openConfirmModal(T.confirmFilteredTitle, T.confirmFilteredDesc, async () => {
        await deleteBatchEntries(items.slice());
      });
    });
  }

  if (modalCancelBtn) {
    modalCancelBtn.addEventListener("click", closeConfirmModal);
  }
  if (modalBgEl) {
    modalBgEl.addEventListener("click", (ev) => {
      if (ev.target === modalBgEl) closeConfirmModal();
    });
  }
  if (modalConfirmBtn) {
    modalConfirmBtn.addEventListener("click", async () => {
      const fn = pendingConfirmAction;
      closeConfirmModal();
      if (typeof fn === "function") await fn();
    });
  }

  function scheduleSearch(q) {
    searchQuery = q;
    updateTopControls();
    clearTimeout(searchDebounce);
    searchDebounce = setTimeout(() => {
      selectedKeys.clear();
      lastCheckedIdx = -1;
      loadHistory(false);
    }, 180);
  }

  if (searchEl) {
    searchEl.addEventListener("input", () => {
      const val = searchEl.value || "";
      if (headerFilterEl && headerFilterEl.value !== val) headerFilterEl.value = val;
      scheduleSearch(val);
    });
    searchEl.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        clearTimeout(searchDebounce);
        selectedKeys.clear();
        lastCheckedIdx = -1;
        loadHistory(false);
      }
    });
  }

  if (searchClearEl) {
    searchClearEl.addEventListener("click", () => {
      if (searchEl) searchEl.value = "";
      if (headerFilterEl) headerFilterEl.value = "";
      clearTimeout(searchDebounce);
      searchQuery = "";
      selectedKeys.clear();
      lastCheckedIdx = -1;
      loadHistory(false);
      if (searchEl) searchEl.focus();
    });
  }

  if (headerFilterEl) {
    headerFilterEl.addEventListener("input", () => {
      const val = headerFilterEl.value || "";
      if (searchEl && searchEl.value !== val) searchEl.value = val;
      scheduleSearch(val);
    });
  }

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      if (modalBgEl && modalBgEl.classList.contains("is-open")) {
        closeConfirmModal();
      } else if (selectedKeys.size > 0) {
        selectedKeys.clear();
        lastCheckedIdx = -1;
        updateSelectionUi();
      }
    }
  });

  loadHistory(false);
})();
"##,
    );

    (
        html,
        serde_json::json!({"page": "history", "items": []}).to_string(),
        script,
    )
}

fn render_downloads_body(is_fr: bool) -> (String, String, String) {
    let search_ph = if is_fr {
        "Rechercher dans l'historique des téléchargements"
    } else {
        "Search download history"
    };
    let clear_lbl = if is_fr { "Tout effacer" } else { "Clear all" };
    let refresh_lbl = if is_fr { "Actualiser" } else { "Refresh" };
    let loading_lbl = if is_fr {
        "Chargement des téléchargements..."
    } else {
        "Loading downloads..."
    };

    let html = format!(
        r#"<style>
.sg-dl-shell {{ max-width: 920px; margin: 0 auto; display: flex; flex-direction: column; gap: 18px; }}
.sg-dl-bar {{
  display: flex; flex-wrap: wrap; align-items: center; gap: 10px;
  padding: 12px 14px; border-radius: 14px;
  background: var(--surface); border: 1px solid var(--border);
}}
.sg-dl-search-wrap {{
  position: relative; flex: 1 1 280px; display: flex; align-items: center;
}}
.sg-dl-search-icon {{
  position: absolute; left: 12px; width: 16px; height: 16px; color: var(--muted); pointer-events: none;
}}
.sg-dl-search {{
  width: 100%; background: var(--bg); color: var(--text);
  border: 1px solid var(--border); border-radius: 10px;
  padding: 9px 12px 9px 36px; font-size: 13.5px; outline: none;
  transition: border-color 140ms ease;
}}
.sg-dl-search:focus {{ border-color: var(--gold); }}
.sg-dl-meta-pill {{
  font-size: 12px; font-weight: 600; color: var(--muted);
  padding: 6px 10px; border-radius: 999px; border: 1px solid var(--border);
  background: var(--bg); font-variant-numeric: tabular-nums;
}}
.sg-dl-group {{ display: flex; flex-direction: column; gap: 10px; }}
.sg-dl-group-head {{
  display: flex; align-items: center; justify-content: space-between;
  padding: 2px 4px; color: var(--muted); font-size: 12px; font-weight: 700;
  letter-spacing: 0.04em; text-transform: uppercase;
}}
.sg-dl-list {{ display: flex; flex-direction: column; gap: 10px; }}
.sg-dl-card {{
  display: flex; align-items: flex-start; gap: 14px;
  padding: 14px 16px; border-radius: 14px;
  background: var(--surface); border: 1px solid var(--border);
  transition: background 140ms ease, border-color 140ms ease;
}}
.sg-dl-card:hover {{ background: var(--surface-hover); border-color: rgba(240, 178, 84, 0.34); }}
.sg-dl-card.is-deleted {{ opacity: 0.88; }}
.sg-dl-icon {{
  width: 42px; height: 42px; flex: 0 0 42px; border-radius: 11px;
  display: flex; align-items: center; justify-content: center;
  background: rgba(240, 178, 84, 0.11); color: var(--gold);
  border: 1px solid rgba(240, 178, 84, 0.24);
}}
.sg-dl-card.is-deleted .sg-dl-icon {{
  background: rgba(126, 131, 146, 0.12); color: #7e8392; border-color: rgba(126, 131, 146, 0.26);
}}
.sg-dl-icon.cat-code, .sg-dl-icon.cat-archives {{
  background: rgba(56, 217, 245, 0.11); color: var(--cyan); border-color: rgba(56, 217, 245, 0.25);
}}
.sg-dl-icon.cat-video, .sg-dl-icon.cat-audio, .sg-dl-icon.cat-images {{
  background: rgba(185, 117, 255, 0.11); color: var(--violet); border-color: rgba(185, 117, 255, 0.25);
}}
.sg-dl-icon.cat-executables {{
  background: rgba(245, 158, 11, 0.12); color: var(--warn); border-color: rgba(245, 158, 11, 0.28);
}}
.sg-dl-body {{ flex: 1 1 auto; min-width: 0; display: flex; flex-direction: column; gap: 5px; }}
.sg-dl-title-row {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }}
.sg-dl-name-btn {{
  background: none; border: none; padding: 0; margin: 0; cursor: pointer;
  color: var(--text); font-size: 14.5px; font-weight: 650; text-align: left;
  word-break: break-word; line-height: 1.35;
}}
.sg-dl-name-btn:hover {{ color: var(--gold); text-decoration: underline; }}
.sg-dl-name {{
  color: var(--text); font-size: 14.5px; font-weight: 650; word-break: break-word; line-height: 1.35;
}}
.sg-dl-name.sg-dl-deleted {{
  text-decoration: line-through; color: #7e8392;
}}
.sg-dl-deleted-tag {{
  display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px;
  font-size: 11px; font-weight: 600; color: #7e8392;
  background: rgba(126, 131, 146, 0.14); border: 1px solid rgba(126, 131, 146, 0.30);
}}
.sg-dl-url {{
  font-size: 12.5px; color: var(--muted); white-space: nowrap;
  overflow: hidden; text-overflow: ellipsis; max-width: 100%;
}}
.sg-dl-progress-wrap {{ display: flex; flex-direction: column; gap: 4px; margin-top: 4px; }}
.sg-dl-progress-track {{
  width: 100%; height: 6px; border-radius: 999px; overflow: hidden;
  background: var(--border); position: relative;
}}
.sg-dl-progress-fill {{
  height: 100%; border-radius: 999px;
  background: linear-gradient(90deg, var(--gold), var(--cyan));
  transition: width 260ms ease;
}}
.sg-dl-progress-fill.is-paused {{ background: var(--muted); }}
.sg-dl-progress-fill.is-indeterminate {{
  width: 36% !important; animation: sgDlSlide 1.3s ease-in-out infinite;
}}
@keyframes sgDlSlide {{
  0% {{ transform: translateX(-110%); }}
  100% {{ transform: translateX(300%); }}
}}
.sg-dl-stats {{
  font-size: 12px; color: var(--muted); font-variant-numeric: tabular-nums;
  display: flex; flex-wrap: wrap; align-items: center; gap: 8px;
}}
.sg-dl-actions {{
  display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-top: 6px;
}}
.sg-dl-btn {{
  display: inline-flex; align-items: center; gap: 5px;
  background: var(--bg); color: var(--text);
  border: 1px solid var(--border); border-radius: 8px;
  padding: 5px 10px; font-size: 12px; font-weight: 600; cursor: pointer;
  transition: background 120ms ease, border-color 120ms ease, color 120ms ease;
}}
.sg-dl-btn:hover {{ background: var(--surface-hover); border-color: var(--gold); color: var(--gold); }}
.sg-dl-btn.primary {{ background: rgba(240, 178, 84, 0.14); border-color: rgba(240, 178, 84, 0.42); color: var(--gold); }}
.sg-dl-btn.primary:hover {{ background: rgba(240, 178, 84, 0.22); border-color: var(--gold); }}
.sg-dl-btn.is-active {{ background: rgba(34, 197, 94, 0.14); border-color: rgba(34, 197, 94, 0.48); color: var(--ok); }}
.sg-dl-btn.danger {{ color: var(--danger); border-color: rgba(239, 68, 68, 0.34); }}
.sg-dl-btn.danger:hover {{ background: rgba(239, 68, 68, 0.14); border-color: var(--danger); color: var(--danger); }}
.sg-dl-empty {{
  text-align: center; padding: 48px 24px; border-radius: 14px;
  background: var(--surface); border: 1px dashed var(--border); color: var(--muted);
}}
.sg-dl-empty strong {{ display: block; color: var(--text); font-size: 15px; margin-bottom: 6px; }}
@media (max-width: 680px) {{
  .sg-dl-card {{ flex-direction: column; gap: 10px; }}
  .sg-dl-bar {{ flex-direction: column; align-items: stretch; }}
}}
</style>
<div class="sg-dl-shell">
  <div class="sg-dl-bar">
    <div class="sg-dl-search-wrap">
      <svg class="sg-dl-search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line>
      </svg>
      <input id="sg-dl-search" class="sg-dl-search" type="search" placeholder="{search_ph}" autocomplete="off">
    </div>
    <span id="sg-dl-summary" class="sg-dl-meta-pill">0</span>
    <button id="sg-dl-refresh" class="sg-btn" type="button">{refresh_lbl}</button>
    <button id="sg-dl-clear-completed" class="sg-btn danger" type="button">{clear_lbl}</button>
  </div>
  <div id="sg-dl-root">
    <div class="sg-dl-empty">{loading_lbl}</div>
  </div>
</div>"#,
        search_ph = html_escape(search_ph),
        clear_lbl = html_escape(clear_lbl),
        refresh_lbl = html_escape(refresh_lbl),
        loading_lbl = html_escape(loading_lbl),
    );

    let is_fr_js = if is_fr { "true" } else { "false" };
    let script = format!(
        r##"
(function() {{
  const IS_FR = {is_fr_js};
  const T = IS_FR ? {{
    today: "Aujourd'hui",
    yesterday: "Hier",
    emptyTitle: "Aucun téléchargement",
    emptySub: "Les fichiers téléchargés apparaîtront ici avec leur progression en temps réel.",
    noMatchTitle: "Aucun résultat",
    noMatchSub: "Aucun téléchargement ne correspond à votre recherche.",
    open: "Ouvrir",
    autoOpen: "Auto-ouvrir à la fin",
    autoOpenOn: "Auto-ouverture activée",
    pause: "Pause",
    resume: "Reprendre",
    cancel: "Annuler",
    retry: "Réessayer",
    copyLink: "Copier le lien",
    reveal: "Ouvrir le dossier",
    remove: "Supprimer",
    removeList: "Supprimer de la liste",
    deleted: "Supprimé",
    stateInProgress: "En cours",
    stateQueued: "En attente",
    statePaused: "En pause",
    stateCompleted: "Terminé",
    stateCanceled: "Annulé",
    stateFailed: "Échec",
    stateBlocked: "Bloqué",
    copied: "Lien copié dans le presse-papiers",
    copyFailed: "Impossible de copier le lien",
    cleared: "Téléchargements terminés effacés",
    activeLabel: "en cours",
    itemSingular: "fichier",
    itemPlural: "fichiers",
    unknownSize: "Taille inconnue",
  }} : {{
    today: "Today",
    yesterday: "Yesterday",
    emptyTitle: "No downloads yet",
    emptySub: "Files you download will appear here with live progress and quick actions.",
    noMatchTitle: "No matching downloads",
    noMatchSub: "Try another filename, domain, or URL keyword.",
    open: "Open",
    autoOpen: "Auto-open when done",
    autoOpenOn: "Auto-open enabled",
    pause: "Pause",
    resume: "Resume",
    cancel: "Cancel",
    retry: "Retry",
    copyLink: "Copy link",
    reveal: "Show in folder",
    remove: "Remove",
    removeList: "Remove from list",
    deleted: "Deleted",
    stateInProgress: "Downloading",
    stateQueued: "Queued",
    statePaused: "Paused",
    stateCompleted: "Completed",
    stateCanceled: "Canceled",
    stateFailed: "Failed",
    stateBlocked: "Blocked",
    copied: "Link copied to clipboard",
    copyFailed: "Unable to copy link",
    cleared: "Completed downloads cleared",
    activeLabel: "active",
    itemSingular: "item",
    itemPlural: "items",
    unknownSize: "Unknown size",
  }};

  const rootEl = document.getElementById("sg-dl-root");
  const searchEl = document.getElementById("sg-dl-search");
  const headerFilterEl = document.getElementById("sg-filter");
  const summaryEl = document.getElementById("sg-dl-summary");
  const clearBtn = document.getElementById("sg-dl-clear-completed");
  const refreshBtn = document.getElementById("sg-dl-refresh");
  if (!rootEl) return;

  let records = [];
  let activeCount = 0;
  let queuedCount = 0;
  let searchQuery = "";
  let searchDebounce = null;
  let pollTimer = null;
  let fetchInFlight = false;
  let pendingReload = false;
  let lastLayoutSig = "";
  const speedCache = new Map();
  const cardRefs = new Map();
  const svgIconCache = new Map();
  const dayGroupCache = new Map();
  let cachedTodayStart = -1;
  let dateDayFmt = null;
  let clockFmt = null;
  try {{
    dateDayFmt = new Intl.DateTimeFormat(IS_FR ? "fr-FR" : "en-US", {{
      day: "numeric",
      month: "long",
      year: "numeric",
    }});
  }} catch (_) {{
    dateDayFmt = null;
  }}
  try {{
    clockFmt = new Intl.DateTimeFormat(IS_FR ? "fr-FR" : "en-US", {{
      hour: "2-digit",
      minute: "2-digit",
    }});
  }} catch (_) {{
    clockFmt = null;
  }}

  function parseState(raw) {{
    if (typeof raw === "string") {{
      const k = raw.toLowerCase();
      if (k === "inprogress" || k === "in_progress") return {{ kind: "InProgress", reason: "" }};
      if (k === "queued") return {{ kind: "Queued", reason: "" }};
      if (k === "paused") return {{ kind: "Paused", reason: "" }};
      if (k === "completed") return {{ kind: "Completed", reason: "" }};
      if (k === "canceled" || k === "cancelled") return {{ kind: "Canceled", reason: "" }};
      if (k === "failed") return {{ kind: "Failed", reason: "" }};
      if (k === "blockeddanger" || k === "blocked_danger") return {{ kind: "BlockedDanger", reason: "" }};
      return {{ kind: raw, reason: "" }};
    }}
    if (raw && typeof raw === "object") {{
      if (raw.Failed) return {{ kind: "Failed", reason: String(raw.Failed.reason || "") }};
      if (raw.BlockedDanger) return {{ kind: "BlockedDanger", reason: String(raw.BlockedDanger.reason || "") }};
    }}
    return {{ kind: "Other", reason: "" }};
  }}

  function formatBytes(bytes) {{
    const n = Number(bytes);
    if (!Number.isFinite(n) || n < 0) return "0 B";
    const units = IS_FR ? ["o", "Ko", "Mo", "Go", "To"] : ["B", "KB", "MB", "GB", "TB"];
    let val = n;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {{
      val /= 1024;
      idx += 1;
    }}
    const digits = idx === 0 ? 0 : (val >= 100 ? 0 : 1);
    return val.toFixed(digits) + " " + units[idx];
  }}

  function formatEta(remBytes, speedBps) {{
    if (!Number.isFinite(remBytes) || remBytes <= 0 || !Number.isFinite(speedBps) || speedBps <= 0) return "";
    const secs = Math.max(1, Math.ceil(remBytes / speedBps));
    if (secs < 60) return "~" + secs + "s";
    const mins = Math.floor(secs / 60);
    const remS = secs % 60;
    if (mins < 60) return "~" + mins + "m " + String(remS).padStart(2, "0") + "s";
    const hrs = Math.floor(mins / 60);
    return "~" + hrs + "h " + String(mins % 60).padStart(2, "0") + "m";
  }}

  function toMillis(ts) {{
    const n = Number(ts);
    if (!Number.isFinite(n) || n <= 0) return Date.now();
    return n < 1e12 ? n * 1000 : n;
  }}

  function dateGroupInfo(ts, todayStart, yestStart) {{
    const d = new Date(toMillis(ts));
    const dayStart = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
    const cached = dayGroupCache.get(dayStart);
    if (cached) return cached;
    let label;
    if (dayStart === todayStart) {{
      label = T.today;
    }} else if (dayStart === yestStart) {{
      label = T.yesterday;
    }} else {{
      try {{
        label = dateDayFmt ? dateDayFmt.format(d) : d.toISOString().slice(0, 10);
      }} catch (_) {{
        label = d.toISOString().slice(0, 10);
      }}
    }}
    const info = {{ key: String(dayStart), sortTs: dayStart, label }};
    dayGroupCache.set(dayStart, info);
    return info;
  }}

  function formatClock(ts) {{
    const d = new Date(toMillis(ts));
    try {{
      return clockFmt ? clockFmt.format(d) : "";
    }} catch (_) {{
      return "";
    }}
  }}

  function extractDomain(rawUrl) {{
    if (!rawUrl) return "";
    try {{
      const u = new URL(rawUrl);
      const path = u.pathname && u.pathname !== "/" ? u.pathname : "";
      return u.hostname + path;
    }} catch (_) {{
      return String(rawUrl);
    }}
  }}

  function inferCategory(rec) {{
    if (rec && typeof rec.category === "string" && rec.category) {{
      return rec.category.toLowerCase();
    }}
    const name = String((rec && rec.filename) || "").toLowerCase();
    if (/\.(png|jpe?g|gif|webp|svg|avif|bmp|ico)$/.test(name)) return "images";
    if (/\.(mp4|mkv|webm|mov|avi|m4v)$/.test(name)) return "video";
    if (/\.(mp3|wav|flac|ogg|m4a|opus)$/.test(name)) return "audio";
    if (/\.(zip|rar|7z|tar|gz|xz|bz2|zst)$/.test(name)) return "archives";
    if (/\.(exe|msi|dmg|pkg|deb|rpm|appimage|apk|bat|sh)$/.test(name)) return "executables";
    if (/\.(rs|ts|tsx|js|jsx|py|go|c|cpp|h|json|toml|yaml|yml|html|css|md)$/.test(name)) return "code";
    if (/\.(pdf|docx?|xlsx?|pptx?|txt|csv|rtf|epub)$/.test(name)) return "documents";
    return "other";
  }}

  function makeSvg(paths, size) {{
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", String(size || 18));
    svg.setAttribute("height", String(size || 18));
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    paths.forEach((p) => {{
      const el = document.createElementNS(NS, p.tag || "path");
      Object.keys(p).forEach((k) => {{
        if (k !== "tag") el.setAttribute(k, String(p[k]));
      }});
      svg.appendChild(el);
    }});
    return svg;
  }}

  function buildCategoryIconSvg(cat) {{
    if (cat === "images") {{
      return makeSvg([
        {{ tag: "rect", x: 3, y: 3, width: 18, height: 18, rx: 2, ry: 2 }},
        {{ tag: "circle", cx: 8.5, cy: 8.5, r: 1.5 }},
        {{ tag: "polyline", points: "21 15 16 10 5 21" }},
      ], 20);
    }}
    if (cat === "video") {{
      return makeSvg([
        {{ tag: "rect", x: 2, y: 5, width: 15, height: 14, rx: 2, ry: 2 }},
        {{ tag: "polygon", points: "23 7 17 12 23 17 23 7" }},
      ], 20);
    }}
    if (cat === "audio") {{
      return makeSvg([
        {{ d: "M9 18V5l12-2v13" }},
        {{ tag: "circle", cx: 6, cy: 18, r: 3 }},
        {{ tag: "circle", cx: 18, cy: 16, r: 3 }},
      ], 20);
    }}
    if (cat === "archives") {{
      return makeSvg([
        {{ tag: "polyline", points: "21 8 21 21 3 21 3 8" }},
        {{ tag: "rect", x: 1, y: 3, width: 22, height: 5 }},
        {{ tag: "line", x1: 10, y1: 12, x2: 14, y2: 12 }},
      ], 20);
    }}
    if (cat === "executables") {{
      return makeSvg([
        {{ tag: "rect", x: 4, y: 4, width: 16, height: 16, rx: 2 }},
        {{ tag: "polyline", points: "9 9 12 12 9 15" }},
        {{ tag: "line", x1: 13, y1: 15, x2: 16, y2: 15 }},
      ], 20);
    }}
    if (cat === "code") {{
      return makeSvg([
        {{ tag: "polyline", points: "16 18 22 12 16 6" }},
        {{ tag: "polyline", points: "8 6 2 12 8 18" }},
      ], 20);
    }}
    return makeSvg([
      {{ d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" }},
      {{ tag: "polyline", points: "14 2 14 8 20 8" }},
      {{ tag: "line", x1: 8, y1: 13, x2: 16, y2: 13 }},
      {{ tag: "line", x1: 8, y1: 17, x2: 13, y2: 17 }},
    ], 20);
  }}

  function categoryIconSvg(cat) {{
    let tpl = svgIconCache.get(cat);
    if (!tpl) {{
      tpl = buildCategoryIconSvg(cat);
      svgIconCache.set(cat, tpl);
    }}
    return tpl.cloneNode(true);
  }}

  function makeActionBtn(label, action, id, cls, titleText) {{
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "sg-dl-btn" + (cls ? (" " + cls) : "");
    btn.setAttribute("data-dl-action", action);
    btn.setAttribute("data-dl-id", String(id));
    if (titleText) btn.title = titleText;
    btn.textContent = label;
    return btn;
  }}

  function resolveSpeed(rec) {{
    const serverSpeed = Number(rec.speed_bps || rec.bytes_per_sec || 0);
    if (Number.isFinite(serverSpeed) && serverSpeed > 0) return serverSpeed;
    const cached = speedCache.get(rec.id);
    return cached && Number.isFinite(cached.speed) ? cached.speed : 0;
  }}

  function updateSpeedCache(list) {{
    const now = Date.now();
    const seen = new Set();
    list.forEach((rec) => {{
      seen.add(rec.id);
      const recv = Number(rec.received_bytes || 0);
      const prev = speedCache.get(rec.id);
      if (prev && now > prev.ts) {{
        const dt = (now - prev.ts) / 1000;
        const delta = Math.max(0, recv - prev.received);
        const speed = dt > 0 ? (delta / dt) : 0;
        speedCache.set(rec.id, {{ received: recv, ts: now, speed }});
      }} else {{
        speedCache.set(rec.id, {{ received: recv, ts: now, speed: Number(rec.speed_bps || 0) }});
      }}
    }});
    for (const k of Array.from(speedCache.keys())) {{
      if (!seen.has(k)) speedCache.delete(k);
    }}
  }}

  function hasActiveDownloads(list) {{
    if (activeCount > 0 || queuedCount > 0) return true;
    return list.some((r) => {{
      const st = parseState(r.state).kind;
      return st === "InProgress" || st === "Queued";
    }});
  }}

  function schedulePoll() {{
    if (pollTimer) {{
      clearTimeout(pollTimer);
      pollTimer = null;
    }}
    if (!document.hidden && hasActiveDownloads(records)) {{
      pollTimer = setTimeout(() => {{
        loadDownloads(true);
      }}, 1000);
    }}
  }}

  function cardStructureSig(rec, st, cat) {{
    const fileExists = rec.file_exists !== false;
    return [
      st.kind,
      st.reason || "",
      fileExists ? "1" : "0",
      rec.auto_open ? "1" : "0",
      rec.destination_path ? "1" : "0",
      rec.filename || "",
      cat,
    ].join("|");
  }}

  function computeActiveProgressText(rec, isInProgress, isPaused) {{
    const recv = Number(rec.received_bytes || 0);
    const total = rec.total_bytes != null ? Number(rec.total_bytes) : 0;
    let pct = typeof rec.percent === "number" && rec.percent >= 0 ? Math.min(100, rec.percent) : -1;
    if (pct < 0 && total > 0) {{
      pct = Math.min(100, Math.round((recv / total) * 100));
    }}
    const fillClass = "sg-dl-progress-fill"
      + (isPaused ? " is-paused" : "")
      + (pct < 0 && isInProgress ? " is-indeterminate" : "");
    const fillWidth = (pct >= 0 ? pct : (isPaused ? 12 : 36)) + "%";
    const parts = [];
    if (total > 0) {{
      parts.push(formatBytes(recv) + " / " + formatBytes(total));
    }} else {{
      parts.push(formatBytes(recv));
    }}
    if (isInProgress) {{
      const spd = resolveSpeed(rec);
      if (spd > 0) {{
        parts.push(formatBytes(spd) + "/s");
        if (total > recv) {{
          const eta = formatEta(total - recv, spd);
          if (eta) parts.push(eta);
        }}
      }}
    }}
    if (pct >= 0) parts.push(pct + "%");
    return {{ fillClass, fillWidth, statsText: parts.join(" · ") }};
  }}

  function computeInactiveStatsText(rec, st, isCompleted, isDeleted) {{
    const sizeBytes = Number(rec.total_bytes || rec.received_bytes || 0);
    const metaParts = [];
    if (sizeBytes > 0) metaParts.push(formatBytes(sizeBytes));
    else if (isCompleted) metaParts.push(T.unknownSize);
    const clk = formatClock(rec.updated_at_unix || rec.created_at_unix);
    if (clk) metaParts.push(clk);
    if (isDeleted) metaParts.push(T.deleted);
    if (st.reason) metaParts.push(st.reason);
    return metaParts.join(" · ");
  }}

  function buildDownloadCard(rec, st) {{
    const isCompleted = st.kind === "Completed";
    const isInProgress = st.kind === "InProgress";
    const isQueued = st.kind === "Queued";
    const isPaused = st.kind === "Paused";
    const isFailed = st.kind === "Failed";
    const isCanceled = st.kind === "Canceled";
    const isBlocked = st.kind === "BlockedDanger";
    const isActive = isInProgress || isQueued || isPaused;
    const fileExists = rec.file_exists !== false;
    const isDeleted = isCompleted && !fileExists;
    const cat = inferCategory(rec);
    const sig = cardStructureSig(rec, st, cat);

    const card = document.createElement("article");
    card.className = "sg-dl-card" + (isDeleted ? " is-deleted" : "");
    card.setAttribute("data-dl-card-id", String(rec.id));

    const iconWrap = document.createElement("div");
    iconWrap.className = "sg-dl-icon cat-" + cat;
    iconWrap.appendChild(categoryIconSvg(cat));
    card.appendChild(iconWrap);

    const body = document.createElement("div");
    body.className = "sg-dl-body";

    const titleRow = document.createElement("div");
    titleRow.className = "sg-dl-title-row";

    const fname = rec.filename || ("download-" + rec.id);
    if (isCompleted && fileExists) {{
      const nameBtn = document.createElement("button");
      nameBtn.type = "button";
      nameBtn.className = "sg-dl-name-btn";
      nameBtn.setAttribute("data-dl-action", "open");
      nameBtn.setAttribute("data-dl-id", String(rec.id));
      nameBtn.textContent = fname;
      nameBtn.title = rec.destination_path || fname;
      titleRow.appendChild(nameBtn);
    }} else {{
      const nameSpan = document.createElement("span");
      nameSpan.className = "sg-dl-name" + (isDeleted ? " sg-dl-deleted" : "");
      nameSpan.textContent = fname;
      if (isDeleted) {{
        nameSpan.style.textDecoration = "line-through";
        nameSpan.style.color = "#7e8392";
      }}
      titleRow.appendChild(nameSpan);
    }}

    if (isDeleted) {{
      const delTag = document.createElement("span");
      delTag.className = "sg-dl-deleted-tag";
      delTag.textContent = T.deleted;
      titleRow.appendChild(delTag);
    }} else if (!isCompleted) {{
      const badge = document.createElement("span");
      if (isInProgress) {{
        badge.className = "sg-badge cyan";
        badge.textContent = T.stateInProgress;
      }} else if (isQueued) {{
        badge.className = "sg-badge";
        badge.textContent = T.stateQueued;
      }} else if (isPaused) {{
        badge.className = "sg-badge warn";
        badge.textContent = T.statePaused;
      }} else if (isCanceled) {{
        badge.className = "sg-badge";
        badge.textContent = T.stateCanceled;
      }} else if (isFailed) {{
        badge.className = "sg-badge danger";
        badge.textContent = T.stateFailed;
      }} else if (isBlocked) {{
        badge.className = "sg-badge danger";
        badge.textContent = T.stateBlocked;
      }}
      if (badge.textContent) titleRow.appendChild(badge);
    }}
    body.appendChild(titleRow);

    const urlEl = document.createElement("div");
    urlEl.className = "sg-dl-url";
    urlEl.textContent = extractDomain(rec.url || "");
    urlEl.title = rec.url || "";
    body.appendChild(urlEl);

    let fillEl = null;
    const statsEl = document.createElement("div");
    statsEl.className = "sg-dl-stats";
    if (isActive) {{
      const prog = computeActiveProgressText(rec, isInProgress, isPaused);
      const progWrap = document.createElement("div");
      progWrap.className = "sg-dl-progress-wrap";

      const track = document.createElement("div");
      track.className = "sg-dl-progress-track";
      fillEl = document.createElement("div");
      fillEl.className = prog.fillClass;
      fillEl.style.width = prog.fillWidth;
      track.appendChild(fillEl);
      progWrap.appendChild(track);

      statsEl.textContent = prog.statsText;
      progWrap.appendChild(statsEl);
      body.appendChild(progWrap);
    }} else {{
      statsEl.textContent = computeInactiveStatsText(rec, st, isCompleted, isDeleted);
      body.appendChild(statsEl);
    }}

    const actions = document.createElement("div");
    actions.className = "sg-dl-actions";

    if (isCompleted && fileExists) {{
      actions.appendChild(makeActionBtn(T.open, "open", rec.id, "primary"));
      actions.appendChild(makeActionBtn(T.reveal, "reveal", rec.id, ""));
      actions.appendChild(makeActionBtn(T.copyLink, "copy_link", rec.id, ""));
      actions.appendChild(makeActionBtn(T.removeList, "remove", rec.id, "danger"));
    }} else if (isDeleted) {{
      actions.appendChild(makeActionBtn(T.copyLink, "copy_link", rec.id, "primary"));
      actions.appendChild(makeActionBtn(T.remove, "remove", rec.id, "danger"));
    }} else if (isActive) {{
      const autoOpenOn = Boolean(rec.auto_open);
      actions.appendChild(
        makeActionBtn(
          autoOpenOn ? T.autoOpenOn : T.autoOpen,
          "toggle_auto_open",
          rec.id,
          autoOpenOn ? "is-active" : ""
        )
      );
      if (isPaused) {{
        actions.appendChild(makeActionBtn(T.resume, "resume", rec.id, "primary"));
      }} else {{
        actions.appendChild(makeActionBtn(T.pause, "pause", rec.id, ""));
      }}
      actions.appendChild(makeActionBtn(T.cancel, "cancel", rec.id, "danger"));
      actions.appendChild(makeActionBtn(T.copyLink, "copy_link", rec.id, ""));
      if (rec.destination_path) {{
        actions.appendChild(makeActionBtn(T.reveal, "reveal", rec.id, ""));
      }}
      actions.appendChild(makeActionBtn(T.remove, "remove", rec.id, ""));
    }} else {{
      if (isFailed || isCanceled) {{
        actions.appendChild(makeActionBtn(T.retry, "retry", rec.id, "primary"));
      }}
      actions.appendChild(makeActionBtn(T.copyLink, "copy_link", rec.id, ""));
      actions.appendChild(makeActionBtn(T.removeList, "remove", rec.id, "danger"));
    }}

    body.appendChild(actions);
    card.appendChild(body);
    return {{ card, sig, fillEl, statsEl, isActive }};
  }}

  function render(isPoll) {{
    const q = searchQuery.trim().toLowerCase();
    const totalCount = records.length;
    const itemWord = totalCount === 1 ? T.itemSingular : T.itemPlural;
    if (summaryEl) {{
      const liveActive = records.filter((r) => {{
        const k = parseState(r.state).kind;
        return k === "InProgress" || k === "Queued";
      }}).length;
      const shownActive = Math.max(liveActive, activeCount);
      summaryEl.textContent = shownActive > 0
        ? (shownActive + " " + T.activeLabel + " · " + totalCount + " " + itemWord)
        : (totalCount + " " + itemWord);
    }}

    const filtered = records
      .filter((r) => {{
        if (!q) return true;
        const st = parseState(r.state);
        const hay = [
          r.filename || "",
          r.url || "",
          r.referring_page_url || "",
          r.destination_path || "",
          r.category || "",
          st.kind,
          st.reason,
        ].join(" ").toLowerCase();
        return hay.includes(q);
      }})
      .sort((a, b) => {{
        const ta = Number(a.updated_at_unix || a.created_at_unix || 0);
        const tb = Number(b.updated_at_unix || b.created_at_unix || 0);
        if (tb !== ta) return tb - ta;
        return Number(b.id || 0) - Number(a.id || 0);
      }});

    if (filtered.length === 0) {{
      const emptySig = "EMPTY:" + (q ? "1" : "0");
      if (lastLayoutSig !== emptySig) {{
        const box = document.createElement("div");
        box.className = "sg-dl-empty";
        const h = document.createElement("strong");
        h.textContent = q ? T.noMatchTitle : T.emptyTitle;
        const p = document.createElement("span");
        p.textContent = q ? T.noMatchSub : T.emptySub;
        box.appendChild(h);
        box.appendChild(p);
        rootEl.replaceChildren(box);
        cardRefs.clear();
        lastLayoutSig = emptySig;
      }}
      return;
    }}

    const now = new Date();
    const todayStart = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
    if (todayStart !== cachedTodayStart) {{
      dayGroupCache.clear();
      cachedTodayStart = todayStart;
    }}
    const yestStart = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1).getTime();

    const groupsMap = new Map();
    filtered.forEach((rec) => {{
      const ts = rec.created_at_unix || rec.updated_at_unix || 0;
      const g = dateGroupInfo(ts, todayStart, yestStart);
      if (!groupsMap.has(g.key)) {{
        groupsMap.set(g.key, {{ key: g.key, label: g.label, sortTs: g.sortTs, items: [] }});
      }}
      groupsMap.get(g.key).items.push(rec);
    }});

    const groups = Array.from(groupsMap.values()).sort((a, b) => b.sortTs - a.sortTs);
    const layoutSig = groups
      .map((g) => g.key + ":" + g.items.map((r) => String(r.id)).join(","))
      .join(";");

    // Fast path: in-place incremental update by data-dl-card-id on polling
    if (isPoll && layoutSig === lastLayoutSig && cardRefs.size === filtered.length) {{
      let allConnected = true;
      for (let i = 0; i < filtered.length; i += 1) {{
        const rec = filtered[i];
        const idStr = String(rec.id);
        const ref = cardRefs.get(idStr);
        if (!ref || !ref.card.isConnected || ref.card.getAttribute("data-dl-card-id") !== idStr) {{
          allConnected = false;
          break;
        }}
      }}
      if (allConnected) {{
        filtered.forEach((rec) => {{
          const idStr = String(rec.id);
          const ref = cardRefs.get(idStr);
          const st = parseState(rec.state);
          const cat = inferCategory(rec);
          const sig = cardStructureSig(rec, st, cat);
          if (ref.sig !== sig) {{
            const nextRef = buildDownloadCard(rec, st);
            ref.card.replaceWith(nextRef.card);
            cardRefs.set(idStr, nextRef);
          }} else if (ref.isActive) {{
            const prog = computeActiveProgressText(rec, st.kind === "InProgress", st.kind === "Paused");
            if (ref.fillEl) {{
              if (ref.fillEl.className !== prog.fillClass) ref.fillEl.className = prog.fillClass;
              if (ref.fillEl.style.width !== prog.fillWidth) ref.fillEl.style.width = prog.fillWidth;
            }}
            if (ref.statsEl && ref.statsEl.textContent !== prog.statsText) {{
              ref.statsEl.textContent = prog.statsText;
            }}
          }} else if (ref.statsEl) {{
            const isCompleted = st.kind === "Completed";
            const isDeleted = isCompleted && rec.file_exists === false;
            const txt = computeInactiveStatsText(rec, st, isCompleted, isDeleted);
            if (ref.statsEl.textContent !== txt) ref.statsEl.textContent = txt;
          }}
        }});
        return;
      }}
    }}

    const frag = document.createDocumentFragment();
    const nextRefs = new Map();
    groups.forEach((group) => {{
      const sec = document.createElement("section");
      sec.className = "sg-dl-group";

      const head = document.createElement("div");
      head.className = "sg-dl-group-head";
      const hLbl = document.createElement("span");
      hLbl.textContent = group.label;
      const hCnt = document.createElement("span");
      hCnt.textContent = String(group.items.length);
      head.appendChild(hLbl);
      head.appendChild(hCnt);
      sec.appendChild(head);

      const listEl = document.createElement("div");
      listEl.className = "sg-dl-list";

      group.items.forEach((rec) => {{
        const st = parseState(rec.state);
        const built = buildDownloadCard(rec, st);
        nextRefs.set(String(rec.id), built);
        listEl.appendChild(built.card);
      }});

      sec.appendChild(listEl);
      frag.appendChild(sec);
    }});

    rootEl.replaceChildren(frag);
    cardRefs.clear();
    nextRefs.forEach((v, k) => cardRefs.set(k, v));
    lastLayoutSig = layoutSig;
  }}

  async function loadDownloads(silent) {{
    if (fetchInFlight) {{
      pendingReload = true;
      return;
    }}
    fetchInFlight = true;
    try {{
      const res = await sgInternalApi("GET", "/api/downloads/list", undefined, {{ quiet: Boolean(silent) }});
      if (res && res.ok && res.data && typeof res.data === "object") {{
        records = Array.isArray(res.data.records) ? res.data.records : [];
        activeCount = Number(res.data.active_count || 0);
        queuedCount = Number(res.data.queued_count || 0);
        updateSpeedCache(records);
        if (SG_DATA && typeof SG_DATA === "object") {{
          SG_DATA.records = records;
        }}
        render(Boolean(silent));
      }} else if (!silent && records.length === 0) {{
        render(false);
      }}
    }} finally {{
      fetchInFlight = false;
      if (pendingReload) {{
        pendingReload = false;
        loadDownloads(true);
      }} else {{
        schedulePoll();
      }}
    }}
  }}

  async function copyUrlToClipboard(url) {{
    if (!url) return;
    try {{
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        await navigator.clipboard.writeText(url);
        showToast(T.copied);
        return;
      }}
    }} catch (_) {{}}
    try {{
      const ta = document.createElement("textarea");
      ta.value = url;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      showToast(T.copied);
    }} catch (_) {{
      showToast(T.copyFailed);
    }}
  }}

  rootEl.addEventListener("click", async (ev) => {{
    const targetEl = ev.target && ev.target.closest ? ev.target : (ev.target && ev.target.parentElement ? ev.target.parentElement : null);
    if (!targetEl) return;
    const btn = targetEl.closest("[data-dl-action]");
    if (!btn) return;
    const action = btn.getAttribute("data-dl-action");
    const id = Number(btn.getAttribute("data-dl-id"));
    const rec = records.find((r) => Number(r.id) === id);
    if (action === "copy_link") {{
      await copyUrlToClipboard(rec ? rec.url : "");
      return;
    }}
    const payload = {{ id, action }};
    if (action === "toggle_auto_open") {{
      const nextVal = !(rec && Boolean(rec.auto_open));
      payload.auto_open = nextVal;
      payload.enabled = nextVal;
    }}
    const res = await sgInternalApi("POST", "/api/downloads/action", payload);
    if (res && res.data && res.data.blocked_executable && action === "open") {{
      await sgInternalApi("POST", "/api/downloads/action", {{ id, action: "reveal" }});
      showToast(IS_FR
        ? "Fichier exécutable ouvert dans le dossier par sécurité"
        : "Executable opened in folder for safety");
      return;
    }}
    if (res && res.ok && res.data && res.data.ok === false) {{
      showToast(String(res.data.error || (IS_FR ? "Action impossible" : "Action failed")));
    }} else if (res && !res.ok) {{
      showToast(String((res.data && res.data.error) || (IS_FR ? "Action impossible" : "Action failed")));
    }}
    if (action !== "open" && action !== "reveal") {{
      await loadDownloads(true);
    }}
  }});

  if (clearBtn) {{
    clearBtn.addEventListener("click", async () => {{
      const res = await sgInternalApi("POST", "/api/downloads/action", {{ action: "clear_completed" }});
      if (res && res.ok) showToast(T.cleared);
      await loadDownloads(true);
    }});
  }}

  if (refreshBtn) {{
    refreshBtn.addEventListener("click", () => {{
      loadDownloads(false);
    }});
  }}

  function scheduleSearchRender() {{
    clearTimeout(searchDebounce);
    searchDebounce = setTimeout(() => {{
      render(false);
    }}, 120);
  }}

  if (searchEl) {{
    searchEl.addEventListener("input", () => {{
      searchQuery = searchEl.value || "";
      if (headerFilterEl && headerFilterEl.value !== searchQuery) {{
        headerFilterEl.value = searchQuery;
      }}
      scheduleSearchRender();
    }});
  }}

  if (headerFilterEl) {{
    headerFilterEl.addEventListener("input", () => {{
      searchQuery = headerFilterEl.value || "";
      if (searchEl && searchEl.value !== searchQuery) {{
        searchEl.value = searchQuery;
      }}
      scheduleSearchRender();
    }});
  }}

  document.addEventListener("visibilitychange", () => {{
    if (!document.hidden) {{
      loadDownloads(true);
    }} else if (pollTimer) {{
      clearTimeout(pollTimer);
      pollTimer = null;
    }}
  }});

  window.addEventListener("message", (ev) => {{
    if (!ev || ev.source !== window.parent) return;
    if (!SG_API_ORIGIN || ev.origin !== SG_API_ORIGIN) return;
    if (ev.data && ev.data.type === "sg-downloads-changed") {{
      loadDownloads(true);
    }}
  }});

  loadDownloads(false);
}})();
"##,
        is_fr_js = is_fr_js,
    );

    (
        html,
        serde_json::json!({"page": "downloads", "records": []}).to_string(),
        script,
    )
}

fn render_cert_error_body(ctx: &InternalPageContext, is_fr: bool) -> (String, String, String) {
    let info = ctx.cert_error.clone().unwrap_or(CertErrorContext {
        target_url: "https://invalid.example".into(),
        host: "invalid.example".into(),
        error_code: "ERR_CERT_AUTHORITY_INVALID".into(),
        issuer: "Unknown".into(),
        valid_range: "N/A".into(),
        spki_sha256: "N/A".into(),
    });
    let heading = tr(
        is_fr,
        "Votre connexion n'est pas privée",
        "Your connection is not private",
    );
    let back_lbl = tr(is_fr, "Retour en sécurité", "Back to Safety");
    let target_host_lbl = tr(is_fr, "Hôte cible :", "Target host:");
    let issuer_lbl = tr(is_fr, "Émetteur", "Issuer");
    let validity_lbl = tr(is_fr, "Validité", "Validity");
    let spki_lbl = tr(is_fr, "Empreinte SPKI SHA-256", "SPKI SHA-256");
    let proceed_lbl = tr(
        is_fr,
        "Continuer temporairement (Non sécurisé)",
        "Proceed Temporarily (Unsafe)",
    );
    let proceed_payload = serde_json::json!({
        "host": info.host,
        "url": info.target_url,
        "error_code": info.error_code
    })
    .to_string();

    let html = format!(
        "<div class=\"sg-interstitial\">\
         <span class=\"sg-badge danger\">{code}</span>\
         <h2 style=\"margin:12px 0 8px;font-size:22px\">{heading}</h2>\
         <p class=\"sg-desc\">{target_host_lbl} <code>{host}</code></p>\
         <dl class=\"sg-kv\" style=\"margin:16px 0\">\
           <dt>{issuer_lbl}</dt><dd><code>{issuer}</code></dd>\
           <dt>{validity_lbl}</dt><dd><code>{valid}</code></dd>\
           <dt>{spki_lbl}</dt><dd><code>{spki}</code></dd>\
         </dl>\
         <div style=\"display:flex;gap:12px;margin-top:20px;flex-wrap:wrap\">\
           <button class=\"sg-btn primary\" type=\"button\" data-action=\"history-back\">{back_lbl}</button>\
           <button class=\"sg-btn danger\" type=\"button\" data-api-action=\"/api/security/cert_bypass\" data-api-payload=\"{proceed_payload}\">{proceed_lbl}</button>\
         </div></div>",
        code = HtmlEscaped(&info.error_code),
        heading = HtmlEscaped(heading),
        target_host_lbl = HtmlEscaped(target_host_lbl),
        host = HtmlEscaped(&info.host),
        issuer_lbl = HtmlEscaped(issuer_lbl),
        issuer = HtmlEscaped(&info.issuer),
        validity_lbl = HtmlEscaped(validity_lbl),
        valid = HtmlEscaped(&info.valid_range),
        spki_lbl = HtmlEscaped(spki_lbl),
        spki = HtmlEscaped(&info.spki_sha256),
        back_lbl = HtmlEscaped(back_lbl),
        proceed_payload = HtmlEscaped(&proceed_payload),
        proceed_lbl = HtmlEscaped(proceed_lbl),
    );
    let export = serde_json::to_string(&info).unwrap_or_else(|_| "{}".into());
    (html, export, String::new())
}

fn render_https_warning_body(ctx: &InternalPageContext, is_fr: bool) -> (String, String, String) {
    let info = ctx.https_warning.clone().unwrap_or(HttpsWarningContext {
        target_url: "http://example.com".into(),
        host: "example.com".into(),
        reason: if is_fr {
            "Mise à niveau HTTPS échouée ou non prise en charge par le serveur".into()
        } else {
            "HTTPS upgrade failed or unsupported by server".into()
        },
    });
    let badge_lbl = tr(is_fr, "MODE HTTPS-ONLY", "HTTPS-ONLY MODE");
    let heading = tr(
        is_fr,
        "Connexion HTTP non chiffrée bloquée",
        "Unencrypted HTTP connection blocked",
    );
    let back_lbl = tr(is_fr, "Retour en sécurité", "Back to Safety");
    let continue_lbl = tr(
        is_fr,
        "Continuer vers le site HTTP (Session uniquement)",
        "Continue to HTTP Site (Session Only)",
    );
    let allow_payload = serde_json::json!({
        "host": info.host,
        "url": info.target_url,
        "scope": "session"
    })
    .to_string();

    let html = format!(
        "<div class=\"sg-interstitial\" style=\"border-color:var(--warn)\">\
         <span class=\"sg-badge warn\">{badge_lbl}</span>\
         <h2 style=\"margin:12px 0 8px;font-size:22px\">{heading}</h2>\
         <p class=\"sg-desc\"><code style=\"word-break:break-all\">{url}</code></p>\
         <p style=\"margin:14px 0\">{reason}</p>\
         <div style=\"display:flex;gap:12px;margin-top:20px;flex-wrap:wrap\">\
           <button class=\"sg-btn primary\" type=\"button\" data-action=\"history-back\">{back_lbl}</button>\
           <button class=\"sg-btn\" type=\"button\" data-api-action=\"/api/security/allow_http_once\" data-api-payload=\"{allow_payload}\">{continue_lbl}</button>\
         </div></div>",
        badge_lbl = HtmlEscaped(badge_lbl),
        heading = HtmlEscaped(heading),
        url = HtmlEscaped(&info.target_url),
        reason = HtmlEscaped(&info.reason),
        back_lbl = HtmlEscaped(back_lbl),
        allow_payload = HtmlEscaped(&allow_payload),
        continue_lbl = HtmlEscaped(continue_lbl),
    );
    let export = serde_json::to_string(&info).unwrap_or_else(|_| "{}".into());
    (html, export, String::new())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_internal_page_registry_completeness_and_normalization() {
        let required_slugs = [
            "settings",
            "flags",
            "urls",
            "version",
            "gpu",
            "process-manager",
            "net-internals",
            "crashes",
            "components",
            "sandbox",
            "media-internals",
            "policy",
            "tracing",
            "histograms",
            "discards",
            "system",
            "credits",
            "omnibox",
            "inspect",
            "performance",
            "logger",
            "diff",
            "apps",
            "userscripts",
            "bookmarks",
            "history",
            "downloads",
            "collections",
            "notes",
            "reading-list",
            "sessions",
            "reader",
            "pdf",
            "capture-editor",
            "cert-error",
            "https-warning",
        ];
        for slug in required_slugs {
            assert!(
                find_internal_page(slug).is_some(),
                "Missing required internal page slug '{}'",
                slug
            );
        }

        // Cross-scheme normalization + aliases
        assert_eq!(
            normalize_internal_url("chrome://task-manager").as_deref(),
            Some("browser://process-manager")
        );
        assert_eq!(
            normalize_internal_url("singularity://settings/appearance").as_deref(),
            Some("browser://settings/appearance")
        );
        assert_eq!(
            normalize_internal_url("BROWSER://GPU/").as_deref(),
            Some("browser://gpu")
        );
        assert_eq!(
            normalize_internal_url("chrome://chrome-urls").as_deref(),
            Some("browser://urls")
        );

        // Rejects external schemes, unknown slugs, path traversal, and control chars
        assert!(normalize_internal_url("https://example.com").is_none());
        assert!(normalize_internal_url("browser://does-not-exist").is_none());
        assert!(normalize_internal_url("browser://settings/../../etc/passwd").is_none());
        assert!(normalize_internal_url("browser://flags\r\nEvil: 1").is_none());
    }

    #[test]
    fn test_render_all_25_interactive_oled_pages_and_xss_hardening() {
        let mut ctx = InternalPageContext {
            api_token: "tok_test_12345".into(),
            cert_error: Some(CertErrorContext {
                target_url: "https://evil.test/<script>alert(1)</script>".into(),
                host: "evil.test\"><script>alert(1)</script>".into(),
                error_code: "ERR_CERT_REVOKED".into(),
                issuer: "Evil CA </script><img src=x onerror=alert(1)>".into(),
                valid_range: "2020-2021".into(),
                spki_sha256: "deadbeef".into(),
            }),
            ..Default::default()
        };

        let rendered_slugs = [
            "urls",
            "version",
            "flags",
            "gpu",
            "process-manager",
            "net-internals",
            "crashes",
            "components",
            "sandbox",
            "media-internals",
            "policy",
            "tracing",
            "histograms",
            "discards",
            "system",
            "credits",
            "omnibox",
            "inspect",
            "performance",
            "logger",
            "diff",
            "apps",
            "userscripts",
            "history",
            "downloads",
            "cert-error",
            "https-warning",
        ];

        for slug in rendered_slugs {
            let html = render_internal_page_html(slug, &ctx)
                .unwrap_or_else(|| panic!("Expected rendered HTML for '{}'", slug));
            assert!(html.contains("#000000"), "{} must use OLED pure black", slug);
            assert!(html.contains("X-Singularity-Token"), "{} must pass IPC token", slug);
            assert!(html.contains("id=\"sg-filter\""), "{} must include filter box", slug);
            assert!(html.contains("id=\"sg-export-json\""), "{} must include export JSON", slug);
            assert!(html.contains("Content-Security-Policy"), "{} must enforce CSP", slug);
            assert!(!html.contains("onclick="), "{} must not use inline onclick handlers", slug);
            assert!(
                !html.contains("script-src 'unsafe-inline'"),
                "{} must not use unsafe-inline in script-src",
                slug
            );
            assert!(
                !html.contains("http://127.0.0.1:*"),
                "{} must not use wildcard loopback connect-src",
                slug
            );
            assert!(
                html.contains("sg-internal-api") && html.contains("sg-internal-api-reply"),
                "{} must support sandboxed iframe postMessage relay",
                slug
            );
        }

        // Verify cert-error thoroughly escapes malicious host/issuer payloads & uses data-action
        let cert_html = render_internal_page_html("cert-error", &ctx).unwrap();
        assert!(!cert_html.contains("<script>alert(1)</script>"));
        assert!(!cert_html.contains("<img src=x onerror=alert(1)>"));
        assert!(cert_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(cert_html.contains("data-action=\"history-back\""));
        let https_html = render_internal_page_html("https-warning", &ctx).unwrap();
        assert!(https_html.contains("data-action=\"history-back\""));

        // Verify aligned internal page API routes
        let flags_html = render_internal_page_html("flags", &ctx).unwrap();
        assert!(flags_html.contains("/api/flags/reset_all"));
        assert!(flags_html.contains("/api/flags/set"));
        let net_html = render_internal_page_html("net-internals", &ctx).unwrap();
        assert!(net_html.contains("/api/dns/clear_cache"));
        let crashes_html = render_internal_page_html("crashes", &ctx).unwrap();
        assert!(crashes_html.contains("/api/crashes/purge"));
        let omni_html = render_internal_page_html("omnibox", &ctx).unwrap();
        assert!(omni_html.contains("/api/omnibox/suggest?q="));
        let logger_html = render_internal_page_html("logger", &ctx).unwrap();
        assert!(logger_html.contains("/api/shields/logger_toggle"));
        ctx.userscripts.push(UserscriptSummaryEntry {
            id: "us-1".into(),
            name: "Sample".into(),
            version: "1.0".into(),
            enabled: true,
            matches: vec!["https://example.com/*".into()],
            risk_level: "Standard".into(),
        });
        let us_html = render_internal_page_html("userscripts", &ctx).unwrap();
        assert!(us_html.contains("/api/userscripts/delete"));
        assert!(!us_html.contains("/api/userscripts/remove"));

        // French rendering works cleanly
        ctx.language = "fr".into();
        let fr_urls = render_internal_page_html("chrome://urls", &ctx).unwrap();
        assert!(fr_urls.contains("<html lang=\"fr\">"));
        assert!(fr_urls.contains("Copier JSON"));

        // Unknown slug returns None
        assert!(render_internal_page_html("unknown-page", &ctx).is_none());
    }

    #[test]
    fn test_csp_nonce_isolation_and_postmessage_relay_hardening() {
        let ctx = InternalPageContext {
            api_token: "super_secret_token_xyz".into(),
            api_base_url: "http://127.0.0.1:41901".into(),
            csp_nonce: Some("nonceAbc123XYZ".into()),
            sandboxed_iframe_relay: true,
            cert_error: Some(CertErrorContext {
                target_url: "https://evil.test/__CSP_NONCE__".into(),
                host: "__CSP_NONCE__.evil.test".into(),
                error_code: "ERR_CERT_INVALID".into(),
                issuer: "Issuer __CSP_NONCE__".into(),
                valid_range: "2026".into(),
                spki_sha256: "abc".into(),
            }),
            ..Default::default()
        };

        let html = render_internal_page_html("cert-error", &ctx).unwrap();
        // Explicit CSP nonce is rendered into CSP meta and script tag
        assert!(html.contains("'nonce-nonceAbc123XYZ'"));
        assert!(html.contains("<script nonce=\"nonceAbc123XYZ\">"));
        // Untrusted content cannot leak or spoof literal __CSP_NONCE__
        assert!(!html.contains("__CSP_NONCE__"));
        assert!(html.contains("&#95;_CSP_NONCE__"));
        assert!(html.contains("\\u005F_CSP_NONCE__"));
        // Sandboxed iframe relay mode suppresses api_token from rendered HTML
        assert!(!html.contains("super_secret_token_xyz"));
        // postMessage listener verifies ev.source === window.parent and strictly requires SG_API_ORIGIN
        assert!(html.contains("ev.source !== window.parent"));
        assert!(html.contains("!SG_API_ORIGIN || ev.origin !== SG_API_ORIGIN"));
        assert!(html.contains("const targetOrigin = SG_API_ORIGIN;"));
        assert!(!html.contains("SG_API_ORIGIN || \"*\""));
    }

    #[test]
    fn test_render_downloads_page_brave_chrome_ui_and_csp() {
        let mut ctx = InternalPageContext {
            language: "fr".into(),
            api_token: "dl_tok_test".into(),
            csp_nonce: Some("dlNonce99".into()),
            ..Default::default()
        };

        let html = render_internal_page_html("browser://downloads", &ctx)
            .expect("browser://downloads must render instead of 404");

        assert!(html.contains("<html lang=\"fr\">"));
        assert!(html.contains("'nonce-dlNonce99'"));
        assert!(!html.contains("onclick="));
        assert!(html.contains("sgInternalApi(\"GET\", \"/api/downloads/list\""));
        assert!(html.contains("/api/downloads/action"));
        assert!(html.contains("clear_completed"));
        assert!(html.contains("Rechercher dans l&#39;historique des téléchargements"));
        assert!(html.contains("Tout effacer"));
        assert!(html.contains("Aujourd'hui"));
        assert!(html.contains("Hier"));
        assert!(html.contains("text-decoration: line-through; color: #7e8392;"));
        assert!(html.contains("Supprimé"));
        assert!(html.contains("auto_open"));
        assert!(html.contains("reveal"));
        assert!(html.contains("remove"));
        assert!(html.contains(":root[data-theme=\"soleil\"]"));

        // Alias normalization & English rendering also succeed
        ctx.language = "en".into();
        let en_html = render_internal_page_html("chrome://telechargements", &ctx)
            .expect("chrome://telechargements alias must resolve to downloads");
        assert!(en_html.contains("<html lang=\"en\">"));
        assert!(en_html.contains("Search download history"));
        assert!(en_html.contains("Clear all"));
    }

    #[test]
    fn test_render_history_page_brave_chrome_ui_and_csp() {
        let mut ctx = InternalPageContext {
            language: "fr".into(),
            api_token: "hist_tok_test".into(),
            csp_nonce: Some("histNonce42".into()),
            ..Default::default()
        };

        let html = render_internal_page_html("browser://history", &ctx)
            .expect("browser://history must render instead of returning None");

        assert!(html.contains("<html lang=\"fr\">"));
        assert!(html.contains("'nonce-histNonce42'"));
        assert!(html.contains("<script nonce=\"histNonce42\">"));
        assert!(!html.contains("onclick="));
        assert!(!html.contains("onchange="));
        assert!(!html.contains("onerror="));
        assert!(html.contains("Historique Singularity"));
        assert!(html.contains("Supprimer les 5 dernières min"));
        assert!(html.contains("Supprimer les 15 dernières min"));
        assert!(html.contains("Supprimer les données de navigation"));
        assert!(html.contains("Rechercher par mot-clé ou site..."));
        assert!(html.contains("Supprimer les résultats filtrés"));
        assert!(html.contains("Supprimer la sélection"));
        assert!(html.contains("Tout sélectionner"));
        assert!(html.contains("Annuler"));
        assert!(html.contains("sgInternalApi(\"GET\", \"/api/history/query?\""));
        assert!(html.contains("sgInternalApi(\"POST\", \"/api/history/delete_batch\""));
        assert!(html.contains("Aujourd'hui"));
        assert!(html.contains("Hier"));
        assert!(html.contains("weekday: \"long\""));
        assert!(html.contains(":root[data-theme=\"soleil\"]"));

        // Alias & English rendering also succeed
        ctx.language = "en".into();
        let en_html = render_internal_page_html("chrome://historique", &ctx)
            .expect("chrome://historique alias must resolve to history");
        assert!(en_html.contains("<html lang=\"en\">"));
        assert!(en_html.contains("Singularity History"));
        assert!(en_html.contains("Search by keyword or site..."));
        assert!(en_html.contains("Delete filtered results"));
        assert!(en_html.contains("Delete selected"));
    }

    #[test]
    fn test_fix18_history_purge_uses_delete_range_and_downloads_uses_toggle_auto_open() {
        let ctx = InternalPageContext {
            language: "en".into(),
            api_token: "tok_fix18".into(),
            ..Default::default()
        };

        let hist_html = render_internal_page_html("browser://history", &ctx)
            .expect("browser://history must render");
        let purge_start = hist_html
            .find("async function purgeLastMinutes(minutes)")
            .expect("purgeLastMinutes function must exist");
        let purge_body = &hist_html[purge_start..purge_start + 500];
        assert!(
            purge_body.contains("sgInternalApi(\"POST\", \"/api/history/delete_range\""),
            "purgeLastMinutes must call /api/history/delete_range"
        );
        assert!(
            !purge_body.contains("/api/history/delete_batch"),
            "purgeLastMinutes must not call /api/history/delete_batch"
        );
        assert!(
            purge_body.contains("sgInternalApi(\"POST\", \"/api/history/delete\""),
            "purgeLastMinutes must keep 404 fallback to /api/history/delete"
        );

        let dl_html = render_internal_page_html("browser://downloads", &ctx)
            .expect("browser://downloads must render");
        assert!(
            dl_html.contains("\"toggle_auto_open\""),
            "browser://downloads must use toggle_auto_open action"
        );
        assert!(
            !dl_html.contains("action === \"auto_open\""),
            "browser://downloads must not check legacy action === \"auto_open\""
        );
        assert!(
            dl_html.contains("res.data.ok === false"),
            "browser://downloads must handle ok === false responses"
        );
    }

    #[test]
    fn test_opt12_cow_escaping_and_internal_pages_dom_optimizations() {
        // safe_json_for_script returns Cow::Borrowed on clean JSON (zero-copy)
        let clean_json = r#"{"ok":true,"items":["a","b"],"count":42}"#;
        let clean_res = safe_json_for_script(clean_json);
        assert!(matches!(clean_res, Cow::Borrowed(_)));
        assert_eq!(clean_res.as_ref(), clean_json);

        // safe_json_for_script escapes all dangerous tokens in a single pass
        let dirty_json = "{\"html\":\"</script>&>\",\"sep\":\"a\u{2028}b\u{2029}c\",\"m\":\"__CSP_NONCE__\"}";
        let dirty_res = safe_json_for_script(dirty_json);
        assert!(matches!(dirty_res, Cow::Owned(_)));
        assert!(!dirty_res.contains('<'));
        assert!(!dirty_res.contains('>'));
        assert!(!dirty_res.contains('&'));
        assert!(!dirty_res.contains('\u{2028}'));
        assert!(!dirty_res.contains('\u{2029}'));
        assert!(!dirty_res.contains("__CSP_NONCE__"));
        assert!(dirty_res.contains("\\u003C/script\\u003E\\u0026\\u003E"));
        assert!(dirty_res.contains("a\\u2028b\\u2029c"));
        assert!(dirty_res.contains("\\u005F_CSP_NONCE__"));

        // neutralize_csp_marker_html returns Cow::Borrowed when marker is absent
        let clean_html = "<div>Hello</div>";
        assert!(matches!(neutralize_csp_marker_html(clean_html), Cow::Borrowed(_)));
        let dirty_html = "<div>__CSP_NONCE__</div>";
        let neutralized = neutralize_csp_marker_html(dirty_html);
        assert!(matches!(neutralized, Cow::Owned(_)));
        assert_eq!(neutralized.as_ref(), "<div>&#95;_CSP_NONCE__</div>");

        let ctx = InternalPageContext {
            language: "en".into(),
            api_token: "tok_opt12".into(),
            ..Default::default()
        };

        // sgApi delegates to sgInternalApi (single postMessage relay definition)
        let hist_html = render_internal_page_html("browser://history", &ctx).unwrap();
        assert_eq!(
            hist_html.matches("type: \"sg-internal-api\"").count(),
            1,
            "sgApi must delegate to sgInternalApi without duplicating the relay block"
        );
        assert!(hist_html.contains("const dayHeaderCache = new Map();"));
        assert!(hist_html.contains("document.createDocumentFragment()"));
        assert!(hist_html.contains("rootEl.replaceChildren(frag)"));
        assert_eq!(
            hist_html.matches("new Intl.DateTimeFormat(").count(),
            1,
            "browser://history must instantiate Intl.DateTimeFormat only once"
        );

        // browser://downloads uses cached Intl/SVG, DocumentFragment, incremental card update, and 120ms debounce
        let dl_html = render_internal_page_html("browser://downloads", &ctx).unwrap();
        assert!(dl_html.contains("const dayGroupCache = new Map();"));
        assert!(dl_html.contains("const svgIconCache = new Map();"));
        assert!(dl_html.contains("tpl.cloneNode(true)"));
        assert!(dl_html.contains("document.createDocumentFragment()"));
        assert!(dl_html.contains("rootEl.replaceChildren(frag)"));
        assert!(dl_html.contains("data-dl-card-id"));
        assert!(dl_html.contains("ref.card.replaceWith(nextRef.card)"));
        assert!(dl_html.contains("scheduleSearchRender()"));
        assert!(dl_html.contains("}, 120);"));
        assert!(!dl_html.contains("innerHTML"));
        assert_eq!(
            dl_html.matches("new Intl.DateTimeFormat(").count(),
            2,
            "browser://downloads must instantiate Intl.DateTimeFormat only once per formatter (date + clock)"
        );
    }

    #[test]
    fn test_opt12_all_internal_pages_scripts_pass_node_check() {
        use std::io::Write as IoWrite;
        use std::process::{Command, Stdio};

        let slugs = [
            "urls",
            "version",
            "flags",
            "gpu",
            "process-manager",
            "net-internals",
            "crashes",
            "components",
            "sandbox",
            "media-internals",
            "policy",
            "tracing",
            "histograms",
            "discards",
            "system",
            "credits",
            "omnibox",
            "inspect",
            "performance",
            "logger",
            "diff",
            "apps",
            "userscripts",
            "history",
            "downloads",
            "cert-error",
            "https-warning",
        ];

        for lang in ["en", "fr"] {
            let ctx = InternalPageContext {
                language: lang.into(),
                api_token: "tok_check".into(),
                csp_nonce: Some("nonceCheck123".into()),
                ..Default::default()
            };

            for slug in slugs {
                let html = render_internal_page_html(slug, &ctx)
                    .unwrap_or_else(|| panic!("Expected HTML for {slug}"));
                let marker = "<script nonce=\"nonceCheck123\">";
                let start = html
                    .find(marker)
                    .unwrap_or_else(|| panic!("Missing script tag on {slug} ({lang})"))
                    + marker.len();
                let end = html[start..]
                    .find("</script>")
                    .unwrap_or_else(|| panic!("Missing closing </script> on {slug} ({lang})"))
                    + start;
                let script = &html[start..end];

                // Ensure node --check validates the exact inline script without syntax errors
                match Command::new("node")
                    .arg("--check")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                {
                    Ok(mut child) => {
                        if let Some(mut stdin) = child.stdin.take() {
                            stdin
                                .write_all(script.as_bytes())
                                .expect("write script to node stdin");
                        }
                        let output = child.wait_with_output().expect("wait for node --check");
                        assert!(
                            output.status.success(),
                            "node --check failed for browser://{slug} ({lang}): {}",
                            String::from_utf8_lossy(&output.stderr)
                        );
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return;
                    }
                    Err(e) => panic!("failed to launch node --check: {e}"),
                }
            }
        }
    }

    #[test]
    fn test_feat09_history_brave_time_ranges_and_per_site_delete() {
        for (lang, expected_60m, expected_24h, expected_7d, expected_site_lbl) in [
            (
                "fr",
                "Dernière heure (60 min)",
                "Dernières 24 heures (1440 min)",
                "7 derniers jours (10080 min)",
                "Supprimer tout de ce site",
            ),
            (
                "en",
                "Last hour (60 min)",
                "Last 24 hours (1440 min)",
                "Last 7 days (10080 min)",
                "Delete all from this site",
            ),
        ] {
            let ctx = InternalPageContext {
                language: lang.into(),
                api_token: "tok_feat09".into(),
                ..Default::default()
            };

            let html = render_internal_page_html("browser://history", &ctx)
                .expect("browser://history must render");

            // Existing 5m / 15m / clear-all controls remain intact
            assert!(html.contains("id=\"sg-hist-del-5m\""));
            assert!(html.contains("id=\"sg-hist-del-15m\""));
            assert!(html.contains("id=\"sg-hist-clear-all\""));

            // Brave standard time ranges: 60 min, 24h (1440 min), 7d (10080 min)
            assert!(html.contains("id=\"sg-hist-del-60m\""));
            assert!(html.contains("data-hist-purge-mins=\"60\""));
            assert!(html.contains(expected_60m));
            assert!(html.contains("id=\"sg-hist-del-1440m\""));
            assert!(html.contains("data-hist-purge-mins=\"1440\""));
            assert!(html.contains(expected_24h));
            assert!(html.contains("id=\"sg-hist-del-10080m\""));
            assert!(html.contains("data-hist-purge-mins=\"10080\""));
            assert!(html.contains(expected_7d));

            // Wired to purgeLastMinutes -> /api/history/delete_range
            assert!(html.contains("purgeLastMinutes(60)"));
            assert!(html.contains("purgeLastMinutes(1440)"));
            assert!(html.contains("purgeLastMinutes(10080)"));
            assert!(html.contains("sgInternalApi(\"POST\", \"/api/history/delete_range\""));

            // Per-site deletion button, confirmation modal, POST /api/history/delete { domain }, refresh
            assert!(html.contains("data-hist-del-site"));
            assert!(html.contains("sg-hist-row-del-site"));
            assert!(html.contains(expected_site_lbl));
            assert!(html.contains("async function deleteSiteHistory(domain)"));
            let del_site_start = html
                .find("async function deleteSiteHistory(domain)")
                .expect("deleteSiteHistory must exist");
            let del_site_body = &html[del_site_start..del_site_start + 520];
            assert!(del_site_body.contains("sgInternalApi(\"POST\", \"/api/history/delete\""));
            assert!(del_site_body.contains("domain: dom"));
            assert!(del_site_body.contains("await loadHistory(false)"));
            assert!(html.contains("openConfirmModal(\n          T.confirmDeleteSiteTitle"));
            assert!(
                !html.contains("innerHTML"),
                "browser://history must stay HTML-safe without innerHTML"
            );
        }
    }

    #[test]
    fn test_sandboxed_iframe_relay_uses_postmessage_even_with_http_location_origin() {
        let ctx = InternalPageContext {
            language: "fr".into(),
            sandboxed_iframe_relay: true,
            ..Default::default()
        };
        let html = render_internal_page_html("browser://downloads", &ctx)
            .expect("browser://downloads must render");
        assert!(
            html.contains("const SG_SANDBOXED_RELAY = true;"),
            "sandboxed_iframe_relay=true must emit SG_SANDBOXED_RELAY = true"
        );
        assert!(
            html.contains("SG_SANDBOXED_RELAY || window.origin === \"null\""),
            "sgInternalApi must detect sandboxed iframe via SG_SANDBOXED_RELAY and window.origin === 'null', not only window.location.origin"
        );
        assert!(
            html.contains("sg-downloads-changed"),
            "browser://downloads must listen for live sg-downloads-changed notifications from parent"
        );
        assert!(
            html.contains("sg-open-internal"),
            "sandboxed internal pages must relay browser:// link clicks to parent modal"
        );
    }

    #[test]
    fn test_zone04_internal_pages_js_stability_fixes() {
        let ctx = InternalPageContext {
            language: "en".into(),
            api_token: "tok_zone04".into(),
            ..Default::default()
        };
        let hist_html = render_internal_page_html("browser://history", &ctx).unwrap();
        assert!(
            hist_html.contains("now.getDate() - 1"),
            "browser://history must compute yesterday cleanly across DST transitions"
        );
        assert!(
            !hist_html.contains("todayStart - 86400000"),
            "browser://history must not subtract fixed 86400000ms for yesterday"
        );
        assert!(
            hist_html.contains("if (moreBtn.isConnected) moreBtn.disabled = false;"),
            "browser://history must re-enable Load More button if fetch fails"
        );
        assert!(
            !hist_html.contains("ev.target.closest("),
            "browser://history and shell must guard ev.target before calling closest()"
        );

        let dl_html = render_internal_page_html("browser://downloads", &ctx).unwrap();
        assert!(
            dl_html.contains("now.getDate() - 1"),
            "browser://downloads must compute yesterday cleanly across DST transitions"
        );
        assert!(
            dl_html.contains("pendingReload = true;"),
            "browser://downloads must coalesce concurrent reloads instead of dropping them"
        );
        assert!(
            !dl_html.contains("ev.target.closest("),
            "browser://downloads must guard ev.target before calling closest()"
        );
    }

    #[test]
    fn test_part15_navigation_error_states_and_nan_safety() {
        let mut ctx = InternalPageContext {
            language: "en".into(),
            api_token: "tok_p15".into(),
            perf_metrics: PerformanceSnapshot {
                fps_current: f32::NAN,
                fps_target: 200,
                frame_time_ms: f32::INFINITY,
                total_rss_mb: f64::NEG_INFINITY,
                active_tabs: 2,
                hibernated_tabs: 1,
                shield_blocked_session: 42,
            },
            ..Default::default()
        };
        ctx.flags.clear();
        ctx.components.clear();
        ctx.sandbox_layers.clear();
        ctx.policies.clear();
        ctx.system_kv.clear();

        let perf_html = render_internal_page_html("performance", &ctx).unwrap();
        assert!(perf_html.contains("id=\"sg-nav-back\""));
        assert!(perf_html.contains("id=\"sg-nav-home\""));
        assert!(perf_html.contains("data-action=\"go-start\""));
        assert!(perf_html.contains("id=\"sg-error-banner\""));
        assert!(perf_html.contains("id=\"sg-filter-empty\""));
        assert!(!perf_html.contains("NaN FPS"));
        assert!(!perf_html.contains("inf ms"));

        // Empty-state notices render cleanly when diagnostic lists are empty
        assert!(render_internal_page_html("flags", &ctx)
            .unwrap()
            .contains("No experimental flags registered."));
        assert!(render_internal_page_html("components", &ctx)
            .unwrap()
            .contains("No managed browser components reported."));
        assert!(render_internal_page_html("sandbox", &ctx)
            .unwrap()
            .contains("No sandbox layer diagnostics reported."));
        assert!(render_internal_page_html("policy", &ctx)
            .unwrap()
            .contains("No active enterprise or hardening policies reported."));
        assert!(render_internal_page_html("system", &ctx)
            .unwrap()
            .contains("No system diagnostic fields reported."));
    }
}
