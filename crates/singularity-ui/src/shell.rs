//! Singularity OLED Pure Black (`#000000`) 200Hz+ Native UI Shell Orchestrator.

use crate::bookmarks_store::BookmarksStore;
use crate::cursor::CustomCursorEngine;
use crate::history_store::HistoryStore;
use crate::keybinds::{
    CommandChainStore, CommandRegistry, KeyChord, KeymapPreset, KeymapTable,
    MouseGestureRecognizer, MruTabCycler,
};
use crate::omnibox::{OmniboxEngine, SearchEngineRegistry};
use crate::page_tools::{CollectionsStore, NotesStore, PdfAnnotationStore, ReadingListStore};
use crate::profiles::{
    ContainerRegistry, CustomizationStore, ProfileRegistry, SitePermissionsStore,
    WorkspaceSessionStore,
};
use crate::pwa::PwaRegistry;
use crate::roaming_store::{RoamingSingularityStore, SavedTabEntry, TabHandoffPayload};
use crate::theme::SingularityThemeManifest;
use crate::userscripts::UserscriptManager;
use crate::vim::VimModalEngine;
use singularity_cast::OptInCastController;
use singularity_core::{
    AdblockLevel, CookieBlockingLevel, FingerprintProtectionLevel, SingularityCoreOrchestrator,
    SiteShieldsPolicy,
};
use singularity_media::{
    DirectStreamRecorder, LiveCaptionsConfig, LiveCaptionsEngine, MediaSessionRegistry,
    OledMediaPlayer, PerTabAudioDspManager, ReadAloudSession, TenBandParametricEqualizer,
    TtsConfig,
};
use singularity_settings_registry::{
    schema::{SettingCategory, SettingValue},
    search::VirtualizedViewport,
    storage::TomlSettingsSnapshot,
    FlagsStore, PolicyEngine, PolicyEnforcement,
};
use singularity_sync::SingularitySyncEngine;
use singularity_translate::{OfflineTranslationEngine, TranslationPrefs};
use singularity_vault::{Argon2idConfig, SingularityVault};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Instant;
use zeroize::Zeroizing;

/// Interactive Argon2id parameters (19 MiB OWASP recommended profile for fast desktop unlock + strong GPU resistance).
pub const DESKTOP_VAULT_KDF: Argon2idConfig = Argon2idConfig {
    memory_kib: 19_456,
    iterations: 2,
    parallelism: 1,
};

/// Default vault auto-lock timeout (15 minutes of inactivity).
pub const DEFAULT_VAULT_AUTO_LOCK_SECS: u64 = 900;

/// Complete Singularity Browser Shell integrating all architectural subsystems and `%APPDATA%\.singularity`.
pub struct SingularityBrowserShell {
    pub core: SingularityCoreOrchestrator,
    pub vault: SingularityVault,
    pub roaming: RoamingSingularityStore,
    pub equalizer: TenBandParametricEqualizer,
    pub audio_dsp: PerTabAudioDspManager,
    pub media_player: OledMediaPlayer,
    pub stream_recorder: DirectStreamRecorder,
    pub media_sessions: MediaSessionRegistry,
    pub tts_session: ReadAloudSession,
    pub live_captions: LiveCaptionsEngine,
    pub theme: SingularityThemeManifest,
    pub cursor_engine: CustomCursorEngine,
    pub vim_engine: VimModalEngine,
    pub flags: FlagsStore,
    pub policy: PolicyEngine,
    pub sync_engine: Option<SingularitySyncEngine>,
    pub translate_engine: Arc<RwLock<OfflineTranslationEngine>>,
    pub cast_controller: OptInCastController,
    pub omnibox: OmniboxEngine,
    pub history_store: HistoryStore,
    pub bookmarks_store: BookmarksStore,
    pub collections: CollectionsStore,
    pub notes: NotesStore,
    pub reading_list: ReadingListStore,
    pub pdf_annotations: PdfAnnotationStore,
    pub commands: CommandRegistry,
    pub keybinds: KeymapTable,
    pub command_chains: CommandChainStore,
    pub gestures: MouseGestureRecognizer,
    pub mru_cycler: MruTabCycler,
    pub profiles: ProfileRegistry,
    pub containers: ContainerRegistry,
    pub workspaces: WorkspaceSessionStore,
    pub permissions: SitePermissionsStore,
    pub customization: CustomizationStore,
    pub userscripts: UserscriptManager,
    pub pwas: PwaRegistry,
    pub settings_search_query: String,
    pub settings_category_filter: Option<SettingCategory>,
    pub settings_scroll_offset_px: usize,
    pub private_browsing_active: bool,
    /// Verified master password kept strictly in zeroized Rust memory (never cached in JS).
    verified_vault_master: Option<Zeroizing<Vec<u8>>>,
    /// Monotonic clock timestamp immune to wall-clock / NTP jumps.
    vault_last_activity: Instant,
    pub vault_auto_lock_secs: u64,
}

impl SingularityBrowserShell {
    pub fn launch() -> Result<Self, String> {
        Self::launch_with_launch_args(None, None, false)
    }

    pub fn launch_with_options(
        detach_handoff_id: Option<&str>,
        force_new_window: bool,
    ) -> Result<Self, String> {
        Self::launch_with_launch_args(detach_handoff_id, None, force_new_window)
    }

    /// Launches a browser shell anchored to an isolated profile directory.
    pub fn launch_at_dir(root_dir: std::path::PathBuf) -> Result<Self, String> {
        let roaming = RoamingSingularityStore::open_at(root_dir)?;
        Self::launch_with_roaming(roaming)
    }

    pub fn launch_with_launch_args(
        detach_handoff_id: Option<&str>,
        restore_session_id: Option<&str>,
        force_new_window: bool,
    ) -> Result<Self, String> {
        let roaming = RoamingSingularityStore::open_default_with_launch_args(
            detach_handoff_id,
            restore_session_id,
            force_new_window,
        )?;
        Self::launch_with_roaming(roaming)
    }

    fn launch_with_roaming(roaming: RoamingSingularityStore) -> Result<Self, String> {
        Self::launch_with_roaming_and_policy(roaming, None)
    }

    fn launch_with_roaming_and_policy(
        mut roaming: RoamingSingularityStore,
        policy_override: Option<PolicyEngine>,
    ) -> Result<Self, String> {
        let root_dir = roaming.root_dir().to_path_buf();
        let mut translate_prefs = TranslationPrefs::default();
        let trimmed_lang = roaming.profile.language.trim();
        if !trimmed_lang.is_empty() {
            translate_prefs.target_lang = trimmed_lang.to_ascii_lowercase();
        }

        // Parallelize CPU-bound `SingularityCoreOrchestrator::boot()` with disk-bound store loads
        // across 3 scoped I/O worker threads (zero external deps, deterministic join before return).
        let (
            mut core,
            saved_toml,
            policy,
            persisted_downloads,
            flags,
            translate_engine,
            mut history_store,
            mut bookmarks_store,
            collections,
            notes,
            reading_list,
            keybinds,
            command_chains,
            profiles,
            containers,
            workspaces,
            permissions,
            customization,
            userscripts,
            pwas,
            search_engines,
        ) = {
            let roaming_ref = &roaming;
            let root_ref = root_dir.as_path();
            std::thread::scope(|s| -> Result<_, String> {
                let h_hist_bm = s.spawn(move || {
                    let history_store = HistoryStore::load_from_dir(root_ref)
                        .unwrap_or_else(|_| HistoryStore::new(100_000));
                    let bookmarks_store = BookmarksStore::load_from_dir(root_ref)
                        .unwrap_or_else(|_| BookmarksStore::new());
                    (history_store, bookmarks_store)
                });

                let h_cfg_net = s.spawn(move || {
                    let saved_toml = roaming_ref.load_settings_toml();
                    let policy =
                        policy_override.unwrap_or_else(PolicyEngine::load_default_linux_policies);
                    let persisted_downloads = roaming_ref.load_downloads_history();
                    let mut flags = FlagsStore::new();
                    if let Ok(raw_flags) = std::fs::read_to_string(root_ref.join("flags.toml")) {
                        let _ = flags.import_toml(&raw_flags);
                    }
                    let translate_engine =
                        Arc::new(RwLock::new(OfflineTranslationEngine::new(translate_prefs)));
                    (saved_toml, policy, persisted_downloads, flags, translate_engine)
                });

                let h_aux_stores = s.spawn(move || -> Result<_, String> {
                    let collections =
                        CollectionsStore::load_from_path(&root_ref.join("collections.json"))
                            .unwrap_or_else(|_| CollectionsStore::new());
                    let notes = NotesStore::load_from_path(&root_ref.join("notes.json"))
                        .unwrap_or_else(|_| NotesStore::new());
                    let reading_list =
                        ReadingListStore::load_from_path(&root_ref.join("reading_list.json"))
                            .unwrap_or_else(|_| ReadingListStore::new());
                    let keybinds = KeymapTable::load_or_default(&root_ref.join("keybinds.json"));
                    let search_engines =
                        load_search_engines_or_default(&root_ref.join("search_engines.json"));
                    let command_chains =
                        CommandChainStore::load_from_path(&root_ref.join("command_chains.json"))
                            .unwrap_or_else(|_| CommandChainStore::new());
                    let profiles = ProfileRegistry::load_from_path(&root_ref.join("profiles.json"))
                        .unwrap_or_else(|_| ProfileRegistry::new_default());
                    let containers =
                        ContainerRegistry::load_from_path(&root_ref.join("containers.json"))
                            .unwrap_or_else(|_| ContainerRegistry::new());
                    let workspaces =
                        WorkspaceSessionStore::load_from_path(&root_ref.join("workspaces.json"))
                            .unwrap_or_default();
                    let permissions =
                        SitePermissionsStore::load_from_path(&root_ref.join("permissions.json"))
                            .unwrap_or_else(|_| SitePermissionsStore::new_hardened());
                    let customization =
                        CustomizationStore::load_from_path(&root_ref.join("customization.json"))
                            .unwrap_or_default();
                    let userscripts = UserscriptManager::open_at(root_ref).or_else(|_| {
                        quarantine_corrupt_store_file(
                            &root_ref.join("userscripts").join("index.json"),
                        );
                        UserscriptManager::open_at(root_ref).or_else(|_| {
                            UserscriptManager::open_at(&root_ref.join("recovery-userscripts"))
                        })
                    })?;
                    let pwas = PwaRegistry::open_at(root_ref)
                        .or_else(|_| {
                            quarantine_corrupt_store_file(
                                &root_ref.join("apps").join("registry.json"),
                            );
                            PwaRegistry::open_at(root_ref).or_else(|_| {
                                PwaRegistry::open_at(&root_ref.join("recovery-pwas"))
                            })
                        })
                        .map_err(|e| format!("Failed to initialize PWA registry: {e}"))?;
                    Ok((
                        collections,
                        notes,
                        reading_list,
                        keybinds,
                        command_chains,
                        profiles,
                        containers,
                        workspaces,
                        permissions,
                        customization,
                        userscripts,
                        pwas,
                        search_engines,
                    ))
                });

                let core = SingularityCoreOrchestrator::boot()?;
                let (history_store, bookmarks_store) = h_hist_bm
                    .join()
                    .map_err(|_| "History/bookmarks boot thread panicked".to_string())?;
                let (saved_toml, policy, persisted_downloads, flags, translate_engine) = h_cfg_net
                    .join()
                    .map_err(|_| "Config/flags boot thread panicked".to_string())?;
                let (
                    collections,
                    notes,
                    reading_list,
                    keybinds,
                    command_chains,
                    profiles,
                    containers,
                    workspaces,
                    permissions,
                    customization,
                    userscripts,
                    pwas,
                    search_engines,
                ) = h_aux_stores
                    .join()
                    .map_err(|_| "Aux stores boot thread panicked".to_string())??;

                Ok((
                    core,
                    saved_toml,
                    policy,
                    persisted_downloads,
                    flags,
                    translate_engine,
                    history_store,
                    bookmarks_store,
                    collections,
                    notes,
                    reading_list,
                    keybinds,
                    command_chains,
                    profiles,
                    containers,
                    workspaces,
                    permissions,
                    customization,
                    userscripts,
                    pwas,
                    search_engines,
                ))
            })?
        };

        // Restore persisted user overrides across the 2,500+ settings registry from `%APPDATA%\.singularity\settings.toml`
        // and inspect any explicit `mullvad.killswitch.*` entries with deterministic precedence:
        // canonical key > legacy alias > `roaming.profile.strict_mullvad_killswitch`.
        let mut toml_strict_override: Option<bool> = None;
        let mut toml_block_lan_override: Option<bool> = None;
        if let Some(saved_toml) = saved_toml {
            if saved_toml.contains("mullvad.killswitch.") {
                if let Ok(snap) = TomlSettingsSnapshot::from_toml_str(&saved_toml) {
                    toml_strict_override = resolve_bool_setting_override(
                        &snap.overrides,
                        "mullvad.killswitch.strict_socket_drop",
                        "mullvad.killswitch.strict_fail_closed",
                    );
                    toml_block_lan_override = resolve_bool_setting_override(
                        &snap.overrides,
                        "mullvad.killswitch.block_lan_traffic",
                        "mullvad.killswitch.block_lan_rfc1918",
                    );
                }
            }
            let _ = core.settings.import_toml_with_policy(&saved_toml, true);
        }

        // Apply enterprise/managed policy overlay (read-only if present)
        let _ = core.settings.apply_policy_engine(&policy);

        // Reconcile download preferences between `roaming.profile` and `core.settings`
        // (`downloads.storage.default_dir_path`, `downloads.storage.ask_where_to_save`),
        // then configure `core.download_manager` and restore persisted `downloads_history.json`.
        if let Some(entry) = core.settings.get("downloads.storage.default_dir_path") {
            if entry.is_modified() {
                if let Some(dir) = entry.current_value.as_str() {
                    let trimmed = dir.trim();
                    roaming.profile.download_dir = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_string())
                    };
                }
            } else if let Some(ref dir) = roaming.profile.download_dir {
                let trimmed = dir.trim();
                if !trimmed.is_empty() {
                    let _ = core.settings.set(
                        "downloads.storage.default_dir_path",
                        SettingValue::Text(trimmed.to_string()),
                    );
                }
            }
        }
        if let Some(entry) = core.settings.get("downloads.storage.ask_where_to_save") {
            if entry.is_modified() {
                if let Some(ask) = entry.current_value.as_bool() {
                    roaming.profile.ask_where_to_save = ask;
                }
            } else if roaming.profile.ask_where_to_save {
                let _ = core.settings.set(
                    "downloads.storage.ask_where_to_save",
                    SettingValue::Bool(true),
                );
            }
        }
        normalize_auto_open_extensions(&mut roaming.profile.auto_open_safe_extensions);

        if let Some(ref dir) = roaming.profile.download_dir {
            let trimmed = dir.trim();
            if !trimmed.is_empty() {
                apply_download_dir_to_manager(&mut core.download_manager, trimmed);
            }
        }
        if !persisted_downloads.is_empty() {
            core.download_manager.import_records(persisted_downloads);
        }

        // Configure Mullvad Kill-Switch for real end users with explicit precedence:
        // 1. Mandatory enterprise `PolicyEngine` override (canonical key wins over legacy alias).
        // 2. Explicit `mullvad.killswitch.*` override in `settings.toml` (canonical key wins over legacy alias),
        //    so both explicit activation (`true`) and explicit deactivation (`false`) are respected.
        // 3. Recommended enterprise `PolicyEngine` default (canonical key wins over legacy alias).
        // 4. Fallback to `roaming.profile.strict_mullvad_killswitch` when neither policy nor `settings.toml` specifies it.
        let policy_mandatory_strict = resolve_policy_bool_override(
            &policy,
            "mullvad.killswitch.strict_socket_drop",
            "mullvad.killswitch.strict_fail_closed",
            PolicyEnforcement::Mandatory,
        );
        let policy_recommended_strict = resolve_policy_bool_override(
            &policy,
            "mullvad.killswitch.strict_socket_drop",
            "mullvad.killswitch.strict_fail_closed",
            PolicyEnforcement::Recommended,
        );
        let policy_mandatory_block_lan = resolve_policy_bool_override(
            &policy,
            "mullvad.killswitch.block_lan_traffic",
            "mullvad.killswitch.block_lan_rfc1918",
            PolicyEnforcement::Mandatory,
        );
        let policy_recommended_block_lan = resolve_policy_bool_override(
            &policy,
            "mullvad.killswitch.block_lan_traffic",
            "mullvad.killswitch.block_lan_rfc1918",
            PolicyEnforcement::Recommended,
        );
        let effective_strict = policy_mandatory_strict
            .or(toml_strict_override)
            .or(policy_recommended_strict)
            .unwrap_or(roaming.profile.strict_mullvad_killswitch);
        let effective_block_lan = policy_mandatory_block_lan
            .or(toml_block_lan_override)
            .or(policy_recommended_block_lan)
            .unwrap_or(effective_strict);
        core.mullvad_vpn
            .kill_switch()
            .set_strict_enabled(effective_strict);
        core.mullvad_vpn
            .kill_switch()
            .set_block_lan_rfc1918(effective_block_lan);
        roaming.profile.strict_mullvad_killswitch = effective_strict;

        // Keep `core.settings` coherent with the effective startup kill-switch state (e.g. when
        // inherited from `roaming.profile` or a legacy alias) without failing if policy-locked.
        if core
            .settings
            .get("mullvad.killswitch.strict_socket_drop")
            .and_then(|e| e.current_value.as_bool())
            != Some(effective_strict)
            && !core
                .settings
                .is_policy_locked("mullvad.killswitch.strict_socket_drop")
        {
            let _ = core.settings.set(
                "mullvad.killswitch.strict_socket_drop",
                SettingValue::Bool(effective_strict),
            );
        }
        if core
            .settings
            .get("mullvad.killswitch.block_lan_traffic")
            .and_then(|e| e.current_value.as_bool())
            != Some(effective_block_lan)
            && !core
                .settings
                .is_policy_locked("mullvad.killswitch.block_lan_traffic")
        {
            let _ = core.settings.set(
                "mullvad.killswitch.block_lan_traffic",
                SettingValue::Bool(effective_block_lan),
            );
        }

        // Wire live hot-reload hook so kill-switch changes in the Settings Registry apply immediately
        let ks_arc = Arc::clone(core.mullvad_vpn.kill_switch());
        core.settings.register_hot_reload_hook(Arc::new(move |evt| {
            if let SettingValue::Bool(b) = evt.new_value {
                match evt.key.as_str() {
                    "mullvad.killswitch.strict_socket_drop"
                    | "mullvad.killswitch.strict_fail_closed" => ks_arc.set_strict_enabled(b),
                    "mullvad.killswitch.block_lan_traffic"
                    | "mullvad.killswitch.block_lan_rfc1918" => ks_arc.set_block_lan_rfc1918(b),
                    _ => {}
                }
            }
        }));

        let _ = core.mullvad_vpn.switch_relay_route(
            &roaming.profile.mullvad_entry_relay,
            &roaming.profile.mullvad_exit_relay,
            roaming.profile.mullvad_multihop,
        );

        if let Some(ref saved_acc) = roaming.tokens.saved_mullvad_account {
            if core
                .mullvad_vpn
                .authenticate_16_digit_account(saved_acc)
                .is_ok()
                && roaming.profile.mullvad_auto_connect
            {
                let _ = core.mullvad_vpn.connect_tunnel(true, true);
            }
        }

        // Always start locked until the user authenticates or creates a master password
        let vault = SingularityVault::new_locked(DESKTOP_VAULT_KDF);

        let initial_tab_title = if roaming.profile.language.eq_ignore_ascii_case("fr") {
            "Singularity • Nouvel onglet"
        } else {
            "Singularity • New Tab"
        };
        core.tab_manager.open_tab(
            initial_tab_title,
            "singularity://newtab",
            "singularity.internal",
            &core.chromium_bridge,
        );

        // Reconcile existing roaming profile bookmarks & history into the structured v3 stores
        // so Omnibox ranking and NTP recent links see 100% of user data immediately after upgrade.
        let now_ts = crate::roaming_store::unix_now();
        let mut bookmarks_backfilled = false;
        for bm in &roaming.profile.bookmarks {
            let trimmed_url = bm.url.trim();
            if trimmed_url.is_empty() || bookmarks_store.has_canonical_url(trimmed_url) {
                continue;
            }
            let trimmed_title = bm.title.trim();
            let title = if trimmed_title.is_empty() {
                trimmed_url.to_string()
            } else {
                trimmed_title.to_string()
            };
            if bookmarks_store
                .add_node(
                    crate::bookmarks_store::NewBookmarkNode {
                        parent_id: crate::bookmarks_store::ROOT_BOOKMARK_BAR.to_string(),
                        position: None,
                        kind: crate::bookmarks_store::BookmarkNodeKind::Url,
                        title,
                        url: Some(trimmed_url.to_string()),
                        nickname: None,
                        description: None,
                        tags: Vec::new(),
                        icon_only: false,
                        custom_icon: None,
                    },
                    now_ts,
                )
                .is_ok()
            {
                bookmarks_backfilled = true;
            }
        }
        if bookmarks_backfilled {
            let _ = bookmarks_store.save_to_dir(&root_dir);
        }

        if history_store.url_count() == 0 && !roaming.profile.history.is_empty() {
            let mut history_backfilled = false;
            for item in roaming.profile.history.iter().rev() {
                let ts = if item.visited_unix == 0 {
                    now_ts
                } else {
                    item.visited_unix
                };
                if history_store
                    .record_visit(
                        &item.url,
                        &item.title,
                        crate::history_store::VisitTransitionType::Link,
                        None,
                        None,
                        None,
                        ts,
                    )
                    .is_some()
                {
                    history_backfilled = true;
                }
            }
            if history_backfilled {
                let _ = history_store.save_to_dir(&root_dir);
            }
        }

        let sync_engine = match roaming.load_sync_chain() {
            Ok(Some(record)) => {
                let platform = if record.platform.trim().is_empty() {
                    std::env::consts::OS
                } else {
                    record.platform.as_str()
                };
                let device_name = if record.device_name.trim().is_empty() {
                    "Singularity Desktop"
                } else {
                    record.device_name.as_str()
                };
                let restored_unix = if record.created_unix > 0 {
                    record.created_unix
                } else {
                    now_ts
                };
                match singularity_sync::SyncMnemonic::from_24_words(&record.permanent_phrase) {
                    Ok(mnemonic) => {
                        if let Some(ref persisted_state) = record.state {
                            SingularitySyncEngine::restore_from_persisted_state(
                                mnemonic,
                                persisted_state,
                            )
                            .ok()
                            .or_else(|| {
                                SingularitySyncEngine::join_from_24_words(
                                    &record.permanent_phrase,
                                    restored_unix,
                                    device_name,
                                    platform,
                                )
                                .ok()
                            })
                        } else {
                            SingularitySyncEngine::join_from_24_words(
                                &record.permanent_phrase,
                                restored_unix,
                                device_name,
                                platform,
                            )
                            .ok()
                        }
                    }
                    Err(_) => None,
                }
            }
            Ok(None) | Err(_) => None,
        };

        let mut shell = Self {
            core,
            vault,
            roaming,
            equalizer: TenBandParametricEqualizer::default(),
            audio_dsp: PerTabAudioDspManager::new(48_000.0),
            media_player: OledMediaPlayer::default(),
            stream_recorder: DirectStreamRecorder::new(),
            media_sessions: MediaSessionRegistry::new(),
            tts_session: ReadAloudSession::new(TtsConfig::default()),
            live_captions: LiveCaptionsEngine::new(LiveCaptionsConfig::default(), 256),
            theme: SingularityThemeManifest::default(),
            cursor_engine: CustomCursorEngine::default(),
            vim_engine: VimModalEngine::default(),
            flags,
            policy,
            sync_engine,
            translate_engine,
            cast_controller: OptInCastController::new(),
            omnibox: OmniboxEngine {
                search_engines,
                ..Default::default()
            },
            history_store,
            bookmarks_store,
            collections,
            notes,
            reading_list,
            pdf_annotations: PdfAnnotationStore::new(),
            commands: CommandRegistry::new(),
            keybinds,
            command_chains,
            gestures: MouseGestureRecognizer::default(),
            mru_cycler: MruTabCycler::new(),
            profiles,
            containers,
            workspaces,
            permissions,
            customization,
            userscripts,
            pwas,
            settings_search_query: String::new(),
            settings_category_filter: None,
            settings_scroll_offset_px: 0,
            private_browsing_active: false,
            verified_vault_master: None,
            vault_last_activity: Instant::now(),
            vault_auto_lock_secs: DEFAULT_VAULT_AUTO_LOCK_SECS,
        };
        shell.load_persisted_adblock_lists_and_rules();
        shell.sync_runtime_from_settings();
        #[cfg(not(test))]
        shell.sync_keybind_snapshot();
        Ok(shell)
    }

    /// Enqueues validated positional URLs passed on the CLI (e.g. Linux `.desktop` `%U` or OS
    /// default-browser invocation) so the browser opens and focuses them immediately on launch.
    pub fn enqueue_cli_launch_urls(&mut self, urls: &[String]) {
        const SETTINGS_PREFIX: &str = "singularity://settings/";
        let mut valid_urls: Vec<String> = Vec::with_capacity(urls.len().min(32));
        for raw in urls.iter().take(32) {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed.len() > 8192
                || trimmed.chars().any(|c| c.is_control())
            {
                continue;
            }
            let bytes = trimmed.as_bytes();
            let is_http = (bytes.len() > 8 && bytes[..8].eq_ignore_ascii_case(b"https://"))
                || (bytes.len() > 7 && bytes[..7].eq_ignore_ascii_case(b"http://"));
            let is_safe_settings = trimmed.eq_ignore_ascii_case("singularity://settings")
                || (bytes.len() > SETTINGS_PREFIX.len()
                    && bytes.len() <= 64
                    && bytes[..SETTINGS_PREFIX.len()]
                        .eq_ignore_ascii_case(SETTINGS_PREFIX.as_bytes())
                    && bytes[SETTINGS_PREFIX.len()..]
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_'));
            if (is_http || is_safe_settings) && !valid_urls.iter().any(|u| u == trimmed) {
                valid_urls.push(trimmed.to_string());
            }
        }
        if valid_urls.is_empty() {
            return;
        }
        if self.private_browsing_active
            || (!self.roaming.profile.restore_session && self.roaming.startup_handoff.is_none())
        {
            self.roaming.profile.saved_tabs.clear();
            self.roaming.profile.saved_tab_groups.clear();
            self.roaming.profile.active_tab_index = 0;
        }
        let first_idx = self.roaming.profile.saved_tabs.len();
        self.roaming.profile.saved_tabs.reserve(valid_urls.len());
        for url in valid_urls {
            let title = url
                .split("://")
                .nth(1)
                .and_then(|rest| rest.split('/').next())
                .filter(|host| !host.is_empty())
                .unwrap_or(url.as_str())
                .to_string();
            self.roaming.profile.saved_tabs.push(SavedTabEntry {
                title,
                url,
                media_time_sec: None,
                scroll_y: None,
                group_id: None,
                favicon_url: None,
                pinned: false,
            });
        }
        self.roaming.profile.active_tab_index = first_idx;
        if self.private_browsing_active
            || (!self.roaming.profile.restore_session && self.roaming.startup_handoff.is_none())
        {
            if let Some(first) = self.roaming.profile.saved_tabs.get(first_idx) {
                self.roaming.startup_handoff = Some(TabHandoffPayload {
                    url: first.url.clone(),
                    title: first.title.clone(),
                    favicon_url: None,
                    media_time_sec: None,
                    scroll_y: None,
                    pos_x: None,
                    pos_y: None,
                });
            }
        }
    }

    /// Pushes download preferences from `roaming.profile` (`download_dir`, `ask_where_to_save`,
    /// `auto_open_safe_extensions`) into `core.settings` (`downloads.storage.default_dir_path`,
    /// `downloads.storage.ask_where_to_save`) and updates `core.download_manager`.
    pub fn apply_profile_to_settings(&mut self) {
        if let Some(ref dir) = self.roaming.profile.download_dir {
            let trimmed = dir.trim();
            if !trimmed.is_empty() {
                let _ = self.core.settings.set(
                    "downloads.storage.default_dir_path",
                    SettingValue::Text(trimmed.to_string()),
                );
                if self.core.download_manager.active_count() == 0 {
                    apply_download_dir_to_manager(&mut self.core.download_manager, trimmed);
                }
            }
        }
        let _ = self.core.settings.set(
            "downloads.storage.ask_where_to_save",
            SettingValue::Bool(self.roaming.profile.ask_where_to_save),
        );
        normalize_auto_open_extensions(&mut self.roaming.profile.auto_open_safe_extensions);
    }

    /// Pulls download preferences from `core.settings` (`downloads.storage.default_dir_path`,
    /// `downloads.storage.ask_where_to_save`) into `roaming.profile`, keeps
    /// `auto_open_safe_extensions` normalized, updates `core.download_manager`, and schedules
    /// profile persistence if any field changed.
    pub fn sync_settings_to_profile(&mut self) {
        let mut changed = false;
        if let Some(entry) = self.core.settings.get("downloads.storage.default_dir_path") {
            if entry.is_modified() {
                if let Some(dir) = entry.current_value.as_str() {
                    let trimmed = dir.trim();
                    let next = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_string())
                    };
                    if self.roaming.profile.download_dir != next {
                        self.roaming.profile.download_dir = next.clone();
                        changed = true;
                        if let Some(ref d) = next {
                            if self.core.download_manager.active_count() == 0 {
                                apply_download_dir_to_manager(&mut self.core.download_manager, d);
                            }
                        }
                    }
                }
            }
        }
        if let Some(ask) = self
            .core
            .settings
            .get("downloads.storage.ask_where_to_save")
            .and_then(|e| e.current_value.as_bool())
        {
            if self.roaming.profile.ask_where_to_save != ask {
                self.roaming.profile.ask_where_to_save = ask;
                changed = true;
            }
        }
        if normalize_auto_open_extensions(&mut self.roaming.profile.auto_open_safe_extensions) {
            changed = true;
        }
        if changed {
            self.roaming.schedule_save_profile();
        }
    }

    /// Restores persisted filter-list subscription states, cached `.singularity/filter_lists/*.txt`
    /// downloads, and `.singularity/custom_adblock_rules.txt` into `core.adblocker`.
    pub fn load_persisted_adblock_lists_and_rules(&mut self) {
        let root = self.roaming.root_dir().to_path_buf();
        let lists_dir = root.join("filter_lists");

        // 1. Restore enabled/disabled flags for built-in subscriptions if persisted
        let state_path = lists_dir.join("subscriptions_state.json");
        if let Ok(raw) = std::fs::read_to_string(&state_path) {
            if let Ok(map) = serde_json::from_str::<std::collections::HashMap<String, bool>>(&raw) {
                for (id, enabled) in map {
                    let _ = self.core.adblocker.set_subscription_enabled(&id, enabled);
                }
            }
        }

        // 2. Load cached filter lists for enabled subscriptions (bounded to 12 MiB per file)
        let enabled_ids: Vec<String> = self
            .core
            .adblocker
            .subscriptions()
            .iter()
            .filter(|s| s.enabled)
            .map(|s| s.id.clone())
            .collect();
        for id in enabled_ids {
            if !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                continue;
            }
            let file_path = lists_dir.join(format!("{}.txt", id));
            if let Ok(meta) = std::fs::metadata(&file_path) {
                if meta.is_file() && meta.len() <= 12 * 1024 * 1024 {
                    if let Ok(content) = std::fs::read_to_string(&file_path) {
                        let mtime = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let _ = self.core.adblocker.update_subscription_content(
                            &id, &content, None, None, mtime,
                        );
                    }
                }
            }
        }

        // 3. Load user custom adblock & cosmetic rules (bounded to 512 KiB)
        let custom_path = root.join("custom_adblock_rules.txt");
        if let Ok(meta) = std::fs::metadata(&custom_path) {
            if meta.is_file() && meta.len() <= 512 * 1024 {
                if let Ok(content) = std::fs::read_to_string(&custom_path) {
                    let _ = self.core.adblocker.ingest_filter_list(&content);
                }
            }
        }
    }

    /// Synchronizes live subsystem settings (media EQ boost, tab freezer timeout, vault KDF, auto-lock,
    /// downloads preferences, Brave/Singularity Privacy Shields, and Mullvad kill-switch profile
    /// persistence) from the 2,165 Settings Registry so UI changes take immediate runtime effect
    /// and survive restarts coherently.
    pub fn sync_runtime_from_settings(&mut self) {
        self.sync_settings_to_profile();
        if let Some(boost) = self
            .core
            .settings
            .get("media.audio.volume_boost_percent")
            .and_then(|e| e.current_value.as_float())
        {
            self.equalizer.set_volume_boost_percent(boost);
        }
        if let Some(timeout) = self
            .core
            .settings
            .get("rendering.tabs.auto_freeze_idle_seconds")
            .and_then(|e| e.current_value.as_int())
        {
            if timeout > 0 {
                self.core.tab_manager.set_freeze_timeout_seconds(timeout as u64);
            }
        }
        if let Some(mem) = self
            .core
            .settings
            .get("vault.kdf.argon2id_memory_kib")
            .and_then(|e| e.current_value.as_int())
        {
            let iters = self
                .core
                .settings
                .get("vault.kdf.argon2id_iterations")
                .and_then(|e| e.current_value.as_int())
                .unwrap_or(DESKTOP_VAULT_KDF.iterations as i64);
            let par = self
                .core
                .settings
                .get("vault.kdf.argon2id_parallelism")
                .and_then(|e| e.current_value.as_int())
                .unwrap_or(DESKTOP_VAULT_KDF.parallelism as i64);
            let cfg = Argon2idConfig {
                memory_kib: mem.clamp(4_096, 1_048_576) as u32,
                iterations: iters.clamp(1, 64) as u32,
                parallelism: par.clamp(1, 16) as u32,
            };
            self.vault.set_kdf_config(cfg);
        }
        if let Some(mins) = self
            .core
            .settings
            .get("vault.security.auto_lock_minutes")
            .and_then(|e| e.current_value.as_int())
        {
            if mins > 0 {
                self.vault_auto_lock_secs = (mins as u64).saturating_mul(60);
            }
        }

        // Synchronize the 7 Singularity Privacy Shields (`shields.*`) keys into `core.adblocker`
        // and publish a fresh lock-free snapshot into `adblock_cache`.
        let shields_enabled = self
            .core
            .settings
            .get("shields.global.enabled")
            .and_then(|e| e.current_value.as_bool())
            .unwrap_or(true);
        let adblock_level = match self
            .core
            .settings
            .get("shields.global.trackers_ads_blocking_level")
            .and_then(|e| e.current_value.as_str())
            .unwrap_or("standard")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "disabled" | "off" => AdblockLevel::Off,
            "aggressive" => AdblockLevel::Aggressive,
            _ => AdblockLevel::Standard,
        };
        let cookie_level = match self
            .core
            .settings
            .get("shields.global.cookie_blocking_policy")
            .and_then(|e| e.current_value.as_str())
            .unwrap_or("block_third_party")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "allow_all" => CookieBlockingLevel::AllowAll,
            "block_all" => CookieBlockingLevel::BlockAll,
            _ => CookieBlockingLevel::BlockThirdParty,
        };
        let fingerprint_level = match self
            .core
            .settings
            .get("shields.global.fingerprinting_protection_level")
            .and_then(|e| e.current_value.as_str())
            .unwrap_or("strict")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "disabled" | "off" => FingerprintProtectionLevel::Off,
            "standard" => FingerprintProtectionLevel::Standard,
            _ => FingerprintProtectionLevel::Strict,
        };
        let https_upgrade_mode = self
            .core
            .settings
            .get("shields.global.upgrade_connections_to_https")
            .and_then(|e| e.current_value.as_str())
            .unwrap_or("strict")
            .to_string();
        let block_cookie_notices = self
            .core
            .settings
            .get("shields.cosmetic.block_cookie_consent_banners")
            .and_then(|e| e.current_value.as_bool())
            .unwrap_or(true);
        let bounce_auto_purge = self
            .core
            .settings
            .get("shields.bounce_tracking.auto_purge_enabled")
            .and_then(|e| e.current_value.as_bool())
            .unwrap_or(true);
        let block_scripts_default = self
            .core
            .settings
            .get("shields.global.block_scripts_default")
            .and_then(|e| e.current_value.as_bool())
            .unwrap_or(false);

        let global_policy = SiteShieldsPolicy {
            enabled: shields_enabled,
            adblock_level,
            fingerprint_level,
            cookie_level,
            block_all_scripts: block_scripts_default,
            allowed_script_domains: Vec::new(),
            forgetful_browsing: false,
            block_cookie_notices,
        };
        self.core.adblocker.set_global_policy(global_policy);
        self.core.adblocker.set_https_upgrade_mode(https_upgrade_mode);
        self.core
            .adblocker
            .set_bounce_tracking_auto_purge(bounce_auto_purge);
        crate::adblock_cache::sync_from_engine(&self.core.adblocker);
        #[cfg(target_os = "windows")]
        crate::cef_runtime::invalidate_privacy_flags_cache();

        let ks_strict = self.core.mullvad_vpn.kill_switch().is_strict_enabled();
        if self.roaming.profile.strict_mullvad_killswitch != ks_strict {
            self.roaming.profile.strict_mullvad_killswitch = ks_strict;
            // Coalesce disk write off-lock on the background persistence worker so callers
            // holding `shell_mutex` never stall on synchronous `FlushFileBuffers` I/O.
            self.roaming.schedule_save_profile();
        }
    }

    /// Locks the vault automatically if monotonic inactivity exceeds `vault_auto_lock_secs`.
    pub fn enforce_vault_auto_lock(&mut self) {
        if !self.vault.is_locked()
            && self.vault_auto_lock_secs > 0
            && self.vault_last_activity.elapsed().as_secs() >= self.vault_auto_lock_secs
        {
            self.lock_vault();
        }
    }

    pub fn touch_vault_activity(&mut self) {
        self.vault_last_activity = Instant::now();
    }

    pub fn set_verified_vault_master(&mut self, master: Vec<u8>) {
        self.verified_vault_master = Some(Zeroizing::new(master));
        self.vault_last_activity = Instant::now();
    }

    pub fn lock_vault(&mut self) {
        self.vault.lock();
        self.verified_vault_master = None;
    }

    /// Persists the unlocked vault to disk using the verified in-memory Rust master password.
    pub fn persist_unlocked_vault_to_disk(&mut self) -> Result<(), String> {
        let master = self
            .verified_vault_master
            .as_ref()
            .ok_or_else(|| "Vault is locked or master key is absent from the session".to_string())?;
        let sealed = self
            .vault
            .export_encrypted_vault(master.as_slice())
            .map_err(|e| e.to_string())?;
        self.roaming.write_vault_envelope_to_disk(&sealed)?;
        self.vault_last_activity = Instant::now();
        Ok(())
    }

    /// Exports the unlocked vault using the verified in-memory Rust master password.
    pub fn export_verified_vault(&mut self) -> Result<String, String> {
        let master = self
            .verified_vault_master
            .as_ref()
            .ok_or_else(|| "Vault is locked".to_string())?;
        self.vault_last_activity = Instant::now();
        self.vault
            .export_encrypted_vault(master.as_slice())
            .map_err(|e| e.to_string())
    }

    /// Queries the 2,500+ settings registry with virtualized scrolling for `singularity://settings`.
    pub fn render_virtualized_settings_viewport(
        &self,
        viewport_height_px: usize,
    ) -> VirtualizedViewport<'_> {
        self.core.settings.query_virtualized(
            self.settings_category_filter,
            &self.settings_search_query,
            self.settings_scroll_offset_px,
            viewport_height_px,
            54,
        )
    }

    pub fn save_flags(&self) -> Result<(), String> {
        let toml = self.flags.export_toml()?;
        atomic_write_file(&self.roaming.root_dir().join("flags.toml"), toml.as_bytes())
    }

    pub fn save_history_store(&self) -> Result<(), String> {
        let path = self
            .roaming
            .root_dir()
            .join(crate::history_store::HISTORY_STORE_FILENAME);
        self.roaming.invalidate_atomic_file_write(&path);
        self.history_store
            .save_to_dir(self.roaming.root_dir())
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Coalesced off-lock persistence for `history_store.json` + `.bak` (drained on shutdown
    /// and cancelled automatically before synchronous deletes via `save_history_store()`).
    pub fn schedule_save_history_store(&self) {
        let path = self
            .roaming
            .root_dir()
            .join(crate::history_store::HISTORY_STORE_FILENAME);
        let snapshot = self.history_store.clone();
        let path_for_save = path.clone();
        self.roaming.schedule_file_save_fn(
            path,
            Box::new(move || {
                let _ = snapshot.save_to_path(&path_for_save);
            }),
        );
    }

    pub fn save_bookmarks_store(&self) -> Result<(), String> {
        let path = self
            .roaming
            .root_dir()
            .join(crate::bookmarks_store::BOOKMARKS_STORE_FILENAME);
        self.roaming.invalidate_atomic_file_write(&path);
        self.bookmarks_store
            .save_to_dir(self.roaming.root_dir())
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Coalesced off-lock persistence for `bookmarks_store.json` + `.bak` (drained on shutdown
    /// and cancelled automatically before synchronous writes via `save_bookmarks_store()`).
    pub fn schedule_save_bookmarks_store(&self) {
        let path = self
            .roaming
            .root_dir()
            .join(crate::bookmarks_store::BOOKMARKS_STORE_FILENAME);
        let snapshot = self.bookmarks_store.clone();
        let path_for_save = path.clone();
        self.roaming.schedule_file_save_fn(
            path,
            Box::new(move || {
                let _ = snapshot.save_to_path(&path_for_save);
            }),
        );
    }

    pub fn save_collections(&self) -> Result<(), String> {
        self.collections
            .save_to_path(&self.roaming.root_dir().join("collections.json"))
            .map_err(|e| e.to_string())
    }

    pub fn save_notes(&self) -> Result<(), String> {
        self.notes
            .save_to_path(&self.roaming.root_dir().join("notes.json"))
            .map_err(|e| e.to_string())
    }

    pub fn save_reading_list(&self) -> Result<(), String> {
        self.reading_list
            .save_to_path(&self.roaming.root_dir().join("reading_list.json"))
            .map_err(|e| e.to_string())
    }

    pub fn save_keybinds(&self) -> Result<(), String> {
        self.sync_keybind_snapshot();
        self.keybinds
            .save_to_path(&self.roaming.root_dir().join("keybinds.json"))
            .map_err(|e| e.to_string())
    }

    pub fn sync_keybind_snapshot(&self) {
        update_global_keybind_snapshot(&self.keybinds);
    }

    pub fn save_search_engines(&self) -> Result<(), String> {
        let path = self.roaming.root_dir().join("search_engines.json");
        let bytes = serde_json::to_vec_pretty(&self.omnibox.search_engines)
            .map_err(|e| format!("Failed to serialize search_engines.json: {e}"))?;
        atomic_write_file(&path, &bytes)
    }

    pub fn load_search_engines(&mut self) -> Result<(), String> {
        let path = self.roaming.root_dir().join("search_engines.json");
        if !path.is_file() {
            self.omnibox.search_engines = SearchEngineRegistry::with_builtins();
            return Ok(());
        }
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
        let parsed: SearchEngineRegistry = serde_json::from_str(&raw)
            .map_err(|e| format!("Failed parsing {}: {e}", path.display()))?;
        if parsed.engines.is_empty() {
            return Err("search_engines.json contains no engines".to_string());
        }
        self.omnibox.search_engines = parsed;
        Ok(())
    }

    pub fn save_command_chains(&self) -> Result<(), String> {
        self.command_chains
            .save_to_path(&self.roaming.root_dir().join("command_chains.json"))
            .map_err(|e| e.to_string())
    }

    pub fn save_profiles(&self) -> Result<(), String> {
        self.profiles
            .save_to_path(&self.roaming.root_dir().join("profiles.json"))
            .map_err(|e| e.to_string())
    }

    pub fn save_containers(&self) -> Result<(), String> {
        self.containers
            .save_to_path(&self.roaming.root_dir().join("containers.json"))
            .map_err(|e| e.to_string())
    }

    pub fn save_workspaces(&self) -> Result<(), String> {
        self.workspaces
            .save_to_path(&self.roaming.root_dir().join("workspaces.json"))
            .map_err(|e| e.to_string())
    }

    pub fn save_permissions(&self) -> Result<(), String> {
        self.permissions
            .save_to_path(&self.roaming.root_dir().join("permissions.json"))
            .map_err(|e| e.to_string())
    }

    pub fn save_customization(&self) -> Result<(), String> {
        let path = self.roaming.root_dir().join("customization.json");
        self.roaming.invalidate_atomic_file_write(&path);
        self.customization
            .save_to_path(&path)
            .map_err(|e| e.to_string())
    }

    /// Coalesced off-lock persistence for `customization.json` (drained on shutdown).
    pub fn schedule_save_customization(&self) {
        if let Ok(bytes) = serde_json::to_vec(&self.customization) {
            let path = self.roaming.root_dir().join("customization.json");
            self.roaming.schedule_atomic_file_write(path, bytes, false);
        }
    }

    pub fn verified_vault_master_bytes(&self) -> Option<&[u8]> {
        self.verified_vault_master.as_deref().map(|v| v.as_slice())
    }
}

fn load_search_engines_or_default(path: &std::path::Path) -> SearchEngineRegistry {
    if let Ok(raw) = std::fs::read_to_string(path) {
        if let Ok(parsed) = serde_json::from_str::<SearchEngineRegistry>(&raw) {
            if !parsed.engines.is_empty() {
                return parsed;
            }
        }
    }
    SearchEngineRegistry::with_builtins()
}

/// Validates a custom search engine URL template:
/// - must use `https://` or `http://` with a non-empty host
/// - must contain `%s` or `{searchTerms}` placeholder
/// - must not contain control characters or raw whitespace
pub fn validate_search_engine_url_template(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err("Search URL template must be 1..=2048 characters.");
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_ascii_whitespace())
    {
        return Err("Search URL template must not contain whitespace or control characters.");
    }
    let rest = if trimmed.len() > 8
        && trimmed
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        &trimmed[8..]
    } else if trimmed.len() > 7
        && trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        &trimmed[7..]
    } else {
        return Err("Search URL template must start with https:// or http://.");
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() || !host.bytes().any(|b| b.is_ascii_alphanumeric()) {
        return Err("Search URL template must include a valid host.");
    }
    if !trimmed.contains("%s") && !trimmed.contains("{searchTerms}") {
        return Err("Search URL template must contain %s or {searchTerms}.");
    }
    Ok(trimmed.to_string())
}

/// Resolution outcome when checking a CEF keyboard event against the global user keybind snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CefKeybindDecision {
    /// A user override or non-default preset maps this chord to the returned command ID.
    DispatchCommand(String),
    /// The default command for this chord was explicitly unbound or remapped away; do NOT run hardcoded fallback.
    Suppressed,
    /// No override or preset difference affects this chord; fall through to CEF defaults.
    FallbackToDefault,
}

/// Target dispatch route in CEF for a resolved command ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CefResolvedShortcut {
    /// Handled directly by the native CEF/Win32 event loop (e.g. `web_back`, `print_page`, `devtools_toggle`).
    Native(&'static str),
    /// Dispatched via `ui_shortcut:{"k":"shortcut","a":...}` to the UI shell (`handleBrowserShortcut`).
    UiShortcut { action: String, index: Option<u8> },
}

/// Cross-platform snapshot of active keybind overrides/preset deltas consulted by CEF before hardcoded shortcuts.
#[derive(Debug, Clone, Default)]
pub struct CefKeybindSnapshot {
    pub preset: KeymapPreset,
    override_by_chord: HashMap<KeyChord, String>,
    suppressed_default_chords: HashSet<KeyChord>,
}

impl CefKeybindSnapshot {
    pub fn from_keymap(table: &KeymapTable) -> Self {
        let mut override_by_chord: HashMap<KeyChord, String> = HashMap::new();
        let mut suppressed_default_chords: HashSet<KeyChord> = HashSet::new();
        let chrome_defaults = KeymapTable::preset_bindings_ref(KeymapPreset::ChromeEdge);
        let preset_defaults = KeymapTable::preset_bindings_ref(table.preset);

        // 1. If a non-ChromeEdge preset is active, record all deltas vs ChromeEdge hardcoded defaults.
        if table.preset != KeymapPreset::ChromeEdge {
            let effective = table.effective_bindings();
            for (cmd_id, chrome_seq) in chrome_defaults {
                if effective.get(cmd_id) != Some(chrome_seq) && chrome_seq.0.len() == 1 {
                    suppressed_default_chords.insert(chrome_seq.0[0].clone());
                }
            }
            for (cmd_id, eff_seq) in effective {
                if chrome_defaults.get(&cmd_id) != Some(&eff_seq) && eff_seq.0.len() == 1 {
                    override_by_chord.insert(eff_seq.0[0].clone(), cmd_id);
                }
            }
        }

        // 2. Apply explicit user overrides (remaps & unbinds) on top.
        for (cmd_id, override_opt) in &table.user_overrides {
            if let Some(def_seq) = preset_defaults.get(cmd_id) {
                if def_seq.0.len() == 1 {
                    suppressed_default_chords.insert(def_seq.0[0].clone());
                }
            }
            if let Some(def_seq) = chrome_defaults.get(cmd_id) {
                if def_seq.0.len() == 1 {
                    suppressed_default_chords.insert(def_seq.0[0].clone());
                }
            }
            if let Some(seq) = override_opt {
                if seq.0.len() == 1 {
                    override_by_chord.insert(seq.0[0].clone(), cmd_id.clone());
                }
            }
        }

        Self {
            preset: table.preset,
            override_by_chord,
            suppressed_default_chords,
        }
    }

    pub fn resolve(&self, chord: &KeyChord) -> CefKeybindDecision {
        // Never hijack plain unmodified typing keys inside web pages; only match shortcuts with
        // modifiers (Ctrl/Alt/Meta), function keys (F1..F24), or Shift+Escape.
        let is_fn_key = chord.key.starts_with('F')
            && chord.key.len() >= 2
            && chord.key[1..].bytes().all(|b| b.is_ascii_digit());
        let is_shift_esc = chord.shift && chord.key == "Escape";
        if !chord.ctrl && !chord.alt && !chord.meta && !is_fn_key && !is_shift_esc {
            return CefKeybindDecision::FallbackToDefault;
        }
        if let Some(cmd_id) = self.override_by_chord.get(chord) {
            return CefKeybindDecision::DispatchCommand(cmd_id.clone());
        }
        if self.suppressed_default_chords.contains(chord) {
            return CefKeybindDecision::Suppressed;
        }
        CefKeybindDecision::FallbackToDefault
    }
}

static GLOBAL_CEF_KEYBIND_SNAPSHOT: OnceLock<RwLock<CefKeybindSnapshot>> = OnceLock::new();

#[cfg(test)]
pub(crate) static GLOBAL_KEYBIND_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn global_keybind_snapshot_lock() -> &'static RwLock<CefKeybindSnapshot> {
    GLOBAL_CEF_KEYBIND_SNAPSHOT.get_or_init(|| RwLock::new(CefKeybindSnapshot::default()))
}

/// Refreshes the cross-platform keybind snapshot read by CEF keyboard hooks.
pub fn update_global_keybind_snapshot(table: &KeymapTable) {
    let snap = CefKeybindSnapshot::from_keymap(table);
    if let Ok(mut guard) = global_keybind_snapshot_lock().write() {
        *guard = snap;
    }
}

/// Resolves a single keyboard event against the global keybind snapshot before CEF hardcoded shortcuts.
pub fn resolve_global_cef_keybind(
    ctrl: bool,
    alt: bool,
    shift: bool,
    meta: bool,
    key: &str,
) -> CefKeybindDecision {
    let Ok(chord) = KeyChord::new(ctrl, alt, shift, meta, key) else {
        return CefKeybindDecision::FallbackToDefault;
    };
    let Ok(guard) = global_keybind_snapshot_lock().read() else {
        return CefKeybindDecision::FallbackToDefault;
    };
    guard.resolve(&chord)
}

/// Maps a Singularity command ID (e.g. `"tab.new"`, `"page.print"`, `"vault.open"`) to a CEF dispatch target.
pub fn map_keybind_command_to_cef_shortcut(cmd_id: &str) -> CefResolvedShortcut {
    match cmd_id {
        "nav.back" => CefResolvedShortcut::Native("web_back"),
        "nav.forward" => CefResolvedShortcut::Native("web_forward"),
        "zoom.in" => CefResolvedShortcut::Native("zoom_in"),
        "zoom.out" => CefResolvedShortcut::Native("zoom_out"),
        "zoom.reset" => CefResolvedShortcut::Native("zoom_reset"),
        "devtools.toggle" => CefResolvedShortcut::Native("devtools_toggle"),
        "devtools.elements" => CefResolvedShortcut::Native("devtools_inspect"),
        "devtools.console" => CefResolvedShortcut::Native("devtools_console"),
        "page.print" => CefResolvedShortcut::Native("print_page"),
        "page.view_source" => CefResolvedShortcut::Native("view_source"),
        "tab.mute_toggle" => CefResolvedShortcut::Native("toggle_mute_tab"),
        "tab.new" => CefResolvedShortcut::UiShortcut {
            action: "new_tab".into(),
            index: None,
        },
        "tab.close" => CefResolvedShortcut::UiShortcut {
            action: "close_active_tab".into(),
            index: None,
        },
        "tab.reopen_closed" => CefResolvedShortcut::UiShortcut {
            action: "reopen_closed_tab".into(),
            index: None,
        },
        "tab.next" => CefResolvedShortcut::UiShortcut {
            action: "next_tab".into(),
            index: None,
        },
        "tab.prev" => CefResolvedShortcut::UiShortcut {
            action: "prev_tab".into(),
            index: None,
        },
        "tab.jump_last" => CefResolvedShortcut::UiShortcut {
            action: "jump_tab".into(),
            index: Some(9),
        },
        "nav.focus_omnibox" => CefResolvedShortcut::UiShortcut {
            action: "focus_omnibar".into(),
            index: None,
        },
        "nav.reload" => CefResolvedShortcut::UiShortcut {
            action: "reload_tab".into(),
            index: None,
        },
        "nav.hard_reload" => CefResolvedShortcut::UiShortcut {
            action: "hard_reload_tab".into(),
            index: None,
        },
        "page.find_in_page" => CefResolvedShortcut::UiShortcut {
            action: "find_in_page".into(),
            index: None,
        },
        "ui.command_palette" => CefResolvedShortcut::UiShortcut {
            action: "open_command_palette".into(),
            index: None,
        },
        "tab.search" => CefResolvedShortcut::UiShortcut {
            action: "open_tab_search".into(),
            index: None,
        },
        "sidebar.bookmarks" => CefResolvedShortcut::UiShortcut {
            action: "open_bookmarks_manager".into(),
            index: None,
        },
        "sidebar.history" => CefResolvedShortcut::UiShortcut {
            action: "open_history".into(),
            index: None,
        },
        "sidebar.downloads" => CefResolvedShortcut::UiShortcut {
            action: "open_downloads".into(),
            index: None,
        },
        "sidebar.toggle" => CefResolvedShortcut::UiShortcut {
            action: "toggle_sidebar".into(),
            index: None,
        },
        "window.new" => CefResolvedShortcut::UiShortcut {
            action: "new_window".into(),
            index: None,
        },
        "window.new_private" => CefResolvedShortcut::UiShortcut {
            action: "new_private_window".into(),
            index: None,
        },
        "window.fullscreen" | "window.zen_mode" => CefResolvedShortcut::UiShortcut {
            action: "toggle_fullscreen".into(),
            index: None,
        },
        "internal.settings" => CefResolvedShortcut::UiShortcut {
            action: "open_settings".into(),
            index: None,
        },
        "internal.process_manager" => CefResolvedShortcut::UiShortcut {
            action: "open_task_manager".into(),
            index: None,
        },
        "reader.toggle" => CefResolvedShortcut::UiShortcut {
            action: "toggle_reader_mode".into(),
            index: None,
        },
        "shield.clear_browsing_data" => CefResolvedShortcut::UiShortcut {
            action: "open_clear_data".into(),
            index: None,
        },
        "nav.save_page" => CefResolvedShortcut::UiShortcut {
            action: "save_page".into(),
            index: None,
        },
        other => CefResolvedShortcut::UiShortcut {
            action: other.to_string(),
            index: None,
        },
    }
}

static ATOMIC_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn normalize_auto_open_extensions(exts: &mut Vec<String>) -> bool {
    let mut normalized: Vec<String> = Vec::with_capacity(exts.len());
    for raw in exts.iter() {
        let clean = raw.trim().trim_start_matches('.').to_ascii_lowercase();
        if !clean.is_empty()
            && singularity_core::is_safe_auto_open_extension(&clean)
            && !normalized.iter().any(|e| e == &clean)
        {
            normalized.push(clean);
            if normalized.len() >= 32 {
                break;
            }
        }
    }
    if *exts != normalized {
        *exts = normalized;
        true
    } else {
        false
    }
}

fn apply_download_dir_to_manager(manager: &mut singularity_core::DownloadManager, dir: &str) {
    let trimmed = dir.trim();
    if trimmed.is_empty() {
        return;
    }
    let max_concurrent = manager.max_concurrent();
    let collision_policy = manager.collision_policy();
    let routing_rules = manager.routing_rules().to_vec();
    let records = manager.export_records();
    let mut rebuilt = singularity_core::DownloadManager::new(trimmed, max_concurrent);
    rebuilt.set_collision_policy(collision_policy);
    for rule in routing_rules {
        rebuilt.add_routing_rule(rule);
    }
    if !records.is_empty() {
        rebuilt.import_records(records);
    }
    *manager = rebuilt;
}

fn resolve_bool_setting_override(
    overrides: &std::collections::BTreeMap<String, SettingValue>,
    primary_key: &str,
    legacy_alias: &str,
) -> Option<bool> {
    if let Some(SettingValue::Bool(b)) = overrides.get(primary_key) {
        return Some(*b);
    }
    if let Some(SettingValue::Bool(b)) = overrides.get(legacy_alias) {
        return Some(*b);
    }
    None
}

fn resolve_policy_bool_override(
    policy: &PolicyEngine,
    primary_key: &str,
    legacy_alias: &str,
    enforcement: PolicyEnforcement,
) -> Option<bool> {
    let lookup = |key: &str| {
        policy
            .get(key)
            .filter(|e| e.enforcement == enforcement)
            .and_then(|e| e.value.as_bool())
    };
    lookup(primary_key).or_else(|| lookup(legacy_alias))
}

#[cfg(target_os = "windows")]
fn is_transient_windows_rename_error(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(e.raw_os_error(), Some(5) | Some(32))
}

fn rename_with_windows_retry(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        const MAX_ATTEMPTS: u64 = 8;
        for attempt in 0..MAX_ATTEMPTS {
            match std::fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(e) if is_transient_windows_rename_error(&e) && attempt + 1 < MAX_ATTEMPTS => {
                    let delay_ms = (2 * (attempt + 1)).min(25);
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::fs::rename(src, dst)
    }
}

fn atomic_write_file(target: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let parent = target.parent().unwrap_or_else(|| std::path::Path::new("."));
    if !parent.is_dir() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating parent dir {}: {}", parent.display(), e))?;
    }
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("flags.toml");
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(
        ".{}.{}.{}.{}.tmp",
        file_name,
        std::process::id(),
        nanos,
        seq
    ));

    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?
        };
        #[cfg(not(unix))]
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;

        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed writing {}: {}", tmp.display(), e));
    }

    if let Err(e) = rename_with_windows_retry(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed committing {}: {}", target.display(), e));
    }
    Ok(())
}

fn quarantine_corrupt_store_file(path: &std::path::Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_file() {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("store.json");
            let backup = path.with_file_name(format!("{file_name}.corrupt.{ts}"));
            let _ = std::fs::rename(path, backup);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_launch_at_dir_recovers_corrupt_userscripts_and_pwas_without_temp_fallback() {
        let unique = format!(
            "singularity_shell_corrupt_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("userscripts")).expect("mkdir userscripts");
        std::fs::create_dir_all(root.join("apps")).expect("mkdir apps");
        std::fs::write(root.join("userscripts").join("index.json"), b"{corrupt json")
            .expect("write corrupt userscripts index");
        std::fs::write(root.join("apps").join("registry.json"), b"{corrupt json")
            .expect("write corrupt pwa registry");

        let shell = SingularityBrowserShell::launch_at_dir(root.clone())
            .expect("launch_at_dir must recover corrupt JSON stores without panicking");
        assert!(
            shell.userscripts.storage_dir().starts_with(&root),
            "userscripts store must remain inside root_dir"
        );
        assert!(
            shell.pwas.registry_path().starts_with(&root),
            "pwa registry must remain inside root_dir"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_save_flags_atomic_write_persists_without_leftover_tmp() {
        let unique = format!(
            "singularity_shell_flags_atomic_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        let _ = std::fs::remove_dir_all(&root);

        let shell = SingularityBrowserShell::launch_at_dir(root.clone())
            .expect("launch_at_dir should succeed");
        shell.save_flags().expect("save_flags should succeed atomically");
        let flags_path = root.join("flags.toml");
        assert!(flags_path.is_file(), "flags.toml must exist after save_flags");
        let entries: Vec<String> = std::fs::read_dir(&root)
            .expect("read_dir")
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        assert!(
            !entries.iter().any(|n| n.ends_with(".tmp")),
            "atomic save_flags must not leave temporary files behind: {:?}",
            entries
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_killswitch_override_precedence_canonical_and_explicit_disable() {
        let mut map = std::collections::BTreeMap::new();
        map.insert(
            "mullvad.killswitch.strict_socket_drop".to_string(),
            SettingValue::Bool(false),
        );
        map.insert(
            "mullvad.killswitch.strict_fail_closed".to_string(),
            SettingValue::Bool(true),
        );
        assert_eq!(
            resolve_bool_setting_override(
                &map,
                "mullvad.killswitch.strict_socket_drop",
                "mullvad.killswitch.strict_fail_closed"
            ),
            Some(false),
            "canonical key must take precedence over legacy alias"
        );

        let mut legacy_only = std::collections::BTreeMap::new();
        legacy_only.insert(
            "mullvad.killswitch.strict_fail_closed".to_string(),
            SettingValue::Bool(true),
        );
        assert_eq!(
            resolve_bool_setting_override(
                &legacy_only,
                "mullvad.killswitch.strict_socket_drop",
                "mullvad.killswitch.strict_fail_closed"
            ),
            Some(true),
            "legacy alias must still apply when canonical key is absent"
        );

        let unique = format!(
            "singularity_shell_ks_precedence_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        let _ = std::fs::remove_dir_all(&root);

        {
            let mut shell = SingularityBrowserShell::launch_at_dir(root.clone())
                .expect("initial launch_at_dir");
            shell.roaming.profile.strict_mullvad_killswitch = true;
            shell.roaming.save_profile().expect("save profile");
            let snap = TomlSettingsSnapshot {
                version: "1.0.0".to_string(),
                overrides: map,
            };
            let toml = snap.to_toml_string().expect("serialize settings snapshot");
            shell.roaming.save_settings_toml(&toml).expect("save settings.toml");
        }

        let reloaded = SingularityBrowserShell::launch_at_dir(root.clone())
            .expect("reloaded launch_at_dir");
        assert!(
            !reloaded.core.mullvad_vpn.kill_switch().is_strict_enabled(),
            "explicit false in settings.toml must disable kill-switch even when profile had true"
        );
        assert!(
            !reloaded.roaming.profile.strict_mullvad_killswitch,
            "profile field must be synchronized with effective kill-switch state"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_mandatory_policy_enforces_killswitch_over_toml_and_profile_at_startup() {
        use singularity_settings_registry::PolicySource;

        let unique = format!(
            "singularity_shell_ks_policy_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        let _ = std::fs::remove_dir_all(&root);

        // Persist user profile + settings.toml attempting to disable kill-switch and LAN blocking.
        {
            let mut shell = SingularityBrowserShell::launch_at_dir(root.clone())
                .expect("initial launch_at_dir");
            shell.roaming.profile.strict_mullvad_killswitch = false;
            shell.roaming.save_profile().expect("save profile");
            let mut overrides = std::collections::BTreeMap::new();
            overrides.insert(
                "mullvad.killswitch.strict_socket_drop".to_string(),
                SettingValue::Bool(false),
            );
            overrides.insert(
                "mullvad.killswitch.block_lan_traffic".to_string(),
                SettingValue::Bool(false),
            );
            let snap = TomlSettingsSnapshot {
                version: "1.0.0".to_string(),
                overrides,
            };
            let toml = snap.to_toml_string().expect("serialize settings snapshot");
            shell.roaming.save_settings_toml(&toml).expect("save settings.toml");
        }

        // Launch with a Mandatory enterprise policy enforcing kill-switch + RFC1918 LAN blocking
        // (and verify canonical key takes precedence over a conflicting legacy alias in policy).
        let mut policy = PolicyEngine::new();
        policy
            .load_json_str(
                r#"{
                    "mullvad.killswitch.strict_socket_drop": {
                        "value": true,
                        "enforcement": "Mandatory",
                        "scope": "machine"
                    },
                    "mullvad.killswitch.strict_fail_closed": {
                        "value": false,
                        "enforcement": "Mandatory",
                        "scope": "machine"
                    },
                    "mullvad.killswitch.block_lan_traffic": {
                        "value": true,
                        "enforcement": "Mandatory",
                        "scope": "machine"
                    }
                }"#,
                PolicySource::LinuxManagedJson,
                PolicyEnforcement::Mandatory,
                "machine",
            )
            .expect("load mandatory killswitch policy");

        let roaming = RoamingSingularityStore::open_at(root.clone()).expect("open roaming");
        let shell = SingularityBrowserShell::launch_with_roaming_and_policy(roaming, Some(policy))
            .expect("launch with mandatory policy");

        assert!(
            shell.core.mullvad_vpn.kill_switch().is_strict_enabled(),
            "Mandatory policy must enforce strict kill-switch even when settings.toml and profile are false"
        );
        assert!(
            shell.core.mullvad_vpn.kill_switch().is_block_lan_rfc1918(),
            "Mandatory policy must enforce RFC1918 LAN blocking even when settings.toml is false"
        );
        assert!(
            shell.roaming.profile.strict_mullvad_killswitch,
            "roaming.profile.strict_mullvad_killswitch must reflect mandatory policy state"
        );
        assert!(
            shell
                .core
                .settings
                .is_policy_locked("mullvad.killswitch.strict_socket_drop"),
            "canonical strict_socket_drop key must remain mandatory-locked in SettingsRegistry"
        );
        assert!(
            shell
                .core
                .settings
                .is_policy_locked("mullvad.killswitch.block_lan_traffic"),
            "canonical block_lan_traffic key must remain mandatory-locked in SettingsRegistry"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_downloads_bidirectional_sync_and_history_restore_on_launch() {
        let unique = format!(
            "singularity_shell_dl_sync_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        let _ = std::fs::remove_dir_all(&root);

        {
            let mut shell = SingularityBrowserShell::launch_at_dir(root.clone())
                .expect("initial launch_at_dir");
            shell.roaming.profile.download_dir = Some("~/Downloads/SingularityTest".into());
            shell.roaming.profile.ask_where_to_save = true;
            shell.roaming.profile.auto_open_safe_extensions = vec![".PDF".into(), "pdf".into()];
            shell.apply_profile_to_settings();
            assert_eq!(
                shell
                    .core
                    .settings
                    .get("downloads.storage.default_dir_path")
                    .and_then(|e| e.current_value.as_str()),
                Some("~/Downloads/SingularityTest")
            );
            assert_eq!(
                shell
                    .core
                    .settings
                    .get("downloads.storage.ask_where_to_save")
                    .and_then(|e| e.current_value.as_bool()),
                Some(true)
            );
            assert_eq!(
                shell.roaming.profile.auto_open_safe_extensions,
                vec!["pdf".to_string()]
            );

            // Reverse direction: settings -> profile
            shell
                .core
                .settings
                .set(
                    "downloads.storage.default_dir_path",
                    SettingValue::Text("~/Downloads/FromSettings".into()),
                )
                .expect("set default_dir_path");
            shell
                .core
                .settings
                .set(
                    "downloads.storage.ask_where_to_save",
                    SettingValue::Bool(false),
                )
                .expect("set ask_where_to_save");
            shell.sync_settings_to_profile();
            assert_eq!(
                shell.roaming.profile.download_dir.as_deref(),
                Some("~/Downloads/FromSettings")
            );
            assert!(!shell.roaming.profile.ask_where_to_save);

            shell.core.download_manager.enqueue_download(
                "https://example.org/archive.zip",
                "archive.zip",
                None,
                Some("application/zip"),
                Some(4096),
                true,
                None,
                1_700_000_000,
            );
            let persistent = shell.core.download_manager.persistent_records();
            shell
                .roaming
                .save_downloads_history(&persistent)
                .expect("save downloads history");
            shell.roaming.save_profile().expect("save profile");
        }

        let reloaded = SingularityBrowserShell::launch_at_dir(root.clone())
            .expect("reloaded launch_at_dir");
        assert_eq!(reloaded.core.download_manager.records().len(), 1);
        assert_eq!(
            reloaded.core.download_manager.records()[0].filename,
            "archive.zip"
        );
        assert_eq!(
            reloaded.roaming.profile.download_dir.as_deref(),
            Some("~/Downloads/FromSettings")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_search_engines_json_roundtrip_and_url_template_validation() {
        assert!(
            validate_search_engine_url_template("https://developer.mozilla.org/en-US/search?q=%s")
                .is_ok()
        );
        assert!(
            validate_search_engine_url_template("http://intranet.local/find?q={searchTerms}")
                .is_ok()
        );
        assert!(validate_search_engine_url_template("https://example.com/search?q=static").is_err());
        assert!(validate_search_engine_url_template("javascript:alert('%s')").is_err());
        assert!(validate_search_engine_url_template("file:///etc/passwd?q=%s").is_err());
        assert!(validate_search_engine_url_template("https://example.com/search?q= %s").is_err());

        let root = std::env::temp_dir().join(format!(
            "singularity_feat14_search_engines_{}_{}",
            std::process::id(),
            ATOMIC_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);

        {
            let mut shell = SingularityBrowserShell::launch_at_dir(root.clone())
                .expect("launch_at_dir");
            let custom = crate::omnibox::SearchEngineEntry {
                id: "custom_rustdoc".into(),
                name: "Rust Docs".into(),
                keyword: "rs".into(),
                search_url_template: "https://docs.rs/releases/search?query=%s".into(),
                suggest_url_template: None,
                method: Default::default(),
                post_params: Vec::new(),
                favicon_url: None,
                show_in_one_off_bar: true,
                enabled: true,
                is_builtin: false,
                host: Some("docs.rs".into()),
            };
            shell
                .omnibox
                .search_engines
                .add_engine(custom)
                .expect("add custom engine");
            shell
                .omnibox
                .search_engines
                .set_default_engine("custom_rustdoc", false)
                .expect("set default normal");
            shell
                .omnibox
                .search_engines
                .set_default_engine("brave", true)
                .expect("set default private");
            shell.save_search_engines().expect("save_search_engines");
            assert!(
                root.join("search_engines.json").is_file(),
                "search_engines.json must be persisted atomically"
            );
        }

        let reloaded = SingularityBrowserShell::launch_at_dir(root.clone())
            .expect("reloaded shell");
        let found = reloaded
            .omnibox
            .search_engines
            .get_engine("custom_rustdoc")
            .expect("custom engine must survive restart");
        assert_eq!(found.keyword, "rs");
        assert_eq!(
            found.build_search_url("tokio spawn"),
            "https://docs.rs/releases/search?query=tokio%20spawn"
        );
        assert_eq!(
            reloaded.omnibox.search_engines.default_engine_id,
            "custom_rustdoc"
        );
        assert_eq!(
            reloaded.omnibox.search_engines.default_private_engine_id,
            "brave"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_cef_keybind_snapshot_remaps_unbinds_and_presets() {
        let _guard = GLOBAL_KEYBIND_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut table = KeymapTable::from_preset(KeymapPreset::ChromeEdge);
        table
            .bind_override_str("tab.new", "Ctrl+Shift+Y")
            .expect("remap tab.new");
        table.unbind("tab.close");
        update_global_keybind_snapshot(&table);

        // Remapped chord dispatches tab.new -> UiShortcut("new_tab")
        assert_eq!(
            resolve_global_cef_keybind(true, false, true, false, "Y"),
            CefKeybindDecision::DispatchCommand("tab.new".into())
        );
        assert_eq!(
            map_keybind_command_to_cef_shortcut("tab.new"),
            CefResolvedShortcut::UiShortcut {
                action: "new_tab".into(),
                index: None,
            }
        );
        // Old default Ctrl+T for remapped tab.new is suppressed
        assert_eq!(
            resolve_global_cef_keybind(true, false, false, false, "T"),
            CefKeybindDecision::Suppressed
        );
        // Explicitly unbound Ctrl+W is suppressed
        assert_eq!(
            resolve_global_cef_keybind(true, false, false, false, "W"),
            CefKeybindDecision::Suppressed
        );
        // Untouched Ctrl+R falls back to CEF hardcoded default
        assert_eq!(
            resolve_global_cef_keybind(true, false, false, false, "R"),
            CefKeybindDecision::FallbackToDefault
        );
        // Plain typing key without modifiers never hijacks web inputs
        assert_eq!(
            resolve_global_cef_keybind(false, false, false, false, "A"),
            CefKeybindDecision::FallbackToDefault
        );
        // Native shortcut mapping
        assert_eq!(
            map_keybind_command_to_cef_shortcut("page.print"),
            CefResolvedShortcut::Native("print_page")
        );

        // Preset switch to Vivaldi maps F2 -> ui.command_palette
        let vivaldi = KeymapTable::from_preset(KeymapPreset::Vivaldi);
        update_global_keybind_snapshot(&vivaldi);
        assert_eq!(
            resolve_global_cef_keybind(false, false, false, false, "F2"),
            CefKeybindDecision::DispatchCommand("ui.command_palette".into())
        );

        // Restore clean default snapshot
        update_global_keybind_snapshot(&KeymapTable::default());
    }

    #[test]
    fn test_feat12_private_cli_launch_urls_replace_saved_tabs_and_arm_handoff() {
        let dir = std::env::temp_dir().join(format!(
            "singularity_feat12_private_cli_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut shell =
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch isolated shell");
        shell.roaming.profile.restore_session = true;
        shell.roaming.profile.saved_tabs.push(SavedTabEntry {
            title: "Normal Session Tab".into(),
            url: "https://normal-session.example".into(),
            media_time_sec: None,
            scroll_y: None,
            group_id: None,
            favicon_url: None,
            pinned: false,
        });
        shell.private_browsing_active = true;
        shell.enqueue_cli_launch_urls(&["https://example.com/private-link?x=1".to_string()]);

        assert_eq!(shell.roaming.profile.saved_tabs.len(), 1);
        assert_eq!(
            shell.roaming.profile.saved_tabs[0].url,
            "https://example.com/private-link?x=1"
        );
        assert_eq!(shell.roaming.profile.active_tab_index, 0);
        assert!(
            shell.roaming.startup_handoff.is_some(),
            "private CLI launch URL must arm startup_handoff so private windows open it immediately"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
