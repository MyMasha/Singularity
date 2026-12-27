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
    pub audio_dsp: Option<Box<PerTabAudioDspManager>>,
    pub media_player: Option<Box<OledMediaPlayer>>,
    pub stream_recorder: Option<Box<DirectStreamRecorder>>,
    pub media_sessions: MediaSessionRegistry,
    pub tts_session: Option<Box<ReadAloudSession>>,
    pub live_captions: Option<Box<LiveCaptionsEngine>>,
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
    pub collections: Option<CollectionsStore>,
    pub notes: Option<NotesStore>,
    pub reading_list: Option<ReadingListStore>,
    pub pdf_annotations: PdfAnnotationStore,
    pub commands: CommandRegistry,
    pub keybinds: KeymapTable,
    pub command_chains: Option<CommandChainStore>,
    pub gestures: MouseGestureRecognizer,
    pub mru_cycler: MruTabCycler,
    pub profiles: Option<ProfileRegistry>,
    pub containers: Option<ContainerRegistry>,
    pub workspaces: Option<WorkspaceSessionStore>,
    pub permissions: SitePermissionsStore,
    pub customization: CustomizationStore,
    pub userscripts: Option<UserscriptManager>,
    pub pwas: Option<PwaRegistry>,
    pub settings_search_query: String,
    pub settings_category_filter: Option<SettingCategory>,
    pub settings_scroll_offset_px: usize,
    pub private_browsing_active: bool,
    /// Verified master password kept strictly in zeroized Rust memory (never cached in JS).
    verified_vault_master: Option<Zeroizing<Vec<u8>>>,
    /// Monotonic clock timestamp immune to wall-clock / NTP jumps.
    vault_last_activity: Instant,
    pub vault_auto_lock_secs: u64,
    /// Buffered JSONL visit deltas awaiting async append to `history_store.wal.jsonl`.
    pending_history_wal_bytes: Arc<std::sync::Mutex<Vec<u8>>>,
    /// Extensible post-settings-sync observers invoked after `sync_runtime_from_settings()`.
    settings_sync_hooks: Vec<SettingsSyncHook>,
}

type SettingsSyncHook = Arc<dyn Fn(&SingularityBrowserShell) + Send + Sync>;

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
            mut persisted_downloads,
            flags,
            translate_engine,
            mut history_store,
            mut bookmarks_store,
            keybinds,
            permissions,
            customization,
            search_engines,
            adblock_disk_load,
        ) = {
            let roaming_ref = &roaming;
            let root_ref = root_dir.as_path();
            std::thread::scope(|s| -> Result<_, String> {
                let h_hist_bm = s.spawn(move || {
                    let mut history_store = HistoryStore::load_from_dir(root_ref)
                        .unwrap_or_else(|_| HistoryStore::new(100_000));
                    let wal_path = crate::history_store::HistoryStore::wal_path_for(
                        &root_ref.join(crate::history_store::HISTORY_STORE_FILENAME),
                    );
                    let _ = history_store.replay_wal_if_present(&wal_path);
                    let bookmarks_store = BookmarksStore::load_from_dir(root_ref)
                        .unwrap_or_else(|_| BookmarksStore::new());
                    (history_store, bookmarks_store)
                });

                let h_adblock_disk =
                    s.spawn(move || read_persisted_adblock_disk_data_or_snapshot(root_ref));

                let h_cfg_net = s.spawn(move || {
                    let saved_toml = roaming_ref.load_settings_toml();
                    let policy =
                        policy_override.unwrap_or_else(PolicyEngine::load_default_linux_policies);
                    let persisted_downloads = roaming_ref.load_downloads_history();
                    let mut flags = FlagsStore::new();
                    if let Ok(raw_flags) = std::fs::read_to_string(root_ref.join("flags.toml")) {
                        let _ = flags.import_toml(&raw_flags);
                        // The engine reads the same file while starting: these are already applied.
                        flags.clear_pending_restart();
                    }
                    let translate_engine =
                        Arc::new(RwLock::new(OfflineTranslationEngine::new(translate_prefs)));
                    (saved_toml, policy, persisted_downloads, flags, translate_engine)
                });

                let h_aux_stores = s.spawn(move || {
                    let keybinds = KeymapTable::load_or_default(&root_ref.join("keybinds.json"));
                    let search_engines =
                        load_search_engines_or_default(&root_ref.join("search_engines.json"));
                    let permissions =
                        SitePermissionsStore::load_from_path(&root_ref.join("permissions.json"))
                            .unwrap_or_else(|_| SitePermissionsStore::new_hardened());
                    let customization =
                        CustomizationStore::load_from_path(&root_ref.join("customization.json"))
                            .unwrap_or_default();
                    (keybinds, permissions, customization, search_engines)
                });

                let core = SingularityCoreOrchestrator::boot()?;
                let (history_store, bookmarks_store) = h_hist_bm
                    .join()
                    .map_err(|_| "History/bookmarks boot thread panicked".to_string())?;
                let (saved_toml, policy, persisted_downloads, flags, translate_engine) = h_cfg_net
                    .join()
                    .map_err(|_| "Config/flags boot thread panicked".to_string())?;
                let (keybinds, permissions, customization, search_engines) = h_aux_stores
                    .join()
                    .map_err(|_| "Aux stores boot thread panicked".to_string())?;
                let adblock_disk_load = h_adblock_disk
                    .join()
                    .map_err(|_| "Adblock disk boot thread panicked".to_string())?;

                Ok((
                    core,
                    saved_toml,
                    policy,
                    persisted_downloads,
                    flags,
                    translate_engine,
                    history_store,
                    bookmarks_store,
                    keybinds,
                    permissions,
                    customization,
                    search_engines,
                    adblock_disk_load,
                ))
            })?
        };

        // Restore persisted user overrides across the 2,500+ settings registry from `%APPDATA%\.singularity\settings.toml`
        // with a single resilient parse and inspect any explicit `mullvad.killswitch.*` entries with
        // deterministic precedence: canonical key > legacy alias > `roaming.profile.strict_mullvad_killswitch`.
        let mut toml_strict_override: Option<bool> = None;
        let mut toml_block_lan_override: Option<bool> = None;
        if let Some(saved_toml) = saved_toml {
            if let Ok((snap, _corrupted_keys)) =
                TomlSettingsSnapshot::from_toml_str_resilient(&saved_toml)
            {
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
                let _ = core.settings.import_snapshot_with_policy(snap, true);
            }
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
            // CEF download IDs are strictly per-process integers starting from 1: clear any stale
            // persisted `cef_download_id` on cold startup so old entries never collide with live
            // CEF downloads or target the wrong callback on pause/resume/cancel.
            // Also drop any unconfirmed zero-byte phantom interrupted entries (`download`, 0 B,
            // empty destination_path) left over from a prior crashed/interrupted session.
            let orig_len = persisted_downloads.len();
            persisted_downloads
                .retain(|rec| !singularity_core::DownloadManager::is_phantom_interrupted_download(rec));
            for rec in &mut persisted_downloads {
                rec.cef_download_id = None;
            }
            core.download_manager.import_records(persisted_downloads);
            if core.download_manager.records().len() != orig_len {
                let persistent = core.download_manager.persistent_records();
                roaming.schedule_save_downloads_history(&persistent);
            }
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
        for (key, val) in [
            ("mullvad.killswitch.strict_socket_drop", effective_strict),
            ("mullvad.killswitch.block_lan_traffic", effective_block_lan),
        ] {
            if core.settings.get(key).and_then(|e| e.current_value.as_bool()) != Some(val)
                && !core.settings.is_policy_locked(key)
            {
                let _ = core.settings.set(key, SettingValue::Bool(val));
            }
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
            Ok(Some(mut record)) => {
                let persisted_state_opt = record.state.take();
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
                singularity_sync::SyncMnemonic::from_24_words(&record.permanent_phrase)
                    .ok()
                    .and_then(|mnemonic| {
                        persisted_state_opt
                            .and_then(|persisted_state| {
                                SingularitySyncEngine::restore_from_persisted_state_owned(
                                    mnemonic,
                                    persisted_state,
                                )
                                .ok()
                            })
                            .or_else(|| {
                                SingularitySyncEngine::join_from_24_words(
                                    &record.permanent_phrase,
                                    restored_unix,
                                    device_name,
                                    platform,
                                )
                                .ok()
                            })
                    })
            }
            Ok(None) | Err(_) => None,
        };

        let mut shell = Self {
            core,
            vault,
            roaming,
            equalizer: TenBandParametricEqualizer::default(),
            audio_dsp: None,
            media_player: None,
            stream_recorder: None,
            media_sessions: MediaSessionRegistry::new(),
            tts_session: None,
            live_captions: None,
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
            collections: None,
            notes: None,
            reading_list: None,
            pdf_annotations: PdfAnnotationStore::new(),
            commands: CommandRegistry::new(),
            keybinds,
            command_chains: None,
            gestures: MouseGestureRecognizer::default(),
            mru_cycler: MruTabCycler::new(),
            profiles: None,
            containers: None,
            workspaces: None,
            permissions,
            customization,
            userscripts: None,
            pwas: None,
            settings_search_query: String::new(),
            settings_category_filter: None,
            settings_scroll_offset_px: 0,
            private_browsing_active: false,
            verified_vault_master: None,
            vault_last_activity: Instant::now(),
            vault_auto_lock_secs: DEFAULT_VAULT_AUTO_LOCK_SECS,
            pending_history_wal_bytes: Arc::new(std::sync::Mutex::new(Vec::new())),
            settings_sync_hooks: Vec::new(),
        };
        apply_persisted_adblock_load(&mut shell.core.adblocker, adblock_disk_load, |bytes| {
            let snap_path = adblock_snapshot_path(&root_dir);
            shell.roaming.schedule_atomic_file_write(snap_path, bytes, false);
        });
        shell.sync_runtime_from_settings();
        shell.sync_power_saver_runtime();
        #[cfg(not(test))]
        shell.sync_keybind_snapshot();
        Ok(shell)
    }

    /// Synchronizes `power_orchestrator`, speculative preloading, tab freezing timeout, and
    /// `resource_limiter` from `roaming.profile.{power_saver_mode, power_saver_policy}` plus
    /// live host battery/AC telemetry.
    pub fn sync_power_saver_runtime(&mut self) -> singularity_core::PowerAdaptationDecision {
        use singularity_core::{
            EnergySaverActivationPolicy, PerformanceProfilePreset, PowerPolicyReactor,
            PowerTelemetry, ShaderBatteryMode,
        };
        let policy =
            EnergySaverActivationPolicy::from_key(&self.roaming.profile.power_saver_policy)
                .unwrap_or(EnergySaverActivationPolicy::BelowBatteryPercent(20));
        self.core.power_orchestrator.set_policy(policy);
        let telemetry = PowerTelemetry::sample();
        let mut decision = self.core.apply_power_telemetry(telemetry);
        if self.roaming.profile.power_saver_mode {
            decision.energy_saver_engaged = true;
            decision.target_frame_rate_hz = self.core.power_orchestrator.target_fps_tiers().2;
            decision.shader_mode = ShaderBatteryMode::StaticPaused;
            decision.background_timer_throttle_ms = decision.background_timer_throttle_ms.max(1_000);
            decision.disable_speculative_preload = true;
            decision.freeze_timeout_seconds = decision.freeze_timeout_seconds.min(120);
            decision.prefer_low_power_gpu = true;
            if decision.reason.is_empty() || !decision.reason.to_ascii_lowercase().contains("battery")
            {
                decision.reason = "Power Saver mode enabled by user".to_string();
            }
            self.core.speculation_gate.apply_power_decision(&decision);
            self.core.preconnect_pool.apply_power_decision(&decision);
            self.core.tab_manager.apply_power_decision(&decision);
            if self.core.resource_limiter.config().active_profile
                != PerformanceProfilePreset::EcoEfficiency
            {
                self.core
                    .resource_limiter
                    .apply_preset(PerformanceProfilePreset::EcoEfficiency);
            }
        } else if !decision.energy_saver_engaged
            && self.core.resource_limiter.config().active_profile
                == PerformanceProfilePreset::EcoEfficiency
        {
            self.core
                .resource_limiter
                .apply_preset(PerformanceProfilePreset::Balanced);
        }
        decision
    }

    /// Registers an extensible observer invoked after every `sync_runtime_from_settings()` call.
    pub fn register_settings_sync_hook(
        &mut self,
        hook: Arc<dyn Fn(&SingularityBrowserShell) + Send + Sync>,
    ) {
        self.settings_sync_hooks.push(hook);
    }

    /// Returns a path inside the active roaming profile directory.
    #[inline]
    pub fn roaming_file_path(&self, filename: &str) -> std::path::PathBuf {
        self.roaming.root_dir().join(filename)
    }

    /// Resolves the active, safely clamped Argon2id KDF parameters from `core.settings`
    /// (falling back to `DESKTOP_VAULT_KDF`). Single source of truth for shell & IPC server.
    pub fn effective_vault_kdf_config(&self) -> Argon2idConfig {
        let settings = &self.core.settings;
        if let Some(mem) = settings
            .get("vault.kdf.argon2id_memory_kib")
            .and_then(|e| e.current_value.as_int())
        {
            let iters = settings
                .get("vault.kdf.argon2id_iterations")
                .and_then(|e| e.current_value.as_int())
                .unwrap_or(DESKTOP_VAULT_KDF.iterations as i64);
            let par = settings
                .get("vault.kdf.argon2id_parallelism")
                .and_then(|e| e.current_value.as_int())
                .unwrap_or(DESKTOP_VAULT_KDF.parallelism as i64);
            Argon2idConfig {
                memory_kib: mem.clamp(4_096, 1_048_576) as u32,
                iterations: iters.clamp(1, 64) as u32,
                parallelism: par.clamp(1, 16) as u32,
            }
        } else {
            DESKTOP_VAULT_KDF
        }
    }

    /// Rebuilds `core.download_manager` with a new target directory while preserving routing rules,
    /// collision policy, records, and active `InProgress` download states.
    pub fn rebuild_download_manager_with_dir(&mut self, dir: &str) {
        apply_download_dir_to_manager(&mut self.core.download_manager, dir);
    }

    /// Enqueues validated positional URLs passed on the CLI (e.g. Linux `.desktop` `%U` or OS
    /// default-browser invocation) so the browser opens and focuses them immediately on launch.
    pub fn enqueue_cli_launch_urls(&mut self, urls: &[String]) {
        let mut valid_urls: Vec<String> = Vec::with_capacity(urls.len().min(32));
        for raw in urls.iter().take(32) {
            let trimmed = raw.trim();
            let resolved = if crate::default_browser::is_safe_cli_launch_url(trimmed) {
                Some(trimmed.to_string())
            } else {
                crate::default_browser::authorize_local_browser_file_url(trimmed)
            };
            if let Some(u) = resolved {
                if !valid_urls.iter().any(|existing| existing == &u) {
                    valid_urls.push(u);
                }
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
            let title = crate::default_browser::display_filename_for_local_file_url(&url)
                .unwrap_or_else(|| {
                    url.split("://")
                        .nth(1)
                        .and_then(|rest| rest.split('/').next())
                        .filter(|host| !host.is_empty())
                        .unwrap_or(url.as_str())
                        .to_string()
                });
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
        match self
            .roaming
            .profile
            .download_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(trimmed) => {
                let _ = self.core.settings.set(
                    "downloads.storage.default_dir_path",
                    SettingValue::Text(trimmed.to_string()),
                );
                if self.core.download_manager.active_count() == 0 {
                    apply_download_dir_to_manager(&mut self.core.download_manager, trimmed);
                }
            }
            None => {
                let _ = self
                    .core
                    .settings
                    .reset_to_default("downloads.storage.default_dir_path");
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

    /// Returns a mutable handle to the lazily initialized Read Aloud TTS session.
    pub fn tts_session(&mut self) -> &mut ReadAloudSession {
        self.tts_session
            .get_or_insert_with(|| Box::new(ReadAloudSession::new(TtsConfig::default())))
    }

    /// Returns a mutable handle to the lazily initialized live captions engine.
    pub fn live_captions(&mut self) -> &mut LiveCaptionsEngine {
        self.live_captions
            .get_or_insert_with(|| Box::new(LiveCaptionsEngine::new(LiveCaptionsConfig::default(), 256)))
    }

    /// Returns a mutable handle to the lazily loaded collections store.
    pub fn collections(&mut self) -> &mut CollectionsStore {
        if self.collections.is_none() {
            let path = self.roaming_file_path("collections.json");
            self.collections = Some(
                CollectionsStore::load_from_path(&path).unwrap_or_else(|_| CollectionsStore::new()),
            );
        }
        self.collections.as_mut().expect("collections initialized")
    }

    /// Returns a mutable handle to the lazily loaded notes store.
    pub fn notes(&mut self) -> &mut NotesStore {
        if self.notes.is_none() {
            let path = self.roaming_file_path("notes.json");
            self.notes =
                Some(NotesStore::load_from_path(&path).unwrap_or_else(|_| NotesStore::new()));
        }
        self.notes.as_mut().expect("notes initialized")
    }

    /// Returns a mutable handle to the lazily loaded reading list store.
    pub fn reading_list(&mut self) -> &mut ReadingListStore {
        if self.reading_list.is_none() {
            let path = self.roaming_file_path("reading_list.json");
            self.reading_list = Some(
                ReadingListStore::load_from_path(&path).unwrap_or_else(|_| ReadingListStore::new()),
            );
        }
        self.reading_list.as_mut().expect("reading_list initialized")
    }

    /// Returns a mutable handle to the lazily loaded command chains store.
    pub fn command_chains(&mut self) -> &mut CommandChainStore {
        if self.command_chains.is_none() {
            let path = self.roaming_file_path("command_chains.json");
            self.command_chains = Some(
                CommandChainStore::load_from_path(&path)
                    .unwrap_or_else(|_| CommandChainStore::new()),
            );
        }
        self.command_chains
            .as_mut()
            .expect("command_chains initialized")
    }

    /// Returns a mutable handle to the lazily loaded profiles registry.
    pub fn profiles(&mut self) -> &mut ProfileRegistry {
        if self.profiles.is_none() {
            let path = self.roaming_file_path("profiles.json");
            self.profiles = Some(
                ProfileRegistry::load_from_path(&path)
                    .unwrap_or_else(|_| ProfileRegistry::new_default()),
            );
        }
        self.profiles.as_mut().expect("profiles initialized")
    }

    /// Returns a mutable handle to the lazily loaded container tabs registry.
    pub fn containers(&mut self) -> &mut ContainerRegistry {
        if self.containers.is_none() {
            let path = self.roaming_file_path("containers.json");
            self.containers = Some(
                ContainerRegistry::load_from_path(&path)
                    .unwrap_or_else(|_| ContainerRegistry::new()),
            );
        }
        self.containers.as_mut().expect("containers initialized")
    }

    /// Returns a mutable handle to the lazily loaded workspace session store.
    pub fn workspaces(&mut self) -> &mut WorkspaceSessionStore {
        if self.workspaces.is_none() {
            let path = self.roaming_file_path("workspaces.json");
            self.workspaces =
                Some(WorkspaceSessionStore::load_from_path(&path).unwrap_or_default());
        }
        self.workspaces.as_mut().expect("workspaces initialized")
    }

    /// Fallible accessor for the lazily loaded userscripts manager (with corrupt-JSON quarantine).
    pub fn try_userscripts(&mut self) -> Result<&mut UserscriptManager, String> {
        if self.userscripts.is_none() {
            let root = self.roaming.root_dir().to_path_buf();
            let loaded = UserscriptManager::open_at(&root).or_else(|_| {
                quarantine_corrupt_store_file(&root.join("userscripts").join("index.json"));
                UserscriptManager::open_at(&root)
                    .or_else(|_| UserscriptManager::open_at(&root.join("recovery-userscripts")))
                    .or_else(|e| {
                        let degraded = std::env::temp_dir()
                            .join(format!("singularity-degraded-userscripts-{}", std::process::id()));
                        UserscriptManager::open_at(&degraded).map_err(|e2| {
                            format!("userscripts init failed ({e}; degraded fallback failed: {e2})")
                        })
                    })
            })?;
            self.userscripts = Some(loaded);
        }
        self.userscripts
            .as_mut()
            .ok_or_else(|| "userscripts store unavailable".to_string())
    }

    /// Returns a mutable handle to the lazily loaded userscripts manager (with corrupt-JSON quarantine).
    /// Note: `UserscriptManager` currently has no in-memory constructor in `singularity-browser-extras`,
    /// so prefer [`Self::try_userscripts`] on new call sites when storage may be completely read-only.
    pub fn userscripts(&mut self) -> &mut UserscriptManager {
        self.try_userscripts()
            .expect("Failed to initialize userscripts manager")
    }

    /// Fallible accessor for the lazily loaded PWA registry (with corrupt-JSON quarantine).
    pub fn try_pwas(&mut self) -> Result<&mut PwaRegistry, String> {
        if self.pwas.is_none() {
            let root = self.roaming.root_dir().to_path_buf();
            let loaded = PwaRegistry::open_at(&root).or_else(|_| {
                quarantine_corrupt_store_file(&root.join("apps").join("registry.json"));
                PwaRegistry::open_at(&root)
                    .or_else(|_| PwaRegistry::open_at(&root.join("recovery-pwas")))
                    .or_else(|e| {
                        let degraded = std::env::temp_dir()
                            .join(format!("singularity-degraded-pwas-{}", std::process::id()));
                        PwaRegistry::open_at(&degraded).map_err(|e2| {
                            format!("pwas init failed ({e:?}; degraded fallback failed: {e2:?})")
                        })
                    })
            })?;
            self.pwas = Some(loaded);
        }
        self.pwas
            .as_mut()
            .ok_or_else(|| "pwas store unavailable".to_string())
    }

    /// Returns a mutable handle to the lazily loaded PWA registry (with corrupt-JSON quarantine).
    /// Note: `PwaRegistry` currently has no in-memory constructor in `singularity-browser-extras`,
    /// so prefer [`Self::try_pwas`] on new call sites when storage may be completely read-only.
    pub fn pwas(&mut self) -> &mut PwaRegistry {
        self.try_pwas()
            .expect("Failed to initialize PWA registry")
    }

    /// Restores persisted filter-list subscription states, cached `.singularity/filter_lists/*.txt`
    /// downloads, and `.singularity/custom_adblock_rules.txt` into `core.adblocker`.
    pub fn load_persisted_adblock_lists_and_rules(&mut self) {
        let root = self.roaming.root_dir().to_path_buf();
        let load = read_persisted_adblock_disk_data_or_snapshot(&root);
        apply_persisted_adblock_load(&mut self.core.adblocker, load, |bytes| {
            let snap_path = adblock_snapshot_path(&root);
            self.roaming.schedule_atomic_file_write(snap_path, bytes, false);
        });
    }

    /// Snapshots everything needed to rebuild `core.adblocker` from disk completely off `shell_mutex`.
    pub fn snapshot_adblocker_rebuild(&self) -> AdblockRebuildSnapshot {
        AdblockRebuildSnapshot {
            root: self.roaming.root_dir().to_path_buf(),
            global_policy: self.core.adblocker.global_policy().clone(),
            https_upgrade_mode: self.core.adblocker.https_upgrade_mode().to_string(),
            site_policies: self
                .core
                .adblocker
                .site_policies()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            logger_enabled: self.core.adblocker.is_logger_enabled(),
            prev_subs: self.core.adblocker.subscriptions().to_vec(),
        }
    }

    /// Installs a freshly built `UBlockNetworkEngine` while re-applying any live policy,
    /// logger, HTTPS upgrade, and subscription-toggle updates that raced during off-lock rebuild.
    pub fn swap_rebuilt_adblocker(&mut self, mut fresh: singularity_core::UBlockNetworkEngine) {
        fresh.set_global_policy(self.core.adblocker.global_policy().clone());
        fresh.set_https_upgrade_mode(self.core.adblocker.https_upgrade_mode().to_string());
        for (site, pol) in self.core.adblocker.site_policies() {
            fresh.set_site_policy(site, pol.clone());
        }
        fresh.set_logger_enabled(self.core.adblocker.is_logger_enabled());
        for sub in self.core.adblocker.subscriptions() {
            let _ = fresh.set_subscription_enabled(&sub.id, sub.enabled);
        }
        self.core.adblocker = fresh;
        let root = self.roaming.root_dir();
        let states_raw = read_regular_file_bytes_bounded(
            &root.join("filter_lists").join("subscriptions_state.json"),
            256 * 1024,
        )
        .map(|(raw, _)| raw);
        let states_map = states_raw
            .as_deref()
            .and_then(|raw| serde_json::from_slice::<HashMap<String, bool>>(raw).ok());
        let fp = compute_adblock_snapshot_fingerprint(
            root,
            states_raw.as_deref(),
            states_map.as_ref(),
        );
        let snap_bytes = self.core.adblocker.serialize_compiled_snapshot(&fp);
        self.roaming
            .schedule_atomic_file_write(adblock_snapshot_path(root), snap_bytes, false);
        crate::adblock_cache::sync_from_engine(&self.core.adblocker);
    }

    /// Rebuilds `core.adblocker` from scratch while preserving live global/per-site shields
    /// policies, HTTPS upgrade mode, logger state, and subscription definitions, then re-ingests
    /// enabled cached filter lists and `custom_adblock_rules.txt` so deleted custom rules or
    /// disabled filter lists take effect immediately.
    pub fn rebuild_adblocker_from_disk(&mut self) {
        let snapshot = self.snapshot_adblocker_rebuild();
        let fresh = rebuild_adblocker_from_snapshot(snapshot);
        self.core.adblocker = fresh;
        crate::adblock_cache::sync_from_engine(&self.core.adblocker);
    }

    /// Synchronizes live subsystem settings (media EQ boost, tab freezer timeout, vault KDF, auto-lock,
    /// downloads preferences, Brave/Singularity Privacy Shields, and Mullvad kill-switch profile
    /// persistence) from the 2,165 Settings Registry so UI changes take immediate runtime effect
    /// and survive restarts coherently.
    pub fn sync_runtime_from_settings(&mut self) {
        self.sync_settings_to_profile();
        let settings = &self.core.settings;
        let get_bool = |key: &str, default: bool| {
            settings
                .get(key)
                .and_then(|e| e.current_value.as_bool())
                .unwrap_or(default)
        };
        let get_str = |key: &str, default: &'static str| -> &str {
            settings
                .get(key)
                .and_then(|e| e.current_value.as_str())
                .unwrap_or(default)
        };

        if let Some(boost) = settings
            .get("media.audio.volume_boost_percent")
            .and_then(|e| e.current_value.as_float())
        {
            self.equalizer.set_volume_boost_percent(boost);
        }
        if let Some(timeout) = settings
            .get("rendering.tabs.auto_freeze_idle_seconds")
            .and_then(|e| e.current_value.as_int())
        {
            if timeout > 0 {
                self.core.tab_manager.set_freeze_timeout_seconds(timeout as u64);
            }
        }
        if settings
            .get("vault.kdf.argon2id_memory_kib")
            .and_then(|e| e.current_value.as_int())
            .is_some()
        {
            let cfg = self.effective_vault_kdf_config();
            self.vault.set_kdf_config(cfg);
        }
        if let Some(mins) = settings
            .get("vault.security.auto_lock_minutes")
            .and_then(|e| e.current_value.as_int())
        {
            if mins > 0 {
                self.vault_auto_lock_secs = (mins as u64).saturating_mul(60);
            }
        }

        // Synchronize the 7 Singularity Privacy Shields (`shields.*`) keys into `core.adblocker`
        // and publish a fresh lock-free snapshot into `adblock_cache`.
        let shields_enabled = get_bool("shields.global.enabled", true);
        let adblock_raw = get_str("shields.global.trackers_ads_blocking_level", "standard").trim();
        let adblock_level = if adblock_raw.eq_ignore_ascii_case("disabled")
            || adblock_raw.eq_ignore_ascii_case("off")
        {
            AdblockLevel::Off
        } else if adblock_raw.eq_ignore_ascii_case("aggressive") {
            AdblockLevel::Aggressive
        } else {
            AdblockLevel::Standard
        };
        let cookie_raw = get_str("shields.global.cookie_blocking_policy", "block_third_party").trim();
        let cookie_level = if cookie_raw.eq_ignore_ascii_case("allow_all") {
            CookieBlockingLevel::AllowAll
        } else if cookie_raw.eq_ignore_ascii_case("block_all") {
            CookieBlockingLevel::BlockAll
        } else {
            CookieBlockingLevel::BlockThirdParty
        };
        let fp_raw = get_str("shields.global.fingerprinting_protection_level", "strict").trim();
        let fingerprint_level =
            if fp_raw.eq_ignore_ascii_case("disabled") || fp_raw.eq_ignore_ascii_case("off") {
                FingerprintProtectionLevel::Off
            } else if fp_raw.eq_ignore_ascii_case("standard") {
                FingerprintProtectionLevel::Standard
            } else {
                FingerprintProtectionLevel::Strict
            };
        let https_upgrade_mode =
            get_str("shields.global.upgrade_connections_to_https", "strict").to_string();
        let block_cookie_notices =
            get_bool("shields.cosmetic.block_cookie_consent_banners", true);
        let bounce_auto_purge = get_bool("shields.bounce_tracking.auto_purge_enabled", true);
        let block_scripts_default = get_bool("shields.global.block_scripts_default", false);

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
        if !self.settings_sync_hooks.is_empty() {
            let hooks = self.settings_sync_hooks.clone();
            for hook in hooks {
                hook(self);
            }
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
        let wal_path = crate::history_store::HistoryStore::wal_path_for(&path);
        self.pending_history_wal_bytes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.roaming.invalidate_atomic_file_write(&wal_path);
        self.roaming.invalidate_atomic_file_write(&path);
        self.history_store
            .save_to_dir(self.roaming.root_dir())
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Appends a single recorded visit as a JSONL delta to `history_store.wal.jsonl` off-lock
    /// without rewriting or cloning the full `history_store.json`.
    pub fn schedule_append_history_wal(&self, visit_id: u64) {
        const MAX_PENDING_WAL_BYTES: usize = 4 * 1024 * 1024;
        let Some(visit) = self
            .history_store
            .all_visits()
            .iter()
            .rev()
            .find(|v| v.id == visit_id)
        else {
            return;
        };
        let Some(url_rec) = self.history_store.get_url_record(visit.url_id) else {
            return;
        };
        #[derive(serde::Serialize)]
        struct WalEntryRef<'a> {
            url: &'a str,
            title: &'a str,
            visit_time_unix: u64,
            transition_type: crate::history_store::VisitTransitionType,
            #[serde(skip_serializing_if = "Option::is_none")]
            referrer_visit_id: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            favicon_url: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            search_query: Option<&'a str>,
        }
        let entry = WalEntryRef {
            url: &url_rec.url,
            title: &url_rec.title,
            visit_time_unix: visit.visit_time_unix,
            transition_type: visit.transition_type,
            referrer_visit_id: visit.referrer_visit_id,
            favicon_url: url_rec.favicon_url.as_deref(),
            search_query: visit.search_query.as_deref(),
        };
        let mut line = Vec::with_capacity(192);
        if serde_json::to_writer(&mut line, &entry).is_err() {
            return;
        }
        line.push(b'\n');
        {
            let mut buf = self
                .pending_history_wal_bytes
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if buf.len().saturating_add(line.len()) > MAX_PENDING_WAL_BYTES {
                return;
            }
            buf.extend_from_slice(&line);
        }
        let wal_path = crate::history_store::HistoryStore::wal_path_for(
            &self
                .roaming
                .root_dir()
                .join(crate::history_store::HISTORY_STORE_FILENAME),
        );
        let pending = Arc::clone(&self.pending_history_wal_bytes);
        let wal_path_for_save = wal_path.clone();
        self.roaming.schedule_file_save_fn(
            wal_path,
            Box::new(move || {
                use std::io::Write as _;
                let batch = {
                    let mut buf = pending.lock().unwrap_or_else(|e| e.into_inner());
                    if buf.is_empty() {
                        return;
                    }
                    std::mem::take(&mut *buf)
                };
                if let Some(parent) = wal_path_for_save.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                }
                if let Ok(mut file) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&wal_path_for_save)
                {
                    let _ = file.write_all(&batch);
                    let _ = file.flush();
                }
            }),
        );
    }

    /// Snapshots `history_store` under `shell_mutex` and returns a strictly ordered off-lock
    /// synchronous saver closure so `f.sync_all()` never blocks `shell_mutex`.
    pub(crate) fn take_history_store_saver(&self) -> impl FnOnce() + Send + 'static {
        let root = self.roaming.root_dir().to_path_buf();
        let path = root.join(crate::history_store::HISTORY_STORE_FILENAME);
        let wal_path = crate::history_store::HistoryStore::wal_path_for(&path);
        self.pending_history_wal_bytes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.roaming.invalidate_atomic_file_write(&wal_path);
        self.roaming.invalidate_atomic_file_write(&path);
        let snap = self.history_store.clone();
        let seq = next_off_lock_store_save_seq();
        move || {
            run_ordered_off_lock_save(path, seq, || {
                let _ = snap.save_to_dir(&root);
            });
        }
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

    /// Snapshots `bookmarks_store` under `shell_mutex` and returns a strictly ordered off-lock
    /// synchronous saver closure so `f.sync_all()` never blocks `shell_mutex`.
    pub(crate) fn take_bookmarks_store_saver(&self) -> impl FnOnce() + Send + 'static {
        let root = self.roaming.root_dir().to_path_buf();
        let path = root.join(crate::bookmarks_store::BOOKMARKS_STORE_FILENAME);
        self.roaming.invalidate_atomic_file_write(&path);
        let snap = self.bookmarks_store.clone();
        let seq = next_off_lock_store_save_seq();
        move || {
            run_ordered_off_lock_save(path, seq, || {
                let _ = snap.save_to_dir(&root);
            });
        }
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
        let Some(ref collections) = self.collections else {
            return Ok(());
        };
        collections
            .save_to_path(&self.roaming_file_path("collections.json"))
            .map_err(|e| e.to_string())
    }

    pub(crate) fn take_collections_saver(&self) -> impl FnOnce() + Send + 'static {
        let path = self.roaming_file_path("collections.json");
        self.roaming.invalidate_atomic_file_write(&path);
        let snap = self.collections.clone();
        let seq = next_off_lock_store_save_seq();
        move || {
            let Some(snap) = snap else {
                return;
            };
            let p = path.clone();
            run_ordered_off_lock_save(path, seq, || {
                let _ = snap.save_to_path(&p);
            });
        }
    }

    pub fn save_notes(&self) -> Result<(), String> {
        let Some(ref notes) = self.notes else {
            return Ok(());
        };
        notes
            .save_to_path(&self.roaming_file_path("notes.json"))
            .map_err(|e| e.to_string())
    }

    pub(crate) fn take_notes_saver(&self) -> impl FnOnce() + Send + 'static {
        let path = self.roaming_file_path("notes.json");
        self.roaming.invalidate_atomic_file_write(&path);
        let snap = self.notes.clone();
        let seq = next_off_lock_store_save_seq();
        move || {
            let Some(snap) = snap else {
                return;
            };
            let p = path.clone();
            run_ordered_off_lock_save(path, seq, || {
                let _ = snap.save_to_path(&p);
            });
        }
    }

    pub fn save_reading_list(&self) -> Result<(), String> {
        let Some(ref reading_list) = self.reading_list else {
            return Ok(());
        };
        reading_list
            .save_to_path(&self.roaming_file_path("reading_list.json"))
            .map_err(|e| e.to_string())
    }

    pub(crate) fn take_reading_list_saver(&self) -> impl FnOnce() + Send + 'static {
        let path = self.roaming_file_path("reading_list.json");
        self.roaming.invalidate_atomic_file_write(&path);
        let snap = self.reading_list.clone();
        let seq = next_off_lock_store_save_seq();
        move || {
            let Some(snap) = snap else {
                return;
            };
            let p = path.clone();
            run_ordered_off_lock_save(path, seq, || {
                let _ = snap.save_to_path(&p);
            });
        }
    }

    pub fn save_keybinds(&self) -> Result<(), String> {
        self.sync_keybind_snapshot();
        self.keybinds
            .save_to_path(&self.roaming_file_path("keybinds.json"))
            .map_err(|e| e.to_string())
    }

    pub fn sync_keybind_snapshot(&self) {
        update_global_keybind_snapshot(&self.keybinds);
    }

    pub fn save_search_engines(&self) -> Result<(), String> {
        let path = self.roaming_file_path("search_engines.json");
        let bytes = serde_json::to_vec_pretty(&self.omnibox.search_engines)
            .map_err(|e| format!("Failed to serialize search_engines.json: {e}"))?;
        atomic_write_file(&path, &bytes)
    }

    pub(crate) fn take_search_engines_saver(&self) -> impl FnOnce() + Send + 'static {
        let path = self.roaming_file_path("search_engines.json");
        self.roaming.invalidate_atomic_file_write(&path);
        let snap = self.omnibox.search_engines.clone();
        let seq = next_off_lock_store_save_seq();
        move || {
            let p = path.clone();
            run_ordered_off_lock_save(path, seq, || {
                if let Ok(bytes) = serde_json::to_vec_pretty(&snap) {
                    let _ = atomic_write_file(&p, &bytes);
                }
            });
        }
    }

    pub fn load_search_engines(&mut self) -> Result<(), String> {
        let path = self.roaming_file_path("search_engines.json");
        if !path.exists() {
            self.omnibox.search_engines = SearchEngineRegistry::with_builtins();
            return Ok(());
        }
        let Some((raw, _)) = read_regular_file_bytes_bounded(&path, 2 * 1024 * 1024) else {
            return Err(format!(
                "Refusing unreadable, symlinked, or oversized {}",
                path.display()
            ));
        };
        let parsed: SearchEngineRegistry = serde_json::from_slice(&raw)
            .map_err(|e| format!("Failed parsing {}: {e}", path.display()))?;
        if parsed.engines.is_empty() {
            return Err("search_engines.json contains no engines".to_string());
        }
        self.omnibox.search_engines = parsed;
        Ok(())
    }

    pub fn save_command_chains(&self) -> Result<(), String> {
        let Some(ref command_chains) = self.command_chains else {
            return Ok(());
        };
        command_chains
            .save_to_path(&self.roaming_file_path("command_chains.json"))
            .map_err(|e| e.to_string())
    }

    pub fn save_profiles(&self) -> Result<(), String> {
        let Some(ref profiles) = self.profiles else {
            return Ok(());
        };
        profiles
            .save_to_path(&self.roaming_file_path("profiles.json"))
            .map_err(|e| e.to_string())
    }

    pub(crate) fn take_profiles_saver(&self) -> impl FnOnce() + Send + 'static {
        let path = self.roaming_file_path("profiles.json");
        self.roaming.invalidate_atomic_file_write(&path);
        let snap = self.profiles.clone();
        let seq = next_off_lock_store_save_seq();
        move || {
            let Some(snap) = snap else {
                return;
            };
            let p = path.clone();
            run_ordered_off_lock_save(path, seq, || {
                let _ = snap.save_to_path(&p);
            });
        }
    }

    pub fn save_containers(&self) -> Result<(), String> {
        let Some(ref containers) = self.containers else {
            return Ok(());
        };
        containers
            .save_to_path(&self.roaming_file_path("containers.json"))
            .map_err(|e| e.to_string())
    }

    pub(crate) fn take_containers_saver(&self) -> impl FnOnce() + Send + 'static {
        let path = self.roaming_file_path("containers.json");
        self.roaming.invalidate_atomic_file_write(&path);
        let snap = self.containers.clone();
        let seq = next_off_lock_store_save_seq();
        move || {
            let Some(snap) = snap else {
                return;
            };
            let p = path.clone();
            run_ordered_off_lock_save(path, seq, || {
                let _ = snap.save_to_path(&p);
            });
        }
    }

    pub fn save_workspaces(&self) -> Result<(), String> {
        let Some(ref workspaces) = self.workspaces else {
            return Ok(());
        };
        workspaces
            .save_to_path(&self.roaming_file_path("workspaces.json"))
            .map_err(|e| e.to_string())
    }

    pub fn save_permissions(&self) -> Result<(), String> {
        self.permissions
            .save_to_path(&self.roaming_file_path("permissions.json"))
            .map_err(|e| e.to_string())
    }

    pub(crate) fn take_permissions_saver(&self) -> impl FnOnce() + Send + 'static {
        let path = self.roaming_file_path("permissions.json");
        self.roaming.invalidate_atomic_file_write(&path);
        let snap = self.permissions.clone();
        let seq = next_off_lock_store_save_seq();
        move || {
            let p = path.clone();
            run_ordered_off_lock_save(path, seq, || {
                let _ = snap.save_to_path(&p);
            });
        }
    }

    pub fn save_customization(&self) -> Result<(), String> {
        let path = self.roaming_file_path("customization.json");
        self.roaming.invalidate_atomic_file_write(&path);
        self.customization
            .save_to_path(&path)
            .map_err(|e| e.to_string())
    }

    /// Coalesced off-lock persistence for `customization.json` (drained on shutdown).
    pub fn schedule_save_customization(&self) {
        if let Ok(bytes) = serde_json::to_vec(&self.customization) {
            let path = self.roaming_file_path("customization.json");
            self.roaming.schedule_atomic_file_write(path, bytes, false);
        }
    }

    pub fn verified_vault_master_bytes(&self) -> Option<&[u8]> {
        self.verified_vault_master.as_deref().map(|v| v.as_slice())
    }
}

fn next_off_lock_store_save_seq() -> u64 {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    SEQ.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1
}

/// Serializes off-lock store saves per destination `PathBuf` so older snapshots for the same
/// file cannot clobber newer ones, while parallel profiles/test directories never drop each
/// other's writes.
fn run_ordered_off_lock_save(path: std::path::PathBuf, seq: u64, write_fn: impl FnOnce()) {
    const MAX_TRACKED_PATHS: usize = 256;
    static WRITTEN_BY_PATH: OnceLock<std::sync::Mutex<HashMap<std::path::PathBuf, u64>>> =
        OnceLock::new();
    let map_lock = WRITTEN_BY_PATH.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut map = map_lock.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&prev) = map.get(&path) {
        if seq < prev {
            return;
        }
    }
    write_fn();
    if map.len() >= MAX_TRACKED_PATHS && !map.contains_key(&path) {
        map.clear();
    }
    map.insert(path, seq);
}

const ADBLOCK_COMPILED_SNAPSHOT_FILENAME: &str = "compiled_rules.bin";
const ADBLOCK_COMPILED_SNAPSHOT_MAX_BYTES: usize = 32 * 1024 * 1024;

struct PersistedAdblockDiskData {
    states: Option<HashMap<String, bool>>,
    lists: Vec<(String, String, u64)>,
    custom_rules: Option<String>,
}

enum PersistedAdblockLoad {
    Snapshot {
        states: Option<HashMap<String, bool>>,
        tables: Box<singularity_core::blocker::CompiledFilterTables>,
    },
    Raw {
        fingerprint: [u8; 32],
        data: PersistedAdblockDiskData,
    },
}

#[inline]
fn adblock_snapshot_path(root: &std::path::Path) -> std::path::PathBuf {
    root.join("filter_lists")
        .join(ADBLOCK_COMPILED_SNAPSHOT_FILENAME)
}

fn file_stat_fingerprint_tuple(path: &std::path::Path) -> Option<(u64, u64, u32)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return None;
        }
    }
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let (secs, nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0));
    Some((meta.len(), secs, nanos))
}

fn compute_adblock_snapshot_fingerprint(
    root: &std::path::Path,
    states_raw: Option<&[u8]>,
    states_map: Option<&HashMap<String, bool>>,
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let defaults = singularity_core::DEFAULT_UBLOCK_FILTER_RULES.as_bytes();
    hasher.update((defaults.len() as u64).to_le_bytes());
    hasher.update(defaults);
    hasher.update([0x1eu8]);
    let st_bytes = states_raw.unwrap_or(&[]);
    hasher.update((st_bytes.len() as u64).to_le_bytes());
    hasher.update(st_bytes);
    hasher.update([0x1eu8]);

    let lists_dir = root.join("filter_lists");
    let mut enabled_lists: Vec<(String, u64, u64, u32)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&lists_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("txt") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if stem.is_empty()
                || !stem
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                continue;
            }
            if states_map.and_then(|m| m.get(stem)).copied() == Some(false) {
                continue;
            }
            if let Some((len, secs, nanos)) = file_stat_fingerprint_tuple(&path) {
                enabled_lists.push((stem.to_string(), len, secs, nanos));
            }
        }
    }
    enabled_lists.sort_by(|a, b| a.0.cmp(&b.0));
    hasher.update((enabled_lists.len() as u64).to_le_bytes());
    for (stem, len, secs, nanos) in enabled_lists {
        hasher.update((stem.len() as u64).to_le_bytes());
        hasher.update(stem.as_bytes());
        hasher.update(len.to_le_bytes());
        hasher.update(secs.to_le_bytes());
        hasher.update(nanos.to_le_bytes());
    }
    hasher.update([0x1eu8]);
    let custom_path = root.join("custom_adblock_rules.txt");
    if let Some((len, secs, nanos)) = file_stat_fingerprint_tuple(&custom_path) {
        hasher.update([1u8]);
        hasher.update(len.to_le_bytes());
        hasher.update(secs.to_le_bytes());
        hasher.update(nanos.to_le_bytes());
    } else {
        hasher.update([0u8]);
    }
    hasher.finalize().into()
}

fn read_persisted_adblock_disk_data_or_snapshot(root: &std::path::Path) -> PersistedAdblockLoad {
    let lists_dir = root.join("filter_lists");
    let state_path = lists_dir.join("subscriptions_state.json");
    let states_raw =
        read_regular_file_bytes_bounded(&state_path, 256 * 1024).map(|(raw, _)| raw);
    let states = states_raw
        .as_deref()
        .and_then(|raw| serde_json::from_slice::<HashMap<String, bool>>(raw).ok());
    let fingerprint =
        compute_adblock_snapshot_fingerprint(root, states_raw.as_deref(), states.as_ref());

    let snap_path = adblock_snapshot_path(root);
    if let Some((snap_bytes, _)) =
        read_regular_file_bytes_bounded(&snap_path, ADBLOCK_COMPILED_SNAPSHOT_MAX_BYTES)
    {
        if let Some(tables) =
            singularity_core::UBlockNetworkEngine::deserialize_compiled_snapshot(
                &snap_bytes,
                &fingerprint,
            )
        {
            return PersistedAdblockLoad::Snapshot {
                states,
                tables: Box::new(tables),
            };
        }
    }

    let mut lists = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&lists_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("txt") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if stem.is_empty()
                || !stem
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                continue;
            }
            if states
                .as_ref()
                .and_then(|m| m.get(stem))
                .copied()
                == Some(false)
            {
                continue;
            }
            if let Some((raw, meta)) = read_regular_file_bytes_bounded(&path, 12 * 1024 * 1024) {
                if let Ok(content) = String::from_utf8(raw) {
                    let mtime = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    lists.push((stem.to_string(), content, mtime));
                }
            }
        }
    }

    let custom_path = root.join("custom_adblock_rules.txt");
    let custom_rules = read_regular_file_bytes_bounded(&custom_path, 512 * 1024)
        .and_then(|(raw, _)| String::from_utf8(raw).ok());

    PersistedAdblockLoad::Raw {
        fingerprint,
        data: PersistedAdblockDiskData {
            states,
            lists,
            custom_rules,
        },
    }
}

fn apply_persisted_adblock_load(
    adblocker: &mut singularity_core::UBlockNetworkEngine,
    load: PersistedAdblockLoad,
    persist_snapshot: impl FnOnce(Vec<u8>),
) {
    match load {
        PersistedAdblockLoad::Snapshot { states, tables } => {
            let global_policy = adblocker.global_policy().clone();
            let https_upgrade_mode = adblocker.https_upgrade_mode().to_string();
            let site_policies: Vec<_> = adblocker
                .site_policies()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let logger_enabled = adblocker.is_logger_enabled();
            let prev_subs = adblocker.subscriptions().to_vec();

            let mut fresh = singularity_core::UBlockNetworkEngine::from_compiled_tables(*tables);
            fresh.set_global_policy(global_policy);
            fresh.set_https_upgrade_mode(https_upgrade_mode);
            for (site, pol) in site_policies {
                fresh.set_site_policy(&site, pol);
            }
            fresh.set_logger_enabled(logger_enabled);
            for sub in prev_subs {
                if !fresh.set_subscription_enabled(&sub.id, sub.enabled) {
                    fresh.add_custom_subscription(&sub.id, &sub.name, &sub.source_url);
                    let _ = fresh.set_subscription_enabled(&sub.id, sub.enabled);
                }
            }
            if let Some(map) = states {
                for (id, enabled) in map {
                    let _ = fresh.set_subscription_enabled(&id, enabled);
                }
            }
            *adblocker = fresh;
        }
        PersistedAdblockLoad::Raw { fingerprint, data } => {
            apply_persisted_adblock_disk_data(adblocker, data);
            let bytes = adblocker.serialize_compiled_snapshot(&fingerprint);
            persist_snapshot(bytes);
        }
    }
}

/// Snapshot of `core.adblocker` configuration used to rebuild filter engines off `shell_mutex`.
pub struct AdblockRebuildSnapshot {
    root: std::path::PathBuf,
    global_policy: singularity_core::SiteShieldsPolicy,
    https_upgrade_mode: String,
    site_policies: Vec<(String, singularity_core::SiteShieldsPolicy)>,
    logger_enabled: bool,
    prev_subs: Vec<singularity_core::FilterListSubscription>,
}

fn apply_persisted_adblock_disk_data(
    adblocker: &mut singularity_core::UBlockNetworkEngine,
    data: PersistedAdblockDiskData,
) {
    if let Some(map) = data.states {
        for (id, enabled) in map {
            let _ = adblocker.set_subscription_enabled(&id, enabled);
        }
    }
    let enabled_ids: HashSet<String> = adblocker
        .subscriptions()
        .iter()
        .filter(|s| s.enabled)
        .map(|s| s.id.clone())
        .collect();
    for (id, content, mtime) in data.lists {
        if enabled_ids.contains(&id) {
            let _ = adblocker.update_subscription_content(&id, &content, None, None, mtime);
        }
    }
    if let Some(content) = data.custom_rules {
        let _ = adblocker.ingest_filter_list(&content);
    }
}

/// Builds a fresh `UBlockNetworkEngine` from persisted filter lists and custom rules completely off-lock.
pub fn rebuild_adblocker_from_snapshot(
    snapshot: AdblockRebuildSnapshot,
) -> singularity_core::UBlockNetworkEngine {
    let mut fresh = singularity_core::UBlockNetworkEngine::default();
    fresh.set_global_policy(snapshot.global_policy);
    fresh.set_https_upgrade_mode(snapshot.https_upgrade_mode);
    for (site, pol) in snapshot.site_policies {
        fresh.set_site_policy(&site, pol);
    }
    fresh.set_logger_enabled(snapshot.logger_enabled);
    for sub in snapshot.prev_subs {
        if !fresh.set_subscription_enabled(&sub.id, sub.enabled) {
            fresh.add_custom_subscription(&sub.id, &sub.name, &sub.source_url);
            let _ = fresh.set_subscription_enabled(&sub.id, sub.enabled);
        }
    }
    let load = read_persisted_adblock_disk_data_or_snapshot(&snapshot.root);
    apply_persisted_adblock_load(&mut fresh, load, |bytes| {
        let _ = atomic_write_file(&adblock_snapshot_path(&snapshot.root), &bytes);
    });
    fresh
}

fn load_search_engines_or_default(path: &std::path::Path) -> SearchEngineRegistry {
    if let Some((raw, _)) = read_regular_file_bytes_bounded(path, 2 * 1024 * 1024) {
        if let Ok(parsed) = serde_json::from_slice::<SearchEngineRegistry>(&raw) {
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
            for defaults in [preset_defaults, chrome_defaults] {
                if let Some(def_seq) = defaults.get(cmd_id) {
                    if def_seq.0.len() == 1 {
                        suppressed_default_chords.insert(def_seq.0[0].clone());
                    }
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
    let mut guard = global_keybind_snapshot_lock()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *guard = snap;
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
    let guard = global_keybind_snapshot_lock()
        .read()
        .unwrap_or_else(|e| e.into_inner());
    guard.resolve(&chord)
}

/// Maps a Singularity command ID (e.g. `"tab.new"`, `"page.print"`, `"vault.open"`) to a CEF dispatch target.
pub fn map_keybind_command_to_cef_shortcut(cmd_id: &str) -> CefResolvedShortcut {
    let native = match cmd_id {
        "nav.back" => Some("web_back"),
        "nav.forward" => Some("web_forward"),
        "zoom.in" => Some("zoom_in"),
        "zoom.out" => Some("zoom_out"),
        "zoom.reset" => Some("zoom_reset"),
        "devtools.toggle" => Some("devtools_toggle"),
        "devtools.elements" => Some("devtools_inspect"),
        "devtools.console" => Some("devtools_console"),
        "page.print" => Some("print_page"),
        "page.view_source" => Some("view_source"),
        "tab.mute_toggle" => Some("toggle_mute_tab"),
        _ => None,
    };
    if let Some(target) = native {
        return CefResolvedShortcut::Native(target);
    }
    if cmd_id == "tab.jump_last" {
        return CefResolvedShortcut::UiShortcut {
            action: "jump_tab".into(),
            index: Some(9),
        };
    }
    let action = match cmd_id {
        "tab.new" => "new_tab",
        "tab.close" => "close_active_tab",
        "tab.reopen_closed" => "reopen_closed_tab",
        "tab.next" => "next_tab",
        "tab.prev" => "prev_tab",
        "nav.focus_omnibox" => "focus_omnibar",
        "nav.reload" => "reload_tab",
        "nav.hard_reload" => "hard_reload_tab",
        "page.find_in_page" => "find_in_page",
        "ui.command_palette" => "open_command_palette",
        "tab.search" => "open_tab_search",
        "sidebar.bookmarks" => "open_bookmarks_manager",
        "sidebar.history" => "open_history",
        "sidebar.downloads" => "open_downloads",
        "sidebar.toggle" => "toggle_sidebar",
        "window.new" => "new_window",
        "window.new_private" => "new_private_window",
        "window.fullscreen" | "window.zen_mode" => "toggle_fullscreen",
        "internal.settings" => "open_settings",
        "internal.process_manager" => "open_task_manager",
        "reader.toggle" => "toggle_reader_mode",
        "shield.clear_browsing_data" => "open_clear_data",
        "nav.save_page" => "save_page",
        other => other,
    };
    CefResolvedShortcut::UiShortcut {
        action: action.to_string(),
        index: None,
    }
}

#[cfg(test)]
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

fn read_regular_file_bytes_bounded(
    path: &std::path::Path,
    max_bytes: usize,
) -> Option<(Vec<u8>, std::fs::Metadata)> {
    use std::io::Read;
    let lmeta = std::fs::symlink_metadata(path).ok()?;
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (lmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return None;
        }
    }
    if lmeta.file_type().is_symlink() || !lmeta.is_file() || lmeta.len() > max_bytes as u64 {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let fmeta = file.metadata().ok()?;
    if !fmeta.is_file() || fmeta.len() > max_bytes as u64 {
        return None;
    }
    let mut buf = Vec::with_capacity((fmeta.len() as usize).min(max_bytes));
    file.take(max_bytes as u64 + 1).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some((buf, fmeta))
}

fn apply_download_dir_to_manager(manager: &mut singularity_core::DownloadManager, dir: &str) {
    let trimmed = dir.trim();
    if trimmed.is_empty() {
        return;
    }
    let active_ids: Vec<u64> = manager
        .records()
        .iter()
        .filter(|r| r.state == singularity_core::DownloadState::InProgress)
        .map(|r| r.id)
        .collect();
    let old_base = std::path::PathBuf::from(manager.default_download_dir());
    let max_concurrent = manager.max_concurrent();
    let collision_policy = manager.collision_policy();
    let routing_rules = manager.routing_rules().to_vec();
    let records = manager.export_records();
    let mut rebuilt = singularity_core::DownloadManager::new(trimmed, max_concurrent);
    rebuilt.set_collision_policy(collision_policy);
    for mut rule in routing_rules {
        if let Ok(rel) = std::path::Path::new(&rule.target_dir).strip_prefix(&old_base) {
            let rel_str = rel.to_string_lossy().into_owned();
            if !rel_str.is_empty() {
                rule.target_dir = rel_str;
            }
        }
        rebuilt.add_routing_rule(rule);
    }
    if !records.is_empty() {
        rebuilt.import_records(records);
    }
    if !active_ids.is_empty() {
        let now = crate::roaming_store::unix_now();
        for id in active_ids {
            let _ = rebuilt.resume(id, now);
        }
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

fn atomic_write_file(target: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty() && !p.is_dir())
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating parent dir {}: {}", parent.display(), e))?;
    }
    crate::common::atomic_write_file_safe(target, bytes)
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

        let mut shell = SingularityBrowserShell::launch_at_dir(root.clone())
            .expect("launch_at_dir must recover corrupt JSON stores without panicking");
        assert!(
            shell.userscripts().storage_dir().starts_with(&root),
            "userscripts store must remain inside root_dir"
        );
        assert!(
            shell.pwas().registry_path().starts_with(&root),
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

    #[test]
    fn test_shell_settings_sync_hook_and_bounded_file_reader() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = std::env::temp_dir().join(format!(
            "singularity_shell_hooks_bounded_{}_{}",
            std::process::id(),
            ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut shell =
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch isolated shell");

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        shell.register_settings_sync_hook(Arc::new(move |_| {
            hits_clone.fetch_add(1, Ordering::SeqCst);
        }));
        shell.sync_runtime_from_settings();
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let small_path = dir.join("small.txt");
        let big_path = dir.join("big.txt");
        std::fs::write(&small_path, b"hello").unwrap();
        std::fs::write(&big_path, vec![b'x'; 256]).unwrap();
        assert!(read_regular_file_bytes_bounded(&small_path, 64).is_some());
        assert!(read_regular_file_bytes_bounded(&big_path, 64).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
