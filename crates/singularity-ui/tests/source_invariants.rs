//! Source-level and UI-level regression invariants extracted from `singularity-ui/src/lib.rs`.
//!
//! Files are read at test runtime via `std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), ...))`
//! instead of compile-time `include_str!` so editing `.github/`, `scripts/`, `dist/`,
//! `singularity-installer`, or `singularity-ui` source files never invalidates `lib.rs` dep-files.

mod common;

use common::{read_crate_file as read_repo_file, read_workspace_file, unique_temp_dir};
use singularity_ui::*;
#[cfg(unix)]
use std::path::Path;
use std::sync::{Once, OnceLock};

/// Integration tests link `singularity_ui` without `cfg(test)`, so `roaming_store`
/// enforces its fail-closed Unix keyring guard. Opt in once for headless CI runners
/// (e.g. `ubuntu-latest`) where no Secret Service / D-Bus keyring daemon is running.
fn enable_headless_test_keyfile() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        std::env::set_var("SINGULARITY_ALLOW_LOCAL_KEYFILE_FALLBACK", "1");
    });
}

fn server_src() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| {
        const PARTS: &[&str] = &[
            "src/server/mod.rs",
            "src/server/local_media.rs",
            "src/server/http.rs",
            "src/server/routes.rs",
            "src/server/proxy.rs",
            "src/server/favicon.rs",
            "src/server/win32_native.rs",
            "src/server/windows_state.rs",
            "src/server/windows_tabs.rs",
            "src/server/windows_loop.rs",
            "src/server/tests.rs",
        ];
        let mut combined = String::with_capacity(512 * 1024);
        for (i, rel) in PARTS.iter().enumerate() {
            if i > 0 {
                combined.push('\n');
            }
            combined.push_str(&read_repo_file(rel));
        }
        combined
    })
}

fn updater_src() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| read_repo_file("src/updater.rs"))
}

fn cef_src() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| read_repo_file("src/cef_runtime.rs"))
}

fn extensions_src() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| read_repo_file("src/extensions.rs"))
}

fn drm_src() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| read_repo_file("src/drm_webview.rs"))
}

fn main_src() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| read_repo_file("src/main.rs"))
}

fn crash_guard_src() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| read_repo_file("src/crash_guard.rs"))
}

fn ui_cargo_toml() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| read_repo_file("Cargo.toml"))
}

fn build_rs_src() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| read_repo_file("build.rs"))
}

fn installer_main_src() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| read_workspace_file("../singularity-installer/src/main.rs"))
}

fn ps_updater_src() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| read_workspace_file("../../dist/Update-Singularity.ps1"))
}

fn sh_updater_src() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| read_workspace_file("../../dist/update-singularity.sh"))
}

fn prepare_cef_py_src() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| read_workspace_file("../../scripts/prepare-cef-win64.py"))
}

fn release_yml_src() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| read_workspace_file("../../.github/workflows/release.yml"))
}

#[test]
fn test_roaming_cookie_smsv_classification_and_ui_hardening() {
    assert_eq!(classify_auth_cookie(".google.com", "SMSV"), Some("Google"));
    assert_eq!(classify_auth_cookie(".google.com", "smsv"), Some("Google"));
    // Verify UI HTML enforces hardened sandbox and no JS master cache
    assert!(!SINGULARITY_UI_HTML.contains("allow-same-origin"));
    assert!(!SINGULARITY_UI_HTML.contains("sessionMasterCache"));
    assert!(SINGULARITY_UI_HTML.contains("__SINGULARITY_IPC_TOKEN__"));
}

#[test]
fn test_windows_frameless_titlebar_and_maximized_resize_lock() {
    // Native WebView2 non-client drag region + explicit no-drag overrides for WebView2 v152+
    assert!(SINGULARITY_UI_HTML.contains("app-region: drag;"));
    assert!(SINGULARITY_UI_HTML.contains("-webkit-app-region: drag;"));
    assert!(SINGULARITY_UI_HTML.contains("app-region: no-drag;"));
    assert!(SINGULARITY_UI_HTML.contains("-webkit-app-region: no-drag;"));
    // Resize handles completely hidden & guarded when maximized/fullscreen
    assert!(SINGULARITY_UI_HTML.contains("body.is-maximized .rz"));
    assert!(SINGULARITY_UI_HTML.contains("if (e.button !== 0 || isWindowMaximized) return;"));
    assert!(SINGULARITY_UI_HTML.contains("typeof msg.maximized === \"boolean\""));
    // Double-click-safe titlebar fallback (never triggers drag immediately on mousedown)
    assert!(SINGULARITY_UI_HTML.contains("triggerTitlebarMaximize"));
}

#[test]
fn test_ram_unloader_four_modes_and_v302_ui_features() {
    assert_eq!(roaming_store::tab_unload_timeout_seconds("low", 120), 2 * 3600);
    assert_eq!(roaming_store::tab_unload_timeout_seconds("medium", 120), 15 * 60);
    assert_eq!(roaming_store::tab_unload_timeout_seconds("hard", 120), 3 * 60);
    assert_eq!(roaming_store::tab_unload_timeout_seconds("custom", 45), 45 * 60);
    assert_eq!(roaming_store::tab_unload_timeout_seconds("custom", 0), 60);
    assert_eq!(
        roaming_store::tab_unload_timeout_seconds("custom", 999_999),
        43_200 * 60
    );

    // Overflow-proof tab bar + always-centered 3-column grid omnibar
    assert!(SINGULARITY_UI_HTML.contains("grid-template-columns: minmax(0, 1fr)"));
    assert!(SINGULARITY_UI_HTML.contains("tabs-bar-wrap"));
    assert!(SINGULARITY_UI_HTML.contains("tabs-scroll-left"));
    assert!(SINGULARITY_UI_HTML.contains("tabs-scroll-right"));

    // Per-tab zero-reload IPC + background lazy middle-click tabs + 4-mode RAM UI + Chrome Extensions UI
    assert!(SINGULARITY_UI_HTML.contains("activate_tab"));
    assert!(SINGULARITY_UI_HTML.contains("sync_tab_url"));
    assert!(SINGULARITY_UI_HTML.contains("openBackgroundLazyTab"));
    assert!(SINGULARITY_UI_HTML.contains("new_tab_background"));
    assert!(SINGULARITY_UI_HTML.contains("selectRamMode"));
    assert!(SINGULARITY_UI_HTML.contains("ext-toolbar-strip"));
    assert!(SINGULARITY_UI_HTML.contains("pane-extensions"));
}

#[test]
fn test_crash_proof_session_backup_and_video_timestamp_resume() {
    enable_headless_test_keyfile();
    // 1. YouTube watch / youtu.be / Twitch VOD timestamp injection + stale `t=` replacement
    assert_eq!(
        apply_media_timestamp_to_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ", 742),
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=742s"
    );
    assert_eq!(
        apply_media_timestamp_to_url(
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=15s&list=PL123",
            742
        ),
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ&list=PL123&t=742s"
    );
    assert_eq!(
        apply_media_timestamp_to_url("https://youtu.be/dQw4w9WgXcQ?t=10", 125),
        "https://youtu.be/dQw4w9WgXcQ?t=125s"
    );
    assert_eq!(
        apply_media_timestamp_to_url("https://www.twitch.tv/videos/2233445566", 3723),
        "https://www.twitch.tv/videos/2233445566?t=1h2m3s"
    );
    // Non-video sites & tiny (< 3s) offsets stay untouched
    assert_eq!(
        apply_media_timestamp_to_url("https://github.com/MyMasha/Singularity", 742),
        "https://github.com/MyMasha/Singularity"
    );
    assert_eq!(
        apply_media_timestamp_to_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ", 2),
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
    );

    // 2. Normalization ignores transient t=/time_continue=/start=/#hash
    assert_eq!(
        normalize_url_without_media_time(
            "https://www.youtube.com/watch?v=abc123&t=742s&start=5#player"
        ),
        normalize_url_without_media_time("https://www.youtube.com/watch?v=abc123")
    );

    // 3. Crash-proof atomic mirror (`profile.json` + `profile.json.bak`) recovery after power cut
    let test_dir = std::env::temp_dir().join(format!(
        "singularity_session_crash_test_{}_{}",
        std::process::id(),
        roaming_store::unix_now()
    ));
    let _ = std::fs::remove_dir_all(&test_dir);

    {
        let mut store =
            RoamingSingularityStore::open_at(test_dir.clone()).expect("open fresh store");
        // Restore session is enabled by default out of the box
        assert!(store.profile.restore_session);
        store.profile.saved_tabs = vec![
            SavedTabEntry {
                title: "GitHub".into(),
                url: "https://github.com/MyMasha/Singularity".into(),
                media_time_sec: None,
                scroll_y: Some(640),
                group_id: None,
                favicon_url: None,
                pinned: false,
            },
            SavedTabEntry {
                title: "YouTube Video".into(),
                url: "https://www.youtube.com/watch?v=abc123".into(),
                media_time_sec: Some(420),
                scroll_y: Some(120),
                group_id: None,
                favicon_url: None,
                pinned: false,
            },
        ];
        store.profile.active_tab_index = 1;
        store.save_profile().expect("save profile + backup");
        assert!(store.profile_file_path().is_file());
        assert!(store.profile_backup_file_path().is_file());

        // Live periodic media update modifies matching tab without losing the other tabs
        assert!(store.update_saved_tab_media_progress(
            "https://www.youtube.com/watch?v=abc123&t=420s",
            742,
            180
        ));
        store.save_profile().expect("save updated media time");
    }

    // Simulate abrupt PC power-cut corrupting `profile.json` mid-write
    std::fs::write(test_dir.join("profile.json"), b"{truncated-power-loss")
        .expect("corrupt primary profile.json");

    let recovered =
        RoamingSingularityStore::open_at(test_dir.clone()).expect("recover from .bak");
    assert!(recovered.profile.restore_session);
    assert_eq!(recovered.profile.active_tab_index, 1);
    assert_eq!(recovered.profile.saved_tabs.len(), 2);
    assert_eq!(recovered.profile.saved_tabs[0].scroll_y, Some(640));
    assert_eq!(recovered.profile.saved_tabs[1].media_time_sec, Some(742));
    assert_eq!(recovered.profile.saved_tabs[1].scroll_y, Some(180));

    // 4. Legacy v3.0.3 profile migration enables restore_session once automatically
    let legacy_dir = std::env::temp_dir().join(format!(
        "singularity_session_migrate_test_{}_{}",
        std::process::id(),
        roaming_store::unix_now()
    ));
    let _ = std::fs::remove_dir_all(&legacy_dir);
    std::fs::create_dir_all(&legacy_dir).expect("create legacy dir");
    std::fs::write(
        legacy_dir.join("profile.json"),
        r#"{"onboarding_completed":true,"default_search_engine":"ddg","restore_session":false,"strict_mullvad_killswitch":false,"mullvad_auto_connect":false,"mullvad_entry_relay":"se","mullvad_exit_relay":"ch","mullvad_multihop":true,"bookmarks":[],"history":[],"saved_tabs":[]}"#,
    )
    .expect("write legacy v3.0.3 profile");
    {
        let mut migrated =
            RoamingSingularityStore::open_at(legacy_dir.clone()).expect("migrate legacy");
        assert!(migrated.profile.restore_session);
        assert!(migrated.profile.session_restore_v2_migrated);
        // User explicitly turns OFF after migration -> must stay OFF on next boot!
        migrated.profile.restore_session = false;
        migrated.save_profile().expect("save explicit off");
    }
    let after_explicit_off =
        RoamingSingularityStore::open_at(legacy_dir.clone()).expect("reopen after off");
    assert!(!after_explicit_off.profile.restore_session);

    // 5. Verify UI HTML includes resume_time_sec, active_tab_index, and formatMediaTimestamp
    assert!(SINGULARITY_UI_HTML.contains("resume_time_sec"));
    assert!(SINGULARITY_UI_HTML.contains("active_tab_index"));
    assert!(SINGULARITY_UI_HTML.contains("formatMediaTimestamp"));

    let _ = std::fs::remove_dir_all(&test_dir);
    let _ = std::fs::remove_dir_all(&legacy_dir);
}

#[test]
fn test_v305_ux_toast_tutorial_themes_settings_tab_and_middle_click() {
    // 1. Theme validation & persistence
    for valid in ["singularity", "soleil", "pulsar", "nebuleuse", "eclipse", "aurore"] {
        assert!(is_valid_theme_id(valid), "theme {} must be valid", valid);
    }
    assert!(!is_valid_theme_id("invalid_theme"));

    // 2. Bottom-right toast card & native Win32 toast IPC (`show_toast` + bottom-right DOM fallback)
    assert!(SINGULARITY_UI_HTML.contains("body.bar-only #toast"));
    assert!(SINGULARITY_UI_HTML.contains("bottom: 18px;"));
    assert!(SINGULARITY_UI_HTML.contains("show_toast"));

    // 3. Delegated capture-phase middle-click tab close + no-drag on tab strip
    assert!(SINGULARITY_UI_HTML.contains("wireTabsStripInteractions"));
    assert!(SINGULARITY_UI_HTML.contains("strip.addEventListener(\"pointerup\", onMidUpOrAux, true)"));
    assert!(SINGULARITY_UI_HTML.contains(".tabs-strip,"));

    // 4. Animated center-to-right URL bar when many tabs are open
    assert!(SINGULARITY_UI_HTML.contains(".apple-bar.tabs-expanded"));
    assert!(SINGULARITY_UI_HTML.contains("function syncOmnibarLayout("));

    // 5. Full-page settings tab (`singularity://settings`) + Brave-style sidebar + 6 cosmic themes (incl. Soleil 3D)
    assert!(SINGULARITY_UI_HTML.contains("function isInternalSettingsUrl("));
    assert!(SINGULARITY_UI_HTML.contains("singularity://settings/appearance"));
    assert!(SINGULARITY_UI_HTML.contains("data-theme=\"soleil\""));
    assert!(SINGULARITY_UI_HTML.contains("renderSolarOrEclipse"));
    assert!(SINGULARITY_UI_HTML.contains("settings-sidebar"));

    // 6. Launch tutorial wizard + installed browser open-tab importer + new-tab search auto-focus
    assert!(SINGULARITY_UI_HTML.contains("openTutorialWizard"));
    assert!(SINGULARITY_UI_HTML.contains("/api/import/browsers"));
    assert!(SINGULARITY_UI_HTML.contains("/api/import/execute"));
    assert!(SINGULARITY_UI_HTML.contains("focusSearchForNewTab"));
}

#[test]
fn test_v306_multi_window_merge_favicons_groups_context_menu_and_shortcuts() {
    enable_headless_test_keyfile();
    // 1. Multi-window separate restoration: 2 previously open Singularity windows with different
    //    tabs, groups, and screen geometry MUST reopen as 2 separate windows (Window #1 loads
    //    win-a's exact tabs & geometry and queues a single-use `--restore-session` handoff for
    //    Window #2 carrying win-b's exact tabs & geometry — NEVER merging them into 1 window!).
    let merge_dir = std::env::temp_dir().join(format!(
        "singularity_multiwin_restore_test_{}_{}",
        std::process::id(),
        roaming_store::unix_now()
    ));
    let _ = std::fs::remove_dir_all(&merge_dir);
    let sessions_dir = merge_dir.join("sessions");
    std::fs::create_dir_all(&sessions_dir).expect("create sessions dir");

    let win_a = WindowSessionFile {
        window_id: "win-a".into(),
        pid: 999_991, // non-existent dead PID
        updated_unix: 1000,
        active_tab_index: 1,
        tabs: vec![
            SavedTabEntry {
                title: "GitHub".into(),
                url: "https://github.com/MyMasha/Singularity".into(),
                media_time_sec: None,
                scroll_y: Some(300),
                group_id: Some("grp-1".into()),
                favicon_url: None,
                pinned: false,
            },
            SavedTabEntry {
                title: "Video A".into(),
                url: "https://www.youtube.com/watch?v=xyz789".into(),
                media_time_sec: Some(120),
                scroll_y: Some(50),
                group_id: None,
                favicon_url: None,
                pinned: false,
            },
        ],
        tab_groups: vec![SavedTabGroup {
            id: "grp-1".into(),
            title: "Dev".into(),
            color: "#3b82f6".into(),
            collapsed: false,
        }],
        geometry: WindowGeometry {
            pos_x: Some(40),
            pos_y: Some(40),
            width: Some(1280),
            height: Some(800),
            maximized: false,
        },
        closed_while_other_live: false,
    };

    let win_b = WindowSessionFile {
        window_id: "win-b".into(),
        pid: 999_992, // non-existent dead PID
        updated_unix: 1050,
        active_tab_index: 1,
        tabs: vec![
            SavedTabEntry {
                title: "Video B".into(),
                url: "https://www.youtube.com/watch?v=abc123&t=480s".into(),
                media_time_sec: Some(480),
                scroll_y: Some(90),
                group_id: Some("grp-1".into()),
                favicon_url: None,
                pinned: false,
            },
            SavedTabEntry {
                title: "Twitch".into(),
                url: "https://www.twitch.tv/videos/987654".into(),
                media_time_sec: Some(615),
                scroll_y: None,
                group_id: Some("grp-1".into()),
                favicon_url: None,
                pinned: false,
            },
        ],
        tab_groups: vec![SavedTabGroup {
            id: "grp-1".into(),
            title: "Videos".into(),
            color: "#ef4444".into(),
            collapsed: true,
        }],
        geometry: WindowGeometry {
            pos_x: Some(1320),
            pos_y: Some(60),
            width: Some(1100),
            height: Some(760),
            maximized: true,
        },
        closed_while_other_live: false,
    };

    std::fs::write(
        sessions_dir.join("win-a.json"),
        serde_json::to_vec(&win_a).expect("ser win_a"),
    )
    .expect("write win_a");
    std::fs::write(
        sessions_dir.join("win-b.json"),
        serde_json::to_vec(&win_b).expect("ser win_b"),
    )
    .expect("write win_b");

    let restored_1 = RoamingSingularityStore::open_at(merge_dir.clone()).expect("restore win 1");
    assert_eq!(restored_1.restored_windows_count, 2);
    assert!(!restored_1.is_secondary_live_window);
    assert_eq!(restored_1.profile.saved_tabs.len(), 2);
    assert_eq!(restored_1.profile.saved_tabs[0].title, "GitHub");
    assert_eq!(restored_1.profile.saved_tabs[1].media_time_sec, Some(120));
    assert_eq!(restored_1.profile.saved_tab_groups.len(), 1);
    assert_eq!(restored_1.profile.saved_tab_groups[0].title, "Dev");
    assert_eq!(restored_1.window_geometry.pos_x, Some(40));
    assert_eq!(restored_1.window_geometry.width, Some(1280));
    assert!(!restored_1.window_geometry.maximized);
    assert_eq!(restored_1.pending_restore_window_ids.len(), 1);
    // Old dead session files are cleaned up after claiming
    assert!(!sessions_dir.join("win-a.json").exists());
    assert!(!sessions_dir.join("win-b.json").exists());

    // Sibling Window #2 consumes the single-use `--restore-session <id>` handoff cleanly
    let sibling_id = restored_1.pending_restore_window_ids[0].clone();
    let restored_2 = RoamingSingularityStore::open_at_with_launch_args(
        merge_dir.clone(),
        None,
        Some(&sibling_id),
        false,
    )
    .expect("restore win 2");
    assert!(restored_2.is_secondary_live_window);
    assert_eq!(restored_2.profile.saved_tabs.len(), 2);
    assert_eq!(restored_2.profile.saved_tabs[0].media_time_sec, Some(480));
    assert_eq!(restored_2.profile.saved_tabs[1].title, "Twitch");
    assert_eq!(restored_2.profile.saved_tab_groups.len(), 1);
    assert_eq!(restored_2.profile.saved_tab_groups[0].title, "Videos");
    assert_eq!(restored_2.window_geometry.pos_x, Some(1320));
    assert!(restored_2.window_geometry.maximized);
    // Single-use restore handoff cannot be consumed twice
    assert!(RoamingSingularityStore::consume_window_restore_handoff(&merge_dir, &sibling_id).is_none());

    // 2. Verify noisy token-encryption pop-up toast is completely removed
    assert!(!SINGULARITY_UI_HTML.contains("token(s) de connexion chiffré(s) dans .singularity"));

    // 3. Verify crisp tab favicons, compact density, tab groups, right-click menu & global shortcuts
    assert!(SINGULARITY_UI_HTML.contains("/api/favicon?host="));
    assert!(SINGULARITY_UI_HTML.contains("createTabFaviconNode"));
    assert!(SINGULARITY_UI_HTML.contains("tab-favicon"));
    assert!(SINGULARITY_UI_HTML.contains("tab-group-pill"));
    assert!(SINGULARITY_UI_HTML.contains("group-editor-bar"));
    assert!(SINGULARITY_UI_HTML.contains("createTabGroupForTab"));
    assert!(SINGULARITY_UI_HTML.contains("show_tab_context_menu"));
    assert!(SINGULARITY_UI_HTML.contains("executeTabContextAction"));
    assert!(SINGULARITY_UI_HTML.contains("reopenLastClosedTab"));
    assert!(SINGULARITY_UI_HTML.contains("closedTabsStack"));
    assert!(SINGULARITY_UI_HTML.contains("handleBrowserShortcut"));
    assert!(SINGULARITY_UI_HTML.contains("reopen_closed_tab"));

    let _ = std::fs::remove_dir_all(&merge_dir);
}

#[test]
fn test_v307_fullscreen_extension_popups_zero_terminal_curl_and_security_hardening() {
    // 1. Verify CRX3 protobuf public-key extraction & deterministic 32-char Chromium ID derivation
    let fake_pk = vec![0x30u8; 64];
    // AsymmetricKeyProof { field 1 (bytes): fake_pk } => tag 0x0A, len 64, payload
    let mut proof = vec![0x0Au8, fake_pk.len() as u8];
    proof.extend_from_slice(&fake_pk);
    // CrxFileHeader { field 2 (bytes): proof } => tag 0x12, len, proof
    let mut hdr = vec![0x12u8, proof.len() as u8];
    hdr.extend_from_slice(&proof);
    let mut crx3 = Vec::new();
    crx3.extend_from_slice(b"Cr24");
    crx3.extend_from_slice(&3u32.to_le_bytes());
    crx3.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
    crx3.extend_from_slice(&hdr);
    crx3.extend_from_slice(b"PK\x03\x04");

    let extracted_b64 =
        extensions::extract_crx_public_key_b64(&crx3).expect("extract CRX3 pubkey");
    let derived_id = extensions::chromium_id_from_public_key_b64(&extracted_b64)
        .expect("derive chromium ID");
    assert_eq!(derived_id.len(), 32);
    assert!(derived_id.bytes().all(|b| (b'a'..=b'p').contains(&b)));

    // 2. Verify resolve_extension_runtime_url resolves popup & options chrome-extension:// URLs
    let tmp_root = std::env::temp_dir().join(format!(
        "singularity-v307-ext-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);
    let ext_dir = tmp_root.join("extensions").join(&derived_id);
    std::fs::create_dir_all(&ext_dir).expect("mkdir ext_dir");
    std::fs::write(
        ext_dir.join("manifest.json"),
        serde_json::json!({
            "manifest_version": 3,
            "name": "Test Popup Extension",
            "version": "1.2.3",
            "key": extracted_b64,
            "action": { "default_popup": "popup.html" },
            "options_ui": { "page": "options.html" }
        })
        .to_string(),
    )
    .expect("write manifest");
    std::fs::write(ext_dir.join("popup.html"), "<html>popup</html>").expect("write popup");
    std::fs::write(ext_dir.join("options.html"), "<html>options</html>").expect("write opt");

    let (pop_url, pop_name) =
        extensions::resolve_extension_runtime_url(&tmp_root, &derived_id, false)
            .expect("resolve popup url");
    assert_eq!(pop_url, format!("chrome-extension://{}/popup.html", derived_id));
    assert_eq!(pop_name, "Test Popup Extension");

    let (opt_url, _) =
        extensions::resolve_extension_runtime_url(&tmp_root, &derived_id, true)
            .expect("resolve options url");
    assert_eq!(opt_url, format!("chrome-extension://{}/options.html", derived_id));
    let _ = std::fs::remove_dir_all(&tmp_root);

    // 3. Verify UI hooks for extension popups, context menus, and F11 fullscreen
    assert!(SINGULARITY_UI_HTML.contains("toggle_extension_popup"));
    assert!(SINGULARITY_UI_HTML.contains("show_extension_context_menu"));
    assert!(SINGULARITY_UI_HTML.contains("openExtensionPopupUI"));
    assert!(SINGULARITY_UI_HTML.contains("executeExtensionContextAction"));
    assert!(SINGULARITY_UI_HTML.contains("toggle_fullscreen"));
    assert!(SINGULARITY_UI_HTML.contains("toggleNativeFullscreen"));

    // 4. Verify source-level regressions never return (native WinHTTP on Windows, System32 DLL, public GitHub Releases)
    let server = server_src();
    assert!(server.contains("winhttp_get_no_redirect"));
    assert!(!server.contains("Command::new(\"curl.exe\")"));
    assert!(server.contains("LOAD_LIBRARY_SEARCH_SYSTEM32"));
    assert!(server.contains("Fullscreen::Borderless(None)"));
    assert!(server.contains("CefCallbackEvent::FullscreenChanged"));
    assert!(server.contains("consume_bootstrap_nonce"));

    let updater = updater_src();
    assert!(updater.contains("https://github.com/MyMasha/Singularity"));
    assert!(updater.contains("winhttp_get_allowed_https_bytes"));
    assert!(updater.contains("winhttp_get_no_redirect"));
    assert!(updater.contains("winhttp_download_allowed_https_to_file_with_progress"));
    assert!(!updater.contains("/contents/dist/"));
}

#[test]
fn test_v100_public_release_english_i18n_mandatory_onboarding_ed25519_and_zero_pat() {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    use ed25519_dalek::{Signer, SigningKey};

    // 1. Zero hardcoded GitHub PATs across Rust updater and update scripts
    for (name, src) in [
        ("updater.rs", updater_src()),
        ("Update-Singularity.ps1", ps_updater_src()),
        ("update-singularity.sh", sh_updater_src()),
    ] {
        assert!(
            !src.contains("github_pat_"),
            "{} must NEVER contain a hardcoded GitHub PAT",
            name
        );
        assert!(
            !src.contains("PRIVATE_REPO_READONLY_TOKEN"),
            "{} must NEVER define PRIVATE_REPO_READONLY_TOKEN",
            name
        );
        assert!(
            src.contains("https://github.com/MyMasha/Singularity"),
            "{} must target public https://github.com/MyMasha/Singularity",
            name
        );
    }

    // 2. Ed25519 manifest signature verification round-trip & tamper rejection
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let verifying_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let manifest = b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  singularity.exe\n";
    let sig = signing_key.sign(manifest);
    let sig_b64 = BASE64.encode(sig.to_bytes());

    assert!(updater::verify_sha256sums_ed25519(manifest, &sig_b64, &verifying_hex).is_ok());
    assert!(
        updater::verify_sha256sums_ed25519(b"tampered manifest", &sig_b64, &verifying_hex)
            .is_err()
    );
    assert!(updater::verify_sha256sums_ed25519(manifest, "AAAA", &verifying_hex).is_err());

    // 3. English default language & validation
    let prof = roaming_store::UserProfile::default();
    assert_eq!(prof.language, "en");
    assert!(roaming_store::is_valid_language("en"));
    assert!(roaming_store::is_valid_language("fr"));
    assert!(!roaming_store::is_valid_language("xx"));
    let expected_ver = format!("v{}", env!("CARGO_PKG_VERSION"));

    // 4. English HTML default, live EN/FR i18n, mandatory Step 1 language+theme gate, and zero bundled brand SVGs
    assert!(SINGULARITY_UI_HTML.contains("<html lang=\"en\">"));
    assert!(SINGULARITY_UI_HTML.contains(&expected_ver));
    assert!(SINGULARITY_UI_HTML.contains("function applyLanguage("));
    assert!(SINGULARITY_UI_HTML.contains("function selectLanguage("));
    assert!(SINGULARITY_UI_HTML.contains("function pickOnboardLanguage("));
    assert!(SINGULARITY_UI_HTML.contains("function updateMandatoryStep1Gate("));
    assert!(SINGULARITY_UI_HTML.contains("tutorialMandatoryLock"));
    assert!(SINGULARITY_UI_HTML.contains("onboardLanguagePicked"));
    assert!(SINGULARITY_UI_HTML.contains("onboardThemePicked"));
    assert!(SINGULARITY_UI_HTML.contains("openTutorialWizard(0, true)"));
    assert!(!SINGULARITY_UI_HTML.contains("M12.24 10.285V14.4h6.806"));
    assert!(!SINGULARITY_UI_HTML.contains("M23.498 6.186a3.016"));
    assert!(!SINGULARITY_UI_HTML.contains("M20.317 4.37a19.791"));
    assert!(!SINGULARITY_UI_HTML.contains("M11.571 4.714h1.715"));
    // Verify no hardcoded non-zero 16-digit Mullvad account pattern (XXXX XXXX XXXX XXXX) exists in UI HTML
    let html_bytes = SINGULARITY_UI_HTML.as_bytes();
    let has_hardcoded_16digit_account = html_bytes.windows(19).any(|w| {
        w[4] == b' '
            && w[9] == b' '
            && w[14] == b' '
            && w.iter()
                .enumerate()
                .all(|(i, b)| i == 4 || i == 9 || i == 14 || b.is_ascii_digit())
            && w != b"0000 0000 0000 0000"
            && w != b"1234 5678 9012 3456"
    });
    assert!(
        !has_hardcoded_16digit_account,
        "SINGULARITY_UI_HTML must not contain any hardcoded real 16-digit Mullvad account number"
    );
}

#[test]
fn test_v101_exe_downloads_zero_terminal_winhttp_fast_boot_and_no_white_flash() {
    // 1. WinHTTP URL parser & redirect resolution unit tests
    let parsed = winhttp_client::parse_http_url_parts(
        "https://github.com/MyMasha/Singularity/releases/download/v1.0.1/Singularity-setup.exe?dl=1#frag",
    )
    .expect("parse https url");
    assert!(parsed.is_https);
    assert_eq!(parsed.host, "github.com");
    assert_eq!(parsed.port, 443);
    assert_eq!(
        parsed.path_and_query,
        "/MyMasha/Singularity/releases/download/v1.0.1/Singularity-setup.exe?dl=1"
    );

    let ipv6 = winhttp_client::parse_http_url_parts("http://[::1]:8080/health")
        .expect("parse ipv6 url");
    assert!(!ipv6.is_https);
    assert_eq!(ipv6.host, "::1");
    assert_eq!(ipv6.port, 8080);
    assert_eq!(ipv6.path_and_query, "/health");

    assert!(winhttp_client::parse_http_url_parts("javascript:alert(1)").is_err());
    assert!(winhttp_client::parse_http_url_parts("https://user:pass@evil.example/x").is_err());
    assert!(winhttp_client::parse_http_url_parts("https://example.com/\r\nInject: 1").is_err());

    assert_eq!(
        winhttp_client::resolve_http_redirect(
            "https://github.com/MyMasha/Singularity/releases/latest",
            "/MyMasha/Singularity/releases/tag/v1.0.1"
        ),
        Some("https://github.com/MyMasha/Singularity/releases/tag/v1.0.1".to_string())
    );
    assert_eq!(
        winhttp_client::resolve_http_redirect(
            "https://github.com/a/b",
            "//objects.githubusercontent.com/file.exe"
        ),
        Some("https://objects.githubusercontent.com/file.exe".to_string())
    );
    assert_eq!(
        winhttp_client::resolve_http_redirect("https://github.com/a/b", "file:///C:/Windows"),
        None
    );

    // 2. Native .exe download handling (Pure Chromium CEF), dark Win32 background & cookie hygiene
    let server = server_src();
    let cef = cef_src();
    assert!(cef.contains("on_before_download"));
    assert!(cef.contains("on_download_updated"));
    // Forbidden flags may ONLY appear in the flags.toml denylist (never emitted as switches).
    assert_eq!(
        cef.matches("safebrowsing-disable-download-protection").count(),
        1,
        "safebrowsing-disable-download-protection may only appear in flags.toml denylist"
    );
    let deny_pos = cef
        .find("safebrowsing-disable-download-protection")
        .expect("denylist entry");
    assert!(
        cef[deny_pos.saturating_sub(800)..deny_pos].contains("disable-web-security"),
        "safebrowsing-disable-download-protection must sit inside flags.toml security denylist"
    );
    assert_eq!(
        cef.matches("disable-client-side-phishing-detection").count(),
        1
    );
    assert_eq!(
        cef.matches("disable-extensions-file-access-check").count(),
        1
    );
    assert!(!cef.contains("no_sandbox: 1"));
    assert!(server.contains("SHGetKnownFolderPath"));
    assert!(server.contains("reveal_download_in_explorer"));
    assert!(server.contains("apply_win32_black_class_brush"));
    assert!(server.contains("enable_win32_immersive_dark_window"));
    assert!(cef.contains("const CEF_UI_BACKGROUND_COLOR: u32 = 0xFF00_0000;"));
    assert!(cef.contains("background_color: CEF_UI_BACKGROUND_COLOR,"));
    assert!(cef.contains("run_cookie_hygiene_cef"));
    assert!(server.contains("favicon_ram_cache"));
    assert!(server.contains("try_acquire_favicon_fetch_slot"));
    assert!(server.contains("record_history_in_memory"));

    // 3. Zero runtime PowerShell/curl subprocesses on Windows across extensions & updater
    let ext = extensions_src();
    assert!(ext.contains("winhttp_download_https_to_file"));
    assert!(!ext.contains("powershell.exe"));

    // 4. UI flicker-free New Tab WebGL lifecycle, lazy favicons & download toasts
    assert!(SINGULARITY_UI_HTML.contains("revealCanvasAfterDraw"));
    assert!(SINGULARITY_UI_HTML.contains("syncCanvasSize"));
    assert!(SINGULARITY_UI_HTML.contains("img.loading = \"lazy\""));
    assert!(SINGULARITY_UI_HTML.contains("download_started"));
    assert!(SINGULARITY_UI_HTML.contains("download_completed"));
    assert!(SINGULARITY_UI_HTML.contains("reveal_download"));
    assert!(!SINGULARITY_UI_HTML.contains("c.style.display = susp ? \"none\" : \"block\""));
}

#[test]
fn test_v102_tab_drag_detach_cross_window_and_rust_performance_optimizations() {
    enable_headless_test_keyfile();
    // 1. Cross-window tab detach handoff round-trip (one-time consume, isolated single-tab boot, validation)
    let test_dir = std::env::temp_dir().join(format!(
        "singularity_v102_detach_perf_test_{}_{}",
        std::process::id(),
        roaming_store::unix_now()
    ));
    let _ = std::fs::remove_dir_all(&test_dir);

    assert!(!roaming_store::is_valid_handoff_id(""));
    assert!(!roaming_store::is_valid_handoff_id("../escape"));
    assert!(!roaming_store::is_valid_handoff_id("foo/bar"));
    assert!(!roaming_store::is_valid_handoff_id("handoff-1234-abcdef"));
    assert!(roaming_store::is_valid_handoff_id("0123456789abcdef0123456789abcdef"));

    let mut win_a = RoamingSingularityStore::open_at(test_dir.clone()).expect("open win_a");
    win_a.profile.saved_tabs = vec![
        SavedTabEntry {
            title: "Window A Tab 1".into(),
            url: "https://rust-lang.org".into(),
            media_time_sec: None,
            scroll_y: None,
            group_id: None,
            favicon_url: None,
            pinned: false,
        },
        SavedTabEntry {
            title: "Window A Tab 2".into(),
            url: "https://github.com/MyMasha/Singularity".into(),
            media_time_sec: None,
            scroll_y: None,
            group_id: None,
            favicon_url: None,
            pinned: false,
        },
    ];
    // Test background coalescing persistence worker (`schedule_save_profile` + `flush_async_persistence`)
    win_a.schedule_save_profile();
    win_a.profile.active_tab_index = 1;
    win_a.schedule_save_profile();
    win_a.flush_async_persistence();
    assert!(win_a.profile_file_path().is_file());
    let persisted_raw = std::fs::read_to_string(win_a.profile_file_path()).expect("read profile");
    assert!(persisted_raw.contains("\"active_tab_index\":1"));

    // Register a live window descriptor + verify dead-PID cleanup & unregister
    win_a.register_live_window(55123, 0x1234, "deadbeef_token_001");
    let dead_peer = roaming_store::LiveWindowDescriptor {
        window_id: "win-dead-999999".into(),
        pid: 999_999,
        port: 55124,
        hwnd: 0x5678,
        transfer_token: "stale_token".into(),
        updated_unix: 1,
    };
    let dead_path = win_a.windows_dir().join("win-dead-999999.json");
    std::fs::write(&dead_path, serde_json::to_vec(&dead_peer).expect("ser dead"))
        .expect("write dead peer");
    let peers = win_a.list_other_live_windows();
    assert!(peers.is_empty(), "dead peer windows must be pruned automatically");
    assert!(!dead_path.exists());
    win_a.unregister_live_window();

    // Write detach handoff and boot a torn-off window
    let handoff = roaming_store::TabHandoffPayload {
        url: "https://www.youtube.com/watch?v=v102perf".into(),
        title: "Detached Video".into(),
        favicon_url: Some("https://www.youtube.com/favicon.ico".into()),
        media_time_sec: Some(321),
        scroll_y: Some(140),
        pos_x: Some(320),
        pos_y: Some(120),
    };
    let hid = win_a.write_detach_handoff(&handoff).expect("write handoff");
    assert!(roaming_store::is_valid_handoff_id(&hid));

    let detached = RoamingSingularityStore::open_at_with_options(
        test_dir.clone(),
        Some(&hid),
        false,
    )
    .expect("open detached window");
    assert!(detached.is_secondary_live_window);
    let sh = detached.startup_handoff.as_ref().expect("startup_handoff");
    assert_eq!(sh.pos_x, Some(320));
    assert_eq!(sh.pos_y, Some(120));
    // Must ONLY contain the detached tab — never duplicate Window A's tabs!
    assert_eq!(detached.profile.saved_tabs.len(), 1);
    assert_eq!(detached.profile.saved_tabs[0].url, "https://www.youtube.com/watch?v=v102perf");
    assert_eq!(detached.profile.saved_tabs[0].media_time_sec, Some(321));
    assert_eq!(detached.profile.saved_tabs[0].scroll_y, Some(140));
    // Handoff file is strictly one-time consume
    assert!(RoamingSingularityStore::consume_detach_handoff(&test_dir, &hid).is_none());

    // Blank `--new-window` starts clean with zero stolen tabs
    let blank_win = RoamingSingularityStore::open_at_with_options(test_dir.clone(), None, true)
        .expect("open blank new window");
    assert!(blank_win.is_secondary_live_window);
    assert!(blank_win.profile.saved_tabs.is_empty());

    // RAM extensions cache sanity check
    extensions::invalidate_extensions_cache();
    let exts_a = extensions::list_extensions_cached(&test_dir, &[]);
    let exts_b = extensions::list_extensions_cached(&test_dir, &[]);
    assert_eq!(exts_a.len(), exts_b.len());

    // 2. Real-Rust HTTP, IPC, Win32 & Pure Chromium CEF performance engine assertions
    let server = server_src();
    assert!(server.contains("struct HttpThreadPool"));
    assert!(server.contains("set_nodelay(true)"));
    assert!(server.contains("MAX_KEEPALIVE_REQUESTS_PER_CONN"));
    assert!(server.contains("Connection: keep-alive"));
    assert!(server.contains("STATE_REVISION"));
    assert!(server.contains("struct WebViewLayoutCache"));
    assert!(server.contains("/api/window/adopt_tab"));
    assert!(server.contains("schedule_save_profile"));
    assert!(server.contains("is_detached_handoff"));

    // 3. UI Chrome-grade tab drag/tear-off, keyed DOM reconciliation & 60fps shader cap
    assert!(SINGULARITY_UI_HTML.contains("detachTabToWindow"));
    assert!(SINGULARITY_UI_HTML.contains("removeDetachedTabFromList"));
    assert!(SINGULARITY_UI_HTML.contains("adopt_external_tab"));
    assert!(SINGULARITY_UI_HTML.contains("tab_detached"));
    assert!(SINGULARITY_UI_HTML.contains("move_tab_new_window"));
    assert!(SINGULARITY_UI_HTML.contains("move_tab_to_window"));
    assert!(SINGULARITY_UI_HTML.contains("open_new_window"));
    assert!(SINGULARITY_UI_HTML.contains("updateSingleTabPill"));
    assert!(SINGULARITY_UI_HTML.contains("syncTabPillElement"));
    assert!(SINGULARITY_UI_HTML.contains("lastStateRev"));
    assert!(SINGULARITY_UI_HTML.contains("MIN_FRAME_MS"));
    assert!(SINGULARITY_UI_HTML.contains("visibilitychange"));
    assert!(SINGULARITY_UI_HTML.contains("1280 / iw"));
    assert!(SINGULARITY_UI_HTML.contains("for (int i = 0; i < 32; i++)"));
    assert!(SINGULARITY_UI_HTML.contains("contain: layout style;"));

    let _ = std::fs::remove_dir_all(&test_dir);
}

#[test]
fn test_v103_borderless_dwm_and_http_pool_headroom() {
    // Verify borderless DWM color-none (zero blue Win98 border regression!), hidden-until-ready
    // window creation, and 32-worker HTTP thread pool headroom.
    let server = server_src();
    assert!(server.contains("HTTP_WORKER_THREADS: usize = 32"));
    assert!(server.contains("DWMWA_BORDER_COLOR"));
    assert!(server.contains("DWMWA_COLOR_NONE"));
    assert!(!server.contains("WM_NCPAINT"));
    assert!(!server.contains("SetWindowSubclass"));
    assert!(server.contains("WebViewLayoutCache"));
    assert!(server.contains(".with_visible(false)"));
}

#[test]
fn test_v105_separate_multi_window_restore_start_paused_and_auto_web_focus() {
    enable_headless_test_keyfile();
    let test_dir = std::env::temp_dir().join(format!(
        "singularity_v105_test_{}_{}",
        std::process::id(),
        roaming_store::unix_now()
    ));
    let _ = std::fs::remove_dir_all(&test_dir);
    let sessions_dir = test_dir.join("sessions");
    std::fs::create_dir_all(&sessions_dir).expect("create sessions dir");

    // 1. Stale window manually closed >20s before shutdown MUST be pruned, while 2 windows
    //    closed together during Windows Restart (within 20s) MUST BOTH reopen separately!
    let old_closed = WindowSessionFile {
        window_id: "win-old-manual".into(),
        pid: 999_981,
        updated_unix: 1000,
        active_tab_index: 0,
        tabs: vec![SavedTabEntry {
            title: "Old Manually Closed".into(),
            url: "https://example.org/old".into(),
            media_time_sec: None,
            scroll_y: None,
            group_id: None,
            favicon_url: None,
            pinned: false,
        }],
        tab_groups: Vec::new(),
        geometry: WindowGeometry::default(),
        closed_while_other_live: true,
    };
    let restart_win_1 = WindowSessionFile {
        window_id: "win-restart-1".into(),
        pid: 999_982,
        updated_unix: 2000,
        active_tab_index: 0,
        tabs: vec![SavedTabEntry {
            title: "YouTube Watch".into(),
            url: "https://www.youtube.com/watch?v=paused123".into(),
            media_time_sec: Some(345),
            scroll_y: None,
            group_id: None,
            favicon_url: None,
            pinned: false,
        }],
        tab_groups: Vec::new(),
        geometry: WindowGeometry {
            pos_x: Some(10),
            pos_y: Some(20),
            width: Some(1000),
            height: Some(720),
            maximized: false,
        },
        closed_while_other_live: true, // closed 5s before win-restart-2 during Windows Restart!
    };
    let restart_win_2 = WindowSessionFile {
        window_id: "win-restart-2".into(),
        pid: 999_983,
        updated_unix: 2005,
        active_tab_index: 0,
        tabs: vec![SavedTabEntry {
            title: "Docs".into(),
            url: "https://doc.rust-lang.org".into(),
            media_time_sec: None,
            scroll_y: Some(240),
            group_id: None,
            favicon_url: None,
            pinned: false,
        }],
        tab_groups: Vec::new(),
        geometry: WindowGeometry {
            pos_x: Some(1020),
            pos_y: Some(20),
            width: Some(900),
            height: Some(720),
            maximized: false,
        },
        closed_while_other_live: false,
    };
    for (name, s) in [
        ("win-old-manual.json", &old_closed),
        ("win-restart-1.json", &restart_win_1),
        ("win-restart-2.json", &restart_win_2),
    ] {
        std::fs::write(sessions_dir.join(name), serde_json::to_vec(s).expect("ser"))
            .expect("write sess");
    }

    let w1 = RoamingSingularityStore::open_at(test_dir.clone()).expect("open w1");
    assert_eq!(w1.restored_windows_count, 2, "must reopen the 2 restart windows and prune old_closed");
    assert_eq!(w1.profile.saved_tabs.len(), 1);
    assert_eq!(w1.profile.saved_tabs[0].url, "https://www.youtube.com/watch?v=paused123");
    assert_eq!(w1.profile.saved_tabs[0].media_time_sec, Some(345));
    assert_eq!(w1.pending_restore_window_ids.len(), 1);

    let w2 = RoamingSingularityStore::open_at_with_launch_args(
        test_dir.clone(),
        None,
        Some(&w1.pending_restore_window_ids[0]),
        false,
    )
    .expect("open w2");
    assert_eq!(w2.profile.saved_tabs.len(), 1);
    assert_eq!(w2.profile.saved_tabs[0].url, "https://doc.rust-lang.org");
    assert_eq!(w2.window_geometry.pos_x, Some(1020));

    // 2. delete_window_session removes both .json and .json.bak cleanly
    w2.save_window_session().expect("save w2 session");
    assert!(w2.window_session_file_path().is_file());
    w2.delete_window_session();
    assert!(!w2.window_session_file_path().exists());
    assert!(!w2.window_session_file_path().with_extension("json.bak").exists());

    // 3. Verify server.rs start-paused video gate, auto-focus, YouTube Spacebar, and multi-window persistence
    let server = server_src();
    assert!(server.contains("start_paused: bool"));
    assert!(server.contains("__singularityStartPausedLock"));
    assert!(server.contains("__singularityUnlockStartPaused"));
    assert!(server.contains("NotAllowedError"));
    assert!(server.contains("FocusActiveWeb"));
    assert!(server.contains("TOGGLE_ACTIVE_MEDIA_SCRIPT"));
    assert!(server.contains("WindowEvent::Focused(true)"));
    assert!(server.contains("is_cursor_clicking_top_bar"));
    assert!(server.contains("save_window_session_for"));
    assert!(server.contains("delete_window_session_for"));
    assert!(server.contains("restored_windows_count"));
    assert!(!server.contains("WM_NCPAINT"));
    assert!(!server.contains("SetWindowSubclass"));

    // 4. Verify UI startPaused propagation, active-tab refocus, and top-bar Spacebar forwarding
    assert!(SINGULARITY_UI_HTML.contains("startPaused: !isDetachedHandoff"));
    assert!(SINGULARITY_UI_HTML.contains("start_paused: shouldStartPaused"));
    assert!(SINGULARITY_UI_HTML.contains("focus_active_web"));
    assert!(SINGULARITY_UI_HTML.contains("toggle_media_play"));
    assert!(SINGULARITY_UI_HTML.contains("restored_windows_count"));
    assert!(SINGULARITY_UI_HTML.contains(&format!("v{}", env!("CARGO_PKG_VERSION"))));

    let _ = std::fs::remove_dir_all(&test_dir);
}

#[test]
fn test_v200_pure_chromium_cef_zero_edge_and_ram_optimizations() {
    // 1. Primary browser engine is Pure Chromium CEF; WebView2 (`wry`) is strictly isolated
    // inside `drm_webview.rs` for on-demand signed VMP/PlayReady DRM tabs only (never in `server.rs`).
    let ui_cargo = ui_cargo_toml();
    assert!(ui_cargo.contains("cef = "));
    assert!(ui_cargo.contains("wry = "));

    let build_rs = build_rs_src();
    assert!(build_rs.contains("/DELAYLOAD:libcef.dll"));

    let server = server_src();
    assert!(!server.contains("msedge.exe"));
    assert!(!server.contains("msedgewebview2"));
    assert!(!server.contains("WebView2Loader"));
    assert!(!server.contains("use wry::"));
    assert!(server.contains("CefRuntimeGuard"));
    assert!(server.contains("drm_webview"));
    assert!(server.contains("ToggleTabDrm"));

    // Hybrid DRM invariants: CEF Widevine CDM enabled + args.gn Widevine enabled + UI DRM badge
    let drm = drm_src();
    assert!(drm.contains("requires_vmp_drm_engine"));
    assert!(drm.contains("ensure_cef_widevine_ready"));
    assert!(drm.contains("ContainsFullScreenElementChanged"));
    assert!(!drm.contains("with_ipc_handler"));
    assert!(SINGULARITY_UI_HTML.contains("btn-drm-mode"));
    assert!(SINGULARITY_UI_HTML.contains("toggle_tab_drm"));
    assert!(server.contains("window_sessions"));
    assert!(server.contains("x-singularity-window"));
    assert!(server.contains("ensure_win32_clip_children"));
    assert!(server.contains("WS_CLIPCHILDREN"));
    assert!(server.contains("wait_for_context_initialized"));
    assert!(server.contains("PrintWindow"));

    let main = main_src();
    assert!(main.contains("maybe_run_cef_subprocess"));
    assert!(main.contains("has_local_cef_runtime"));
    assert!(main.contains("bootstrap_missing_cef_runtime"));
    assert!(main.contains("configure_local_cef_dll_directory"));
    assert!(main.contains("--smoke-test-cef"));

    // 2. Pure Chromium CEF anti-OOM V8 flags, real network-layer uBlock, and black-screen invariants
    let cef = cef_src();
    assert!(
        !cef.contains("\"process-per-site\""),
        "process-per-site forces all tabs on a site into one V8 isolate and triggers Scavenger OOM"
    );
    assert!(
        cef.contains("--max-semi-space-size=32"),
        "CEF must configure --max-semi-space-size=32 to prevent V8 Scavenger semi-space OOM"
    );
    assert!(cef.contains("BackForwardCache"));
    assert!(cef.contains("on_before_resource_load"));
    assert!(!cef.contains("host.was_hidden("));
    assert!(!cef.contains("args.as_cmd_line()"));
    assert!(cef.contains("on_context_initialized"));
    assert!(cef.contains("on_after_created"));
    assert!(cef.contains("on_load_error"));
    assert!(cef.contains("on_render_process_terminated"));
    assert!(cef.contains("IN_CEF_PUMP"));
    assert!(cef.contains("browser_subprocess_path"));
    assert!(cef.contains("K32EmptyWorkingSet"));
    assert!(cef.contains("trim_process_working_set"));
    assert!(cef.contains("on_already_running_app_relaunch"));
    assert!(cef.contains("RuntimeStyle::ALLOY"));

    // 3. UI WebGL2 1x1 framebuffer shrink when hidden, background tab RAM cap, and X-Singularity-Window header
    assert!(SINGULARITY_UI_HTML.contains("WINDOW_SESSION_ID"));
    assert!(SINGULARITY_UI_HTML.contains("X-Singularity-Window"));
    assert!(SINGULARITY_UI_HTML.contains("c.width = 1;"));
    assert!(SINGULARITY_UI_HTML.contains("maxActiveBackgroundTabsForMode"));

    // 4. Self-updater & installer bundle Pure Chromium CEF ZIP + self-healing bootstrap
    let updater = updater_src();
    assert!(updater.contains("Singularity-setup.exe"));
    assert!(updater.contains("\"--launch\""));
    assert!(updater.contains("SetDllDirectoryW"));
    assert!(updater.contains("bootstrap_missing_cef_runtime"));
    let installer = installer_main_src();
    assert!(installer.contains("zip::ZipArchive"));
    assert!(installer.contains("libcef.dll"));
    assert!(installer.contains("--launch"));
}

#[test]
fn test_v203_tab_close_auth_hydration_tiktok_and_crash_guard() {
    enable_headless_test_keyfile();
    use singularity_core::{FilterDecision, NetworkResourceType, UBlockNetworkEngine};

    // 1. TikTok auth cookies + functional anti-bot cookies are preserved, while 3rd-party pixels stay blocked
    assert_eq!(classify_auth_cookie(".tiktok.com", "sessionid"), Some("TikTok"));
    assert_eq!(classify_auth_cookie(".tiktok.com", "sid_tt"), Some("TikTok"));
    for (dom, name, val) in [
        (".tiktok.com", "_ttp", "abc123"),
        (".tiktok.com", "ttwid", "1%7Cxyz"),
        (".tiktok.com", "msToken", "tok123"),
        (".tiktok.com", "s_v_web_id", "verify_123"),
        (".tiktok.com", "sessionid", "sess_tiktok"),
        (".analytics.tiktok.com", "tt_csrf_token", "csrf"),
        (".byteoversea.com", "odin_tt", "odin"),
        (".tiktokw.us", "tt_chain_token", "chain"),
        ("example.org", "ak_bmsc", "waf"),
        ("example.org", "datadome", "dd"),
    ] {
        assert_eq!(
            classify_tracker_or_malicious_cookie(dom, name, val),
            None,
            "TikTok / WAF cookie ({}, {}) must NEVER be deleted",
            dom,
            name
        );
    }

    let blocker = UBlockNetworkEngine::default();
    // First-party TikTok analytics & PingBeacon allowed; third-party TikTok pixel & beacon blocked
    assert!(matches!(
        blocker.evaluate_request(
            "https://analytics.tiktok.com/api/v2/report",
            "analytics.tiktok.com",
            "analytics.tiktok.com",
            NetworkResourceType::XmlHttpRequestFetch,
        ),
        FilterDecision::Allow | FilterDecision::AllowByExceptionRule(_)
    ));
    assert!(matches!(
        blocker.evaluate_request(
            "https://www.tiktok.com/api/v1/beacon",
            "www.tiktok.com",
            "www.tiktok.com",
            NetworkResourceType::PingBeacon,
        ),
        FilterDecision::Allow | FilterDecision::AllowByExceptionRule(_)
    ));
    assert!(matches!(
        blocker.evaluate_request(
            "https://analytics.tiktok.com/i18n/pixel/events.js",
            "analytics.tiktok.com",
            "news.example.com",
            NetworkResourceType::Script,
        ),
        FilterDecision::BlockedByDomainRule(_)
    ));
    assert!(matches!(
        blocker.evaluate_request(
            "https://telemetry.other.test/beacon",
            "telemetry.other.test",
            "news.example.com",
            NetworkResourceType::PingBeacon,
        ),
        FilterDecision::BlockedBeaconOrPing
    ));

    // 2. Crash detection, copyable error report formatting, cef.log tail, and full checkpoint recovery
    let tmp_dir = std::env::temp_dir().join(format!(
        "singularity_v203_crash_test_{}_{}",
        std::process::id(),
        roaming_store::unix_now()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).expect("mkdir tmp_dir");
    std::fs::write(
        tmp_dir.join("cef.log"),
        "[INFO] boot ok\n[ERROR] simulated crash line\n",
    )
    .expect("write cef.log");

    // Write a stale dead-PID running.lock AND a crash_checkpoint.json with 2 windows + video timestamps
    std::fs::write(
        tmp_dir.join("running.lock"),
        r#"{"pid":999997,"started_unix":1700000000,"version":"3.0.1"}"#,
    )
    .expect("write stale lock");
    assert!(crash_guard::has_unclean_crash_sentinel(&tmp_dir));

    let checkpoint_windows = vec![
        WindowSessionFile {
            window_id: "win-crash-1".into(),
            pid: 999_997,
            updated_unix: 1000,
            active_tab_index: 0,
            tabs: vec![SavedTabEntry {
                title: "Long YouTube Video".into(),
                url: "https://www.youtube.com/watch?v=recover999".into(),
                media_time_sec: Some(1337),
                scroll_y: Some(250),
                group_id: None,
                favicon_url: None,
                pinned: false,
            }],
            tab_groups: Vec::new(),
            geometry: WindowGeometry::default(),
            closed_while_other_live: true, // Even if stale flag was true, crash recovery MUST restore it!
        },
        WindowSessionFile {
            window_id: "win-crash-2".into(),
            pid: 999_997,
            updated_unix: 1100,
            active_tab_index: 0,
            tabs: vec![SavedTabEntry {
                title: "TikTok Feed".into(),
                url: "https://www.tiktok.com/".into(),
                media_time_sec: None,
                scroll_y: None,
                group_id: None,
                favicon_url: None,
                pinned: false,
            }],
            tab_groups: Vec::new(),
            geometry: WindowGeometry::default(),
            closed_while_other_live: false,
        },
    ];
    let sessions_dir = tmp_dir.join("sessions");
    std::fs::create_dir_all(&sessions_dir).expect("mkdir sessions");
    std::fs::write(
        sessions_dir.join("crash_checkpoint.json"),
        serde_json::to_vec(&checkpoint_windows).expect("ser checkpoint"),
    )
    .expect("write checkpoint");

    // Opening store during crash recovery restores BOTH windows and exact 1337s video timestamp!
    let restored = RoamingSingularityStore::open_at(tmp_dir.clone()).expect("open after crash");
    assert_eq!(restored.restored_windows_count, 2);
    assert_eq!(restored.pending_restore_window_ids.len(), 1);
    let mut all_urls: Vec<String> = restored
        .profile
        .saved_tabs
        .iter()
        .map(|t| t.url.clone())
        .collect();
    let mut all_times: Vec<Option<u64>> = restored
        .profile
        .saved_tabs
        .iter()
        .map(|t| t.media_time_sec)
        .collect();
    let win2 = RoamingSingularityStore::open_at_with_launch_args(
        tmp_dir.clone(),
        None,
        Some(&restored.pending_restore_window_ids[0]),
        false,
    )
    .expect("open crash sibling");
    all_urls.extend(win2.profile.saved_tabs.iter().map(|t| t.url.clone()));
    all_times.extend(win2.profile.saved_tabs.iter().map(|t| t.media_time_sec));
    assert!(all_urls.iter().any(|u| u.contains("recover999")));
    assert!(all_urls.iter().any(|u| u.contains("tiktok.com")));
    assert!(all_times.contains(&Some(1337)));

    // detect_previous_crash_and_mark_running emits copyable CrashReport including cef.log tail
    let rep = crash_guard::detect_previous_crash_and_mark_running(&tmp_dir)
        .expect("detect previous crash");
    assert_eq!(rep.kind, "unclean_shutdown");
    let txt = rep.format_copyable_text();
    assert!(txt.contains("=== SINGULARITY BROWSER CRASH REPORT ==="));
    assert!(txt.contains("simulated crash line"));
    assert!(txt.contains(&format!("v{}", env!("CARGO_PKG_VERSION"))));

    // Clean shutdown clears running.lock sentinel
    crash_guard::mark_clean_shutdown(&tmp_dir);
    assert!(!crash_guard::has_unclean_crash_sentinel(&tmp_dir));

    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 3. Verify v2.0.3 source-level & UI invariants
    let cef = cef_src();
    assert!(cef.contains("DestroyChildHwnd"));
    assert!(cef.contains("is_same_platform_ecosystem"));
    assert!(cef.contains("hydrate_cookies_from_roaming_cef_sync"));
    assert!(cef.contains("flush_cookie_store_cef_sync"));
    assert!(cef.contains("CookieSameSite::NO_RESTRICTION"));

    let server = server_src();
    assert!(server.contains("destroy_cef_child_hwnd"));
    assert!(server.contains("DestroyWindow"));
    assert!(server.contains("WS_CHILD"));
    assert!(server.contains("detect_previous_crash_and_mark_running"));
    assert!(server.contains("mark_clean_shutdown"));
    assert!(server.contains("flush_live_crash_checkpoint"));
    assert!(server.contains("SmokeFinalize"));
    assert!(server.contains("close_requested_count"));

    let main = main_src();
    assert!(main.contains("install_crash_handlers"));

    assert!(SINGULARITY_UI_HTML.contains("crash-report-modal"));
    assert!(SINGULARITY_UI_HTML.contains("openCrashReportModal"));
    assert!(SINGULARITY_UI_HTML.contains("copyCrashReport"));
    assert!(SINGULARITY_UI_HTML.contains("closeCrashReportModal"));
    assert!(SINGULARITY_UI_HTML.contains("copy_text"));
    assert!(SINGULARITY_UI_HTML.contains(&format!("v{}", env!("CARGO_PKG_VERSION"))));
}

#[test]
fn test_v204_proprietary_codecs_obs_cef_and_tiktok_media() {
    // 1. Expanded EU/US TikTok & ByteDance CDN domains keep first-party session cookies protected
    for (dom, name, val) in [
        (".tiktokv.eu", "_ttp", "eu_tok"),
        (".tiktokv.us", "ttwid", "us_tok"),
        (".tiktokw.eu", "msToken", "eu_ms"),
        (".muscdn.com", "tt_chain_token", "cdn_tok"),
        (".ttlivecdn.com", "odin_tt", "live_tok"),
        (".byteimg.com", "s_v_web_id", "img_tok"),
        (".bytedance.com", "tt_csrf_token", "bd_tok"),
    ] {
        assert_eq!(
            classify_tracker_or_malicious_cookie(dom, name, val),
            None,
            "Expanded TikTok ecosystem cookie ({}, {}) must NEVER be scrubbed",
            dom,
            name
        );
    }

    // 2. Cargo.toml pins cef = "=150.2.1" matching OBS Studio 33's proprietary-codec CEF 150/7871
    let ui_cargo = ui_cargo_toml();
    assert!(ui_cargo.contains(r#"cef = { version = "=150.2.1""#));

    // 3. Staging script pins OBS CEF 7871 archive by exact SHA-256 and produces download-cef archive.json
    let prep_py = prepare_cef_py_src();
    assert!(prep_py.contains("cef_binary_7871_windows_x64.zip"));
    assert!(prep_py.contains("54cd191a3f56bb1f05be22b95e1fa8041061b38bd5fe94e0776fb34dd599f341"));
    assert!(prep_py.contains("archive.json"));
    assert!(prep_py.contains("EXPECTED_CEF_MAJOR = 150"));

    // 4. CEF runtime enables hardware HEVC support, suppresses webdriver flag, and allows regional TikTok CDNs
    let cef = cef_src();
    assert!(cef.contains("PlatformHEVCDecoderSupport"));
    assert!(cef.contains("AutomationControlled"));
    assert!(cef.contains("\"tiktokv.eu\""));
    assert!(cef.contains("\"tiktokw.eu\""));
    assert!(cef.contains("\"muscdn.com\""));
    assert!(cef.contains("\"ttlivecdn.com\""));

    // 5. Real Windows CEF smoke test hard-gates on H.264, AAC, combined MP4 AVC+AAC, MSE MP4, and !webdriver
    let server = server_src();
    assert!(server.contains("h264_ok"));
    assert!(server.contains("aac_ok"));
    assert!(server.contains("mp4_avc_aac_ok"));
    assert!(server.contains("mse_avc_aac_ok"));
    assert!(server.contains("MediaSource.isTypeSupported"));
    assert!(server.contains("&& !webdriver"));

    // 6. Release workflow stages OBS CEF 7871 and blocks silent Spotify CDN fallback
    let workflow = release_yml_src();
    assert!(workflow.contains("prepare-cef-win64.py"));
    assert!(workflow.contains("CEF_DOWNLOAD_URL=http://127.0.0.1:1/forbidden-spotify-fallback"));
    assert!(workflow.contains("cef-win64-obs-7871-54cd191a"));
}

#[test]
fn test_v205_os_shutdown_update_clean_restart_and_prev_cef_log() {
    enable_headless_test_keyfile();
    let tmp_dir = std::env::temp_dir().join(format!(
        "singularity_v205_restart_test_{}_{}",
        std::process::id(),
        roaming_store::unix_now()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).expect("mkdir tmp_dir");

    // 1. Simulate Windows Shutdown (`WM_ENDSESSION`) or in-place update while 2 windows are open:
    // `mark_planned_restart` clears `running.lock` and arms `planned_restart.flag` so ALL open
    // windows + timestamps restore cleanly WITHOUT surfacing a false-positive crash dialog!
    std::fs::write(
        tmp_dir.join("running.lock"),
        r#"{"pid":999996,"started_unix":1700000000,"version":"3.0.1"}"#,
    )
    .expect("write running.lock");
    let sessions_dir = tmp_dir.join("sessions");
    std::fs::create_dir_all(&sessions_dir).expect("mkdir sessions");
    let checkpoint_windows = vec![
        WindowSessionFile {
            window_id: "win-os-1".into(),
            pid: 999_996,
            updated_unix: 2000,
            active_tab_index: 0,
            tabs: vec![SavedTabEntry {
                title: "Video Window 1".into(),
                url: "https://www.youtube.com/watch?v=osshutdown1".into(),
                media_time_sec: Some(420),
                scroll_y: None,
                group_id: None,
                favicon_url: None,
                pinned: false,
            }],
            tab_groups: Vec::new(),
            geometry: WindowGeometry::default(),
            closed_while_other_live: true,
        },
        WindowSessionFile {
            window_id: "win-os-2".into(),
            pid: 999_996,
            updated_unix: 2001,
            active_tab_index: 0,
            tabs: vec![SavedTabEntry {
                title: "TikTok Window 2".into(),
                url: "https://www.tiktok.com/".into(),
                media_time_sec: None,
                scroll_y: None,
                group_id: None,
                favicon_url: None,
                pinned: false,
            }],
            tab_groups: Vec::new(),
            geometry: WindowGeometry::default(),
            closed_while_other_live: false,
        },
    ];
    std::fs::write(
        sessions_dir.join("crash_checkpoint.json"),
        serde_json::to_vec(&checkpoint_windows).expect("ser checkpoint"),
    )
    .expect("write checkpoint");

    crash_guard::mark_planned_restart(&tmp_dir);
    assert!(!crash_guard::has_unclean_crash_sentinel(&tmp_dir));
    assert!(
        crash_guard::detect_previous_crash_and_mark_running_with_cef_log(&tmp_dir, "").is_none(),
        "Planned OS shutdown / update must NEVER produce a false crash report!"
    );

    let restored = RoamingSingularityStore::open_at(tmp_dir.clone()).expect("open after planned restart");
    assert_eq!(restored.restored_windows_count, 2);
    assert_eq!(restored.pending_restore_window_ids.len(), 1);
    assert!(
        !crash_guard::consume_planned_restart_flag(&tmp_dir),
        "planned_restart.flag must be single-use and consumed on startup"
    );

    // 2. When a REAL crash happens, pre-CEF-init log snapshot preserves the dead session's CEF log
    // even after the new process truncates `cef.log`!
    std::fs::write(
        tmp_dir.join("running.lock"),
        r#"{"pid":999995,"started_unix":1700000000,"version":"3.0.1"}"#,
    )
    .expect("write dead lock");
    std::fs::write(tmp_dir.join("cef.log"), "[NEW_PID] fresh boot warning\n")
        .expect("overwrite cef.log");
    let rep = crash_guard::detect_previous_crash_and_mark_running_with_cef_log(
        &tmp_dir,
        "[DEAD_PID] FATAL: actual crash reason from previous session",
    )
    .expect("real crash detected");
    assert!(rep.cef_log_tail.contains("DEAD_PID"));
    assert!(!rep.cef_log_tail.contains("NEW_PID"));

    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 3. Verify source-level invariants for OS shutdown, installer/updater, and CEF drain
    let server = server_src();
    assert!(server.contains("Event::LoopDestroyed"));
    assert!(server.contains("detect_previous_crash_and_mark_running_with_cef_log"));
    assert!(server.contains("fn close_cleanly("));
    assert!(server.contains("drain_browsers_before_shutdown"));
    assert!(server.contains("mark_planned_restart"));

    let cef = cef_src();
    assert!(cef.contains("on_before_close"));
    assert!(cef.contains("OPEN_CEF_BROWSERS"));
    assert!(cef.contains("drain_browsers_before_shutdown"));

    let updater = updater_src();
    assert!(updater.contains("mark_planned_restart"));

    let installer = installer_main_src();
    assert!(installer.contains("planned_restart.flag"));
    assert!(installer.contains("terminated_live"));
}

#[test]
fn test_v206_extension_popups_persistence_bookmarks_and_navigation() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "singularity_v206_test_{}_{}",
        std::process::id(),
        roaming_store::unix_now()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 1. Extension runtime ID lookup resolves from CEF's `cef-profile/Default/Preferences`
    let ext_dir = tmp_dir.join("extensions").join("my_cashback_ext");
    let cef_def = tmp_dir.join("cef-profile").join("Default");
    std::fs::create_dir_all(&ext_dir).expect("create ext dir");
    std::fs::create_dir_all(&cef_def).expect("create cef profile dir");
    std::fs::write(
        ext_dir.join("manifest.json"),
        r#"{
            "manifest_version": 3,
            "name": "Cashback Helper",
            "version": "1.2.3",
            "action": { "default_popup": "popup.html" },
            "host_permissions": [
                "https://*.cashback-example.com/*",
                "<all_urls>",
                "*://*/*"
            ],
            "homepage_url": "https://portal.cashback-example.org/login"
        }"#,
    )
    .expect("write manifest");
    std::fs::write(ext_dir.join("popup.html"), "<html><body>Popup</body></html>")
        .expect("write popup");
    let rt_id = "abcdefghijklmnopabcdefghijklmnop";
    std::fs::write(
        cef_def.join("Preferences"),
        serde_json::json!({
            "extensions": {
                "settings": {
                    rt_id: {
                        "path": ext_dir.to_string_lossy().to_string(),
                        "manifest": { "name": "Cashback Helper" }
                    }
                }
            }
        })
        .to_string(),
    )
    .expect("write CEF Preferences");

    let resolved =
        extensions::find_runtime_extension_id(&tmp_dir, &ext_dir, "my_cashback_ext", "Cashback Helper");
    assert_eq!(resolved.as_deref(), Some(rt_id));

    // 2. Extension host domain extraction collects concrete host_permissions & excludes homepage_url/wildcards (N3 #25)
    extensions::invalidate_extensions_cache();
    let ext_domains = extensions::collect_installed_extension_host_domains(&tmp_dir);
    assert!(ext_domains.contains(&"cashback-example.com".to_string()));
    assert!(!ext_domains.contains(&"portal.cashback-example.org".to_string()));
    assert!(!ext_domains.iter().any(|d| d.contains('*') || d == "<all_urls>"));
    assert!(extensions::host_matches_extension_domains(
        "api.cashback-example.com",
        &ext_domains
    ));
    assert!(!extensions::host_matches_extension_domains(
        "doubleclick.net",
        &ext_domains
    ));

    // 3. Expanded auth cookie protection protects extension/site login tokens while keeping trackers blocked
    for (dom, name) in [
        (".bitwarden.com", "bw_refresh_token"),
        (".proton.me", "jwt_access"),
        (".example.org", "remember_user_id"),
        (".cashback-example.com", "logged_in_member"),
        (".vault.example.com", "oauth_bearer"),
    ] {
        assert!(
            is_protected_session_or_functional_cookie(dom, name),
            "expected auth cookie {} on {} to be protected",
            name,
            dom
        );
        assert_eq!(
            classify_tracker_or_malicious_cookie(dom, name, "valid_secret_value"),
            None
        );
    }
    assert_eq!(
        classify_tracker_or_malicious_cookie(".example.com", "_ga", "GA1.1.12345"),
        Some(CookieThreatKind::Tracker)
    );
    assert_eq!(
        classify_tracker_or_malicious_cookie(".example.com", "_fbp", "fb.1.12345"),
        Some(CookieThreatKind::Advertising)
    );
    assert_eq!(
        classify_tracker_or_malicious_cookie(".example.com", "_hjsession_123", "abc"),
        Some(CookieThreatKind::Tracker)
    );
    assert_eq!(
        classify_tracker_or_malicious_cookie(".doubleclick.net", "IDE", "abc"),
        Some(CookieThreatKind::Advertising)
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 4. Verify UI & runtime invariants for all 5 v2.0.6 fixes/features
    assert!(SINGULARITY_UI_HTML.contains("id=\"ntp-bookmarks-bar\""));
    assert!(SINGULARITY_UI_HTML.contains("id=\"bm-file-input\""));
    assert!(SINGULARITY_UI_HTML.contains("/api/bookmarks/import-file"));
    assert!(SINGULARITY_UI_HTML.contains("/api/bookmarks/export-html"));
    assert!(SINGULARITY_UI_HTML.contains("id=\"btn-nav-back\""));
    assert!(SINGULARITY_UI_HTML.contains("id=\"btn-nav-fwd\""));
    assert!(SINGULARITY_UI_HTML.contains("e.button === 3"));
    assert!(SINGULARITY_UI_HTML.contains("e.button === 4"));
    assert!(SINGULARITY_UI_HTML.contains("nav_to_home"));
    assert!(SINGULARITY_UI_HTML.contains("nav_restore_web"));

    let server = server_src();
    assert!(server.contains("struct ExtPopupState"));
    assert!(server.contains("fn is_win32_focus_inside_popup"));
    assert!(server.contains("struct TabNavHistory"));
    assert!(server.contains("fn perform_tab_go_back"));
    assert!(server.contains("fn perform_tab_go_forward"));
    assert!(server.contains("fn perform_tab_zoom"));
    assert!(server.contains("MouseButton::Other(xbtn)"));
    assert!(server.contains("VK_XBUTTON1"));
    assert!(server.contains("VK_XBUTTON2"));
    assert!(server.contains("/api/bookmarks/import-file"));
    assert!(server.contains("/api/bookmarks/export-html"));

    let cef = cef_src();
    assert!(cef.contains("cookieable_schemes_list"));
    assert!(cef.contains("chrome-extension"));
    assert!(!cef.contains("\"disable-background-networking\""));
    assert!(cef.contains("collect_installed_extension_host_domains"));
    assert!(cef.contains("flush_store"));
    assert!(cef.contains("SingularityKeyboardHandler"));
    assert!(cef.contains("on_loading_state_change"));
    assert!(cef.contains("pub fn zoom_step"));
}

#[test]
fn test_v207_manifest_json_local_extension_loading_and_restart() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "singularity_v207_manifest_ext_{}_{}",
        std::process::id(),
        roaming_store::unix_now()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let roaming = tmp_dir.join("roaming");
    std::fs::create_dir_all(&roaming).expect("mkdir roaming");

    // 1. Direct path to manifest.json inside an unpacked extension folder (with spaces + .git)
    let ext_src = tmp_dir.join("My Cool Extension");
    std::fs::create_dir_all(ext_src.join("icons")).expect("mkdir icons");
    std::fs::create_dir_all(ext_src.join(".git")).expect("mkdir .git");
    std::fs::write(ext_src.join(".git").join("HEAD"), "ref: refs/heads/main\n")
        .expect("write .git/HEAD");
    std::fs::write(ext_src.join("popup.html"), "<html><body>Hi</body></html>")
        .expect("write popup");
    std::fs::write(ext_src.join("icons").join("icon16.png"), b"\x89PNG\r\n\x1a\n")
        .expect("write icon");
    let manifest_path = ext_src.join("manifest.json");
    std::fs::write(
        &manifest_path,
        "\u{feff}{\"manifest_version\":3,\"name\":\"Manifest Direct Ext\",\"version\":\"1.2.3\",\"action\":{\"default_popup\":\"popup.html\"},\"icons\":{\"16\":\"icons/icon16.png\"}}",
    )
    .expect("write manifest.json");

    let info = extensions::install_from_local_path(
        &roaming,
        &format!("\"{}\"", manifest_path.display()),
        None,
        &[],
    )
    .expect("install from quoted manifest.json path");
    assert_eq!(info.name, "Manifest Direct Ext");
    assert_eq!(info.version, "1.2.3");
    assert_eq!(info.popup_path.as_deref(), Some("popup.html"));
    let installed_dir = roaming.join("extensions").join(&info.id);
    assert!(installed_dir.join("manifest.json").is_file());
    assert!(installed_dir.join("popup.html").is_file());
    assert!(installed_dir.join("icons").join("icon16.png").is_file());
    assert!(
        !installed_dir.join(".git").exists(),
        ".git directory must be skipped when copying unpacked extensions"
    );

    // 2. Re-picking the already-installed manifest.json must NOT self-delete
    let re_info = extensions::install_from_local_path(
        &roaming,
        &installed_dir.join("manifest.json").to_string_lossy(),
        None,
        &[],
    )
    .expect("re-installing same manifest.json must succeed safely");
    assert_eq!(re_info.id, info.id);
    assert!(installed_dir.join("manifest.json").is_file());

    // 3. file:/// URI with %20 encoded spaces loads cleanly
    let uri = format!(
        "file:///{}",
        manifest_path
            .to_string_lossy()
            .trim_start_matches('/')
            .replace('\\', "/")
            .replace(' ', "%20")
    );
    let uri_info = extensions::install_from_local_path(&roaming, &uri, None, &[])
        .expect("install from file:/// manifest.json URI");
    assert_eq!(uri_info.name, "Manifest Direct Ext");

    // 4. Standalone renamed manifest inside Downloads copies ONLY manifest + referenced files
    let downloads_dir = tmp_dir.join("Downloads");
    std::fs::create_dir_all(downloads_dir.join("scripts")).expect("mkdir downloads/scripts");
    std::fs::write(downloads_dir.join("unrelated_movie.bin"), b"DO_NOT_COPY")
        .expect("write unrelated file");
    std::fs::write(downloads_dir.join("scripts").join("inject.js"), b"console.log(1);")
        .expect("write referenced script");
    let renamed_manifest = downloads_dir.join("manifest (1).json");
    std::fs::write(
        &renamed_manifest,
        r#"{"manifest_version":3,"name":"Downloads Manifest Only","version":"0.9.0","content_scripts":[{"matches":["<all_urls>"],"js":["./scripts/inject.js"]}]}"#,
    )
    .expect("write manifest (1).json");

    let dl_info = extensions::install_from_local_path(
        &roaming,
        &renamed_manifest.to_string_lossy(),
        None,
        &[],
    )
    .expect("install standalone manifest (1).json from Downloads");
    assert_eq!(dl_info.name, "Downloads Manifest Only");
    let dl_installed = roaming.join("extensions").join(&dl_info.id);
    assert!(dl_installed.join("manifest.json").is_file());
    assert!(dl_installed.join("scripts").join("inject.js").is_file());
    assert!(
        !dl_installed.join("unrelated_movie.bin").exists(),
        "Unrelated files in Downloads must NEVER be copied!"
    );

    // 5. Invalid JSON and non-manifest JSON files are rejected with clear errors
    let bad_manifest = tmp_dir.join("bad_ext").join("manifest.json");
    std::fs::create_dir_all(bad_manifest.parent().unwrap()).expect("mkdir bad_ext");
    std::fs::write(&bad_manifest, "{ not valid json").expect("write bad json");
    let err_bad = extensions::install_from_local_path(
        &roaming,
        &bad_manifest.to_string_lossy(),
        None,
        &[],
    )
    .unwrap_err();
    assert!(err_bad.contains("Invalid manifest.json JSON syntax"));

    let pkg_json = tmp_dir.join("bad_ext").join("package.json");
    std::fs::write(&pkg_json, r#"{"name":"not-an-ext","version":"1.0.0"}"#)
        .expect("write package.json");
    let err_pkg = extensions::install_from_local_path(
        &roaming,
        &pkg_json.to_string_lossy(),
        None,
        &[],
    )
    .unwrap_err();
    assert!(err_pkg.contains("manifest_version"));

    // 6. .zip archive with __MACOSX + single root folder unwraps cleanly
    let zip_path = tmp_dir.join("wrapped_ext.zip");
    {
        let file = std::fs::File::create(&zip_path).expect("create zip");
        let mut zw = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("__MACOSX/._manifest.json", opts).unwrap();
        std::io::Write::write_all(&mut zw, b"mac-junk").unwrap();
        zw.start_file("wrapper-dir/manifest.json", opts).unwrap();
        std::io::Write::write_all(
            &mut zw,
            br#"{"manifest_version":3,"name":"Zip Wrapped Ext","version":"2.0.0"}"#,
        )
        .unwrap();
        zw.finish().unwrap();
    }
    let zip_info = extensions::install_from_local_path(
        &roaming,
        &zip_path.to_string_lossy(),
        None,
        &[],
    )
    .expect("install wrapped zip with __MACOSX");
    assert_eq!(zip_info.name, "Zip Wrapped Ext");

    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 7. Verify UI, IPC, Win32 picker, and clean --wait-pid restart invariants
    assert!(SINGULARITY_UI_HTML.contains(&format!("v{}", env!("CARGO_PKG_VERSION"))));
    assert!(SINGULARITY_UI_HTML.contains("id=\"btn-pick-ext-file\""));
    assert!(SINGULARITY_UI_HTML.contains("id=\"btn-pick-ext-folder\""));
    assert!(SINGULARITY_UI_HTML.contains("id=\"ext-restart-banner\""));
    assert!(SINGULARITY_UI_HTML.contains("id=\"btn-ext-restart-now\""));
    assert!(SINGULARITY_UI_HTML.contains("picked_local_ext_path"));
    assert!(SINGULARITY_UI_HTML.contains("pick_local_extension_path"));
    assert!(SINGULARITY_UI_HTML.contains("restart_browser"));

    let server = server_src();
    assert!(server.contains("fn pick_win32_extension_file"));
    assert!(server.contains("fn pick_win32_extension_folder"));
    assert!(server.contains("PickLocalExtensionPath"));
    assert!(server.contains("RestartBrowser"));
    assert!(server.contains("LocalExtensionPicked"));

    let main = main_src();
    assert!(main.contains("--wait-pid"));
}

#[test]
fn test_v208_stable_tabs_update_progress_and_dynamic_extensions() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "singularity_v208_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let roaming = tmp_dir.join("roaming");
    let src_dir = tmp_dir.join("dev-ext");
    std::fs::create_dir_all(&src_dir).expect("create dev-ext");

    // 1. Install local extension from manifest.json -> persists source_path
    let manifest_path = src_dir.join("manifest.json");
    std::fs::write(
        &manifest_path,
        r#"{"manifest_version":3,"name":"Dev Hot Reload Ext","version":"1.0.0","action":{"default_popup":"popup.html"}}"#,
    )
    .unwrap();
    std::fs::write(src_dir.join("popup.html"), "<html>v1</html>").unwrap();

    let info1 = extensions::install_from_local_path(
        &roaming,
        &manifest_path.to_string_lossy(),
        None,
        &[],
    )
    .expect("install local manifest.json");
    assert_eq!(info1.version, "1.0.0");
    assert!(info1.source_path.is_some());

    // Persist a simulated live Chromium 32-char runtime_id from Extensions.loadUnpacked
    let fake_rt_id = "abcdefghijklmnopabcdefghijklmnop";
    extensions::save_extension_runtime_id(&roaming, &info1.id, fake_rt_id);
    let (popup_url, popup_name) =
        extensions::resolve_extension_runtime_url(&roaming, &info1.id, false)
            .expect("resolve popup url from persisted runtime_id");
    assert_eq!(popup_url, format!("chrome-extension://{}/popup.html", fake_rt_id));
    assert_eq!(popup_name, "Dev Hot Reload Ext");

    // 2. Edit original source files and call refresh_installed_extension -> re-copies & keeps runtime_id
    std::fs::write(
        &manifest_path,
        r#"{"manifest_version":3,"name":"Dev Hot Reload Ext","version":"1.2.0","action":{"default_popup":"popup.html"}}"#,
    )
    .unwrap();
    std::fs::write(src_dir.join("popup.html"), "<html>v1.2</html>").unwrap();

    let info2 = extensions::refresh_installed_extension(&roaming, &info1.id, &[])
        .expect("refresh installed extension from source");
    assert_eq!(info2.version, "1.2.0");
    assert_eq!(info2.runtime_id.as_deref(), Some(fake_rt_id));
    let copied_popup = std::fs::read_to_string(
        extensions::enabled_extensions_dir(&roaming)
            .join(&info1.id)
            .join("popup.html"),
    )
    .unwrap();
    assert_eq!(copied_popup, "<html>v1.2</html>");

    // 3. Refreshing a disabled extension refreshes files while keeping it disabled
    extensions::set_extension_enabled(&roaming, &info1.id, false).expect("disable ext");
    std::fs::write(
        &manifest_path,
        r#"{"manifest_version":3,"name":"Dev Hot Reload Ext","version":"1.3.0","action":{"default_popup":"popup.html"}}"#,
    )
    .unwrap();
    let info3 = extensions::refresh_installed_extension(&roaming, &info1.id, &[])
        .expect("refresh disabled ext");
    assert!(!info3.enabled);
    assert_eq!(info3.version, "1.3.0");

    // 4. Removing extension cleans up extensions_meta/<id>.json
    extensions::remove_extension(&roaming, &info1.id).expect("remove ext");
    let meta_after = extensions::read_extension_meta(&roaming, &info1.id);
    assert!(meta_after.source_path.is_none());
    assert!(meta_after.runtime_id.is_none());

    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 5. Updater progress snapshot serializes cleanly
    let prog = updater::get_update_progress();
    let prog_json = serde_json::to_value(&prog).expect("serialize UpdateProgressSnapshot");
    assert!(prog_json.get("phase").is_some());
    assert!(prog_json.get("downloaded_bytes").is_some());
    assert!(prog_json.get("total_bytes").is_some());
    assert!(prog_json.get("percent").is_some());
    assert!(prog_json.get("speed_bps").is_some());

    // 6. Verify v3.0.1 UI, tab-stability, update progress bar, and zero-restart dynamic extension invariants
    assert!(SINGULARITY_UI_HTML.contains(&format!("v{}", env!("CARGO_PKG_VERSION"))));
    assert!(SINGULARITY_UI_HTML.contains("if ((ev.buttons & 1) === 0)"));
    assert!(SINGULARITY_UI_HTML.contains("window.addEventListener(\"pointerup\""));
    assert!(SINGULARITY_UI_HTML.contains("lostpointercapture"));
    assert!(SINGULARITY_UI_HTML.contains("flex: 0 1 172px;"));
    assert!(SINGULARITY_UI_HTML.contains("width: 172px;"));
    assert!(!SINGULARITY_UI_HTML.contains("|| strip.scrollWidth > strip.clientWidth + 4"));
    assert!(SINGULARITY_UI_HTML.contains("id=\"update-progress-wrap\""));
    assert!(SINGULARITY_UI_HTML.contains("id=\"update-progress-bar-fill\""));
    assert!(SINGULARITY_UI_HTML.contains("id=\"update-floating-bar\""));
    assert!(SINGULARITY_UI_HTML.contains("id=\"topbar-update-line\""));
    assert!(SINGULARITY_UI_HTML.contains("/api/updater/progress"));
    assert!(SINGULARITY_UI_HTML.contains("startUpdateProgressPolling"));
    assert!(SINGULARITY_UI_HTML.contains("/api/extensions/reload"));
    assert!(SINGULARITY_UI_HTML.contains("reloadExtensionUI"));
    assert!(SINGULARITY_UI_HTML.contains("hideExtensionRestartBanner"));
    assert!(SINGULARITY_UI_HTML.contains("reload_ext"));

    let server = server_src();
    assert!(server.contains("\"/api/updater/progress\""));
    assert!(server.contains("\"/api/extensions/reload\""));
    assert!(server.contains("init_and_sync_dynamic_extensions_cef"));
    assert!(server.contains("dynamic_ext_ok"));
    assert!(server.contains("\"open_ext_context_menu\""));
    assert!(SINGULARITY_UI_HTML.contains("sendExtAct(\"reload_ext\")"));

    let cef = cef_src();
    assert!(cef.contains("remote-debugging-pipe"));
    assert!(cef.contains("remote-debugging-io-pipes"));
    assert!(cef.contains("enable-unsafe-extension-debugging"));
    assert!(cef.contains("Extensions.loadUnpacked"));
    assert!(cef.contains("Extensions.uninstall"));
}

#[test]
fn test_windows_updater_and_cef_renderer_stability_invariants() {
    // 1. Windows MSVC binary must reserve an 8 MiB stack so CEF renderer subprocesses do not
    //    hit STATUS_STACK_OVERFLOW (`status=2, code=-36861, Crashpad_NotConnectedToHandler`).
    let build_src = build_rs_src();
    assert!(build_src.contains("/STACK:0x800000"));
    assert!(build_src.contains("/DEPENDENTLOADFLAG:0x800"));

    // 2. CEF Alloy runtime must disable BackForwardCache & ViewTransitionDelayUnpauseOnTeardown
    //    while keeping Chromium 150's native RenderDocument enabled (crbug/537790296), and guard
    //    frame validity before accessing frame URLs or executing JS in renderer.
    let cef = cef_src();
    assert!(cef.contains("BackForwardCache,FedCm,CalculateNativeWinOcclusion,ViewTransitionDelayUnpauseOnTeardown,"));
    assert!(cef.contains("if frame.is_valid() == 0"));

    // 3. Web tabs and extension popups must not inject dead JS scripts referencing removed window.ipc,
    //    and RenderProcessTerminated must ignore closed tabs and support single-shot tab reload.
    let server = server_src();
    assert!(!server.contains("CONTENT_LINK_INTENT_SCRIPT"));
    assert!(!server.contains("EXT_POPUP_INIT_SCRIPT"));
    assert!(server.contains("tab_crash_recoveries"));

    // 4. WebGL renderSolarOrEclipse uses a structured single-return variable (zero ANGLE HLSL X4000).
    assert!(SINGULARITY_UI_HTML.contains("vec3 result = vec3(0.0);"));
    assert!(SINGULARITY_UI_HTML.contains("return result;"));
}

#[test]
fn test_v300_master_roadmap_source_invariants() {
    // Verify v3.0 OLED UI shell & Windows CEF/DRM source-level invariants
    for marker in [
        "id=\"omnibox-dropdown\"",
        "id=\"v3-vertical-rail\"",
        "id=\"v3-sidebar\"",
        "id=\"command-palette-modal\"",
        "id=\"tab-search-modal\"",
        "id=\"find-in-page-bar\"",
        "id=\"v3-popover-panel\"",
        "id=\"v3-internal-frame-modal\"",
        "id=\"pane-profiles\"",
        "id=\"pane-performance\"",
        "id=\"pane-ecosystem\"",
        "id=\"pane-sync\"",
        "id=\"pane-internals\"",
        "initSingularityV3Shell",
        "window.__v3",
    ] {
        assert!(
            SINGULARITY_UI_HTML.contains(marker),
            "SINGULARITY_UI_HTML missing v3.0 element: {}",
            marker
        );
    }
    assert!(!SINGULARITY_UI_HTML.contains("allow-same-origin"));
    assert!(!SINGULARITY_UI_HTML.contains("sessionMasterCache"));

    let drm = drm_src();
    assert!(drm.contains("OpenDevToolsWindow"));
    assert!(!drm.contains("self.webview.open_devtools()"));

    let cef = cef_src();
    assert!(cef.contains("create_isolated_request_context"));
    assert!(cef.contains("Sec-GPC"));
    assert!(cef.contains("NEW_PICTURE_IN_PICTURE"));
    assert!(cef.contains("flags.toml"));

    let server = server_src();
    assert!(server.contains("try_handle_v3_route"));
    assert!(server.contains("handle_browser_internal_page"));
    assert!(server.contains("compute_pane_rects"));
}

#[test]
fn test_windows_shutdown_sentinel_and_cef_popup_client_invariants() {
    let crash_src = crash_guard_src();
    assert!(crash_src.contains("pub struct Win32ShutdownSentinel"));
    assert!(crash_src.contains("WM_QUERYENDSESSION"));
    assert!(crash_src.contains("WM_ENDSESSION"));
    assert!(crash_src.contains("SingularityShutdownSentinelClass"));

    let server = server_src();
    assert!(server.contains("Win32ShutdownSentinel::install"));
    assert!(!server.contains("SetWindowSubclass"));
    // Verify Event::LoopDestroyed clears running.lock (mark_planned_restart) BEFORE close_cleanly
    let loop_pos = server
        .find("Event::LoopDestroyed =>")
        .expect("Event::LoopDestroyed handler");
    let loop_body = &server[loop_pos..];
    let mark_pos = loop_body
        .find("mark_planned_restart(&root_dir)")
        .expect("mark_planned_restart inside LoopDestroyed");
    let close_pos = loop_body
        .find("st.close_cleanly()")
        .expect("close_cleanly inside LoopDestroyed");
    assert!(
        mark_pos < close_pos,
        "Event::LoopDestroyed must clear running.lock via mark_planned_restart BEFORE CEF/Win32 teardown"
    );

    let cef = cef_src();
    assert!(cef.contains("IPH_ExtensionsZeroStatePromo"));
    assert!(cef.contains("wi.runtime_style = RuntimeStyle::ALLOY"));
    assert!(cef.contains("ext_popup_cfg"));
    assert!(cef.contains("req.referrer_url()"));

    // Satisfying GPU-composited motion & accessibility invariants
    for marker in [
        "--ease-spring:",
        "@keyframes sgTabEnter",
        "@keyframes sgModalPop",
        "@keyframes sgStarPop",
        "@keyframes sgRipple",
        "id=\"v3-load-progress\"",
        "initSingularitySatisfyingMotion",
        "prefers-reduced-motion: reduce",
    ] {
        assert!(
            SINGULARITY_UI_HTML.contains(marker),
            "SINGULARITY_UI_HTML missing motion marker: {}",
            marker
        );
    }
}

#[test]
fn test_two_bar_classic_layout_and_visual_bug_fixes() {
    let server = server_src();
    assert!(
        server.contains("const APPLE_BAR_LOGICAL_HEIGHT: f64 = 80.0;"),
        "server.rs must set APPLE_BAR_LOGICAL_HEIGHT to 80.0 for the two-bar classic layout"
    );
    assert!(
        server.contains("APPLE_BAR_LOGICAL_HEIGHT + st.top_bar_extra_logical_px as f64"),
        "spawn_content_tab must include top_bar_extra_logical_px in initial bar_h"
    );

    // Two-bar classic architecture preserving Singularity OLED cosmic aesthetic
    for marker in [
        "color-scheme: dark;",
        "--tab-row-height: 38px;",
        "--nav-row-height: 42px;",
        "--bar-height: 80px;",
        "--bar-tabstrip-bg:",
        "--bar-toolbar-bg:",
        "class=\"tab-strip-row\"",
        "class=\"nav-toolbar-row\"",
        "id=\"btn-tab-search-chevron\"",
        "id=\"v3-overlay-scrim\"",
        "top: var(--bar-height);",
        "top: calc(var(--bar-height) + 4px);",
        "top: calc(var(--bar-height) + 6px);",
        "body.bar-only #find-in-page-bar",
        "textarea.sheet-search",
        "body.v3-sb-open #settings-modal",
        "function anyOverlayActive()",
        "syncOverlayState",
        "ultra-compact",
        "::-webkit-scrollbar-thumb",
    ] {
        assert!(
            SINGULARITY_UI_HTML.contains(marker),
            "SINGULARITY_UI_HTML missing two-bar/visual-fix marker: {}",
            marker
        );
    }

    // Zero stale hardcoded single-bar 46/48/50px overlay offsets
    assert!(!SINGULARITY_UI_HTML.contains("top: 46px;"));
    assert!(!SINGULARITY_UI_HTML.contains("top: 48px;"));
    assert!(!SINGULARITY_UI_HTML.contains("top: 50px;"));

    // Fluid full-width tab sizing: tabs always expand to fill 100% of available bar width
    // (no artificial 48px/82px/132px max-width caps on .tab-pill leaving dead space on wide monitors)
    assert!(SINGULARITY_UI_HTML.contains(".tab-strip-row .tab-pill"));
    assert!(SINGULARITY_UI_HTML.contains("flex: 1 1 220px;"));
    assert!(SINGULARITY_UI_HTML.contains("function syncTabDensityClasses("));
    for line in SINGULARITY_UI_HTML.lines().filter(|l| l.contains(".tab-pill")) {
        assert!(!line.contains("max-width: 48px;"), "unexpected .tab-pill cap: {line}");
        assert!(!line.contains("max-width: 82px;"), "unexpected .tab-pill cap: {line}");
        assert!(!line.contains("max-width: 132px;"), "unexpected .tab-pill cap: {line}");
    }
}

#[test]
fn test_linux_shell_updater_posix_awk_and_crlf_compatibility() {
    let sh = sh_updater_src();

    // 1. GNU-only awk IGNORECASE extension breaks mawk (default /usr/bin/awk on Debian/Ubuntu/Mint)
    assert!(
        !sh.contains("IGNORECASE=1") && !sh.contains("BEGIN{IGNORECASE"),
        "dist/update-singularity.sh must not use GNU-only awk IGNORECASE extension"
    );

    let loc_awk_scripts: Vec<&str> = sh
        .lines()
        .filter_map(|line| {
            let rest = line.split_once("raw_loc=\"$(awk '")?.1;
            let (script, _) = rest.split_once("' \"${hdr_file}\")\"")?;
            Some(script)
        })
        .collect();
    assert_eq!(
        loc_awk_scripts.len(),
        2,
        "expected 2 raw_loc awk extractors (download_allowed_https and api_fetch) in dist/update-singularity.sh"
    );
    for script in &loc_awk_scripts {
        assert!(
            script.contains("tolower($0) ~ /^location:[[:space:]]*/"),
            "Location awk script must use POSIX tolower($0) matching, got: {}",
            script
        );
        assert!(
            !script.contains("IGNORECASE"),
            "Location awk script must not contain IGNORECASE, got: {}",
            script
        );
    }

    let sums_awk_scripts: Vec<&str> = sh
        .lines()
        .filter_map(|line| {
            let rest = line.split_once("EXPECTED=\"$(awk '")?.1;
            let (script, _) = rest.split_once("' \"$SUMS_FILE\")\"")?;
            Some(script)
        })
        .collect();
    assert_eq!(
        sums_awk_scripts.len(),
        1,
        "expected 1 SHA256SUMS.txt awk extractor in dist/update-singularity.sh"
    );
    assert!(
        sums_awk_scripts[0].contains("sub(/\\r$/, \"\")"),
        "SHA256SUMS.txt awk extractor must strip trailing CR before matching filename"
    );

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let sh_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dist/update-singularity.sh");
        let syntax_status = Command::new("bash")
            .arg("-n")
            .arg(&sh_path)
            .status()
            .expect("failed to invoke bash -n on dist/update-singularity.sh");
        assert!(
            syntax_status.success(),
            "bash -n failed on dist/update-singularity.sh"
        );

        let run_awk = |bin: &str, program: &str, input: &[u8]| -> Option<String> {
            let mut child = match Command::new(bin)
                .arg(program)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(c) => c,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
                Err(e) => panic!("failed to spawn {}: {}", bin, e),
            };
            child
                .stdin
                .as_mut()
                .expect("stdin pipe")
                .write_all(input)
                .expect("write stdin");
            let out = child.wait_with_output().expect("wait awk");
            assert!(
                out.status.success(),
                "{} exited with {:?}, stderr: {}",
                bin,
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            Some(
                String::from_utf8(out.stdout)
                    .expect("utf8 stdout")
                    .trim_end_matches('\n')
                    .to_string(),
            )
        };

        let loc_cases: &[(&[u8], &str)] = &[
            (
                b"HTTP/1.1 302 Found\r\nLocation: https://objects.githubusercontent.com/test\r\n\r\n",
                "https://objects.githubusercontent.com/test",
            ),
            (
                b"HTTP/2 302\r\nlocation: https://github.com/MyMasha/Singularity/releases\r\n\r\n",
                "https://github.com/MyMasha/Singularity/releases",
            ),
            (
                b"HTTP/1.1 302 Found\r\nLOCATION:   https://objects.githubusercontent.com/caps\r\n\r\n",
                "https://objects.githubusercontent.com/caps",
            ),
            (
                b"HTTP/1.1 302 Found\r\nLocation: https://objects.githubusercontent.com/CasePath?Sig=AbCdEf123\r\n\r\n",
                "https://objects.githubusercontent.com/CasePath?Sig=AbCdEf123",
            ),
            (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n", ""),
        ];

        let sums_cases: &[(&[u8], &str)] = &[
            (
                b"# Singularity-Release: 3.0.8\r\nABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789  singularity-linux-x86_64\r\n",
                "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            ),
            (
                b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef *singularity-linux-x86_64\r\n",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            (
                b"# 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  singularity-linux-x86_64\nfedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210  singularity-linux-x86_64\n",
                "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            ),
        ];

        let mut tested_bins = 0usize;
        for bin in ["awk", "mawk", "gawk", "nawk"] {
            let Some(_) = run_awk(bin, "BEGIN{exit 0}", b"") else {
                continue;
            };
            tested_bins += 1;
            for script in &loc_awk_scripts {
                for (input, expected) in loc_cases {
                    let got = run_awk(bin, script, input).unwrap();
                    assert_eq!(
                        got, *expected,
                        "{} failed Location extraction for {:?}",
                        bin,
                        String::from_utf8_lossy(input)
                    );
                }
            }
            for (input, expected) in sums_cases {
                let got = run_awk(bin, sums_awk_scripts[0], input).unwrap();
                assert_eq!(
                    got, *expected,
                    "{} failed SHA256SUMS.txt extraction for {:?}",
                    bin,
                    String::from_utf8_lossy(input)
                );
            }
        }
        assert!(
            tested_bins >= 1,
            "expected at least one POSIX awk binary on Unix PATH"
        );
    }
}

#[test]
fn test_v3014_brave_downloads_ui_zero_native_win32_menus_and_fast_cef_pipeline() {
    let server = server_src();
    let cef = cef_src();

    // 1. ZERO basic native Win32 popup menus (CreatePopupMenu / TrackPopupMenuEx) anywhere in server.
    assert!(
        !server.contains("TrackPopupMenuEx"),
        "native Win32 TrackPopupMenuEx menus must stay removed"
    );
    assert!(
        !server.contains("CreatePopupMenu"),
        "native Win32 CreatePopupMenu menus must stay removed"
    );
    assert!(server.contains("\"open_tab_context_menu\""));
    assert!(server.contains("\"open_ext_context_menu\""));
    assert!(SINGULARITY_UI_HTML.contains("window.__sgOpenTabContextMenu"));
    assert!(SINGULARITY_UI_HTML.contains("window.__sgOpenExtContextMenu"));
    assert!(SINGULARITY_UI_HTML.contains("kind === \"tab_context_menu\""));
    assert!(SINGULARITY_UI_HTML.contains("kind === \"ext_context_menu\""));

    // 2. Brave-style dark OLED Downloads UI + zero-regeneration in-place updates + auto-reveal fallback.
    assert!(SINGULARITY_UI_HTML.contains("function patchDownloadCardInPlace("));
    assert!(SINGULARITY_UI_HTML.contains("sg-dl-card"));
    assert!(SINGULARITY_UI_HTML.contains("blocked_executable"));
    assert!(SINGULARITY_UI_HTML.contains("action: \"open_folder\""));
    assert!(SINGULARITY_UI_HTML.contains("case \"show_toast\":"));
    assert!(server.contains("open_downloads_folder"));
    assert!(server.contains("is_unsafe_symlink_or_reparse"));

    // 3. Fast CEF page-load pipeline: lock-free/RwLock adblock mirror, 8ms loading-tab pump,
    //    preserved delayed timers, 5-minute extension domain cache, and 512 MiB disk cache.
    assert!(cef.contains("crate::adblock_cache::evaluate_request"));
    assert!(cef.contains("EXT_DOMAINS_TTL_MS: u64 = 300_000"));
    assert!(cef.contains("(\"disk-cache-size\", \"2147483647\")"));
    assert!(cef.contains("BackForwardCache,FedCm,CalculateNativeWinOcclusion,ViewTransitionDelayUnpauseOnTeardown,"));
    assert!(server.contains("LOADING_CEF_PUMP_MS"));
    assert!(server.contains("scheduled_cef_pump"));
    assert!(server.contains("st.loading_tabs"));

    // 4. Non-activating floating popovers (password_save, update_prompt) must ALWAYS hide the
    //    underlying Win32 HWND via ShowWindow(SW_HIDE) + SetWindowPos(SWP_HIDEWINDOW) so refusing
    //    a password prompt never leaves an empty dark popup window stuck on screen.
    assert!(server.contains("hide_floating_popover_win32"));
    assert!(server.contains("SWP_HIDEWINDOW"));
    assert!(SINGULARITY_UI_HTML.contains("window.__sgClosePopover ="));
}

#[test]
fn test_v3016_default_browser_registration_and_relaunch_handoff() {
    let server = server_src();
    let cef = cef_src();
    let updater = updater_src();
    let installer = installer_main_src();

    // 1. Settings UI + API endpoints for Default Browser status and one-click activation.
    assert!(SINGULARITY_UI_HTML.contains("id=\"btn-set-default-browser\""));
    assert!(SINGULARITY_UI_HTML.contains("id=\"default-browser-status-title\""));
    assert!(SINGULARITY_UI_HTML.contains("/api/default_browser/status"));
    assert!(SINGULARITY_UI_HTML.contains("/api/default_browser/set"));
    assert!(server.contains("\"/api/default_browser/status\""));
    assert!(server.contains("\"/api/default_browser/set\""));

    // 2. Single-instance external URL handoff (warm CEF relaunch -> foreground tab).
    assert!(cef.contains("command_line_string()"));
    assert!(cef.contains("parse_command_line_launch_urls"));
    assert!(server.contains("WinEvent::OpenExternalUrls"));

    // 3. Startup registration + uninstall cleanup + installer HKCU Default Programs registration.
    assert!(updater.contains("register_default_browser_capabilities"));
    assert!(updater.contains("unregister_default_browser_capabilities"));
    assert!(installer.contains("RegisteredApplications"));
    assert!(installer.contains("SingularityURL"));
}

#[test]
fn test_bug10_soleil_light_selector_and_theme_tokens() {
    let css = read_repo_file("assets/ui/styles.css");
    let body = read_repo_file("assets/ui/body.html");

    // 1. Dead selector `:root[data-surface="soleil_light"] html` must be gone and replaced with `:root[data-surface="soleil_light"],`
    assert!(
        !css.contains(":root[data-surface=\"soleil_light\"] html"),
        "dead CSS selector `:root[data-surface=\"soleil_light\"] html` must not exist"
    );
    let assembled = [
        "assets/ui/head.html",
        "assets/ui/styles.css",
        "assets/ui/body.html",
        "assets/ui/app.js",
        "assets/ui/tail.html",
    ]
    .iter()
    .map(|rel| read_repo_file(rel))
    .collect::<String>();
    assert!(
        !assembled.contains(":root[data-surface=\"soleil_light\"] html"),
        "assembled UI HTML must not contain dead selector `:root[data-surface=\"soleil_light\"] html`"
    );
    assert!(
        css.contains(":root[data-surface=\"soleil_light\"],\n  :root[data-surface=\"soleil_light\"] body"),
        "soleil_light root/body surface rule must target :root[data-surface=\"soleil_light\"] directly"
    );

    // 2. `.sg-dl-title` must use a CSS theme token instead of raw hardcoded `#f3f4f6`
    let dl_title_start = css
        .find("\n.sg-dl-title {")
        .expect("missing .sg-dl-title rule in styles.css");
    let dl_title_rest = &css[dl_title_start..];
    let dl_title_end = dl_title_rest
        .find('}')
        .expect("unclosed .sg-dl-title rule");
    let dl_title_block = &dl_title_rest[..=dl_title_end];
    assert!(
        dl_title_block.contains("var(--text-primary"),
        ".sg-dl-title must use var(--text-primary, ...) theme token, got:\n{}",
        dl_title_block
    );
    assert!(
        !dl_title_block.contains("color: #f3f4f6;"),
        ".sg-dl-title must not hardcode `color: #f3f4f6;` without a CSS token"
    );

    // 3. Light-surface overrides exist for overlays, modals, category sidebar, and compact tab close buttons
    for marker in [
        ":root[data-surface=\"soleil_light\"] #omnibox-dropdown",
        ":root[data-surface=\"soleil_light\"] #find-in-page-bar",
        ":root[data-surface=\"soleil_light\"] #find-in-page-input",
        ":root[data-surface=\"soleil_light\"] .v3-modal-card",
        ":root[data-surface=\"soleil_light\"] .v3-modal-input",
        ":root[data-surface=\"soleil_light\"] #v3-popover-panel",
        ":root[data-surface=\"soleil_light\"] .cat-btn.active",
        ":root[data-surface=\"soleil_light\"] .tabs-strip.compact-tabs .tab-pill:not(.active) .tab-close-btn",
        ":root[data-surface=\"soleil_light\"] .tabs-strip.very-compact .tab-pill .tab-close-btn",
    ] {
        assert!(
            css.contains(marker),
            "styles.css missing soleil_light contrast override: {}",
            marker
        );
    }

    // 4. Update percentage readouts in body.html use var(--text-primary) instead of hardcoded #ffffff
    assert!(body.contains("id=\"update-progress-pct\""));
    assert!(body.contains("id=\"update-floating-pct\""));
    assert!(
        !body.contains("id=\"update-progress-pct\" class=\"sg-tabular\" style=\"font-size:12px;font-family:var(--font-mono);color:#ffffff;\""),
        "#update-progress-pct must not hardcode color:#ffffff"
    );
    assert!(
        !body.contains("id=\"update-floating-pct\" style=\"font-size:11.5px;font-family:var(--font-mono);color:#ffffff;\""),
        "#update-floating-pct must not hardcode color:#ffffff"
    );

    // 5. CSS braces stay strictly balanced
    let open = css.bytes().filter(|&b| b == b'{').count();
    let close = css.bytes().filter(|&b| b == b'}').count();
    assert_eq!(open, close, "styles.css braces must be balanced");
}

#[test]
fn test_bug_22_ergonomic_hitboxes_on_small_controls() {
    let css = read_repo_file("assets/ui/styles.css");

    let extract_rule = |selector: &str| -> String {
        let marker = format!("{selector} {{");
        let mut offset = 0usize;
        let mut found = None;
        for line in css.split_inclusive('\n') {
            if line.trim() == marker {
                found = Some(offset);
                break;
            }
            offset += line.len();
        }
        let start = found.unwrap_or_else(|| panic!("missing CSS rule for `{selector}`"));
        let rest = &css[start..];
        let end = rest
            .find('}')
            .unwrap_or_else(|| panic!("unterminated CSS rule for `{selector}`"));
        rest[..=end].to_string()
    };

    // 1. Traffic light dots: preserve 12x12 visual size + relative positioning, expand via ::after
    let tl_dot = extract_rule(".tl-dot");
    assert!(tl_dot.contains("width: 12px;") && tl_dot.contains("height: 12px;"));
    assert!(tl_dot.contains("position: relative;"));
    let tl_dot_after = extract_rule(".tl-dot::after");
    assert!(tl_dot_after.contains("content: \"\";"));
    assert!(tl_dot_after.contains("position: absolute;"));
    assert!(tl_dot_after.contains("inset: -5px -3px;"));

    // 2. Dot-only tab group pill: preserve 16x16 visual circle, allow ::after overflow, expand via ::after
    let dot_only = extract_rule(".tab-group-pill.dot-only");
    assert!(dot_only.contains("width: 16px;") && dot_only.contains("height: 16px;"));
    assert!(dot_only.contains("position: relative;"));
    assert!(dot_only.contains("overflow: visible;"));
    let dot_only_after = extract_rule(".tab-group-pill.dot-only::after");
    assert!(dot_only_after.contains("content: \"\";"));
    assert!(dot_only_after.contains("position: absolute;"));
    assert!(dot_only_after.contains("inset: -4px;"));

    // 3. Tab close button: preserve 16x16 visual size + compact/very-compact vertical-centering invariants
    let close_btn = extract_rule(".tab-close-btn");
    assert!(close_btn.contains("width: 16px;") && close_btn.contains("height: 16px;"));
    assert!(close_btn.contains("position: relative;"));
    let close_btn_after = extract_rule(".tab-close-btn::after");
    assert!(close_btn_after.contains("content: \"\";"));
    assert!(close_btn_after.contains("position: absolute;"));
    assert!(close_btn_after.contains("inset: -4px;"));

    for compact_sel in [
        ".tabs-strip.compact-tabs .tab-pill:not(.active) .tab-close-btn",
        ".tabs-strip.very-compact .tab-pill .tab-close-btn",
    ] {
        let rule = extract_rule(compact_sel);
        assert!(rule.contains("position: absolute;"), "{compact_sel} must keep position: absolute");
        assert!(rule.contains("top: 0;"), "{compact_sel} must keep top: 0");
        assert!(rule.contains("bottom: 0;"), "{compact_sel} must keep bottom: 0");
        assert!(rule.contains("margin: auto 0;"), "{compact_sel} must keep margin: auto 0");
    }

    // 4. Group color swatch dot: preserve 14x14 visual size + expand via ::after
    let grp_dot = extract_rule(".grp-color-dot");
    assert!(grp_dot.contains("width: 14px;") && grp_dot.contains("height: 14px;"));
    assert!(grp_dot.contains("position: relative;"));
    let grp_dot_after = extract_rule(".grp-color-dot::after");
    assert!(grp_dot_after.contains("content: \"\";"));
    assert!(grp_dot_after.contains("position: absolute;"));
    assert!(grp_dot_after.contains("inset: -6px -4px;"));

    // 5. Domain chip remove button: >= 22x22 hitbox with compensating negative margin
    let chip_btn = extract_rule(".sg-domain-chip button");
    assert!(chip_btn.contains("padding: 4px 6px;"));
    assert!(chip_btn.contains("margin: -4px -6px;"));
    assert!(chip_btn.contains("min-width: 22px;"));
    assert!(chip_btn.contains("min-height: 22px;"));
    assert!(chip_btn.contains("display: inline-flex;"));
    assert!(chip_btn.contains("align-items: center;"));
    assert!(chip_btn.contains("justify-content: center;"));

    // Verify no conflicting ::before rules exist on the pseudo-element hitbox controls
    for forbidden in [
        ".tl-dot::before",
        ".tab-group-pill.dot-only::before",
        ".tab-close-btn::before",
        ".grp-color-dot::before",
    ] {
        assert!(
            !css.contains(forbidden),
            "unexpected conflicting pseudo-element rule `{forbidden}`"
        );
    }
}

#[test]
fn test_bug23_radio_and_checkbox_labels_position_relative_and_focus_visible() {
    let css = read_repo_file("assets/ui/styles.css");

    let extract_block = |selector: &str| -> String {
        let needle = format!("{} {{", selector);
        let start = css
            .find(&needle)
            .unwrap_or_else(|| panic!("missing CSS rule `{}` in styles.css", needle));
        let body_start = start + needle.len();
        let rel_end = css[body_start..]
            .find('}')
            .unwrap_or_else(|| panic!("unterminated CSS rule `{}` in styles.css", needle));
        css[body_start..body_start + rel_end].to_string()
    };

    for selector in [".sg-radio-option", ".sg-check-row"] {
        let base_block = extract_block(selector);
        assert!(
            base_block.contains("position: relative;"),
            "`{}` must set `position: relative;` to anchor its absolutely positioned hidden input",
            selector
        );

        let focus_selector = format!("{}:has(> input:focus-visible)", selector);
        let alt_focus_selector = format!("{}:has(input:focus-visible)", selector);
        let focus_block = if css.contains(&format!("{} {{", focus_selector)) {
            extract_block(&focus_selector)
        } else {
            extract_block(&alt_focus_selector)
        };
        assert!(
            focus_block.contains("outline: 2px solid var(--gold-bright, var(--gold-core));"),
            "`{}` :focus-visible rule must draw the gold focus outline",
            selector
        );
        assert!(
            focus_block.contains("outline-offset: 2px;"),
            "`{}` :focus-visible rule must set `outline-offset: 2px;`",
            selector
        );
    }

    // Ensure embedded UI bundle reflects the updated stylesheet.
    assert!(SINGULARITY_UI_HTML.contains(".sg-radio-option:has(> input:focus-visible)"));
    assert!(SINGULARITY_UI_HTML.contains(".sg-check-row:has(> input:focus-visible)"));
}

#[test]
fn test_bug08_find_bar_stacks_below_split_bar_and_respects_left_inset() {
    let css = read_repo_file("assets/ui/styles.css");
    let js = read_repo_file("assets/ui/app.js");

    let extract_css_block = |needle: &str| -> String {
        let start = css
            .find(needle)
            .unwrap_or_else(|| panic!("missing CSS rule `{}` in styles.css", needle));
        let body_start = start + needle.len();
        let rel_end = css[body_start..]
            .find('}')
            .unwrap_or_else(|| panic!("unterminated CSS rule `{}` in styles.css", needle));
        css[body_start..body_start + rel_end].to_string()
    };

    let bar_only_find = extract_css_block("\nbody.bar-only #find-in-page-bar {");
    assert!(
        bar_only_find.contains("top: calc(var(--bar-height) + var(--v3-split-top-offset, 0px));"),
        "body.bar-only #find-in-page-bar must offset top by --v3-split-top-offset"
    );
    assert!(
        bar_only_find.contains("left: var(--v3-left-inset, 0px);"),
        "body.bar-only #find-in-page-bar must align left with --v3-left-inset"
    );
    assert!(
        !bar_only_find.contains("top: var(--bar-height);") && !bar_only_find.contains("left: 0;"),
        "body.bar-only #find-in-page-bar must not hardcode top: var(--bar-height) or left: 0"
    );
    assert!(
        bar_only_find.contains("z-index: 8500;"),
        "body.bar-only #find-in-page-bar must stay below #v3-vertical-rail (8600) and #v3-sidebar (8800)"
    );

    let split_find = extract_css_block("\nbody.bar-only.v3-split-active #find-in-page-bar {");
    assert!(
        split_find.contains("top: calc(var(--bar-height) + var(--v3-split-top-offset, 34px));"),
        "body.bar-only.v3-split-active #find-in-page-bar must stack below the 34px #v3-split-bar"
    );
    assert!(
        split_find.contains("left: var(--v3-left-inset, 0px);"),
        "body.bar-only.v3-split-active #find-in-page-bar must respect --v3-left-inset"
    );

    let fn_start = js
        .find("function syncChromeInsets() {")
        .expect("missing syncChromeInsets() in app.js");
    let fn_end = js[fn_start..]
        .find("function syncOverlayState(")
        .expect("missing syncOverlayState() after syncChromeInsets()");
    let sync_fn = &js[fn_start..fn_start + fn_end];

    assert!(
        sync_fn.contains("\"--v3-left-inset\"") && sync_fn.contains("\"--v3-split-top-offset\""),
        "syncChromeInsets() must write --v3-left-inset and --v3-split-top-offset to documentElement.style"
    );
    assert!(
        sync_fn.contains("document.body.classList.toggle(\"v3-split-active\", !!splitActive)"),
        "syncChromeInsets() must toggle body.v3-split-active"
    );

    // Behavioral verification of syncChromeInsets() via Node when available.
    let probe = format!(
        r##"
let sbOpen = false, verticalMode = false, splitActive = false, findBarOpen = true;
const cssProps = {{}};
const bodyClasses = new Set(["bar-only"]);
const ipcCalls = [];
const document = {{
  documentElement: {{ style: {{ setProperty: (k, v) => {{ cssProps[k] = v; }} }} }},
  body: {{
    classList: {{
      contains: (c) => bodyClasses.has(c),
      toggle: (c, f) => {{ if (f) bodyClasses.add(c); else bodyClasses.delete(c); }}
    }}
  }}
}};
const sendNativeIpc = (msg) => ipcCalls.push(msg);
{sync_fn}

syncChromeInsets();
if (cssProps["--v3-left-inset"] !== "0px" || cssProps["--v3-split-top-offset"] !== "0px" || bodyClasses.has("v3-split-active")) {{
  throw new Error("Unexpected default insets: " + JSON.stringify({{ cssProps, split: bodyClasses.has("v3-split-active") }}));
}}

sbOpen = true; splitActive = true;
syncChromeInsets();
if (cssProps["--v3-left-inset"] !== "340px" || cssProps["--v3-split-top-offset"] !== "34px" || !bodyClasses.has("v3-split-active")) {{
  throw new Error("Unexpected sidebar+split insets: " + JSON.stringify({{ cssProps, split: bodyClasses.has("v3-split-active") }}));
}}
const lastSidebarIpc = ipcCalls[ipcCalls.length - 1];
if (lastSidebarIpc.top_bar_extra_px !== 76 || lastSidebarIpc.left_sidebar_px !== 340) {{
  throw new Error("Unexpected sidebar+split IPC: " + JSON.stringify(lastSidebarIpc));
}}

sbOpen = false; verticalMode = true; splitActive = true;
syncChromeInsets();
if (cssProps["--v3-left-inset"] !== "230px" || cssProps["--v3-split-top-offset"] !== "34px" || !bodyClasses.has("v3-split-active")) {{
  throw new Error("Unexpected vertical+split insets: " + JSON.stringify({{ cssProps, split: bodyClasses.has("v3-split-active") }}));
}}

verticalMode = false; splitActive = false;
syncChromeInsets();
if (cssProps["--v3-left-inset"] !== "0px" || cssProps["--v3-split-top-offset"] !== "0px" || bodyClasses.has("v3-split-active")) {{
  throw new Error("Unexpected cleared insets: " + JSON.stringify({{ cssProps, split: bodyClasses.has("v3-split-active") }}));
}}
"##
    );
    let output = std::process::Command::new("node")
        .arg("-e")
        .arg(&probe)
        .output()
        .expect("node must be installed to run BUG-08 behavioral regression test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-08 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug09_split_right_picker_uses_left_inset_var() {
    let css = read_repo_file("assets/ui/styles.css");
    let needle = "#v3-split-right-picker {";
    let start = css
        .find(needle)
        .expect("missing CSS rule `#v3-split-right-picker {` in styles.css");
    let body_start = start + needle.len();
    let rel_end = css[body_start..]
        .find('}')
        .expect("unterminated CSS rule `#v3-split-right-picker` in styles.css");
    let block = &css[body_start..body_start + rel_end];

    assert!(
        block.contains("width: calc((100vw - var(--v3-left-inset, 0px)) / 2);"),
        "#v3-split-right-picker must compute its width from var(--v3-left-inset, 0px), got:\n{}",
        block
    );
    assert!(
        !block.contains("width: 50vw;"),
        "#v3-split-right-picker must not hardcode `width: 50vw;`"
    );

    // Ensure embedded UI bundle reflects the updated stylesheet.
    assert!(
        SINGULARITY_UI_HTML.contains("width: calc((100vw - var(--v3-left-inset, 0px)) / 2);")
    );
}

#[test]
fn test_bug29_no_orphan_dom_ids_in_ui_assets() {
    let js = read_repo_file("assets/ui/app.js");
    let css = read_repo_file("assets/ui/styles.css");
    let body = read_repo_file("assets/ui/body.html");

    for orphan_id in ["btn-private-mode", "btn-v3-palette", "tokens-count-badge"] {
        assert!(
            !body.contains(orphan_id),
            "expected removed control `{}` to remain absent from body.html",
            orphan_id
        );
        assert!(
            !js.contains(orphan_id),
            "orphan DOM ID `{}` must not reappear in assets/ui/app.js",
            orphan_id
        );
        assert!(
            !css.contains(orphan_id),
            "orphan DOM ID `{}` must not reappear in assets/ui/styles.css",
            orphan_id
        );
    }
}




// ============================================================================
// CONSOLIDATED RUNTIME & API REGRESSIONS (FORMERLY zone08, zone09 & zone10)
// ============================================================================

#[test]
fn test_validate_search_engine_url_template_utf8_no_panic() {
    // Non-ASCII inputs where byte index 7 or 8 falls inside a multi-byte UTF-8 char must return Err, not panic.
    for bad in [
        "éééééhttps://example.com/?q=%s",
        "🚀https://example.com/?q=%s",
        "日本語テスト%s",
        "aaaééééé%s",
        "a🚀b🚀c%s",
    ] {
        assert!(
            shell::validate_search_engine_url_template(bad).is_err(),
            "non-ASCII non-http(s) template '{}' must return Err cleanly",
            bad
        );
    }
    assert!(
        shell::validate_search_engine_url_template("HTTPS://example.com/search?q=%s").is_ok()
    );
    assert!(
        shell::validate_search_engine_url_template("Http://example.com/search?q={searchTerms}")
            .is_ok()
    );
}

#[test]
fn test_crash_guard_delete_clears_last_crash_and_same_second_ids_are_unique() {
    let root = unique_temp_dir("singularity_z08_crash");

    // Two runtime crash reports created within the same second must receive distinct IDs
    // so neither overwrites the other and crash-loop detection sees both.
    let rep1 = crash_guard::record_runtime_error_report(
        &root,
        "cef_renderer_crash",
        "Renderer 1 crashed",
        "Details 1",
    );
    let rep2 = crash_guard::record_runtime_error_report(
        &root,
        "cef_renderer_crash",
        "Renderer 2 crashed",
        "Details 2",
    );
    assert_ne!(
        rep1.id, rep2.id,
        "same-second crash reports must have unique IDs"
    );
    let listed = crash_guard::list_crash_reports(&root);
    assert_eq!(listed.len(), 2);
    assert!(crash_guard::is_crash_loop_detected(
        &root,
        rep2.timestamp_unix,
        60
    ));

    // Deleting both reports must also remove matching last_crash.json so the deleted report never resurrects.
    assert!(crash_guard::delete_crash_report(&root, &rep1.id));
    assert!(crash_guard::delete_crash_report(&root, &rep2.id));
    assert!(
        crash_guard::list_crash_reports(&root).is_empty(),
        "deleted crash reports must not resurrect via last_crash.json"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_tokenize_command_line_escaped_trailing_backslash_before_quote() {
    // Windows CommandLineToArgvW rule: `\\"` inside quotes = literal `\` + closing quote.
    let cmd = r#""C:\Program Files\Singularity\\" -- "https://example.com/path""#;
    let tokens = default_browser::tokenize_command_line(cmd);
    assert_eq!(
        tokens,
        vec![
            r"C:\Program Files\Singularity\".to_string(),
            "--".to_string(),
            "https://example.com/path".to_string(),
        ]
    );

    let (urls, new_win) = default_browser::parse_command_line_launch_urls(cmd);
    assert!(!new_win);
    assert_eq!(urls, vec!["https://example.com/path".to_string()]);

    // Odd backslash count `\"` inside quotes remains an escaped literal quote.
    let escaped_quote = default_browser::tokenize_command_line(r#""say \"hi\"" https://a.test"#);
    assert_eq!(
        escaped_quote,
        vec![r#"say "hi""#.to_string(), "https://a.test".to_string()]
    );
}

#[test]
fn test_extract_zip_wrapper_with_same_named_child_preserves_files() {
    use std::io::{Cursor, Write};

    let root = unique_temp_dir("singularity_z08_unwrap");
    let mut zip_buf = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(Cursor::new(&mut zip_buf));
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("myext/manifest.json", opts).unwrap();
        zw.write_all(br#"{"manifest_version":3,"name":"Wrapped","version":"1.0.0"}"#)
            .unwrap();
        zw.start_file("myext/myext/helper.js", opts).unwrap();
        zw.write_all(b"console.log('preserved');").unwrap();
        zw.finish().unwrap();
    }

    let dest = root.join("out");
    extensions::extract_crx_or_zip_to_dir(&zip_buf, &dest).expect("extract wrapped zip");
    assert!(dest.join("manifest.json").is_file());
    assert!(
        dest.join("myext").join("helper.js").is_file(),
        "same-named child directory inside wrapper folder must not be deleted during unwrap"
    );

    // stage_extension_for_review must also accept wrapped ZIP archives.
    let zip_path = root.join("wrapped.zip");
    std::fs::write(&zip_path, &zip_buf).unwrap();
    let review = extensions::stage_extension_for_review(&zip_path)
        .expect("stage_extension_for_review should inspect wrapped zip");
    assert_eq!(review.name, "Wrapped");
    assert_eq!(review.version, "1.0.0");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_extensions_local_folder_guards_manifest_key_collision_and_cache_invalidation() {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};

    let root = unique_temp_dir("singularity_z08_ext_local");

    // 1. Install local folder A with a manifest['key'] (before CEF ever writes runtime_id).
    let src_a = root.join("src_ext_a");
    std::fs::create_dir_all(&src_a).unwrap();
    let key_b64 = BASE64.encode(b"LOCAL_EXT_A_PUBLIC_KEY_MATERIAL_32B");
    std::fs::write(
        src_a.join("manifest.json"),
        format!(
            r#"{{"manifest_version":3,"name":"Local A","version":"1.0.0","key":"{}","host_permissions":["https://good.example/*","file://bad-scheme.example/*","https://*.*.doublewild.example/*"]}}"#,
            key_b64
        ),
    )
    .unwrap();

    let info_a = extensions::install_from_local_path(&root, &src_a.to_string_lossy(), None, &[])
        .expect("install local A");
    assert_eq!(info_a.name, "Local A");

    // Host domains exclude non-http(s) schemes and malformed double-wildcard patterns.
    let domains = extensions::collect_installed_extension_host_domains(&root);
    assert!(domains.contains(&"good.example".to_string()));
    assert!(!domains.contains(&"bad-scheme.example".to_string()));
    assert!(!domains.contains(&"doublewild.example".to_string()));

    // 2. Local folder B claiming the exact same manifest['key'] MUST be rejected even without runtime_id!
    let src_b = root.join("src_ext_b");
    std::fs::create_dir_all(&src_b).unwrap();
    std::fs::write(
        src_b.join("manifest.json"),
        format!(
            r#"{{"manifest_version":3,"name":"Impersonator B","version":"9.9.9","key":"{}"}}"#,
            key_b64
        ),
    )
    .unwrap();
    let err_b = extensions::install_from_local_path(&root, &src_b.to_string_lossy(), None, &[])
        .expect_err("must reject local folder colliding with installed manifest.json['key']");
    assert!(err_b.contains("collides with an existing installed extension"));

    // 3. Installing an ancestor of `extensions/` into itself MUST be rejected.
    std::fs::write(
        root.join("manifest.json"),
        r#"{"manifest_version":3,"name":"Ancestor","version":"1.0.0"}"#,
    )
    .unwrap();
    let anc_err = extensions::install_from_local_path(&root, &root.to_string_lossy(), None, &[])
        .expect_err("must refuse installing ancestor of extensions dir into itself");
    assert!(anc_err.contains("ancestor"));

    // 4. set_extension_enabled and remove_extension automatically invalidate caches.
    let cached1 = extensions::list_extensions_cached(&root, &[]);
    assert_eq!(cached1.len(), 1);
    assert!(cached1[0].enabled);

    extensions::set_extension_enabled(&root, &info_a.id, false).expect("disable");
    let cached2 = extensions::list_extensions_cached(&root, &[]);
    assert_eq!(cached2.len(), 1);
    assert!(!cached2[0].enabled);

    extensions::remove_extension(&root, &info_a.id).expect("remove");
    let cached3 = extensions::list_extensions_cached(&root, &[]);
    assert!(cached3.is_empty());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_edge_addons_host_validation_and_omaha_xml_url_hardening() {
    // Spoofed URL containing microsoftedge.microsoft.com only in path MUST be rejected.
    assert!(extensions::parse_edge_addons_id(
        "https://evil.test/microsoftedge.microsoft.com/addons/detail/x/odfafepnkmbhccpbejgmiehpchacaeak"
    )
    .is_none());
    assert!(extensions::parse_edge_addons_id(
        "https://microsoftedge.microsoft.com.evil.test/addons/detail/x/odfafepnkmbhccpbejgmiehpchacaeak"
    )
    .is_none());
    assert_eq!(
        extensions::parse_edge_addons_id(
            "https://microsoftedge.microsoft.com/addons/detail/ublock/odfafepnkmbhccpbejgmiehpchacaeak"
        )
        .as_deref(),
        Some("odfafepnkmbhccpbejgmiehpchacaeak")
    );
    assert_eq!(
        extensions::parse_edge_addons_id("odfafepnkmbhccpbejgmiehpchacaeak").as_deref(),
        Some("odfafepnkmbhccpbejgmiehpchacaeak")
    );

    // Omaha XML: decode &amp; in query string, reject malformed HTTPS URLs (empty host, userinfo, whitespace).
    let xml = r#"
        <gupdate>
            <app appid="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">
                <updatecheck status="ok" version="1.0" codebase="https:///missing-host.crx"/>
            </app>
            <app appid="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb">
                <updatecheck status="ok" version="1.1" codebase="https://user:pass@evil.test/ext.crx"/>
            </app>
            <app appid="cccccccccccccccccccccccccccccccc">
                <updatecheck status="ok" version="1.2" codebase="https://clients2.googleusercontent.com/crx/has space.crx"/>
            </app>
            <app appid="dddddddddddddddddddddddddddddddd">
                <updatecheck status="ok" version="2.0" codebase="https://clients2.googleusercontent.com/crx/ext.crx?id=1&amp;v=2"/>
            </app>
        </gupdate>
    "#;
    let updates = extensions::parse_omaha_update_xml(xml);
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].id, "dddddddddddddddddddddddddddddddd");
    assert_eq!(
        updates[0].codebase_url,
        "https://clients2.googleusercontent.com/crx/ext.crx?id=1&v=2"
    );
}

#[test]
fn test_updater_fail_closed_tls_and_revocation_invariants() {
    let updater_src = updater_src();
    assert!(
        updater_src.contains("if !tls_ok {\n        return Err(\"WinHttpSetOption(SECURE_PROTOCOLS) failed\".into());"),
        "updater WinHTTP download must fail closed if TLS 1.2+ configuration fails"
    );
    assert!(
        updater_src.contains("WINHTTP_ENABLE_SSL_REVOCATION"),
        "updater WinHTTP download must enforce SSL certificate revocation checks"
    );
    assert!(
        updater_src.contains("is_sensitive_cross_origin_header"),
        "updater WinHTTP redirect helper must strip all sensitive cross-origin headers"
    );
    assert!(
        updater_src.contains("Failed starting updater thread"),
        "start_self_update_async must reset active state if spawning the updater thread fails"
    );
}

#[test]
fn test_zone09_uppercase_http_schemes_authority_security_and_protocol_origin() {
    use singularity_ui::server::{
        classify_url_security, extract_protocol_request_origin, parse_http_url_authority,
    };

    assert_eq!(
        parse_http_url_authority("HTTPS://Example.COM/path"),
        Ok(("example.com".to_string(), 443))
    );
    assert_eq!(
        parse_http_url_authority("HTTP://127.0.0.1:8080/api"),
        Ok(("127.0.0.1".to_string(), 8080))
    );
    assert_eq!(
        parse_http_url_authority("Http://[::1]:5173/"),
        Ok(("[::1]".to_string(), 5173))
    );
    // Multi-byte UTF-8 inputs straddling bytes 7/8 must never panic
    assert!(parse_http_url_authority("aéééé").is_err());
    assert!(parse_http_url_authority("aaééé").is_err());

    // Security classification must treat uppercase HTTP loopback as secure
    assert_eq!(classify_url_security("HTTP://127.0.0.1:8080/api", 0), "secure");
    assert_eq!(classify_url_security("HTTP://LOCALHOST:3000", 0), "secure");
    assert_eq!(classify_url_security("HTTP://example.com", 0), "insecure");

    // External protocol origin extraction must work for uppercase HTTP(S) schemes
    assert_eq!(
        extract_protocol_request_origin("HTTPS://WWW.ROBLOX.COM/games/123"),
        "https://www.roblox.com"
    );
    assert_eq!(
        extract_protocol_request_origin("HTTP://LOCALHOST:3000/auth"),
        "http://localhost:3000"
    );
}

#[test]
fn test_zone09_validate_safe_save_output_path_is_idempotent() {
    use singularity_ui::server::validate_safe_save_output_path;

    let dir = std::env::temp_dir().join(format!(
        "singularity_zone09_save_idemp_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    let target = dir.join("saved_page.html");
    let first = validate_safe_save_output_path(&target.to_string_lossy(), &["html", "htm"])
        .expect("first validation succeeds");
    let second = validate_safe_save_output_path(&first.to_string_lossy(), &["html", "htm"])
        .expect("re-validating returned path must succeed");
    assert_eq!(first, second);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_zone09_external_protocol_allowlist_concurrent_atomic_writes() {
    use singularity_ui::server::{
        is_external_protocol_allowed_for_origin, remember_external_protocol_for_origin,
    };

    let dir = std::env::temp_dir().join(format!(
        "singularity_zone09_ext_proto_conc_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    let mut handles = Vec::new();
    for i in 0..8 {
        let d = dir.clone();
        handles.push(std::thread::spawn(move || {
            let origin = format!("https://app{i}.example.com");
            let scheme = format!("app{i}");
            remember_external_protocol_for_origin(&d, &origin, &scheme)
                .expect("atomic write must not collide on temp file");
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }

    // File must be valid JSON and allow at least the last writer's grant cleanly
    let raw = std::fs::read_to_string(dir.join("external_protocols.json")).expect("read json");
    let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
    assert!(parsed.is_object());
    assert!(
        (0..8).any(|i| is_external_protocol_allowed_for_origin(
            &dir,
            &format!("https://app{i}.example.com"),
            &format!("app{i}")
        )),
        "expected persisted grant after concurrent atomic writes"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_zone10_autofill_origin_ipv6_validation_and_canonicalization() {
    use singularity_ui::api_v3::is_safe_autofill_origin;

    // Malformed IPv6 literals must be rejected
    assert_eq!(
        is_safe_autofill_origin("https://[::::]/login", "https://[::::]/login"),
        None
    );
    assert_eq!(
        is_safe_autofill_origin("https://[deadbeef]/", "https://[deadbeef]/"),
        None
    );

    // Non-compressed IPv6 loopback must canonicalize to http://[::1] and be allowed
    assert_eq!(
        is_safe_autofill_origin(
            "http://[0:0:0:0:0:0:0:1]:8080/login",
            "http://[::1]:8080/login"
        ),
        Some("http://[::1]:8080".to_string())
    );

    // Non-loopback HTTP IPv6 must remain rejected
    assert_eq!(
        is_safe_autofill_origin("http://[2001:db8::1]/", "http://[2001:db8::1]/"),
        None
    );

    // Valid HTTPS IPv6 canonicalizes cleanly
    assert_eq!(
        is_safe_autofill_origin("https://[2001:0db8::1]:443/", "https://[2001:db8::1]/"),
        Some("https://[2001:db8::1]".to_string())
    );
}

#[test]
fn test_zone10_cookie_classifiers_trim_whitespace_and_trailing_fqdn_dots() {
    use singularity_ui::roaming_store::{
        is_google_accounts_domain, is_transient_google_login_cookie,
    };

    assert_eq!(
        classify_auth_cookie("  .google.com. ", "  SID "),
        Some("Google")
    );
    assert!(is_google_accounts_domain(" accounts.google.com. "));
    assert!(!is_transient_google_login_cookie(
        " accounts.google.com. ",
        " LSID "
    ));
    assert!(is_protected_session_or_functional_cookie(
        " .github.com. ",
        " user_session "
    ));
    assert_eq!(
        classify_tracker_or_malicious_cookie(" .doubleclick.net. ", " IDE ", "abc"),
        Some(CookieThreatKind::Advertising)
    );
}

#[test]
fn test_wave2_merged_modules_preserve_all_exports_and_catalog_integrity() {
    // Re-exports from consolidated appearance.rs (merged shaders.rs + theme.rs)
    let theme = singularity_ui::theme::SingularityThemeManifest::default();
    assert!(!theme.to_json().expect("theme json").is_empty());
    assert_eq!(singularity_ui::theme::OLED_PURE_BLACK, "#000000");
    assert!(!singularity_ui::shaders::BLACK_HOLE_LENSING_WGSL_SHADER.is_empty());
    assert!(!singularity_ui::shaders::CURSOR_ACCRETION_TRAIL_WGSL_SHADER.is_empty());

    // Consolidated settings catalog (11 flat catalog_*.rs -> 6 cohesive files under src/catalog/)
    let reg = singularity_settings_registry::SettingsRegistry::new();
    assert!(
        reg.len() >= 1000,
        "consolidated catalog must retain full settings count, got {}",
        reg.len()
    );
    let counts = reg.category_counts();
    assert!(
        counts.len() >= 6 && counts.iter().all(|(_, n)| *n > 0),
        "all consolidated catalog categories must remain populated: {counts:?}"
    );

    // Consolidated Mullvad account & DAITA re-exports
    assert!(
        singularity_net_mullvad::account::MullvadAccountToken::parse("1234567890123456").is_ok()
    );
    assert_eq!(
        singularity_net_mullvad::wireguard::daita::DAITA_MAGIC_DATA_FRAME,
        0xD1
    );
    assert_eq!(
        singularity_net_mullvad::wireguard::daita::DAITA_MAX_FRAME_SIZE,
        u16::MAX as usize
    );

    // Consolidated Sync wordlist inside mnemonic.rs
    assert!(singularity_sync::mnemonic::lookup_word_index("abandon").is_some());
    assert!(singularity_sync::mnemonic::lookup_word_index("zoo").is_some());

    // Consolidated API v3 internal pages + internal routes in routes_internal.rs
    let routes_internal = read_repo_file("src/api_v3/routes_internal.rs");
    assert!(routes_internal.contains("handle_browser_internal_page"));
    assert!(routes_internal.contains("/api/flags/set"));
}

#[test]
fn test_tab_titles_json_persistence_and_youtube_placeholder_protection() {
    use singularity_ui::{
        canonical_tab_metadata_key, is_placeholder_tab_title, RoamingSingularityStore,
        SavedTabEntry,
    };

    enable_headless_test_keyfile();

    // 1. Canonical key unifies YouTube watch/youtu.be/mobile/transient query parameters
    assert_eq!(
        canonical_tab_metadata_key(
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s&pp=ygULcmljaw%3D%3D&list=PL1"
        ),
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
    );
    assert_eq!(
        canonical_tab_metadata_key("https://youtu.be/dQw4w9WgXcQ?si=abc123&t=99"),
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
    );
    assert_eq!(
        canonical_tab_metadata_key("https://m.youtube.com/watch?v=dQw4w9WgXcQ"),
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
    );
    assert_eq!(
        canonical_tab_metadata_key("https://music.youtube.com/watch?v=dQw4w9WgXcQ&list=RD1"),
        "https://music.youtube.com/watch?v=dQw4w9WgXcQ"
    );
    assert_eq!(
        canonical_tab_metadata_key("https://www.youtube.com/shorts/AbCdEf12345?feature=share"),
        "https://www.youtube.com/shorts/AbCdEf12345"
    );

    // 2. Placeholder detection rejects domain/URL/generic YouTube shell titles on video pages
    let yt_watch = "https://www.youtube.com/watch?v=dQw4w9WgXcQ";
    assert!(is_placeholder_tab_title(yt_watch, "youtube.com"));
    assert!(is_placeholder_tab_title(yt_watch, "www.youtube.com"));
    assert!(is_placeholder_tab_title(
        yt_watch,
        "www.youtube.com/watch?v=dQw4w9WgXcQ"
    ));
    assert!(is_placeholder_tab_title(yt_watch, "YouTube"));
    assert!(is_placeholder_tab_title(yt_watch, "(4) YouTube"));
    assert!(is_placeholder_tab_title(yt_watch, "YouTube · En attente"));
    assert!(is_placeholder_tab_title(yt_watch, "YouTube · Standby"));
    assert!(!is_placeholder_tab_title(
        yt_watch,
        "Rick Astley - Never Gonna Give You Up - YouTube"
    ));
    assert!(!is_placeholder_tab_title(
        yt_watch,
        "(2) Rick Astley - Never Gonna Give You Up - YouTube"
    ));
    // On YouTube homepage "/", "YouTube" is a legitimate page title
    assert!(!is_placeholder_tab_title("https://www.youtube.com/", "YouTube"));

    // 3. Persistent tab_titles.json + .bak recovery + saved_tabs enrichment on reopen
    let test_dir = std::env::temp_dir().join(format!(
        "singularity_tab_titles_json_test_{}_{}",
        std::process::id(),
        roaming_store::unix_now()
    ));
    let _ = std::fs::remove_dir_all(&test_dir);

    {
        let mut store =
            RoamingSingularityStore::open_at(test_dir.clone()).expect("open fresh store");
        // Placeholder titles must NOT be recorded
        assert!(!store.record_tab_title(yt_watch, "youtube.com"));
        assert!(!store.record_tab_title(yt_watch, "YouTube"));
        // Real video title & exact ms position MUST be recorded
        assert!(store.record_tab_title(
            yt_watch,
            "Rick Astley - Never Gonna Give You Up - YouTube"
        ));
        assert!(store.record_tab_media_progress(
            "https://youtu.be/dQw4w9WgXcQ?t=10",
            142_750,
            240,
            false
        ));
        // Attempting to overwrite with a placeholder must fail and keep the real title
        assert!(!store.record_tab_title(yt_watch, "youtube.com"));
        assert_eq!(
            store.lookup_tab_title("https://www.youtube.com/watch?v=dQw4w9WgXcQ&pp=xyz"),
            Some("Rick Astley - Never Gonna Give You Up - YouTube")
        );
        assert_eq!(
            store.lookup_tab_media_time_ms(yt_watch),
            Some(142_750)
        );
        store.save_tab_metadata().expect("save tab_titles.json");
        assert!(store.tab_titles_file_path().is_file());
        assert!(store.tab_titles_file_path().with_extension("json.bak").is_file());

        // Simulate saved_tabs degraded to placeholder "youtube.com" and missing media_time_sec
        store.profile.saved_tabs = vec![SavedTabEntry {
            title: "youtube.com".into(),
            url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ&list=PL999".into(),
            media_time_sec: None,
            scroll_y: None,
            group_id: None,
            favicon_url: None,
            pinned: false,
        }];
        store.save_profile().expect("save degraded profile");
    }

    // Corrupt primary tab_titles.json to verify crash-proof .bak recovery
    std::fs::write(test_dir.join("tab_titles.json"), b"{corrupt-json")
        .expect("corrupt primary tab_titles.json");

    {
        let mut recovered =
            RoamingSingularityStore::open_at(test_dir.clone()).expect("reopen store");
        assert_eq!(recovered.profile.saved_tabs.len(), 1);
        assert_eq!(
            recovered.profile.saved_tabs[0].title,
            "Rick Astley - Never Gonna Give You Up - YouTube",
            "boot must enrich placeholder youtube.com title from tab_titles.json"
        );
        assert_eq!(
            recovered.profile.saved_tabs[0].media_time_sec,
            Some(142),
            "boot must restore saved media_time_sec from tab_titles.json"
        );
        assert_eq!(recovered.profile.saved_tabs[0].scroll_y, Some(240));

        // Explicit reset clears media timestamp while keeping title
        assert!(recovered.record_tab_media_progress(yt_watch, 0, 0, true));
        assert_eq!(recovered.lookup_tab_media_time_ms(yt_watch), None);
        assert_eq!(
            recovered.lookup_tab_title(yt_watch),
            Some("Rick Astley - Never Gonna Give You Up - YouTube")
        );

        // Clear browsing data wipes tab_titles.json cleanly
        recovered.clear_tab_metadata().expect("clear tab metadata");
        assert!(!recovered.tab_titles_file_path().exists());
    }

    let _ = std::fs::remove_dir_all(&test_dir);
}

#[test]
fn test_v3053_offline_debug_mode_and_local_tooling_invariants() {
    let main = main_src();
    assert!(main.contains("--debug-offline"));
    assert!(main.contains("--roaming-dir"));
    assert!(main.contains("--cef-log"));
    assert!(main.contains("--help"));
    assert!(main.contains("validate_offline_roaming_dir_arg"));
    assert!(main.contains("bootstrap_missing_cef_runtime"));
    assert!(main.contains("is_smoke_test_cef_allowed"));
    assert!(main.contains("register_default_browser_capabilities"));

    let routes = read_repo_file("src/server/routes.rs");
    assert!(routes.contains("/api/debug/offline-status"));
    assert!(routes.contains("offline_debug_disabled"));
    assert!(routes.contains("crate::offline_debug::is_offline_debug_mode()"));

    let windows_loop = read_repo_file("src/server/windows_loop.rs");
    assert!(windows_loop.contains("crate::offline_debug::cef_log_path_override()"));
    assert!(windows_loop.contains("crate::offline_debug::is_offline_debug_mode()"));

    for rel in [
        "../../scripts/prepare-local-offline.ps1",
        "../../scripts/prepare-local-offline.sh",
        "../../scripts/debug-offline.ps1",
        "../../scripts/debug-offline.sh",
        "../../scripts/offline-test-server.py",
        "../../.agent/LOCAL_OFFLINE_DEBUG.md",
    ] {
        let content = read_workspace_file(rel);
        assert!(!content.trim().is_empty(), "expected non-empty {rel}");
    }

    let lab_py = read_workspace_file("../../scripts/offline-test-server.py");
    assert!(lab_py.contains("LOOPBACK_HOSTS"));
    assert!(lab_py.contains("Refusing non-loopback host"));
    assert!(lab_py.contains("/tone.wav"));
    assert!(lab_py.contains("/audio"));
    assert!(lab_py.contains("/permissions"));
    assert!(lab_py.contains("/forms"));
    assert!(lab_py.contains("/download"));

    let ps_dbg = read_workspace_file("../../scripts/debug-offline.ps1");
    assert!(ps_dbg.contains("--offline"));
    assert!(ps_dbg.contains("no symlinks"));
    assert!(ps_dbg.contains("SINGULARITY_ALLOW_SMOKE_TEST_CEF"));

    let gitignore = read_workspace_file("../../.gitignore");
    assert!(gitignore.contains("/.debug-offline/"));
    assert!(gitignore.contains("/dist/debug-offline/"));
}

#[test]
fn test_package_version_matches_ui_and_crash_report() {
    let expected_tag = format!("v{}", env!("CARGO_PKG_VERSION"));
    assert!(
        SINGULARITY_UI_HTML.contains(&expected_tag),
        "SINGULARITY_UI_HTML must display crate version tag {expected_tag}"
    );
}

#[test]
fn test_v3054_server_popups_white_screen_shutdown_perf_invariants() {
    let http_src = read_repo_file("src/server/http.rs");
    let adblock_src = read_repo_file("src/adblock_cache.rs");
    let crash_src = read_repo_file("src/crash_guard.rs");

    // 1. Loopback keep-alive idle read timeout (2500ms) >= advertised Keep-Alive: timeout=2,
    //    SlowIoThreadPool separation, and HttpThreadPool/SlowIoThreadPool panic log + 500 response.
    assert!(
        http_src.contains("Keep-Alive: timeout=2, max=64")
            && http_src.contains("Duration::from_millis(2500)")
            && http_src.contains("struct SlowIoThreadPool {")
            && http_src.contains("fn is_slow_io_endpoint(path: &str) -> bool")
            && http_src.contains("slow_pool.try_submit(stream, req, guard);")
            && http_src.contains("[singularity-http] request handler panicked:")
            && http_src.contains("[singularity-slow-io] request handler panicked:")
            && http_src.matches("write_panic_500(&mut s);").count() >= 2,
        "http.rs must keep idle timeout >= 2s, isolate slow endpoints onto SlowIoThreadPool, and log + return 500 on worker panics"
    );

    // 2. adblock_cache poison recovery, cosmetic CSS LRU cache, and sync_from_engine
    assert!(
        adblock_src.contains("fn read_rwlock_recover<T>(lock: &RwLock<T>)")
            && adblock_src.contains("fn write_rwlock_recover<T>(lock: &RwLock<T>)")
            && adblock_src.matches("lock.clear_poison();").count() >= 2
            && adblock_src.contains("const MAX_COSMETIC_LRU_ENTRIES: usize = 256;")
            && adblock_src.contains("static COSMETIC_CSS_LRU: OnceLock<Mutex<CosmeticCssLru>>")
            && adblock_src.contains("pub fn sync_from_engine(engine: &UBlockNetworkEngine)"),
        "adblock_cache.rs must recover poisoned RwLocks, cache cosmetic CSS in a bounded LRU, and expose sync_from_engine"
    );

    // 3. crash_guard::record_runtime_diagnostic exists and rotates <= 256 KiB
    assert!(
        crash_src.contains("const MAX_RUNTIME_DIAG_LOG_BYTES: u64 = 256 * 1024;")
            && crash_src.contains("pub fn record_runtime_diagnostic(kind: &str, detail: &str)")
            && crash_src.contains("record_runtime_diagnostic_at(root, kind, detail);")
            && crash_src.contains("runtime-diagnostics.log.1")
            && crash_src.contains("existing_len.saturating_add(line.len() as u64) > MAX_RUNTIME_DIAG_LOG_BYTES"),
        "crash_guard.rs must provide record_runtime_diagnostic with <= 256 KiB rotating log"
    );

    // 4. Version stays synchronized with CARGO_PKG_VERSION
    assert!(SINGULARITY_UI_HTML.contains(&format!("v{}", env!("CARGO_PKG_VERSION"))));
}

#[test]
fn test_v3056_core_rapid_tab_switch_white_screen_and_perf_invariants() {
    let adblock_src = read_repo_file("src/adblock_cache.rs");
    let cef_src = read_repo_file("src/cef_runtime.rs");
    let snap_src = read_repo_file("src/tab_snapshot.rs");

    // 1. adblock_cache::is_cookie_blocking_allow_all() exists and is checked in cookie_access_filter()
    assert!(
        adblock_src.contains("pub(crate) fn is_cookie_blocking_allow_all() -> bool"),
        "adblock_cache.rs must expose pub(crate) fn is_cookie_blocking_allow_all()"
    );
    let cookie_filter_pos = cef_src
        .find("fn cookie_access_filter(")
        .expect("cookie_access_filter in cef_runtime.rs");
    let next_hook_pos = cef_src[cookie_filter_pos..]
        .find("fn on_before_resource_load(")
        .map(|rel| cookie_filter_pos + rel)
        .expect("on_before_resource_load after cookie_access_filter");
    let cookie_filter_fn = &cef_src[cookie_filter_pos..next_hook_pos];
    assert!(
        cookie_filter_fn.contains("crate::adblock_cache::is_cookie_blocking_allow_all()"),
        "cookie_access_filter() must fast-return None via adblock_cache::is_cookie_blocking_allow_all()"
    );

    // 2. Version stays synchronized with CARGO_PKG_VERSION
    assert!(SINGULARITY_UI_HTML.contains(&format!("v{}", env!("CARGO_PKG_VERSION"))));

    // 3. Zero fetch_update in cef_runtime.rs / tab_snapshot.rs (portable compare_exchange_weak)
    assert!(
        !cef_src.contains("fetch_update(") && !cef_src.contains(".fetch_update"),
        "cef_runtime.rs must not use fetch_update; use portable compare_exchange_weak loops"
    );
    assert!(
        !snap_src.contains("fetch_update(") && !snap_src.contains(".fetch_update"),
        "tab_snapshot.rs must not use fetch_update; use portable compare_exchange_weak loops"
    );
    assert!(
        cef_src.contains("compare_exchange_weak("),
        "cef_runtime.rs must use compare_exchange_weak for saturating/bounded atomic updates"
    );
    assert!(
        !snap_src.contains("ESTIMATED_SNAPSHOT_COUNT"),
        "tab_snapshot.rs removed ESTIMATED_SNAPSHOT_COUNT atomic counter cleanly"
    );
}

#[test]
fn test_v3_0_57_wave3_phase2_phase3_invariants() {
    let cef = read_repo_file("src/cef_runtime.rs");
    let routes = read_repo_file("src/server/routes.rs");
    let http = read_repo_file("src/server/http.rs");
    let proxy = read_repo_file("src/server/proxy.rs");
    let favicon = read_repo_file("src/server/favicon.rs");
    let local_media = read_repo_file("src/server/local_media.rs");
    let exts = read_repo_file("src/extensions.rs");
    let flags = read_workspace_file("../singularity-settings-registry/src/flags.rs");

    // 1. Chromium 150 switches, disabled prefix intact, no media-cache-size, guarded forbidden flags
    assert!(
        cef.contains("let mut disable_feats = \"BackForwardCache,FedCm,CalculateNativeWinOcclusion,ViewTransitionDelayUnpauseOnTeardown,")
            && cef.contains("(\"disk-cache-size\", \"2147483647\")")
            && !cef.contains("media-cache-size")
            && cef.contains("if low == \"vulkan\"")
            && cef.contains("key.eq_ignore_ascii_case(\"enable-unsafe-swiftshader\")")
            && cef.contains("root.join(\"ui_cache\")"),
        "cef_runtime.rs must keep disabled prefix, 2 GiB disk-cache-size, zero media-cache-size, guarded forbidden flags, and ui_cache"
    );

    // 2. SkiaGraphite decoupled from Vulkan in flags registry
    let graphite_pos = flags
        .find("\"enable-skia-graphite\"")
        .expect("enable-skia-graphite spec");
    let graphite_chunk = &flags[graphite_pos..(graphite_pos + 320).min(flags.len())];
    assert!(
        graphite_chunk.contains("Some(\"SkiaGraphite\")")
            && !graphite_chunk.contains("Some(\"Vulkan\")")
            && flags.contains("\"enable-vulkan\""),
        "SkiaGraphite flag must be decoupled from Vulkan"
    );

    // 3. Raw _cef_response_filter_t (no wrap_response_filter!) & non-script ShardedStaticAssetCache
    assert!(
        cef.contains("sys::_cef_response_filter_t")
            && !cef.contains("wrap_response_filter!")
            && cef.contains("ShardedStaticAssetCache fast-path (STRICTLY non-script static CDN assets only).")
            && cef.contains("is_cacheable_static_resource_type_and_url(rtype, &url)"),
        "StaticAssetTapFilter must use raw _cef_response_filter_t and ShardedStaticAssetCache must exclude scripts"
    );

    // 4. Server routes, ETag/304, /popover, HttpBody::Secret, IgnoredAny, favicon dedup, preconnect, TTL
    assert!(
        routes.contains("fn compute_asset_etag(")
            && routes.contains("\"304 Not Modified\"")
            && routes.contains("\"/popover\"")
            && cef.contains("\"/popover\"")
            && http.contains("HttpBody::Secret(Zeroizing::new(body))")
            && proxy.contains("serde_json::from_slice::<serde::de::IgnoredAny>(body)")
            && favicon.contains("blobs: HashMap<[u8; 32], (Arc<[u8]>, usize)>")
            && routes.contains("singularity_core::preconnect::extract_preconnect_host(&scrubbed_url)")
            && routes.contains("shell.core.speculation_gate.evaluate_speculation(")
            && local_media.contains("const LOCAL_MEDIA_TTL: Duration = Duration::from_secs(8 * 60);"),
        "Server must maintain ETag/304, /popover, HttpBody::Secret, IgnoredAny, favicon blob dedup, SpeculationPolicyGate preconnect, and 8-min LocalMediaStore TTL"
    );

    // 5. ExtensionStateSummary omits inline icon_data_url while ChromeExtensionInfo retains it
    let summary_pos = exts
        .find("pub struct ExtensionStateSummary {")
        .expect("ExtensionStateSummary");
    let summary_end = exts[summary_pos..].find('}').map(|r| summary_pos + r).unwrap();
    let summary_block = &exts[summary_pos..summary_end];
    let info_pos = exts
        .find("pub struct ChromeExtensionInfo {")
        .expect("ChromeExtensionInfo");
    let info_end = exts[info_pos..].find('}').map(|r| info_pos + r).unwrap();
    let info_block = &exts[info_pos..info_end];
    assert!(
        !summary_block.contains("icon_data_url") && info_block.contains("pub icon_data_url: Option<String>,"),
        "ExtensionStateSummary must omit icon_data_url while ChromeExtensionInfo keeps it"
    );
}

#[test]
fn test_windows_release_ships_chromium_sandbox_bootstrap() {
    let app = read_repo_file("../singularity-app/src/lib.rs");
    assert!(app.contains("pub unsafe extern \"C\" fn RunWinMain("));
    assert!(app.contains("set_bootstrap_sandbox_info(sandbox_info)"));
    assert!(
        app.contains("std::process::exit(code)"),
        "returning to the bootstrap unloads the DLL under running threads and hangs shutdown"
    );

    // Renderers are denied win32k, so mapping the DLL must not pull these in.
    let app_build = read_repo_file("../singularity-app/build.rs");
    for dll in ["libcef.dll", "user32.dll", "gdi32.dll", "shell32.dll"] {
        assert!(app_build.contains(&format!("\"{dll}\"")), "{dll} must be delay-loaded");
    }

    let packaging = read_workspace_file("../../scripts/package-windows-cef.py");
    assert!(packaging.contains("cef_dir / \"bootstrap.exe\""));
    assert!(
        packaging.contains("if name in (\"locales\", \"singularity_app.dll\"):"),
        "the browser DLL must not be bundled twice"
    );

    let release = release_yml_src();
    assert!(release.contains("Sandbox check FAILED: a renderer was started with --no-sandbox!"));
    assert!(!release.contains("SINGULARITY_ALLOW_UNSANDBOXED_RELEASE"));

    let updater = read_repo_file("src/updater.rs");
    assert_eq!(
        updater.matches("singularity.dll").count(),
        2,
        "both uninstall allowlists must remove singularity.dll"
    );
}

#[test]
fn test_closing_last_window_always_wakes_tao_to_exit() {
    let src = read_repo_file("src/server/windows_loop.rs").replace("\r\n", "\n");
    let mut exits = 0;
    for (pos, _) in src.match_indices("drop(cef_guard.take());\n") {
        let after: Vec<&str> = src[pos..].lines().skip(1).take(3).map(str::trim).collect();
        if after[0] != "*control_flow = ControlFlow::Exit;" {
            continue;
        }
        exits += 1;
        assert_eq!(
            after[1..],
            ["loop_exiting = true;", "let _ = proxy.send_event(WinEvent::LoopExitWake);"],
            "without the wake-up the process can stay alive forever after its last window closes"
        );
    }
    assert_eq!(exits, 4, "every path that closes the last window must be covered");
    assert!(src.contains("if loop_exiting && !matches!(event, Event::LoopDestroyed) {"));
}
