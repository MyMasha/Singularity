//! The BETA must stay apart from stable and must only show options that do something.

use singularity_settings_registry::{FlagsStore, MEDIA_DIAGNOSTICS_FLAG};

fn read(path: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .replace("\r\n", "\n")
}

fn beta_option_ids() -> Vec<String> {
    let app = read("assets/ui/app.js");
    let list = app.split("const BETA_OPTIONS = [").nth(1).expect("BETA_OPTIONS");
    let list = list.split("\n    ];").next().expect("end of BETA_OPTIONS");
    list.lines()
        .filter_map(|line| line.trim().strip_prefix("[\""))
        .filter_map(|line| line.split('"').next())
        .map(str::to_string)
        .collect()
}

#[test]
fn every_beta_option_changes_something() {
    let ids = beta_option_ids();
    assert!(ids.len() >= 5, "{ids:?}");
    for id in &ids {
        let mut store = FlagsStore::new();
        let options = store.get(id).unwrap_or_else(|| panic!("unknown flag {id}")).options.len();
        if id == MEDIA_DIAGNOSTICS_FLAG {
            continue;
        }
        for index in 1..options {
            store.set_flag(id, index).expect("valid choice");
            let (on, off, switches) = store.compile_chromium_args();
            assert!(
                !(on.is_empty() && off.is_empty() && switches.is_empty()),
                "{id} choice {index} does nothing"
            );
        }
        // The engine setup silently drops these, so offering them would be a lie.
        assert!(!["enable-vulkan", "enable-zero-copy", "back-forward-cache"].contains(&id.as_str()));
    }
}

#[test]
fn media_diagnostics_option_is_read_and_never_logs_addresses() {
    let mut store = FlagsStore::new();
    assert!(!store.is_enabled(MEDIA_DIAGNOSTICS_FLAG));
    store.set_flag(MEDIA_DIAGNOSTICS_FLAG, 1).unwrap();
    assert!(store.is_enabled(MEDIA_DIAGNOSTICS_FLAG));
    store.set_flag(MEDIA_DIAGNOSTICS_FLAG, 2).unwrap();
    assert!(!store.is_enabled(MEDIA_DIAGNOSTICS_FLAG));

    let cef = read("src/cef_runtime.rs");
    assert!(cef.contains("store.is_enabled(singularity_settings_registry::MEDIA_DIAGNOSTICS_FLAG)"));
    let log = cef.split("\"xhr_http_error\"").nth(1).expect("diagnostic");
    assert!(log[..120].contains("status={status} host={host}"));
}

#[test]
fn machine_wide_names_come_from_the_channel() {
    for (path, forbidden) in [
        ("src/roaming_store/mod.rs", ".join(\".singularity\")"),
        ("src/updater.rs", ".join(\".singularity\")"),
        ("src/updater.rs", "Singularity.lnk"),
        ("src/updater.rs", "Uninstall\\\\Singularity"),
        ("../singularity-installer/src/main.rs", ".join(\".singularity\")"),
        ("../singularity-installer/src/main.rs", "Singularity.lnk"),
        ("../singularity-installer/src/main.rs", "to_wide(path)"),
        ("src/default_browser.rs", "to_wide(tree)"),
    ] {
        assert!(!read(path).contains(forbidden), "{path} still hard-codes {forbidden}");
    }
    let release = read("../../.github/workflows/release.yml");
    assert!(release.contains("--prerelease --latest=false"));
}

#[test]
fn restart_is_only_asked_for_changes_made_since_startup() {
    // CI runners have no OS keyring; the profile below is a throwaway.
    std::env::set_var("SINGULARITY_ALLOW_LOCAL_KEYFILE_FALLBACK", "1");
    let dir = std::env::temp_dir().join(format!("sg_beta_flags_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let toml = format!("version = \"1.0.0\"\n\n[overrides]\n{MEDIA_DIAGNOSTICS_FLAG} = 1\n");
    std::fs::write(dir.join("flags.toml"), toml).unwrap();
    let mut shell = singularity_ui::SingularityBrowserShell::launch_at_dir(dir.clone()).unwrap();
    assert!(shell.flags.is_enabled(MEDIA_DIAGNOSTICS_FLAG));
    assert!(!shell.flags.has_pending_restart());
    shell.flags.set_flag("prerender2", 2).unwrap();
    assert!(shell.flags.has_pending_restart());
    drop(shell);
    let _ = std::fs::remove_dir_all(dir);
}
