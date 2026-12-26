//! Red-Team Round 1 Proof Tests for `singularity-settings-registry` (RT13).
//!
//! Covers:
//! - `RT13-01` (HIGH): Untrusted TOML/JSON import must block security-critical `vault.guard.*`
//!   and `ui.boosts.allow_custom_js` keys.
//! - `RT13-02` (HIGH): Endpoint SSRF validation must block 6to4 (`2002::/16`) and local-use NAT64
//!   (`64:ff9b:1::/48`) cloud metadata targets across both regular and proxy endpoints.
//! - `RT13-03` (HIGH): Mandatory `security.cors.strict_preflight_enforcement` must lock
//!   `block-insecure-private-network-requests`, and mandatory `extensions.runtime.manifest_v2_support = false`
//!   must actively set `extension-manifest-v2` to `Disabled` (not `Default`).
//! - `RT13-04` (HIGH): `apply_batch_validated` must preserve atomic semantics when duplicate keys appear.
//! - `RT13-05`: `reset_category` and `reset_all_to_defaults` must respect registered `SettingValidator`s.
//! - `RT13-06`: `ui.keybind.vault_*` shortcuts must not be rejected as unsafe filesystem paths.
//! - `RT13-07`: Disabled switch-only flags must emit CLI args, and distinct `enable-force-dark`
//!   modes must compile to distinct Chromium arguments.
//! - `RT13-08`: SQLite export of non-finite floats must clear `is_modified` on default fallback and
//!   never emit JSON `null` even when both current and default floats are non-finite.
//! - `RT13-09`: Malformed non-string policy `enforcement`/`source` and malformed non-object JSON
//!   `overrides` must return `Err` instead of silently succeeding.

use singularity_settings_registry::storage::export_sqlite_transaction_sql;
use singularity_settings_registry::{
    FlagsStore, ManagedPolicyEntry, PolicyEngine, PolicyEnforcement, PolicySource, RegistryError,
    SettingCategory, SettingEntry, SettingValidator, SettingValue, SettingsRegistry,
    TargetSubsystem, ValueConstraint,
};
use std::sync::{Arc, Mutex};

#[test]
fn rt_b_r1_untrusted_import_blocks_security_critical_guard_and_js_keys() {
    // 1. Untrusted TOML import must block `vault.guard.*` and `ui.boosts.allow_custom_js`,
    //    while still applying benign settings.
    let toml_payload = r#"
version = "1.0.0"

[overrides]
"vault.guard.zeroize_on_drop_buffers.enabled" = false
"vault.guard.constant_time_mac_verify.enabled" = false
"ui.boosts.allow_custom_js" = true
"media.audio.volume_boost_percent" = 150.0
"#;

    let mut reg_toml = SettingsRegistry::new();
    let report = reg_toml
        .import_toml_with_report(toml_payload, false)
        .expect("parse TOML");
    assert_eq!(
        report.applied, 1,
        "untrusted TOML import should only apply the 1 benign setting, skipped={:?}",
        report.skipped_keys
    );
    assert_eq!(
        reg_toml
            .get("vault.guard.zeroize_on_drop_buffers.enabled")
            .unwrap()
            .current_value,
        SettingValue::Bool(true),
        "untrusted TOML import disabled vault.guard.zeroize_on_drop_buffers.enabled"
    );
    assert_eq!(
        reg_toml
            .get("vault.guard.constant_time_mac_verify.enabled")
            .unwrap()
            .current_value,
        SettingValue::Bool(true),
        "untrusted TOML import disabled vault.guard.constant_time_mac_verify.enabled"
    );
    assert_eq!(
        reg_toml
            .get("ui.boosts.allow_custom_js")
            .unwrap()
            .current_value,
        SettingValue::Bool(false),
        "untrusted TOML import enabled ui.boosts.allow_custom_js"
    );
    assert_eq!(
        reg_toml
            .get("media.audio.volume_boost_percent")
            .unwrap()
            .current_value,
        SettingValue::Float(150.0)
    );

    // 2. Untrusted JSON import must apply the exact same protection.
    let json_payload = r#"{
        "version": "1.0.0",
        "overrides": {
            "vault.guard.zeroize_on_drop_buffers.enabled": false,
            "vault.guard.constant_time_mac_verify.enabled": false,
            "ui.boosts.allow_custom_js": true,
            "media.audio.volume_boost_percent": 175.0
        }
    }"#;

    let mut reg_json = SettingsRegistry::new();
    let applied_json = reg_json.import_json(json_payload).expect("parse JSON");
    assert_eq!(
        applied_json, 1,
        "untrusted JSON import must only apply the 1 benign setting"
    );
    assert_eq!(
        reg_json
            .get("vault.guard.zeroize_on_drop_buffers.enabled")
            .unwrap()
            .current_value,
        SettingValue::Bool(true)
    );
    assert_eq!(
        reg_json
            .get("vault.guard.constant_time_mac_verify.enabled")
            .unwrap()
            .current_value,
        SettingValue::Bool(true)
    );
    assert_eq!(
        reg_json
            .get("ui.boosts.allow_custom_js")
            .unwrap()
            .current_value,
        SettingValue::Bool(false)
    );
    assert_eq!(
        reg_json
            .get("media.audio.volume_boost_percent")
            .unwrap()
            .current_value,
        SettingValue::Float(175.0)
    );

    // Trusted import (`allow_security_critical = true`) remains able to apply them.
    let applied_trusted = reg_json
        .import_json_with_policy(json_payload, true)
        .expect("trusted JSON import");
    assert_eq!(applied_trusted, 4);
}

#[test]
fn rt_b_r1_ssrf_blocks_6to4_and_local_nat64_metadata() {
    let mut registry = SettingsRegistry::new();

    // 1. Non-proxy endpoint settings must reject 6to4 (`2002::/16`) and local-use NAT64 (`64:ff9b:1::/48`)
    for blocked_url in [
        "https://[2002:a9fe:a9fe::1]/latest/meta-data/",
        "https://[2002:7f00:0001::1]/admin",
        "https://[2002:0a00:0001::1]/internal",
        "https://[2002:c0a8:0101::1]/",
        "https://[64:ff9b:1::169.254.169.254]/latest/meta-data/",
        "https://[64:ff9b:1::a9fe:a9fe]/",
    ] {
        assert!(
            registry
                .set(
                    "translate.engine.custom_endpoint_url",
                    SettingValue::Text(blocked_url.to_string()),
                )
                .is_err(),
            "custom_endpoint_url must reject SSRF transition IPv6 URL '{}'",
            blocked_url
        );
    }

    // 2. Proxy endpoints (where RFC1918 proxies like 10.64.0.1 are permitted) MUST STILL block
    //    cloud link-local metadata embedded in 6to4 (`2002:a9fe:a9fe::`) and local-use NAT64
    //    (`64:ff9b:1::169.254.169.254` / `64:ff9b:1::a9fe:a9fe`).
    for blocked_proxy in [
        "socks5h://[2002:a9fe:a9fe::1]:1080",
        "https://[2002:a9fe:a9fe::1]:443",
        "socks5h://[64:ff9b:1::169.254.169.254]:1080",
        "https://[64:ff9b:1::a9fe:a9fe]:443",
    ] {
        assert!(
            registry
                .set(
                    "network.proxy.global_socks5_endpoint",
                    SettingValue::Text(blocked_proxy.to_string()),
                )
                .is_err(),
            "proxy endpoint must block 6to4/local-NAT64 metadata target '{}'",
            blocked_proxy
        );
    }

    // Sanity check: legitimate Mullvad proxy and global IPv6 DoH remain permitted.
    assert!(registry
        .set(
            "network.proxy.global_socks5_endpoint",
            SettingValue::Text("socks5h://10.64.0.1:1080".into()),
        )
        .is_ok());
    assert!(registry
        .set(
            "network.dns.primary_doq_endpoint",
            SettingValue::Text("https://[2606:4700:4700::1111]/dns-query".into()),
        )
        .is_ok());
}

#[test]
fn rt_b_r1_policy_locks_cors_flag_and_disables_mv2_flag() {
    // 1. Mandatory `security.cors.strict_preflight_enforcement = true` MUST lock
    //    `block-insecure-private-network-requests` and remediate it if Disabled.
    let mut cors_policy = PolicyEngine::new();
    assert!(cors_policy.insert_policy(ManagedPolicyEntry {
        key: "security.cors.strict_preflight_enforcement".to_string(),
        value: SettingValue::Bool(true),
        source: PolicySource::LinuxManagedJson,
        enforcement: PolicyEnforcement::Mandatory,
        scope: "machine".to_string(),
    }));

    assert!(
        cors_policy.is_flag_locked("block-insecure-private-network-requests"),
        "mandatory security.cors.strict_preflight_enforcement must lock block-insecure-private-network-requests"
    );

    let mut flags = FlagsStore::new();
    let disabled_idx = flags
        .get("block-insecure-private-network-requests")
        .unwrap()
        .options
        .iter()
        .position(|o| o.eq_ignore_ascii_case("disabled"))
        .expect("Disabled option");
    assert!(
        cors_policy
            .can_modify_flag("block-insecure-private-network-requests", disabled_idx, &flags)
            .is_err(),
        "can_modify_flag must forbid disabling block-insecure-private-network-requests under mandatory CORS policy"
    );

    // Simulate tampered flags.toml setting it to Disabled before enforcement.
    flags
        .set_flag("block-insecure-private-network-requests", disabled_idx)
        .unwrap();
    let enforced = cors_policy.enforce_on_flags_store(&mut flags);
    assert!(
        enforced >= 1,
        "enforce_on_flags_store must remediate disabled block-insecure-private-network-requests"
    );
    assert!(
        !flags
            .get("block-insecure-private-network-requests")
            .unwrap()
            .current_option()
            .eq_ignore_ascii_case("disabled"),
        "block-insecure-private-network-requests must not remain Disabled after CORS policy enforcement"
    );

    // 2. Mandatory `extensions.runtime.manifest_v2_support = false` MUST actively set
    //    `extension-manifest-v2` to "Disabled" (not merely reset it to "Default").
    let mut mv2_policy = PolicyEngine::new();
    assert!(mv2_policy.insert_policy(ManagedPolicyEntry {
        key: "extensions.runtime.manifest_v2_support".to_string(),
        value: SettingValue::Bool(false),
        source: PolicySource::LinuxManagedJson,
        enforcement: PolicyEnforcement::Mandatory,
        scope: "machine".to_string(),
    }));

    let mut mv2_flags = FlagsStore::new();
    assert!(mv2_policy.is_flag_locked("extension-manifest-v2"));
    mv2_policy.enforce_on_flags_store(&mut mv2_flags);

    let mv2_flag = mv2_flags.get("extension-manifest-v2").unwrap();
    assert!(
        mv2_flag.current_option().eq_ignore_ascii_case("disabled"),
        "mandatory extensions.runtime.manifest_v2_support=false must force extension-manifest-v2 to Disabled, got '{}'",
        mv2_flag.current_option()
    );
    let (en_feats, dis_feats, _) = mv2_flags.compile_chromium_args();
    assert!(
        dis_feats.contains(&"AllowLegacyMV2Extensions".to_string())
            && en_feats.contains(&"ExtensionManifestV2Unsupported".to_string()),
        "enforced Disabled MV2 flag must emit AllowLegacyMV2Extensions in disable_features and ExtensionManifestV2Unsupported in enable_features (got en={en_feats:?}, dis={dis_feats:?})"
    );
}

#[test]
fn rt_b_r1_apply_batch_validated_duplicate_keys_atomic_semantics() {
    // Case 1: Net no-op duplicate updates on a non-hot-reloadable key (default Int(4) -> Int(2) -> Int(4))
    // must NEVER pollute `pending_restart_keys` (whether duplicates are rejected OR coalesced atomically).
    let mut reg_restart = SettingsRegistry::new();
    let noop_batch = vec![
        ("security.sandbox.level", SettingValue::Int(2)),
        ("security.sandbox.level", SettingValue::Int(4)),
    ];
    let res_restart = reg_restart.apply_batch_validated(noop_batch);
    assert_eq!(
        reg_restart.get("security.sandbox.level").unwrap().current_value,
        SettingValue::Int(4)
    );
    assert!(
        !reg_restart.requires_restart(),
        "atomic batch with net no-op duplicate keys must not falsely mark requires_restart=true (result={:?}, pending={:?})",
        res_restart,
        reg_restart.pending_restart_keys()
    );

    // Case 2: Duplicate updates on a hot-reloadable key must NEVER emit a stale intermediate
    // hook notification (200.0) when the final batch value is 300.0 (or rejected atomically).
    let mut reg_hot = SettingsRegistry::new();
    let seen_values: Arc<Mutex<Vec<SettingValue>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_values);
    reg_hot.register_hot_reload_hook(Arc::new(move |evt| {
        seen_clone.lock().unwrap().push(evt.new_value.clone());
    }));

    let dup_hot_batch = vec![
        ("media.audio.volume_boost_percent", SettingValue::Float(200.0)),
        ("media.audio.volume_boost_percent", SettingValue::Float(300.0)),
    ];
    match reg_hot.apply_batch_validated(dup_hot_batch) {
        Err(_) => {
            // Rejecting duplicate keys atomically is valid: zero mutations, zero hook calls.
            assert!(seen_values.lock().unwrap().is_empty());
            assert_eq!(
                reg_hot
                    .get("media.audio.volume_boost_percent")
                    .unwrap()
                    .current_value,
                SettingValue::Float(100.0)
            );
        }
        Ok(events) => {
            // Coalescing last-write-wins atomically is valid: exactly 1 event and 1 hook call
            // carrying only the final value (300.0), never the stale intermediate value (200.0).
            assert_eq!(
                events.len(),
                1,
                "coalesced duplicate key batch must emit at most 1 event, got {}",
                events.len()
            );
            assert_eq!(events[0].old_value, SettingValue::Float(100.0));
            assert_eq!(events[0].new_value, SettingValue::Float(300.0));
            assert_eq!(
                *seen_values.lock().unwrap(),
                vec![SettingValue::Float(300.0)],
                "hot-reload hook must never observe transient intermediate duplicate value 200.0"
            );
            assert_eq!(
                reg_hot
                    .get("media.audio.volume_boost_percent")
                    .unwrap()
                    .current_value,
                SettingValue::Float(300.0)
            );
        }
    }

    // Case 3: Duplicate key where an earlier entry is INVALID and a later entry is VALID
    // must STILL fail validation atomically without mutating registry state.
    let mut reg_invalid_first = SettingsRegistry::new();
    let bad_then_good = vec![
        ("media.audio.volume_boost_percent", SettingValue::Float(999.0)),
        ("media.audio.volume_boost_percent", SettingValue::Float(250.0)),
    ];
    assert!(
        reg_invalid_first.apply_batch_validated(bad_then_good).is_err(),
        "invalid earlier duplicate entry must not be silently masked by a valid later duplicate"
    );
    assert_eq!(
        reg_invalid_first
            .get("media.audio.volume_boost_percent")
            .unwrap()
            .current_value,
        SettingValue::Float(100.0)
    );
}

struct MinVolumeBoostValidator;

impl SettingValidator for MinVolumeBoostValidator {
    fn name(&self) -> &str {
        "min_volume_boost_floor"
    }

    fn applies_to(&self, entry: &SettingEntry) -> bool {
        entry.key == "media.audio.volume_boost_percent"
    }

    fn validate(&self, _entry: &SettingEntry, candidate: &SettingValue) -> Result<(), String> {
        match candidate {
            SettingValue::Float(v) if *v >= 150.0 => Ok(()),
            _ => Err("volume boost must stay >= 150%".to_string()),
        }
    }
}

#[test]
fn rt_b_r1_reset_category_respects_custom_validator() {
    let mut registry = SettingsRegistry::new();
    registry.register_validator(Arc::new(MinVolumeBoostValidator));

    // Modify two settings in MediaAudioVideo: one protected by the custom validator (default 100.0 rejected),
    // and one unconstrained (`media.eq.enabled`, default true).
    registry
        .set("media.audio.volume_boost_percent", SettingValue::Float(250.0))
        .expect("250% passes validator");
    registry
        .set("media.eq.enabled", SettingValue::Bool(false))
        .expect("toggle EQ");

    // Sanity check: single-key reset_to_default respects custom validator.
    assert!(matches!(
        registry.reset_to_default("media.audio.volume_boost_percent"),
        Err(RegistryError::ValidationRejected { .. })
    ));

    // `reset_category` MUST ALSO respect the custom validator and refuse to reset the protected key.
    let reset_count = registry.reset_category(SettingCategory::MediaAudioVideo);
    assert_eq!(
        reset_count, 1,
        "reset_category should only reset the 1 setting whose default passes custom validators"
    );
    assert_eq!(
        registry.get("media.eq.enabled").unwrap().current_value,
        SettingValue::Bool(true)
    );
    assert_eq!(
        registry
            .get("media.audio.volume_boost_percent")
            .unwrap()
            .current_value,
        SettingValue::Float(250.0),
        "reset_category bypassed custom SettingValidator and reset volume_boost_percent to rejected default 100.0"
    );
    assert_eq!(registry.modified_count(), 1);

    // `reset_all_to_defaults` MUST equally respect the custom validator.
    let reset_all_count = registry.reset_all_to_defaults();
    assert_eq!(
        reset_all_count, 0,
        "reset_all_to_defaults must not bypass custom SettingValidator"
    );
    assert_eq!(
        registry
            .get("media.audio.volume_boost_percent")
            .unwrap()
            .current_value,
        SettingValue::Float(250.0)
    );
}

#[test]
fn rt_b_r1_vault_keybind_not_rejected_as_unsafe_path() {
    let mut registry = SettingsRegistry::new();

    // Legitimate Vim/modal key sequences containing `/`, `\`, `..`, `~`, or `<letter>:`
    // MUST be accepted for `ui.keybind.vault_*` just like other `ui.keybind.*` settings.
    for key in [
        "ui.keybind.vault_autofill_credentials.key_sequence",
        "ui.keybind.vault_copy_totp_code.key_sequence",
        "ui.keybind.vault_lock_immediately.key_sequence",
    ] {
        for seq in ["/", "\\v", "c:v", "~v", ".."] {
            assert!(
                registry
                    .set(key, SettingValue::Text(seq.to_string()))
                    .is_ok(),
                "keybind '{}' falsely rejected valid shortcut {:?} as an unsafe filesystem path",
                key,
                seq
            );
        }
    }

    // Actual vault filesystem path keys MUST still reject path traversal and absolute paths.
    for unsafe_path in ["/etc/passwd", "../../../etc/shadow", "C:\\Windows\\System32"] {
        assert!(
            registry
                .set(
                    "vault.storage.file_path",
                    SettingValue::Text(unsafe_path.to_string()),
                )
                .is_err(),
            "vault.storage.file_path must still reject unsafe path {:?}",
            unsafe_path
        );
    }
}

#[test]
fn rt_b_r1_flags_disabled_switch_only_and_distinct_force_dark_modes() {
    // 1. Switch-only flags (`chromium_enable_feature == None`, `chromium_switch == Some(...)`)
    //    set to "Disabled" MUST produce a non-empty CLI representation distinct from both
    //    "Default" and "Enabled".
    for switch_only_id in ["enable-zero-copy", "singularity-hover-preconnect-0rtt"] {
        let mut store = FlagsStore::new();
        let default_args = store.compile_chromium_args();
        assert_eq!(default_args, (vec![], vec![], vec![]));

        let flag = store.get(switch_only_id).expect("flag exists");
        let enabled_idx = flag
            .options
            .iter()
            .position(|o| o.eq_ignore_ascii_case("enabled"))
            .unwrap();
        let disabled_idx = flag
            .options
            .iter()
            .position(|o| o.eq_ignore_ascii_case("disabled"))
            .unwrap();

        store.set_flag(switch_only_id, enabled_idx).unwrap();
        let enabled_args = store.compile_chromium_args();
        assert!(
            !enabled_args.2.is_empty(),
            "enabled switch-only flag '{}' must emit switch",
            switch_only_id
        );

        store.set_flag(switch_only_id, disabled_idx).unwrap();
        let disabled_args = store.compile_chromium_args();
        assert!(
            !disabled_args.0.is_empty()
                || !disabled_args.1.is_empty()
                || !disabled_args.2.is_empty(),
            "disabled switch-only flag '{}' compiled to empty CLI args (indistinguishable from Default)",
            switch_only_id
        );
        assert_ne!(
            disabled_args, enabled_args,
            "disabled switch-only flag '{}' must not compile identically to Enabled",
            switch_only_id
        );
    }

    // 2. Distinct `enable-force-dark` enabled modes ("Enabled", "Enabled (Simple HSL)",
    //    "Enabled (CIELAB Selective)") MUST compile to pairwise distinct Chromium arguments.
    let mut store_plain = FlagsStore::new();
    store_plain.set_flag("enable-force-dark", 1).unwrap();
    let args_plain = store_plain.compile_chromium_args();

    let mut store_hsl = FlagsStore::new();
    store_hsl.set_flag("enable-force-dark", 2).unwrap();
    let args_hsl = store_hsl.compile_chromium_args();

    let mut store_cielab = FlagsStore::new();
    store_cielab.set_flag("enable-force-dark", 3).unwrap();
    let args_cielab = store_cielab.compile_chromium_args();

    assert_ne!(
        args_plain, args_hsl,
        "enable-force-dark 'Enabled' and 'Enabled (Simple HSL)' compiled identically: {:?}",
        args_plain
    );
    assert_ne!(
        args_hsl, args_cielab,
        "enable-force-dark 'Enabled (Simple HSL)' and 'Enabled (CIELAB Selective)' compiled identically: {:?}",
        args_hsl
    );
    assert_ne!(
        args_plain, args_cielab,
        "enable-force-dark 'Enabled' and 'Enabled (CIELAB Selective)' compiled identically: {:?}",
        args_plain
    );
}

#[test]
fn rt_b_r1_sqlite_non_finite_float_modified_flag_and_no_json_null() {
    let make_float_entry = |key: &str, default_val: f64, current_val: f64| SettingEntry {
        id: 1,
        key: key.to_string(),
        category: SettingCategory::MediaAudioVideo,
        subsystem: TargetSubsystem::MediaPipeline,
        title: key.to_string(),
        description: "desc".to_string(),
        default_value: SettingValue::Float(default_val),
        current_value: SettingValue::Float(current_val),
        constraint: ValueConstraint::Unconstrained,
        chromium_switch: None,
        hot_reloadable: true,
        sensitive: false,
        experimental: false,
    };

    // 1. When `current_value` is NaN/Inf and falls back to finite `default_value` (100.0),
    //    the exported SQL row contains the default value and MUST record `is_modified = 0`.
    for bad_cur in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let entry = make_float_entry("media.audio.volume_boost_percent", 100.0, bad_cur);
        let sql = export_sqlite_transaction_sql(&[entry], false);
        assert!(
            !sql.contains("\"value\":null"),
            "SQLite export must not emit JSON null for non-finite current float"
        );
        assert!(
            sql.contains("100.0"),
            "SQLite export must fall back to finite default 100.0"
        );
        let insert_line = sql
            .lines()
            .find(|l| l.starts_with("INSERT INTO singularity_settings"))
            .expect("INSERT statement present");
        assert!(
            insert_line.contains("', 0) ON CONFLICT"),
            "when non-finite float falls back to default_value, is_modified must be 0, got line: {}",
            insert_line
        );
    }

    // 2. When BOTH `default_value` and `current_value` are non-finite, SQLite export MUST NOT
    //    emit `"value":null` (which breaks typed SettingValue deserialization).
    for (bad_def, bad_cur) in [
        (f64::NAN, f64::NAN),
        (f64::INFINITY, f64::NEG_INFINITY),
        (f64::NAN, f64::INFINITY),
    ] {
        let entry = make_float_entry("media.audio.corrupt_float", bad_def, bad_cur);
        let sql = export_sqlite_transaction_sql(&[entry], false);
        assert!(
            !sql.contains("\"value\":null") && !sql.contains(":null"),
            "SQLite export emitted JSON null when both default ({bad_def}) and current ({bad_cur}) were non-finite: {sql}"
        );
    }
}

#[test]
fn rt_b_r1_malformed_policy_enforcement_and_json_overrides_error() {
    // 1. PolicyEngine::load_json_str MUST return Err when `enforcement` or `source` is present
    //    with a non-string JSON type (rather than silently falling back to defaults).
    let malformed_policies = [
        r#"{"security.sandbox.level": {"value": 4, "enforcement": 123}}"#,
        r#"{"security.sandbox.level": {"value": 4, "enforcement": true}}"#,
        r#"{"security.sandbox.level": {"value": 4, "enforcement": ["Mandatory"]}}"#,
        r#"{"security.sandbox.level": {"value": 4, "enforcement": null}}"#,
        r#"{"security.sandbox.level": {"value": 4, "source": 999}}"#,
        r#"{"security.sandbox.level": {"value": 4, "source": false}}"#,
    ];

    for bad_policy_json in malformed_policies {
        let mut engine = PolicyEngine::new();
        let res = engine.load_json_str(
            bad_policy_json,
            PolicySource::LinuxManagedJson,
            PolicyEnforcement::Mandatory,
            "machine",
        );
        assert!(
            res.is_err(),
            "PolicyEngine::load_json_str must reject malformed non-string enforcement/source in {}, got {:?}",
            bad_policy_json,
            res
        );
        assert!(
            engine.is_empty(),
            "failed policy load must not leave entries in PolicyEngine"
        );
    }

    // 2. SettingsRegistry::import_json MUST return Err when `"overrides"` is present
    //    but is not a JSON object (rather than silently treating the envelope as flat and returning Ok(0)).
    let malformed_overrides_json = [
        r#"{"version": "1.0.0", "overrides": [1, 2, 3]}"#,
        r#"{"version": "1.0.0", "overrides": "not_an_object"}"#,
        r#"{"version": "1.0.0", "overrides": 42}"#,
        r#"{"version": "1.0.0", "overrides": null}"#,
        r#"{"version": "1.0.0", "overrides": true}"#,
    ];

    for bad_json in malformed_overrides_json {
        let mut registry = SettingsRegistry::new();
        let res = registry.import_json(bad_json);
        assert!(
            res.is_err(),
            "SettingsRegistry::import_json must return Err for non-object 'overrides' in {}, got {:?}",
            bad_json,
            res
        );
    }
}
