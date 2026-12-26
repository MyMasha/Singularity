use singularity_chromium_ffi::{
    scrub_source_buffer, CBrowserViewHandle, CChromiumInitParams,
    ChromiumEngineBridge, HardeningFlags, HardeningPipeline,
};
#[cfg(unix)]
use singularity_chromium_ffi::apply_chromium_telemetry_strip;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "singularity_rt_ffi_{label}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn rt14_03_ffi_view_lifecycle_rejects_double_destroy_use_after_destroy_and_forged_handle() {
    let params = CChromiumInitParams {
        sandbox_level: 4,
        strict_site_isolation: 1,
        v8_sparkplug_enabled: 1,
        v8_maglev_enabled: 1,
        v8_turbofan_enabled: 1,
        v8_jitless_mode: 0,
        webrtc_disable_non_proxied_udp: 1,
        target_frame_rate_hz: 240,
    };
    let bridge = ChromiumEngineBridge::initialize(
        params,
        Vec::new(),
        "rt14_03_session_seed".into(),
    )
    .expect("initialize ChromiumEngineBridge");

    // 1. Forged handle that was never spawned must be rejected for all lifecycle operations.
    let forged = CBrowserViewHandle {
        view_id: 987_654_321,
        os_process_id: 42_424,
    };
    assert!(
        !bridge.freeze_view(forged),
        "RT14-03: freeze_view must reject forged handle"
    );
    assert!(
        !bridge.resume_view(forged),
        "RT14-03: resume_view must reject forged handle"
    );
    assert!(
        !bridge.destroy_view(forged),
        "RT14-03: destroy_view must reject forged handle"
    );

    // 2. Spawn a real view, destroy it once, then verify double-destroy and use-after-destroy fail.
    let handle = bridge
        .spawn_isolated_view("https://example.org", "example.org")
        .expect("spawn isolated view");
    assert!(bridge.freeze_view(handle));
    assert!(bridge.resume_view(handle));
    assert!(bridge.destroy_view(handle));

    assert!(
        !bridge.destroy_view(handle),
        "RT14-03: double destroy_view on already-destroyed handle must return false"
    );
    assert!(
        !bridge.freeze_view(handle),
        "RT14-03: use-after-destroy freeze_view must return false"
    );
    assert!(
        !bridge.resume_view(handle),
        "RT14-03: use-after-destroy resume_view must return false"
    );
}

#[test]
fn rt14_11_strict_site_isolation_flag_emits_site_per_process() {
    let pipeline = HardeningPipeline::mullvad_default();

    let strict_ctx = pipeline.evaluate(HardeningFlags::STRICT_SITE_ISOLATION);
    assert!(
        strict_ctx
            .cli_switches
            .iter()
            .any(|s| s == "--site-per-process"),
        "RT14-11: STRICT_SITE_ISOLATION must emit --site-per-process, got {:?}",
        strict_ctx.cli_switches
    );

    let default_ctx = pipeline.evaluate(HardeningFlags::mullvad_default());
    assert!(
        default_ctx
            .cli_switches
            .iter()
            .any(|s| s == "--site-per-process"),
        "RT14-11: mullvad_default() includes STRICT_SITE_ISOLATION and must emit --site-per-process"
    );

    let empty_ctx = pipeline.evaluate(HardeningFlags::empty());
    assert!(
        !empty_ctx
            .cli_switches
            .iter()
            .any(|s| s == "--site-per-process"),
        "empty HardeningFlags must not emit --site-per-process"
    );
}

#[test]
fn rt18_06_scrub_source_buffer_enforces_hostname_boundaries() {
    let benign_tld = r#"const char kApi[] = "https://update.googleapis.company/v1";"#;
    let (scrubbed_tld, count_tld) = scrub_source_buffer(benign_tld);
    assert_eq!(
        count_tld, 0,
        "RT18-06: must not match 'update.googleapis.com' prefix inside 'update.googleapis.company' (scrubbed={scrubbed_tld})"
    );
    assert_eq!(scrubbed_tld, benign_tld);

    let benign_prefix = r#"const char kOther[] = "https://myupdate.googleapis.com/v1";"#;
    let (scrubbed_prefix, count_prefix) = scrub_source_buffer(benign_prefix);
    assert_eq!(
        count_prefix, 0,
        "RT18-06: must not match inside 'myupdate.googleapis.com' (scrubbed={scrubbed_prefix})"
    );
    assert_eq!(scrubbed_prefix, benign_prefix);

    let real_telemetry = r#"const char kReal[] = "https://update.googleapis.com/service/update2";"#;
    let (scrubbed_real, count_real) = scrub_source_buffer(real_telemetry);
    assert_eq!(count_real, 1);
    assert!(scrubbed_real.contains("0.0.0.0.invalid"));
}

#[cfg(unix)]
#[test]
fn rt18_07_atomic_write_bytes_preserves_executable_mode_on_py() {
    use std::os::unix::fs::PermissionsExt;

    let root = unique_temp_dir("rt18_07_py_mode");
    let py_path = root.join("google_apis/fetch_telemetry.py");
    fs::create_dir_all(py_path.parent().expect("parent")).expect("mkdir google_apis");
    fs::write(
        &py_path,
        "#!/usr/bin/env python3\nURL = 'https://update.googleapis.com/v1'\n",
    )
    .expect("write py script");
    fs::set_permissions(&py_path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");

    let report = apply_chromium_telemetry_strip(&root).expect("apply telemetry strip");
    assert_eq!(report.urls_neutered, 1, "expected telemetry URL to be scrubbed");

    let mode_after = fs::metadata(&py_path)
        .expect("stat scrubbed py script")
        .permissions()
        .mode()
        & 0o777;
    let _ = fs::remove_dir_all(&root);

    assert_eq!(
        mode_after, 0o755,
        "RT18-07: atomic_write_bytes must preserve 0755 executable mode on scrubbed .py script, got {:04o}",
        mode_after
    );
}
