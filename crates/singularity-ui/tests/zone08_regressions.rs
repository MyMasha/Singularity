//! Regression tests for Zone 08 bug fixes (shell, crash_guard, default_browser, extensions, updater).

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use rand_core::{OsRng, RngCore};
use singularity_ui::{crash_guard, default_browser, extensions, shell};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let dir = std::env::temp_dir().join(format!(
        "{}_{}_{}",
        prefix,
        std::process::id(),
        hex::encode(rnd)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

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
    let updater_src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/updater.rs"),
    )
    .expect("read src/updater.rs");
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
