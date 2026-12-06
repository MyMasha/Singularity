//! Regression tests for Zone 09 (`crates/singularity-ui/src/server/**`).

use singularity_ui::server::{
    classify_url_security, extract_protocol_request_origin, is_external_protocol_allowed_for_origin,
    parse_http_url_authority, remember_external_protocol_for_origin, validate_safe_save_output_path,
};
use std::path::Path;

fn read_crate_file(rel: &str) -> String {
    let full = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", full.display(), e))
        .replace("\r\n", "\n")
}

#[test]
fn test_zone09_uppercase_http_schemes_authority_security_and_protocol_origin() {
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
fn test_zone09_windows_lifecycle_and_path_normalization_invariants() {
    let mod_src = read_crate_file("src/server/mod.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let win32_src = read_crate_file("src/server/win32_native.rs");

    // 1. LocalPathTarget::OutputFile normalizes Windows verbatim local-drive prefix \\?\
    let out_start = mod_src
        .find("LocalPathTarget::OutputFile =>")
        .expect("OutputFile branch");
    let out_body = &mod_src[out_start..(out_start + 1500).min(mod_src.len())];
    assert!(
        out_body.contains("strip_prefix(\"\\\\\\\\?\\\\\")")
            && out_body.contains("rb[0].is_ascii_alphabetic() && rb[1] == b':'"),
        "OutputFile must strip Windows verbatim prefix only for local drive paths after UNC check"
    );

    // 2. NavigationStateChanged ignores closed tabs so loading_tabs cannot pin 125 Hz pump
    let nav_start = loop_src
        .find("CefCallbackEvent::NavigationStateChanged {")
        .expect("NavigationStateChanged arm");
    let nav_end = loop_src[nav_start..]
        .find("CefCallbackEvent::AudioPlayingChanged {")
        .map(|o| nav_start + o)
        .expect("end of NavigationStateChanged");
    let nav_body = &loop_src[nav_start..nav_end];
    assert!(
        nav_body.contains("if !st.tab_browsers.contains_key(&tab_id)")
            && nav_body.contains("st.loading_tabs.remove(&tab_id);"),
        "NavigationStateChanged must ignore closed tabs and clear loading_tabs"
    );

    // 3. DetachTab (!is_only_tab) cancels permission prompts and clears loading/media/fullscreen state
    let det_start = loop_src
        .find("UiIpcCmd::DetachTab {")
        .expect("DetachTab arm");
    let det_end = loop_src[det_start..]
        .find("UiIpcCmd::ShowTabContextMenu {")
        .map(|o| det_start + o)
        .expect("end of DetachTab");
    let det_body = &loop_src[det_start..det_end];
    for needle in [
        "cef_cancel_tab_permission_prompts(tab_id)",
        "st.loading_tabs.remove(&tab_id);",
        "st.tab_is_loading.remove(&tab_id);",
        "st.remove_hot_tab(tab_id);",
        "shell.media_sessions.remove_tab(tab_id);",
    ] {
        assert!(
            det_body.contains(needle),
            "DetachTab must perform `{needle}` when removing detached tab"
        );
    }

    // 4. PageHtmlSnapshot removes pending entry even on empty/oversized HTML
    let snap_start = loop_src
        .find("CefCallbackEvent::PageHtmlSnapshot {")
        .expect("PageHtmlSnapshot arm");
    let snap_end = loop_src[snap_start..]
        .find("CefCallbackEvent::ContentIpc {")
        .map(|o| snap_start + o)
        .expect("end of PageHtmlSnapshot");
    let snap_body = &loop_src[snap_start..snap_end];
    assert!(
        snap_body.contains("if html.is_empty() || html.len() > MAX_PAGE_HTML_BYTES")
            && snap_body.contains("st.pending_page_html_saves.remove(&tab_id);"),
        "PageHtmlSnapshot must clean up pending_page_html_saves on empty/oversized HTML"
    );

    // 5. NativeToastOverlay deletes dib/txt_dib on partial CreateDIBSection failure
    assert!(
        win32_src.contains("if !dib.is_null() {\n                    let _ = DeleteObject(dib);")
            && win32_src.contains("} else if !txt_dib.is_null() {\n                    let _ = DeleteObject(txt_dib);"),
        "NativeToastOverlay must free HBITMAP handles if CreateDIBSection returns null bits_ptr"
    );
}
