use super::*;
use crate::profiles::{PermissionDecision, PermissionKind, PermissionScope};
use crate::roaming_store::is_valid_theme_id;
use singularity_browser_data::{SearchEngineEntry, VisitTransitionType};
use singularity_sync::SyncCollectionKind;
use singularity_vault::VaultItem;

#[cfg(test)]
mod u1_api_v3_security_tests {
    use super::*;
    use singularity_vault::{
        EncryptedSingularityVaultEnvelopeV2, LoginPayload, SingularityVault, VaultItemKind,
    };

    fn make_post(path: &str, payload: serde_json::Value) -> ParsedHttpRequest {
        ParsedHttpRequest {
            method: "POST".to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body: Zeroizing::new(serde_json::to_vec(&payload).expect("serialize")),
        }
    }

    fn temp_shell(prefix: &str) -> (Arc<Mutex<SingularityBrowserShell>>, PathBuf) {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "singularity-{}-{}-{}",
            prefix,
            std::process::id(),
            hex::encode(rnd)
        ));
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));
        (shell, dir)
    }

    #[test]
    fn test_bookmarks_update_and_import_netscape_reject_unsafe_schemes() {
        let (shell, dir) = temp_shell("u1-bm");

        // Production router no longer holds dead duplicate /api/bookmarks/add or /delete branches
        let add_req = make_post(
            "/api/bookmarks/add",
            serde_json::json!({ "title": "Safe", "url": "https://example.org/safe", "tags": ["t"] }),
        );
        assert!(
            try_handle_v3_route_with_config(&add_req, &HashMap::new(), &shell, None).is_none()
        );

        // Test wrapper delegates to canonical routes.rs handler
        let add_resp = try_handle_v3_route(&add_req, &HashMap::new(), &shell).expect("add routed");
        assert_eq!(add_resp.status, "200 OK");
        let add_json: serde_json::Value = serde_json::from_slice(&add_resp.body).unwrap();
        let bm_id = add_json["id"].as_str().expect("bookmark id").to_string();

        // /api/bookmarks/update rejects dangerous schemes
        for bad_url in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,<script>alert(1)</script>",
        ] {
            let upd = make_post(
                "/api/bookmarks/update",
                serde_json::json!({ "id": bm_id, "url": bad_url }),
            );
            let resp = try_handle_v3_route(&upd, &HashMap::new(), &shell).expect("update routed");
            assert_eq!(resp.status, "400 Bad Request", "must reject {}", bad_url);
        }

        // Valid https:// update succeeds
        let good_upd = make_post(
            "/api/bookmarks/update",
            serde_json::json!({ "id": bm_id, "url": "https://example.org/updated" }),
        );
        let good_resp =
            try_handle_v3_route(&good_upd, &HashMap::new(), &shell).expect("update routed");
        assert_eq!(good_resp.status, "200 OK");

        // /api/bookmarks/import_netscape rejects all-malicious payload
        let evil_html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p><DT><A HREF="javascript:alert(1)">XSS</A></DL><p>"#;
        let evil_req = make_post(
            "/api/bookmarks/import_netscape",
            serde_json::json!({ "html": evil_html }),
        );
        let evil_resp =
            try_handle_v3_route(&evil_req, &HashMap::new(), &shell).expect("import routed");
        assert_eq!(evil_resp.status, "400 Bad Request");

        // Mixed Netscape import keeps only valid http(s) URLs and drops dangerous schemes
        let mixed_html = concat!(
            "<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p>",
            "<DT><A HREF=\"javascript:alert(2)\">Evil</A>",
            "<DT><A HREF=\"https://rust-lang.org/\">Rust</A>",
            "</DL><p>"
        );
        let mixed_req = make_post(
            "/api/bookmarks/import_netscape",
            serde_json::json!({ "html": mixed_html }),
        );
        let mixed_resp =
            try_handle_v3_route(&mixed_req, &HashMap::new(), &shell).expect("import routed");
        assert_eq!(mixed_resp.status, "200 OK");
        let mixed_json: serde_json::Value = serde_json::from_slice(&mixed_resp.body).unwrap();
        assert_eq!(mixed_json["rejected_urls"], 1);
        assert!(shell
            .lock()
            .unwrap()
            .bookmarks_store
            .search("javascript:")
            .is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_bookmarks_update_syncs_roaming_profile_bookmarks() {
        let (shell, dir) = temp_shell("bug25-bm-upd");

        let add_req = make_post(
            "/api/bookmarks/add",
            serde_json::json!({
                "title": "Original Title",
                "url": "https://example.org/original"
            }),
        );
        let add_resp = try_handle_v3_route(&add_req, &HashMap::new(), &shell).expect("add routed");
        assert_eq!(add_resp.status, "200 OK");
        let add_json: serde_json::Value = serde_json::from_slice(&add_resp.body).unwrap();
        let bm_id = add_json["id"].as_str().expect("bookmark id").to_string();

        // Also seed a legacy profile entry with a different id matching by old URL
        {
            let mut s = shell.lock().unwrap();
            let legacy_node_id = s
                .bookmarks_store
                .add_node(
                    crate::bookmarks_store::NewBookmarkNode {
                        parent_id: ROOT_BOOKMARK_BAR.to_string(),
                        position: None,
                        kind: BookmarkNodeKind::Url,
                        title: "Legacy Store Title".to_string(),
                        url: Some("https://legacy.example.org/old".to_string()),
                        nickname: None,
                        description: None,
                        tags: Vec::new(),
                        icon_only: false,
                        custom_icon: None,
                    },
                    unix_now(),
                )
                .expect("add legacy node");
            s.roaming
                .profile
                .bookmarks
                .push(crate::roaming_store::BookmarkEntry {
                    id: "legacy-profile-id".to_string(),
                    title: "Legacy Profile Title".to_string(),
                    url: "https://legacy.example.org/old".to_string(),
                });
            let _ = legacy_node_id;
        }

        let upd_req = make_post(
            "/api/bookmarks/update",
            serde_json::json!({
                "id": bm_id,
                "title": "Renamed Title",
                "url": "https://example.org/renamed"
            }),
        );
        let upd_resp =
            try_handle_v3_route(&upd_req, &HashMap::new(), &shell).expect("update routed");
        assert_eq!(upd_resp.status, "200 OK");

        {
            let s = shell.lock().unwrap();
            let entry = s
                .roaming
                .profile
                .bookmarks
                .iter()
                .find(|b| b.id == bm_id)
                .expect("profile bookmark exists");
            assert_eq!(entry.title, "Renamed Title");
            assert_eq!(entry.url, "https://example.org/renamed");
            assert!(
                !s.roaming
                    .profile
                    .bookmarks
                    .iter()
                    .any(|b| b.url == "https://example.org/original"),
                "stale URL must not remain in roaming.profile.bookmarks"
            );
        }

        // Update the legacy store node (different id in profile, matched by old_url)
        let legacy_id = {
            let s = shell.lock().unwrap();
            s.bookmarks_store
                .search("legacy.example.org")
                .into_iter()
                .next()
                .expect("legacy node")
                .id
                .clone()
        };
        let legacy_upd_req = make_post(
            "/api/bookmarks/update",
            serde_json::json!({
                "id": legacy_id,
                "title": "Legacy Updated",
                "url": "https://legacy.example.org/new"
            }),
        );
        let legacy_upd_resp =
            try_handle_v3_route(&legacy_upd_req, &HashMap::new(), &shell).expect("legacy update");
        assert_eq!(legacy_upd_resp.status, "200 OK");

        {
            let s = shell.lock().unwrap();
            let legacy_entry = s
                .roaming
                .profile
                .bookmarks
                .iter()
                .find(|b| b.id == "legacy-profile-id")
                .expect("legacy profile entry exists");
            assert_eq!(legacy_entry.title, "Legacy Updated");
            assert_eq!(legacy_entry.url, "https://legacy.example.org/new");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_bookmark_all_tabs_uses_live_tabs_with_safe_scheme_filter_and_fallback() {
        let (shell, dir) = temp_shell("bug25-bm-all");

        // Ensure saved_tabs is empty to prove live tabs work independently
        {
            let mut s = shell.lock().unwrap();
            s.roaming.profile.saved_tabs.clear();
        }

        let live_req = make_post(
            "/api/bookmarks/bookmark_all_tabs",
            serde_json::json!({
                "folder_name": "Live Session",
                "tabs": [
                    { "title": "Rust Lang", "url": "https://www.rust-lang.org/" },
                    { "title": "", "url": "http://example.com/docs" },
                    { "title": "Evil JS", "url": "javascript:alert(1)" },
                    { "title": "Internal", "url": "browser://settings" }
                ]
            }),
        );
        let live_resp =
            try_handle_v3_route(&live_req, &HashMap::new(), &shell).expect("bookmark_all_tabs");
        assert_eq!(live_resp.status, "200 OK");
        let live_json: serde_json::Value = serde_json::from_slice(&live_resp.body).unwrap();
        assert_eq!(live_json["ok"], serde_json::json!(true));
        assert_eq!(live_json["count"], serde_json::json!(2));
        let folder_id = live_json["folder_id"].as_str().expect("folder_id");

        {
            let s = shell.lock().unwrap();
            let children = s.bookmarks_store.children_of(folder_id);
            assert_eq!(children.len(), 2);
            assert_eq!(children[0].title, "Rust Lang");
            assert_eq!(children[0].url.as_deref(), Some("https://www.rust-lang.org/"));
            assert_eq!(children[1].title, "http://example.com/docs");
            assert_eq!(children[1].url.as_deref(), Some("http://example.com/docs"));
            assert!(
                s.bookmarks_store.search("javascript:").is_empty(),
                "unsafe schemes must be filtered out"
            );
            assert!(s
                .roaming
                .profile
                .bookmarks
                .iter()
                .any(|b| b.url == "https://www.rust-lang.org/"));
            assert!(s
                .roaming
                .profile
                .bookmarks
                .iter()
                .any(|b| b.url == "http://example.com/docs"));
        }

        // Fallback to saved_tabs when live tabs are omitted or empty
        {
            let mut s = shell.lock().unwrap();
            s.roaming.profile.saved_tabs.push(crate::roaming_store::SavedTabEntry {
                title: "Fallback Tab".to_string(),
                url: "https://fallback.example.org/".to_string(),
                media_time_sec: None,
                scroll_y: None,
                group_id: None,
                favicon_url: None,
                pinned: false,
            });
        }
        let fallback_req = make_post(
            "/api/bookmarks/bookmark_all_tabs",
            serde_json::json!({ "folder_name": "Fallback Session", "tabs": [] }),
        );
        let fallback_resp =
            try_handle_v3_route(&fallback_req, &HashMap::new(), &shell).expect("fallback");
        assert_eq!(fallback_resp.status, "200 OK");
        let fallback_json: serde_json::Value = serde_json::from_slice(&fallback_resp.body).unwrap();
        assert_eq!(fallback_json["count"], serde_json::json!(1));
        let fb_folder = fallback_json["folder_id"].as_str().expect("fb folder_id");
        {
            let s = shell.lock().unwrap();
            let children = s.bookmarks_store.children_of(fb_folder);
            assert_eq!(children.len(), 1);
            assert_eq!(
                children[0].url.as_deref(),
                Some("https://fallback.example.org/")
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_vault_recovery_key_persists_and_upsert_rolls_back_on_persist_error() {
        let (shell, dir) = temp_shell("u1-vault");

        // 1. Unlock vault without master key -> persist must fail (500) and rollback in-memory upsert
        {
            let mut s = shell.lock().unwrap();
            s.vault.reset_unlocked_empty();
        }
        let item = VaultItem::new(
            "rollback-item-1",
            "Rollback Test",
            VaultItemKind::Login(LoginPayload::default()),
            unix_now(),
        );
        let upsert_req = make_post(
            "/api/vault/items/upsert",
            serde_json::to_value(&item).unwrap(),
        );
        let resp =
            try_handle_v3_route(&upsert_req, &HashMap::new(), &shell).expect("upsert routed");
        assert_eq!(resp.status, "500 Internal Server Error");
        assert!(
            shell
                .lock()
                .unwrap()
                .vault
                .get_item("rollback-item-1")
                .unwrap()
                .is_none(),
            "failed disk persistence must rollback in-memory item"
        );

        // 2. With verified master key, /api/vault/recovery_key persists V2 envelope to disk
        {
            let mut s = shell.lock().unwrap();
            s.vault.set_kdf_config(singularity_vault::Argon2idConfig {
                memory_kib: 4096,
                iterations: 1,
                parallelism: 1,
            });
            s.set_verified_vault_master(b"S1ngularity!Recovery#2026".to_vec());
        }
        let rk_req = make_post("/api/vault/recovery_key", serde_json::json!({}));
        let rk_resp = try_handle_v3_route(&rk_req, &HashMap::new(), &shell).expect("rk routed");
        assert_eq!(rk_resp.status, "200 OK");
        let rk_json: serde_json::Value = serde_json::from_slice(&rk_resp.body).unwrap();
        let recovery_key = rk_json["recovery_key"].as_str().expect("recovery_key");

        let vault_file = shell.lock().unwrap().roaming.vault_file_path();
        let disk_raw = std::fs::read_to_string(&vault_file).expect("persisted vault on disk");
        let env = EncryptedSingularityVaultEnvelopeV2::from_json(&disk_raw)
            .expect("persisted vault must be a valid V2 envelope");
        let mut fresh_vault = SingularityVault::new_locked(singularity_vault::Argon2idConfig {
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
        });
        assert!(
            fresh_vault
                .unlock_v2_envelope_with_recovery_key(&env, recovery_key)
                .is_ok(),
            "persisted recovery key must unlock vault after reload"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_stage_review_confines_directory_and_rejects_ads() {
        let (shell, dir) = temp_shell("u1-stage");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let outside_file = dir.join("unconfined.crx");
        std::fs::write(&outside_file, b"PK\x03\x04dummy").expect("write dummy");

        // File outside allowed user directories (Downloads / Desktop / profile extensions) -> 403
        let req_outside = make_post(
            "/api/extensions/stage_review",
            serde_json::json!({ "path": outside_file.to_string_lossy() }),
        );
        let resp_outside =
            try_handle_v3_route(&req_outside, &HashMap::new(), &shell).expect("stage routed");
        assert_eq!(resp_outside.status, "403 Forbidden");

        // ADS and relative paths -> 400
        let req_ads = make_post(
            "/api/extensions/stage_review",
            serde_json::json!({ "path": format!("{}:hidden", outside_file.to_string_lossy()) }),
        );
        let resp_ads =
            try_handle_v3_route(&req_ads, &HashMap::new(), &shell).expect("stage routed");
        assert_eq!(resp_ads.status, "400 Bad Request");

        let req_rel = make_post(
            "/api/extensions/stage_review",
            serde_json::json!({ "path": "relative.crx" }),
        );
        let resp_rel =
            try_handle_v3_route(&req_rel, &HashMap::new(), &shell).expect("stage routed");
        assert_eq!(resp_rel.status, "400 Bad Request");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_s2_vault_domain_never_save_normalization_private_browsing_and_opaque_prompt_id() {
        assert!(vault_domain_matches_never_save(
            "www.github.com",
            &["github.com".to_string()]
        ));
        assert!(vault_domain_matches_never_save(
            "github.com.",
            &["github.com".to_string()]
        ));
        assert!(vault_domain_matches_never_save(
            "auth.github.com",
            &["www.github.com.".to_string()]
        ));
        assert!(!vault_domain_matches_never_save(
            "evil-github.com",
            &["github.com".to_string()]
        ));

        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "singularity-s2-vault-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("shell"),
        ));

        // 1. Opaque prompt_id reveal & consumption
        let pid = register_pending_password_prompt(
            "github.com".into(),
            "https://www.github.com".into(),
            "alice@example.com".into(),
            Zeroizing::new("s3cr3t-pw!".into()),
        );
        let rev_req = make_post("/api/vault/prompt_reveal", serde_json::json!({ "prompt_id": pid }));
        let rev_resp = try_handle_v3_route(&rev_req, &HashMap::new(), &shell).expect("reveal routed");
        assert_eq!(rev_resp.status, "200 OK");
        let rev_json: serde_json::Value = serde_json::from_slice(&rev_resp.body).unwrap();
        assert_eq!(rev_json["password"], "s3cr3t-pw!");

        // 2. Private browsing mode must NOT persist dismiss/never domains to disk
        shell.lock().unwrap().private_browsing_active = true;
        let priv_req = make_post(
            "/api/vault/save_prompt_decision",
            serde_json::json!({
                "prompt_id": pid,
                "domain": "www.secret-bank.example",
                "decision": "never"
            }),
        );
        let priv_resp = try_handle_v3_route(&priv_req, &HashMap::new(), &shell).expect("decision routed");
        assert_eq!(priv_resp.status, "200 OK");
        let priv_json: serde_json::Value = serde_json::from_slice(&priv_resp.body).unwrap();
        assert_eq!(priv_json["private_browsing"], true);
        assert!(shell
            .lock()
            .unwrap()
            .roaming
            .profile
            .password_never_save_domains
            .is_empty());
        // prompt_id must have been consumed & zeroized
        let rev_after = try_handle_v3_route(&rev_req, &HashMap::new(), &shell).expect("reveal routed");
        assert_eq!(rev_after.status, "404 Not Found");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_s3_mullvad_split_tunnel_and_proxy_config_strict_validation() {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "singularity-s3-mullvad-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("shell"),
        ));

        for bad_pattern in [
            "*",
            "*.example.com",
            "0x7f.0x0.0x0.0x1",
            "127.0.0.0x1",
            "10.0.0.0x1",
            "192.168.1.0x1",
            "192.168.0.0/16",
            "localhost",
            "ip6-localhost",
            "secret.onion",
            "router.local",
        ] {
            let req = make_post(
                "/api/mullvad/split_tunnel",
                serde_json::json!({
                    "pattern": bad_pattern,
                    "target": "BypassDirect",
                    "enabled": true
                }),
            );
            let resp = try_handle_v3_route(&req, &HashMap::new(), &shell).expect("split routed");
            assert_eq!(
                resp.status, "400 Bad Request",
                "split_tunnel must reject unsafe pattern '{}'",
                bad_pattern
            );
        }

        let good_req = make_post(
            "/api/mullvad/split_tunnel",
            serde_json::json!({
                "pattern": "www.netflix.com",
                "target": "BypassDirect",
                "enabled": true
            }),
        );
        let good_resp = try_handle_v3_route(&good_req, &HashMap::new(), &shell).expect("split routed");
        assert_eq!(good_resp.status, "200 OK");

        // Invalid manual proxy (port 0) and wildcard bypass_list must be rejected
        let bad_proxy_port = make_post(
            "/api/mullvad/proxy_config",
            serde_json::json!({
                "profile_id": "default",
                "config": {
                    "mode": {
                        "Manual": {
                            "scheme": "Socks5h",
                            "host": "10.64.0.1",
                            "port": 0,
                            "username": null,
                            "password": null,
                            "remote_dns": true
                        }
                    },
                    "bypass_list": []
                }
            }),
        );
        let resp_bad_port =
            try_handle_v3_route(&bad_proxy_port, &HashMap::new(), &shell).expect("proxy routed");
        assert_eq!(resp_bad_port.status, "400 Bad Request");

        let bad_proxy_wildcard = make_post(
            "/api/mullvad/proxy_config",
            serde_json::json!({
                "profile_id": "default",
                "config": {
                    "mode": "Direct",
                    "bypass_list": ["*"]
                }
            }),
        );
        let resp_bad_wc = try_handle_v3_route(&bad_proxy_wildcard, &HashMap::new(), &shell)
            .expect("proxy routed");
        assert_eq!(resp_bad_wc.status, "400 Bad Request");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod fix04_security_tests {
    use super::*;
    use crate::roaming_store::HistoryItem;

    fn make_post_json(path: &str, body: serde_json::Value) -> ParsedHttpRequest {
        ParsedHttpRequest {
            method: "POST".to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body: Zeroizing::new(serde_json::to_vec(&body).expect("serialize test json")),
        }
    }

    fn temp_test_dir(prefix: &str) -> PathBuf {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        std::env::temp_dir().join(format!(
            "singularity-{}-{}-{}",
            prefix,
            std::process::id(),
            hex::encode(rnd)
        ))
    }

    #[test]
    fn test_fix04_browser_internal_page_omits_ipc_token_and_uses_ctx_csp_nonce() {
        let dir = temp_test_dir("fix04-browser-page");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));
        let ipc_token = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567";

        let resp = handle_browser_internal_page("flags", &shell, ipc_token);
        assert_eq!(resp.status, "200 OK");

        let body = String::from_utf8_lossy(&resp.body);
        assert!(
            !body.contains(ipc_token),
            "GET /browser/flags must never leak the 256-bit X-Singularity-Token"
        );
        assert!(
            body.contains("const SG_TOKEN = \"\";"),
            "Sandboxed internal page must embed an empty SG_TOKEN and use postMessage relay"
        );
        assert!(
            !body.contains("__CSP_NONCE__"),
            "No unreplaced __CSP_NONCE__ marker may remain in rendered HTML"
        );
        assert!(
            body.contains("<script nonce=\""),
            "Inline script must carry a CSP nonce attribute"
        );

        let csp = resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-security-policy"))
            .map(|(_, v)| v.as_str())
            .expect("CSP header present");
        let nonce_start = csp
            .find("script-src 'self' 'nonce-")
            .expect("CSP header must include script-src nonce")
            + "script-src 'self' 'nonce-".len();
        let nonce_end = csp[nonce_start..].find('\'').expect("closing quote");
        let header_nonce = &csp[nonce_start..nonce_start + nonce_end];
        assert_eq!(header_nonce.len(), 32, "16-byte CSPRNG hex nonce expected");
        assert!(
            body.contains(&format!("<script nonce=\"{}\">", header_nonce)),
            "HTML script nonce must match Content-Security-Policy header nonce"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn test_fix04_download_open_reveal_fail_closed_and_block_dangerous_exts() {
        let dir = temp_test_dir("fix04-dl-guard");
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let dir_str = dir.to_string_lossy().into_owned();

        let untracked_pdf = dir.join("untracked.pdf");
        std::fs::write(&untracked_pdf, b"%PDF-1.4\n").expect("write pdf");
        let untracked_pdf_str = untracked_pdf.to_string_lossy().into_owned();

        // Fail-closed when tracked_paths is empty (both open and reveal)
        assert!(
            invoke_open_download_file(&untracked_pdf_str, std::slice::from_ref(&dir_str), &[])
                .is_err(),
            "invoke_open_download_file must fail closed when tracked_paths is empty"
        );
        assert!(
            invoke_reveal_download_file(&untracked_pdf_str, std::slice::from_ref(&dir_str), &[])
                .is_err(),
            "invoke_reveal_download_file must fail closed when tracked_paths is empty"
        );

        // Dangerous extensions must be blocked even when explicitly present in tracked_paths
        for dangerous_name in [
            "payload.sh",
            "launcher.desktop",
            "run.command",
            "bundle.app",
            "tool.jar",
            "script.py",
            "installer.exe",
        ] {
            let p = dir.join(dangerous_name);
            std::fs::write(&p, b"#!/bin/sh\necho nope\n").expect("write dangerous file");
            let p_str = p.to_string_lossy().into_owned();

            // Also verify untracked_pdf is still rejected when tracked_paths is non-empty
            assert!(
                invoke_open_download_file(
                    &untracked_pdf_str,
                    std::slice::from_ref(&dir_str),
                    std::slice::from_ref(&p_str),
                )
                .is_err(),
                "untracked PDF must be rejected even when tracked_paths is non-empty"
            );
            assert!(
                invoke_reveal_download_file(
                    &untracked_pdf_str,
                    std::slice::from_ref(&dir_str),
                    std::slice::from_ref(&p_str),
                )
                .is_err(),
                "untracked PDF reveal must be rejected when not in tracked_paths"
            );

            assert!(
                invoke_open_download_file(
                    &p_str,
                    std::slice::from_ref(&dir_str),
                    std::slice::from_ref(&p_str),
                )
                .is_err(),
                "dangerous file '{}' must be blocked by invoke_open_download_file even when tracked",
                dangerous_name
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_fix04_history_delete_and_shred_site_purge_roaming_profile_no_resurrection() {
        // `shred_site` reaches the process-wide cookie hook that the cookie tests mock.
        let _hook_guard = super::routes_tools_privacy::feat07_privacy_routes_tests::COOKIE_HOOK_TEST_LOCK
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // 1. /api/history/delete (domain, visit_ids, time range) purges roaming.profile.history
        let dir_a = temp_test_dir("fix04-hist-del");
        {
            let shell = Arc::new(Mutex::new(
                SingularityBrowserShell::launch_at_dir(dir_a.clone()).expect("launch shell A"),
            ));
            let rec1 = make_post_json(
                "/api/history/record",
                serde_json::json!({
                    "url": "https://secret.example.com/private",
                    "title": "Secret Page"
                }),
            );
            assert_eq!(
                try_handle_v3_route(&rec1, &HashMap::new(), &shell)
                    .expect("record1")
                    .status,
                "200 OK"
            );
            let rec2 = make_post_json(
                "/api/history/record",
                serde_json::json!({
                    "url": "https://sub.secret.example.com/nested",
                    "title": "Sub Secret"
                }),
            );
            assert_eq!(
                try_handle_v3_route(&rec2, &HashMap::new(), &shell)
                    .expect("record2")
                    .status,
                "200 OK"
            );
            let rec3 = make_post_json(
                "/api/history/record",
                serde_json::json!({
                    "url": "https://keep.example.org/home",
                    "title": "Keep Me"
                }),
            );
            let rec3_resp = try_handle_v3_route(&rec3, &HashMap::new(), &shell).expect("record3");
            assert_eq!(rec3_resp.status, "200 OK");
            let rec3_json: serde_json::Value =
                serde_json::from_slice(&rec3_resp.body).expect("json");
            let keep_visit_id = rec3_json["visit_id"].as_u64().expect("visit_id");

            // Ensure profile is flushed to disk before deletion
            shell.lock().unwrap().roaming.save_profile().expect("save");

            // Delete secret.example.com by domain
            let del_dom = make_post_json(
                "/api/history/delete",
                serde_json::json!({ "domain": "SECRET.EXAMPLE.COM" }),
            );
            let del_dom_resp =
                try_handle_v3_route(&del_dom, &HashMap::new(), &shell).expect("delete domain");
            assert_eq!(del_dom_resp.status, "200 OK");
            {
                let s = shell.lock().unwrap();
                assert_eq!(s.roaming.profile.history.len(), 1);
                assert_eq!(s.roaming.profile.history[0].url, "https://keep.example.org/home");
            }

            // Delete remaining visit by visit_ids -> history_store reaches 0 URLs
            let del_vid = make_post_json(
                "/api/history/delete",
                serde_json::json!({ "visit_ids": [keep_visit_id] }),
            );
            let del_vid_resp =
                try_handle_v3_route(&del_vid, &HashMap::new(), &shell).expect("delete visit_ids");
            assert_eq!(del_vid_resp.status, "200 OK");
            {
                let s = shell.lock().unwrap();
                assert_eq!(s.history_store.url_count(), 0);
                assert!(s.roaming.profile.history.is_empty());
            }
        }
        // Restart shell and verify zero resurrection from profile.json
        {
            let restarted =
                SingularityBrowserShell::launch_at_dir(dir_a.clone()).expect("relaunch shell A");
            assert_eq!(restarted.history_store.url_count(), 0);
            assert!(restarted.roaming.profile.history.is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir_a);

        // 2. /api/history/delete with since_unix/until_unix purges roaming.profile.history in range
        let dir_b = temp_test_dir("fix04-hist-range");
        {
            let shell = Arc::new(Mutex::new(
                SingularityBrowserShell::launch_at_dir(dir_b.clone()).expect("launch shell B"),
            ));
            {
                let mut s = shell.lock().unwrap();
                s.history_store.record_visit(
                    "https://old.example.net/a",
                    "Old",
                    VisitTransitionType::Link,
                    None,
                    None,
                    None,
                    1_700_000_100,
                );
                s.history_store.record_visit(
                    "https://new.example.net/b",
                    "New",
                    VisitTransitionType::Link,
                    None,
                    None,
                    None,
                    1_700_000_900,
                );
                s.roaming.profile.history.push(HistoryItem {
                    title: "Old".into(),
                    url: "https://old.example.net/a".into(),
                    visited_unix: 1_700_000_100,
                });
                s.roaming.profile.history.push(HistoryItem {
                    title: "New".into(),
                    url: "https://new.example.net/b".into(),
                    visited_unix: 1_700_000_900,
                });
                let _ = s.save_history_store();
                let _ = s.roaming.save_profile();
            }
            let del_range = make_post_json(
                "/api/history/delete",
                serde_json::json!({
                    "since_unix": 1_700_000_000u64,
                    "until_unix": 1_700_000_500u64
                }),
            );
            let resp =
                try_handle_v3_route(&del_range, &HashMap::new(), &shell).expect("delete range");
            assert_eq!(resp.status, "200 OK");
            let s = shell.lock().unwrap();
            assert_eq!(s.roaming.profile.history.len(), 1);
            assert_eq!(s.roaming.profile.history[0].url, "https://new.example.net/b");
        }
        let _ = std::fs::remove_dir_all(&dir_b);

        // 3. /api/privacy/shred_site normalizes URL/case, resets http+https permissions, and prevents resurrection
        let dir_c = temp_test_dir("fix04-shred-site");
        {
            let shell = Arc::new(Mutex::new(
                SingularityBrowserShell::launch_at_dir(dir_c.clone()).expect("launch shell C"),
            ));
            let rec = make_post_json(
                "/api/history/record",
                serde_json::json!({
                    "url": "https://secret.example.com/vault",
                    "title": "Top Secret"
                }),
            );
            assert_eq!(
                try_handle_v3_route(&rec, &HashMap::new(), &shell)
                    .expect("record")
                    .status,
                "200 OK"
            );
            {
                let mut s = shell.lock().unwrap();
                let now = unix_now();
                s.permissions.set_permission(
                    "https://secret.example.com",
                    PermissionKind::Camera,
                    PermissionDecision::Allow,
                    PermissionScope::Permanent,
                    now,
                );
                s.permissions.set_permission(
                    "http://secret.example.com",
                    PermissionKind::Microphone,
                    PermissionDecision::Allow,
                    PermissionScope::Permanent,
                    now,
                );
                let _ = s.save_permissions();
                let _ = s.roaming.save_profile();
            }

            let shred = make_post_json(
                "/api/privacy/shred_site",
                serde_json::json!({ "domain": "https://SECRET.EXAMPLE.COM:443/path" }),
            );
            let shred_resp =
                try_handle_v3_route(&shred, &HashMap::new(), &shell).expect("shred_site");
            assert_eq!(shred_resp.status, "200 OK");
            let shred_json: serde_json::Value =
                serde_json::from_slice(&shred_resp.body).expect("shred json");
            assert_eq!(shred_json["ok"], true);
            assert_eq!(shred_json["domain"], "secret.example.com");
            assert!(shred_json["history_removed"].as_u64().unwrap_or(0) >= 1);
            assert!(shred_json["permissions_removed"].as_u64().unwrap_or(0) >= 2);
            {
                let s = shell.lock().unwrap();
                assert_eq!(s.history_store.url_count(), 0);
                assert!(s.roaming.profile.history.is_empty());
                assert!(s
                    .permissions
                    .list_for_origin("https://secret.example.com")
                    .is_empty());
                assert!(s
                    .permissions
                    .list_for_origin("http://secret.example.com")
                    .is_empty());
            }
        }
        // Relaunch and confirm shredded URL does NOT resurrect
        {
            let restarted =
                SingularityBrowserShell::launch_at_dir(dir_c.clone()).expect("relaunch shell C");
            assert_eq!(restarted.history_store.url_count(), 0);
            assert!(restarted.roaming.profile.history.is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir_c);
    }

    #[test]
    fn test_fix04_downloads_verify_sha256_allows_profile_download_dir() {
        let profile_dir = temp_test_dir("fix04-sha256-prof");
        let custom_dir = temp_test_dir("fix04-sha256-custom");
        std::fs::create_dir_all(&custom_dir).expect("create custom download dir");

        let target_file = custom_dir.join("verified.bin");
        std::fs::write(&target_file, b"abc").expect("write verified.bin");
        let expected_sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(profile_dir.clone()).expect("launch shell"),
        ));

        let req = make_post_json(
            "/api/downloads/verify_sha256",
            serde_json::json!({
                "path": target_file.to_string_lossy(),
                "expected_sha256": expected_sha256,
            }),
        );

        // Before configuring profile.download_dir -> 403 Forbidden
        let before = try_handle_v3_route(&req, &HashMap::new(), &shell).expect("verify routed");
        assert_eq!(before.status, "403 Forbidden");

        // Configure shell.roaming.profile.download_dir -> 200 OK with matched: true
        shell.lock().unwrap().roaming.profile.download_dir =
            Some(custom_dir.to_string_lossy().into_owned());
        let after = try_handle_v3_route(&req, &HashMap::new(), &shell).expect("verify routed");
        assert_eq!(after.status, "200 OK");
        let json: serde_json::Value = serde_json::from_slice(&after.body).expect("verify json");
        assert_eq!(json["ok"], true);
        assert_eq!(json["matched"], true);

        let _ = std::fs::remove_dir_all(&profile_dir);
        let _ = std::fs::remove_dir_all(&custom_dir);
    }

    #[test]
    fn test_opt08_customization_zoom_get_zero_writes_and_set_flushes() {
        let dir = temp_test_dir("opt08-zoom-get");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));
        let custom_path = dir.join("customization.json");
        assert!(!custom_path.exists());

        // action == "get" must perform ZERO disk writes
        let get_req = make_post_json(
            "/api/customization/zoom",
            serde_json::json!({ "origin": "https://example.com", "action": "get" }),
        );
        let get_resp = try_handle_v3_route(&get_req, &HashMap::new(), &shell).expect("zoom get");
        assert_eq!(get_resp.status, "200 OK");
        let get_json: serde_json::Value = serde_json::from_slice(&get_resp.body).unwrap();
        assert_eq!(get_json["ok"], true);
        assert_eq!(get_json["factor"], 1.0);
        shell.lock().unwrap().roaming.flush_async_persistence();
        assert!(
            !custom_path.exists(),
            "zoom get must not create or write customization.json"
        );

        // action == "set" must persist asynchronously and flush cleanly
        let set_req = make_post_json(
            "/api/customization/zoom",
            serde_json::json!({ "origin": "https://example.com", "action": "set", "factor": 1.25 }),
        );
        let set_resp = try_handle_v3_route(&set_req, &HashMap::new(), &shell).expect("zoom set");
        assert_eq!(set_resp.status, "200 OK");
        let set_json: serde_json::Value = serde_json::from_slice(&set_resp.body).unwrap();
        assert_eq!(set_json["factor"], 1.25);
        shell.lock().unwrap().roaming.flush_async_persistence();
        assert!(
            custom_path.is_file(),
            "zoom set must persist customization.json after flush"
        );

        let restarted = SingularityBrowserShell::launch_at_dir(dir.clone()).expect("relaunch");
        assert_eq!(restarted.customization.zoom.get("https://example.com"), 1.25);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt08_history_record_coalesced_flush_and_delete_barrier() {
        let dir = temp_test_dir("opt08-hist-flush");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));

        for (url, title) in [
            ("https://rust-lang.org/", "Rust Programming Language"),
            ("https://crates.io/crates/serde", "serde crate"),
        ] {
            let rec = make_post_json(
                "/api/history/record",
                serde_json::json!({ "url": url, "title": title, "typed": true }),
            );
            let resp = try_handle_v3_route(&rec, &HashMap::new(), &shell).expect("record routed");
            assert_eq!(resp.status, "200 OK");
        }
        shell.lock().unwrap().roaming.flush_async_persistence();

        // Relaunch and verify coalesced writes persisted both history_store and roaming profile
        {
            let restarted = SingularityBrowserShell::launch_at_dir(dir.clone()).expect("relaunch");
            assert!(restarted.history_store.url_count() >= 2);
            assert!(restarted
                .roaming
                .profile
                .history
                .iter()
                .any(|h| h.url == "https://rust-lang.org/"));
            assert!(restarted
                .roaming
                .profile
                .history
                .iter()
                .any(|h| h.url == "https://crates.io/crates/serde"));
        }

        // Queue an async record and immediately delete the domain synchronously -> must not resurrect
        let rec3 = make_post_json(
            "/api/history/record",
            serde_json::json!({ "url": "https://ephemeral.example.org/a", "title": "Ephemeral" }),
        );
        let resp3 = try_handle_v3_route(&rec3, &HashMap::new(), &shell).expect("record 3");
        assert_eq!(resp3.status, "200 OK");
        let del = make_post_json(
            "/api/history/delete",
            serde_json::json!({ "domain": "ephemeral.example.org" }),
        );
        let del_resp = try_handle_v3_route(&del, &HashMap::new(), &shell).expect("delete");
        assert_eq!(del_resp.status, "200 OK");
        shell.lock().unwrap().roaming.flush_async_persistence();

        let restarted2 = SingularityBrowserShell::launch_at_dir(dir.clone()).expect("relaunch 2");
        assert!(
            !restarted2
                .roaming
                .profile
                .history
                .iter()
                .any(|h| h.url.contains("ephemeral.example.org")),
            "deleted history URL must not resurrect after async flush"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt08_omnibox_2000_bookmarks_prefilter_and_is_bookmark_parity() {
        let dir = temp_test_dir("opt08-omnibox-2000");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));
        let now = unix_now();
        {
            let mut s = shell.lock().unwrap();
            for i in 0..2000usize {
                let input = crate::bookmarks_store::NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.to_string(),
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: format!("Bookmark Entry #{i}"),
                    url: Some(format!("https://site-{i}.example.test/page/{i}")),
                    nickname: if i == 1337 {
                        Some("rsdoc".to_string())
                    } else {
                        None
                    },
                    description: None,
                    tags: vec!["bulk".to_string(), format!("tag-{i}")],
                    icon_only: false,
                    custom_icon: None,
                };
                let _ = s.bookmarks_store.add_node(input, now);
            }
            // Bookmark with unrelated title whose URL is also in history with a searchable title
            let bm_special = crate::bookmarks_store::NewBookmarkNode {
                parent_id: ROOT_BOOKMARK_BAR.to_string(),
                position: None,
                kind: BookmarkNodeKind::Url,
                title: "Saved Reading".to_string(),
                url: Some("https://lab.example.test/paper-42".to_string()),
                nickname: None,
                description: None,
                tags: Vec::new(),
                icon_only: false,
                custom_icon: None,
            };
            let _ = s.bookmarks_store.add_node(bm_special, now);
            let _ = s.history_store.record_visit(
                "https://lab.example.test/paper-42",
                "Quantum Entanglement Primer",
                VisitTransitionType::Typed,
                None,
                None,
                None,
                now,
            );
            // Residual roaming profile bookmark not present in bookmarks_store
            s.roaming.profile.bookmarks.push(crate::roaming_store::BookmarkEntry {
                id: "prof-bm-1".to_string(),
                title: "Residual Profile Star".to_string(),
                url: "https://residual-profile.example.test/".to_string(),
            });
        }

        // 1. Pre-filtered query matches bookmark #1999 cleanly across 2,000 bookmarks
        let mut params = HashMap::new();
        params.insert("q".to_string(), "site-1999".to_string());
        params.insert("limit".to_string(), "10".to_string());
        let req1 = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/omnibox/suggest".to_string(),
            query: "q=site-1999&limit=10".to_string(),
            headers: HashMap::new(),
            body: Zeroizing::new(Vec::new()),
        };
        let resp1 = try_handle_v3_route(&req1, &params, &shell).expect("omnibox 1999");
        assert_eq!(resp1.status, "200 OK");
        let j1: serde_json::Value = serde_json::from_slice(&resp1.body).unwrap();
        let items1 = j1["items"].as_array().expect("items array");
        assert!(
            items1.iter().any(|it| it["url"]
                .as_str()
                .is_some_and(|u| u.contains("site-1999.example.test"))),
            "omnibox must find bookmark #1999 among 2,000 bookmarks"
        );

        // 2. Exact nickname match works with pre-filtering
        let mut p_nick = HashMap::new();
        p_nick.insert("q".to_string(), "rsdoc".to_string());
        let req_nick = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/omnibox/suggest".to_string(),
            query: "q=rsdoc".to_string(),
            headers: HashMap::new(),
            body: Zeroizing::new(Vec::new()),
        };
        let resp_nick = try_handle_v3_route(&req_nick, &p_nick, &shell).expect("omnibox nick");
        let j_nick: serde_json::Value = serde_json::from_slice(&resp_nick.body).unwrap();
        assert!(j_nick["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|it| it["url"]
                .as_str()
                .is_some_and(|u| u.contains("site-1337.example.test"))));

        // 3. History match preserves `is_bookmark: true` even when bookmark title differs
        let mut p_hist = HashMap::new();
        p_hist.insert("q".to_string(), "quantum".to_string());
        let req_hist = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/omnibox/suggest".to_string(),
            query: "q=quantum".to_string(),
            headers: HashMap::new(),
            body: Zeroizing::new(Vec::new()),
        };
        let resp_hist = try_handle_v3_route(&req_hist, &p_hist, &shell).expect("omnibox hist");
        let j_hist: serde_json::Value = serde_json::from_slice(&resp_hist.body).unwrap();
        let q_hit = j_hist["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|it| {
                it["url"]
                    .as_str()
                    .is_some_and(|u| u.contains("lab.example.test/paper-42"))
            })
            .expect("quantum history item must be returned");
        assert_eq!(
            q_hit["is_bookmark"], true,
            "history item whose URL is bookmarked must retain is_bookmark=true"
        );

        // 4. Residual roaming profile bookmark is surfaced via inverted dedup
        let mut p_prof = HashMap::new();
        p_prof.insert("q".to_string(), "residual".to_string());
        let req_prof = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/omnibox/suggest".to_string(),
            query: "q=residual".to_string(),
            headers: HashMap::new(),
            body: Zeroizing::new(Vec::new()),
        };
        let resp_prof = try_handle_v3_route(&req_prof, &p_prof, &shell).expect("omnibox prof");
        let j_prof: serde_json::Value = serde_json::from_slice(&resp_prof.body).unwrap();
        assert!(j_prof["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|it| it["url"]
                .as_str()
                .is_some_and(|u| u.contains("residual-profile.example.test"))));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt08_downloads_list_23_field_schema_and_file_exists_cache() {
        let dir = temp_test_dir("opt08-dl-schema");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));
        let sample_file = dir.join("archive.zip");
        std::fs::write(&sample_file, b"PK\x03\x04payload").expect("write sample file");

        {
            let mut s = shell.lock().unwrap();
            let now = unix_now();
            let id = s.core.download_manager.enqueue_download(
                "https://cdn.example.test/archive.zip",
                "archive.zip",
                Some("https://example.test/downloads"),
                Some("application/zip"),
                Some(128),
                false,
                None,
                now,
            );
            let mut rec = s
                .core
                .download_manager
                .get(id)
                .cloned()
                .expect("enqueued download");
            rec.destination_path = sample_file.to_string_lossy().into_owned();
            rec.received_bytes = 64;
            rec.speed_bps = 1024;
            rec.percent = 50;
            s.core.download_manager.remove_record(id);
            s.core.download_manager.import_records(vec![rec]);
        }

        let req = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/downloads/list".to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body: Zeroizing::new(Vec::new()),
        };
        let resp = try_handle_v3_route(&req, &HashMap::new(), &shell).expect("downloads list");
        assert_eq!(resp.status, "200 OK");
        let json: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let records = json["records"].as_array().expect("records array");
        assert_eq!(records.len(), 1);
        let obj = records[0].as_object().expect("record object");

        const EXPECTED_23_FIELDS: &[&str] = &[
            "id",
            "url",
            "referring_page_url",
            "filename",
            "destination_path",
            "mime_type",
            "category",
            "danger_level",
            "state",
            "total_bytes",
            "received_bytes",
            "bytes_downloaded",
            "expected_sha256",
            "segments",
            "created_at_unix",
            "started_at_unix",
            "updated_at_unix",
            "retry_count",
            "cef_download_id",
            "speed_bps",
            "percent",
            "auto_open",
            "file_exists",
        ];
        assert_eq!(
            obj.len(),
            EXPECTED_23_FIELDS.len(),
            "EnrichedDownloadRecord must emit strictly 23 JSON fields"
        );
        for key in EXPECTED_23_FIELDS {
            assert!(
                obj.contains_key(*key),
                "missing expected download schema key: {}",
                key
            );
        }
        assert_eq!(obj["file_exists"], true);
        assert_eq!(obj["bytes_downloaded"], obj["received_bytes"]);
        assert_eq!(obj["started_at_unix"], obj["created_at_unix"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt08_translate_batch_concurrent_off_shell_mutex() {
        let dir = temp_test_dir("opt08-translate-conc");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));

        // 1. Run 4 parallel /api/translate/batch requests concurrently
        let mut handles = Vec::new();
        for idx in 0..4usize {
            let shell_clone = Arc::clone(&shell);
            handles.push(std::thread::spawn(move || {
                let req = make_post_json(
                    "/api/translate/batch",
                    serde_json::json!({
                        "source_lang": "en",
                        "target_lang": "fr",
                        "segments": [format!("Hello world {idx}"), "Settings"],
                    }),
                );
                let resp = try_handle_v3_route(&req, &HashMap::new(), &shell_clone)
                    .expect("translate batch routed");
                assert_eq!(resp.status, "200 OK");
                let json: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
                assert_eq!(json["ok"], true);
                assert_eq!(json["segments"].as_array().unwrap().len(), 2);
            }));
        }
        for h in handles {
            h.join().expect("translate worker thread");
        }

        // 2. Verify translate_engine RwLock is independent of shell_mutex
        let engine_arc = {
            let s = shell.lock().unwrap();
            Arc::clone(&s.translate_engine)
        };
        let _shell_hold = shell.lock().unwrap();
        let translated = engine_arc
            .read()
            .unwrap()
            .translate_batch("en", "fr", &["Hello".to_string()])
            .expect("translate_batch must execute while shell_mutex is held");
        assert_eq!(translated.len(), 1);
        drop(_shell_hold);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt08_browser_internal_page_slugs_and_fast_404() {
        let dir = temp_test_dir("opt08-browser-slugs");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));

        // 1. Valid canonical slugs & aliases render 200 OK with CSP nonce and zero token leak
        for slug in [
            "",
            "urls",
            "about",
            "version",
            "flags",
            "task-manager",
            "crashes",
            "components",
            "diff",
            "downloads",
            "history",
        ] {
            let resp = handle_browser_internal_page(slug, &shell, "secret-token-never-in-html");
            assert_eq!(resp.status, "200 OK", "slug '{}' must return 200 OK", slug);
            let body = String::from_utf8_lossy(&resp.body);
            assert!(
                !body.contains("secret-token-never-in-html"),
                "slug '{}' must never embed API token in HTML",
                slug
            );
            let has_csp_nonce = resp
                .extra_headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("Content-Security-Policy") && v.contains("'nonce-"));
            assert!(has_csp_nonce, "slug '{}' must emit CSP nonce header", slug);
        }

        // 2. Unknown and non-renderable slugs return 404 WITHOUT even acquiring `shell_mutex`!
        let _hold_shell_mutex = shell.lock().unwrap();
        for bad_slug in ["nonexistent-opt08-page", "settings", "../../etc/passwd"] {
            let resp = handle_browser_internal_page(bad_slug, &shell, "secret-token");
            assert_eq!(
                resp.status, "404 Not Found",
                "unknown/non-renderable slug '{}' must return 404 without locking shell_mutex",
                bad_slug
            );
        }
        drop(_hold_shell_mutex);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_v3014_downloads_newest_first_and_manual_open_policy() {
        let dir = temp_test_dir("v3014-dl-order-open");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));

        let old_zip = dir.join("old-archive.zip");
        let mid_docx = dir.join("report.docx");
        let new_exe = dir.join("installer.exe");
        std::fs::write(&old_zip, b"PK\x03\x04old").expect("write zip");
        std::fs::write(&mid_docx, b"PK\x03\x04doc").expect("write docx");
        std::fs::write(&new_exe, b"MZ\x90\x00exe").expect("write exe");

        let (id_old, id_mid, id_new) = {
            let mut s = shell.lock().unwrap();
            let id1 = s.core.download_manager.enqueue_download(
                "https://cdn.example.test/old-archive.zip",
                "old-archive.zip",
                None,
                Some("application/zip"),
                Some(100),
                false,
                None,
                1_700_000_001,
            );
            let id2 = s.core.download_manager.enqueue_download(
                "https://cdn.example.test/report.docx",
                "report.docx",
                None,
                Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
                Some(200),
                false,
                None,
                1_700_000_010,
            );
            let id3 = s.core.download_manager.enqueue_download(
                "https://cdn.example.test/installer.exe",
                "installer.exe",
                None,
                Some("application/octet-stream"),
                Some(300),
                false,
                None,
                1_700_000_050,
            );
            let mut r1 = s.core.download_manager.get(id1).cloned().unwrap();
            r1.destination_path = old_zip.to_string_lossy().into_owned();
            r1.updated_at_unix = 1_700_000_001;
            let mut r2 = s.core.download_manager.get(id2).cloned().unwrap();
            r2.destination_path = mid_docx.to_string_lossy().into_owned();
            r2.updated_at_unix = 1_700_000_010;
            let mut r3 = s.core.download_manager.get(id3).cloned().unwrap();
            r3.destination_path = new_exe.to_string_lossy().into_owned();
            r3.updated_at_unix = 1_700_000_050;
            s.core.download_manager.remove_record(id1);
            s.core.download_manager.remove_record(id2);
            s.core.download_manager.remove_record(id3);
            s.core.download_manager.import_records(vec![r1, r2, r3]);
            (id1, id2, id3)
        };

        // 1. /api/downloads/list MUST return newest download first (id_new -> id_mid -> id_old).
        let list_req = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/downloads/list".to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body: Zeroizing::new(Vec::new()),
        };
        let list_resp =
            try_handle_v3_route(&list_req, &HashMap::new(), &shell).expect("downloads list");
        assert_eq!(list_resp.status, "200 OK");
        let list_json: serde_json::Value = serde_json::from_slice(&list_resp.body).unwrap();
        let ids: Vec<u64> = list_json["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_u64().unwrap())
            .collect();
        assert_eq!(
            ids,
            vec![id_new, id_mid, id_old],
            "/api/downloads/list must order newest downloads first"
        );

        // 2. Manual open policy allows archives & Office docs (not blocked by is_blocked_open_download_path)
        //    while strictly blocking executables and returning `blocked_executable: true` via API.
        assert!(!is_blocked_open_download_path(&old_zip.to_string_lossy()));
        assert!(!is_blocked_open_download_path(&mid_docx.to_string_lossy()));
        assert!(is_blocked_open_download_path(&new_exe.to_string_lossy()));

        let open_exe_req = make_post_json(
            "/api/downloads/action",
            serde_json::json!({ "id": id_new, "action": "open" }),
        );
        let open_exe_resp =
            try_handle_v3_route(&open_exe_req, &HashMap::new(), &shell).expect("open exe resp");
        assert_eq!(open_exe_resp.status, "400 Bad Request");
        let open_exe_json: serde_json::Value = serde_json::from_slice(&open_exe_resp.body).unwrap();
        assert_eq!(open_exe_json["ok"], serde_json::json!(false));
        assert_eq!(
            open_exe_json["blocked_executable"],
            serde_json::json!(true),
            "opening blocked executable must return blocked_executable: true so UI can auto-reveal in folder"
        );

        // 3. Auto-open MUST STILL reject non-allowlisted extensions like .zip (unattended safety preserved!).
        let auto_zip_req = make_post_json(
            "/api/downloads/action",
            serde_json::json!({ "id": id_old, "action": "toggle_auto_open", "auto_open": true }),
        );
        let auto_zip_resp =
            try_handle_v3_route(&auto_zip_req, &HashMap::new(), &shell).expect("auto-open zip");
        assert_eq!(
            auto_zip_resp.status, "403 Forbidden",
            "unattended auto_open must remain restricted to SAFE_AUTO_OPEN_EXTENSIONS"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_bug04_private_mode_downloads_never_persist_to_disk() {
        let dir = temp_test_dir("bug04-private-dl");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));

        // 1. Seed a pre-existing normal download and persist it to downloads_history.json
        let normal_id = {
            let mut s = shell.lock().unwrap();
            let id = s.core.download_manager.enqueue_download(
                "https://example.org/normal.pdf",
                "normal.pdf",
                None,
                Some("application/pdf"),
                Some(2048),
                false,
                None,
                unix_now(),
            );
            let persistent = s.core.download_manager.persistent_records();
            s.roaming
                .save_downloads_history(&persistent)
                .expect("save normal download");
            id
        };

        // 2. Enter private browsing mode and enqueue a private download via /api/downloads/enqueue
        shell.lock().unwrap().private_browsing_active = true;
        let enq_req = make_post_json(
            "/api/downloads/enqueue",
            serde_json::json!({
                "url": "https://secret.example.test/confidential.pdf",
                "filename": "confidential.pdf",
                "mime": "application/pdf",
                "total_bytes": 4096
            }),
        );
        let enq_resp =
            try_handle_v3_route(&enq_req, &HashMap::new(), &shell).expect("enqueue private dl");
        assert_eq!(enq_resp.status, "200 OK");
        let enq_json: serde_json::Value = serde_json::from_slice(&enq_resp.body).unwrap();
        let priv_id = enq_json["id"].as_u64().expect("private download id");

        // Trigger mutating download actions while in private mode (pause, resume, toggle_auto_open, cancel)
        for payload in [
            serde_json::json!({ "id": priv_id, "action": "pause" }),
            serde_json::json!({ "id": priv_id, "action": "resume" }),
            serde_json::json!({ "id": priv_id, "action": "toggle_auto_open", "auto_open": true }),
            serde_json::json!({ "id": priv_id, "action": "cancel" }),
        ] {
            let req = make_post_json("/api/downloads/action", payload);
            let resp = try_handle_v3_route(&req, &HashMap::new(), &shell).expect("dl action");
            assert_eq!(resp.status, "200 OK");
        }

        // Flush any async writes and inspect both persistent_records() and downloads_history.json
        {
            let s = shell.lock().unwrap();
            assert!(
                s.core
                    .download_manager
                    .get(priv_id)
                    .expect("private rec in RAM")
                    .ephemeral_private,
                "download created in private mode must be marked ephemeral_private"
            );
            let persistent = s.core.download_manager.persistent_records();
            assert_eq!(persistent.len(), 1);
            assert_eq!(persistent[0].id, normal_id);

            s.roaming.flush_async_persistence();
            let raw_disk = std::fs::read_to_string(s.roaming.downloads_history_file_path())
                .expect("read downloads_history.json");
            assert!(raw_disk.contains("normal.pdf"));
            assert!(
                !raw_disk.contains("confidential.pdf"),
                "private download leaked into downloads_history.json: {raw_disk}"
            );
            assert!(
                !raw_disk.contains("secret.example.test"),
                "private download URL leaked into downloads_history.json: {raw_disk}"
            );

            // Even calling save_downloads_history directly with all records must filter ephemeral_private
            s.roaming
                .save_downloads_history(s.core.download_manager.records())
                .expect("save downloads history defense-in-depth");
            let loaded = s.roaming.load_downloads_history();
            assert_eq!(loaded.len(), 1);
            assert_eq!(loaded[0].filename, "normal.pdf");
        }

        // 3. Purge on private-mode exit removes private download from RAM while keeping normal one
        {
            let mut s = shell.lock().unwrap();
            s.private_browsing_active = false;
            let purged = s.core.download_manager.purge_ephemeral_private();
            assert_eq!(purged, 1);
            assert_eq!(s.core.download_manager.records().len(), 1);
            assert!(s.core.download_manager.get(priv_id).is_none());
            assert!(s.core.download_manager.get(normal_id).is_some());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod bug21_sync_persistence_tests {
    use super::*;

    fn make_req(method: &str, path: &str, payload: Option<serde_json::Value>) -> ParsedHttpRequest {
        let body = match payload {
            Some(v) => Zeroizing::new(serde_json::to_vec(&v).expect("serialize")),
            None => Zeroizing::new(Vec::new()),
        };
        ParsedHttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body,
        }
    }

    fn unique_dir(prefix: &str) -> PathBuf {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        std::env::temp_dir().join(format!(
            "singularity-{}-{}-{}",
            prefix,
            std::process::id(),
            hex::encode(rnd)
        ))
    }

    #[test]
    fn test_sync_chain_persists_encrypted_restores_on_restart_and_deletes_on_leave() {
        let dir = unique_dir("bug21-sync-persist");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell 1"),
        ));
        assert!(shell.lock().unwrap().sync_engine.is_none());

        // 1. Create a sync chain -> must persist encrypted sync_chain.enc
        let create_req = make_req(
            "POST",
            "/api/sync/create_chain",
            Some(serde_json::json!({ "device_name": "Singularity-BUG21-Node" })),
        );
        let create_resp =
            try_handle_v3_route(&create_req, &HashMap::new(), &shell).expect("create_chain routed");
        assert_eq!(create_resp.status, "200 OK");
        let create_json: serde_json::Value = serde_json::from_slice(&create_resp.body).unwrap();
        let chain_id = create_json["chain_id"].as_str().unwrap().to_string();
        let device_id = create_json["device_id"].as_str().unwrap().to_string();
        let permanent_24 = create_json["permanent_24_words"]
            .as_str()
            .unwrap()
            .to_string();
        let daily_25 = create_json["daily_25_words"].as_str().unwrap().to_string();

        // Toggle Bookmarks off so we verify persisted state survives restart too
        let toggle_req = make_req(
            "POST",
            "/api/sync/types",
            Some(serde_json::json!({ "collection": "Bookmarks", "enabled": false })),
        );
        let toggle_resp =
            try_handle_v3_route(&toggle_req, &HashMap::new(), &shell).expect("sync types routed");
        assert_eq!(toggle_resp.status, "200 OK");

        let sync_file = dir.join("sync_chain.enc");
        assert!(sync_file.is_file(), "sync_chain.enc must be persisted on disk");
        let raw_on_disk = std::fs::read_to_string(&sync_file).expect("read sync_chain.enc");
        assert!(
            raw_on_disk.contains("SINGULARITY-ROAMING-SYNC-CHAIN-V1-XCHACHA20-POLY1305"),
            "sync_chain.enc must carry domain-separated AEAD magic header"
        );
        assert!(
            !raw_on_disk.contains(&permanent_24),
            "permanent 24-word mnemonic must NEVER appear in plaintext on disk"
        );
        assert!(
            !raw_on_disk.contains(&daily_25),
            "daily 25-word mnemonic must NEVER appear in plaintext on disk"
        );
        assert!(
            !raw_on_disk.contains("Singularity-BUG21-Node"),
            "device metadata inside sync_chain.enc must be encrypted, not plaintext"
        );
        let first_two_words: String = permanent_24
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            !raw_on_disk.contains(&first_two_words),
            "mnemonic word pairs must NEVER appear in plaintext on disk"
        );

        // 2. Drop shell & relaunch -> sync_engine must be automatically restored with same IDs & prefs
        drop(shell);
        let restarted = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("relaunch shell 2"),
        ));
        {
            let s = restarted.lock().unwrap();
            let engine = s
                .sync_engine
                .as_ref()
                .expect("sync_engine must be restored from sync_chain.enc on restart");
            assert_eq!(engine.chain_id(), chain_id);
            assert_eq!(engine.local_device_id(), device_id);
            assert!(
                !engine.is_collection_enabled(SyncCollectionKind::Bookmarks),
                "collection prefs must survive restart"
            );
        }
        let status_req = make_req("GET", "/api/sync/status", None);
        let status_resp =
            try_handle_v3_route(&status_req, &HashMap::new(), &restarted).expect("status routed");
        assert_eq!(status_resp.status, "200 OK");
        let status_json: serde_json::Value = serde_json::from_slice(&status_resp.body).unwrap();
        assert_eq!(status_json["linked"], true);
        assert_eq!(status_json["chain_id"], chain_id);
        assert_eq!(status_json["device_id"], device_id);

        // 3. Master key rotation must re-encrypt sync_chain.enc so restart still succeeds
        restarted
            .lock()
            .unwrap()
            .roaming
            .rotate_master_key()
            .expect("rotate_master_key with sync_chain.enc");
        drop(restarted);
        let after_rotate = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("relaunch after rotate"),
        ));
        assert_eq!(
            after_rotate
                .lock()
                .unwrap()
                .sync_engine
                .as_ref()
                .expect("sync_engine restored after master key rotation")
                .chain_id(),
            chain_id
        );

        // 4. Leave chain -> clears RAM & deletes sync_chain.enc -> next restart is unlinked
        let leave_req = make_req("POST", "/api/sync/leave_chain", Some(serde_json::json!({})));
        let leave_resp =
            try_handle_v3_route(&leave_req, &HashMap::new(), &after_rotate).expect("leave routed");
        assert_eq!(leave_resp.status, "200 OK");
        assert!(after_rotate.lock().unwrap().sync_engine.is_none());
        assert!(
            !sync_file.exists(),
            "leave_chain must delete sync_chain.enc from disk"
        );
        drop(after_rotate);

        let after_leave = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("relaunch after leave"),
        ));
        assert!(
            after_leave.lock().unwrap().sync_engine.is_none(),
            "after leave_chain, restart must boot unlinked"
        );

        // 5. Join chain via 25-word daily phrase -> persists encrypted & restores across restart
        let join_req = make_req(
            "POST",
            "/api/sync/join_chain",
            Some(serde_json::json!({
                "phrase": daily_25,
                "device_name": "Singularity-Joined-Node"
            })),
        );
        let join_resp =
            try_handle_v3_route(&join_req, &HashMap::new(), &after_leave).expect("join routed");
        assert_eq!(join_resp.status, "200 OK");
        assert!(sync_file.is_file(), "join_chain must persist sync_chain.enc");
        drop(after_leave);

        let after_join_restart = SingularityBrowserShell::launch_at_dir(dir.clone())
            .expect("relaunch after join");
        assert_eq!(
            after_join_restart
                .sync_engine
                .as_ref()
                .expect("joined chain must restore on restart")
                .chain_id(),
            chain_id
        );
        drop(after_join_restart);

        // 6. Private browsing must fail-closed with 403 and NEVER persist sync_chain.enc
        let priv_dir = unique_dir("bug21-sync-private");
        let priv_shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(priv_dir.clone()).expect("launch private shell"),
        ));
        priv_shell.lock().unwrap().private_browsing_active = true;
        let priv_create = try_handle_v3_route(&create_req, &HashMap::new(), &priv_shell)
            .expect("private create routed");
        assert_eq!(priv_create.status, "403 Forbidden");
        assert!(priv_shell.lock().unwrap().sync_engine.is_none());
        assert!(
            !priv_dir.join("sync_chain.enc").exists(),
            "private browsing create_chain must NOT write sync_chain.enc"
        );
        let priv_join = try_handle_v3_route(&join_req, &HashMap::new(), &priv_shell)
            .expect("private join routed");
        assert_eq!(priv_join.status, "403 Forbidden");
        assert!(priv_shell.lock().unwrap().sync_engine.is_none());
        assert!(
            !priv_dir.join("sync_chain.enc").exists(),
            "private browsing join_chain must NOT write sync_chain.enc"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&priv_dir);
    }

    #[test]
    fn test_profiles_create_defaults_and_validates_theme_id() {
        let dir = unique_dir("bug28-profile-theme");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));

        // 1. Omitted theme_id defaults to valid "singularity"
        let default_req = make_req(
            "POST",
            "/api/profiles/create",
            Some(serde_json::json!({ "id": "default-theme-prof", "name": "Default Theme" })),
        );
        let default_resp =
            try_handle_v3_route(&default_req, &HashMap::new(), &shell).expect("create routed");
        assert_eq!(default_resp.status, "200 OK");
        let default_json: serde_json::Value = serde_json::from_slice(&default_resp.body).unwrap();
        let default_theme = default_json["profile"]["theme_id"]
            .as_str()
            .expect("theme_id string");
        assert_eq!(default_theme, "singularity");
        assert!(is_valid_theme_id(default_theme));

        // 2. Invalid theme_id (including legacy typo "trou-noir") falls back to "singularity"
        let invalid_req = make_req(
            "POST",
            "/api/profiles/create",
            Some(serde_json::json!({
                "id": "invalid-theme-prof",
                "name": "Invalid Theme",
                "theme_id": "trou-noir"
            })),
        );
        let invalid_resp =
            try_handle_v3_route(&invalid_req, &HashMap::new(), &shell).expect("create routed");
        assert_eq!(invalid_resp.status, "200 OK");
        let invalid_json: serde_json::Value = serde_json::from_slice(&invalid_resp.body).unwrap();
        let fallback_theme = invalid_json["profile"]["theme_id"]
            .as_str()
            .expect("theme_id string");
        assert_eq!(fallback_theme, "singularity");
        assert!(is_valid_theme_id(fallback_theme));

        // 3. Valid theme_id is preserved
        let valid_req = make_req(
            "POST",
            "/api/profiles/create",
            Some(serde_json::json!({
                "id": "valid-theme-prof",
                "name": "Valid Theme",
                "theme_id": "nebuleuse"
            })),
        );
        let valid_resp =
            try_handle_v3_route(&valid_req, &HashMap::new(), &shell).expect("create routed");
        assert_eq!(valid_resp.status, "200 OK");
        let valid_json: serde_json::Value = serde_json::from_slice(&valid_resp.body).unwrap();
        let preserved_theme = valid_json["profile"]["theme_id"]
            .as_str()
            .expect("theme_id string");
        assert_eq!(preserved_theme, "nebuleuse");
        assert!(is_valid_theme_id(preserved_theme));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_bug_19_sidebar_crud_routes_reading_notes_collections() {
        let dir = unique_dir("bug19-sidebar-crud");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));

        // 1. Reading list add -> delete
        let rl_add = make_req(
            "POST",
            "/api/reading_list/add",
            Some(serde_json::json!({ "url": "https://example.com/a", "title": "Article A" })),
        );
        let rl_add_resp =
            try_handle_v3_route(&rl_add, &HashMap::new(), &shell).expect("rl add routed");
        assert_eq!(rl_add_resp.status, "200 OK");
        let rl_id = serde_json::from_slice::<serde_json::Value>(&rl_add_resp.body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let rl_del = make_req(
            "POST",
            "/api/reading_list/delete",
            Some(serde_json::json!({ "id": rl_id })),
        );
        let rl_del_resp =
            try_handle_v3_route(&rl_del, &HashMap::new(), &shell).expect("rl del routed");
        assert_eq!(rl_del_resp.status, "200 OK");
        let rl_list = try_handle_v3_route(
            &make_req("GET", "/api/reading_list/list", None),
            &HashMap::new(),
            &shell,
        )
        .expect("rl list");
        let rl_list_json: serde_json::Value = serde_json::from_slice(&rl_list.body).unwrap();
        assert_eq!(rl_list_json["items"].as_array().unwrap().len(), 0);

        // 2. Notes create -> update -> delete
        let n_create = make_req(
            "POST",
            "/api/notes/create",
            Some(serde_json::json!({ "title": "Init", "markdown": "v1" })),
        );
        let n_create_resp =
            try_handle_v3_route(&n_create, &HashMap::new(), &shell).expect("notes create");
        assert_eq!(n_create_resp.status, "200 OK");
        let note_id =
            serde_json::from_slice::<serde_json::Value>(&n_create_resp.body).unwrap()["id"]
                .as_str()
                .unwrap()
                .to_string();

        let n_upd = make_req(
            "POST",
            "/api/notes/update",
            Some(serde_json::json!({ "id": note_id, "title": "Edited", "markdown": "v2" })),
        );
        let n_upd_resp =
            try_handle_v3_route(&n_upd, &HashMap::new(), &shell).expect("notes update");
        assert_eq!(n_upd_resp.status, "200 OK");

        let n_del = make_req(
            "POST",
            "/api/notes/delete",
            Some(serde_json::json!({ "id": note_id })),
        );
        let n_del_resp =
            try_handle_v3_route(&n_del, &HashMap::new(), &shell).expect("notes delete");
        assert_eq!(n_del_resp.status, "200 OK");
        let n_list = try_handle_v3_route(
            &make_req("GET", "/api/notes/list", None),
            &HashMap::new(),
            &shell,
        )
        .expect("notes list");
        let n_list_json: serde_json::Value = serde_json::from_slice(&n_list.body).unwrap();
        assert_eq!(n_list_json["notes"].as_array().unwrap().len(), 0);

        // 3. Collections create -> add_item -> remove_item -> delete
        let c_create = make_req(
            "POST",
            "/api/collections/create",
            Some(serde_json::json!({ "title": "Col 1" })),
        );
        let c_create_resp =
            try_handle_v3_route(&c_create, &HashMap::new(), &shell).expect("col create");
        assert_eq!(c_create_resp.status, "200 OK");
        let col_id =
            serde_json::from_slice::<serde_json::Value>(&c_create_resp.body).unwrap()["id"]
                .as_str()
                .unwrap()
                .to_string();

        let ci_add = make_req(
            "POST",
            "/api/collections/add_item",
            Some(serde_json::json!({
                "collection_id": col_id,
                "kind": "page_link",
                "url": "https://example.com/item",
                "title": "Item 1"
            })),
        );
        let ci_add_resp =
            try_handle_v3_route(&ci_add, &HashMap::new(), &shell).expect("col add_item");
        assert_eq!(ci_add_resp.status, "200 OK");
        let item_id =
            serde_json::from_slice::<serde_json::Value>(&ci_add_resp.body).unwrap()["id"]
                .as_str()
                .unwrap()
                .to_string();

        let ci_rem = make_req(
            "POST",
            "/api/collections/remove_item",
            Some(serde_json::json!({ "collection_id": col_id, "item_id": item_id })),
        );
        let ci_rem_resp =
            try_handle_v3_route(&ci_rem, &HashMap::new(), &shell).expect("col remove_item");
        assert_eq!(ci_rem_resp.status, "200 OK");

        let c_del = make_req(
            "POST",
            "/api/collections/delete",
            Some(serde_json::json!({ "id": col_id })),
        );
        let c_del_resp =
            try_handle_v3_route(&c_del, &HashMap::new(), &shell).expect("col delete");
        assert_eq!(c_del_resp.status, "200 OK");
        let c_list = try_handle_v3_route(
            &make_req("GET", "/api/collections/list", None),
            &HashMap::new(),
            &shell,
        )
        .expect("col list");
        let c_list_json: serde_json::Value = serde_json::from_slice(&c_list.body).unwrap();
        assert_eq!(c_list_json["collections"].as_array().unwrap().len(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_feat05_parse_remote_search_suggestions_formats_and_sanitization() {
        // 1. OpenSearch JSON (DDG type=list / Google / Bing / Wikipedia / Kagi / Startpage)
        let opensearch = br#"["rust", ["rust lang", "rust book", "rust playground"]]"#;
        assert_eq!(
            parse_remote_search_suggestions(opensearch),
            vec!["rust lang", "rust book", "rust playground"]
        );

        // 2. Brave array format
        let brave_arr = br#"["brave", ["brave search", "brave browser"]]"#;
        assert_eq!(
            parse_remote_search_suggestions(brave_arr),
            vec!["brave search", "brave browser"]
        );

        // 3. Brave object format: { results: [{ query }] }
        let brave_obj =
            br#"{"results": [{"query": "brave rust"}, {"query": "brave docs"}, {"query": "BRAVE RUST"}]}"#;
        assert_eq!(
            parse_remote_search_suggestions(brave_obj),
            vec!["brave rust", "brave docs"]
        );

        // 4. Qwant format: { data: { items: [{ value }] } }
        let qwant = br#"{"status":"success","data":{"items":[{"value":"qwant privacy"},{"value":"qwant maps"}]}}"#;
        assert_eq!(
            parse_remote_search_suggestions(qwant),
            vec!["qwant privacy", "qwant maps"]
        );

        // 5. Malformed / empty / non-UTF8 / oversized (> 32 KiB)
        assert!(parse_remote_search_suggestions(b"").is_empty());
        assert!(parse_remote_search_suggestions(b"not json at all").is_empty());
        assert!(parse_remote_search_suggestions(b"\xff\xfe\x00").is_empty());
        let oversized = vec![b' '; 33 * 1024];
        assert!(parse_remote_search_suggestions(&oversized).is_empty());

        // 6. Control characters stripped/sanitized, max 120 chars, max 6 results, deduped
        let long_item = "a".repeat(200);
        let payload = serde_json::json!([
            "test",
            [
                "rust\u{0000}lang\u{0007}\u{001b}\nworld\t!",
                "   \u{0000}\u{0001}  ",
                long_item,
                "item 3",
                "ITEM 3",
                "item 4",
                "item 5",
                "item 6",
                "item 7 should be dropped",
                "item 8 should be dropped"
            ]
        ]);
        let parsed = parse_remote_search_suggestions(&serde_json::to_vec(&payload).unwrap());
        assert_eq!(parsed.len(), 6, "must cap at 6 suggestions");
        assert_eq!(parsed[0], "rustlang world !");
        assert!(
            parsed
                .iter()
                .all(|s| !s.chars().any(|c| c.is_control()) && s.chars().count() <= 120),
            "every suggestion must be control-char-free and <= 120 chars"
        );
        assert_eq!(parsed[1].chars().count(), 120);
        assert_eq!(parsed[5], "item 6");
    }

    #[test]
    fn test_feat05_validate_remote_suggest_url_ssrf_guards() {
        assert!(validate_remote_suggest_url("https://duckduckgo.com/ac/?q=rust&type=list").is_ok());
        assert!(validate_remote_suggest_url("https://api.qwant.com/v3/suggest?q=rust").is_ok());

        for bad in [
            "http://duckduckgo.com/ac/?q=rust",
            "https://localhost/ac?q=rust",
            "https://sub.localhost/ac?q=rust",
            "https://router.local/ac?q=rust",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://intranet/ac?q=rust",
            "https://127.0.0.1/ac?q=rust",
            "https://10.0.0.1/ac?q=rust",
            "https://172.16.0.5/ac?q=rust",
            "https://192.168.1.1/ac?q=rust",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/ac?q=rust",
            "https://[fc00::1]/ac?q=rust",
            "https://[fe80::1]/ac?q=rust",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_remote_suggest_url(bad).is_err(),
                "must reject SSRF/non-HTTPS URL: {}",
                bad
            );
        }
    }

    #[test]
    fn test_feat05_remote_suggest_route_privacy_and_input_guards() {
        use singularity_settings_registry::schema::SettingValue;

        let dir = unique_dir("feat05-remote-suggest");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));
        let make_get = |q: &str| -> (ParsedHttpRequest, HashMap<String, String>) {
            let req = ParsedHttpRequest {
                method: "GET".to_string(),
                path: "/api/omnibox/remote_suggest".to_string(),
                query: format!("q={}", q),
                headers: HashMap::new(),
                body: Zeroizing::new(Vec::new()),
            };
            let mut params = HashMap::new();
            params.insert("q".to_string(), q.to_string());
            (req, params)
        };

        // 1. Default setting is false -> immediately returns empty + disabled: true (no network)
        let (req, params) = make_get("rust programming");
        let resp = try_handle_v3_route(&req, &params, &shell).expect("remote_suggest routed");
        assert_eq!(resp.status, "200 OK");
        let json: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(json["disabled"], true);
        assert_eq!(json["suggestions"].as_array().unwrap().len(), 0);

        // 2. Enabled in settings, but private browsing active -> immediately returns empty + disabled: true
        {
            let mut sh = shell.lock().unwrap();
            sh.core
                .settings
                .set(
                    "omnibox.suggestions.search_autocomplete_enabled",
                    SettingValue::Bool(true),
                )
                .expect("enable search_autocomplete");
            sh.private_browsing_active = true;
        }
        let (req_priv, params_priv) = make_get("rust programming");
        let resp_priv =
            try_handle_v3_route(&req_priv, &params_priv, &shell).expect("remote_suggest routed");
        assert_eq!(resp_priv.status, "200 OK");
        let json_priv: serde_json::Value = serde_json::from_slice(&resp_priv.body).unwrap();
        assert_eq!(json_priv["disabled"], true);
        assert_eq!(json_priv["suggestions"].as_array().unwrap().len(), 0);

        // 3. Enabled & non-private, but URL / bang / too-short / too-long queries -> empty + disabled: true (zero network)
        {
            let mut sh = shell.lock().unwrap();
            sh.private_browsing_active = false;
        }
        let too_long = "x".repeat(161);
        for blocked_q in [
            "",
            "a",
            too_long.as_str(),
            "https://example.com/secret?token=123",
            "http://example.com",
            "localhost",
            "localhost:8080/admin",
            "browser://settings",
            "singularity://vault",
            "!g rust",
            "!w singularity",
        ] {
            let (req_q, params_q) = make_get(blocked_q);
            let resp_q =
                try_handle_v3_route(&req_q, &params_q, &shell).expect("remote_suggest routed");
            assert_eq!(resp_q.status, "200 OK");
            let j: serde_json::Value = serde_json::from_slice(&resp_q.body).unwrap();
            assert_eq!(
                j["disabled"], true,
                "blocked query {:?} must return disabled: true without network",
                blocked_q
            );
            assert_eq!(j["suggestions"].as_array().unwrap().len(), 0);
        }

        // 4. Custom default engine with local/non-HTTPS suggest URL -> rejected without network
        {
            let mut sh = shell.lock().unwrap();
            let ssrf_engine = SearchEngineEntry {
                id: "ssrf_test".into(),
                name: "SSRF Test".into(),
                keyword: "st".into(),
                search_url_template: "https://example.com/?q={searchTerms}".into(),
                suggest_url_template: Some("https://127.0.0.1:443/ac?q={searchTerms}".into()),
                method: Default::default(),
                post_params: Vec::new(),
                favicon_url: None,
                show_in_one_off_bar: false,
                enabled: true,
                is_builtin: false,
                host: Some("example.com".into()),
            };
            let add_err = sh.omnibox.search_engines.add_engine(ssrf_engine);
            assert!(
                add_err.is_err(),
                "add_engine must reject loopback suggest_url_template, got: {:?}",
                add_err
            );
            // Also verify remote_suggest returns disabled: true when a non-HTTPS/local engine template
            // is absent or unreachable without issuing network requests.
            let mut http_engine = SearchEngineEntry {
                id: "ssrf_test".into(),
                name: "SSRF Test".into(),
                keyword: "st".into(),
                search_url_template: "https://example.com/?q={searchTerms}".into(),
                suggest_url_template: None,
                method: Default::default(),
                post_params: Vec::new(),
                favicon_url: None,
                show_in_one_off_bar: false,
                enabled: true,
                is_builtin: false,
                host: Some("example.com".into()),
            };
            http_engine.suggest_url_template = None;
            sh.omnibox
                .search_engines
                .add_engine(http_engine)
                .expect("add test engine without suggest url");
            sh.omnibox
                .search_engines
                .set_default_engine("ssrf_test", false)
                .expect("set default test engine");
        }
        let (req_ssrf, params_ssrf) = make_get("hello world");
        let resp_ssrf =
            try_handle_v3_route(&req_ssrf, &params_ssrf, &shell).expect("remote_suggest routed");
        assert_eq!(resp_ssrf.status, "200 OK");
        let json_ssrf: serde_json::Value = serde_json::from_slice(&resp_ssrf.body).unwrap();
        assert_eq!(json_ssrf["disabled"], true);
        assert_eq!(json_ssrf["suggestions"].as_array().unwrap().len(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_feat08_bookmarks_nested_netscape_roundtrip_update_move_undo_redo_and_sync() {
        let make_post = |path: &str, payload: serde_json::Value| make_req("POST", path, Some(payload));
        let temp_shell = |prefix: &str| -> (Arc<Mutex<SingularityBrowserShell>>, PathBuf) {
            let mut rnd = [0u8; 8];
            OsRng.fill_bytes(&mut rnd);
            let dir = std::env::temp_dir().join(format!(
                "singularity-{}-{}-{}",
                prefix,
                std::process::id(),
                hex::encode(rnd)
            ));
            let shell = Arc::new(Mutex::new(
                SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
            ));
            (shell, dir)
        };
        let (shell, dir) = temp_shell("feat08-bm-mgr");
        let (shell2, dir2) = temp_shell("feat08-bm-rt");

        // 1. Create nested folder hierarchy on Bookmark Bar (Work -> Rust) and Other Bookmarks (Archive)
        let f_work_resp = try_handle_v3_route(
            &make_post(
                "/api/bookmarks/create",
                serde_json::json!({
                    "is_folder": true,
                    "parent_id": ROOT_BOOKMARK_BAR,
                    "title": "Work"
                }),
            ),
            &HashMap::new(),
            &shell,
        )
        .expect("create Work");
        assert_eq!(f_work_resp.status, "200 OK");
        let f_work_id = serde_json::from_slice::<serde_json::Value>(&f_work_resp.body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let f_rust_resp = try_handle_v3_route(
            &make_post(
                "/api/bookmarks/create",
                serde_json::json!({
                    "is_folder": true,
                    "parent_id": f_work_id,
                    "title": "Rust"
                }),
            ),
            &HashMap::new(),
            &shell,
        )
        .expect("create Rust");
        assert_eq!(f_rust_resp.status, "200 OK");
        let f_rust_id = serde_json::from_slice::<serde_json::Value>(&f_rust_resp.body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let f_other_resp = try_handle_v3_route(
            &make_post(
                "/api/bookmarks/create",
                serde_json::json!({
                    "is_folder": true,
                    "parent_id": ROOT_OTHER_BOOKMARKS,
                    "title": "Archive"
                }),
            ),
            &HashMap::new(),
            &shell,
        )
        .expect("create Archive");
        assert_eq!(f_other_resp.status, "200 OK");
        let f_other_id = serde_json::from_slice::<serde_json::Value>(&f_other_resp.body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Rejects unsafe scheme on /api/bookmarks/create
        let bad_create = try_handle_v3_route(
            &make_post(
                "/api/bookmarks/create",
                serde_json::json!({
                    "is_folder": false,
                    "parent_id": f_rust_id,
                    "title": "XSS",
                    "url": "javascript:alert(1)"
                }),
            ),
            &HashMap::new(),
            &shell,
        )
        .expect("bad create");
        assert_eq!(bad_create.status, "400 Bad Request");

        // Create URL bookmarks inside nested folders
        let bm1_resp = try_handle_v3_route(
            &make_post(
                "/api/bookmarks/create",
                serde_json::json!({
                    "is_folder": false,
                    "parent_id": f_rust_id,
                    "title": "Rust Book",
                    "url": "https://doc.rust-lang.org/book/"
                }),
            ),
            &HashMap::new(),
            &shell,
        )
        .expect("create bm1");
        assert_eq!(bm1_resp.status, "200 OK");
        let bm1_id = serde_json::from_slice::<serde_json::Value>(&bm1_resp.body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let bm2_resp = try_handle_v3_route(
            &make_post(
                "/api/bookmarks/create",
                serde_json::json!({
                    "is_folder": false,
                    "parent_id": f_other_id,
                    "title": "Archive Ref",
                    "url": "https://archive.example.org/doc"
                }),
            ),
            &HashMap::new(),
            &shell,
        )
        .expect("create bm2");
        assert_eq!(bm2_resp.status, "200 OK");

        // 2. Update title & URL, then move bm1 to Archive, then undo & redo move
        let upd_resp = try_handle_v3_route(
            &make_post(
                "/api/bookmarks/update",
                serde_json::json!({
                    "id": bm1_id,
                    "title": "The Rust Book",
                    "url": "https://doc.rust-lang.org/book/ch01.html"
                }),
            ),
            &HashMap::new(),
            &shell,
        )
        .expect("update bm1");
        assert_eq!(upd_resp.status, "200 OK");

        let mv_resp = try_handle_v3_route(
            &make_post(
                "/api/bookmarks/move",
                serde_json::json!({
                    "id": bm1_id,
                    "parent_id": f_other_id,
                    "position": 0
                }),
            ),
            &HashMap::new(),
            &shell,
        )
        .expect("move bm1");
        assert_eq!(mv_resp.status, "200 OK");
        {
            let s = shell.lock().unwrap();
            assert_eq!(
                s.bookmarks_store.get_node(&bm1_id).unwrap().parent_id.as_deref(),
                Some(f_other_id.as_str())
            );
        }

        // Undo moves bm1 back into Rust folder
        let undo_mv = try_handle_v3_route(
            &make_post("/api/bookmarks/undo", serde_json::json!({})),
            &HashMap::new(),
            &shell,
        )
        .expect("undo move");
        assert_eq!(undo_mv.status, "200 OK");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&undo_mv.body).unwrap()["ok"],
            serde_json::json!(true)
        );
        {
            let s = shell.lock().unwrap();
            assert_eq!(
                s.bookmarks_store.get_node(&bm1_id).unwrap().parent_id.as_deref(),
                Some(f_rust_id.as_str())
            );
        }

        // Redo moves bm1 back to Archive, then Undo returns it to Rust
        let redo_mv = try_handle_v3_route(
            &make_post("/api/bookmarks/redo", serde_json::json!({})),
            &HashMap::new(),
            &shell,
        )
        .expect("redo move");
        assert_eq!(redo_mv.status, "200 OK");
        {
            let s = shell.lock().unwrap();
            assert_eq!(
                s.bookmarks_store.get_node(&bm1_id).unwrap().parent_id.as_deref(),
                Some(f_other_id.as_str())
            );
        }
        let _ = try_handle_v3_route(
            &make_post("/api/bookmarks/undo", serde_json::json!({})),
            &HashMap::new(),
            &shell,
        )
        .expect("undo back to Rust");

        // 3. Delete folder Work -> removes descendant URL from roaming.profile.bookmarks; Undo restores it
        let del_folder = try_handle_v3_route(
            &make_post("/api/bookmarks/delete", serde_json::json!({ "id": f_work_id })),
            &HashMap::new(),
            &shell,
        )
        .expect("delete Work folder");
        assert_eq!(del_folder.status, "200 OK");
        {
            let s = shell.lock().unwrap();
            assert!(
                !s.roaming
                    .profile
                    .bookmarks
                    .iter()
                    .any(|b| b.url == "https://doc.rust-lang.org/book/ch01.html"),
                "deleting a folder must remove descendant URLs from roaming.profile.bookmarks"
            );
        }
        let undo_del = try_handle_v3_route(
            &make_post("/api/bookmarks/undo", serde_json::json!({})),
            &HashMap::new(),
            &shell,
        )
        .expect("undo delete folder");
        assert_eq!(undo_del.status, "200 OK");
        {
            let s = shell.lock().unwrap();
            assert!(
                s.roaming
                    .profile
                    .bookmarks
                    .iter()
                    .any(|b| b.url == "https://doc.rust-lang.org/book/ch01.html"),
                "undoing folder delete must restore descendant URLs in roaming.profile.bookmarks"
            );
        }

        // 4. Duplicate creation + merge_duplicates
        let _ = try_handle_v3_route(
            &make_post(
                "/api/bookmarks/create",
                serde_json::json!({
                    "is_folder": false,
                    "parent_id": ROOT_BOOKMARK_BAR,
                    "title": "Rust Book Copy",
                    "url": "https://doc.rust-lang.org/book/ch01.html"
                }),
            ),
            &HashMap::new(),
            &shell,
        )
        .expect("create dupe");
        let merge_resp = try_handle_v3_route(
            &make_post("/api/bookmarks/merge_duplicates", serde_json::json!({})),
            &HashMap::new(),
            &shell,
        )
        .expect("merge dupes");
        assert_eq!(merge_resp.status, "200 OK");
        let merge_json: serde_json::Value = serde_json::from_slice(&merge_resp.body).unwrap();
        assert_eq!(merge_json["merged"], serde_json::json!(1));

        // 5. Netscape HTML hierarchical round-trip: export from shell -> import into clean shell2
        let exp_req = make_req("GET", "/api/bookmarks/export_netscape", None);
        let exp_resp =
            try_handle_v3_route(&exp_req, &HashMap::new(), &shell).expect("export netscape");
        assert_eq!(exp_resp.status, "200 OK");
        let exported_html = String::from_utf8(exp_resp.body.to_vec()).expect("utf8 html");
        assert!(exported_html.contains("PERSONAL_TOOLBAR_FOLDER=\"true\""));
        assert!(exported_html.contains("Work"));
        assert!(exported_html.contains("Rust"));
        assert!(exported_html.contains("Archive"));

        let imp_resp = try_handle_v3_route(
            &make_post(
                "/api/bookmarks/import_netscape",
                serde_json::json!({ "html": exported_html }),
            ),
            &HashMap::new(),
            &shell2,
        )
        .expect("import netscape");
        assert_eq!(imp_resp.status, "200 OK");
        let imp_json: serde_json::Value = serde_json::from_slice(&imp_resp.body).unwrap();
        assert!(imp_json["imported"].as_u64().unwrap() >= 5);

        {
            let s2 = shell2.lock().unwrap();
            let bar_children = s2.bookmarks_store.children_of(ROOT_BOOKMARK_BAR);
            let work = bar_children
                .iter()
                .find(|n| n.kind == BookmarkNodeKind::Folder && n.title == "Work")
                .expect("Work folder preserved on Bookmark Bar");
            let rust = s2
                .bookmarks_store
                .children_of(&work.id)
                .into_iter()
                .find(|n| n.kind == BookmarkNodeKind::Folder && n.title == "Rust")
                .expect("Nested Rust folder preserved inside Work");
            assert!(
                s2.bookmarks_store
                    .children_of(&rust.id)
                    .iter()
                    .any(|n| n.url.as_deref() == Some("https://doc.rust-lang.org/book/ch01.html")),
                "Nested bookmark preserved inside Work -> Rust"
            );

            let other_children = s2.bookmarks_store.children_of(ROOT_OTHER_BOOKMARKS);
            let arch = other_children
                .iter()
                .find(|n| n.kind == BookmarkNodeKind::Folder && n.title == "Archive")
                .expect("Archive folder preserved under Other Bookmarks");
            assert!(
                s2.bookmarks_store
                    .children_of(&arch.id)
                    .iter()
                    .any(|n| n.url.as_deref() == Some("https://archive.example.org/doc")),
                "Archive bookmark preserved under Other Bookmarks"
            );

            // Roaming profile bookmarks synced after import_netscape
            assert!(s2
                .roaming
                .profile
                .bookmarks
                .iter()
                .any(|b| b.url == "https://doc.rust-lang.org/book/ch01.html"));
            assert!(s2
                .roaming
                .profile
                .bookmarks
                .iter()
                .any(|b| b.url == "https://archive.example.org/doc"));
        }

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn test_feat14_search_engines_persistence_and_keybinds_snapshot_routes() {
        let make_post = |path: &str, payload: serde_json::Value| make_req("POST", path, Some(payload));
        let temp_shell = |prefix: &str| {
            let dir = unique_dir(prefix);
            let shell = Arc::new(Mutex::new(
                SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
            ));
            (shell, dir)
        };
        let (shell, dir) = temp_shell("feat14-api");
        let empty = HashMap::new();

        // 1. Reject invalid search URL template (missing %s / {searchTerms} or unsafe scheme)
        for bad_url in [
            "https://example.com/search?q=no_placeholder",
            "javascript:alert('%s')",
            "ftp://files.example.com/q=%s",
        ] {
            let req = make_post(
                "/api/search_engines/upsert",
                serde_json::json!({
                    "id": "bad_eng",
                    "name": "Bad Engine",
                    "keyword": "bad",
                    "search_url_template": bad_url
                }),
            );
            let resp = try_handle_v3_route(&req, &empty, &shell).expect("routed");
            assert_eq!(resp.status, "400 Bad Request", "must reject {bad_url}");
        }

        // 2. Upsert valid %s search engine -> persists to search_engines.json
        let upsert_req = make_post(
            "/api/search_engines/upsert",
            serde_json::json!({
                "id": "custom_mdn_fr",
                "name": "MDN FR",
                "keyword": "mdnfr",
                "search_url_template": "https://developer.mozilla.org/fr/search?q=%s"
            }),
        );
        let upsert_resp = try_handle_v3_route(&upsert_req, &empty, &shell).expect("routed");
        assert_eq!(upsert_resp.status, "200 OK");
        assert!(dir.join("search_engines.json").is_file());

        // 3. Set as private default -> updates search_engines.json and profile.private_search_engine
        let def_req = make_post(
            "/api/search_engines/set_default",
            serde_json::json!({ "id": "custom_mdn_fr", "private": true }),
        );
        let def_resp = try_handle_v3_route(&def_req, &empty, &shell).expect("routed");
        assert_eq!(def_resp.status, "200 OK");

        // Reload shell from disk to verify persistence
        let reloaded = SingularityBrowserShell::launch_at_dir(dir.clone()).expect("reload");
        assert!(reloaded
            .omnibox
            .search_engines
            .get_engine("custom_mdn_fr")
            .is_some());
        assert_eq!(
            reloaded.omnibox.search_engines.default_private_engine_id,
            "custom_mdn_fr"
        );
        assert_eq!(
            reloaded.roaming.profile.private_search_engine,
            "custom_mdn_fr"
        );

        // Switch private default back to duckduckgo so custom_mdn_fr can be deleted
        let reset_def_req = make_post(
            "/api/search_engines/set_default",
            serde_json::json!({ "id": "ddg", "private": true }),
        );
        let reset_def_resp = try_handle_v3_route(&reset_def_req, &empty, &shell).expect("routed");
        assert_eq!(reset_def_resp.status, "200 OK");

        let del_req = make_post(
            "/api/search_engines/delete",
            serde_json::json!({ "id": "custom_mdn_fr" }),
        );
        let del_resp = try_handle_v3_route(&del_req, &empty, &shell).expect("routed");
        assert_eq!(del_resp.status, "200 OK");

        let reloaded2 = SingularityBrowserShell::launch_at_dir(dir.clone()).expect("reload2");
        assert!(reloaded2
            .omnibox
            .search_engines
            .get_engine("custom_mdn_fr")
            .is_none());

        // 4. Keybind routes invalidate/refresh the global CEF keybind snapshot
        let _kb_guard = crate::shell::GLOBAL_KEYBIND_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let kb_set = make_post(
            "/api/keybinds/set",
            serde_json::json!({ "command_id": "page.print", "sequence": "Ctrl+Shift+P" }),
        );
        let kb_set_resp = try_handle_v3_route(&kb_set, &empty, &shell).expect("routed");
        assert_eq!(kb_set_resp.status, "200 OK");
        assert_eq!(
            crate::shell::resolve_global_cef_keybind(true, false, true, false, "P"),
            crate::shell::CefKeybindDecision::DispatchCommand("page.print".into())
        );
        assert_eq!(
            crate::shell::resolve_global_cef_keybind(true, false, false, false, "P"),
            crate::shell::CefKeybindDecision::Suppressed
        );

        let kb_reset = make_post("/api/keybinds/reset", serde_json::json!({ "all": true }));
        let kb_reset_resp = try_handle_v3_route(&kb_reset, &empty, &shell).expect("routed");
        assert_eq!(kb_reset_resp.status, "200 OK");
        assert_eq!(
            crate::shell::resolve_global_cef_keybind(true, false, false, false, "P"),
            crate::shell::CefKeybindDecision::FallbackToDefault
        );

        let kb_preset = make_post("/api/keybinds/preset", serde_json::json!({ "preset": "vivaldi" }));
        let kb_preset_resp = try_handle_v3_route(&kb_preset, &empty, &shell).expect("routed");
        assert_eq!(kb_preset_resp.status, "200 OK");
        assert_eq!(
            crate::shell::resolve_global_cef_keybind(false, false, false, false, "F2"),
            crate::shell::CefKeybindDecision::DispatchCommand("ui.command_palette".into())
        );

        // Reset global snapshot back to ChromeEdge default
        let kb_chrome = make_post(
            "/api/keybinds/preset",
            serde_json::json!({ "preset": "chrome_edge" }),
        );
        let _ = try_handle_v3_route(&kb_chrome, &empty, &shell);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_feat10_is_safe_autofill_origin_strict_https_localhost_and_cross_origin_rejection() {
        // 1. Valid HTTPS same-origin (including case & default port normalization)
        assert_eq!(
            is_safe_autofill_origin("https://github.com/login", "https://github.com/session"),
            Some("https://github.com".to_string())
        );
        assert_eq!(
            is_safe_autofill_origin("https://GitHub.COM:443/login", "https://github.com/login"),
            Some("https://github.com".to_string())
        );
        assert_eq!(
            is_safe_autofill_origin(
                "https://app.example.com:8443/a",
                "https://app.example.com:8443/b"
            ),
            Some("https://app.example.com:8443".to_string())
        );

        // 2. Valid loopback HTTP origins (localhost, 127.0.0.1, [::1])
        assert_eq!(
            is_safe_autofill_origin("http://localhost:3000/login", "http://localhost:3000/form"),
            Some("http://localhost:3000".to_string())
        );
        assert_eq!(
            is_safe_autofill_origin("http://127.0.0.1:8080/a", "http://127.0.0.1:8080/b"),
            Some("http://127.0.0.1:8080".to_string())
        );
        assert_eq!(
            is_safe_autofill_origin("http://[::1]:8080/a", "http://[::1]:8080/b"),
            Some("http://[::1]:8080".to_string())
        );
        assert_eq!(
            is_safe_autofill_origin("http://localhost/login", "http://localhost:80/login"),
            Some("http://localhost".to_string())
        );

        // 3. Reject cross-origin iframes (different host, subdomain, port, or scheme)
        assert_eq!(
            is_safe_autofill_origin("https://github.com/login", "https://evil.com/iframe"),
            None
        );
        assert_eq!(
            is_safe_autofill_origin("https://github.com/login", "https://auth.github.com/login"),
            None
        );
        assert_eq!(
            is_safe_autofill_origin("https://github.com:8443/login", "https://github.com/login"),
            None
        );
        assert_eq!(
            is_safe_autofill_origin("http://localhost:3000/login", "http://localhost:4000/login"),
            None
        );
        assert_eq!(
            is_safe_autofill_origin("http://localhost/login", "http://127.0.0.1/login"),
            None
        );
        assert_eq!(
            is_safe_autofill_origin("https://github.com/login", "about:blank"),
            None
        );

        // 4. Reject public HTTP, fake localhost lookalikes, non-HTTP schemes, userinfo, and backslash confusion
        for bad in [
            "http://example.com/login",
            "http://github.com/login",
            "http://localhost.evil.com/login",
            "http://127.0.0.2/login",
            "http://0.0.0.0/login",
            "http://192.168.1.1/login",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,<input type=password>",
            "blob:https://github.com/uuid",
            "https://user:pass@github.com/login",
            "https://github.com\\@evil.com/login",
            "https://github.com/login\r\nX-Inject: 1",
            "",
        ] {
            assert_eq!(
                is_safe_autofill_origin(bad, bad),
                None,
                "unsafe origin must be rejected: {:?}",
                bad
            );
        }
    }

    #[test]
    fn test_feat10_autofill_matches_endpoint_never_leaks_passwords_and_respects_lock_and_origin() {
        let make_get = |path: &str| make_req("GET", path, None);
        let make_post =
            |path: &str, payload: serde_json::Value| make_req("POST", path, Some(payload));
        let dir = unique_dir("feat10-autofill-matches");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));
        let secret_pw = "Super$ecret!Autofill#99";

        // 1. Locked vault on safe HTTPS URL -> locked: true, matches: []
        let mut params = HashMap::new();
        params.insert("url".into(), "https://github.com/login".into());
        let get_req = make_get("/api/vault/autofill/matches");
        let resp_locked =
            try_handle_v3_route(&get_req, &params, &shell).expect("matches routed");
        assert_eq!(resp_locked.status, "200 OK");
        let json_locked: serde_json::Value = serde_json::from_slice(&resp_locked.body).unwrap();
        assert_eq!(json_locked["safe"], true);
        assert_eq!(json_locked["locked"], true);
        assert_eq!(json_locked["matches"].as_array().unwrap().len(), 0);

        // 2. Unlock vault and insert two credentials (github.com + gitlab.com)
        {
            let mut s = shell.lock().unwrap();
            s.vault.set_kdf_config(singularity_vault::Argon2idConfig {
                memory_kib: 4096,
                iterations: 1,
                parallelism: 1,
            });
            s.vault.reset_unlocked_empty();
            s.set_verified_vault_master(b"Master!Key#Feat10".to_vec());
            s.vault
                .add_credential(singularity_vault::VaultCredentialEntry {
                    id: "cred-gh-1".into(),
                    origin_url: "https://github.com".into(),
                    username: "alice@example.com".into(),
                    password_secret: secret_pw.into(),
                    totp_secret_base32: None,
                    totp_algorithm: singularity_vault::TotpAlgorithm::Sha1,
                    totp_digits: 6,
                    totp_period_sec: 30,
                    notes: String::new(),
                })
                .unwrap();
            s.vault
                .add_credential(singularity_vault::VaultCredentialEntry {
                    id: "cred-gl-2".into(),
                    origin_url: "https://gitlab.com".into(),
                    username: "bob@example.com".into(),
                    password_secret: "OtherSecret#22".into(),
                    totp_secret_base32: None,
                    totp_algorithm: singularity_vault::TotpAlgorithm::Sha1,
                    totp_digits: 6,
                    totp_period_sec: 30,
                    notes: String::new(),
                })
                .unwrap();
        }

        // 3. Public HTTP URL must be rejected even when unlocked
        let mut http_params = HashMap::new();
        http_params.insert("url".into(), "http://github.com/login".into());
        let resp_http =
            try_handle_v3_route(&get_req, &http_params, &shell).expect("matches routed");
        let json_http: serde_json::Value = serde_json::from_slice(&resp_http.body).unwrap();
        assert_eq!(json_http["safe"], false);
        assert_eq!(json_http["matches"].as_array().unwrap().len(), 0);

        // 4. Safe HTTPS URL returns ONLY matching account with {id, site, username} and ZERO password/secret fields
        let resp_ok = try_handle_v3_route(&get_req, &params, &shell).expect("matches routed");
        assert_eq!(resp_ok.status, "200 OK");
        let raw_body = std::str::from_utf8(&resp_ok.body).unwrap();
        assert!(
            !raw_body.contains(secret_pw),
            "autofill matches response MUST NEVER contain password plaintext"
        );
        assert!(
            !raw_body.contains("\"password\"") && !raw_body.contains("\"secret\""),
            "autofill matches response MUST NEVER expose password or secret fields"
        );
        let json_ok: serde_json::Value = serde_json::from_str(raw_body).unwrap();
        assert_eq!(json_ok["safe"], true);
        assert_eq!(json_ok["locked"], false);
        let matches = json_ok["matches"].as_array().unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["id"], "cred-gh-1");
        assert_eq!(matches[0]["username"], "alice@example.com");
        assert!(matches[0].get("site").and_then(|v| v.as_str()).is_some());
        assert!(matches[0].get("password").is_none());

        // 5. POST to /api/vault/autofill/matches is rejected (405)
        let post_req = make_post("/api/vault/autofill/matches", serde_json::json!({}));
        let resp_405 =
            try_handle_v3_route(&post_req, &params, &shell).expect("matches routed");
        assert_eq!(resp_405.status, "405 Method Not Allowed");

        // 6. Compact inline edit via /api/vault/items/upsert preserves existing password when omitted
        let edit_req = make_post(
            "/api/vault/items/upsert",
            serde_json::json!({
                "id": "cred-gh-1",
                "origin": "https://github.com/login",
                "username": "alice-new@example.com"
            }),
        );
        let edit_resp =
            try_handle_v3_route(&edit_req, &HashMap::new(), &shell).expect("upsert routed");
        assert_eq!(edit_resp.status, "200 OK");
        {
            let s = shell.lock().unwrap();
            let cred = s
                .vault
                .credentials()
                .unwrap()
                .iter()
                .find(|c| c.id == "cred-gh-1")
                .expect("edited cred exists");
            assert_eq!(cred.username, "alice-new@example.com");
            assert_eq!(cred.password_secret, secret_pw);
        }

        // 7. /api/vault/generate respects charset flags (digits-only, passphrase)
        let gen_digits = make_post(
            "/api/vault/generate",
            serde_json::json!({
                "mode": "password",
                "length": 16,
                "uppercase": false,
                "lowercase": false,
                "digits": true,
                "symbols": false
            }),
        );
        let gen_resp =
            try_handle_v3_route(&gen_digits, &HashMap::new(), &shell).expect("generate routed");
        assert_eq!(gen_resp.status, "200 OK");
        let gen_json: serde_json::Value = serde_json::from_slice(&gen_resp.body).unwrap();
        let gen_secret = gen_json["secret"].as_str().unwrap();
        assert_eq!(gen_secret.len(), 16);
        assert!(gen_secret.bytes().all(|b| b.is_ascii_digit()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_feat10_password_update_detection_and_autofill_script_hardening() {
        let creds = vec![singularity_vault::VaultCredentialEntry {
            id: "cred-1".into(),
            origin_url: "https://github.com/login".into(),
            username: "Alice@Example.com".into(),
            password_secret: "OldPass!123".into(),
            totp_secret_base32: None,
            totp_algorithm: singularity_vault::TotpAlgorithm::Sha1,
            totp_digits: 6,
            totp_period_sec: 30,
            notes: String::new(),
        }];

        // Same domain + same username + same password -> suppress prompt
        assert_eq!(
            classify_password_form_submission(&creds, "github.com", "alice@example.com", "OldPass!123"),
            PasswordPromptCheck::AlreadySavedExact
        );

        // Same domain + same username + DIFFERENT password -> prompt update with existing_id
        assert_eq!(
            classify_password_form_submission(&creds, "github.com", "alice@example.com", "NewPass!456"),
            PasswordPromptCheck::UpdateExisting {
                existing_id: "cred-1".into()
            }
        );

        // Subdomain match + different password -> prompt update
        assert_eq!(
            classify_password_form_submission(&creds, "auth.github.com", "alice@example.com", "NewPass!456"),
            PasswordPromptCheck::UpdateExisting {
                existing_id: "cred-1".into()
            }
        );

        // Different username -> SaveNew
        assert_eq!(
            classify_password_form_submission(&creds, "github.com", "bob@example.com", "NewPass!456"),
            PasswordPromptCheck::SaveNew
        );

        // Different domain -> SaveNew
        assert_eq!(
            classify_password_form_submission(&creds, "evil-github.com", "alice@example.com", "NewPass!456"),
            PasswordPromptCheck::SaveNew
        );

        // Hardened autofill script uses strict JSON encoding and checks top-frame + origin + password input type
        let script = build_vault_autofill_script(
            "https://github.com",
            "alice\"'\\<script>",
            "p@ss\"word\n'alert(1)",
        );
        assert!(script.contains("if (window.top !== window) return;"));
        assert!(script.contains("curOrigin !== expectedOrigin.toLowerCase()"));
        assert!(script.contains("String(pwEl.type || \"\").toLowerCase() === \"password\""));
        assert!(script.contains("new Event(\"input\""));
        assert!(script.contains("new Event(\"change\""));
        assert!(script.contains("\"https://github.com\""));
    }

    #[test]
    fn test_zone10_flags_policy_enforcement_and_option_index_validation() {
        let dir = std::env::temp_dir().join(format!(
            "singularity-zone10-flags-policy-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut sh = SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell");
        let policy_json = r#"{
            "flags.strict-origin-isolation": {
                "value": 1,
                "enforcement": "Mandatory"
            }
        }"#;
        let loaded = sh
            .policy
            .load_json_str(
                policy_json,
                singularity_settings_registry::PolicySource::LinuxManagedJson,
                singularity_settings_registry::PolicyEnforcement::Mandatory,
                "machine",
            )
            .expect("load mandatory flag policy");
        assert_eq!(loaded, 1);
        sh.policy.enforce_on_flags_store(&mut sh.flags);
        let enforced_idx = sh.flags.get("strict-origin-isolation").unwrap().current_index;
        assert_eq!(enforced_idx, 1);

        let shell = Arc::new(Mutex::new(sh));
        let params = HashMap::new();

        // 1. Attempting to override mandatory policy-locked flag via /api/flags/set MUST fail with 403
        let req_locked = make_req(
            "POST",
            "/api/flags/set",
            Some(serde_json::json!({
                "id": "strict-origin-isolation",
                "option_index": 2
            })),
        );
        let resp_locked =
            try_handle_v3_route(&req_locked, &params, &shell).expect("flags/set handled");
        assert_eq!(resp_locked.status, "403 Forbidden");
        assert_eq!(
            shell
                .lock()
                .unwrap()
                .flags
                .get("strict-origin-isolation")
                .unwrap()
                .current_index,
            1
        );

        // 2. Negative / non-integer option_index MUST be rejected with 400
        let req_bad_idx = make_req(
            "POST",
            "/api/flags/set",
            Some(serde_json::json!({
                "id": "smooth-scrolling",
                "option_index": -1
            })),
        );
        let resp_bad_idx =
            try_handle_v3_route(&req_bad_idx, &params, &shell).expect("flags/set bad idx");
        assert_eq!(resp_bad_idx.status, "400 Bad Request");

        // 3. /api/flags/reset_all MUST re-enforce mandatory policy on flags instead of resetting locked flags
        let req_reset = make_req("POST", "/api/flags/reset_all", Some(serde_json::json!({})));
        let resp_reset =
            try_handle_v3_route(&req_reset, &params, &shell).expect("flags/reset_all handled");
        assert_eq!(resp_reset.status, "200 OK");
        assert_eq!(
            shell
                .lock()
                .unwrap()
                .flags
                .get("strict-origin-isolation")
                .unwrap()
                .current_index,
            1,
            "mandatory policy flag must remain enforced after /api/flags/reset_all"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_zone10_totp_live_digits_overflow_and_algorithm_support() {
        let dir = std::env::temp_dir().join(format!(
            "singularity-zone10-totp-live-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let sh = SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell");
        let shell = Arc::new(Mutex::new(sh));
        let params = HashMap::new();

        // 1. Overflowing digits (2^32 + 6 = 4294967302) must NOT truncate to 6; must return 400
        let req_overflow = make_req(
            "POST",
            "/api/vault/totp_live",
            Some(serde_json::json!({
                "secret": "JBSWY3DPEHPK3PXP",
                "digits": 4_294_967_302u64
            })),
        );
        let resp_overflow =
            try_handle_v3_route(&req_overflow, &params, &shell).expect("totp_live overflow");
        assert_eq!(resp_overflow.status, "400 Bad Request");

        // 2. Invalid algorithm must return 400
        let req_bad_alg = make_req(
            "POST",
            "/api/vault/totp_live",
            Some(serde_json::json!({
                "secret": "JBSWY3DPEHPK3PXP",
                "algorithm": "MD5"
            })),
        );
        let resp_bad_alg =
            try_handle_v3_route(&req_bad_alg, &params, &shell).expect("totp_live bad alg");
        assert_eq!(resp_bad_alg.status, "400 Bad Request");

        // 3. Valid SHA256 algorithm succeeds and produces 8-digit code
        let req_sha256 = make_req(
            "POST",
            "/api/vault/totp_live",
            Some(serde_json::json!({
                "secret": "JBSWY3DPEHPK3PXP",
                "digits": 8,
                "period": 30,
                "algorithm": "SHA256"
            })),
        );
        let resp_sha256 =
            try_handle_v3_route(&req_sha256, &params, &shell).expect("totp_live sha256");
        assert_eq!(resp_sha256.status, "200 OK");
        let j: serde_json::Value = serde_json::from_slice(&resp_sha256.body).unwrap();
        assert_eq!(j["code"].as_str().unwrap().len(), 8);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_zone10_utf8_search_engine_suggest_and_json_integer_bounds() {
        // `shred_site` reaches the process-wide cookie hook that the cookie tests mock.
        let _hook_guard = super::routes_tools_privacy::feat07_privacy_routes_tests::COOKIE_HOOK_TEST_LOCK
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "singularity-zone10-validation-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let sh = SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell");
        let shell = Arc::new(Mutex::new(sh));
        let params = HashMap::new();

        // 1. Multi-byte UTF-8 in suggest_url_template must NOT panic (byte 7/8 non-char-boundary)
        let req_utf8 = make_req(
            "POST",
            "/api/search_engines/upsert",
            Some(serde_json::json!({
                "id": "utf8_test",
                "name": "UTF8 Test",
                "keyword": "u8",
                "search_url_template": "https://example.com/?q=%s",
                "suggest_url_template": "éééééééééé"
            })),
        );
        let resp_utf8 =
            try_handle_v3_route(&req_utf8, &params, &shell).expect("search_engines/upsert");
        assert_eq!(resp_utf8.status, "400 Bad Request");

        // 2. /api/performance/power_policy percent=256 must NOT wrap to 0; must return 400
        let req_pct = make_req(
            "POST",
            "/api/performance/power_policy",
            Some(serde_json::json!({
                "policy": "threshold",
                "percent": 256
            })),
        );
        let resp_pct =
            try_handle_v3_route(&req_pct, &params, &shell).expect("power_policy overflow");
        assert_eq!(resp_pct.status, "400 Bad Request");

        // 3. /api/vault/send_create max_views=4294967296 (2^32) must NOT wrap to 0; must return 400
        let req_send = make_req(
            "POST",
            "/api/vault/send_create",
            Some(serde_json::json!({
                "text": "hello",
                "password": "secret",
                "max_views": 4_294_967_296u64
            })),
        );
        let resp_send =
            try_handle_v3_route(&req_send, &params, &shell).expect("send_create overflow");
        assert_eq!(resp_send.status, "400 Bad Request");

        // 4. /api/permissions/set rejects empty or control-character origin
        let req_perm = make_req(
            "POST",
            "/api/permissions/set",
            Some(serde_json::json!({
                "origin": "   ",
                "kind": "camera",
                "decision": "allow"
            })),
        );
        let resp_perm =
            try_handle_v3_route(&req_perm, &params, &shell).expect("permissions/set empty");
        assert_eq!(resp_perm.status, "400 Bad Request");

        // 5. /api/privacy/cookies/delete_one rejects dot-only domain
        let req_dot = make_req(
            "POST",
            "/api/privacy/cookies/delete_one",
            Some(serde_json::json!({
                "domain": "..",
                "name": "sid",
                "path": "/"
            })),
        );
        let resp_dot =
            try_handle_v3_route(&req_dot, &params, &shell).expect("delete_one dot domain");
        assert_eq!(resp_dot.status, "400 Bad Request");

        // 6. /api/privacy/shred_site removes subdomain and custom-port permissions
        {
            let mut s = shell.lock().unwrap();
            s.permissions.set_permission(
                "https://sub.shredme.test",
                PermissionKind::Camera,
                PermissionDecision::Allow,
                PermissionScope::Permanent,
                unix_now(),
            );
            s.permissions.set_permission(
                "https://shredme.test:8443",
                PermissionKind::Microphone,
                PermissionDecision::Allow,
                PermissionScope::Permanent,
                unix_now(),
            );
            s.permissions.set_permission(
                "https://keepme.test",
                PermissionKind::Camera,
                PermissionDecision::Allow,
                PermissionScope::Permanent,
                unix_now(),
            );
        }
        let req_shred = make_req(
            "POST",
            "/api/privacy/shred_site",
            Some(serde_json::json!({
                "domain": "shredme.test"
            })),
        );
        let resp_shred =
            try_handle_v3_route(&req_shred, &params, &shell).expect("shred_site handled");
        assert_eq!(resp_shred.status, "200 OK");
        let j_shred: serde_json::Value = serde_json::from_slice(&resp_shred.body).unwrap();
        assert_eq!(j_shred["permissions_removed"], 2);
        {
            let s = shell.lock().unwrap();
            assert!(!s.permissions.grants.contains_key("https://sub.shredme.test"));
            assert!(!s.permissions.grants.contains_key("https://shredme.test:8443"));
            assert!(s.permissions.grants.contains_key("https://keepme.test"));
        }

        // 7. normalize_vault_domain rejects out-of-range and zero ports
        assert!(normalize_vault_domain("example.com:0").is_none());
        assert!(normalize_vault_domain("example.com:99999").is_none());
        assert_eq!(
            normalize_vault_domain("https://example.com:8443/login").as_deref(),
            Some("example.com")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_enhanced_power_saver_api_routes_and_core_reactors() {
        let dir = std::env::temp_dir().join(format!(
            "singularity-power-saver-api-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));
        let params = HashMap::new();

        // 1. Update power_policy to "below_30" and verify persistence + telemetry payload
        let req_pol = make_req(
            "POST",
            "/api/performance/power_policy",
            Some(serde_json::json!({ "policy": "below_30" })),
        );
        let resp_pol = try_handle_v3_route(&req_pol, &params, &shell).expect("power_policy routed");
        assert_eq!(resp_pol.status, "200 OK");
        let j_pol: serde_json::Value = serde_json::from_slice(&resp_pol.body).unwrap();
        assert_eq!(j_pol["policy"], "below_30");
        assert!(j_pol["telemetry"].is_object());

        // 2. Switch performance preset to "eco" -> engages power_saver_mode + pauses speculative preload
        let req_eco = make_req(
            "POST",
            "/api/performance/profile",
            Some(serde_json::json!({ "preset": "eco" })),
        );
        let resp_eco = try_handle_v3_route(&req_eco, &params, &shell).expect("profile routed");
        assert_eq!(resp_eco.status, "200 OK");
        let j_eco: serde_json::Value = serde_json::from_slice(&resp_eco.body).unwrap();
        assert_eq!(j_eco["power_saver_mode"], true);
        assert_eq!(j_eco["power"]["energy_saver_engaged"], true);
        assert_eq!(j_eco["power"]["shader_mode"], "StaticPaused");
        assert_eq!(j_eco["power"]["disable_speculative_preload"], true);
        {
            let s = shell.lock().unwrap();
            assert!(s.core.speculation_gate.energy_saver_active);
            assert_eq!(s.roaming.profile.power_saver_policy, "below_30");
            assert!(s.roaming.profile.power_saver_mode);
        }

        // 3. GET /api/performance/status reflects live telemetry, policy, and active eco mode
        let req_st = make_req("GET", "/api/performance/status", None);
        let resp_st = try_handle_v3_route(&req_st, &params, &shell).expect("status routed");
        assert_eq!(resp_st.status, "200 OK");
        let j_st: serde_json::Value = serde_json::from_slice(&resp_st.body).unwrap();
        assert_eq!(j_st["power_saver_mode"], true);
        assert_eq!(j_st["power_saver_policy"], "below_30");
        assert!(j_st["telemetry"].is_object());

        // 4. Switch to "ultra" -> disengages power_saver_mode
        let req_ultra = make_req(
            "POST",
            "/api/performance/profile",
            Some(serde_json::json!({ "preset": "ultra" })),
        );
        let resp_ultra = try_handle_v3_route(&req_ultra, &params, &shell).expect("ultra routed");
        assert_eq!(resp_ultra.status, "200 OK");
        let j_ultra: serde_json::Value = serde_json::from_slice(&resp_ultra.body).unwrap();
        assert_eq!(j_ultra["power_saver_mode"], false);

        let _ = std::fs::remove_dir_all(&dir);
    }
}





