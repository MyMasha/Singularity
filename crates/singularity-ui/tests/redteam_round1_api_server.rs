//! Red-Team Round 1 Prosecutor Proof Tests — UI Server, API v3, Extensions,
//! Shell, RoamingStore, HTTP/Protocol Hardening, and Win32/DRM/Updater Contracts.
//!
//! Every cross-platform test executes real production functions or sends real HTTP/1.1
//! requests over TCP loopback to a live `singularity_ui::run_interactive_browser_app`
//! server instance with full `Host`/`Origin`/`Sec-Fetch-Site`/`X-Singularity-Token`
//! enforcement. Source-level contract checks are used strictly for Windows-only files
//! (`drm_webview.rs`, `windows_loop.rs`, `updater.rs`) that are `#[cfg(target_os = "windows")]`.

mod common;

use common::{read_crate_file, slice_between, temp_dir_guard, TempDirGuard};
use singularity_core::{DownloadCategory, DownloadRoutingRule};
use singularity_settings_registry::schema::SettingValue;
use singularity_ui::api_v3::apply_permission_prompt_decision;
use singularity_ui::default_browser::is_safe_cli_launch_url;
use singularity_ui::extensions::{
    extension_allows_url, parse_omaha_update_xml, stage_extension_for_review, ExtensionMeta,
    NativeMessagingHost, SiteAccessMode,
};
use singularity_ui::roaming_store::{
    apply_media_timestamp_to_url, classify_tracker_or_malicious_cookie, unix_now, CookieThreatKind,
    EncryptedAuthTokenRecord, RoamingSingularityStore,
};
use singularity_ui::server::{
    classify_external_protocol_url, parse_http_url_authority, sanitize_suggested_filename,
    spawn_headless_ipc_server, ExternalProtocolVerdict,
};
use singularity_ui::SingularityBrowserShell;
use singularity_vault::{LoginPayload, VaultItem, VaultItemKind, VaultUriEntry};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::Duration;

/// Configures headless local keyfile fallback (for Linux CI without D-Bus Secret Service).
fn init_test_env() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        std::env::set_var("SINGULARITY_ALLOW_LOCAL_KEYFILE_FALLBACK", "1");
    });
}

struct LiveTestServer {
    port: u16,
    token: String,
    owned_dir: Option<TempDirGuard>,
}

impl Drop for LiveTestServer {
    fn drop(&mut self) {
        // NOTE: `spawn_headless_ipc_server` currently takes ownership of `shell` and does not
        // return a listener shutdown handle, so the loopback accept thread lives until test-binary
        // exit; dropping `owned_dir` guarantees the temp profile/vault/sync directory is always
        // deleted even on assertion panics.
        self.owned_dir.take();
    }
}

impl LiveTestServer {
    fn launch_default(prefix: &str) -> Self {
        Self::launch_with_setup(prefix, |_| {})
    }

    fn launch_with_setup<F>(prefix: &str, setup: F) -> Self
    where
        F: FnOnce(&mut SingularityBrowserShell),
    {
        init_test_env();
        let guard = temp_dir_guard(prefix);
        let dir = guard.path().to_path_buf();
        let mut srv = Self::launch_at_dir_with_setup(dir, setup);
        srv.owned_dir = Some(guard);
        srv
    }

    fn launch_at_dir_with_setup<F>(dir: PathBuf, setup: F) -> Self
    where
        F: FnOnce(&mut SingularityBrowserShell),
    {
        init_test_env();
        let mut shell =
            SingularityBrowserShell::launch_at_dir(dir).expect("launch isolated shell");
        // Use fast (4 MiB, 1 iter) real Argon2id parameters so vault HTTP tests remain snappy.
        let _ = shell
            .core
            .settings
            .set("vault.kdf.argon2id_memory_kib", SettingValue::Int(4096));
        let _ = shell
            .core
            .settings
            .set("vault.kdf.argon2id_iterations", SettingValue::Int(1));
        let _ = shell
            .core
            .settings
            .set("vault.kdf.argon2id_parallelism", SettingValue::Int(1));
        shell.sync_runtime_from_settings();
        setup(&mut shell);

        let (port, bootstrap_nonce) =
            spawn_headless_ipc_server(shell).expect("spawn headless IPC server");

        // Exchange one-time bootstrap nonce for the live `X-Singularity-Token` via real HTTP POST /.
        let form_body = format!("boot={}", bootstrap_nonce);
        let (status, html_bytes) = raw_http_request(
            port,
            "POST",
            "/",
            None,
            Some("application/x-www-form-urlencoded"),
            form_body.as_bytes(),
        );
        assert_eq!(status, "200 OK", "bootstrap POST / must return 200 OK");
        let html = String::from_utf8_lossy(&html_bytes);
        let start = [
            "window.__SINGULARITY_IPC_TOKEN__=\"",
            "const SINGULARITY_IPC_TOKEN = \"",
        ]
        .iter()
        .find_map(|m| html.find(m).map(|idx| idx + m.len()))
        .expect("bootstrapped UI HTML must contain SINGULARITY_IPC_TOKEN");
        let end = html[start..]
            .find('"')
            .expect("closing quote for SINGULARITY_IPC_TOKEN");
        let token = html[start..start + end].to_string();
        assert_eq!(token.len(), 64, "expected 256-bit hex IPC token");

        Self {
            port,
            token,
            owned_dir: None,
        }
    }

    fn get(&self, path_and_query: &str) -> (String, Vec<u8>) {
        raw_http_request(
            self.port,
            "GET",
            path_and_query,
            Some(&self.token),
            None,
            b"",
        )
    }

    fn parse_json_response(status: &str, body: &[u8], method: &str, path: &str) -> serde_json::Value {
        match serde_json::from_slice(body) {
            Ok(val) => val,
            Err(err) if status.starts_with('2') => panic!(
                "{method} {path} returned {status} with invalid JSON ({err}): {:?}",
                String::from_utf8_lossy(body)
            ),
            Err(_) => serde_json::Value::String(String::from_utf8_lossy(body).into_owned()),
        }
    }

    fn get_json(&self, path_and_query: &str) -> (String, serde_json::Value) {
        let (status, body) = self.get(path_and_query);
        let val = Self::parse_json_response(&status, &body, "GET", path_and_query);
        (status, val)
    }

    fn post_json(&self, path: &str, payload: &serde_json::Value) -> (String, serde_json::Value) {
        let raw = serde_json::to_vec(payload).expect("serialize JSON payload");
        let (status, body) = raw_http_request(
            self.port,
            "POST",
            path,
            Some(&self.token),
            Some("application/json"),
            &raw,
        );
        let val = Self::parse_json_response(&status, &body, "POST", path);
        (status, val)
    }

    fn unlock_vault(&self, master: &str) {
        let (st, val) = self.post_json("/api/vault/unlock", &serde_json::json!({ "master": master }));
        assert_eq!(st, "200 OK", "vault unlock failed: {}", val);
    }
}

fn raw_http_request(
    port: u16,
    method: &str,
    path_and_query: &str,
    token: Option<&str>,
    content_type: Option<&str>,
    body: &[u8],
) -> (String, Vec<u8>) {
    let mut stream =
        TcpStream::connect(("127.0.0.1", port)).expect("connect to live loopback server");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set write timeout");

    let mut req = format!(
        "{method} {path_and_query} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Origin: http://127.0.0.1:{port}\r\n\
         Sec-Fetch-Site: same-origin\r\n\
         Connection: close\r\n"
    );
    if let Some(tok) = token {
        req.push_str(&format!("X-Singularity-Token: {tok}\r\n"));
    }
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).expect("write HTTP headers");
    if !body.is_empty() {
        stream.write_all(body).expect("write HTTP body");
    }
    stream.flush().expect("flush HTTP request");

    let mut resp_bytes = Vec::new();
    stream
        .read_to_end(&mut resp_bytes)
        .expect("read HTTP response");

    let sep = resp_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response with header separator");
    let header_str = String::from_utf8_lossy(&resp_bytes[..sep]);
    let status_line = header_str.lines().next().expect("HTTP status line");
    let status = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .unwrap_or(status_line)
        .trim()
        .to_string();
    let resp_body = resp_bytes[sep + 4..].to_vec();
    (status, resp_body)
}

// ============================================================================
// 1. V-01 CRITICAL: Passkeys API must NEVER expose `secret_seed_hex`
// ============================================================================
#[test]
fn rt_b_r1_passkeys_api_never_exposes_secret_seed_hex() {
    let srv = LiveTestServer::launch_default("rt_b_r1_passkeys");
    srv.unlock_vault("S1ngularity!Passkey#2026");

    let (enroll_status, enroll_json) = srv.post_json(
        "/api/vault/passkeys/enroll",
        &serde_json::json!({
            "rp_id": "example.com",
            "rp_name": "Example Corp",
            "user_name": "alice@example.com",
            "display_name": "Alice"
        }),
    );
    assert_eq!(enroll_status, "200 OK", "passkey enroll failed: {enroll_json}");
    assert_eq!(enroll_json["ok"], true);
    let enroll_serialized = enroll_json.to_string();
    assert!(
        enroll_serialized.contains("credential_id_hex"),
        "enrolled passkey metadata must include credential_id_hex"
    );
    assert!(
        !enroll_serialized.contains("secret_seed_hex"),
        "V-01 CRITICAL: POST /api/vault/passkeys/enroll leaked raw private key material (`secret_seed_hex`) in HTTP JSON response!"
    );

    let (list_status, list_json) = srv.get_json("/api/vault/passkeys");
    assert_eq!(list_status, "200 OK", "GET /api/vault/passkeys failed: {list_json}");
    let list_serialized = list_json.to_string();
    assert!(
        list_serialized.contains("credential_id_hex"),
        "GET /api/vault/passkeys must list enrolled passkey metadata"
    );
    assert!(
        !list_serialized.contains("secret_seed_hex"),
        "V-01 CRITICAL: GET /api/vault/passkeys leaked raw private key material (`secret_seed_hex`) in HTTP JSON response!"
    );
}

// ============================================================================
// 2. V-03 HIGH: Polymorphic `/api/vault/items/upsert` must validate Login URLs
// ============================================================================
#[test]
fn rt_b_r1_vault_items_upsert_polymorphic_validates_urls_and_fields() {
    let srv = LiveTestServer::launch_default("rt_b_r1_vault_upsert");
    srv.unlock_vault("S1ngularity!Upsert#2026");

    let mut bad_login = LoginPayload::default();
    bad_login.username = "alice".to_string();
    bad_login.password = "Secret!123".to_string();
    bad_login.uris = vec![VaultUriEntry::base_domain("javascript:alert(1)")];
    let bad_item = VaultItem::new(
        "rt-xss-login-1",
        "XSS Login",
        VaultItemKind::Login(bad_login),
        unix_now(),
    );

    let (status, resp) = srv.post_json(
        "/api/vault/items/upsert",
        &serde_json::to_value(&bad_item).expect("serialize VaultItem"),
    );
    assert_eq!(
        status, "400 Bad Request",
        "V-03 HIGH: polymorphic POST /api/vault/items/upsert accepted `javascript:alert(1)` URI (status={status}, body={resp})"
    );

    let mut data_login = LoginPayload::default();
    data_login.username = "bob".to_string();
    data_login.password = "Secret!456".to_string();
    data_login.uris = vec![VaultUriEntry::base_domain(
        "data:text/html,<script>alert(1)</script>",
    )];
    let data_item = VaultItem::new(
        "rt-data-login-2",
        "Data URI Login",
        VaultItemKind::Login(data_login),
        unix_now(),
    );
    let (data_status, data_resp) = srv.post_json(
        "/api/vault/items/upsert",
        &serde_json::to_value(&data_item).expect("serialize data URI VaultItem"),
    );
    assert_eq!(
        data_status, "400 Bad Request",
        "V-03 HIGH: polymorphic POST /api/vault/items/upsert accepted `data:` URI (status={data_status}, body={data_resp})"
    );
}

// ============================================================================
// 3. V-04 HIGH: `/api/vault/save_prompt_decision` blocks cross-domain `existing_id`
//    hijacking AND refuses disk mutation of `password_never_save_domains` in private mode
// ============================================================================
#[test]
fn rt_b_r1_vault_save_prompt_blocks_cross_domain_existing_id_and_private_write() {
    // Part A: Cross-domain `existing_id` must NOT hijack bank.example's credential/TOTP to evil.example
    let srv = LiveTestServer::launch_default("rt_b_r1_save_prompt_xdom");
    srv.unlock_vault("S1ngularity!SavePrompt#2026");

    let (add_st, add_json) = srv.post_json(
        "/api/vault/items/upsert",
        &serde_json::json!({
            "origin": "https://bank.example/login",
            "username": "alice",
            "password": "BankOriginal!Password",
            "totp": "JBSWY3DPEHPK3PXP"
        }),
    );
    assert_eq!(add_st, "200 OK", "seed bank credential failed: {add_json}");
    let bank_id = add_json["id"]
        .as_str()
        .expect("seeded bank credential id")
        .to_string();

    let (hijack_st, hijack_json) = srv.post_json(
        "/api/vault/save_prompt_decision",
        &serde_json::json!({
            "decision": "save",
            "domain": "evil.example",
            "url": "https://evil.example/phish",
            "username": "attacker",
            "password": "EvilPassword!99",
            "existing_id": bank_id
        }),
    );
    // Whether rejected with 400 or saved as a brand-new separate credential ID,
    // bank.example's credential and TOTP secret MUST NEVER be overwritten or stolen by evil.example.
    let (get_st, _) = srv.get_json("/api/vault/items");
    assert_eq!(get_st, "405 Method Not Allowed", "GET /api/vault/items must be rejected");
    let (items_st, items_json) = srv.post_json("/api/vault/items", &serde_json::json!({}));
    assert_eq!(items_st, "200 OK", "POST /api/vault/items failed: {items_json}");
    let items = items_json["items"]
        .as_array()
        .expect("items array in /api/vault/items");

    let bank_item = items.iter().find(|it| it["id"].as_str() == Some(&bank_id));
    assert!(
        bank_item.is_some(),
        "V-04 HIGH: bank.example credential disappeared after cross-domain save_prompt_decision (status={hijack_st}, resp={hijack_json})"
    );
    let bank_item = bank_item.unwrap();
    let bank_uris = bank_item["kind"]["payload"]["uris"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let still_bank = bank_uris
        .iter()
        .any(|u| u["uri"].as_str().is_some_and(|s| s.contains("bank.example")));
    assert!(
        still_bank,
        "V-04 HIGH: cross-domain existing_id hijacked bank.example's credential URI to evil.example! item={bank_item}"
    );
    let evil_stole_totp = items.iter().any(|it| {
        let is_evil = it["kind"]["payload"]["uris"]
            .as_array()
            .is_some_and(|us| {
                us.iter()
                    .any(|u| u["uri"].as_str().is_some_and(|s| s.contains("evil.example")))
            });
        let has_bank_totp =
            it["kind"]["payload"]["totp_secret_base32"].as_str() == Some("JBSWY3DPEHPK3PXP");
        is_evil && has_bank_totp
    });
    assert!(
        !evil_stole_totp,
        "V-04 HIGH: cross-domain existing_id leaked bank.example's TOTP secret into an evil.example credential!"
    );

    // Part B: Private browsing mode `"save"` must NEVER mutate `roaming.profile.password_never_save_domains`
    let priv_dir_guard = temp_dir_guard("rt_b_r1_save_prompt_priv");
    let priv_dir = priv_dir_guard.path().to_path_buf();
    {
        init_test_env();
        let mut store = RoamingSingularityStore::open_at(priv_dir.clone()).expect("open store");
        store
            .profile
            .password_never_save_domains
            .push("secret-site.example".to_string());
        store.save_profile().expect("save initial never_save list");
    }

    let priv_srv = LiveTestServer::launch_at_dir_with_setup(priv_dir.clone(), |shell| {
        shell.private_browsing_active = true;
    });
    priv_srv.unlock_vault("S1ngularity!PrivSave#2026");

    let _ = priv_srv.post_json(
        "/api/vault/save_prompt_decision",
        &serde_json::json!({
            "decision": "save",
            "domain": "secret-site.example",
            "url": "https://secret-site.example/login",
            "username": "alice",
            "password": "PrivatePassword!123"
        }),
    );

    // Allow the background 220ms persist worker coalescing window to drain if scheduled.
    std::thread::sleep(Duration::from_millis(400));

    let reloaded = RoamingSingularityStore::open_at(priv_dir).expect("reopen store");
    assert!(
        reloaded
            .profile
            .password_never_save_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case("secret-site.example")),
        "V-04 HIGH: private-mode `/api/vault/save_prompt_decision` mutated and persisted `roaming.profile.password_never_save_domains` on disk!"
    );
}

// ============================================================================
// 4. UI-RT-01 / TP-01 HIGH: Clearing custom rules & toggling filter lists must
//    take effect LIVE in `shell.core.adblocker`
// ============================================================================
#[test]
fn rt_b_r1_shields_custom_rules_delete_and_filter_toggle_take_effect_live() {
    let srv = LiveTestServer::launch_default("rt_b_r1_shields_live");

    // Enable adblock request logger so we can observe real `shell.core.adblocker.evaluate_request` decisions.
    let (log_st, _) = srv.post_json(
        "/api/shields/logger_toggle",
        &serde_json::json!({ "enabled": true, "clear": true }),
    );
    assert_eq!(log_st, "200 OK");

    // 1. Add custom network + cosmetic rules.
    let (add_st, add_json) = srv.post_json(
        "/api/shields/custom_rules",
        &serde_json::json!({
            "rules": "||rt-custom-blocked.invalid^\nrt-cosmetic.invalid##.rt-ad-banner\n"
        }),
    );
    assert_eq!(add_st, "200 OK", "add custom rules failed: {add_json}");

    // Confirm both rules are LIVE before deletion.
    let (cos_st, cos_before) = srv.get_json("/api/shields/cosmetic?host=rt-cosmetic.invalid");
    assert_eq!(cos_st, "200 OK");
    assert!(
        cos_before.to_string().contains(".rt-ad-banner"),
        "expected custom cosmetic rule to be active before clear: {cos_before}"
    );

    let _ = srv.get("/api/favicon?host=sub1.rt-custom-blocked.invalid");
    let (lg_st, lg_before) = srv.get_json("/api/shields/logger");
    assert_eq!(lg_st, "200 OK");
    assert!(
        lg_before.to_string().contains("rt-custom-blocked.invalid"),
        "expected custom network rule to block sub1.rt-custom-blocked.invalid before clear: {lg_before}"
    );

    // 2. Clear ALL custom rules via POST /api/shields/custom_rules {"rules": ""}.
    let (clr_st, clr_json) = srv.post_json(
        "/api/shields/custom_rules",
        &serde_json::json!({ "rules": "" }),
    );
    assert_eq!(clr_st, "200 OK", "clear custom rules failed: {clr_json}");

    // Clear logger and probe a fresh subdomain (avoiding favicon RAM miss cache for sub1).
    let (rst_st, _) = srv.post_json(
        "/api/shields/logger_toggle",
        &serde_json::json!({ "enabled": true, "clear": true }),
    );
    assert_eq!(rst_st, "200 OK");

    let (cos_after_st, cos_after) = srv.get_json("/api/shields/cosmetic?host=rt-cosmetic.invalid");
    assert_eq!(cos_after_st, "200 OK");
    assert!(
        !cos_after.to_string().contains(".rt-ad-banner"),
        "UI-RT-01 / TP-01 HIGH: deleted custom cosmetic rule `.rt-ad-banner` remained live in `shell.core.adblocker`! {cos_after}"
    );

    let _ = srv.get("/api/favicon?host=sub2.rt-custom-blocked.invalid");
    let (lg_after_st, lg_after) = srv.get_json("/api/shields/logger");
    assert_eq!(lg_after_st, "200 OK");
    let still_blocked = lg_after["events"]
        .as_array()
        .is_some_and(|evts| {
            evts.iter().any(|e| {
                e.to_string().contains("rt-custom-blocked.invalid")
                    && e["decision"]
                        .to_string()
                        .to_ascii_lowercase()
                        .contains("block")
            })
        });
    assert!(
        !still_blocked,
        "UI-RT-01 / TP-01 HIGH: clearing custom rules (`{{\"rules\": \"\"}}`) did NOT unblock `rt-custom-blocked.invalid` live in `shell.core.adblocker`! logger={lg_after}"
    );
}

// ============================================================================
// 5. TP-03 MEDIUM: `apply_permission_prompt_decision` must fail closed on
//    invalid origin or unrecognized/empty permission kinds
// ============================================================================
#[test]
fn rt_b_r1_permissions_prompt_decision_fails_closed_on_invalid_origin_and_kinds() {
    init_test_env();
    let dir_guard = temp_dir_guard("rt_b_r1_perm_fail_closed");
    let dir = dir_guard.path().to_path_buf();
    let mut shell =
        SingularityBrowserShell::launch_at_dir(dir).expect("launch isolated shell");

    let invalid_origin_res = apply_permission_prompt_decision(
        &mut shell,
        "javascript:alert(1)",
        &["camera".to_string()],
        "allow",
        true,
    );
    assert_eq!(
        invalid_origin_res,
        (false, false),
        "TP-03 MEDIUM: apply_permission_prompt_decision must fail closed `(false, false)` on `javascript:alert(1)` origin"
    );

    let bogus_kind_res = apply_permission_prompt_decision(
        &mut shell,
        "https://meet.example.com",
        &["bogus".to_string()],
        "allow",
        true,
    );
    assert_eq!(
        bogus_kind_res,
        (false, false),
        "TP-03 MEDIUM: apply_permission_prompt_decision must fail closed `(false, false)` on unknown permission kind `bogus`"
    );

    let empty_kinds_res = apply_permission_prompt_decision(
        &mut shell,
        "https://meet.example.com",
        &[],
        "allow",
        true,
    );
    assert_eq!(
        empty_kinds_res,
        (false, false),
        "TP-03 MEDIUM: apply_permission_prompt_decision must fail closed `(false, false)` on empty kinds"
    );

    drop(shell);
}

// ============================================================================
// 6. WS-01 / WS-02: `/api/containers/upsert` must update existing container ID,
//    and `/api/workspaces/upsert` must reject `javascript:alert(1)` tab URLs
// ============================================================================
#[test]
fn rt_b_r1_containers_upsert_updates_existing_and_workspaces_blocks_js_url() {
    let srv = LiveTestServer::launch_default("rt_b_r1_ws_containers");

    // WS-01: First insert succeeds, second upsert with SAME id must succeed (200 OK) and update name.
    let (c1_st, c1_json) = srv.post_json(
        "/api/containers/upsert",
        &serde_json::json!({
            "id": "ct-redteam-1",
            "name": "Initial Container",
            "color_hex": "#00D4FF",
            "icon": "shield",
            "ephemeral": false,
            "proxy_profile_id": null,
            "mullvad_relay": null
        }),
    );
    assert_eq!(c1_st, "200 OK", "initial container insert failed: {c1_json}");

    let (c2_st, c2_json) = srv.post_json(
        "/api/containers/upsert",
        &serde_json::json!({
            "id": "ct-redteam-1",
            "name": "Updated Container",
            "color_hex": "#A855F7",
            "icon": "lock",
            "ephemeral": true,
            "proxy_profile_id": null,
            "mullvad_relay": null
        }),
    );
    assert_eq!(
        c2_st, "200 OK",
        "WS-01: second POST /api/containers/upsert with existing id must update instead of failing (status={c2_st}, body={c2_json})"
    );

    let (cl_st, cl_json) = srv.get_json("/api/containers/list");
    assert_eq!(cl_st, "200 OK");
    assert!(
        cl_json.to_string().contains("Updated Container"),
        "WS-01: updated container name not reflected in /api/containers/list: {cl_json}"
    );

    // WS-02: Workspace tab with `javascript:alert(1)` MUST be rejected with 400 Bad Request.
    let (ws_st, ws_json) = srv.post_json(
        "/api/workspaces/upsert",
        &serde_json::json!({
            "id": "ws-xss-1",
            "name": "XSS Workspace",
            "icon": "globe",
            "accent_hex": "#00D4FF",
            "theme_override": null,
            "container_id": null,
            "mullvad_relay_override": null,
            "routing_domains": [],
            "active_tab_index": 0,
            "tabs": [
                {
                    "id": "tab-xss-1",
                    "title": "Evil",
                    "url": "javascript:alert(1)"
                }
            ],
            "groups": [],
            "split_layout": null
        }),
    );
    assert_eq!(
        ws_st, "400 Bad Request",
        "WS-02: POST /api/workspaces/upsert accepted a `javascript:alert(1)` tab URL (status={ws_st}, body={ws_json})"
    );
}

// ============================================================================
// 7. WS-03: Private browsing mode must NOT leak zoom domain to `customization.json`
//    and `/api/sync/leave_chain` must NOT delete `sync_chain.enc`
// ============================================================================
#[test]
fn rt_b_r1_private_mode_zoom_and_sync_leave_no_disk_mutation() {
    init_test_env();
    let dir_guard = temp_dir_guard("rt_b_r1_priv_zoom_sync");
    let dir = dir_guard.path().to_path_buf();

    // Seed a real encrypted `sync_chain.enc` on disk in normal mode first.
    {
        let normal_srv = LiveTestServer::launch_at_dir_with_setup(dir.clone(), |_| {});
        let (sc_st, sc_json) = normal_srv.post_json(
            "/api/sync/create_chain",
            &serde_json::json!({ "device_name": "Normal Seed Node" }),
        );
        assert_eq!(sc_st, "200 OK", "seed sync chain failed: {sc_json}");
    }
    let sync_chain_path = dir.join("sync_chain.enc");
    assert!(
        sync_chain_path.is_file(),
        "sync_chain.enc must exist on disk before private-mode test"
    );

    // Boot a private-browsing server on the same roaming directory.
    let priv_srv = LiveTestServer::launch_at_dir_with_setup(dir.clone(), |shell| {
        shell.private_browsing_active = true;
    });

    let (z_st, z_json) = priv_srv.post_json(
        "/api/customization/zoom",
        &serde_json::json!({
            "origin": "https://private-leak-check.example",
            "action": "set",
            "factor": 1.5
        }),
    );
    assert_eq!(z_st, "200 OK", "zoom route failed: {z_json}");

    // Wait for background 220ms persist worker coalescing window.
    std::thread::sleep(Duration::from_millis(400));

    let custom_path = dir.join("customization.json");
    if custom_path.exists() {
        let custom_raw = std::fs::read_to_string(&custom_path).unwrap_or_default();
        assert!(
            !custom_raw.contains("private-leak-check.example"),
            "WS-03: private-mode `/api/customization/zoom` leaked browsed domain into `customization.json` on disk!"
        );
    }

    let _ = priv_srv.post_json("/api/sync/leave_chain", &serde_json::json!({}));
    assert!(
        sync_chain_path.is_file(),
        "WS-03: private-mode `/api/sync/leave_chain` deleted `sync_chain.enc` from disk!"
    );
}

// ============================================================================
// 8. RT02-03/04/05/06/07/08/10/11: API v3 browsing, proxy, captions, PWA,
//    and HTTP method enforcement hardening
// ============================================================================
#[test]
fn rt_b_r1_api_v3_browsing_and_extensions_input_hardening() {
    let srv = LiveTestServer::launch_default("rt_b_r1_api_v3_hardening");

    // 1. /api/history/record must reject `javascript:alert(1)`
    let (h_st, h_json) = srv.post_json(
        "/api/history/record",
        &serde_json::json!({
            "url": "javascript:alert(1)",
            "title": "XSS Visit"
        }),
    );
    assert_eq!(
        h_st, "400 Bad Request",
        "RT02-03: /api/history/record accepted `javascript:alert(1)` (status={h_st}, body={h_json})"
    );

    // 2. /api/bookmarks/create must reject `custom_icon: "javascript:alert(1)"`
    let (bm_st, bm_json) = srv.post_json(
        "/api/bookmarks/create",
        &serde_json::json!({
            "title": "Legit Site",
            "url": "https://example.org",
            "custom_icon": "javascript:alert(1)"
        }),
    );
    assert_eq!(
        bm_st, "400 Bad Request",
        "RT02-04: /api/bookmarks/create accepted `custom_icon: \"javascript:alert(1)\"` (status={bm_st}, body={bm_json})"
    );

    // 3. /api/mullvad/proxy_config must reject wildcard/catch-all bypass_list `["**"]` and `["0.0.0.0/0"]`
    for bad_bypass in ["**", "0.0.0.0/0"] {
        let (p_st, p_json) = srv.post_json(
            "/api/mullvad/proxy_config",
            &serde_json::json!({
                "profile_id": "default",
                "config": {
                    "mode": "Direct",
                    "bypass_list": [bad_bypass]
                }
            }),
        );
        assert_eq!(
            p_st, "400 Bad Request",
            "RT02-05/06: /api/mullvad/proxy_config accepted catch-all bypass_list `[{bad_bypass:?}]` (status={p_st}, body={p_json})"
        );
    }

    // 4. /api/media/captions/config must reject or clamp out-of-range `font_size_px: 99999`
    let (cap_st, _cap_json) = srv.post_json(
        "/api/media/captions/config",
        &serde_json::json!({
            "enabled": true,
            "language": "en",
            "model_size": "Tiny",
            "translate_target_lang": null,
            "font_size_px": 99999,
            "bg_opacity_pct": 255,
            "max_lines": 255
        }),
    );
    if cap_st == "200 OK" {
        let (st_st, state_json) = srv.get_json("/api/media/captions/state");
        assert_eq!(st_st, "200 OK");
        let font_px = state_json["config"]["font_size_px"].as_u64().unwrap_or(99999);
        let bg_op = state_json["config"]["bg_opacity_pct"].as_u64().unwrap_or(255);
        let max_l = state_json["config"]["max_lines"].as_u64().unwrap_or(255);
        assert!(
            (12..=72).contains(&font_px) && bg_op <= 100 && (1..=8).contains(&max_l),
            "RT02-07: /api/media/captions/config persisted unsanitized values: font_size_px={font_px}, bg_opacity_pct={bg_op}, max_lines={max_l}"
        );
    } else {
        assert_eq!(cap_st, "400 Bad Request");
    }

    // 5. /api/pwa/install must reject CSS-injection `theme_color`
    let (pwa_st, pwa_json) = srv.post_json(
        "/api/pwa/install",
        &serde_json::json!({
            "url": "https://app.example.org/",
            "title": "Example App",
            "theme_color": "#000;background:url(x)"
        }),
    );
    assert_eq!(
        pwa_st, "400 Bad Request",
        "RT02-08: /api/pwa/install accepted CSS-injection theme_color (status={pwa_st}, body={pwa_json})"
    );

    // 6. POST /api/downloads/list must return 405 Method Not Allowed
    let (dl_st, dl_json) = srv.post_json("/api/downloads/list", &serde_json::json!({}));
    assert_eq!(
        dl_st, "405 Method Not Allowed",
        "RT02-10/11: POST /api/downloads/list must return 405 Method Not Allowed (got status={dl_st}, body={dl_json})"
    );
}

// ============================================================================
// 9. DEFECT-01 CRITICAL: `NativeMessagingHost::allows_extension` must NEVER panic
//    on multi-byte UTF-8 straddling byte index 19 (`"chrome-extension://".len()`)
// ============================================================================
#[test]
fn rt_b_r1_native_messaging_allows_extension_utf8_no_panic() {
    let ext_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; // 32 bytes; expected_len = 19 + 32 + 1 = 52
    // 18 ASCII bytes + 2-byte UTF-8 'é' (spans bytes 18..20, straddling index 19!) + 31 'a' + '/' = 52 bytes
    let straddling_origin = format!("012345678901234567é{}/", "a".repeat(31));
    assert_eq!(straddling_origin.len(), "chrome-extension://".len() + ext_id.len() + 1);
    assert!(!straddling_origin.is_char_boundary(19));

    let host = NativeMessagingHost {
        name: "com.example.host".to_string(),
        description: "test".to_string(),
        path: "/usr/bin/true".to_string(),
        transport_type: "stdio".to_string(),
        allowed_origins: vec![straddling_origin],
    };

    let result = std::panic::catch_unwind(|| host.allows_extension(ext_id));
    assert!(
        matches!(result, Ok(false)),
        "DEFECT-01 CRITICAL: NativeMessagingHost::allows_extension panicked or returned true on non-ASCII UTF-8 straddling byte 19: {result:?}"
    );
}

// ============================================================================
// 10. DEFECT-03/04/05/11: `stage_extension_for_review` symlink rejection,
//     Omaha self-closing `<app .../>`, and MV3 root path `"https://example.com/"`
// ============================================================================
#[test]
fn rt_b_r1_extensions_stage_symlink_omaha_self_closing_and_mv3_root_path() {
    // Part A (DEFECT-03): stage_extension_for_review must reject symlinked manifest.json
    #[cfg(unix)]
    {
        let root_guard = temp_dir_guard("rt_b_r1_ext_symlink");
        let root = root_guard.path().to_path_buf();
        let ext_dir = root.join("unpacked_ext");
        std::fs::create_dir_all(&ext_dir).expect("create unpacked_ext");
        let outside_secret = root.join("outside_manifest.json");
        std::fs::write(
            &outside_secret,
            r#"{"manifest_version":3,"name":"Leaked","version":"1.0"}"#,
        )
        .expect("write outside secret");
        std::os::unix::fs::symlink(&outside_secret, ext_dir.join("manifest.json"))
            .expect("create manifest.json symlink");

        let stage_res = stage_extension_for_review(&ext_dir);
        assert!(
            stage_res.is_err(),
            "DEFECT-03: stage_extension_for_review followed symlinked manifest.json outside extension dir: {stage_res:?}"
        );
    }

    // Windows counterpart (DEFECT-03): NTFS directory junction works without admin/Developer Mode.
    #[cfg(windows)]
    {
        let root_guard = temp_dir_guard("rt_b_r1_ext_junction");
        let root = root_guard.path().to_path_buf();
        let outside_dir = root.join("outside_ext");
        std::fs::create_dir_all(&outside_dir).expect("create outside_ext");
        std::fs::write(
            outside_dir.join("manifest.json"),
            r#"{"manifest_version":3,"name":"Leaked","version":"1.0"}"#,
        )
        .expect("write outside manifest");
        let junction_path = root.join("junction_ext");
        let mklink = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_path.to_string_lossy(),
                &outside_dir.to_string_lossy(),
            ])
            .output()
            .expect("invoke cmd mklink /J");
        if mklink.status.success() {
            let stage_res = stage_extension_for_review(&junction_path);
            let _ = std::fs::remove_dir(&junction_path);
            assert!(
                stage_res.is_err(),
                "DEFECT-03 (Windows): stage_extension_for_review followed NTFS junction outside extension dir: {stage_res:?}"
            );
        } else {
            eprintln!(
                "DEFECT-03 (Windows): skipped junction subtest (mklink /J failed: {})",
                String::from_utf8_lossy(&mklink.stderr).trim()
            );
        }
    }

    // Part B (DEFECT-04): parse_omaha_update_xml must handle self-closing `<app .../>`
    let omaha_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<gupdate protocol="3.0">
  <app appid="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" status="noupdate"/>
  <app appid="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb">
    <updatecheck status="ok" codebase="https://clients2.googleusercontent.com/crx/b.crx" version="2.4.0"/>
  </app>
</gupdate>"#;
    let updates = parse_omaha_update_xml(omaha_xml);
    assert_eq!(
        updates.len(),
        1,
        "DEFECT-04: parse_omaha_update_xml failed to parse update after self-closing <app .../>: {updates:?}"
    );
    assert_eq!(
        updates[0].id, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "DEFECT-04: self-closing <app .../> caused updatecheck to be misattributed to wrong extension ID: {updates:?}"
    );
    assert_eq!(updates[0].version, "2.4.0");

    // Part C (DEFECT-05/11): MV3 pattern `"https://example.com/"` matches root `/` ONLY, NOT `/admin`
    let meta = ExtensionMeta {
        site_access_mode: SiteAccessMode::OnSpecificSites,
        allowed_sites: vec!["https://example.com/".to_string()],
        ..Default::default()
    };
    assert!(
        extension_allows_url(&meta, "https://example.com/", false),
        "MV3 root pattern `https://example.com/` must allow `https://example.com/`"
    );
    assert!(
        !extension_allows_url(&meta, "https://example.com/admin", false),
        "DEFECT-05/11: MV3 root pattern `https://example.com/` over-matched `/admin`!"
    );
}

// ============================================================================
// 11. DEFECT-06/07: Clearing `download_dir` to `None` must reset setting so
//     `sync_runtime_from_settings()` does not resurrect it; `rebuild_download_manager_with_dir`
//     must preserve relative routing rules
// ============================================================================
#[test]
fn rt_b_r1_shell_download_dir_clear_and_routing_rules_preserved() {
    init_test_env();
    let dir_guard = temp_dir_guard("rt_b_r1_shell_dl");
    let dir = dir_guard.path().to_path_buf();
    let dir_a = dir.join("dl_a");
    let dir_b = dir.join("dl_b");
    std::fs::create_dir_all(&dir_a).expect("create dl_a");
    std::fs::create_dir_all(&dir_b).expect("create dl_b");

    let mut shell =
        SingularityBrowserShell::launch_at_dir(dir).expect("launch isolated shell");

    // DEFECT-06: Set download_dir -> apply -> clear to None -> apply -> sync_runtime_from_settings
    let custom_setting_dir = "~/Downloads/SingularityRedTeam".to_string();
    let dir_a_str = dir_a.to_string_lossy().into_owned();
    let dir_b_str = dir_b.to_string_lossy().into_owned();

    shell.roaming.profile.download_dir = Some(custom_setting_dir.clone());
    shell.apply_profile_to_settings();
    assert_eq!(
        shell
            .core
            .settings
            .get("downloads.storage.default_dir_path")
            .and_then(|e| e.current_value.as_str()),
        Some(custom_setting_dir.as_str())
    );

    shell.roaming.profile.download_dir = None;
    shell.apply_profile_to_settings();
    shell.sync_runtime_from_settings();
    assert_eq!(
        shell.roaming.profile.download_dir, None,
        "DEFECT-06: clearing download_dir to None did not reset `downloads.storage.default_dir_path`, so `sync_runtime_from_settings()` resurrected it!"
    );

    // DEFECT-07: Relative routing rules must survive `rebuild_download_manager_with_dir`
    shell.rebuild_download_manager_with_dir(&dir_a_str);
    shell.core.download_manager.add_routing_rule(DownloadRoutingRule {
        id: "rule-pdfs".to_string(),
        category: Some(DownloadCategory::Documents),
        extension_glob: Some("pdf".to_string()),
        source_domain_glob: None,
        target_dir: "PDFs".to_string(),
        filename_template: None,
        enabled: true,
    });
    assert_eq!(
        shell.core.download_manager.routing_rules().len(),
        1,
        "routing rule must be installed under dir_a"
    );

    shell.rebuild_download_manager_with_dir(&dir_b_str);
    let rules_after = shell.core.download_manager.routing_rules();
    assert_eq!(
        rules_after.len(),
        1,
        "DEFECT-07: rebuild_download_manager_with_dir silently dropped relative routing rule when switching download directories!"
    );
    assert!(
        Path::new(&rules_after[0].target_dir).starts_with(&dir_b),
        "DEFECT-07: rebuilt relative routing rule target_dir `{}` does not resolve under new download dir `{}`",
        rules_after[0].target_dir,
        dir_b.display()
    );

    drop(shell);
}

// ============================================================================
// 12. DEFECT-08: `is_safe_cli_launch_url` must reject empty host & userinfo
// ============================================================================
#[test]
fn rt_b_r1_default_browser_url_validator_rejects_empty_host_and_userinfo() {
    assert!(
        is_safe_cli_launch_url("https://example.com/path?q=1"),
        "valid https URL must be accepted"
    );
    assert!(
        is_safe_cli_launch_url("singularity://settings"),
        "safe internal settings URL must be accepted"
    );

    for bad in [
        "https://:80/",
        "https://user:pass@/",
        "https://trusted.com@evil.com/",
        "https://evil.com\\@trusted.com/",
    ] {
        assert!(
            !is_safe_cli_launch_url(bad),
            "DEFECT-08: is_safe_cli_launch_url accepted malformed/userinfo URL `{bad}`"
        );
    }
}

// ============================================================================
// 13. REDTEAM-04-07/09/10/11: HTTP authority, filename UTF-8 byte bound & BiDi
//     stripping, and external protocol CRLF hardening
// ============================================================================
#[test]
fn rt_b_r1_http_authority_redirect_filename_and_protocol_hardening() {
    // REDTEAM-04-07: `+443` signed port and multi-dot trailing `example.com..`
    assert!(
        parse_http_url_authority("https://example.com:+443/").is_err(),
        "REDTEAM-04-07: parse_http_url_authority accepted signed port `:+443`"
    );
    assert!(
        parse_http_url_authority("https://example.com../").is_err(),
        "REDTEAM-04-07: parse_http_url_authority accepted multi-trailing-dot host `example.com..`"
    );

    // REDTEAM-04-09: UTF-8 byte length must be <= 255 bytes (not just <= 120 chars!)
    let emoji_title = "🔥".repeat(120); // 120 chars = 480 UTF-8 bytes
    let sanitized_emoji = sanitize_suggested_filename(&emoji_title, "html");
    assert!(
        sanitized_emoji.len() <= 255,
        "REDTEAM-04-09: sanitize_suggested_filename produced {}-byte filename (> 255 UTF-8 bytes filesystem limit)",
        sanitized_emoji.len()
    );

    // REDTEAM-04-10: BiDi override character U+202E (RLO) must be stripped
    let bidi_name = sanitize_suggested_filename("invoice\u{202E}fdp.exe", "pdf");
    assert!(
        !bidi_name.contains('\u{202E}'),
        "REDTEAM-04-10: sanitize_suggested_filename preserved BiDi RLO U+202E override: {bidi_name:?}"
    );

    // REDTEAM-04-11: Trailing CRLF on external protocol URL must return BlockedDangerous
    assert_eq!(
        classify_external_protocol_url("mailto:victim@example.com\r\n"),
        ExternalProtocolVerdict::BlockedDangerous,
        "REDTEAM-04-11: classify_external_protocol_url trimmed trailing \\r\\n instead of returning BlockedDangerous"
    );
}

// ============================================================================
// 14. REDTEAM-06-01/03/04/05/06/08/10: RoamingStore concurrency, KEK rollback,
//     trailing-slash root_dir, cookie classification, media timestamp, and
//     foreign JSON `.bak` recovery
// ============================================================================
#[test]
fn rt_b_r1_roaming_store_cookies_trailing_slash_kek_media_ts_and_foreign_profile() {
    init_test_env();

    // Subtest 1 (REDTEAM-06-01): Sibling async profile save must NOT clobber newer sync save_profile()
    {
        let dir_guard = temp_dir_guard("rt_b_r1_roam_sibling");
        let dir = dir_guard.path().to_path_buf();
        let mut store_a = RoamingSingularityStore::open_at(dir.clone()).expect("open store_a");
        let mut store_b = RoamingSingularityStore::open_at(dir.clone()).expect("open store_b");

        store_a.profile.theme_id = "stale_window_a".to_string();
        store_a.schedule_save_profile();

        store_b.profile.theme_id = "fresh_window_b".to_string();
        store_b.save_profile().expect("sync save_profile on store_b");

        store_a.flush_async_persistence();
        drop(store_a);
        drop(store_b);

        let reopened = RoamingSingularityStore::open_at(dir).expect("reopen after flush");
        let theme = reopened.profile.theme_id.clone();
        drop(reopened);
        assert_eq!(
            theme, "fresh_window_b",
            "REDTEAM-06-01: stale sibling async schedule_save_profile() clobbered newer sync save_profile()!"
        );
    }

    // Subtest 2 (REDTEAM-06-03): rotate_master_key() rollback must leave store openable
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_guard = temp_dir_guard("rt_b_r1_roam_kek_rb");
        let dir = dir_guard.path().to_path_buf();
        let mut store = RoamingSingularityStore::open_at(dir.clone()).expect("open store");
        store
            .upsert_token(EncryptedAuthTokenRecord {
                id: "tok-rb-1".to_string(),
                provider: "GitHub".to_string(),
                domain: ".github.com".to_string(),
                path: "/".to_string(),
                token_name: "user_session".to_string(),
                secret_value: "s3cr3t-rb-token".to_string(),
                http_only: true,
                secure: true,
                same_site: Some("Lax".to_string()),
                host_only: false,
                expires_unix: None,
                updated_unix: unix_now(),
                kind: "cookie".to_string(),
            })
            .expect("save seed token");

        // Make `master.key` temporarily unreadable (0o000) so `std::fs::read(&key_path).ok()` returns None,
        // AND replace `tokens.enc.bak` with a non-empty directory so `commit_reencrypted()` fails after
        // `atomic_write(&key_path, &encoded_key)` overwrote `master.key`.
        let key_path = dir.join("master.key");
        let bak_path = dir.join("tokens.enc.bak");
        let _ = std::fs::remove_file(&bak_path);
        std::fs::create_dir_all(&bak_path).expect("replace tokens.enc.bak with dir");
        std::fs::write(bak_path.join("blocker"), b"x").expect("populate dir");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000 master.key");

        let rot_res = store.rotate_master_key();
        assert!(
            rot_res.is_err(),
            "rotate_master_key must fail when tokens.enc.bak is a directory"
        );

        // Clean up the injected failure condition and ensure the store is STILL openable!
        let _ = std::fs::remove_dir_all(&bak_path);
        if key_path.exists() {
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        drop(store);

        let reopen = RoamingSingularityStore::open_at(dir);
        assert!(
            reopen.is_ok(),
            "REDTEAM-06-03: rotate_master_key() rollback left store permanently unopenable: {:?}",
            reopen.err()
        );
    }

    // Windows counterpart (REDTEAM-06-03): DPAPI master.dpapi rollback when tokens.enc.bak is a directory
    #[cfg(windows)]
    {
        let dir_guard = temp_dir_guard("rt_b_r1_roam_kek_rb_win");
        let dir = dir_guard.path().to_path_buf();
        let mut store = RoamingSingularityStore::open_at(dir.clone()).expect("open store");
        store
            .upsert_token(EncryptedAuthTokenRecord {
                id: "tok-rb-win-1".to_string(),
                provider: "GitHub".to_string(),
                domain: ".github.com".to_string(),
                path: "/".to_string(),
                token_name: "user_session".to_string(),
                secret_value: "s3cr3t-rb-win-token".to_string(),
                http_only: true,
                secure: true,
                same_site: Some("Lax".to_string()),
                host_only: false,
                expires_unix: None,
                updated_unix: unix_now(),
                kind: "cookie".to_string(),
            })
            .expect("save seed token");

        let bak_path = dir.join("tokens.enc.bak");
        let _ = std::fs::remove_file(&bak_path);
        std::fs::create_dir_all(&bak_path).expect("replace tokens.enc.bak with dir");
        std::fs::write(bak_path.join("blocker"), b"x").expect("populate dir");

        let rot_res = store.rotate_master_key();
        let _ = std::fs::remove_dir_all(&bak_path);
        assert!(
            rot_res.is_err(),
            "rotate_master_key (Windows) must fail when tokens.enc.bak is a directory"
        );
        drop(store);

        let reopen = RoamingSingularityStore::open_at(dir);
        assert!(
            reopen.is_ok(),
            "REDTEAM-06-03 (Windows): rotate_master_key() rollback left store permanently unopenable: {:?}",
            reopen.err()
        );
    }

    // Subtest 3 (REDTEAM-06-04): root_dir opened with trailing path separator must reopen cleanly without it
    #[cfg(unix)]
    {
        let dir_guard = temp_dir_guard("rt_b_r1_roam_slash");
        let dir = dir_guard.path().to_path_buf();
        let with_slash = PathBuf::from(format!("{}/", dir.display()));
        {
            let mut store =
                RoamingSingularityStore::open_at(with_slash).expect("open store with trailing /");
            store
                .upsert_token(EncryptedAuthTokenRecord {
                    id: "tok-slash-1".to_string(),
                    provider: "GitHub".to_string(),
                    domain: ".github.com".to_string(),
                    path: "/".to_string(),
                    token_name: "user_session".to_string(),
                    secret_value: "slash-secret".to_string(),
                    http_only: true,
                    secure: true,
                    same_site: Some("Lax".to_string()),
                    host_only: false,
                    expires_unix: None,
                    updated_unix: unix_now(),
                    kind: "cookie".to_string(),
                })
                .expect("save token under trailing-slash root_dir");
        }
        let reopened = RoamingSingularityStore::open_at(dir);
        assert!(
            reopened.is_ok(),
            "REDTEAM-06-04: store created with trailing `/` root_dir failed to reopen without trailing `/`: {:?}",
            reopened.err()
        );
    }

    // Windows counterpart (REDTEAM-06-04): trailing backslash `\` root_dir reopen
    #[cfg(windows)]
    {
        let dir_guard = temp_dir_guard("rt_b_r1_roam_bslash");
        let dir = dir_guard.path().to_path_buf();
        let with_bslash = PathBuf::from(format!("{}\\", dir.display()));
        {
            let mut store = RoamingSingularityStore::open_at(with_bslash)
                .expect("open store with trailing \\");
            store
                .upsert_token(EncryptedAuthTokenRecord {
                    id: "tok-bslash-1".to_string(),
                    provider: "GitHub".to_string(),
                    domain: ".github.com".to_string(),
                    path: "/".to_string(),
                    token_name: "user_session".to_string(),
                    secret_value: "bslash-secret".to_string(),
                    http_only: true,
                    secure: true,
                    same_site: Some("Lax".to_string()),
                    host_only: false,
                    expires_unix: None,
                    updated_unix: unix_now(),
                    kind: "cookie".to_string(),
                })
                .expect("save token under trailing-backslash root_dir");
        }
        let reopened = RoamingSingularityStore::open_at(dir);
        assert!(
            reopened.is_ok(),
            "REDTEAM-06-04 (Windows): store created with trailing `\\` root_dir failed to reopen without trailing `\\`: {:?}",
            reopened.err()
        );
    }

    // Subtest 4 (REDTEAM-06-05/06): Tracker & malicious cookie classification edge cases
    assert_eq!(
        classify_tracker_or_malicious_cookie("example.com", "_pin_unauth", "dWlkPTE="),
        Some(CookieThreatKind::Advertising),
        "REDTEAM-06-05: `_pin_unauth` Pinterest ad cookie was falsely protected by `auth` substring!"
    );
    assert_eq!(
        classify_tracker_or_malicious_cookie("example.com", "mp_auth_token_mixpanel", "blob"),
        Some(CookieThreatKind::Tracker),
        "REDTEAM-06-05: `mp_auth_token_mixpanel` Mixpanel tracker cookie was falsely protected as auth token!"
    );
    assert_eq!(
        classify_tracker_or_malicious_cookie("example.com", "<script>alert(1)</script>", "1"),
        Some(CookieThreatKind::Malicious),
        "REDTEAM-06-06: XSS payload in cookie NAME (`<script>...`) was not classified as Malicious!"
    );
    assert_eq!(
        classify_tracker_or_malicious_cookie("example.com", "prefs", "%253Cscript%253Ealert(1)"),
        Some(CookieThreatKind::Malicious),
        "REDTEAM-06-06: double-encoded `%253Cscript` payload in cookie value was not classified as Malicious!"
    );

    // Subtest 5 (REDTEAM-06-08): `apply_media_timestamp_to_url` handles `/watch_later` and `#t=`
    assert_eq!(
        apply_media_timestamp_to_url("https://www.youtube.com/watch_later", 42),
        "https://www.youtube.com/watch_later",
        "REDTEAM-06-08: apply_media_timestamp_to_url corrupted `/watch_later` by treating prefix `/watch` as a video watch page!"
    );
    let updated_hash =
        apply_media_timestamp_to_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ#t=10s", 95);
    assert!(
        updated_hash.contains("t=95s") && !updated_hash.contains("#t=10s"),
        "REDTEAM-06-08: apply_media_timestamp_to_url retained stale `#t=10s` fragment alongside `?t=95s`: {updated_hash}"
    );

    // Subtest 6 (REDTEAM-06-10): Foreign JSON `{"not_a_profile":1}` must trigger `.bak` recovery
    {
        let dir_guard = temp_dir_guard("rt_b_r1_roam_foreign");
        let dir = dir_guard.path().to_path_buf();
        {
            let mut store = RoamingSingularityStore::open_at(dir.clone()).expect("open store");
            store.profile.theme_id = "obsidian_bak_recovery".to_string();
            store.save_profile().expect("save profile + .bak");
            assert!(
                store.profile_backup_file_path().is_file(),
                "profile.json.bak must exist after save_profile()"
            );
        }
        std::fs::write(dir.join("profile.json"), br#"{"not_a_profile":1}"#)
            .expect("overwrite profile.json with foreign JSON");

        let recovered = RoamingSingularityStore::open_at(dir).expect("reopen store");
        let theme = recovered.profile.theme_id.clone();
        drop(recovered);
        assert_eq!(
            theme, "obsidian_bak_recovery",
            "REDTEAM-06-10: foreign JSON `{{\"not_a_profile\":1}}` in profile.json silently reset profile to defaults instead of recovering from profile.json.bak!"
        );
    }
}

// ============================================================================
// 15. WIN-01..07: Source-level security & runtime contracts for Windows-only
//     files (`drm_webview.rs`, `windows_loop.rs`, `updater.rs`)
// ============================================================================
#[test]
fn rt_b_r1_win32_cef_drm_updater_contracts() {
    let drm_src = read_crate_file("src/drm_webview.rs");
    let win_loop_src = read_crate_file("src/server/windows_loop.rs");
    let updater_src = read_crate_file("src/updater.rs");

    // WIN-01: `drm_webview.rs` must NOT call `.with_url(` before COM WebResourceRequested filter registration
    let builder_block = slice_between(
        &drm_src,
        "wry::WebViewBuilder::new_with_web_context(web_context)",
        ".build_as_child(window)",
    );
    assert!(
        !builder_block.contains(".with_url("),
        "WIN-01: drm_webview.rs calls `.with_url(` during WebViewBuilder construction BEFORE COM WebResourceRequested filter registration!"
    );

    // WIN-02: `windows_loop.rs` must NOT use predictable `singularity-private-{}` in `temp_dir()`
    assert!(
        !win_loop_src.contains("singularity-private-{}"),
        "WIN-02: windows_loop.rs creates predictable `singularity-private-{{pid}}` directory in shared temp_dir()!"
    );

    // WIN-03: `validate_picked_download_dir` must use `is_unsafe_symlink_or_reparse`
    let validate_dl_fn = slice_between(
        &win_loop_src,
        "fn validate_picked_download_dir(raw: &str)",
        "\nfn ",
    );
    assert!(
        validate_dl_fn.contains("is_unsafe_symlink_or_reparse"),
        "WIN-03: validate_picked_download_dir rejects all FILE_ATTRIBUTE_REPARSE_POINT instead of delegating to `is_unsafe_symlink_or_reparse` (breaking OneDrive/WOF folders)!"
    );

    // WIN-04: `still_toast` must check `!st.was_minimized`
    let still_toast_block = slice_between(&win_loop_src, "let still_toast =", "if still_toast");
    assert!(
        still_toast_block.contains("!st.was_minimized"),
        "WIN-04: `still_toast` does not gate on `!st.was_minimized`, spinning the active CEF pump for minimized windows!"
    );

    // WIN-05/06: Both `toggle_mute_tab` and `UiIpcCmd::MediaTabControl` must sync `shell.media_sessions`
    let toggle_mute_block = slice_between(
        &win_loop_src,
        "\"toggle_mute_tab\" => {",
        "other if other.starts_with(\"ui_shortcut:\")",
    );
    assert!(
        toggle_mute_block.contains("media_sessions"),
        "WIN-05: `toggle_mute_tab` handler in windows_loop.rs does not sync `shell.media_sessions`!"
    );

    let media_tab_ctrl_block = slice_between(
        &win_loop_src,
        "UiIpcCmd::MediaTabControl {",
        "\"focus\" => {",
    );
    assert!(
        media_tab_ctrl_block.contains("media_sessions"),
        "WIN-06: `UiIpcCmd::MediaTabControl` mute/unmute/toggle_mute arms in windows_loop.rs do not sync `shell.media_sessions`!"
    );

    // WIN-07: `updater.rs` `winhttp_download_allowed_https_to_file_with_progress` must install `WinHttpSetStatusCallback`
    let updater_dl_fn = slice_between(
        &updater_src,
        "fn winhttp_download_allowed_https_to_file_with_progress",
        "\n#[cfg(not(target_os = \"windows\"))]",
    );
    assert!(
        updater_dl_fn.contains("WinHttpSetStatusCallback"),
        "WIN-07: `winhttp_download_allowed_https_to_file_with_progress` in updater.rs does not install `WinHttpSetStatusCallback` IP-guard callback!"
    );
}
