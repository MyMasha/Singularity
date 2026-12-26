use super::*;

fn make_req(
    method: &str,
    path: &str,
    query: &str,
    host: &str,
    token: Option<&str>,
    origin: Option<&str>,
    body: &str,
) -> ParsedHttpRequest {
    let mut headers = HashMap::new();
    headers.insert("host".into(), host.into());
    if let Some(t) = token {
        headers.insert("x-singularity-token".into(), t.into());
    }
    if let Some(o) = origin {
        headers.insert("origin".into(), o.into());
    }
    ParsedHttpRequest {
        method: method.into(),
        path: path.into(),
        query: query.into(),
        headers,
        body: Zeroizing::new(body.as_bytes().to_vec()),
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn isolated_test_shell(prefix: &str) -> (Arc<Mutex<SingularityBrowserShell>>, TempDirGuard) {
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let dir = std::env::temp_dir().join(format!(
        "singularity-{}-{}-{}",
        prefix,
        std::process::id(),
        hex::encode(rnd)
    ));
    let shell = Arc::new(Mutex::new(
        SingularityBrowserShell::launch_at_dir(dir.clone()).expect("Launch isolated shell"),
    ));
    (shell, TempDirGuard(dir))
}

#[test]
fn test_ipc_auth_and_dns_rebinding_protection() {
    let (shell, _guard) = isolated_test_shell("ipc-auth");
    let cfg = ServerConfig::new(54321);

    // 1. Reject DNS rebinding Host header
    let bad_host = make_req(
        "GET",
        "/api/state",
        "",
        "evil.attacker.com:54321",
        Some(&cfg.ipc_token),
        None,
        "",
    );
    let resp = dispatch_http_request(&bad_host, &cfg, &shell);
    assert_eq!(resp.status, "403 Forbidden");

    // 2. Reject missing IPC token
    let no_tok = make_req("GET", "/api/state", "", "127.0.0.1:54321", None, None, "");
    let resp = dispatch_http_request(&no_tok, &cfg, &shell);
    assert_eq!(resp.status, "403 Forbidden");

    // 3. Reject cross-origin Origin header
    let bad_origin = make_req(
        "GET",
        "/api/state",
        "",
        "127.0.0.1:54321",
        Some(&cfg.ipc_token),
        Some("https://evil.com"),
        "",
    );
    let resp = dispatch_http_request(&bad_origin, &cfg, &shell);
    assert_eq!(resp.status, "403 Forbidden");

    // 4. Reject GET on POST-only secret/mutating endpoints
    let get_vault = make_req(
        "GET",
        "/api/vault/unlock",
        "master=secret123",
        "127.0.0.1:54321",
        Some(&cfg.ipc_token),
        None,
        "",
    );
    let resp = dispatch_http_request(&get_vault, &cfg, &shell);
    assert_eq!(resp.status, "405 Method Not Allowed");

    // 5. Accept valid same-origin request with token
    let ok_req = make_req(
        "GET",
        "/api/state",
        "",
        "127.0.0.1:54321",
        Some(&cfg.ipc_token),
        Some("http://127.0.0.1:54321"),
        "",
    );
    let resp = dispatch_http_request(&ok_req, &cfg, &shell);
    assert_eq!(resp.status, "200 OK");
}

#[test]
fn test_authority_parser_blocks_userinfo_and_handles_ipv6() {
    assert!(parse_http_url_authority("https://example.com@127.0.0.1/").is_err());
    assert!(parse_http_url_authority("https://evil.com\\@127.0.0.1/").is_err());
    assert!(parse_http_url_authority("file:///etc/passwd").is_err());
    assert!(parse_http_url_authority("javascript:alert(1)").is_err());

    assert_eq!(
        parse_http_url_authority("http://[::1]:8080/test"),
        Ok(("[::1]".to_string(), 8080))
    );
    assert_eq!(
        parse_http_url_authority("https://Example.COM/path"),
        Ok(("example.com".to_string(), 443))
    );
}

#[test]
fn test_unicode_safe_head_search_and_error_page_xss_escaping() {
    // Turkish capital 'İ' (U+0130, 2 UTF-8 bytes) expands to 3 bytes when lowercased (`i\u{307}`).
    // `to_lowercase().find("<head>")` used to panic on slicing the original string!
    let turkish_html = "<!DOCTYPE html><html><!-- İİİİİ --><HeAd><title>OK</title></head></html>";
    let idx = find_ascii_case_insensitive(turkish_html, "<head>").expect("find head");
    assert_eq!(&turkish_html[idx..idx + 6], "<HeAd>");

    let xss_url = "https://x.test/'><script>alert(1)</script>";
    let page = render_proxy_error_page(xss_url, "<b>Title</b>", "Detail 'quote'");
    assert!(!page.contains("<script>"));
    assert!(!page.contains("onclick="));
    assert!(page.contains("&lt;script&gt;"));
    assert!(page.contains("&#39;"));
}

#[test]
fn test_url_decode_preserves_malformed_percent_without_nul() {
    assert_eq!(url_decode("100%"), "100%");
    assert_eq!(url_decode("a%2b+c%20d"), "a+ c d");
    assert_eq!(url_decode("bad%ZZok"), "bad%ZZok");
    assert_eq!(url_decode("no%00nul"), "nonul");
}

#[test]
fn test_bootstrap_nonce_and_sec_fetch_site_lockdown() {
    let (shell, _guard) = isolated_test_shell("boot-nonce");
    let cfg = ServerConfig::new(54322);

    // 1. GET / without ?boot= must be rejected so local processes cannot steal IPC token
    let no_boot = make_req("GET", "/", "", "127.0.0.1:54322", None, None, "");
    assert_eq!(dispatch_http_request(&no_boot, &cfg, &shell).status, "403 Forbidden");

    // 2. GET / with wrong ?boot= must be rejected
    let bad_boot = make_req("GET", "/", "boot=deadbeef", "127.0.0.1:54322", None, None, "");
    assert_eq!(dispatch_http_request(&bad_boot, &cfg, &shell).status, "403 Forbidden");

    // 3. GET / with valid ?boot= succeeds ONCE and injects the IPC token
    let good_query = format!("boot={}", cfg.bootstrap_nonce);
    let ok_boot = make_req("GET", "/", &good_query, "127.0.0.1:54322", None, None, "");
    let ok_resp = dispatch_http_request(&ok_boot, &cfg, &shell);
    assert_eq!(ok_resp.status, "200 OK");
    assert!(String::from_utf8_lossy(&ok_resp.body).contains(cfg.ipc_token.as_str()));

    // 4. Replaying the same ?boot= nonce must be rejected (one-time use)
    let replay = make_req("GET", "/", &good_query, "127.0.0.1:54322", None, None, "");
    assert_eq!(dispatch_http_request(&replay, &cfg, &shell).status, "403 Forbidden");

    // 5. Sec-Fetch-Site: same-site (another localhost port) must be rejected
    let mut same_site = make_req(
        "GET",
        "/api/state",
        "",
        "127.0.0.1:54322",
        Some(&cfg.ipc_token),
        None,
        "",
    );
    same_site.headers.insert("sec-fetch-site".into(), "same-site".into());
    assert_eq!(dispatch_http_request(&same_site, &cfg, &shell).status, "403 Forbidden");

    // 6. Sec-Fetch-Site: same-origin must be accepted
    let mut same_origin = make_req(
        "GET",
        "/api/state",
        "",
        "127.0.0.1:54322",
        Some(&cfg.ipc_token),
        None,
        "",
    );
    same_origin.headers.insert("sec-fetch-site".into(), "same-origin".into());
    assert_eq!(dispatch_http_request(&same_origin, &cfg, &shell).status, "200 OK");

    // 7. Bootstrap response uses CSP nonce without `'unsafe-inline'` in script-src and sets HttpOnly cookie
    let csp = ok_resp
        .extra_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-security-policy"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert!(csp.contains("script-src 'self' 'nonce-"));
    assert!(!csp.contains("script-src 'self' 'unsafe-inline'"));
    let set_cookie = ok_resp
        .extra_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert!(set_cookie.contains("singularity_sid="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
}

#[test]
fn test_svg_sanitizer_blocks_active_payloads_and_allows_clean_svg() {
    let clean = r##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <defs><linearGradient id="g"><stop offset="0" stop-color="#fff"/></linearGradient></defs>
  <style>.c { fill: url(#g); }</style>
  <circle class="c" cx="16" cy="16" r="14"/>
</svg>"##;
    assert!(is_safe_svg(clean));

    let malicious_cases = [
        r#"<svg onload="alert(1)"></svg>"#,
        r#"<svg ev:onload="alert(1)"></svg>"#,
        r#"<svg><script>alert(1)</script></svg>"#,
        r#"<svg xmlns:x="http://www.w3.org/2000/svg"><x:script>alert(1)</x:script></svg>"#,
        r#"<svg><foreignObject><body onload="alert(1)"/></foreignObject></svg>"#,
        r#"<svg><set attributeName="href" to="javascript:alert(1)"/></svg>"#,
        r#"<svg><animate onbegin="alert(1)"/></svg>"#,
        r#"<svg><a xlink:href="&#x6a;avascript:alert(1)">x</a></svg>"#,
        r#"<svg><image href="javascript:alert(1)"/></svg>"#,
        r#"<svg><style>@import url("https://evil.test/x.css");</style></svg>"#,
        r#"<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg>&xxe;</svg>"#,
        r#"<svg><![CDATA[<script>alert(1)</script>]]></svg>"#,
    ];
    for payload in malicious_cases {
        assert!(!is_safe_svg(payload), "Expected SVG payload to be rejected: {}", payload);
    }
}

#[test]
fn test_origin_base_fqdn_normalization_and_reserved_names() {
    assert_eq!(
        extract_origin_base("https://example.com?redirect=https://evil.com/path"),
        "https://example.com/"
    );
    assert_eq!(
        extract_origin_base("https://example.com#frag/with/slash"),
        "https://example.com/"
    );
    assert_eq!(
        extract_origin_base("https://example.com/a/b/c?x=1"),
        "https://example.com/"
    );
    assert_eq!(
        strip_trailing_dot_from_url_host("https://example.com.:8443/path?a=1"),
        "https://example.com:8443/path?a=1"
    );
    assert_eq!(
        parse_http_url_authority("https://Example.COM./test"),
        Ok(("example.com".to_string(), 443))
    );
    assert!(parse_http_url_authority("https://./test").is_err());

    assert!(is_windows_reserved_device_name("CON"));
    assert!(is_windows_reserved_device_name("nul.txt"));
    assert!(is_windows_reserved_device_name("COM9.pdf"));
    assert!(is_windows_reserved_device_name("lpt1.tar.gz"));
    assert!(!is_windows_reserved_device_name("console.txt"));
    assert!(!is_windows_reserved_device_name("report.pdf"));

    assert_eq!(
        classify_safe_proxy_content_type(Some("application/json; charset=utf-8"), b"{\"a\":1}"),
        ("application/json; charset=utf-8", false)
    );
    assert_eq!(
        classify_safe_proxy_content_type(Some("text/plain"), b"hello"),
        ("text/plain; charset=utf-8", false)
    );
    assert_eq!(
        classify_safe_proxy_content_type(
            Some("image/svg+xml"),
            b"<svg onload=alert(1)></svg>"
        ),
        ("text/plain; charset=utf-8", false)
    );
    assert_eq!(
        classify_safe_proxy_content_type(Some("text/html"), b"<html><body>ok</body></html>"),
        ("text/html; charset=utf-8", true)
    );
}

#[test]
fn test_auth_on_proxy_favicon_icon_window_id_and_strict_bool() {
    let (shell, _guard) = isolated_test_shell("auth-proxy");
    let cfg = ServerConfig::new(54323);

    // Unauthenticated requests to proxy, favicon, and extension icon must get 401
    for path in ["/api/web_proxy", "/api/favicon", "/api/extensions/icon"] {
        let unauth = make_req("GET", path, "", "127.0.0.1:54323", None, None, "");
        assert_eq!(
            dispatch_http_request(&unauth, &cfg, &shell).status,
            "401 Unauthorized",
            "Expected 401 on unauthenticated {}",
            path
        );
    }

    // Session cookie authenticates /api/favicon and /api/extensions/icon
    let mut with_cookie = make_req(
        "GET",
        "/api/extensions/icon",
        "id=../escape",
        "127.0.0.1:54323",
        None,
        None,
        "",
    );
    with_cookie
        .headers
        .insert("cookie".into(), format!("singularity_sid={}", cfg.session_cookie));
    assert_eq!(
        dispatch_http_request(&with_cookie, &cfg, &shell).status,
        "400 Bad Request"
    );

    // Invalid X-Singularity-Window header must be rejected with 400
    let mut bad_wid = make_req(
        "POST",
        "/api/profile/save_tabs",
        "",
        "127.0.0.1:54323",
        Some(&cfg.ipc_token),
        None,
        r#"{"tabs":[],"active_index":0}"#,
    );
    bad_wid
        .headers
        .insert("x-singularity-window".into(), "../../evil".into());
    assert_eq!(
        dispatch_http_request(&bad_wid, &cfg, &shell).status,
        "400 Bad Request"
    );

    // Invalid boolean value in /api/settings/set must be rejected with 400
    let bad_bool = make_req(
        "POST",
        "/api/settings/set",
        "",
        "127.0.0.1:54323",
        Some(&cfg.ipc_token),
        None,
        r#"{"key":"security.site_isolation.strict_origin_keyed_processes","type":"Bool","val":"maybe"}"#,
    );
    assert_eq!(
        dispatch_http_request(&bad_bool, &cfg, &shell).status,
        "400 Bad Request"
    );

    // GET /api/clipboard/clear must be rejected with 405 (POST-only authenticated route)
    let get_clip = make_req(
        "GET",
        "/api/clipboard/clear",
        "",
        "127.0.0.1:54323",
        Some(&cfg.ipc_token),
        None,
        "",
    );
    assert_eq!(
        dispatch_http_request(&get_clip, &cfg, &shell).status,
        "405 Method Not Allowed"
    );

    // Vault unlock rate limiter applies exponential backoff starting at 3rd failure
    let mut rl = VaultUnlockRateLimiter::default();
    assert_eq!(rl.record_failure(), 0);
    assert_eq!(rl.record_failure(), 0);
    assert!(rl.record_failure() >= 2);
    assert!(rl.check_locked().is_some());
    rl.record_success();
    assert!(rl.check_locked().is_none());

    // CSP nonce injection adds nonce to <script> tags without corrupting JS body
    let html = "<html><head><script>const s = '<script>';</script></head></html>";
    let injected = inject_csp_nonce(html, "abc123");
    assert!(injected.contains("<script nonce=\"abc123\">const s = '<script>';</script>"));
}

#[test]
fn test_v3_vault_security_passkey_persistence_sync_redaction_and_mime_guard() {
    // 1. Upstream text/plain and text/xml containing HTML tags must never be promoted to text/html
    assert_eq!(
        classify_safe_proxy_content_type(
            Some("text/plain; charset=utf-8"),
            b"<!doctype html><html><body><script>alert(1)</script></body></html>"
        ),
        ("text/plain; charset=utf-8", false)
    );
    assert_eq!(
        classify_safe_proxy_content_type(
            Some("text/xml"),
            b"<html><head><title>x</title></head></html>"
        ),
        ("text/plain; charset=utf-8", false)
    );

    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let tmp_dir = std::env::temp_dir().join(format!(
        "singularity-fix1-sec-{}",
        hex::encode(rnd)
    ));
    let shell = Arc::new(Mutex::new(
        SingularityBrowserShell::launch_at_dir(tmp_dir.clone()).expect("Launch isolated shell"),
    ));
    let cfg = ServerConfig::new(54329);
    let host = "127.0.0.1:54329";
    let tok = Some(cfg.ipc_token.as_str());

    // 2. /api/vault/export_format rejects GET (405) and rejects POST while locked (423)
    let get_exp = make_req("GET", "/api/vault/export_format", "format=json", host, tok, None, "");
    assert_eq!(
        dispatch_http_request(&get_exp, &cfg, &shell).status,
        "405 Method Not Allowed"
    );
    let locked_exp = make_req(
        "POST",
        "/api/vault/export_format",
        "",
        host,
        tok,
        None,
        r#"{"format":"json"}"#,
    );
    assert_eq!(
        dispatch_http_request(&locked_exp, &cfg, &shell).status,
        "423 Locked"
    );

    // 3. Create & unlock vault, enroll passkey via v3, then add + delete a credential via v1
    let unlock_body = r#"{"master":"S1ngularity!Master#2026"}"#;
    let unlock_req = make_req("POST", "/api/vault/unlock", "", host, tok, None, unlock_body);
    assert_eq!(dispatch_http_request(&unlock_req, &cfg, &shell).status, "200 OK");

    let enroll_req = make_req(
        "POST",
        "/api/vault/passkeys/enroll",
        "",
        host,
        tok,
        None,
        r#"{"rp_id":"example.com","user_name":"alice"}"#,
    );
    assert_eq!(dispatch_http_request(&enroll_req, &cfg, &shell).status, "200 OK");

    let add_req = make_req(
        "POST",
        "/api/vault/add",
        "",
        host,
        tok,
        None,
        r#"{"origin":"https://example.com","user":"alice","pass":"SuperSecret!99"}"#,
    );
    assert_eq!(dispatch_http_request(&add_req, &cfg, &shell).status, "200 OK");

    let list_req = make_req("GET", "/api/vault/list", "", host, tok, None, "");
    let list_resp = dispatch_http_request(&list_req, &cfg, &shell);
    assert_eq!(list_resp.status, "200 OK");
    let list_json: serde_json::Value =
        serde_json::from_slice(&list_resp.body).expect("parse vault list");
    let cred_id = list_json[0]["id"].as_str().expect("cred id").to_string();

    let del_body = serde_json::json!({ "id": cred_id }).to_string();
    let del_req = make_req("POST", "/api/vault/delete", "", host, tok, None, &del_body);
    assert_eq!(dispatch_http_request(&del_req, &cfg, &shell).status, "200 OK");

    // 4. Encrypted export AND disk persistence MUST still retain the enrolled passkey
    let exp_v1 = make_req("POST", "/api/vault/export", "", host, tok, None, "{}");
    let exp_v1_resp = dispatch_http_request(&exp_v1, &cfg, &shell);
    assert_eq!(exp_v1_resp.status, "200 OK");
    let exported_str = String::from_utf8_lossy(&exp_v1_resp.body);
    let unsealed = EncryptedSingularityVaultEnvelope::unseal(
        &exported_str,
        b"S1ngularity!Master#2026",
    )
    .expect("unseal exported vault");
    assert_eq!(unsealed.passkeys.len(), 1);
    assert_eq!(unsealed.passkeys[0].rp_id, "example.com");

    // POST /api/vault/export_format succeeds while unlocked
    let ok_exp = make_req(
        "POST",
        "/api/vault/export_format",
        "",
        host,
        tok,
        None,
        r#"{"format":"json"}"#,
    );
    assert_eq!(dispatch_http_request(&ok_exp, &cfg, &shell).status, "200 OK");

    // Lock & re-unlock from disk: enrolled passkey survives reload
    let lock_req = make_req("POST", "/api/vault/lock", "", host, tok, None, "{}");
    assert_eq!(dispatch_http_request(&lock_req, &cfg, &shell).status, "200 OK");
    let get_items_rejected = make_req("GET", "/api/vault/items", "", host, tok, None, "");
    assert_eq!(dispatch_http_request(&get_items_rejected, &cfg, &shell).status, "405 Method Not Allowed");
    let locked_items = make_req("POST", "/api/vault/items", "", host, tok, None, "{}");
    assert_eq!(dispatch_http_request(&locked_items, &cfg, &shell).status, "423 Locked");

    let relock_open = make_req("POST", "/api/vault/unlock", "", host, tok, None, unlock_body);
    assert_eq!(dispatch_http_request(&relock_open, &cfg, &shell).status, "200 OK");
    let pk_req = make_req("GET", "/api/vault/passkeys", "", host, tok, None, "");
    let pk_resp = dispatch_http_request(&pk_req, &cfg, &shell);
    assert_eq!(pk_resp.status, "200 OK");
    let pk_json: serde_json::Value =
        serde_json::from_slice(&pk_resp.body).expect("parse passkeys");
    assert_eq!(pk_json["passkeys"].as_array().unwrap().len(), 1);

    // 5. Auto-lock is enforced on v3 vault routes and clears VaultSessionCache
    {
        let mut s = shell.lock().unwrap();
        s.vault_auto_lock_secs = 1;
    }
    std::thread::sleep(Duration::from_millis(1100));
    let expired_items = make_req("POST", "/api/vault/items", "", host, tok, None, "{}");
    assert_eq!(
        dispatch_http_request(&expired_items, &cfg, &shell).status,
        "423 Locked"
    );
    assert!(cfg.vault_session_cache.lock().unwrap().is_none());

    // 6. GET /api/sync/status redacts daily_25_word_phrase; POST /api/sync/daily_phrase reveals it
    let sync_create = make_req(
        "POST",
        "/api/sync/create_chain",
        "",
        host,
        tok,
        None,
        r#"{"device_name":"TestNode"}"#,
    );
    assert_eq!(dispatch_http_request(&sync_create, &cfg, &shell).status, "200 OK");

    let sync_status = make_req("GET", "/api/sync/status", "", host, tok, None, "");
    let sync_status_resp = dispatch_http_request(&sync_status, &cfg, &shell);
    assert_eq!(sync_status_resp.status, "200 OK");
    let sync_json: serde_json::Value =
        serde_json::from_slice(&sync_status_resp.body).expect("parse sync status");
    assert_eq!(sync_json["linked"], true);
    assert!(sync_json["daily_25_word_phrase"].is_null());

    let get_phrase = make_req("GET", "/api/sync/daily_phrase", "", host, tok, None, "");
    assert_eq!(
        dispatch_http_request(&get_phrase, &cfg, &shell).status,
        "405 Method Not Allowed"
    );
    let post_phrase = make_req("POST", "/api/sync/daily_phrase", "", host, tok, None, "{}");
    let post_phrase_resp = dispatch_http_request(&post_phrase, &cfg, &shell);
    assert_eq!(post_phrase_resp.status, "200 OK");
    let phrase_json: serde_json::Value =
        serde_json::from_slice(&post_phrase_resp.body).expect("parse daily phrase");
    assert_eq!(
        phrase_json["daily_25_word_phrase"]
            .as_str()
            .unwrap()
            .split_whitespace()
            .count(),
        25
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_remediation_paths_pipelining_csp_bookmarks_and_url_hardening() {
    // 1. Safe PDF output path rejects UNC, device namespaces, traversal, and reserved DOS names
    assert!(validate_safe_pdf_output_path(r"\\attacker\share\out.pdf").is_none());
    assert!(validate_safe_pdf_output_path("//attacker/share/out.pdf").is_none());
    assert!(validate_safe_pdf_output_path(r"\\?\C:\Temp\out.pdf").is_none());
    assert!(validate_safe_pdf_output_path(r"\\.\PhysicalDrive0").is_none());
    assert!(validate_safe_pdf_output_path("../escape/out.pdf").is_none());
    assert!(validate_safe_pdf_output_path("C:\\Users\\test\\..\\out.pdf").is_none());
    assert!(validate_safe_pdf_output_path("CON.pdf").is_none());
    let safe_pdf = std::env::temp_dir().join("singularity_safe_print.pdf");
    assert!(validate_safe_pdf_output_path(&safe_pdf.to_string_lossy()).is_some());

    // 2. IPv6 validation, DuckDuckGo exact host check, and case-insensitive redirect resolution
    assert!(parse_http_url_authority("http://[evil.com]:8080/").is_err());
    assert!(parse_http_url_authority("http://[]/").is_err());
    assert!(parse_http_url_authority("http://[not:an:ipv6]/").is_err());
    assert_eq!(
        parse_http_url_authority("https://[2001:DB8::1]:8443/ok"),
        Ok(("[2001:db8::1]".to_string(), 8443))
    );

    assert_eq!(
        rewrite_duckduckgo_proxy_url("https://duckduckgo.com/?q=rust"),
        "https://html.duckduckgo.com/html/?q=rust"
    );
    assert_eq!(
        rewrite_duckduckgo_proxy_url("https://www.duckduckgo.com/?q=rust"),
        "https://html.duckduckgo.com/html/?q=rust"
    );
    assert_eq!(
        rewrite_duckduckgo_proxy_url("https://evil.com/?r=duckduckgo.com&q=rust"),
        "https://evil.com/?r=duckduckgo.com&q=rust"
    );
    assert_eq!(
        rewrite_duckduckgo_proxy_url("https://notduckduckgo.com/?q=rust"),
        "https://notduckduckgo.com/?q=rust"
    );

    assert_eq!(
        resolve_redirect_url("https://example.com/a", "HTTPS://Other.Test/path"),
        Some("https://Other.Test/path".to_string())
    );
    assert_eq!(
        resolve_redirect_url("HTTP://example.com/a", "//cdn.example.com/x"),
        Some("http://cdn.example.com/x".to_string())
    );
    assert_eq!(resolve_redirect_url("https://example.com/", "javascript:alert(1)"), None);

    // 3. Keep-Alive pipelined requests preserve residual bytes without desynchronization
    let cfg = ServerConfig::new(54331);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let client_handle = std::thread::spawn(move || {
        let mut client = TcpStream::connect(addr).expect("connect");
        let pipelined = concat!(
            "POST /api/one HTTP/1.1\r\nHost: 127.0.0.1:54331\r\nContent-Length: 2\r\n\r\n{}",
            "GET /api/two HTTP/1.1\r\nHost: 127.0.0.1:54331\r\nConnection: close\r\n\r\n"
        );
        client.write_all(pipelined.as_bytes()).expect("write pipelined");
        client
    });
    let (mut server_stream, _) = listener.accept().expect("accept");
    let mut residual = Zeroizing::new(Vec::new());
    let r1 = read_http_request(&mut server_stream, Duration::from_secs(2), &cfg, &mut residual)
        .map_err(|resp| resp.status)
        .expect("req1 ok")
        .expect("req1 some");
    assert_eq!(r1.path, "/api/one");
    assert_eq!(r1.body.as_slice(), b"{}");
    assert!(!residual.is_empty());
    let r2 = read_http_request(&mut server_stream, Duration::from_secs(2), &cfg, &mut residual)
        .map_err(|resp| resp.status)
        .expect("req2 ok")
        .expect("req2 some");
    assert_eq!(r2.path, "/api/two");
    assert!(residual.is_empty());
    let _ = client_handle.join();

    // 4. /browser/<slug> CSP nonce (no unsafe-inline in script-src), path confinement, unified bookmarks
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let tmp_dir = std::env::temp_dir().join(format!("singularity-rem1-{}", hex::encode(rnd)));
    let shell = Arc::new(Mutex::new(
        SingularityBrowserShell::launch_at_dir(tmp_dir.clone()).expect("Launch isolated shell"),
    ));
    let host = "127.0.0.1:54331";
    let tok = Some(cfg.ipc_token.as_str());

    let page_req = make_req("GET", "/browser/flags", "", host, tok, None, "");
    let page_resp = dispatch_http_request(&page_req, &cfg, &shell);
    assert_eq!(page_resp.status, "200 OK");
    let csp = page_resp
        .extra_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-security-policy"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert!(csp.contains("script-src 'self' 'nonce-"));
    assert!(!csp.contains("script-src 'unsafe-inline'"));
    assert!(csp.contains("connect-src 'self'"));
    assert!(csp.contains("frame-ancestors 'self'"));
    let page_body = String::from_utf8_lossy(&page_resp.body);
    assert!(!page_body.contains("__CSP_NONCE__"));
    assert!(page_body.contains("<script nonce=\""));

    // Verify UNC / unconfined path rejection on downloads & extension review
    let bad_sha = make_req(
        "POST",
        "/api/downloads/verify_sha256",
        "",
        host,
        tok,
        None,
        r#"{"path":"\\\\attacker\\share\\a.bin","expected_sha256":"00"}"#,
    );
    assert_eq!(dispatch_http_request(&bad_sha, &cfg, &shell).status, "400 Bad Request");
    let bad_ext = make_req(
        "POST",
        "/api/extensions/stage_review",
        "",
        host,
        tok,
        None,
        r#"{"path":"\\\\.\\PhysicalDrive0"}"#,
    );
    assert_eq!(dispatch_http_request(&bad_ext, &cfg, &shell).status, "400 Bad Request");

    // Unified /api/bookmarks/add & /api/bookmarks/delete synchronize bookmarks_store + profile.bookmarks
    let bm_add = make_req(
        "POST",
        "/api/bookmarks/add",
        "",
        host,
        tok,
        None,
        r#"{"title":"Unified BM","url":"https://example.org/unified","tags":["dev"]}"#,
    );
    let bm_add_resp = dispatch_http_request(&bm_add, &cfg, &shell);
    assert_eq!(bm_add_resp.status, "200 OK");
    let bm_add_json: serde_json::Value = serde_json::from_slice(&bm_add_resp.body).unwrap();
    assert_eq!(bm_add_json["ok"], true);
    let bm_id = bm_add_json["id"].as_str().expect("bookmark id").to_string();
    assert!(bm_add_json["bookmarks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|b| b["url"] == "https://example.org/unified"));
    let bm_tree = make_req("GET", "/api/bookmarks/tree", "", host, tok, None, "");
    let bm_tree_resp = dispatch_http_request(&bm_tree, &cfg, &shell);
    assert!(String::from_utf8_lossy(&bm_tree_resp.body).contains("https://example.org/unified"));

    let bm_del = make_req(
        "POST",
        "/api/bookmarks/delete",
        "",
        host,
        tok,
        None,
        &serde_json::json!({ "id": bm_id }).to_string(),
    );
    let bm_del_resp = dispatch_http_request(&bm_del, &cfg, &shell);
    assert_eq!(bm_del_resp.status, "200 OK");
    let bm_del_json: serde_json::Value = serde_json::from_slice(&bm_del_resp.body).unwrap();
    assert!(bm_del_json["bookmarks"]
        .as_array()
        .unwrap()
        .iter()
        .all(|b| b["url"] != "https://example.org/unified"));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_local_media_magic_bytes_svg_lru_ingest_and_http_route() {
    // 1. Magic byte detection (PNG, JPEG, WEBP, GIF, ICO, BMP, AVIF) & spoofing rejection
    let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01".to_vec();
    let jpg_bytes = b"\xFF\xD8\xFF\xE0\x00\x10JFIF".to_vec();
    let webp_bytes = b"RIFF\x18\x00\x00\x00WEBPVP8 ".to_vec();
    let gif_bytes = b"GIF89a\x01\x00\x01\x00".to_vec();
    let ico_bytes = b"\x00\x00\x01\x00\x01\x00\x10\x10".to_vec();
    let bmp_bytes = b"BM\x36\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00".to_vec();
    let avif_bytes = b"\x00\x00\x00\x1cftypavif\x00\x00\x00\x00".to_vec();

    assert_eq!(detect_image_magic_mime(&png_bytes), Some("image/png"));
    assert_eq!(detect_image_magic_mime(&jpg_bytes), Some("image/jpeg"));
    assert_eq!(detect_image_magic_mime(&webp_bytes), Some("image/webp"));
    assert_eq!(detect_image_magic_mime(&gif_bytes), Some("image/gif"));
    assert_eq!(detect_image_magic_mime(&ico_bytes), Some("image/x-icon"));
    assert_eq!(detect_image_magic_mime(&bmp_bytes), Some("image/bmp"));
    assert_eq!(detect_image_magic_mime(&avif_bytes), Some("image/avif"));
    assert_eq!(detect_image_magic_mime(b"<html><body>xss</body></html>"), None);
    assert_eq!(detect_image_magic_mime(b"MZ\x90\x00\x03\x00\x00\x00"), None);
    assert_eq!(detect_image_magic_mime(b"PK\x03\x04\x14\x00\x00\x00"), None);

    // 2. Safe SVG vs unsafe SVG (<script>, on*, <foreignObject>)
    let safe_svg = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6" fill="#f0b254"/></svg>"##;
    assert_eq!(validate_local_image_bytes(safe_svg), Some("image/svg+xml"));
    assert_eq!(
        validate_local_image_bytes(br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#),
        None
    );
    assert_eq!(
        validate_local_image_bytes(br#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><rect width="10" height="10"/></svg>"#),
        None
    );
    assert_eq!(
        validate_local_image_bytes(br#"<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><body xmlns="http://www.w3.org/1999/xhtml">x</body></foreignObject></svg>"#),
        None
    );

    // 3. Bounded LRU eviction in LocalMediaStore
    let mut lru = LocalMediaStore::default();
    let mut ids = Vec::new();
    for i in 0..(MAX_LOCAL_MEDIA_ENTRIES + 2) {
        let id = lru
            .insert(png_bytes.clone(), "image/png", format!("img_{i}.png"))
            .expect("insert");
        ids.push(id);
    }
    assert_eq!(lru.entries.len(), MAX_LOCAL_MEDIA_ENTRIES);
    assert!(lru.get(&ids[0]).is_none(), "oldest entry must be evicted");
    assert!(lru.get(&ids[1]).is_none(), "second oldest must be evicted");
    assert!(lru.get(ids.last().unwrap()).is_some(), "newest entry present");
    assert!(lru.remove(ids.last().unwrap()));
    assert!(lru.get(ids.last().unwrap()).is_none());

    // 4. Local file ingestion: valid image, spoofed .png, traversal/UNC rejected
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let tmp_dir = std::env::temp_dir().join(format!("singularity-media-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&tmp_dir).expect("mkdir");
    let valid_png_path = tmp_dir.join("sample.png");
    let spoofed_png_path = tmp_dir.join("spoof.png");
    std::fs::write(&valid_png_path, &png_bytes).expect("write png");
    std::fs::write(&spoofed_png_path, b"<html>not a png</html>").expect("write spoof");

    let cfg = ServerConfig::new(54339);
    let (stored_id, stored_name, stored_mime, stored_size) =
        ingest_dropped_local_image(&valid_png_path, &cfg.local_media_store)
            .expect("valid png ingest");
    assert!(is_valid_local_media_id(&stored_id));
    assert_eq!(stored_name, "sample.png");
    assert_eq!(stored_mime, "image/png");
    assert_eq!(stored_size, png_bytes.len());

    assert!(ingest_dropped_local_image(&spoofed_png_path, &cfg.local_media_store).is_err());
    assert!(ingest_dropped_local_image(Path::new(r"\\evil\share\a.png"), &cfg.local_media_store).is_err());
    assert!(ingest_dropped_local_image(Path::new("relative.png"), &cfg.local_media_store).is_err());

    // 5. Data-URL ingestion (allows raster base64, rejects SVG data URL)
    use base64::Engine as _;
    let data_png = format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(&png_bytes)
    );
    let (data_id, _, data_mime, _) =
        ingest_dropped_data_image(&data_png, &cfg.local_media_store).expect("data png");
    assert!(is_valid_local_media_id(&data_id));
    assert_eq!(data_mime, "image/png");
    let data_svg = format!(
        "data:image/svg+xml;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(safe_svg)
    );
    assert!(ingest_dropped_data_image(&data_svg, &cfg.local_media_store).is_err());

    // 6. Hardened HTTP route `GET /api/local_media`
    let shell = Arc::new(Mutex::new(
        SingularityBrowserShell::launch_at_dir(tmp_dir.join("profile")).expect("shell"),
    ));
    let host = "127.0.0.1:54339";
    let q = format!("id={stored_id}");

    // 405 on POST
    let post_req = make_req("POST", "/api/local_media", &q, host, Some(&cfg.ipc_token), None, "");
    assert_eq!(dispatch_http_request(&post_req, &cfg, &shell).status, "405 Method Not Allowed");

    // 401 unauthenticated
    let unauth_req = make_req("GET", "/api/local_media", &q, host, None, None, "");
    assert_eq!(dispatch_http_request(&unauth_req, &cfg, &shell).status, "401 Unauthorized");

    // 403 bad Host
    let bad_host = make_req("GET", "/api/local_media", &q, "evil.example:54339", Some(&cfg.ipc_token), None, "");
    assert_eq!(dispatch_http_request(&bad_host, &cfg, &shell).status, "403 Forbidden");

    // 403 cross-site Sec-Fetch-Site
    let mut cross_site = make_req("GET", "/api/local_media", &q, host, Some(&cfg.ipc_token), None, "");
    cross_site.headers.insert("sec-fetch-site".to_string(), "cross-site".to_string());
    assert_eq!(dispatch_http_request(&cross_site, &cfg, &shell).status, "403 Forbidden");

    // 400 malformed ID
    let bad_id = make_req("GET", "/api/local_media", "id=../etc/passwd", host, Some(&cfg.ipc_token), None, "");
    assert_eq!(dispatch_http_request(&bad_id, &cfg, &shell).status, "400 Bad Request");

    // 404 unknown valid-format ID
    let missing = make_req("GET", "/api/local_media", "id=00000000000000000000000000000000", host, Some(&cfg.ipc_token), None, "");
    assert_eq!(dispatch_http_request(&missing, &cfg, &shell).status, "404 Not Found");

    // 200 OK with HttpOnly `singularity_sid` session cookie + strict sandbox headers
    let mut cookie_req = make_req("GET", "/api/local_media", &q, host, None, None, "");
    cookie_req.headers.insert(
        "cookie".to_string(),
        format!("singularity_sid={}", cfg.session_cookie),
    );
    let ok_resp = dispatch_http_request(&cookie_req, &cfg, &shell);
    assert_eq!(ok_resp.status, "200 OK");
    assert_eq!(ok_resp.content_type, "image/png");
    assert_eq!(ok_resp.body.as_slice(), png_bytes.as_slice());
    let find_hdr = |name: &str| -> Option<&str> {
        ok_resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(
        find_hdr("content-security-policy"),
        Some("default-src 'none'; sandbox")
    );
    assert_eq!(find_hdr("x-content-type-options"), Some("nosniff"));
    assert_eq!(find_hdr("cache-control"), Some("private, no-store"));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_omnibox_suggest_ntp_recent_history_record_and_bookmark_sync() {
    let (shell, _guard) = isolated_test_shell("omnibox-sync");
    let cfg = ServerConfig::new(54341);
    let host = "127.0.0.1:54341";
    let tok = Some(cfg.ipc_token.as_str());

    // 1. Add root bookmark via /api/bookmarks/add
    let add_bm = make_req(
        "POST",
        "/api/bookmarks/add",
        "",
        host,
        tok,
        None,
        r#"{"title":"Hugging Face","url":"https://huggingface.co/"}"#,
    );
    assert_eq!(dispatch_http_request(&add_bm, &cfg, &shell).status, "200 OK");

    // 2. Record multiple visits to a deep subpath + a visit to canonical root variant
    for _ in 0..4 {
        let rec_deep = make_req(
            "POST",
            "/api/history/record",
            "",
            host,
            tok,
            None,
            r#"{"url":"https://huggingface.co/thinkingmachines/Inkling-2-Mini/thinkingmachines/Inkling-2-Mini","title":"Inkling-2-Mini","typed":true,"source":"link"}"#,
        );
        assert_eq!(dispatch_http_request(&rec_deep, &cfg, &shell).status, "200 OK");
    }
    let rec_root = make_req(
        "POST",
        "/api/history/record",
        "",
        host,
        tok,
        None,
        r#"{"url":"http://www.huggingface.co","title":"Hugging Face","typed":true,"source":"bookmark"}"#,
    );
    assert_eq!(dispatch_http_request(&rec_root, &cfg, &shell).status, "200 OK");

    // Verify bookmark visit_count incremented via canonical match
    {
        let s = shell.lock().unwrap();
        let hf_bm = s
            .bookmarks_store
            .search("huggingface")
            .into_iter()
            .find(|n| n.url.as_deref() == Some("https://huggingface.co/"))
            .expect("huggingface bookmark present");
        assert_eq!(hf_bm.visit_count, 1);
        assert!(hf_bm.last_visited_unix.is_some());
    }

    // 3. /api/omnibox/suggest?q=hug ranks root bookmark #1 and inline-completes "huggingface.co"
    let sug_req = make_req("GET", "/api/omnibox/suggest", "q=hug&limit=8", host, tok, None, "");
    let sug_resp = dispatch_http_request(&sug_req, &cfg, &shell);
    assert_eq!(sug_resp.status, "200 OK");
    let sug_json: serde_json::Value = serde_json::from_slice(&sug_resp.body).unwrap();
    assert_eq!(sug_json["inline_completion"], "huggingface.co");
    assert_eq!(sug_json["items"][0]["url"], "https://huggingface.co/");
    assert_eq!(sug_json["items"][0]["is_bookmark"], true);

    // 4. Empty query /api/omnibox/suggest?q=&exclude_tabs=1 and /api/ntp/recent return deduplicated recent_links
    let ntp_req = make_req("GET", "/api/ntp/recent", "limit=8", host, tok, None, "");
    let ntp_resp = dispatch_http_request(&ntp_req, &cfg, &shell);
    assert_eq!(ntp_resp.status, "200 OK");
    let ntp_json: serde_json::Value = serde_json::from_slice(&ntp_resp.body).unwrap();
    let recent = ntp_json["recent_links"].as_array().expect("recent_links array");
    let hf_recent: Vec<&serde_json::Value> = recent
        .iter()
        .filter(|item| item["host"] == "huggingface.co")
        .collect();
    assert_eq!(
        hf_recent.len(),
        2,
        "4 deep visits + 1 root visit must deduplicate to 2 huggingface.co URLs"
    );
    assert_eq!(recent[0]["url"], "https://huggingface.co/");
    assert_eq!(recent[0]["host"], "huggingface.co");
    assert_eq!(recent[0]["is_bookmark"], true);
    assert_eq!(recent[0]["visit_count"], 1);
    assert_eq!(
        recent[1]["url"],
        "https://huggingface.co/thinkingmachines/Inkling-2-Mini/thinkingmachines/Inkling-2-Mini"
    );
    assert_eq!(recent[1]["visit_count"], 4);

    let empty_sug_req = make_req(
        "GET",
        "/api/omnibox/suggest",
        "q=&exclude_tabs=1&limit=8",
        host,
        tok,
        None,
        "",
    );
    let empty_sug_resp = dispatch_http_request(&empty_sug_req, &cfg, &shell);
    assert_eq!(empty_sug_resp.status, "200 OK");
    let empty_sug_json: serde_json::Value = serde_json::from_slice(&empty_sug_resp.body).unwrap();
    let empty_recent = empty_sug_json["recent_links"]
        .as_array()
        .expect("recent_links array on empty suggest");
    assert_eq!(empty_recent[0]["url"], "https://huggingface.co/");

    // 5. /api/bookmarks/import-file syncs imported bookmarks into bookmarks_store
    let import_html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p><DT><A HREF="https://crates.io/">Crates Registry</A></DL><p>"#;
    let import_body = serde_json::json!({
        "filename": "bookmarks.html",
        "content": import_html
    })
    .to_string();
    let imp_req = make_req("POST", "/api/bookmarks/import-file", "", host, tok, None, &import_body);
    assert_eq!(dispatch_http_request(&imp_req, &cfg, &shell).status, "200 OK");
    assert!(shell.lock().unwrap().bookmarks_store.has_canonical_url("https://crates.io"));

    // 6. /api/history/clear clears both roaming.profile.history and history_store
    let clear_req = make_req("POST", "/api/history/clear", "", host, tok, None, "{}");
    assert_eq!(dispatch_http_request(&clear_req, &cfg, &shell).status, "200 OK");
    {
        let s = shell.lock().unwrap();
        assert!(s.roaming.profile.history.is_empty());
        assert_eq!(s.history_store.url_count(), 0);
    }
}

#[test]
fn test_vault_v2_new_vault_preserves_folders_cards_notes_and_logins_across_lock_unlock() {
    use singularity_vault::{
        detect_vault_schema_version, CardBrand, CardPayload, DekSlotKind, SecureNotePayload,
        VaultFolder, VaultItem, VaultItemKind, VaultSchemaVersion,
    };

    let (shell, _guard) = isolated_test_shell("vault-v2-new");
    let cfg = ServerConfig::new(54342);
    let host = "127.0.0.1:54342";
    let tok = Some(cfg.ipc_token.as_str());
    let master = "SingularityV2#Master2026";
    let now = unix_now();

    // 1. Create a brand-new vault via POST /api/vault/unlock -> must be V2 with MasterPassword slot.
    let create_req = make_req(
        "POST",
        "/api/vault/unlock",
        "",
        host,
        tok,
        None,
        &serde_json::json!({ "master": master }).to_string(),
    );
    let create_resp = dispatch_http_request(&create_req, &cfg, &shell);
    assert_eq!(create_resp.status, "200 OK");
    let create_json: serde_json::Value = serde_json::from_slice(&create_resp.body).unwrap();
    assert_eq!(create_json["ok"], true);
    assert_eq!(create_json["created"], true);
    {
        let s = shell.lock().unwrap();
        assert!(
            s.vault.dek_slots().iter().any(|slot| {
                matches!(slot.kind, DekSlotKind::MasterPassword { .. }) && !slot.is_destroyed()
            }),
            "newly created vault must carry an active MasterPassword DEK slot"
        );
        let raw_on_disk = std::fs::read_to_string(s.roaming.vault_file_path()).unwrap();
        assert_eq!(
            detect_vault_schema_version(&raw_on_disk).unwrap(),
            VaultSchemaVersion::V2
        );
    }

    // 2. Insert a folder via POST /api/vault/folders/upsert.
    let folder = VaultFolder {
        id: "folder-finance".into(),
        name: "Finance".into(),
        parent_id: None,
        icon: Some("wallet".into()),
        color: Some("#22c55e".into()),
        revision: 1,
        updated_at_unix: now,
    };
    let folder_req = make_req(
        "POST",
        "/api/vault/folders/upsert",
        "",
        host,
        tok,
        None,
        &serde_json::to_string(&folder).unwrap(),
    );
    assert_eq!(dispatch_http_request(&folder_req, &cfg, &shell).status, "200 OK");

    // 3. Insert a payment card and a secure note via POST /api/vault/items/upsert.
    let mut card = VaultItem::new(
        "card-corp",
        "Corporate Visa",
        VaultItemKind::Card(CardPayload {
            cardholder_name: "Alice Singularity".into(),
            number: "4242 4242 4242 4242".into(),
            brand: CardBrand::Visa,
            exp_month: 11,
            exp_year: 2029,
            cvv: "789".into(),
            pin: Some("4321".into()),
            billing_address: Some("42 Rue Orbitale".into()),
            notes: "Expense card".into(),
        }),
        now,
    );
    card.folder_id = Some("folder-finance".into());
    let card_req = make_req(
        "POST",
        "/api/vault/items/upsert",
        "",
        host,
        tok,
        None,
        &serde_json::to_string(&card).unwrap(),
    );
    assert_eq!(dispatch_http_request(&card_req, &cfg, &shell).status, "200 OK");

    let note = VaultItem::new(
        "note-seed",
        "Hardware Backup Note",
        VaultItemKind::SecureNote(SecureNotePayload {
            body: "alpha bravo charlie delta echo foxtrot".into(),
            markdown: true,
        }),
        now,
    );
    let note_req = make_req(
        "POST",
        "/api/vault/items/upsert",
        "",
        host,
        tok,
        None,
        &serde_json::to_string(&note).unwrap(),
    );
    assert_eq!(dispatch_http_request(&note_req, &cfg, &shell).status, "200 OK");

    // 4. Insert logins via POST /api/vault/add and remove one via POST /api/vault/delete.
    let add_keep = make_req(
        "POST",
        "/api/vault/add",
        "",
        host,
        tok,
        None,
        r#"{"origin":"https://github.com","user":"alice","pass":"Gh#Secret2026!"}"#,
    );
    assert_eq!(dispatch_http_request(&add_keep, &cfg, &shell).status, "200 OK");

    let add_temp = make_req(
        "POST",
        "/api/vault/add",
        "",
        host,
        tok,
        None,
        r#"{"origin":"https://temp.example","user":"tmp","pass":"Tmp#Secret2026!"}"#,
    );
    assert_eq!(dispatch_http_request(&add_temp, &cfg, &shell).status, "200 OK");

    let temp_id = {
        let s = shell.lock().unwrap();
        s.vault
            .credentials()
            .unwrap()
            .iter()
            .find(|c| c.origin_url == "https://temp.example")
            .expect("temp login present")
            .id
            .clone()
    };
    let del_temp = make_req(
        "POST",
        "/api/vault/delete",
        "",
        host,
        tok,
        None,
        &serde_json::json!({ "id": temp_id }).to_string(),
    );
    assert_eq!(dispatch_http_request(&del_temp, &cfg, &shell).status, "200 OK");

    // 5. Lock and unlock via HTTP API.
    let lock_req = make_req("POST", "/api/vault/lock", "", host, tok, None, "{}");
    assert_eq!(dispatch_http_request(&lock_req, &cfg, &shell).status, "200 OK");
    assert!(shell.lock().unwrap().vault.is_locked());

    let unlock_req = make_req(
        "POST",
        "/api/vault/unlock",
        "",
        host,
        tok,
        None,
        &serde_json::json!({ "master": master }).to_string(),
    );
    let unlock_resp = dispatch_http_request(&unlock_req, &cfg, &shell);
    assert_eq!(unlock_resp.status, "200 OK");

    // 6. Verify folder, card, secure note, and login all survived intact.
    let folders_req = make_req("GET", "/api/vault/folders", "", host, tok, None, "");
    let folders_resp = dispatch_http_request(&folders_req, &cfg, &shell);
    assert_eq!(folders_resp.status, "200 OK");
    let folders_json: serde_json::Value = serde_json::from_slice(&folders_resp.body).unwrap();
    let folders_arr = folders_json["folders"].as_array().unwrap();
    assert_eq!(folders_arr.len(), 1);
    assert_eq!(folders_arr[0]["id"], "folder-finance");
    assert_eq!(folders_arr[0]["name"], "Finance");

    let items_req = make_req("POST", "/api/vault/items", "", host, tok, None, "{}");
    let items_resp = dispatch_http_request(&items_req, &cfg, &shell);
    assert_eq!(items_resp.status, "200 OK");
    let items_json: serde_json::Value = serde_json::from_slice(&items_resp.body).unwrap();
    let items: Vec<VaultItem> = serde_json::from_value(items_json["items"].clone()).unwrap();
    assert_eq!(items.len(), 3, "card + secure note + kept login must all survive");

    let restored_card = items.iter().find(|i| i.id == "card-corp").expect("card preserved");
    assert_eq!(restored_card.folder_id.as_deref(), Some("folder-finance"));
    match &restored_card.kind {
        VaultItemKind::Card(c) => {
            assert_eq!(c.cardholder_name, "Alice Singularity");
            assert_eq!(c.number, "4242 4242 4242 4242");
            assert_eq!(c.cvv, "789");
        }
        other => panic!("expected Card, got {:?}", other),
    }

    let restored_note = items.iter().find(|i| i.id == "note-seed").expect("secure note preserved");
    match &restored_note.kind {
        VaultItemKind::SecureNote(n) => {
            assert_eq!(n.body, "alpha bravo charlie delta echo foxtrot");
            assert!(n.markdown);
        }
        other => panic!("expected SecureNote, got {:?}", other),
    }

    let restored_login = items
        .iter()
        .find(|i| matches!(&i.kind, VaultItemKind::Login(l) if l.username == "alice"))
        .expect("github login preserved");
    match &restored_login.kind {
        VaultItemKind::Login(l) => assert_eq!(l.password, "Gh#Secret2026!"),
        other => panic!("expected Login, got {:?}", other),
    }
}

#[test]
fn test_vault_legacy_v1_auto_promotes_to_v2_on_write_without_losing_secure_note() {
    use singularity_vault::{
        detect_vault_schema_version, DekSlotKind, SecureNotePayload, VaultItem, VaultItemKind,
        VaultSchemaVersion,
    };

    let (shell, _guard) = isolated_test_shell("vault-v1-promote");
    let cfg = ServerConfig::new(54343);
    let host = "127.0.0.1:54343";
    let tok = Some(cfg.ipc_token.as_str());
    let master = "LegacyV1#Master2026";
    let fast_kdf = Argon2idConfig {
        memory_kib: 4_096,
        iterations: 1,
        parallelism: 1,
    };

    // 1. Seed a legacy V1 vault file directly on disk.
    let v1_payload = VaultPlaintextPayload {
        credentials: vec![VaultCredentialEntry {
            id: "legacy-cred-1".into(),
            origin_url: "https://legacy.example".into(),
            username: "bob".into(),
            password_secret: "OldV1Pass!99".into(),
            totp_secret_base32: None,
            totp_algorithm: TotpAlgorithm::Sha1,
            totp_digits: 6,
            totp_period_sec: 30,
            notes: "migrated from v1".into(),
        }],
        passkeys: Vec::new(),
    };
    let v1_env =
        EncryptedSingularityVaultEnvelope::seal(&v1_payload, master.as_bytes(), fast_kdf).unwrap();
    assert_eq!(
        detect_vault_schema_version(&v1_env).unwrap(),
        VaultSchemaVersion::V1
    );
    {
        let s = shell.lock().unwrap();
        s.roaming.write_vault_envelope_to_disk(&v1_env).unwrap();
    }

    // 2. Unlock the legacy V1 vault -> dek_slots is initially empty.
    let unlock_req = make_req(
        "POST",
        "/api/vault/unlock",
        "",
        host,
        tok,
        None,
        &serde_json::json!({ "master": master }).to_string(),
    );
    assert_eq!(dispatch_http_request(&unlock_req, &cfg, &shell).status, "200 OK");
    assert!(shell.lock().unwrap().vault.dek_slots().is_empty());

    // 3. Add a SecureNote via POST /api/vault/items/upsert -> must auto-promote to V2.
    let note = VaultItem::new(
        "note-after-v1",
        "Promoted Secret Note",
        VaultItemKind::SecureNote(SecureNotePayload {
            body: "must survive v1->v2 promotion".into(),
            markdown: false,
        }),
        unix_now(),
    );
    let upsert_req = make_req(
        "POST",
        "/api/vault/items/upsert",
        "",
        host,
        tok,
        None,
        &serde_json::to_string(&note).unwrap(),
    );
    assert_eq!(dispatch_http_request(&upsert_req, &cfg, &shell).status, "200 OK");

    {
        let s = shell.lock().unwrap();
        assert!(
            s.vault.dek_slots().iter().any(|slot| {
                matches!(slot.kind, DekSlotKind::MasterPassword { .. }) && !slot.is_destroyed()
            }),
            "in-memory vault must hold active MasterPassword slot after V1->V2 promotion"
        );
        let raw_on_disk = std::fs::read_to_string(s.roaming.vault_file_path()).unwrap();
        assert_eq!(
            detect_vault_schema_version(&raw_on_disk).unwrap(),
            VaultSchemaVersion::V2
        );
    }

    // 4. Lock and unlock again; both the legacy login and the new SecureNote must be preserved.
    let lock_req = make_req("POST", "/api/vault/lock", "", host, tok, None, "{}");
    assert_eq!(dispatch_http_request(&lock_req, &cfg, &shell).status, "200 OK");
    assert_eq!(dispatch_http_request(&unlock_req, &cfg, &shell).status, "200 OK");

    let items_req = make_req("POST", "/api/vault/items", "", host, tok, None, "{}");
    let items_resp = dispatch_http_request(&items_req, &cfg, &shell);
    assert_eq!(items_resp.status, "200 OK");
    let items_json: serde_json::Value = serde_json::from_slice(&items_resp.body).unwrap();
    let items: Vec<VaultItem> = serde_json::from_value(items_json["items"].clone()).unwrap();
    assert_eq!(items.len(), 2);

    let restored_note = items
        .iter()
        .find(|i| i.id == "note-after-v1")
        .expect("secure note preserved after V1->V2 promotion");
    match &restored_note.kind {
        VaultItemKind::SecureNote(n) => assert_eq!(n.body, "must survive v1->v2 promotion"),
        other => panic!("expected SecureNote, got {:?}", other),
    }
    assert!(items.iter().any(|i| i.id == "legacy-cred-1"));
}

#[test]
fn test_vault_recovery_key_slot_without_master_slot_preserves_master_unlock_on_add_and_delete() {
    use singularity_vault::{
        DekSlotKind, EncryptedSingularityVaultEnvelopeV2,
    };

    let (shell, _guard) = isolated_test_shell("vault-rk-no-master");
    let cfg = ServerConfig::new(54344);
    let host = "127.0.0.1:54344";
    let tok = Some(cfg.ipc_token.as_str());
    let master = "MasterUnlock#MustWork2026";
    let fast_kdf = Argon2idConfig {
        memory_kib: 4_096,
        iterations: 1,
        parallelism: 1,
    };

    // 1. Seed a legacy V1 vault on disk and unlock it (dek_slots starts empty).
    let v1_env = EncryptedSingularityVaultEnvelope::seal(
        &VaultPlaintextPayload::default(),
        master.as_bytes(),
        fast_kdf,
    )
    .unwrap();
    {
        let s = shell.lock().unwrap();
        s.roaming.write_vault_envelope_to_disk(&v1_env).unwrap();
    }
    let unlock_req = make_req(
        "POST",
        "/api/vault/unlock",
        "",
        host,
        tok,
        None,
        &serde_json::json!({ "master": master }).to_string(),
    );
    assert_eq!(dispatch_http_request(&unlock_req, &cfg, &shell).status, "200 OK");

    // 2. Bind ONLY a RecoveryKey256 slot (no MasterPassword slot in dek_slots yet).
    let recovery_key = {
        let mut s = shell.lock().unwrap();
        let rk = s.vault.generate_and_bind_recovery_key(unix_now()).unwrap();
        assert_eq!(s.vault.dek_slots().len(), 1);
        assert!(!s.vault.dek_slots().iter().any(|slot| {
            matches!(slot.kind, DekSlotKind::MasterPassword { .. }) && !slot.is_destroyed()
        }));
        rk
    };

    // 3. Call POST /api/vault/add -> must bind an active MasterPassword slot while keeping RecoveryKey256.
    let add_req = make_req(
        "POST",
        "/api/vault/add",
        "",
        host,
        tok,
        None,
        r#"{"origin":"https://example.org","user":"carol","pass":"Carol#Pass2026!"}"#,
    );
    assert_eq!(dispatch_http_request(&add_req, &cfg, &shell).status, "200 OK");

    let added_id = {
        let s = shell.lock().unwrap();
        assert!(s.vault.dek_slots().iter().any(|slot| {
            matches!(slot.kind, DekSlotKind::MasterPassword { .. }) && !slot.is_destroyed()
        }));
        assert!(s.vault.dek_slots().iter().any(|slot| {
            matches!(slot.kind, DekSlotKind::RecoveryKey256 { .. }) && !slot.is_destroyed()
        }));
        // Verify on-disk envelope is still unlockable with the recovery key (DEK preserved).
        let raw = std::fs::read_to_string(s.roaming.vault_file_path()).unwrap();
        let env = EncryptedSingularityVaultEnvelopeV2::from_json(&raw).unwrap();
        let (rk_payload, _) = env.unseal_with_recovery_key(&recovery_key).unwrap();
        assert_eq!(rk_payload.items.len(), 1);
        s.vault.credentials().unwrap()[0].id.clone()
    };

    // 4. Lock and unlock with the master password -> MUST succeed (no permanent lockout).
    let lock_req = make_req("POST", "/api/vault/lock", "", host, tok, None, "{}");
    assert_eq!(dispatch_http_request(&lock_req, &cfg, &shell).status, "200 OK");
    let relock_resp = dispatch_http_request(&unlock_req, &cfg, &shell);
    assert_eq!(relock_resp.status, "200 OK");
    assert_eq!(shell.lock().unwrap().vault.credentials().unwrap().len(), 1);

    // 5. Also verify POST /api/vault/delete from a RecoveryKey256-only slot state preserves master unlock.
    let v1_env_2 = EncryptedSingularityVaultEnvelope::seal(
        &VaultPlaintextPayload {
            credentials: vec![VaultCredentialEntry {
                id: added_id.clone(),
                origin_url: "https://example.org".into(),
                username: "carol".into(),
                password_secret: "Carol#Pass2026!".into(),
                totp_secret_base32: None,
                totp_algorithm: TotpAlgorithm::Sha1,
                totp_digits: 6,
                totp_period_sec: 30,
                notes: String::new(),
            }],
            passkeys: Vec::new(),
        },
        master.as_bytes(),
        fast_kdf,
    )
    .unwrap();
    assert_eq!(dispatch_http_request(&lock_req, &cfg, &shell).status, "200 OK");
    {
        let s = shell.lock().unwrap();
        s.roaming.write_vault_envelope_to_disk(&v1_env_2).unwrap();
    }
    assert_eq!(dispatch_http_request(&unlock_req, &cfg, &shell).status, "200 OK");
    let recovery_key_2 = {
        let mut s = shell.lock().unwrap();
        let rk = s.vault.generate_and_bind_recovery_key(unix_now()).unwrap();
        assert_eq!(s.vault.dek_slots().len(), 1);
        rk
    };
    let del_req = make_req(
        "POST",
        "/api/vault/delete",
        "",
        host,
        tok,
        None,
        &serde_json::json!({ "id": added_id }).to_string(),
    );
    assert_eq!(dispatch_http_request(&del_req, &cfg, &shell).status, "200 OK");
    assert_eq!(dispatch_http_request(&lock_req, &cfg, &shell).status, "200 OK");
    assert_eq!(dispatch_http_request(&unlock_req, &cfg, &shell).status, "200 OK");
    {
        let s = shell.lock().unwrap();
        assert!(s.vault.credentials().unwrap().is_empty());
        let raw = std::fs::read_to_string(s.roaming.vault_file_path()).unwrap();
        let env = EncryptedSingularityVaultEnvelopeV2::from_json(&raw).unwrap();
        assert!(env.unseal_with_recovery_key(&recovery_key_2).is_ok());
    }
}

#[test]
fn test_state_revision_bumps_only_after_successful_post_and_not_on_error() {
    let (shell, _guard) = isolated_test_shell("bug06-state-rev");
    let cfg = ServerConfig::new(54341);
    let host = "127.0.0.1:54341";
    let tok = Some(cfg.ipc_token.as_str());

    // Prime `/api/state` once so `vault_unlocked_hint` is synchronized (locked -> false).
    let init_state = make_req("GET", "/api/state", "", host, tok, None, "");
    assert_eq!(dispatch_http_request(&init_state, &cfg, &shell).status, "200 OK");

    // 1. Failed POSTs (400 Bad Request on invalid settings payload, invalid Mullvad relay,
    //    and invalid local extension path) MUST NOT increment `STATE_REVISION`.
    //    Retry briefly only to tolerate unrelated parallel unit tests bumping the process-global atomic.
    let failing_requests = [
        make_req(
            "POST",
            "/api/settings/set",
            "",
            host,
            tok,
            None,
            r#"{"key":"security.site_isolation.strict_origin_keyed_processes","type":"Bool","val":"not-a-bool"}"#,
        ),
        make_req(
            "POST",
            "/api/mullvad/switch",
            "",
            host,
            tok,
            None,
            r#"{"entry":"nonexistent-relay-xyz","exit":"nonexistent-exit-xyz","multihop":true}"#,
        ),
        make_req(
            "POST",
            "/api/extensions/install_local",
            "",
            host,
            tok,
            None,
            r#"{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","path":"../bad"}"#,
        ),
    ];

    for bad_req in &failing_requests {
        let mut unchanged_observed = false;
        for _ in 0..8 {
            let rev_before = STATE_REVISION.load(Ordering::Acquire);
            let resp = dispatch_http_request(bad_req, &cfg, &shell);
            assert_eq!(resp.status, "400 Bad Request", "expected 400 for {}", bad_req.path);
            let rev_after = STATE_REVISION.load(Ordering::Acquire);
            if rev_after == rev_before {
                unchanged_observed = true;
                break;
            }
        }
        assert!(
            unchanged_observed,
            "failed POST to {} must NOT increment STATE_REVISION",
            bad_req.path
        );
    }

    // 2. Multi-threaded ordering: hold `shell_mutex` while a background thread dispatches a
    //    mutating `POST /api/bookmarks/add`. While `shell_mutex` is held:
    //      - `STATE_REVISION` MUST NOT have incremented yet;
    //      - `GET /api/state?rev=<before>` MUST take the lock-free fast path returning `unchanged: true`.
    //    After releasing `shell_mutex` and joining the writer thread:
    //      - `STATE_REVISION` MUST be > `before`;
    //      - `GET /api/state?rev=<before>` MUST return the updated state containing the new bookmark.
    let mut verified_ordering = false;
    for attempt in 0..5 {
        let bm_url = format!("https://bug06-rev-order.example/item-{attempt}");
        let bm_body = serde_json::json!({
            "title": format!("Bug06 Bookmark {attempt}"),
            "url": bm_url,
        })
        .to_string();

        let rev_before = STATE_REVISION.load(Ordering::Acquire);
        let held_shell = shell.lock().unwrap();

        let writer_started = Arc::new(AtomicBool::new(false));
        let writer_started_bg = Arc::clone(&writer_started);
        let shell_bg = Arc::clone(&shell);
        let cfg_bg = cfg.clone();
        let writer_handle = std::thread::spawn(move || {
            let add_req = make_req(
                "POST",
                "/api/bookmarks/add",
                "",
                host,
                Some(cfg_bg.ipc_token.as_str()),
                None,
                &bm_body,
            );
            writer_started_bg.store(true, Ordering::Release);
            dispatch_http_request(&add_req, &cfg_bg, &shell_bg)
        });

        while !writer_started.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        // Give the writer thread time to enter `dispatch_http_request` and block on `shell_mutex`.
        std::thread::sleep(Duration::from_millis(25));

        let rev_while_held = STATE_REVISION.load(Ordering::Acquire);

        // Probe `GET /api/state?rev=<rev_before>` from a separate thread with timeout so we
        // can never deadlock even if a regression caused `STATE_REVISION` to bump early.
        let (tx, rx) = std::sync::mpsc::channel();
        let shell_probe = Arc::clone(&shell);
        let cfg_probe = cfg.clone();
        let probe_handle = std::thread::spawn(move || {
            let state_req = make_req(
                "GET",
                "/api/state",
                &format!("rev={rev_before}"),
                host,
                Some(cfg_probe.ipc_token.as_str()),
                None,
                "",
            );
            let resp = dispatch_http_request(&state_req, &cfg_probe, &shell_probe);
            let _ = tx.send((resp.status, resp.body.as_slice().to_vec()));
        });
        let probe_res = rx.recv_timeout(Duration::from_millis(300));
        let rev_after_probe = STATE_REVISION.load(Ordering::Acquire);

        // Always release `shell_mutex` before asserting so no background thread can deadlock.
        drop(held_shell);
        let writer_resp = writer_handle.join().expect("writer thread join");
        let _ = probe_handle.join();

        assert_eq!(writer_resp.status, "200 OK");
        let rev_after = STATE_REVISION.load(Ordering::Acquire);

        if rev_while_held == rev_before && rev_after_probe == rev_before {
            let (probe_status, probe_body) =
                probe_res.expect("GET /api/state?rev=<before> must return immediately while POST is blocked");
            assert_eq!(probe_status, "200 OK");
            let probe_json: serde_json::Value =
                serde_json::from_slice(&probe_body).expect("parse unchanged probe json");
            assert_eq!(probe_json["unchanged"], true);
            assert_eq!(probe_json["rev"].as_u64(), Some(rev_before));

            assert!(
                rev_after > rev_before,
                "STATE_REVISION must increment after successful POST completes"
            );

            let updated_req = make_req(
                "GET",
                "/api/state",
                &format!("rev={rev_before}"),
                host,
                tok,
                None,
                "",
            );
            let updated_resp = dispatch_http_request(&updated_req, &cfg, &shell);
            assert_eq!(updated_resp.status, "200 OK");
            let updated_json: serde_json::Value =
                serde_json::from_slice(&updated_resp.body).expect("parse updated state json");
            assert!(updated_json.get("unchanged").is_none());
            assert!(updated_json["rev"].as_u64().unwrap_or(0) >= rev_after);
            let bookmarks = updated_json["bookmarks"]
                .as_array()
                .expect("bookmarks array in updated state");
            assert!(
                bookmarks.iter().any(|b| b["url"].as_str() == Some(bm_url.as_str())),
                "updated /api/state must contain newly added bookmark {}",
                bm_url
            );
            verified_ordering = true;
            break;
        }
    }
    assert!(
        verified_ordering,
        "STATE_REVISION incremented BEFORE mutating POST acquired shell_mutex and completed"
    );
}

#[test]
fn test_mullvad_switch_returns_400_on_invalid_relay() {
    let (shell, _guard) = isolated_test_shell("bug06-mullvad-switch");
    let cfg = ServerConfig::new(54342);
    let host = "127.0.0.1:54342";
    let tok = Some(cfg.ipc_token.as_str());

    let (orig_entry, orig_exit, orig_multihop) = {
        let s = shell.lock().unwrap();
        (
            s.roaming.profile.mullvad_entry_relay.clone(),
            s.roaming.profile.mullvad_exit_relay.clone(),
            s.roaming.profile.mullvad_multihop,
        )
    };

    let bad_switch = make_req(
        "POST",
        "/api/mullvad/switch",
        "",
        host,
        tok,
        None,
        r#"{"entry":"nonexistent-relay-xyz","exit":"nonexistent-exit-xyz","multihop":true}"#,
    );
    let resp = dispatch_http_request(&bad_switch, &cfg, &shell);
    assert_eq!(resp.status, "400 Bad Request");

    let json: serde_json::Value =
        serde_json::from_slice(&resp.body).expect("parse mullvad switch error json");
    assert_eq!(json["ok"], false);
    let err_msg = json["error"].as_str().unwrap_or("");
    assert!(
        !err_msg.is_empty(),
        "mullvad switch error response must include a non-empty error message"
    );

    // Profile relay settings must remain untouched on failure.
    let s = shell.lock().unwrap();
    assert_eq!(s.roaming.profile.mullvad_entry_relay, orig_entry);
    assert_eq!(s.roaming.profile.mullvad_exit_relay, orig_exit);
    assert_eq!(s.roaming.profile.mullvad_multihop, orig_multihop);
}

#[test]
fn test_import_tabs_deduplicates_existing_and_repeated_urls() {
    let mut saved_tabs = vec![SavedTabEntry {
        title: "Existing Tab".into(),
        url: "https://existing.example/home".into(),
        media_time_sec: None,
        scroll_y: None,
        group_id: None,
        favicon_url: None,
        pinned: false,
    }];

    let incoming = vec![
        // Duplicate of an already-saved tab
        browser_import::ImportedTab {
            title: "Existing Dup".into(),
            url: "https://existing.example/home".into(),
        },
        // First valid new tab
        browser_import::ImportedTab {
            title: "Rust Lang".into(),
            url: "https://www.rust-lang.org/".into(),
        },
        // Duplicate within the same incoming batch
        browser_import::ImportedTab {
            title: "Rust Lang Duplicate".into(),
            url: "https://www.rust-lang.org/".into(),
        },
        // Non-HTTP(S) URL must be skipped
        browser_import::ImportedTab {
            title: "Local File".into(),
            url: "file:///etc/passwd".into(),
        },
        // Second valid new tab
        browser_import::ImportedTab {
            title: "Docs".into(),
            url: "https://docs.rs/".into(),
        },
    ];

    let imported_out = routes::import_tabs_into_saved_tabs(&mut saved_tabs, incoming);

    // Only the 2 unique new HTTP(S) tabs should appear in `imported_tabs_out` and `saved_tabs`.
    assert_eq!(imported_out.len(), 2);
    assert_eq!(imported_out[0].url, "https://www.rust-lang.org/");
    assert_eq!(imported_out[1].url, "https://docs.rs/");
    assert_eq!(saved_tabs.len(), 3);
    assert_eq!(saved_tabs[0].url, "https://existing.example/home");
    assert_eq!(saved_tabs[1].url, "https://www.rust-lang.org/");
    assert_eq!(saved_tabs[2].url, "https://docs.rs/");

    // Also verify the 150-tab ceiling bounds BOTH `saved_tabs` and `imported_tabs_out`.
    let flood: Vec<browser_import::ImportedTab> = (0..200)
        .map(|i| browser_import::ImportedTab {
            title: format!("Tab {i}"),
            url: format!("https://flood.example/{i}"),
        })
        .collect();
    let imported_flood = routes::import_tabs_into_saved_tabs(&mut saved_tabs, flood);
    assert_eq!(saved_tabs.len(), 150);
    assert_eq!(imported_flood.len(), 147);
}

#[test]
fn test_bug_26_vault_list_sets_x_vault_locked_header() {
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let tmp_dir = std::env::temp_dir().join(format!(
        "singularity-bug26-vault-list-{}",
        hex::encode(rnd)
    ));
    let shell = Arc::new(Mutex::new(
        SingularityBrowserShell::launch_at_dir(tmp_dir.clone()).expect("Launch isolated shell"),
    ));
    let cfg = ServerConfig::new(54337);
    let host = "127.0.0.1:54337";
    let tok = Some(cfg.ipc_token.as_str());

    let header_val = |resp: &HttpResponse, name: &str| -> Option<String> {
        resp.extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };

    // 1. Locked by default -> 200 OK [] + X-Vault-Locked: 1
    let list_req = make_req("GET", "/api/vault/list", "", host, tok, None, "");
    let locked_resp = dispatch_http_request(&list_req, &cfg, &shell);
    assert_eq!(locked_resp.status, "200 OK");
    assert_eq!(locked_resp.body.as_slice(), b"[]");
    assert_eq!(
        header_val(&locked_resp, "X-Vault-Locked").as_deref(),
        Some("1"),
        "GET /api/vault/list must set X-Vault-Locked: 1 while vault is locked"
    );

    // 2. Unlocked (even with 0 entries) -> 200 OK [] + X-Vault-Locked: 0
    let unlock_req = make_req(
        "POST",
        "/api/vault/unlock",
        "",
        host,
        tok,
        None,
        r#"{"master":"Bug26!Master#Pass"}"#,
    );
    assert_eq!(
        dispatch_http_request(&unlock_req, &cfg, &shell).status,
        "200 OK"
    );

    let unlocked_resp = dispatch_http_request(&list_req, &cfg, &shell);
    assert_eq!(unlocked_resp.status, "200 OK");
    assert_eq!(unlocked_resp.body.as_slice(), b"[]");
    assert_eq!(
        header_val(&unlocked_resp, "X-Vault-Locked").as_deref(),
        Some("0"),
        "GET /api/vault/list must set X-Vault-Locked: 0 while vault is unlocked"
    );

    // 3. After inactivity auto-lock -> 200 OK [] + X-Vault-Locked: 1
    {
        let mut s = shell.lock().unwrap();
        s.vault_auto_lock_secs = 1;
    }
    std::thread::sleep(Duration::from_millis(1100));

    let autolocked_resp = dispatch_http_request(&list_req, &cfg, &shell);
    assert_eq!(autolocked_resp.status, "200 OK");
    assert_eq!(autolocked_resp.body.as_slice(), b"[]");
    assert_eq!(
        header_val(&autolocked_resp, "X-Vault-Locked").as_deref(),
        Some("1"),
        "GET /api/vault/list must set X-Vault-Locked: 1 after inactivity auto-lock"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_zone09_http_parser_limits_crlf_and_content_length() {
    use std::io::Read as _;
    use std::net::{TcpListener, TcpStream};

    fn parse_raw_http_err(raw: &[u8], msg: &str) -> HttpResponse {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");
        let payload = raw.to_vec();
        let writer = std::thread::spawn(move || {
            let mut client = TcpStream::connect(addr).expect("connect loopback");
            let _ = client.write_all(&payload);
            let _ = client.shutdown(std::net::Shutdown::Write);
        });
        let (mut server_stream, _) = listener.accept().expect("accept loopback");
        let cfg = ServerConfig::new(addr.port());
        let mut residual = Zeroizing::new(Vec::new());
        let res = read_http_request(&mut server_stream, Duration::from_secs(2), &cfg, &mut residual);
        let _ = writer.join();
        match res {
            Err(resp) => resp,
            Ok(_) => panic!("{msg}"),
        }
    }

    // 1. Oversized header ending within the final 4 KiB read chunk must return 431
    let mut oversized = String::from("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: ");
    oversized.push_str(&"a".repeat(MAX_HTTP_HEADER_BYTES + 128));
    oversized.push_str("\r\n\r\n");
    let err = parse_raw_http_err(oversized.as_bytes(), "oversized header must fail");
    assert_eq!(err.status, "431 Request Header Fields Too Large");

    // 2. Excess header count (>128) must return 431
    let mut too_many = String::from("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    for i in 0..140 {
        too_many.push_str(&format!("X-H{i}: v\r\n"));
    }
    too_many.push_str("\r\n");
    let err = parse_raw_http_err(too_many.as_bytes(), "too many headers must fail");
    assert_eq!(err.status, "431 Request Header Fields Too Large");

    // 3. Bare LF inside header value must be rejected as 400
    let bare_lf = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Evil: ok\nInjected: 1\r\n\r\n";
    let err = parse_raw_http_err(bare_lf, "bare LF in header value must fail");
    assert_eq!(err.status, "400 Bad Request");

    // 4. Non-digit Content-Length like "+5" must be rejected as 400
    let plus_cl = b"POST /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: +5\r\n\r\nhello";
    let err = parse_raw_http_err(plus_cl, "+5 Content-Length must fail");
    assert_eq!(err.status, "400 Bad Request");

    // 5. Tab in request line or CTL in target must be rejected as 400
    let tab_req = b"GET\t/\tHTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    assert_eq!(
        parse_raw_http_err(tab_req, "tab in request line must fail").status,
        "400 Bad Request"
    );
    let ctl_target = b"GET /foo\x07bar HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    assert_eq!(
        parse_raw_http_err(ctl_target, "CTL in target must fail").status,
        "400 Bad Request"
    );

    // 6. write_http_response must strip CR/LF/NUL from extra_headers values
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local_addr");
    let reader = std::thread::spawn(move || {
        let mut client = TcpStream::connect(addr).expect("connect loopback");
        let mut out = Vec::new();
        let _ = client.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    });
    let (mut server_stream, _) = listener.accept().expect("accept loopback");
    let resp = HttpResponse::text("200 OK", "ok")
        .with_header("X-Test", "safe\r\nSet-Cookie: evil=1\n\0tail");
    http::write_http_response(&mut server_stream, &resp, false).expect("write_http_response");
    drop(server_stream);
    let wire = reader.join().expect("reader thread");
    assert!(
        !wire.contains("\r\nSet-Cookie:"),
        "CRLF injection in extra_headers must be stripped: {wire:?}"
    );
    assert!(wire.contains("X-Test: safeSet-Cookie: evil=1tail\r\n"));
}

#[test]
fn test_zone09_startup_urls_multibyte_utf8_no_panic() {
    let (shell, _guard) = isolated_test_shell("zone09-startup-utf8");
    let cfg = ServerConfig::new(54391);
    let req = make_req(
        "POST",
        "/api/profile/update_prefs",
        "",
        "127.0.0.1:54391",
        Some(&cfg.ipc_token),
        None,
        r#"{"startup_urls":["aéééé","aaééé","ééééé","🚀🔥✨🎉"]}"#,
    );
    let resp = dispatch_http_request(&req, &cfg, &shell);
    assert_eq!(
        resp.status, "400 Bad Request",
        "multi-byte UTF-8 invalid startup_urls must return 400 without panicking"
    );
}

#[cfg(not(target_os = "windows"))]
#[test]
fn test_zone09_parse_curl_http_response_handles_obs_text_and_validates_status() {
    // 1. ISO-8859-1 obs-text byte (0xE9) in an unrelated header must not discard a valid response
    let mut raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Latin1: caf".to_vec();
    raw.push(0xE9);
    raw.extend_from_slice(b"\r\n\r\n<html>ok</html>");
    let parsed = proxy::parse_curl_http_response(&raw).expect("obs-text header must parse");
    assert_eq!(parsed.0, 200);
    assert_eq!(parsed.2.as_deref(), Some("text/html"));
    assert_eq!(parsed.3, b"<html>ok</html>");

    // 2. Non-HTTP/ status line must be rejected
    assert!(proxy::parse_curl_http_response(b"GARBAGE 200 OK\r\n\r\nbody").is_none());

    // 3. More than 8 intermediate 100 Continue blocks must be rejected cleanly
    let mut many_100 = Vec::new();
    for _ in 0..10 {
        many_100.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    many_100.extend_from_slice(b"HTTP/1.1 200 OK\r\n\r\nhi");
    assert!(proxy::parse_curl_http_response(&many_100).is_none());
}

#[test]
fn test_zone09_favicon_prune_caps_miss_files() {
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let dir = std::env::temp_dir().join(format!(
        "singularity-zone09-fav-miss-{}-{}",
        std::process::id(),
        hex::encode(rnd)
    ));
    let _guard = TempDirGuard(dir.clone());
    std::fs::create_dir_all(&dir).expect("create favicon dir");

    for i in 0..410 {
        let p = dir.join(format!("k{i:04}.miss"));
        std::fs::write(&p, b"").expect("write miss file");
    }
    favicon::prune_favicon_cache_if_needed(&dir);

    let remaining = std::fs::read_dir(&dir)
        .expect("read dir")
        .flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("miss"))
        .count();
    assert!(
        remaining <= 360,
        "expected .miss cache to be pruned to <= 360 entries, got {remaining}"
    );
}

#[test]
fn test_v3045_api_tab_snapshot_auth_serving_and_private_mode() {
    let (shell, _guard) = isolated_test_shell("tab-snapshot-api");
    let cfg = ServerConfig::new(54329);

    // 1. Unauthenticated request must fail closed with 401
    let unauth = make_req(
        "GET",
        "/api/tab_snapshot",
        "url=https%3A%2F%2Fexample.com%2Farticle",
        "127.0.0.1:54329",
        None,
        None,
        "",
    );
    assert_eq!(
        dispatch_http_request(&unauth, &cfg, &shell).status,
        "401 Unauthorized"
    );

    // 2. Non-http(s) URL must be rejected with 400 even when authenticated
    let bad_scheme = make_req(
        "GET",
        "/api/tab_snapshot",
        "url=file%3A%2F%2F%2Fetc%2Fpasswd",
        "127.0.0.1:54329",
        Some(&cfg.ipc_token),
        None,
        "",
    );
    assert_eq!(
        dispatch_http_request(&bad_scheme, &cfg, &shell).status,
        "400 Bad Request"
    );

    // 3. Save a valid snapshot on disk and serve it via authenticated session cookie
    let target = "https://example.com/article";
    let mut fake_jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0];
    fake_jpeg.extend_from_slice(&[0x42; 64]);
    let root = shell.lock().unwrap().roaming.root_dir().to_path_buf();
    assert!(crate::tab_snapshot::save_tab_snapshot(
        &root,
        target,
        "Article",
        0,
        320,
        Vec::new(),
        Some(&fake_jpeg),
    ));

    let mut authed = make_req(
        "GET",
        "/api/tab_snapshot",
        "url=https%3A%2F%2Fexample.com%2Farticle",
        "127.0.0.1:54329",
        None,
        None,
        "",
    );
    authed
        .headers
        .insert("cookie".into(), format!("singularity_sid={}", cfg.session_cookie));
    let resp = dispatch_http_request(&authed, &cfg, &shell);
    assert_eq!(resp.status, "200 OK");
    assert_eq!(resp.content_type, "image/jpeg");
    assert_eq!(resp.body.as_ref(), fake_jpeg.as_slice());
    assert!(
        resp.extra_headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-content-type-options") && v == "nosniff"),
        "snapshot response must include X-Content-Type-Options: nosniff"
    );

    // 4. Private browsing mode must refuse to serve saved snapshots
    shell.lock().unwrap().private_browsing_active = true;
    let priv_resp = dispatch_http_request(&authed, &cfg, &shell);
    assert_eq!(priv_resp.status, "404 Not Found");
}

#[test]
fn ui_reopens_the_active_page_when_the_window_reports_it_missing() {
    let js = std::str::from_utf8(crate::ui_app::UI_APP_JS_BYTES).unwrap();
    let handler = js.find("if (msg.wake_active_tab === true)").expect("wake handler");
    assert!(js[handler..handler + 120].contains("wakeActiveTab();"));
    let body = js.find("function wakeActiveTab()").expect("wakeActiveTab");
    assert!(js[body..body + 600].contains("syncViewportToActiveTab(\"activate\""));
}
