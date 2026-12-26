use super::{
    deserialize_json, enforce_v3_vault_auto_lock, err_json, extract_display_host,
    generate_v3_cred_id, has_control_chars, host_matches_domain, j_opt_u32, j_opt_u64, j_opt_usize,
    jbool, jstr, jstr_opt, jstr_or, lock_shell, normalize_vault_domain, ok_flag, ok_json, ok_true,
    parse_canonical_http_origin, peek_pending_password_prompt, persist_unlocked_vault_off_lock,
    take_pending_password_prompt, try_resp, validate_bounded_str, validate_nonempty_str,
    vault_domain_matches_never_save, ApiRouteModule, RouteContext,
};
use crate::roaming_store::unix_now;
use crate::server::{HttpResponse, ServerConfig};
use crate::shell::SingularityBrowserShell;
use singularity_vault::{
    serialize_cxf_json, ConflictResolution, PasskeyAlgorithm, PassphraseConfig,
    PasswordGeneratorConfig, SendPayloadType, SingularitySendEnvelope, VaultFolder, VaultItem,
    WordCapitalization, WordlistLanguage,
};
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MAX_VAULT_SEND_TEXT_BYTES: usize = 256 * 1024;
const MAX_VAULT_SEND_TTL_SECS: u64 = 30 * 86_400;
const MAX_VAULT_IMPORT_BYTES: usize = 512 * 1024;
const SEND_CREATE_WINDOW: Duration = Duration::from_secs(10);
const MAX_SEND_CREATE_PER_WINDOW: usize = 3;

fn check_send_create_rate_limit() -> Result<(), HttpResponse> {
    static WINDOW: OnceLock<Mutex<VecDeque<Instant>>> = OnceLock::new();
    let lock = WINDOW.get_or_init(|| Mutex::new(VecDeque::new()));
    let mut times = lock.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    while times
        .front()
        .is_some_and(|t| now.saturating_duration_since(*t) >= SEND_CREATE_WINDOW)
    {
        times.pop_front();
    }
    if times.len() >= MAX_SEND_CREATE_PER_WINDOW {
        return Err(err_json(
            "429 Too Many Requests",
            "Too many vault send creation requests; please wait a moment",
        ));
    }
    times.push_back(now);
    Ok(())
}

fn lock_send_create_kdf() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Validates that both `page_url` and `frame_url` belong to the exact same safe origin
/// (`https://` or loopback `http://localhost` / `http://127.0.0.1` / `http://[::1]`).
///
/// Rejects public HTTP, non-HTTP schemes, userinfo spoofing, and cross-origin iframes.
/// Returns the canonical origin (`scheme://host[:port]`) when safe.
pub fn is_safe_autofill_origin(page_url: &str, frame_url: &str) -> Option<String> {
    let page_origin = parse_canonical_http_origin(page_url, true)?;
    let frame_origin = parse_canonical_http_origin(frame_url, true)?;
    (page_origin == frame_origin).then_some(page_origin)
}

fn validate_vault_login_origin(raw: &str) -> Result<String, HttpResponse> {
    let trimmed = validate_nonempty_str(raw, "origin", 2048)?;
    if trimmed.contains("://") {
        if crate::server::parse_http_url_authority(trimmed).is_err() {
            return Err(err_json(
                "400 Bad Request",
                "Invalid credential origin URL: only http:// and https:// URLs are allowed.",
            ));
        }
    } else {
        // Strict allowlist for bare host[:port] values (rejects all URI schemes such as
        // javascript:, data:, file:, ftp:, custom:, etc.).
        if trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
        {
            return Err(err_json(
                "400 Bad Request",
                "Invalid credential origin host.",
            ));
        }
        let host_ok = if let Some(after_open) = trimmed.strip_prefix('[') {
            if let Some((addr, tail)) = after_open.split_once(']') {
                let port_ok = tail.is_empty()
                    || tail
                        .strip_prefix(':')
                        .and_then(|p| p.parse::<u16>().ok())
                        .is_some_and(|p| p > 0);
                addr.parse::<std::net::Ipv6Addr>().is_ok() && port_ok
            } else {
                false
            }
        } else {
            let (host_part, port_ok) = match trimmed.split_once(':') {
                Some((h, p)) => (h, p.parse::<u16>().is_ok_and(|port| port > 0)),
                None => (trimmed, true),
            };
            !host_part.is_empty()
                && host_part.len() <= 253
                && !host_part.starts_with('.')
                && !host_part.contains("..")
                && !host_part.contains(':')
                && port_ok
                && host_part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        };
        if !host_ok {
            return Err(err_json(
                "400 Bad Request",
                "Disallowed URI scheme or invalid host in credential origin.",
            ));
        }
    }
    Ok(trimmed.to_string())
}

/// Classification of a submitted web login form against existing unlocked Vault credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordPromptCheck {
    /// Identical `(domain, username, password)` already exists in the Vault -> suppress prompt.
    AlreadySavedExact,
    /// Same `(domain, username)` exists with a different password -> show "Update password?" prompt.
    UpdateExisting { existing_id: String },
    /// No matching `(domain, username)` exists -> show "Save this password?" prompt.
    SaveNew,
}

/// Checks whether a submitted `(norm_dom, username, secret_pw)` is already saved verbatim,
/// should prompt to update an existing entry, or should prompt to save as new.
pub fn classify_password_form_submission(
    creds: &[singularity_vault::VaultCredentialEntry],
    norm_dom: &str,
    username: &str,
    secret_pw: &str,
) -> PasswordPromptCheck {
    let trimmed_user = username.trim();
    let mut matching_existing_id: Option<String> = None;

    for c in creds {
        let Some(c_dom) = normalize_vault_domain(&c.origin_url).or_else(|| {
            singularity_vault::parse_uri_components(&c.origin_url)
                .and_then(|u| normalize_vault_domain(&u.host))
        }) else {
            continue;
        };
        let dom_match =
            host_matches_domain(&c_dom, norm_dom) || host_matches_domain(norm_dom, &c_dom);
        if !dom_match || !c.username.trim().eq_ignore_ascii_case(trimmed_user) {
            continue;
        }
        let pw_eq = c.password_secret.len() == secret_pw.len()
            && bool::from(c.password_secret.as_bytes().ct_eq(secret_pw.as_bytes()));
        if pw_eq {
            return PasswordPromptCheck::AlreadySavedExact;
        }
        if matching_existing_id.is_none() {
            matching_existing_id = Some(c.id.clone());
        }
    }

    match matching_existing_id {
        Some(existing_id) => PasswordPromptCheck::UpdateExisting { existing_id },
        None => PasswordPromptCheck::SaveNew,
    }
}

/// Builds a self-contained, strict-JSON-encoded JS snippet for explicit click-to-autofill
/// executed exclusively inside the verified CEF main frame.
///
/// Defense-in-depth invariants:
/// - Verifies `window.top === window` and `window.location.origin === expected_origin`.
/// - Never writes `password` into any non-`<input type="password">` element.
/// - Dispatches React/Vue/Angular-compatible native setter + `input`/`change` events.
pub fn build_vault_autofill_script(
    expected_origin: &str,
    username: &str,
    password: &str,
) -> Zeroizing<String> {
    let origin_json =
        serde_json::to_string(expected_origin).unwrap_or_else(|_| "\"\"".to_string());
    let user_json =
        Zeroizing::new(serde_json::to_string(username).unwrap_or_else(|_| "\"\"".to_string()));
    let pass_json =
        Zeroizing::new(serde_json::to_string(password).unwrap_or_else(|_| "\"\"".to_string()));

    let script = format!(
        r#"(function(){{
  try {{
    var expectedOrigin = {origin_json};
    if (window.top !== window) return;
    var curOrigin = String(window.location && window.location.origin || "").toLowerCase();
    if (!expectedOrigin || curOrigin !== expectedOrigin.toLowerCase()) return;
    var u = {user_json};
    var p = {pass_json};
    var desc = Object.getOwnPropertyDescriptor(window.HTMLInputElement && window.HTMLInputElement.prototype || {{}}, "value");
    var nativeSetter = desc && desc.set;
    function isVis(el) {{
      if (!el || el.disabled || el.readOnly) return false;
      var t = String(el.type || "text").toLowerCase();
      if (t === "hidden") return false;
      var cs = window.getComputedStyle ? window.getComputedStyle(el) : null;
      if (cs && (cs.display === "none" || cs.visibility === "hidden" || cs.opacity === "0")) return false;
      var r = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
      return !r || (r.width > 0 && r.height > 0);
    }}
    function setVal(el, val) {{
      if (!el || el.disabled || el.readOnly) return false;
      try {{ el.focus(); }} catch (_) {{}}
      if (nativeSetter) nativeSetter.call(el, val);
      else el.value = val;
      try {{
        el.dispatchEvent(new Event("input", {{ bubbles: true, composed: true }}));
        el.dispatchEvent(new Event("change", {{ bubbles: true, composed: true }}));
      }} catch (_) {{}}
      return true;
    }}
    function isUserField(el) {{
      if (!isVis(el)) return false;
      var t = String(el.type || "text").toLowerCase();
      if (t !== "text" && t !== "email" && t !== "tel") return false;
      var ac = String(el.getAttribute("autocomplete") || "").toLowerCase();
      var nm = (String(el.name || "") + " " + String(el.id || "") + " " + String(el.placeholder || "")).toLowerCase();
      if (t === "email" || ac.indexOf("username") !== -1 || ac.indexOf("email") !== -1) return true;
      if (/(user|mail|login|ident|account|pseudo|phone|tel)/.test(nm)) return true;
      return false;
    }}
    var active = document.activeElement;
    var activeForm = (active && active.form) ? active.form : null;
    var pwInputs = Array.prototype.slice.call(document.querySelectorAll('input[type="password"]')).filter(isVis);
    var pwEl = null;
    if (active && active.tagName === "INPUT" && String(active.type || "").toLowerCase() === "password" && isVis(active)) {{
      pwEl = active;
    }} else if (activeForm) {{
      pwEl = pwInputs.find(function(x) {{ return x.form === activeForm; }}) || pwInputs[0] || null;
    }} else {{
      pwEl = pwInputs[0] || null;
    }}
    var userEl = null;
    var scope = (pwEl && pwEl.form) || activeForm || document;
    var allInputs = Array.prototype.slice.call(scope.querySelectorAll("input"));
    if (pwEl) {{
      var pwIdx = allInputs.indexOf(pwEl);
      var before = pwIdx > 0 ? allInputs.slice(0, pwIdx).reverse() : allInputs;
      userEl = before.find(isUserField) || before.find(function(el) {{
        if (!isVis(el)) return false;
        var t = String(el.type || "text").toLowerCase();
        return t === "email" || t === "text";
      }}) || null;
    }} else if (active && active.tagName === "INPUT" && isUserField(active)) {{
      userEl = active;
    }} else {{
      userEl = allInputs.find(isUserField) || null;
    }}
    if (u && userEl) setVal(userEl, u);
    if (p && pwEl && String(pwEl.type || "").toLowerCase() === "password") setVal(pwEl, p);
    u = "";
    p = "";
  }} catch (_) {{}}
}})();"#,
        origin_json = origin_json,
        user_json = user_json.as_str(),
        pass_json = pass_json.as_str(),
    );
    Zeroizing::new(script)
}

#[inline]
fn lock_vault_op(cfg: Option<&ServerConfig>) -> Option<MutexGuard<'_, ()>> {
    cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Caller MUST acquire `lock_vault_op(cfg)` BEFORE calling this helper to preserve
/// `vault_op_lock -> shell_mutex` lock hierarchy.
fn lock_unlocked_vault<'a>(
    shell_mutex: &'a Arc<Mutex<SingularityBrowserShell>>,
    cfg: Option<&ServerConfig>,
) -> Result<MutexGuard<'a, SingularityBrowserShell>, HttpResponse> {
    let mut shell = lock_shell(shell_mutex);
    enforce_v3_vault_auto_lock(&mut shell, cfg);
    if shell.vault.is_locked() {
        return Err(err_json("423 Locked", "Vault is locked"));
    }
    Ok(shell)
}

fn touch_vault_if_unlocked(
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    cfg: Option<&ServerConfig>,
) {
    let _vault_op = lock_vault_op(cfg);
    let mut shell = lock_shell(shell_mutex);
    enforce_v3_vault_auto_lock(&mut shell, cfg);
    if !shell.vault.is_locked() {
        shell.touch_vault_activity();
    }
}

pub(super) struct VaultRoutes;

impl ApiRouteModule for VaultRoutes {
    fn name(&self) -> &'static str {
        "vault"
    }

    fn prefixes(&self) -> &'static [&'static str] {
        &["/api/vault/"]
    }

    fn handle(&self, ctx: &RouteContext<'_>) -> Option<HttpResponse> {
        handle(ctx)
    }
}

fn handle(ctx: &RouteContext<'_>) -> Option<HttpResponse> {
    let shell_mutex = ctx.shell_mutex;
    let cfg = ctx.cfg;
    let resp = match ctx.path {
        // ====================================================================
        // DOMAIN 5: VAULT V2, GENERATOR, HEALTH, PASSKEYS, TOTP, IMPORT/EXPORT, CXF, SEND
        // ====================================================================
        "/api/vault/autofill/matches" => {
            try_resp!(ctx.require_get());
            let raw_url = ctx.param("url").trim();
            let Some(safe_origin) = is_safe_autofill_origin(raw_url, raw_url) else {
                return Some(ok_json(&serde_json::json!({
                    "ok": true,
                    "safe": false,
                    "locked": false,
                    "origin": serde_json::Value::Null,
                    "matches": []
                })));
            };
            #[derive(serde::Serialize)]
            struct AutofillMatchDto {
                id: String,
                site: String,
                username: String,
            }
            let _vault_op = lock_vault_op(cfg);
            let result: Result<Vec<AutofillMatchDto>, bool> = {
                let mut shell = lock_shell(shell_mutex);
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    Err(true)
                } else {
                    let matched = shell.vault.match_for_uri(raw_url).unwrap_or_default();
                    let mut out = Vec::with_capacity(matched.len());
                    for m in matched {
                        if let singularity_vault::VaultItemKind::Login(ref login) = m.item.kind {
                            let site = if !m.matched_uri.trim().is_empty() {
                                m.matched_uri.clone()
                            } else if !m.item.name.trim().is_empty() {
                                m.item.name.clone()
                            } else {
                                safe_origin.clone()
                            };
                            out.push(AutofillMatchDto {
                                id: m.item.id.clone(),
                                site,
                                username: login.username.clone(),
                            });
                        }
                    }
                    Ok(out)
                }
            };
            let (locked, matches) = match result {
                Err(_) => (true, Vec::new()),
                Ok(matches) => (false, matches),
            };
            ok_json(&serde_json::json!({
                "ok": true,
                "safe": true,
                "locked": locked,
                "origin": safe_origin,
                "matches": matches
            }))
        }
        "/api/vault/prompt_reveal" => {
            let body = try_resp!(ctx.post_json());
            let prompt_id = try_resp!(validate_nonempty_str(
                jstr(&body, "prompt_id"),
                "prompt_id",
                64
            ));
            let Some((_, _, _, secret_pw)) = peek_pending_password_prompt(prompt_id) else {
                return Some(err_json(
                    "404 Not Found",
                    "Pending password prompt expired or not found.",
                ));
            };
            #[derive(serde::Serialize)]
            struct PromptRevealResp<'a> {
                ok: bool,
                password: &'a str,
            }
            HttpResponse::json_secret(
                "200 OK",
                &PromptRevealResp {
                    ok: true,
                    password: secret_pw.as_str(),
                },
            )
        }
        "/api/vault/save_prompt_decision" => {
            let body = try_resp!(ctx.post_json());
            let prompt_id = jstr(&body, "prompt_id").trim();
            let pending_entry = (!prompt_id.is_empty())
                .then(|| peek_pending_password_prompt(prompt_id))
                .flatten();
            let raw_domain = jstr(&body, "domain");
            let raw_url = jstr(&body, "url");
            let username = {
                let supplied = jstr(&body, "username").trim();
                if !supplied.is_empty() {
                    try_resp!(validate_bounded_str(supplied, "username", 512, false)).to_string()
                } else {
                    pending_entry
                        .as_ref()
                        .map(|(_, _, u, _)| u.clone())
                        .unwrap_or_default()
                }
            };
            let supplied_password = jstr(&body, "password");
            let used_pending_password = supplied_password.is_empty() && pending_entry.is_some();
            let password = {
                if !supplied_password.is_empty() {
                    if supplied_password.len() > 4096 {
                        return Some(err_json("400 Bad Request", "Password exceeds maximum length."));
                    }
                    Zeroizing::new(supplied_password.to_string())
                } else if let Some((_, _, _, ref stored_pw)) = pending_entry {
                    stored_pw.clone()
                } else {
                    Zeroizing::new(String::new())
                }
            };
            let decision = jstr(&body, "decision").trim().to_ascii_lowercase();

            let norm_domain = if !raw_domain.trim().is_empty() {
                normalize_vault_domain(raw_domain)
            } else if !raw_url.trim().is_empty() {
                normalize_vault_domain(raw_url)
            } else {
                pending_entry
                    .as_ref()
                    .and_then(|(d, _, _, _)| normalize_vault_domain(d))
            };
            let Some(norm_domain) = norm_domain else {
                if !prompt_id.is_empty() {
                    let _ = take_pending_password_prompt(prompt_id);
                }
                return Some(err_json("400 Bad Request", "Missing or invalid domain."));
            };

            match decision.as_str() {
                "never" => {
                    if !prompt_id.is_empty() {
                        let _ = take_pending_password_prompt(prompt_id);
                    }
                    let (private_browsing, never_domains) = {
                        let mut shell = lock_shell(shell_mutex);
                        if shell.private_browsing_active {
                            (true, Vec::new())
                        } else {
                            let already = vault_domain_matches_never_save(
                                &norm_domain,
                                &shell.roaming.profile.password_never_save_domains,
                            );
                            if !already
                                && shell.roaming.profile.password_never_save_domains.len() < 512
                            {
                                shell
                                    .roaming
                                    .profile
                                    .password_never_save_domains
                                    .push(norm_domain.clone());
                            }
                            shell
                                .roaming
                                .profile
                                .password_dismiss_counts
                                .remove(&norm_domain);
                            shell.roaming.schedule_save_profile();
                            (
                                false,
                                shell.roaming.profile.password_never_save_domains.clone(),
                            )
                        }
                    };
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "never": !private_browsing,
                        "private_browsing": private_browsing,
                        "domain": norm_domain,
                        "password_never_save_domains": never_domains
                    }))
                }
                "dismiss" => {
                    if !prompt_id.is_empty() {
                        let _ = take_pending_password_prompt(prompt_id);
                    }
                    let (private_browsing, dismiss_count, suggest_never) = {
                        let mut shell = lock_shell(shell_mutex);
                        if shell.private_browsing_active {
                            (true, 0u32, false)
                        } else {
                            let entry = shell
                                .roaming
                                .profile
                                .password_dismiss_counts
                                .entry(norm_domain.clone())
                                .or_insert(0);
                            *entry = entry.saturating_add(1);
                            let count = *entry;
                            shell.roaming.schedule_save_profile();
                            (false, count, count >= 6)
                        }
                    };
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "private_browsing": private_browsing,
                        "domain": norm_domain,
                        "dismiss_count": dismiss_count,
                        "suggest_never": suggest_never
                    }))
                }
                "save" => {
                    if password.is_empty() {
                        return Some(err_json(
                            "400 Bad Request",
                            "Password is required to save credentials.",
                        ));
                    }
                    if used_pending_password {
                        let Some(pending_dom) = pending_entry
                            .as_ref()
                            .and_then(|(d, _, _, _)| normalize_vault_domain(d))
                        else {
                            return Some(err_json(
                                "400 Bad Request",
                                "Pending prompt is missing a valid domain binding.",
                            ));
                        };
                        if !norm_domain.eq_ignore_ascii_case(&pending_dom) {
                            return Some(err_json(
                                "400 Bad Request",
                                "prompt_id does not match the target domain.",
                            ));
                        }
                    }
                    let origin_url = {
                        let trimmed_url = raw_url.trim();
                        let url_matches_domain = !trimmed_url.is_empty()
                            && trimmed_url.len() <= 2048
                            && !has_control_chars(trimmed_url)
                            && crate::server::parse_http_url_authority(trimmed_url).is_ok()
                            && normalize_vault_domain(trimmed_url).is_some_and(|url_dom| {
                                host_matches_domain(&url_dom, &norm_domain)
                                    || host_matches_domain(&norm_domain, &url_dom)
                            });
                        if url_matches_domain {
                            trimmed_url.to_string()
                        } else {
                            format!("https://{}", norm_domain)
                        }
                    };
                    let now = unix_now();
                    let _vault_op = lock_vault_op(cfg);
                    let (cred_id, existing_entry, was_existing) = {
                        let mut shell = lock_shell(shell_mutex);
                        enforce_v3_vault_auto_lock(&mut shell, cfg);
                        if shell.vault.is_locked() {
                            return Some(ok_json(&serde_json::json!({
                                "ok": false,
                                "locked": true,
                                "domain": norm_domain
                            })));
                        }
                        let req_existing_id = jstr_opt(&body, "existing_id")
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        let mut cross_domain_id_mismatch = false;
                        let existing = shell.vault.credentials().ok().and_then(|creds| {
                            if let Some(eid) = req_existing_id {
                                if let Some(found) = creds.iter().find(|c| c.id == eid) {
                                    let f_dom = normalize_vault_domain(&found.origin_url)
                                        .unwrap_or_else(|| extract_display_host(&found.origin_url));
                                    if host_matches_domain(&f_dom, &norm_domain)
                                        || host_matches_domain(&norm_domain, &f_dom)
                                    {
                                        return Some(found.clone());
                                    } else {
                                        cross_domain_id_mismatch = true;
                                        return None;
                                    }
                                }
                            }
                            creds
                                .iter()
                                .find(|c| {
                                    let c_dom = normalize_vault_domain(&c.origin_url)
                                        .unwrap_or_else(|| extract_display_host(&c.origin_url));
                                    c_dom.eq_ignore_ascii_case(&norm_domain)
                                        && c.username.trim().eq_ignore_ascii_case(username.trim())
                                })
                                .cloned()
                        });
                        if cross_domain_id_mismatch {
                            return Some(err_json(
                                "400 Bad Request",
                                "existing_id does not belong to the target domain.",
                            ));
                        }
                        let was_existing = existing.is_some();
                        let cred_id = existing
                            .as_ref()
                            .map(|c| c.id.clone())
                            .unwrap_or_else(generate_v3_cred_id);
                        let entry = singularity_vault::VaultCredentialEntry {
                            id: cred_id.clone(),
                            origin_url,
                            username: username.clone(),
                            password_secret: (*password).clone(),
                            totp_secret_base32: existing
                                .as_ref()
                                .and_then(|c| c.totp_secret_base32.clone()),
                            totp_algorithm: existing
                                .as_ref()
                                .map(|c| c.totp_algorithm)
                                .unwrap_or(singularity_vault::TotpAlgorithm::Sha1),
                            totp_digits: existing.as_ref().map(|c| c.totp_digits).unwrap_or(6),
                            totp_period_sec: existing
                                .as_ref()
                                .map(|c| c.totp_period_sec)
                                .unwrap_or(30),
                            notes: existing
                                .as_ref()
                                .map(|c| c.notes.clone())
                                .unwrap_or_default(),
                        };
                        if let Err(e) = shell.vault.add_credential(entry) {
                            return Some(err_json("400 Bad Request", e));
                        }
                        shell.touch_vault_activity();
                        (cred_id, existing, was_existing)
                    };
                    if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                        let mut shell = lock_shell(shell_mutex);
                        if let Some(prev) = existing_entry {
                            let _ = shell.vault.add_credential(prev);
                        } else {
                            let _ = shell.vault.remove_credential(&cred_id);
                        }
                        return Some(err_json(
                            "500 Internal Server Error",
                            format!("Failed to persist vault to disk: {}", e),
                        ));
                    }
                    if !prompt_id.is_empty() {
                        let _ = take_pending_password_prompt(prompt_id);
                    }
                    {
                        let mut shell = lock_shell(shell_mutex);
                        if !shell.private_browsing_active {
                            shell
                                .roaming
                                .profile
                                .password_dismiss_counts
                                .remove(&norm_domain);
                            shell
                                .roaming
                                .profile
                                .password_never_save_domains
                                .retain(|d| {
                                    normalize_vault_domain(d).as_deref()
                                        != Some(norm_domain.as_str())
                                        && !d.eq_ignore_ascii_case(&norm_domain)
                                });
                            shell.roaming.schedule_save_profile();
                        }
                    }
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "saved": true,
                        "id": cred_id,
                        "domain": norm_domain,
                        "updated": was_existing
                    }))
                }
                _ => err_json(
                    "400 Bad Request",
                    "Invalid decision. Expected 'save', 'dismiss', or 'never'.",
                ),
            }
        }
        "/api/vault/never_save_remove" => {
            let body = try_resp!(ctx.post_json());
            let raw_domain = jstr(&body, "domain");
            if raw_domain.len() > 512 || has_control_chars(raw_domain) {
                return Some(err_json("400 Bad Request", "Invalid domain."));
            }
            let norm_domain = normalize_vault_domain(raw_domain).unwrap_or_else(|| {
                raw_domain
                    .trim()
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            });
            if norm_domain.is_empty() {
                return Some(err_json("400 Bad Request", "Missing domain."));
            }
            let (removed, remaining) = {
                let mut shell = lock_shell(shell_mutex);
                let before = shell.roaming.profile.password_never_save_domains.len();
                shell
                    .roaming
                    .profile
                    .password_never_save_domains
                    .retain(|d| !d.eq_ignore_ascii_case(&norm_domain));
                let removed = shell.roaming.profile.password_never_save_domains.len() < before;
                if removed {
                    shell.roaming.schedule_save_profile();
                }
                (
                    removed,
                    shell.roaming.profile.password_never_save_domains.clone(),
                )
            };
            ok_json(&serde_json::json!({
                "ok": true,
                "domain": norm_domain,
                "removed": removed,
                "password_never_save_domains": remaining
            }))
        }
        "/api/vault/items" => {
            try_resp!(ctx.require_post());
            let q = ctx.param("q");
            if q.len() > 512 || has_control_chars(q) {
                return Some(err_json("400 Bad Request", "Invalid vault search query"));
            }
            let (items, trashed) = {
                let _vault_op = lock_vault_op(cfg);
                let mut shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
                shell.touch_vault_activity();
                let items = if q.is_empty() {
                    match shell.vault.active_items() {
                        Ok(list) => list.into_iter().cloned().collect::<Vec<_>>(),
                        Err(e) => return Some(err_json("423 Locked", e)),
                    }
                } else {
                    match shell.vault.search_items(q, false) {
                        Ok(hits) => hits.into_iter().take(50).map(|h| h.item.clone()).collect(),
                        Err(e) => return Some(err_json("423 Locked", e)),
                    }
                };
                let trashed = shell.vault.trashed_items().map(|v| v.len()).unwrap_or(0);
                (items, trashed)
            };
            #[derive(serde::Serialize)]
            struct VaultItemsResp {
                items: Vec<VaultItem>,
                trashed_count: usize,
            }
            HttpResponse::json_secret(
                "200 OK",
                &VaultItemsResp {
                    items,
                    trashed_count: trashed,
                },
            )
        }
        "/api/vault/items/upsert" => {
            let body = try_resp!(ctx.post_json());
            let now = unix_now();
            let _vault_op = lock_vault_op(cfg);
            let (item_id, prev_item) = if body.get("kind").is_some() {
                let item: VaultItem = try_resp!(deserialize_json(body, "Invalid VaultItem JSON"));
                try_resp!(validate_nonempty_str(&item.id, "id", 128));
                try_resp!(validate_bounded_str(&item.name, "name", 512, false));
                match item.kind {
                    singularity_vault::VaultItemKind::Login(ref login) => {
                        try_resp!(validate_bounded_str(&login.username, "username", 512, false));
                        if login.password.len() > 4096 {
                            return Some(err_json(
                                "400 Bad Request",
                                "Password exceeds maximum length.",
                            ));
                        }
                        if login.uris.len() > 32 {
                            return Some(err_json(
                                "400 Bad Request",
                                "Too many login URIs (max 32).",
                            ));
                        }
                        if let Some(ref totp) = login.totp_secret_base32 {
                            try_resp!(validate_bounded_str(totp, "totp_secret_base32", 256, false));
                        }
                        for uri_entry in &login.uris {
                            let raw_u = uri_entry.uri.trim();
                            if !raw_u.is_empty() {
                                let _ = try_resp!(validate_vault_login_origin(raw_u));
                            }
                        }
                    }
                    singularity_vault::VaultItemKind::Card(ref card) => {
                        try_resp!(validate_bounded_str(&card.cardholder_name, "cardholder_name", 256, false));
                        try_resp!(validate_bounded_str(&card.number, "number", 64, false));
                        try_resp!(validate_bounded_str(&card.cvv, "cvv", 16, false));
                        if let Some(ref pin) = card.pin {
                            try_resp!(validate_bounded_str(pin, "pin", 32, false));
                        }
                        if let Some(ref addr) = card.billing_address {
                            try_resp!(validate_bounded_str(addr, "billing_address", 1024, true));
                        }
                        if card.notes.len() > 16_384 {
                            return Some(err_json("400 Bad Request", "Card notes exceed maximum length."));
                        }
                    }
                    singularity_vault::VaultItemKind::Identity(ref ident) => {
                        try_resp!(validate_bounded_str(&ident.title, "title", 64, false));
                        try_resp!(validate_bounded_str(&ident.first_name, "first_name", 256, false));
                        try_resp!(validate_bounded_str(&ident.middle_name, "middle_name", 256, false));
                        try_resp!(validate_bounded_str(&ident.last_name, "last_name", 256, false));
                        try_resp!(validate_bounded_str(&ident.email, "email", 512, false));
                        try_resp!(validate_bounded_str(&ident.phone, "phone", 128, false));
                        try_resp!(validate_bounded_str(&ident.company, "company", 256, false));
                    }
                    singularity_vault::VaultItemKind::SecureNote(ref note) => {
                        if note.body.len() > 65_536 {
                            return Some(err_json("400 Bad Request", "Secure note body exceeds maximum length."));
                        }
                    }
                    singularity_vault::VaultItemKind::SshKey(ref key) => {
                        if key.private_key_pem.len() > 16_384
                            || key.public_key_openssh.len() > 8_192
                            || key.fingerprint_sha256.len() > 256
                            || key.key_type.len() > 64
                            || key.notes.len() > 16_384
                            || key.passphrase.as_deref().is_some_and(|p| p.len() > 1024)
                        {
                            return Some(err_json("400 Bad Request", "SSH key fields exceed maximum length."));
                        }
                    }
                    singularity_vault::VaultItemKind::ApiSecret(ref api) => {
                        try_resp!(validate_bounded_str(&api.service_name, "service_name", 256, false));
                        if let Some(ref ep) = api.endpoint_url {
                            if !ep.trim().is_empty() {
                                let _ = try_resp!(validate_vault_login_origin(ep));
                            }
                        }
                        if api.api_key.len() > 4096
                            || api.api_secret.as_deref().is_some_and(|s| s.len() > 4096)
                            || api.access_token.as_deref().is_some_and(|s| s.len() > 8192)
                            || api.scopes.len() > 64
                            || api.notes.len() > 16_384
                        {
                            return Some(err_json("400 Bad Request", "API secret fields exceed maximum length."));
                        }
                    }
                    singularity_vault::VaultItemKind::License(ref lic) => {
                        try_resp!(validate_bounded_str(&lic.product_name, "product_name", 256, false));
                        if lic.license_key.len() > 1024
                            || lic.licensed_to.len() > 256
                            || lic.version.as_deref().is_some_and(|s| s.len() > 64)
                            || lic.registered_email.as_deref().is_some_and(|s| s.len() > 512)
                            || lic.purchase_date.as_deref().is_some_and(|s| s.len() > 64)
                            || lic.notes.len() > 16_384
                        {
                            return Some(err_json("400 Bad Request", "License fields exceed maximum length."));
                        }
                    }
                    singularity_vault::VaultItemKind::Wifi(ref wifi) => {
                        try_resp!(validate_bounded_str(&wifi.ssid, "ssid", 128, false));
                        if wifi.password.len() > 1024
                            || wifi.security_protocol.len() > 64
                            || wifi.notes.len() > 16_384
                        {
                            return Some(err_json("400 Bad Request", "WiFi fields exceed maximum length."));
                        }
                    }
                }
                let item_id = item.id.clone();
                let prev_item = {
                    let mut shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
                    let prev = shell.vault.get_item(&item_id).ok().flatten().cloned();
                    match shell.vault.upsert_item(item, now) {
                        Ok(()) => {
                            shell.touch_vault_activity();
                            prev
                        }
                        Err(e) => return Some(err_json("400 Bad Request", e)),
                    }
                };
                (item_id, prev_item)
            } else {
                let raw_origin = jstr_opt(&body, "origin")
                    .or_else(|| jstr_opt(&body, "site"))
                    .unwrap_or("");
                let origin = try_resp!(validate_vault_login_origin(raw_origin));
                let username = try_resp!(validate_bounded_str(
                    jstr_opt(&body, "username")
                        .or_else(|| jstr_opt(&body, "user"))
                        .unwrap_or("")
                        .trim(),
                    "username",
                    512,
                    false,
                ))
                .to_string();
                let supplied_pw_raw = jstr_opt(&body, "password")
                    .or_else(|| jstr_opt(&body, "pass"))
                    .unwrap_or("");
                if supplied_pw_raw.len() > 4096 {
                    return Some(err_json("400 Bad Request", "Password exceeds maximum length."));
                }
                let supplied_pw = Zeroizing::new(supplied_pw_raw.to_string());
                let totp_supplied = jstr_opt(&body, "totp")
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(t) = totp_supplied {
                    try_resp!(validate_bounded_str(t, "totp", 256, false));
                }
                let clear_totp = jbool(&body, "clear_totp", false);
                let req_id = match jstr_opt(&body, "id").map(str::trim).filter(|s| !s.is_empty()) {
                    Some(raw_id) => Some(try_resp!(validate_nonempty_str(raw_id, "id", 128)).to_string()),
                    None => None,
                };
                let mut shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
                let item_id = req_id.unwrap_or_else(generate_v3_cred_id);
                let prev = shell.vault.get_item(&item_id).ok().flatten().cloned();
                let next_item = if let Some(mut existing) = prev.clone() {
                    existing.name = origin.clone();
                    existing.trashed_at = None;
                    if let singularity_vault::VaultItemKind::Login(ref mut login) = existing.kind {
                        login.username = username;
                        if !supplied_pw.is_empty() {
                            login.password = (*supplied_pw).clone();
                        }
                        if login.uris.is_empty() {
                            login
                                .uris
                                .push(singularity_vault::VaultUriEntry::base_domain(origin));
                        } else {
                            login.uris[0].uri = origin;
                        }
                        if clear_totp {
                            login.totp_secret_base32 = None;
                        } else if let Some(t) = totp_supplied {
                            login.totp_secret_base32 = Some(t.to_string());
                        }
                    } else {
                        return Some(err_json(
                            "400 Bad Request",
                            "Target item is not a Login credential.",
                        ));
                    }
                    existing
                } else {
                    if supplied_pw.is_empty() {
                        return Some(err_json(
                            "400 Bad Request",
                            "Password is required for a new credential.",
                        ));
                    }
                    let mut login = singularity_vault::LoginPayload::default();
                    login.username = username;
                    login.password = (*supplied_pw).clone();
                    login.uris = vec![singularity_vault::VaultUriEntry::base_domain(origin.clone())];
                    if !clear_totp {
                        if let Some(t) = totp_supplied {
                            login.totp_secret_base32 = Some(t.to_string());
                        }
                    }
                    VaultItem::new(
                        item_id.clone(),
                        origin,
                        singularity_vault::VaultItemKind::Login(login),
                        now,
                    )
                };
                if let Err(e) = shell.vault.upsert_item(next_item, now) {
                    return Some(err_json("400 Bad Request", e));
                }
                shell.touch_vault_activity();
                (item_id, prev)
            };
            if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                let mut shell = lock_shell(shell_mutex);
                if let Some(old) = prev_item {
                    let _ = shell.vault.upsert_item(old, now);
                } else {
                    let _ = shell.vault.delete_item_permanently(&item_id, now);
                }
                return Some(err_json(
                    "500 Internal Server Error",
                    format!("Failed to persist vault to disk: {}", e),
                ));
            }
            ok_json(&serde_json::json!({ "ok": true, "id": item_id }))
        }
        "/api/vault/items/trash" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_nonempty_str(jstr(&body, "id"), "id", 128));
            let now = unix_now();
            let _vault_op = lock_vault_op(cfg);
            let (trashed, was_already_trashed) = {
                let mut shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
                let already = shell
                    .vault
                    .get_item(id)
                    .ok()
                    .flatten()
                    .map(|i| i.is_trashed())
                    .unwrap_or(true);
                match shell.vault.trash_item(id, now) {
                    Ok(ok) => {
                        shell.touch_vault_activity();
                        (ok, already)
                    }
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                }
            };
            if trashed && !was_already_trashed {
                if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                    let _ = lock_shell(shell_mutex).vault.restore_item(id, now);
                    return Some(err_json(
                        "500 Internal Server Error",
                        format!("Failed to persist vault to disk: {}", e),
                    ));
                }
            }
            ok_flag(trashed)
        }
        "/api/vault/items/restore" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_nonempty_str(jstr(&body, "id"), "id", 128));
            let now = unix_now();
            let _vault_op = lock_vault_op(cfg);
            let (restored, prev_trashed_at) = {
                let mut shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
                let prev_ts = shell
                    .vault
                    .get_item(id)
                    .ok()
                    .flatten()
                    .and_then(|i| i.trashed_at);
                match shell.vault.restore_item(id, now) {
                    Ok(ok) => {
                        shell.touch_vault_activity();
                        (ok, prev_ts)
                    }
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                }
            };
            if restored && prev_trashed_at.is_some() {
                if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                    if let Some(ts) = prev_trashed_at {
                        let _ = lock_shell(shell_mutex).vault.trash_item(id, ts);
                    }
                    return Some(err_json(
                        "500 Internal Server Error",
                        format!("Failed to persist vault to disk: {}", e),
                    ));
                }
            }
            ok_flag(restored)
        }
        "/api/vault/folders" => {
            let folders: Vec<VaultFolder> = {
                let _vault_op = lock_vault_op(cfg);
                let mut shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
                shell.touch_vault_activity();
                match shell.vault.folders() {
                    Ok(f) => f.to_vec(),
                    Err(e) => return Some(err_json("423 Locked", e)),
                }
            };
            #[derive(serde::Serialize)]
            struct VaultFoldersResp {
                folders: Vec<VaultFolder>,
            }
            ok_json(&VaultFoldersResp { folders })
        }
        "/api/vault/folders/upsert" => {
            let body = try_resp!(ctx.post_json());
            let folder: VaultFolder = try_resp!(deserialize_json(body, "Invalid VaultFolder JSON"));
            try_resp!(validate_nonempty_str(&folder.id, "id", 128));
            try_resp!(validate_nonempty_str(&folder.name, "name", 128));
            let folder_id = folder.id.clone();
            let now = unix_now();
            let _vault_op = lock_vault_op(cfg);
            let prev_folder = {
                let mut shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
                let prev = shell
                    .vault
                    .folders()
                    .ok()
                    .and_then(|fs| fs.iter().find(|f| f.id == folder_id).cloned());
                match shell.vault.upsert_folder(folder, now) {
                    Ok(()) => {
                        shell.touch_vault_activity();
                        prev
                    }
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                }
            };
            if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                let mut shell = lock_shell(shell_mutex);
                if let Some(old) = prev_folder {
                    let _ = shell.vault.upsert_folder(old, now);
                } else {
                    let _ = shell.vault.remove_folder(&folder_id, now);
                }
                return Some(err_json(
                    "500 Internal Server Error",
                    format!("Failed to persist vault to disk: {}", e),
                ));
            }
            ok_true()
        }
        "/api/vault/generate" => {
            let body = try_resp!(ctx.post_json());
            let mode = jstr_or(&body, "mode", "password");
            if mode != "password" && mode != "passphrase" {
                return Some(err_json(
                    "400 Bad Request",
                    "Invalid generator mode (expected 'password' or 'passphrase')",
                ));
            }
            let origin = jstr_opt(&body, "origin")
                .map(|o| validate_bounded_str(o, "origin", 512, false))
                .transpose();
            let origin = try_resp!(origin).map(String::from);
            let _vault_op = lock_vault_op(cfg);
            let mut shell = lock_shell(shell_mutex);
            enforce_v3_vault_auto_lock(&mut shell, cfg);
            let res = if mode == "passphrase" {
                let word_count =
                    try_resp!(j_opt_usize(&body, "words", 5, "Invalid passphrase word count"));
                let separator = try_resp!(validate_bounded_str(
                    jstr_or(&body, "separator", "-"),
                    "separator",
                    8,
                    false,
                ));
                let pp_cfg = PassphraseConfig {
                    word_count,
                    separator: separator.to_string(),
                    capitalization: match jstr_or(&body, "capitalization", "title") {
                        "lower" => WordCapitalization::Lowercase,
                        "upper" => WordCapitalization::Uppercase,
                        _ => WordCapitalization::TitleCase,
                    },
                    include_number: jbool(&body, "include_number", true),
                    language: if jstr_opt(&body, "language") == Some("fr") {
                        WordlistLanguage::French
                    } else {
                        WordlistLanguage::English
                    },
                };
                if !shell.vault.is_locked() {
                    shell.touch_vault_activity();
                    shell
                        .vault
                        .generate_and_record_passphrase(&pp_cfg, origin, unix_now())
                } else {
                    singularity_vault::generate_passphrase(&pp_cfg).map_err(|e| e.to_string())
                }
            } else {
                let mut pw_cfg = PasswordGeneratorConfig::default();
                if let Some(len) = body.get("length").and_then(|v| v.as_u64()) {
                    pw_cfg.length = len.clamp(8, 128) as usize;
                }
                if let Some(v) = body.get("exclude_ambiguous").and_then(|v| v.as_bool()) {
                    pw_cfg.exclude_ambiguous = v;
                }
                let flag_opt = |primary: &str, alias: &str| {
                    body.get(primary)
                        .or_else(|| body.get(alias))
                        .and_then(|v| v.as_bool())
                };
                for (val, flag, min_cnt) in [
                    (
                        flag_opt("uppercase", "include_uppercase"),
                        &mut pw_cfg.uppercase,
                        &mut pw_cfg.min_uppercase,
                    ),
                    (
                        flag_opt("lowercase", "include_lowercase"),
                        &mut pw_cfg.lowercase,
                        &mut pw_cfg.min_lowercase,
                    ),
                    (
                        flag_opt("digits", "include_digits"),
                        &mut pw_cfg.digits,
                        &mut pw_cfg.min_digits,
                    ),
                    (
                        flag_opt("symbols", "include_symbols"),
                        &mut pw_cfg.symbols,
                        &mut pw_cfg.min_symbols,
                    ),
                ] {
                    if let Some(v) = val {
                        *flag = v;
                        if !v {
                            *min_cnt = 0;
                        }
                    }
                }
                if !shell.vault.is_locked() {
                    shell.touch_vault_activity();
                    shell
                        .vault
                        .generate_and_record_password(&pw_cfg, origin, unix_now())
                } else {
                    singularity_vault::generate_password(&pw_cfg).map_err(|e| e.to_string())
                }
            };
            match res {
                Ok(g) => HttpResponse::json_secret(
                    "200 OK",
                    &serde_json::json!({
                        "secret": g.value,
                        "entropy_bits": g.entropy_bits,
                    }),
                ),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/vault/generator_history" => {
            try_resp!(ctx.require_post());
            let _vault_op = lock_vault_op(cfg);
            let mut shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
            shell.touch_vault_activity();
            match shell.vault.generator_history() {
                Ok(h) => HttpResponse::json_secret("200 OK", &serde_json::json!({ "history": h })),
                Err(e) => err_json("423 Locked", e),
            }
        }
        "/api/vault/health" => {
            let report = {
                let _vault_op = lock_vault_op(cfg);
                let mut shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
                shell.touch_vault_activity();
                match shell.vault.generate_health_report(unix_now()) {
                    Ok(report) => report,
                    Err(e) => return Some(err_json("423 Locked", e)),
                }
            };
            ok_json(&report)
        }
        "/api/vault/passkeys" => {
            let passkeys: Vec<serde_json::Value> = {
                let _vault_op = lock_vault_op(cfg);
                let mut shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
                shell.touch_vault_activity();
                match shell.vault.passkeys() {
                    Ok(list) => list
                        .iter()
                        .filter_map(|p| {
                            let mut val = serde_json::to_value(p).ok()?;
                            if let Some(obj) = val.as_object_mut() {
                                obj.remove("secret_seed_hex");
                            }
                            Some(val)
                        })
                        .collect(),
                    Err(e) => return Some(err_json("423 Locked", e)),
                }
            };
            ok_json(&serde_json::json!({ "passkeys": passkeys }))
        }
        "/api/vault/passkeys/enroll" => {
            let body = try_resp!(ctx.post_json());
            let raw_rp_id = try_resp!(validate_nonempty_str(jstr(&body, "rp_id"), "rp_id", 253));
            let Some(rp_id) = normalize_vault_domain(raw_rp_id) else {
                return Some(err_json("400 Bad Request", "Invalid passkey rp_id domain"));
            };
            let rp_name = try_resp!(validate_bounded_str(
                jstr_or(&body, "rp_name", &rp_id),
                "rp_name",
                256,
                false,
            ));
            let user_name =
                try_resp!(validate_nonempty_str(jstr(&body, "user_name"), "user_name", 256));
            let display_name = try_resp!(validate_bounded_str(
                jstr_or(&body, "display_name", user_name),
                "display_name",
                256,
                false,
            ));
            let now = unix_now();
            let _vault_op = lock_vault_op(cfg);
            let cred = {
                let mut shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
                match shell.vault.enroll_passkey_v2(
                    &rp_id,
                    rp_name,
                    user_name,
                    display_name,
                    PasskeyAlgorithm::Ed25519,
                    None,
                    now,
                ) {
                    Ok(cred) => {
                        shell.touch_vault_activity();
                        cred
                    }
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                }
            };
            if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                let _ = lock_shell(shell_mutex).vault.signal_unknown_credential(
                    &cred.rp_id,
                    &cred.credential_id_hex,
                    now,
                );
                return Some(err_json(
                    "500 Internal Server Error",
                    format!("Failed to persist vault to disk: {}", e),
                ));
            }
            let mut public_cred = serde_json::to_value(&cred).unwrap_or(serde_json::Value::Null);
            if let Some(obj) = public_cred.as_object_mut() {
                obj.remove("secret_seed_hex");
            }
            ok_json(&serde_json::json!({ "ok": true, "passkey": public_cred }))
        }
        "/api/vault/totp_live" => {
            let body = try_resp!(ctx.post_json());
            touch_vault_if_unlocked(shell_mutex, cfg);
            let raw_secret = try_resp!(validate_nonempty_str(jstr(&body, "secret"), "secret", 256));
            let secret = Zeroizing::new(raw_secret.to_string());
            let digits = try_resp!(j_opt_u32(&body, "digits", 6, "Invalid TOTP digits"));
            let period = try_resp!(j_opt_u64(&body, "period", 30, "Invalid TOTP period"));
            let algorithm = match body.get("algorithm") {
                None | Some(serde_json::Value::Null) => singularity_vault::TotpAlgorithm::Sha1,
                Some(v) => {
                    let Some(alg_str) = v.as_str() else {
                        return Some(err_json("400 Bad Request", "Invalid TOTP algorithm"));
                    };
                    match singularity_vault::TotpAlgorithm::from_otpauth_str(alg_str) {
                        Ok(a) => a,
                        Err(e) => return Some(err_json("400 Bad Request", e.to_string())),
                    }
                }
            };
            match singularity_vault::generate_totp_with_next(
                secret.as_str(),
                unix_now(),
                period,
                digits,
                algorithm,
            ) {
                Ok((current, next, remaining)) => HttpResponse::json_secret(
                    "200 OK",
                    &serde_json::json!({
                        "code": current,
                        "next_code": next,
                        "remaining_seconds": remaining,
                    }),
                ),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/vault/recovery_key" => {
            try_resp!(ctx.require_post());
            let now = unix_now();
            let _vault_op = lock_vault_op(cfg);
            let (needs_promotion, master_bytes) = {
                let shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
                let master = cfg
                    .and_then(|c| c.cached_vault_master())
                    .or_else(|| {
                        shell
                            .verified_vault_master_bytes()
                            .map(|b| Zeroizing::new(b.to_vec()))
                    });
                let Some(master) = master else {
                    return Some(err_json(
                        "500 Internal Server Error",
                        "Vault master key is absent from the session",
                    ));
                };
                let has_active_master_slot = shell.vault.dek_slots().iter().any(|s| {
                    matches!(s.kind, singularity_vault::DekSlotKind::MasterPassword { .. })
                        && !s.is_destroyed()
                });
                (!has_active_master_slot, master)
            };
            if needs_promotion {
                if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                    return Some(err_json(
                        "500 Internal Server Error",
                        format!("Failed to prepare vault envelope for recovery key: {}", e),
                    ));
                }
            }
            let (key_zero, prev_env, prev_kdf) = {
                let mut shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
                let prev_kdf = crate::server::extract_vault_kdf_config(&shell);
                let prev_env = match shell.vault.seal_v2_envelope(now) {
                    Ok(env) => env,
                    Err(e) => {
                        return Some(err_json(
                            "500 Internal Server Error",
                            format!("Failed to snapshot vault DEK slots: {}", e),
                        ));
                    }
                };
                match shell.vault.generate_and_bind_recovery_key(now) {
                    Ok(key_str) => (Zeroizing::new(key_str), prev_env, prev_kdf),
                    Err(e) => return Some(err_json("400 Bad Request", e.to_string())),
                }
            };
            if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                let mut restored = singularity_vault::SingularityVault::new_locked(prev_kdf);
                if restored
                    .unlock_v2_envelope_with_master_password(&prev_env, master_bytes.as_slice())
                    .is_ok()
                {
                    let mut shell = lock_shell(shell_mutex);
                    if !shell.vault.is_locked() {
                        shell.vault = restored;
                    }
                }
                return Some(err_json(
                    "500 Internal Server Error",
                    format!("Failed to persist recovery key to disk: {}", e),
                ));
            }
            #[derive(serde::Serialize)]
            struct RecoveryKeyResp<'a> {
                ok: bool,
                recovery_key: &'a str,
            }
            HttpResponse::json_secret(
                "200 OK",
                &RecoveryKeyResp {
                    ok: true,
                    recovery_key: key_zero.as_str(),
                },
            )
        }
        "/api/vault/import_preview" => {
            let body = try_resp!(ctx.post_json());
            let raw_str = jstr(&body, "data");
            if raw_str.trim().is_empty() || raw_str.len() > MAX_VAULT_IMPORT_BYTES {
                return Some(err_json(
                    "400 Bad Request",
                    "Missing or oversized vault import data",
                ));
            }
            let raw = Zeroizing::new(raw_str.to_string());
            let _vault_op = lock_vault_op(cfg);
            let mut shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
            shell.touch_vault_activity();
            match shell.vault.preview_import(raw.as_str(), None, unix_now()) {
                Ok(prev) => ok_json(&prev),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/vault/import_commit" => {
            let body = try_resp!(ctx.post_json());
            let raw_str = jstr(&body, "data");
            if raw_str.trim().is_empty() || raw_str.len() > MAX_VAULT_IMPORT_BYTES {
                return Some(err_json(
                    "400 Bad Request",
                    "Missing or oversized vault import data",
                ));
            }
            let raw = Zeroizing::new(raw_str.to_string());
            let strategy = match jstr_or(&body, "strategy", "skip") {
                "skip" => ConflictResolution::Skip,
                "overwrite" => ConflictResolution::Overwrite,
                "keep_both" => ConflictResolution::KeepBoth,
                _ => {
                    return Some(err_json(
                        "400 Bad Request",
                        "Invalid conflict strategy (expected 'skip', 'overwrite', or 'keep_both')",
                    ));
                }
            };
            let now = unix_now();
            let _vault_op = lock_vault_op(cfg);
            let (res, prev_items, prev_folders) = {
                let mut shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
                let prev_items = shell.vault.items().map(|s| s.to_vec()).unwrap_or_default();
                let prev_folders = shell.vault.folders().map(|s| s.to_vec()).unwrap_or_default();
                let preview = match shell.vault.preview_import(raw.as_str(), None, now) {
                    Ok(p) => p,
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                };
                match shell.vault.apply_import(preview, strategy, now) {
                    Ok(res) => {
                        shell.touch_vault_activity();
                        (res, prev_items, prev_folders)
                    }
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                }
            };
            if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                let mut shell = lock_shell(shell_mutex);
                let prev_item_ids: HashSet<&str> =
                    prev_items.iter().map(|i| i.id.as_str()).collect();
                let added_item_ids: Vec<String> = shell
                    .vault
                    .items()
                    .map(|items| {
                        items
                            .iter()
                            .filter(|i| !prev_item_ids.contains(i.id.as_str()))
                            .map(|i| i.id.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                for id in added_item_ids {
                    let _ = shell.vault.delete_item_permanently(&id, now);
                }
                for old_item in prev_items {
                    let _ = shell.vault.upsert_item(old_item, now);
                }
                let prev_folder_ids: HashSet<&str> =
                    prev_folders.iter().map(|f| f.id.as_str()).collect();
                let added_folder_ids: Vec<String> = shell
                    .vault
                    .folders()
                    .map(|folders| {
                        folders
                            .iter()
                            .filter(|f| !prev_folder_ids.contains(f.id.as_str()))
                            .map(|f| f.id.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                for id in added_folder_ids {
                    let _ = shell.vault.remove_folder(&id, now);
                }
                for old_folder in prev_folders {
                    let _ = shell.vault.upsert_folder(old_folder, now);
                }
                return Some(err_json(
                    "500 Internal Server Error",
                    format!("Failed to persist vault to disk: {}", e),
                ));
            }
            ok_json(&res)
        }
        "/api/vault/export_format" => {
            let body = try_resp!(ctx.post_json());
            let fmt = jstr_opt(&body, "format")
                .or_else(|| ctx.params.get("format").map(String::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("json");
            if !matches!(fmt, "json" | "csv" | "cxf") {
                return Some(err_json(
                    "400 Bad Request",
                    "Unsupported vault export format (expected 'json', 'csv', or 'cxf')",
                ));
            }
            let res = {
                let _vault_op = lock_vault_op(cfg);
                let mut shell = try_resp!(lock_unlocked_vault(shell_mutex, cfg));
                shell.touch_vault_activity();
                match fmt {
                    "csv" => shell.vault.export_csv().map(Zeroizing::new),
                    "cxf" => shell
                        .vault
                        .export_cxf("local@singularity.browser", unix_now())
                        .and_then(|doc| serialize_cxf_json(&doc).map_err(|e| e.to_string()))
                        .map(Zeroizing::new),
                    _ => shell.vault.export_plain_json().map(Zeroizing::new),
                }
            };
            match res {
                Ok(data) => {
                    #[derive(serde::Serialize)]
                    struct VaultExportFormatResp<'a> {
                        ok: bool,
                        format: &'a str,
                        data: &'a str,
                    }
                    HttpResponse::json_secret(
                        "200 OK",
                        &VaultExportFormatResp {
                            ok: true,
                            format: fmt,
                            data: data.as_str(),
                        },
                    )
                }
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/vault/send_create" => {
            let body = try_resp!(ctx.post_json());
            touch_vault_if_unlocked(shell_mutex, cfg);
            let text = Zeroizing::new(jstr(&body, "text").to_string());
            if text.is_empty() || text.len() > MAX_VAULT_SEND_TEXT_BYTES {
                return Some(err_json(
                    "400 Bad Request",
                    "Send payload text must be non-empty and within size limits",
                ));
            }
            let password = Zeroizing::new(jstr(&body, "password").to_string());
            if password.is_empty() || password.len() > 1024 {
                return Some(err_json(
                    "400 Bad Request",
                    "Send password must be 1..=1024 bytes",
                ));
            }
            let ttl_secs = try_resp!(j_opt_u64(&body, "ttl_secs", 3600, "Invalid ttl_secs"))
                .clamp(60, MAX_VAULT_SEND_TTL_SECS);
            let max_views =
                try_resp!(j_opt_u32(&body, "max_views", 1, "Invalid max_views")).max(1);
            try_resp!(check_send_create_rate_limit());
            let _kdf_guard = lock_send_create_kdf();
            let _vault_op = lock_vault_op(cfg);
            let now = unix_now();
            match SingularitySendEnvelope::seal_with_password(
                format!("send-{}", now),
                text.as_bytes(),
                SendPayloadType::Text,
                password.as_bytes(),
                crate::shell::DESKTOP_VAULT_KDF,
                now,
                ttl_secs,
                max_views,
            ) {
                Ok(env) => ok_json(&env),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }

        _ => return None,
    };
    Some(resp)
}
