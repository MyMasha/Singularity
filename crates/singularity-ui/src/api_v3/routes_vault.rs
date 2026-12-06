#[allow(unused_imports)]
use super::*;
use subtle::ConstantTimeEq;

/// Parses a URL into a canonical lowercase origin (`scheme://host[:port]`) ONLY if it is
/// cryptographically safe for credential autofill:
/// - `https://` on any valid hostname/IP, OR
/// - `http://` strictly on loopback (`localhost`, `127.0.0.1`, `[::1]`).
///
/// Rejects public HTTP, `javascript:`, `file:`, `data:`, `blob:`, `about:`, userinfo (`user@host`),
/// authority backslashes (`\`), control characters, whitespace, and malformed host/port pairs.
fn parse_canonical_safe_autofill_origin(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 2048 {
        return None;
    }
    if raw
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }
    let (scheme_raw, rest) = raw.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let auth_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }

    let (host, is_ipv6, port_opt): (String, bool, Option<u16>) = if authority.starts_with('[') {
        let close_idx = authority.find(']')?;
        let ipv6_inner = &authority[1..close_idx];
        let ipv6_addr = ipv6_inner.parse::<std::net::Ipv6Addr>().ok()?;
        let after = &authority[close_idx + 1..];
        let port = if after.is_empty() {
            None
        } else {
            let p_str = after.strip_prefix(':')?;
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let p = p_str.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            Some(p)
        };
        (ipv6_addr.to_string(), true, port)
    } else {
        let mut parts = authority.split(':');
        let host_raw = parts.next()?;
        let port_raw = parts.next();
        if parts.next().is_some() {
            return None;
        }
        if host_raw.is_empty()
            || host_raw.starts_with('.')
            || host_raw.ends_with('.')
            || host_raw.contains("..")
            || !host_raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return None;
        }
        let port = match port_raw {
            None => None,
            Some(p_str) => {
                if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let p = p_str.parse::<u16>().ok()?;
                if p == 0 {
                    return None;
                }
                Some(p)
            }
        };
        (host_raw.to_ascii_lowercase(), false, port)
    };

    if scheme == "http" {
        let is_loopback = if is_ipv6 {
            host == "::1"
        } else {
            host == "localhost" || host == "127.0.0.1"
        };
        if !is_loopback {
            return None;
        }
    }

    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = port_opt.unwrap_or(default_port);
    let canonical = if is_ipv6 {
        if port == default_port {
            format!("{scheme}://[{host}]")
        } else {
            format!("{scheme}://[{host}]:{port}")
        }
    } else if port == default_port {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    };
    Some(canonical)
}

/// Validates that both `page_url` and `frame_url` belong to the exact same safe origin
/// (`https://` or loopback `http://localhost` / `http://127.0.0.1` / `http://[::1]`).
///
/// Rejects public HTTP, non-HTTP schemes, userinfo spoofing, and cross-origin iframes.
/// Returns the canonical origin (`scheme://host[:port]`) when safe.
pub fn is_safe_autofill_origin(page_url: &str, frame_url: &str) -> Option<String> {
    let page_origin = parse_canonical_safe_autofill_origin(page_url)?;
    let frame_origin = parse_canonical_safe_autofill_origin(frame_url)?;
    if page_origin != frame_origin {
        return None;
    }
    Some(page_origin)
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
    let suffix = format!(".{}", norm_dom);
    let mut matching_existing_id: Option<String> = None;

    for c in creds {
        let c_dom = normalize_vault_domain(&c.origin_url)
            .or_else(|| {
                singularity_vault::parse_uri_components(&c.origin_url)
                    .and_then(|u| normalize_vault_domain(&u.host))
            })
            .unwrap_or_default();
        let dom_match = !c_dom.is_empty()
            && (c_dom == norm_dom
                || c_dom.ends_with(&suffix)
                || norm_dom.ends_with(&format!(".{}", c_dom)));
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
    let origin_json = serde_json::to_string(expected_origin).unwrap_or_else(|_| "\"\"".to_string());
    let user_json = Zeroizing::new(serde_json::to_string(username).unwrap_or_else(|_| "\"\"".to_string()));
    let pass_json = Zeroizing::new(serde_json::to_string(password).unwrap_or_else(|_| "\"\"".to_string()));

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

#[allow(unused_variables)]
pub(super) fn handle(
    path: &str,
    req: &ParsedHttpRequest,
    params: &HashMap<String, String>,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    cfg: Option<&ServerConfig>,
) -> Option<HttpResponse> {
    let resp = match path {
        // ====================================================================
        // DOMAIN 5: VAULT V2, GENERATOR, HEALTH, PASSKEYS, TOTP, IMPORT/EXPORT, CXF, SEND
        // ====================================================================
        "/api/vault/autofill/matches" => {
            if !req.method.eq_ignore_ascii_case("GET") {
                return Some(err_json("405 Method Not Allowed", "GET required"));
            }
            let raw_url = params.get("url").map(String::as_str).unwrap_or("").trim();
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
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let result: Result<Vec<AutofillMatchDto>, bool> = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
            match result {
                Err(_) => ok_json(&serde_json::json!({
                    "ok": true,
                    "safe": true,
                    "locked": true,
                    "origin": safe_origin,
                    "matches": []
                })),
                Ok(matches) => ok_json(&serde_json::json!({
                    "ok": true,
                    "safe": true,
                    "locked": false,
                    "origin": safe_origin,
                    "matches": matches
                })),
            }
        }
        "/api/vault/prompt_reveal" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let prompt_id = body
                .get("prompt_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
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
            ok_json(&PromptRevealResp {
                ok: true,
                password: secret_pw.as_str(),
            })
        }
        "/api/vault/save_prompt_decision" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let prompt_id = body
                .get("prompt_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let pending_entry = if !prompt_id.is_empty() {
                peek_pending_password_prompt(prompt_id)
            } else {
                None
            };
            let raw_domain = body.get("domain").and_then(|v| v.as_str()).unwrap_or("");
            let raw_url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let username = {
                let supplied = body
                    .get("username")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                if !supplied.is_empty() {
                    supplied.to_string()
                } else {
                    pending_entry
                        .as_ref()
                        .map(|(_, _, u, _)| u.clone())
                        .unwrap_or_default()
                }
            };
            let password = {
                let supplied = body
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !supplied.is_empty() {
                    Zeroizing::new(supplied.to_string())
                } else if let Some((_, _, _, ref stored_pw)) = pending_entry {
                    stored_pw.clone()
                } else {
                    Zeroizing::new(String::new())
                }
            };
            let decision = body
                .get("decision")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();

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
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
                    let origin_url = {
                        let trimmed_url = raw_url.trim();
                        if !trimmed_url.is_empty()
                            && crate::server::parse_http_url_authority(trimmed_url).is_ok()
                        {
                            trimmed_url.to_string()
                        } else {
                            format!("https://{}", norm_domain)
                        }
                    };
                    let now = unix_now();
                    let _vault_op =
                        cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                    let (cred_id, existing_entry, was_existing) = {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        enforce_v3_vault_auto_lock(&mut shell, cfg);
                        if shell.vault.is_locked() {
                            return Some(ok_json(&serde_json::json!({
                                "ok": false,
                                "locked": true,
                                "domain": norm_domain
                            })));
                        }
                        let req_existing_id = body
                            .get("existing_id")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        let existing = shell.vault.credentials().ok().and_then(|creds| {
                            if let Some(eid) = req_existing_id {
                                if let Some(found) = creds.iter().find(|c| c.id == eid) {
                                    return Some(found.clone());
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
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
                                normalize_vault_domain(d).as_deref() != Some(norm_domain.as_str())
                                    && !d.eq_ignore_ascii_case(&norm_domain)
                            });
                        shell.roaming.schedule_save_profile();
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
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw_domain = body.get("domain").and_then(|v| v.as_str()).unwrap_or("");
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
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
            let q = params.get("q").map(String::as_str).unwrap_or("");
            let (items, trashed) = {
                let _vault_op =
                    cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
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
            ok_json(&VaultItemsResp {
                items,
                trashed_count: trashed,
            })
        }
        "/api/vault/items/upsert" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let now = unix_now();
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let (item_id, prev_item) = if body.get("kind").is_some() {
                let Ok(item) = serde_json::from_value::<VaultItem>(body) else {
                    return Some(err_json("400 Bad Request", "Invalid VaultItem JSON"));
                };
                let item_id = item.id.clone();
                let prev_item = {
                    let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    enforce_v3_vault_auto_lock(&mut shell, cfg);
                    if shell.vault.is_locked() {
                        return Some(err_json("423 Locked", "Vault is locked"));
                    }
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
                let origin = body
                    .get("origin")
                    .or_else(|| body.get("site"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let username = body
                    .get("username")
                    .or_else(|| body.get("user"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let supplied_pw = Zeroizing::new(
                    body.get("password")
                        .or_else(|| body.get("pass"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                );
                let totp_supplied = body.get("totp").and_then(|v| v.as_str()).map(str::trim);
                let clear_totp = body
                    .get("clear_totp")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let req_id = body
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                if origin.is_empty() {
                    return Some(err_json("400 Bad Request", "Site / origin is required."));
                }
                let (item_id, prev_item) = {
                    let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    enforce_v3_vault_auto_lock(&mut shell, cfg);
                    if shell.vault.is_locked() {
                        return Some(err_json("423 Locked", "Vault is locked"));
                    }
                    let item_id = req_id.unwrap_or_else(generate_v3_cred_id);
                    let prev = shell.vault.get_item(&item_id).ok().flatten().cloned();
                    let next_item = if let Some(mut existing) = prev.clone() {
                        existing.name = origin.clone();
                        existing.trashed_at = None;
                        if let singularity_vault::VaultItemKind::Login(ref mut login) = existing.kind
                        {
                            login.username = username.clone();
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
                                if !t.is_empty() {
                                    login.totp_secret_base32 = Some(t.to_string());
                                }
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
                        login
                            .uris
                            .push(singularity_vault::VaultUriEntry::base_domain(
                                origin.clone(),
                            ));
                        if !clear_totp {
                            if let Some(t) = totp_supplied {
                                if !t.is_empty() {
                                    login.totp_secret_base32 = Some(t.to_string());
                                }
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
                (item_id, prev_item)
            };
            if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let now = unix_now();
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let (trashed, was_already_trashed) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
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
                    let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = shell.vault.restore_item(id, now);
                    return Some(err_json(
                        "500 Internal Server Error",
                        format!("Failed to persist vault to disk: {}", e),
                    ));
                }
            }
            ok_flag(trashed)
        }
        "/api/vault/items/restore" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let now = unix_now();
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let (restored, prev_trashed_at) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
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
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        let _ = shell.vault.trash_item(id, ts);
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
                let _vault_op =
                    cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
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
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(folder) = serde_json::from_value::<VaultFolder>(body) else {
                return Some(err_json("400 Bad Request", "Invalid VaultFolder JSON"));
            };
            let folder_id = folder.id.clone();
            let now = unix_now();
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let prev_folder = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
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
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let mode = body
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("password");
            let origin = body
                .get("origin")
                .and_then(|v| v.as_str())
                .map(String::from);
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            enforce_v3_vault_auto_lock(&mut shell, cfg);
            if mode == "passphrase" {
                let word_count: usize = match body.get("words") {
                    None | Some(serde_json::Value::Null) => 5,
                    Some(v) => match v.as_u64().and_then(|n| usize::try_from(n).ok()) {
                        Some(w) => w,
                        None => return Some(err_json("400 Bad Request", "Invalid passphrase word count")),
                    },
                };
                let pp_cfg = PassphraseConfig {
                    word_count,
                    separator: body
                        .get("separator")
                        .and_then(|v| v.as_str())
                        .unwrap_or("-")
                        .to_string(),
                    capitalization: match body
                        .get("capitalization")
                        .and_then(|v| v.as_str())
                        .unwrap_or("title")
                    {
                        "lower" => WordCapitalization::Lowercase,
                        "upper" => WordCapitalization::Uppercase,
                        _ => WordCapitalization::TitleCase,
                    },
                    include_number: body
                        .get("include_number")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true),
                    language: if body.get("language").and_then(|v| v.as_str()) == Some("fr") {
                        WordlistLanguage::French
                    } else {
                        WordlistLanguage::English
                    },
                };
                let res = if !shell.vault.is_locked() {
                    shell.touch_vault_activity();
                    shell
                        .vault
                        .generate_and_record_passphrase(&pp_cfg, origin, unix_now())
                } else {
                    singularity_vault::generate_passphrase(&pp_cfg).map_err(|e| e.to_string())
                };
                match res {
                    Ok(g) => ok_json(&serde_json::json!({
                        "secret": g.value,
                        "entropy_bits": g.entropy_bits,
                    })),
                    Err(e) => err_json("400 Bad Request", e),
                }
            } else {
                let mut pw_cfg = PasswordGeneratorConfig::default();
                if let Some(len) = body.get("length").and_then(|v| v.as_u64()) {
                    pw_cfg.length = len.clamp(8, 128) as usize;
                }
                if let Some(v) = body.get("exclude_ambiguous").and_then(|v| v.as_bool()) {
                    pw_cfg.exclude_ambiguous = v;
                }
                if let Some(v) = body
                    .get("uppercase")
                    .or_else(|| body.get("include_uppercase"))
                    .and_then(|v| v.as_bool())
                {
                    pw_cfg.uppercase = v;
                    if !v {
                        pw_cfg.min_uppercase = 0;
                    }
                }
                if let Some(v) = body
                    .get("lowercase")
                    .or_else(|| body.get("include_lowercase"))
                    .and_then(|v| v.as_bool())
                {
                    pw_cfg.lowercase = v;
                    if !v {
                        pw_cfg.min_lowercase = 0;
                    }
                }
                if let Some(v) = body
                    .get("digits")
                    .or_else(|| body.get("include_digits"))
                    .and_then(|v| v.as_bool())
                {
                    pw_cfg.digits = v;
                    if !v {
                        pw_cfg.min_digits = 0;
                    }
                }
                if let Some(v) = body
                    .get("symbols")
                    .or_else(|| body.get("include_symbols"))
                    .and_then(|v| v.as_bool())
                {
                    pw_cfg.symbols = v;
                    if !v {
                        pw_cfg.min_symbols = 0;
                    }
                }
                let res = if !shell.vault.is_locked() {
                    shell.touch_vault_activity();
                    shell
                        .vault
                        .generate_and_record_password(&pw_cfg, origin, unix_now())
                } else {
                    singularity_vault::generate_password(&pw_cfg).map_err(|e| e.to_string())
                };
                match res {
                    Ok(g) => ok_json(&serde_json::json!({
                        "secret": g.value,
                        "entropy_bits": g.entropy_bits,
                    })),
                    Err(e) => err_json("400 Bad Request", e),
                }
            }
        }
        "/api/vault/generator_history" => {
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            enforce_v3_vault_auto_lock(&mut shell, cfg);
            if shell.vault.is_locked() {
                return Some(err_json("423 Locked", "Vault is locked"));
            }
            shell.touch_vault_activity();
            match shell.vault.generator_history() {
                Ok(h) => ok_json(&serde_json::json!({ "history": h })),
                Err(e) => err_json("423 Locked", e),
            }
        }
        "/api/vault/health" => {
            let report = {
                let _vault_op =
                    cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                shell.touch_vault_activity();
                match shell.vault.generate_health_report(unix_now()) {
                    Ok(report) => report,
                    Err(e) => return Some(err_json("423 Locked", e)),
                }
            };
            ok_json(&report)
        }
        "/api/vault/passkeys" => {
            let passkeys: Vec<StoredPasskeyCredential> = {
                let _vault_op =
                    cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                shell.touch_vault_activity();
                match shell.vault.passkeys() {
                    Ok(list) => list.to_vec(),
                    Err(e) => return Some(err_json("423 Locked", e)),
                }
            };
            #[derive(serde::Serialize)]
            struct VaultPasskeysResp {
                passkeys: Vec<StoredPasskeyCredential>,
            }
            ok_json(&VaultPasskeysResp { passkeys })
        }
        "/api/vault/passkeys/enroll" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let rp_id = body.get("rp_id").and_then(|v| v.as_str()).unwrap_or("");
            let rp_name = body.get("rp_name").and_then(|v| v.as_str()).unwrap_or(rp_id);
            let user_name = body.get("user_name").and_then(|v| v.as_str()).unwrap_or("");
            let display_name = body
                .get("display_name")
                .and_then(|v| v.as_str())
                .unwrap_or(user_name);
            let now = unix_now();
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let cred = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                match shell.vault.enroll_passkey_v2(
                    rp_id,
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
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let _ = shell.vault.signal_unknown_credential(
                    &cred.rp_id,
                    &cred.credential_id_hex,
                    now,
                );
                return Some(err_json(
                    "500 Internal Server Error",
                    format!("Failed to persist vault to disk: {}", e),
                ));
            }
            ok_json(&serde_json::json!({ "ok": true, "passkey": cred }))
        }
        "/api/vault/totp_live" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            {
                let _vault_op =
                    cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if !shell.vault.is_locked() {
                    shell.touch_vault_activity();
                }
            }
            let secret = Zeroizing::new(
                body.get("secret")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let digits: u32 = match body.get("digits") {
                None | Some(serde_json::Value::Null) => 6,
                Some(v) => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
                    Some(d) => d,
                    None => return Some(err_json("400 Bad Request", "Invalid TOTP digits")),
                },
            };
            let period: u64 = match body.get("period") {
                None | Some(serde_json::Value::Null) => 30,
                Some(v) => match v.as_u64() {
                    Some(p) => p,
                    None => return Some(err_json("400 Bad Request", "Invalid TOTP period")),
                },
            };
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
                Ok((current, next, remaining)) => ok_json(&serde_json::json!({
                    "code": current,
                    "next_code": next,
                    "remaining_seconds": remaining,
                })),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/vault/recovery_key" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let now = unix_now();
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let has_cached_master = cfg.and_then(|c| c.cached_vault_master()).is_some();
            let key_zero = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                if !has_cached_master && shell.verified_vault_master_bytes().is_none() {
                    return Some(err_json(
                        "500 Internal Server Error",
                        "Vault master key is absent from the session",
                    ));
                }
                match shell.vault.generate_and_bind_recovery_key(now) {
                    Ok(key_str) => Zeroizing::new(key_str),
                    Err(e) => return Some(err_json("400 Bad Request", e.to_string())),
                }
            };
            if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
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
            let json_bytes = serde_json::to_vec(&RecoveryKeyResp {
                ok: true,
                recovery_key: key_zero.as_str(),
            })
            .unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
            HttpResponse::new("200 OK", "application/json; charset=utf-8", json_bytes)
        }
        "/api/vault/import_preview" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw = Zeroizing::new(
                body.get("data")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            enforce_v3_vault_auto_lock(&mut shell, cfg);
            if shell.vault.is_locked() {
                return Some(err_json("423 Locked", "Vault is locked"));
            }
            shell.touch_vault_activity();
            match shell.vault.preview_import(raw.as_str(), None, unix_now()) {
                Ok(prev) => ok_json(&prev),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/vault/import_commit" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw = Zeroizing::new(
                body.get("data")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let strategy = match body
                .get("strategy")
                .and_then(|v| v.as_str())
                .unwrap_or("skip")
            {
                "overwrite" => ConflictResolution::Overwrite,
                "keep_both" => ConflictResolution::KeepBoth,
                _ => ConflictResolution::Skip,
            };
            let now = unix_now();
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let (res, prev_items, prev_folders) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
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
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let prev_item_ids: std::collections::HashSet<String> =
                    prev_items.iter().map(|i| i.id.clone()).collect();
                let added_item_ids: Vec<String> = shell
                    .vault
                    .items()
                    .map(|items| {
                        items
                            .iter()
                            .filter(|i| !prev_item_ids.contains(&i.id))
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
                let prev_folder_ids: std::collections::HashSet<String> =
                    prev_folders.iter().map(|f| f.id.clone()).collect();
                let added_folder_ids: Vec<String> = shell
                    .vault
                    .folders()
                    .map(|folders| {
                        folders
                            .iter()
                            .filter(|f| !prev_folder_ids.contains(&f.id))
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
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let fmt = body
                .get("format")
                .and_then(|v| v.as_str())
                .or_else(|| params.get("format").map(String::as_str))
                .unwrap_or("json");
            let res = {
                let _vault_op =
                    cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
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
                    match serde_json::to_vec(&VaultExportFormatResp {
                        ok: true,
                        format: fmt,
                        data: data.as_str(),
                    }) {
                        Ok(bytes) => {
                            HttpResponse::new("200 OK", "application/json; charset=utf-8", bytes)
                        }
                        Err(e) => err_json("500 Internal Server Error", e.to_string()),
                    }
                }
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/vault/send_create" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            {
                let _vault_op =
                    cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if !shell.vault.is_locked() {
                    shell.touch_vault_activity();
                }
            }
            let text = Zeroizing::new(
                body.get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let password = Zeroizing::new(
                body.get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let ttl_secs = match body.get("ttl_secs") {
                None | Some(serde_json::Value::Null) => 3600,
                Some(v) => match v.as_u64() {
                    Some(t) => t.max(60),
                    None => return Some(err_json("400 Bad Request", "Invalid ttl_secs")),
                },
            };
            let max_views: u32 = match body.get("max_views") {
                None | Some(serde_json::Value::Null) => 1,
                Some(v) => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
                    Some(m) => m.max(1),
                    None => return Some(err_json("400 Bad Request", "Invalid max_views")),
                },
            };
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
