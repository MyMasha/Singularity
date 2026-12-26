use super::*;

#[allow(dead_code)]
pub(super) fn handle_web_proxy(
    req: &ParsedHttpRequest,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> HttpResponse {
    handle_web_proxy_with_cfg(req, shell_mutex, None)
}

pub(super) fn handle_web_proxy_with_cfg(
    req: &ParsedHttpRequest,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    cfg: Option<&ServerConfig>,
) -> HttpResponse {
    const PROXY_SANDBOX_CSP: &str =
        "sandbox allow-scripts allow-forms allow-popups; base-uri https: http:;";
    const PROXY_NON_HTML_CSP: &str =
        "default-src 'none'; img-src 'self'; style-src 'none'; script-src 'none'; sandbox";

    let params = parse_query_params(&req.query);
    let raw_url = params
        .get("url")
        .map(String::as_str)
        .unwrap_or("https://example.com");
    let scrubbed_url =
        strip_trailing_dot_from_url_host(&UBlockNetworkEngine::scrub_tracking_query_params(raw_url));
    let error_resp = |title: &str, detail: &str| {
        let html = render_proxy_error_page(&scrubbed_url, title, detail);
        HttpResponse::new("200 OK", "text/html; charset=utf-8", html.into_bytes())
            .with_header("Content-Security-Policy", PROXY_SANDBOX_CSP)
    };

    let (host, port) = match parse_http_url_authority(&scrubbed_url) {
        Ok(hp) => hp,
        Err(reason) => return error_resp("INVALID URL", reason),
    };

    // Clone the lock-free Arc<AtomicSocketKillSwitch> and DROP `shell_mutex` before running
    // blocking DNS so slow DNS never stalls the main UI event loop!
    let kill_switch = match cfg {
        Some(c) => c.cached_kill_switch(shell_mutex),
        None => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.mullvad_vpn.kill_switch().clone()
        }
    };
    let initial_ips = match kill_switch.authorize_outbound_host_and_dns(&host, port) {
        Ok(ips) => ips,
        Err(ks_err) => {
            return error_resp("SSRF / NETWORK KILL-SWITCH ACTIVE", &ks_err.to_string());
        }
    };

    let blocked_rule = match crate::adblock_cache::evaluate_request(
        shell_mutex,
        &scrubbed_url,
        &host,
        &host,
        NetworkResourceType::MainFrameDocument,
    ) {
        FilterDecision::BlockedByDomainRule(rule)
        | FilterDecision::BlockedByPatternRule(rule) => Some(rule),
        _ => None,
    };
    // NOTE: Never mutate persistent browsing history on a `GET /api/web_proxy` request.
    if let Some(rule) = blocked_rule {
        return error_resp(
            "SINGULARITY SHIELD — TRACKER BLOCKED",
            &format!("Filter rule: {}", rule),
        );
    }

    let (body_bytes, content_type, is_html) =
        fetch_and_rewrite_external_page(&scrubbed_url, initial_ips, shell_mutex, cfg);
    let csp = if is_html {
        PROXY_SANDBOX_CSP
    } else {
        PROXY_NON_HTML_CSP
    };
    HttpResponse::new("200 OK", content_type, body_bytes)
        .with_header("Content-Security-Policy", csp)
}

/// Strips trailing DNS root dots (e.g. `example.com.`) from the authority host of an HTTP(S) URL
/// so `curl` requests and `--resolve` pinning always target the exact same normalized hostname.
pub(super) fn strip_trailing_dot_from_url_host(url: &str) -> String {
    let trimmed = url.trim();
    let Some(scheme_idx) = trimmed.find("://") else {
        return trimmed.to_string();
    };
    let scheme_prefix = &trimmed[..scheme_idx + 3];
    let after_scheme = &trimmed[scheme_idx + 3..];
    let auth_end = after_scheme
        .find(&['/', '?', '#'][..])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    let rest = &after_scheme[auth_end..];
    if authority.is_empty() || authority.starts_with('[') || authority.contains('@') {
        return trimmed.to_string();
    }
    let (host, port_part) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, Some(p)),
        _ => (authority, None),
    };
    let normalized_host = host.trim_end_matches('.');
    if normalized_host.len() == host.len() || normalized_host.is_empty() {
        return trimmed.to_string();
    }
    match port_part {
        Some(p) => format!("{}{}:{}{}", scheme_prefix, normalized_host, p, rest),
        None => format!("{}{}{}", scheme_prefix, normalized_host, rest),
    }
}

#[cfg(target_os = "windows")]
pub(super) fn is_allowed_public_ip(ip: IpAddr) -> bool {
    !singularity_net_mullvad::killswitch::is_non_global_ip(ip)
        && crate::winhttp_client::is_public_routable_ip(ip)
}

/// Spawns `curl` on non-Windows platforms with all proxy environment variables stripped and
/// `--noproxy *` / `--max-redirs 0` enforced so `--resolve` DNS pinning and SSRF/Kill-Switch
/// checks can never be bypassed by external proxy settings. On Windows, Singularity uses native
/// `winhttp.dll` (`crate::winhttp_client`) so ZERO `curl.exe` child processes are ever spawned.
#[cfg(not(target_os = "windows"))]
pub(super) fn system_curl_command() -> Command {
    let mut cmd = Command::new("curl");
    for var in [
        "http_proxy",
        "https_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
        "no_proxy",
        "NO_PROXY",
    ] {
        cmd.env_remove(var);
    }
    cmd.args(["--noproxy", "*", "--max-redirs", "0"]);
    cmd
}

/// Executes `curl` and streams `ChildStdout` with a strict byte ceiling (`max_total_bytes`).
/// Kills the child process immediately if the stream exceeds `max_total_bytes`, preventing OOM
/// from gzip bombs or unbounded chunked streams.
#[cfg(not(target_os = "windows"))]
pub(super) fn run_curl_bounded(mut cmd: Command, max_total_bytes: usize) -> Option<Vec<u8>> {
    use std::process::Stdio;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let mut stdout = child.stdout.take()?;

    let cap = max_total_bytes.saturating_add(1);
    let mut out = Vec::with_capacity(max_total_bytes.min(64 * 1024));
    let mut chunk = [0u8; 16 * 1024];
    let mut exceeded = false;

    loop {
        match stdout.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = cap.saturating_sub(out.len());
                let take = n.min(remaining);
                out.extend_from_slice(&chunk[..take]);
                if out.len() > max_total_bytes {
                    exceeded = true;
                    break;
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                drop(stdout);
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }

    drop(stdout);
    if exceeded {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }

    let status = child.wait().ok()?;
    if !status.success() || out.is_empty() {
        return None;
    }
    Some(out)
}

pub(super) fn rewrite_duckduckgo_proxy_url(url: &str) -> String {
    let Some((_, query_part)) = url.split_once('?') else {
        return url.to_string();
    };
    if !query_part.split('&').any(|kv| kv.starts_with("q=")) {
        return url.to_string();
    }
    let is_ddg_host = parse_http_url_authority(url)
        .ok()
        .map(|(h, _)| {
            let is_ddg = h == "duckduckgo.com" || h.ends_with(".duckduckgo.com");
            is_ddg && h != "html.duckduckgo.com"
        })
        .unwrap_or(false);
    if is_ddg_host {
        let mut out = String::with_capacity("https://html.duckduckgo.com/html/?".len() + query_part.len());
        out.push_str("https://html.duckduckgo.com/html/?");
        out.push_str(query_part);
        out
    } else {
        url.to_string()
    }
}

pub(super) fn fetch_and_rewrite_external_page(
    url: &str,
    initial_ips: Vec<IpAddr>,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    cfg: Option<&ServerConfig>,
) -> (Vec<u8>, &'static str, bool) {
    let html_err = |u: &str, title: &str, detail: &str| {
        (
            render_proxy_error_page(u, title, detail).into_bytes(),
            "text/html; charset=utf-8",
            true,
        )
    };
    let mut current_url = rewrite_duckduckgo_proxy_url(url);
    current_url = strip_trailing_dot_from_url_host(&current_url);

    let uniform_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    let mut pinned_ips = if current_url == url {
        Some(initial_ips)
    } else {
        None
    };

    for hop in 0..=MAX_PROXY_REDIRECTS {
        if hop > 0 {
            current_url = strip_trailing_dot_from_url_host(&current_url);
        }
        let (host, port) = match parse_http_url_authority(&current_url) {
            Ok(hp) => hp,
            Err(reason) => return html_err(&current_url, "REDIRECT BLOCKED", reason),
        };

        let resolved_ips = match pinned_ips.take() {
            Some(ips) if !ips.is_empty() => ips,
            _ => {
                // Drop `shell_mutex` BEFORE DNS resolution to avoid stalling the UI thread!
                let ks = match cfg {
                    Some(c) => c.cached_kill_switch(shell_mutex),
                    None => {
                        let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        shell.core.mullvad_vpn.kill_switch().clone()
                    }
                };
                let ips = match ks.authorize_outbound_host_and_dns(&host, port) {
                    Ok(ips) => ips,
                    Err(e) => {
                        return html_err(
                            &current_url,
                            "SSRF / KILL-SWITCH REDIRECT BLOCKED",
                            &e.to_string(),
                        );
                    }
                };
                let decision = crate::adblock_cache::evaluate_request(
                    shell_mutex,
                    &current_url,
                    &host,
                    &host,
                    NetworkResourceType::MainFrameDocument,
                );
                if let FilterDecision::BlockedByDomainRule(rule)
                | FilterDecision::BlockedByPatternRule(rule) = decision
                {
                    return html_err(
                        &current_url,
                        "SINGULARITY SHIELD — TRACKER BLOCKED",
                        &format!("Filter rule: {}", rule),
                    );
                }
                ips
            }
        };

        if resolved_ips.is_empty()
            || resolved_ips
                .iter()
                .any(|&ip| singularity_net_mullvad::killswitch::is_non_global_ip(ip))
        {
            return html_err(
                &current_url,
                "SSRF / NETWORK KILL-SWITCH ACTIVE",
                "Destination resolved to a non-global or empty IP address.",
            );
        }

        // Build up to 4 validated global candidate IPs, prioritizing the first record and the
        // first record of the opposite IP family so dual-stack blackholes fail over cleanly.
        let mut candidate_ips: Vec<IpAddr> = Vec::with_capacity(resolved_ips.len().min(4));
        let first_ip = resolved_ips[0];
        candidate_ips.push(first_ip);
        if let Some(&alt_family) = resolved_ips
            .iter()
            .find(|ip| ip.is_ipv4() != first_ip.is_ipv4())
        {
            candidate_ips.push(alt_family);
        }
        for &ip in &resolved_ips {
            if candidate_ips.len() >= 4 {
                break;
            }
            if !candidate_ips.contains(&ip) {
                candidate_ips.push(ip);
            }
        }

        #[cfg(target_os = "windows")]
        let (status_code, location, raw_content_type, mut body_vec): (
            u16,
            Option<String>,
            Option<String>,
            Vec<u8>,
        ) = {
            let deadline = Instant::now() + Duration::from_secs(12);
            let mut win_resp = None;
            for ip in candidate_ips {
                let rem_ms = deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis()
                    .clamp(1_000, 10_000) as u32;
                if let Ok(resp) = crate::winhttp_client::winhttp_get_no_redirect_pinned(
                    &current_url,
                    MAX_PROXY_BODY_BYTES,
                    uniform_ua,
                    rem_ms,
                    Some(ip),
                    Some(is_allowed_public_ip),
                ) {
                    win_resp = Some(resp);
                    break;
                }
                if Instant::now() >= deadline {
                    break;
                }
            }
            let Some(resp) = win_resp else {
                break;
            };
            (resp.status_code, resp.location, resp.content_type, resp.body)
        };

        #[cfg(not(target_os = "windows"))]
        let (status_code, location, raw_content_type, mut body_vec): (
            u16,
            Option<String>,
            Option<String>,
            Vec<u8>,
        ) = {
            // Pin curl to each already-validated global IP to defeat TOCTOU DNS rebinding.
            // Both `current_url` and `--resolve` use the dot-stripped hostname.
            let bare_host = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.');
            if bare_host.is_empty() {
                break;
            }
            let is_ip_lit = bare_host.parse::<IpAddr>().is_ok();
            let attempts: &[IpAddr] = if is_ip_lit {
                &candidate_ips[..1]
            } else {
                &candidate_ips[..]
            };
            let max_bytes_str = MAX_PROXY_BODY_BYTES.to_string();
            let mut curl_resp = None;
            for &ip in attempts {
                let mut cmd = system_curl_command();
                cmd.args([
                    "-sS",
                    "-i",
                    "-g",
                    "--proto",
                    "=http,https",
                    "--proto-redir",
                    "=http,https",
                    "--max-filesize",
                    &max_bytes_str,
                    "--connect-timeout",
                    "6",
                    "--max-time",
                    "10",
                    "-A",
                    uniform_ua,
                    "-H",
                    "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "-H",
                    "Accept-Language: en-US,en;q=0.9",
                ]);
                if !is_ip_lit {
                    let ip_str = match ip {
                        IpAddr::V4(v4) => v4.to_string(),
                        IpAddr::V6(v6) => format!("[{}]", v6),
                    };
                    cmd.arg("--resolve")
                        .arg(format!("{}:{}:{}", bare_host, port, ip_str));
                }
                cmd.arg("--").arg(&current_url);

                let Some(mut raw_stdout) = run_curl_bounded(cmd, MAX_PROXY_BODY_BYTES + 32 * 1024)
                else {
                    continue;
                };
                let Some((code, loc, ct, body_offset)) =
                    parse_curl_http_response(&raw_stdout).map(|(c, l, ct, body_slice)| {
                        (
                            c,
                            l,
                            ct,
                            (body_slice.as_ptr() as usize)
                                .saturating_sub(raw_stdout.as_ptr() as usize)
                                .min(raw_stdout.len()),
                        )
                    })
                else {
                    continue;
                };
                raw_stdout.drain(..body_offset);
                curl_resp = Some((code, loc, ct, raw_stdout));
                break;
            }
            let Some(res) = curl_resp else {
                break;
            };
            res
        };

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let Some(loc) = location else {
                break;
            };
            let Some(next_url) = resolve_redirect_url(&current_url, &loc) else {
                return html_err(
                    &current_url,
                    "INVALID REDIRECT",
                    "The redirect target uses a disallowed scheme or invalid syntax.",
                );
            };
            current_url = strip_trailing_dot_from_url_host(
                &UBlockNetworkEngine::scrub_tracking_query_params(&next_url),
            );
            continue;
        }

        body_vec.truncate(MAX_PROXY_BODY_BYTES);
        let (safe_ct, is_html) =
            classify_safe_proxy_content_type(raw_content_type.as_deref(), &body_vec);

        if !is_html {
            return (body_vec, safe_ct, false);
        }

        let raw_html = String::from_utf8_lossy(&body_vec);
        let origin_base = escape_html_str(&extract_origin_base(&current_url));

        let base_injection = format!(
            "<base href=\"{}\" target=\"_self\">\
             <style>\
               ::-webkit-scrollbar {{ width: 8px; height: 8px; }}\
               ::-webkit-scrollbar-track {{ background: #050508; }}\
               ::-webkit-scrollbar-thumb {{ background: #262632; border-radius: 4px; }}\
               ::-webkit-scrollbar-thumb:hover {{ background: #f0b254; }}\
             </style>",
            origin_base
        );

        // UTF-8-safe ASCII case-insensitive `<head>` / `<head ...>` search (never slices using lowercased byte indices!)
        let insert_pos = find_head_tag_insert_pos(&raw_html);
        let mut rewritten = String::with_capacity(raw_html.len() + base_injection.len());
        rewritten.push_str(&raw_html[..insert_pos]);
        rewritten.push_str(&base_injection);
        rewritten.push_str(&raw_html[insert_pos..]);
        return (rewritten.into_bytes(), safe_ct, true);
    }

    html_err(
        &current_url,
        "ISOLATED CONNECTION REQUIRED",
        "The remote site restricts proxy access or exceeded the redirect limit.",
    )
}

/// Validates and maps an upstream `Content-Type` (plus byte sniffing fallback) to a safe
/// allowlisted MIME type and `is_html` flag, preventing non-HTML payloads from being coerced
/// into `text/html` and blocking active SVG/XML/JS payloads.
pub(super) fn classify_safe_proxy_content_type(raw_ct: Option<&str>, body: &[u8]) -> (&'static str, bool) {
    let media = raw_ct
        .and_then(|s| s.split(';').next())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(m) = media {
        if m.eq_ignore_ascii_case("text/html") || m.eq_ignore_ascii_case("application/xhtml+xml") {
            return if detect_image_magic_mime(body).is_some() || body.starts_with(b"%PDF-") {
                ("application/octet-stream", false)
            } else {
                ("text/html; charset=utf-8", true)
            };
        }
        if m.eq_ignore_ascii_case("text/plain") {
            return ("text/plain; charset=utf-8", false);
        }
        if m.eq_ignore_ascii_case("text/css") {
            return ("text/css; charset=utf-8", false);
        }
        if m.eq_ignore_ascii_case("application/json")
            || (m.len() >= 5 && m.as_bytes()[m.len() - 5..].eq_ignore_ascii_case(b"+json"))
        {
            return ("application/json; charset=utf-8", false);
        }
        const IMAGE_MIME_MAP: &[(&str, &str)] = &[
            ("image/png", "image/png"),
            ("image/jpeg", "image/jpeg"),
            ("image/jpg", "image/jpeg"),
            ("image/gif", "image/gif"),
            ("image/webp", "image/webp"),
            ("image/bmp", "image/bmp"),
            ("image/avif", "image/avif"),
            ("image/x-icon", "image/x-icon"),
            ("image/vnd.microsoft.icon", "image/x-icon"),
        ];
        if let Some(&(_, expected)) = IMAGE_MIME_MAP
            .iter()
            .find(|&&(declared, _)| m.eq_ignore_ascii_case(declared))
        {
            return if detect_image_magic_mime(body) == Some(expected) {
                (expected, false)
            } else {
                ("application/octet-stream", false)
            };
        }
        if m.eq_ignore_ascii_case("image/svg+xml") {
            return if std::str::from_utf8(body).map(is_safe_svg).unwrap_or(false) {
                ("image/svg+xml", false)
            } else {
                ("text/plain; charset=utf-8", false)
            };
        }
        if m.eq_ignore_ascii_case("application/pdf") && body.starts_with(b"%PDF-") {
            return ("application/pdf", false);
        }
        if m.eq_ignore_ascii_case("application/xml") || m.eq_ignore_ascii_case("text/xml") {
            return ("text/plain; charset=utf-8", false);
        }
        return ("application/octet-stream", false);
    }

    if let Some(img_mime) = detect_image_magic_mime(body) {
        return (img_mime, false);
    }
    if body.starts_with(b"%PDF-") {
        return ("application/pdf", false);
    }
    if let Ok(txt) = std::str::from_utf8(body) {
        let trimmed = txt.trim_start_matches('\u{feff}').trim_start();
        if trimmed.len() >= 4 && trimmed.as_bytes()[..4].eq_ignore_ascii_case(b"<svg") {
            return if is_safe_svg(txt) {
                ("image/svg+xml", false)
            } else {
                ("text/plain; charset=utf-8", false)
            };
        }
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && serde_json::from_slice::<serde::de::IgnoredAny>(body).is_ok()
        {
            return ("application/json; charset=utf-8", false);
        }
        let mut probe_end = trimmed.len().min(2048);
        while probe_end > 0 && !trimmed.is_char_boundary(probe_end) {
            probe_end -= 1;
        }
        let probe = &trimmed[..probe_end];
        if ["<!doctype html", "<html", "<head", "<body", "<title"]
            .iter()
            .any(|tag| find_ascii_case_insensitive(probe, tag).is_some())
        {
            return ("text/html; charset=utf-8", true);
        }
        return ("text/plain; charset=utf-8", false);
    }
    ("application/octet-stream", false)
}

#[cfg(not(target_os = "windows"))]
pub(super) type ParsedCurlHttpResponse<'a> = (u16, Option<String>, Option<String>, &'a [u8]);

/// Parses `curl -i` output (skipping intermediate `1xx` / proxy `CONNECT` headers)
/// into `(status_code, optional Location header, optional Content-Type header, body_slice)`.
#[cfg(not(target_os = "windows"))]
pub(super) fn parse_curl_http_response(raw: &[u8]) -> Option<ParsedCurlHttpResponse<'_>> {
    let mut slice = raw;
    for _ in 0..8 {
        let sep = slice.windows(4).position(|w| w == b"\r\n\r\n")?;
        let header_block = String::from_utf8_lossy(&slice[..sep]);
        let body = &slice[sep + 4..];

        let mut lines = header_block.split("\r\n");
        let status_line = lines.next()?;
        let mut status_parts = status_line.split_whitespace();
        let http_ver = status_parts.next()?;
        if http_ver.len() < 5 || !http_ver.as_bytes()[..5].eq_ignore_ascii_case(b"http/") {
            return None;
        }
        let code: u16 = status_parts.next()?.parse().ok()?;

        // Skip intermediate `100 Continue` or HTTP proxy `200 Connection established` tunnels
        if (100..200).contains(&code)
            || (code == 200
                && find_ascii_case_insensitive(status_line, "connection established").is_some())
        {
            slice = body;
            continue;
        }

        let mut location = None;
        let mut content_type = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                if key.eq_ignore_ascii_case("location") {
                    location = Some(v.trim().to_string());
                } else if key.eq_ignore_ascii_case("content-type") {
                    content_type = Some(v.trim().to_string());
                }
            }
        }
        return Some((code, location, content_type, body));
    }
    None
}

/// Finds the end byte offset of an opening tag starting at `start` (respecting quoted
/// attributes), returning `None` if a quote or `>` is unclosed.
fn find_tag_end(bytes: &[u8], mut i: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// Computes a safe fallback `<base>`/`<style>` insertion point after any leading BOM, ASCII
/// whitespace, XML prolog, HTML comments, `<!DOCTYPE ...>`, and opening `<html ...>` tag so
/// standards-mode documents never drop into Quirks Mode when `<head>` is absent or malformed.
fn find_fallback_head_insert_pos(html: &str) -> usize {
    let bytes = html.as_bytes();
    let mut pos = if html.starts_with('\u{feff}') {
        '\u{feff}'.len_utf8()
    } else {
        0
    };
    let mut saw_doctype = false;

    loop {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if bytes[pos..].starts_with(b"<!--") {
            if let Some(rel) = bytes[pos + 4..].windows(3).position(|w| w == b"-->") {
                pos = pos + 4 + rel + 3;
                continue;
            }
            break;
        }
        if bytes[pos..].starts_with(b"<?") {
            if let Some(rel) = bytes[pos + 2..].windows(2).position(|w| w == b"?>") {
                pos = pos + 2 + rel + 2;
                continue;
            }
            break;
        }
        if !saw_doctype
            && bytes.len().saturating_sub(pos) >= 9
            && bytes[pos..pos + 9].eq_ignore_ascii_case(b"<!doctype")
            && bytes
                .get(pos + 9)
                .is_some_and(|&b| b.is_ascii_whitespace() || b == b'>')
        {
            if let Some(end) = find_tag_end(bytes, pos + 9) {
                pos = end;
                saw_doctype = true;
                continue;
            }
            break;
        }
        if bytes.len().saturating_sub(pos) >= 5
            && bytes[pos..pos + 5].eq_ignore_ascii_case(b"<html")
            && bytes
                .get(pos + 5)
                .is_some_and(|&b| b.is_ascii_whitespace() || b == b'>')
        {
            if let Some(end) = find_tag_end(bytes, pos + 5) {
                pos = end;
            }
        }
        break;
    }
    pos
}

/// Finds the UTF-8-safe byte offset right after `<head>` or `<head ...>` (respecting quoted
/// attributes), falling back after leading BOM/prolog/`<!DOCTYPE ...>`/`<html ...>` when no
/// well-formed `<head>` opening tag is present.
fn find_head_tag_insert_pos(html: &str) -> usize {
    let bytes = html.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = find_ascii_case_insensitive(&html[offset..], "<head") {
        let start = offset + rel;
        let after = start + 5;
        if let Some(&next) = bytes.get(after) {
            if next == b'>' {
                return after + 1;
            }
            if next.is_ascii_whitespace() {
                if let Some(end) = find_tag_end(bytes, after + 1) {
                    return end;
                }
                break;
            }
        }
        offset = after;
    }
    find_fallback_head_insert_pos(html)
}

/// RFC 3986 §5.2.4 dot-segment removal for resolved HTTP redirect paths.
fn remove_dot_segments(path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    let trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    let mut out = String::with_capacity(path.len().max(1));
    out.push('/');
    for (idx, seg) in stack.iter().enumerate() {
        if idx > 0 {
            out.push('/');
        }
        out.push_str(seg);
    }
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    out
}

pub(super) fn resolve_redirect_url(base_url: &str, location: &str) -> Option<String> {
    if location
        .bytes()
        .any(|b| (b <= 0x1f && b != b'\t') || b == 0x7f)
    {
        return None;
    }
    let loc = location.trim_matches(|c| c == ' ' || c == '\t');
    if loc.is_empty() || loc.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return None;
    }
    if loc.len() >= 8 && loc.as_bytes()[..8].eq_ignore_ascii_case(b"https://") {
        return Some(format!("https://{}", &loc[8..]));
    }
    if loc.len() >= 7 && loc.as_bytes()[..7].eq_ignore_ascii_case(b"http://") {
        return Some(format!("http://{}", &loc[7..]));
    }

    let scheme_idx = base_url.find("://")?;
    let base_scheme = &base_url[..scheme_idx];
    let scheme = if base_scheme.eq_ignore_ascii_case("http") {
        "http"
    } else if base_scheme.eq_ignore_ascii_case("https") {
        "https"
    } else {
        return None;
    };

    if let Some(rest) = loc.strip_prefix("//") {
        if rest.is_empty() || rest.starts_with('/') || rest.starts_with('\\') {
            return None;
        }
        let rest_auth_end = rest.find(&['/', '?', '#'][..]).unwrap_or(rest.len());
        if rest[..rest_auth_end].contains('\\') {
            return None;
        }
        return Some(format!("{scheme}://{rest}"));
    }

    let after = &base_url[scheme_idx + 3..];
    let auth_end = after.find(&['/', '?', '#'][..]).unwrap_or(after.len());
    if auth_end == 0 {
        return None;
    }
    let authority = &after[..auth_end];
    let rest_after_auth = &after[auth_end..];
    let path_end = rest_after_auth
        .find(&['?', '#'][..])
        .unwrap_or(rest_after_auth.len());
    let raw_base_path = &rest_after_auth[..path_end];
    let base_path = if raw_base_path.is_empty() {
        "/"
    } else {
        raw_base_path
    };

    if loc.starts_with('/') {
        return Some(format!("{scheme}://{authority}{loc}"));
    }
    if loc.starts_with('?') {
        return Some(format!("{scheme}://{authority}{base_path}{loc}"));
    }
    if loc.starts_with('#') {
        let before_frag = rest_after_auth.split('#').next().unwrap_or("");
        return if before_frag.is_empty() {
            Some(format!("{scheme}://{authority}/{loc}"))
        } else if before_frag.starts_with('/') {
            Some(format!("{scheme}://{authority}{before_frag}{loc}"))
        } else {
            Some(format!("{scheme}://{authority}/{before_frag}{loc}"))
        };
    }
    // Reject non-HTTP URI schemes (e.g. `javascript:`, `file:`, `data:`) in the first path segment
    let first_seg = loc.split(&['/', '?', '#'][..]).next().unwrap_or(loc);
    if first_seg.contains(':') {
        return None;
    }
    let dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..=idx],
        None => "/",
    };
    let (loc_path, loc_suffix) = match loc.find(&['?', '#'][..]) {
        Some(idx) => (&loc[..idx], &loc[idx..]),
        None => (loc, ""),
    };
    let combined = format!("{dir}{loc_path}");
    let normalized = if combined.contains("/.") {
        remove_dot_segments(&combined)
    } else {
        combined
    };
    Some(format!("{scheme}://{authority}{normalized}{loc_suffix}"))
}

/// ASCII case-insensitive byte search that always returns a valid UTF-8 char boundary in `haystack`
/// for any pure-ASCII `needle` (avoids panics on characters like Turkish `'İ'` whose lowercase
/// representation changes UTF-8 byte length).
pub fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w.eq_ignore_ascii_case(n))
}

/// Escapes all HTML-significant characters (`&`, `<`, `>`, `"`, `'`) to prevent XSS.
pub fn escape_html_str(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut last = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc = match b {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' => "&quot;",
            b'\'' => "&#39;",
            _ => continue,
        };
        if last < i {
            out.push_str(&input[last..i]);
        }
        out.push_str(esc);
        last = i + 1;
    }
    if last < input.len() {
        out.push_str(&input[last..]);
    }
    out
}

pub(super) fn render_proxy_error_page(url: &str, title: &str, detail: &str) -> String {
    let safe_title = escape_html_str(title);
    let safe_detail = escape_html_str(detail);
    let safe_url = escape_html_str(url);
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  *, *::before, *::after {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 48px 24px; background: #000000; color: #f5f3ee;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    display: flex; align-items: center; justify-content: center; min-height: 80vh;
  }}
  .card {{
    max-width: 580px; width: 100%; background: rgba(12, 14, 20, 0.9);
    border: 1px solid rgba(255, 255, 255, 0.09); border-radius: 14px; padding: 26px;
  }}
  .badge {{
    display: inline-block; padding: 3px 9px; border-radius: 6px; font-size: 10.5px;
    font-weight: 600; background: rgba(240, 178, 84, 0.14); color: #ffdf9e;
    border: 1px solid rgba(240, 178, 84, 0.34); margin-bottom: 12px; font-family: monospace;
  }}
  h2 {{ margin: 0 0 8px 0; font-size: 17px; }}
  p {{ color: rgba(226, 224, 218, 0.66); font-size: 12.5px; line-height: 1.6; margin: 0 0 16px 0; }}
  .url-box {{
    background: #05060a; border: 1px solid rgba(255, 255, 255, 0.07); padding: 9px 12px;
    border-radius: 7px; font-family: monospace; font-size: 11.5px; color: #ffdf9e;
    word-break: break-all; margin-bottom: 14px;
  }}
  .hint {{ color: rgba(226, 224, 218, 0.48); font-size: 11.5px; }}
</style>
</head>
<body>
  <div class="card">
    <div class="badge">SINGULARITY • NETWORK PROTECTION</div>
    <h2>{}</h2>
    <p>{}</p>
    <div class="url-box">{}</div>
    <div class="hint">This page is isolated inside a sandbox with no access to the Singularity browser shell.</div>
  </div>
</body>
</html>"#,
        safe_title, safe_detail, safe_url
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_redirect_url_rfc3986_relative_and_control_rejection() {
        // Relative file resolved against current directory of base_url
        assert_eq!(
            resolve_redirect_url("https://example.com/a/b/page.html", "next.html"),
            Some("https://example.com/a/b/next.html".to_string())
        );
        // Query-only redirect resolved against origin + base_path (replacing old query/fragment)
        assert_eq!(
            resolve_redirect_url("https://example.com/a/b/page.html", "?tab=2"),
            Some("https://example.com/a/b/page.html?tab=2".to_string())
        );
        assert_eq!(
            resolve_redirect_url("https://example.com/a/b/page.html?old=1#top", "?tab=2"),
            Some("https://example.com/a/b/page.html?tab=2".to_string())
        );
        // Colon in non-first path segment is valid per RFC 3986 (e.g. wiki namespaces)
        assert_eq!(
            resolve_redirect_url("https://example.com/wiki/Index", "sub/Category:Rust"),
            Some("https://example.com/wiki/sub/Category:Rust".to_string())
        );
        assert_eq!(
            resolve_redirect_url("https://example.com/wiki/", "sub/Category:Rust"),
            Some("https://example.com/wiki/sub/Category:Rust".to_string())
        );
        // Non-HTTP schemes (colon in first segment) must be rejected
        assert_eq!(
            resolve_redirect_url("https://example.com/a/b/page.html", "javascript:alert(1)"),
            None
        );
        assert_eq!(
            resolve_redirect_url("https://example.com/a/b/page.html", "file:///etc/passwd"),
            None
        );
        assert_eq!(
            resolve_redirect_url("https://example.com/a/b/page.html", "data:text/html,hi"),
            None
        );
        // ASCII control characters (0x00..=0x1f and 0x7f) must be rejected everywhere
        assert_eq!(
            resolve_redirect_url("https://example.com/a/b/", "next.html\r\nX-Injected: 1"),
            None
        );
        assert_eq!(
            resolve_redirect_url("https://example.com/a/b/", "next\x00.html"),
            None
        );
        assert_eq!(
            resolve_redirect_url("https://example.com/a/b/", "next\x7f.html"),
            None
        );
        assert_eq!(
            resolve_redirect_url("https://example.com/a/b/", "https://other.test/\nfoo"),
            None
        );
        // Root-relative and protocol-relative redirects still work
        assert_eq!(
            resolve_redirect_url("https://example.com/a/b/page.html", "/root/path"),
            Some("https://example.com/root/path".to_string())
        );
        assert_eq!(
            resolve_redirect_url("HTTP://example.com/a", "//cdn.example.com/x"),
            Some("http://cdn.example.com/x".to_string())
        );
        assert_eq!(
            resolve_redirect_url("https://example.com/a", "HTTPS://Other.Test/path"),
            Some("https://Other.Test/path".to_string())
        );
        // Trailing CRLF / malformed protocol-relative redirects must be rejected
        assert_eq!(
            resolve_redirect_url("https://example.com/a", "https://other.test/ok\r\n"),
            None
        );
        assert_eq!(
            resolve_redirect_url("https://example.com/a", "///etc/passwd"),
            None
        );
        assert_eq!(
            resolve_redirect_url("https://example.com/a", "//evil.com\\@127.0.0.1/"),
            None
        );
        // Dot-segment normalization on relative paths
        assert_eq!(
            resolve_redirect_url("https://example.com/a/b/page.html", "../c/./next.html?k=1"),
            Some("https://example.com/a/c/next.html?k=1".to_string())
        );
    }

    #[test]
    fn test_head_tag_insert_pos_with_attributes_and_utf8() {
        let html = "<!doctype html><html><!-- İİ --><HeAd lang=\"en\" data-x=\"a>b\"><title>Ok</title></head></html>";
        let pos = find_head_tag_insert_pos(html);
        assert_eq!(&html[pos..], "<title>Ok</title></head></html>");

        let plain = "<html><head><title>Plain</title></head></html>";
        let pos2 = find_head_tag_insert_pos(plain);
        assert_eq!(&plain[pos2..], "<title>Plain</title></head></html>");
    }
}

