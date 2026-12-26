//! Multi-URI Autofill Matcher, eTLD+1 Extraction, RFC 3492 Punycode & Homograph
//! Anti-Phishing Engine, Levenshtein Typosquatting Detector, and Unlocked Vault Fuzzy Search.

use crate::format::{VaultItem, VaultItemKind};
use crate::passkey::StoredPasskeyCredential;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

/// Matching strategy for a URI attached to a vault login item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UriMatchRule {
    #[default]
    BaseDomain,
    Host,
    StartsWith,
    Exact,
    GlobRegex,
    Never,
}

impl UriMatchRule {
    /// Priority rank used to sort autofill suggestions (higher is more specific).
    pub fn specificity_score(self) -> u8 {
        match self {
            UriMatchRule::Exact => 100,
            UriMatchRule::StartsWith => 85,
            UriMatchRule::Host => 70,
            UriMatchRule::BaseDomain => 50,
            UriMatchRule::GlobRegex => 40,
            UriMatchRule::Never => 0,
        }
    }
}

/// A single URI entry with its matching rule attached to a `LoginPayload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultUriEntry {
    pub uri: String,
    #[serde(default)]
    pub match_rule: UriMatchRule,
}

impl VaultUriEntry {
    pub fn new(uri: impl Into<String>, match_rule: UriMatchRule) -> Self {
        Self {
            uri: uri.into(),
            match_rule,
        }
    }

    pub fn base_domain(uri: impl Into<String>) -> Self {
        Self::new(uri, UriMatchRule::BaseDomain)
    }
}

/// Parsed URI components extracted without external URL dependencies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUri {
    pub scheme: Option<String>,
    pub host: String,
    pub port: Option<u16>,
    pub path_and_query: String,
    pub etld_plus_one: String,
    pub is_ip: bool,
    pub is_secure: bool,
}

/// Multi-label Public Suffix List subset covering common ccSLDs and platform hosting suffixes.
/// Kept strictly sorted in ASCII lexicographical order for O(log N) binary search.
const MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "ac.id", "ac.il", "ac.in", "ac.jp", "ac.kr", "ac.nz",
    "ac.th", "ac.uk", "ac.za", "appspot.com", "asso.fr", "azurewebsites.net",
    "blogspot.com", "cloudfront.net", "co.id", "co.il", "co.in", "co.jp",
    "co.ke", "co.kr", "co.nz", "co.th", "co.uk", "co.za",
    "com.ar", "com.au", "com.br", "com.cn", "com.co", "com.eg",
    "com.es", "com.hk", "com.mx", "com.my", "com.ng", "com.pe",
    "com.ph", "com.pl", "com.sa", "com.sg", "com.tr", "com.tw",
    "com.ua", "com.ve", "com.vn", "compute.amazonaws.com", "ed.jp", "edu.ar",
    "edu.au", "edu.br", "edu.cn", "edu.co", "edu.es", "edu.hk",
    "edu.mx", "edu.my", "edu.pe", "edu.ph", "edu.pl", "edu.sg",
    "edu.tr", "edu.tw", "edu.vn", "eu.com", "eu.org", "execute-api.amazonaws.com",
    "firebaseapp.com", "fly.dev", "gen.tr", "github.io", "gitlab.io", "go.id",
    "go.jp", "go.ke", "go.kr", "go.th", "gob.ar", "gob.es",
    "gob.mx", "gob.pe", "gob.ve", "gouv.fr", "gov.au", "gov.br",
    "gov.cn", "gov.co", "gov.eg", "gov.hk", "gov.il", "gov.in",
    "gov.my", "gov.ng", "gov.ph", "gov.pl", "gov.sa", "gov.sg",
    "gov.tr", "gov.tw", "gov.ua", "gov.uk", "gov.vn", "gov.za",
    "govt.nz", "gr.jp", "herokuapp.com", "id.au", "ltd.uk", "me.uk",
    "ne.jp", "ne.kr", "net.au", "net.br", "net.cn", "net.in",
    "net.nz", "net.pl", "net.ua", "net.uk", "net.za", "netlify.app",
    "nom.fr", "onrender.com", "or.id", "or.jp", "or.ke", "or.kr",
    "or.th", "org.ar", "org.au", "org.br", "org.cn", "org.co",
    "org.eg", "org.es", "org.hk", "org.il", "org.in", "org.mx",
    "org.my", "org.ng", "org.nz", "org.pe", "org.ph", "org.pl",
    "org.sa", "org.sg", "org.tr", "org.tw", "org.ua", "org.uk",
    "org.ve", "org.vn", "org.za", "pages.dev", "plc.uk", "railway.app",
    "res.in", "s3.amazonaws.com", "tm.fr", "uk.com", "us.org", "vercel.app",
    "web.app", "wordpress.com", "workers.dev",
];

#[inline]
fn is_known_multi_label_public_suffix(lower_ascii: &str) -> bool {
    MULTI_LABEL_PUBLIC_SUFFIXES.binary_search(&lower_ascii).is_ok()
}

/// Returns `true` if `host` (domain string) is a public suffix rather than a registrable `eTLD+1`
/// (either a single-label TLD other than `localhost`, or a known multi-label public suffix).
pub fn is_public_suffix(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return true;
    }
    if !trimmed.contains('.') {
        return !trimmed.eq_ignore_ascii_case("localhost");
    }
    // All entries in MULTI_LABEL_PUBLIC_SUFFIXES are pure ASCII with length <= 25.
    if !trimmed.is_ascii() || trimmed.len() > 32 {
        return false;
    }
    let mut buf = [0u8; 32];
    for (dst, &src) in buf.iter_mut().zip(trimmed.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    let Ok(lower) = std::str::from_utf8(&buf[..trimmed.len()]) else {
        return false;
    };
    is_known_multi_label_public_suffix(lower)
}

fn is_ipv4_host(host: &str) -> bool {
    let mut count = 0usize;
    for part in host.split('.') {
        if count >= 4
            || part.is_empty()
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
            || part.parse::<u8>().is_err()
        {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn is_ipv6_host(host: &str) -> bool {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .is_some_and(|inner| inner.parse::<std::net::Ipv6Addr>().is_ok())
}

/// Borrowed URI representation avoiding heap allocations on normalized ASCII URLs.
pub(crate) struct ParsedUriRef<'a> {
    pub(crate) scheme: Option<Cow<'a, str>>,
    pub(crate) host: Cow<'a, str>,
    pub(crate) port: Option<u16>,
    pub(crate) path_and_query: Cow<'a, str>,
    pub(crate) is_ip: bool,
    pub(crate) is_secure: bool,
}

impl<'a> ParsedUriRef<'a> {
    pub(crate) fn etld_plus_one(&self) -> Cow<'_, str> {
        compute_etld_plus_one_cow(self.host.as_ref(), self.is_ip)
    }

    pub(crate) fn into_etld_plus_one(self) -> Cow<'a, str> {
        match self.host {
            Cow::Borrowed(h) => compute_etld_plus_one_cow(h, self.is_ip),
            Cow::Owned(h) => match compute_etld_plus_one_cow(&h, self.is_ip) {
                Cow::Borrowed(s) if s.len() == h.len() => Cow::Owned(h),
                Cow::Borrowed(s) => Cow::Owned(s.to_owned()),
                Cow::Owned(owned) => Cow::Owned(owned),
            },
        }
    }

    fn effective_port(&self) -> Option<u16> {
        self.port.or(match self.scheme.as_deref() {
            Some("http") => Some(80),
            _ => Some(443),
        })
    }
}

pub(crate) fn parse_uri_ref(input: &str) -> Option<ParsedUriRef<'_>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (scheme, after_scheme) = if let Some((s, rest)) = trimmed.split_once("://") {
        let s_trim = s.trim();
        if s_trim.is_empty()
            || !s_trim
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return None;
        }
        let s_cow = if s_trim.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(s_trim.to_ascii_lowercase())
        } else {
            Cow::Borrowed(s_trim)
        };
        (Some(s_cow), rest)
    } else {
        (None, trimmed)
    };

    // Split authority vs path/query/fragment (WHATWG: '\\' terminates authority for special schemes)
    let split_idx = after_scheme
        .find(['/', '\\', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority_raw = &after_scheme[..split_idx];
    let raw_path = &after_scheme[split_idx..];
    let path_and_query = if raw_path.contains('\\') {
        Cow::Owned(raw_path.replace('\\', "/"))
    } else {
        Cow::Borrowed(raw_path)
    };

    // Reject whitespace or control characters anywhere inside authority (e.g. `https:// github.com/login`)
    if authority_raw
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }

    // Reject non-hierarchical opaque URI schemes containing '@' (e.g. `mailto:user@github.com`,
    // `javascript:foo@github.com`) so they can never spoof a bare HTTPS domain.
    if scheme.is_none() && authority_raw.contains('@') {
        return None;
    }

    // Strip optional userinfo@
    let host_port = authority_raw
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority_raw);
    if host_port.is_empty() {
        return None;
    }

    let (host_raw, port): (&str, Option<u16>) = if let Some(rest) = host_port.strip_prefix('[') {
        let close_idx = rest.find(']')?;
        let v6 = &rest[..close_idx];
        let after_bracket = &rest[close_idx + 1..];
        if v6.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let port = if let Some(p_str) = after_bracket.strip_prefix(':') {
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(p_str.parse::<u16>().ok()?)
        } else if after_bracket.is_empty() {
            None
        } else {
            return None;
        };
        (&host_port[..close_idx + 2], port)
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        if !p_str.is_empty() && p_str.bytes().all(|b| b.is_ascii_digit()) {
            (h, Some(p_str.parse::<u16>().ok()?))
        } else {
            return None;
        }
    } else {
        (host_port, None)
    };

    // Strip at most ONE trailing DNS root dot so `github.com.` normalizes to `github.com`
    // while malformed multi-dot hosts (`github.com..`, `github.com...`) fail validation below.
    let host_trimmed = host_raw.strip_suffix('.').unwrap_or(host_raw);
    let host: Cow<'_, str> = if host_trimmed
        .bytes()
        .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
    {
        Cow::Borrowed(host_trimmed)
    } else {
        Cow::Owned(host_trimmed.to_lowercase())
    };

    let is_ip = is_ipv4_host(&host) || is_ipv6_host(&host);
    if host.is_empty()
        || (!is_ip
            && (host.starts_with('.')
                || host.ends_with('.')
                || host.contains("..")
                || !host
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-'))))
    {
        return None;
    }

    let is_secure = match scheme.as_deref() {
        Some("https") | Some("wss") => true,
        Some("http") | Some("ws") => matches!(host.as_ref(), "localhost" | "127.0.0.1" | "[::1]"),
        None => true, // bare domain defaults to HTTPS semantics
        _ => false,
    };

    Some(ParsedUriRef {
        scheme,
        host,
        port,
        path_and_query,
        is_ip,
        is_secure,
    })
}

/// Parses a URL or bare host string into normalized URI components including `eTLD+1`.
pub fn parse_uri_components(input: &str) -> Option<ParsedUri> {
    let parsed = parse_uri_ref(input)?;
    let etld_plus_one = parsed.etld_plus_one().into_owned();
    Some(ParsedUri {
        scheme: parsed.scheme.map(Cow::into_owned),
        host: parsed.host.into_owned(),
        port: parsed.port,
        path_and_query: parsed.path_and_query.into_owned(),
        etld_plus_one,
        is_ip: parsed.is_ip,
        is_secure: parsed.is_secure,
    })
}

fn compute_etld_plus_one_cow<'a>(host: &'a str, is_ip: bool) -> Cow<'a, str> {
    if is_ip || !host.contains('.') {
        return Cow::Borrowed(host);
    }
    // Fast zero-alloc path for standard hostnames without leading/trailing/consecutive dots
    if !host.starts_with('.') && !host.ends_with('.') && !host.contains("..") {
        let bytes = host.as_bytes();
        let mut dot_positions = [0usize; 4];
        let mut dots_found = 0usize;
        for (idx, &b) in bytes.iter().enumerate().rev() {
            if b == b'.' {
                dot_positions[dots_found] = idx;
                dots_found += 1;
                if dots_found == 4 {
                    break;
                }
            }
        }
        if dots_found <= 1 {
            return Cow::Borrowed(host);
        }
        // Preserve known 3-label public suffixes intact instead of truncating to last2
        if dots_found == 2 && is_known_multi_label_public_suffix(host) {
            return Cow::Borrowed(host);
        }
        // Check 3-label public suffix first (requires >= 4 labels, i.e. >= 3 dots)
        if dots_found >= 3 {
            let last3 = &host[dot_positions[2] + 1..];
            if is_known_multi_label_public_suffix(last3) {
                let start = if dots_found >= 4 {
                    dot_positions[3] + 1
                } else {
                    0
                };
                return Cow::Borrowed(&host[start..]);
            }
        }
        // Check 2-label public suffix
        let last2 = &host[dot_positions[1] + 1..];
        if is_known_multi_label_public_suffix(last2) {
            let start = if dots_found >= 3 {
                dot_positions[2] + 1
            } else {
                0
            };
            return Cow::Borrowed(&host[start..]);
        }
        return Cow::Borrowed(last2);
    }

    // Fallback when empty labels need filtering
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() <= 2 {
        return Cow::Owned(labels.join("."));
    }
    if labels.len() == 3 {
        let full3 = labels.join(".");
        if is_known_multi_label_public_suffix(&full3) {
            return Cow::Owned(full3);
        }
    }
    if labels.len() >= 4 {
        let last3 = labels[labels.len() - 3..].join(".");
        if is_known_multi_label_public_suffix(&last3) {
            return Cow::Owned(labels[labels.len() - 4..].join("."));
        }
    }
    let last2 = labels[labels.len() - 2..].join(".");
    if is_known_multi_label_public_suffix(&last2) {
        return Cow::Owned(labels[labels.len() - 3..].join("."));
    }
    Cow::Owned(last2)
}

/// Extracts the effective top-level domain + 1 label (`eTLD+1`) from a URL or hostname.
/// Examples: `"https://login.app.example.co.uk/auth"` -> `Some("example.co.uk")`,
/// `"https://gist.github.com/user"` -> `Some("github.com")`.
pub fn extract_etld_plus_one(input: &str) -> Option<String> {
    let parsed = parse_uri_ref(input)?;
    Some(parsed.etld_plus_one().into_owned())
}

const MAX_MATCH_TEXT_BYTES: usize = 16_384;
const MAX_MATCH_PATTERN_BYTES: usize = 2_048;

/// Linear-time DP glob matcher (`*` matches 0+ chars, `?` matches 1 char, all else literal).
fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.len() > MAX_MATCH_PATTERN_BYTES || text.len() > MAX_MATCH_TEXT_BYTES {
        return false;
    }

    fn dp_run<T: Copy>(
        pat: impl Iterator<Item = T>,
        text: &[T],
        is_star: fn(T) -> bool,
        is_q: fn(T) -> bool,
        eq_ci: fn(T, T) -> bool,
        dp: &mut [bool],
        next: &mut [bool],
    ) -> bool {
        let n = text.len();
        dp[0] = true;
        let mut prev_star = false;
        for pat_ch in pat {
            if is_star(pat_ch) {
                if prev_star {
                    continue;
                }
                prev_star = true;
                for j in 1..=n {
                    dp[j] = dp[j] || dp[j - 1];
                }
            } else {
                prev_star = false;
                next.fill(false);
                let mut any_reachable = false;
                for j in 1..=n {
                    if dp[j - 1] && (is_q(pat_ch) || eq_ci(pat_ch, text[j - 1])) {
                        next[j] = true;
                        any_reachable = true;
                    }
                }
                if !any_reachable {
                    return false;
                }
                dp.copy_from_slice(next);
            }
        }
        dp[n]
    }

    if pattern.is_ascii() && text.is_ascii() {
        let tb = text.as_bytes();
        let n = tb.len();
        if n <= 128 {
            let mut dp = [false; 129];
            let mut next = [false; 129];
            return dp_run(
                pattern.bytes(),
                tb,
                |b| b == b'*',
                |b| b == b'?',
                |a, b| a.eq_ignore_ascii_case(&b),
                &mut dp[..=n],
                &mut next[..=n],
            );
        }
        let mut dp = vec![false; n + 1];
        let mut next = vec![false; n + 1];
        return dp_run(
            pattern.bytes(),
            tb,
            |b| b == b'*',
            |b| b == b'?',
            |a, b| a.eq_ignore_ascii_case(&b),
            &mut dp,
            &mut next,
        );
    }

    let t: Vec<char> = text.chars().collect();
    let n = t.len();
    let mut dp = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    dp_run(
        pattern.chars(),
        &t,
        |c| c == '*',
        |c| c == '?',
        |a, b| a.eq_ignore_ascii_case(&b),
        &mut dp,
        &mut next,
    )
}

const MAX_REGEX_GROUP_DEPTH: usize = 16;
const MAX_REGEX_NFA_STATES: usize = 512;

#[derive(Clone)]
enum MatcherAtom {
    Any,
    Literal(char),
    Class(Vec<(char, char)>, bool),
}

impl MatcherAtom {
    fn matches(&self, c: char) -> bool {
        match self {
            Self::Any => true,
            Self::Literal(lc) => lc.eq_ignore_ascii_case(&c),
            Self::Class(ranges, neg) => {
                let hit = if c.is_ascii_alphabetic() {
                    let lo = c.to_ascii_lowercase();
                    let hi = c.to_ascii_uppercase();
                    ranges
                        .iter()
                        .any(|&(s, e)| (s <= lo && lo <= e) || (s <= hi && hi <= e))
                } else {
                    ranges.iter().any(|&(s, e)| s <= c && c <= e)
                };
                if *neg { !hit } else { hit }
            }
        }
    }
}

enum MatcherAst {
    Empty,
    StartAnchor,
    EndAnchor,
    Atom(MatcherAtom),
    Seq(Vec<MatcherAst>),
    Alt(Vec<MatcherAst>),
    ZeroOrOne(Box<MatcherAst>),
    ZeroOrMore(Box<MatcherAst>),
    OneOrMore(Box<MatcherAst>),
}

enum MatcherNfaState {
    Match,
    Nop(usize),
    StartAnchor(usize),
    EndAnchor(usize),
    Atom { atom: MatcherAtom, next: usize },
    Split(usize, usize),
}

struct MatcherRegexParser {
    chars: Vec<char>,
    pos: usize,
    depth: usize,
}

impl MatcherRegexParser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.chars.get(self.pos).copied()?;
        self.pos += 1;
        Some(ch)
    }

    fn parse_expr(&mut self) -> Option<MatcherAst> {
        let mut branches = vec![self.parse_seq()?];
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_seq()?);
        }
        if branches.len() == 1 {
            branches.pop()
        } else {
            Some(MatcherAst::Alt(branches))
        }
    }

    fn parse_seq(&mut self) -> Option<MatcherAst> {
        let mut items = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == '|' || ch == ')' {
                break;
            }
            let atom = self.parse_atom()?;
            let quantified = self.parse_quantifier(atom)?;
            items.push(quantified);
        }
        match items.len() {
            0 => Some(MatcherAst::Empty),
            1 => items.pop(),
            _ => Some(MatcherAst::Seq(items)),
        }
    }

    fn parse_atom(&mut self) -> Option<MatcherAst> {
        let ch = self.next_char()?;
        match ch {
            '^' => Some(MatcherAst::StartAnchor),
            '$' => Some(MatcherAst::EndAnchor),
            '.' => Some(MatcherAst::Atom(MatcherAtom::Any)),
            '(' => {
                if self.depth >= MAX_REGEX_GROUP_DEPTH {
                    return None;
                }
                self.depth += 1;
                if self.peek() == Some('?') {
                    self.pos += 1;
                    // Support non-capturing groups `(?:...)`; fail closed on lookarounds/unknown
                    if self.next_char() != Some(':') {
                        return None;
                    }
                }
                let inner = self.parse_expr()?;
                if self.next_char() != Some(')') {
                    return None;
                }
                self.depth -= 1;
                Some(inner)
            }
            '[' => self.parse_char_class(),
            '\\' => {
                let esc = self.next_char()?;
                let atom = match esc {
                    'd' => MatcherAtom::Class(vec![('0', '9')], false),
                    'w' => MatcherAtom::Class(
                        vec![('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')],
                        false,
                    ),
                    c if !c.is_ascii_alphanumeric() => MatcherAtom::Literal(c),
                    _ => return None,
                };
                Some(MatcherAst::Atom(atom))
            }
            '*' | '+' | '?' | ')' => None,
            other => Some(MatcherAst::Atom(MatcherAtom::Literal(other))),
        }
    }

    fn parse_char_class(&mut self) -> Option<MatcherAst> {
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut ranges: Vec<(char, char)> = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == ']' && !ranges.is_empty() {
                self.pos += 1;
                return Some(MatcherAst::Atom(MatcherAtom::Class(ranges, negated)));
            }
            if ch == '\\' && self.pos + 1 < self.chars.len() {
                let esc = self.chars[self.pos + 1];
                let is_range_start = self.pos + 3 < self.chars.len()
                    && self.chars[self.pos + 2] == '-'
                    && self.chars[self.pos + 3] != ']';
                if !is_range_start && esc == 'd' {
                    ranges.push(('0', '9'));
                    self.pos += 2;
                    continue;
                }
                if !is_range_start && esc == 'w' {
                    ranges.extend_from_slice(&[
                        ('a', 'z'),
                        ('A', 'Z'),
                        ('0', '9'),
                        ('_', '_'),
                    ]);
                    self.pos += 2;
                    continue;
                }
            }
            let ch_start = if self.peek() == Some('\\') {
                self.pos += 1;
                let esc = self.next_char()?;
                if esc.is_ascii_alphanumeric() {
                    return None;
                }
                esc
            } else {
                self.next_char()?
            };
            if self.peek() == Some('-') && self.chars.get(self.pos + 1) != Some(&']') {
                self.pos += 1;
                let ch_end = if self.peek() == Some('\\') {
                    self.pos += 1;
                    let esc = self.next_char()?;
                    if esc.is_ascii_alphanumeric() {
                        return None;
                    }
                    esc
                } else {
                    self.next_char()?
                };
                if ch_start > ch_end {
                    return None;
                }
                ranges.push((ch_start, ch_end));
            } else {
                ranges.push((ch_start, ch_start));
            }
        }
        None
    }

    fn parse_quantifier(&mut self, atom: MatcherAst) -> Option<MatcherAst> {
        let is_anchor = matches!(atom, MatcherAst::StartAnchor | MatcherAst::EndAnchor);
        match self.peek() {
            Some(q @ ('*' | '+' | '?')) => {
                if is_anchor {
                    return None;
                }
                self.pos += 1;
                // Accept optional lazy modifier (`*?`, `+?`, `??`)
                if self.peek() == Some('?') {
                    self.pos += 1;
                }
                let boxed = Box::new(atom);
                Some(match q {
                    '*' => MatcherAst::ZeroOrMore(boxed),
                    '+' => MatcherAst::OneOrMore(boxed),
                    _ => MatcherAst::ZeroOrOne(boxed),
                })
            }
            _ => Some(atom),
        }
    }
}

fn compile_matcher_ast(
    ast: &MatcherAst,
    states: &mut Vec<MatcherNfaState>,
    next_target: usize,
) -> Option<usize> {
    if states.len() >= MAX_REGEX_NFA_STATES {
        return None;
    }
    match ast {
        MatcherAst::Empty => Some(next_target),
        MatcherAst::StartAnchor => {
            let idx = states.len();
            states.push(MatcherNfaState::StartAnchor(next_target));
            Some(idx)
        }
        MatcherAst::EndAnchor => {
            let idx = states.len();
            states.push(MatcherNfaState::EndAnchor(next_target));
            Some(idx)
        }
        MatcherAst::Atom(atom) => {
            let idx = states.len();
            states.push(MatcherNfaState::Atom {
                atom: atom.clone(),
                next: next_target,
            });
            Some(idx)
        }
        MatcherAst::Seq(items) => {
            let mut cur_next = next_target;
            for item in items.iter().rev() {
                cur_next = compile_matcher_ast(item, states, cur_next)?;
            }
            Some(cur_next)
        }
        MatcherAst::Alt(branches) => {
            let mut entries = Vec::with_capacity(branches.len());
            for branch in branches {
                entries.push(compile_matcher_ast(branch, states, next_target)?);
            }
            let mut acc = entries.pop()?;
            while let Some(prev) = entries.pop() {
                if states.len() >= MAX_REGEX_NFA_STATES {
                    return None;
                }
                let split_idx = states.len();
                states.push(MatcherNfaState::Split(prev, acc));
                acc = split_idx;
            }
            Some(acc)
        }
        MatcherAst::ZeroOrOne(inner) => {
            let inner_entry = compile_matcher_ast(inner, states, next_target)?;
            if states.len() >= MAX_REGEX_NFA_STATES {
                return None;
            }
            let split_idx = states.len();
            states.push(MatcherNfaState::Split(inner_entry, next_target));
            Some(split_idx)
        }
        MatcherAst::ZeroOrMore(inner) => {
            let split_idx = states.len();
            states.push(MatcherNfaState::Nop(0));
            let inner_entry = compile_matcher_ast(inner, states, split_idx)?;
            states[split_idx] = MatcherNfaState::Split(inner_entry, next_target);
            Some(split_idx)
        }
        MatcherAst::OneOrMore(inner) => {
            let split_idx = states.len();
            states.push(MatcherNfaState::Nop(0));
            let inner_entry = compile_matcher_ast(inner, states, split_idx)?;
            states[split_idx] = MatcherNfaState::Split(inner_entry, next_target);
            Some(inner_entry)
        }
    }
}

/// Precompiled bounded linear-time Thompson NFA state table.
struct CompiledMatcherNfa {
    states: Vec<MatcherNfaState>,
    start_state: usize,
}

impl CompiledMatcherNfa {
    fn compile(pattern: &str) -> Option<Self> {
        if pattern.len() > MAX_MATCH_PATTERN_BYTES {
            return None;
        }
        let mut parser = MatcherRegexParser {
            chars: pattern.chars().collect(),
            pos: 0,
            depth: 0,
        };
        let ast = parser.parse_expr()?;
        if parser.pos != parser.chars.len() {
            return None;
        }

        let mut states = Vec::with_capacity(64);
        states.push(MatcherNfaState::Match);
        let start_state = compile_matcher_ast(&ast, &mut states, 0)?;
        Some(Self {
            states,
            start_state,
        })
    }

    fn is_match(&self, text: &str) -> bool {
        if text.len() > MAX_MATCH_TEXT_BYTES {
            return false;
        }
        let t: Vec<char> = text.chars().collect();
        let n = t.len();
        let num_states = self.states.len();
        let mut current = vec![false; num_states];
        let mut next = vec![false; num_states];
        let mut stack = Vec::with_capacity(num_states);

        let add_epsilon_closure = |seed: usize,
                                   pos: usize,
                                   end_len: usize,
                                   states: &[MatcherNfaState],
                                   active: &mut [bool],
                                   stack: &mut Vec<usize>| {
            if !active[seed] {
                active[seed] = true;
                stack.push(seed);
            }
            while let Some(s) = stack.pop() {
                match states[s] {
                    MatcherNfaState::Nop(target) => {
                        if !active[target] {
                            active[target] = true;
                            stack.push(target);
                        }
                    }
                    MatcherNfaState::StartAnchor(target) if pos == 0 => {
                        if !active[target] {
                            active[target] = true;
                            stack.push(target);
                        }
                    }
                    MatcherNfaState::EndAnchor(target) if pos == end_len => {
                        if !active[target] {
                            active[target] = true;
                            stack.push(target);
                        }
                    }
                    MatcherNfaState::Split(a, b) => {
                        if !active[a] {
                            active[a] = true;
                            stack.push(a);
                        }
                        if !active[b] {
                            active[b] = true;
                            stack.push(b);
                        }
                    }
                    _ => {}
                }
            }
        };

        // Unanchored substring matching: seed `start_state` at every input position `0..=n`
        // (`StartAnchor` naturally restricts anchored patterns to `pos == 0`).
        for (pos, &ch) in t.iter().enumerate() {
            add_epsilon_closure(self.start_state, pos, n, &self.states, &mut current, &mut stack);
            if current[0] {
                return true;
            }
            next.fill(false);
            for (idx, &is_active) in current.iter().enumerate() {
                if !is_active {
                    continue;
                }
                if let MatcherNfaState::Atom { ref atom, next: target } = self.states[idx] {
                    if atom.matches(ch) {
                        add_epsilon_closure(target, pos + 1, n, &self.states, &mut next, &mut stack);
                    }
                }
            }
            std::mem::swap(&mut current, &mut next);
        }
        add_epsilon_closure(self.start_state, n, n, &self.states, &mut current, &mut stack);

        current[0]
    }
}

/// Bounded linear-time Thompson NFA regex matcher supporting `^`, `$`, `.`, `.*`, `.+`, `?`,
/// escapes (`\.`, `\*`, `\d`, `\w`), character classes `[a-z0-9]`, nested groups `(...)`/`(?:...)`,
/// alternation `|`, and group quantifiers `(group)*` / `(group)+` / `(group)?`.
/// Fails closed (`false`) on malformed/unsupported syntax or state budget exhaustion.
fn simple_regex_match(pattern: &str, text: &str) -> bool {
    if text.len() > MAX_MATCH_TEXT_BYTES {
        return false;
    }
    CompiledMatcherNfa::compile(pattern).is_some_and(|nfa| nfa.is_match(text))
}

fn contains_non_ipv6_bracket(pattern: &str) -> bool {
    let mut rest = pattern;
    while let Some(open) = rest.find('[') {
        let before = &rest[..open];
        let after_open = &rest[open + 1..];
        if before.ends_with("://") {
            if let Some(close) = after_open.find(']') {
                let candidate = &after_open[..close];
                if candidate.parse::<std::net::Ipv6Addr>().is_ok() {
                    rest = &after_open[close + 1..];
                    continue;
                }
            }
        }
        return true;
    }
    false
}

fn is_regex_like(pattern: &str) -> bool {
    pattern.starts_with('^')
        || pattern.ends_with('$')
        || pattern.contains("\\.")
        || pattern.contains(".*")
        || pattern.contains(".+")
        || contains_non_ipv6_bracket(pattern)
        || pattern.contains('(')
        || pattern.contains("\\d")
        || pattern.contains("\\w")
}

fn is_web_scheme_compatible_ref(stored: &ParsedUriRef<'_>, target: &ParsedUriRef<'_>) -> bool {
    let stored_scheme = match stored.scheme.as_deref() {
        Some("https") | None => "https",
        Some("http") => "http",
        _ => return false,
    };
    let target_scheme = match target.scheme.as_deref() {
        Some("https") => "https",
        Some("http") => "http",
        _ => return false,
    };
    // Never downgrade an HTTPS-stored credential to an insecure HTTP target URL
    !(stored_scheme == "https" && target_scheme == "http")
}

fn matches_uri_rule_with_parsed_target(
    stored_uri: &str,
    rule: UriMatchRule,
    target_trimmed: &str,
    target_parsed: Option<&ParsedUriRef<'_>>,
    target_etld: Option<&str>,
) -> bool {
    if rule == UriMatchRule::Never {
        return false;
    }
    if rule == UriMatchRule::GlobRegex {
        let pat = stored_uri.trim();
        if pat.is_empty() || target_trimmed.is_empty() {
            return false;
        }
        let Some(target) = target_parsed else {
            return false;
        };
        let target_scheme = match target.scheme.as_deref() {
            Some("https") => "https",
            Some("http") => "http",
            _ => return false,
        };
        let pat_body = pat.strip_prefix('^').unwrap_or(pat);
        let pat_allows_http = crate::util::starts_with_ascii_ci(pat_body, "http://")
            || crate::util::starts_with_ascii_ci(pat_body, "https?://")
            || crate::util::starts_with_ascii_ci(pat_body, "http(s)?://");
        if target_scheme == "http" && !pat_allows_http && !target.is_secure {
            return false;
        }
        return if is_regex_like(pat) {
            simple_regex_match(pat, target_trimmed)
        } else {
            glob_match(pat, target_trimmed)
        };
    }

    let (Some(stored), Some(target)) = (parse_uri_ref(stored_uri), target_parsed) else {
        return false;
    };

    match rule {
        UriMatchRule::Never | UriMatchRule::GlobRegex => false,
        UriMatchRule::BaseDomain => {
            if !is_web_scheme_compatible_ref(&stored, target) {
                return false;
            }
            let stored_etld = stored.etld_plus_one();
            match target_etld {
                Some(t_etld) => stored_etld.as_ref() == t_etld,
                None => stored_etld.as_ref() == target.etld_plus_one().as_ref(),
            }
        }
        UriMatchRule::Host => {
            is_web_scheme_compatible_ref(&stored, target)
                && stored.host == target.host
                && stored.effective_port() == target.effective_port()
        }
        UriMatchRule::StartsWith => {
            if !is_web_scheme_compatible_ref(&stored, target)
                || stored.host != target.host
                || stored.effective_port() != target.effective_port()
            {
                return false;
            }
            let s_path = stored.path_and_query.as_ref();
            let t_path = target.path_and_query.as_ref();
            if s_path.is_empty() || s_path == "/" {
                return true;
            }
            if t_path == s_path {
                return true;
            }
            if let Some(rest) = t_path.strip_prefix(s_path) {
                s_path.ends_with('/') || matches!(rest.as_bytes().first(), Some(b'/' | b'?' | b'#'))
            } else {
                false
            }
        }
        UriMatchRule::Exact => {
            is_web_scheme_compatible_ref(&stored, target)
                && stored.host == target.host
                && stored.effective_port() == target.effective_port()
                && stored.path_and_query.trim_end_matches('/')
                    == target.path_and_query.trim_end_matches('/')
        }
    }
}

/// Evaluates whether `target_uri` matches `stored_uri` under `rule`.
pub fn matches_uri_rule(stored_uri: &str, rule: UriMatchRule, target_uri: &str) -> bool {
    if rule == UriMatchRule::Never {
        return false;
    }
    let target_trimmed = target_uri.trim();
    let target_parsed = parse_uri_ref(target_trimmed);
    matches_uri_rule_with_parsed_target(
        stored_uri,
        rule,
        target_trimmed,
        target_parsed.as_ref(),
        None,
    )
}

fn cmp_ignore_case(a: &str, b: &str) -> Ordering {
    if a.is_ascii() && b.is_ascii() {
        for (&ab, &bb) in a.as_bytes().iter().zip(b.as_bytes()) {
            let ord = ab.to_ascii_lowercase().cmp(&bb.to_ascii_lowercase());
            if ord != Ordering::Equal {
                return ord;
            }
        }
        return a.len().cmp(&b.len());
    }
    let mut ai = a.chars().flat_map(char::to_lowercase);
    let mut bi = b.chars().flat_map(char::to_lowercase);
    loop {
        match (ai.next(), bi.next()) {
            (Some(ac), Some(bc)) => {
                let ord = ac.cmp(&bc);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, None) => return Ordering::Equal,
        }
    }
}

/// Autofill match result pairing a vault item with the matched URI entry and specificity score.
#[derive(Debug, Clone)]
pub struct UriMatchResult<'a> {
    pub item: &'a VaultItem,
    pub matched_uri: String,
    pub match_rule: UriMatchRule,
    pub score: u16,
}

#[inline]
fn evaluate_login_item_for_uri<'a>(
    item: &'a VaultItem,
    item_idx: usize,
    target_trimmed: &str,
    target_parsed: Option<&ParsedUriRef<'_>>,
    target_etld_str: Option<&str>,
    compiled_nfas: Option<&HashMap<(usize, usize), Option<CompiledMatcherNfa>>>,
) -> Option<UriMatchResult<'a>> {
    if item.is_trashed() {
        return None;
    }
    let VaultItemKind::Login(ref login) = item.kind else {
        return None;
    };

    let mut best: Option<(&str, UriMatchRule, u16)> = None;
    for (entry_idx, entry) in login.uris.iter().enumerate() {
        let matched = if entry.match_rule == UriMatchRule::GlobRegex {
            let pat = entry.uri.trim();
            if pat.is_empty() || target_trimmed.is_empty() {
                false
            } else if is_regex_like(pat) {
                match compiled_nfas.and_then(|map| map.get(&(item_idx, entry_idx))) {
                    Some(Some(nfa)) => nfa.is_match(target_trimmed),
                    Some(None) => false,
                    None => simple_regex_match(pat, target_trimmed),
                }
            } else {
                glob_match(pat, target_trimmed)
            }
        } else {
            matches_uri_rule_with_parsed_target(
                &entry.uri,
                entry.match_rule,
                target_trimmed,
                target_parsed,
                target_etld_str,
            )
        };
        if matched {
            let mut score = u16::from(entry.match_rule.specificity_score());
            if item.favorite {
                score += 10;
            }
            if best.as_ref().map(|b| score > b.2).unwrap_or(true) {
                best = Some((entry.uri.as_str(), entry.match_rule, score));
            }
        }
    }

    best.map(|(matched_uri, match_rule, score)| UriMatchResult {
        item,
        matched_uri: matched_uri.to_string(),
        match_rule,
        score,
    })
}

fn sort_uri_match_results(results: &mut [UriMatchResult<'_>]) {
    results.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| cmp_ignore_case(&a.item.name, &b.item.name))
    });
}

/// Matches all active (non-trashed) `Login` items against `target_uri` across all their URIs,
/// sorted by match specificity descending (with favorites boosted).
pub fn match_items_for_uri<'a>(
    items: &'a [VaultItem],
    target_uri: &str,
) -> Vec<UriMatchResult<'a>> {
    let target_trimmed = target_uri.trim();
    let target_parsed = parse_uri_ref(target_trimmed);
    let target_etld = target_parsed.as_ref().map(|t| t.etld_plus_one());
    let target_etld_str = target_etld.as_deref();

    let mut results = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        if let Some(matched) = evaluate_login_item_for_uri(
            item,
            idx,
            target_trimmed,
            target_parsed.as_ref(),
            target_etld_str,
            None,
        ) {
            results.push(matched);
        }
    }

    sort_uri_match_results(&mut results);
    results
}

// --- Levenshtein Distance, RFC 3492 Punycode Decoder & Anti-Phishing Engine ---

fn levenshtein_dp<'a, T: PartialEq>(
    a: &[T],
    b: &[T],
    mut prev: &'a mut [usize],
    mut curr: &'a mut [usize],
) -> usize {
    let (m, n) = (a.len(), b.len());
    for (j, slot) in prev[..=n].iter_mut().enumerate() {
        *slot = j;
    }
    for i in 1..=m {
        curr[0] = i;
        let ai = &a[i - 1];
        for j in 1..=n {
            let cost = usize::from(ai != &b[j - 1]);
            curr[j] = (prev[j] + 1)
                .min(curr[j - 1] + 1)
                .min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}

fn levenshtein_slice<T: PartialEq>(a: &[T], b: &[T]) -> usize {
    let (m, n) = (a.len(), b.len());
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }
    if n <= 64 {
        let mut prev = [0usize; 65];
        let mut curr = [0usize; 65];
        return levenshtein_dp(a, b, &mut prev[..=n], &mut curr[..=n]);
    }

    let mut prev = vec![0usize; n + 1];
    let mut curr = vec![0usize; n + 1];
    levenshtein_dp(a, b, &mut prev, &mut curr)
}

/// Computes exact Unicode character-level Levenshtein edit distance between `a` and `b`.
pub fn levenshtein_distance(a: &str, b: &str) -> usize {
    if a.is_ascii() && b.is_ascii() {
        return levenshtein_slice(a.as_bytes(), b.as_bytes());
    }
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    levenshtein_slice(&ac, &bc)
}

fn levenshtein_bounded_dp<'a, T: PartialEq>(
    a: &[T],
    b: &[T],
    max_dist: usize,
    mut prev: &'a mut [usize],
    mut curr: &'a mut [usize],
) -> Option<usize> {
    let (m, n) = (a.len(), b.len());
    let inf = max_dist + 1;
    for (j, slot) in prev[..=max_dist.min(n)].iter_mut().enumerate() {
        *slot = j;
    }
    for i in 1..=m {
        let j_min = i.saturating_sub(max_dist).max(1);
        let j_max = (i + max_dist).min(n);
        if i + max_dist <= n {
            prev[j_max] = inf;
        }
        curr[j_min - 1] = if j_min == 1 { i } else { inf };
        let ai = &a[i - 1];
        let mut row_min = inf;
        for j in j_min..=j_max {
            let cost = usize::from(ai != &b[j - 1]);
            let v = (prev[j] + 1)
                .min(curr[j - 1] + 1)
                .min(prev[j - 1] + cost);
            curr[j] = v;
            if v < row_min {
                row_min = v;
            }
        }
        if row_min > max_dist {
            return None;
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    (prev[n] <= max_dist).then_some(prev[n])
}

fn levenshtein_bounded_slice<T: PartialEq>(a: &[T], b: &[T], max_dist: usize) -> Option<usize> {
    let (a, b) = if a.len() < b.len() { (b, a) } else { (a, b) };
    let (m, n) = (a.len(), b.len());
    if m - n > max_dist {
        return None;
    }
    if n == 0 {
        return Some(m);
    }
    if max_dist == 0 {
        return (a == b).then_some(0);
    }
    if max_dist >= m {
        return Some(levenshtein_slice(a, b));
    }

    let inf = max_dist + 1;
    if n <= 64 {
        let mut buf_a = [inf; 65];
        let mut buf_b = [inf; 65];
        return levenshtein_bounded_dp(a, b, max_dist, &mut buf_a[..=n], &mut buf_b[..=n]);
    }

    let mut prev = vec![inf; n + 1];
    let mut curr = vec![inf; n + 1];
    levenshtein_bounded_dp(a, b, max_dist, &mut prev, &mut curr)
}

/// Computes bounded Unicode character-level Levenshtein distance using Ukkonen's banded DP
/// (band width `2 * max_dist + 1` with early exit when row minimum exceeds `max_dist`).
/// Returns `Some(d)` iff `levenshtein_distance(a, b) == d <= max_dist`, otherwise `None`.
pub(crate) fn levenshtein_bounded(a: &str, b: &str, max_dist: usize) -> Option<usize> {
    if max_dist == 0 {
        return (a == b).then_some(0);
    }
    if a.is_ascii() && b.is_ascii() {
        return levenshtein_bounded_slice(a.as_bytes(), b.as_bytes(), max_dist);
    }
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    levenshtein_bounded_slice(&ac, &bc, max_dist)
}

/// Pure-Rust RFC 3492 Punycode decoder for a single DNS label (e.g. `"xn--pple-43d"` -> `"аpple"`).
pub fn decode_punycode_label(label: &str) -> Option<String> {
    let raw = label.as_bytes();
    if raw.len() < 4 || !raw[..4].eq_ignore_ascii_case(b"xn--") {
        return None;
    }
    let encoded = &label[4..];
    if encoded.is_empty() || encoded.len() > 255 {
        return None;
    }

    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;

    let adapt = |mut delta: u32, num_points: u32, first_time: bool| -> Option<u32> {
        delta = if first_time { delta / DAMP } else { delta / 2 };
        delta = delta.checked_add(delta / num_points)?;
        let mut k = 0u32;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k = k.checked_add(BASE)?;
        }
        let numer = (BASE - TMIN + 1).checked_mul(delta)?;
        let denom = delta.checked_add(SKEW)?;
        k.checked_add(numer / denom)
    };

    let mut output: Vec<char> = Vec::new();
    let (basic_part, delta_part) = match encoded.rfind('-') {
        Some(pos) => (&encoded[..pos], &encoded[pos + 1..]),
        None => ("", encoded),
    };
    if delta_part.is_empty() {
        return None;
    }
    for ch in basic_part.chars() {
        if !ch.is_ascii() || ch.is_ascii_control() {
            return None;
        }
        output.push(ch.to_ascii_lowercase());
    }

    let mut n: u32 = 128;
    let mut i: u32 = 0;
    let mut bias: u32 = 72;
    let bytes = delta_part.as_bytes();
    let mut idx = 0usize;

    while idx < bytes.len() {
        let old_i = i;
        let mut w: u32 = 1;
        let mut k: u32 = BASE;
        loop {
            if idx >= bytes.len() {
                return None;
            }
            let b = bytes[idx].to_ascii_lowercase();
            idx += 1;
            let digit: u32 = match b {
                b'a'..=b'z' => u32::from(b - b'a'),
                b'0'..=b'9' => u32::from(b - b'0') + 26,
                _ => return None,
            };
            i = i.checked_add(digit.checked_mul(w)?)?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias.saturating_add(TMAX) {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k = k.checked_add(BASE)?;
        }
        let out_len = u32::try_from(output.len().checked_add(1)?).ok()?;
        bias = adapt(i.checked_sub(old_i)?, out_len, old_i == 0)?;
        n = n.checked_add(i / out_len)?;
        i %= out_len;
        let ch = char::from_u32(n)?;
        output.insert(i as usize, ch);
        i = i.checked_add(1)?;
    }

    Some(output.into_iter().collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CharScript {
    Latin,
    Cyrillic,
    Greek,
    Other,
}

fn classify_letter_script(ch: char) -> Option<CharScript> {
    if !ch.is_alphabetic() {
        return None;
    }
    let cp = ch as u32;
    if (0x0041..=0x024F).contains(&cp) || (0x1E00..=0x1EFF).contains(&cp) {
        Some(CharScript::Latin)
    } else if (0x0400..=0x052F).contains(&cp) {
        Some(CharScript::Cyrillic)
    } else if (0x0370..=0x03FF).contains(&cp) || (0x1F00..=0x1FFF).contains(&cp) {
        Some(CharScript::Greek)
    } else {
        Some(CharScript::Other)
    }
}

/// Writes a confusable ASCII skeleton into reusable buffer `out`, folding `"rn" -> "m"`
/// and `"vv" -> "w"` in a single pass without intermediate allocations.
pub(crate) fn confusable_skeleton_into(domain: &str, out: &mut String) {
    out.clear();
    let mut pending: Option<char> = None;
    for ch in domain.chars() {
        let lower = if ch.is_ascii() {
            ch.to_ascii_lowercase()
        } else {
            ch.to_lowercase().next().unwrap_or(ch)
        };
        let ascii = match lower {
            // Cyrillic lookalikes
            'а' | 'ӓ' => 'a',
            'в' => 'b',
            'с' | 'ҫ' => 'c',
            'ԁ' => 'd',
            'е' | 'ё' | 'є' => 'e',
            'ɡ' => 'g',
            'һ' | 'н' => 'h',
            'і' | 'ї' | 'ӏ' => 'i',
            'ј' => 'j',
            'к' | 'қ' => 'k',
            'м' => 'm',
            'о' | 'ө' => 'o',
            'р' => 'p',
            'ԛ' => 'q',
            'ѕ' => 's',
            'т' => 't',
            'у' | 'ү' => 'y',
            'ѵ' => 'v',
            'ԝ' => 'w',
            'х' => 'x',
            // Greek lookalikes
            'α' => 'a',
            'β' => 'b',
            'ε' => 'e',
            'ι' => 'i',
            'κ' => 'k',
            'ν' => 'v',
            'ο' => 'o',
            'ρ' => 'p',
            'τ' => 't',
            'υ' => 'u',
            'χ' => 'x',
            // Latin extended lookalikes
            'ı' | 'ł' => 'l',
            'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'í' | 'ì' | 'î' | 'ï' => 'i',
            'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'ø' => 'o',
            'ú' | 'ù' | 'û' | 'ü' => 'u',
            'ñ' => 'n',
            'ç' => 'c',
            // Visual digit lookalikes
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '5' => 's',
            other => other,
        };
        match (pending, ascii) {
            (Some('r'), 'n') => {
                out.push('m');
                pending = None;
            }
            (Some('v'), 'v') => {
                out.push('w');
                pending = None;
            }
            (Some(p), 'r') => {
                out.push(p);
                pending = Some('r');
            }
            (Some(p), 'v') => {
                out.push(p);
                pending = Some('v');
            }
            (Some(p), other) => {
                out.push(p);
                out.push(other);
                pending = None;
            }
            (None, 'r') => pending = Some('r'),
            (None, 'v') => pending = Some('v'),
            (None, other) => out.push(other),
        }
    }
    if let Some(p) = pending {
        out.push(p);
    }
}

/// Computes a confusable ASCII skeleton for homograph and visual lookalike comparison.
pub fn confusable_skeleton(domain: &str) -> String {
    let mut mapped = String::with_capacity(domain.len());
    confusable_skeleton_into(domain, &mut mapped);
    mapped
}

/// Specific anti-phishing risk signal detected on a candidate URL/domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PhishingRiskKind {
    PunycodeIdn { decoded_domain: String },
    MixedScriptHomograph { label: String },
    ConfusableSkeletonMatch { legitimate_domain: String },
    Typosquatting { legitimate_domain: String, distance: usize },
    InsecureHttp,
}

/// Aggregated anti-phishing assessment for a candidate URL before autofill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhishingAssessment {
    pub candidate_host: String,
    pub decoded_unicode_host: String,
    pub normalized_skeleton: String,
    pub is_suspicious: bool,
    pub risk_score: u8,
    pub risks: Vec<PhishingRiskKind>,
}

/// Evaluates `candidate_uri` for IDN Punycode homographs, mixed-script attacks, visual skeleton
/// spoofing, Levenshtein typosquatting against `known_vault_domains`, and insecure HTTP.
pub fn assess_phishing_risk(
    candidate_uri: &str,
    known_vault_domains: &[String],
) -> PhishingAssessment {
    assess_phishing_risk_refs(
        candidate_uri,
        known_vault_domains.iter().map(String::as_str),
    )
}

#[inline]
fn char_len(s: &str) -> usize {
    if s.is_ascii() {
        s.len()
    } else {
        s.chars().count()
    }
}

/// Computes a 64-bit ASCII character-presence bitmask for O(1) Levenshtein lower-bound filtering.
/// Only used when both compared strings are ASCII.
#[inline]
fn ascii_char_mask(s: &str) -> u64 {
    let mut mask = 0u64;
    for &b in s.as_bytes() {
        let bit = match b {
            b'a'..=b'z' => u32::from(b - b'a'),
            b'0'..=b'9' => 26 + u32::from(b - b'0'),
            b'-' => 36,
            b'.' => 37,
            _ => 38,
        };
        mask |= 1u64 << bit;
    }
    mask
}

#[inline]
fn ascii_mask_lower_bound(a: u64, b: u64) -> usize {
    let only_a = (a & !b).count_ones() as usize;
    let only_b = (b & !a).count_ones() as usize;
    only_a.max(only_b)
}

struct CandidatePhishingContext<'a> {
    parsed: ParsedUriRef<'a>,
    decoded_unicode_host: String,
    risks: Vec<PhishingRiskKind>,
    risk_score: u8,
}

fn prepare_candidate_phishing(
    candidate_uri: &str,
) -> Result<CandidatePhishingContext<'_>, PhishingAssessment> {
    let Some(parsed) = parse_uri_ref(candidate_uri) else {
        return Err(PhishingAssessment {
            candidate_host: candidate_uri.to_string(),
            decoded_unicode_host: candidate_uri.to_string(),
            normalized_skeleton: String::new(),
            is_suspicious: true,
            risk_score: 50,
            risks: Vec::new(),
        });
    };

    let mut risks = Vec::new();
    let mut risk_score: u8 = 0;

    if !parsed.is_secure {
        risks.push(PhishingRiskKind::InsecureHttp);
        risk_score = risk_score.saturating_add(25);
    }

    // Decode Punycode labels and check for mixed scripts using a 4-bit script mask (0 alloc per label)
    let mut has_punycode = false;
    let mut decoded_buf_started = false;
    let mut decoded_host_buf = String::new();
    for (idx, label) in parsed.host.split('.').enumerate() {
        let decoded: Cow<'_, str> = if label.starts_with("xn--") {
            has_punycode = true;
            match decode_punycode_label(label) {
                Some(d) => Cow::Owned(d),
                None => Cow::Borrowed(label),
            }
        } else {
            Cow::Borrowed(label)
        };

        let mut script_mask: u8 = 0;
        for ch in decoded.chars() {
            if let Some(script) = classify_letter_script(ch) {
                script_mask |= match script {
                    CharScript::Latin => 1 << 0,
                    CharScript::Cyrillic => 1 << 1,
                    CharScript::Greek => 1 << 2,
                    CharScript::Other => 1 << 3,
                };
            }
        }
        if script_mask.count_ones() > 1 {
            risks.push(PhishingRiskKind::MixedScriptHomograph {
                label: decoded.as_ref().to_string(),
            });
            risk_score = risk_score.saturating_add(65);
        }

        if has_punycode {
            if !decoded_buf_started {
                decoded_buf_started = true;
                decoded_host_buf.reserve(parsed.host.len() + decoded.len());
                if idx > 0 {
                    // Backfill already-seen ASCII prefix labels before this punycode label
                    let prefix_len = parsed
                        .host
                        .split('.')
                        .take(idx)
                        .map(|l| l.len() + 1)
                        .sum::<usize>();
                    decoded_host_buf.push_str(&parsed.host[..prefix_len]);
                }
            } else {
                decoded_host_buf.push('.');
            }
            decoded_host_buf.push_str(&decoded);
        }
    }

    let decoded_unicode_host = if has_punycode {
        risks.push(PhishingRiskKind::PunycodeIdn {
            decoded_domain: decoded_host_buf.clone(),
        });
        risk_score = risk_score.saturating_add(30);
        decoded_host_buf
    } else {
        parsed.host.as_ref().to_string()
    };

    Ok(CandidatePhishingContext {
        parsed,
        decoded_unicode_host,
        risks,
        risk_score,
    })
}

#[inline]
fn max_typo_distance_for_label_len(label_chars: usize) -> usize {
    if label_chars >= 6 {
        2
    } else if label_chars >= 4 {
        1
    } else {
        0
    }
}

#[inline]
fn combine_typo_distances(full_dist: usize, label_dist: usize) -> usize {
    if label_dist == 0 {
        // Exact brand label on a different TLD (e.g. paypal.cm or github.evil):
        // never let label_dist == 0 mask TLD spoofing.
        full_dist.min(1)
    } else {
        full_dist.min(label_dist)
    }
}

fn finalize_phishing_assessment(
    ctx: CandidatePhishingContext<'_>,
    cand_skeleton: String,
) -> PhishingAssessment {
    let capped_score = ctx.risk_score.min(100);
    PhishingAssessment {
        candidate_host: ctx.parsed.host.into_owned(),
        decoded_unicode_host: ctx.decoded_unicode_host,
        normalized_skeleton: cand_skeleton,
        is_suspicious: !ctx.risks.is_empty(),
        risk_score: capped_score,
        risks: ctx.risks,
    }
}

/// Zero-copy iterator variant of [`assess_phishing_risk`] avoiding `Vec<String>` cloning at callers.
pub(crate) fn assess_phishing_risk_refs<'a>(
    candidate_uri: &str,
    known_vault_domains: impl IntoIterator<Item = &'a str>,
) -> PhishingAssessment {
    let mut ctx = match prepare_candidate_phishing(candidate_uri) {
        Ok(c) => c,
        Err(early) => return early,
    };

    let parsed_etld = ctx.parsed.etld_plus_one();
    let decoded_etld = compute_etld_plus_one_cow(&ctx.decoded_unicode_host, ctx.parsed.is_ip);
    let cand_skeleton = confusable_skeleton(decoded_etld.as_ref());
    let cand_label = decoded_etld.split('.').next().unwrap_or(decoded_etld.as_ref());
    let cand_etld_chars = char_len(decoded_etld.as_ref());
    let cand_label_chars = char_len(cand_label);

    // Compare against known vault domains with O(1) dedup via HashSet<Cow<'a, str>>
    let mut seen_known: HashSet<Cow<'a, str>> = HashSet::new();
    let mut known_skeleton_buf = String::new();
    for raw_known in known_vault_domains {
        let Some(known_parsed) = parse_uri_ref(raw_known) else {
            continue;
        };
        let known_etld = known_parsed.into_etld_plus_one();
        if seen_known.contains(known_etld.as_ref()) {
            continue;
        }
        let known_etld_str = known_etld.as_ref();

        // Exact same eTLD+1 is legitimate (not phishing)
        if parsed_etld.as_ref() != known_etld_str && decoded_etld.as_ref() != known_etld_str {
            confusable_skeleton_into(known_etld_str, &mut known_skeleton_buf);
            if !cand_skeleton.is_empty() && cand_skeleton == known_skeleton_buf {
                ctx.risks.push(PhishingRiskKind::ConfusableSkeletonMatch {
                    legitimate_domain: known_etld_str.to_owned(),
                });
                ctx.risk_score = ctx.risk_score.saturating_add(80);
            } else {
                // Check Levenshtein typosquatting on the registrable label (before TLD) and full eTLD+1
                let known_label = known_etld_str.split('.').next().unwrap_or(known_etld_str);
                let known_label_chars = char_len(known_label);
                let max_typo_dist = max_typo_distance_for_label_len(known_label_chars);
                if max_typo_dist > 0 {
                    let known_etld_chars = char_len(known_etld_str);
                    let full_dist = if cand_etld_chars.abs_diff(known_etld_chars) > max_typo_dist {
                        usize::MAX
                    } else {
                        levenshtein_bounded(decoded_etld.as_ref(), known_etld_str, max_typo_dist)
                            .unwrap_or(usize::MAX)
                    };
                    let label_dist = if cand_label_chars.abs_diff(known_label_chars) > max_typo_dist {
                        usize::MAX
                    } else {
                        levenshtein_bounded(cand_label, known_label, max_typo_dist)
                            .unwrap_or(usize::MAX)
                    };
                    let best_dist = combine_typo_distances(full_dist, label_dist);
                    if best_dist > 0 && best_dist <= max_typo_dist {
                        ctx.risks.push(PhishingRiskKind::Typosquatting {
                            legitimate_domain: known_etld_str.to_owned(),
                            distance: best_dist,
                        });
                        ctx.risk_score =
                            ctx.risk_score.saturating_add(if best_dist == 1 { 60 } else { 40 });
                    }
                }
            }
        }

        seen_known.insert(known_etld);
    }

    finalize_phishing_assessment(ctx, cand_skeleton)
}

// --- Cached Non-Secret Vault Domain & Anti-Phishing Index ---

const SMALL_LEN_BUCKET_MAX: usize = 64;

#[derive(Default)]
struct LengthBuckets {
    small: Vec<Vec<usize>>,
    overflow: HashMap<usize, Vec<usize>>,
}

impl LengthBuckets {
    fn push(&mut self, len: usize, idx: usize) {
        if len <= SMALL_LEN_BUCKET_MAX {
            if self.small.len() <= len {
                self.small.resize_with(len + 1, Vec::new);
            }
            self.small[len].push(idx);
        } else {
            self.overflow.entry(len).or_default().push(idx);
        }
    }

    #[inline]
    fn get(&self, len: usize) -> &[usize] {
        if len <= SMALL_LEN_BUCKET_MAX {
            self.small.get(len).map(Vec::as_slice).unwrap_or(&[])
        } else {
            self.overflow.get(&len).map(Vec::as_slice).unwrap_or(&[])
        }
    }
}

struct IndexedKnownDomain {
    etld_plus_one: String,
    label_len_bytes: usize,
    etld_char_len: usize,
    label_char_len: usize,
    max_typo_dist: u8,
    etld_ascii: bool,
    label_ascii: bool,
    etld_mask: u64,
    label_mask: u64,
    skeleton: String,
}

impl IndexedKnownDomain {
    #[inline]
    fn label(&self) -> &str {
        &self.etld_plus_one[..self.label_len_bytes]
    }
}

/// Cached non-secret domain routing and anti-phishing index for an unlocked vault.
///
/// Stores ONLY public URI/domain routing metadata (`eTLD+1`, length buckets, confusable skeletons,
/// and item indices) — never usernames, passwords, TOTP seeds, notes, or cryptographic keys.
pub(crate) struct VaultDomainIndex {
    login_items_by_etld: HashMap<String, Vec<usize>>,
    glob_regex_items: Vec<usize>,
    compiled_nfas: HashMap<(usize, usize), Option<CompiledMatcherNfa>>,
    known_domains: Vec<IndexedKnownDomain>,
    skeleton_index: HashMap<String, Vec<usize>>,
    by_etld_len: LengthBuckets,
    by_label_len: LengthBuckets,
}

impl VaultDomainIndex {
    pub(crate) fn build(items: &[VaultItem], passkeys: &[StoredPasskeyCredential]) -> Self {
        let mut login_items_by_etld: HashMap<String, Vec<usize>> = HashMap::new();
        let mut glob_regex_items: Vec<usize> = Vec::new();
        let mut compiled_nfas: HashMap<(usize, usize), Option<CompiledMatcherNfa>> = HashMap::new();
        let mut known_domains: Vec<IndexedKnownDomain> = Vec::new();
        let mut skeleton_index: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_etld_len = LengthBuckets::default();
        let mut by_label_len = LengthBuckets::default();
        let mut seen_known: HashSet<String> = HashSet::new();

        let mut register_known_domain = |known_etld: Cow<'_, str>| {
            if seen_known.contains(known_etld.as_ref()) {
                return;
            }
            let etld_plus_one = known_etld.into_owned();
            seen_known.insert(etld_plus_one.clone());

            let label_len_bytes = etld_plus_one.find('.').unwrap_or(etld_plus_one.len());
            let label = &etld_plus_one[..label_len_bytes];
            let etld_ascii = etld_plus_one.is_ascii();
            let label_ascii = label.is_ascii();
            let etld_char_len = char_len(&etld_plus_one);
            let label_char_len = char_len(label);
            let max_typo_dist = max_typo_distance_for_label_len(label_char_len) as u8;
            let etld_mask = if etld_ascii {
                ascii_char_mask(&etld_plus_one)
            } else {
                0
            };
            let label_mask = if label_ascii {
                ascii_char_mask(label)
            } else {
                0
            };
            let skeleton = confusable_skeleton(&etld_plus_one);

            let domain_idx = known_domains.len();
            if !skeleton.is_empty() {
                skeleton_index
                    .entry(skeleton.clone())
                    .or_default()
                    .push(domain_idx);
            }
            if max_typo_dist > 0 {
                by_etld_len.push(etld_char_len, domain_idx);
                by_label_len.push(label_char_len, domain_idx);
            }
            known_domains.push(IndexedKnownDomain {
                etld_plus_one,
                label_len_bytes,
                etld_char_len,
                label_char_len,
                max_typo_dist,
                etld_ascii,
                label_ascii,
                etld_mask,
                label_mask,
                skeleton,
            });
        };

        for (idx, item) in items.iter().enumerate() {
            if item.is_trashed() {
                continue;
            }
            let VaultItemKind::Login(ref login) = item.kind else {
                continue;
            };

            let mut has_glob_regex = false;
            for (entry_idx, entry) in login.uris.iter().enumerate() {
                let parsed = parse_uri_ref(&entry.uri);
                match entry.match_rule {
                    UriMatchRule::Never => {}
                    UriMatchRule::GlobRegex => {
                        let pat = entry.uri.trim();
                        if !pat.is_empty() {
                            has_glob_regex = true;
                            if is_regex_like(pat) {
                                compiled_nfas
                                    .insert((idx, entry_idx), CompiledMatcherNfa::compile(pat));
                            }
                        }
                    }
                    UriMatchRule::BaseDomain
                    | UriMatchRule::Host
                    | UriMatchRule::StartsWith
                    | UriMatchRule::Exact => {
                        if let Some(ref p) = parsed {
                            if matches!(p.scheme.as_deref(), Some("https") | Some("http") | None) {
                                let etld = p.etld_plus_one();
                                let bucket =
                                    if let Some(b) = login_items_by_etld.get_mut(etld.as_ref()) {
                                        b
                                    } else {
                                        login_items_by_etld
                                            .entry(etld.into_owned())
                                            .or_default()
                                    };
                                if bucket.last() != Some(&idx) {
                                    bucket.push(idx);
                                }
                            }
                        }
                    }
                }

                // Register every parseable URI on active Login items in exact vault order.
                if let Some(p) = parsed {
                    register_known_domain(p.into_etld_plus_one());
                }
            }

            if has_glob_regex {
                glob_regex_items.push(idx);
            }
        }

        for pk in passkeys {
            if pk.is_trashed() {
                continue;
            }
            if let Some(p) = parse_uri_ref(&pk.rp_id) {
                register_known_domain(p.into_etld_plus_one());
            }
        }

        Self {
            login_items_by_etld,
            glob_regex_items,
            compiled_nfas,
            known_domains,
            skeleton_index,
            by_etld_len,
            by_label_len,
        }
    }

    /// Matches active `Login` items in `items` against `target_uri` using O(1) `eTLD+1` lookup
    /// merged with `GlobRegex` candidates, preserving exact parity with [`match_items_for_uri`].
    pub(crate) fn match_items<'a>(
        &self,
        items: &'a [VaultItem],
        target_uri: &str,
    ) -> Vec<UriMatchResult<'a>> {
        let target_trimmed = target_uri.trim();
        let target_parsed = parse_uri_ref(target_trimmed);
        let target_etld = target_parsed.as_ref().map(|t| t.etld_plus_one());
        let target_etld_str = target_etld.as_deref();

        let etld_candidates: &[usize] = target_etld_str
            .and_then(|etld| self.login_items_by_etld.get(etld))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let glob_candidates: &[usize] = self.glob_regex_items.as_slice();

        let mut results = Vec::new();
        let mut eval_idx = |idx: usize| {
            if let Some(item) = items.get(idx) {
                if let Some(matched) = evaluate_login_item_for_uri(
                    item,
                    idx,
                    target_trimmed,
                    target_parsed.as_ref(),
                    target_etld_str,
                    Some(&self.compiled_nfas),
                ) {
                    results.push(matched);
                }
            }
        };

        // Two-pointer sorted merge over ascending index slices: zero-alloc deduplication and
        // preserves original `items` order for deterministic tie-breaking under stable sort.
        let mut i = 0usize;
        let mut j = 0usize;
        while i < etld_candidates.len() && j < glob_candidates.len() {
            let a = etld_candidates[i];
            let b = glob_candidates[j];
            match a.cmp(&b) {
                Ordering::Less => {
                    eval_idx(a);
                    i += 1;
                }
                Ordering::Greater => {
                    eval_idx(b);
                    j += 1;
                }
                Ordering::Equal => {
                    eval_idx(a);
                    i += 1;
                    j += 1;
                }
            }
        }
        while i < etld_candidates.len() {
            eval_idx(etld_candidates[i]);
            i += 1;
        }
        while j < glob_candidates.len() {
            eval_idx(glob_candidates[j]);
            j += 1;
        }

        sort_uri_match_results(&mut results);
        results
    }

    /// Evaluates phishing risk against pre-indexed known domains using O(1) skeleton lookup
    /// and length-bucketed bounded Levenshtein, preserving exact parity with [`assess_phishing_risk_refs`].
    pub(crate) fn assess_phishing(&self, candidate_uri: &str) -> PhishingAssessment {
        let mut ctx = match prepare_candidate_phishing(candidate_uri) {
            Ok(c) => c,
            Err(early) => return early,
        };

        let parsed_etld = ctx.parsed.etld_plus_one();
        let decoded_etld = compute_etld_plus_one_cow(&ctx.decoded_unicode_host, ctx.parsed.is_ip);
        let cand_skeleton = confusable_skeleton(decoded_etld.as_ref());

        if !self.known_domains.is_empty() {
            let cand_label = decoded_etld.split('.').next().unwrap_or(decoded_etld.as_ref());
            let cand_etld_ascii = decoded_etld.is_ascii();
            let cand_label_ascii = cand_label.is_ascii();
            let cand_etld_chars = char_len(decoded_etld.as_ref());
            let cand_label_chars = char_len(cand_label);
            let cand_etld_mask = if cand_etld_ascii {
                ascii_char_mask(decoded_etld.as_ref())
            } else {
                0
            };
            let cand_label_mask = if cand_label_ascii {
                ascii_char_mask(cand_label)
            } else {
                0
            };

            let mut matched: Vec<(usize, PhishingRiskKind, u8)> = Vec::new();

            // 1) O(1) confusable skeleton lookup
            if !cand_skeleton.is_empty() {
                if let Some(indices) = self.skeleton_index.get(&cand_skeleton) {
                    for &idx in indices {
                        let known = &self.known_domains[idx];
                        if parsed_etld.as_ref() != known.etld_plus_one
                            && decoded_etld.as_ref() != known.etld_plus_one
                        {
                            matched.push((
                                idx,
                                PhishingRiskKind::ConfusableSkeletonMatch {
                                    legitimate_domain: known.etld_plus_one.clone(),
                                },
                                80,
                            ));
                        }
                    }
                }
            }

            let eval_typo = |idx: usize, matched: &mut Vec<(usize, PhishingRiskKind, u8)>| {
                let known = &self.known_domains[idx];
                if parsed_etld.as_ref() == known.etld_plus_one
                    || decoded_etld.as_ref() == known.etld_plus_one
                {
                    return;
                }
                if !cand_skeleton.is_empty() && cand_skeleton == known.skeleton {
                    return;
                }
                if matched.iter().any(|m| m.0 == idx) {
                    return;
                }
                let max_typo_dist = usize::from(known.max_typo_dist);
                if max_typo_dist == 0 {
                    return;
                }
                let full_dist = if cand_etld_chars.abs_diff(known.etld_char_len) > max_typo_dist
                    || (cand_etld_ascii
                        && known.etld_ascii
                        && ascii_mask_lower_bound(cand_etld_mask, known.etld_mask)
                            > max_typo_dist)
                {
                    usize::MAX
                } else {
                    levenshtein_bounded(decoded_etld.as_ref(), &known.etld_plus_one, max_typo_dist)
                        .unwrap_or(usize::MAX)
                };
                let label_dist = if cand_label_chars.abs_diff(known.label_char_len) > max_typo_dist
                    || (cand_label_ascii
                        && known.label_ascii
                        && ascii_mask_lower_bound(cand_label_mask, known.label_mask)
                            > max_typo_dist)
                {
                    usize::MAX
                } else {
                    levenshtein_bounded(cand_label, known.label(), max_typo_dist)
                        .unwrap_or(usize::MAX)
                };
                let best_dist = combine_typo_distances(full_dist, label_dist);
                if best_dist > 0 && best_dist <= max_typo_dist {
                    matched.push((
                        idx,
                        PhishingRiskKind::Typosquatting {
                            legitimate_domain: known.etld_plus_one.clone(),
                            distance: best_dist,
                        },
                        if best_dist == 1 { 60 } else { 40 },
                    ));
                }
            };

            // 2) Length-bucketed label typosquatting & TLD spoofing lookup
            let label_lo = cand_label_chars.saturating_sub(2).max(4);
            let label_hi = cand_label_chars.saturating_add(2);
            for len in label_lo..=label_hi {
                for &idx in self.by_label_len.get(len) {
                    let known = &self.known_domains[idx];
                    let max_d = usize::from(known.max_typo_dist);
                    if cand_label_chars.abs_diff(known.label_char_len) > max_d {
                        continue;
                    }
                    if cand_label_ascii
                        && known.label_ascii
                        && ascii_mask_lower_bound(cand_label_mask, known.label_mask) > max_d
                    {
                        continue;
                    }
                    eval_typo(idx, &mut matched);
                }
            }

            // 3) Length-bucketed full eTLD+1 typosquatting lookup
            let etld_lo = cand_etld_chars.saturating_sub(2);
            let etld_hi = cand_etld_chars.saturating_add(2);
            for len in etld_lo..=etld_hi {
                for &idx in self.by_etld_len.get(len) {
                    let known = &self.known_domains[idx];
                    let max_d = usize::from(known.max_typo_dist);
                    if cand_etld_chars.abs_diff(known.etld_char_len) > max_d {
                        continue;
                    }
                    if cand_etld_ascii
                        && known.etld_ascii
                        && ascii_mask_lower_bound(cand_etld_mask, known.etld_mask) > max_d
                    {
                        continue;
                    }
                    eval_typo(idx, &mut matched);
                }
            }

            // Preserve exact insertion-order emission of `assess_phishing_risk_refs`
            if matched.len() > 1 {
                matched.sort_unstable_by_key(|m| m.0);
            }
            for (_, risk, delta) in matched {
                ctx.risks.push(risk);
                ctx.risk_score = ctx.risk_score.saturating_add(delta);
            }
        }

        finalize_phishing_assessment(ctx, cand_skeleton)
    }
}

// --- Fuzzy Search on Unlocked Vault ---

/// Fuzzy search match over an unlocked vault item.
#[derive(Debug, Clone)]
pub struct FuzzySearchHit<'a> {
    pub item: &'a VaultItem,
    pub score: i32,
    pub matched_fields: Vec<&'static str>,
}

enum LowerFieldText<'a> {
    Borrowed(&'a str),
    Arena(std::ops::Range<usize>),
}

#[inline]
fn is_ascii_already_lower(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii() && !b.is_ascii_uppercase())
}

#[inline]
fn push_lowercased(arena: &mut String, raw: &str) {
    if raw.is_ascii() {
        arena.reserve(raw.len());
        for b in raw.bytes() {
            arena.push(b.to_ascii_lowercase() as char);
        }
    } else {
        for ch in raw.chars() {
            for lc in ch.to_lowercase() {
                arena.push(lc);
            }
        }
    }
}

#[inline]
fn push_lower_field<'a>(
    fields: &mut Vec<(&'static str, u8, LowerFieldText<'a>)>,
    lower_arena: &mut String,
    label: &'static str,
    label_bit: u8,
    raw: &'a str,
) {
    if raw.is_empty() {
        return;
    }
    if is_ascii_already_lower(raw) {
        fields.push((label, label_bit, LowerFieldText::Borrowed(raw)));
    } else {
        let start = lower_arena.len();
        push_lowercased(lower_arena, raw);
        let end = lower_arena.len();
        fields.push((label, label_bit, LowerFieldText::Arena(start..end)));
    }
}

fn fuzzy_field_score(query_lower: &str, q_len: usize, text_lower: &str) -> i32 {
    if query_lower.is_empty() || text_lower.is_empty() {
        return 0;
    }
    if text_lower == query_lower {
        return 120;
    }
    if text_lower.starts_with(query_lower) {
        return 95;
    }
    if text_lower.contains(query_lower) {
        return 75;
    }

    // Subsequence fuzzy match (e.g. "ghb" -> "github")
    if query_lower.is_ascii() && text_lower.is_ascii() {
        let qb = query_lower.as_bytes();
        let mut qi = 0usize;
        let mut consecutive = 0i32;
        let mut max_consecutive = 0i32;
        for &b in text_lower.as_bytes() {
            if b == qb[qi] {
                qi += 1;
                consecutive += 1;
                if consecutive > max_consecutive {
                    max_consecutive = consecutive;
                }
                if qi == qb.len() {
                    return 40 + (max_consecutive * 5).min(30);
                }
            } else {
                consecutive = 0;
            }
        }
    } else {
        let mut q_chars = query_lower.chars().peekable();
        let mut consecutive = 0i32;
        let mut max_consecutive = 0i32;
        for ch in text_lower.chars() {
            if q_chars.peek() == Some(&ch) {
                q_chars.next();
                consecutive += 1;
                max_consecutive = max_consecutive.max(consecutive);
                if q_chars.peek().is_none() {
                    return 40 + (max_consecutive * 5).min(30);
                }
            } else {
                consecutive = 0;
            }
        }
    }

    // Token-level Levenshtein typo tolerance (distance <= 2 for tokens >= 5 chars, <= 1 for 4 chars)
    if q_len >= 4 {
        let max_dist = if q_len >= 5 { 2 } else { 1 };
        for token in text_lower.split(|c: char| !c.is_alphanumeric()) {
            let tok_len = if token.is_ascii() {
                token.len()
            } else {
                token.chars().count()
            };
            if tok_len >= 3 && tok_len.abs_diff(q_len) <= max_dist {
                if let Some(d) = levenshtein_bounded(query_lower, token, max_dist) {
                    if d == 1 {
                        return 55;
                    } else if d == 2 && q_len >= 5 {
                        return 35;
                    }
                }
            }
        }
    }
    0
}

/// Performs multi-field fuzzy search over unlocked vault items (non-secret searchable metadata only).
pub fn fuzzy_search_items<'a>(
    items: &'a [VaultItem],
    query: &str,
    include_trashed: bool,
) -> Vec<FuzzySearchHit<'a>> {
    let q = query.trim().to_lowercase();
    let tokens: Vec<(&str, usize)> = q
        .split_whitespace()
        .map(|tok| {
            let len = if tok.is_ascii() {
                tok.len()
            } else {
                tok.chars().count()
            };
            (tok, len)
        })
        .collect();

    let mut hits = Vec::new();
    let mut fields: Vec<(&'static str, u8, LowerFieldText<'a>)> = Vec::with_capacity(8);
    let mut lower_arena = String::new();

    for item in items {
        if !include_trashed && item.is_trashed() {
            continue;
        }
        if tokens.is_empty() {
            hits.push(FuzzySearchHit {
                item,
                score: if item.favorite { 10 } else { 0 },
                matched_fields: Vec::new(),
            });
            continue;
        }

        // Borrow already-lowercase ASCII fields or lowercase once into reusable `lower_arena`
        fields.clear();
        lower_arena.clear();
        push_lower_field(&mut fields, &mut lower_arena, "name", 0, item.name.as_str());
        for tag in &item.tags {
            push_lower_field(&mut fields, &mut lower_arena, "tag", 1, tag.as_str());
        }
        match &item.kind {
            VaultItemKind::Login(l) => {
                push_lower_field(&mut fields, &mut lower_arena, "username", 2, l.username.as_str());
                for u in &l.uris {
                    push_lower_field(&mut fields, &mut lower_arena, "uri", 3, u.uri.as_str());
                }
            }
            VaultItemKind::Card(c) => {
                push_lower_field(
                    &mut fields,
                    &mut lower_arena,
                    "cardholder",
                    2,
                    c.cardholder_name.as_str(),
                );
                push_lower_field(
                    &mut fields,
                    &mut lower_arena,
                    "brand",
                    3,
                    c.brand.display_name(),
                );
            }
            VaultItemKind::Identity(id) => {
                if id.first_name.is_empty() {
                    push_lower_field(
                        &mut fields,
                        &mut lower_arena,
                        "full_name",
                        2,
                        id.last_name.trim(),
                    );
                } else if id.last_name.is_empty() {
                    push_lower_field(
                        &mut fields,
                        &mut lower_arena,
                        "full_name",
                        2,
                        id.first_name.trim(),
                    );
                } else {
                    let fn_start = id.first_name.trim_start();
                    let ln_end = id.last_name.trim_end();
                    let start = lower_arena.len();
                    if fn_start.is_empty() {
                        push_lowercased(&mut lower_arena, ln_end.trim_start());
                    } else if ln_end.is_empty() {
                        push_lowercased(&mut lower_arena, fn_start.trim_end());
                    } else {
                        push_lowercased(&mut lower_arena, fn_start);
                        lower_arena.push(' ');
                        push_lowercased(&mut lower_arena, ln_end);
                    }
                    let end = lower_arena.len();
                    if end > start {
                        fields.push(("full_name", 2, LowerFieldText::Arena(start..end)));
                    }
                }
                push_lower_field(&mut fields, &mut lower_arena, "email", 3, id.email.as_str());
                push_lower_field(&mut fields, &mut lower_arena, "company", 4, id.company.as_str());
                push_lower_field(&mut fields, &mut lower_arena, "city", 5, id.city.as_str());
            }
            VaultItemKind::SecureNote(_) => {}
            VaultItemKind::SshKey(s) => {
                push_lower_field(
                    &mut fields,
                    &mut lower_arena,
                    "fingerprint",
                    2,
                    s.fingerprint_sha256.as_str(),
                );
                push_lower_field(&mut fields, &mut lower_arena, "key_type", 3, s.key_type.as_str());
            }
            VaultItemKind::ApiSecret(a) => {
                push_lower_field(
                    &mut fields,
                    &mut lower_arena,
                    "service",
                    2,
                    a.service_name.as_str(),
                );
                if let Some(ref ep) = a.endpoint_url {
                    push_lower_field(&mut fields, &mut lower_arena, "endpoint", 3, ep.as_str());
                }
            }
            VaultItemKind::License(lic) => {
                push_lower_field(
                    &mut fields,
                    &mut lower_arena,
                    "product",
                    2,
                    lic.product_name.as_str(),
                );
                push_lower_field(
                    &mut fields,
                    &mut lower_arena,
                    "licensed_to",
                    3,
                    lic.licensed_to.as_str(),
                );
            }
            VaultItemKind::Wifi(w) => {
                push_lower_field(&mut fields, &mut lower_arena, "ssid", 2, w.ssid.as_str());
            }
        }

        let mut total_score = 0i32;
        let mut matched_mask: u16 = 0;
        let mut matched_order: [&'static str; 6] = [""; 6];
        let mut matched_count = 0usize;
        let mut all_tokens_matched = true;

        for &(tok, q_len) in &tokens {
            let mut best_tok_score = 0i32;
            let mut best_field: Option<(&'static str, u8)> = None;
            for (label, label_bit, field_text) in &fields {
                let text_lower = match field_text {
                    LowerFieldText::Borrowed(s) => *s,
                    LowerFieldText::Arena(range) => &lower_arena[range.clone()],
                };
                let s = fuzzy_field_score(tok, q_len, text_lower);
                if s > best_tok_score {
                    best_tok_score = s;
                    best_field = Some((*label, *label_bit));
                }
            }
            if best_tok_score == 0 {
                all_tokens_matched = false;
                break;
            }
            total_score = total_score.saturating_add(best_tok_score);
            if let Some((label, bit)) = best_field {
                let mask_bit = 1u16 << bit;
                if (matched_mask & mask_bit) == 0 && matched_count < matched_order.len() {
                    matched_mask |= mask_bit;
                    matched_order[matched_count] = label;
                    matched_count += 1;
                }
            }
        }

        if all_tokens_matched {
            if item.favorite {
                total_score = total_score.saturating_add(15);
            }
            hits.push(FuzzySearchHit {
                item,
                score: total_score,
                matched_fields: matched_order[..matched_count].to_vec(),
            });
        }
    }

    hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| cmp_ignore_case(&a.item.name, &b.item.name))
    });
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_etld_plus_one_and_uri_match_rules() {
        assert_eq!(
            extract_etld_plus_one("https://auth.app.example.co.uk:8443/login"),
            Some("example.co.uk".to_string())
        );
        assert_eq!(
            extract_etld_plus_one("https://gist.github.com/alice"),
            Some("github.com".to_string())
        );
        assert_eq!(
            extract_etld_plus_one("https://alice.github.io/blog"),
            Some("alice.github.io".to_string())
        );

        assert!(matches_uri_rule(
            "https://github.com",
            UriMatchRule::BaseDomain,
            "https://gist.github.com/login"
        ));
        assert!(!matches_uri_rule(
            "https://github.com",
            UriMatchRule::Host,
            "https://gist.github.com/login"
        ));
        assert!(matches_uri_rule(
            "https://github.com/login",
            UriMatchRule::StartsWith,
            "https://github.com/login/oauth?code=1"
        ));
        assert!(matches_uri_rule(
            "https://github.com/login",
            UriMatchRule::Exact,
            "https://github.com/login"
        ));
        assert!(!matches_uri_rule(
            "https://github.com/login",
            UriMatchRule::Exact,
            "https://github.com/login/oauth"
        ));
        assert!(matches_uri_rule(
            "https://*.corp.example.com/admin/*",
            UriMatchRule::GlobRegex,
            "https://eu.corp.example.com/admin/panel"
        ));
        assert!(matches_uri_rule(
            r"^https://(app|auth)\.example\.com/v[0-9]+/.*$",
            UriMatchRule::GlobRegex,
            "https://auth.example.com/v2/session"
        ));
        assert!(!matches_uri_rule(
            "https://github.com",
            UriMatchRule::Never,
            "https://github.com"
        ));
    }

    #[test]
    fn test_punycode_homograph_and_levenshtein_typosquatting() {
        assert_eq!(levenshtein_distance("github.com", "githbu.com"), 2);
        assert_eq!(levenshtein_distance("paypal.com", "paypa1.com"), 1);
        assert_eq!(decode_punycode_label("xn--mnchen-3ya").as_deref(), Some("münchen"));
        // "xn--pple-43d" decodes to Cyrillic 'а' (U+0430) + "pple"
        assert_eq!(decode_punycode_label("xn--pple-43d").as_deref(), Some("аpple"));

        let known = vec![
            "https://apple.com".to_string(),
            "https://github.com".to_string(),
            "https://paypal.com".to_string(),
        ];

        // Punycode Cyrillic homograph spoof of apple.com
        let homograph = assess_phishing_risk("https://xn--pple-43d.com/signin", &known);
        assert!(homograph.is_suspicious);
        assert!(homograph.risk_score >= 80);
        assert!(homograph
            .risks
            .iter()
            .any(|r| matches!(r, PhishingRiskKind::MixedScriptHomograph { .. })));
        assert!(homograph
            .risks
            .iter()
            .any(|r| matches!(r, PhishingRiskKind::ConfusableSkeletonMatch { legitimate_domain } if legitimate_domain == "apple.com")));

        // Typosquatting githbu.com vs github.com
        let typo = assess_phishing_risk("https://githbu.com/login", &known);
        assert!(typo.is_suspicious);
        assert!(typo
            .risks
            .iter()
            .any(|r| matches!(r, PhishingRiskKind::Typosquatting { legitimate_domain, distance: 2 } if legitimate_domain == "github.com")));

        // Legitimate subdomain of github.com over HTTPS is clean
        let legit = assess_phishing_risk("https://gist.github.com/login", &known);
        assert!(!legit.is_suspicious);
        assert_eq!(legit.risk_score, 0);
    }

    #[test]
    fn test_multi_uri_ranking_and_fuzzy_search_across_item_types() {
        use crate::format::{LoginPayload, WifiPayload};

        let mut l_base = LoginPayload::default();
        l_base.username = "user-base".into();
        l_base.uris = vec![VaultUriEntry::new("https://github.com", UriMatchRule::BaseDomain)];
        let it_base = VaultItem::new("i1", "GitHub Base", VaultItemKind::Login(l_base), 100);

        let mut l_exact = LoginPayload::default();
        l_exact.username = "user-exact".into();
        l_exact.uris = vec![
            VaultUriEntry::new("https://never.github.com", UriMatchRule::Never),
            VaultUriEntry::new("https://gist.github.com/auth", UriMatchRule::Exact),
        ];
        let it_exact = VaultItem::new("i2", "Gist Auth", VaultItemKind::Login(l_exact), 100);

        let mut w = WifiPayload::default();
        w.ssid = "Singularity-Lab-6G".into();
        w.password = "super-secret-wifi".into();
        let mut it_wifi = VaultItem::new("i3", "Office Wi-Fi", VaultItemKind::Wifi(w), 100);
        it_wifi.tags = vec!["network".into()];

        let items = vec![it_base, it_exact, it_wifi];
        let matched = match_items_for_uri(&items, "https://gist.github.com/auth");
        assert_eq!(matched.len(), 2);
        // Exact match ranks above BaseDomain match
        assert_eq!(matched[0].item.id, "i2");
        assert_eq!(matched[1].item.id, "i1");

        // Fuzzy search finds Wi-Fi by SSID subsequence & tag without matching secret password
        let wifi_hits = fuzzy_search_items(&items, "singularity network", false);
        assert_eq!(wifi_hits.len(), 1);
        assert_eq!(wifi_hits[0].item.id, "i3");

        let secret_hits = fuzzy_search_items(&items, "super-secret-wifi", false);
        assert!(secret_hits.is_empty(), "Fuzzy search must never index secret password values");
    }

    #[test]
    fn test_regex_budget_stops_redos_and_unicode_ranges_do_not_materialize() {
        // 30 chained alternation groups = 2^30 branches without a step budget
        let evil_pattern = format!("^{}$", "(a|b)".repeat(30));
        assert!(!matches_uri_rule(
            &evil_pattern,
            UriMatchRule::GlobRegex,
            "cccccccccccccccccccccccccccccc"
        ));

        // Wide Unicode range [\u{0}-\u{10FFFF}] must match in O(1) without materializing 1.1M chars
        let wide_range = "^https://example\\.com/[\u{0000}-\u{10FFFF}]+$";
        assert!(matches_uri_rule(
            wide_range,
            UriMatchRule::GlobRegex,
            "https://example.com/hello-世界"
        ));
    }

    #[test]
    fn test_base_domain_and_host_block_https_downgrade_and_non_web_schemes() {
        // HTTPS stored credential MUST NOT match HTTP target (prevents MITM downgrade autofill)
        assert!(!matches_uri_rule(
            "https://github.com",
            UriMatchRule::BaseDomain,
            "http://github.com/login"
        ));
        assert!(!matches_uri_rule(
            "github.com",
            UriMatchRule::BaseDomain,
            "http://gist.github.com/login"
        ));
        assert!(!matches_uri_rule(
            "https://github.com:8443",
            UriMatchRule::Host,
            "http://github.com:8443/login"
        ));

        // Non-web schemes MUST NOT match in BaseDomain or Host
        for bad_target in [
            "ftp://github.com/pub",
            "javascript://github.com/%0aalert(1)",
            "file://github.com/etc/passwd",
        ] {
            assert!(
                !matches_uri_rule("https://github.com", UriMatchRule::BaseDomain, bad_target),
                "BaseDomain must reject non-web target {}",
                bad_target
            );
            assert!(
                !matches_uri_rule("https://github.com", UriMatchRule::Host, bad_target),
                "Host must reject non-web target {}",
                bad_target
            );
        }

        // Legitimate HTTP->HTTP and bare-domain->HTTPS continue to match
        assert!(matches_uri_rule(
            "http://intranet.local:8080",
            UriMatchRule::Host,
            "http://intranet.local:8080/dashboard"
        ));
        assert!(matches_uri_rule(
            "github.com",
            UriMatchRule::BaseDomain,
            "https://gist.github.com/login"
        ));
    }

    #[test]
    fn test_whatwg_backslash_authority_bypass_and_startswith_origin_boundaries() {
        // WHATWG: '\' terminates authority just like '/'
        let parsed = parse_uri_components(r"https://attacker.com\@github.com/login").unwrap();
        assert_eq!(parsed.host, "attacker.com");
        assert_eq!(parsed.etld_plus_one, "attacker.com");
        assert_eq!(parsed.path_and_query, "/@github.com/login");

        assert!(!matches_uri_rule(
            "https://github.com",
            UriMatchRule::BaseDomain,
            r"https://attacker.com\@github.com/login"
        ));
        assert!(!matches_uri_rule(
            "https://github.com",
            UriMatchRule::Host,
            r"https://attacker.com\@github.com/login"
        ));

        // StartsWith MUST enforce host, effective port, web scheme compatibility, and path boundary
        assert!(!matches_uri_rule(
            "https://bank.com",
            UriMatchRule::StartsWith,
            "https://bank.com.attacker.com/login"
        ));
        assert!(!matches_uri_rule(
            "https://bank.com",
            UriMatchRule::StartsWith,
            "https://bank.com-phish.org/"
        ));
        assert!(!matches_uri_rule(
            "https://bank.com:80",
            UriMatchRule::StartsWith,
            "https://bank.com:8080/"
        ));
        assert!(!matches_uri_rule(
            "https://bank.com/app",
            UriMatchRule::StartsWith,
            "https://bank.com/app-evil"
        ));
        assert!(!matches_uri_rule(
            "https://bank.com/login",
            UriMatchRule::StartsWith,
            "http://bank.com/login"
        ));
        assert!(!matches_uri_rule(
            "https://bank.com/login",
            UriMatchRule::Exact,
            "http://bank.com/login"
        ));
        assert!(matches_uri_rule(
            "https://bank.com/app",
            UriMatchRule::StartsWith,
            "https://bank.com/app/dashboard?tab=1"
        ));
        assert!(matches_uri_rule(
            "https://bank.com",
            UriMatchRule::StartsWith,
            "https://bank.com/login"
        ));
    }

    #[test]
    fn test_three_label_public_suffix_and_glob_regex_depth_and_escaped_parens() {
        // 3-label public suffixes MUST stay intact (both fast path and fallback path)
        assert_eq!(
            extract_etld_plus_one("https://s3.amazonaws.com/bucket/a"),
            Some("s3.amazonaws.com".to_string())
        );
        assert_eq!(
            extract_etld_plus_one("https://mybucket.s3.amazonaws.com/a"),
            Some("mybucket.s3.amazonaws.com".to_string())
        );
        assert_eq!(
            compute_etld_plus_one_cow("s3..amazonaws.com", false).as_ref(),
            "s3.amazonaws.com"
        );
        assert_eq!(
            extract_etld_plus_one("https://compute.amazonaws.com/path"),
            Some("compute.amazonaws.com".to_string())
        );
        assert!(!matches_uri_rule(
            "https://console.amazonaws.com",
            UriMatchRule::BaseDomain,
            "https://s3.amazonaws.com/attacker/phish.html"
        ));

        // Repeated empty groups MUST fail-closed via MAX_REGEX_GROUP_DEPTH without stack overflow
        assert!(!matches_uri_rule(
            &"()".repeat(5_000),
            UriMatchRule::GlobRegex,
            "https://example.com"
        ));

        // Escaped parentheses MUST be matched literally and MUST preserve end-of-line anchor `$`
        assert!(matches_uri_rule(
            r"^https://example\.com/\(login\)$",
            UriMatchRule::GlobRegex,
            "https://example.com/(login)"
        ));
        assert!(!matches_uri_rule(
            r"^https://example\.com/\(login\)$",
            UriMatchRule::GlobRegex,
            "https://example.com/(login)/evil"
        ));
        assert!(!matches_uri_rule(
            r"^https://example\.com/\(login\)$",
            UriMatchRule::GlobRegex,
            "https://example.com/login"
        ));
    }

    #[test]
    fn test_levenshtein_bounded_exact_parity_ascii_and_unicode() {
        let long_a = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789";
        let long_b_1 = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrsXuvwxyz0123456789";
        let long_b_3 = "Xbcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrsXuvwxyz012345678Y";
        let long_uni_a = "é".repeat(70);
        let long_uni_b = format!("{}à{}", "é".repeat(34), "é".repeat(35));

        let pairs: &[(&str, &str)] = &[
            ("", ""),
            ("", "a"),
            ("", "ab"),
            ("", "abcde"),
            ("a", "a"),
            ("a", "b"),
            ("github.com", "github.com"),
            ("github.com", "githbu.com"),
            ("paypal.com", "paypa1.com"),
            ("kitten", "sitting"),
            ("saturday", "sunday"),
            ("abcdef", "abXYef"),
            ("abcdef", "abcde"),
            ("abcdef", "ab"),
            ("abcdef", "ghijkl"),
            ("café", "cafe"),
            ("café", "cafés"),
            ("münchen", "munchen"),
            ("аpple", "apple"),
            ("日本語テスト", "日本語テス"),
            ("日本語テスト", "日本テスト語"),
            ("日本語テスト", "英語テスト"),
            (long_a, long_a),
            (long_a, long_b_1),
            (long_a, long_b_3),
            (&long_uni_a, &long_uni_b),
        ];

        for &(a, b) in pairs {
            let exact = levenshtein_distance(a, b);
            for max_dist in 0..=4 {
                let expected = (exact <= max_dist).then_some(exact);
                assert_eq!(
                    levenshtein_bounded(a, b, max_dist),
                    expected,
                    "parity mismatch for ({:?}, {:?}, max_dist={})",
                    a,
                    b,
                    max_dist
                );
                assert_eq!(
                    levenshtein_bounded(b, a, max_dist),
                    expected,
                    "symmetry mismatch for ({:?}, {:?}, max_dist={})",
                    b,
                    a,
                    max_dist
                );
            }
        }
    }

    #[test]
    fn test_confusable_skeleton_into_exact_parity_edge_cases() {
        fn reference_confusable_skeleton(domain: &str) -> String {
            let mut mapped = String::with_capacity(domain.len());
            for ch in domain.chars() {
                let lower = ch.to_lowercase().next().unwrap_or(ch);
                let ascii = match lower {
                    'а' | 'ӓ' => 'a',
                    'в' => 'b',
                    'с' | 'ҫ' => 'c',
                    'ԁ' => 'd',
                    'е' | 'ё' | 'є' => 'e',
                    'ɡ' => 'g',
                    'һ' | 'н' => 'h',
                    'і' | 'ї' | 'ӏ' => 'i',
                    'ј' => 'j',
                    'к' | 'қ' => 'k',
                    'м' => 'm',
                    'о' | 'ө' => 'o',
                    'р' => 'p',
                    'ԛ' => 'q',
                    'ѕ' => 's',
                    'т' => 't',
                    'у' | 'ү' => 'y',
                    'ѵ' => 'v',
                    'ԝ' => 'w',
                    'х' => 'x',
                    'α' => 'a',
                    'β' => 'b',
                    'ε' => 'e',
                    'ι' => 'i',
                    'κ' => 'k',
                    'ν' => 'v',
                    'ο' => 'o',
                    'ρ' => 'p',
                    'τ' => 't',
                    'υ' => 'u',
                    'χ' => 'x',
                    'ı' | 'ł' => 'l',
                    'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' => 'a',
                    'é' | 'è' | 'ê' | 'ë' => 'e',
                    'í' | 'ì' | 'î' | 'ï' => 'i',
                    'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'ø' => 'o',
                    'ú' | 'ù' | 'û' | 'ü' => 'u',
                    'ñ' => 'n',
                    'ç' => 'c',
                    '0' => 'o',
                    '1' => 'l',
                    '3' => 'e',
                    '5' => 's',
                    other => other,
                };
                mapped.push(ascii);
            }
            if mapped.contains("rn") {
                mapped = mapped.replace("rn", "m");
            }
            if mapped.contains("vv") {
                mapped = mapped.replace("vv", "w");
            }
            mapped
        }

        let cases = [
            "",
            "r",
            "v",
            "rn",
            "vv",
            "rnrn",
            "rrn",
            "rnn",
            "vvv",
            "vvvv",
            "rnvv",
            "rvv",
            "vrn",
            "vvrn",
            "rnrvv",
            "ѵv",
            "ѵѵv",
            "νv",
            "rñ",
            "RÑVV",
            "m0rn1ng-vvv.example",
            "аpple.com",
            "paypa1.com",
            "github.com",
        ];

        assert_eq!(confusable_skeleton("rnrn"), "mm");
        assert_eq!(confusable_skeleton("vvv"), "wv");
        assert_eq!(confusable_skeleton("rnvv"), "mw");
        assert_eq!(confusable_skeleton("ѵv"), "w");

        let mut reused_buf = String::from("stale-previous-content");
        for &input in &cases {
            let expected = reference_confusable_skeleton(input);
            confusable_skeleton_into(input, &mut reused_buf);
            assert_eq!(
                reused_buf, expected,
                "confusable_skeleton_into mismatch for {:?}",
                input
            );
            assert_eq!(
                confusable_skeleton(input),
                expected,
                "confusable_skeleton mismatch for {:?}",
                input
            );
        }
    }

    #[test]
    fn test_fuzzy_search_multi_token_arena_bitmask_and_phishing_dedup() {
        use crate::format::{IdentityPayload, LoginPayload};

        let mut login = LoginPayload::default();
        login.username = "Alice.Dev@Corp.IO".into();
        login.uris = vec![
            VaultUriEntry::base_domain("https://Portal.GitHub.com/org"),
            VaultUriEntry::base_domain("https://docs.github.com"),
        ];
        let mut it_login = VaultItem::new("l1", "GitHub Enterprise", VaultItemKind::Login(login), 100);
        it_login.tags = vec!["Work".into(), "DevOps".into(), "SSO".into()];
        it_login.favorite = true;

        let mut ident = IdentityPayload::default();
        ident.first_name = "  Élodie ".into();
        ident.last_name = " DUPONT  ".into();
        ident.email = "elodie.dupont@example.fr".into();
        ident.company = "Singularity Labs".into();
        ident.city = "Lyon".into();
        let it_ident = VaultItem::new("id1", "Profil Pro", VaultItemKind::Identity(ident), 100);

        let items = vec![it_login, it_ident];

        // Multi-token across mixed-case name, tag, username, and typo (dist=1 on "githab" vs "github")
        let hits = fuzzy_search_items(&items, "githab devops alice", false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].item.id, "l1");
        assert_eq!(hits[0].matched_fields, vec!["name", "tag", "username"]);

        // 4-char token allows dist=1 ("lyom" -> "lyon") but rejects dist=2 ("lyxx" -> "lyon")
        let typo_4_ok = fuzzy_search_items(&items, "élodie dupont lyom", false);
        assert_eq!(typo_4_ok.len(), 1);
        assert_eq!(typo_4_ok[0].item.id, "id1");
        assert_eq!(typo_4_ok[0].matched_fields, vec!["full_name", "city"]);

        let typo_4_reject = fuzzy_search_items(&items, "élodie lyxx", false);
        assert!(typo_4_reject.is_empty());

        // 5+ char token allows dist=2 ("singu1ar1ty" -> "singularity")
        let typo_5_ok = fuzzy_search_items(&items, "singu1ar1ty dupont", false);
        assert_eq!(typo_5_ok.len(), 1);
        assert_eq!(typo_5_ok[0].item.id, "id1");

        // Deduplicated known domains (including uppercase & subdomains) emit only one risk per eTLD+1
        let known_refs = [
            "https://github.com",
            "https://GIST.GITHUB.COM/user",
            "https://docs.github.com",
            "https://modern.com",
        ];
        let spoof = assess_phishing_risk_refs("https://rn0dern.com/login", known_refs);
        assert!(spoof.is_suspicious);
        assert_eq!(
            spoof
                .risks
                .iter()
                .filter(|r| matches!(r, PhishingRiskKind::ConfusableSkeletonMatch { legitimate_domain } if legitimate_domain == "modern.com"))
                .count(),
            1
        );

        let typo = assess_phishing_risk_refs("https://githbu.com/login", known_refs);
        assert_eq!(
            typo.risks
                .iter()
                .filter(|r| matches!(r, PhishingRiskKind::Typosquatting { legitimate_domain, distance: 2 } if legitimate_domain == "github.com"))
                .count(),
            1
        );
    }

    #[test]
    fn test_phishing_detects_tld_spoofing_and_tld_typosquatting() {
        let paypal_known = vec!["https://paypal.com".to_string()];
        let tld_typo = assess_phishing_risk("https://paypal.cm/login", &paypal_known);
        assert!(tld_typo.is_suspicious);
        assert!(tld_typo.risk_score >= 60);
        assert!(tld_typo.risks.iter().any(|r| matches!(
            r,
            PhishingRiskKind::Typosquatting {
                legitimate_domain,
                distance: 1
            } if legitimate_domain == "paypal.com"
        )));

        let github_known = vec!["https://github.com".to_string()];
        let tld_spoof = assess_phishing_risk("https://github.evil/login", &github_known);
        assert!(tld_spoof.is_suspicious);
        assert!(tld_spoof.risk_score >= 60);
        assert!(tld_spoof.risks.iter().any(|r| matches!(
            r,
            PhishingRiskKind::Typosquatting {
                legitimate_domain,
                distance: 1
            } if legitimate_domain == "github.com"
        )));

        let legitimate = assess_phishing_risk("https://github.com/login", &github_known);
        assert!(!legitimate.is_suspicious);
        assert_eq!(legitimate.risk_score, 0);
    }

    #[test]
    fn test_opt05_vault_domain_index_buckets_and_multi_risk_ordering() {
        use crate::format::LoginPayload;

        let make_login = |id: &str, uris: Vec<VaultUriEntry>| {
            let mut lp = LoginPayload::default();
            lp.uris = uris;
            VaultItem::new(id, id, VaultItemKind::Login(lp), 100)
        };

        let overflow_domain = format!("https://{}.example", "a".repeat(70));
        let overflow_typo = format!("https://{}b.example", "a".repeat(69));

        // Order intentionally puts typosquat target BEFORE confusable skeleton target
        // to prove Pass 4 preserves exact vault insertion ordering across risk kinds.
        let items = vec![
            make_login(
                "i-typo-first",
                vec![VaultUriEntry::base_domain("https://paypaz.com")],
            ),
            make_login(
                "i-skeleton-second",
                vec![
                    VaultUriEntry::base_domain("https://paypal.com"),
                    VaultUriEntry::new("https://www.paypal.com/signin", UriMatchRule::Exact),
                ],
            ),
            make_login(
                "i-glob",
                vec![
                    VaultUriEntry::new("https://*.corp.test/*", UriMatchRule::GlobRegex),
                    VaultUriEntry::base_domain("https://paypal.com"),
                ],
            ),
            make_login(
                "i-overflow",
                vec![VaultUriEntry::base_domain(&overflow_domain)],
            ),
        ];

        let index = VaultDomainIndex::build(&items, &[]);

        // Verify eTLD+1 deduplication inside bucket (i-skeleton-second appears once despite 2 paypal URIs)
        assert_eq!(index.login_items_by_etld.get("paypal.com"), Some(&vec![1, 2]));
        assert_eq!(index.glob_regex_items, vec![2]);
        // Overflow bucket populated for >64 char domain
        assert!(!index.by_label_len.overflow.is_empty());
        assert!(!index.by_etld_len.overflow.is_empty());

        // Candidate `paypa1.com` triggers Typosquatting vs `paypaz.com` (idx 0) AND
        // ConfusableSkeletonMatch vs `paypal.com` (idx 1) -> must preserve [idx 0, idx 1] order!
        let known_refs = [
            "https://paypaz.com",
            "https://paypal.com",
            "https://www.paypal.com/signin",
            "https://*.corp.test/*",
            "https://paypal.com",
            overflow_domain.as_str(),
        ];
        for cand in [
            "https://paypa1.com/login",
            "https://paypal.cm/login",
            "https://paypal.com/login",
            overflow_typo.as_str(),
        ] {
            assert_eq!(
                index.assess_phishing(cand),
                assess_phishing_risk_refs(cand, known_refs.iter().copied()),
                "VaultDomainIndex::assess_phishing mismatch for {:?}",
                cand
            );
        }

        // Verify exact two-pointer merge deduplication when an item is in BOTH etld & glob buckets
        let m_idx = index.match_items(&items, "https://www.paypal.com/signin");
        let m_ref = match_items_for_uri(&items, "https://www.paypal.com/signin");
        assert_eq!(m_idx.len(), 2);
        assert_eq!(
            m_idx.iter().map(|r| (&r.item.id, r.score)).collect::<Vec<_>>(),
            m_ref.iter().map(|r| (&r.item.id, r.score)).collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_matcher_edge_cases_malformed_hosts_regex_class_and_punycode() {
        // Signed IPv6 port and malformed leading/consecutive dot hosts must be rejected
        assert!(parse_uri_components("https://[::1]:+443/app").is_none());
        assert!(parse_uri_components("https://.github.com/login").is_none());
        assert!(parse_uri_components("https://..github.com/login").is_none());
        assert!(parse_uri_components("https://sub..github.com/login").is_none());
        assert!(!matches_uri_rule(
            "https://github.com",
            UriMatchRule::BaseDomain,
            "https://..github.com/login"
        ));

        // Unterminated character class must fail closed; escaped \] inside class must work
        assert!(!matches_uri_rule(
            "^https://example\\.com/[abc",
            UriMatchRule::GlobRegex,
            "https://example.com/a"
        ));
        assert!(matches_uri_rule(
            r"^https://example\.com/[a\]b]+$",
            UriMatchRule::GlobRegex,
            "https://example.com/a]b"
        ));

        // RFC 3492 Punycode empty delta / empty payload / huge label must return None
        assert_eq!(decode_punycode_label("xn--"), None);
        assert_eq!(decode_punycode_label("xn---"), None);
        assert_eq!(decode_punycode_label("xn--paypal-"), None);
        let huge = format!("xn--{}", "a".repeat(300));
        assert_eq!(decode_punycode_label(&huge), None);
    }

    #[test]
    fn test_matcher_psl_sorted_opaque_scheme_ip_and_regex_edge_cases() {
        // MULTI_LABEL_PUBLIC_SUFFIXES must stay strictly sorted for binary_search
        assert!(
            MULTI_LABEL_PUBLIC_SUFFIXES
                .windows(2)
                .all(|w| w[0] < w[1]),
            "MULTI_LABEL_PUBLIC_SUFFIXES must be strictly ascending"
        );

        // Non-hierarchical opaque schemes with '@' must never spoof a bare HTTPS domain
        assert!(parse_uri_components("mailto:alice@github.com").is_none());
        assert!(parse_uri_components("javascript:foo@github.com").is_none());
        assert!(!matches_uri_rule(
            "mailto:alice@github.com",
            UriMatchRule::BaseDomain,
            "https://github.com/login"
        ));

        // Signed/octal IPv4 octets and malformed bracketed IPv6 must be rejected
        assert!(parse_uri_components("https://1.2.3.+4/login").is_none());
        assert!(!is_ipv4_host("010.0.0.1"));
        assert!(parse_uri_components("https://[:::1:::]/login").is_none());
        assert!(parse_uri_components("https://[2001:db8::1]:8443/app").is_some());

        // Optional regex group `(www\.)?`, `(` inside `[...]`, `[\w.-]+`, and reversed class range
        assert!(matches_uri_rule(
            r"^https://(www\.)?example\.com/[\w.-]+$",
            UriMatchRule::GlobRegex,
            "https://example.com/user_1.profile-2"
        ));
        assert!(matches_uri_rule(
            r"^https://(www\.)?example\.com/[\w.-]+$",
            UriMatchRule::GlobRegex,
            "https://www.example.com/user_1"
        ));
        assert!(!matches_uri_rule(
            r"^https://(www\.)?example\.com$",
            UriMatchRule::GlobRegex,
            "https://wwwexample.com"
        ));
        assert!(matches_uri_rule(
            r"^https://example\.com/[(a|b)]+$",
            UriMatchRule::GlobRegex,
            "https://example.com/(a|b)"
        ));
        assert!(!matches_uri_rule(
            r"^https://example\.com/[^z-a]+$",
            UriMatchRule::GlobRegex,
            "https://example.com/abc"
        ));

        // Oversized text/pattern must fail closed without huge allocation
        let huge_text = format!("https://example.com/{}", "a".repeat(MAX_MATCH_TEXT_BYTES + 1));
        assert!(!matches_uri_rule(
            "https://example.com/*",
            UriMatchRule::GlobRegex,
            &huge_text
        ));
        assert!(!matches_uri_rule(
            "^https://example\\.com/.*$",
            UriMatchRule::GlobRegex,
            &huge_text
        ));
    }
}
