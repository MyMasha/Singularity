//! Shared pure-Rust URL, hostname, IPv4/IPv6 SSRF, ASCII case-insensitive, and
//! timestamp helpers used across `singularity-core` modules (`blocker`, `dns`,
//! `downloader`, `threat_guard`, `preconnect`, `tab_organizer`, `tabs`, `limiter`, `cache`).

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

/// Returns the current Unix timestamp in seconds (clamped to 0 if clock precedes epoch).
#[inline]
pub fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Zero-allocation lowercase conversion when `s` already contains no ASCII uppercase bytes.
#[inline]
pub fn to_ascii_lowercase_cow(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(s.to_ascii_lowercase())
    } else {
        Cow::Borrowed(s)
    }
}

/// ASCII case-insensitive prefix test without heap allocation.
#[inline]
pub fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// ASCII case-insensitive suffix test without heap allocation.
#[inline]
pub fn ends_with_ascii_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// ASCII case-insensitive prefix stripper returning the remainder slice on match.
#[inline]
pub fn strip_ascii_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

/// ASCII case-insensitive substring test without heap allocation.
#[inline]
pub fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let hay = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    let first = needle[0].to_ascii_lowercase();
    let first_upper = first.to_ascii_uppercase();
    let end = hay.len() - needle.len();
    let mut i = 0;
    while i <= end {
        let b = hay[i];
        if (b == first || b == first_upper) && hay[i..i + needle.len()].eq_ignore_ascii_case(needle)
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` if lowercase `host_lower` equals `domain_lower` or is a dot-separated subdomain.
#[inline]
pub fn host_is_or_subdomain(host_lower: &str, domain_lower: &str) -> bool {
    if host_lower.is_empty() || domain_lower.is_empty() {
        return false;
    }
    host_lower == domain_lower
        || (host_lower.len() > domain_lower.len()
            && host_lower.as_bytes()[host_lower.len() - domain_lower.len() - 1] == b'.'
            && host_lower.ends_with(domain_lower))
}

/// Strips a valid RFC 3986 URL scheme (`scheme://`) or scheme-relative prefix (`//`).
pub fn strip_url_scheme(input: &str) -> &str {
    if let Some((scheme, rest)) = input.split_once("://") {
        let valid_scheme = !scheme.is_empty()
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if valid_scheme {
            return rest;
        }
    }
    input.strip_prefix("//").unwrap_or(input)
}

/// Extracts and normalizes a hostname from a raw URL or host string without allocating
/// when the host is already normalized and lowercase.
pub fn normalize_host_cow(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Cow::Borrowed("");
    }
    let after_scheme = strip_url_scheme(trimmed);
    let authority = match after_scheme.find(['/', '\\', '?', '#']) {
        Some(idx) => &after_scheme[..idx],
        None => after_scheme,
    };
    // Strip RFC 3986 userinfo (`user:pass@host`) using the last `@`
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);

    let host_only = if let Some(rest) = host_port.strip_prefix('[') {
        match rest.split_once(']') {
            Some((ipv6, after)) if after.is_empty() || after.starts_with(':') => ipv6,
            _ => return Cow::Borrowed(""),
        }
    } else if let Some(first_colon) = host_port.find(':') {
        // Only strip `:port` when there is a single colon; preserve multi-colon unbracketed IPv6
        // or malformed hosts intact so IP/SSRF validation never truncates e.g. `fe80::1` to `fe80`.
        if host_port.rfind(':') == Some(first_colon) {
            &host_port[..first_colon]
        } else {
            host_port
        }
    } else {
        host_port
    };

    let cleaned = host_only.trim().trim_end_matches('.');
    if cleaned.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Cow::Borrowed("");
    }
    to_ascii_lowercase_cow(cleaned)
}

/// Owned convenience wrapper over [`normalize_host_cow`].
pub fn normalize_host(raw: &str) -> String {
    normalize_host_cow(raw).into_owned()
}

fn parse_ipv4_number(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() {
            return Some(0);
        }
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let trimmed = hex.trim_start_matches('0');
        if trimmed.is_empty() {
            return Some(0);
        }
        return u64::from_str_radix(trimmed, 16).ok();
    }
    if part.len() >= 2 && part.starts_with('0') {
        let oct = &part[1..];
        if !oct.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return None;
        }
        let trimmed = oct.trim_start_matches('0');
        if trimmed.is_empty() {
            return Some(0);
        }
        return u64::from_str_radix(trimmed, 8).ok();
    }
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok()
}

/// Parses an IPv4 address using WHATWG URL / BSD `inet_aton` rules:
/// 1..=4 dot-separated components in base 10, base 8 (`0...`), or base 16 (`0x...`/`0X...`),
/// validating bounds `<= 255` for the first `n - 1` components and `<= (1 << (8 * (5 - n))) - 1`
/// for the last component.
pub fn parse_non_canonical_ipv4(host: &str) -> Option<Ipv4Addr> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_trailing_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_trailing_dot.is_empty() {
        return None;
    }

    let mut values = [0u64; 4];
    let mut count = 0usize;
    for part in without_trailing_dot.split('.') {
        if count >= 4 || part.is_empty() {
            return None;
        }
        values[count] = parse_ipv4_number(part)?;
        count += 1;
    }
    if count == 0 {
        return None;
    }

    for &v in &values[..count - 1] {
        if v > 255 {
            return None;
        }
    }

    let last_bits = 8 * (5 - count);
    let last_max = (1u64 << last_bits) - 1;
    let last_val = values[count - 1];
    if last_val > last_max {
        return None;
    }

    let mut ip = last_val as u32;
    for (idx, &v) in values[..count - 1].iter().enumerate() {
        ip |= (v as u32) << (8 * (3 - idx));
    }
    Some(Ipv4Addr::from(ip))
}

/// Returns `true` if `host` ends in a numeric or `0x`-prefixed hex label per WHATWG URL §3.5.3,
/// rejecting overflowing or malformed numeric IPv4 notations (e.g. `256.0.0.1`, `08.0.0.1`,
/// `9999999999`, `0x100000000`, `127.0.0.0.1`) rather than treating them as DNS hostnames.
pub fn host_ends_in_ipv4_number(host: &str) -> bool {
    let trimmed = host.trim();
    let without_trailing_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_trailing_dot.is_empty() {
        return false;
    }
    let last = without_trailing_dot.rsplit('.').next().unwrap_or("");
    if last.is_empty() {
        return false;
    }
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X")) {
        return hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

/// Returns `true` if `ip` is a loopback, private (RFC 1918 / ULA), link-local (incl. cloud
/// metadata `169.254.169.254`), CGNAT (`100.64.0.0/10`), unspecified, broadcast, multicast,
/// or IPv4-mapped/compatible IPv6 address targeting any of those non-global ranges.
pub fn is_non_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xFE00) == 0xFC00 // ULA fc00::/7
                || (segs[0] & 0xFFC0) == 0xFE80 // Link-local fe80::/10
            {
                return true;
            }
            if segs[0..6] == [0, 0, 0, 0, 0, 0xFFFF] || segs[0..6] == [0, 0, 0, 0, 0, 0] {
                let mapped = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xFF) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xFF) as u8,
                );
                return is_non_global_ip(IpAddr::V4(mapped));
            }
            false
        }
    }
}
