//! Shared pure-Rust URL, hostname, IPv4/IPv6 SSRF, ASCII case-insensitive, and
//! timestamp helpers used across `singularity-core` modules (`blocker`, `dns`,
//! `downloader`, `threat_guard`, `preconnect`, `tab_organizer`, `tabs`, `limiter`, `cache`).

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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

#[inline]
pub(crate) fn is_idna_label_separator(ch: char) -> bool {
    matches!(ch, '\u{3002}' | '\u{FF0E}' | '\u{FF61}')
}

/// Validates a URL authority (`host[:port]` or `[ipv6][:port]`) for security-sensitive
/// network consumers (DoH endpoints, download URLs):
/// - Rejects empty authorities, embedded userinfo (`@`), percent-encoding (`%`), control chars,
///   and whitespace.
/// - Requires bracketed authorities (`[...]`) to contain a syntactically valid IPv6 address
///   and an optional valid non-zero `u16` port.
/// - Rejects stray `[` / `]`, unbracketed multi-colon IPv6, and invalid or zero ports.
pub(crate) fn validate_url_authority(authority: &str) -> Result<(), &'static str> {
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('%')
        || authority.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("Invalid URL authority or embedded credentials");
    }

    fn validate_port(port_str: &str) -> Result<(), &'static str> {
        if port_str.is_empty() {
            return Ok(());
        }
        if !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err("Invalid non-numeric URL port");
        }
        match port_str.parse::<u16>() {
            Ok(p) if p > 0 => Ok(()),
            _ => Err("Invalid or out-of-range URL port"),
        }
    }

    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = rest.split_once(']') else {
            return Err("Malformed bracketed IPv6 URL authority");
        };
        if ipv6.parse::<Ipv6Addr>().is_err() {
            return Err("Invalid IPv6 literal inside bracketed URL authority");
        }
        if !tail.is_empty() {
            let Some(port_str) = tail.strip_prefix(':') else {
                return Err("Unexpected trailing characters after bracketed IPv6 authority");
            };
            validate_port(port_str)?;
        }
        return Ok(());
    }

    if authority.contains(['[', ']']) {
        return Err("Unexpected bracket in URL authority");
    }

    if let Some(first_colon) = authority.find(':') {
        if authority.rfind(':') != Some(first_colon) {
            return Err("Unbracketed IPv6 or multiple colons in URL authority");
        }
        let host = &authority[..first_colon];
        let port_str = &authority[first_colon + 1..];
        if host.is_empty() {
            return Err("Empty host in URL authority");
        }
        validate_port(port_str)?;
    }

    Ok(())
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
    } else if host_port.contains(['[', ']']) {
        return Cow::Borrowed("");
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
    // RFC 3490 / UTS #46: normalize IDNA label separators (`。`, `．`, `｡`) to `.` and fold
    // fullwidth ASCII (`U+FF01..=U+FF5E` -> `0x21..=0x7E`, e.g. `１２７.０.０.１` -> `127.0.0.1`,
    // `ｌｏｃａｌｈｏｓｔ` -> `localhost`) on the non-ASCII cold path (zero overhead for ASCII).
    if !cleaned.is_ascii()
        && cleaned
            .chars()
            .any(|ch| is_idna_label_separator(ch) || ('\u{FF01}'..='\u{FF5E}').contains(&ch))
    {
        let mut normalized = String::with_capacity(cleaned.len());
        for ch in cleaned.chars() {
            if is_idna_label_separator(ch) {
                normalized.push('.');
            } else if ('\u{FF01}'..='\u{FF5E}').contains(&ch) {
                let ascii = ((ch as u32) - 0xFEE0) as u8 as char;
                normalized.push(ascii.to_ascii_lowercase());
            } else {
                normalized.push(ch.to_ascii_lowercase());
            }
        }
        let trimmed_len = normalized.trim_end_matches('.').len();
        normalized.truncate(trimmed_len);
        return Cow::Owned(normalized);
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
/// reserved, documentation, benchmarking, IPv4-mapped/compatible/SIIT (`::ffff:0:0/96`), or
/// IPv6 transition/tunneling prefix (NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, 6to4 `2002::/16`,
/// Teredo `2001::/32`).
#[inline]
pub fn is_non_global_ip(ip: IpAddr) -> bool {
    singularity_net_mullvad::killswitch::is_non_global_ip(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_non_global_ip_blocks_ipv6_transition_and_mapped_ssrf() {
        for raw in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0:127.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::10.0.0.1",
            "2002:7f00:0001::1",
            "2001::1",
            "fec0::1",
            "100::1",
            "fc00::1",
            "fe80::1",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(is_non_global_ip(ip), "expected non-global IP for {raw}");
        }

        for raw in [
            "1.1.1.1",
            "9.9.9.9",
            "194.242.2.2",
            "2606:4700:4700::1111",
            "2a07:e340::2",
            "2001:67c:930::1",
            "::ffff:1.1.1.1",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!is_non_global_ip(ip), "expected global IP for {raw}");
        }
    }

    #[test]
    fn test_normalize_host_idna_fullwidth_dots_and_validate_url_authority() {
        assert_eq!(
            normalize_host("https://127\u{3002}0\u{3002}0\u{3002}1/path"),
            "127.0.0.1"
        );
        assert_eq!(
            normalize_host("https://LOCALHOST\u{FF0E}/"),
            "localhost"
        );
        assert_eq!(
            normalize_host("https://sub\u{FF61}example\u{3002}com\u{3002}/"),
            "sub.example.com"
        );
        assert_eq!(normalize_host("https://example.com]/path"), "");

        // Valid authorities
        for good in [
            "dns.quad9.net",
            "dns.quad9.net:443",
            "dns.quad9.net:",
            "1.1.1.1:8443",
            "[2606:4700:4700::1111]",
            "[2606:4700:4700::1111]:443",
            "[2606:4700:4700::1111]:",
        ] {
            assert!(validate_url_authority(good).is_ok(), "expected Ok for {good}");
        }

        // Invalid authorities
        for bad in [
            "",
            "user@dns.quad9.net",
            "[dns.quad9.net]",
            "[1.1.1.1]",
            "[::1]evil",
            "[::1]:0",
            "[::1]:99999",
            "[::1]:abc",
            "[::1%25lo]",
            "dns.quad9.net:0",
            "dns.quad9.net:99999",
            "dns.quad9.net:+443",
            "dns.quad9.net:abc",
            ":443",
            "example.com]",
            "fe80::1",
        ] {
            assert!(
                validate_url_authority(bad).is_err(),
                "expected Err for {bad}"
            );
        }
    }
}
