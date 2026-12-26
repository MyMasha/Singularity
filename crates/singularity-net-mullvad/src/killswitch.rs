//! Strict Atomic Socket-Layer Kill-Switch.
//!
//! Guarantees zero cleartext/ISP packet egress if the userspace WireGuard tunnel drops,
//! is rekeying without an active session, or encounters a handshake timeout.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum KillSwitchBlockReason {
    #[error("MULLVAD KILL-SWITCH ACTIVE: WireGuard tunnel is disconnected; packet dropped at Rust socket layer")]
    TunnelDisconnected,
    #[error("MULLVAD KILL-SWITCH ACTIVE: Emergency manual lockdown engaged; all sockets blocked")]
    EmergencyLockdown,
    #[error("MULLVAD KILL-SWITCH ACTIVE: Local LAN / RFC1918 / Loopback access blocked by strict policy")]
    LanAccessBlocked,
}

/// Thread-safe, zero-lock atomic socket gate consulted before any browser packet leaves the process.
pub struct AtomicSocketKillSwitch {
    strict_enabled: AtomicBool,
    tunnel_established: AtomicBool,
    emergency_lockdown: AtomicBool,
    block_lan_rfc1918: AtomicBool,
    dropped_packets_count: AtomicU64,
}

impl Default for AtomicSocketKillSwitch {
    fn default() -> Self {
        Self::new(true, true)
    }
}

impl AtomicSocketKillSwitch {
    pub fn new(strict_enabled: bool, block_lan_rfc1918: bool) -> Self {
        Self {
            strict_enabled: AtomicBool::new(strict_enabled),
            tunnel_established: AtomicBool::new(false),
            emergency_lockdown: AtomicBool::new(false),
            block_lan_rfc1918: AtomicBool::new(block_lan_rfc1918),
            dropped_packets_count: AtomicU64::new(0),
        }
    }

    pub fn set_strict_enabled(&self, enabled: bool) {
        self.strict_enabled.store(enabled, Ordering::SeqCst);
    }

    pub fn is_strict_enabled(&self) -> bool {
        self.strict_enabled.load(Ordering::SeqCst)
    }

    pub fn set_block_lan_rfc1918(&self, block: bool) {
        self.block_lan_rfc1918.store(block, Ordering::SeqCst);
    }

    pub fn is_block_lan_rfc1918(&self) -> bool {
        self.block_lan_rfc1918.load(Ordering::SeqCst)
    }

    pub fn set_tunnel_established(&self, established: bool) {
        self.tunnel_established.store(established, Ordering::SeqCst);
    }

    pub fn is_tunnel_established(&self) -> bool {
        self.tunnel_established.load(Ordering::SeqCst)
    }

    pub fn set_emergency_lockdown(&self, lockdown: bool) {
        self.emergency_lockdown.store(lockdown, Ordering::SeqCst);
    }

    pub fn is_emergency_lockdown(&self) -> bool {
        self.emergency_lockdown.load(Ordering::SeqCst)
    }

    pub fn dropped_packets(&self) -> u64 {
        self.dropped_packets_count.load(Ordering::Relaxed)
    }

    #[inline]
    fn drop_with(&self, reason: KillSwitchBlockReason) -> KillSwitchBlockReason {
        self.dropped_packets_count.fetch_add(1, Ordering::Relaxed);
        reason
    }

    #[inline]
    fn is_strict_disconnected(&self) -> bool {
        self.strict_enabled.load(Ordering::SeqCst)
            && !self.tunnel_established.load(Ordering::SeqCst)
    }

    /// Evaluates whether an outbound socket packet to `destination_host` is permitted to leave.
    /// Fails closed on any syntactically invalid host, malformed bracketed IPv6, or invalid/zero port.
    pub fn authorize_outbound_packet(&self, destination_host: &str) -> Result<(), KillSwitchBlockReason> {
        if self.emergency_lockdown.load(Ordering::SeqCst) {
            return Err(self.drop_with(KillSwitchBlockReason::EmergencyLockdown));
        }
        let Some(clean) = parse_valid_destination_host(destination_host) else {
            return Err(self.drop_with(KillSwitchBlockReason::LanAccessBlocked));
        };
        if self.block_lan_rfc1918.load(Ordering::SeqCst) && is_cleaned_host_local_or_non_global(clean)
        {
            return Err(self.drop_with(KillSwitchBlockReason::LanAccessBlocked));
        }
        if self.is_strict_disconnected() {
            return Err(self.drop_with(KillSwitchBlockReason::TunnelDisconnected));
        }
        Ok(())
    }

    /// Evaluates a resolved `IpAddr` directly.
    /// Always blocks loopback, RFC1918, CGNAT, link-local, ULA, unspecified, and IPv4-mapped
    /// non-global IPv6 addresses for SSRF defense regardless of `block_lan_rfc1918`.
    pub fn authorize_outbound_ip(&self, ip: IpAddr) -> Result<(), KillSwitchBlockReason> {
        if self.emergency_lockdown.load(Ordering::SeqCst) {
            return Err(self.drop_with(KillSwitchBlockReason::EmergencyLockdown));
        }
        if is_non_global_ip(ip) {
            return Err(self.drop_with(KillSwitchBlockReason::LanAccessBlocked));
        }
        if self.is_strict_disconnected() {
            return Err(self.drop_with(KillSwitchBlockReason::TunnelDisconnected));
        }
        Ok(())
    }

    /// Resolves `destination_host` via DNS and verifies EVERY returned IP is globally routable,
    /// blocking SSRF and DNS-rebinding attacks against localhost/LAN/metadata endpoints.
    /// Always blocks non-global IPs and local hostnames for SSRF defense regardless of
    /// `block_lan_rfc1918`. Fails closed on port `0`, invalid host syntax, zone-scoped IPv6,
    /// or empty/failed DNS resolution.
    pub fn authorize_outbound_host_and_dns(
        &self,
        destination_host: &str,
        port: u16,
    ) -> Result<Vec<IpAddr>, KillSwitchBlockReason> {
        if self.emergency_lockdown.load(Ordering::SeqCst) {
            return Err(self.drop_with(KillSwitchBlockReason::EmergencyLockdown));
        }
        if port == 0 {
            return Err(self.drop_with(KillSwitchBlockReason::LanAccessBlocked));
        }
        let Some(clean) = parse_valid_destination_host(destination_host) else {
            return Err(self.drop_with(KillSwitchBlockReason::LanAccessBlocked));
        };

        let is_local_name = clean.contains('%') || is_local_hostname_cleaned(clean);
        let parsed_ip = (!is_local_name)
            .then(|| parse_any_ip_representation(clean))
            .flatten();
        let is_local_or_non_global = is_local_name || parsed_ip.is_some_and(is_non_global_ip);

        if is_local_or_non_global {
            return Err(self.drop_with(KillSwitchBlockReason::LanAccessBlocked));
        }
        if self.is_strict_disconnected() {
            return Err(self.drop_with(KillSwitchBlockReason::TunnelDisconnected));
        }
        if let Some(ip) = parsed_ip {
            return Ok(vec![ip]);
        }

        let addrs = (clean, port)
            .to_socket_addrs()
            .map_err(|_| self.drop_with(KillSwitchBlockReason::LanAccessBlocked))?;
        let mut resolved = Vec::new();
        for sa in addrs {
            let ip = sa.ip();
            if is_non_global_ip(ip) {
                return Err(self.drop_with(KillSwitchBlockReason::LanAccessBlocked));
            }
            resolved.push(ip);
        }
        if resolved.is_empty() {
            return Err(self.drop_with(KillSwitchBlockReason::LanAccessBlocked));
        }
        Ok(resolved)
    }
}

fn parse_valid_nonzero_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    (port != 0).then_some(port)
}

fn parse_ipv6_with_optional_zone(s: &str) -> Option<Ipv6Addr> {
    if let Ok(v6) = s.parse::<Ipv6Addr>() {
        return Some(v6);
    }
    let (addr_part, zone) = s.split_once('%')?;
    if zone.is_empty() || zone.contains('%') {
        return None;
    }
    addr_part.parse::<Ipv6Addr>().ok()
}

/// Strictly validates and normalizes an outbound destination host (stripping valid `[ipv6]`
/// brackets, valid non-zero `:port`, and trailing root dots). Returns `None` on any malformed
/// host, invalid/zero port, control character, whitespace, or delimiter injection so callers
/// fail closed.
fn parse_valid_destination_host(host: &str) -> Option<&str> {
    let h = host.trim();
    if h.is_empty() || h.len() > 255 || !h.is_ascii() {
        return None;
    }
    if h.bytes().any(|b| {
        b <= 0x20
            || b == 0x7F
            || matches!(
                b,
                b'@' | b'/' | b'\\' | b'?' | b'#' | b';' | b',' | b'"' | b'\''
            )
    }) {
        return None;
    }

    let extracted = if let Some(rest) = h.strip_prefix('[') {
        let (bracketed, after) = rest.split_once(']')?;
        if bracketed.is_empty()
            || bracketed.contains('[')
            || bracketed.contains(']')
            || after.contains('[')
            || after.contains(']')
        {
            return None;
        }
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            parse_valid_nonzero_port(port_str)?;
        }
        parse_ipv6_with_optional_zone(bracketed)?;
        bracketed
    } else {
        if h.contains('[') || h.contains(']') {
            return None;
        }
        let colon_count = h.bytes().filter(|&b| b == b':').count();
        match colon_count {
            0 => h,
            1 => {
                let (host_part, port_part) = h.rsplit_once(':')?;
                if host_part.is_empty() {
                    return None;
                }
                parse_valid_nonzero_port(port_part)?;
                host_part
            }
            _ => {
                parse_ipv6_with_optional_zone(h)?;
                h
            }
        }
    };

    let clean = extracted.trim_end_matches('.');
    if clean.is_empty() {
        return None;
    }
    if parse_any_ip_representation(clean).is_some() {
        return Some(clean);
    }
    // Not a literal/obfuscated IP: reject zone/plus/colon syntax and empty DNS labels
    if clean.contains(':') || clean.contains('%') || clean.contains('+') {
        return None;
    }
    if clean.split('.').any(|label| label.is_empty()) {
        return None;
    }
    // Reject malformed numeric IPv4 literals (e.g. leading-zero decimal octets with 8/9 like
    // `0169.254.169.254`, `127.0.0.08`, `02130706433`) whose final label is all digits or hex
    // — RFC 1123 / WHATWG URL standard forbids all-numeric/hex TLDs on DNS hostnames.
    if let Some(last_label) = clean.rsplit('.').next() {
        let is_all_digits = !last_label.is_empty() && last_label.bytes().all(|b| b.is_ascii_digit());
        let is_hex_literal = last_label
            .strip_prefix("0x")
            .or_else(|| last_label.strip_prefix("0X"))
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
        if is_all_digits || is_hex_literal {
            return None;
        }
    }
    Some(clean)
}

#[inline]
fn is_cleaned_host_local_or_non_global(cleaned: &str) -> bool {
    if cleaned.contains('%') || is_local_hostname_cleaned(cleaned) {
        return true;
    }
    if let Some(ip) = parse_any_ip_representation(cleaned) {
        if is_non_global_ip(ip) {
            return true;
        }
        // Fail closed on ambiguous leading-zero IPv4 notations (e.g. `02130706433`, which
        // POSIX `inet_aton` parses as octal `17.99.137.27` while decimal parsers resolve it
        // as `127.0.0.1`).
        if matches!(ip, IpAddr::V4(_))
            && cleaned.split('.').any(|part| {
                let p = part.strip_prefix('+').unwrap_or(part);
                p.len() > 1 && p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit())
            })
        {
            return true;
        }
        return false;
    }
    false
}

/// Checks whether an IPv4 address is loopback, private (RFC1918), CGNAT (100.64/10),
/// link-local (169.254/16), unspecified (0.0.0.0/8), multicast, broadcast, or reserved.
pub fn is_non_global_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || a == 0                                  // 0.0.0.0/8 ("this network")
        || (a == 100 && (64..=127).contains(&b))   // 100.64.0.0/10 CGNAT
        || (a == 192 && b == 0 && c == 0)          // 192.0.0.0/24 IETF protocol assignments
        || (a == 192 && b == 88 && c == 99)        // 192.88.99.0/24 deprecated 6to4 relay anycast (RFC 7526)
        || (a == 198 && (b == 18 || b == 19))      // 198.18.0.0/15 benchmarking
        || a >= 240                                // 240.0.0.0/4 reserved
}

/// Checks whether an IPv6 address is loopback, unspecified, link-local, ULA (fc00::/7),
/// deprecated site-local (fec0::/10), discard-only (100::/64), multicast, documentation,
/// benchmarking (2001:2::/48), non-global IETF protocol assignments (2001::/23 excluding global
/// exceptions), IPv4-mapped/compatible/SIIT (`::ffff:0:0/96`), or an IPv6 transition/tunneling
/// prefix (NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, 6to4 `2002::/16`, Teredo `2001::/32`).
pub fn is_non_global_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_non_global_ipv4(v4);
    }
    let segs = ip.segments();
    // Deprecated IPv4-compatible IPv6 (::/96, RFC 4291 / RFC 6890), SIIT (::ffff:0:0/96, RFC 2765),
    // and IANA-reserved 0000::/8 (except IPv4-mapped ::ffff:0:0/96 handled above).
    if segs[0] < 0x0100 || segs[..6] == [0, 0, 0, 0, 0xffff, 0] {
        return true;
    }
    // 2001::/23 IETF Protocol Assignments (RFC 2928, incl. Teredo 2001::/32),
    // excluding IANA globally-reachable exceptions
    let is_ietf_protocol_non_global = segs[0] == 0x2001
        && segs[1] < 0x0200
        && !(segs == [0x2001, 0x0001, 0, 0, 0, 0, 0, 1]
            || segs == [0x2001, 0x0001, 0, 0, 0, 0, 0, 2]
            || segs[1] == 0x0003
            || (segs[1] == 0x0004 && segs[2] == 0x0112)
            || (segs[1] & 0xfff0) == 0x0020
            || (segs[1] & 0xfff0) == 0x0030);

    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local Addresses
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
        || (segs[0] & 0xffc0) == 0xfec0 // fec0::/10 Deprecated Site-Local (RFC 3879)
        || segs[..4] == [0x0100, 0, 0, 0] // 100::/64 Discard-Only (RFC 6666)
        || (segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0) // 2001:2::/48 Benchmarking (RFC 5180)
        || is_ietf_protocol_non_global // 2001::/23 non-global IETF protocol assignments (incl. Teredo 2001::/32)
        || (segs[0] == 0x2001 && segs[1] == 0x0db8) // 2001:db8::/32 Documentation
        || (segs[0] & 0xfff0) == 0x3ff0 // 3fff::/20 Documentation (RFC 9637)
        || segs[0] == 0x5f00 // 5f00::/16 SRv6 SIDs (RFC 9602)
        || segs[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] // 64:ff9b::/96 NAT64 Well-Known Prefix (RFC 6052)
        || segs[..3] == [0x0064, 0xff9b, 0x0001] // 64:ff9b:1::/48 NAT64 Local-Use Prefix (RFC 8215)
        || segs[0] == 0x2002 // 2002::/16 6to4 Transition Prefix (RFC 3056)
}

pub fn is_non_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_global_ipv4(v4),
        IpAddr::V6(v6) => is_non_global_ipv6(v6),
    }
}

/// Parses standard IPv4/IPv6 plus legacy/obfuscated IPv4 notations (decimal `2130706433`,
/// hex `0x7f000001`, octal `0177.0.0.1`, short-form `127.1`) without heap allocation.
pub fn parse_any_ip_representation(host: &str) -> Option<IpAddr> {
    let bytes = host.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    // Fast-path reject regular hostnames (e.g. "example.com") with zero parsing overhead:
    // IPv6 always contains ':', while IPv4 / POSIX inet_aton starts with an ASCII digit (or '+').
    let has_colon = bytes.contains(&b':');
    if !has_colon && !bytes[0].is_ascii_digit() && bytes[0] != b'+' {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    // Strip IPv6 zone ID (e.g. fe80::1%eth0)
    if has_colon {
        if let Some((addr_part, _zone)) = host.split_once('%') {
            if let Ok(v6) = addr_part.parse::<Ipv6Addr>() {
                return Some(IpAddr::V6(v6));
            }
        }
        return None;
    }
    // Parse single-integer or multi-part POSIX inet_aton IPv4 (decimal, 0x hex, 0 octal) on stack
    let mut vals = [0u32; 4];
    let mut count = 0usize;
    for part in host.split('.') {
        if count == 4 || part.is_empty() {
            return None;
        }
        vals[count] = parse_posix_u32(part)?;
        count += 1;
    }
    let ipv4_u32 = match count {
        1 => vals[0],
        2 if vals[0] <= 0xff && vals[1] <= 0x00ff_ffff => (vals[0] << 24) | vals[1],
        3 if vals[0] <= 0xff && vals[1] <= 0xff && vals[2] <= 0xffff => {
            (vals[0] << 24) | (vals[1] << 16) | vals[2]
        }
        4 if vals[0] <= 0xff && vals[1] <= 0xff && vals[2] <= 0xff && vals[3] <= 0xff => {
            (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
        }
        _ => return None,
    };
    Some(IpAddr::V4(Ipv4Addr::from(ipv4_u32)))
}

fn parse_posix_u32(s: &str) -> Option<u32> {
    let s = s.strip_prefix('+').unwrap_or(s);
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() {
            return Some(0);
        }
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()
    } else if s.len() > 1 && s.starts_with('0') {
        if !s.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        u32::from_str_radix(&s[1..], 8).ok()
    } else {
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u32>().ok()
    }
}

#[inline]
fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    let hb = haystack.as_bytes();
    let sb = suffix.as_bytes();
    hb.len() >= sb.len() && hb[hb.len() - sb.len()..].eq_ignore_ascii_case(sb)
}

#[inline]
fn is_local_hostname_cleaned(cleaned: &str) -> bool {
    cleaned.is_empty()
        || cleaned.eq_ignore_ascii_case("localhost")
        || cleaned.eq_ignore_ascii_case("ip6-localhost")
        || cleaned.eq_ignore_ascii_case("ip6-loopback")
        || ends_with_ignore_ascii_case(cleaned, ".localhost")
        || ends_with_ignore_ascii_case(cleaned, ".local")
        || ends_with_ignore_ascii_case(cleaned, ".internal")
        || ends_with_ignore_ascii_case(cleaned, ".home.arpa")
}

pub fn is_rfc1918_or_local(host: &str) -> bool {
    let Some(cleaned) = parse_valid_destination_host(host) else {
        return true;
    };
    is_cleaned_host_local_or_non_global(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blocks_ipv6_transition_prefixes_nat64_6to4_teredo() {
        let ks = AtomicSocketKillSwitch::new(true, true);
        ks.set_tunnel_established(true);

        for transition_target in [
            "64:ff9b::127.0.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b::8.8.8.8",
            "64:ff9b:1::10.0.0.1",
            "64:ff9b:1:abcd::1",
            "2002:7f00:0001::1",
            "2002:c0a8:0101::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "2001::1",
        ] {
            let v6: Ipv6Addr = transition_target.parse().expect("valid ipv6 literal");
            assert!(
                is_non_global_ipv6(v6),
                "Expected transition IPv6 {} to be blocked",
                transition_target
            );
            assert_eq!(
                ks.authorize_outbound_packet(transition_target),
                Err(KillSwitchBlockReason::LanAccessBlocked),
                "KillSwitch must block {}",
                transition_target
            );
            assert_eq!(
                ks.authorize_outbound_ip(IpAddr::V6(v6)),
                Err(KillSwitchBlockReason::LanAccessBlocked)
            );
        }

        // Standard globally routable IPv6 addresses must remain permitted
        for global_v6 in ["2606:4700:4700::1111", "2001:4860:4860::8888", "2001:67c:24ec::78"] {
            let v6: Ipv6Addr = global_v6.parse().expect("valid global ipv6");
            assert!(!is_non_global_ipv6(v6));
            assert!(ks.authorize_outbound_ip(IpAddr::V6(v6)).is_ok());
        }
    }

    #[test]
    fn test_blocks_siit_sitelocal_discard_benchmark_ietf_and_host_port() {
        let ks = AtomicSocketKillSwitch::new(true, true);
        ks.set_tunnel_established(true);

        // SIIT ::ffff:0:0/96, deprecated Site-Local fec0::/10, Discard 100::/64,
        // Benchmarking 2001:2::/48, non-global 2001::/23
        for blocked_v6 in [
            "::ffff:0:127.0.0.1",
            "::ffff:0:10.0.0.1",
            "::ffff:0:169.254.169.254",
            "::ffff:0:8.8.8.8",
            "fec0::1",
            "feff::abcd",
            "100::1",
            "100::ffff:ffff:ffff:ffff",
            "2001:2::1",
            "2001:10::1",
        ] {
            let v6: Ipv6Addr = blocked_v6.parse().expect("valid ipv6 literal");
            assert!(
                is_non_global_ipv6(v6),
                "Expected non-global IPv6 {} to be blocked",
                blocked_v6
            );
            assert_eq!(
                ks.authorize_outbound_ip(IpAddr::V6(v6)),
                Err(KillSwitchBlockReason::LanAccessBlocked)
            );
            assert_eq!(
                ks.authorize_outbound_packet(blocked_v6),
                Err(KillSwitchBlockReason::LanAccessBlocked)
            );
        }

        // Globally reachable IANA exceptions inside 2001::/23 remain allowed
        for allowed_v6 in ["2001:1::1", "2001:1::2", "2001:3::1", "2001:4:112::1", "2001:20::1", "2001:30::1"] {
            let v6: Ipv6Addr = allowed_v6.parse().expect("valid global exception ipv6");
            assert!(
                !is_non_global_ipv6(v6),
                "Expected IANA global exception {} to be permitted",
                allowed_v6
            );
        }

        // host:port and [ipv6]:port inputs MUST be stripped before local/RFC1918 classification
        for local_with_port in [
            "localhost:8080",
            "localhost.:443",
            "sub.localhost:3000",
            "127.0.0.1:8080",
            "192.168.1.1:80",
            "169.254.169.254:80",
            "[::1]:8080",
            "[fe80::1]:443",
            "[::ffff:0:127.0.0.1]:8080",
            "[fec0::1]:80",
        ] {
            assert!(
                is_rfc1918_or_local(local_with_port),
                "Expected {} to be classified as local/non-global",
                local_with_port
            );
            assert_eq!(
                ks.authorize_outbound_packet(local_with_port),
                Err(KillSwitchBlockReason::LanAccessBlocked),
                "KillSwitch must block {}",
                local_with_port
            );
        }

        assert!(!is_rfc1918_or_local("example.com:443"));
        assert!(!is_rfc1918_or_local("[2606:4700:4700::1111]:443"));
        assert!(ks.authorize_outbound_packet("example.com:443").is_ok());
    }

    #[test]
    fn regression_plus_prefixed_octal_hex_and_bare_0x_blocked() {
        let ks = AtomicSocketKillSwitch::new(true, true);
        ks.set_tunnel_established(true);

        for obfuscated in [
            "+0177.0.0.1",
            "+0x7f000001",
            "+0X7f.0.0.1",
            "127.0.0.0x",
            "0x.0x.0x.0x",
            "+0.0.0.0",
        ] {
            assert!(
                is_rfc1918_or_local(obfuscated),
                "Expected obfuscated IPv4 '{obfuscated}' to be classified as local/non-global"
            );
            assert_eq!(
                ks.authorize_outbound_packet(obfuscated),
                Err(KillSwitchBlockReason::LanAccessBlocked),
                "KillSwitch must block '{obfuscated}'"
            );
        }
        assert_eq!(
            parse_any_ip_representation("+0177.0.0.1"),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(
            parse_any_ip_representation("+0x7f000001"),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(
            parse_any_ip_representation("127.0.0.0x"),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)))
        );
    }

    #[test]
    fn fail_closed_on_invalid_hosts_ports_zone_scoped_ipv6_and_ipv4_compatible() {
        let ks = AtomicSocketKillSwitch::new(true, true);
        ks.set_tunnel_established(true);

        // Invalid hosts, out-of-range/zero ports, malformed brackets, and zone-scoped IPv6
        // must fail closed even when block_lan_rfc1918 is disabled.
        let ks_lan_open = AtomicSocketKillSwitch::new(true, false);
        ks_lan_open.set_tunnel_established(true);

        for bad_target in [
            "",
            "   ",
            "...",
            "127.0.0.1:99999",
            "127.0.0.1:0",
            "127.0.0.1:80.",
            "[::1]:99999",
            "[::1]:0",
            "[::1",
            "[::1]evil",
            "[example.com]:443",
            "example.com:0",
            "example.com:abc",
            "foo:bar:baz",
            "user@example.com",
            "example.com/path",
            "bad\r\nhost",
            "a..example.com",
        ] {
            assert!(
                is_rfc1918_or_local(bad_target),
                "Expected invalid target '{bad_target}' to fail closed"
            );
            assert_eq!(
                ks.authorize_outbound_packet(bad_target),
                Err(KillSwitchBlockReason::LanAccessBlocked),
                "KillSwitch must reject '{bad_target}'"
            );
            assert_eq!(
                ks_lan_open.authorize_outbound_packet(bad_target),
                Err(KillSwitchBlockReason::LanAccessBlocked),
                "KillSwitch with LAN allowed must still fail closed on invalid '{bad_target}'"
            );
        }

        // Zone-scoped IPv6 (even with global prefix) is interface-local and must be blocked
        assert_eq!(
            ks.authorize_outbound_packet("2606:4700:4700::1111%eth0"),
            Err(KillSwitchBlockReason::LanAccessBlocked)
        );
        assert_eq!(
            ks.authorize_outbound_packet("[2606:4700:4700::1111%eth0]:443"),
            Err(KillSwitchBlockReason::LanAccessBlocked)
        );

        // Port 0 in authorize_outbound_host_and_dns must fail closed
        assert_eq!(
            ks.authorize_outbound_host_and_dns("1.1.1.1", 0),
            Err(KillSwitchBlockReason::LanAccessBlocked)
        );
        assert_eq!(
            ks.authorize_outbound_host_and_dns("1.1.1.1", 443),
            Ok(vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))])
        );

        // Deprecated IPv4-compatible ::8.8.8.8, RFC 9637 3fff::/20, RFC 9602 5f00::/16, RFC 7526 192.88.99.1
        for non_global in ["::8.8.8.8", "3fff::1", "5f00::1", "192.88.99.1"] {
            let ip: IpAddr = non_global.parse().expect("valid ip");
            assert!(is_non_global_ip(ip), "Expected {non_global} to be non-global");
            assert_eq!(
                ks.authorize_outbound_ip(ip),
                Err(KillSwitchBlockReason::LanAccessBlocked)
            );
        }

        // Dual-stack IPv4-mapped public IPv4 remains allowed while mapped private/loopback is blocked
        let mapped_pub: IpAddr = "::ffff:1.1.1.1".parse().unwrap();
        let mapped_priv: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        assert!(!is_non_global_ip(mapped_pub));
        assert!(is_non_global_ip(mapped_priv));
        assert!(ks.authorize_outbound_ip(mapped_pub).is_ok());
        assert_eq!(
            ks.authorize_outbound_ip(mapped_priv),
            Err(KillSwitchBlockReason::LanAccessBlocked)
        );
    }
}
