//! `singularity-browser-extras` — Userscripts, keybinds, PWA registry,
//! Vim modal engine, custom cursors, OLED themes, and WGSL shaders.

pub mod appearance;
pub mod cursor;
pub mod keybinds;
pub mod pwa;
pub mod userscripts;
pub mod vim;

pub use appearance::{shaders, theme};

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[inline]
pub(crate) fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

#[inline]
pub(crate) fn ends_with_ascii_ci(s: &str, suffix: &str) -> bool {
    let Some(start) = s.len().checked_sub(suffix.len()) else {
        return false;
    };
    s.is_char_boundary(start) && s[start..].eq_ignore_ascii_case(suffix)
}

/// Parses standard dotted-quad, shorthand (`127.1`), decimal (`2130706433`),
/// octal (`0177.0.0.1`), and hex (`0x7f000001`) IPv4 literals.
pub(crate) fn parse_flexible_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    let mut vals = [0u32; 4];
    let mut len = 0usize;
    for p in host.split('.') {
        if len >= 4 || p.is_empty() {
            return None;
        }
        let v = if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            u32::from_str_radix(hex, 16).ok()?
        } else if p.starts_with('0') && p.len() > 1 {
            if !p.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                return None;
            }
            u32::from_str_radix(p, 8).ok()?
        } else {
            p.parse::<u32>().ok()?
        };
        vals[len] = v;
        len += 1;
    }
    let addr = match &vals[..len] {
        [a] => *a,
        [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => (a << 24) | b,
        [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => (a << 24) | (b << 16) | c,
        [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
            (a << 24) | (b << 16) | (c << 8) | d
        }
        _ => return None,
    };
    Some(std::net::Ipv4Addr::from(addr))
}

/// Returns `true` for any IPv4 address outside globally routable public unicast space
/// (RFC 1918, loopback, 0/8, CGNAT 100.64/10, link-local/metadata 169.254/16,
/// 192.0.0/24, benchmarking 198.18/15, multicast, reserved 240/4, broadcast, and
/// optionally RFC 5737 documentation blocks).
pub(crate) fn is_non_global_ipv4(v4: std::net::Ipv4Addr, block_documentation: bool) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_unspecified()
        || o[0] == 0
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (block_documentation && v4.is_documentation())
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] & 0xFE) == 18)
        || o[0] >= 240
}

/// Returns `true` for any IPv6 address outside globally routable public unicast space
/// (loopback, unspecified, deprecated IPv4-compatible `::/96`, IPv4-mapped non-global,
/// ULA `fc00::/7`, link-local `fe80::/10`, site-local `fec0::/10`, NAT64 `64:ff9b::/96`
/// and `64:ff9b:1::/48`, discard `100::/64`, Teredo `2001::/32`, 6to4 with non-global IPv4,
/// multicast `ff00::/8`, and optionally RFC 3849 documentation `2001:db8::/32`).
pub(crate) fn is_non_global_ipv6(v6: std::net::Ipv6Addr, block_documentation: bool) -> bool {
    let s = v6.segments();
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    // Deprecated IPv4-compatible IPv6 ::/96 (covers ::, ::1, ::127.0.0.1, ::169.254.169.254)
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return true;
    }
    // IPv4-mapped IPv6 ::ffff:0:0/96
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_non_global_ipv4(v4, block_documentation);
    }
    // ULA fc00::/7, link-local fe80::/10, deprecated site-local fec0::/10
    if (s[0] & 0xFE00) == 0xFC00 || (s[0] & 0xFFC0) == 0xFE80 || (s[0] & 0xFFC0) == 0xFEC0 {
        return true;
    }
    // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
    if s[0] == 0x0064
        && s[1] == 0xFF9B
        && ((s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) || s[2] == 0x0001)
    {
        return true;
    }
    // Discard-only prefix 100::/64
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return true;
    }
    // Teredo 2001::/32
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return true;
    }
    // Documentation 2001:db8::/32
    if block_documentation && s[0] == 0x2001 && s[1] == 0x0DB8 {
        return true;
    }
    // 6to4 2002::/16 carrying embedded IPv4
    if s[0] == 0x2002 {
        let embedded = std::net::Ipv4Addr::new(
            (s[1] >> 8) as u8,
            s[1] as u8,
            (s[2] >> 8) as u8,
            s[2] as u8,
        );
        return is_non_global_ipv4(embedded, block_documentation);
    }
    false
}

/// Returns `true` when `raw_host` names localhost, mDNS `.local`, cloud metadata, or any
/// non-globally-routable IPv4/IPv6 literal (including flexible hex/octal/shorthand IPv4).
pub(crate) fn is_non_global_host(raw_host: &str, block_documentation: bool) -> bool {
    let trimmed = raw_host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    let bare_with_zone = trimmed.trim_start_matches('[').trim_end_matches(']');
    let bare = bare_with_zone.split('%').next().unwrap_or(bare_with_zone);
    if bare.eq_ignore_ascii_case("localhost")
        || ends_with_ascii_ci(bare, ".localhost")
        || ends_with_ascii_ci(bare, ".local")
        || bare.eq_ignore_ascii_case("metadata.google.internal")
        || bare == "::1"
        || bare == "::"
    {
        return true;
    }
    if let Some(v4) = parse_flexible_ipv4(bare) {
        return is_non_global_ipv4(v4, block_documentation);
    }
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => is_non_global_ipv4(v4, block_documentation),
            std::net::IpAddr::V6(v6) => is_non_global_ipv6(v6, block_documentation),
        };
    }
    false
}

/// Atomic sibling-temp write (`create_dir_all` + `create_new` O_EXCL retry + `sync_all`
/// + atomic `.bak` rotation + rename).
pub(crate) fn atomic_write_file(
    path: &Path,
    bytes: &[u8],
    fallback_stem: &str,
) -> std::io::Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(fallback_stem);

    let create_unique = |suffix: &str| -> std::io::Result<(std::path::PathBuf, fs::File)> {
        for _ in 0..32 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = path.with_file_name(format!(".{stem}.{suffix}.{}.{seq}", std::process::id()));
            match fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
                Ok(f) => return Ok((tmp, f)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file",
        ))
    };

    let (tmp, mut f) = create_unique("tmp")?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);

    if path.exists() {
        let mut bak_name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
        bak_name.push(".bak");
        let bak_path = path.with_file_name(bak_name);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let bak_tmp = path.with_file_name(format!(".{stem}.bak.tmp.{}.{seq}", std::process::id()));
        let staged = fs::hard_link(path, &bak_tmp).is_ok() || fs::copy(path, &bak_tmp).is_ok();
        if staged {
            let _ = fs::rename(&bak_tmp, &bak_path);
        }
        let _ = fs::remove_file(&bak_tmp);
    }

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}
