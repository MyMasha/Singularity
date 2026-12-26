//! Complete Proxy Profile Engine (HTTP / HTTPS / SOCKS4 / SOCKS5 / SOCKS5h / PAC / NO_PROXY),
//! Tab / Container / Domain Split-Tunneling Router, Tor `.onion` Isolation Config,
//! and Pure-Rust Loopback TCP Proxy Bridge (`127.0.0.1:0` — SOCKS5 RFC 1928 + RFC 1929 & HTTP CONNECT).

use crate::killswitch::{parse_any_ip_representation, AtomicSocketKillSwitch};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fmt::{self, Write as _};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECT_ADDRS: usize = 4;
const RELAY_POLL_TIMEOUT: Duration = Duration::from_millis(250);
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 256;
const WORKER_STACK_SIZE: usize = 256 * 1024;
const WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_IDLE_WORKERS: usize = 32;
const RELAY_BUF_SIZE: usize = 16 * 1024;
const MAX_CHUNKS_PER_POLL: usize = 8;

fn default_true() -> bool {
    true
}

/// Supported manual proxy transport schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyScheme {
    Http,
    Https,
    Socks4,
    Socks5,
    Socks5h,
}

impl ProxyScheme {
    pub fn as_scheme_str(&self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks4 => "socks4",
            Self::Socks5 => "socks5",
            Self::Socks5h => "socks5h",
        }
    }

    /// Returns the Chromium/CEF `fixed_servers` server URI scheme.
    pub fn cef_server_scheme(&self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks4 => "socks4",
            Self::Socks5 | Self::Socks5h => "socks5",
        }
    }

    /// Returns `true` if DNS resolution is performed remotely by the proxy by default.
    pub fn is_remote_dns_default(&self) -> bool {
        matches!(self, Self::Http | Self::Https | Self::Socks5h)
    }
}

/// Proxy resolution mode for a Singularity profile or container.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ProxyMode {
    /// Direct connection without an external proxy.
    #[default]
    Direct,
    /// Inherit operating-system proxy settings.
    System,
    /// Explicit manual proxy endpoint (passwords are referenced via opaque vault IDs only).
    Manual {
        scheme: ProxyScheme,
        host: String,
        port: u16,
        remote_dns: bool,
        username: Option<String>,
        encrypted_password_ref: Option<String>,
    },
    /// Proxy Auto-Configuration (PAC) JavaScript URL with optional offline cached script.
    PacScript {
        url: String,
        cached_script: Option<String>,
    },
}

/// Complete proxy profile configuration including `NO_PROXY` / CIDR / wildcard bypass rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProfileConfig {
    pub mode: ProxyMode,
    #[serde(default)]
    pub bypass_list: Vec<String>,
}

impl Default for ProxyProfileConfig {
    fn default() -> Self {
        Self::direct()
    }
}

impl ProxyProfileConfig {
    pub fn direct() -> Self {
        Self {
            mode: ProxyMode::Direct,
            bypass_list: default_local_bypass_list(),
        }
    }

    pub fn system() -> Self {
        Self {
            mode: ProxyMode::System,
            bypass_list: default_local_bypass_list(),
        }
    }

    pub fn manual(
        scheme: ProxyScheme,
        host: impl Into<String>,
        port: u16,
        remote_dns: bool,
        username: Option<String>,
        encrypted_password_ref: Option<String>,
        bypass_list: Vec<String>,
    ) -> Self {
        Self {
            mode: ProxyMode::Manual {
                scheme,
                host: host.into(),
                port,
                remote_dns,
                username,
                encrypted_password_ref,
            },
            bypass_list,
        }
    }

    pub fn pac(url: impl Into<String>, cached_script: Option<String>) -> Self {
        Self {
            mode: ProxyMode::PacScript {
                url: url.into(),
                cached_script,
            },
            bypass_list: Vec::new(),
        }
    }

    /// Evaluates whether `host` matches any entry in `bypass_list`
    /// (supports exact domains, wildcards `*.local`, CIDR IPv4/IPv6 `192.168.0.0/16`, `localhost`, `<local>`).
    pub fn should_bypass(&self, host: &str) -> bool {
        if self.bypass_list.is_empty() {
            return false;
        }
        let parsed = ParsedHost::parse(host);
        self.bypass_list
            .iter()
            .any(|rule| parsed_host_matches_pattern(&parsed, rule))
    }

    /// Strictly validates `host`, `port`, `bypass_list` entries, and PAC URL scheme so
    /// CEF/Chromium proxy preferences and upstream proxy dials cannot be injected or downgraded.
    pub fn validate(&self) -> Result<(), String> {
        for entry in &self.bypass_list {
            if !is_valid_bypass_entry(entry) {
                return Err(format!("Invalid proxy bypass_list entry '{}'", entry));
            }
        }
        match &self.mode {
            ProxyMode::Direct | ProxyMode::System => Ok(()),
            ProxyMode::PacScript { url, cached_script } => {
                if url.chars().any(|c| c.is_control()) {
                    return Err("PAC URL contains control characters".into());
                }
                let trimmed = url.trim();
                let has_cached = cached_script
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                if trimmed.is_empty() && !has_cached {
                    return Err(
                        "PAC profile must specify an https:// URL or non-empty cached_script"
                            .into(),
                    );
                }
                if !trimmed.is_empty() && !is_valid_pac_url(trimmed) {
                    return Err(format!(
                        "PAC URL '{}' must use https:// with a valid host and no userinfo/whitespace",
                        trimmed
                    ));
                }
                Ok(())
            }
            ProxyMode::Manual {
                host,
                port,
                username,
                ..
            } => {
                if !is_valid_proxy_host(host) {
                    return Err(format!("Invalid manual proxy host '{}'", host));
                }
                if *port == 0 {
                    return Err("Manual proxy port must be non-zero".into());
                }
                if let Some(u) = username {
                    if u.chars().any(|c| c.is_control()) {
                        return Err("Manual proxy username contains control characters".into());
                    }
                }
                Ok(())
            }
        }
    }

    /// Fallible CEF `proxy` preference JSON exporter enforcing strict host, bypass_list, and PAC URL validation.
    pub fn try_to_cef_proxy_pref_json(&self) -> Result<String, String> {
        self.validate()?;
        match &self.mode {
            ProxyMode::Direct => Ok(r#"{"mode":"direct"}"#.to_string()),
            ProxyMode::System => Ok(r#"{"mode":"system"}"#.to_string()),
            ProxyMode::PacScript { url, cached_script } => {
                let effective_url = if !url.trim().is_empty() {
                    url.trim().to_string()
                } else if let Some(script) = cached_script {
                    format!(
                        "data:application/x-ns-proxy-autoconfig;base64,{}",
                        BASE64.encode(script.as_bytes())
                    )
                } else {
                    String::new()
                };
                let mandatory = !effective_url.is_empty();
                Ok(format!(
                    r#"{{"mode":"pac_script","pac_url":"{}","pac_mandatory":{}}}"#,
                    escape_json_str(&effective_url),
                    mandatory
                ))
            }
            ProxyMode::Manual {
                scheme,
                host,
                port,
                remote_dns,
                ..
            } => {
                let formatted_host = format_host_for_uri(host);
                let server = format!("{}://{}:{}", scheme.cef_server_scheme(), formatted_host, port);
                let bypass = self.bypass_list.join(";");
                let effective_remote_dns = *remote_dns || *scheme == ProxyScheme::Socks5h;
                Ok(format!(
                    r#"{{"mode":"fixed_servers","server":"{}","bypass_list":"{}","scheme":"{}","remote_dns":{}}}"#,
                    escape_json_str(&server),
                    escape_json_str(&bypass),
                    scheme.as_scheme_str(),
                    effective_remote_dns
                ))
            }
        }
    }

    /// Serializes this proxy configuration into Chromium/CEF `proxy` preference JSON
    /// (`CefRequestContext::SetPreference("proxy", ...)`). Never embeds password material or vault refs.
    /// Fails closed (mandatory empty PAC script) if validation fails so malformed rules cannot be injected.
    pub fn to_cef_proxy_pref_json(&self) -> String {
        match self.try_to_cef_proxy_pref_json() {
            Ok(json) => json,
            Err(_) => {
                r#"{"mode":"pac_script","pac_url":"","pac_mandatory":true,"error":"invalid_proxy_config"}"#
                    .to_string()
            }
        }
    }
}

fn has_valid_proxy_token_chars(s: &str, allow_slash: bool) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, ';' | ',' | '=' | '@' | '\\' | '?' | '#' | '"' | '\'')
                || (!allow_slash && c == '/')
        })
}

fn is_valid_proxy_host(host: &str) -> bool {
    if !has_valid_proxy_token_chars(host, false) || !host.is_ascii() {
        return false;
    }
    if host.contains(':') || host.contains('[') || host.contains(']') {
        let inner = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        return inner.parse::<Ipv6Addr>().is_ok();
    }
    let trimmed = host.trim_end_matches('.');
    !(trimmed.is_empty() || trimmed.split('.').any(|label| label.is_empty()))
}

fn is_valid_bypass_entry(entry: &str) -> bool {
    if !has_valid_proxy_token_chars(entry, true) {
        return false;
    }
    if let Some((net_str, prefix_str)) = entry.split_once('/') {
        if prefix_str.contains('/') {
            return false;
        }
        let Ok(prefix_len) = prefix_str.parse::<u32>() else {
            return false;
        };
        return match net_str.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => prefix_len <= 32,
            Ok(IpAddr::V6(_)) => prefix_len <= 128,
            Err(_) => false,
        };
    }
    true
}

fn is_valid_pac_url(url: &str) -> bool {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Some(rest) = url
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("https://"))
        .map(|_| &url[8..])
    else {
        return false;
    };
    let authority = rest.split(&['/', '?', '#'][..]).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_inner, after_close)) = after_open.split_once(']') else {
            return false;
        };
        if ipv6_inner.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        if !after_close.is_empty() {
            let Some(port_str) = after_close.strip_prefix(':') else {
                return false;
            };
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            let Ok(port) = port_str.parse::<u16>() else {
                return false;
            };
            if port == 0 {
                return false;
            }
        }
        return true;
    }
    if authority.contains('[') || authority.contains(']') {
        return false;
    }
    let colon_count = authority.bytes().filter(|&b| b == b':').count();
    if colon_count > 1 {
        // Reject unbracketed IPv6 literals per RFC 3986 §3.2.2
        return false;
    }
    let (host, port) = if let Some((h, p)) = authority.split_once(':') {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(parsed_port) = p.parse::<u16>() else {
            return false;
        };
        (h, Some(parsed_port))
    } else {
        (authority, None)
    };
    port != Some(0) && is_valid_proxy_host(host)
}

fn default_local_bypass_list() -> Vec<String> {
    vec![
        "localhost".into(),
        "127.0.0.1".into(),
        "::1".into(),
        "*.local".into(),
    ]
}

/// Dedicated Tor `.onion` hidden-service SOCKS5h routing configuration with per-tab/container
/// circuit isolation (Tor `IsolateSOCKSAuth` over RFC 1929).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorOnionProxyConfig {
    pub enabled: bool,
    pub socks5h_host: String,
    pub socks5h_port: u16,
    /// Fail-closed protection: reject `.onion` requests when Tor routing is disabled so
    /// `.onion` domains never leak to clearnet DNS resolvers.
    #[serde(default = "default_true")]
    pub block_onion_when_disabled: bool,
    /// Assign distinct RFC 1929 credentials per `(container_id, tab_id)` for Tor stream isolation.
    #[serde(default = "default_true")]
    pub isolate_by_container_and_tab: bool,
}

impl Default for TorOnionProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            socks5h_host: "127.0.0.1".into(),
            socks5h_port: 9050,
            block_onion_when_disabled: true,
            isolate_by_container_and_tab: true,
        }
    }
}

impl TorOnionProxyConfig {
    /// Creates an enabled local Tor SOCKS5h configuration (default Tor daemon port `9050`).
    pub fn enabled_local(port: u16) -> Self {
        Self {
            enabled: true,
            socks5h_port: port,
            ..Self::default()
        }
    }

    /// Computes a deterministic, collision-resistant stream-isolation credential for Tor
    /// `IsolateSOCKSAuth` bounded within RFC 1929's 255-byte username limit.
    /// Rejects separator/control characters (`:`, `=`, whitespace, controls) by hashing them.
    pub fn stream_isolation_key(&self, tab_id: Option<u64>, container_id: Option<&str>) -> String {
        if !self.isolate_by_container_and_tab {
            return "singularity-onion:shared".to_string();
        }
        let c = container_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        let has_unsafe_chars = c
            .chars()
            .any(|ch| ch == ':' || ch == '=' || ch.is_control() || ch.is_whitespace());
        let plain = if !has_unsafe_chars {
            let candidate = match tab_id {
                Some(tid) => format!("singularity-onion:c={}:t={}", c, tid),
                None => format!("singularity-onion:c={}", c),
            };
            (candidate.len() <= 255).then_some(candidate)
        } else {
            None
        };
        if let Some(key) = plain {
            return key;
        }
        let mut hasher = Sha256::new();
        hasher.update((c.len() as u64).to_le_bytes());
        hasher.update(c.as_bytes());
        let digest = hasher.finalize();
        let mut out = String::with_capacity(112);
        out.push_str("singularity-onion:h=");
        for b in digest {
            let _ = write!(out, "{:02x}", b);
        }
        if let Some(tid) = tab_id {
            let _ = write!(out, ":t={}", tid);
        }
        out
    }

    /// Exports this Tor config as a strict `ProxyProfileConfig` (`socks5h`, `remote_dns: true`, empty bypass list).
    pub fn to_proxy_profile_config(&self, isolation_user: Option<&str>) -> ProxyProfileConfig {
        ProxyProfileConfig {
            mode: ProxyMode::Manual {
                scheme: ProxyScheme::Socks5h,
                host: self.socks5h_host.clone(),
                port: self.socks5h_port,
                remote_dns: true,
                username: isolation_user.map(|s| s.to_string()),
                encrypted_password_ref: None,
            },
            bypass_list: Vec::new(),
        }
    }
}

/// Returns `true` if `host` is a `.onion` hidden-service hostname (RFC 7686).
pub fn is_onion_host(host: &str) -> bool {
    ParsedHost::parse(host).is_onion()
}

/// Target routing action for split-tunneling rules (domain, container, or tab).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitTunnelTarget {
    /// Bypass the VPN tunnel and connect directly (still subject to kill-switch emergency lockdown / LAN policy).
    BypassDirect,
    /// Pin matching traffic to a specific Mullvad WireGuard relay hostname (e.g. `"ch-zrh-wg-001"`).
    ForceRelay(String),
    /// Route matching traffic through a named [`ProxyProfileConfig`].
    UseProxyProfile(String),
    /// Explicitly block matching traffic regardless of tunnel state.
    Block,
}

/// Domain/IP/CIDR split-tunneling rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitTunnelRule {
    /// Domain, wildcard (`*.example.com`, `*.local`), IP, or CIDR (`192.168.0.0/16`).
    pub pattern: String,
    pub target: SplitTunnelTarget,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub note: Option<String>,
}

impl SplitTunnelRule {
    fn new(pattern: impl Into<String>, target: SplitTunnelTarget) -> Self {
        Self {
            pattern: pattern.into(),
            target,
            enabled: true,
            note: None,
        }
    }

    pub fn bypass_direct(pattern: impl Into<String>) -> Self {
        Self::new(pattern, SplitTunnelTarget::BypassDirect)
    }

    pub fn force_relay(pattern: impl Into<String>, relay_hostname: impl Into<String>) -> Self {
        Self::new(pattern, SplitTunnelTarget::ForceRelay(relay_hostname.into()))
    }

    pub fn use_proxy_profile(pattern: impl Into<String>, profile_name: impl Into<String>) -> Self {
        Self::new(
            pattern,
            SplitTunnelTarget::UseProxyProfile(profile_name.into()),
        )
    }

    pub fn block(pattern: impl Into<String>) -> Self {
        Self::new(pattern, SplitTunnelTarget::Block)
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }

    pub fn matches_host(&self, host: &str) -> bool {
        self.enabled && host_matches_pattern(host, &self.pattern)
    }
}

/// Indicates which routing layer produced a [`RouteDecision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteSource {
    TorOnionIsolation,
    DomainRule,
    TabOverride,
    ContainerRule,
    DefaultTunnel,
}

/// Effective routing decision for a browser/socket request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteDecision {
    BypassDirect {
        reason: String,
    },
    MullvadRelay {
        relay_hostname: String,
        source: RouteSource,
    },
    ProxyProfile {
        profile_name: String,
        source: RouteSource,
    },
    TorOnionSocks5h {
        socks5h_host: String,
        socks5h_port: u16,
        stream_isolation_key: String,
    },
    Blocked {
        reason: String,
    },
}

/// Aggregated split-tunneling policy combining domain rules, container rules, per-tab overrides,
/// default relay fallback, and optional Tor `.onion` isolation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitTunnelPolicy {
    #[serde(default)]
    pub domain_rules: Vec<SplitTunnelRule>,
    #[serde(default)]
    pub container_rules: HashMap<String, SplitTunnelTarget>,
    #[serde(default)]
    pub per_tab_relay_overrides: HashMap<u64, String>,
    #[serde(default)]
    pub default_relay_hostname: Option<String>,
    #[serde(default)]
    pub tor_onion_config: Option<TorOnionProxyConfig>,
}

impl SplitTunnelPolicy {
    /// Resolves the effective route for a request using deterministic precedence:
    /// 1. `.onion` isolation (Tor SOCKS5h or fail-closed block)
    /// 2. Domain split-tunnel rules
    /// 3. Per-tab relay overrides
    /// 4. Per-container rules
    /// 5. Default Mullvad relay (or direct if none configured)
    pub fn resolve_route_for_request(
        &self,
        tab_id: Option<u64>,
        container_id: Option<&str>,
        host: &str,
    ) -> RouteDecision {
        resolve_route_for_request(
            tab_id,
            container_id,
            host,
            &self.domain_rules,
            &self.container_rules,
            &self.per_tab_relay_overrides,
            self.default_relay_hostname.as_deref(),
            self.tor_onion_config.as_ref(),
        )
    }
}

/// Pure function resolving the effective route for `(tab_id, container_id, host)`.
#[allow(clippy::too_many_arguments)]
pub fn resolve_route_for_request(
    tab_id: Option<u64>,
    container_id: Option<&str>,
    host: &str,
    domain_rules: &[SplitTunnelRule],
    container_rules: &HashMap<String, SplitTunnelTarget>,
    per_tab_relay_overrides: &HashMap<u64, String>,
    default_relay_hostname: Option<&str>,
    tor_onion_config: Option<&TorOnionProxyConfig>,
) -> RouteDecision {
    resolve_route_inner(
        tab_id,
        container_id,
        host,
        container_rules,
        per_tab_relay_overrides,
        default_relay_hostname,
        tor_onion_config,
        |parsed| {
            domain_rules
                .iter()
                .find(|r| r.enabled && parsed_host_matches_pattern(parsed, &r.pattern))
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_route_inner<'a>(
    tab_id: Option<u64>,
    container_id: Option<&str>,
    host: &str,
    container_rules: &HashMap<String, SplitTunnelTarget>,
    per_tab_relay_overrides: &HashMap<u64, String>,
    default_relay_hostname: Option<&str>,
    tor_onion_config: Option<&TorOnionProxyConfig>,
    find_domain_rule: impl FnOnce(&ParsedHost<'_>) -> Option<&'a SplitTunnelRule>,
) -> RouteDecision {
    let parsed = ParsedHost::parse(host);
    if parsed.clean_host.is_empty() {
        return RouteDecision::Blocked {
            reason: "Empty destination host (fail-closed)".into(),
        };
    }

    // 1. Strict `.onion` hidden-service isolation (RFC 7686 — fail-closed by default even when None)
    if parsed.is_onion() {
        match tor_onion_config {
            Some(tor_cfg) if tor_cfg.enabled => {
                return RouteDecision::TorOnionSocks5h {
                    socks5h_host: tor_cfg.socks5h_host.clone(),
                    socks5h_port: tor_cfg.socks5h_port,
                    stream_isolation_key: tor_cfg.stream_isolation_key(tab_id, container_id),
                };
            }
            Some(tor_cfg) if !tor_cfg.block_onion_when_disabled => {}
            _ => {
                return RouteDecision::Blocked {
                    reason: "Tor .onion routing is disabled or unconfigured (fail-closed to prevent clearnet DNS leak)".into(),
                };
            }
        }
    }

    // 2. Domain-level split-tunnel rules (first matching enabled rule wins)
    if let Some(rule) = find_domain_rule(&parsed) {
        return target_to_decision(&rule.target, RouteSource::DomainRule, || {
            format!("Matched domain rule '{}'", rule.pattern)
        });
    }

    // 3. Per-tab relay override
    if let Some(tid) = tab_id {
        if let Some(relay_hostname) = per_tab_relay_overrides.get(&tid) {
            return RouteDecision::MullvadRelay {
                relay_hostname: relay_hostname.clone(),
                source: RouteSource::TabOverride,
            };
        }
    }

    // 4. Per-container split-tunnel target
    if let Some(cid) = container_id {
        if let Some(target) = container_rules.get(cid) {
            return target_to_decision(target, RouteSource::ContainerRule, || {
                format!("Matched container '{}' rule", cid)
            });
        }
    }

    // 5. Default active Mullvad relay or direct fallback
    if let Some(default_relay) = default_relay_hostname {
        RouteDecision::MullvadRelay {
            relay_hostname: default_relay.to_string(),
            source: RouteSource::DefaultTunnel,
        }
    } else {
        RouteDecision::BypassDirect {
            reason: "No default Mullvad relay configured".into(),
        }
    }
}

fn target_to_decision(
    target: &SplitTunnelTarget,
    source: RouteSource,
    reason: impl FnOnce() -> String,
) -> RouteDecision {
    match target {
        SplitTunnelTarget::BypassDirect => RouteDecision::BypassDirect { reason: reason() },
        SplitTunnelTarget::ForceRelay(relay) => RouteDecision::MullvadRelay {
            relay_hostname: relay.clone(),
            source,
        },
        SplitTunnelTarget::UseProxyProfile(profile) => RouteDecision::ProxyProfile {
            profile_name: profile.clone(),
            source,
        },
        SplitTunnelTarget::Block => RouteDecision::Blocked { reason: reason() },
    }
}

/// Errors returned by [`LoopbackProxyBridge`].
#[derive(Debug, Error)]
pub enum ProxyBridgeError {
    #[error("Failed to bind loopback proxy listener: {0}")]
    BindFailed(#[from] io::Error),
    #[error("Loopback proxy bridge refuses non-loopback bind address")]
    NonLoopbackBindForbidden,
}

/// Serializable live telemetry snapshot of [`LoopbackProxyBridge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopbackBridgeStatus {
    pub running: bool,
    pub port: Option<u16>,
    pub require_auth: bool,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub active_connections: usize,
    pub total_connections: u64,
    pub blocked_requests: u64,
    pub auth_failures: u64,
    pub tor_onion_enabled: bool,
}

/// Zeroize-on-drop wrapper for the loopback bridge's ephemeral RFC 1929 / Basic session token.
#[derive(Zeroize, ZeroizeOnDrop)]
struct SessionToken(String);

impl SessionToken {
    fn generate() -> Self {
        let mut raw = [0u8; 24];
        OsRng.fill_bytes(&mut raw);
        let encoded = BASE64.encode(raw);
        raw.zeroize();
        Self(encoded)
    }

    fn as_str(&self) -> &str {
        &self.0
    }

    fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

struct WorkerPool {
    queue: VecDeque<(TcpStream, ActiveConnGuard)>,
    idle_workers: usize,
    workers: Vec<JoinHandle<()>>,
}

struct WorkerBuffers {
    c2u: Box<[u8]>,
    u2c: Box<[u8]>,
    http_hdr: Vec<u8>,
}

impl WorkerBuffers {
    fn new() -> Self {
        Self {
            c2u: vec![0u8; RELAY_BUF_SIZE].into_boxed_slice(),
            u2c: vec![0u8; RELAY_BUF_SIZE].into_boxed_slice(),
            http_hdr: Vec::with_capacity(1024),
        }
    }
}

struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> fmt::Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > N {
            return Err(fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

#[repr(align(64))]
struct CachePadded<T>(T);

/// Pre-parsed target host evaluated once before iterating over split-tunnel or bypass rules.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ParsedHost<'a> {
    pub(crate) clean_host: &'a str,
    pub(crate) port: Option<u16>,
    pub(crate) ip: Option<IpAddr>,
}

impl<'a> ParsedHost<'a> {
    #[inline]
    pub(crate) fn parse(host: &'a str) -> Self {
        let (raw_host, port) = split_host_and_port(host);
        let clean_host = raw_host.trim_end_matches('.');
        let ip = if clean_host.is_empty() {
            None
        } else {
            parse_host_ip(clean_host)
        };
        Self {
            clean_host,
            port,
            ip,
        }
    }

    #[inline]
    pub(crate) fn is_onion(&self) -> bool {
        let is_idna_dot = |c: char| matches!(c, '.' | '\u{3002}' | '\u{FF0E}' | '\u{FF61}');
        let trimmed = self.clean_host.trim_end_matches(is_idna_dot);
        let Some(dot_idx) = trimmed.rfind(is_idna_dot) else {
            return false;
        };
        let sep_len = trimmed[dot_idx..]
            .chars()
            .next()
            .map_or(0, char::len_utf8);
        let prefix = &trimmed[..dot_idx];
        let tld = &trimmed[dot_idx + sep_len..];
        !prefix.is_empty() && tld.eq_ignore_ascii_case("onion")
    }
}

#[derive(Debug, Clone, Copy)]
enum CidrSpec {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl CidrSpec {
    #[inline]
    fn matches_ip(self, ip: IpAddr) -> bool {
        match self {
            Self::V4 { net, mask } => match normalize_ip(ip) {
                IpAddr::V4(v4) => (u32::from(v4) & mask) == net,
                IpAddr::V6(_) => false,
            },
            // Compare unmapped IPv6 bytes so mapped CIDRs with prefix < 96 (e.g. ::ffff:0.0.0.0/64)
            // still match IPv4-mapped IPv6 targets (e.g. ::ffff:192.168.1.1).
            Self::V6 { net, mask } => match ip {
                IpAddr::V6(v6) => (u128::from(v6) & mask) == net,
                IpAddr::V4(_) => false,
            },
        }
    }
}

fn parse_cidr(cidr: &str) -> Option<CidrSpec> {
    let (net_str, prefix_str) = cidr.split_once('/')?;
    let prefix_len = prefix_str.trim().parse::<u32>().ok()?;
    let net_ip = parse_host_ip(net_str.trim())?;
    let mask_v4 = |p: u32| if p == 0 { 0u32 } else { !0u32 << (32 - p) };
    let mask_v6 = |p: u32| if p == 0 { 0u128 } else { !0u128 << (128 - p) };
    match net_ip {
        IpAddr::V4(net_v4) if prefix_len <= 32 => {
            let mask = mask_v4(prefix_len);
            Some(CidrSpec::V4 {
                net: u32::from(net_v4) & mask,
                mask,
            })
        }
        IpAddr::V6(net_v6) if prefix_len <= 128 => {
            if let Some(mapped_v4) = net_v6.to_ipv4_mapped() {
                if prefix_len >= 96 {
                    let mask = mask_v4(prefix_len - 96);
                    return Some(CidrSpec::V4 {
                        net: u32::from(mapped_v4) & mask,
                        mask,
                    });
                }
            }
            let mask = mask_v6(prefix_len);
            Some(CidrSpec::V6 {
                net: u128::from(net_v6) & mask,
                mask,
            })
        }
        _ => None,
    }
}

#[derive(Debug, Clone)]
enum CompiledMatcher {
    Any,
    Local,
    Cidr(CidrSpec),
    ExactIpOrDomain {
        normalized_ip: IpAddr,
        clean_rule_lower: String,
        port: Option<u16>,
    },
    SubdomainOnly {
        suffix_lower: String,
        port: Option<u16>,
    },
    DomainOrSub {
        domain_lower: String,
        port: Option<u16>,
    },
    Glob {
        pattern_lower: String,
        port: Option<u16>,
    },
}

#[inline]
fn port_matches(rule_port: Option<u16>, host_port: Option<u16>) -> bool {
    rule_port.is_none() || host_port == rule_port
}

impl CompiledMatcher {
    #[inline]
    fn matches(&self, parsed: &ParsedHost<'_>) -> bool {
        match self {
            Self::Any => !parsed.clean_host.is_empty(),
            Self::Local => parsed.ip.map_or_else(
                || !parsed.clean_host.contains('.'),
                |ip| normalize_ip(ip).is_loopback(),
            ),
            Self::Cidr(spec) => parsed.ip.is_some_and(|ip| spec.matches_ip(ip)),
            Self::ExactIpOrDomain {
                normalized_ip,
                clean_rule_lower,
                port,
            } => {
                port_matches(*port, parsed.port)
                    && match parsed.ip {
                        Some(h_ip) => normalize_ip(h_ip) == *normalized_ip,
                        None => {
                            parsed.clean_host.eq_ignore_ascii_case(clean_rule_lower)
                                || ends_with_subdomain_ascii_ci(parsed.clean_host, clean_rule_lower)
                        }
                    }
            }
            Self::SubdomainOnly { suffix_lower, port } => {
                port_matches(*port, parsed.port)
                    && ends_with_subdomain_ascii_ci(parsed.clean_host, suffix_lower)
            }
            Self::DomainOrSub { domain_lower, port } => {
                port_matches(*port, parsed.port)
                    && (parsed.clean_host.eq_ignore_ascii_case(domain_lower)
                        || ends_with_subdomain_ascii_ci(parsed.clean_host, domain_lower))
            }
            Self::Glob {
                pattern_lower,
                port,
            } => port_matches(*port, parsed.port) && glob_match(pattern_lower, parsed.clean_host),
        }
    }
}

enum CompiledPattern {
    Never,
    DomainExactOrSub(String),
    DomainSubOnly(String),
    Linear(CompiledMatcher),
}

fn compile_domain_or_sub(domain_lower: String, port: Option<u16>) -> CompiledPattern {
    match port {
        None => CompiledPattern::DomainExactOrSub(domain_lower),
        Some(_) => CompiledPattern::Linear(CompiledMatcher::DomainOrSub { domain_lower, port }),
    }
}

fn compile_pattern(pattern: &str) -> CompiledPattern {
    let raw_rule = pattern.trim();
    if raw_rule.is_empty() {
        return CompiledPattern::Never;
    }
    if raw_rule == "*" {
        return CompiledPattern::Linear(CompiledMatcher::Any);
    }
    if raw_rule.eq_ignore_ascii_case("<local>") {
        return CompiledPattern::Linear(CompiledMatcher::Local);
    }
    if raw_rule.contains('/') {
        return parse_cidr(raw_rule).map_or(CompiledPattern::Never, |spec| {
            CompiledPattern::Linear(CompiledMatcher::Cidr(spec))
        });
    }

    let (raw_rule_host, rule_port) = split_host_and_port(raw_rule);
    let clean_rule = raw_rule_host.trim_end_matches('.');
    if clean_rule.is_empty() || (raw_rule_host.starts_with("*.") && clean_rule == "*") {
        return CompiledPattern::Never;
    }
    if clean_rule.eq_ignore_ascii_case("localhost") {
        return compile_domain_or_sub("localhost".to_string(), rule_port);
    }
    if let Some(r_ip) = parse_host_ip(clean_rule) {
        return CompiledPattern::Linear(CompiledMatcher::ExactIpOrDomain {
            normalized_ip: normalize_ip(r_ip),
            clean_rule_lower: clean_rule.to_ascii_lowercase(),
            port: rule_port,
        });
    }
    if let Some(suffix) = clean_rule.strip_prefix("*.").filter(|s| !s.contains('*')) {
        let suffix_lower = suffix.to_ascii_lowercase();
        return match rule_port {
            None => CompiledPattern::DomainSubOnly(suffix_lower),
            Some(_) => CompiledPattern::Linear(CompiledMatcher::SubdomainOnly {
                suffix_lower,
                port: rule_port,
            }),
        };
    }
    if let Some(suffix) = clean_rule.strip_prefix('.').filter(|s| !s.contains('*')) {
        return compile_domain_or_sub(suffix.to_ascii_lowercase(), rule_port);
    }
    if clean_rule.contains('*') {
        return CompiledPattern::Linear(CompiledMatcher::Glob {
            pattern_lower: clean_rule.to_ascii_lowercase(),
            port: rule_port,
        });
    }
    compile_domain_or_sub(clean_rule.to_ascii_lowercase(), rule_port)
}

/// Pre-compiled domain/IP/CIDR/glob rule matcher preserving strict first-match priority.
///
/// Pure domain/suffix rules (`example.com`, `.example.com`, `*.example.com`) are indexed in
/// `domain_index` (`lower_domain -> (min_exact_idx, min_subdomain_idx)`) for `O(labels)` lookup
/// using a 256-byte stack ASCII-lowercasing buffer; CIDR/IP/glob/port rules are pre-parsed into
/// `linear_rules` in ascending index order and evaluated only while `rule_idx < best_domain_idx`.
#[derive(Debug, Default)]
struct CompiledDomainRules {
    domain_index: HashMap<String, (usize, usize)>,
    linear_rules: Vec<(usize, CompiledMatcher)>,
}

impl CompiledDomainRules {
    fn insert_pattern(&mut self, rule_idx: usize, pattern: &str) {
        match compile_pattern(pattern) {
            CompiledPattern::Never => {}
            CompiledPattern::DomainExactOrSub(dom) => {
                let entry = self
                    .domain_index
                    .entry(dom)
                    .or_insert((usize::MAX, usize::MAX));
                entry.0 = entry.0.min(rule_idx);
                entry.1 = entry.1.min(rule_idx);
            }
            CompiledPattern::DomainSubOnly(dom) => {
                let entry = self
                    .domain_index
                    .entry(dom)
                    .or_insert((usize::MAX, usize::MAX));
                entry.1 = entry.1.min(rule_idx);
            }
            CompiledPattern::Linear(matcher) => {
                self.linear_rules.push((rule_idx, matcher));
            }
        }
    }

    fn from_split_tunnel_rules(rules: &[SplitTunnelRule]) -> Self {
        let mut compiled = Self::default();
        for (idx, rule) in rules.iter().enumerate() {
            if rule.enabled {
                compiled.insert_pattern(idx, &rule.pattern);
            }
        }
        compiled
    }

    fn from_patterns(patterns: &[String]) -> Self {
        let mut compiled = Self::default();
        for (idx, pat) in patterns.iter().enumerate() {
            compiled.insert_pattern(idx, pat);
        }
        compiled
    }

    #[inline]
    fn lookup_domain_index(&self, lower: &str) -> usize {
        let mut best = usize::MAX;
        if let Some(&(exact_idx, _)) = self.domain_index.get(lower) {
            best = best.min(exact_idx);
        }
        let bytes = lower.as_bytes();
        for dot_pos in 1..bytes.len() {
            if bytes[dot_pos] == b'.' {
                if let Some(&(_, sub_idx)) = self.domain_index.get(&lower[dot_pos + 1..]) {
                    best = best.min(sub_idx);
                }
            }
        }
        best
    }

    fn first_matching_index(&self, parsed: &ParsedHost<'_>) -> Option<usize> {
        if parsed.clean_host.is_empty() {
            return None;
        }
        let mut best_idx = usize::MAX;

        if !self.domain_index.is_empty() {
            let host_bytes = parsed.clean_host.as_bytes();
            if host_bytes.len() <= 256 {
                let mut lower_buf = [0u8; 256];
                for (dst, &src) in lower_buf[..host_bytes.len()].iter_mut().zip(host_bytes) {
                    *dst = src.to_ascii_lowercase();
                }
                if let Ok(lower) = std::str::from_utf8(&lower_buf[..host_bytes.len()]) {
                    best_idx = self.lookup_domain_index(lower);
                }
            } else {
                let lower = parsed.clean_host.to_ascii_lowercase();
                best_idx = self.lookup_domain_index(&lower);
            }
        }

        for &(rule_idx, ref matcher) in &self.linear_rules {
            if rule_idx >= best_idx {
                break;
            }
            if matcher.matches(parsed) {
                best_idx = rule_idx;
                break;
            }
        }

        (best_idx != usize::MAX).then_some(best_idx)
    }
}

/// Internal compiled split-tunnel router maintained by [`LoopbackProxyBridge`].
struct CompiledSplitTunnelPolicy {
    policy: SplitTunnelPolicy,
    compiled_domains: CompiledDomainRules,
}

impl CompiledSplitTunnelPolicy {
    fn compile(policy: SplitTunnelPolicy) -> Self {
        let compiled_domains = CompiledDomainRules::from_split_tunnel_rules(&policy.domain_rules);
        Self {
            policy,
            compiled_domains,
        }
    }

    fn set_tor_onion_config(&mut self, config: TorOnionProxyConfig) {
        self.policy.tor_onion_config = Some(config);
    }

    fn tor_onion_enabled(&self) -> bool {
        self.policy
            .tor_onion_config
            .as_ref()
            .is_some_and(|c| c.enabled)
    }

    fn resolve_route_for_request(
        &self,
        tab_id: Option<u64>,
        container_id: Option<&str>,
        host: &str,
    ) -> RouteDecision {
        resolve_route_inner(
            tab_id,
            container_id,
            host,
            &self.policy.container_rules,
            &self.policy.per_tab_relay_overrides,
            self.policy.default_relay_hostname.as_deref(),
            self.policy.tor_onion_config.as_ref(),
            |parsed| {
                self.compiled_domains
                    .first_matching_index(parsed)
                    .map(|idx| &self.policy.domain_rules[idx])
            },
        )
    }
}

/// Pre-compiled proxy profile stored behind `Arc` so `dial_upstream` never deep-clones
/// `bypass_list` or cached PAC scripts per connection.
struct CompiledProxyProfile {
    config: ProxyProfileConfig,
    compiled_bypass: CompiledDomainRules,
}

impl CompiledProxyProfile {
    fn compile(config: ProxyProfileConfig) -> Self {
        let compiled_bypass = CompiledDomainRules::from_patterns(&config.bypass_list);
        Self {
            config,
            compiled_bypass,
        }
    }

    #[inline]
    fn should_bypass(&self, host: &str) -> bool {
        if self.config.bypass_list.is_empty() {
            return false;
        }
        let parsed = ParsedHost::parse(host);
        self.compiled_bypass.first_matching_index(&parsed).is_some()
    }
}

struct BridgeSharedState {
    kill_switch: Arc<AtomicSocketKillSwitch>,
    policy: RwLock<CompiledSplitTunnelPolicy>,
    proxy_profiles: RwLock<HashMap<String, Arc<CompiledProxyProfile>>>,
    upstream_vpn_socks5: RwLock<Option<SocketAddr>>,
    worker_pool: Mutex<WorkerPool>,
    worker_cv: Condvar,
    session_username: String,
    session_token: SessionToken,
    require_auth: bool,
    running: AtomicBool,
    cancelled: AtomicBool,
    bound_port: AtomicU16,
    active_connections: AtomicUsize,
    total_connections: AtomicU64,
    blocked_requests: AtomicU64,
    auth_failures: AtomicU64,
    bytes_sent: CachePadded<AtomicU64>,
    bytes_received: CachePadded<AtomicU64>,
}

/// Pure-Rust local TCP loopback proxy bridge (`127.0.0.1:0`) supporting both:
/// - **SOCKS5** (RFC 1928 CONNECT + RFC 1929 session-token authentication + remote DNS `ATYP=0x03`)
/// - **HTTP CONNECT** (RFC 9110 + `Proxy-Authorization: Basic` session-token authentication)
///
/// Strictly enforces [`AtomicSocketKillSwitch::authorize_outbound_packet`] and [`SplitTunnelPolicy`]
/// before opening any upstream socket, with atomic sent/received byte counters and isolated Tor `.onion`
/// SOCKS5h chaining.
pub struct LoopbackProxyBridge {
    state: Arc<BridgeSharedState>,
    accept_thread: Option<JoinHandle<()>>,
}

impl fmt::Debug for LoopbackProxyBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackProxyBridge")
            .field("running", &self.is_running())
            .field("port", &self.running_port())
            .field("session_username", &self.state.session_username)
            .field("session_token", &"[REDACTED]")
            .field("require_auth", &self.state.require_auth)
            .field("bytes_sent", &self.bytes_sent())
            .field("bytes_received", &self.bytes_received())
            .field("blocked_requests", &self.blocked_requests())
            .finish()
    }
}

impl LoopbackProxyBridge {
    /// Creates a stopped loopback proxy bridge with a fresh CSPRNG RFC 1929 session token.
    pub fn new(
        kill_switch: Arc<AtomicSocketKillSwitch>,
        policy: SplitTunnelPolicy,
        proxy_profiles: HashMap<String, ProxyProfileConfig>,
    ) -> Self {
        Self::with_options(kill_switch, policy, proxy_profiles, "singularity", true)
    }

    /// Creates a stopped loopback proxy bridge with custom username and authentication toggle.
    pub fn with_options(
        kill_switch: Arc<AtomicSocketKillSwitch>,
        policy: SplitTunnelPolicy,
        proxy_profiles: HashMap<String, ProxyProfileConfig>,
        session_username: impl Into<String>,
        require_auth: bool,
    ) -> Self {
        let compiled_policy = CompiledSplitTunnelPolicy::compile(policy);
        let compiled_profiles: HashMap<String, Arc<CompiledProxyProfile>> = proxy_profiles
            .into_iter()
            .map(|(k, v)| (k, Arc::new(CompiledProxyProfile::compile(v))))
            .collect();
        let state = Arc::new(BridgeSharedState {
            kill_switch,
            policy: RwLock::new(compiled_policy),
            proxy_profiles: RwLock::new(compiled_profiles),
            upstream_vpn_socks5: RwLock::new(None),
            worker_pool: Mutex::new(WorkerPool {
                queue: VecDeque::new(),
                idle_workers: 0,
                workers: Vec::new(),
            }),
            worker_cv: Condvar::new(),
            session_username: session_username.into(),
            session_token: SessionToken::generate(),
            require_auth,
            running: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
            bound_port: AtomicU16::new(0),
            active_connections: AtomicUsize::new(0),
            total_connections: AtomicU64::new(0),
            blocked_requests: AtomicU64::new(0),
            auth_failures: AtomicU64::new(0),
            bytes_sent: CachePadded(AtomicU64::new(0)),
            bytes_received: CachePadded(AtomicU64::new(0)),
        });
        Self {
            state,
            accept_thread: None,
        }
    }

    /// Starts the TCP listener on `127.0.0.1:0` (OS-assigned ephemeral loopback port) and returns the bound port.
    /// Idempotent if already running.
    pub fn start(&mut self) -> Result<u16, ProxyBridgeError> {
        if self.state.running.load(Ordering::SeqCst) {
            if let Some(port) = self.running_port() {
                return Ok(port);
            }
        }

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let local_addr = listener.local_addr()?;
        if !local_addr.ip().is_loopback() {
            return Err(ProxyBridgeError::NonLoopbackBindForbidden);
        }
        listener.set_nonblocking(true)?;
        let port = local_addr.port();

        self.state.bound_port.store(port, Ordering::SeqCst);
        self.state.cancelled.store(false, Ordering::SeqCst);
        self.state.running.store(true, Ordering::SeqCst);

        let shared = Arc::clone(&self.state);
        let handle = match thread::Builder::new()
            .name(format!("singularity-loopback-proxy-{}", port))
            .spawn(move || accept_loop(listener, shared))
        {
            Ok(h) => h,
            Err(e) => {
                self.state.running.store(false, Ordering::SeqCst);
                self.state.bound_port.store(0, Ordering::SeqCst);
                return Err(ProxyBridgeError::BindFailed(e));
            }
        };
        self.accept_thread = Some(handle);
        Ok(port)
    }

    /// Cleanly stops the TCP listener, joins the accept thread, and joins all active workers.
    /// Idempotent.
    pub fn stop(&mut self) {
        self.state.cancelled.store(true, Ordering::SeqCst);
        let was_running = self.state.running.swap(false, Ordering::SeqCst);
        let port = self.state.bound_port.swap(0, Ordering::SeqCst);
        {
            let mut pool = self
                .state
                .worker_pool
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            pool.queue.clear();
        }
        self.state.worker_cv.notify_all();
        if was_running && port != 0 {
            let wake_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let _ = TcpStream::connect_timeout(&wake_addr, Duration::from_millis(50));
        }
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let workers: Vec<JoinHandle<()>> = {
            let mut pool = self
                .state
                .worker_pool
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut pool.workers)
        };
        for worker in workers {
            let _ = worker.join();
        }
    }

    pub fn is_running(&self) -> bool {
        self.state.running.load(Ordering::SeqCst)
    }

    pub fn running_port(&self) -> Option<u16> {
        let p = self.state.bound_port.load(Ordering::SeqCst);
        if self.is_running() && p != 0 {
            Some(p)
        } else {
            None
        }
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.running_port()
            .map(|p| SocketAddr::from((Ipv4Addr::LOCALHOST, p)))
    }

    pub fn session_username(&self) -> &str {
        &self.state.session_username
    }

    /// Returns the ephemeral process-local RFC 1929 / Basic session token for CEF/browser configuration.
    pub fn session_token(&self) -> &str {
        self.state.session_token.as_str()
    }

    /// Formats a structured SOCKS5/HTTP username encoding optional per-tab and per-container routing context.
    pub fn format_scoped_username(
        &self,
        tab_id: Option<u64>,
        container_id: Option<&str>,
    ) -> String {
        let cid_opt = container_id.map(str::trim).filter(|s| !s.is_empty());
        let extra_cap = (if tab_id.is_some() { 24 } else { 0 })
            + cid_opt.map_or(0, |c| c.len() + 3);
        let mut out = String::with_capacity(self.state.session_username.len() + extra_cap);
        out.push_str(&self.state.session_username);
        if let Some(tid) = tab_id {
            let _ = write!(out, ":t={}", tid);
        }
        if let Some(cid) = cid_opt {
            out.push_str(":c=");
            out.push_str(cid);
        }
        out
    }

    pub fn bytes_sent(&self) -> u64 {
        self.state.bytes_sent.0.load(Ordering::Relaxed)
    }

    pub fn bytes_received(&self) -> u64 {
        self.state.bytes_received.0.load(Ordering::Relaxed)
    }

    pub fn active_connections(&self) -> usize {
        self.state.active_connections.load(Ordering::Relaxed)
    }

    pub fn total_connections(&self) -> u64 {
        self.state.total_connections.load(Ordering::Relaxed)
    }

    pub fn blocked_requests(&self) -> u64 {
        self.state.blocked_requests.load(Ordering::Relaxed)
    }

    pub fn auth_failures(&self) -> u64 {
        self.state.auth_failures.load(Ordering::Relaxed)
    }

    /// Hot-updates the split-tunneling policy without restarting the loopback listener.
    pub fn set_split_tunnel_policy(&self, policy: SplitTunnelPolicy) {
        let compiled = CompiledSplitTunnelPolicy::compile(policy);
        let mut guard = self.state.policy.write().unwrap_or_else(|e| e.into_inner());
        *guard = compiled;
    }

    /// Hot-updates the Tor `.onion` SOCKS5h isolation config.
    pub fn set_tor_onion_config(&self, config: TorOnionProxyConfig) {
        let mut guard = self.state.policy.write().unwrap_or_else(|e| e.into_inner());
        guard.set_tor_onion_config(config);
    }

    /// Hot-updates the named proxy profile table.
    pub fn set_proxy_profiles(&self, profiles: HashMap<String, ProxyProfileConfig>) {
        let compiled: HashMap<String, Arc<CompiledProxyProfile>> = profiles
            .into_iter()
            .map(|(k, v)| (k, Arc::new(CompiledProxyProfile::compile(v))))
            .collect();
        let mut guard = self
            .state
            .proxy_profiles
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = compiled;
    }

    /// Configures an optional upstream Mullvad WireGuard SOCKS5 exit proxy (e.g. `10.64.0.1:1080`).
    pub fn set_upstream_vpn_socks5(&self, addr: Option<SocketAddr>) {
        let mut guard = self
            .state
            .upstream_vpn_socks5
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = addr;
    }

    /// Exports a `ProxyProfileConfig` targeting this running loopback bridge via SOCKS5h.
    pub fn to_socks5h_proxy_profile(&self) -> Option<ProxyProfileConfig> {
        let port = self.running_port()?;
        Some(ProxyProfileConfig {
            mode: ProxyMode::Manual {
                scheme: ProxyScheme::Socks5h,
                host: "127.0.0.1".into(),
                port,
                remote_dns: true,
                username: Some(self.state.session_username.clone()),
                encrypted_password_ref: Some("ephemeral-loopback-session-token".into()),
            },
            bypass_list: Vec::new(),
        })
    }

    /// Returns a serializable status snapshot for UI telemetry.
    pub fn snapshot(&self) -> LoopbackBridgeStatus {
        let tor_enabled = self
            .state
            .policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .tor_onion_enabled();
        LoopbackBridgeStatus {
            running: self.is_running(),
            port: self.running_port(),
            require_auth: self.state.require_auth,
            bytes_sent: self.bytes_sent(),
            bytes_received: self.bytes_received(),
            active_connections: self.active_connections(),
            total_connections: self.total_connections(),
            blocked_requests: self.blocked_requests(),
            auth_failures: self.auth_failures(),
            tor_onion_enabled: tor_enabled,
        }
    }
}

impl Drop for LoopbackProxyBridge {
    fn drop(&mut self) {
        self.stop();
    }
}

struct ActiveConnGuard {
    counter: Arc<BridgeSharedState>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counter.active_connections.fetch_sub(1, Ordering::AcqRel);
    }
}

fn accept_loop(listener: TcpListener, state: Arc<BridgeSharedState>) {
    while state.running.load(Ordering::SeqCst) && !state.cancelled.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, peer_addr)) => {
                if !state.running.load(Ordering::SeqCst)
                    || state.cancelled.load(Ordering::Acquire)
                {
                    drop(stream);
                    break;
                }
                // Defense-in-depth: strictly enforce loopback-only clients
                if !peer_addr.ip().is_loopback() {
                    state.blocked_requests.fetch_add(1, Ordering::Relaxed);
                    drop(stream);
                    continue;
                }
                if stream.set_nonblocking(false).is_err() {
                    drop(stream);
                    continue;
                }
                let prev = state.active_connections.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_CONCURRENT_CONNECTIONS {
                    state.active_connections.fetch_sub(1, Ordering::AcqRel);
                    state.blocked_requests.fetch_add(1, Ordering::Relaxed);
                    drop(stream);
                    continue;
                }
                state.total_connections.fetch_add(1, Ordering::Relaxed);
                // Create ActiveConnGuard before dispatch so that if thread creation fails (`Err`)
                // or the queue is cleared on stop, dropping the guard automatically decrements
                // `active_connections` and prevents permanent slot leaks.
                let guard = ActiveConnGuard {
                    counter: Arc::clone(&state),
                };
                let mut direct_job: Option<(TcpStream, ActiveConnGuard)> = None;
                {
                    let mut pool = state.worker_pool.lock().unwrap_or_else(|e| e.into_inner());
                    pool.workers.retain(|h| !h.is_finished());
                    if pool.idle_workers > pool.queue.len() {
                        pool.queue.push_back((stream, guard));
                        state.worker_cv.notify_one();
                    } else {
                        direct_job = Some((stream, guard));
                    }
                }
                if let Some((first_stream, first_guard)) = direct_job {
                    let worker_state = Arc::clone(&state);
                    match thread::Builder::new()
                        .name("singularity-proxy-worker".into())
                        .stack_size(WORKER_STACK_SIZE)
                        .spawn(move || {
                            proxy_worker_loop(first_stream, first_guard, worker_state);
                        }) {
                        Ok(handle) => {
                            let mut pool =
                                state.worker_pool.lock().unwrap_or_else(|e| e.into_inner());
                            pool.workers.push(handle);
                        }
                        Err(_) => {
                            state.blocked_requests.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if !state.running.load(Ordering::SeqCst)
                    || state.cancelled.load(Ordering::Acquire)
                {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                if !state.running.load(Ordering::SeqCst)
                    || state.cancelled.load(Ordering::Acquire)
                {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn proxy_worker_loop(
    first_stream: TcpStream,
    first_guard: ActiveConnGuard,
    state: Arc<BridgeSharedState>,
) {
    let mut bufs = WorkerBuffers::new();
    {
        let _guard = first_guard;
        handle_client_connection(first_stream, &state, &mut bufs);
    }
    loop {
        if !state.running.load(Ordering::Acquire) || state.cancelled.load(Ordering::Acquire) {
            break;
        }
        let next_job = {
            let mut pool = state.worker_pool.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(job) = pool.queue.pop_front() {
                Some(job)
            } else if pool.idle_workers >= MAX_IDLE_WORKERS {
                None
            } else {
                pool.idle_workers += 1;
                let mut job = None;
                let deadline = Instant::now() + WORKER_IDLE_TIMEOUT;
                while state.running.load(Ordering::Acquire)
                    && !state.cancelled.load(Ordering::Acquire)
                {
                    if let Some(item) = pool.queue.pop_front() {
                        job = Some(item);
                        break;
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let (g, wait_res) = state
                        .worker_cv
                        .wait_timeout(pool, deadline.saturating_duration_since(now))
                        .unwrap_or_else(|e| e.into_inner());
                    pool = g;
                    if let Some(item) = pool.queue.pop_front() {
                        job = Some(item);
                        break;
                    }
                    if wait_res.timed_out() {
                        break;
                    }
                }
                pool.idle_workers = pool.idle_workers.saturating_sub(1);
                job
            }
        };
        match next_job {
            Some((stream, guard)) => {
                let _guard = guard;
                handle_client_connection(stream, &state, &mut bufs);
            }
            None => break,
        }
    }
}

fn handle_client_connection(
    mut stream: TcpStream,
    state: &Arc<BridgeSharedState>,
    bufs: &mut WorkerBuffers,
) {
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_nodelay(true);

    let mut first = [0u8; 1];
    if stream.read_exact(&mut first).is_err() {
        return;
    }

    match first[0] {
        0x05 => {
            let _ = handle_socks5(&mut stream, state, bufs);
        }
        b'A'..=b'Z' => {
            let _ = handle_http_connect(&mut stream, first[0], state, bufs);
        }
        _ => {}
    }
}

#[derive(Debug, Default)]
struct RequestRoutingContext {
    tab_id: Option<u64>,
    container_id: Option<String>,
}

/// Validates RFC 1929 / HTTP Basic credentials with constant-time token comparison and extracts
/// optional `:t=<tab_id>:c=<container_id>` routing tags from the username.
fn verify_session_credentials(
    username: &str,
    password: &[u8],
    expected_username: &str,
    expected_token: &[u8],
) -> Option<RequestRoutingContext> {
    let mut parts = username.split(':');
    let base_user = parts.next()?;
    let pass_ok = constant_time_eq(password, expected_token);
    let user_ok = constant_time_eq(base_user.as_bytes(), expected_username.as_bytes());
    if !(pass_ok & user_ok) {
        return None;
    }

    let mut ctx = RequestRoutingContext::default();
    for segment in parts {
        if let Some(tab_str) = segment.strip_prefix("t=") {
            if ctx.tab_id.is_some() {
                return None;
            }
            ctx.tab_id = Some(tab_str.parse::<u64>().ok()?);
        } else {
            let cid = segment.strip_prefix("c=")?;
            if ctx.container_id.is_some()
                || cid.is_empty()
                || cid.len() > 512
                || cid.contains('=')
                || cid.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return None;
            }
            ctx.container_id = Some(cid.to_string());
        }
    }
    Some(ctx)
}

fn handle_socks5(
    stream: &mut TcpStream,
    state: &Arc<BridgeSharedState>,
    bufs: &mut WorkerBuffers,
) -> io::Result<()> {
    // RFC 1928 method greeting (VER=0x05 already consumed)
    let mut nmethods_buf = [0u8; 1];
    stream.read_exact(&mut nmethods_buf)?;
    let nmethods = nmethods_buf[0] as usize;
    if nmethods == 0 {
        stream.write_all(&[0x05, 0xFF])?;
        return Ok(());
    }
    let mut methods_buf = [0u8; 255];
    let methods = &mut methods_buf[..nmethods];
    stream.read_exact(methods)?;

    let mut ctx = RequestRoutingContext::default();

    if state.require_auth {
        if !methods.contains(&0x02) {
            state.auth_failures.fetch_add(1, Ordering::Relaxed);
            stream.write_all(&[0x05, 0xFF])?;
            return Ok(());
        }
        // Select RFC 1929 Username/Password authentication (0x02)
        stream.write_all(&[0x05, 0x02])?;
        stream.flush()?;

        match perform_rfc1929_server_auth(stream, state)? {
            Some(verified_ctx) => ctx = verified_ctx,
            None => return Ok(()),
        }
    } else if methods.contains(&0x02) {
        stream.write_all(&[0x05, 0x02])?;
        stream.flush()?;
        match perform_rfc1929_server_auth(stream, state)? {
            Some(verified_ctx) => ctx = verified_ctx,
            None => return Ok(()),
        }
    } else if methods.contains(&0x00) {
        stream.write_all(&[0x05, 0x00])?;
        stream.flush()?;
    } else {
        stream.write_all(&[0x05, 0xFF])?;
        return Ok(());
    }

    // RFC 1928 Request: [VER, CMD, RSV, ATYP]
    let mut req_hdr = [0u8; 4];
    stream.read_exact(&mut req_hdr)?;
    if req_hdr[0] != 0x05 || req_hdr[2] != 0x00 {
        send_socks5_error_and_close(stream, 0x01)?;
        return Ok(());
    }
    if req_hdr[1] != 0x01 {
        // Only CONNECT (0x01) is supported
        send_socks5_error_and_close(stream, 0x07)?;
        return Ok(());
    }

    let mut dest_host_buf = StackBuf::<255>::new();
    match req_hdr[3] {
        0x01 => {
            let mut ip4 = [0u8; 4];
            stream.read_exact(&mut ip4)?;
            let _ = write!(dest_host_buf, "{}", Ipv4Addr::from(ip4));
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf)?;
            let len = len_buf[0] as usize;
            if len == 0 {
                let _ = stream.read_exact(&mut [0u8; 2]);
                send_socks5_error_and_close(stream, 0x01)?;
                return Ok(());
            }
            stream.read_exact(&mut dest_host_buf.buf[..len])?;
            match std::str::from_utf8(&dest_host_buf.buf[..len]) {
                Ok(d) if is_valid_dest_host(d) => {
                    dest_host_buf.len = len;
                }
                _ => {
                    // Consume the trailing 2-byte DST.PORT so closing the socket never emits a TCP RST.
                    let _ = stream.read_exact(&mut [0u8; 2]);
                    send_socks5_error_and_close(stream, 0x01)?;
                    return Ok(());
                }
            }
        }
        0x04 => {
            let mut ip6 = [0u8; 16];
            stream.read_exact(&mut ip6)?;
            let _ = write!(dest_host_buf, "{}", Ipv6Addr::from(ip6));
        }
        _ => {
            send_socks5_error_and_close(stream, 0x08)?;
            return Ok(());
        }
    }
    let dest_host = dest_host_buf.as_str();

    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf)?;
    let dest_port = u16::from_be_bytes(port_buf);
    if dest_port == 0 {
        send_socks5_error_and_close(stream, 0x01)?;
        return Ok(());
    }

    // Strictly enforce Split-Tunnel Policy + AtomicSocketKillSwitch before dialing upstream
    let decision = match authorize_and_route(
        state,
        ctx.tab_id,
        ctx.container_id.as_deref(),
        dest_host,
    ) {
        Ok(d) => d,
        Err(_) => {
            // 0x02 = Connection not allowed by ruleset
            send_socks5_error_and_close(stream, 0x02)?;
            return Ok(());
        }
    };

    let upstream = match dial_upstream(state, &decision, dest_host, dest_port) {
        Ok(u) => u,
        Err(e) => {
            let rep = match e.kind() {
                io::ErrorKind::PermissionDenied => 0x02,
                io::ErrorKind::ConnectionRefused => 0x05,
                io::ErrorKind::TimedOut => 0x04,
                _ => 0x01,
            };
            send_socks5_error_and_close(stream, rep)?;
            return Ok(());
        }
    };

    let bound_addr = upstream.local_addr().ok();
    send_socks5_reply(stream, 0x00, bound_addr)?;
    relay_bidirectional(stream, upstream, state, bufs)
}

fn perform_rfc1929_server_auth(
    stream: &mut TcpStream,
    state: &BridgeSharedState,
) -> io::Result<Option<RequestRoutingContext>> {
    let mut ver_ulen = [0u8; 2];
    stream.read_exact(&mut ver_ulen)?;
    if ver_ulen[0] != 0x01 {
        state.auth_failures.fetch_add(1, Ordering::Relaxed);
        stream.write_all(&[0x01, 0x01])?;
        return Ok(None);
    }

    let ulen = ver_ulen[1] as usize;
    let mut uname_buf = [0u8; 255];
    stream.read_exact(&mut uname_buf[..ulen])?;

    let mut plen_buf = [0u8; 1];
    stream.read_exact(&mut plen_buf)?;
    let plen = plen_buf[0] as usize;
    let mut pass_buf = [0u8; 255];
    stream.read_exact(&mut pass_buf[..plen])?;

    let verified = std::str::from_utf8(&uname_buf[..ulen]).ok().and_then(|uname| {
        verify_session_credentials(
            uname,
            &pass_buf[..plen],
            &state.session_username,
            state.session_token.as_bytes(),
        )
    });
    uname_buf[..ulen].zeroize();
    pass_buf[..plen].zeroize();

    match verified {
        Some(ctx) => {
            stream.write_all(&[0x01, 0x00])?;
            stream.flush()?;
            Ok(Some(ctx))
        }
        None => {
            state.auth_failures.fetch_add(1, Ordering::Relaxed);
            stream.write_all(&[0x01, 0x01])?;
            stream.flush()?;
            Ok(None)
        }
    }
}

fn send_socks5_reply(
    stream: &mut TcpStream,
    reply_code: u8,
    bind_addr: Option<SocketAddr>,
) -> io::Result<()> {
    let mut buf = [0u8; 22];
    buf[0] = 0x05;
    buf[1] = reply_code;
    buf[2] = 0x00;
    let len = match bind_addr {
        Some(SocketAddr::V4(v4)) => {
            buf[3] = 0x01;
            buf[4..8].copy_from_slice(&v4.ip().octets());
            buf[8..10].copy_from_slice(&v4.port().to_be_bytes());
            10
        }
        Some(SocketAddr::V6(v6)) => {
            buf[3] = 0x04;
            buf[4..20].copy_from_slice(&v6.ip().octets());
            buf[20..22].copy_from_slice(&v6.port().to_be_bytes());
            22
        }
        None => {
            buf[3] = 0x01;
            10
        }
    };
    stream.write_all(&buf[..len])?;
    stream.flush()
}

/// Sends a SOCKS5 error reply and gracefully half-closes the write side after draining any
/// already-buffered unread client bytes so the OS TCP stack never emits a TCP RST (RFC 2525 §2.17)
/// before the client reads the 10-byte SOCKS5 error reply.
fn send_socks5_error_and_close(stream: &mut TcpStream, reply_code: u8) -> io::Result<()> {
    if stream.set_nonblocking(true).is_ok() {
        let mut sink = [0u8; 512];
        for _ in 0..4 {
            match stream.read(&mut sink) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        stream.set_nonblocking(false)?;
    }
    send_socks5_reply(stream, reply_code, None)?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    Ok(())
}

/// Reads an HTTP header block terminated by `\r\n\r\n` into `raw` using buffered `peek` +
/// `read_exact` under a strict global `deadline` (preventing Slowloris attacks and preserving any
/// pipelined payload bytes immediately following the header terminator).
fn read_http_headers_with_deadline_into(
    stream: &mut TcpStream,
    initial_byte: Option<u8>,
    max_bytes: usize,
    deadline: Instant,
    raw: &mut Vec<u8>,
) -> io::Result<()> {
    raw.clear();
    if let Some(b) = initial_byte {
        raw.push(b);
    }
    // First 3 bytes hold the overlap tail from `raw` so `\r\n\r\n` detection is 100% zero-alloc.
    let mut peek_buf = [0u8; 3 + 1024];
    loop {
        if raw.ends_with(b"\r\n\r\n") {
            let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
            return Ok(());
        }
        if raw.len() >= max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header exceeds maximum size",
            ));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP header handshake exceeded global deadline",
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        let _ = stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))));

        let prev_len = raw.len();
        let tail_start = prev_len.saturating_sub(3);
        let prev_tail_len = prev_len - tail_start;
        peek_buf[..prev_tail_len].copy_from_slice(&raw[tail_start..]);

        let max_to_read = (max_bytes - prev_len).min(1024);
        let n = match stream.peek(&mut peek_buf[prev_tail_len..prev_tail_len + max_to_read]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF while reading HTTP headers",
                ));
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };

        let window = &peek_buf[..prev_tail_len + n];
        let found_end = window.windows(4).position(|w| w == b"\r\n\r\n");
        let consume = match found_end {
            Some(pos) => (pos + 4).saturating_sub(prev_tail_len),
            None => n,
        };

        if consume > 0 {
            raw.resize(prev_len + consume, 0);
            stream.read_exact(&mut raw[prev_len..])?;
        }
        if found_end.is_some() {
            let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
            return Ok(());
        }
    }
}

fn read_http_headers_with_deadline(
    stream: &mut TcpStream,
    initial_byte: Option<u8>,
    max_bytes: usize,
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    let mut raw = Vec::with_capacity(512);
    read_http_headers_with_deadline_into(stream, initial_byte, max_bytes, deadline, &mut raw)?;
    Ok(raw)
}

struct ZeroizeHeaderGuard<'a>(&'a mut Vec<u8>);

impl Drop for ZeroizeHeaderGuard<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
        self.0.clear();
        if self.0.capacity() > 4096 {
            *self.0 = Vec::with_capacity(1024);
        }
    }
}

fn handle_http_connect(
    stream: &mut TcpStream,
    first_byte: u8,
    state: &Arc<BridgeSharedState>,
    bufs: &mut WorkerBuffers,
) -> io::Result<()> {
    let maybe_upstream: Option<TcpStream> = {
        let hdr_guard = ZeroizeHeaderGuard(&mut bufs.http_hdr);
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        if let Err(e) = read_http_headers_with_deadline_into(
            stream,
            Some(first_byte),
            MAX_HTTP_HEADER_BYTES,
            deadline,
            &mut *hdr_guard.0,
        ) {
            if e.kind() == io::ErrorKind::InvalidData {
                stream.write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n",
                )?;
                return Ok(());
            }
            return Err(e);
        }

        let header_text = match std::str::from_utf8(hdr_guard.0.as_slice()) {
            Ok(s) => s,
            Err(_) => {
                stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")?;
                return Ok(());
            }
        };

        let mut lines = header_text.split("\r\n");
        let request_line = match lines.next() {
            Some(l) if !l.is_empty() && !l.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) => l,
            _ => {
                stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")?;
                return Ok(());
            }
        };

        let mut req_parts = request_line.split(' ');
        let method = req_parts.next().unwrap_or("");
        let authority = req_parts.next().unwrap_or("");
        let version = req_parts.next().unwrap_or("");
        let has_extra = req_parts.next().is_some();

        if method != "CONNECT" {
            stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")?;
            return Ok(());
        }
        if has_extra
            || authority.is_empty()
            || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
            || request_line.contains('\t')
        {
            stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")?;
            return Ok(());
        }

        let (dest_host, dest_port) = match parse_connect_authority(authority) {
            Some((h, p)) => (h, p),
            None => {
                stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")?;
                return Ok(());
            }
        };

        let mut proxy_auth_header: Option<&str> = None;
        let mut duplicate_proxy_auth = false;
        let mut seen_tab_header = false;
        let mut seen_container_header = false;
        let mut header_tab_id: Option<u64> = None;
        let mut header_container_id: Option<&str> = None;

        let is_valid_http_tchar = |b: u8| -> bool {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        };

        for line in lines {
            if line.is_empty() {
                break;
            }
            // Reject bare CR/LF/NUL, obs-fold leading whitespace, missing colon, and invalid
            // header field names (including whitespace before `:` per RFC 9112 §5.1).
            if line.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
                || line.starts_with(' ')
                || line.starts_with('\t')
            {
                stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")?;
                return Ok(());
            }
            let Some((name, value)) = line.split_once(':') else {
                stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")?;
                return Ok(());
            };
            if name.is_empty() || !name.bytes().all(is_valid_http_tchar) {
                stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")?;
                return Ok(());
            }
            if value
                .bytes()
                .any(|b| (b < 0x20 && b != b'\t') || b == 0x7F)
            {
                stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")?;
                return Ok(());
            }
            // RFC 9110 §9.3.6: CONNECT requests have no defined message body; reject
            // Content-Length and Transfer-Encoding to prevent HTTP request smuggling.
            if name.eq_ignore_ascii_case("transfer-encoding")
                || name.eq_ignore_ascii_case("content-length")
            {
                stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")?;
                return Ok(());
            }
            let val = value.trim();
            if name.eq_ignore_ascii_case("proxy-authorization") {
                if proxy_auth_header.is_some() {
                    duplicate_proxy_auth = true;
                }
                proxy_auth_header = Some(val);
            } else if name.eq_ignore_ascii_case("x-singularity-tab-id") {
                if seen_tab_header {
                    stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")?;
                    return Ok(());
                }
                seen_tab_header = true;
                match val.parse::<u64>() {
                    Ok(tid) => header_tab_id = Some(tid),
                    Err(_) => {
                        stream
                            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")?;
                        return Ok(());
                    }
                }
            } else if name.eq_ignore_ascii_case("x-singularity-container-id") {
                if seen_container_header
                    || val.is_empty()
                    || val.len() > 512
                    || val.contains(':')
                    || val.contains('=')
                    || val.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")?;
                    return Ok(());
                }
                seen_container_header = true;
                header_container_id = Some(val);
            }
        }

        let mut ctx = RequestRoutingContext::default();
        if state.require_auth {
            let verified = (!duplicate_proxy_auth)
                .then_some(proxy_auth_header)
                .flatten()
                .and_then(|hdr| verify_http_proxy_basic_auth(hdr, state));
            match verified {
                Some(c) => ctx = c,
                None => {
                    state.auth_failures.fetch_add(1, Ordering::Relaxed);
                    stream.write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                          Proxy-Authenticate: Basic realm=\"Singularity Loopback Bridge\"\r\n\
                          Connection: close\r\n\r\n",
                    )?;
                    return Ok(());
                }
            }
        }

        // Under authentication, never allow X-Singularity-* headers to supply or spoof
        // missing `:t=` / `:c=` routing context.
        let (effective_tab_id, effective_container_id) = if state.require_auth {
            (ctx.tab_id, ctx.container_id.as_deref())
        } else {
            (
                ctx.tab_id.or(header_tab_id),
                ctx.container_id.as_deref().or(header_container_id),
            )
        };

        // Strictly enforce Split-Tunnel Policy + AtomicSocketKillSwitch
        let decision = match authorize_and_route(
            state,
            effective_tab_id,
            effective_container_id,
            dest_host,
        ) {
            Ok(d) => d,
            Err(reason) => {
                let mut resp = StackBuf::<800>::new();
                let _ = resp.write_str("HTTP/1.1 403 Forbidden\r\nX-Singularity-Block-Reason: ");
                for c in reason.chars().filter(|c| !c.is_control()).take(180) {
                    let _ = resp.write_char(c);
                }
                let _ = resp.write_str("\r\nConnection: close\r\n\r\n");
                stream.write_all(resp.as_bytes())?;
                return Ok(());
            }
        };

        match dial_upstream(state, &decision, dest_host, dest_port) {
            Ok(u) => Some(u),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                stream.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")?;
                None
            }
            Err(_) => {
                stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")?;
                None
            }
        }
    };

    let Some(upstream) = maybe_upstream else {
        return Ok(());
    };

    stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    stream.flush()?;
    relay_bidirectional(stream, upstream, state, bufs)
}

fn verify_basic_decoded(decoded: &[u8], state: &BridgeSharedState) -> Option<RequestRoutingContext> {
    std::str::from_utf8(decoded).ok().and_then(|cred| {
        // Split on the LAST ':' because scoped usernames (`singularity:t=12:c=work`)
        // contain ':' while standard Base64 session tokens (`[A-Za-z0-9+/=]`) never do.
        let (user, pass) = cred.rsplit_once(':')?;
        verify_session_credentials(
            user,
            pass.as_bytes(),
            &state.session_username,
            state.session_token.as_bytes(),
        )
    })
}

fn verify_http_proxy_basic_auth(
    header_val: &str,
    state: &BridgeSharedState,
) -> Option<RequestRoutingContext> {
    let mut parts = header_val.splitn(2, char::is_whitespace);
    if !parts.next()?.eq_ignore_ascii_case("basic") {
        return None;
    }
    let b64 = parts.next()?.trim();
    if b64.len() <= 384 {
        let mut stack_buf = [0u8; 320];
        let written = BASE64.decode_slice(b64, &mut stack_buf).ok()?;
        let result = verify_basic_decoded(&stack_buf[..written], state);
        stack_buf[..written].zeroize();
        return result;
    }
    let mut decoded = BASE64.decode(b64).ok()?;
    let result = verify_basic_decoded(&decoded, state);
    decoded.zeroize();
    result
}

fn authorize_and_route(
    state: &BridgeSharedState,
    tab_id: Option<u64>,
    container_id: Option<&str>,
    dest_host: &str,
) -> Result<RouteDecision, String> {
    let decision = {
        let policy = state.policy.read().unwrap_or_else(|e| e.into_inner());
        policy.resolve_route_for_request(tab_id, container_id, dest_host)
    };

    if let RouteDecision::Blocked { reason } = &decision {
        state.blocked_requests.fetch_add(1, Ordering::Relaxed);
        return Err(reason.clone());
    }

    if let Err(block_reason) = state.kill_switch.authorize_outbound_packet(dest_host) {
        state.blocked_requests.fetch_add(1, Ordering::Relaxed);
        return Err(block_reason.to_string());
    }

    Ok(decision)
}

fn is_self_loop_ip(ip: IpAddr) -> bool {
    let norm = normalize_ip(ip);
    norm.is_loopback() || norm.is_unspecified()
}

fn is_local_loopback_hostname(host: &str) -> bool {
    let h = host.trim_end_matches('.');
    h.eq_ignore_ascii_case("localhost")
        || h.eq_ignore_ascii_case("ip6-localhost")
        || h.eq_ignore_ascii_case("ip6-loopback")
        || (h.len() > ".localhost".len()
            && h[h.len() - ".localhost".len()..].eq_ignore_ascii_case(".localhost"))
}

fn is_self_bridge_addr(state: &BridgeSharedState, addr: SocketAddr) -> bool {
    let bound = state.bound_port.load(Ordering::Acquire);
    bound != 0 && addr.port() == bound && is_self_loop_ip(addr.ip())
}

fn ensure_not_self_proxy_host(
    state: &BridgeSharedState,
    proxy_host: &str,
    proxy_port: u16,
) -> io::Result<()> {
    let bound = state.bound_port.load(Ordering::Acquire);
    if bound == 0 || proxy_port != bound {
        return Ok(());
    }
    let trimmed = proxy_host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
        .trim_end_matches('.');
    let is_loopback_target = is_local_loopback_hostname(unbracketed)
        || parse_host_ip(unbracketed).is_some_and(is_self_loop_ip);
    if is_loopback_target {
        state.blocked_requests.fetch_add(1, Ordering::Relaxed);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Refusing self-loop dial to local LoopbackProxyBridge listener",
        ));
    }
    Ok(())
}

fn check_relay_permitted(state: Option<&BridgeSharedState>) -> io::Result<()> {
    if let Some(s) = state {
        if !is_relay_permitted(s) {
            s.blocked_requests.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Kill-switch or bridge shutdown engaged during upstream dial",
            ));
        }
    }
    Ok(())
}

fn dial_upstream(
    state: &BridgeSharedState,
    decision: &RouteDecision,
    dest_host: &str,
    dest_port: u16,
) -> io::Result<TcpStream> {
    check_relay_permitted(Some(state))?;
    match decision {
        RouteDecision::Blocked { reason } => {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, reason.clone()))
        }
        RouteDecision::TorOnionSocks5h {
            socks5h_host,
            socks5h_port,
            stream_isolation_key,
        } => {
            if !is_valid_proxy_host(socks5h_host) || *socks5h_port == 0 {
                state.blocked_requests.fetch_add(1, Ordering::Relaxed);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid Tor SOCKS5h proxy host or port (fail-closed)",
                ));
            }
            ensure_not_self_proxy_host(state, socks5h_host, *socks5h_port)?;
            let auth = Some((stream_isolation_key.as_str(), stream_isolation_key.as_str()));
            dial_via_upstream_socks5h_inner(
                Some(state),
                socks5h_host,
                *socks5h_port,
                auth,
                dest_host,
                dest_port,
            )
        }
        RouteDecision::ProxyProfile { profile_name, .. } => {
            let profile = state
                .proxy_profiles
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(profile_name)
                .map(Arc::clone)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("Referenced proxy profile '{}' not found (fail-closed)", profile_name),
                    )
                })?;

            if profile.should_bypass(dest_host) {
                return dial_direct_checked(state, dest_host, dest_port);
            }

            match &profile.config.mode {
                ProxyMode::Direct => dial_direct_checked(state, dest_host, dest_port),
                ProxyMode::System => {
                    state.blocked_requests.fetch_add(1, Ordering::Relaxed);
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "OS System proxy resolution requires Chromium/CEF proxy stack (fail-closed; refusing direct fallback)",
                    ))
                }
                ProxyMode::Manual {
                    scheme,
                    host,
                    port,
                    username,
                    encrypted_password_ref,
                    ..
                } => {
                    if !is_valid_proxy_host(host) || *port == 0 {
                        state.blocked_requests.fetch_add(1, Ordering::Relaxed);
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "Invalid upstream manual proxy host or port (fail-closed)",
                        ));
                    }
                    ensure_not_self_proxy_host(state, host, *port)?;
                    if encrypted_password_ref.is_some() {
                        state.blocked_requests.fetch_add(1, Ordering::Relaxed);
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "Upstream proxy encrypted_password_ref cannot be resolved without a vault secret resolver (fail-closed)",
                        ));
                    }
                    match scheme {
                        ProxyScheme::Socks5 | ProxyScheme::Socks5h => {
                            let auth = username.as_deref().map(|u| (u, ""));
                            dial_via_upstream_socks5h_inner(
                                Some(state),
                                host,
                                *port,
                                auth,
                                dest_host,
                                dest_port,
                            )
                        }
                        ProxyScheme::Socks4 => dial_via_upstream_socks4a_inner(
                            Some(state),
                            host,
                            *port,
                            username.as_deref().unwrap_or(""),
                            dest_host,
                            dest_port,
                        ),
                        ProxyScheme::Http => {
                            if username.is_some() {
                                state.blocked_requests.fetch_add(1, Ordering::Relaxed);
                                return Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "Upstream HTTP CONNECT authentication requires a vault secret resolver (fail-closed)",
                                ));
                            }
                            dial_via_upstream_http_connect_inner(
                                Some(state),
                                host,
                                *port,
                                dest_host,
                                dest_port,
                            )
                        }
                        ProxyScheme::Https => Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "Upstream HTTPS TLS proxy requires Chromium/CEF BoringSSL stack (export via to_cef_proxy_pref_json)",
                        )),
                    }
                }
                ProxyMode::PacScript { .. } => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "PAC JavaScript evaluation requires Chromium/CEF proxy resolver (export via to_cef_proxy_pref_json)",
                )),
            }
        }
        RouteDecision::MullvadRelay { relay_hostname, .. } => {
            let upstream_socks = *state
                .upstream_vpn_socks5
                .read()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(socks_addr) = upstream_socks {
                if is_self_bridge_addr(state, socks_addr) {
                    state.blocked_requests.fetch_add(1, Ordering::Relaxed);
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Refusing self-loop dial to local LoopbackProxyBridge listener",
                    ));
                }
                dial_via_upstream_socks5h_addr_inner(
                    Some(state),
                    socks_addr,
                    None,
                    dest_host,
                    dest_port,
                )
            } else {
                state.blocked_requests.fetch_add(1, Ordering::Relaxed);
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "Mullvad relay '{}' has no upstream VPN SOCKS5 transport configured (fail-closed; refusing clearnet fallback)",
                        relay_hostname
                    ),
                ))
            }
        }
        RouteDecision::BypassDirect { .. } => dial_direct_checked(state, dest_host, dest_port),
    }
}

fn connect_first_addr_checked(
    state: Option<&BridgeSharedState>,
    addrs: impl IntoIterator<Item = SocketAddr>,
    empty_msg: &'static str,
    nodelay: bool,
) -> io::Result<TcpStream> {
    let deadline = Instant::now() + UPSTREAM_CONNECT_TIMEOUT;
    let mut last_err = io::Error::new(io::ErrorKind::AddrNotAvailable, empty_msg);
    for addr in addrs.into_iter().take(MAX_CONNECT_ADDRS) {
        check_relay_permitted(state)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            last_err = io::Error::new(io::ErrorKind::TimedOut, "upstream dial budget exhausted");
            break;
        }
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(s) => {
                if nodelay {
                    let _ = s.set_nodelay(true);
                }
                return Ok(s);
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn dial_direct_checked(
    state: &BridgeSharedState,
    dest_host: &str,
    dest_port: u16,
) -> io::Result<TcpStream> {
    check_relay_permitted(Some(state))?;
    let kill_switch = &state.kill_switch;
    let resolved_addrs: Vec<SocketAddr> = if kill_switch.is_block_lan_rfc1918() {
        let verified_ips = kill_switch
            .authorize_outbound_host_and_dns(dest_host, dest_port)
            .map_err(|e| {
                state.blocked_requests.fetch_add(1, Ordering::Relaxed);
                io::Error::new(io::ErrorKind::PermissionDenied, e.to_string())
            })?;
        verified_ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, dest_port))
            .collect()
    } else {
        (dest_host, dest_port).to_socket_addrs()?.collect()
    };

    check_relay_permitted(Some(state))?;

    if resolved_addrs
        .iter()
        .any(|&addr| is_self_bridge_addr(state, addr))
    {
        state.blocked_requests.fetch_add(1, Ordering::Relaxed);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Refusing self-loop dial to local LoopbackProxyBridge listener",
        ));
    }

    connect_first_addr_checked(Some(state), resolved_addrs, "No resolved addresses", true)
}

/// Validates that a destination hostname/IP contains no ASCII control characters
/// (`< 0x20` or `0x7F`), NUL bytes, CR/LF, whitespace, or URI/header delimiter injection chars.
fn is_valid_dest_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && !host.bytes().any(|b| b <= 0x20 || b == 0x7F)
        && !host.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '@' | '/' | '\\' | '?' | '#' | ';' | ',' | '"' | '\'')
        })
}

fn is_relay_permitted(state: &BridgeSharedState) -> bool {
    state.running.load(Ordering::Acquire)
        && !state.cancelled.load(Ordering::Acquire)
        && !state.kill_switch.is_emergency_lockdown()
        && (!state.kill_switch.is_strict_enabled() || state.kill_switch.is_tunnel_established())
}

fn connect_proxy_tcp_inner(
    state: Option<&BridgeSharedState>,
    proxy_host: &str,
    proxy_port: u16,
) -> io::Result<TcpStream> {
    check_relay_permitted(state)?;
    let trimmed = proxy_host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, proxy_port);
        if let Some(s) = state {
            if is_self_bridge_addr(s, addr) {
                s.blocked_requests.fetch_add(1, Ordering::Relaxed);
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Refusing self-loop dial to local LoopbackProxyBridge listener",
                ));
            }
        }
        check_relay_permitted(state)?;
        return TcpStream::connect_timeout(&addr, UPSTREAM_CONNECT_TIMEOUT);
    }
    let resolved: Vec<SocketAddr> = (unbracketed, proxy_port).to_socket_addrs()?.collect();
    check_relay_permitted(state)?;
    if let Some(s) = state {
        if resolved.iter().any(|&addr| is_self_bridge_addr(s, addr)) {
            s.blocked_requests.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Refusing self-loop dial to local LoopbackProxyBridge listener",
            ));
        }
    }
    connect_first_addr_checked(state, resolved, "Upstream proxy unresolvable", false)
}

#[cfg(test)]
fn connect_proxy_tcp(proxy_host: &str, proxy_port: u16) -> io::Result<TcpStream> {
    connect_proxy_tcp_inner(None, proxy_host, proxy_port)
}

fn configure_handshake_stream(stream: &TcpStream) {
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_nodelay(true);
}

/// Outbound SOCKS5h client handshake (RFC 1928 + optional RFC 1929) always transmitting hostnames
/// as `ATYP = 0x03` so `.onion` and proxied DNS names NEVER resolve locally.
fn dial_via_upstream_socks5h_inner(
    state: Option<&BridgeSharedState>,
    proxy_host: &str,
    proxy_port: u16,
    credentials: Option<(&str, &str)>,
    dest_host: &str,
    dest_port: u16,
) -> io::Result<TcpStream> {
    if !is_valid_dest_host(dest_host) || dest_port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid destination host or port for upstream SOCKS5h",
        ));
    }
    let stream = connect_proxy_tcp_inner(state, proxy_host, proxy_port)?;
    handshake_upstream_socks5h_stream(state, stream, credentials, dest_host, dest_port)
}

#[cfg(test)]
fn dial_via_upstream_socks5h(
    proxy_host: &str,
    proxy_port: u16,
    credentials: Option<(&str, &str)>,
    dest_host: &str,
    dest_port: u16,
) -> io::Result<TcpStream> {
    dial_via_upstream_socks5h_inner(None, proxy_host, proxy_port, credentials, dest_host, dest_port)
}

fn dial_via_upstream_socks5h_addr_inner(
    state: Option<&BridgeSharedState>,
    addr: SocketAddr,
    credentials: Option<(&str, &str)>,
    dest_host: &str,
    dest_port: u16,
) -> io::Result<TcpStream> {
    if !is_valid_dest_host(dest_host) || dest_port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid destination host or port for upstream SOCKS5h",
        ));
    }
    check_relay_permitted(state)?;
    let stream = TcpStream::connect_timeout(&addr, UPSTREAM_CONNECT_TIMEOUT)?;
    handshake_upstream_socks5h_stream(state, stream, credentials, dest_host, dest_port)
}

fn handshake_upstream_socks5h_stream(
    state: Option<&BridgeSharedState>,
    mut stream: TcpStream,
    credentials: Option<(&str, &str)>,
    dest_host: &str,
    dest_port: u16,
) -> io::Result<TcpStream> {
    configure_handshake_stream(&stream);
    check_relay_permitted(state)?;

    // Greeting: when credentials are provided (e.g. Tor IsolateSOCKSAuth), ONLY offer
    // RFC 1929 Username/Password (0x02) so the upstream cannot downgrade to 0x00 NO AUTH.
    let method = if credentials.is_some() { 0x02 } else { 0x00 };
    stream.write_all(&[0x05, 0x01, method])?;
    stream.flush()?;

    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp)?;
    if method_resp[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid upstream SOCKS5 version",
        ));
    }

    match method_resp[1] {
        0x00 if credentials.is_none() => {}
        0x02 => {
            check_relay_permitted(state)?;
            let (user, pass) = credentials.ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "Upstream SOCKS5 requires auth")
            })?;
            let u_bytes = user.as_bytes();
            let p_bytes = pass.as_bytes();
            if u_bytes.len() > 255 || p_bytes.len() > 255 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "RFC 1929 credential too long"));
            }
            let mut auth_req = [0u8; 3 + 255 + 255];
            auth_req[0] = 0x01;
            auth_req[1] = u_bytes.len() as u8;
            auth_req[2..2 + u_bytes.len()].copy_from_slice(u_bytes);
            let p_off = 2 + u_bytes.len();
            auth_req[p_off] = p_bytes.len() as u8;
            auth_req[p_off + 1..p_off + 1 + p_bytes.len()].copy_from_slice(p_bytes);
            let auth_len = p_off + 1 + p_bytes.len();
            let write_res = stream.write_all(&auth_req[..auth_len]);
            auth_req[..auth_len].zeroize();
            write_res?;
            stream.flush()?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp)?;
            if auth_resp[0] != 0x01 || auth_resp[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Upstream SOCKS5 authentication failed",
                ));
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Upstream SOCKS5 rejected auth methods",
            ));
        }
    }

    check_relay_permitted(state)?;

    // CONNECT request using ATYP=0x03 (remote DNS) for hostnames, or IPv4/IPv6 if literal IP
    let mut req = [0u8; 7 + 255];
    req[0] = 0x05;
    req[1] = 0x01;
    req[2] = 0x00;
    let mut pos = 3usize;
    match dest_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req[pos] = 0x01;
            pos += 1;
            req[pos..pos + 4].copy_from_slice(&v4.octets());
            pos += 4;
        }
        Ok(IpAddr::V6(v6)) => {
            req[pos] = 0x04;
            pos += 1;
            req[pos..pos + 16].copy_from_slice(&v6.octets());
            pos += 16;
        }
        Err(_) => {
            let host_bytes = dest_host.as_bytes();
            if host_bytes.is_empty() || host_bytes.len() > 255 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "Invalid SOCKS5h hostname length"));
            }
            req[pos] = 0x03;
            pos += 1;
            req[pos] = host_bytes.len() as u8;
            pos += 1;
            req[pos..pos + host_bytes.len()].copy_from_slice(host_bytes);
            pos += host_bytes.len();
        }
    }
    req[pos..pos + 2].copy_from_slice(&dest_port.to_be_bytes());
    pos += 2;
    stream.write_all(&req[..pos])?;
    stream.flush()?;

    let mut reply_hdr = [0u8; 4];
    stream.read_exact(&mut reply_hdr)?;
    if reply_hdr[0] != 0x05 || reply_hdr[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("Upstream SOCKS5h CONNECT failed with REP=0x{:02x}", reply_hdr[1]),
        ));
    }

    // Drain BND.ADDR + BND.PORT without heap allocation
    match reply_hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip)?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l)?;
            let mut skip = [0u8; 257];
            stream.read_exact(&mut skip[..l[0] as usize + 2])?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip)?;
        }
        _ => {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid upstream SOCKS5 ATYP"));
        }
    }

    Ok(stream)
}

fn dial_via_upstream_http_connect_inner(
    state: Option<&BridgeSharedState>,
    proxy_host: &str,
    proxy_port: u16,
    dest_host: &str,
    dest_port: u16,
) -> io::Result<TcpStream> {
    if !is_valid_dest_host(dest_host) || dest_port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid destination host or port for upstream HTTP CONNECT",
        ));
    }
    let mut stream = connect_proxy_tcp_inner(state, proxy_host, proxy_port)?;
    configure_handshake_stream(&stream);
    check_relay_permitted(state)?;

    let trimmed = dest_host.trim();
    let needs_brackets = trimmed.contains(':') && !trimmed.starts_with('[') && !trimmed.ends_with(']');
    let mut authority = StackBuf::<272>::new();
    let auth_fmt = if needs_brackets {
        write!(authority, "[{}]:{}", trimmed, dest_port)
    } else {
        write!(authority, "{}:{}", trimmed, dest_port)
    };
    if auth_fmt.is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Destination authority exceeds HTTP CONNECT buffer",
        ));
    }
    let mut req = StackBuf::<640>::new();
    if write!(
        req,
        "CONNECT {0} HTTP/1.1\r\nHost: {0}\r\nProxy-Connection: Keep-Alive\r\n\r\n",
        authority.as_str()
    )
    .is_err()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTP CONNECT request exceeds buffer",
        ));
    }
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let resp = read_http_headers_with_deadline(
        &mut stream,
        None,
        MAX_HTTP_HEADER_BYTES,
        deadline,
    )?;
    let status_line = std::str::from_utf8(&resp)
        .ok()
        .and_then(|s| s.lines().next())
        .unwrap_or("");
    let is_http_200 = {
        let mut parts = status_line.split_whitespace();
        let version = parts.next().unwrap_or("");
        let code = parts.next();
        matches!(version, "HTTP/1.0" | "HTTP/1.1") && code == Some("200")
    };
    if !is_http_200 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("Upstream HTTP CONNECT failed: {}", status_line),
        ));
    }
    Ok(stream)
}

#[cfg(test)]
fn dial_via_upstream_http_connect(
    proxy_host: &str,
    proxy_port: u16,
    dest_host: &str,
    dest_port: u16,
) -> io::Result<TcpStream> {
    dial_via_upstream_http_connect_inner(None, proxy_host, proxy_port, dest_host, dest_port)
}

fn write_socks4a_packet(
    out: &mut impl Write,
    user_id: &str,
    dest_host: &str,
    dest_port: u16,
) -> io::Result<()> {
    let mut hdr = [0u8; 8];
    hdr[0] = 0x04; // VN = 4
    hdr[1] = 0x01; // CD = CONNECT
    hdr[2..4].copy_from_slice(&dest_port.to_be_bytes());
    let parsed_v4 = dest_host.parse::<Ipv4Addr>().ok();
    hdr[4..8].copy_from_slice(&parsed_v4.map_or([0, 0, 0, 1], |v4| v4.octets()));
    out.write_all(&hdr)?;
    out.write_all(user_id.as_bytes())?;
    out.write_all(&[0x00])?;
    if parsed_v4.is_none() {
        out.write_all(dest_host.as_bytes())?;
        out.write_all(&[0x00])?;
    }
    Ok(())
}

/// Outbound SOCKS4 / SOCKS4a client handshake (uses `0.0.0.1` sentinel for remote DNS on hostnames).
fn dial_via_upstream_socks4a_inner(
    state: Option<&BridgeSharedState>,
    proxy_host: &str,
    proxy_port: u16,
    user_id: &str,
    dest_host: &str,
    dest_port: u16,
) -> io::Result<TcpStream> {
    if !is_valid_dest_host(dest_host) || dest_port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid destination host or port for upstream SOCKS4a",
        ));
    }
    if user_id.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7F) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid control or NUL byte in upstream SOCKS4a user_id",
        ));
    }
    let mut stream = connect_proxy_tcp_inner(state, proxy_host, proxy_port)?;
    configure_handshake_stream(&stream);
    check_relay_permitted(state)?;

    let max_len = 10 + user_id.len() + dest_host.len();
    if max_len <= 512 {
        let mut req = [0u8; 512];
        let mut cursor = io::Cursor::new(&mut req[..]);
        write_socks4a_packet(&mut cursor, user_id, dest_host, dest_port)?;
        let len = cursor.position() as usize;
        stream.write_all(&req[..len])?;
    } else {
        let mut req = Vec::with_capacity(max_len);
        write_socks4a_packet(&mut req, user_id, dest_host, dest_port)?;
        stream.write_all(&req)?;
    }
    stream.flush()?;

    let mut resp = [0u8; 8];
    stream.read_exact(&mut resp)?;
    if resp[0] != 0x00 || resp[1] != 0x5A {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("Upstream SOCKS4/4a CONNECT rejected (CD=0x{:02x})", resp[1]),
        ));
    }
    Ok(stream)
}

#[cfg(test)]
fn dial_via_upstream_socks4a(
    proxy_host: &str,
    proxy_port: u16,
    user_id: &str,
    dest_host: &str,
    dest_port: u16,
) -> io::Result<TcpStream> {
    dial_via_upstream_socks4a_inner(None, proxy_host, proxy_port, user_id, dest_host, dest_port)
}

#[cfg(windows)]
mod sys_poll {
    use std::io;
    use std::net::TcpStream;
    use std::os::windows::io::{AsRawSocket, RawSocket};

    pub const POLL_READ: i16 = 0x0100; // POLLRDNORM
    pub const POLL_WRITE: i16 = 0x0010; // POLLWRNORM
    pub const POLL_ERR_HUP: i16 = 0x0001 | 0x0002 | 0x0004; // POLLERR | POLLHUP | POLLNVAL

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct PollFd {
        pub fd: RawSocket,
        pub events: i16,
        pub revents: i16,
    }

    pub const EMPTY_FD: PollFd = PollFd {
        fd: 0,
        events: 0,
        revents: 0,
    };

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAPoll(fd_array: *mut PollFd, fds: u32, timeout: i32) -> i32;
    }

    #[inline]
    pub fn make_fd(stream: &TcpStream, events: i16) -> PollFd {
        PollFd {
            fd: stream.as_raw_socket(),
            events,
            revents: 0,
        }
    }

    #[inline]
    pub fn poll_fds(fds: &mut [PollFd], timeout_ms: i32) -> io::Result<usize> {
        let rc = unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, timeout_ms) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }
}

#[cfg(unix)]
mod sys_poll {
    use std::io;
    use std::net::TcpStream;
    use std::os::unix::io::{AsRawFd, RawFd};

    pub const POLL_READ: i16 = 0x0001; // POLLIN
    pub const POLL_WRITE: i16 = 0x0004; // POLLOUT
    pub const POLL_ERR_HUP: i16 = 0x0008 | 0x0010 | 0x0020; // POLLERR | POLLHUP | POLLNVAL

    #[cfg(target_os = "macos")]
    type NfdsT = u32;
    #[cfg(not(target_os = "macos"))]
    type NfdsT = usize;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct PollFd {
        pub fd: RawFd,
        pub events: i16,
        pub revents: i16,
    }

    pub const EMPTY_FD: PollFd = PollFd {
        fd: -1,
        events: 0,
        revents: 0,
    };

    extern "C" {
        fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: i32) -> i32;
    }

    #[inline]
    pub fn make_fd(stream: &TcpStream, events: i16) -> PollFd {
        PollFd {
            fd: stream.as_raw_fd(),
            events,
            revents: 0,
        }
    }

    #[inline]
    pub fn poll_fds(fds: &mut [PollFd], timeout_ms: i32) -> io::Result<usize> {
        let rc = unsafe { poll(fds.as_mut_ptr(), fds.len() as NfdsT, timeout_ms) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }
}

#[cfg(any(windows, unix))]
struct RelayHalf<'a> {
    buf: &'a mut [u8],
    pos: usize,
    len: usize,
    src_eof: bool,
    dst_shut_wr: bool,
    blocked_since: Option<Instant>,
    batch_bytes: u64,
}

#[cfg(any(windows, unix))]
impl<'a> RelayHalf<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            len: 0,
            src_eof: false,
            dst_shut_wr: false,
            blocked_since: None,
            batch_bytes: 0,
        }
    }

    #[inline]
    fn has_pending(&self) -> bool {
        self.pos < self.len
    }

    #[inline]
    fn maybe_shutdown_dst(&mut self, dst: &TcpStream) {
        if self.src_eof && !self.has_pending() && !self.dst_shut_wr {
            let _ = dst.shutdown(Shutdown::Write);
            self.dst_shut_wr = true;
        }
    }

    #[inline]
    fn write_timed_out(&self, now: Instant) -> bool {
        self.blocked_since
            .is_some_and(|t| now.saturating_duration_since(t) >= HANDSHAKE_TIMEOUT)
    }

    fn drain_to(&mut self, dst: &mut TcpStream) {
        while self.pos < self.len {
            match dst.write(&self.buf[self.pos..self.len]) {
                Ok(0) => {
                    self.src_eof = true;
                    self.pos = 0;
                    self.len = 0;
                    self.dst_shut_wr = true;
                    self.blocked_since = None;
                    break;
                }
                Ok(w) => {
                    self.pos += w;
                    self.batch_bytes = self.batch_bytes.saturating_add(w as u64);
                    self.blocked_since = None;
                    if self.pos == self.len {
                        self.pos = 0;
                        self.len = 0;
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.blocked_since.get_or_insert_with(Instant::now);
                    break;
                }
                Err(_) => {
                    self.src_eof = true;
                    self.pos = 0;
                    self.len = 0;
                    self.dst_shut_wr = true;
                    self.blocked_since = None;
                    break;
                }
            }
        }
    }

    /// Reads up to `MAX_CHUNKS_PER_POLL` chunks from `src` and forwards directly to `dst`.
    /// Returns `true` if relay permission was revoked (kill-switch/shutdown).
    fn pump_from_to(
        &mut self,
        src: &mut TcpStream,
        dst: &mut TcpStream,
        state: &BridgeSharedState,
    ) -> bool {
        for _ in 0..MAX_CHUNKS_PER_POLL {
            if !is_relay_permitted(state) {
                return true;
            }
            match src.read(self.buf) {
                Ok(0) => {
                    self.src_eof = true;
                    break;
                }
                Ok(n) => {
                    if !is_relay_permitted(state) {
                        return true;
                    }
                    let mut written = 0usize;
                    while written < n {
                        match dst.write(&self.buf[written..n]) {
                            Ok(0) => {
                                self.src_eof = true;
                                self.dst_shut_wr = true;
                                break;
                            }
                            Ok(w) => {
                                written += w;
                                self.batch_bytes = self.batch_bytes.saturating_add(w as u64);
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                self.pos = written;
                                self.len = n;
                                self.blocked_since = Some(Instant::now());
                                break;
                            }
                            Err(_) => {
                                self.src_eof = true;
                                self.dst_shut_wr = true;
                                break;
                            }
                        }
                    }
                    if self.src_eof || self.has_pending() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.src_eof = true;
                    break;
                }
            }
        }
        false
    }
}

/// Single-thread non-blocking bidirectional TCP relay multiplexed via `WSAPoll` / `poll`.
/// Eliminates the second OS thread, `TcpStream::try_clone`, and per-connection heap allocations
/// while strictly enforcing `AtomicSocketKillSwitch` teardown within `RELAY_POLL_TIMEOUT`.
#[cfg(any(windows, unix))]
fn relay_bidirectional(
    client: &mut TcpStream,
    mut upstream: TcpStream,
    state: &Arc<BridgeSharedState>,
    bufs: &mut WorkerBuffers,
) -> io::Result<()> {
    client.set_nonblocking(true)?;
    upstream.set_nonblocking(true)?;

    let mut c2u = RelayHalf::new(&mut bufs.c2u[..]);
    let mut u2c = RelayHalf::new(&mut bufs.u2c[..]);
    let mut killed = false;
    let mut last_activity = Instant::now();

    let active_poll_ms = RELAY_POLL_TIMEOUT.as_millis().min(i32::MAX as u128) as i32;
    let flush_counters = |c2u: &mut RelayHalf<'_>, u2c: &mut RelayHalf<'_>| {
        if c2u.batch_bytes > 0 {
            state.bytes_sent.0.fetch_add(c2u.batch_bytes, Ordering::Relaxed);
            c2u.batch_bytes = 0;
        }
        if u2c.batch_bytes > 0 {
            state.bytes_received.0.fetch_add(u2c.batch_bytes, Ordering::Relaxed);
            u2c.batch_bytes = 0;
        }
    };

    loop {
        if !is_relay_permitted(state) {
            killed = true;
            break;
        }

        c2u.maybe_shutdown_dst(&upstream);
        u2c.maybe_shutdown_dst(client);
        if c2u.dst_shut_wr && u2c.dst_shut_wr {
            break;
        }

        let mut client_events: i16 = 0;
        if !c2u.src_eof && !c2u.has_pending() {
            client_events |= sys_poll::POLL_READ;
        }
        if u2c.has_pending() {
            client_events |= sys_poll::POLL_WRITE;
        }

        let mut upstream_events: i16 = 0;
        if !u2c.src_eof && !u2c.has_pending() {
            upstream_events |= sys_poll::POLL_READ;
        }
        if c2u.has_pending() {
            upstream_events |= sys_poll::POLL_WRITE;
        }

        let mut fds = [sys_poll::EMPTY_FD; 2];
        let mut nfds = 0usize;
        let mut client_idx = None;
        let mut upstream_idx = None;
        if client_events != 0 {
            fds[nfds] = sys_poll::make_fd(client, client_events);
            client_idx = Some(nfds);
            nfds += 1;
        }
        if upstream_events != 0 {
            fds[nfds] = sys_poll::make_fd(&upstream, upstream_events);
            upstream_idx = Some(nfds);
            nfds += 1;
        }
        if nfds == 0 {
            break;
        }

        // Cap polling strictly at RELAY_POLL_TIMEOUT (250ms) so kill-switch lockdown and
        // bridge shutdown always interrupt active and idle tunnels within the documented bound.
        match sys_poll::poll_fds(&mut fds[..nfds], active_poll_ms) {
            Ok(ready) => {
                let now = Instant::now();
                if (c2u.blocked_since.is_some() || u2c.blocked_since.is_some())
                    && (c2u.write_timed_out(now) || u2c.write_timed_out(now))
                {
                    break;
                }
                if ready == 0 {
                    if now.saturating_duration_since(last_activity) >= RELAY_IDLE_TIMEOUT {
                        break;
                    }
                    continue;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }

        if !is_relay_permitted(state) {
            killed = true;
            break;
        }

        let client_revents = client_idx.map_or(0, |i| fds[i].revents);
        let upstream_revents = upstream_idx.map_or(0, |i| fds[i].revents);
        let prev_c2u_bytes = c2u.batch_bytes;
        let prev_u2c_bytes = u2c.batch_bytes;
        let prev_c2u_eof = c2u.src_eof;
        let prev_u2c_eof = u2c.src_eof;

        if c2u.has_pending()
            && (upstream_revents & (sys_poll::POLL_WRITE | sys_poll::POLL_ERR_HUP)) != 0
        {
            c2u.drain_to(&mut upstream);
        }
        if u2c.has_pending()
            && (client_revents & (sys_poll::POLL_WRITE | sys_poll::POLL_ERR_HUP)) != 0
        {
            u2c.drain_to(client);
        }

        if !c2u.src_eof
            && !c2u.has_pending()
            && (client_revents & (sys_poll::POLL_READ | sys_poll::POLL_ERR_HUP)) != 0
            && c2u.pump_from_to(client, &mut upstream, state)
        {
            killed = true;
            break;
        }
        if !u2c.src_eof
            && !u2c.has_pending()
            && (upstream_revents & (sys_poll::POLL_READ | sys_poll::POLL_ERR_HUP)) != 0
            && u2c.pump_from_to(&mut upstream, client, state)
        {
            killed = true;
            break;
        }

        let now = Instant::now();
        if c2u.batch_bytes != prev_c2u_bytes
            || u2c.batch_bytes != prev_u2c_bytes
            || c2u.src_eof != prev_c2u_eof
            || u2c.src_eof != prev_u2c_eof
        {
            last_activity = now;
        } else if now.saturating_duration_since(last_activity) >= RELAY_IDLE_TIMEOUT {
            break;
        }

        flush_counters(&mut c2u, &mut u2c);
    }

    flush_counters(&mut c2u, &mut u2c);

    if killed {
        let _ = client.shutdown(Shutdown::Both);
        let _ = upstream.shutdown(Shutdown::Both);
    } else {
        if !c2u.dst_shut_wr {
            let _ = upstream.shutdown(Shutdown::Write);
        }
        if !u2c.dst_shut_wr {
            let _ = client.shutdown(Shutdown::Write);
        }
    }
    Ok(())
}

#[cfg(not(any(windows, unix)))]
fn relay_bidirectional(
    client: &mut TcpStream,
    upstream: TcpStream,
    state: &Arc<BridgeSharedState>,
    bufs: &mut WorkerBuffers,
) -> io::Result<()> {
    let _ = client.set_read_timeout(Some(RELAY_POLL_TIMEOUT));
    let _ = client.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = upstream.set_read_timeout(Some(RELAY_POLL_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

    let mut client_write = client.try_clone()?;
    let mut upstream_read = upstream.try_clone()?;
    let mut upstream_write = upstream;

    let rx_state = Arc::clone(state);
    let epoch = Instant::now();
    let shared_last_activity_ms = Arc::new(AtomicU64::new(0));
    let rx_activity = Arc::clone(&shared_last_activity_ms);
    let down_handle = thread::spawn(move || {
        let mut buf = [0u8; RELAY_BUF_SIZE];
        let mut killed = false;
        loop {
            if !is_relay_permitted(&rx_state) {
                killed = true;
                break;
            }
            match upstream_read.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if !is_relay_permitted(&rx_state) {
                        killed = true;
                        break;
                    }
                    if client_write.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    let elapsed_ms = epoch.elapsed().as_millis().min(u64::MAX as u128) as u64;
                    rx_activity.store(elapsed_ms, Ordering::Relaxed);
                    rx_state
                        .bytes_received
                        .0
                        .fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    let now_ms = epoch.elapsed().as_millis().min(u64::MAX as u128) as u64;
                    let last_ms = rx_activity.load(Ordering::Relaxed);
                    if now_ms.saturating_sub(last_ms) >= RELAY_IDLE_TIMEOUT.as_millis() as u64 {
                        break;
                    }
                    continue;
                }
                Err(_) => break,
            }
        }
        if killed {
            let _ = upstream_read.shutdown(Shutdown::Both);
            let _ = client_write.shutdown(Shutdown::Both);
        } else {
            let _ = client_write.shutdown(Shutdown::Write);
        }
    });

    let buf = &mut bufs.c2u[..];
    let mut killed = false;
    loop {
        if !is_relay_permitted(state) {
            killed = true;
            break;
        }
        match client.read(buf) {
            Ok(0) => break,
            Ok(n) => {
                if !is_relay_permitted(state) {
                    killed = true;
                    break;
                }
                if upstream_write.write_all(&buf[..n]).is_err() {
                    break;
                }
                let elapsed_ms = epoch.elapsed().as_millis().min(u64::MAX as u128) as u64;
                shared_last_activity_ms.store(elapsed_ms, Ordering::Relaxed);
                state.bytes_sent.0.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                let now_ms = epoch.elapsed().as_millis().min(u64::MAX as u128) as u64;
                let last_ms = shared_last_activity_ms.load(Ordering::Relaxed);
                if now_ms.saturating_sub(last_ms) >= RELAY_IDLE_TIMEOUT.as_millis() as u64 {
                    break;
                }
                continue;
            }
            Err(_) => break,
        }
    }
    if killed {
        let _ = client.shutdown(Shutdown::Both);
        let _ = upstream_write.shutdown(Shutdown::Both);
    } else {
        let _ = upstream_write.shutdown(Shutdown::Write);
    }
    let _ = down_handle.join();
    Ok(())
}

#[inline]
fn ends_with_subdomain_ascii_ci(host: &str, suffix: &str) -> bool {
    let hb = host.as_bytes();
    let sb = suffix.as_bytes();
    !sb.is_empty()
        && hb.len() > sb.len() + 1
        && hb[hb.len() - sb.len() - 1] == b'.'
        && hb[hb.len() - sb.len()..].eq_ignore_ascii_case(sb)
}

pub(crate) fn parsed_host_matches_pattern(parsed: &ParsedHost<'_>, pattern: &str) -> bool {
    let raw_rule = pattern.trim();
    if raw_rule.is_empty() || parsed.clean_host.is_empty() {
        return false;
    }

    if raw_rule == "*" {
        return true;
    }

    if raw_rule.eq_ignore_ascii_case("<local>") {
        return parsed.ip.map_or_else(
            || !parsed.clean_host.contains('.'),
            |ip| normalize_ip(ip).is_loopback(),
        );
    }

    // CIDR check (e.g. `192.168.0.0/16`, `10.0.0.0/8`, `fe80::/10`)
    if raw_rule.contains('/') {
        return parsed.ip.is_some_and(|ip| ip_matches_cidr(ip, raw_rule));
    }

    let (raw_rule_host, rule_port) = split_host_and_port(raw_rule);
    if !port_matches(rule_port, parsed.port) {
        return false;
    }

    let clean_rule = raw_rule_host.trim_end_matches('.');
    if clean_rule.is_empty() || (raw_rule_host.starts_with("*.") && clean_rule == "*") {
        return false;
    }

    // Explicit `localhost` rule matches `localhost` and `*.localhost`
    if clean_rule.eq_ignore_ascii_case("localhost") {
        return parsed.clean_host.eq_ignore_ascii_case("localhost")
            || ends_with_subdomain_ascii_ci(parsed.clean_host, "localhost");
    }

    // Exact IP literal comparison (including IPv4-mapped IPv6 normalization)
    if let (Some(h_ip), Some(r_ip)) = (parsed.ip, parse_host_ip(clean_rule)) {
        return normalize_ip(h_ip) == normalize_ip(r_ip);
    }

    // Leading wildcard subdomain: `*.local` or `*.example.com`
    if let Some(suffix) = clean_rule.strip_prefix("*.").filter(|s| !s.contains('*')) {
        return ends_with_subdomain_ascii_ci(parsed.clean_host, suffix);
    }

    // Leading dot suffix: `.example.com` matches `example.com` and `sub.example.com`
    if let Some(suffix) = clean_rule.strip_prefix('.').filter(|s| !s.contains('*')) {
        return parsed.clean_host.eq_ignore_ascii_case(suffix)
            || ends_with_subdomain_ascii_ci(parsed.clean_host, suffix);
    }

    // General wildcard glob (e.g. `192.168.*`, `api-*.internal`)
    if clean_rule.contains('*') {
        return glob_match(clean_rule, parsed.clean_host);
    }

    // Standard domain/suffix match (`example.com` matches `example.com` and `sub.example.com`)
    parsed.clean_host.eq_ignore_ascii_case(clean_rule)
        || ends_with_subdomain_ascii_ci(parsed.clean_host, clean_rule)
}

/// Evaluates whether `host` (domain, `host:port`, IPv4, IPv6, `[ipv6]:port`) matches a bypass/split-tunnel
/// pattern (domain, `*.wildcard`, `.suffix`, `localhost`, `<local>`, exact IP, IPv4/IPv6 CIDR, or glob `*`)
/// without heap allocation.
pub fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    if pattern.trim().is_empty() {
        return false;
    }
    let parsed = ParsedHost::parse(host);
    parsed_host_matches_pattern(&parsed, pattern)
}

#[inline]
fn parse_host_ip(host: &str) -> Option<IpAddr> {
    parse_any_ip_representation(host)
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

fn ip_matches_cidr(ip: IpAddr, cidr: &str) -> bool {
    parse_cidr(cidr).is_some_and(|spec| spec.matches_ip(ip))
}

fn split_host_and_port(input: &str) -> (&str, Option<u16>) {
    let s = input.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let tail = &rest[end + 1..];
            if tail.is_empty() {
                return (host, None);
            }
            if let Some(port_str) = tail.strip_prefix(':') {
                if let Ok(port) = port_str.parse::<u16>() {
                    return (host, Some(port));
                }
            }
            return (s, None);
        }
    }
    let colon_count = s.bytes().filter(|&b| b == b':').count();
    if colon_count == 1 {
        if let Some((h, p)) = s.rsplit_once(':') {
            if let Ok(port) = p.parse::<u16>() {
                return (h, Some(port));
            }
        }
    }
    (s, None)
}

fn parse_connect_authority(authority: &str) -> Option<(&str, u16)> {
    let (host, port) = split_host_and_port(authority);
    let port = port?;
    if !is_valid_dest_host(host) || port == 0 {
        return None;
    }
    Some((host, port))
}

fn format_host_for_uri(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') && !trimmed.ends_with(']') {
        format!("[{}]", trimmed)
    } else {
        trimmed.to_string()
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    if p.is_empty() || t.is_empty() {
        return false;
    }
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            // Collapse consecutive '*' wildcards before literal matching so literal '*'
            // bytes in `text` cannot bypass wildcard recording and repeated '*' cannot waste work.
            while pi < p.len() && p[pi] == b'*' {
                star_idx = Some(pi);
                pi += 1;
            }
            match_idx = ti;
        } else if pi < p.len() && p[pi].eq_ignore_ascii_case(&t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn escape_json_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r#"\\"#),
            '\n' => out.push_str(r#"\n"#),
            '\r' => out.push_str(r#"\r"#),
            '\t' => out.push_str(r#"\t"#),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, r#"\u{:04x}"#, c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spawn_loopback_echo_server() -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind echo server");
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        });
        (port, handle)
    }

    #[test]
    fn test_proxy_profile_bypass_cidr_wildcards_localhost_and_cef_json() {
        let cfg = ProxyProfileConfig::manual(
            ProxyScheme::Socks5h,
            "127.0.0.1",
            1080,
            true,
            Some("alice".into()),
            Some("vault-ref-secret-99".into()),
            vec![
                "localhost".into(),
                "*.local".into(),
                "192.168.0.0/16".into(),
                "10.0.0.0/8".into(),
                "fe80::/10".into(),
                "corp.internal".into(),
            ],
        );

        // Should bypass
        assert!(cfg.should_bypass("localhost"));
        assert!(cfg.should_bypass("LOCALHOST."));
        assert!(cfg.should_bypass("dev.localhost"));
        assert!(cfg.should_bypass("printer.local"));
        assert!(cfg.should_bypass("a.b.local"));
        assert!(cfg.should_bypass("192.168.42.7"));
        assert!(cfg.should_bypass("192.168.0.1:8443"));
        assert!(cfg.should_bypass("::ffff:192.168.10.20"));
        assert!(cfg.should_bypass("10.255.0.5"));
        assert!(cfg.should_bypass("fe80::1"));
        assert!(cfg.should_bypass("corp.internal"));
        assert!(cfg.should_bypass("git.corp.internal"));

        // Must NOT bypass
        assert!(!cfg.should_bypass("local"));
        assert!(!cfg.should_bypass("mylocal"));
        assert!(!cfg.should_bypass("192.169.0.1"));
        assert!(!cfg.should_bypass("11.0.0.1"));
        assert!(!cfg.should_bypass("evilcorp.internal"));
        assert!(!cfg.should_bypass("mullvad.net"));

        // CEF preference JSON must never expose vault refs / secrets
        let cef_json = cfg.to_cef_proxy_pref_json();
        assert!(cef_json.contains(r#""mode":"fixed_servers""#));
        assert!(cef_json.contains(r#""server":"socks5://127.0.0.1:1080""#));
        assert!(cef_json.contains(r#""remote_dns":true"#));
        assert!(cef_json.contains(r#"192.168.0.0/16"#));
        assert!(!cef_json.contains("vault-ref-secret-99"));

        assert_eq!(ProxyProfileConfig::direct().to_cef_proxy_pref_json(), r#"{"mode":"direct"}"#);
        assert_eq!(ProxyProfileConfig::system().to_cef_proxy_pref_json(), r#"{"mode":"system"}"#);

        let pac = ProxyProfileConfig::pac("https://proxy.corp.example/wpad.dat", None);
        let pac_json = pac.to_cef_proxy_pref_json();
        assert!(pac_json.contains(r#""mode":"pac_script""#));
        assert!(pac_json.contains(r#""pac_url":"https://proxy.corp.example/wpad.dat""#));
    }

    #[test]
    fn test_split_tunnel_precedence_and_tor_onion_isolation() {
        let mut policy = SplitTunnelPolicy {
            domain_rules: vec![
                SplitTunnelRule::bypass_direct("*.bank.local"),
                SplitTunnelRule::force_relay("bbc.co.uk", "gb-lon-wg-002"),
                SplitTunnelRule::block("telemetry.evil.test"),
            ],
            container_rules: HashMap::from([
                ("work".into(), SplitTunnelTarget::ForceRelay("de-fra-wg-003".into())),
                ("direct-lab".into(), SplitTunnelTarget::BypassDirect),
            ]),
            per_tab_relay_overrides: HashMap::from([(42, "is-rek-wg-001".into())]),
            default_relay_hostname: Some("ch-zrh-wg-001".into()),
            tor_onion_config: Some(TorOnionProxyConfig::enabled_local(9050)),
        };

        // 1. `.onion` always routes via isolated Tor SOCKS5h with distinct circuit keys
        assert_eq!(
            policy.resolve_route_for_request(
                Some(42),
                Some("work"),
                "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"
            ),
            RouteDecision::TorOnionSocks5h {
                socks5h_host: "127.0.0.1".into(),
                socks5h_port: 9050,
                stream_isolation_key: "singularity-onion:c=work:t=42".into(),
            }
        );

        // 2. Domain rule beats tab & container overrides
        assert!(matches!(
            policy.resolve_route_for_request(Some(42), Some("work"), "app.bank.local"),
            RouteDecision::BypassDirect { .. }
        ));
        assert_eq!(
            policy.resolve_route_for_request(Some(42), Some("work"), "news.bbc.co.uk"),
            RouteDecision::MullvadRelay {
                relay_hostname: "gb-lon-wg-002".into(),
                source: RouteSource::DomainRule,
            }
        );
        assert!(matches!(
            policy.resolve_route_for_request(Some(42), Some("work"), "telemetry.evil.test"),
            RouteDecision::Blocked { .. }
        ));

        // 3. Tab override beats container rule
        assert_eq!(
            policy.resolve_route_for_request(Some(42), Some("work"), "example.com"),
            RouteDecision::MullvadRelay {
                relay_hostname: "is-rek-wg-001".into(),
                source: RouteSource::TabOverride,
            }
        );

        // 4. Container rule beats default relay
        assert_eq!(
            policy.resolve_route_for_request(Some(7), Some("work"), "example.com"),
            RouteDecision::MullvadRelay {
                relay_hostname: "de-fra-wg-003".into(),
                source: RouteSource::ContainerRule,
            }
        );
        assert!(matches!(
            policy.resolve_route_for_request(Some(7), Some("direct-lab"), "example.com"),
            RouteDecision::BypassDirect { .. }
        ));

        // 5. Default relay fallback
        assert_eq!(
            policy.resolve_route_for_request(Some(99), Some("personal"), "example.com"),
            RouteDecision::MullvadRelay {
                relay_hostname: "ch-zrh-wg-001".into(),
                source: RouteSource::DefaultTunnel,
            }
        );

        // Disabled Tor config fails closed for `.onion`
        policy.tor_onion_config = Some(TorOnionProxyConfig::default());
        assert!(matches!(
            policy.resolve_route_for_request(None, None, "examplehiddenservice.onion"),
            RouteDecision::Blocked { .. }
        ));
    }

    #[test]
    fn test_loopback_socks5_rfc1928_rfc1929_and_killswitch_enforcement() {
        let (echo_port, echo_handle) = spawn_loopback_echo_server();

        let ks = Arc::new(AtomicSocketKillSwitch::new(true, true));
        let policy = SplitTunnelPolicy {
            domain_rules: vec![
                SplitTunnelRule::block("blocked.example"),
                SplitTunnelRule::bypass_direct("127.0.0.1"),
            ],
            default_relay_hostname: Some("ch-zrh-wg-001".into()),
            ..Default::default()
        };

        let mut bridge = LoopbackProxyBridge::new(Arc::clone(&ks), policy, HashMap::new());
        assert!(!bridge.is_running());
        assert_eq!(bridge.running_port(), None);

        let port = bridge.start().expect("start loopback proxy bridge");
        assert!(bridge.is_running());
        assert_eq!(bridge.running_port(), Some(port));

        // Debug representation must redact the ephemeral session token
        let dbg = format!("{:?}", bridge);
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(bridge.session_token()));

        // (A) Invalid RFC 1929 session token MUST be rejected with status 0x01
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            client.write_all(&[0x05, 0x01, 0x02]).unwrap();
            let mut m = [0u8; 2];
            client.read_exact(&mut m).unwrap();
            assert_eq!(m, [0x05, 0x02]);

            let uname = b"singularity";
            let bad_pass = b"wrong-token";
            let mut auth = vec![0x01, uname.len() as u8];
            auth.extend_from_slice(uname);
            auth.push(bad_pass.len() as u8);
            auth.extend_from_slice(bad_pass);
            client.write_all(&auth).unwrap();

            let mut resp = [0u8; 2];
            client.read_exact(&mut resp).unwrap();
            assert_eq!(resp, [0x01, 0x01]);
        }
        assert!(bridge.auth_failures() >= 1);

        // (B) Valid auth, but strict Kill-Switch is disconnected -> MUST return REP = 0x02
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            client.write_all(&[0x05, 0x01, 0x02]).unwrap();
            let mut m = [0u8; 2];
            client.read_exact(&mut m).unwrap();
            assert_eq!(m, [0x05, 0x02]);

            let uname = bridge.session_username().as_bytes();
            let tok = bridge.session_token().as_bytes();
            let mut auth = vec![0x01, uname.len() as u8];
            auth.extend_from_slice(uname);
            auth.push(tok.len() as u8);
            auth.extend_from_slice(tok);
            client.write_all(&auth).unwrap();
            let mut aresp = [0u8; 2];
            client.read_exact(&mut aresp).unwrap();
            assert_eq!(aresp, [0x01, 0x00]);

            // CONNECT to example.com:443 via ATYP=0x03 (SOCKS5h domain)
            let domain = b"example.com";
            let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
            req.extend_from_slice(domain);
            req.extend_from_slice(&443u16.to_be_bytes());
            client.write_all(&req).unwrap();

            let mut rep = [0u8; 10];
            client.read_exact(&mut rep).unwrap();
            assert_eq!(rep[0], 0x05);
            assert_eq!(rep[1], 0x02, "Kill-switch disconnected must yield REP=0x02");
        }
        assert!(bridge.blocked_requests() >= 1);

        // (C) Tunnel connected + LAN allowed for local echo server test -> full SOCKS5 tunnel relay!
        ks.set_tunnel_established(true);
        ks.set_block_lan_rfc1918(false);
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            client.write_all(&[0x05, 0x02, 0x00, 0x02]).unwrap();
            let mut m = [0u8; 2];
            client.read_exact(&mut m).unwrap();
            assert_eq!(m, [0x05, 0x02]);

            let scoped_user = bridge.format_scoped_username(Some(12), Some("work"));
            let uname = scoped_user.as_bytes();
            let tok = bridge.session_token().as_bytes();
            let mut auth = vec![0x01, uname.len() as u8];
            auth.extend_from_slice(uname);
            auth.push(tok.len() as u8);
            auth.extend_from_slice(tok);
            client.write_all(&auth).unwrap();
            let mut aresp = [0u8; 2];
            client.read_exact(&mut aresp).unwrap();
            assert_eq!(aresp, [0x01, 0x00]);

            // CONNECT to 127.0.0.1:<echo_port>
            let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
            req.extend_from_slice(&echo_port.to_be_bytes());
            client.write_all(&req).unwrap();

            let mut rep = [0u8; 10];
            client.read_exact(&mut rep).unwrap();
            assert_eq!(rep[0], 0x05);
            assert_eq!(rep[1], 0x00, "Expected SOCKS5 CONNECT success");

            let payload = b"Singularity SOCKS5h loopback echo test payload!";
            client.write_all(payload).unwrap();
            client.shutdown(Shutdown::Write).unwrap();

            let mut echoed = Vec::new();
            client.read_to_end(&mut echoed).unwrap();
            assert_eq!(echoed, payload);
        }

        let _ = echo_handle.join();
        // Wait up to 500ms for relay thread counters to flush under CI VM load
        let wait_deadline = Instant::now() + Duration::from_millis(500);
        while (bridge.bytes_sent() < 47 || bridge.bytes_received() < 47)
            && Instant::now() < wait_deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(bridge.bytes_sent() >= 47);
        assert!(bridge.bytes_received() >= 47);

        bridge.stop();
        assert!(!bridge.is_running());
        assert_eq!(bridge.running_port(), None);
    }

    #[test]
    fn test_loopback_http_connect_auth_killswitch_and_relay() {
        let (echo_port, echo_handle) = spawn_loopback_echo_server();

        let ks = Arc::new(AtomicSocketKillSwitch::new(true, true));
        let mut bridge = LoopbackProxyBridge::new(
            Arc::clone(&ks),
            SplitTunnelPolicy::default(),
            HashMap::new(),
        );
        let port = bridge.start().expect("start bridge");

        // (A) Missing Proxy-Authorization -> 407 Proxy Authentication Required
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                echo_port, echo_port
            );
            client.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 407 Proxy Authentication Required"));
        }

        // (B) Valid Proxy-Authorization, but kill-switch LAN block + tunnel down -> 403 Forbidden
        let auth_b64 = BASE64.encode(format!(
            "{}:{}",
            bridge.session_username(),
            bridge.session_token()
        ));
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Basic {}\r\n\r\n",
                echo_port, echo_port, auth_b64
            );
            client.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));
        }

        // (C) Tunnel connected & LAN allowed -> 200 Connection Established + full relay
        ks.set_tunnel_established(true);
        ks.set_block_lan_rfc1918(false);
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Basic {}\r\n\r\n",
                echo_port, echo_port, auth_b64
            );
            client.write_all(req.as_bytes()).unwrap();

            // Read up to \r\n\r\n
            let mut hdr = Vec::new();
            let mut b = [0u8; 1];
            while !hdr.ends_with(b"\r\n\r\n") {
                client.read_exact(&mut b).unwrap();
                hdr.push(b[0]);
            }
            let hdr_str = std::str::from_utf8(&hdr).unwrap();
            assert!(hdr_str.starts_with("HTTP/1.1 200 Connection Established"));

            let msg = b"HTTP CONNECT tunnel bytes";
            client.write_all(msg).unwrap();
            client.shutdown(Shutdown::Write).unwrap();

            let mut echoed = Vec::new();
            client.read_to_end(&mut echoed).unwrap();
            assert_eq!(echoed, msg);
        }

        let _ = echo_handle.join();
        let wait_deadline = Instant::now() + Duration::from_millis(500);
        while (bridge.bytes_sent() < 25 || bridge.bytes_received() < 25)
            && Instant::now() < wait_deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(bridge.bytes_sent() >= 25);
        assert!(bridge.bytes_received() >= 25);

        bridge.stop();
    }

    #[test]
    fn test_loopback_split_tunnel_block_socks4a_chaining_and_pac_offline_json() {
        // Offline PAC cached script -> base64 data URI in CEF JSON
        let offline_pac = ProxyProfileConfig::pac(
            "",
            Some("function FindProxyForURL(url, host) { return \"DIRECT\"; }".into()),
        );
        let pac_json = offline_pac.to_cef_proxy_pref_json();
        assert!(pac_json.contains(r#""mode":"pac_script""#));
        assert!(pac_json.contains("data:application/x-ns-proxy-autoconfig;base64,"));
        assert!(pac_json.contains(r#""pac_mandatory":true"#));

        // IPv6 manual proxy address gets properly bracketed in CEF JSON
        let ipv6_proxy = ProxyProfileConfig::manual(
            ProxyScheme::Socks5h,
            "::1",
            1080,
            true,
            None,
            None,
            vec!["<local>".into()],
        );
        assert!(ipv6_proxy.should_bypass("intranet"));
        assert!(ipv6_proxy.should_bypass("127.0.0.1"));
        assert!(ipv6_proxy
            .to_cef_proxy_pref_json()
            .contains(r#""server":"socks5://[::1]:1080""#));

        // Mock SOCKS4a server validating 0.0.0.1 remote DNS sentinel & echoing payload
        let mock_socks4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind mock socks4a");
        let mock_socks4_port = mock_socks4.local_addr().unwrap().port();
        let socks4_handle = thread::spawn(move || {
            let (mut s, _) = mock_socks4.accept().expect("accept bridge->socks4a");
            let mut hdr = [0u8; 8];
            s.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr[0], 0x04);
            assert_eq!(hdr[1], 0x01);
            assert_eq!(u16::from_be_bytes([hdr[2], hdr[3]]), 443);
            assert_eq!(&hdr[4..8], &[0, 0, 0, 1]);

            let read_cstr = |stream: &mut TcpStream| -> String {
                let mut out = Vec::new();
                let mut b = [0u8; 1];
                loop {
                    stream.read_exact(&mut b).unwrap();
                    if b[0] == 0 {
                        break;
                    }
                    out.push(b[0]);
                }
                String::from_utf8(out).unwrap()
            };
            assert_eq!(read_cstr(&mut s), "corpuser");
            assert_eq!(read_cstr(&mut s), "partner.example.org");

            // Grant request (VN=0x00, CD=0x5A)
            s.write_all(&[0x00, 0x5A, 0x01, 0xBB, 127, 0, 0, 1]).unwrap();
            let mut buf = [0u8; 1024];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                s.write_all(&buf[..n]).unwrap();
            }
        });

        let ks = Arc::new(AtomicSocketKillSwitch::new(true, true));
        ks.set_tunnel_established(true);

        let policy = SplitTunnelPolicy {
            domain_rules: vec![SplitTunnelRule::block("blocked.example")],
            container_rules: HashMap::from([(
                "corp-socks4".into(),
                SplitTunnelTarget::UseProxyProfile("socks4-gw".into()),
            )]),
            default_relay_hostname: Some("ch-zrh-wg-001".into()),
            ..Default::default()
        };
        let profiles = HashMap::from([(
            "socks4-gw".into(),
            ProxyProfileConfig::manual(
                ProxyScheme::Socks4,
                "127.0.0.1",
                mock_socks4_port,
                true,
                Some("corpuser".into()),
                None,
                Vec::new(),
            ),
        )]);

        let mut bridge = LoopbackProxyBridge::new(Arc::clone(&ks), policy, profiles);
        let bridge_port = bridge.start().expect("start bridge");

        // (1) Domain blocked by SplitTunnelRule MUST fail with REP=0x02 even when tunnel is up
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, bridge_port)).unwrap();
            client.write_all(&[0x05, 0x01, 0x02]).unwrap();
            let mut m = [0u8; 2];
            client.read_exact(&mut m).unwrap();
            assert_eq!(m, [0x05, 0x02]);

            let uname = bridge.session_username().as_bytes();
            let tok = bridge.session_token().as_bytes();
            let mut auth = vec![0x01, uname.len() as u8];
            auth.extend_from_slice(uname);
            auth.push(tok.len() as u8);
            auth.extend_from_slice(tok);
            client.write_all(&auth).unwrap();
            let mut aresp = [0u8; 2];
            client.read_exact(&mut aresp).unwrap();
            assert_eq!(aresp, [0x01, 0x00]);

            let dom = b"blocked.example";
            let mut req = vec![0x05, 0x01, 0x00, 0x03, dom.len() as u8];
            req.extend_from_slice(dom);
            req.extend_from_slice(&443u16.to_be_bytes());
            client.write_all(&req).unwrap();

            let mut rep = [0u8; 10];
            client.read_exact(&mut rep).unwrap();
            assert_eq!(rep[1], 0x02, "SplitTunnelRule::block must yield REP=0x02");
        }

        // (2) Container-scoped SOCKS5h request routes via SOCKS4a upstream proxy profile
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, bridge_port)).unwrap();
            client.write_all(&[0x05, 0x01, 0x02]).unwrap();
            let mut m = [0u8; 2];
            client.read_exact(&mut m).unwrap();
            assert_eq!(m, [0x05, 0x02]);

            let scoped = bridge.format_scoped_username(None, Some("corp-socks4"));
            let mut auth = vec![0x01, scoped.len() as u8];
            auth.extend_from_slice(scoped.as_bytes());
            auth.push(bridge.session_token().len() as u8);
            auth.extend_from_slice(bridge.session_token().as_bytes());
            client.write_all(&auth).unwrap();
            let mut aresp = [0u8; 2];
            client.read_exact(&mut aresp).unwrap();
            assert_eq!(aresp, [0x01, 0x00]);

            let dom = b"partner.example.org";
            let mut req = vec![0x05, 0x01, 0x00, 0x03, dom.len() as u8];
            req.extend_from_slice(dom);
            req.extend_from_slice(&443u16.to_be_bytes());
            client.write_all(&req).unwrap();

            let mut rep = [0u8; 10];
            client.read_exact(&mut rep).unwrap();
            assert_eq!(rep[1], 0x00, "Expected SOCKS4a proxy profile chaining success");

            let msg = b"SOCKS4a chained payload";
            client.write_all(msg).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            let mut echoed = Vec::new();
            client.read_to_end(&mut echoed).unwrap();
            assert_eq!(echoed, msg);
        }

        socks4_handle.join().expect("mock socks4a exited cleanly");
        bridge.stop();
    }

    #[test]
    fn test_security_host_injection_mullvad_fail_closed_and_active_relay_lockdown() {
        // 1. Upstream HTTP CONNECT & SOCKS4a must reject CR/LF/NUL/control chars
        let err_http = dial_via_upstream_http_connect(
            "127.0.0.1",
            1,
            "evil.example\r\nX-Injected: yes",
            80,
        )
        .unwrap_err();
        assert_eq!(err_http.kind(), io::ErrorKind::InvalidInput);

        let err_s4_user =
            dial_via_upstream_socks4a("127.0.0.1", 1, "user\0evil", "example.com", 80).unwrap_err();
        assert_eq!(err_s4_user.kind(), io::ErrorKind::InvalidInput);

        let err_s4_host =
            dial_via_upstream_socks4a("127.0.0.1", 1, "user", "evil\0.example", 80).unwrap_err();
        assert_eq!(err_s4_host.kind(), io::ErrorKind::InvalidInput);

        // 2. RouteDecision::MullvadRelay with no upstream_vpn_socks5 MUST fail-closed (REP=0x02)
        //    even when tunnel_established=true and block_lan_rfc1918=false.
        let ks = Arc::new(AtomicSocketKillSwitch::new(true, false));
        ks.set_tunnel_established(true);
        let policy = SplitTunnelPolicy {
            default_relay_hostname: Some("ch-zrh-wg-001".into()),
            ..Default::default()
        };
        let mut bridge = LoopbackProxyBridge::new(Arc::clone(&ks), policy, HashMap::new());
        let port = bridge.start().expect("start bridge");

        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            client.write_all(&[0x05, 0x01, 0x02]).unwrap();
            let mut m = [0u8; 2];
            client.read_exact(&mut m).unwrap();
            assert_eq!(m, [0x05, 0x02]);

            let uname = bridge.session_username().as_bytes();
            let tok = bridge.session_token().as_bytes();
            let mut auth = vec![0x01, uname.len() as u8];
            auth.extend_from_slice(uname);
            auth.push(tok.len() as u8);
            auth.extend_from_slice(tok);
            client.write_all(&auth).unwrap();
            let mut aresp = [0u8; 2];
            client.read_exact(&mut aresp).unwrap();
            assert_eq!(aresp, [0x01, 0x00]);

            // CRLF in ATYP=0x03 must be rejected with REP=0x01
            let bad_dom = b"example.com\r\nHost: evil";
            let mut bad_req = vec![0x05, 0x01, 0x00, 0x03, bad_dom.len() as u8];
            bad_req.extend_from_slice(bad_dom);
            bad_req.extend_from_slice(&443u16.to_be_bytes());
            client.write_all(&bad_req).unwrap();
            let mut rep = [0u8; 10];
            client.read_exact(&mut rep).unwrap();
            assert_eq!(rep[1], 0x01, "Control/CRLF domain must be rejected with REP=0x01");
        }

        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            client.write_all(&[0x05, 0x01, 0x02]).unwrap();
            let mut m = [0u8; 2];
            client.read_exact(&mut m).unwrap();
            assert_eq!(m, [0x05, 0x02]);

            let uname = bridge.session_username().as_bytes();
            let tok = bridge.session_token().as_bytes();
            let mut auth = vec![0x01, uname.len() as u8];
            auth.extend_from_slice(uname);
            auth.push(tok.len() as u8);
            auth.extend_from_slice(tok);
            client.write_all(&auth).unwrap();
            let mut aresp = [0u8; 2];
            client.read_exact(&mut aresp).unwrap();
            assert_eq!(aresp, [0x01, 0x00]);

            // Valid domain routed to MullvadRelay with no upstream VPN SOCKS5 -> fail-closed REP=0x02
            let dom = b"example.com";
            let mut req = vec![0x05, 0x01, 0x00, 0x03, dom.len() as u8];
            req.extend_from_slice(dom);
            req.extend_from_slice(&443u16.to_be_bytes());
            client.write_all(&req).unwrap();
            let mut rep = [0u8; 10];
            client.read_exact(&mut rep).unwrap();
            assert_eq!(
                rep[1], 0x02,
                "MullvadRelay without upstream_vpn_socks5 must fail-closed with REP=0x02"
            );
        }
        bridge.stop();

        // 3. Active relay_bidirectional tunnel must be severed promptly on Emergency Lockdown
        let (echo_port, echo_handle) = spawn_loopback_echo_server();
        let ks2 = Arc::new(AtomicSocketKillSwitch::new(true, false));
        ks2.set_tunnel_established(true);
        let mut bridge2 =
            LoopbackProxyBridge::new(Arc::clone(&ks2), SplitTunnelPolicy::default(), HashMap::new());
        let port2 = bridge2.start().expect("start bridge2");

        let auth_b64 = BASE64.encode(format!(
            "{}:{}",
            bridge2.session_username(),
            bridge2.session_token()
        ));
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port2)).unwrap();
        let _ = client.set_read_timeout(Some(Duration::from_secs(2)));
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Basic {}\r\n\r\n",
            echo_port, echo_port, auth_b64
        );
        client.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            client.read_exact(&mut b).unwrap();
            hdr.push(b[0]);
        }
        assert!(std::str::from_utf8(&hdr)
            .unwrap()
            .starts_with("HTTP/1.1 200"));

        client.write_all(b"ping").unwrap();
        let mut pong = [0u8; 4];
        client.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"ping");

        // Trigger Emergency Lockdown while tunnel is open -> relay must close within ~250ms
        ks2.set_emergency_lockdown(true);
        let mut drain = [0u8; 16];
        match client.read(&mut drain) {
            Ok(0) => {} // Cleanly closed by kill-switch
            Err(e) if e.kind() != io::ErrorKind::TimedOut && e.kind() != io::ErrorKind::WouldBlock => {}
            other => panic!("Expected active tunnel to close on emergency lockdown, got {:?}", other),
        }

        bridge2.stop();
        let _ = echo_handle.join();
    }

    #[test]
    fn test_security_system_proxy_fail_closed_socks5_no_downgrade_onion_default_and_cef_validation() {
        // 1. `.onion` MUST fail-closed even when `tor_onion_config` is `None` (SplitTunnelPolicy::default)
        let default_policy = SplitTunnelPolicy::default();
        assert!(matches!(
            default_policy.resolve_route_for_request(None, None, "examplehiddenservice.onion"),
            RouteDecision::Blocked { .. }
        ));

        // 2. ProxyProfileConfig validation rejects CEF rule injection, bad bypass_list, and unsafe PAC URLs
        let injected_host = ProxyProfileConfig::manual(
            ProxyScheme::Http,
            "proxy.local;http=attacker.example:80",
            8080,
            true,
            None,
            None,
            Vec::new(),
        );
        assert!(injected_host.validate().is_err());
        assert!(injected_host.try_to_cef_proxy_pref_json().is_err());
        let fail_closed_json = injected_host.to_cef_proxy_pref_json();
        assert!(!fail_closed_json.contains("attacker.example"));
        assert!(fail_closed_json.contains(r#""pac_mandatory":true"#));

        let injected_bypass = ProxyProfileConfig::manual(
            ProxyScheme::Socks5h,
            "127.0.0.1",
            1080,
            true,
            None,
            None,
            vec!["localhost;*".into()],
        );
        assert!(injected_bypass.validate().is_err());

        for bad_pac in [
            "http://insecure.example/proxy.pac",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:application/x-ns-proxy-autoconfig;base64,QQ==",
            "https://user@proxy.example/wpad.dat",
        ] {
            let pac = ProxyProfileConfig::pac(bad_pac, None);
            assert!(
                pac.validate().is_err(),
                "Expected PAC URL '{}' to be rejected",
                bad_pac
            );
            let json = pac.to_cef_proxy_pref_json();
            assert!(!json.contains(bad_pac));
            assert!(json.contains(r#""pac_mandatory":true"#));
        }

        // 3. ProxyMode::System MUST fail-closed (Unsupported), never falling back to direct dial
        let ks = Arc::new(AtomicSocketKillSwitch::new(true, false));
        ks.set_tunnel_established(true);
        let sys_policy = SplitTunnelPolicy {
            container_rules: HashMap::from([(
                "sys-container".into(),
                SplitTunnelTarget::UseProxyProfile("sys".into()),
            )]),
            ..Default::default()
        };
        let sys_profiles = HashMap::from([("sys".into(), ProxyProfileConfig::system())]);
        let mut sys_bridge = LoopbackProxyBridge::new(Arc::clone(&ks), sys_policy, sys_profiles);
        let sys_port = sys_bridge.start().expect("start sys bridge");
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, sys_port)).unwrap();
            client.write_all(&[0x05, 0x01, 0x02]).unwrap();
            let mut m = [0u8; 2];
            client.read_exact(&mut m).unwrap();
            assert_eq!(m, [0x05, 0x02]);

            let scoped = sys_bridge.format_scoped_username(None, Some("sys-container"));
            let mut auth = vec![0x01, scoped.len() as u8];
            auth.extend_from_slice(scoped.as_bytes());
            auth.push(sys_bridge.session_token().len() as u8);
            auth.extend_from_slice(sys_bridge.session_token().as_bytes());
            client.write_all(&auth).unwrap();
            let mut aresp = [0u8; 2];
            client.read_exact(&mut aresp).unwrap();
            assert_eq!(aresp, [0x01, 0x00]);

            let dom = b"example.com";
            let mut req = vec![0x05, 0x01, 0x00, 0x03, dom.len() as u8];
            req.extend_from_slice(dom);
            req.extend_from_slice(&443u16.to_be_bytes());
            client.write_all(&req).unwrap();
            let mut rep = [0u8; 10];
            client.read_exact(&mut rep).unwrap();
            assert_ne!(rep[1], 0x00, "ProxyMode::System must fail-closed, never direct fallback");
        }
        assert!(sys_bridge.blocked_requests() >= 1);
        sys_bridge.stop();

        // 4. Upstream SOCKS5h with credentials MUST offer ONLY 0x02 and reject 0x00 downgrade
        let mock_downgrade = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind mock socks5");
        let mock_port = mock_downgrade.local_addr().unwrap().port();
        let downgrade_handle = thread::spawn(move || {
            let (mut s, _) = mock_downgrade.accept().unwrap();
            let mut hdr = [0u8; 2];
            s.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr, [0x05, 0x01]);
            let mut method = [0u8; 1];
            s.read_exact(&mut method).unwrap();
            assert_eq!(method, [0x02], "Client with credentials must ONLY offer 0x02");
            // Attempt malicious downgrade to 0x00 NO AUTH
            let _ = s.write_all(&[0x05, 0x00]);
        });
        let err = dial_via_upstream_socks5h(
            "127.0.0.1",
            mock_port,
            Some(("iso-user", "iso-pass")),
            "example.onion",
            80,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        downgrade_handle.join().unwrap();

        // 5. Global deadline aborts Slowloris HTTP header drip cleanly
        let slow_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind slowloris");
        let slow_port = slow_listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let slow_client = thread::spawn(move || {
            let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, slow_port)).unwrap();
            let _ = s.write_all(b"CONNECT example.com:443 HTTP/1.1\r\n");
            let _ = done_rx.recv_timeout(Duration::from_secs(2));
        });
        let (mut server_stream, _) = slow_listener.accept().unwrap();
        let err = read_http_headers_with_deadline(
            &mut server_stream,
            None,
            MAX_HTTP_HEADER_BYTES,
            Instant::now() + Duration::from_millis(80),
        )
        .unwrap_err();
        let _ = done_tx.send(());
        assert!(matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        slow_client.join().unwrap();
    }

    #[test]
    fn test_loopback_http_connect_scoped_username_auth_and_routing() {
        let (echo_port_work, echo_handle_work) = spawn_loopback_echo_server();
        let (echo_port_long, echo_handle_long) = spawn_loopback_echo_server();

        let long_container = format!("work-{}", "a".repeat(300));
        let ks = Arc::new(AtomicSocketKillSwitch::new(true, false));
        ks.set_tunnel_established(true);

        // Default Mullvad relay has no upstream_vpn_socks5 (so default route fails closed with 403),
        // while container "work" and `long_container` route BypassDirect (200 Connection Established),
        // and tab 99 forces a MullvadRelay override (403) even inside container "work".
        let policy = SplitTunnelPolicy {
            container_rules: HashMap::from([
                ("work".into(), SplitTunnelTarget::BypassDirect),
                (long_container.clone(), SplitTunnelTarget::BypassDirect),
            ]),
            per_tab_relay_overrides: HashMap::from([(99, "se-got-wg-001".into())]),
            default_relay_hostname: Some("ch-zrh-wg-001".into()),
            ..Default::default()
        };

        let mut bridge = LoopbackProxyBridge::new(Arc::clone(&ks), policy, HashMap::new());
        let port = bridge.start().expect("start bridge");

        // (A) Scoped username (tab_id=Some(12), container_id=Some("work")) on stack decode path
        //     must authenticate and route via container_rules["work"] -> BypassDirect (200 + relay).
        let scoped_user = bridge.format_scoped_username(Some(12), Some("work"));
        assert_eq!(scoped_user, "singularity:t=12:c=work");
        let scoped_b64 = BASE64.encode(format!("{}:{}", scoped_user, bridge.session_token()));
        assert!(scoped_b64.len() <= 384);
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Basic {}\r\n\r\n",
                echo_port_work, echo_port_work, scoped_b64
            );
            client.write_all(req.as_bytes()).unwrap();

            let mut hdr = Vec::new();
            let mut b = [0u8; 1];
            while !hdr.ends_with(b"\r\n\r\n") {
                client.read_exact(&mut b).unwrap();
                hdr.push(b[0]);
            }
            let hdr_str = std::str::from_utf8(&hdr).unwrap();
            assert!(
                hdr_str.starts_with("HTTP/1.1 200 Connection Established"),
                "Scoped HTTP CONNECT must succeed, got: {hdr_str:?}"
            );

            let msg = b"scoped http connect payload";
            client.write_all(msg).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            let mut echoed = Vec::new();
            client.read_to_end(&mut echoed).unwrap();
            assert_eq!(echoed, msg);
        }
        assert_eq!(bridge.auth_failures(), 0);

        // (B) Scoped username (tab_id=Some(99), container_id=Some("work")) must authenticate
        //     and apply per_tab_relay_overrides[99] -> MullvadRelay fail-closed 403 (NOT 407, NOT 200),
        //     proving tab_id was parsed from the scoped Basic auth username.
        let tab99_user = bridge.format_scoped_username(Some(99), Some("work"));
        let tab99_b64 = BASE64.encode(format!("{}:{}", tab99_user, bridge.session_token()));
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Basic {}\r\n\r\n",
                echo_port_long, echo_port_long, tab99_b64
            );
            client.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "Tab 99 relay override must fail-closed with 403 (not 407), got: {resp:?}"
            );
        }
        assert_eq!(bridge.auth_failures(), 0);

        // (C) Long scoped username (b64.len() > 384, heap decode branch) must also authenticate and route.
        let long_scoped_user = bridge.format_scoped_username(Some(12), Some(&long_container));
        let long_scoped_b64 =
            BASE64.encode(format!("{}:{}", long_scoped_user, bridge.session_token()));
        assert!(long_scoped_b64.len() > 384);
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Basic {}\r\n\r\n",
                echo_port_long, echo_port_long, long_scoped_b64
            );
            client.write_all(req.as_bytes()).unwrap();

            let mut hdr = Vec::new();
            let mut b = [0u8; 1];
            while !hdr.ends_with(b"\r\n\r\n") {
                client.read_exact(&mut b).unwrap();
                hdr.push(b[0]);
            }
            let hdr_str = std::str::from_utf8(&hdr).unwrap();
            assert!(
                hdr_str.starts_with("HTTP/1.1 200 Connection Established"),
                "Long scoped HTTP CONNECT (heap path) must succeed, got: {hdr_str:?}"
            );

            let msg = b"long scoped heap path payload";
            client.write_all(msg).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            let mut echoed = Vec::new();
            client.read_to_end(&mut echoed).unwrap();
            assert_eq!(echoed, msg);
        }
        assert_eq!(bridge.auth_failures(), 0);

        // (D) Non-scoped username non-regression: authenticates cleanly (0 auth failures) and
        //     follows default_relay_hostname -> 403 Forbidden (not 407).
        let unscoped_b64 = BASE64.encode(format!(
            "{}:{}",
            bridge.session_username(),
            bridge.session_token()
        ));
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Basic {}\r\n\r\n",
                echo_port_work, echo_port_work, unscoped_b64
            );
            client.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "Unscoped HTTP CONNECT must pass auth and hit default route (403), got: {resp:?}"
            );
        }
        assert_eq!(bridge.auth_failures(), 0);

        // (E) Scoped username with wrong password MUST still fail with 407 Proxy Authentication Required.
        let bad_scoped_b64 = BASE64.encode(format!("{}:wrong-token", scoped_user));
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Basic {}\r\n\r\n",
                echo_port_work, echo_port_work, bad_scoped_b64
            );
            client.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 407 Proxy Authentication Required"),
                "Scoped username with invalid token must return 407, got: {resp:?}"
            );
        }
        assert_eq!(bridge.auth_failures(), 1);

        let _ = echo_handle_work.join();
        let _ = echo_handle_long.join();
        bridge.stop();
    }

    #[test]
    fn test_compiled_split_tunnel_router_exact_parity_on_500_overlapping_rules() {
        assert!(std::mem::align_of::<CachePadded<AtomicU64>>() >= 64);

        let mut rules = Vec::with_capacity(500);

        // Priority-sensitive overlapping rules: disabled rules, port rules, CIDRs, globs, exact & wildcard domains
        let mut disabled_rule = SplitTunnelRule::block("overlap.example");
        disabled_rule.enabled = false;
        rules.push(disabled_rule);

        rules.push(SplitTunnelRule::force_relay("*.overlap.example", "se-got-wg-001"));
        rules.push(SplitTunnelRule::bypass_direct("overlap.example"));
        rules.push(SplitTunnelRule::use_proxy_profile("api.overlap.example", "late-shadowed"));
        rules.push(SplitTunnelRule::block("port-target.example:8443"));
        rules.push(SplitTunnelRule::force_relay("port-target.example", "ch-zrh-wg-001"));
        rules.push(SplitTunnelRule::force_relay("*.port-sub.example:9000", "de-fra-wg-003"));
        rules.push(SplitTunnelRule::bypass_direct(".dot-suffix.example"));
        rules.push(SplitTunnelRule::block("10.10.0.0/16"));
        rules.push(SplitTunnelRule::bypass_direct("10.0.0.0/8"));
        rules.push(SplitTunnelRule::force_relay("192.168.42.0/24", "fr-par-wg-001"));
        rules.push(SplitTunnelRule::use_proxy_profile("192.168.*", "lan-glob"));
        rules.push(SplitTunnelRule::block("fe80::/10"));
        rules.push(SplitTunnelRule::force_relay("2001:db8:abcd::/48", "gb-lon-wg-002"));
        rules.push(SplitTunnelRule::bypass_direct("2001:db8::/32"));
        rules.push(SplitTunnelRule::force_relay("[2001:4860:4860::8888]:443", "is-rek-wg-001"));
        rules.push(SplitTunnelRule::bypass_direct("127.0.0.1"));
        rules.push(SplitTunnelRule::block("api-*.internal"));
        rules.push(SplitTunnelRule::force_relay("*.*.cdn.test", "fi-hel-wg-001"));
        rules.push(SplitTunnelRule::bypass_direct("localhost:8080"));
        rules.push(SplitTunnelRule::force_relay("localhost", "nl-ams-wg-001"));
        rules.push(SplitTunnelRule::bypass_direct("<local>"));
        rules.push(SplitTunnelRule::block("   "));
        rules.push(SplitTunnelRule::block("invalid-cidr/999"));
        rules.push(SplitTunnelRule::block("192.168.1.1/33"));

        // Pad up to 500 rules with diverse overlapping exact, `.suffix`, `*.wildcard`, CIDR, port, and glob rules
        let mut idx = 0usize;
        while rules.len() < 500 {
            let target = match idx % 4 {
                0 => SplitTunnelTarget::BypassDirect,
                1 => SplitTunnelTarget::ForceRelay(format!("relay-{:03}", idx)),
                2 => SplitTunnelTarget::UseProxyProfile(format!("prof-{}", idx % 17)),
                _ => SplitTunnelTarget::Block,
            };
            let pattern = match idx % 7 {
                0 => format!("svc-{}.corp-{}.example", idx, idx % 13),
                1 => format!("*.wild-{}.example", idx % 60),
                2 => format!(".dot-{}.example", idx % 55),
                3 => format!("172.{}.{}.0/24", 16 + (idx % 16), idx % 256),
                4 => format!("fd00:{:x}::/32", idx % 64),
                5 => format!("edge-{}.svc.example:{}", idx % 40, 8000 + (idx % 10)),
                _ => format!("worker-*-{}.mesh.test", idx % 30),
            };
            rules.push(SplitTunnelRule {
                pattern,
                target,
                enabled: !idx.is_multiple_of(19),
                note: None,
            });
            idx += 1;
        }
        assert_eq!(rules.len(), 500);

        let policy = SplitTunnelPolicy {
            domain_rules: rules.clone(),
            container_rules: HashMap::from([(
                "work".into(),
                SplitTunnelTarget::ForceRelay("de-fra-wg-003".into()),
            )]),
            per_tab_relay_overrides: HashMap::from([(7, "jp-tyo-wg-001".into())]),
            default_relay_hostname: Some("ch-zrh-wg-001".into()),
            tor_onion_config: Some(TorOnionProxyConfig::enabled_local(9050)),
        };

        let compiled = CompiledSplitTunnelPolicy::compile(policy.clone());

        let long_host = format!("{}.dot-5.example", "a".repeat(260));
        let test_hosts: Vec<&str> = vec![
            "",
            ".",
            "overlap.example",
            "OVERLAP.EXAMPLE.",
            "api.overlap.example",
            "deep.sub.overlap.example",
            "notoverlap.example",
            "port-target.example:8443",
            "port-target.example:443",
            "port-target.example",
            "sub.port-target.example:8443",
            "a.port-sub.example:9000",
            "port-sub.example:9000",
            "a.port-sub.example:9001",
            "dot-suffix.example",
            "sub.dot-suffix.example",
            "10.10.5.4",
            "10.20.5.4",
            "192.168.42.99",
            "192.168.99.1",
            "::ffff:192.168.42.7",
            "::ffff:10.10.0.1",
            "fe80::1",
            "fe80::1%eth0",
            "[fe80::1%eth0]:443",
            "2001:db8:abcd::1",
            "2001:db8:1234::1",
            "[2001:4860:4860::8888]:443",
            "[2001:4860:4860::8888]:80",
            "127.0.0.1",
            "0x7f000001",
            "2130706433",
            "sub.127.0.0.1",
            "api-blue.internal",
            "API-GREEN.INTERNAL.",
            "a.b.cdn.test",
            "a.cdn.test",
            "localhost",
            "LOCALHOST:8080",
            "dev.localhost:8080",
            "dev.localhost:9999",
            "intranet",
            "::1",
            "svc-0.corp-0.example",
            "sub.svc-0.corp-0.example",
            "x.wild-1.example",
            "wild-1.example",
            "dot-2.example",
            "sub.dot-2.example",
            "172.19.3.42",
            "172.31.255.1",
            "fd00:4::1234",
            "edge-5.svc.example:8005",
            "edge-5.svc.example:8006",
            "worker-alpha-6.mesh.test",
            "unmatched.public.org",
            "hiddenservicev3.onion",
            "hiddenservicev3.onion:80",
            long_host.as_str(),
        ];

        for host in &test_hosts {
            for &(tab_id, cid) in &[
                (None, None),
                (Some(7), Some("work")),
                (Some(8), Some("work")),
            ] {
                let expected = policy.resolve_route_for_request(tab_id, cid, host);
                let actual = compiled.resolve_route_for_request(tab_id, cid, host);
                assert_eq!(
                    actual, expected,
                    "Parity mismatch for host={host:?}, tab={tab_id:?}, container={cid:?}"
                );
            }
        }

        // Also verify CompiledProxyProfile::should_bypass matches ProxyProfileConfig::should_bypass
        let bypass_list: Vec<String> = rules
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.pattern.clone())
            .collect();
        let cfg = ProxyProfileConfig::manual(
            ProxyScheme::Socks5h,
            "127.0.0.1",
            1080,
            true,
            None,
            None,
            bypass_list,
        );
        let compiled_profile = CompiledProxyProfile::compile(cfg.clone());
        for host in &test_hosts {
            assert_eq!(
                compiled_profile.should_bypass(host),
                cfg.should_bypass(host),
                "ProxyProfile bypass parity mismatch for host={host:?}"
            );
        }
    }

    #[test]
    fn test_loopback_bidirectional_2mib_transfer_integrity_and_byte_counters() {
        const TOTAL_BYTES: usize = 2 * 1024 * 1024;
        let payload: Vec<u8> = (0..TOTAL_BYTES)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xFF) as u8)
            .collect();

        let (echo_port, echo_handle) = spawn_loopback_echo_server();
        let ks = Arc::new(AtomicSocketKillSwitch::new(true, false));
        ks.set_tunnel_established(true);

        let mut bridge = LoopbackProxyBridge::new(
            Arc::clone(&ks),
            SplitTunnelPolicy::default(),
            HashMap::new(),
        );
        let port = bridge.start().expect("start bridge");

        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = client.set_write_timeout(Some(Duration::from_secs(15)));

        // SOCKS5 RFC 1929 auth + CONNECT 127.0.0.1:<echo_port>
        client.write_all(&[0x05, 0x01, 0x02]).unwrap();
        let mut m = [0u8; 2];
        client.read_exact(&mut m).unwrap();
        assert_eq!(m, [0x05, 0x02]);

        let uname = bridge.session_username().as_bytes();
        let tok = bridge.session_token().as_bytes();
        let mut auth = vec![0x01, uname.len() as u8];
        auth.extend_from_slice(uname);
        auth.push(tok.len() as u8);
        auth.extend_from_slice(tok);
        client.write_all(&auth).unwrap();
        let mut aresp = [0u8; 2];
        client.read_exact(&mut aresp).unwrap();
        assert_eq!(aresp, [0x01, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&echo_port.to_be_bytes());
        client.write_all(&req).unwrap();
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).unwrap();
        assert_eq!(rep[0], 0x05);
        assert_eq!(rep[1], 0x00);

        // Concurrent write + read so 2 MiB never stalls on loopback socket buffers
        let mut writer = client.try_clone().expect("clone client socket");
        let send_payload = payload.clone();
        let writer_handle = thread::spawn(move || {
            writer.write_all(&send_payload).expect("write 2 MiB");
            writer.shutdown(Shutdown::Write).expect("shutdown write");
        });

        let mut received = Vec::with_capacity(TOTAL_BYTES);
        client.read_to_end(&mut received).expect("read 2 MiB echo");

        writer_handle.join().expect("writer thread");
        echo_handle.join().expect("echo server thread");
        drop(client);

        assert_eq!(received.len(), TOTAL_BYTES);
        assert_eq!(received, payload);

        // Bounded wait for relay worker to finish flushing and exit
        let deadline = Instant::now() + Duration::from_secs(2);
        while (bridge.bytes_sent() < TOTAL_BYTES as u64
            || bridge.bytes_received() < TOTAL_BYTES as u64
            || bridge.active_connections() > 0)
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(5));
        }

        assert_eq!(bridge.bytes_sent(), TOTAL_BYTES as u64);
        assert_eq!(bridge.bytes_received(), TOTAL_BYTES as u64);

        bridge.stop();
    }

    #[test]
    fn regression_bracketed_ipv6_tail_validation_mapped_cidr_parity_and_proxy_connect() {
        // 1. Malformed bracketed IPv6 tails must be rejected by PAC URL & host parsing
        for bad_pac in [
            "https://[::1]evil/wpad.dat",
            "https://[::1]:99999/wpad.dat",
            "https://[::1]:abc/wpad.dat",
            "https://[::1]:0/wpad.dat",
        ] {
            let pac = ProxyProfileConfig::pac(bad_pac, None);
            assert!(
                pac.validate().is_err(),
                "Expected malformed bracketed IPv6 PAC URL '{bad_pac}' to be rejected"
            );
        }
        assert!(ProxyProfileConfig::pac("https://[::1]:8443/wpad.dat", None)
            .validate()
            .is_ok());

        // ParsedHost must not spoof ::1 when garbage follows ']'
        let bad_host = ParsedHost::parse("[::1]evil");
        assert!(bad_host.ip.is_none());
        assert!(!host_matches_pattern("[::1]evil", "::1"));

        // 2. IPv4-mapped IPv6 CIDR (::ffff:192.168.0.0/112) matches identically in compiled and uncompiled matchers
        let cfg = ProxyProfileConfig::manual(
            ProxyScheme::Socks5h,
            "127.0.0.1",
            1080,
            true,
            None,
            None,
            vec!["::ffff:192.168.0.0/112".into()],
        );
        assert!(cfg.validate().is_ok());
        let compiled = CompiledProxyProfile::compile(cfg.clone());
        for (h, expected) in [
            ("192.168.42.1", true),
            ("::ffff:192.168.42.1", true),
            ("192.169.0.1", false),
            ("10.0.0.1", false),
        ] {
            assert_eq!(cfg.should_bypass(h), expected, "uncompiled mismatch for {h}");
            assert_eq!(compiled.should_bypass(h), expected, "compiled mismatch for {h}");
        }

        // 3. connect_proxy_tcp connects cleanly to bracketed IPv6 loopback `[::1]` when IPv6 is available
        if let Ok(listener) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
            let port = listener.local_addr().unwrap().port();
            let accept_handle = thread::spawn(move || {
                let _ = listener.accept();
            });
            let conn = connect_proxy_tcp("[::1]", port);
            assert!(
                conn.is_ok(),
                "connect_proxy_tcp must support bracketed IPv6 '[::1]', got: {:?}",
                conn.err()
            );
            let _ = accept_handle.join();
        }
    }

    #[test]
    fn regression_glob_redos_empty_patterns_pac_fail_closed_and_self_dial_ssrf() {
        // 1. Glob ReDoS resistance & literal '*' / empty pattern edge cases
        let redos_pattern = format!("{}b", "*a".repeat(30));
        let redos_text = "a".repeat(256);
        assert!(!glob_match(&redos_pattern, &redos_text));
        assert!(glob_match("*a", "*ba"));
        assert!(!glob_match("", "example.com"));
        assert!(!glob_match("example.com", ""));

        // Empty wildcard suffix "*." / "*.." must NOT degrade into match-all "*"
        for bad_pat in ["", "   ", ".", "*.", "*..", "*.:443"] {
            assert!(!host_matches_pattern("example.com", bad_pat));
            let compiled = CompiledDomainRules::from_patterns(&[bad_pat.to_string()]);
            assert!(compiled
                .first_matching_index(&ParsedHost::parse("example.com"))
                .is_none());
        }

        // 2. `<local>` must match IPv4-mapped IPv6 loopback consistently in compiled & uncompiled paths
        let mapped_lo = "::ffff:127.0.0.1";
        assert!(host_matches_pattern(mapped_lo, "<local>"));
        let compiled_local = CompiledDomainRules::from_patterns(&["<local>".to_string()]);
        assert_eq!(
            compiled_local.first_matching_index(&ParsedHost::parse(mapped_lo)),
            Some(0)
        );

        // 3. Empty PAC profile (no URL and no cached_script) must fail validation and fail-closed
        let empty_pac = ProxyProfileConfig::pac("", None);
        assert!(empty_pac.validate().is_err());
        assert!(empty_pac
            .to_cef_proxy_pref_json()
            .contains(r#""pac_mandatory":true"#));

        // 4. Scoped username tag smuggling & duplicate tags must be rejected
        assert!(verify_session_credentials("singularity:t=1:t=2", b"tok", "singularity", b"tok").is_none());
        assert!(verify_session_credentials("singularity:c=a:c=b", b"tok", "singularity", b"tok").is_none());
        assert!(verify_session_credentials("singularity:bogus", b"tok", "singularity", b"tok").is_none());
        assert!(verify_session_credentials("singularity:t=notnum", b"tok", "singularity", b"tok").is_none());

        // 5. LoopbackProxyBridge must reject self-loop CONNECT to its own listening port & duplicate Proxy-Authorization
        let ks = Arc::new(AtomicSocketKillSwitch::new(true, false));
        ks.set_tunnel_established(true);
        let mut bridge = LoopbackProxyBridge::new(
            Arc::clone(&ks),
            SplitTunnelPolicy::default(),
            HashMap::new(),
        );
        let port = bridge.start().expect("start bridge");
        let auth_b64 = BASE64.encode(format!(
            "{}:{}",
            bridge.session_username(),
            bridge.session_token()
        ));

        // Self-loop CONNECT 127.0.0.1:<bridge_port> must fail with 403 Forbidden
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
            );
            client.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "Self-loop CONNECT must be blocked with 403, got: {resp:?}"
            );
        }

        // Duplicate Proxy-Authorization header must fail with 407
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\nProxy-Authorization: Basic {auth_b64}\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
            );
            client.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 407 Proxy Authentication Required"),
                "Duplicate Proxy-Authorization must return 407, got: {resp:?}"
            );
        }

        bridge.stop();
    }
}
