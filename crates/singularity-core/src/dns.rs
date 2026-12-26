//! Custom Encrypted DNS (DoH RFC 8484 / DoT / DoQ / ODoH) Resolver
//! with CNAME-Cloaking Tracker Unmasking, RFC 9460 SVCB/HTTPS ECH Parsing,
//! Provider Preset Catalogue, Captive Portal Fallback Policy, and Partitioned HSTS Store.

use crate::blocker::{
    registrable_suffix, DomainHierarchy, FilterDecision, NetworkResourceType, UBlockNetworkEngine,
};
use crate::net_util::{
    host_ends_in_ipv4_number, is_non_global_ip as is_disallowed_doh_ip, normalize_host_cow,
    now_unix_sec, parse_non_canonical_ipv4, strip_ascii_prefix_ci, to_ascii_lowercase_cow,
    validate_url_authority,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_CNAME: u16 = 5;
pub const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_TYPE_SVCB: u16 = 64;
pub const DNS_TYPE_HTTPS: u16 = 65;

/// Maximum RFC 8484 DNS-over-HTTPS response payload size (64 KiB).
const MAX_DOH_RESPONSE_BYTES: usize = 65_536;

/// Maximum number of cached DNS records retained in memory by [`EncryptedDnsResolver`].
const MAX_DNS_CACHE_ENTRIES: usize = 4_096;

/// Encrypted DNS transport protocol supported by Singularity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EncryptedDnsProtocol {
    DoH,
    DoT,
    DoQ,
    ODoH,
}

/// Curated catalogue of privacy-focused encrypted DNS resolvers with hardcoded bootstrap IPs
/// so Singularity never leaks cleartext DNS queries even during initial resolver bootstrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DnsProviderPreset {
    MullvadBase,
    MullvadAdblock,
    MullvadAll,
    Cloudflare,
    CloudflareSecurity,
    Quad9,
    NextDns,
    AdGuard,
    ControlD,
    Wikimedia,
    Custom,
}

/// Full specification of an encrypted DNS provider preset including bootstrap IP addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProviderSpec {
    pub preset: DnsProviderPreset,
    pub display_name: String,
    pub protocol: EncryptedDnsProtocol,
    pub endpoint_url: String,
    pub dot_hostname: Option<String>,
    pub bootstrap_ipv4: Vec<String>,
    pub bootstrap_ipv6: Vec<String>,
    pub blocks_ads: bool,
    pub blocks_malware: bool,
    pub supports_svcb_ech: bool,
}

struct DnsPresetDef {
    preset: DnsProviderPreset,
    display_name: &'static str,
    protocol: EncryptedDnsProtocol,
    endpoint_url: &'static str,
    doh_host: &'static str,
    dot_hostname: Option<&'static str>,
    bootstrap_ipv4: &'static [&'static str],
    bootstrap_ipv6: &'static [&'static str],
    blocks_ads: bool,
    blocks_malware: bool,
}

const DNS_PRESET_TABLE: &[DnsPresetDef; 11] = &[
    DnsPresetDef {
        preset: DnsProviderPreset::MullvadBase,
        display_name: "Mullvad DNS (Base)",
        protocol: EncryptedDnsProtocol::DoH,
        endpoint_url: "https://dns.mullvad.net/dns-query",
        doh_host: "dns.mullvad.net",
        dot_hostname: Some("dns.mullvad.net"),
        bootstrap_ipv4: &["194.242.2.2"],
        bootstrap_ipv6: &["2a07:e340::2"],
        blocks_ads: false,
        blocks_malware: false,
    },
    DnsPresetDef {
        preset: DnsProviderPreset::MullvadAdblock,
        display_name: "Mullvad DNS (Adblock + Trackers)",
        protocol: EncryptedDnsProtocol::DoH,
        endpoint_url: "https://adblock.dns.mullvad.net/dns-query",
        doh_host: "adblock.dns.mullvad.net",
        dot_hostname: Some("adblock.dns.mullvad.net"),
        bootstrap_ipv4: &["194.242.2.3"],
        bootstrap_ipv6: &["2a07:e340::3"],
        blocks_ads: true,
        blocks_malware: false,
    },
    DnsPresetDef {
        preset: DnsProviderPreset::MullvadAll,
        display_name: "Mullvad DNS (All — Ads, Trackers, Malware, Adult)",
        protocol: EncryptedDnsProtocol::DoH,
        endpoint_url: "https://all.dns.mullvad.net/dns-query",
        doh_host: "all.dns.mullvad.net",
        dot_hostname: Some("all.dns.mullvad.net"),
        bootstrap_ipv4: &["194.242.2.9"],
        bootstrap_ipv6: &["2a07:e340::9"],
        blocks_ads: true,
        blocks_malware: true,
    },
    DnsPresetDef {
        preset: DnsProviderPreset::Cloudflare,
        display_name: "Cloudflare 1.1.1.1",
        protocol: EncryptedDnsProtocol::DoH,
        endpoint_url: "https://cloudflare-dns.com/dns-query",
        doh_host: "cloudflare-dns.com",
        dot_hostname: Some("one.one.one.one"),
        bootstrap_ipv4: &["1.1.1.1", "1.0.0.1"],
        bootstrap_ipv6: &["2606:4700:4700::1111", "2606:4700:4700::1001"],
        blocks_ads: false,
        blocks_malware: false,
    },
    DnsPresetDef {
        preset: DnsProviderPreset::CloudflareSecurity,
        display_name: "Cloudflare Security (1.1.1.2)",
        protocol: EncryptedDnsProtocol::DoH,
        endpoint_url: "https://security.cloudflare-dns.com/dns-query",
        doh_host: "security.cloudflare-dns.com",
        dot_hostname: Some("security.cloudflare-dns.com"),
        bootstrap_ipv4: &["1.1.1.2", "1.0.0.2"],
        bootstrap_ipv6: &["2606:4700:4700::1112", "2606:4700:4700::1002"],
        blocks_ads: false,
        blocks_malware: true,
    },
    DnsPresetDef {
        preset: DnsProviderPreset::Quad9,
        display_name: "Quad9 (Malware Blocking + DNSSEC)",
        protocol: EncryptedDnsProtocol::DoH,
        endpoint_url: "https://dns.quad9.net/dns-query",
        doh_host: "dns.quad9.net",
        dot_hostname: Some("dns.quad9.net"),
        bootstrap_ipv4: &["9.9.9.9", "149.112.112.112"],
        bootstrap_ipv6: &["2620:fe::fe", "2620:fe::9"],
        blocks_ads: false,
        blocks_malware: true,
    },
    DnsPresetDef {
        preset: DnsProviderPreset::NextDns,
        display_name: "NextDNS",
        protocol: EncryptedDnsProtocol::DoH,
        endpoint_url: "https://dns.nextdns.io",
        doh_host: "dns.nextdns.io",
        dot_hostname: Some("dns.nextdns.io"),
        bootstrap_ipv4: &["45.90.28.0", "45.90.30.0"],
        bootstrap_ipv6: &["2a07:a8c0::", "2a07:a8c1::"],
        blocks_ads: true,
        blocks_malware: true,
    },
    DnsPresetDef {
        preset: DnsProviderPreset::AdGuard,
        display_name: "AdGuard DNS",
        protocol: EncryptedDnsProtocol::DoQ,
        endpoint_url: "https://dns.adguard-dns.com/dns-query",
        doh_host: "dns.adguard-dns.com",
        dot_hostname: Some("dns.adguard-dns.com"),
        bootstrap_ipv4: &["94.140.14.14", "94.140.15.15"],
        bootstrap_ipv6: &["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
        blocks_ads: true,
        blocks_malware: true,
    },
    DnsPresetDef {
        preset: DnsProviderPreset::ControlD,
        display_name: "Control D (Ads & Tracking)",
        protocol: EncryptedDnsProtocol::DoH,
        endpoint_url: "https://freedns.controld.com/p2",
        doh_host: "freedns.controld.com",
        dot_hostname: Some("p2.freedns.controld.com"),
        bootstrap_ipv4: &["76.76.2.2", "76.76.10.2"],
        bootstrap_ipv6: &["2606:1a40::2", "2606:1a40:1::2"],
        blocks_ads: true,
        blocks_malware: true,
    },
    DnsPresetDef {
        preset: DnsProviderPreset::Wikimedia,
        display_name: "Wikimedia DNS (Zero-Logging)",
        protocol: EncryptedDnsProtocol::DoH,
        endpoint_url: "https://wikimedia-dns.org/dns-query",
        doh_host: "wikimedia-dns.org",
        dot_hostname: Some("wikimedia-dns.org"),
        bootstrap_ipv4: &["185.71.138.138"],
        bootstrap_ipv6: &["2001:67c:930::1"],
        blocks_ads: false,
        blocks_malware: false,
    },
    DnsPresetDef {
        preset: DnsProviderPreset::Custom,
        display_name: "Custom Encrypted DNS",
        protocol: EncryptedDnsProtocol::DoH,
        endpoint_url: "",
        doh_host: "",
        dot_hostname: None,
        bootstrap_ipv4: &[],
        bootstrap_ipv6: &[],
        blocks_ads: false,
        blocks_malware: false,
    },
];

impl DnsPresetDef {
    fn to_spec(&self) -> DnsProviderSpec {
        DnsProviderSpec {
            preset: self.preset,
            display_name: self.display_name.into(),
            protocol: self.protocol,
            endpoint_url: self.endpoint_url.into(),
            dot_hostname: self.dot_hostname.map(str::to_string),
            bootstrap_ipv4: self.bootstrap_ipv4.iter().map(|&s| s.into()).collect(),
            bootstrap_ipv6: self.bootstrap_ipv6.iter().map(|&s| s.into()).collect(),
            blocks_ads: self.blocks_ads,
            blocks_malware: self.blocks_malware,
            supports_svcb_ech: true,
        }
    }
}

impl DnsProviderPreset {
    const fn preset_def(self) -> &'static DnsPresetDef {
        match self {
            DnsProviderPreset::MullvadBase => &DNS_PRESET_TABLE[0],
            DnsProviderPreset::MullvadAdblock => &DNS_PRESET_TABLE[1],
            DnsProviderPreset::MullvadAll => &DNS_PRESET_TABLE[2],
            DnsProviderPreset::Cloudflare => &DNS_PRESET_TABLE[3],
            DnsProviderPreset::CloudflareSecurity => &DNS_PRESET_TABLE[4],
            DnsProviderPreset::Quad9 => &DNS_PRESET_TABLE[5],
            DnsProviderPreset::NextDns => &DNS_PRESET_TABLE[6],
            DnsProviderPreset::AdGuard => &DNS_PRESET_TABLE[7],
            DnsProviderPreset::ControlD => &DNS_PRESET_TABLE[8],
            DnsProviderPreset::Wikimedia => &DNS_PRESET_TABLE[9],
            DnsProviderPreset::Custom => &DNS_PRESET_TABLE[10],
        }
    }

    pub fn spec(self) -> DnsProviderSpec {
        self.preset_def().to_spec()
    }

    pub fn all_presets() -> Vec<DnsProviderSpec> {
        DNS_PRESET_TABLE.iter().map(DnsPresetDef::to_spec).collect()
    }
}

/// Fail-closed vs alerted fallback / captive-portal temporary bypass policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsFallbackPolicy {
    StrictFailClosed,
    AutomaticWithAlert,
    TemporaryCaptivePortalBypass { expires_unix: u64 },
}

/// Detected captive-portal state on public Wi-Fi / hotel networks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptivePortalState {
    None,
    Suspected {
        detected_at_unix: u64,
        probe_url: String,
    },
    Confirmed {
        portal_url: String,
        bypass_expires_unix: Option<u64>,
    },
}

/// Parsed RFC 9460 TYPE 64 (`SVCB`) or TYPE 65 (`HTTPS`) DNS resource record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SvcbHttpsRecord {
    pub rr_type: u16,
    pub priority: u16,
    pub target_name: String,
    pub alpn: Vec<String>,
    pub no_default_alpn: bool,
    pub port: Option<u16>,
    pub ipv4hint: Vec<String>,
    pub ipv6hint: Vec<String>,
    pub ech: Option<String>,
    pub ttl_seconds: u32,
}

/// Read-only snapshot of an entry in the resolver's TTL-enforced DNS cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsCacheEntrySnapshot {
    pub hostname: String,
    pub record: EncryptedDnsRecord,
    pub expires_at_unix: u64,
    pub remaining_ttl_seconds: u64,
}

/// Pluggable encrypted DoH transport callback `(doh_https_url, dns_wire_query) -> Result<response_bytes, error>`.
/// Response bytes may be RFC 1035 DNS wire format (`application/dns-message`) or DoH JSON (`application/dns-json`).
pub type DohTransportFn = Box<dyn Fn(&str, &[u8]) -> Result<Vec<u8>, String> + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedDnsRecord {
    pub query_hostname: String,
    pub canonical_cname_chain: Vec<String>,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub ech_config_base64: Option<String>,
    pub ttl_seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsResolutionOutcome {
    Resolved(EncryptedDnsRecord),
    BlockedCnameCloakedTracker {
        disguised_first_party_host: String,
        unmasked_tracker_cname: String,
    },
    ResolutionFailed {
        hostname: String,
        reason: String,
    },
}

struct CachedDnsEntry {
    record: EncryptedDnsRecord,
    expires_at_unix: u64,
    inserted_seq: u64,
}

/// Zero-logging DoH/DoT/DoQ/ODoH resolver with TTL-enforced cache, CNAME-cloaking defense,
/// RFC 9460 SVCB/HTTPS ECH support, and strict fail-closed encrypted transport.
pub struct EncryptedDnsResolver {
    primary_doq_endpoint: String,
    protocol: EncryptedDnsProtocol,
    provider_preset: DnsProviderPreset,
    fallback_policy: DnsFallbackPolicy,
    captive_portal_state: CaptivePortalState,
    custom_bootstrap_ips: Vec<String>,
    cache: HashMap<String, CachedDnsEntry>,
    cache_order: VecDeque<(String, u64)>,
    cache_insert_seq: u64,
    min_expires_at_unix: u64,
    custom_transport: Option<DohTransportFn>,
    allow_explicit_loopback: bool,
}

impl Default for EncryptedDnsResolver {
    fn default() -> Self {
        Self::from_preset(DnsProviderPreset::MullvadAdblock)
    }
}

impl EncryptedDnsResolver {
    pub fn new(primary_doq_endpoint: &str) -> Self {
        let protocol = if primary_doq_endpoint.trim().starts_with("quic://") {
            EncryptedDnsProtocol::DoQ
        } else {
            EncryptedDnsProtocol::DoH
        };
        Self {
            primary_doq_endpoint: primary_doq_endpoint.to_string(),
            protocol,
            provider_preset: DnsProviderPreset::Custom,
            fallback_policy: DnsFallbackPolicy::StrictFailClosed,
            captive_portal_state: CaptivePortalState::None,
            custom_bootstrap_ips: Vec::new(),
            cache: HashMap::new(),
            cache_order: VecDeque::new(),
            cache_insert_seq: 0,
            min_expires_at_unix: u64::MAX,
            custom_transport: None,
            allow_explicit_loopback: false,
        }
    }

    pub fn from_preset(preset: DnsProviderPreset) -> Self {
        let spec = preset.spec();
        let mut resolver = Self::new(&spec.endpoint_url);
        resolver.protocol = spec.protocol;
        resolver.provider_preset = preset;
        resolver
    }

    /// Creates a resolver backed by a custom encrypted transport (e.g. in-process test harness or DoH proxy).
    pub fn with_custom_transport(primary_endpoint: &str, transport: DohTransportFn) -> Self {
        let mut resolver = Self::new(primary_endpoint);
        resolver.custom_transport = Some(transport);
        resolver
    }

    pub fn set_custom_transport(&mut self, transport: DohTransportFn) {
        self.custom_transport = Some(transport);
    }

    /// Configures explicit global bootstrap IP addresses for a custom DoH endpoint so
    /// resolver bootstrap never leaks cleartext OS DNS queries.
    pub fn set_custom_bootstrap_ips(&mut self, ips: Vec<String>) -> Result<(), String> {
        let mut validated = Vec::with_capacity(ips.len());
        for raw in ips {
            let trimmed = raw.trim();
            let parsed = trimmed
                .parse::<IpAddr>()
                .map_err(|_| format!("Invalid bootstrap IP address '{}'", trimmed))?;
            if is_disallowed_doh_ip(parsed) {
                return Err(format!(
                    "Refusing private/loopback/non-global DoH bootstrap IP '{}'",
                    parsed
                ));
            }
            push_unique_string(&mut validated, parsed.to_string());
        }
        self.custom_bootstrap_ips = validated;
        Ok(())
    }

    pub fn custom_bootstrap_ips(&self) -> &[String] {
        &self.custom_bootstrap_ips
    }

    pub fn set_protocol(&mut self, protocol: EncryptedDnsProtocol) {
        self.protocol = protocol;
    }

    pub fn protocol(&self) -> EncryptedDnsProtocol {
        self.protocol
    }

    pub fn provider_preset(&self) -> DnsProviderPreset {
        self.provider_preset
    }

    pub fn set_provider_preset(&mut self, preset: DnsProviderPreset) {
        let spec = preset.spec();
        self.provider_preset = preset;
        self.protocol = spec.protocol;
        if !spec.endpoint_url.is_empty() {
            self.primary_doq_endpoint = spec.endpoint_url;
        }
        if preset != DnsProviderPreset::Custom {
            self.custom_bootstrap_ips.clear();
        }
    }

    pub fn set_fallback_policy(&mut self, policy: DnsFallbackPolicy) {
        self.fallback_policy = policy;
    }

    pub fn fallback_policy(&self) -> DnsFallbackPolicy {
        self.fallback_policy
    }

    pub fn set_captive_portal_state(&mut self, state: CaptivePortalState) {
        self.captive_portal_state = state;
    }

    pub fn captive_portal_state(&self) -> &CaptivePortalState {
        &self.captive_portal_state
    }

    pub fn is_captive_portal_bypass_active(&self, now_unix: u64) -> bool {
        matches!(
            self.fallback_policy,
            DnsFallbackPolicy::TemporaryCaptivePortalBypass { expires_unix }
                if expires_unix > now_unix
        )
    }

    /// Explicitly enables/disables local loopback synthesis (`localhost`, `127.0.0.1`, `::1`) without
    /// querying an external DoH resolver. Disabled by default so all lookups stay fail-closed.
    pub fn set_allow_explicit_loopback(&mut self, allow: bool) {
        self.allow_explicit_loopback = allow;
    }

    pub fn insert_cached_record(&mut self, record: EncryptedDnsRecord) {
        let now = now_unix_sec();
        let key = record
            .query_hostname
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if key.is_empty() {
            return;
        }
        let expires_at_unix = now.saturating_add(u64::from(record.ttl_seconds.max(1)));

        if !self.cache.contains_key(&key) && self.cache.len() >= MAX_DNS_CACHE_ENTRIES {
            // Fast-path: drop stale/expired queue head entries before doing a full retain scan.
            loop {
                let action = match self.cache_order.front() {
                    Some((front_key, front_seq)) => match self.cache.get(front_key) {
                        Some(entry)
                            if entry.inserted_seq == *front_seq && entry.expires_at_unix > now =>
                        {
                            0u8
                        }
                        Some(entry) if entry.inserted_seq == *front_seq => 1u8,
                        _ => 2u8,
                    },
                    None => 0u8,
                };
                match action {
                    0 => break,
                    1 => {
                        if let Some((k, _)) = self.cache_order.pop_front() {
                            self.cache.remove(&k);
                        }
                    }
                    _ => {
                        self.cache_order.pop_front();
                    }
                }
            }

            // Purge any remaining expired entries only if at least one cached entry can be expired.
            if self.cache.len() >= MAX_DNS_CACHE_ENTRIES && self.min_expires_at_unix <= now {
                let mut next_min = u64::MAX;
                self.cache.retain(|_, entry| {
                    if entry.expires_at_unix > now {
                        next_min = next_min.min(entry.expires_at_unix);
                        true
                    } else {
                        false
                    }
                });
                self.min_expires_at_unix = next_min;
            }

            // O(1) amortized FIFO eviction of oldest inserted entries.
            while self.cache.len() >= MAX_DNS_CACHE_ENTRIES {
                if let Some((oldest_key, oldest_seq)) = self.cache_order.pop_front() {
                    if self
                        .cache
                        .get(&oldest_key)
                        .is_some_and(|e| e.inserted_seq == oldest_seq)
                    {
                        self.cache.remove(&oldest_key);
                    }
                } else {
                    let oldest_key = self
                        .cache
                        .iter()
                        .min_by_key(|(_, entry)| (entry.inserted_seq, entry.expires_at_unix))
                        .map(|(k, _)| k.clone());
                    match oldest_key {
                        Some(k) => {
                            self.cache.remove(&k);
                        }
                        None => break,
                    }
                }
            }
        }

        self.cache_insert_seq = self.cache_insert_seq.saturating_add(1);
        let inserted_seq = self.cache_insert_seq;
        self.cache.insert(
            key.clone(),
            CachedDnsEntry {
                record,
                expires_at_unix,
                inserted_seq,
            },
        );
        self.cache_order.push_back((key, inserted_seq));
        // Compact stale overwritten entries from the queue head if the queue grows past 2x capacity.
        if self.cache_order.len() > MAX_DNS_CACHE_ENTRIES * 2 {
            self.cache_order.retain(|(k, seq)| {
                self.cache
                    .get(k)
                    .is_some_and(|e| e.inserted_seq == *seq && e.expires_at_unix > now)
            });
        }
        self.min_expires_at_unix = self.min_expires_at_unix.min(expires_at_unix);
    }

    /// Returns a sorted snapshot of all live (non-expired) DNS cache entries.
    pub fn snapshot_cache_entries(&self) -> Vec<DnsCacheEntrySnapshot> {
        let now = now_unix_sec();
        let mut entries: Vec<DnsCacheEntrySnapshot> = self
            .cache
            .iter()
            .filter(|(_, entry)| entry.expires_at_unix > now)
            .map(|(host, entry)| DnsCacheEntrySnapshot {
                hostname: host.clone(),
                record: entry.record.clone(),
                expires_at_unix: entry.expires_at_unix,
                remaining_ttl_seconds: entry.expires_at_unix.saturating_sub(now),
            })
            .collect();
        entries.sort_by(|a, b| a.hostname.cmp(&b.hostname));
        entries
    }

    /// Exports all non-expired cached DNS records as a lightweight sorted snapshot.
    pub fn export_cached_snapshot(&self) -> Vec<DnsCacheEntrySnapshot> {
        self.snapshot_cache_entries()
    }

    /// Imports non-expired DNS records from a previously exported snapshot, clamping TTL to
    /// the remaining validity window. Returns the number of entries imported.
    pub fn import_cached_snapshot(&mut self, entries: &[DnsCacheEntrySnapshot]) -> usize {
        let now = now_unix_sec();
        let mut imported = 0usize;
        for entry in entries {
            if entry.expires_at_unix <= now {
                continue;
            }
            let remaining = entry.expires_at_unix.saturating_sub(now);
            if remaining == 0 {
                continue;
            }
            let mut rec = entry.record.clone();
            if rec.query_hostname.trim().is_empty() {
                rec.query_hostname = entry.hostname.clone();
            }
            let key = rec
                .query_hostname
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if key.is_empty() {
                continue;
            }
            rec.query_hostname = key.clone();
            let remaining_u32 = u32::try_from(remaining).unwrap_or(u32::MAX).max(1);
            rec.ttl_seconds = remaining_u32;
            self.insert_cached_record(rec);
            if let Some(cached) = self.cache.get_mut(&key) {
                cached.expires_at_unix = cached.expires_at_unix.min(entry.expires_at_unix);
                self.min_expires_at_unix = self.min_expires_at_unix.min(cached.expires_at_unix);
            }
            imported += 1;
        }
        imported
    }

    /// Clears all entries from the DNS cache and returns the number of entries removed.
    pub fn clear_cache(&mut self) -> usize {
        let n = self.cache.len();
        self.cache.clear();
        self.cache_order.clear();
        self.min_expires_at_unix = u64::MAX;
        n
    }

    /// Normalizes the configured endpoint into a strict HTTPS DoH URL.
    /// Rejects cleartext schemes (`http://`, `udp://`, etc.), embedded credentials (`user@`),
    /// and loopback/private/link-local/metadata IP literals to prevent downgrade and SSRF.
    pub fn doh_endpoint_url(&self) -> Result<String, String> {
        let ep = self.primary_doq_endpoint.trim();
        if ep.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("Invalid DNS endpoint URL".into());
        }
        fn validate_authority<'a>(rest: &'a str, err: &str) -> Result<&'a str, String> {
            let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
            validate_url_authority(authority).map_err(|_| err.to_string())?;
            Ok(authority)
        }
        let normalized = if let Some(rest) = strip_ascii_prefix_ci(ep, "https://") {
            validate_authority(rest, "Invalid DoH HTTPS endpoint authority")?;
            format!("https://{rest}")
        } else if let Some(rest) = strip_ascii_prefix_ci(ep, "quic://") {
            let authority = validate_authority(rest, "Invalid DoQ endpoint authority")?;
            let host = if let Some(bracketed) = authority.strip_prefix('[') {
                let (v6, _) = bracketed
                    .split_once(']')
                    .ok_or_else(|| "Malformed IPv6 DoQ endpoint".to_string())?;
                format!("[{}]", v6)
            } else {
                authority.split(':').next().unwrap_or("").to_string()
            };
            if host.is_empty() {
                return Err("Invalid DoQ endpoint host".into());
            }
            format!("https://{}/dns-query", host)
        } else {
            return Err(format!(
                "Refusing non-encrypted DNS endpoint '{}': only https:// (DoH) or quic:// (DoQ->DoH) endpoints are permitted",
                ep
            ));
        };

        let host = normalize_host_cow(&normalized);
        if host.is_empty()
            || host.contains('%')
            || host == "localhost"
            || host.ends_with(".localhost")
            || host.ends_with(".local")
            || host.ends_with(".internal")
        {
            return Err("Refusing loopback/local DoH endpoint".into());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_disallowed_doh_ip(ip) {
                return Err(format!("Refusing private/loopback DoH endpoint IP '{}'", ip));
            }
        } else if host.contains(':') {
            return Err(format!("Refusing malformed IPv6 DoH endpoint '{}'", host));
        } else if let Some(v4) = parse_non_canonical_ipv4(&host) {
            if is_disallowed_doh_ip(IpAddr::V4(v4)) {
                return Err(format!(
                    "Refusing obfuscated private/loopback DoH endpoint IP '{}' (resolved '{}')",
                    host, v4
                ));
            }
            return Err(format!(
                "Refusing non-canonical/obfuscated IPv4 DoH endpoint '{}'",
                host
            ));
        } else if host_ends_in_ipv4_number(&host) {
            return Err(format!(
                "Refusing malformed/overflowing numeric IPv4 DoH endpoint '{}'",
                host
            ));
        }
        Ok(normalized)
    }

    /// Resolves `hostname` via encrypted DoH (RFC 8484 / DoH JSON), honoring TTL expiration,
    /// and inspects the full canonical CNAME chain against `UBlockNetworkEngine` to block
    /// third-party trackers disguised as first-party subdomains.
    ///
    /// Fails closed (`DnsResolutionOutcome::ResolutionFailed`) if the encrypted resolver is
    /// unreachable or returns an invalid response — never falls back to cleartext OS DNS.
    pub fn resolve_with_cname_unmasking(
        &mut self,
        hostname: &str,
        blocker: &UBlockNetworkEngine,
    ) -> DnsResolutionOutcome {
        let key = to_ascii_lowercase_cow(hostname.trim().trim_end_matches('.'));
        if key.is_empty() {
            return DnsResolutionOutcome::ResolutionFailed {
                hostname: String::new(),
                reason: "Empty hostname".into(),
            };
        }

        let now = now_unix_sec();
        // Consult DnsFallbackPolicy: automatically expire lapsed captive-portal bypasses back to StrictFailClosed.
        if matches!(
            self.fallback_policy,
            DnsFallbackPolicy::TemporaryCaptivePortalBypass { expires_unix }
                if expires_unix <= now
        ) {
            self.fallback_policy = DnsFallbackPolicy::StrictFailClosed;
        }
        let active_policy = self.fallback_policy;

        if self
            .cache
            .get(key.as_ref())
            .is_some_and(|entry| entry.expires_at_unix <= now)
        {
            self.cache.remove(key.as_ref());
        }

        let record = if let Some(cached) = self.cache.get(key.as_ref()) {
            cached.record.clone()
        } else if self.allow_explicit_loopback && is_explicit_loopback_host(key.as_ref()) {
            let rec = build_explicit_loopback_record(key.as_ref());
            self.insert_cached_record(rec.clone());
            rec
        } else {
            match self.resolve_via_encrypted_doh(key.as_ref(), now) {
                Ok(rec) => {
                    if !rec.ipv4_addresses.is_empty()
                        || !rec.ipv6_addresses.is_empty()
                        || !rec.canonical_cname_chain.is_empty()
                        || rec.ech_config_base64.is_some()
                    {
                        self.insert_cached_record(rec.clone());
                    }
                    rec
                }
                Err(reason) => {
                    let annotated_reason = match active_policy {
                        DnsFallbackPolicy::StrictFailClosed => reason,
                        DnsFallbackPolicy::AutomaticWithAlert => format!(
                            "{} [fallback_policy=AutomaticWithAlert: encrypted DNS unavailable; alert user before any fallback]",
                            reason
                        ),
                        DnsFallbackPolicy::TemporaryCaptivePortalBypass { expires_unix } => {
                            format!(
                                "{} [fallback_policy=TemporaryCaptivePortalBypass active until unix={}]",
                                reason, expires_unix
                            )
                        }
                    };
                    return DnsResolutionOutcome::ResolutionFailed {
                        hostname: key.into_owned(),
                        reason: annotated_reason,
                    };
                }
            }
        };

        if !record.canonical_cname_chain.is_empty() {
            let mut url_buf = String::with_capacity(64);
            for cname_target in &record.canonical_cname_chain {
                url_buf.clear();
                url_buf.push_str("https://");
                url_buf.push_str(cname_target);
                url_buf.push('/');
                let decision = blocker.evaluate_request(
                    &url_buf,
                    cname_target,
                    key.as_ref(),
                    NetworkResourceType::XmlHttpRequestFetch,
                );
                if matches!(
                    decision,
                    FilterDecision::BlockedByDomainRule(_) | FilterDecision::BlockedByPatternRule(_)
                ) {
                    return DnsResolutionOutcome::BlockedCnameCloakedTracker {
                        disguised_first_party_host: key.into_owned(),
                        unmasked_tracker_cname: cname_target.clone(),
                    };
                }
            }
        }

        DnsResolutionOutcome::Resolved(record)
    }

    fn allows_unbootstrapped_custom_doh(&self, now_unix: u64) -> bool {
        match self.fallback_policy {
            DnsFallbackPolicy::StrictFailClosed => false,
            DnsFallbackPolicy::AutomaticWithAlert => true,
            DnsFallbackPolicy::TemporaryCaptivePortalBypass { expires_unix } => {
                expires_unix > now_unix
            }
        }
    }

    fn resolve_via_encrypted_doh(
        &self,
        hostname: &str,
        now_unix: u64,
    ) -> Result<EncryptedDnsRecord, String> {
        let doh_url = self.doh_endpoint_url()?;
        let query_a = build_dns_wire_query(hostname, DNS_TYPE_A)?;
        let query_aaaa = build_dns_wire_query(hostname, DNS_TYPE_AAAA)?;

        let (res_a, res_aaaa) = if let Some(ref transport) = self.custom_transport {
            let a = transport(&doh_url, &query_a)
                .and_then(|bytes| parse_doh_response_auto(hostname, &bytes));
            let aaaa = transport(&doh_url, &query_aaaa)
                .and_then(|bytes| parse_doh_response_auto(hostname, &bytes));
            (a, aaaa)
        } else {
            // Compute bootstrap IPs once and execute A + AAAA queries in parallel to halve DoH latency.
            let bootstrap_ips = self.bootstrap_ips_for_endpoint(&doh_url);
            let endpoint_host = normalize_host_cow(&doh_url);
            if endpoint_host.parse::<IpAddr>().is_err()
                && bootstrap_ips.is_empty()
                && !self.allows_unbootstrapped_custom_doh(now_unix)
            {
                return Err(format!(
                    "Refusing unbootstrapped custom DoH hostname '{}' in StrictFailClosed mode (configure explicit bootstrap IPs or use an IP-literal DoH endpoint)",
                    endpoint_host
                ));
            }
            std::thread::scope(|scope| {
                let aaaa_handle = scope.spawn(|| {
                    execute_system_https_doh(&doh_url, &query_aaaa, &bootstrap_ips)
                        .and_then(|bytes| parse_doh_response_auto(hostname, &bytes))
                });
                let a = execute_system_https_doh(&doh_url, &query_a, &bootstrap_ips)
                    .and_then(|bytes| parse_doh_response_auto(hostname, &bytes));
                let aaaa = aaaa_handle
                    .join()
                    .unwrap_or_else(|_| Err("Encrypted DoH AAAA worker thread panicked".into()));
                (a, aaaa)
            })
        };

        match (res_a, res_aaaa) {
            (Ok(mut rec_a), Ok(rec_aaaa)) => {
                for cname in rec_aaaa.canonical_cname_chain {
                    push_unique_string(&mut rec_a.canonical_cname_chain, cname);
                }
                for v4 in rec_aaaa.ipv4_addresses {
                    push_unique_string(&mut rec_a.ipv4_addresses, v4);
                }
                for v6 in rec_aaaa.ipv6_addresses {
                    push_unique_string(&mut rec_a.ipv6_addresses, v6);
                }
                if rec_a.ech_config_base64.is_none() {
                    rec_a.ech_config_base64 = rec_aaaa.ech_config_base64;
                }
                rec_a.ttl_seconds = rec_a.ttl_seconds.min(rec_aaaa.ttl_seconds).max(1);
                Ok(rec_a)
            }
            (Ok(rec), Err(_)) | (Err(_), Ok(rec)) => Ok(rec),
            (Err(err_a), Err(err_aaaa)) => Err(format!(
                "Encrypted DoH lookup failed (fail-closed, no cleartext fallback): A=[{}]; AAAA=[{}]",
                err_a, err_aaaa
            )),
        }
    }

    fn bootstrap_ips_for_endpoint(&self, doh_url: &str) -> Vec<String> {
        let target_host = normalize_host_cow(doh_url);
        if target_host.is_empty() || target_host.parse::<IpAddr>().is_ok() {
            return Vec::new();
        }
        if !self.custom_bootstrap_ips.is_empty() {
            return self.custom_bootstrap_ips.clone();
        }
        for def in DNS_PRESET_TABLE {
            if def.doh_host.is_empty() {
                continue;
            }
            if target_host == def.doh_host
                || def
                    .dot_hostname
                    .is_some_and(|dot| target_host.eq_ignore_ascii_case(dot))
            {
                return def
                    .bootstrap_ipv4
                    .iter()
                    .chain(def.bootstrap_ipv6.iter())
                    .map(|&ip| ip.to_string())
                    .collect();
            }
        }
        Vec::new()
    }

    pub fn primary_endpoint(&self) -> &str {
        &self.primary_doq_endpoint
    }
}

#[inline]
fn push_unique_string(vec: &mut Vec<String>, item: String) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

fn is_explicit_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

fn build_explicit_loopback_record(host: &str) -> EncryptedDnsRecord {
    let (ipv4_addresses, ipv6_addresses) = match host {
        "::1" | "[::1]" => (Vec::new(), vec!["::1".to_string()]),
        "127.0.0.1" => (vec!["127.0.0.1".to_string()], Vec::new()),
        _ => (vec!["127.0.0.1".to_string()], vec!["::1".to_string()]),
    };
    EncryptedDnsRecord {
        query_hostname: host.to_string(),
        canonical_cname_chain: Vec::new(),
        ipv4_addresses,
        ipv6_addresses,
        ech_config_base64: None,
        ttl_seconds: 60,
    }
}

/// Builds an RFC 1035 / RFC 8484 DNS wire query message (ID=0, RD=1, QCLASS=IN).
pub fn build_dns_wire_query(hostname: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let trimmed = hostname.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("Invalid DNS query hostname length".into());
    }

    let mut packet = Vec::with_capacity(12 + trimmed.len() + 6);
    packet.extend_from_slice(&[
        0x00, 0x00, // ID = 0
        0x01, 0x00, // Flags: RD = 1
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, // ANCOUNT = 0
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x00, // ARCOUNT = 0
    ]);

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("Invalid DNS label '{}'", label));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("Invalid character in DNS label '{}'", label));
        }
        packet.push(label.len() as u8);
        for b in label.bytes() {
            packet.push(b.to_ascii_lowercase());
        }
    }
    packet.push(0x00);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(packet)
}

/// Auto-detects DoH JSON (`application/dns-json`) vs RFC 1035 DNS wire (`application/dns-message`).
pub fn parse_doh_response_auto(
    query_hostname: &str,
    payload: &[u8],
) -> Result<EncryptedDnsRecord, String> {
    let first_non_ws = payload.iter().copied().find(|b| !b.is_ascii_whitespace());
    if first_non_ws == Some(b'{') {
        parse_doh_json_response(query_hostname, payload)
    } else {
        parse_dns_wire_response(query_hostname, payload)
    }
}

/// Parses an RFC 9460 TYPE 64 (`SVCB`) or TYPE 65 (`HTTPS`) RDATA section,
/// extracting `alpn` (key 1), `no-default-alpn` (key 2), `port` (key 3),
/// `ipv4hint` (key 4), `ech` (key 5 -> Base64), and `ipv6hint` (key 6).
pub fn parse_svcb_https_rdata(
    rdata: &[u8],
    rr_type: u16,
    ttl_seconds: u32,
) -> Result<SvcbHttpsRecord, String> {
    if rdata.len() < 3 {
        return Err("Truncated SVCB/HTTPS RDATA (< 3 bytes)".into());
    }
    let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
    let (target_name, mut pos) = decode_uncompressed_dns_name(rdata, 2)?;

    let mut alpn = Vec::new();
    let mut no_default_alpn = false;
    let mut port = None;
    let mut ipv4hint = Vec::new();
    let mut ipv6hint = Vec::new();
    let mut ech = None;
    let mut prev_key: Option<u16> = None;
    let mut mandatory_keys: Vec<u16> = Vec::new();
    let mut present_keys: Vec<u16> = Vec::new();

    while pos < rdata.len() {
        if rdata.len().saturating_sub(pos) < 4 {
            return Err("Truncated SVCB/HTTPS SvcParam header".into());
        }
        let key = u16::from_be_bytes([rdata[pos], rdata[pos + 1]]);
        if key == 65535 {
            return Err("SVCB/HTTPS reserved invalid SvcParamKey 65535 is forbidden (RFC 9460 §14.3.2)".into());
        }
        if prev_key.is_some_and(|prev| key <= prev) {
            return Err("SVCB/HTTPS SvcParam keys must be strictly increasing (RFC 9460 §2.2)".into());
        }
        prev_key = Some(key);
        present_keys.push(key);
        let val_len = u16::from_be_bytes([rdata[pos + 2], rdata[pos + 3]]) as usize;
        pos += 4;
        if val_len > rdata.len().saturating_sub(pos) {
            return Err("Truncated SVCB/HTTPS SvcParam value".into());
        }
        let val = &rdata[pos..pos + val_len];
        pos += val_len;

        match key {
            0 => {
                // RFC 9460 §8: mandatory value must be a non-empty, strictly-increasing list of 2-byte keys
                if val_len == 0 || !val_len.is_multiple_of(2) {
                    return Err(
                        "SVCB/HTTPS mandatory parameter must be a non-empty list of 2-byte keys (RFC 9460 §8)"
                            .into(),
                    );
                }
                let mut prev_req: Option<u16> = None;
                for chunk in val.as_chunks::<2>().0 {
                    let req_key = u16::from_be_bytes(*chunk);
                    if req_key == 0 || req_key == 65535 {
                        return Err(
                            "SVCB/HTTPS mandatory parameter cannot list key 0 or reserved key 65535 (RFC 9460 §8)"
                                .into(),
                        );
                    }
                    if prev_req.is_some_and(|p| req_key <= p) {
                        return Err(
                            "SVCB/HTTPS mandatory keys must be strictly increasing without duplicates (RFC 9460 §8)"
                                .into(),
                        );
                    }
                    prev_req = Some(req_key);
                    mandatory_keys.push(req_key);
                }
            }
            1 => {
                // RFC 9460 §7.1.1: alpn must contain at least one non-empty protocol ID
                if val.is_empty() {
                    return Err("SVCB/HTTPS alpn parameter must not be empty (RFC 9460 §7.1.1)".into());
                }
                let mut i = 0usize;
                while i < val.len() {
                    if alpn.len() >= 32 {
                        return Err("SVCB/HTTPS alpn parameter exceeds maximum 32 entries".into());
                    }
                    let plen = val[i] as usize;
                    i += 1;
                    if plen == 0 || plen > val.len().saturating_sub(i) {
                        return Err("Malformed SVCB/HTTPS alpn parameter".into());
                    }
                    let proto = std::str::from_utf8(&val[i..i + plen])
                        .map_err(|_| "Non-UTF8 ALPN identifier in SVCB/HTTPS record".to_string())?;
                    if proto.bytes().any(|b| b <= 0x1f || b == 0x7f) {
                        return Err("Control character in SVCB/HTTPS ALPN identifier".into());
                    }
                    push_unique_string(&mut alpn, proto.to_string());
                    i += plen;
                }
            }
            2 => {
                if val_len != 0 {
                    return Err("SVCB/HTTPS no-default-alpn parameter must have zero length".into());
                }
                no_default_alpn = true;
            }
            3 => {
                if val_len != 2 {
                    return Err("SVCB/HTTPS port parameter must be 2 bytes".into());
                }
                port = Some(u16::from_be_bytes([val[0], val[1]]));
            }
            4 => {
                if val_len == 0 || !val_len.is_multiple_of(4) {
                    return Err("SVCB/HTTPS ipv4hint length must be a positive multiple of 4".into());
                }
                for chunk in val.as_chunks::<4>().0 {
                    push_unique_string(&mut ipv4hint, Ipv4Addr::from(*chunk).to_string());
                }
            }
            5 => {
                if !val.is_empty() {
                    ech = Some(encode_base64_standard(val));
                }
            }
            6 => {
                if val_len == 0 || !val_len.is_multiple_of(16) {
                    return Err(
                        "SVCB/HTTPS ipv6hint length must be a positive multiple of 16".into(),
                    );
                }
                for chunk in val.as_chunks::<16>().0 {
                    push_unique_string(&mut ipv6hint, Ipv6Addr::from(*chunk).to_string());
                }
            }
            _ => {}
        }
    }

    for req_key in mandatory_keys {
        if !present_keys.contains(&req_key) {
            return Err(format!(
                "SVCB/HTTPS mandatory SvcParamKey {} is missing from record (RFC 9460 §8)",
                req_key
            ));
        }
    }

    Ok(SvcbHttpsRecord {
        rr_type,
        priority,
        target_name,
        alpn,
        no_default_alpn,
        port,
        ipv4hint,
        ipv6hint,
        ech,
        ttl_seconds,
    })
}

fn parse_dns_wire_header(wire: &[u8]) -> Result<(usize, usize), String> {
    if wire.len() > MAX_DOH_RESPONSE_BYTES {
        return Err(format!(
            "DNS wire response exceeds maximum allowed {} bytes",
            MAX_DOH_RESPONSE_BYTES
        ));
    }
    if wire.len() < 12 {
        return Err("Truncated DNS wire response (< 12 bytes)".into());
    }
    let flags = u16::from_be_bytes([wire[2], wire[3]]);
    if (flags & 0x8000) == 0 {
        return Err("DNS wire payload is not a response (QR=0)".into());
    }
    if (flags & 0x0200) != 0 {
        return Err("Truncated DNS wire response (TC=1)".into());
    }
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(format!("DNS resolver returned non-zero RCODE={}", rcode));
    }
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    let ancount = u16::from_be_bytes([wire[6], wire[7]]) as usize;
    Ok((qdcount, ancount))
}

fn parse_dns_rr_header(wire: &[u8], next_off: usize) -> Result<(u16, u16, u32, usize, usize), String> {
    if wire.len().saturating_sub(next_off) < 10 {
        return Err("Truncated DNS answer RR header".into());
    }
    let rtype = u16::from_be_bytes([wire[next_off], wire[next_off + 1]]);
    let rclass = u16::from_be_bytes([wire[next_off + 2], wire[next_off + 3]]);
    let ttl = u32::from_be_bytes([
        wire[next_off + 4],
        wire[next_off + 5],
        wire[next_off + 6],
        wire[next_off + 7],
    ]);
    let rdlength = u16::from_be_bytes([wire[next_off + 8], wire[next_off + 9]]) as usize;
    let rdata_start = next_off + 10;
    let rdata_end = rdata_start
        .checked_add(rdlength)
        .ok_or_else(|| "DNS RDLENGTH overflow".to_string())?;
    if rdata_end > wire.len() {
        return Err("Truncated DNS answer RDATA".into());
    }
    Ok((rtype, rclass, ttl, rdata_start, rdata_end))
}

/// Extracts all RFC 9460 TYPE 64 (`SVCB`) & TYPE 65 (`HTTPS`) answer records from a DNS wire packet.
pub fn parse_dns_wire_svcb_https_records(wire: &[u8]) -> Result<Vec<SvcbHttpsRecord>, String> {
    let (qdcount, ancount) = parse_dns_wire_header(wire)?;

    let mut offset = 12usize;
    for _ in 0..qdcount {
        let (_qname, next_off) = decode_dns_name(wire, offset)?;
        if wire.len().saturating_sub(next_off) < 4 {
            return Err("Truncated DNS question section".into());
        }
        offset = next_off + 4;
    }

    let mut records = Vec::new();
    for _ in 0..ancount {
        let (_name, next_off) = decode_dns_name(wire, offset)?;
        let (rtype, rclass, ttl, rdata_start, rdata_end) = parse_dns_rr_header(wire, next_off)?;
        if rclass == 1 && (rtype == DNS_TYPE_SVCB || rtype == DNS_TYPE_HTTPS) {
            records.push(parse_svcb_https_rdata(
                &wire[rdata_start..rdata_end],
                rtype,
                ttl,
            )?);
        }
        offset = rdata_end;
    }
    Ok(records)
}

/// Parses an RFC 1035 / RFC 8484 / RFC 9460 binary DNS wire response, extracting CNAME chains (with full
/// RFC 1035 compression pointer decoding, out-of-order fixpoint resolution, and loop defense),
/// A, AAAA, SVCB (64), and HTTPS (65) records.
pub fn parse_dns_wire_response(
    query_hostname: &str,
    wire: &[u8],
) -> Result<EncryptedDnsRecord, String> {
    let (qdcount, ancount) = parse_dns_wire_header(wire)?;

    let norm_query = query_hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    if qdcount != 1 {
        return Err(format!("Unexpected DNS question count QDCOUNT={}", qdcount));
    }

    let (qname, next_off) = decode_dns_name(wire, 12)?;
    if wire.len().saturating_sub(next_off) < 4 {
        return Err("Truncated DNS question section".into());
    }
    if qname.trim_end_matches('.') != norm_query {
        return Err(format!(
            "DNS response QNAME '{}' does not match query '{}'",
            qname, norm_query
        ));
    }
    let mut offset = next_off + 4;

    struct WireAnswer {
        owner: String,
        rtype: u16,
        rclass: u16,
        ttl: u32,
        rdata_start: usize,
        rdata_end: usize,
    }

    let mut answers = Vec::with_capacity(ancount.min(256));
    for _ in 0..ancount {
        let (mut rr_name, next_off) = decode_dns_name(wire, offset)?;
        let (rtype, rclass, ttl, rdata_start, rdata_end) = parse_dns_rr_header(wire, next_off)?;
        let trimmed_len = rr_name.trim_end_matches('.').len();
        rr_name.truncate(trimmed_len);
        answers.push(WireAnswer {
            owner: rr_name,
            rtype,
            rclass,
            ttl,
            rdata_start,
            rdata_end,
        });
        offset = rdata_end;
    }

    let mut valid_owners = HashSet::new();
    valid_owners.insert(norm_query.clone());

    let mut canonical_cname_chain = Vec::new();
    let mut ipv4_addresses = Vec::new();
    let mut ipv6_addresses = Vec::new();
    let mut ech_config_base64: Option<String> = None;
    let mut min_ttl: Option<u32> = None;

    // Pass 1: Fixpoint CNAME unmasking so RFC 1035 out-of-order Answer sections are fully resolved.
    let mut used_cname = vec![false; answers.len()];
    loop {
        let mut progressed = false;
        for (idx, ans) in answers.iter().enumerate() {
            if used_cname[idx]
                || ans.rclass != 1
                || ans.rtype != DNS_TYPE_CNAME
                || !valid_owners.contains(&ans.owner)
            {
                continue;
            }
            used_cname[idx] = true;
            if canonical_cname_chain.len() >= 16 {
                return Err("DNS CNAME chain exceeds maximum depth (16)".into());
            }
            let (mut cname, cname_end) = decode_dns_name(wire, ans.rdata_start)?;
            if cname_end != ans.rdata_end {
                return Err("Malformed CNAME RDATA length mismatch".into());
            }
            let trimmed_len = cname.trim_end_matches('.').len();
            cname.truncate(trimmed_len);
            if !cname.is_empty()
                && cname != norm_query
                && !canonical_cname_chain.contains(&cname)
            {
                valid_owners.insert(cname.clone());
                canonical_cname_chain.push(cname);
                progressed = true;
            }
            min_ttl = Some(min_ttl.map_or(ans.ttl, |cur| cur.min(ans.ttl)));
        }
        if !progressed {
            break;
        }
    }

    // Pass 2: Extract A, AAAA, SVCB, and HTTPS records for all owners in the resolved chain.
    for ans in &answers {
        if ans.rclass != 1 || ans.rtype == DNS_TYPE_CNAME || !valid_owners.contains(&ans.owner) {
            continue;
        }
        let rdlength = ans.rdata_end - ans.rdata_start;
        match ans.rtype {
            DNS_TYPE_A => {
                let octets: [u8; 4] = wire[ans.rdata_start..ans.rdata_end]
                    .try_into()
                    .map_err(|_| "Invalid A record RDLENGTH (expected 4)".to_string())?;
                push_unique_string(&mut ipv4_addresses, Ipv4Addr::from(octets).to_string());
                min_ttl = Some(min_ttl.map_or(ans.ttl, |cur| cur.min(ans.ttl)));
            }
            DNS_TYPE_AAAA => {
                if rdlength != 16 {
                    return Err("Invalid AAAA record RDLENGTH (expected 16)".into());
                }
                let octets: [u8; 16] = wire[ans.rdata_start..ans.rdata_end]
                    .try_into()
                    .map_err(|_| "Invalid AAAA record RDLENGTH (expected 16)".to_string())?;
                push_unique_string(&mut ipv6_addresses, Ipv6Addr::from(octets).to_string());
                min_ttl = Some(min_ttl.map_or(ans.ttl, |cur| cur.min(ans.ttl)));
            }
            DNS_TYPE_SVCB | DNS_TYPE_HTTPS => {
                let svcb = parse_svcb_https_rdata(
                    &wire[ans.rdata_start..ans.rdata_end],
                    ans.rtype,
                    ans.ttl,
                )?;
                if svcb.priority > 0 {
                    if ech_config_base64.is_none() {
                        ech_config_base64 = svcb.ech;
                    }
                    for v4 in svcb.ipv4hint {
                        push_unique_string(&mut ipv4_addresses, v4);
                    }
                    for v6 in svcb.ipv6hint {
                        push_unique_string(&mut ipv6_addresses, v6);
                    }
                }
                min_ttl = Some(min_ttl.map_or(ans.ttl, |cur| cur.min(ans.ttl)));
            }
            _ => {}
        }
    }

    Ok(EncryptedDnsRecord {
        query_hostname: norm_query,
        canonical_cname_chain,
        ipv4_addresses,
        ipv6_addresses,
        ech_config_base64,
        ttl_seconds: min_ttl.unwrap_or(60).clamp(1, 86_400),
    })
}

fn is_valid_dns_label_bytes(label: &[u8]) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label.iter().all(|&b| {
            b > 0x20
                && b < 0x7f
                && !matches!(
                    b,
                    b'.' | b'/' | b'\\' | b'@' | b'?' | b'#' | b':' | b'[' | b']'
                )
        })
}

fn is_valid_dns_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .split('.')
            .all(|label| is_valid_dns_label_bytes(label.as_bytes()))
}

fn append_lowercase_label(out: &mut String, label: &str) {
    if !out.is_empty() {
        out.push('.');
    }
    if label.bytes().any(|b| b.is_ascii_uppercase()) {
        for ch in label.chars() {
            out.push(ch.to_ascii_lowercase());
        }
    } else {
        out.push_str(label);
    }
}

fn decode_uncompressed_dns_name(buf: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut name = String::with_capacity(64);
    let mut pos = start;
    let mut total_octets = 0usize;
    loop {
        if pos >= buf.len() {
            return Err("SVCB/HTTPS TargetName extends past end of RDATA".into());
        }
        let len = buf[pos];
        if len == 0 {
            return Ok((name, pos + 1));
        }
        if (len & 0xC0) != 0 {
            return Err("Compression pointers are forbidden in SVCB/HTTPS TargetName (RFC 9460)".into());
        }
        let label_len = len as usize;
        let end = pos
            .checked_add(1)
            .and_then(|p| p.checked_add(label_len))
            .ok_or_else(|| "SVCB/HTTPS TargetName offset overflow".to_string())?;
        if end > buf.len() {
            return Err("Truncated SVCB/HTTPS TargetName label".into());
        }
        // Account for the terminating root 0x00 octet (RFC 1035 max 255 total wire octets).
        total_octets += label_len + 1;
        if total_octets > 254 {
            return Err("SVCB/HTTPS TargetName exceeds 255 octets".into());
        }
        let raw_label = &buf[pos + 1..end];
        if !is_valid_dns_label_bytes(raw_label) {
            return Err("Invalid character in SVCB/HTTPS TargetName label".into());
        }
        let label = std::str::from_utf8(raw_label)
            .map_err(|_| "Non-UTF8 SVCB/HTTPS TargetName label".to_string())?;
        append_lowercase_label(&mut name, label);
        pos = end;
    }
}

fn decode_dns_name(wire: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut name = String::with_capacity(64);
    let mut pos = start;
    let mut next_after: Option<usize> = None;
    let mut jumps = 0usize;
    let mut total_octets = 0usize;

    loop {
        if pos >= wire.len() {
            return Err("DNS name extends past end of packet".into());
        }
        let len = wire[pos];
        if len == 0 {
            if next_after.is_none() {
                next_after = Some(pos + 1);
            }
            break;
        }
        match len & 0xC0 {
            0xC0 => {
                if wire.len().saturating_sub(pos) < 2 {
                    return Err("Truncated DNS compression pointer".into());
                }
                let ptr = (((len & 0x3F) as usize) << 8) | (wire[pos + 1] as usize);
                if ptr < 12 || ptr >= wire.len() {
                    return Err("Out-of-bounds DNS compression pointer".into());
                }
                if ptr == pos {
                    return Err("DNS compression pointer self-loop detected".into());
                }
                jumps += 1;
                if jumps > 64 {
                    return Err("DNS compression pointer loop detected".into());
                }
                if next_after.is_none() {
                    next_after = Some(pos + 2);
                }
                pos = ptr;
            }
            0x00 => {
                let label_len = len as usize;
                let end = pos
                    .checked_add(1)
                    .and_then(|p| p.checked_add(label_len))
                    .ok_or_else(|| "DNS label offset overflow".to_string())?;
                if end > wire.len() {
                    return Err("Truncated DNS label".into());
                }
                // Account for the terminating root 0x00 octet (RFC 1035 max 255 total wire octets).
                total_octets += label_len + 1;
                if total_octets > 254 {
                    return Err("DNS name exceeds maximum 255 octets".into());
                }
                let raw_label = &wire[pos + 1..end];
                if !is_valid_dns_label_bytes(raw_label) {
                    return Err("Invalid character in DNS label".into());
                }
                let label = std::str::from_utf8(raw_label)
                    .map_err(|_| "Non-UTF8 DNS label".to_string())?;
                append_lowercase_label(&mut name, label);
                pos = end;
            }
            _ => return Err("Unsupported DNS label type bits".into()),
        }
    }

    Ok((name, next_after.unwrap_or(pos)))
}

fn encode_base64_standard(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[derive(Deserialize)]
struct DohJsonAnswer {
    #[serde(default)]
    name: String,
    #[serde(rename = "type")]
    rr_type: u16,
    #[serde(rename = "TTL", default = "default_ttl")]
    ttl: u32,
    data: String,
}

fn default_ttl() -> u32 {
    60
}

#[derive(Deserialize)]
struct DohJsonResponse {
    #[serde(rename = "Status")]
    status: u16,
    #[serde(rename = "TC", default)]
    truncated: bool,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohJsonAnswer>,
}

/// Parses an RFC 8484 / Google / Cloudflare / Mullvad DoH JSON response (`application/dns-json`).
pub fn parse_doh_json_response(
    query_hostname: &str,
    json_bytes: &[u8],
) -> Result<EncryptedDnsRecord, String> {
    if json_bytes.len() > MAX_DOH_RESPONSE_BYTES {
        return Err(format!(
            "DoH JSON response exceeds maximum allowed {} bytes",
            MAX_DOH_RESPONSE_BYTES
        ));
    }
    let parsed: DohJsonResponse = serde_json::from_slice(json_bytes)
        .map_err(|e| format!("Invalid DoH JSON response: {}", e))?;
    if parsed.truncated {
        return Err("Truncated DoH JSON response (TC=true)".into());
    }
    if parsed.status != 0 {
        return Err(format!("DoH JSON returned non-zero Status={}", parsed.status));
    }

    let norm_query = query_hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut valid_owners = HashSet::new();
    valid_owners.insert(norm_query.clone());

    let mut canonical_cname_chain = Vec::new();
    let mut ipv4_addresses = Vec::new();
    let mut ipv6_addresses = Vec::new();
    let mut min_ttl: Option<u32> = None;

    // Pass 1: Fixpoint CNAME resolution so out-of-order DoH JSON Answer arrays are fully unmasked.
    let mut used_cname = vec![false; parsed.answer.len()];
    loop {
        let mut progressed = false;
        for (idx, ans) in parsed.answer.iter().enumerate() {
            if used_cname[idx] || ans.rr_type != DNS_TYPE_CNAME {
                continue;
            }
            let rr_owner = to_ascii_lowercase_cow(ans.name.trim().trim_end_matches('.'));
            if !valid_owners.contains(rr_owner.as_ref()) {
                continue;
            }
            used_cname[idx] = true;
            if canonical_cname_chain.len() >= 16 {
                return Err("DoH JSON CNAME chain exceeds maximum depth (16)".into());
            }
            let cname = ans.data.trim().trim_end_matches('.').to_ascii_lowercase();
            if !is_valid_dns_hostname(&cname) {
                return Err(format!("Invalid CNAME target in DoH JSON answer: '{}'", ans.data));
            }
            if cname != norm_query && !canonical_cname_chain.contains(&cname) {
                valid_owners.insert(cname.clone());
                canonical_cname_chain.push(cname);
                progressed = true;
            }
            min_ttl = Some(min_ttl.map_or(ans.ttl, |cur| cur.min(ans.ttl)));
        }
        if !progressed {
            break;
        }
    }

    // Pass 2: Extract A and AAAA records for all resolved owners.
    for ans in &parsed.answer {
        if ans.rr_type == DNS_TYPE_CNAME {
            continue;
        }
        let rr_owner = to_ascii_lowercase_cow(ans.name.trim().trim_end_matches('.'));
        if !valid_owners.contains(rr_owner.as_ref()) {
            continue;
        }
        match ans.rr_type {
            DNS_TYPE_A => {
                let ip: Ipv4Addr = ans
                    .data
                    .trim()
                    .parse()
                    .map_err(|_| format!("Invalid IPv4 in DoH JSON answer: '{}'", ans.data))?;
                push_unique_string(&mut ipv4_addresses, ip.to_string());
                min_ttl = Some(min_ttl.map_or(ans.ttl, |cur| cur.min(ans.ttl)));
            }
            DNS_TYPE_AAAA => {
                let ip: Ipv6Addr = ans
                    .data
                    .trim()
                    .parse()
                    .map_err(|_| format!("Invalid IPv6 in DoH JSON answer: '{}'", ans.data))?;
                push_unique_string(&mut ipv6_addresses, ip.to_string());
                min_ttl = Some(min_ttl.map_or(ans.ttl, |cur| cur.min(ans.ttl)));
            }
            _ => {}
        }
    }

    Ok(EncryptedDnsRecord {
        query_hostname: norm_query,
        canonical_cname_chain,
        ipv4_addresses,
        ipv6_addresses,
        ech_config_base64: None,
        ttl_seconds: min_ttl.unwrap_or(60).clamp(1, 86_400),
    })
}

/// Entry stored in [`PartitionedHstsStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HstsEntry {
    pub host: String,
    pub first_party_etld: String,
    pub include_subdomains: bool,
    pub expires_at_unix: u64,
    pub preloaded: bool,
}

const PRELOADED_HSTS_DOMAINS: &[(&str, bool)] = &[
    ("mullvad.net", true),
    ("github.com", true),
    ("google.com", true),
    ("gmail.com", true),
    ("accounts.google.com", true),
    ("youtube.com", true),
    ("cloudflare.com", true),
    ("proton.me", true),
    ("signal.org", true),
    ("mozilla.org", true),
    ("wikipedia.org", true),
    ("duckduckgo.com", true),
    ("paypal.com", true),
    ("stripe.com", true),
    ("apple.com", true),
    ("microsoft.com", true),
    ("torproject.org", true),
    ("eff.org", true),
    // HSTS-preloaded TLDs
    ("dev", true),
    ("app", true),
    ("page", true),
    ("bank", true),
];

/// Maximum number of dynamic HSTS entries retained across all partitions.
pub const MAX_HSTS_DYNAMIC_RECORDS: usize = 4_096;

/// Privacy-preserving HSTS store partitioning dynamic Strict-Transport-Security state
/// by `first_party_etld` (eliminating HSTS supercookie cross-site tracking) alongside
/// a built-in preloaded HSTS list.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionedHstsStore {
    preloaded: HashMap<String, bool>,
    dynamic_records: HashMap<String, HashMap<String, HstsEntry>>,
    #[serde(skip)]
    lru_order: VecDeque<(String, String)>,
}

impl Default for PartitionedHstsStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PartitionedHstsStore {
    pub fn new() -> Self {
        let mut preloaded = HashMap::with_capacity(PRELOADED_HSTS_DOMAINS.len());
        for &(domain, include_subdomains) in PRELOADED_HSTS_DOMAINS {
            preloaded.insert(domain.to_string(), include_subdomains);
        }
        Self {
            preloaded,
            dynamic_records: HashMap::new(),
            lru_order: VecDeque::new(),
        }
    }

    fn find_dynamic_match(
        &self,
        first_party_etld: &str,
        hierarchy: &[&str],
        now_unix: u64,
    ) -> Option<&HstsEntry> {
        if self.dynamic_records.is_empty() {
            return None;
        }
        let fp_norm = normalize_host_cow(first_party_etld);
        let partition = registrable_suffix(&fp_norm);
        if partition.is_empty() {
            return None;
        }
        let partition_map = self.dynamic_records.get(partition)?;
        for (depth, &candidate) in hierarchy.iter().enumerate() {
            if let Some(entry) = partition_map.get(candidate) {
                if entry.expires_at_unix > now_unix && (depth == 0 || entry.include_subdomains) {
                    return Some(entry);
                }
            }
        }
        None
    }

    fn find_preloaded_match<'a>(&self, hierarchy: &[&'a str]) -> Option<(&'a str, bool)> {
        for (depth, &candidate) in hierarchy.iter().enumerate() {
            if let Some(&include_subdomains) = self.preloaded.get(candidate) {
                if depth == 0 || include_subdomains {
                    return Some((candidate, include_subdomains));
                }
            }
        }
        None
    }

    /// Queries whether `host` has an active HSTS policy in the `first_party_etld` partition
    /// or in the built-in preload list.
    pub fn query(
        &self,
        first_party_etld: &str,
        host: &str,
        now_unix: u64,
    ) -> Option<HstsEntry> {
        let norm_host = normalize_host_cow(host);
        if norm_host.is_empty() {
            return None;
        }
        let host_hierarchy = DomainHierarchy::from_host(&norm_host);
        let hierarchy = host_hierarchy.as_slice();

        if let Some(entry) = self.find_dynamic_match(first_party_etld, hierarchy, now_unix) {
            return Some(entry.clone());
        }
        self.find_preloaded_match(hierarchy)
            .map(|(candidate, include_subdomains)| HstsEntry {
                host: candidate.to_string(),
                first_party_etld: "*".into(),
                include_subdomains,
                expires_at_unix: u64::MAX,
                preloaded: true,
            })
    }

    pub fn should_upgrade_to_https(
        &self,
        first_party_etld: &str,
        host: &str,
        now_unix: u64,
    ) -> bool {
        let norm_host = normalize_host_cow(host);
        if norm_host.is_empty() {
            return false;
        }
        let host_hierarchy = DomainHierarchy::from_host(&norm_host);
        let hierarchy = host_hierarchy.as_slice();
        self.find_dynamic_match(first_party_etld, hierarchy, now_unix)
            .is_some()
            || self.find_preloaded_match(hierarchy).is_some()
    }

    /// Purges all expired dynamic HSTS records (`expires_at_unix <= now_unix`) and drops empty partitions.
    pub fn purge_expired(&mut self, now_unix: u64) -> usize {
        let mut removed = 0usize;
        self.dynamic_records.retain(|_, partition_map| {
            let before = partition_map.len();
            partition_map.retain(|_, entry| entry.expires_at_unix > now_unix);
            removed += before - partition_map.len();
            !partition_map.is_empty()
        });
        if removed > 0 {
            self.lru_order.retain(|(p, h)| {
                self.dynamic_records
                    .get(p)
                    .is_some_and(|m| m.contains_key(h))
            });
        }
        removed
    }

    fn evict_one_dynamic(&mut self) -> bool {
        while let Some((p, h)) = self.lru_order.pop_front() {
            let mut removed = false;
            let mut remove_partition = false;
            if let Some(m) = self.dynamic_records.get_mut(&p) {
                removed = m.remove(&h).is_some();
                remove_partition = m.is_empty();
            }
            if remove_partition {
                self.dynamic_records.remove(&p);
            }
            if removed {
                return true;
            }
        }
        let fallback = self
            .dynamic_records
            .iter()
            .find_map(|(p, m)| m.keys().next().map(|h| (p.clone(), h.clone())));
        if let Some((p, h)) = fallback {
            let mut remove_partition = false;
            if let Some(m) = self.dynamic_records.get_mut(&p) {
                m.remove(&h);
                remove_partition = m.is_empty();
            }
            if remove_partition {
                self.dynamic_records.remove(&p);
            }
            return true;
        }
        false
    }

    /// Records a dynamic HSTS pin isolated to `first_party_etld`.
    /// Per RFC 6797 §6.1.1, `max_age_seconds == 0` removes any existing dynamic pin for that host.
    /// Bounded to [`MAX_HSTS_DYNAMIC_RECORDS`] via expired sweep + LRU eviction.
    pub fn add(
        &mut self,
        first_party_etld: &str,
        host: &str,
        max_age_seconds: u64,
        include_subdomains: bool,
        now_unix: u64,
    ) {
        if max_age_seconds == 0 {
            self.delete(first_party_etld, host);
            return;
        }
        let fp_norm = normalize_host_cow(first_party_etld);
        let partition = registrable_suffix(&fp_norm);
        let norm_host = normalize_host_cow(host);
        if partition.is_empty() || norm_host.is_empty() {
            return;
        }
        let already_present = self
            .dynamic_records
            .get(partition)
            .is_some_and(|m| m.contains_key(norm_host.as_ref()));
        if !already_present && self.dynamic_len() >= MAX_HSTS_DYNAMIC_RECORDS {
            self.purge_expired(now_unix);
            while self.dynamic_len() >= MAX_HSTS_DYNAMIC_RECORDS {
                if !self.evict_one_dynamic() {
                    break;
                }
            }
        }
        let expires_at_unix = now_unix.saturating_add(max_age_seconds);
        let partition_owned = partition.to_string();
        let host_owned = norm_host.into_owned();
        let entry = HstsEntry {
            host: host_owned.clone(),
            first_party_etld: partition_owned.clone(),
            include_subdomains,
            expires_at_unix,
            preloaded: false,
        };
        if let Some(partition_map) = self.dynamic_records.get_mut(partition) {
            partition_map.insert(host_owned.clone(), entry);
        } else {
            let mut partition_map = HashMap::with_capacity(4);
            partition_map.insert(host_owned.clone(), entry);
            self.dynamic_records
                .insert(partition_owned.clone(), partition_map);
        }
        if already_present {
            self.lru_order
                .retain(|(p, h)| !(p == partition && h == &host_owned));
        }
        self.lru_order.push_back((partition_owned, host_owned));
        if self.lru_order.len() > MAX_HSTS_DYNAMIC_RECORDS.saturating_mul(2) {
            self.lru_order.retain(|(p, h)| {
                self.dynamic_records
                    .get(p)
                    .is_some_and(|m| m.contains_key(h))
            });
        }
    }

    pub fn delete(&mut self, first_party_etld: &str, host: &str) -> bool {
        let fp_norm = normalize_host_cow(first_party_etld);
        let partition = registrable_suffix(&fp_norm);
        let norm_host = normalize_host_cow(host);
        if partition.is_empty() || norm_host.is_empty() {
            return false;
        }
        let mut removed = false;
        let mut remove_partition = false;
        if let Some(partition_map) = self.dynamic_records.get_mut(partition) {
            removed = partition_map.remove(norm_host.as_ref()).is_some();
            remove_partition = partition_map.is_empty();
        }
        if remove_partition {
            self.dynamic_records.remove(partition);
        }
        if removed {
            self.lru_order
                .retain(|(p, h)| !(p == partition && h == norm_host.as_ref()));
        }
        removed
    }

    pub fn purge_partition(&mut self, first_party_etld: &str) -> usize {
        let fp_norm = normalize_host_cow(first_party_etld);
        let partition = registrable_suffix(&fp_norm);
        let removed = self
            .dynamic_records
            .remove(partition)
            .map_or(0, |m| m.len());
        if removed > 0 {
            self.lru_order.retain(|(p, _)| p != partition);
        }
        removed
    }

    /// Purges all dynamic HSTS records while preserving the static preload list.
    pub fn purge_all(&mut self) -> usize {
        let n = self.dynamic_len();
        self.dynamic_records.clear();
        self.lru_order.clear();
        n
    }

    pub fn dynamic_len(&self) -> usize {
        self.dynamic_records.values().map(HashMap::len).sum()
    }

    pub fn preloaded_len(&self) -> usize {
        self.preloaded.len()
    }
}

fn extract_https_host_and_port(doh_url: &str) -> Option<(String, u16)> {
    let rest = strip_ascii_prefix_ci(doh_url.trim(), "https://")?;
    let authority = rest.split(['/', '\\', '?', '#']).next()?;
    validate_url_authority(authority).ok()?;
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (ipv6, tail) = bracketed.split_once(']')?;
        let port = if tail.is_empty() {
            443
        } else {
            let p = tail.strip_prefix(':')?;
            if p.is_empty() {
                443
            } else {
                p.parse::<u16>().ok().filter(|&v| v > 0)?
            }
        };
        return Some((ipv6.to_ascii_lowercase(), port));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = if port_str.is_empty() {
            443
        } else {
            port_str.parse::<u16>().ok().filter(|&v| v > 0)?
        };
        let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return None;
        }
        Some((clean, port))
    } else {
        let clean = authority.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return None;
        }
        Some((clean, 443))
    }
}

fn build_curl_resolve_args_checked(
    doh_url: &str,
    bootstrap_ips: &[String],
) -> Result<Vec<String>, String> {
    if bootstrap_ips.is_empty() {
        return Ok(Vec::new());
    }
    let Some((host, port)) = extract_https_host_and_port(doh_url) else {
        return Err(format!(
            "Cannot build DoH bootstrap --resolve pin for non-HTTPS or invalid URL '{}'",
            doh_url
        ));
    };
    if host.parse::<IpAddr>().is_ok() {
        return Ok(Vec::new());
    }
    let formatted_ips: Vec<String> = bootstrap_ips
        .iter()
        .filter_map(|raw| raw.trim().parse::<IpAddr>().ok())
        .map(|ip| match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{}]", v6),
        })
        .collect();
    if formatted_ips.is_empty() {
        return Err(format!(
            "No valid bootstrap IP literals available to pin DoH host '{}'",
            host
        ));
    }
    Ok(vec![
        "--resolve".to_string(),
        format!("{}:{}:{}", host, port, formatted_ips.join(",")),
    ])
}

#[cfg(test)]
fn build_curl_resolve_args(doh_url: &str, bootstrap_ips: &[String]) -> Vec<String> {
    build_curl_resolve_args_checked(doh_url, bootstrap_ips).unwrap_or_default()
}

fn read_child_pipes_with_timeout(
    child: &mut std::process::Child,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
    timeout: std::time::Duration,
    label: &str,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), String> {
    use std::io::Read;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdout_exceeded = AtomicBool::new(false);
    let start = Instant::now();

    std::thread::scope(|scope| {
        let stdout_handle = scope.spawn(|| -> Result<Vec<u8>, std::io::Error> {
            let mut buf = Vec::with_capacity(512.min(max_stdout_bytes));
            if let Some(out) = stdout {
                out.take((max_stdout_bytes + 1) as u64)
                    .read_to_end(&mut buf)?;
                if buf.len() > max_stdout_bytes {
                    stdout_exceeded.store(true, Ordering::Release);
                }
            }
            Ok(buf)
        });
        let stderr_handle = scope.spawn(|| -> Vec<u8> {
            let mut buf = Vec::new();
            if let Some(err) = stderr {
                let _ = err.take(max_stderr_bytes as u64).read_to_end(&mut buf);
            }
            buf
        });

        let status = loop {
            if stdout_exceeded.load(Ordering::Acquire) {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        return Err(format!(
                            "{} timed out after {}s",
                            label,
                            timeout.as_secs()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!("{} wait error: {}", label, e));
                }
            }
        };

        let stdout_res = stdout_handle.join().unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                "stdout reader thread panicked",
            ))
        });
        let stderr_buf = stderr_handle.join().unwrap_or_default();

        let body = stdout_res.map_err(|e| format!("{} I/O error: {}", label, e))?;
        if body.len() > max_stdout_bytes {
            return Err(format!(
                "{} response exceeds maximum allowed {} bytes",
                label, MAX_DOH_RESPONSE_BYTES
            ));
        }
        let Some(exit_status) = status else {
            return Err(format!(
                "{} response exceeds maximum allowed {} bytes",
                label, MAX_DOH_RESPONSE_BYTES
            ));
        };
        Ok((exit_status, body, stderr_buf))
    })
}

fn execute_curl_https_doh(
    curl_bin: &Path,
    doh_url: &str,
    wire_query: &[u8],
    bootstrap_ips: &[String],
) -> Result<Vec<u8>, String> {
    const CURL_BASE_ARGS: &[&str] = &[
        "--disable",
        "--silent",
        "--show-error",
        "--fail",
        "--proto",
        "=https",
        "--tlsv1.2",
        "--max-time",
        "5",
        "--connect-timeout",
        "4",
        "--max-filesize",
        "65536",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/dns-message",
        "-H",
        "Accept: application/dns-message",
        "--data-binary",
        "@-",
    ];
    let resolve_args = build_curl_resolve_args_checked(doh_url, bootstrap_ips)?;

    let mut cmd = Command::new(curl_bin);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.args(CURL_BASE_ARGS)
        .args(&resolve_args)
        .arg("--")
        .arg(doh_url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        format!(
            "Failed to spawn HTTPS DoH transport ({}): {}",
            curl_bin.display(),
            e
        )
    })?;

    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(wire_query) {
            drop(stdin);
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("Failed writing DNS wire query to DoH transport: {}", e));
        }
    }

    let (status, body, err_buf) = read_child_pipes_with_timeout(
        &mut child,
        MAX_DOH_RESPONSE_BYTES,
        4096,
        std::time::Duration::from_secs(7),
        "HTTPS DoH",
    )?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&err_buf);
        return Err(format!(
            "HTTPS DoH request failed (status {}): {}",
            status,
            stderr.trim()
        ));
    }
    if body.is_empty() {
        return Err("HTTPS DoH resolver returned an empty body".into());
    }
    Ok(body)
}

#[cfg(not(target_os = "windows"))]
fn resolve_unix_system_curl() -> Result<&'static Path, String> {
    static UNIX_CURL: OnceLock<Option<PathBuf>> = OnceLock::new();
    UNIX_CURL
        .get_or_init(|| {
            for candidate in [
                "/usr/bin/curl",
                "/bin/curl",
                "/usr/local/bin/curl",
                "/opt/homebrew/bin/curl",
            ] {
                let p = Path::new(candidate);
                if p.is_file() {
                    return Some(p.to_path_buf());
                }
            }
            None
        })
        .as_deref()
        .ok_or_else(|| "Trusted system curl binary not found in standard system directories".into())
}

#[cfg(not(target_os = "windows"))]
fn execute_system_https_doh(
    doh_url: &str,
    wire_query: &[u8],
    bootstrap_ips: &[String],
) -> Result<Vec<u8>, String> {
    let curl_bin = resolve_unix_system_curl()?;
    execute_curl_https_doh(curl_bin, doh_url, wire_query, bootstrap_ips)
}

#[cfg(target_os = "windows")]
fn resolve_windows_system32_binary(rel_path: &str) -> Option<PathBuf> {
    let sys_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let full = sys_root.join("System32").join(rel_path);
    if full.is_file() {
        Some(full)
    } else {
        None
    }
}

#[cfg(target_os = "windows")]
fn cached_windows_curl_bin() -> Option<&'static Path> {
    static WIN_CURL: OnceLock<Option<PathBuf>> = OnceLock::new();
    WIN_CURL
        .get_or_init(|| resolve_windows_system32_binary("curl.exe"))
        .as_deref()
}

#[cfg(target_os = "windows")]
fn cached_windows_powershell_bin() -> Option<&'static Path> {
    static WIN_PS: OnceLock<Option<PathBuf>> = OnceLock::new();
    WIN_PS
        .get_or_init(|| resolve_windows_system32_binary(r"WindowsPowerShell\v1.0\powershell.exe"))
        .as_deref()
}

#[cfg(target_os = "windows")]
fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(target_os = "windows")]
fn execute_system_https_doh(
    doh_url: &str,
    wire_query: &[u8],
    bootstrap_ips: &[String],
) -> Result<Vec<u8>, String> {
    // Primary path: trusted System32\curl.exe with explicit `--resolve <host>:<port>:<bootstrap_ips>`
    // so zero cleartext OS DNS queries are emitted during resolver bootstrap and PATH is never used.
    if let Some(curl_bin) = cached_windows_curl_bin() {
        return execute_curl_https_doh(curl_bin, doh_url, wire_query, bootstrap_ips);
    }

    // Refuse cleartext DNS bootstrap fallback if the DoH host requires bootstrap IP pinning.
    if !bootstrap_ips.is_empty() {
        return Err(
            "Windows System32\\curl.exe unavailable for bootstrap-pinned DoH (refusing cleartext DNS fallback)"
                .into(),
        );
    }

    let ps_bin = cached_windows_powershell_bin()
        .ok_or_else(|| "Trusted System32 WindowsPowerShell binary not found".to_string())?;

    let query_hex = encode_hex_lower(wire_query);
    let ps_script = r#"
$ErrorActionPreference = 'Stop'
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor [System.Net.SecurityProtocolType]::Tls13
$url = $env:SINGULARITY_DOH_URL
if (-not $url.StartsWith('https://', [System.StringComparison]::OrdinalIgnoreCase)) { throw 'Non-HTTPS DoH URL rejected' }
$hex = $env:SINGULARITY_DOH_QUERY_HEX
$bytes = New-Object byte[] ($hex.Length / 2)
for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
$req = [System.Net.HttpWebRequest]::Create($url)
$req.Method = 'POST'
$req.Timeout = 5000
$req.ReadWriteTimeout = 5000
$req.AllowAutoRedirect = $false
$req.ContentType = 'application/dns-message'
$req.Accept = 'application/dns-message'
$req.ContentLength = $bytes.Length
$reqStream = $req.GetRequestStream()
$reqStream.Write($bytes, 0, $bytes.Length)
$reqStream.Close()
$resp = $req.GetResponse()
if ([int]$resp.StatusCode -ne 200) {
  $code = [int]$resp.StatusCode
  $resp.Close()
  throw "Unexpected DoH HTTP status $code"
}
$maxBytes = 65536
if ($resp.ContentLength -gt $maxBytes) {
  $resp.Close()
  throw "DoH response exceeds maximum allowed $maxBytes bytes"
}
$stream = $resp.GetResponseStream()
$ms = New-Object System.IO.MemoryStream
$buf = New-Object byte[] 4096
$total = 0
while (($read = $stream.Read($buf, 0, $buf.Length)) -gt 0) {
  $total += $read
  if ($total -gt $maxBytes) {
    $stream.Close()
    $resp.Close()
    throw "DoH response exceeds maximum allowed $maxBytes bytes"
  }
  $ms.Write($buf, 0, $read)
}
$stream.Close()
$resp.Close()
[BitConverter]::ToString($ms.ToArray()).Replace('-', '')
"#;
    let mut child = Command::new(ps_bin)
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-Command", ps_script])
        .env("SINGULARITY_DOH_URL", doh_url)
        .env("SINGULARITY_DOH_QUERY_HEX", &query_hex)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to invoke Windows HTTPS DoH transport: {}", e))?;

    let max_stdout_bytes = MAX_DOH_RESPONSE_BYTES * 2 + 64;
    let (status, stdout_buf, stderr_buf) = read_child_pipes_with_timeout(
        &mut child,
        max_stdout_bytes,
        4096,
        std::time::Duration::from_secs(10),
        "Windows HTTPS DoH",
    )?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_buf);
        return Err(format!("Windows HTTPS DoH request failed: {}", stderr.trim()));
    }
    let hex_out = String::from_utf8_lossy(&stdout_buf).trim().to_string();
    decode_hex_bytes(&hex_out)
}

#[cfg(any(target_os = "windows", test))]
fn decode_hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    if !s.is_ascii() || s.is_empty() || !s.len().is_multiple_of(2) {
        return Err("Invalid hex response from Windows DoH transport".into());
    }
    if s.len() > MAX_DOH_RESPONSE_BYTES * 2 {
        return Err(format!(
            "Windows DoH response exceeds maximum allowed {} bytes",
            MAX_DOH_RESPONSE_BYTES
        ));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16)
            .map_err(|_| "Malformed hex byte in Windows DoH response".to_string())?;
        out.push(byte);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_mock_wire_cname_and_a_response(
        qname: &str,
        cname_target: &str,
        ipv4: [u8; 4],
        ttl: u32,
    ) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[
            0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        ]);
        for label in qname.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0x00);
        pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());

        pkt.extend_from_slice(&[0xC0, 0x0C]);
        pkt.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&ttl.to_be_bytes());
        let mut cname_rdata = Vec::new();
        for label in cname_target.split('.') {
            cname_rdata.push(label.len() as u8);
            cname_rdata.extend_from_slice(label.as_bytes());
        }
        cname_rdata.push(0x00);
        pkt.extend_from_slice(&(cname_rdata.len() as u16).to_be_bytes());
        let cname_rdata_offset = pkt.len();
        pkt.extend_from_slice(&cname_rdata);

        let ptr = 0xC000u16 | (cname_rdata_offset as u16);
        pkt.extend_from_slice(&ptr.to_be_bytes());
        pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&ipv4);
        pkt
    }

    #[test]
    fn test_dns_wire_query_and_cname_cloaking_unmasking() {
        let query = build_dns_wire_query("metrics.shop.example", DNS_TYPE_A).expect("wire query");
        assert_eq!(&query[0..2], &[0x00, 0x00]);
        assert_eq!(&query[2..4], &[0x01, 0x00]);

        let wire_resp = build_mock_wire_cname_and_a_response(
            "metrics.shop.example",
            "trk.criteo.com",
            [198, 51, 100, 42],
            180,
        );
        let parsed = parse_dns_wire_response("metrics.shop.example", &wire_resp).expect("parse wire");
        assert_eq!(parsed.canonical_cname_chain, vec!["trk.criteo.com"]);
        assert_eq!(parsed.ipv4_addresses, vec!["198.51.100.42"]);
        assert_eq!(parsed.ttl_seconds, 180);

        let blocker = UBlockNetworkEngine::default();
        let mut resolver = EncryptedDnsResolver::with_custom_transport(
            "https://adblock.dns.mullvad.net/dns-query",
            Box::new(move |_url, _q| Ok(wire_resp.clone())),
        );
        let outcome = resolver.resolve_with_cname_unmasking("metrics.shop.example", &blocker);
        assert_eq!(
            outcome,
            DnsResolutionOutcome::BlockedCnameCloakedTracker {
                disguised_first_party_host: "metrics.shop.example".into(),
                unmasked_tracker_cname: "trk.criteo.com".into(),
            }
        );
    }

    #[test]
    fn test_doh_json_parser_and_clean_resolution() {
        let json_body = br#"{
            "Status": 0,
            "Answer": [
                {"name": "www.mullvad.net.", "type": 5, "TTL": 300, "data": "edge.mullvad.net."},
                {"name": "edge.mullvad.net.", "type": 1, "TTL": 120, "data": "193.138.218.78"},
                {"name": "edge.mullvad.net.", "type": 28, "TTL": 90, "data": "2001:67c:24ec::78"}
            ]
        }"#;
        let rec = parse_doh_json_response("www.mullvad.net", json_body).expect("parse json");
        assert_eq!(rec.canonical_cname_chain, vec!["edge.mullvad.net"]);
        assert_eq!(rec.ipv4_addresses, vec!["193.138.218.78"]);
        assert_eq!(rec.ipv6_addresses, vec!["2001:67c:24ec::78"]);
        assert_eq!(rec.ttl_seconds, 90);

        let blocker = UBlockNetworkEngine::default();
        let mut resolver = EncryptedDnsResolver::with_custom_transport(
            "quic://adblock.dns.mullvad.net:853",
            Box::new(move |url, _q| {
                assert_eq!(url, "https://adblock.dns.mullvad.net/dns-query");
                Ok(json_body.to_vec())
            }),
        );
        let outcome = resolver.resolve_with_cname_unmasking("www.mullvad.net", &blocker);
        assert!(matches!(outcome, DnsResolutionOutcome::Resolved(_)));
    }

    #[test]
    fn test_fail_closed_when_encrypted_transport_unreachable_no_cleartext_fallback() {
        let blocker = UBlockNetworkEngine::default();
        let mut resolver = EncryptedDnsResolver::with_custom_transport(
            "https://adblock.dns.mullvad.net/dns-query",
            Box::new(|_url, _q| Err("simulated TLS/DoH outage".into())),
        );
        let outcome = resolver.resolve_with_cname_unmasking("localhost", &blocker);
        assert!(matches!(
            outcome,
            DnsResolutionOutcome::ResolutionFailed { .. }
        ));

        resolver.set_allow_explicit_loopback(true);
        let local_outcome = resolver.resolve_with_cname_unmasking("localhost", &blocker);
        assert!(matches!(local_outcome, DnsResolutionOutcome::Resolved(_)));

        let ext_outcome = resolver.resolve_with_cname_unmasking("example.com", &blocker);
        assert!(matches!(
            ext_outcome,
            DnsResolutionOutcome::ResolutionFailed { .. }
        ));
    }

    #[test]
    fn test_rejects_cleartext_http_endpoint_and_compression_pointer_loops() {
        let blocker = UBlockNetworkEngine::default();
        let mut cleartext = EncryptedDnsResolver::new("http://1.1.1.1/dns-query");
        assert!(cleartext.doh_endpoint_url().is_err());
        assert!(matches!(
            cleartext.resolve_with_cname_unmasking("example.com", &blocker),
            DnsResolutionOutcome::ResolutionFailed { .. }
        ));

        let loop_pkt = vec![
            0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
            0x00, 0x01, 0x00, 0x01,
        ];
        assert!(parse_dns_wire_response("evil.test", &loop_pkt).is_err());
    }

    #[test]
    fn test_rfc9460_https_svcb_parsing_presets_cache_snapshot_and_partitioned_hsts() {
        // 1. Verify all DNS provider presets have bootstrap IPs (except Custom)
        let presets = DnsProviderPreset::all_presets();
        assert_eq!(presets.len(), 11);
        for spec in presets {
            if spec.preset != DnsProviderPreset::Custom {
                assert!(!spec.bootstrap_ipv4.is_empty(), "missing IPv4 bootstrap for {:?}", spec.preset);
                assert!(spec.endpoint_url.starts_with("https://"));
            }
        }

        // 2. Build an RFC 9460 TYPE 65 (HTTPS) DNS wire packet with alpn, ipv4hint, ech, ipv6hint
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&1u16.to_be_bytes()); // priority = 1
        rdata.push(0x00); // target = "." (root)
        // key 1: alpn = ["h3", "h2"]
        let alpn_val = [2u8, b'h', b'3', 2u8, b'h', b'2'];
        rdata.extend_from_slice(&1u16.to_be_bytes());
        rdata.extend_from_slice(&(alpn_val.len() as u16).to_be_bytes());
        rdata.extend_from_slice(&alpn_val);
        // key 4: ipv4hint = [104.16.132.229]
        rdata.extend_from_slice(&4u16.to_be_bytes());
        rdata.extend_from_slice(&4u16.to_be_bytes());
        rdata.extend_from_slice(&[104, 16, 132, 229]);
        // key 5: ech = b"ECH!"
        rdata.extend_from_slice(&5u16.to_be_bytes());
        rdata.extend_from_slice(&4u16.to_be_bytes());
        rdata.extend_from_slice(b"ECH!");
        // key 6: ipv6hint = 2606:4700::6810:84e5
        let v6: Ipv6Addr = "2606:4700::6810:84e5".parse().unwrap();
        rdata.extend_from_slice(&6u16.to_be_bytes());
        rdata.extend_from_slice(&16u16.to_be_bytes());
        rdata.extend_from_slice(&v6.octets());

        let mut pkt = vec![
            0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        // Question: cloudflare.com TYPE 65
        pkt.push(10);
        pkt.extend_from_slice(b"cloudflare");
        pkt.push(3);
        pkt.extend_from_slice(b"com");
        pkt.push(0);
        pkt.extend_from_slice(&DNS_TYPE_HTTPS.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        // Answer: pointer 0xC00C, TYPE 65, CLASS IN, TTL 300
        pkt.extend_from_slice(&[0xC0, 0x0C]);
        pkt.extend_from_slice(&DNS_TYPE_HTTPS.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes());
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);

        let svcb_records = parse_dns_wire_svcb_https_records(&pkt).expect("SVCB/HTTPS records");
        assert_eq!(svcb_records.len(), 1);
        assert_eq!(svcb_records[0].alpn, vec!["h3", "h2"]);
        assert_eq!(svcb_records[0].ipv4hint, vec!["104.16.132.229"]);
        assert_eq!(svcb_records[0].ipv6hint, vec!["2606:4700::6810:84e5"]);
        assert_eq!(svcb_records[0].ech.as_deref(), Some("RUNIIQ=="));

        let wire_rec = parse_dns_wire_response("cloudflare.com", &pkt).expect("parse wire");
        assert_eq!(wire_rec.ech_config_base64.as_deref(), Some("RUNIIQ=="));
        assert_eq!(wire_rec.ipv4_addresses, vec!["104.16.132.229"]);
        assert_eq!(wire_rec.ipv6_addresses, vec!["2606:4700::6810:84e5"]);

        // 3. Cache snapshot and clear
        let mut resolver = EncryptedDnsResolver::from_preset(DnsProviderPreset::Cloudflare);
        resolver.insert_cached_record(wire_rec);
        let snap = resolver.snapshot_cache_entries();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].hostname, "cloudflare.com");
        assert_eq!(resolver.clear_cache(), 1);
        assert!(resolver.snapshot_cache_entries().is_empty());

        // 4. Partitioned HSTS Store (prevents HSTS supercookie leakage across first-party partitions)
        let mut hsts = PartitionedHstsStore::new();
        assert!(hsts.should_upgrade_to_https("any.test", "api.mullvad.net", 1000));
        assert!(hsts.should_upgrade_to_https("any.test", "mysite.dev", 1000));

        hsts.add("site-a.test", "cdn.shared.test", 3600, true, 1000);
        assert!(hsts.should_upgrade_to_https("site-a.test", "img.cdn.shared.test", 2000));
        // Different first-party partition MUST NOT see site-a's dynamic HSTS pin
        assert!(!hsts.should_upgrade_to_https("site-b.test", "img.cdn.shared.test", 2000));
        // Expired dynamic pin returns None
        assert!(!hsts.should_upgrade_to_https("site-a.test", "img.cdn.shared.test", 5000));
        assert!(hsts.delete("site-a.test", "cdn.shared.test"));
        assert_eq!(hsts.purge_all(), 0);
    }

    #[test]
    fn test_decode_hex_bytes_rejects_non_ascii_and_oversized() {
        assert_eq!(decode_hex_bytes("deadbeef").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        // Non-ASCII UTF-8 string of even byte length must return Err without panicking
        assert!(decode_hex_bytes("a\u{00E9}a").is_err());
        // Oversized response (> 64 KiB) must be rejected
        let too_large = "aa".repeat(MAX_DOH_RESPONSE_BYTES + 1);
        assert!(decode_hex_bytes(&too_large).is_err());
    }

    #[test]
    fn test_dns_cache_enforces_max_capacity_and_evicts_oldest() {
        let mut resolver = EncryptedDnsResolver::from_preset(DnsProviderPreset::Cloudflare);
        let overflow = 12usize;
        for i in 0..(MAX_DNS_CACHE_ENTRIES + overflow) {
            resolver.insert_cached_record(EncryptedDnsRecord {
                query_hostname: format!("host-{i}.example.test"),
                canonical_cname_chain: Vec::new(),
                ipv4_addresses: vec!["93.184.216.34".into()],
                ipv6_addresses: Vec::new(),
                ech_config_base64: None,
                ttl_seconds: 300,
            });
        }
        assert_eq!(resolver.cache.len(), MAX_DNS_CACHE_ENTRIES);
        // Oldest entries must have been evicted
        for i in 0..overflow {
            assert!(!resolver.cache.contains_key(&format!("host-{i}.example.test")));
        }
        // Newest entries must still be cached
        assert!(resolver
            .cache
            .contains_key(&format!("host-{}.example.test", MAX_DNS_CACHE_ENTRIES + overflow - 1)));
    }

    #[test]
    fn test_doh_ssrf_bailiwick_tc_and_bootstrap_resolve_args() {
        // SSRF & embedded credentials rejection on DoH endpoints
        for bad_ep in [
            "https://127.0.0.1/dns-query",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/dns-query",
            "https://localhost/dns-query",
            "https://user:pass@dns.mullvad.net/dns-query",
            "quic://127.0.0.1:853",
            "quic://user@dns.mullvad.net:853",
        ] {
            let r = EncryptedDnsResolver::new(bad_ep);
            assert!(r.doh_endpoint_url().is_err(), "expected Err for {}", bad_ep);
        }

        // Public DoH IP & preset endpoints remain allowed
        assert!(EncryptedDnsResolver::new("https://1.1.1.1/dns-query")
            .doh_endpoint_url()
            .is_ok());

        // Bootstrap IPs and curl --resolve arguments
        let mullvad = EncryptedDnsResolver::from_preset(DnsProviderPreset::MullvadAdblock);
        let url = mullvad.doh_endpoint_url().unwrap();
        let boot_ips = mullvad.bootstrap_ips_for_endpoint(&url);
        assert!(boot_ips.contains(&"194.242.2.3".to_string()));
        let resolve_args = build_curl_resolve_args(&url, &boot_ips);
        assert_eq!(resolve_args.len(), 2);
        assert_eq!(resolve_args[0], "--resolve");
        assert!(resolve_args[1].starts_with("adblock.dns.mullvad.net:443:194.242.2.3"));
        assert!(resolve_args[1].contains("[2a07:e340::3]"));

        // TC=1 truncated wire packet must be rejected
        let mut tc_pkt = build_mock_wire_cname_and_a_response(
            "metrics.shop.example",
            "edge.shop.example",
            [93, 184, 216, 34],
            120,
        );
        tc_pkt[2] |= 0x02; // set TC bit
        assert!(parse_dns_wire_response("metrics.shop.example", &tc_pkt).is_err());

        // Mismatched Question QNAME must be rejected
        let mismatched = build_mock_wire_cname_and_a_response(
            "other.example",
            "edge.other.example",
            [93, 184, 216, 34],
            120,
        );
        assert!(parse_dns_wire_response("victim.example", &mismatched).is_err());

        // Out-of-bailiwick DoH JSON answer must be ignored
        let poisoned_json = br#"{
            "Status": 0,
            "Answer": [
                {"name": "attacker.evil.", "type": 1, "TTL": 86400, "data": "203.0.113.66"},
                {"name": "legit.example.", "type": 1, "TTL": 120, "data": "93.184.216.34"}
            ]
        }"#;
        let parsed_json = parse_doh_json_response("legit.example", poisoned_json).unwrap();
        assert_eq!(parsed_json.ipv4_addresses, vec!["93.184.216.34"]);
    }

    #[test]
    fn test_doh_endpoint_rejects_non_canonical_ipv4_and_ipv6_zone_id_ssrf() {
        // Direct parser checks for WHATWG / inet_aton IPv4 notations
        assert_eq!(
            parse_non_canonical_ipv4("2130706433"),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            parse_non_canonical_ipv4("0x7f000001"),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            parse_non_canonical_ipv4("0X7F.0.0.1"),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            parse_non_canonical_ipv4("0177.0.0.1"),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            parse_non_canonical_ipv4("017700000001"),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            parse_non_canonical_ipv4("127.1"),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            parse_non_canonical_ipv4("169.254.43518"),
            Some(Ipv4Addr::new(169, 254, 169, 254))
        );
        // Overflowing / invalid notations must not parse as valid IPv4
        assert_eq!(parse_non_canonical_ipv4("256.0.0.1"), None);
        assert_eq!(parse_non_canonical_ipv4("127.16777216"), None);
        assert_eq!(parse_non_canonical_ipv4("9999999999"), None);
        assert_eq!(parse_non_canonical_ipv4("08.0.0.1"), None);
        assert_eq!(parse_non_canonical_ipv4("dns.quad9.net"), None);

        // Non-canonical IPv4, overflowing numeric hosts, and IPv6 Zone-IDs must be rejected
        for bad_ep in [
            "https://2130706433/dns-query",
            "https://0x7f000001/dns-query",
            "https://127.1/dns-query",
            "https://0177.0.0.1/dns-query",
            "https://017700000001/dns-query",
            "https://0x7f.0.0.1/dns-query",
            "https://169.254.43518/dns-query",
            "https://[::1%25lo]/dns-query",
            "https://[fe80::1%25eth0]/dns-query",
            "quic://127.1:853",
            "quic://[::1%25lo]:853",
            "https://01.1.1.1/dns-query",
            "https://16843009/dns-query",
            "https://9999999999/dns-query",
            "https://256.0.0.1/dns-query",
            "https://08.0.0.1/dns-query",
        ] {
            let r = EncryptedDnsResolver::new(bad_ep);
            assert!(
                r.doh_endpoint_url().is_err(),
                "expected anti-SSRF Err for {}",
                bad_ep
            );
        }

        // Canonical public IPv4/IPv6 and legitimate domains containing digits remain allowed
        for good_ep in [
            "https://1.1.1.1/dns-query",
            "https://dns.quad9.net/dns-query",
            "https://s3.amazonaws.com/dns-query",
            "https://[2606:4700:4700::1111]/dns-query",
        ] {
            let r = EncryptedDnsResolver::new(good_ep);
            assert!(
                r.doh_endpoint_url().is_ok(),
                "expected Ok for legitimate endpoint {}",
                good_ep
            );
        }
    }

    #[test]
    fn test_dns_cache_expired_ttl_purged_before_fifo_and_5000_full_insertions() {
        let mut resolver = EncryptedDnsResolver::from_preset(DnsProviderPreset::Cloudflare);
        let make_rec = |host: String, ttl: u32| EncryptedDnsRecord {
            query_hostname: host,
            canonical_cname_chain: Vec::new(),
            ipv4_addresses: vec!["93.184.216.34".into()],
            ipv6_addresses: Vec::new(),
            ech_config_base64: None,
            ttl_seconds: ttl,
        };

        // 1. Fill cache to exact capacity with long-TTL records
        for i in 0..MAX_DNS_CACHE_ENTRIES {
            resolver.insert_cached_record(make_rec(format!("base-{i}.example.test"), 600));
        }
        assert_eq!(resolver.cache.len(), MAX_DNS_CACHE_ENTRIES);
        assert!(resolver.min_expires_at_unix > now_unix_sec());

        // 2. Simulate 5 short-TTL entries in the middle of the cache having expired
        for i in 100..105usize {
            let entry = resolver
                .cache
                .get_mut(&format!("base-{i}.example.test"))
                .expect("middle entry present");
            entry.expires_at_unix = 1;
        }
        resolver.min_expires_at_unix = 1;

        // Inserting one new record must sweep the 5 expired entries BEFORE evicting base-0 via FIFO
        resolver.insert_cached_record(make_rec("fresh-after-sweep.example.test".into(), 600));
        for i in 100..105usize {
            assert!(
                !resolver.cache.contains_key(&format!("base-{i}.example.test")),
                "expired entry base-{i} must be purged"
            );
        }
        assert!(
            resolver.cache.contains_key("base-0.example.test"),
            "oldest live entry must survive when expired entries freed capacity"
        );
        assert!(resolver.cache.contains_key("fresh-after-sweep.example.test"));
        assert_eq!(resolver.cache.len(), MAX_DNS_CACHE_ENTRIES - 5 + 1);
        assert!(
            resolver.min_expires_at_unix > now_unix_sec(),
            "min_expires_at_unix must be recomputed to live minimum after sweep"
        );

        // 3. Perform 5,000 insertions against a full cache of live entries (O(1) amortized FIFO, no retain sweep)
        for i in 0..5_000usize {
            resolver.insert_cached_record(make_rec(format!("burst-{i}.example.test"), 600));
        }
        assert_eq!(resolver.cache.len(), MAX_DNS_CACHE_ENTRIES);
        assert!(resolver.min_expires_at_unix > now_unix_sec());
        assert!(!resolver.cache.contains_key("base-0.example.test"));
        assert!(resolver.cache.contains_key("burst-4999.example.test"));
        assert!(resolver
            .cache
            .contains_key(&format!("burst-{}.example.test", 5_000 - MAX_DNS_CACHE_ENTRIES)));

        // 4. clear_cache resets min_expires_at_unix to u64::MAX
        assert_eq!(resolver.clear_cache(), MAX_DNS_CACHE_ENTRIES);
        assert_eq!(resolver.min_expires_at_unix, u64::MAX);
    }

    #[test]
    fn test_zone01_dns_cache_fqdn_compaction_and_unbracketed_ipv6_ssrf() {
        // 1. Unbracketed IPv6 SSRF hosts must be rejected (not truncated to `fe80` / `fc00`)
        for bad_ep in [
            "https://fe80::1/dns-query",
            "https://fc00::1/dns-query",
            "https://::1/dns-query",
            "https://2606:4700:4700::1111/dns-query",
            "https://[1.1.1.1]evil/dns-query",
        ] {
            let r = EncryptedDnsResolver::new(bad_ep);
            assert!(
                r.doh_endpoint_url().is_err(),
                "expected Err for malformed/unbracketed IPv6 DoH endpoint {}",
                bad_ep
            );
        }

        // 2. insert_cached_record normalizes FQDN trailing dots and whitespace
        let blocker = UBlockNetworkEngine::default();
        let mut resolver = EncryptedDnsResolver::with_custom_transport(
            "https://dns.mullvad.net/dns-query",
            Box::new(|_, _| Err("should hit cache, not transport".into())),
        );
        resolver.insert_cached_record(EncryptedDnsRecord {
            query_hostname: "  Example.COM. ".into(),
            canonical_cname_chain: Vec::new(),
            ipv4_addresses: vec!["93.184.216.34".into()],
            ipv6_addresses: Vec::new(),
            ech_config_base64: None,
            ttl_seconds: 300,
        });
        assert!(matches!(
            resolver.resolve_with_cname_unmasking("example.com", &blocker),
            DnsResolutionOutcome::Resolved(_)
        ));
        // Empty/dot-only hostnames must be ignored
        resolver.insert_cached_record(EncryptedDnsRecord {
            query_hostname: " . ".into(),
            canonical_cname_chain: Vec::new(),
            ipv4_addresses: vec!["93.184.216.34".into()],
            ipv6_addresses: Vec::new(),
            ech_config_base64: None,
            ttl_seconds: 300,
        });
        assert_eq!(resolver.cache.len(), 1);

        // 3. Overwriting a key > 2*MAX_DNS_CACHE_ENTRIES times triggers cache_order compaction
        // and MUST retain the newly inserted (key, seq) entry in cache_order.
        let total_overwrites = MAX_DNS_CACHE_ENTRIES * 2 + 5;
        for _ in 0..total_overwrites {
            resolver.insert_cached_record(EncryptedDnsRecord {
                query_hostname: "hot.example.test".into(),
                canonical_cname_chain: Vec::new(),
                ipv4_addresses: vec!["93.184.216.34".into()],
                ipv6_addresses: Vec::new(),
                ech_config_base64: None,
                ttl_seconds: 300,
            });
        }
        assert_eq!(resolver.cache.len(), 2);
        assert!(
            resolver
                .cache_order
                .iter()
                .any(|(k, seq)| k == "hot.example.test" && *seq == resolver.cache_insert_seq),
            "compaction must preserve the newly inserted entry in cache_order"
        );
    }

    #[test]
    fn test_dns_hardening_header_ptr_label_injection_svcb_order_and_ssrf_edges() {
        // 1. Oversized wire & JSON responses (> 64 KiB) rejected cleanly
        let huge = vec![0u8; MAX_DOH_RESPONSE_BYTES + 1];
        assert!(parse_dns_wire_response("example.com", &huge).is_err());
        assert!(parse_dns_wire_svcb_https_records(&huge).is_err());
        assert!(parse_doh_json_response("example.com", &huge).is_err());

        // 2. Compression pointer into 12-byte DNS header (ptr=0x0002 < 12) rejected
        let hdr_ptr_pkt = vec![
            0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x02,
            0x00, 0x01, 0x00, 0x01,
        ];
        assert!(parse_dns_wire_response("example.com", &hdr_ptr_pkt).is_err());

        // 3. Injected `@` / `/` in wire CNAME label or DoH JSON CNAME rejected
        let injected_wire = build_mock_wire_cname_and_a_response(
            "metrics.shop.example",
            "trk.criteo.com@safe.example",
            [93, 184, 216, 34],
            60,
        );
        assert!(parse_dns_wire_response("metrics.shop.example", &injected_wire).is_err());
        let injected_json = br#"{
            "Status": 0,
            "Answer": [
                {"name": "metrics.shop.example.", "type": 5, "TTL": 60, "data": "trk.criteo.com@safe.example."}
            ]
        }"#;
        assert!(parse_doh_json_response("metrics.shop.example", injected_json).is_err());

        // 4. RFC 9460 §2.2 duplicate / out-of-order SvcParamKey rejected
        let mut dup_svcb = vec![0x00, 0x01, 0x00]; // priority=1, target="."
        dup_svcb.extend_from_slice(&3u16.to_be_bytes());
        dup_svcb.extend_from_slice(&2u16.to_be_bytes());
        dup_svcb.extend_from_slice(&443u16.to_be_bytes());
        dup_svcb.extend_from_slice(&3u16.to_be_bytes()); // duplicate key 3
        dup_svcb.extend_from_slice(&2u16.to_be_bytes());
        dup_svcb.extend_from_slice(&8443u16.to_be_bytes());
        assert!(parse_svcb_https_rdata(&dup_svcb, DNS_TYPE_HTTPS, 60).is_err());

        // 5. Bracketed non-IPv6, invalid/zero ports, NAT64/6to4/SIIT/IDNA-dot DoH endpoints rejected
        for bad_ep in [
            "https://[dns.quad9.net]/dns-query",
            "https://[1.1.1.1]/dns-query",
            "https://dns.quad9.net:0/dns-query",
            "https://dns.quad9.net:99999/dns-query",
            "https://dns.quad9.net:abc/dns-query",
            "https://[::ffff:0:127.0.0.1]/dns-query",
            "https://[64:ff9b::127.0.0.1]/dns-query",
            "https://[2002:7f00:0001::1]/dns-query",
            "https://[2001::1]/dns-query",
            "https://[fec0::1]/dns-query",
            "https://127\u{3002}0\u{3002}0\u{3002}1/dns-query",
        ] {
            assert!(
                EncryptedDnsResolver::new(bad_ep).doh_endpoint_url().is_err(),
                "expected Err for {bad_ep}"
            );
        }

        // 6. extract_https_host_and_port rejects trailing garbage after `]` and port 0
        assert!(extract_https_host_and_port("https://[::1]evil/dns-query").is_none());
        assert!(extract_https_host_and_port("https://dns.quad9.net:0/dns-query").is_none());
        assert_eq!(
            extract_https_host_and_port("https://[2606:4700:4700::1111]/dns-query"),
            Some(("2606:4700:4700::1111".to_string(), 443))
        );
    }

    #[test]
    fn test_custom_doh_bootstrap_enforcement_and_fallback_policy_consultation() {
        let blocker = UBlockNetworkEngine::default();

        // 1. Custom DoH hostname without bootstrap IPs must be rejected fail-closed in StrictFailClosed mode
        let mut custom = EncryptedDnsResolver::new("https://custom-doh.example.invalid/dns-query");
        let outcome = custom.resolve_with_cname_unmasking("example.org", &blocker);
        assert!(
            matches!(
                outcome,
                DnsResolutionOutcome::ResolutionFailed { ref reason, .. }
                    if reason.contains("unbootstrapped custom DoH hostname")
            ),
            "expected StrictFailClosed rejection for unbootstrapped custom DoH, got {:?}",
            outcome
        );

        // 2. Private/loopback bootstrap IPs are rejected; valid global bootstrap IPs are stored & used
        assert!(custom
            .set_custom_bootstrap_ips(vec!["127.0.0.1".into()])
            .is_err());
        assert!(custom
            .set_custom_bootstrap_ips(vec!["not-an-ip".into()])
            .is_err());
        custom
            .set_custom_bootstrap_ips(vec!["9.9.9.9".into(), "2620:fe::fe".into()])
            .expect("valid global bootstrap IPs");
        assert_eq!(
            custom.bootstrap_ips_for_endpoint("https://custom-doh.example.invalid/dns-query"),
            vec!["9.9.9.9".to_string(), "2620:fe::fe".to_string()]
        );

        // 3. Expired TemporaryCaptivePortalBypass automatically reverts to StrictFailClosed
        let mut expiring = EncryptedDnsResolver::new("https://custom-doh.example.invalid/dns-query");
        expiring.set_fallback_policy(DnsFallbackPolicy::TemporaryCaptivePortalBypass {
            expires_unix: 1,
        });
        let expired_outcome = expiring.resolve_with_cname_unmasking("example.org", &blocker);
        assert_eq!(expiring.fallback_policy(), DnsFallbackPolicy::StrictFailClosed);
        assert!(matches!(
            expired_outcome,
            DnsResolutionOutcome::ResolutionFailed { ref reason, .. }
                if reason.contains("unbootstrapped custom DoH hostname")
        ));

        // 4. AutomaticWithAlert annotates resolution failures clearly without leaking cleartext DNS
        let mut alert_resolver = EncryptedDnsResolver::with_custom_transport(
            "https://dns.mullvad.net/dns-query",
            Box::new(|_, _| Err("upstream unreachable".into())),
        );
        alert_resolver.set_fallback_policy(DnsFallbackPolicy::AutomaticWithAlert);
        let alert_outcome = alert_resolver.resolve_with_cname_unmasking("example.org", &blocker);
        assert!(matches!(
            alert_outcome,
            DnsResolutionOutcome::ResolutionFailed { ref reason, .. }
                if reason.contains("AutomaticWithAlert")
        ));
    }

    #[test]
    fn test_dns_export_and_import_cached_snapshot_skips_expired() {
        let mut src = EncryptedDnsResolver::default();
        src.insert_cached_record(EncryptedDnsRecord {
            query_hostname: "example.org".into(),
            canonical_cname_chain: vec![],
            ipv4_addresses: vec!["93.184.216.34".into()],
            ipv6_addresses: vec![],
            ech_config_base64: None,
            ttl_seconds: 300,
        });
        let mut snapshot = src.export_cached_snapshot();
        assert_eq!(snapshot.len(), 1);
        // Add an already-expired record that must be ignored on import
        snapshot.push(DnsCacheEntrySnapshot {
            hostname: "expired.invalid".into(),
            record: EncryptedDnsRecord {
                query_hostname: "expired.invalid".into(),
                canonical_cname_chain: vec![],
                ipv4_addresses: vec!["198.51.100.1".into()],
                ipv6_addresses: vec![],
                ech_config_base64: None,
                ttl_seconds: 60,
            },
            expires_at_unix: 1,
            remaining_ttl_seconds: 0,
        });

        let mut dst = EncryptedDnsResolver::default();
        let imported = dst.import_cached_snapshot(&snapshot);
        assert_eq!(imported, 1);
        let restored = dst.export_cached_snapshot();
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].hostname, "example.org");
        assert_eq!(restored[0].record.ipv4_addresses, vec!["93.184.216.34"]);
    }
}
