//! Speculative DNS + TLS 1.3 / QUIC 0-RTT Pre-Connect Engine on Link Hover, Mouse Intent,
//! and Omnibox High-Confidence Predictions, guarded by Speculation Policy Gate.

use crate::blocker::{FilterDecision, NetworkResourceType, UBlockNetworkEngine};
use crate::memory_pressure::{
    AdaptiveMemoryMode, MemoryPressureLevel, MemoryPressureReaction, MemoryPressureReactor,
};
use crate::net_util::{
    host_ends_in_ipv4_number, is_non_global_ip, normalize_host_cow, parse_non_canonical_ipv4,
    starts_with_ascii_ci, to_ascii_lowercase_cow,
};
use std::net::IpAddr;
use crate::power::{PowerAdaptationDecision, PowerPolicyReactor};
use crate::telemetry::{HealthStatus, SubsystemDiagnostics, SubsystemHealthSnapshot};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};

/// Hard cap on warm speculative sessions to prevent unbounded memory growth.
pub const MAX_WARM_SESSIONS: usize = 128;

#[inline]
fn is_valid_origin_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '/' | '\\' | '?' | '#' | '@')
        })
}

fn is_allowed_preconnect_host(host: &str) -> bool {
    let trimmed = host.trim();
    if !is_valid_origin_host(trimmed) {
        return false;
    }
    // Reject explicit `:port`, malformed brackets, and unbracketed IPv6 literals.
    // Only allow a bare hostname/IPv4 or a bracketed IPv6 literal without a port.
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((v6_str, "")) = rest.split_once(']') else {
            return false;
        };
        let Ok(ip) = v6_str.parse::<IpAddr>() else {
            return false;
        };
        return !is_non_global_ip(ip);
    }
    if trimmed.contains([':', '[', ']']) {
        return false;
    }
    let norm = normalize_host_cow(trimmed);
    if norm.is_empty()
        || norm.contains('%')
        || norm == "localhost"
        || norm.ends_with(".localhost")
        || norm.ends_with(".local")
        || norm.ends_with(".internal")
    {
        return false;
    }
    if let Ok(ip) = norm.parse::<IpAddr>() {
        return !is_non_global_ip(ip);
    }
    if let Some(v4) = parse_non_canonical_ipv4(&norm) {
        return !is_non_global_ip(IpAddr::V4(v4));
    }
    if host_ends_in_ipv4_number(&norm) {
        return false;
    }
    true
}

/// Normalizes a full URL or bare hostname into a valid lowercase origin host.
pub fn extract_preconnect_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    let norm = normalize_host_cow(trimmed);
    if is_valid_origin_host(norm.as_ref()) {
        Some(norm.into_owned())
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum HoverIntentSignal {
    MouseOver { dwell_ms: u32, velocity_px_per_sec: f32 },
    MouseDownImmediate,
    ViewportHighProbabilityIntersection,
    OmniboxHighConfidence { match_score: f32 },
}

/// Global aggressiveness setting for speculative pre-connect / prefetch / prerender.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreloadLevel {
    Disabled,
    Standard,
    Extended,
}

/// Purpose signaled by the HTTP `Sec-Purpose` request header or Speculation Rules API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpeculationPurpose {
    Preconnect,
    Prefetch,
    Prerender,
}

impl SpeculationPurpose {
    pub const fn sec_purpose_header(self) -> &'static str {
        match self {
            SpeculationPurpose::Preconnect => "preconnect",
            SpeculationPurpose::Prefetch => "prefetch",
            SpeculationPurpose::Prerender => "prefetch;prerender",
        }
    }

    pub fn parse_sec_purpose_header(header_value: &str) -> Option<Self> {
        let lower = to_ascii_lowercase_cow(header_value.trim());
        if lower.contains("prerender") {
            Some(SpeculationPurpose::Prerender)
        } else if lower.contains("prefetch") {
            Some(SpeculationPurpose::Prefetch)
        } else if lower.contains("preconnect") {
            Some(SpeculationPurpose::Preconnect)
        } else {
            None
        }
    }
}

/// Verdict produced by [`SpeculationPolicyGate`] before dispatching speculative traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpeculationDecision {
    Allow { sec_purpose_header: String },
    DeniedPreloadDisabled,
    DeniedPrivateMode,
    DeniedEnergySaver,
    DeniedPrerenderRequiresExtended,
    DeniedBlockedByShield(FilterDecision),
    DeniedInvalidOrigin,
}

impl SpeculationDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, SpeculationDecision::Allow { .. })
    }
}

/// Privacy- and battery-aware gate filtering `Sec-Purpose: prefetch`/`prerender` requests
/// against [`UBlockNetworkEngine`], Private Browsing mode, and Energy Saver state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeculationPolicyGate {
    pub preload_level: PreloadLevel,
    pub private_browsing_mode: bool,
    pub energy_saver_active: bool,
    pub allow_prerender_in_standard: bool,
}

impl Default for SpeculationPolicyGate {
    fn default() -> Self {
        Self {
            preload_level: PreloadLevel::Standard,
            private_browsing_mode: false,
            energy_saver_active: false,
            allow_prerender_in_standard: false,
        }
    }
}

impl SpeculationPolicyGate {
    pub fn new(preload_level: PreloadLevel) -> Self {
        Self {
            preload_level,
            ..Self::default()
        }
    }

    /// Evaluates whether a speculative `prefetch`/`prerender`/`preconnect` may proceed.
    pub fn evaluate_speculation(
        &self,
        purpose: SpeculationPurpose,
        target_url: &str,
        target_host: &str,
        first_party_host: &str,
        blocker: &UBlockNetworkEngine,
    ) -> SpeculationDecision {
        let host = target_host.trim();
        let url_trimmed = target_url.trim();
        if !is_allowed_preconnect_host(host)
            || url_trimmed.is_empty()
            || url_trimmed.chars().any(|c| c.is_control())
            || !(starts_with_ascii_ci(url_trimmed, "https://")
                || starts_with_ascii_ci(url_trimmed, "http://"))
        {
            return SpeculationDecision::DeniedInvalidOrigin;
        }
        let norm_url_host = normalize_host_cow(url_trimmed);
        let norm_target_host = normalize_host_cow(host);
        if norm_url_host.is_empty()
            || norm_target_host.is_empty()
            || norm_url_host.as_ref() != norm_target_host.as_ref()
            || !is_allowed_preconnect_host(norm_url_host.as_ref())
        {
            return SpeculationDecision::DeniedInvalidOrigin;
        }
        if self.preload_level == PreloadLevel::Disabled {
            return SpeculationDecision::DeniedPreloadDisabled;
        }
        if self.private_browsing_mode {
            return SpeculationDecision::DeniedPrivateMode;
        }
        if self.energy_saver_active {
            return SpeculationDecision::DeniedEnergySaver;
        }
        if purpose == SpeculationPurpose::Prerender
            && self.preload_level != PreloadLevel::Extended
            && !self.allow_prerender_in_standard
        {
            return SpeculationDecision::DeniedPrerenderRequiresExtended;
        }

        let shield_decision = blocker.evaluate_request(
            target_url,
            norm_url_host.as_ref(),
            first_party_host,
            NetworkResourceType::MainFrameDocument,
        );
        if !matches!(
            shield_decision,
            FilterDecision::Allow | FilterDecision::AllowByExceptionRule(_)
        ) {
            return SpeculationDecision::DeniedBlockedByShield(shield_decision);
        }

        SpeculationDecision::Allow {
            sec_purpose_header: purpose.sec_purpose_header().to_string(),
        }
    }

    /// Convenience helper accepting a raw `Sec-Purpose` header value (`prefetch`, `prefetch;prerender`).
    pub fn evaluate_sec_purpose_header(
        &self,
        sec_purpose_header: &str,
        target_url: &str,
        target_host: &str,
        first_party_host: &str,
        blocker: &UBlockNetworkEngine,
    ) -> SpeculationDecision {
        let Some(purpose) = SpeculationPurpose::parse_sec_purpose_header(sec_purpose_header) else {
            return SpeculationDecision::DeniedInvalidOrigin;
        };
        self.evaluate_speculation(purpose, target_url, target_host, first_party_host, blocker)
    }
}

impl PowerPolicyReactor for SpeculationPolicyGate {
    fn apply_power_decision(&mut self, decision: &PowerAdaptationDecision) {
        self.energy_saver_active = decision.disable_speculative_preload;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreConnectedSession {
    pub origin_host: String,
    pub dns_resolved_ip: String,
    pub tls13_zero_rtt_ticket_ready: bool,
    pub h3_quic_stream_warm: bool,
    pub estimated_rtt_saved_ms: u32,
}

/// Manages bounded warm QUIC/HTTP3 + TLS 1.3 0-RTT pre-connections triggered by cursor hover
/// and high-confidence omnibox autocomplete intent.
pub struct SpeculativePreConnectPool {
    hover_dwell_threshold_ms: u32,
    preload_level: PreloadLevel,
    max_warm_sessions: usize,
    energy_saver_suspended: bool,
    warm_sessions: HashMap<String, PreConnectedSession>,
    insertion_order: VecDeque<String>,
}

impl Default for SpeculativePreConnectPool {
    fn default() -> Self {
        Self::new(45)
    }
}

impl SpeculativePreConnectPool {
    pub fn new(hover_dwell_threshold_ms: u32) -> Self {
        Self::with_max_sessions(hover_dwell_threshold_ms, MAX_WARM_SESSIONS)
    }

    /// Creates a pre-connect pool bounded to at most `max_warm_sessions` entries (`0` disables caching).
    pub fn with_max_sessions(hover_dwell_threshold_ms: u32, max_warm_sessions: usize) -> Self {
        Self {
            hover_dwell_threshold_ms,
            preload_level: PreloadLevel::Standard,
            max_warm_sessions: max_warm_sessions.min(MAX_WARM_SESSIONS),
            energy_saver_suspended: false,
            warm_sessions: HashMap::new(),
            insertion_order: VecDeque::new(),
        }
    }

    pub fn max_warm_sessions(&self) -> usize {
        self.max_warm_sessions
    }

    pub fn set_preload_level(&mut self, level: PreloadLevel) {
        self.preload_level = level;
        if level == PreloadLevel::Disabled {
            self.clear_sessions();
        }
    }

    pub fn preload_level(&self) -> PreloadLevel {
        self.preload_level
    }

    /// Evaluates cursor hover, mousedown, or omnibox intent and records a bounded
    /// pre-connect candidate if the intent confidence threshold is met.
    pub fn evaluate_link_intent(
        &mut self,
        target_origin_host: &str,
        signal: HoverIntentSignal,
    ) -> Option<PreConnectedSession> {
        if self.energy_saver_suspended || self.max_warm_sessions == 0 {
            return None;
        }
        let effective_dwell = match self.preload_level {
            PreloadLevel::Disabled => return None,
            PreloadLevel::Standard => self.hover_dwell_threshold_ms,
            PreloadLevel::Extended => {
                (self.hover_dwell_threshold_ms / 2)
                    .max(15)
                    .min(self.hover_dwell_threshold_ms)
            }
        };
        let omnibox_threshold = match self.preload_level {
            PreloadLevel::Extended => 0.65,
            _ => 0.80,
        };

        let should_preconnect = match signal {
            HoverIntentSignal::MouseDownImmediate => true,
            HoverIntentSignal::ViewportHighProbabilityIntersection => true,
            HoverIntentSignal::MouseOver {
                dwell_ms,
                velocity_px_per_sec,
            } => {
                velocity_px_per_sec.is_finite()
                    && dwell_ms >= effective_dwell
                    && velocity_px_per_sec.abs() < 450.0
            }
            HoverIntentSignal::OmniboxHighConfidence { match_score } => {
                match_score.is_finite() && match_score >= omnibox_threshold
            }
        };
        if !should_preconnect {
            return None;
        }

        let host_trimmed = target_origin_host.trim();
        if !is_allowed_preconnect_host(host_trimmed) {
            return None;
        }
        let host_cow = normalize_host_cow(host_trimmed);
        if let Some(existing) = self.warm_sessions.get_mut(host_cow.as_ref()) {
            existing.tls13_zero_rtt_ticket_ready = true;
            existing.h3_quic_stream_warm = true;
            return Some(existing.clone());
        }

        while self.warm_sessions.len() >= self.max_warm_sessions {
            if let Some(oldest) = self.insertion_order.pop_front() {
                self.warm_sessions.remove(&oldest);
            } else {
                self.warm_sessions.clear();
                break;
            }
        }

        let host = host_cow.into_owned();
        let session = PreConnectedSession {
            origin_host: host.clone(),
            dns_resolved_ip: String::new(),
            tls13_zero_rtt_ticket_ready: true,
            h3_quic_stream_warm: true,
            estimated_rtt_saved_ms: 115,
        };

        self.insertion_order.push_back(host.clone());
        self.warm_sessions.insert(host, session.clone());
        Some(session)
    }

    pub fn get_warm_session(&self, origin_host: &str) -> Option<&PreConnectedSession> {
        let host = to_ascii_lowercase_cow(origin_host.trim());
        self.warm_sessions.get(host.as_ref())
    }

    /// Removes a specific origin from the warm pre-connect pool.
    pub fn remove_session(&mut self, origin_host: &str) -> Option<PreConnectedSession> {
        let host = to_ascii_lowercase_cow(origin_host.trim());
        let removed = self.warm_sessions.remove(host.as_ref())?;
        if let Some(pos) = self.insertion_order.iter().position(|h| h == host.as_ref()) {
            self.insertion_order.remove(pos);
        }
        Some(removed)
    }

    pub fn warm_session_count(&self) -> usize {
        self.warm_sessions.len()
    }

    /// Returns an ordered snapshot of all currently warm pre-connected sessions.
    pub fn snapshot_sessions(&self) -> Vec<PreConnectedSession> {
        self.insertion_order
            .iter()
            .filter_map(|host| self.warm_sessions.get(host).cloned())
            .collect()
    }

    pub fn clear_sessions(&mut self) -> usize {
        let n = self.warm_sessions.len();
        self.warm_sessions.clear();
        self.insertion_order.clear();
        n
    }
}

impl PowerPolicyReactor for SpeculativePreConnectPool {
    fn apply_power_decision(&mut self, decision: &PowerAdaptationDecision) {
        self.energy_saver_suspended = decision.disable_speculative_preload;
        if decision.disable_speculative_preload {
            self.clear_sessions();
        }
    }
}

impl MemoryPressureReactor for SpeculativePreConnectPool {
    fn on_memory_pressure(
        &mut self,
        level: MemoryPressureLevel,
        mode: AdaptiveMemoryMode,
    ) -> MemoryPressureReaction {
        if !mode.should_evict(level) || self.warm_sessions.is_empty() {
            return MemoryPressureReaction::default();
        }
        let to_evict = match level {
            MemoryPressureLevel::Critical => self.warm_sessions.len(),
            MemoryPressureLevel::Moderate => (self.warm_sessions.len() / 2).max(1),
            MemoryPressureLevel::Normal => (self.warm_sessions.len() / 4).max(1),
        };
        let mut evicted = 0usize;
        while evicted < to_evict {
            let Some(oldest) = self.insertion_order.pop_front() else {
                break;
            };
            if self.warm_sessions.remove(&oldest).is_some() {
                evicted += 1;
            }
        }
        MemoryPressureReaction {
            reclaimed_bytes: (evicted * std::mem::size_of::<PreConnectedSession>()) as u64,
            evicted_items: evicted,
        }
    }
}

impl SubsystemDiagnostics for SpeculativePreConnectPool {
    fn subsystem_name(&self) -> &'static str {
        "speculative_preconnect_pool"
    }

    fn health_snapshot(&self) -> SubsystemHealthSnapshot {
        let mut metrics = BTreeMap::new();
        metrics.insert("warm_sessions".into(), self.warm_sessions.len() as f64);
        metrics.insert("max_warm_sessions".into(), self.max_warm_sessions as f64);
        metrics.insert(
            "energy_saver_suspended".into(),
            if self.energy_saver_suspended { 1.0 } else { 0.0 },
        );
        SubsystemHealthSnapshot {
            subsystem: self.subsystem_name().into(),
            status: HealthStatus::Healthy,
            item_count: self.warm_sessions.len(),
            memory_bytes: Some(
                self.warm_sessions
                    .len()
                    .saturating_mul(std::mem::size_of::<PreConnectedSession>()),
            ),
            metrics,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_omnibox_intent_preload_levels_snapshot_and_speculation_gate() {
        let mut pool = SpeculativePreConnectPool::default();
        // Low omnibox score ignored in Standard mode
        assert!(pool
            .evaluate_link_intent(
                "github.com",
                HoverIntentSignal::OmniboxHighConfidence { match_score: 0.70 }
            )
            .is_none());
        // High omnibox score succeeds
        let warm = pool.evaluate_link_intent(
            "github.com",
            HoverIntentSignal::OmniboxHighConfidence { match_score: 0.92 },
        );
        assert!(warm.is_some());

        // Extended mode accepts 0.70
        pool.set_preload_level(PreloadLevel::Extended);
        assert!(pool
            .evaluate_link_intent(
                "docs.rs",
                HoverIntentSignal::OmniboxHighConfidence { match_score: 0.70 }
            )
            .is_some());

        let snap = pool.snapshot_sessions();
        assert_eq!(snap.len(), 2);
        assert_eq!(snap[0].origin_host, "github.com");
        assert_eq!(snap[1].origin_host, "docs.rs");

        // Disabled mode clears sessions and refuses new ones
        pool.set_preload_level(PreloadLevel::Disabled);
        assert_eq!(pool.warm_session_count(), 0);
        assert!(pool
            .evaluate_link_intent("mullvad.net", HoverIntentSignal::MouseDownImmediate)
            .is_none());

        // SpeculationPolicyGate checks uBlock, private mode, energy saver, and prerender level
        let blocker = UBlockNetworkEngine::default();
        let mut gate = SpeculationPolicyGate::new(PreloadLevel::Standard);

        assert!(gate
            .evaluate_sec_purpose_header(
                "prefetch",
                "https://mullvad.net/",
                "mullvad.net",
                "example.org",
                &blocker
            )
            .is_allowed());

        // Ad/tracker domain blocked by UBlockNetworkEngine
        assert!(matches!(
            gate.evaluate_sec_purpose_header(
                "prefetch",
                "https://doubleclick.net/track",
                "doubleclick.net",
                "example.org",
                &blocker
            ),
            SpeculationDecision::DeniedBlockedByShield(_)
        ));

        // Prerender requires Extended unless allowed
        assert_eq!(
            gate.evaluate_sec_purpose_header(
                "prefetch;prerender",
                "https://mullvad.net/",
                "mullvad.net",
                "example.org",
                &blocker
            ),
            SpeculationDecision::DeniedPrerenderRequiresExtended
        );

        gate.preload_level = PreloadLevel::Extended;
        assert!(gate
            .evaluate_sec_purpose_header(
                "prefetch;prerender",
                "https://mullvad.net/",
                "mullvad.net",
                "example.org",
                &blocker
            )
            .is_allowed());

        // Energy saver denies speculation
        gate.energy_saver_active = true;
        assert_eq!(
            gate.evaluate_sec_purpose_header(
                "prefetch",
                "https://mullvad.net/",
                "mullvad.net",
                "example.org",
                &blocker
            ),
            SpeculationDecision::DeniedEnergySaver
        );

        // Private browsing denies speculation
        gate.energy_saver_active = false;
        gate.private_browsing_mode = true;
        assert_eq!(
            gate.evaluate_sec_purpose_header(
                "prefetch",
                "https://mullvad.net/",
                "mullvad.net",
                "example.org",
                &blocker
            ),
            SpeculationDecision::DeniedPrivateMode
        );
    }

    #[test]
    fn test_zone01_preconnect_case_insensitive_host_and_control_char_rejection() {
        let mut pool = SpeculativePreConnectPool::default();
        assert!(pool
            .evaluate_link_intent("GitHub.COM", HoverIntentSignal::MouseDownImmediate)
            .is_some());
        assert!(pool.get_warm_session("github.com").is_some());
        assert!(pool.get_warm_session("GITHUB.COM").is_some());
        // Updating with lowercase must not create a duplicate entry
        assert!(pool
            .evaluate_link_intent("github.com", HoverIntentSignal::MouseDownImmediate)
            .is_some());
        assert_eq!(pool.warm_session_count(), 1);
        // Control chars / embedded whitespace / URL delimiters rejected
        assert!(pool
            .evaluate_link_intent("bad\r\nhost.test", HoverIntentSignal::MouseDownImmediate)
            .is_none());
        assert!(pool
            .evaluate_link_intent("evil.test/path", HoverIntentSignal::MouseDownImmediate)
            .is_none());

        // Extreme negative cursor velocity must not trigger preconnect
        assert!(pool
            .evaluate_link_intent(
                "fast.test",
                HoverIntentSignal::MouseOver {
                    dwell_ms: 100,
                    velocity_px_per_sec: -900.0
                }
            )
            .is_none());

        // Capacity 0 pool safely drops all intents
        let mut zero_pool = SpeculativePreConnectPool::with_max_sessions(45, 0);
        assert!(zero_pool
            .evaluate_link_intent("example.org", HoverIntentSignal::MouseDownImmediate)
            .is_none());
        assert_eq!(zero_pool.warm_session_count(), 0);

        // SpeculationPolicyGate rejects control chars and host delimiters
        let blocker = UBlockNetworkEngine::default();
        let gate = SpeculationPolicyGate::default();
        assert_eq!(
            gate.evaluate_speculation(
                SpeculationPurpose::Prefetch,
                "https://evil.test/",
                "evil.test\r\nX-Hdr: 1",
                "example.org",
                &blocker,
            ),
            SpeculationDecision::DeniedInvalidOrigin
        );

        // remove_session + MemoryPressureReactor + SubsystemDiagnostics
        assert!(pool.remove_session("GITHUB.COM").is_some());
        assert_eq!(pool.warm_session_count(), 0);
        assert!(pool
            .evaluate_link_intent("a.test", HoverIntentSignal::MouseDownImmediate)
            .is_some());
        let react = pool.on_memory_pressure(
            MemoryPressureLevel::Critical,
            AdaptiveMemoryMode::Balanced,
        );
        assert_eq!(react.evicted_items, 1);
        assert_eq!(pool.health_snapshot().subsystem, "speculative_preconnect_pool");
    }

    #[test]
    fn test_extract_preconnect_host_normalization() {
        assert_eq!(
            extract_preconnect_host("https://GitHub.COM:443/user/repo?tab=1#top").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            extract_preconnect_host("  DOCS.RS  ").as_deref(),
            Some("docs.rs")
        );
        assert_eq!(
            extract_preconnect_host("http://sub.example.org/path").as_deref(),
            Some("sub.example.org")
        );
        assert!(extract_preconnect_host("").is_none());
        assert!(extract_preconnect_host("   ").is_none());
        assert!(extract_preconnect_host("bad\r\nhost.test").is_none());
    }
}
