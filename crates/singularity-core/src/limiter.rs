//! Resource Limiter (RAM Soft/Hard Cap, CPU % Cap, EcoQoS, CPU Affinity, Network Throttling),
//! Mutex-Synchronized Linearizable Token Bucket Bandwidth Shaper, Performance Profiles, and Per-Origin Policies.

use crate::net_util::{host_is_or_subdomain, normalize_host_cow, to_ascii_lowercase_cow};
use crate::tabs::wildcard_match;
use crate::telemetry::{HealthStatus, SubsystemDiagnostics, SubsystemHealthSnapshot};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Hard cap on per-origin performance policy overrides to prevent unbounded growth.
pub const MAX_ORIGIN_POLICIES: usize = 512;

/// High-level browser performance profile presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PerformanceProfilePreset {
    MaxPerformance200Hz,
    Balanced,
    EcoEfficiency,
    GamingMode,
    Custom,
}

/// Complete resource-limiting configuration for RAM, CPU, EcoQoS, affinity, and bandwidth caps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimiterConfig {
    pub enabled: bool,
    pub ram_soft_cap_mb: Option<u32>,
    pub ram_hard_cap_mb: Option<u32>,
    pub cpu_percent_cap: Option<u8>,
    pub eco_qos_enabled: bool,
    pub cpu_affinity_mask: Option<u64>,
    pub net_download_kbps: Option<u32>,
    pub net_upload_kbps: Option<u32>,
    pub active_profile: PerformanceProfilePreset,
}

impl Default for ResourceLimiterConfig {
    fn default() -> Self {
        Self::from_preset(PerformanceProfilePreset::Balanced)
    }
}

impl ResourceLimiterConfig {
    pub fn from_preset(preset: PerformanceProfilePreset) -> Self {
        match preset {
            PerformanceProfilePreset::MaxPerformance200Hz => Self {
                enabled: false,
                ram_soft_cap_mb: None,
                ram_hard_cap_mb: None,
                cpu_percent_cap: None,
                eco_qos_enabled: false,
                cpu_affinity_mask: None,
                net_download_kbps: None,
                net_upload_kbps: None,
                active_profile: preset,
            },
            PerformanceProfilePreset::Balanced => Self {
                enabled: true,
                ram_soft_cap_mb: Some(4096),
                ram_hard_cap_mb: Some(6144),
                cpu_percent_cap: None,
                eco_qos_enabled: false,
                cpu_affinity_mask: None,
                net_download_kbps: None,
                net_upload_kbps: None,
                active_profile: preset,
            },
            PerformanceProfilePreset::EcoEfficiency => Self {
                enabled: true,
                ram_soft_cap_mb: Some(2048),
                ram_hard_cap_mb: Some(3072),
                cpu_percent_cap: Some(35),
                eco_qos_enabled: true,
                cpu_affinity_mask: None,
                net_download_kbps: None,
                net_upload_kbps: None,
                active_profile: preset,
            },
            PerformanceProfilePreset::GamingMode => Self {
                enabled: true,
                ram_soft_cap_mb: Some(1536),
                ram_hard_cap_mb: Some(2048),
                cpu_percent_cap: Some(15),
                eco_qos_enabled: true,
                cpu_affinity_mask: Some(0x03), // Pin background browser to 2 efficiency cores
                net_download_kbps: Some(4_000),
                net_upload_kbps: Some(1_000),
                active_profile: preset,
            },
            PerformanceProfilePreset::Custom => Self {
                enabled: true,
                ram_soft_cap_mb: Some(4096),
                ram_hard_cap_mb: Some(6144),
                cpu_percent_cap: Some(50),
                eco_qos_enabled: false,
                cpu_affinity_mask: None,
                net_download_kbps: None,
                net_upload_kbps: None,
                active_profile: preset,
            },
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if let (Some(soft), Some(hard)) = (self.ram_soft_cap_mb, self.ram_hard_cap_mb) {
            if soft > hard {
                return Err(format!(
                    "ram_soft_cap_mb ({}) cannot exceed ram_hard_cap_mb ({})",
                    soft, hard
                ));
            }
        }
        if let Some(cpu) = self.cpu_percent_cap {
            if cpu == 0 || cpu > 100 {
                return Err(format!("cpu_percent_cap ({}) must be within 1..=100", cpu));
            }
        }
        if let Some(mask) = self.cpu_affinity_mask {
            if mask == 0 {
                return Err("cpu_affinity_mask cannot be 0 (at least one core required)".into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct TokenBucketState {
    rate_bytes_per_sec: u64,
    burst_capacity_scaled: u64,
    tokens_scaled: u64,
    last_refill_ms: u64,
}

impl TokenBucketState {
    fn refill(&mut self, now_ms: u64) {
        if self.rate_bytes_per_sec == 0 || now_ms <= self.last_refill_ms {
            return;
        }
        let elapsed_ms = now_ms - self.last_refill_ms;
        self.last_refill_ms = now_ms;
        // rate bytes/sec * elapsed_ms = rate * elapsed_ms milli-bytes (exact for TOKEN_SCALE=1000)
        let added_scaled = self.rate_bytes_per_sec.saturating_mul(elapsed_ms);
        self.tokens_scaled = self
            .tokens_scaled
            .saturating_add(added_scaled)
            .min(self.burst_capacity_scaled);
    }
}

/// Thread-safe, mutex-synchronized linearizable Token Bucket bandwidth shaper (testable with deterministic timestamps).
///
/// Internally stores token balance scaled by `TOKEN_SCALE = 1_000` (milli-bytes) so small
/// millisecond refill increments preserve exact throughput accuracy without floating-point drift,
/// updating `(tokens_scaled, last_refill_ms)` under a `std::sync::Mutex` so concurrent threads
/// never over-allocate above burst capacity or spuriously observe stale pre-refill balances.
pub struct BandwidthTokenBucket {
    state: std::sync::Mutex<TokenBucketState>,
}

const TOKEN_SCALE: u64 = 1_000;

#[inline]
fn kbps_to_rate_and_burst(kbps: u32, burst_ms: u64) -> (u64, u64) {
    let bytes_per_sec = ((u64::from(kbps)) * 1_000 / 8).max(1);
    let burst_bytes = ((bytes_per_sec.saturating_mul(burst_ms.max(100))) / 1_000).max(1024);
    (bytes_per_sec, burst_bytes)
}

#[inline]
fn effective_bandwidth_kbps(config: &ResourceLimiterConfig) -> (u32, u32) {
    if config.enabled {
        (
            config.net_download_kbps.unwrap_or(0),
            config.net_upload_kbps.unwrap_or(0),
        )
    } else {
        (0, 0)
    }
}

impl BandwidthTokenBucket {
    /// Creates an unlimited (pass-through) token bucket.
    pub fn unlimited() -> Self {
        Self {
            state: std::sync::Mutex::new(TokenBucketState {
                rate_bytes_per_sec: 0,
                burst_capacity_scaled: 0,
                tokens_scaled: 0,
                last_refill_ms: 0,
            }),
        }
    }

    /// Creates a rate-limited token bucket configured in kilobits per second (`kbps`),
    /// with a burst window of `burst_ms` milliseconds starting at `initial_now_ms`.
    /// Passing `kbps == 0` disables throttling (unlimited).
    pub fn new(kbps: u32, burst_ms: u64, initial_now_ms: u64) -> Self {
        if kbps == 0 {
            return Self::unlimited();
        }
        let (bytes_per_sec, burst_bytes) = kbps_to_rate_and_burst(kbps, burst_ms);
        Self::from_bytes_per_sec(bytes_per_sec, burst_bytes, initial_now_ms)
    }

    pub fn from_bytes_per_sec(
        bytes_per_sec: u64,
        burst_capacity_bytes: u64,
        initial_now_ms: u64,
    ) -> Self {
        if bytes_per_sec == 0 {
            return Self::unlimited();
        }
        let cap_scaled = burst_capacity_bytes
            .max(1)
            .saturating_mul(TOKEN_SCALE);
        Self {
            state: std::sync::Mutex::new(TokenBucketState {
                rate_bytes_per_sec: bytes_per_sec,
                burst_capacity_scaled: cap_scaled,
                tokens_scaled: cap_scaled,
                last_refill_ms: initial_now_ms,
            }),
        }
    }

    #[inline]
    fn lock_state(&self) -> std::sync::MutexGuard<'_, TokenBucketState> {
        // Recover inner state on mutex poison to keep rate limiting operational instead of panicking.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_unlimited(&self) -> bool {
        self.lock_state().rate_bytes_per_sec == 0
    }

    pub fn rate_bytes_per_sec(&self) -> u64 {
        self.lock_state().rate_bytes_per_sec
    }

    pub fn burst_capacity_bytes(&self) -> u64 {
        self.lock_state().burst_capacity_scaled / TOKEN_SCALE
    }

    pub fn set_rate_kbps(&self, kbps: u32, burst_ms: u64) {
        let mut st = self.lock_state();
        if kbps == 0 {
            st.rate_bytes_per_sec = 0;
            st.burst_capacity_scaled = 0;
            st.tokens_scaled = 0;
            st.last_refill_ms = 0;
            return;
        }
        let (bytes_per_sec, burst_bytes) = kbps_to_rate_and_burst(kbps, burst_ms);
        let cap_scaled = burst_bytes.saturating_mul(TOKEN_SCALE);
        let prev_rate = st.rate_bytes_per_sec;
        st.burst_capacity_scaled = cap_scaled;
        st.rate_bytes_per_sec = bytes_per_sec;
        if prev_rate == 0 {
            st.tokens_scaled = cap_scaled;
        } else {
            st.tokens_scaled = st.tokens_scaled.min(cap_scaled);
        }
    }

    /// Refills under the mutex lock up to `now_ms` and attempts to consume `bytes`.
    /// Returns `true` if allowed immediately, `false` if bandwidth quota is exhausted.
    pub fn try_consume(&self, bytes: u64, now_ms: u64) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut st = self.lock_state();
        if st.rate_bytes_per_sec == 0 {
            return true;
        }
        st.refill(now_ms);
        let Some(needed_scaled) = bytes.checked_mul(TOKEN_SCALE) else {
            return false;
        };
        if st.tokens_scaled < needed_scaled {
            return false;
        }
        st.tokens_scaled -= needed_scaled;
        true
    }

    /// Returns currently available whole bytes after refilling up to `now_ms`.
    pub fn available_bytes(&self, now_ms: u64) -> u64 {
        let mut st = self.lock_state();
        if st.rate_bytes_per_sec == 0 {
            return u64::MAX;
        }
        st.refill(now_ms);
        st.tokens_scaled / TOKEN_SCALE
    }

    /// Estimates how many milliseconds must elapse before `bytes` can be consumed.
    /// Returns `u64::MAX` if `bytes` exceeds the bucket's maximum burst capacity (impossible request).
    pub fn estimated_wait_ms(&self, bytes: u64, now_ms: u64) -> u64 {
        if bytes == 0 {
            return 0;
        }
        let mut st = self.lock_state();
        if st.rate_bytes_per_sec == 0 {
            return 0;
        }
        let needed_scaled = u128::from(bytes) * u128::from(TOKEN_SCALE);
        if needed_scaled > u128::from(st.burst_capacity_scaled) {
            return u64::MAX;
        }
        st.refill(now_ms);
        let cur = u128::from(st.tokens_scaled);
        if cur >= needed_scaled {
            return 0;
        }
        let deficit_scaled = needed_scaled - cur;
        let wait = deficit_scaled.div_ceil(u128::from(st.rate_bytes_per_sec));
        u64::try_from(wait).unwrap_or(u64::MAX)
    }
}

/// Per-origin performance policy overriding global throttling (e.g. WebGL/video-call boost).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginPerformancePolicy {
    pub origin_pattern: String,
    pub profile_override: PerformanceProfilePreset,
    pub max_fps: Option<u32>,
    pub allow_background_throttling: bool,
    pub ram_cap_override_mb: Option<u32>,
    pub priority_boost: bool,
}

impl OriginPerformancePolicy {
    pub fn matches_host(&self, host: &str) -> bool {
        let norm_host = normalize_host_cow(host);
        let raw_pat = self.origin_pattern.trim();
        if let Some(after_star_dot) = raw_pat.strip_prefix("*.") {
            if after_star_dot.trim_end_matches('.').is_empty() {
                return false;
            }
        }
        let pat = to_ascii_lowercase_cow(raw_pat.trim_end_matches('.'));
        if norm_host.is_empty() || pat.is_empty() {
            return false;
        }
        if let Some(suffix) = pat
            .strip_prefix("*.")
            .filter(|s| !s.contains('*') && !s.contains('?'))
        {
            host_is_or_subdomain(&norm_host, suffix)
        } else if pat.contains('*') || pat.contains('?') {
            wildcard_match(&pat, &norm_host)
        } else {
            host_is_or_subdomain(&norm_host, &pat)
        }
    }
}

/// Extensible resource-policy contract evaluating effective limits for a target host.
pub trait ResourcePolicy {
    fn effective_profile(&self, host: &str) -> PerformanceProfilePreset;
    fn max_fps_for_host(&self, host: &str) -> Option<u32>;
    fn allows_background_throttling(&self, host: &str) -> bool;
    fn effective_ram_cap_mb(&self, host: &str) -> Option<u32>;
    fn has_priority_boost(&self, host: &str) -> bool;
}

/// Orchestrates global [`ResourceLimiterConfig`], download/upload [`BandwidthTokenBucket`]s,
/// and per-origin [`OriginPerformancePolicy`] overrides.
pub struct ResourceLimiterManager {
    config: ResourceLimiterConfig,
    download_bucket: BandwidthTokenBucket,
    upload_bucket: BandwidthTokenBucket,
    origin_policies: Vec<OriginPerformancePolicy>,
}

impl Default for ResourceLimiterManager {
    fn default() -> Self {
        Self::new(ResourceLimiterConfig::default())
    }
}

impl ResourceLimiterManager {
    pub fn new(config: ResourceLimiterConfig) -> Self {
        let (dl_kbps, ul_kbps) = effective_bandwidth_kbps(&config);
        let dl = BandwidthTokenBucket::new(dl_kbps, 1_000, 0);
        let ul = BandwidthTokenBucket::new(ul_kbps, 1_000, 0);
        Self {
            config,
            download_bucket: dl,
            upload_bucket: ul,
            origin_policies: Vec::new(),
        }
    }

    /// Validated constructor returning `Err` if [`ResourceLimiterConfig::validate`] fails.
    pub fn try_new(config: ResourceLimiterConfig) -> Result<Self, String> {
        config.validate()?;
        Ok(Self::new(config))
    }

    pub fn config(&self) -> &ResourceLimiterConfig {
        &self.config
    }

    pub fn apply_preset(&mut self, preset: PerformanceProfilePreset) {
        let cfg = ResourceLimiterConfig::from_preset(preset);
        let _ = self.set_config(cfg);
    }

    pub fn set_config(&mut self, config: ResourceLimiterConfig) -> Result<(), String> {
        config.validate()?;
        let (dl_kbps, ul_kbps) = effective_bandwidth_kbps(&config);
        self.download_bucket.set_rate_kbps(dl_kbps, 1_000);
        self.upload_bucket.set_rate_kbps(ul_kbps, 1_000);
        self.config = config;
        Ok(())
    }

    pub fn download_bucket(&self) -> &BandwidthTokenBucket {
        &self.download_bucket
    }

    pub fn upload_bucket(&self) -> &BandwidthTokenBucket {
        &self.upload_bucket
    }

    pub fn add_origin_policy(&mut self, mut policy: OriginPerformancePolicy) {
        policy.origin_pattern = policy.origin_pattern.trim().to_string();
        if policy.origin_pattern.is_empty() {
            return;
        }
        if let Some(pos) = self
            .origin_policies
            .iter()
            .position(|p| p.origin_pattern.eq_ignore_ascii_case(&policy.origin_pattern))
        {
            self.origin_policies[pos] = policy;
        } else if self.origin_policies.len() < MAX_ORIGIN_POLICIES {
            self.origin_policies.push(policy);
        }
    }

    pub fn remove_origin_policy(&mut self, origin_pattern: &str) -> bool {
        let needle = origin_pattern.trim();
        let before = self.origin_policies.len();
        self.origin_policies
            .retain(|p| !p.origin_pattern.eq_ignore_ascii_case(needle));
        self.origin_policies.len() != before
    }

    pub fn policy_for_host(&self, host: &str) -> Option<&OriginPerformancePolicy> {
        self.origin_policies.iter().find(|p| p.matches_host(host))
    }

    pub fn origin_policies(&self) -> &[OriginPerformancePolicy] {
        &self.origin_policies
    }
}

impl ResourcePolicy for ResourceLimiterManager {
    fn effective_profile(&self, host: &str) -> PerformanceProfilePreset {
        self.policy_for_host(host)
            .map(|p| p.profile_override)
            .unwrap_or(self.config.active_profile)
    }

    fn max_fps_for_host(&self, host: &str) -> Option<u32> {
        self.policy_for_host(host).and_then(|p| p.max_fps)
    }

    fn allows_background_throttling(&self, host: &str) -> bool {
        self.policy_for_host(host)
            .map(|p| p.allow_background_throttling)
            .unwrap_or(self.config.enabled)
    }

    fn effective_ram_cap_mb(&self, host: &str) -> Option<u32> {
        if let Some(override_mb) = self.policy_for_host(host).and_then(|p| p.ram_cap_override_mb) {
            return Some(override_mb);
        }
        if self.config.enabled {
            self.config.ram_hard_cap_mb.or(self.config.ram_soft_cap_mb)
        } else {
            None
        }
    }

    fn has_priority_boost(&self, host: &str) -> bool {
        self.policy_for_host(host)
            .map(|p| p.priority_boost)
            .unwrap_or(false)
    }
}

impl SubsystemDiagnostics for ResourceLimiterManager {
    fn subsystem_name(&self) -> &'static str {
        "resource_limiter_manager"
    }

    fn health_snapshot(&self) -> SubsystemHealthSnapshot {
        let mut metrics = BTreeMap::new();
        metrics.insert("enabled".into(), if self.config.enabled { 1.0 } else { 0.0 });
        metrics.insert(
            "download_rate_bps".into(),
            self.download_bucket.rate_bytes_per_sec() as f64,
        );
        metrics.insert(
            "upload_rate_bps".into(),
            self.upload_bucket.rate_bytes_per_sec() as f64,
        );
        metrics.insert(
            "origin_policy_count".into(),
            self.origin_policies.len() as f64,
        );
        SubsystemHealthSnapshot {
            subsystem: self.subsystem_name().into(),
            status: HealthStatus::Healthy,
            item_count: self.origin_policies.len(),
            memory_bytes: None,
            metrics,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_presets_validation_origin_policies_and_synchronized_token_bucket() {
        let gaming = ResourceLimiterConfig::from_preset(PerformanceProfilePreset::GamingMode);
        assert!(gaming.validate().is_ok());
        assert!(gaming.eco_qos_enabled);
        assert_eq!(gaming.cpu_percent_cap, Some(15));
        assert_eq!(gaming.net_download_kbps, Some(4_000));

        let mut invalid = gaming.clone();
        invalid.ram_soft_cap_mb = Some(8192);
        invalid.ram_hard_cap_mb = Some(4096);
        assert!(invalid.validate().is_err());

        // Mutex-synchronized token bucket: 1000 B/s, burst 1000 B, starting at t=1000ms
        let bucket = BandwidthTokenBucket::from_bytes_per_sec(1_000, 1_000, 1_000);
        assert!(bucket.try_consume(600, 1_000));
        assert!(bucket.try_consume(400, 1_000));
        // Bucket now empty -> next 250 bytes throttled with 250ms wait
        assert!(!bucket.try_consume(250, 1_000));
        assert_eq!(bucket.estimated_wait_ms(250, 1_000), 250);
        // Advance 300ms -> +300 bytes refilled -> 250 bytes allowed
        assert!(bucket.try_consume(250, 1_300));
        assert_eq!(bucket.available_bytes(1_300), 50);

        // Origin performance policy override
        let mut mgr = ResourceLimiterManager::default();
        mgr.add_origin_policy(OriginPerformancePolicy {
            origin_pattern: "*.figma.com".into(),
            profile_override: PerformanceProfilePreset::MaxPerformance200Hz,
            max_fps: Some(200),
            allow_background_throttling: false,
            ram_cap_override_mb: Some(8192),
            priority_boost: true,
        });
        let matched = mgr.policy_for_host("app.figma.com").expect("figma policy");
        assert!(matched.priority_boost);
        assert_eq!(matched.max_fps, Some(200));
    }

    #[test]
    fn test_disabled_config_keeps_buckets_unlimited_and_toggle_updates_buckets() {
        let disabled_cfg = ResourceLimiterConfig {
            enabled: false,
            net_download_kbps: Some(1_000),
            net_upload_kbps: Some(500),
            ..Default::default()
        };
        let mut mgr = ResourceLimiterManager::new(disabled_cfg.clone());
        assert!(mgr.download_bucket().is_unlimited());
        assert!(mgr.upload_bucket().is_unlimited());

        // Toggle enabled: false -> true
        let mut enabled_cfg = disabled_cfg.clone();
        enabled_cfg.enabled = true;
        mgr.set_config(enabled_cfg.clone()).expect("valid config");
        assert!(!mgr.download_bucket().is_unlimited());
        assert!(!mgr.upload_bucket().is_unlimited());
        assert!(mgr.download_bucket().try_consume(1024, 0));
        assert!(mgr.upload_bucket().try_consume(1024, 0));

        // Toggle enabled: true -> false
        mgr.set_config(disabled_cfg).expect("valid config");
        assert!(mgr.download_bucket().is_unlimited());
        assert!(mgr.upload_bucket().is_unlimited());

        // Toggle enabled: false -> true again restores initial burst
        mgr.set_config(enabled_cfg).expect("valid config");
        assert!(!mgr.download_bucket().is_unlimited());
        assert!(!mgr.upload_bucket().is_unlimited());
        assert!(mgr.download_bucket().try_consume(1024, 0));
        assert!(mgr.upload_bucket().try_consume(1024, 0));
    }

    #[test]
    fn test_apply_preset_gaming_mode_initializes_burst_and_rate_change_clamps() {
        let mut mgr = ResourceLimiterManager::default();
        assert!(mgr.download_bucket().is_unlimited());
        assert!(mgr.upload_bucket().is_unlimited());

        mgr.apply_preset(PerformanceProfilePreset::GamingMode);
        assert!(!mgr.download_bucket().is_unlimited());
        assert!(!mgr.upload_bucket().is_unlimited());
        assert!(mgr.download_bucket().try_consume(1024, 0));
        assert!(mgr.upload_bucket().try_consume(1024, 0));

        // Drain the download bucket completely, then change rate while still limited:
        // must clamp existing tokens (stay 0), not grant a fresh unearned burst.
        let remaining = mgr.download_bucket().available_bytes(0);
        assert!(mgr.download_bucket().try_consume(remaining, 0));
        assert_eq!(mgr.download_bucket().available_bytes(0), 0);

        mgr.download_bucket().set_rate_kbps(2_000, 1_000);
        assert_eq!(mgr.download_bucket().available_bytes(0), 0);
        assert!(!mgr.download_bucket().try_consume(1024, 0));
    }

    #[test]
    fn test_zone01_token_bucket_huge_bytes_no_saturation_bypass_and_wait_accuracy() {
        let bucket = BandwidthTokenBucket::from_bytes_per_sec(1_000, u64::MAX, 0);
        // bytes > u64::MAX / TOKEN_SCALE must NOT saturate and succeed even when burst saturated
        assert!(!bucket.try_consume(u64::MAX, 0));
        // estimated_wait_ms must compute in u128 without saturating to an understated wait
        let small = BandwidthTokenBucket::from_bytes_per_sec(1_000, 1_000, 0);
        assert!(small.try_consume(1_000, 0));
        assert_eq!(small.estimated_wait_ms(u64::MAX, 0), u64::MAX);

        // OriginPerformancePolicy with `*.` must not match empty host
        let pol = OriginPerformancePolicy {
            origin_pattern: "*.".into(),
            profile_override: PerformanceProfilePreset::Balanced,
            max_fps: None,
            allow_background_throttling: true,
            ram_cap_override_mb: None,
            priority_boost: false,
        };
        assert!(!pol.matches_host("example.com"));
        assert!(!pol.matches_host(""));

        // ResourcePolicy trait + multi-wildcard origin policy + validated try_new
        let mut mgr = ResourceLimiterManager::default();
        mgr.add_origin_policy(OriginPerformancePolicy {
            origin_pattern: "*.studio.*.example.".into(),
            profile_override: PerformanceProfilePreset::MaxPerformance200Hz,
            max_fps: Some(144),
            allow_background_throttling: false,
            ram_cap_override_mb: Some(8192),
            priority_boost: true,
        });
        let policy: &dyn ResourcePolicy = &mgr;
        assert_eq!(policy.max_fps_for_host("a.studio.eu.example"), Some(144));
        assert!(!policy.allows_background_throttling("a.studio.eu.example"));
        assert_eq!(policy.effective_ram_cap_mb("a.studio.eu.example"), Some(8192));
        assert!(policy.has_priority_boost("a.studio.eu.example"));
        assert_eq!(mgr.health_snapshot().subsystem, "resource_limiter_manager");

        let bad_cfg = ResourceLimiterConfig {
            cpu_percent_cap: Some(0),
            ..Default::default()
        };
        assert!(ResourceLimiterManager::try_new(bad_cfg).is_err());
    }
}
