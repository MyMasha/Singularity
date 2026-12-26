//! 100% Local Offline Performance Health Detector (Per-Tab CPU/RAM EMA & Anomaly Actions)
//! and Logarithmic-Bucket Histogram Registry (`p50` / `p95` / `p99`, Zero Network Telemetry).

use crate::memory_pressure::{
    AdaptiveMemoryMode, MemoryPressureLevel, MemoryPressureReaction, MemoryPressureReactor,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Default hard cap on tracked per-tab EMA entries to prevent unbounded memory growth.
pub const MAX_TRACKED_TABS: usize = 4_096;

/// Default hard cap on distinct offline histogram series in [`LocalHistogramRegistry`].
pub const MAX_HISTOGRAM_METRICS: usize = 512;

/// Maximum metric name byte length accepted by [`LocalHistogramRegistry::record`].
const MAX_METRIC_NAME_BYTES: usize = 256;

const fn default_max_tracked_tabs() -> usize {
    MAX_TRACKED_TABS
}

const fn default_max_histogram_metrics() -> usize {
    MAX_HISTOGRAM_METRICS
}

/// Structured, serializable diagnostic snapshot emitted by any browser subsystem
/// implementing [`SubsystemDiagnostics`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubsystemHealthSnapshot {
    pub subsystem: String,
    pub status: HealthStatus,
    pub item_count: usize,
    pub memory_bytes: Option<usize>,
    pub metrics: BTreeMap<String, f64>,
}

/// Extensible diagnostics contract allowing any browser subsystem to expose
/// structured offline health snapshots and optionally publish local histogram samples.
pub trait SubsystemDiagnostics {
    fn subsystem_name(&self) -> &'static str;
    fn health_snapshot(&self) -> SubsystemHealthSnapshot;
    fn record_histograms(&self, registry: &mut LocalHistogramRegistry) {
        let snap = self.health_snapshot();
        let prefix = self.subsystem_name();
        registry.record(&format!("{prefix}.item_count"), snap.item_count as u64);
        if let Some(mem) = snap.memory_bytes {
            registry.record(&format!("{prefix}.memory_bytes"), mem as u64);
        }
        for (metric_key, val) in &snap.metrics {
            if val.is_finite() && *val >= 0.0 {
                let sample = (*val).round().min(u64::MAX as f64) as u64;
                registry.record(&format!("{prefix}.{metric_key}"), sample);
            }
        }
    }
}

/// Overall browser runtime health tier derived from per-tab EMA metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HealthStatus {
    Healthy,
    Warning,
    Critical,
}

/// Concrete self-healing action recommended by [`PerformanceHealthDetector`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum OptimizationAction {
    ThrottleTabTimers {
        tab_id: u64,
        reason: String,
    },
    FreezeBackgroundTab {
        tab_id: u64,
        ema_cpu_percent: f64,
        ema_ram_mb: f64,
    },
    DiscardHighMemoryTab {
        tab_id: u64,
        ema_ram_mb: f64,
    },
    DowngradeShaders {
        reason: String,
    },
    PurgeAssetCache {
        target_reclaim_mb: u32,
    },
}

/// Instantaneous per-tab resource telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TabTelemetrySample {
    pub tab_id: u64,
    pub cpu_percent: f64,
    pub ram_mb: f64,
    pub is_active: bool,
    pub timestamp_unix: u64,
}

/// Exponential Moving Average (EMA) state tracked per tab.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TabEmaMetrics {
    pub tab_id: u64,
    pub ema_cpu_percent: f64,
    pub ema_ram_mb: f64,
    pub peak_cpu_percent: f64,
    pub peak_ram_mb: f64,
    pub is_active: bool,
    pub sample_count: u64,
    pub consecutive_anomaly_ticks: u32,
    pub last_updated_unix: u64,
}

/// Aggregated health report and recommended optimization actions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthReport {
    pub status: HealthStatus,
    pub total_ema_cpu_percent: f64,
    pub total_ema_ram_mb: f64,
    pub anomalous_tabs: Vec<u64>,
    pub recommended_actions: Vec<OptimizationAction>,
}

/// Detects runaway scripts, memory leaks, and sustained CPU/RAM pressure using per-tab EMA
/// smoothing and recommends non-destructive optimization actions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceHealthDetector {
    ema_alpha: f64,
    tab_cpu_warning_pct: f64,
    tab_cpu_critical_pct: f64,
    tab_ram_warning_mb: f64,
    tab_ram_critical_mb: f64,
    total_ram_warning_mb: f64,
    total_ram_critical_mb: f64,
    #[serde(default = "default_max_tracked_tabs")]
    max_tracked_tabs: usize,
    tabs: BTreeMap<u64, TabEmaMetrics>,
    #[serde(skip)]
    inactive_order: BTreeSet<(u64, u64)>,
    #[serde(skip)]
    active_order: BTreeSet<(u64, u64)>,
}

impl Default for PerformanceHealthDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl PerformanceHealthDetector {
    pub fn new() -> Self {
        Self::with_max_tracked_tabs(MAX_TRACKED_TABS)
    }

    /// Creates a health detector with an explicit cap on tracked tab entries (`0` disables tracking).
    pub fn with_max_tracked_tabs(max_tracked_tabs: usize) -> Self {
        Self {
            ema_alpha: 0.35,
            tab_cpu_warning_pct: 45.0,
            tab_cpu_critical_pct: 80.0,
            tab_ram_warning_mb: 512.0,
            tab_ram_critical_mb: 1024.0,
            total_ram_warning_mb: 4096.0,
            total_ram_critical_mb: 6144.0,
            max_tracked_tabs,
            tabs: BTreeMap::new(),
            inactive_order: BTreeSet::new(),
            active_order: BTreeSet::new(),
        }
    }

    pub fn max_tracked_tabs(&self) -> usize {
        self.max_tracked_tabs
    }

    pub fn tracked_tab_count(&self) -> usize {
        self.tabs.len()
    }

    pub fn all_tab_metrics(&self) -> impl Iterator<Item = &TabEmaMetrics> {
        self.tabs.values()
    }

    pub fn set_ema_alpha(&mut self, alpha: f64) {
        if alpha.is_finite() {
            self.ema_alpha = alpha.clamp(0.05, 0.95);
        }
    }

    fn effective_alpha(&self) -> f64 {
        if self.ema_alpha.is_finite() {
            self.ema_alpha.clamp(0.05, 0.95)
        } else {
            0.35
        }
    }

    fn ensure_order_indices(&mut self) {
        if self.inactive_order.len().saturating_add(self.active_order.len()) != self.tabs.len() {
            self.inactive_order.clear();
            self.active_order.clear();
            for m in self.tabs.values() {
                let key = (m.last_updated_unix, m.tab_id);
                if m.is_active {
                    self.active_order.insert(key);
                } else {
                    self.inactive_order.insert(key);
                }
            }
        }
    }

    fn evict_oldest_tab_if_full(&mut self) {
        if self.max_tracked_tabs == 0 {
            self.tabs.clear();
            self.inactive_order.clear();
            self.active_order.clear();
            return;
        }
        self.ensure_order_indices();
        while self.tabs.len() >= self.max_tracked_tabs {
            // Prefer evicting the stalest background tab; fall back to stalest overall tab.
            let Some((_, victim_id)) = self
                .inactive_order
                .pop_first()
                .or_else(|| self.active_order.pop_first())
            else {
                break;
            };
            self.tabs.remove(&victim_id);
        }
    }

    pub fn record_tab_sample(&mut self, sample: TabTelemetrySample) {
        if self.max_tracked_tabs == 0 {
            return;
        }
        self.ensure_order_indices();
        let cpu = if sample.cpu_percent.is_finite() {
            sample.cpu_percent.clamp(0.0, 100_000.0)
        } else {
            0.0
        };
        let ram = if sample.ram_mb.is_finite() {
            sample.ram_mb.clamp(0.0, 16_777_216.0)
        } else {
            0.0
        };

        let old_meta = self
            .tabs
            .get(&sample.tab_id)
            .map(|m| (m.last_updated_unix, m.is_active));
        if old_meta.is_none() {
            self.evict_oldest_tab_if_full();
        }

        let alpha = self.effective_alpha();
        let entry = self
            .tabs
            .entry(sample.tab_id)
            .or_insert_with(|| TabEmaMetrics {
                tab_id: sample.tab_id,
                ema_cpu_percent: cpu,
                ema_ram_mb: ram,
                peak_cpu_percent: cpu,
                peak_ram_mb: ram,
                is_active: sample.is_active,
                sample_count: 0,
                consecutive_anomaly_ticks: 0,
                last_updated_unix: sample.timestamp_unix,
            });

        if entry.sample_count > 0
            && entry.ema_cpu_percent.is_finite()
            && entry.ema_ram_mb.is_finite()
        {
            entry.ema_cpu_percent = alpha * cpu + (1.0 - alpha) * entry.ema_cpu_percent;
            entry.ema_ram_mb = alpha * ram + (1.0 - alpha) * entry.ema_ram_mb;
        } else {
            entry.ema_cpu_percent = cpu;
            entry.ema_ram_mb = ram;
        }
        entry.peak_cpu_percent = if entry.peak_cpu_percent.is_finite() {
            entry.peak_cpu_percent.max(cpu)
        } else {
            cpu
        };
        entry.peak_ram_mb = if entry.peak_ram_mb.is_finite() {
            entry.peak_ram_mb.max(ram)
        } else {
            ram
        };
        entry.is_active = sample.is_active;
        entry.sample_count = entry.sample_count.saturating_add(1);
        entry.last_updated_unix = sample.timestamp_unix;

        let is_anomalous = entry.ema_cpu_percent >= self.tab_cpu_warning_pct
            || entry.ema_ram_mb >= self.tab_ram_warning_mb;
        if is_anomalous {
            entry.consecutive_anomaly_ticks = entry.consecutive_anomaly_ticks.saturating_add(1);
        } else {
            entry.consecutive_anomaly_ticks = 0;
        }
        let new_key = (entry.last_updated_unix, entry.tab_id);
        match old_meta {
            Some((old_ts, old_active)) => {
                let old_key = (old_ts, sample.tab_id);
                if old_key != new_key || old_active != sample.is_active {
                    if old_active {
                        self.active_order.remove(&old_key);
                    } else {
                        self.inactive_order.remove(&old_key);
                    }
                    if sample.is_active {
                        self.active_order.insert(new_key);
                    } else {
                        self.inactive_order.insert(new_key);
                    }
                }
            }
            None => {
                if sample.is_active {
                    self.active_order.insert(new_key);
                } else {
                    self.inactive_order.insert(new_key);
                }
            }
        }
    }

    /// Removes tab EMA entries whose `last_updated_unix` is strictly older than `cutoff_unix`.
    pub fn prune_stale_tabs(&mut self, cutoff_unix: u64) -> usize {
        let before = self.tabs.len();
        let inactive_order = &mut self.inactive_order;
        let active_order = &mut self.active_order;
        self.tabs.retain(|_, m| {
            if m.last_updated_unix >= cutoff_unix {
                true
            } else {
                let key = (m.last_updated_unix, m.tab_id);
                if m.is_active {
                    active_order.remove(&key);
                } else {
                    inactive_order.remove(&key);
                }
                false
            }
        });
        before - self.tabs.len()
    }

    pub fn remove_tab(&mut self, tab_id: u64) -> Option<TabEmaMetrics> {
        let removed = self.tabs.remove(&tab_id)?;
        let key = (removed.last_updated_unix, removed.tab_id);
        if removed.is_active {
            self.active_order.remove(&key);
        } else {
            self.inactive_order.remove(&key);
        }
        Some(removed)
    }

    pub fn tab_metrics(&self, tab_id: u64) -> Option<&TabEmaMetrics> {
        self.tabs.get(&tab_id)
    }

    pub fn evaluate_health(&self) -> HealthReport {
        let mut status = HealthStatus::Healthy;
        let mut total_cpu = 0.0;
        let mut total_ram = 0.0;
        let mut anomalous_tabs = Vec::new();
        let mut actions = Vec::new();

        for metrics in self.tabs.values() {
            let ema_cpu = if metrics.ema_cpu_percent.is_finite() {
                metrics.ema_cpu_percent.max(0.0)
            } else {
                0.0
            };
            let ema_ram = if metrics.ema_ram_mb.is_finite() {
                metrics.ema_ram_mb.max(0.0)
            } else {
                0.0
            };
            total_cpu += ema_cpu;
            total_ram += ema_ram;

            let cpu_crit = ema_cpu >= self.tab_cpu_critical_pct;
            let cpu_warn = ema_cpu >= self.tab_cpu_warning_pct;
            let ram_crit = ema_ram >= self.tab_ram_critical_mb;
            let ram_warn = ema_ram >= self.tab_ram_warning_mb;

            if cpu_crit || ram_crit {
                status = HealthStatus::Critical;
                anomalous_tabs.push(metrics.tab_id);
                if !metrics.is_active && ram_crit {
                    actions.push(OptimizationAction::DiscardHighMemoryTab {
                        tab_id: metrics.tab_id,
                        ema_ram_mb: ema_ram,
                    });
                } else if !metrics.is_active && cpu_crit {
                    actions.push(OptimizationAction::FreezeBackgroundTab {
                        tab_id: metrics.tab_id,
                        ema_cpu_percent: ema_cpu,
                        ema_ram_mb: ema_ram,
                    });
                } else {
                    actions.push(OptimizationAction::ThrottleTabTimers {
                        tab_id: metrics.tab_id,
                        reason: format!(
                            "Sustained foreground pressure (CPU {:.1}%, RAM {:.0} MiB)",
                            ema_cpu, ema_ram
                        ),
                    });
                }
            } else if (cpu_warn || ram_warn) && metrics.consecutive_anomaly_ticks >= 2 {
                if status < HealthStatus::Warning {
                    status = HealthStatus::Warning;
                }
                anomalous_tabs.push(metrics.tab_id);
                if !metrics.is_active {
                    actions.push(OptimizationAction::FreezeBackgroundTab {
                        tab_id: metrics.tab_id,
                        ema_cpu_percent: ema_cpu,
                        ema_ram_mb: ema_ram,
                    });
                } else {
                    actions.push(OptimizationAction::ThrottleTabTimers {
                        tab_id: metrics.tab_id,
                        reason: format!(
                            "Elevated CPU/RAM EMA (CPU {:.1}%, RAM {:.0} MiB)",
                            ema_cpu, ema_ram
                        ),
                    });
                }
            }
        }

        if !total_cpu.is_finite() {
            total_cpu = f64::MAX;
        }
        if !total_ram.is_finite() {
            total_ram = f64::MAX;
        }

        let mut shaders_downgraded = false;
        if total_ram >= self.total_ram_critical_mb {
            status = HealthStatus::Critical;
            actions.push(OptimizationAction::PurgeAssetCache {
                target_reclaim_mb: 256,
            });
            actions.push(OptimizationAction::DowngradeShaders {
                reason: format!("Total browser RAM {:.0} MiB exceeds critical limit", total_ram),
            });
            shaders_downgraded = true;
        } else if total_ram >= self.total_ram_warning_mb {
            if status < HealthStatus::Warning {
                status = HealthStatus::Warning;
            }
            actions.push(OptimizationAction::PurgeAssetCache {
                target_reclaim_mb: 128,
            });
        }

        if total_cpu >= 180.0 {
            if status < HealthStatus::Warning {
                status = HealthStatus::Warning;
            }
            if !shaders_downgraded {
                actions.push(OptimizationAction::DowngradeShaders {
                    reason: format!("High aggregate CPU EMA ({:.1}%)", total_cpu),
                });
            }
        }

        HealthReport {
            status,
            total_ema_cpu_percent: total_cpu,
            total_ema_ram_mb: total_ram,
            anomalous_tabs,
            recommended_actions: actions,
        }
    }
}

impl MemoryPressureReactor for PerformanceHealthDetector {
    fn on_memory_pressure(
        &mut self,
        level: MemoryPressureLevel,
        mode: AdaptiveMemoryMode,
    ) -> MemoryPressureReaction {
        if !mode.should_evict(level) || level != MemoryPressureLevel::Critical {
            return MemoryPressureReaction::default();
        }
        // Under critical OS memory pressure, shed inactive non-anomalous telemetry history
        // beyond a compact active working set (64 entries).
        let keep_limit = 64usize.min(self.max_tracked_tabs);
        if self.tabs.len() <= keep_limit {
            return MemoryPressureReaction::default();
        }
        let mut candidates: Vec<(u64, u64)> = self
            .tabs
            .values()
            .filter(|m| !m.is_active && m.consecutive_anomaly_ticks == 0)
            .map(|m| (m.last_updated_unix, m.tab_id))
            .collect();
        candidates.sort_unstable();
        let to_evict = self.tabs.len().saturating_sub(keep_limit);
        let mut evicted = 0usize;
        for (_, tab_id) in candidates.into_iter().take(to_evict) {
            if let Some(removed) = self.tabs.remove(&tab_id) {
                let key = (removed.last_updated_unix, removed.tab_id);
                if removed.is_active {
                    self.active_order.remove(&key);
                } else {
                    self.inactive_order.remove(&key);
                }
                evicted += 1;
            }
        }
        MemoryPressureReaction {
            reclaimed_bytes: (evicted * std::mem::size_of::<TabEmaMetrics>()) as u64,
            evicted_items: evicted,
        }
    }
}

impl SubsystemDiagnostics for PerformanceHealthDetector {
    fn subsystem_name(&self) -> &'static str {
        "performance_health_detector"
    }

    fn health_snapshot(&self) -> SubsystemHealthSnapshot {
        let report = self.evaluate_health();
        let mut metrics = BTreeMap::new();
        metrics.insert("total_ema_cpu_percent".into(), report.total_ema_cpu_percent);
        metrics.insert("total_ema_ram_mb".into(), report.total_ema_ram_mb);
        metrics.insert("anomalous_tab_count".into(), report.anomalous_tabs.len() as f64);
        metrics.insert(
            "recommended_action_count".into(),
            report.recommended_actions.len() as f64,
        );
        SubsystemHealthSnapshot {
            subsystem: self.subsystem_name().into(),
            status: report.status,
            item_count: self.tabs.len(),
            memory_bytes: Some(self.tabs.len().saturating_mul(std::mem::size_of::<TabEmaMetrics>())),
            metrics,
        }
    }
}

/// Summary snapshot of a local offline logarithmic histogram.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistogramSummary {
    pub name: String,
    pub count: u64,
    pub min: Option<u64>,
    pub max: Option<u64>,
    pub mean: Option<f64>,
    pub p50: Option<u64>,
    pub p95: Option<u64>,
    pub p99: Option<u64>,
}

/// Constant-memory logarithmic-bucket histogram with exact resolution for 0..=15
/// and 4 sub-buckets per power-of-two octave up to 2^40 (~1 trillion).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogHistogram {
    upper_bounds: Vec<u64>,
    counts: Vec<u64>,
    total_count: u64,
    sum: u128,
    min_val: u64,
    max_val: u64,
}

impl Default for LogHistogram {
    fn default() -> Self {
        Self::new()
    }
}

const LOG_HISTOGRAM_BUCKETS: usize = 161;

const fn build_default_upper_bounds() -> [u64; LOG_HISTOGRAM_BUCKETS] {
    let mut bounds = [0u64; LOG_HISTOGRAM_BUCKETS];
    let mut i = 0usize;
    while i < 16 {
        bounds[i] = i as u64;
        i += 1;
    }
    let mut exp = 4u32;
    while exp < 40 {
        let base = 1u64 << exp;
        let step = base / 4;
        let mut q = 1u64;
        while q <= 4 {
            bounds[i] = base + step * q - 1;
            i += 1;
            q += 1;
        }
        exp += 1;
    }
    bounds[LOG_HISTOGRAM_BUCKETS - 1] = u64::MAX;
    bounds
}

static DEFAULT_UPPER_BOUNDS: [u64; LOG_HISTOGRAM_BUCKETS] = build_default_upper_bounds();

impl LogHistogram {
    pub fn new() -> Self {
        Self {
            upper_bounds: DEFAULT_UPPER_BOUNDS.to_vec(),
            counts: vec![0u64; LOG_HISTOGRAM_BUCKETS],
            total_count: 0,
            sum: 0,
            min_val: u64::MAX,
            max_val: 0,
        }
    }

    /// Computes the exact logarithmic bucket index in O(1) via `leading_zeros()`,
    /// matching `self.upper_bounds.binary_search(&value)` across all `u64` values.
    #[inline]
    fn bucket_index(value: u64) -> usize {
        if value <= 15 {
            value as usize
        } else if value < (1u64 << 40) {
            let exp = 63 - value.leading_zeros();
            let sub = (value >> (exp - 2)) & 0x03;
            16 + ((exp - 4) as usize) * 4 + (sub as usize)
        } else {
            160
        }
    }

    pub fn record(&mut self, value: u64) {
        if self.counts.is_empty() {
            return;
        }
        let idx = Self::bucket_index(value).min(self.counts.len() - 1);
        self.counts[idx] = self.counts[idx].saturating_add(1);
        self.total_count = self.total_count.saturating_add(1);
        self.sum = self.sum.saturating_add(u128::from(value));
        if value < self.min_val {
            self.min_val = value;
        }
        if value > self.max_val {
            self.max_val = value;
        }
    }

    pub fn count(&self) -> u64 {
        self.total_count
    }

    pub fn min(&self) -> Option<u64> {
        (self.total_count > 0).then_some(self.min_val)
    }

    pub fn max(&self) -> Option<u64> {
        (self.total_count > 0).then_some(self.max_val)
    }

    pub fn mean(&self) -> Option<f64> {
        if self.total_count == 0 {
            None
        } else {
            Some(self.sum as f64 / self.total_count as f64)
        }
    }

    /// Computes approximate quantile `p` (`0.0..=1.0`, e.g. `0.50`, `0.95`, `0.99`),
    /// clamped within `[min, max]`.
    pub fn percentile(&self, p: f64) -> Option<u64> {
        if self.total_count == 0 || p.is_nan() {
            return None;
        }
        let (lo, hi) = if self.min_val <= self.max_val {
            (self.min_val, self.max_val)
        } else {
            (self.max_val, self.min_val)
        };
        let clamped_p = p.clamp(0.0, 1.0);
        let rank = ((clamped_p * self.total_count as f64).ceil() as u64).clamp(1, self.total_count);
        let mut cumulative = 0u64;
        for (idx, &c) in self.counts.iter().enumerate() {
            cumulative = cumulative.saturating_add(c);
            if cumulative >= rank {
                let bound = self.upper_bounds.get(idx).copied().unwrap_or(hi);
                return Some(bound.clamp(lo, hi));
            }
        }
        Some(hi)
    }

    /// Computes `(p50, p95, p99)` in a single pass over the histogram buckets,
    /// matching `(self.p50()?, self.p95()?, self.p99()?)`.
    pub fn quantiles_p50_p95_p99(&self) -> Option<(u64, u64, u64)> {
        if self.total_count == 0 {
            return None;
        }
        let (lo, hi) = if self.min_val <= self.max_val {
            (self.min_val, self.max_val)
        } else {
            (self.max_val, self.min_val)
        };
        let n = self.total_count as f64;
        let r50 = ((0.50 * n).ceil() as u64).clamp(1, self.total_count);
        let r95 = ((0.95 * n).ceil() as u64).clamp(1, self.total_count);
        let r99 = ((0.99 * n).ceil() as u64).clamp(1, self.total_count);

        let mut p50 = None;
        let mut p95 = None;
        let mut p99 = None;
        let mut cumulative = 0u64;

        for (idx, &c) in self.counts.iter().enumerate() {
            if c == 0 {
                continue;
            }
            cumulative = cumulative.saturating_add(c);
            let clamped = self
                .upper_bounds
                .get(idx)
                .copied()
                .unwrap_or(hi)
                .clamp(lo, hi);
            if p50.is_none() && cumulative >= r50 {
                p50 = Some(clamped);
            }
            if p95.is_none() && cumulative >= r95 {
                p95 = Some(clamped);
            }
            if cumulative >= r99 {
                p99 = Some(clamped);
                break;
            }
        }

        Some((p50.unwrap_or(hi), p95.unwrap_or(hi), p99.unwrap_or(hi)))
    }

    pub fn p50(&self) -> Option<u64> {
        self.percentile(0.50)
    }

    pub fn p95(&self) -> Option<u64> {
        self.percentile(0.95)
    }

    pub fn p99(&self) -> Option<u64> {
        self.percentile(0.99)
    }

    pub fn reset(&mut self) {
        self.counts.fill(0);
        self.total_count = 0;
        self.sum = 0;
        self.min_val = u64::MAX;
        self.max_val = 0;
    }
}

/// 100% offline registry of local performance histograms (frame time, DNS RTT, cache latency, etc.).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalHistogramRegistry {
    #[serde(default = "default_max_histogram_metrics")]
    max_metrics: usize,
    histograms: BTreeMap<String, LogHistogram>,
}

impl Default for LocalHistogramRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalHistogramRegistry {
    pub fn new() -> Self {
        Self::with_max_metrics(MAX_HISTOGRAM_METRICS)
    }

    /// Creates a registry bounded to at most `max_metrics` distinct series (`0` drops all new metrics).
    pub fn with_max_metrics(max_metrics: usize) -> Self {
        Self {
            max_metrics,
            histograms: BTreeMap::new(),
        }
    }

    pub fn max_metrics(&self) -> usize {
        self.max_metrics
    }

    pub fn len(&self) -> usize {
        self.histograms.len()
    }

    pub fn is_empty(&self) -> bool {
        self.histograms.is_empty()
    }

    pub fn record(&mut self, metric_name: &str, value: u64) {
        if metric_name.is_empty() || metric_name.len() > MAX_METRIC_NAME_BYTES {
            return;
        }
        if let Some(hist) = self.histograms.get_mut(metric_name) {
            hist.record(value);
        } else if self.histograms.len() < self.max_metrics {
            let mut hist = LogHistogram::new();
            hist.record(value);
            self.histograms.insert(metric_name.to_string(), hist);
        }
    }

    /// Returns `(p50, p95, p99)` for `metric_name` if at least one sample was recorded.
    pub fn percentiles(&self, metric_name: &str) -> Option<(u64, u64, u64)> {
        self.histograms.get(metric_name)?.quantiles_p50_p95_p99()
    }

    pub fn summary(&self, metric_name: &str) -> Option<HistogramSummary> {
        let h = self.histograms.get(metric_name)?;
        Some(Self::summarize_entry(metric_name, h))
    }

    fn summarize_entry(name: &str, h: &LogHistogram) -> HistogramSummary {
        let (p50, p95, p99) = match h.quantiles_p50_p95_p99() {
            Some((a, b, c)) => (Some(a), Some(b), Some(c)),
            None => (None, None, None),
        };
        HistogramSummary {
            name: name.to_string(),
            count: h.count(),
            min: h.min(),
            max: h.max(),
            mean: h.mean(),
            p50,
            p95,
            p99,
        }
    }

    /// Returns summary snapshots for all registered histograms in deterministic key order.
    pub fn summaries(&self) -> Vec<HistogramSummary> {
        self.histograms
            .iter()
            .map(|(name, hist)| Self::summarize_entry(name, hist))
            .collect()
    }

    pub fn metric_names(&self) -> Vec<String> {
        self.histograms.keys().cloned().collect()
    }

    pub fn clear(&mut self) {
        self.histograms.clear();
    }
}

impl SubsystemDiagnostics for LocalHistogramRegistry {
    fn subsystem_name(&self) -> &'static str {
        "local_histogram_registry"
    }

    fn health_snapshot(&self) -> SubsystemHealthSnapshot {
        let total_samples: u64 = self
            .histograms
            .values()
            .fold(0u64, |acc, h| acc.saturating_add(h.count()));
        let mut metrics = BTreeMap::new();
        metrics.insert("series_count".into(), self.histograms.len() as f64);
        metrics.insert("max_metrics".into(), self.max_metrics as f64);
        metrics.insert("total_samples".into(), total_samples as f64);
        let status = if self.max_metrics > 0 && self.histograms.len() >= self.max_metrics {
            HealthStatus::Warning
        } else {
            HealthStatus::Healthy
        };
        SubsystemHealthSnapshot {
            subsystem: self.subsystem_name().into(),
            status,
            item_count: self.histograms.len(),
            memory_bytes: Some(
                self.histograms
                    .len()
                    .saturating_mul(LOG_HISTOGRAM_BUCKETS * 2 * std::mem::size_of::<u64>()),
            ),
            metrics,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_health_detector_ema_anomalies_and_offline_log_histograms() {
        let mut detector = PerformanceHealthDetector::new();

        // Healthy tab
        detector.record_tab_sample(TabTelemetrySample {
            tab_id: 1,
            cpu_percent: 4.0,
            ram_mb: 120.0,
            is_active: true,
            timestamp_unix: 100,
        });
        assert_eq!(detector.evaluate_health().status, HealthStatus::Healthy);

        // Runaway background tab with sustained CPU/RAM leak
        for tick in 0..4 {
            detector.record_tab_sample(TabTelemetrySample {
                tab_id: 2,
                cpu_percent: 95.0,
                ram_mb: 1400.0,
                is_active: false,
                timestamp_unix: 101 + tick,
            });
        }
        let report = detector.evaluate_health();
        assert_eq!(report.status, HealthStatus::Critical);
        assert!(report.anomalous_tabs.contains(&2));
        assert!(report
            .recommended_actions
            .iter()
            .any(|a| matches!(a, OptimizationAction::DiscardHighMemoryTab { tab_id: 2, .. })));

        // Local logarithmic histogram registry p50 / p95 / p99
        let mut reg = LocalHistogramRegistry::new();
        for v in 1u64..=100 {
            reg.record("dns_lookup_ms", v);
        }
        let (p50, p95, p99) = reg.percentiles("dns_lookup_ms").expect("percentiles");
        assert!((45..=65).contains(&p50), "p50={}", p50);
        assert!((90..=100).contains(&p95), "p95={}", p95);
        assert!((95..=100).contains(&p99), "p99={}", p99);
        let summary = reg.summary("dns_lookup_ms").unwrap();
        assert_eq!(summary.count, 100);
        assert_eq!(summary.min, Some(1));
        assert_eq!(summary.max, Some(100));
    }

    #[test]
    fn test_log_histogram_bucket_index_exhaustive_parity_with_binary_search() {
        let hist = LogHistogram::new();
        assert_eq!(hist.upper_bounds.len(), 161);

        let check = |value: u64| {
            let expected = match hist.upper_bounds.binary_search(&value) {
                Ok(i) | Err(i) => i.min(hist.counts.len() - 1),
            };
            let actual = LogHistogram::bucket_index(value);
            assert_eq!(
                actual, expected,
                "bucket_index({}) = {}, binary_search = {}",
                value, actual, expected
            );
        };

        // Exhaustive check over 0..=2048
        for v in 0u64..=2048 {
            check(v);
        }

        // Every bucket upper_bound and immediate neighbors across all 161 buckets
        for &bound in &hist.upper_bounds {
            check(bound.saturating_sub(1));
            check(bound);
            check(bound.saturating_add(1));
        }

        // Extreme boundaries: 0, 2^40 - 1, 2^40, 2^40 + 1, 2^55, u64::MAX - 1, u64::MAX
        for v in [
            0u64,
            15,
            16,
            (1u64 << 40) - 1,
            1u64 << 40,
            (1u64 << 40) + 1,
            1u64 << 55,
            u64::MAX - 1,
            u64::MAX,
        ] {
            check(v);
        }
    }

    #[test]
    fn test_log_histogram_quantiles_p50_p95_p99_single_pass_parity() {
        // 1. Empty histogram returns None
        let empty = LogHistogram::new();
        assert_eq!(empty.quantiles_p50_p95_p99(), None);

        // 2. Single-sample histogram
        let mut single = LogHistogram::new();
        single.record(42);
        assert_eq!(
            single.quantiles_p50_p95_p99(),
            Some((
                single.p50().unwrap(),
                single.p95().unwrap(),
                single.p99().unwrap()
            ))
        );
        assert_eq!(single.quantiles_p50_p95_p99(), Some((42, 42, 42)));

        // 3. Wide-range skewed distribution including 0 and u64::MAX
        let mut reg = LocalHistogramRegistry::new();
        let samples = [
            0u64,
            1,
            2,
            5,
            15,
            16,
            19,
            20,
            31,
            32,
            100,
            250,
            1_000,
            10_000,
            1_000_000,
            1u64 << 39,
            1u64 << 40,
            u64::MAX,
        ];
        for (i, &v) in samples.iter().enumerate() {
            for _ in 0..=(i % 5) {
                reg.record("frame_time_us", v);
            }
        }
        let h = reg.histograms.get("frame_time_us").unwrap();
        let expected = (h.p50().unwrap(), h.p95().unwrap(), h.p99().unwrap());
        assert_eq!(h.quantiles_p50_p95_p99(), Some(expected));
        assert_eq!(reg.percentiles("frame_time_us"), Some(expected));

        let summary = reg.summary("frame_time_us").unwrap();
        assert_eq!(summary.p50, Some(expected.0));
        assert_eq!(summary.p95, Some(expected.1));
        assert_eq!(summary.p99, Some(expected.2));
        assert_eq!(summary.min, Some(0));
        assert_eq!(summary.max, Some(u64::MAX));
    }

    #[test]
    fn test_zone01_log_histogram_nan_percentile_and_malformed_deserialize_no_panic() {
        let mut h = LogHistogram::new();
        h.record(50);
        assert_eq!(h.percentile(f64::NAN), None);
        assert_eq!(h.percentile(f64::NEG_INFINITY), Some(50));
        assert_eq!(h.percentile(f64::INFINITY), Some(50));

        // Malformed deserialized LogHistogram with empty counts/upper_bounds & inverted min/max
        let malformed_json = r#"{
            "upper_bounds": [],
            "counts": [],
            "total_count": 5,
            "sum": 100,
            "min_val": 500,
            "max_val": 10
        }"#;
        let mut bad: LogHistogram = serde_json::from_str(malformed_json).unwrap();
        bad.record(42); // must not underflow/panic
        assert_eq!(bad.percentile(0.5), Some(500));
        assert_eq!(bad.quantiles_p50_p95_p99(), Some((500, 500, 500)));

        // Mismatched lengths (counts longer than upper_bounds) must not OOB panic
        let mismatch_json = r#"{
            "upper_bounds": [10],
            "counts": [0, 3],
            "total_count": 3,
            "sum": 60,
            "min_val": 15,
            "max_val": 25
        }"#;
        let mismatch: LogHistogram = serde_json::from_str(mismatch_json).unwrap();
        assert_eq!(mismatch.percentile(0.5), Some(25));
        assert_eq!(mismatch.quantiles_p50_p95_p99(), Some((25, 25, 25)));
    }

    #[test]
    fn test_bounded_health_detector_histogram_cap_zero_capacity_and_diagnostics() {
        // 1. Capacity 0 drops everything cleanly without panic
        let mut zero_det = PerformanceHealthDetector::with_max_tracked_tabs(0);
        zero_det.record_tab_sample(TabTelemetrySample {
            tab_id: 1,
            cpu_percent: 50.0,
            ram_mb: 256.0,
            is_active: true,
            timestamp_unix: 10,
        });
        assert_eq!(zero_det.tracked_tab_count(), 0);
        assert_eq!(zero_det.evaluate_health().status, HealthStatus::Healthy);

        let mut zero_reg = LocalHistogramRegistry::with_max_metrics(0);
        zero_reg.record("frame_us", 5_000);
        assert!(zero_reg.is_empty());

        // 2. Bounded detector evicts stalest inactive tab first and deduplicates DowngradeShaders
        let mut det = PerformanceHealthDetector::with_max_tracked_tabs(2);
        det.record_tab_sample(TabTelemetrySample {
            tab_id: 1,
            cpu_percent: 10.0,
            ram_mb: 100.0,
            is_active: true,
            timestamp_unix: 10,
        });
        det.record_tab_sample(TabTelemetrySample {
            tab_id: 2,
            cpu_percent: 10.0,
            ram_mb: 100.0,
            is_active: false,
            timestamp_unix: 20,
        });
        det.record_tab_sample(TabTelemetrySample {
            tab_id: 3,
            cpu_percent: 200.0,
            ram_mb: 7_000.0,
            is_active: false,
            timestamp_unix: 30,
        });
        assert_eq!(det.tracked_tab_count(), 2);
        assert!(det.tab_metrics(1).is_some(), "active tab preserved");
        assert!(det.tab_metrics(2).is_none(), "stalest inactive tab evicted");
        assert!(det.tab_metrics(3).is_some());

        let rep = det.evaluate_health();
        let downgrade_count = rep
            .recommended_actions
            .iter()
            .filter(|a| matches!(a, OptimizationAction::DowngradeShaders { .. }))
            .count();
        assert_eq!(downgrade_count, 1, "DowngradeShaders must be deduplicated");
        assert_eq!(det.prune_stale_tabs(25), 1);

        // 3. Bounded histogram registry enforces metric cap while allowing existing keys
        let mut reg = LocalHistogramRegistry::with_max_metrics(2);
        reg.record("m1", 10);
        reg.record("m2", 20);
        reg.record("m3", 30); // dropped at cap
        reg.record("m1", 15); // existing series still recorded
        assert_eq!(reg.len(), 2);
        assert_eq!(reg.summary("m1").unwrap().count, 2);
        assert!(reg.summary("m3").is_none());
        assert_eq!(reg.summaries().len(), 2);

        let snap = reg.health_snapshot();
        assert_eq!(snap.subsystem, "local_histogram_registry");
        assert_eq!(snap.status, HealthStatus::Warning);
    }
}
