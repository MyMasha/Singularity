//! Aggressive Tab Suspension & Freezing Engine in Rust with Sub-Millisecond State Restoration,
//! Fine-Grained Tab Protection Bitflags, Per-Domain Sleep Policies, and Recursive Split Layout Tree.

use crate::blocker::registrable_suffix;
use crate::net_util::{host_is_or_subdomain, normalize_host_cow, to_ascii_lowercase_cow};
use crate::power::{PowerAdaptationDecision, PowerPolicyReactor};
use crate::telemetry::{HealthStatus, SubsystemDiagnostics, SubsystemHealthSnapshot};
use serde::{Deserialize, Serialize};
use singularity_chromium_ffi::{CBrowserViewHandle, ChromiumEngineBridge};
use std::collections::{BTreeMap, HashMap};
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, Not};

/// Pure-Rust `u32` bitflags protecting sensitive or active tabs from automatic freezing/discarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub struct TabProtectionFlags(u32);

impl TabProtectionFlags {
    pub const NONE: Self = Self(0);
    pub const AUDIO_ACTIVE: Self = Self(1 << 0);
    pub const WEBRTC_MEDIA: Self = Self(1 << 1);
    pub const DIRTY_FORM: Self = Self(1 << 2);
    pub const ACTIVE_DOWNLOAD: Self = Self(1 << 3);
    pub const REALTIME_SOCKET: Self = Self(1 << 4);
    pub const PINNED: Self = Self(1 << 5);
    pub const PIP_VIDEO: Self = Self(1 << 6);
    pub const USER_WHITELIST: Self = Self(1 << 7);
    pub const DRM_ACTIVE: Self = Self(1 << 8);

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn is_protected(self) -> bool {
        self.0 != 0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }

    pub fn set(&mut self, other: Self, value: bool) {
        if value {
            self.insert(other);
        } else {
            self.remove(other);
        }
    }
}

impl BitOr for TabProtectionFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for TabProtectionFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for TabProtectionFlags {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for TabProtectionFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl Not for TabProtectionFlags {
    type Output = Self;
    fn not(self) -> Self::Output {
        Self(!self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TabLifecycleState {
    ActiveForeground,
    BackgroundWarm { idle_seconds: u64 },
    /// Soft freeze (Stage 1): JS timers/rendering suspended at 0% CPU while retaining RAM state.
    FrozenZeroCpu {
        frozen_since_unix: u64,
        rss_bytes: u64,
    },
    /// Hard discard (Stage 2): renderer discarded with compact snapshot and RAM reclaimed.
    SuspendedFrozen {
        compressed_snapshot_bytes: Vec<u8>,
        reclaimed_ram_mb: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserTab {
    pub tab_id: u64,
    pub title: String,
    pub url: String,
    pub first_party_etld: String,
    pub scroll_position_y_px: f64,
    pub playing_audio: bool,
    pub pinned: bool,
    pub mullvad_isolated_relay: Option<String>,
    pub lifecycle: TabLifecycleState,
    pub view_handle_id: u64,
}

/// Domain-scoped policy controlling which hosts never sleep or enter accelerated sleep.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabSleepDomainPolicy {
    pub never_sleep_rules: Vec<String>,
    pub fast_sleep_rules: Vec<String>,
}

/// Classification of a host against [`TabSleepDomainPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DomainSleepClass {
    Normal,
    NeverSleep,
    FastSleep,
}

impl TabSleepDomainPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_never_sleep_rule(&mut self, rule: impl Into<String>) {
        let r = rule.into().trim().to_ascii_lowercase();
        if !r.is_empty() && !self.never_sleep_rules.contains(&r) {
            self.never_sleep_rules.push(r);
        }
    }

    pub fn remove_never_sleep_rule(&mut self, rule: &str) -> bool {
        let r = rule.trim().to_ascii_lowercase();
        let before = self.never_sleep_rules.len();
        self.never_sleep_rules.retain(|existing| existing != &r);
        self.never_sleep_rules.len() != before
    }

    pub fn add_fast_sleep_rule(&mut self, rule: impl Into<String>) {
        let r = rule.into().trim().to_ascii_lowercase();
        if !r.is_empty() && !self.fast_sleep_rules.contains(&r) {
            self.fast_sleep_rules.push(r);
        }
    }

    pub fn remove_fast_sleep_rule(&mut self, rule: &str) -> bool {
        let r = rule.trim().to_ascii_lowercase();
        let before = self.fast_sleep_rules.len();
        self.fast_sleep_rules.retain(|existing| existing != &r);
        self.fast_sleep_rules.len() != before
    }

    /// Classifies `host` in a single pass (normalizing host and eTLD+1 only once).
    pub fn classify_host(&self, host: &str) -> DomainSleepClass {
        if self.never_sleep_rules.is_empty() && self.fast_sleep_rules.is_empty() {
            return DomainSleepClass::Normal;
        }
        let norm_host = normalize_host_cow(host);
        if norm_host.is_empty() {
            return DomainSleepClass::Normal;
        }
        let host_etld = registrable_suffix(&norm_host);
        if self
            .never_sleep_rules
            .iter()
            .any(|rule| domain_rule_matches(&norm_host, host_etld, rule))
        {
            return DomainSleepClass::NeverSleep;
        }
        if self
            .fast_sleep_rules
            .iter()
            .any(|rule| domain_rule_matches(&norm_host, host_etld, rule))
        {
            return DomainSleepClass::FastSleep;
        }
        DomainSleepClass::Normal
    }

    pub fn should_never_sleep(&self, host: &str) -> bool {
        if self.never_sleep_rules.is_empty() {
            return false;
        }
        let norm_host = normalize_host_cow(host);
        if norm_host.is_empty() {
            return false;
        }
        let host_etld = registrable_suffix(&norm_host);
        self.never_sleep_rules
            .iter()
            .any(|rule| domain_rule_matches(&norm_host, host_etld, rule))
    }

    pub fn should_fast_sleep(&self, host: &str) -> bool {
        if self.fast_sleep_rules.is_empty() {
            return false;
        }
        self.classify_host(host) == DomainSleepClass::FastSleep
    }
}

fn domain_rule_matches(norm_host: &str, host_etld: &str, raw_rule: &str) -> bool {
    let trimmed_raw = raw_rule.trim();
    if let Some(after_star_dot) = trimmed_raw.strip_prefix("*.") {
        if after_star_dot.trim_end_matches('.').is_empty() {
            return false;
        }
    }
    let rule = to_ascii_lowercase_cow(trimmed_raw.trim_end_matches('.'));
    if rule.is_empty() {
        return false;
    }
    if rule == "*" {
        return true;
    }
    if let Some(base) = rule
        .strip_prefix("*.")
        .filter(|b| !b.contains('*') && !b.contains('?'))
    {
        return host_is_or_subdomain(norm_host, base);
    }
    if rule.contains('*') || rule.contains('?') {
        return wildcard_match(&rule, norm_host);
    }
    let clean_rule = normalize_host_cow(&rule);
    if clean_rule.is_empty() {
        return false;
    }
    host_is_or_subdomain(norm_host, &clean_rule) || host_etld == clean_rule.as_ref()
}

fn wildcard_match_slice<T: Copy + PartialEq>(p: &[T], t: &[T], star: T, q: T) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == q || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == star {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == star {
        pi += 1;
    }
    pi == p.len()
}

pub(crate) fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        return wildcard_match_slice(pattern.as_bytes(), text.as_bytes(), b'*', b'?');
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    wildcard_match_slice(&p, &t, '*', '?')
}

/// Orientation of a split container in the workspace tiling tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitOrientation {
    /// Side-by-side split along the X axis (first = left, second = right).
    Horizontal,
    /// Stacked split along the Y axis (first = top, second = bottom).
    Vertical,
}

/// Magnetic snap detents (33%, 50%, 66%) for ergonomic split-pane resizing.
pub const SPLIT_MAGNETIC_DETENTS: [f32; 3] = [1.0 / 3.0, 0.5, 2.0 / 3.0];
pub const SPLIT_MAGNETIC_SNAP_TOLERANCE: f32 = 0.03;

/// Snaps a split ratio to magnetic detents (33%, 50%, 66%) when within tolerance.
pub fn snap_split_ratio(ratio: f32) -> f32 {
    snap_split_ratio_with_tolerance(ratio, SPLIT_MAGNETIC_SNAP_TOLERANCE)
}

pub fn snap_split_ratio_with_tolerance(ratio: f32, tolerance: f32) -> f32 {
    let clamped = if ratio.is_finite() {
        ratio.clamp(0.10, 0.90)
    } else {
        0.5
    };
    let tol = if tolerance.is_finite() {
        tolerance.max(0.0)
    } else {
        0.0
    };
    let mut best: Option<(f32, f32)> = None;
    for detent in SPLIT_MAGNETIC_DETENTS {
        let dist = (clamped - detent).abs();
        if dist <= tol && best.is_none_or(|(_, best_dist)| dist < best_dist) {
            best = Some((detent, dist));
        }
    }
    best.map_or(clamped, |(detent, _)| detent)
}

/// Recursive binary tiling tree supporting arbitrary multi-pane split view layouts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SplitLayoutTree {
    Leaf(u64),
    Split {
        orientation: SplitOrientation,
        ratio: f32,
        first: Box<SplitLayoutTree>,
        second: Box<SplitLayoutTree>,
    },
}

impl SplitLayoutTree {
    pub fn leaf(tab_id: u64) -> Self {
        Self::Leaf(tab_id)
    }

    /// Creates a split node with automatic magnetic snapping (33% / 50% / 66%).
    pub fn split(
        orientation: SplitOrientation,
        ratio: f32,
        first: SplitLayoutTree,
        second: SplitLayoutTree,
    ) -> Self {
        Self::Split {
            orientation,
            ratio: snap_split_ratio(ratio),
            first: Box::new(first),
            second: Box::new(second),
        }
    }

    /// Splits an existing leaf `target_tab_id` into `(target_tab_id, new_tab_id)`.
    /// Rejects duplicate `new_tab_id` values already present anywhere in the tree.
    pub fn split_leaf(
        &mut self,
        target_tab_id: u64,
        new_tab_id: u64,
        orientation: SplitOrientation,
        ratio: f32,
    ) -> bool {
        if target_tab_id == new_tab_id || self.contains_tab(new_tab_id) {
            return false;
        }
        self.split_leaf_unchecked(target_tab_id, new_tab_id, orientation, ratio)
    }

    fn split_leaf_unchecked(
        &mut self,
        target_tab_id: u64,
        new_tab_id: u64,
        orientation: SplitOrientation,
        ratio: f32,
    ) -> bool {
        match self {
            SplitLayoutTree::Leaf(id) if *id == target_tab_id => {
                *self = SplitLayoutTree::split(
                    orientation,
                    ratio,
                    SplitLayoutTree::Leaf(target_tab_id),
                    SplitLayoutTree::Leaf(new_tab_id),
                );
                true
            }
            SplitLayoutTree::Leaf(_) => false,
            SplitLayoutTree::Split { first, second, .. } => {
                first.split_leaf_unchecked(target_tab_id, new_tab_id, orientation, ratio)
                    || second.split_leaf_unchecked(target_tab_id, new_tab_id, orientation, ratio)
            }
        }
    }

    /// Removes `tab_id` from the split tree, collapsing its parent split into the sibling.
    /// Returns `None` if the tree consisted solely of `tab_id`.
    pub fn close_leaf(self, tab_id: u64) -> Option<SplitLayoutTree> {
        match self {
            SplitLayoutTree::Leaf(id) => {
                if id == tab_id {
                    None
                } else {
                    Some(SplitLayoutTree::Leaf(id))
                }
            }
            SplitLayoutTree::Split {
                orientation,
                ratio,
                first,
                second,
            } => {
                let first_rem = first.close_leaf(tab_id);
                let second_rem = second.close_leaf(tab_id);
                match (first_rem, second_rem) {
                    (Some(f), Some(s)) => Some(SplitLayoutTree::Split {
                        orientation,
                        ratio,
                        first: Box::new(f),
                        second: Box::new(s),
                    }),
                    (Some(only), None) | (None, Some(only)) => Some(only),
                    (None, None) => None,
                }
            }
        }
    }

    /// Updates this root split's ratio with magnetic snapping (33% / 50% / 66%).
    pub fn set_ratio_snapped(&mut self, new_ratio: f32) -> Option<f32> {
        if let SplitLayoutTree::Split { ratio, .. } = self {
            *ratio = snap_split_ratio(new_ratio);
            Some(*ratio)
        } else {
            None
        }
    }

    /// Returns all tab IDs hosted as leaves in left-to-right / top-to-bottom traversal order.
    pub fn leaf_tab_ids(&self) -> Vec<u64> {
        let mut out = Vec::with_capacity(4);
        self.collect_leaves(&mut out);
        out
    }

    fn collect_leaves(&self, out: &mut Vec<u64>) {
        match self {
            SplitLayoutTree::Leaf(id) => out.push(*id),
            SplitLayoutTree::Split { first, second, .. } => {
                first.collect_leaves(out);
                second.collect_leaves(out);
            }
        }
    }

    /// Returns total number of leaf panes in the split tree.
    pub fn leaf_count(&self) -> usize {
        match self {
            SplitLayoutTree::Leaf(_) => 1,
            SplitLayoutTree::Split { first, second, .. } => {
                first.leaf_count().saturating_add(second.leaf_count())
            }
        }
    }

    /// Returns `true` if `tab_id` is currently hosted as a leaf in this split tree.
    pub fn contains_tab(&self, tab_id: u64) -> bool {
        match self {
            SplitLayoutTree::Leaf(id) => *id == tab_id,
            SplitLayoutTree::Split { first, second, .. } => {
                first.contains_tab(tab_id) || second.contains_tab(tab_id)
            }
        }
    }

    /// Computes exact `(tab_id, x, y, width, height)` rectangles for all leaf panes
    /// within `(x, y, w, h)` separated by `gutter_px`.
    pub fn compute_pane_rects(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        gutter_px: f32,
    ) -> Vec<(u64, f32, f32, f32, f32)> {
        let safe_x = if x.is_finite() { x } else { 0.0 };
        let safe_y = if y.is_finite() { y } else { 0.0 };
        let safe_w = if w.is_finite() { w.max(0.0) } else { 0.0 };
        let safe_h = if h.is_finite() { h.max(0.0) } else { 0.0 };
        let safe_gutter = if gutter_px.is_finite() {
            gutter_px.max(0.0)
        } else {
            0.0
        };
        let mut out = Vec::with_capacity(self.leaf_count());
        self.compute_rects_recursive(safe_x, safe_y, safe_w, safe_h, safe_gutter, &mut out);
        out
    }

    fn compute_rects_recursive(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        gutter_px: f32,
        out: &mut Vec<(u64, f32, f32, f32, f32)>,
    ) {
        let clamp_finite = |v: f64| -> f32 {
            if !v.is_finite() {
                0.0
            } else {
                v.clamp(-(f32::MAX as f64), f32::MAX as f64) as f32
            }
        };
        match self {
            SplitLayoutTree::Leaf(id) => {
                out.push((*id, x, y, w.max(0.0), h.max(0.0)));
            }
            SplitLayoutTree::Split {
                orientation,
                ratio,
                first,
                second,
            } => {
                let r = if ratio.is_finite() {
                    f64::from(ratio.clamp(0.05, 0.95))
                } else {
                    0.5
                };
                match orientation {
                    SplitOrientation::Horizontal => {
                        let effective_gutter = f64::from(gutter_px.min(w));
                        let usable_w = (f64::from(w) - effective_gutter).max(0.0);
                        let w1 = usable_w * r;
                        let w2 = (usable_w - w1).max(0.0);
                        let x2 = clamp_finite(f64::from(x) + w1 + effective_gutter);
                        first.compute_rects_recursive(x, y, clamp_finite(w1), h, gutter_px, out);
                        second.compute_rects_recursive(x2, y, clamp_finite(w2), h, gutter_px, out);
                    }
                    SplitOrientation::Vertical => {
                        let effective_gutter = f64::from(gutter_px.min(h));
                        let usable_h = (f64::from(h) - effective_gutter).max(0.0);
                        let h1 = usable_h * r;
                        let h2 = (usable_h - h1).max(0.0);
                        let y2 = clamp_finite(f64::from(y) + h1 + effective_gutter);
                        first.compute_rects_recursive(x, y, w, clamp_finite(h1), gutter_px, out);
                        second.compute_rects_recursive(x, y2, w, clamp_finite(h2), gutter_px, out);
                    }
                }
            }
        }
    }
}

/// Manages tab lifecycle, protection flags, domain sleep policies, memory reclamation,
/// and instant state restoration.
pub struct TabSuspensionManager {
    tabs: Vec<BrowserTab>,
    active_tab_id: u64,
    next_tab_id: u64,
    freeze_timeout_seconds: u64,
    discard_timeout_seconds: u64,
    total_reclaimed_ram_bytes: u64,
    pub domain_policy: TabSleepDomainPolicy,
    protection_flags: HashMap<u64, TabProtectionFlags>,
    view_handles: HashMap<u64, CBrowserViewHandle>,
}

impl Default for TabSuspensionManager {
    fn default() -> Self {
        Self::new(90)
    }
}

impl TabSuspensionManager {
    pub fn new(freeze_timeout_seconds: u64) -> Self {
        Self {
            tabs: Vec::new(),
            active_tab_id: 0,
            next_tab_id: 1,
            freeze_timeout_seconds,
            discard_timeout_seconds: 900,
            total_reclaimed_ram_bytes: 0,
            domain_policy: TabSleepDomainPolicy::default(),
            protection_flags: HashMap::new(),
            view_handles: HashMap::new(),
        }
    }

    /// Returns the authentic Chromium FFI [`CBrowserViewHandle`] (including real `os_process_id`)
    /// recorded when `tab_id` was spawned.
    pub fn tab_view_handle(&self, tab_id: u64) -> Option<CBrowserViewHandle> {
        self.view_handles
            .get(&tab_id)
            .copied()
            .filter(|h| h.view_id != 0)
    }

    pub fn open_tab(
        &mut self,
        title: &str,
        url: &str,
        first_party_etld: &str,
        bridge: &ChromiumEngineBridge,
    ) -> u64 {
        let id = self.next_tab_id;
        self.next_tab_id = self.next_tab_id.saturating_add(1);

        for t in &mut self.tabs {
            if matches!(t.lifecycle, TabLifecycleState::ActiveForeground) {
                t.lifecycle = TabLifecycleState::BackgroundWarm { idle_seconds: 0 };
            }
        }

        let handle = bridge
            .spawn_isolated_view(url, first_party_etld)
            .unwrap_or(CBrowserViewHandle {
                view_id: 0,
                os_process_id: 0,
            });

        self.tabs.push(BrowserTab {
            tab_id: id,
            title: title.to_string(),
            url: url.to_string(),
            first_party_etld: first_party_etld.to_string(),
            scroll_position_y_px: 0.0,
            playing_audio: false,
            pinned: false,
            mullvad_isolated_relay: None,
            lifecycle: TabLifecycleState::ActiveForeground,
            view_handle_id: handle.view_id,
        });
        if handle.view_id != 0 {
            self.view_handles.insert(id, handle);
        }
        self.protection_flags.insert(id, TabProtectionFlags::NONE);
        self.active_tab_id = id;
        id
    }

    /// Sets the exact [`TabProtectionFlags`] for `tab_id` and synchronizes legacy `playing_audio`/`pinned`.
    pub fn set_tab_protection_flags(&mut self, tab_id: u64, flags: TabProtectionFlags) -> bool {
        let Some(tab) = self.tabs.iter_mut().find(|t| t.tab_id == tab_id) else {
            return false;
        };
        tab.playing_audio = flags.contains(TabProtectionFlags::AUDIO_ACTIVE);
        tab.pinned = flags.contains(TabProtectionFlags::PINNED);
        self.protection_flags.insert(tab_id, flags);
        true
    }

    pub fn add_tab_protection_flag(&mut self, tab_id: u64, flag: TabProtectionFlags) -> bool {
        let Some(tab) = self.tabs.iter_mut().find(|t| t.tab_id == tab_id) else {
            return false;
        };
        let mut flags = self
            .protection_flags
            .get(&tab_id)
            .copied()
            .unwrap_or(TabProtectionFlags::NONE);
        if tab.playing_audio {
            flags.insert(TabProtectionFlags::AUDIO_ACTIVE);
        }
        if tab.pinned {
            flags.insert(TabProtectionFlags::PINNED);
        }
        flags.insert(flag);
        tab.playing_audio = flags.contains(TabProtectionFlags::AUDIO_ACTIVE);
        tab.pinned = flags.contains(TabProtectionFlags::PINNED);
        self.protection_flags.insert(tab_id, flags);
        true
    }

    pub fn remove_tab_protection_flag(&mut self, tab_id: u64, flag: TabProtectionFlags) -> bool {
        let Some(tab) = self.tabs.iter_mut().find(|t| t.tab_id == tab_id) else {
            return false;
        };
        let mut flags = self
            .protection_flags
            .get(&tab_id)
            .copied()
            .unwrap_or(TabProtectionFlags::NONE);
        if tab.playing_audio {
            flags.insert(TabProtectionFlags::AUDIO_ACTIVE);
        }
        if tab.pinned {
            flags.insert(TabProtectionFlags::PINNED);
        }
        flags.remove(flag);
        tab.playing_audio = flags.contains(TabProtectionFlags::AUDIO_ACTIVE);
        tab.pinned = flags.contains(TabProtectionFlags::PINNED);
        self.protection_flags.insert(tab_id, flags);
        true
    }

    pub fn tab_protection_flags(&self, tab_id: u64) -> TabProtectionFlags {
        if let Some(tab) = self.tabs.iter().find(|t| t.tab_id == tab_id) {
            return self.flags_for_tab(tab);
        }
        self.protection_flags
            .get(&tab_id)
            .copied()
            .unwrap_or(TabProtectionFlags::NONE)
    }

    #[inline]
    fn flags_for_tab(&self, tab: &BrowserTab) -> TabProtectionFlags {
        let mut flags = self
            .protection_flags
            .get(&tab.tab_id)
            .copied()
            .unwrap_or(TabProtectionFlags::NONE);
        if tab.playing_audio {
            flags.insert(TabProtectionFlags::AUDIO_ACTIVE);
        }
        if tab.pinned {
            flags.insert(TabProtectionFlags::PINNED);
        }
        flags
    }

    fn suspend_tab_snapshot(
        tab: &mut BrowserTab,
        handle: CBrowserViewHandle,
        reclaimed_ram_bytes: u64,
        total_reclaimed_ram_bytes: &mut u64,
        bridge: &ChromiumEngineBridge,
    ) -> bool {
        let safe_scroll = if tab.scroll_position_y_px.is_finite() {
            tab.scroll_position_y_px.max(0.0)
        } else {
            0.0
        };
        let snapshot =
            serde_json::to_vec(&(&tab.url, &tab.title, safe_scroll)).unwrap_or_default();
        let already_frozen = matches!(tab.lifecycle, TabLifecycleState::FrozenZeroCpu { .. });
        if !already_frozen && !bridge.freeze_view(handle) {
            return false;
        }
        let reclaimed_mb = u32::try_from(reclaimed_ram_bytes / (1024 * 1024)).unwrap_or(u32::MAX);
        tab.lifecycle = TabLifecycleState::SuspendedFrozen {
            compressed_snapshot_bytes: snapshot,
            reclaimed_ram_mb: reclaimed_mb,
        };
        *total_reclaimed_ram_bytes = total_reclaimed_ram_bytes.saturating_add(reclaimed_ram_bytes);
        true
    }

    fn restore_tab_to_foreground(
        tab: &mut BrowserTab,
        handle: Option<CBrowserViewHandle>,
        bridge: Option<&ChromiumEngineBridge>,
    ) -> bool {
        match tab.lifecycle {
            TabLifecycleState::SuspendedFrozen {
                ref compressed_snapshot_bytes,
                ..
            } => {
                if let (Some(b), Some(h)) = (bridge, handle) {
                    if !b.resume_view(h) {
                        return false;
                    }
                }
                if let Ok((_url, _title, saved_scroll)) =
                    serde_json::from_slice::<(String, String, f64)>(compressed_snapshot_bytes)
                {
                    tab.scroll_position_y_px = if saved_scroll.is_finite() {
                        saved_scroll.max(0.0)
                    } else {
                        0.0
                    };
                }
            }
            TabLifecycleState::FrozenZeroCpu { .. } => {
                if let (Some(b), Some(h)) = (bridge, handle) {
                    if !b.resume_view(h) {
                        return false;
                    }
                }
            }
            TabLifecycleState::ActiveForeground | TabLifecycleState::BackgroundWarm { .. } => {}
        }
        tab.lifecycle = TabLifecycleState::ActiveForeground;
        true
    }

    fn is_tab_entry_protected(&self, tab: &BrowserTab) -> bool {
        if self.flags_for_tab(tab).is_protected() {
            return true;
        }
        if self.domain_policy.never_sleep_rules.is_empty() {
            return false;
        }
        let host = if !tab.url.is_empty() {
            normalize_host_cow(&tab.url)
        } else {
            normalize_host_cow(&tab.first_party_etld)
        };
        self.domain_policy.should_never_sleep(&host)
            || self.domain_policy.should_never_sleep(&tab.first_party_etld)
    }

    /// Returns `true` if `tab_id` has any protection bitflag set or matches a `never_sleep` domain rule.
    pub fn is_tab_protected(&self, tab_id: u64) -> bool {
        if let Some(tab) = self.tabs.iter().find(|t| t.tab_id == tab_id) {
            return self.is_tab_entry_protected(tab);
        }
        self.protection_flags
            .get(&tab_id)
            .copied()
            .unwrap_or(TabProtectionFlags::NONE)
            .is_protected()
    }

    /// Soft-freezes a background tab into `FrozenZeroCpu` (0% CPU, DOM/RAM preserved).
    pub fn freeze_tab_soft(
        &mut self,
        tab_id: u64,
        now_unix: u64,
        rss_bytes: u64,
        bridge: &ChromiumEngineBridge,
    ) -> bool {
        if tab_id == self.active_tab_id || self.is_tab_protected(tab_id) {
            return false;
        }
        let Some(handle) = self.tab_view_handle(tab_id) else {
            return false;
        };
        let Some(tab) = self.tabs.iter_mut().find(|t| t.tab_id == tab_id) else {
            return false;
        };
        if matches!(
            tab.lifecycle,
            TabLifecycleState::ActiveForeground
                | TabLifecycleState::FrozenZeroCpu { .. }
                | TabLifecycleState::SuspendedFrozen { .. }
        ) {
            return false;
        }
        if bridge.freeze_view(handle) {
            tab.lifecycle = TabLifecycleState::FrozenZeroCpu {
                frozen_since_unix: now_unix,
                rss_bytes,
            };
            true
        } else {
            false
        }
    }

    /// Hard-discards a background or soft-frozen tab, recording exact reclaimed RAM bytes.
    pub fn discard_tab_with_reclaimed_ram(
        &mut self,
        tab_id: u64,
        reclaimed_ram_bytes: u64,
        bridge: &ChromiumEngineBridge,
    ) -> bool {
        if tab_id == self.active_tab_id || self.is_tab_protected(tab_id) {
            return false;
        }
        let Some(handle) = self.tab_view_handle(tab_id) else {
            return false;
        };
        let Some(tab) = self.tabs.iter_mut().find(|t| t.tab_id == tab_id) else {
            return false;
        };
        if matches!(
            tab.lifecycle,
            TabLifecycleState::ActiveForeground | TabLifecycleState::SuspendedFrozen { .. }
        ) {
            return false;
        }
        Self::suspend_tab_snapshot(
            tab,
            handle,
            reclaimed_ram_bytes,
            &mut self.total_reclaimed_ram_bytes,
            bridge,
        )
    }

    /// Returns `None` if `tab` is active, protected, or matched by a `never_sleep` rule;
    /// otherwise returns `Some((effective_freeze_limit, effective_discard_limit))`.
    fn effective_sleep_limits(&self, tab: &BrowserTab) -> Option<(u64, u64)> {
        if tab.tab_id == self.active_tab_id || self.flags_for_tab(tab).is_protected() {
            return None;
        }
        if self.domain_policy.never_sleep_rules.is_empty()
            && self.domain_policy.fast_sleep_rules.is_empty()
        {
            return Some((self.freeze_timeout_seconds, self.discard_timeout_seconds));
        }

        let url_class = if !tab.url.is_empty() {
            self.domain_policy.classify_host(&tab.url)
        } else {
            DomainSleepClass::Normal
        };
        if url_class == DomainSleepClass::NeverSleep {
            return None;
        }
        let etld_class = self.domain_policy.classify_host(&tab.first_party_etld);
        if etld_class == DomainSleepClass::NeverSleep {
            return None;
        }

        let fast =
            url_class == DomainSleepClass::FastSleep || etld_class == DomainSleepClass::FastSleep;
        if fast {
            let freeze_limit = (self.freeze_timeout_seconds / 3)
                .max(10)
                .min(self.freeze_timeout_seconds);
            let discard_limit = (self.discard_timeout_seconds / 3)
                .max(30)
                .min(self.discard_timeout_seconds);
            Some((freeze_limit, discard_limit))
        } else {
            Some((self.freeze_timeout_seconds, self.discard_timeout_seconds))
        }
    }

    /// Advances idle timers by `elapsed_sec` and automatically suspends background tabs
    /// exceeding `freeze_timeout_seconds` (honoring `TabProtectionFlags` and `TabSleepDomainPolicy`).
    pub fn tick_idle_and_freeze(&mut self, elapsed_sec: u64, bridge: &ChromiumEngineBridge) -> usize {
        let mut newly_frozen = 0;

        for idx in 0..self.tabs.len() {
            let TabLifecycleState::BackgroundWarm { idle_seconds } = self.tabs[idx].lifecycle else {
                continue;
            };
            let Some((effective_timeout, _)) = self.effective_sleep_limits(&self.tabs[idx]) else {
                continue;
            };
            let tab_id = self.tabs[idx].tab_id;
            let updated = idle_seconds.saturating_add(elapsed_sec);
            if updated >= effective_timeout {
                if let Some(handle) = self.tab_view_handle(tab_id) {
                    if Self::suspend_tab_snapshot(
                        &mut self.tabs[idx],
                        handle,
                        185 * 1024 * 1024,
                        &mut self.total_reclaimed_ram_bytes,
                        bridge,
                    ) {
                        newly_frozen += 1;
                    }
                }
            } else {
                self.tabs[idx].lifecycle = TabLifecycleState::BackgroundWarm {
                    idle_seconds: updated,
                };
            }
        }
        newly_frozen
    }

    /// Two-stage lifecycle tick:
    /// - Stage 1 (`BackgroundWarm -> FrozenZeroCpu`) after `freeze_timeout_seconds`.
    /// - Stage 2 (`FrozenZeroCpu -> SuspendedFrozen`) after `discard_timeout_seconds`.
    ///
    /// Returns `(newly_soft_frozen, newly_discarded)`.
    pub fn tick_two_stage_lifecycle(
        &mut self,
        elapsed_sec: u64,
        now_unix: u64,
        default_rss_bytes: u64,
        bridge: &ChromiumEngineBridge,
    ) -> (usize, usize) {
        let mut soft_frozen = 0usize;
        let mut discarded = 0usize;

        for idx in 0..self.tabs.len() {
            if matches!(
                self.tabs[idx].lifecycle,
                TabLifecycleState::ActiveForeground | TabLifecycleState::SuspendedFrozen { .. }
            ) {
                continue;
            }
            let Some((freeze_limit, discard_limit)) = self.effective_sleep_limits(&self.tabs[idx])
            else {
                continue;
            };
            let tab_id = self.tabs[idx].tab_id;

            match self.tabs[idx].lifecycle {
                TabLifecycleState::BackgroundWarm { idle_seconds } => {
                    let updated = idle_seconds.saturating_add(elapsed_sec);
                    if updated >= freeze_limit {
                        if let Some(handle) = self.tab_view_handle(tab_id) {
                            if bridge.freeze_view(handle) {
                                self.tabs[idx].lifecycle = TabLifecycleState::FrozenZeroCpu {
                                    frozen_since_unix: now_unix,
                                    rss_bytes: default_rss_bytes,
                                };
                                soft_frozen += 1;
                            }
                        }
                    } else {
                        self.tabs[idx].lifecycle = TabLifecycleState::BackgroundWarm {
                            idle_seconds: updated,
                        };
                    }
                }
                TabLifecycleState::FrozenZeroCpu {
                    frozen_since_unix,
                    rss_bytes,
                } => {
                    if now_unix.saturating_sub(frozen_since_unix) >= discard_limit {
                        let reclaim = if rss_bytes > 0 {
                            rss_bytes
                        } else {
                            default_rss_bytes
                        };
                        if let Some(handle) = self.tab_view_handle(tab_id) {
                            if Self::suspend_tab_snapshot(
                                &mut self.tabs[idx],
                                handle,
                                reclaim,
                                &mut self.total_reclaimed_ram_bytes,
                                bridge,
                            ) {
                                discarded += 1;
                            }
                        }
                    }
                }
                TabLifecycleState::ActiveForeground | TabLifecycleState::SuspendedFrozen { .. } => {}
            }
        }

        (soft_frozen, discarded)
    }

    /// Instantly restores a soft-frozen or discarded tab back to `ActiveForeground`
    /// with exact scroll & state fidelity. Verifies `tab_id` exists BEFORE deactivating
    /// the currently active foreground tab.
    pub fn activate_tab(&mut self, tab_id: u64, bridge: &ChromiumEngineBridge) -> Option<&BrowserTab> {
        let target_idx = self.tabs.iter().position(|t| t.tab_id == tab_id)?;
        let target_handle = self.tab_view_handle(tab_id);

        if !Self::restore_tab_to_foreground(
            &mut self.tabs[target_idx],
            target_handle,
            Some(bridge),
        ) {
            return None;
        }
        self.active_tab_id = tab_id;
        for (idx, tab) in self.tabs.iter_mut().enumerate() {
            if idx != target_idx && matches!(tab.lifecycle, TabLifecycleState::ActiveForeground) {
                tab.lifecycle = TabLifecycleState::BackgroundWarm { idle_seconds: 0 };
            }
        }
        self.tabs.get(target_idx)
    }

    pub fn set_freeze_timeout_seconds(&mut self, timeout_sec: u64) {
        self.freeze_timeout_seconds = timeout_sec.clamp(10, 30 * 24 * 3600);
    }

    pub fn freeze_timeout_seconds(&self) -> u64 {
        self.freeze_timeout_seconds
    }

    pub fn set_discard_timeout_seconds(&mut self, timeout_sec: u64) {
        self.discard_timeout_seconds = timeout_sec.clamp(30, 30 * 24 * 3600);
    }

    pub fn discard_timeout_seconds(&self) -> u64 {
        self.discard_timeout_seconds
    }

    pub fn total_reclaimed_ram_bytes(&self) -> u64 {
        self.total_reclaimed_ram_bytes
    }

    pub fn tabs(&self) -> &[BrowserTab] {
        &self.tabs
    }

    pub fn tab_mut(&mut self, tab_id: u64) -> Option<&mut BrowserTab> {
        self.tabs.iter_mut().find(|t| t.tab_id == tab_id)
    }

    /// Closes `tab_id`, removing its metadata and properly promoting any fallback active tab
    /// to [`TabLifecycleState::ActiveForeground`]. Prefer [`Self::close_tab_with_bridge`] when a
    /// live [`ChromiumEngineBridge`] is available so the underlying FFI view handle is destroyed.
    pub fn close_tab(&mut self, tab_id: u64) -> Option<BrowserTab> {
        self.close_tab_inner(tab_id, None)
    }

    /// Closes `tab_id`, destroys its authentic Chromium FFI view handle via `bridge.destroy_view`,
    /// and activates/resumes the fallback tab if the active tab was closed.
    pub fn close_tab_with_bridge(
        &mut self,
        tab_id: u64,
        bridge: &ChromiumEngineBridge,
    ) -> Option<BrowserTab> {
        self.close_tab_inner(tab_id, Some(bridge))
    }

    fn close_tab_inner(
        &mut self,
        tab_id: u64,
        bridge: Option<&ChromiumEngineBridge>,
    ) -> Option<BrowserTab> {
        let pos = self.tabs.iter().position(|t| t.tab_id == tab_id)?;
        let removed = self.tabs.remove(pos);
        self.protection_flags.remove(&tab_id);
        let removed_handle = self.view_handles.remove(&tab_id);
        if let (Some(b), Some(handle)) = (bridge, removed_handle) {
            if handle.view_id != 0 {
                let _ = b.destroy_view(handle);
            }
        }
        if self.active_tab_id == tab_id {
            if !self.tabs.is_empty() {
                let fallback_idx = pos.min(self.tabs.len() - 1);
                let fallback_id = self.tabs[fallback_idx].tab_id;
                let fallback_handle = self.tab_view_handle(fallback_id);
                if let Some(fallback_tab) = self.tabs.get_mut(fallback_idx) {
                    if Self::restore_tab_to_foreground(fallback_tab, fallback_handle, bridge) {
                        self.active_tab_id = fallback_id;
                    } else {
                        self.active_tab_id = 0;
                    }
                }
            } else {
                self.active_tab_id = 0;
            }
        }
        Some(removed)
    }

    pub fn active_tab_id(&self) -> u64 {
        self.active_tab_id
    }
}

impl PowerPolicyReactor for TabSuspensionManager {
    fn apply_power_decision(&mut self, decision: &PowerAdaptationDecision) {
        self.set_freeze_timeout_seconds(decision.freeze_timeout_seconds);
    }
}

impl SubsystemDiagnostics for TabSuspensionManager {
    fn subsystem_name(&self) -> &'static str {
        "tab_suspension_manager"
    }

    fn health_snapshot(&self) -> SubsystemHealthSnapshot {
        let mut warm = 0usize;
        let mut frozen = 0usize;
        let mut discarded = 0usize;
        for tab in &self.tabs {
            match tab.lifecycle {
                TabLifecycleState::ActiveForeground => {}
                TabLifecycleState::BackgroundWarm { .. } => warm += 1,
                TabLifecycleState::FrozenZeroCpu { .. } => frozen += 1,
                TabLifecycleState::SuspendedFrozen { .. } => discarded += 1,
            }
        }
        let mut metrics = BTreeMap::new();
        metrics.insert("background_warm_tabs".into(), warm as f64);
        metrics.insert("soft_frozen_tabs".into(), frozen as f64);
        metrics.insert("discarded_tabs".into(), discarded as f64);
        metrics.insert(
            "freeze_timeout_seconds".into(),
            self.freeze_timeout_seconds as f64,
        );
        metrics.insert(
            "reclaimed_ram_mb".into(),
            self.total_reclaimed_ram_bytes as f64 / (1024.0 * 1024.0),
        );
        SubsystemHealthSnapshot {
            subsystem: self.subsystem_name().into(),
            status: HealthStatus::Healthy,
            item_count: self.tabs.len(),
            memory_bytes: None,
            metrics,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use singularity_chromium_ffi::init_chromium_from_registry;
    use singularity_settings_registry::SettingsRegistry;

    #[test]
    fn test_activate_nonexistent_tab_preserves_current_active_tab() {
        let reg = SettingsRegistry::new();
        let bridge = init_chromium_from_registry(&reg).expect("FFI bridge");
        let mut mgr = TabSuspensionManager::new(90);

        let t1 = mgr.open_tab("Tab 1", "https://example.org", "example.org", &bridge);
        let t2 = mgr.open_tab("Tab 2", "https://mullvad.net", "mullvad.net", &bridge);
        assert_eq!(mgr.active_tab_id(), t2);

        assert!(mgr.activate_tab(999_999, &bridge).is_none());
        assert_eq!(mgr.active_tab_id(), t2);
        let tab2 = mgr.tabs().iter().find(|t| t.tab_id == t2).unwrap();
        assert_eq!(tab2.lifecycle, TabLifecycleState::ActiveForeground);

        let activated = mgr.activate_tab(t1, &bridge).expect("t1 exists");
        assert_eq!(activated.tab_id, t1);
        assert_eq!(activated.lifecycle, TabLifecycleState::ActiveForeground);
        assert_eq!(mgr.active_tab_id(), t1);
        let tab2_after = mgr.tabs().iter().find(|t| t.tab_id == t2).unwrap();
        assert!(matches!(
            tab2_after.lifecycle,
            TabLifecycleState::BackgroundWarm { .. }
        ));
    }

    #[test]
    fn test_protection_flags_domain_policy_and_two_stage_reclaim() {
        let reg = SettingsRegistry::new();
        let bridge = init_chromium_from_registry(&reg).expect("FFI bridge");
        let mut mgr = TabSuspensionManager::new(60);
        mgr.set_discard_timeout_seconds(120);
        mgr.domain_policy.add_never_sleep_rule("*.meet.google.com");
        mgr.domain_policy.add_fast_sleep_rule("news.example.com");

        let t_meet = mgr.open_tab(
            "Meet",
            "https://call.meet.google.com/abc",
            "google.com",
            &bridge,
        );
        let t_form = mgr.open_tab("Form", "https://app.test/edit", "app.test", &bridge);
        let t_news = mgr.open_tab("News", "https://news.example.com/1", "example.com", &bridge);
        let _t_active = mgr.open_tab("Active", "https://mullvad.net", "mullvad.net", &bridge);

        // Protect t_form with DIRTY_FORM | WEBRTC_MEDIA
        let flags = TabProtectionFlags::DIRTY_FORM | TabProtectionFlags::WEBRTC_MEDIA;
        assert!(flags.contains(TabProtectionFlags::DIRTY_FORM));
        assert!(flags.contains(TabProtectionFlags::WEBRTC_MEDIA));
        assert!(!flags.contains(TabProtectionFlags::DRM_ACTIVE));
        assert!(mgr.set_tab_protection_flags(t_form, flags));

        // Domain policy checks
        assert!(mgr.domain_policy.should_never_sleep("call.meet.google.com"));
        assert!(mgr.domain_policy.should_fast_sleep("news.example.com"));
        assert!(!mgr.domain_policy.should_fast_sleep("call.meet.google.com"));

        // Soft freeze fails for protected / never-sleep tabs, succeeds for t_news
        assert!(!mgr.freeze_tab_soft(t_meet, 1000, 100 * 1024 * 1024, &bridge));
        assert!(!mgr.freeze_tab_soft(t_form, 1000, 100 * 1024 * 1024, &bridge));
        assert!(mgr.freeze_tab_soft(t_news, 1000, 128 * 1024 * 1024, &bridge));
        assert_eq!(
            mgr.tabs().iter().find(|t| t.tab_id == t_news).unwrap().lifecycle,
            TabLifecycleState::FrozenZeroCpu {
                frozen_since_unix: 1000,
                rss_bytes: 128 * 1024 * 1024,
            }
        );

        // Discard with reclaimed RAM accounting
        assert!(mgr.discard_tab_with_reclaimed_ram(t_news, 128 * 1024 * 1024, &bridge));
        assert_eq!(mgr.total_reclaimed_ram_bytes(), 128 * 1024 * 1024);

        // Restoring soft-frozen or discarded tab works cleanly
        let restored = mgr.activate_tab(t_news, &bridge).unwrap();
        assert_eq!(restored.lifecycle, TabLifecycleState::ActiveForeground);
    }

    #[test]
    fn test_split_layout_tree_geometry_and_magnetic_snap() {
        // Magnetic snap at 33%, 50%, 66%
        assert!((snap_split_ratio(0.34) - 1.0 / 3.0).abs() < 1e-5);
        assert!((snap_split_ratio(0.49) - 0.5).abs() < 1e-5);
        assert!((snap_split_ratio(0.65) - 2.0 / 3.0).abs() < 1e-5);
        assert!((snap_split_ratio(0.42) - 0.42).abs() < 1e-5);

        let mut tree = SplitLayoutTree::leaf(1);
        assert!(tree.split_leaf(1, 2, SplitOrientation::Horizontal, 0.51));
        assert!(tree.split_leaf(2, 3, SplitOrientation::Vertical, 0.34));

        let rects = tree.compute_pane_rects(0.0, 0.0, 1004.0, 604.0, 4.0);
        assert_eq!(rects.len(), 3);
        // Pane 1: left half (500 x 604)
        assert_eq!(rects[0].0, 1);
        assert!((rects[0].1 - 0.0).abs() < 0.01);
        assert!((rects[0].3 - 500.0).abs() < 0.01);
        assert!((rects[0].4 - 604.0).abs() < 0.01);
        // Pane 2: top-right (500 x 200)
        assert_eq!(rects[1].0, 2);
        assert!((rects[1].1 - 504.0).abs() < 0.01);
        assert!((rects[1].4 - 200.0).abs() < 0.05);
        // Pane 3: bottom-right (500 x 400)
        assert_eq!(rects[2].0, 3);
        assert!((rects[2].2 - 204.0).abs() < 0.05);
        assert!((rects[2].4 - 400.0).abs() < 0.05);

        let collapsed = tree.close_leaf(3).unwrap();
        assert_eq!(collapsed.leaf_tab_ids(), vec![1, 2]);
    }

    #[test]
    fn test_authentic_view_handle_and_close_tab_lifecycle_and_destroy() {
        let reg = SettingsRegistry::new();
        let bridge = init_chromium_from_registry(&reg).expect("FFI bridge");
        let mut mgr = TabSuspensionManager::new(60);

        let t1 = mgr.open_tab("Tab 1", "https://example.org", "example.org", &bridge);
        let t2 = mgr.open_tab("Tab 2", "https://mullvad.net", "mullvad.net", &bridge);

        let h1 = mgr.tab_view_handle(t1).expect("authentic handle for t1");
        let h2 = mgr.tab_view_handle(t2).expect("authentic handle for t2");
        assert!(h1.view_id > 0 && h1.os_process_id > 0);
        assert!(h2.view_id > 0 && h2.os_process_id > 0);

        // Soft-freeze background t1, then close active t2 via close_tab_with_bridge
        assert!(mgr.freeze_tab_soft(t1, 1000, 64 * 1024 * 1024, &bridge));
        let closed = mgr.close_tab_with_bridge(t2, &bridge).expect("closed t2");
        assert_eq!(closed.tab_id, t2);
        assert!(mgr.tab_view_handle(t2).is_none());

        // Fallback tab t1 must now be active AND transitioned to ActiveForeground
        assert_eq!(mgr.active_tab_id(), t1);
        let tab1 = mgr.tabs().iter().find(|t| t.tab_id == t1).unwrap();
        assert_eq!(tab1.lifecycle, TabLifecycleState::ActiveForeground);
    }

    #[test]
    fn test_close_active_tab_selects_right_neighbor_or_clamps_to_last() {
        let reg = SettingsRegistry::new();
        let bridge = init_chromium_from_registry(&reg).expect("FFI bridge");
        let mut mgr = TabSuspensionManager::new(60);

        let t1 = mgr.open_tab("Tab 1", "https://one.example", "one.example", &bridge);
        let t2 = mgr.open_tab("Tab 2", "https://two.example", "two.example", &bridge);
        let t3 = mgr.open_tab("Tab 3", "https://three.example", "three.example", &bridge);
        let t4 = mgr.open_tab("Tab 4", "https://four.example", "four.example", &bridge);

        // Activate middle tab t2 (index 1), close it -> must select right neighbor t3
        mgr.activate_tab(t2, &bridge).expect("activate t2");
        assert_eq!(mgr.active_tab_id(), t2);
        mgr.close_tab_with_bridge(t2, &bridge).expect("close t2");
        assert_eq!(mgr.active_tab_id(), t3);
        assert_eq!(
            mgr.tabs().iter().find(|t| t.tab_id == t3).unwrap().lifecycle,
            TabLifecycleState::ActiveForeground
        );

        // Activate first tab t1 (index 0), close it -> must select right neighbor t3
        mgr.activate_tab(t1, &bridge).expect("activate t1");
        mgr.close_tab_with_bridge(t1, &bridge).expect("close t1");
        assert_eq!(mgr.active_tab_id(), t3);

        // Activate rightmost tab t4 (index 1), close it -> clamps to remaining t3
        mgr.activate_tab(t4, &bridge).expect("activate t4");
        mgr.close_tab_with_bridge(t4, &bridge).expect("close t4");
        assert_eq!(mgr.active_tab_id(), t3);

        // Closing the very last tab resets active_tab_id to 0
        mgr.close_tab_with_bridge(t3, &bridge).expect("close t3");
        assert_eq!(mgr.active_tab_id(), 0);
        assert!(mgr.tabs().is_empty());
    }

    #[test]
    fn test_zone01_fast_sleep_never_slower_than_base_timeout_and_ram_saturation() {
        let reg = SettingsRegistry::new();
        let bridge = init_chromium_from_registry(&reg).expect("FFI bridge");
        let mut mgr = TabSuspensionManager::new(5);
        mgr.domain_policy.add_fast_sleep_rule("fast.example");

        let t_fast = mgr.open_tab("Fast", "https://fast.example/1", "fast.example", &bridge);
        let _t_active = mgr.open_tab("Active", "https://other.example/2", "other.example", &bridge);

        // With base freeze_timeout_seconds = 5, fast-sleep domain must freeze at 5s (not 10s!)
        assert_eq!(mgr.tick_idle_and_freeze(5, &bridge), 1);
        assert!(matches!(
            mgr.tabs().iter().find(|t| t.tab_id == t_fast).unwrap().lifecycle,
            TabLifecycleState::SuspendedFrozen { .. }
        ));

        // Reclaimed RAM exceeding u32::MAX MiB saturates cleanly instead of truncating
        let t_huge = mgr.open_tab("Huge", "https://huge.example/", "huge.example", &bridge);
        let _t_fg = mgr.open_tab("Fg", "https://fg.example/", "fg.example", &bridge);
        assert!(mgr.discard_tab_with_reclaimed_ram(t_huge, u64::MAX, &bridge));
        match mgr.tabs().iter().find(|t| t.tab_id == t_huge).unwrap().lifecycle {
            TabLifecycleState::SuspendedFrozen {
                reclaimed_ram_mb, ..
            } => assert_eq!(reclaimed_ram_mb, u32::MAX),
            ref other => panic!("expected SuspendedFrozen, got {:?}", other),
        }
    }

    #[test]
    fn test_snap_nearest_detent_nonfinite_pane_rects_and_wildcard_rule() {
        // Large tolerance must still pick the NEAREST detent (0.50 -> 0.50, not 1/3)
        assert!((snap_split_ratio_with_tolerance(0.50, 0.20) - 0.5).abs() < 1e-6);
        // Non-finite tolerance must not snap wildly
        assert!((snap_split_ratio_with_tolerance(0.42, f32::INFINITY) - 0.42).abs() < 1e-6);
        assert!((snap_split_ratio_with_tolerance(0.42, f32::NAN) - 0.42).abs() < 1e-6);

        // Non-finite pane bounds and gutter > width produce finite non-negative rects
        let tree = SplitLayoutTree::split(
            SplitOrientation::Horizontal,
            0.5,
            SplitLayoutTree::leaf(1),
            SplitLayoutTree::leaf(2),
        );
        assert_eq!(tree.leaf_count(), 2);
        assert!(tree.contains_tab(2));
        let rects = tree.compute_pane_rects(f32::NAN, f32::INFINITY, 10.0, 20.0, 50.0);
        assert_eq!(rects.len(), 2);
        for (_, rx, ry, rw, rh) in rects {
            assert!(rx.is_finite() && ry.is_finite() && rw.is_finite() && rh.is_finite());
            assert!(rw >= 0.0 && rh >= 0.0);
        }

        // Multi-wildcard `*.foo.*.com` rule matches properly and CRUD removal works
        let mut policy = TabSleepDomainPolicy::new();
        policy.add_never_sleep_rule("*.meet.*.example");
        assert!(policy.should_never_sleep("a.meet.us.example"));
        assert!(policy.remove_never_sleep_rule("*.meet.*.example"));
        assert!(!policy.should_never_sleep("a.meet.us.example"));
    }
}
