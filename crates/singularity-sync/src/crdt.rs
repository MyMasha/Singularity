//! Conflict-Free Replicated Data Type (CRDT): LWW-Element-Set + Vector Clock.
//!
//! Guarantees deterministic, commutative, associative, and idempotent convergence of
//! concurrent offline browser mutations (add, edit, delete with tombstones) across
//! all 10 independently toggleable `SyncCollectionKind` datasets.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use thiserror::Error;
use zeroize::Zeroize;

/// Iteratively zeroizes all string keys and string values inside a `serde_json::Value`
/// without recursion (immune to stack overflow on deeply nested JSON).
pub(crate) fn zeroize_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            *value = serde_json::Value::Null;
            return;
        }
        serde_json::Value::String(s) => {
            s.zeroize();
            *value = serde_json::Value::Null;
            return;
        }
        _ => {}
    }

    let mut stack = vec![std::mem::take(value)];
    while let Some(cur) = stack.pop() {
        match cur {
            serde_json::Value::Null
            | serde_json::Value::Bool(_)
            | serde_json::Value::Number(_) => {}
            serde_json::Value::String(mut s) => {
                s.zeroize();
            }
            serde_json::Value::Array(mut arr) => {
                stack.append(&mut arr);
            }
            serde_json::Value::Object(mut map) => {
                let owned = std::mem::take(&mut map);
                for (mut k, v) in owned {
                    k.zeroize();
                    stack.push(v);
                }
            }
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CrdtError {
    #[error("Collection mismatch: document is {expected:?}, delta packet is {actual:?}")]
    CollectionMismatch {
        expected: SyncCollectionKind,
        actual: SyncCollectionKind,
    },
}

/// The 10 independently toggleable browser synchronization collections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SyncCollectionKind {
    Bookmarks,
    History,
    OpenTabs,
    TabGroupsAndWorkspaces,
    VaultCredentials,
    Extensions,
    Settings,
    ThemesAndBoosts,
    KeybindsAndChains,
    ZoomAndSitePrefs,
}

impl SyncCollectionKind {
    /// Complete ordered list of all 10 independently toggleable collections.
    pub const ALL: [SyncCollectionKind; 10] = [
        Self::Bookmarks,
        Self::History,
        Self::OpenTabs,
        Self::TabGroupsAndWorkspaces,
        Self::VaultCredentials,
        Self::Extensions,
        Self::Settings,
        Self::ThemesAndBoosts,
        Self::KeybindsAndChains,
        Self::ZoomAndSitePrefs,
    ];

    /// Stable canonical ASCII identifier used in AAD bindings and encrypted delta filenames.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Bookmarks => "bookmarks",
            Self::History => "history",
            Self::OpenTabs => "open_tabs",
            Self::TabGroupsAndWorkspaces => "tab_groups_and_workspaces",
            Self::VaultCredentials => "vault_credentials",
            Self::Extensions => "extensions",
            Self::Settings => "settings",
            Self::ThemesAndBoosts => "themes_and_boosts",
            Self::KeybindsAndChains => "keybinds_and_chains",
            Self::ZoomAndSitePrefs => "zoom_and_site_prefs",
        }
    }

    pub fn from_str_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == id)
    }
}

/// Per-collection opt-in toggle state allowing users to independently enable or disable
/// any of the 10 `SyncCollectionKind` categories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCollectionPrefs {
    enabled: BTreeSet<SyncCollectionKind>,
}

impl Default for SyncCollectionPrefs {
    fn default() -> Self {
        Self::all_enabled()
    }
}

impl SyncCollectionPrefs {
    pub fn all_enabled() -> Self {
        Self {
            enabled: SyncCollectionKind::ALL.into_iter().collect(),
        }
    }

    pub fn none_enabled() -> Self {
        Self {
            enabled: BTreeSet::new(),
        }
    }

    pub fn set_enabled(&mut self, kind: SyncCollectionKind, enabled: bool) {
        if enabled {
            self.enabled.insert(kind);
        } else {
            self.enabled.remove(&kind);
        }
    }

    pub fn is_enabled(&self, kind: SyncCollectionKind) -> bool {
        self.enabled.contains(&kind)
    }

    pub fn enabled_collections(&self) -> Vec<SyncCollectionKind> {
        self.enabled.iter().copied().collect()
    }
}

/// Logical Vector Clock tracking the highest observed sequence counter per device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorClock {
    pub entries: BTreeMap<String, u64>,
}

impl VectorClock {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, device_id: &str) -> u64 {
        self.entries.get(device_id).copied().unwrap_or(0)
    }

    /// Increments the logical counter for `device_id` and returns the new sequence number.
    pub fn tick(&mut self, device_id: &str) -> u64 {
        if let Some(entry) = self.entries.get_mut(device_id) {
            *entry = entry.saturating_add(1);
            *entry
        } else {
            self.entries.insert(device_id.to_string(), 1);
            1
        }
    }

    /// Records an observed sequence number for `device_id` (join = pointwise max).
    pub fn observe(&mut self, device_id: &str, seq: u64) {
        if let Some(entry) = self.entries.get_mut(device_id) {
            if seq > *entry {
                *entry = seq;
            }
        } else {
            self.entries.insert(device_id.to_string(), seq);
        }
    }

    /// Semilattice join (pointwise maximum): commutative, associative, and idempotent.
    pub fn merge(&mut self, other: &VectorClock) {
        for (device_id, &seq) in &other.entries {
            self.observe(device_id, seq);
        }
    }

    /// Returns `true` if `self` is greater than or equal to `other` on every device coordinate.
    pub fn dominates(&self, other: &VectorClock) -> bool {
        other
            .entries
            .iter()
            .all(|(device_id, &seq)| self.get(device_id) >= seq)
    }

    /// Returns `true` if neither clock dominates the other (true concurrent offline divergence).
    pub fn is_concurrent_with(&self, other: &VectorClock) -> bool {
        !self.dominates(other) && !other.dominates(self)
    }
}

/// Deterministic Hybrid Logical Clock (HLC) timestamp providing a strict total order
/// across offline devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LwwTimestamp {
    pub wall_time_ms: u64,
    pub logical_counter: u64,
    pub device_id: String,
}

impl Ord for LwwTimestamp {
    fn cmp(&self, other: &Self) -> Ordering {
        self.wall_time_ms
            .cmp(&other.wall_time_ms)
            .then_with(|| self.logical_counter.cmp(&other.logical_counter))
            .then_with(|| self.device_id.cmp(&other.device_id))
    }
}

impl PartialOrd for LwwTimestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Last-Write-Wins add record holding payload value, HLC timestamp, and deterministic tie-break hash.
/// Redacts payload contents in `Debug` output and zeroizes JSON strings on `Drop`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LwwAddRecord {
    pub value: serde_json::Value,
    pub timestamp: LwwTimestamp,
    pub value_digest_hex: String,
}

impl fmt::Debug for LwwAddRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LwwAddRecord")
            .field("value", &"[REDACTED]")
            .field("timestamp", &self.timestamp)
            .field("value_digest_hex", &self.value_digest_hex)
            .finish()
    }
}

impl Drop for LwwAddRecord {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.value);
        self.value_digest_hex.zeroize();
    }
}

struct Sha256Writer(Sha256);

impl std::io::Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn compute_value_digest_hex(value: &serde_json::Value) -> String {
    let mut writer = Sha256Writer(Sha256::new());
    if serde_json::to_writer(&mut writer, value).is_ok() {
        hex::encode(writer.0.finalize())
    } else {
        hex::encode(Sha256::digest([]))
    }
}

impl LwwAddRecord {
    pub fn new(value: serde_json::Value, timestamp: LwwTimestamp) -> Self {
        let digest_hex = compute_value_digest_hex(&value);
        Self {
            value,
            timestamp,
            value_digest_hex: digest_hex,
        }
    }

    fn cmp_deterministic(&self, other: &Self) -> Ordering {
        self.timestamp
            .cmp(&other.timestamp)
            .then_with(|| self.value_digest_hex.cmp(&other.value_digest_hex))
    }
}

/// State of a single item in the LWW-Element-Set (tracks highest add and highest remove tombstone).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LwwElementState {
    pub add: Option<LwwAddRecord>,
    pub remove: Option<LwwTimestamp>,
}

impl LwwElementState {
    /// Returns `true` if the item is currently present (not deleted by a newer or equal tombstone).
    pub fn is_alive(&self) -> bool {
        match (&self.add, &self.remove) {
            (Some(_), None) => true,
            (Some(add_rec), Some(rem_ts)) => add_rec.timestamp > *rem_ts,
            (None, _) => false,
        }
    }

    /// Returns `true` if the item has an active tombstone dominating any add record.
    pub fn is_tombstoned(&self) -> bool {
        self.remove.is_some() && !self.is_alive()
    }

    /// Returns the live JSON payload if the element is alive.
    pub fn live_value(&self) -> Option<&serde_json::Value> {
        if self.is_alive() {
            self.add.as_ref().map(|r| &r.value)
        } else {
            None
        }
    }

    /// Pointwise join of two `LwwElementState` instances (strictly commutative, associative, idempotent).
    pub fn merge(&mut self, other: &Self) {
        if let Some(other_add) = &other.add {
            let should_replace = match &self.add {
                None => true,
                Some(current_add) => {
                    other_add.cmp_deterministic(current_add) == Ordering::Greater
                }
            };
            if should_replace {
                self.add = Some(other_add.clone());
            }
        }

        if let Some(other_rem) = &other.remove {
            let should_replace = match &self.remove {
                None => true,
                Some(current_rem) => other_rem > current_rem,
            };
            if should_replace {
                self.remove = Some(other_rem.clone());
            }
        }
    }

    /// Applies an incoming Upsert directly without cloning `value` or hashing when dominated.
    fn apply_upsert(&mut self, value: &serde_json::Value, timestamp: &LwwTimestamp) {
        let digest_hex = match &self.add {
            None => compute_value_digest_hex(value),
            Some(current) => match timestamp.cmp(&current.timestamp) {
                Ordering::Less => return,
                Ordering::Greater => compute_value_digest_hex(value),
                Ordering::Equal => {
                    let candidate_digest = compute_value_digest_hex(value);
                    if candidate_digest <= current.value_digest_hex {
                        return;
                    }
                    candidate_digest
                }
            },
        };
        self.add = Some(LwwAddRecord {
            value: value.clone(),
            timestamp: timestamp.clone(),
            value_digest_hex: digest_hex,
        });
    }

    /// Applies an incoming Delete tombstone directly without allocating an intermediate `LwwElementState`.
    fn apply_delete(&mut self, timestamp: &LwwTimestamp) {
        let should_replace = match &self.remove {
            None => true,
            Some(current_rem) => timestamp > current_rem,
        };
        if should_replace {
            self.remove = Some(timestamp.clone());
        }
    }
}

/// Operation variant inside a `CrdtOperation`.
/// Redacts payload values in `Debug` output and zeroizes JSON strings on `Drop`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CrdtOperationKind {
    Upsert {
        item_id: String,
        value: serde_json::Value,
        timestamp: LwwTimestamp,
    },
    Delete {
        item_id: String,
        timestamp: LwwTimestamp,
    },
}

impl fmt::Debug for CrdtOperationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Upsert {
                item_id, timestamp, ..
            } => f
                .debug_struct("Upsert")
                .field("item_id", item_id)
                .field("value", &"[REDACTED]")
                .field("timestamp", timestamp)
                .finish(),
            Self::Delete { item_id, timestamp } => f
                .debug_struct("Delete")
                .field("item_id", item_id)
                .field("timestamp", timestamp)
                .finish(),
        }
    }
}

impl Drop for CrdtOperationKind {
    fn drop(&mut self) {
        if let Self::Upsert { value, .. } = self {
            zeroize_json_value(value);
        }
    }
}

/// An atomic replicated CRDT operation tagged with its originating `(device_id, device_seq)`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrdtOperation {
    pub device_id: String,
    pub device_seq: u64,
    pub kind: CrdtOperationKind,
}

impl fmt::Debug for CrdtOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrdtOperation")
            .field("device_id", &self.device_id)
            .field("device_seq", &self.device_seq)
            .field("kind", &self.kind)
            .finish()
    }
}

impl CrdtOperation {
    pub fn timestamp(&self) -> &LwwTimestamp {
        match &self.kind {
            CrdtOperationKind::Upsert { timestamp, .. } => timestamp,
            CrdtOperationKind::Delete { timestamp, .. } => timestamp,
        }
    }

    pub fn item_id(&self) -> &str {
        match &self.kind {
            CrdtOperationKind::Upsert { item_id, .. } => item_id,
            CrdtOperationKind::Delete { item_id, .. } => item_id,
        }
    }
}

/// Wire-ready delta packet containing CRDT operations and the sender's vector clock.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrdtDeltaPacket {
    pub collection: SyncCollectionKind,
    pub origin_device_id: String,
    pub vector_clock: VectorClock,
    pub operations: Vec<CrdtOperation>,
}

impl fmt::Debug for CrdtDeltaPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("CrdtDeltaPacket");
        s.field("collection", &self.collection)
            .field("origin_device_id", &self.origin_device_id)
            .field("vector_clock", &self.vector_clock);
        if self.collection == SyncCollectionKind::VaultCredentials {
            s.field("operations", &"[REDACTED]")
                .field("operations_len", &self.operations.len())
                .finish()
        } else {
            s.field("operations", &self.operations).finish()
        }
    }
}

mod op_log_serde {
    use super::CrdtOperation;
    use serde::ser::SerializeSeq;
    use serde::{Deserialize, Deserializer, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S>(
        op_log: &BTreeMap<String, BTreeMap<u64, CrdtOperation>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let total_len: usize = op_log.values().map(BTreeMap::len).sum();
        let mut seq = serializer.serialize_seq(Some(total_len))?;
        for dev_ops in op_log.values() {
            for op in dev_ops.values() {
                seq.serialize_element(op)?;
            }
        }
        seq.end()
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<String, BTreeMap<u64, CrdtOperation>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let ops = Vec::<CrdtOperation>::deserialize(deserializer)?;
        let mut map: BTreeMap<String, BTreeMap<u64, CrdtOperation>> = BTreeMap::new();
        for op in ops {
            let seq = op.device_seq;
            if let Some(dev_ops) = map.get_mut(op.device_id.as_str()) {
                dev_ops.insert(seq, op);
            } else {
                let device_id = op.device_id.clone();
                let mut dev_ops = BTreeMap::new();
                dev_ops.insert(seq, op);
                map.insert(device_id, dev_ops);
            }
        }
        Ok(map)
    }
}

/// Replicated LWW-Element-Set + Vector Clock document for one `SyncCollectionKind`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrdtDocument {
    pub collection: SyncCollectionKind,
    pub vector_clock: VectorClock,
    max_wall_ms: u64,
    max_logical: u64,
    elements: BTreeMap<String, LwwElementState>,
    #[serde(with = "op_log_serde")]
    op_log: BTreeMap<String, BTreeMap<u64, CrdtOperation>>,
    #[serde(default)]
    compacted_frontier: VectorClock,
}

impl fmt::Debug for CrdtDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrdtDocument")
            .field("collection", &self.collection)
            .field("vector_clock", &self.vector_clock)
            .field("max_wall_ms", &self.max_wall_ms)
            .field("max_logical", &self.max_logical)
            .field("elements_len", &self.elements.len())
            .field("op_log_len", &self.op_log_len())
            .field("payloads", &"[REDACTED]")
            .finish()
    }
}

impl Drop for CrdtDocument {
    fn drop(&mut self) {
        // Clearing drops all `LwwAddRecord` and `CrdtOperationKind` entries, zeroizing JSON payloads.
        self.elements.clear();
        self.op_log.clear();
    }
}

/// Upper wall-clock bound guarding against Byzantine/corrupted saturated `u64::MAX` HLC timestamps.
const MAX_SAFE_HLC_WALL_MS: u64 = u64::MAX - 1_000_000_000;
/// Strict ingress ceiling leaving room for a single logical-counter carry without hitting
/// `MAX_SAFE_HLC_WALL_MS` and permanently stalling local mutations.
const MAX_SAFE_INGRESS_HLC_WALL_MS: u64 = MAX_SAFE_HLC_WALL_MS - 1;

#[inline]
fn is_safe_hlc_timestamp(ts: &LwwTimestamp) -> bool {
    ts.wall_time_ms < MAX_SAFE_INGRESS_HLC_WALL_MS
        && !(ts.wall_time_ms == MAX_SAFE_INGRESS_HLC_WALL_MS - 1
            && ts.logical_counter == u64::MAX)
}

#[inline]
fn is_safe_op_seq(seq: u64) -> bool {
    (1..u64::MAX).contains(&seq)
}

/// Maximum retained operations per [`CrdtDocument`] `op_log` to keep encrypted state snapshots
/// well below the 16 MiB wire cap.
pub const MAX_OP_LOG_ENTRIES: usize = 4_096;

impl CrdtDocument {
    pub fn new(collection: SyncCollectionKind) -> Self {
        Self {
            collection,
            vector_clock: VectorClock::new(),
            max_wall_ms: 0,
            max_logical: 0,
            elements: BTreeMap::new(),
            op_log: BTreeMap::new(),
            compacted_frontier: VectorClock::new(),
        }
    }

    fn next_hlc_timestamp(&mut self, device_id: &str, local_wall_ms: u64) -> LwwTimestamp {
        let clamped_wall = local_wall_ms.min(MAX_SAFE_INGRESS_HLC_WALL_MS - 1);
        if clamped_wall > self.max_wall_ms {
            self.max_wall_ms = clamped_wall;
            self.max_logical = 0;
        } else if let Some(next_logical) = self.max_logical.checked_add(1) {
            if self.max_wall_ms < MAX_SAFE_INGRESS_HLC_WALL_MS - 1 || next_logical < u64::MAX {
                self.max_logical = next_logical;
            }
        } else if let Some(next_wall) = self
            .max_wall_ms
            .checked_add(1)
            .filter(|&w| w < MAX_SAFE_INGRESS_HLC_WALL_MS)
        {
            self.max_wall_ms = next_wall;
            self.max_logical = 0;
        }
        LwwTimestamp {
            wall_time_ms: self.max_wall_ms,
            logical_counter: self.max_logical,
            device_id: device_id.to_string(),
        }
    }

    fn observe_hlc_timestamp(&mut self, ts: &LwwTimestamp) {
        if !is_safe_hlc_timestamp(ts) {
            return;
        }
        if ts.wall_time_ms > self.max_wall_ms {
            self.max_wall_ms = ts.wall_time_ms;
            self.max_logical = ts.logical_counter;
        } else if ts.wall_time_ms == self.max_wall_ms && ts.logical_counter > self.max_logical {
            self.max_logical = ts.logical_counter;
        }
    }

    /// Creates and applies a local Upsert (add or update) operation.
    pub fn upsert(
        &mut self,
        device_id: &str,
        item_id: impl Into<String>,
        value: serde_json::Value,
        local_wall_ms: u64,
    ) -> CrdtOperation {
        let seq = self.vector_clock.tick(device_id);
        let timestamp = self.next_hlc_timestamp(device_id, local_wall_ms);
        let op = CrdtOperation {
            device_id: device_id.to_string(),
            device_seq: seq,
            kind: CrdtOperationKind::Upsert {
                item_id: item_id.into(),
                value,
                timestamp,
            },
        };
        self.apply_operation(op.clone());
        op
    }

    /// Creates and applies a local Delete (tombstone) operation.
    pub fn delete(
        &mut self,
        device_id: &str,
        item_id: impl Into<String>,
        local_wall_ms: u64,
    ) -> CrdtOperation {
        let seq = self.vector_clock.tick(device_id);
        let timestamp = self.next_hlc_timestamp(device_id, local_wall_ms);
        let op = CrdtOperation {
            device_id: device_id.to_string(),
            device_seq: seq,
            kind: CrdtOperationKind::Delete {
                item_id: item_id.into(),
                timestamp,
            },
        };
        self.apply_operation(op.clone());
        op
    }

    fn op_log_len(&self) -> usize {
        self.op_log.values().map(BTreeMap::len).sum()
    }

    fn insert_op_log_entry(&mut self, op: CrdtOperation) {
        let seq = op.device_seq;
        if let Some(dev_ops) = self.op_log.get_mut(op.device_id.as_str()) {
            dev_ops.insert(seq, op);
        } else {
            let device_id = op.device_id.clone();
            let mut dev_ops = BTreeMap::new();
            dev_ops.insert(seq, op);
            self.op_log.insert(device_id, dev_ops);
        }
    }

    /// Returns `true` if `op_log` or the compacted element-state frontier contains data not yet
    /// observed by `peer_clock`.
    pub(crate) fn has_ops_since(&self, peer_clock: &VectorClock) -> bool {
        let behind_frontier = self
            .compacted_frontier
            .entries
            .iter()
            .any(|(dev_id, &front_seq)| front_seq > peer_clock.get(dev_id.as_str()));
        if behind_frontier && !self.elements.is_empty() {
            return true;
        }
        self.op_log.iter().any(|(dev_id, dev_ops)| {
            let peer_seq = peer_clock.get(dev_id.as_str());
            dev_ops
                .last_key_value()
                .is_some_and(|(&max_seq, _)| max_seq > peer_seq)
        })
    }

    /// Garbage-collects the oldest tombstoned elements beyond `keep_max` (and their `op_log`
    /// entries) to keep persisted encrypted snapshots bounded under the wire size limit.
    pub(crate) fn gc_oldest_tombstones(&mut self, keep_max: usize) -> usize {
        let mut tombstones: Vec<(LwwTimestamp, String)> = self
            .elements
            .iter()
            .filter_map(|(id, state)| {
                if state.is_tombstoned() {
                    state.remove.as_ref().map(|ts| (ts.clone(), id.clone()))
                } else {
                    None
                }
            })
            .collect();
        if tombstones.len() <= keep_max {
            return 0;
        }
        tombstones.sort_by(|a, b| a.0.cmp(&b.0));
        let drop_count = tombstones.len() - keep_max;
        let dropped: BTreeSet<String> = tombstones
            .into_iter()
            .take(drop_count)
            .map(|(_, id)| id)
            .collect();
        for id in &dropped {
            self.elements.remove(id);
        }
        self.op_log.retain(|_, dev_ops| {
            dev_ops.retain(|_, op| !dropped.contains(op.item_id()));
            !dev_ops.is_empty()
        });
        drop_count
    }

    /// Purges and zeroizes the `add` payload (when tombstoned) and any historical `Upsert`
    /// operations in `op_log` superseded by a newer `Upsert` or `Delete` for `VaultCredentials`.
    fn purge_superseded_vault_item(&mut self, item_id: &str) {
        if self.collection != SyncCollectionKind::VaultCredentials {
            return;
        }
        let Some(state) = self.elements.get_mut(item_id) else {
            return;
        };
        if state.is_tombstoned() {
            if let Some(mut old_add) = state.add.take() {
                zeroize_json_value(&mut old_add.value);
                old_add.value_digest_hex.zeroize();
            }
        }
        let rem_ts = state.remove.clone();
        let win_add = state
            .add
            .as_ref()
            .map(|a| (a.timestamp.clone(), a.value_digest_hex.clone()));
        self.op_log.retain(|_, dev_ops| {
            dev_ops.retain(|_, logged| match &logged.kind {
                CrdtOperationKind::Upsert {
                    item_id: logged_id,
                    value: logged_val,
                    timestamp: logged_ts,
                } if logged_id == item_id => {
                    if rem_ts.as_ref().is_some_and(|rem| logged_ts <= rem) {
                        return false;
                    }
                    match win_add.as_ref() {
                        Some((win_ts, win_dig)) => {
                            logged_ts == win_ts && compute_value_digest_hex(logged_val) == *win_dig
                        }
                        None => false,
                    }
                }
                _ => true,
            });
            !dev_ops.is_empty()
        });
    }

    /// Purges all historical `Upsert` operations from `op_log` that are dominated by a tombstone
    /// or superseded by a newer `Upsert` in `self.elements` for `VaultCredentials` in a single pass.
    /// Removed `Upsert` payloads are automatically zeroized via `Drop for CrdtOperationKind`.
    fn purge_all_dominated_vault_op_log_entries(&mut self) {
        if self.collection != SyncCollectionKind::VaultCredentials {
            return;
        }
        let elements = &self.elements;
        self.op_log.retain(|_, dev_ops| {
            dev_ops.retain(|_, logged| match &logged.kind {
                CrdtOperationKind::Upsert {
                    item_id,
                    value,
                    timestamp,
                } => match elements.get(item_id.as_str()) {
                    Some(state) => {
                        if state.remove.as_ref().is_some_and(|rem| timestamp <= rem) {
                            return false;
                        }
                        match state.add.as_ref() {
                            Some(win) => {
                                timestamp == &win.timestamp
                                    && compute_value_digest_hex(value) == win.value_digest_hex
                            }
                            None => false,
                        }
                    }
                    None => true,
                },
                CrdtOperationKind::Delete { .. } => true,
            });
            !dev_ops.is_empty()
        });
    }

    fn is_dominated_vault_upsert(&self, kind: &CrdtOperationKind) -> bool {
        if self.collection != SyncCollectionKind::VaultCredentials {
            return false;
        }
        if let CrdtOperationKind::Upsert {
            ref item_id,
            ref value,
            ref timestamp,
        } = kind
        {
            if let Some(state) = self.elements.get(item_id.as_str()) {
                if state
                    .remove
                    .as_ref()
                    .is_some_and(|existing_rem| timestamp <= existing_rem)
                {
                    return true;
                }
                if let Some(existing_add) = state.add.as_ref() {
                    match timestamp.cmp(&existing_add.timestamp) {
                        Ordering::Less => return true,
                        Ordering::Equal => {
                            if compute_value_digest_hex(value) < existing_add.value_digest_hex {
                                return true;
                            }
                        }
                        Ordering::Greater => {}
                    }
                }
            }
        }
        false
    }

    fn apply_kind_to_elements_inner(
        &mut self,
        kind: &CrdtOperationKind,
        purge_op_log_immediately: bool,
    ) -> bool {
        match kind {
            CrdtOperationKind::Upsert {
                item_id,
                value,
                timestamp,
            } => {
                if let Some(state) = self.elements.get_mut(item_id.as_str()) {
                    state.apply_upsert(value, timestamp);
                } else {
                    let mut state = LwwElementState::default();
                    state.apply_upsert(value, timestamp);
                    self.elements.insert(item_id.clone(), state);
                }
                if self.collection == SyncCollectionKind::VaultCredentials {
                    if purge_op_log_immediately {
                        self.purge_superseded_vault_item(item_id.as_str());
                    }
                    true
                } else {
                    false
                }
            }
            CrdtOperationKind::Delete { item_id, timestamp } => {
                if let Some(state) = self.elements.get_mut(item_id.as_str()) {
                    state.apply_delete(timestamp);
                    if self.collection == SyncCollectionKind::VaultCredentials
                        && !purge_op_log_immediately
                        && state.is_tombstoned()
                    {
                        if let Some(mut old_add) = state.add.take() {
                            zeroize_json_value(&mut old_add.value);
                            old_add.value_digest_hex.zeroize();
                        }
                    }
                } else {
                    let mut state = LwwElementState::default();
                    state.apply_delete(timestamp);
                    self.elements.insert(item_id.clone(), state);
                }
                if self.collection == SyncCollectionKind::VaultCredentials {
                    if purge_op_log_immediately {
                        self.purge_superseded_vault_item(item_id.as_str());
                    }
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Applies an incoming `Cow<CrdtOperation>`, avoiding cloning borrowed operations when already
    /// seen or dominated, and moving owned operations zero-copy into `op_log`.
    fn apply_operation_cow(
        &mut self,
        op: std::borrow::Cow<'_, CrdtOperation>,
        purge_op_log_immediately: bool,
    ) -> (bool, bool) {
        // Reject Byzantine/corrupted operations carrying saturated wall_time_ms timestamps
        // (including MAX_SAFE_HLC_WALL_MS - 1 which would carry into MAX_SAFE_HLC_WALL_MS) or
        // untrusted sequence numbers (0 / u64::MAX) that poison the vector clock guard.
        if !is_safe_hlc_timestamp(op.timestamp())
            || op.device_id.is_empty()
            || !is_safe_op_seq(op.device_seq)
        {
            return (false, false);
        }

        if let Some(existing_op) = self
            .op_log
            .get(op.device_id.as_str())
            .and_then(|dev_ops| dev_ops.get(&op.device_seq))
        {
            if existing_op == op.as_ref() {
                return (false, false);
            }
            // Byzantine equivocation: same (device_id, device_seq) with a different payload.
            // Observe clocks and apply deterministically to elements without overwriting op_log.
            self.vector_clock.observe(&op.device_id, op.device_seq);
            self.observe_hlc_timestamp(op.timestamp());
            if self.is_dominated_vault_upsert(&op.kind) {
                return (false, false);
            }
            let needs_vault_purge =
                self.apply_kind_to_elements_inner(&op.kind, purge_op_log_immediately);
            return (false, needs_vault_purge);
        }

        self.vector_clock.observe(&op.device_id, op.device_seq);
        self.observe_hlc_timestamp(op.timestamp());

        // For VaultCredentials, if an incoming Upsert is already dominated by a tombstone or
        // a newer Upsert, never retain its superseded secret payload in `elements` or `op_log`.
        if self.is_dominated_vault_upsert(&op.kind) {
            return (false, false);
        }

        let needs_vault_purge =
            self.apply_kind_to_elements_inner(&op.kind, purge_op_log_immediately);

        self.insert_op_log_entry(op.into_owned());
        (true, needs_vault_purge)
    }

    /// Prunes operations strictly subsumed by the current LWW element state and caps `op_log`
    /// at [`MAX_OP_LOG_ENTRIES`] (preserving `elements` and `vector_clock` intact so state
    /// snapshots remain bounded well under the 16 MiB wire limit).
    pub fn compact_op_log(&mut self) {
        let elements = &self.elements;
        self.op_log.retain(|_, dev_ops| {
            dev_ops.retain(|_, logged| match &logged.kind {
                CrdtOperationKind::Upsert {
                    item_id,
                    value,
                    timestamp,
                } => match elements.get(item_id.as_str()) {
                    Some(state) => {
                        if state.remove.as_ref().is_some_and(|rem| timestamp <= rem) {
                            return false;
                        }
                        match state.add.as_ref() {
                            Some(win) => match timestamp.cmp(&win.timestamp) {
                                Ordering::Less => false,
                                Ordering::Equal => {
                                    compute_value_digest_hex(value) == win.value_digest_hex
                                }
                                Ordering::Greater => true,
                            },
                            None => false,
                        }
                    }
                    None => true,
                },
                CrdtOperationKind::Delete { item_id, timestamp } => {
                    match elements.get(item_id.as_str()) {
                        Some(state) => {
                            if state.remove.as_ref().is_some_and(|rem| timestamp < rem) {
                                return false;
                            }
                            if state.add.as_ref().is_some_and(|win| *timestamp < win.timestamp) {
                                return false;
                            }
                            true
                        }
                        None => true,
                    }
                }
            });
            !dev_ops.is_empty()
        });

        let mut total = self.op_log_len();
        while total > MAX_OP_LOG_ENTRIES {
            let largest_dev = self
                .op_log
                .iter()
                .max_by_key(|(_, dev_ops)| dev_ops.len())
                .map(|(dev_id, _)| dev_id.clone());
            let Some(dev_id) = largest_dev else {
                break;
            };
            let mut remove_dev = false;
            if let Some(dev_ops) = self.op_log.get_mut(&dev_id) {
                if let Some((evicted_seq, _)) = dev_ops.pop_first() {
                    self.compacted_frontier.observe(&dev_id, evicted_seq);
                    total = total.saturating_sub(1);
                }
                remove_dev = dev_ops.is_empty();
            }
            if remove_dev {
                self.op_log.remove(&dev_id);
            }
        }
    }

    #[inline]
    fn compact_if_over_cap(&mut self) {
        if self.op_log_len() > MAX_OP_LOG_ENTRIES {
            self.compact_op_log();
        }
    }

    /// Idempotently applies a single `CrdtOperation`. Returns `true` if this operation
    /// had not been seen previously.
    pub fn apply_operation(&mut self, op: CrdtOperation) -> bool {
        let applied = self.apply_operation_cow(std::borrow::Cow::Owned(op), true).0;
        self.compact_if_over_cap();
        applied
    }

    fn merge_delta_iter<'a>(
        &mut self,
        collection: SyncCollectionKind,
        ops: impl IntoIterator<Item = std::borrow::Cow<'a, CrdtOperation>>,
        _clock: &VectorClock,
    ) -> Result<usize, CrdtError> {
        if collection != self.collection {
            return Err(CrdtError::CollectionMismatch {
                expected: self.collection,
                actual: collection,
            });
        }
        let mut newly_applied = 0usize;
        let mut needs_vault_purge = false;
        for op in ops {
            let (applied, vault_mutated) = self.apply_operation_cow(op, false);
            if applied {
                newly_applied += 1;
            }
            needs_vault_purge |= vault_mutated;
        }
        if needs_vault_purge {
            self.purge_all_dominated_vault_op_log_entries();
        }
        self.compact_if_over_cap();
        // Only observe vector clock entries proven by actual operations in `apply_operation_cow`.
        // Merging untrusted remote `vector_clock` claims blindly would allow a malicious peer to
        // inject `u64::MAX` for a victim's `device_id` and silence all future local replication.
        Ok(newly_applied)
    }

    /// Merges an incoming `CrdtDeltaPacket` into this document.
    /// Returns the number of newly applied operations.
    pub fn merge_delta(&mut self, delta: &CrdtDeltaPacket) -> Result<usize, CrdtError> {
        self.merge_delta_iter(
            delta.collection,
            delta.operations.iter().map(std::borrow::Cow::Borrowed),
            &delta.vector_clock,
        )
    }

    /// Zero-clone owned variant of [`Self::merge_delta`] for already-owned packets.
    pub(crate) fn merge_delta_owned(&mut self, delta: CrdtDeltaPacket) -> Result<usize, CrdtError> {
        self.merge_delta_iter(
            delta.collection,
            delta.operations.into_iter().map(std::borrow::Cow::Owned),
            &delta.vector_clock,
        )
    }

    /// Merges another full `CrdtDocument` into `self` (commutative, associative, idempotent).
    pub fn merge_document(&mut self, other: &CrdtDocument) -> Result<(), CrdtError> {
        if other.collection != self.collection {
            return Err(CrdtError::CollectionMismatch {
                expected: self.collection,
                actual: other.collection,
            });
        }
        let is_vault = self.collection == SyncCollectionKind::VaultCredentials;
        for (item_id, state) in &other.elements {
            let add_safe = state
                .add
                .as_ref()
                .filter(|a| is_safe_hlc_timestamp(&a.timestamp));
            let rem_safe = state.remove.as_ref().filter(|r| is_safe_hlc_timestamp(r));
            if add_safe.is_none() && rem_safe.is_none() {
                continue;
            }
            let sanitized_state = LwwElementState {
                add: add_safe.cloned(),
                remove: rem_safe.cloned(),
            };
            if let Some(existing) = self.elements.get_mut(item_id.as_str()) {
                existing.merge(&sanitized_state);
            } else if is_vault && sanitized_state.is_tombstoned() {
                self.elements.insert(
                    item_id.clone(),
                    LwwElementState {
                        add: None,
                        remove: sanitized_state.remove,
                    },
                );
            } else {
                self.elements.insert(item_id.clone(), sanitized_state);
            }
        }
        if self.collection == SyncCollectionKind::VaultCredentials {
            for state in self.elements.values_mut() {
                if state.is_tombstoned() {
                    if let Some(mut old_add) = state.add.take() {
                        zeroize_json_value(&mut old_add.value);
                        old_add.value_digest_hex.zeroize();
                    }
                }
            }
        }
        for (dev_id, other_dev_ops) in &other.op_log {
            if dev_id.is_empty() {
                continue;
            }
            for (&seq, op) in other_dev_ops {
                if !is_safe_op_seq(seq) || !is_safe_hlc_timestamp(op.timestamp()) {
                    continue;
                }
                self.vector_clock.observe(dev_id.as_str(), seq);
                self.observe_hlc_timestamp(op.timestamp());
                let already_present = self
                    .op_log
                    .get(dev_id.as_str())
                    .is_some_and(|dev_ops| dev_ops.contains_key(&seq));
                if !already_present && !self.is_dominated_vault_upsert(&op.kind) {
                    self.insert_op_log_entry(op.clone());
                }
            }
        }
        for (dev_id, &front_seq) in &other.compacted_frontier.entries {
            if !dev_id.is_empty() && is_safe_op_seq(front_seq) {
                let capped = front_seq.min(self.vector_clock.get(dev_id.as_str()));
                if capped > 0 {
                    self.compacted_frontier.observe(dev_id.as_str(), capped);
                }
            }
        }
        if self.collection == SyncCollectionKind::VaultCredentials {
            self.purge_all_dominated_vault_op_log_entries();
        }
        self.compact_if_over_cap();
        let other_max = LwwTimestamp {
            wall_time_ms: other.max_wall_ms,
            logical_counter: other.max_logical,
            device_id: String::new(),
        };
        if is_safe_hlc_timestamp(&other_max) {
            if other.max_wall_ms > self.max_wall_ms {
                self.max_wall_ms = other.max_wall_ms;
                self.max_logical = other.max_logical;
            } else if other.max_wall_ms == self.max_wall_ms && other.max_logical > self.max_logical {
                self.max_logical = other.max_logical;
            }
        }
        Ok(())
    }

    /// Exports a `CrdtDeltaPacket` containing only operations not yet observed by `peer_clock`.
    /// When `peer_clock` lags behind `compacted_frontier`, missing live element states and active
    /// tombstones are synthesized from `self.elements` so lagging peers converge without data loss.
    pub fn export_delta_since(
        &self,
        origin_device_id: &str,
        peer_clock: &VectorClock,
    ) -> CrdtDeltaPacket {
        let mut operations = if peer_clock.entries.is_empty() {
            let mut ops = Vec::with_capacity(self.op_log_len());
            for dev_ops in self.op_log.values() {
                ops.extend(dev_ops.range(1..=u64::MAX).map(|(_, op)| op.clone()));
            }
            ops
        } else {
            let mut ops = Vec::new();
            for (dev_id, dev_ops) in &self.op_log {
                let peer_seq = peer_clock.get(dev_id.as_str());
                if peer_seq == u64::MAX {
                    continue;
                }
                for (_, op) in dev_ops.range((peer_seq + 1)..=u64::MAX) {
                    ops.push(op.clone());
                }
            }
            ops
        };

        let behind_frontier = self
            .compacted_frontier
            .entries
            .iter()
            .any(|(dev_id, &front_seq)| front_seq > peer_clock.get(dev_id.as_str()));
        if behind_frontier {
            let mut covered_upserts: BTreeSet<(String, LwwTimestamp)> = BTreeSet::new();
            let mut covered_deletes: BTreeSet<(String, LwwTimestamp)> = BTreeSet::new();
            for op in &operations {
                match &op.kind {
                    CrdtOperationKind::Upsert {
                        item_id, timestamp, ..
                    } => {
                        covered_upserts.insert((item_id.clone(), timestamp.clone()));
                    }
                    CrdtOperationKind::Delete { item_id, timestamp } => {
                        covered_deletes.insert((item_id.clone(), timestamp.clone()));
                    }
                }
            }

            let mut next_synth_seq: BTreeMap<String, u64> = BTreeMap::new();
            let alloc_synth_seq = |dev_id: &str,
                                   next_map: &mut BTreeMap<String, u64>|
             -> u64 {
                let front = self
                    .compacted_frontier
                    .get(dev_id)
                    .clamp(1, u64::MAX - 1);
                let live_ops = self.op_log.get(dev_id);
                let cursor = next_map.entry(dev_id.to_string()).or_insert(1);
                while *cursor <= front && live_ops.is_some_and(|m| m.contains_key(cursor)) {
                    *cursor = cursor.saturating_add(1);
                }
                if *cursor <= front {
                    let chosen = *cursor;
                    *cursor = cursor.saturating_add(1);
                    chosen
                } else {
                    front
                }
            };

            for (item_id, state) in &self.elements {
                if state.is_alive() {
                    if let Some(add_rec) = &state.add {
                        let dev_id = add_rec.timestamp.device_id.as_str();
                        if is_safe_hlc_timestamp(&add_rec.timestamp)
                            && self.compacted_frontier.get(dev_id) > peer_clock.get(dev_id)
                            && !covered_upserts
                                .contains(&(item_id.clone(), add_rec.timestamp.clone()))
                        {
                            let seq = alloc_synth_seq(dev_id, &mut next_synth_seq);
                            operations.push(CrdtOperation {
                                device_id: dev_id.to_string(),
                                device_seq: seq,
                                kind: CrdtOperationKind::Upsert {
                                    item_id: item_id.clone(),
                                    value: add_rec.value.clone(),
                                    timestamp: add_rec.timestamp.clone(),
                                },
                            });
                        }
                    }
                } else if state.is_tombstoned() {
                    if let Some(rem_ts) = &state.remove {
                        let dev_id = rem_ts.device_id.as_str();
                        if is_safe_hlc_timestamp(rem_ts)
                            && self.compacted_frontier.get(dev_id) > peer_clock.get(dev_id)
                            && !covered_deletes.contains(&(item_id.clone(), rem_ts.clone()))
                        {
                            let seq = alloc_synth_seq(dev_id, &mut next_synth_seq);
                            operations.push(CrdtOperation {
                                device_id: dev_id.to_string(),
                                device_seq: seq,
                                kind: CrdtOperationKind::Delete {
                                    item_id: item_id.clone(),
                                    timestamp: rem_ts.clone(),
                                },
                            });
                        }
                    }
                }
            }
        }

        CrdtDeltaPacket {
            collection: self.collection,
            origin_device_id: origin_device_id.to_string(),
            vector_clock: self.vector_clock.clone(),
            operations,
        }
    }

    /// Exports all known operations in this document as a `CrdtDeltaPacket`.
    pub fn export_full_delta(&self, origin_device_id: &str) -> CrdtDeltaPacket {
        self.export_delta_since(origin_device_id, &VectorClock::new())
    }

    /// Returns a map of all currently alive (non-tombstoned) items and their JSON payloads.
    pub fn active_items(&self) -> BTreeMap<String, serde_json::Value> {
        self.elements
            .iter()
            .filter_map(|(k, v)| v.live_value().map(|val| (k.clone(), val.clone())))
            .collect()
    }

    /// Fetches the current live payload for `item_id`, if present and not tombstoned.
    pub fn get(&self, item_id: &str) -> Option<&serde_json::Value> {
        self.elements.get(item_id).and_then(|s| s.live_value())
    }

    /// Returns `true` if `item_id` is explicitly deleted via a tombstone.
    pub fn is_tombstoned(&self, item_id: &str) -> bool {
        self.elements
            .get(item_id)
            .map(|s| s.is_tombstoned())
            .unwrap_or(false)
    }

    /// Returns the total number of tracked items including tombstones.
    pub fn total_tracked_items(&self) -> usize {
        self.elements.len()
    }

    /// Returns the total number of live items.
    pub fn live_item_count(&self) -> usize {
        self.elements.values().filter(|s| s.is_alive()).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ten_sync_collections_independently_toggleable() {
        assert_eq!(SyncCollectionKind::ALL.len(), 10);
        let mut prefs = SyncCollectionPrefs::all_enabled();
        assert!(prefs.is_enabled(SyncCollectionKind::VaultCredentials));
        prefs.set_enabled(SyncCollectionKind::History, false);
        prefs.set_enabled(SyncCollectionKind::OpenTabs, false);
        assert!(!prefs.is_enabled(SyncCollectionKind::History));
        assert!(!prefs.is_enabled(SyncCollectionKind::OpenTabs));
        assert!(prefs.is_enabled(SyncCollectionKind::Bookmarks));
        assert_eq!(prefs.enabled_collections().len(), 8);
    }

    #[test]
    fn crdt_is_commutative_associative_and_idempotent() {
        let mut a = CrdtDocument::new(SyncCollectionKind::Bookmarks);
        let mut b = CrdtDocument::new(SyncCollectionKind::Bookmarks);
        let mut c = CrdtDocument::new(SyncCollectionKind::Bookmarks);

        // Concurrent offline mutations across 3 devices, including identical timestamps & delete
        a.upsert("dev-a", "bm-1", json!({"url": "https://a.example"}), 1000);
        a.upsert("dev-a", "bm-2", json!({"url": "https://keep.example"}), 1005);

        b.upsert("dev-b", "bm-1", json!({"url": "https://b.example"}), 1000);
        b.delete("dev-b", "bm-2", 1010);

        c.upsert("dev-c", "bm-3", json!({"url": "https://c.example"}), 1002);
        c.upsert("dev-c", "bm-2", json!({"url": "https://resurrect.example"}), 1020);

        assert!(a.vector_clock.is_concurrent_with(&b.vector_clock));

        // Commutativity: merge(A, B) == merge(B, A)
        let mut ab = a.clone();
        ab.merge_document(&b).unwrap();
        let mut ba = b.clone();
        ba.merge_document(&a).unwrap();
        assert_eq!(ab.active_items(), ba.active_items());
        assert_eq!(ab.vector_clock, ba.vector_clock);

        // Associativity: merge(merge(A, B), C) == merge(A, merge(B, C))
        let mut ab_c = ab.clone();
        ab_c.merge_document(&c).unwrap();

        let mut bc = b.clone();
        bc.merge_document(&c).unwrap();
        let mut a_bc = a.clone();
        a_bc.merge_document(&bc).unwrap();

        assert_eq!(ab_c.active_items(), a_bc.active_items());
        assert_eq!(ab_c.vector_clock, a_bc.vector_clock);

        // bm-1 tie-broken deterministically in favor of "dev-b" > "dev-a"
        assert_eq!(ab_c.get("bm-1"), Some(&json!({"url": "https://b.example"})));
        // bm-2 was resurrected at t=1020 after delete at t=1010
        assert_eq!(ab_c.get("bm-2"), Some(&json!({"url": "https://resurrect.example"})));

        // Idempotence: merging a delta twice changes nothing
        let delta_c = c.export_full_delta("dev-c");
        let before = ab_c.active_items();
        let newly = ab_c.merge_delta(&delta_c).unwrap();
        assert_eq!(newly, 0);
        assert_eq!(ab_c.active_items(), before);
    }

    #[test]
    fn tombstone_persists_across_delta_exchange() {
        let mut dev1 = CrdtDocument::new(SyncCollectionKind::Settings);
        let mut dev2 = CrdtDocument::new(SyncCollectionKind::Settings);

        dev1.upsert("dev-1", "theme", json!("midnight"), 500);
        let d1 = dev1.export_full_delta("dev-1");
        dev2.merge_delta(&d1).unwrap();
        assert_eq!(dev2.get("theme"), Some(&json!("midnight")));

        dev2.delete("dev-2", "theme", 600);
        assert!(dev2.is_tombstoned("theme"));
        assert_eq!(dev2.get("theme"), None);

        let d2 = dev2.export_delta_since("dev-2", &dev1.vector_clock);
        assert_eq!(d2.operations.len(), 1);
        dev1.merge_delta(&d2).unwrap();
        assert!(dev1.is_tombstoned("theme"));
        assert_eq!(dev1.get("theme"), None);
    }

    #[test]
    fn vault_credentials_redacts_debug_and_purges_deleted_secrets() {
        let secret = "ULTRA_SECRET_VAULT_PASSWORD_42";
        let mut doc = CrdtDocument::new(SyncCollectionKind::VaultCredentials);
        let op = doc.upsert("dev-1", "cred-1", json!({"password": secret}), 1_000);
        let delta_before = doc.export_full_delta("dev-1");

        // Debug output MUST redact secret values across all CRDT types
        for dbg in [
            format!("{:?}", doc),
            format!("{:?}", op),
            format!("{:?}", delta_before),
            format!("{:?}", doc.elements.get("cred-1").unwrap()),
        ] {
            assert!(dbg.contains("[REDACTED]"));
            assert!(!dbg.contains(secret), "Debug leaked secret: {}", dbg);
        }

        // Deleting a VaultCredentials item MUST purge LwwElementState.add and dominated op_log Upserts
        doc.delete("dev-1", "cred-1", 2_000);
        assert!(doc.is_tombstoned("cred-1"));
        assert!(doc.elements.get("cred-1").unwrap().add.is_none());
        let delta_after = doc.export_full_delta("dev-1");
        let serialized_after = serde_json::to_string(&delta_after).unwrap();
        assert!(!serialized_after.contains(secret));
        assert_eq!(delta_after.operations.len(), 1);
        assert!(matches!(
            delta_after.operations[0].kind,
            CrdtOperationKind::Delete { .. }
        ));

        // Re-applying an older dominated Upsert MUST NOT re-introduce the deleted secret
        doc.apply_operation(op);
        assert!(doc.is_tombstoned("cred-1"));
        assert!(doc.elements.get("cred-1").unwrap().add.is_none());
        let serialized_replayed = serde_json::to_string(&doc.export_full_delta("dev-1")).unwrap();
        assert!(!serialized_replayed.contains(secret));
    }

    #[test]
    fn export_delta_since_exact_parity_across_clock_states() {
        let mut doc = CrdtDocument::new(SyncCollectionKind::Bookmarks);

        // Multi-device interleaved operations across 4 devices
        for i in 0..25u64 {
            doc.upsert("dev-alpha", format!("a-{i}"), json!({"v": i}), 1_000 + i);
        }
        for i in 0..15u64 {
            doc.upsert("dev-beta", format!("b-{i}"), json!({"v": i}), 2_000 + i);
        }
        doc.delete("dev-beta", "b-3", 2_500);
        for i in 0..10u64 {
            doc.upsert("dev-gamma", format!("g-{i}"), json!({"v": i}), 3_000 + i);
        }
        // Untrusted u64::MAX sequence number must be rejected so vector clock cannot be poisoned;
        // u64::MAX - 1 remains valid.
        assert!(!doc.apply_operation(CrdtOperation {
            device_id: "dev-max".to_string(),
            device_seq: u64::MAX,
            kind: CrdtOperationKind::Upsert {
                item_id: "poison-item".to_string(),
                value: json!({"max": true}),
                timestamp: LwwTimestamp {
                    wall_time_ms: 9_999,
                    logical_counter: 0,
                    device_id: "dev-max".to_string(),
                },
            },
        }));
        assert!(doc.apply_operation(CrdtOperation {
            device_id: "dev-max".to_string(),
            device_seq: u64::MAX - 1,
            kind: CrdtOperationKind::Upsert {
                item_id: "max-item".to_string(),
                value: json!({"max": true}),
                timestamp: LwwTimestamp {
                    wall_time_ms: 9_999,
                    logical_counter: 0,
                    device_id: "dev-max".to_string(),
                },
            },
        }));

        let reference_export = |d: &CrdtDocument, peer: &VectorClock| -> Vec<CrdtOperation> {
            d.op_log
                .values()
                .flat_map(|dev_ops| dev_ops.values())
                .filter(|op| op.device_seq > peer.get(&op.device_id))
                .cloned()
                .collect()
        };

        // 1. Empty clock
        let empty = VectorClock::new();
        assert_eq!(
            doc.export_delta_since("dev-alpha", &empty).operations,
            reference_export(&doc, &empty)
        );
        assert_eq!(
            doc.export_delta_since("dev-alpha", &empty).operations.len(),
            doc.op_log_len()
        );

        // 2. Equal clock (fully caught up) -> zero operations
        let equal = doc.vector_clock.clone();
        let equal_delta = doc.export_delta_since("dev-alpha", &equal);
        assert!(equal_delta.operations.is_empty());
        assert_eq!(equal_delta.operations, reference_export(&doc, &equal));

        // 3. Partial multi-device clock: behind, caught up, ahead, unknown, and u64::MAX - 2
        let mut partial = VectorClock::new();
        partial.observe("dev-alpha", 10); // behind (local=25)
        partial.observe("dev-beta", 16); // equal (local=16)
        partial.observe("dev-gamma", 100); // ahead (local=10)
        partial.observe("dev-unknown", 5); // unknown to doc
        partial.observe("dev-max", u64::MAX - 2); // 1 behind u64::MAX - 1
        let partial_delta = doc.export_delta_since("dev-alpha", &partial);
        assert_eq!(partial_delta.operations, reference_export(&doc, &partial));
        // 15 ops from dev-alpha (11..=25) + 1 op from dev-max (u64::MAX - 1)
        assert_eq!(partial_delta.operations.len(), 16);
        assert_eq!(partial_delta.operations.last().unwrap().device_seq, u64::MAX - 1);

        // 4. Peer clock at u64::MAX for multiple devices must not overflow
        let mut max_clock = VectorClock::new();
        max_clock.observe("dev-alpha", u64::MAX);
        max_clock.observe("dev-beta", u64::MAX);
        max_clock.observe("dev-gamma", 5);
        max_clock.observe("dev-max", u64::MAX);
        let max_delta = doc.export_delta_since("dev-alpha", &max_clock);
        assert_eq!(max_delta.operations, reference_export(&doc, &max_clock));
        assert_eq!(max_delta.operations.len(), 5);
    }

    #[test]
    fn vault_credentials_batch_200_deletes_and_resurrection() {
        // Build source document with 250 vault items
        let mut base = CrdtDocument::new(SyncCollectionKind::VaultCredentials);
        for i in 0..250usize {
            base.upsert(
                "dev-1",
                format!("cred-{i:03}"),
                json!({"password": format!("SECRET_BATCH_{i:03}")}),
                1_000 + i as u64,
            );
        }
        let initial_delta = base.export_full_delta("dev-1");

        // Build a single batch delta packet with 220 Delete ops from dev-2
        let mut deleter = CrdtDocument::new(SyncCollectionKind::VaultCredentials);
        for i in 0..220usize {
            deleter.delete("dev-2", format!("cred-{i:03}"), 5_000 + i as u64);
        }
        let delete_batch_delta = deleter.export_full_delta("dev-2");
        assert_eq!(delete_batch_delta.operations.len(), 220);

        // Verify all 3 merge paths: merge_delta, merge_delta_owned, merge_document
        let mut via_ref = CrdtDocument::new(SyncCollectionKind::VaultCredentials);
        via_ref.merge_delta(&initial_delta).unwrap();
        via_ref.merge_delta(&delete_batch_delta).unwrap();

        let mut via_owned = CrdtDocument::new(SyncCollectionKind::VaultCredentials);
        via_owned.merge_delta_owned(initial_delta.clone()).unwrap();
        via_owned
            .merge_delta_owned(delete_batch_delta.clone())
            .unwrap();

        let mut via_doc = base.clone();
        via_doc.merge_document(&deleter).unwrap();

        for doc in [&via_ref, &via_owned, &via_doc] {
            assert_eq!(doc.live_item_count(), 30);
            let serialized = serde_json::to_string(&doc.export_full_delta("dev-1")).unwrap();
            for i in 0..220usize {
                let id = format!("cred-{i:03}");
                assert!(doc.is_tombstoned(&id));
                assert!(doc.elements.get(&id).unwrap().add.is_none());
                assert!(!serialized.contains(&format!("SECRET_BATCH_{i:03}")));
            }
            for i in 220..250usize {
                let id = format!("cred-{i:03}");
                assert_eq!(
                    doc.get(&id),
                    Some(&json!({"password": format!("SECRET_BATCH_{i:03}")}))
                );
            }
        }

        // Resurrection: Delete(t=10) then Upsert(t=20) — plus older Upsert(t=5) purged
        let mut r_doc = CrdtDocument::new(SyncCollectionKind::VaultCredentials);
        let mut r_delta_ops = Vec::new();
        let old_secret = "OLD_PURGED_RESURRECT_SECRET";
        let new_secret = "NEW_LIVE_RESURRECT_SECRET";

        r_delta_ops.push(CrdtOperation {
            device_id: "dev-r".to_string(),
            device_seq: 1,
            kind: CrdtOperationKind::Upsert {
                item_id: "cred-res".to_string(),
                value: json!({"password": old_secret}),
                timestamp: LwwTimestamp {
                    wall_time_ms: 5,
                    logical_counter: 0,
                    device_id: "dev-r".to_string(),
                },
            },
        });
        r_delta_ops.push(CrdtOperation {
            device_id: "dev-r".to_string(),
            device_seq: 2,
            kind: CrdtOperationKind::Delete {
                item_id: "cred-res".to_string(),
                timestamp: LwwTimestamp {
                    wall_time_ms: 10,
                    logical_counter: 0,
                    device_id: "dev-r".to_string(),
                },
            },
        });
        r_delta_ops.push(CrdtOperation {
            device_id: "dev-r".to_string(),
            device_seq: 3,
            kind: CrdtOperationKind::Upsert {
                item_id: "cred-res".to_string(),
                value: json!({"password": new_secret}),
                timestamp: LwwTimestamp {
                    wall_time_ms: 20,
                    logical_counter: 0,
                    device_id: "dev-r".to_string(),
                },
            },
        });
        let mut r_clock = VectorClock::new();
        r_clock.observe("dev-r", 3);
        let r_packet = CrdtDeltaPacket {
            collection: SyncCollectionKind::VaultCredentials,
            origin_device_id: "dev-r".to_string(),
            vector_clock: r_clock,
            operations: r_delta_ops,
        };

        r_doc.merge_delta(&r_packet).unwrap();
        assert!(!r_doc.is_tombstoned("cred-res"));
        assert_eq!(
            r_doc.get("cred-res"),
            Some(&json!({"password": new_secret}))
        );
        let exported = serde_json::to_string(&r_doc.export_full_delta("dev-r")).unwrap();
        assert!(
            !exported.contains(old_secret),
            "dominated pre-delete secret must be purged from op_log"
        );
        assert!(
            exported.contains(new_secret),
            "resurrected post-delete secret must survive in op_log"
        );

        // Also test merge_document resurrection where doc_a has Delete(t=10) and doc_b has Upsert(t=20)
        let mut doc_del = CrdtDocument::new(SyncCollectionKind::VaultCredentials);
        doc_del.upsert("dev-a", "cred-x", json!({"password": old_secret}), 5);
        doc_del.delete("dev-a", "cred-x", 10);
        let mut doc_add = CrdtDocument::new(SyncCollectionKind::VaultCredentials);
        doc_add.upsert("dev-b", "cred-x", json!({"password": new_secret}), 20);

        let mut merged_ab = doc_del.clone();
        merged_ab.merge_document(&doc_add).unwrap();
        let mut merged_ba = doc_add.clone();
        merged_ba.merge_document(&doc_del).unwrap();

        for m in [&merged_ab, &merged_ba] {
            assert_eq!(m.get("cred-x"), Some(&json!({"password": new_secret})));
            let json_out = serde_json::to_string(&m.export_full_delta("dev-a")).unwrap();
            assert!(!json_out.contains(old_secret));
            assert!(json_out.contains(new_secret));
        }
    }

    #[test]
    fn test_opt04_crdt_op_log_serde_compat_idempotence_and_byzantine_equivocation() {
        // 1. Flat JSON array serde compatibility & round-trip (including legacy flat JSON array)
        let mut doc = CrdtDocument::new(SyncCollectionKind::Bookmarks);
        doc.upsert("dev-b", "bm-b1", json!({"url": "https://b1.example"}), 100);
        doc.upsert("dev-a", "bm-a1", json!({"url": "https://a1.example"}), 101);
        doc.upsert("dev-b", "bm-b2", json!({"url": "https://b2.example"}), 102);
        doc.delete("dev-a", "bm-a1", 103);

        let serialized_val = serde_json::to_value(&doc).unwrap();
        let op_log_arr = serialized_val
            .get("op_log")
            .and_then(|v| v.as_array())
            .expect("op_log must serialize as a flat JSON array");
        assert_eq!(op_log_arr.len(), 4);
        // Verify deterministic lexicographic (device_id, device_seq) ordering in flat array
        let pairs: Vec<(&str, u64)> = op_log_arr
            .iter()
            .map(|entry| {
                (
                    entry["device_id"].as_str().unwrap(),
                    entry["device_seq"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            pairs,
            vec![("dev-a", 1), ("dev-a", 2), ("dev-b", 1), ("dev-b", 2)]
        );

        let roundtripped: CrdtDocument = serde_json::from_value(serialized_val).unwrap();
        assert_eq!(roundtripped, doc);

        // Deserialize a hand-crafted legacy flat JSON array (unsorted device order)
        let legacy_json = json!({
            "collection": "Bookmarks",
            "vector_clock": { "entries": { "dev-a": 1, "dev-b": 1 } },
            "max_wall_ms": 200,
            "max_logical": 0,
            "elements": {
                "legacy-1": {
                    "add": {
                        "value": { "url": "https://legacy.example" },
                        "timestamp": { "wall_time_ms": 200, "logical_counter": 0, "device_id": "dev-a" },
                        "value_digest_hex": compute_value_digest_hex(&json!({"url": "https://legacy.example"}))
                    },
                    "remove": null
                }
            },
            "op_log": [
                {
                    "device_id": "dev-b",
                    "device_seq": 1,
                    "kind": {
                        "Delete": {
                            "item_id": "legacy-2",
                            "timestamp": { "wall_time_ms": 150, "logical_counter": 0, "device_id": "dev-b" }
                        }
                    }
                },
                {
                    "device_id": "dev-a",
                    "device_seq": 1,
                    "kind": {
                        "Upsert": {
                            "item_id": "legacy-1",
                            "value": { "url": "https://legacy.example" },
                            "timestamp": { "wall_time_ms": 200, "logical_counter": 0, "device_id": "dev-a" }
                        }
                    }
                }
            ]
        });
        let legacy_doc: CrdtDocument = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(legacy_doc.op_log_len(), 2);
        assert_eq!(
            legacy_doc.get("legacy-1"),
            Some(&json!({"url": "https://legacy.example"}))
        );
        assert!(legacy_doc.has_ops_since(&VectorClock::new()));
        assert!(!legacy_doc.has_ops_since(&legacy_doc.vector_clock));

        // 2. Merge a 1,000-item delta twice (both ref and owned paths) -> second merge applies 0 ops
        let mut source = CrdtDocument::new(SyncCollectionKind::Bookmarks);
        for i in 0..1_000u64 {
            source.upsert(
                "dev-bulk",
                format!("bm-{i:04}"),
                json!({"title": format!("Bookmark {i}"), "url": format!("https://example.org/{i}")}),
                50_000 + i,
            );
        }
        let bulk_delta = source.export_full_delta("dev-bulk");
        assert_eq!(bulk_delta.operations.len(), 1_000);

        let mut target_ref = CrdtDocument::new(SyncCollectionKind::Bookmarks);
        assert_eq!(target_ref.merge_delta(&bulk_delta).unwrap(), 1_000);
        let snapshot_ref = target_ref.clone();
        assert_eq!(target_ref.merge_delta(&bulk_delta).unwrap(), 0);
        assert_eq!(target_ref, snapshot_ref);

        let mut target_owned = CrdtDocument::new(SyncCollectionKind::Bookmarks);
        assert_eq!(
            target_owned.merge_delta_owned(bulk_delta.clone()).unwrap(),
            1_000
        );
        let snapshot_owned = target_owned.clone();
        assert_eq!(target_owned.merge_delta_owned(bulk_delta).unwrap(), 0);
        assert_eq!(target_owned, snapshot_owned);
        assert_eq!(target_ref.active_items(), target_owned.active_items());

        // 3. Byzantine equivocation: same (device_id, device_seq) with conflicting payloads & identical timestamp
        let equiv_ts = LwwTimestamp {
            wall_time_ms: 90_000,
            logical_counter: 0,
            device_id: "dev-byz".to_string(),
        };
        let op_alpha = CrdtOperation {
            device_id: "dev-byz".to_string(),
            device_seq: 7,
            kind: CrdtOperationKind::Upsert {
                item_id: "contested".to_string(),
                value: json!({"variant": "alpha"}),
                timestamp: equiv_ts.clone(),
            },
        };
        let op_beta = CrdtOperation {
            device_id: "dev-byz".to_string(),
            device_seq: 7,
            kind: CrdtOperationKind::Upsert {
                item_id: "contested".to_string(),
                value: json!({"variant": "beta"}),
                timestamp: equiv_ts,
            },
        };

        // Direct apply_operation path in both orders
        let mut peer_ab = CrdtDocument::new(SyncCollectionKind::Settings);
        assert!(peer_ab.apply_operation(op_alpha.clone()));
        assert!(!peer_ab.apply_operation(op_beta.clone()));

        let mut peer_ba = CrdtDocument::new(SyncCollectionKind::Settings);
        assert!(peer_ba.apply_operation(op_beta.clone()));
        assert!(!peer_ba.apply_operation(op_alpha.clone()));

        assert_eq!(peer_ab.active_items(), peer_ba.active_items());
        assert_eq!(peer_ab.get("contested"), peer_ba.get("contested"));
        // First-seen op_log entry was NOT overwritten
        assert_eq!(
            peer_ab.op_log.get("dev-byz").and_then(|m| m.get(&7)),
            Some(&op_alpha)
        );
        assert_eq!(
            peer_ba.op_log.get("dev-byz").and_then(|m| m.get(&7)),
            Some(&op_beta)
        );

        // merge_delta (ref) path in both orders
        let mut clock_7 = VectorClock::new();
        clock_7.observe("dev-byz", 7);
        let pkt_alpha = CrdtDeltaPacket {
            collection: SyncCollectionKind::Settings,
            origin_device_id: "dev-byz".to_string(),
            vector_clock: clock_7.clone(),
            operations: vec![op_alpha],
        };
        let pkt_beta = CrdtDeltaPacket {
            collection: SyncCollectionKind::Settings,
            origin_device_id: "dev-byz".to_string(),
            vector_clock: clock_7,
            operations: vec![op_beta],
        };

        let mut merge_ab = CrdtDocument::new(SyncCollectionKind::Settings);
        assert_eq!(merge_ab.merge_delta(&pkt_alpha).unwrap(), 1);
        assert_eq!(merge_ab.merge_delta(&pkt_beta).unwrap(), 0);

        let mut merge_ba = CrdtDocument::new(SyncCollectionKind::Settings);
        assert_eq!(merge_ba.merge_delta(&pkt_beta).unwrap(), 1);
        assert_eq!(merge_ba.merge_delta(&pkt_alpha).unwrap(), 0);

        assert_eq!(merge_ab.active_items(), merge_ba.active_items());
        assert_eq!(merge_ab.active_items(), peer_ab.active_items());
    }

    #[test]
    fn hlc_logical_counter_max_carries_and_delayed_vault_delete_purges_old_secret() {
        // 1. Observing a remote op with logical_counter == u64::MAX must carry wall_time_ms
        //    instead of stalling local monotonicity.
        let mut doc = CrdtDocument::new(SyncCollectionKind::Settings);
        let remote_max = CrdtOperation {
            device_id: "dev-skew".to_string(),
            device_seq: 1,
            kind: CrdtOperationKind::Upsert {
                item_id: "k".to_string(),
                value: json!("remote"),
                timestamp: LwwTimestamp {
                    wall_time_ms: 50_000,
                    logical_counter: u64::MAX,
                    device_id: "dev-skew".to_string(),
                },
            },
        };
        assert!(doc.apply_operation(remote_max.clone()));
        let local_next = doc.upsert("dev-local", "k", json!("local-override"), 40_000);
        assert!(
            local_next.timestamp() > remote_max.timestamp(),
            "Local HLC timestamp must strictly dominate observed logical_counter=u64::MAX"
        );
        assert_eq!(local_next.timestamp().wall_time_ms, 50_001);
        assert_eq!(local_next.timestamp().logical_counter, 0);
        assert_eq!(doc.get("k"), Some(&json!("local-override")));

        // 2. Delayed Delete(t=10) arriving after Upsert(t=5) + Upsert(t=20) via apply_operation
        //    must still purge the dominated Upsert(t=5) secret from VaultCredentials op_log.
        let old_secret = "DELAYED_DELETE_PURGE_SECRET";
        let new_secret = "RESURRECTED_LIVE_SECRET";
        let mut vdoc = CrdtDocument::new(SyncCollectionKind::VaultCredentials);
        vdoc.upsert("dev-a", "cred-1", json!({"pw": old_secret}), 5);
        vdoc.upsert("dev-a", "cred-1", json!({"pw": new_secret}), 20);
        let delayed_del = CrdtOperation {
            device_id: "dev-b".to_string(),
            device_seq: 1,
            kind: CrdtOperationKind::Delete {
                item_id: "cred-1".to_string(),
                timestamp: LwwTimestamp {
                    wall_time_ms: 10,
                    logical_counter: 0,
                    device_id: "dev-b".to_string(),
                },
            },
        };
        vdoc.apply_operation(delayed_del);
        assert_eq!(vdoc.get("cred-1"), Some(&json!({"pw": new_secret})));
        let exported = serde_json::to_string(&vdoc.export_full_delta("dev-a")).unwrap();
        assert!(!exported.contains(old_secret));
        assert!(exported.contains(new_secret));
    }
}
