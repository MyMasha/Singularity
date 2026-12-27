//! `singularity-settings-registry` — The 2,500+ Power-User Configuration Engine
//! powering `singularity://settings`, `browser://flags`, and `browser://policy`.

pub mod catalog;
pub mod flags;
pub mod macros;
pub mod policy;
pub mod schema;
pub mod search;
pub mod storage;

/// Shared crate-internal zero-allocation ASCII case-insensitive string utilities.
pub(crate) mod ascii_util {
    use std::borrow::Cow;

    #[inline]
    pub(crate) fn ascii_lower_cow(s: &str) -> Cow<'_, str> {
        if s.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(s.to_ascii_lowercase())
        } else {
            Cow::Borrowed(s)
        }
    }

    #[inline]
    pub(crate) fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
        let sb = s.as_bytes();
        let pb = prefix.as_bytes();
        sb.len() >= pb.len() && sb[..pb.len()].eq_ignore_ascii_case(pb)
    }

    #[inline]
    pub(crate) fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
        let sb = s.as_bytes();
        let xb = suffix.as_bytes();
        sb.len() >= xb.len() && sb[sb.len() - xb.len()..].eq_ignore_ascii_case(xb)
    }

    #[inline]
    pub(crate) fn eq_ascii_lower(haystack: &str, needle_lower: &str) -> bool {
        let hb = haystack.as_bytes();
        let nb = needle_lower.as_bytes();
        hb.len() == nb.len()
            && hb
                .iter()
                .zip(nb.iter())
                .all(|(&h, &n)| h.to_ascii_lowercase() == n)
    }

    #[inline]
    pub(crate) fn starts_with_ascii_lower(haystack: &str, needle_lower: &str) -> bool {
        let hb = haystack.as_bytes();
        let nb = needle_lower.as_bytes();
        hb.len() >= nb.len()
            && hb
                .iter()
                .zip(nb.iter())
                .all(|(&h, &n)| h.to_ascii_lowercase() == n)
    }

    #[inline]
    pub(crate) fn find_ascii_lower(haystack: &str, needle_lower: &str) -> Option<usize> {
        let nb = needle_lower.as_bytes();
        if nb.is_empty() {
            return Some(0);
        }
        let hb = haystack.as_bytes();
        let nlen = nb.len();
        if nlen > hb.len() {
            return None;
        }
        let first = nb[0];
        if first.is_ascii_uppercase() {
            return None;
        }
        let first_upper = first.to_ascii_uppercase();
        let limit = hb.len() - nlen;
        let mut i = 0;
        while i <= limit {
            let b = hb[i];
            if (b == first || b == first_upper)
                && hb[i + 1..i + nlen]
                    .iter()
                    .zip(&nb[1..])
                    .all(|(&h, &n)| h.to_ascii_lowercase() == n)
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    #[inline]
    pub(crate) fn contains_ascii_lower(haystack: &str, needle_lower: &str) -> bool {
        find_ascii_lower(haystack, needle_lower).is_some()
    }
}

pub use catalog::{build_full_settings_catalog, is_wired_setting_key, BuiltinCatalogProvider};
pub use flags::{ExperimentFlag, FlagOrigin, FlagsImportReport, FlagsStore, MEDIA_DIAGNOSTICS_FLAG};
pub use policy::{ManagedPolicyEntry, PolicyEngine, PolicyEnforcement, PolicySource};
pub use schema::{
    is_sensitive_setting_key, is_valid_setting_key, EndpointKind, FnCatalogProvider,
    HotReloadEvent, SettingCategory, SettingDescriptor, SettingDiffRow, SettingEntry,
    SettingValidator, SettingValue, SettingsCatalogProvider, TargetSubsystem, ValueConstraint,
    REDACTED_SECRET_PLACEHOLDER,
};
pub use search::{FuzzyMatch, SettingsQuery, VirtualizedViewport};

use crate::policy::{coerce_value_for_target, is_fail_closed_security_key, json_value_to_setting_value};
use crate::search::{
    compute_virtualized_query_indexed, compute_virtualized_viewport_indexed, SearchIndex,
};
use crate::storage::{
    export_sqlite_transaction_sql, export_sqlite_transaction_sql_by_indices,
    export_sqlite_transaction_sql_by_indices_checked, export_sqlite_transaction_sql_checked,
    export_toml_borrowed, export_toml_by_indices, TomlSettingsSnapshot,
};
use serde::Serialize;
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("Setting key not found: {0}")]
    KeyNotFound(String),
    #[error("Duplicate setting key registered: {0}")]
    DuplicateKey(String),
    #[error("Invalid setting key format: '{0}'")]
    InvalidKey(String),
    #[error("Setting '{key}' is locked by a mandatory enterprise policy")]
    PolicyLocked { key: String },
    #[error("Type mismatch for setting '{key}': expected matching variant for {expected:?}, got {actual:?}")]
    TypeMismatch {
        key: String,
        expected: SettingValue,
        actual: SettingValue,
    },
    #[error("Constraint validation failed for setting '{key}' with value {value:?}")]
    ConstraintViolation { key: String, value: SettingValue },
    #[error("Custom validator '{validator}' rejected setting '{key}': {reason}")]
    ValidationRejected {
        key: String,
        validator: String,
        reason: String,
    },
    #[error("Atomic batch validation failed ({} error(s)): {}", errors.len(), errors.join("; "))]
    BatchValidationFailed { errors: Vec<String> },
    #[error("TOML serialization error: {0}")]
    TomlSerError(#[from] toml::ser::Error),
    #[error("TOML deserialization error: {0}")]
    TomlDeError(#[from] toml::de::Error),
}

pub type HotReloadCallback = Arc<dyn Fn(&HotReloadEvent) + Send + Sync>;

const MAX_IMPORT_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;

fn is_security_critical_import_key(key: &str) -> bool {
    const PROTECTED_PREFIXES: &[&str] = &[
        "security.",
        "devtools.cdp.",
        "mullvad.killswitch.",
        "mullvad.api.",
        "mullvad.wireguard.",
        "mullvad.account.",
        "mullvad.tuning.",
        "mullvad.quantum_resistant.",
        "extensions.developer_mode.",
        "extensions.security.",
        "extensions.permissions.",
        "extensions.store.",
        "extensions.isolation.",
        "pwa.isolation.",
        "network.proxy.",
        "network.tls.",
        "network.dns.",
        "sync.transport.",
        "sync.engine.",
        "sync.types.",
        "downloads.security.",
        "downloads.storage.",
        "downloads.integrity.",
        "downloads.routing.",
        "permissions.default.",
        "pdf.security.",
        "vault.crypto.",
        "vault.storage.",
        "vault.autofill.",
        "vault.guard.",
        "vault.lock.",
        "vault.passkey.",
        "userscripts.storage.",
        "userscripts.engine.",
        "userscripts.updates.",
    ];
    PROTECTED_PREFIXES.iter().any(|p| key.starts_with(p))
        || matches!(
            key,
            "translate.engine.backend_mode"
                | "translate.engine.custom_endpoint_url"
                | "vault.alias.api_endpoint"
                | "ui.boosts.allow_custom_js"
                | "ui.custom_css.stylesheet_dir_path"
                | "capture.storage.auto_save_dir_path"
                | "pwa.capabilities.file_handling_api_enabled"
                | "pwa.capabilities.launch_on_os_login_allowed"
        )
}

#[derive(Serialize)]
struct JsonSettingsSnapshotRef<'a> {
    version: &'static str,
    modified_only: bool,
    count: usize,
    overrides: BTreeMap<&'a str, &'a SettingValue>,
}

#[derive(Serialize)]
struct JsonSettingsDiffExport {
    version: &'static str,
    modified_count: usize,
    requires_restart: bool,
    pending_restart_keys: Vec<String>,
    changes: Vec<SettingDiffRow>,
}

/// Diagnostic report returned by [`SettingsRegistry::import_toml_with_report`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TomlImportReport {
    pub applied: usize,
    pub corrupted_keys: Vec<String>,
    pub skipped_keys: Vec<String>,
}

/// Fluent builder for assembling a [`SettingsRegistry`] with custom [`SettingsCatalogProvider`]s,
/// [`SettingValidator`]s, and hot-reload hooks.
pub struct SettingsRegistryBuilder {
    include_builtin: bool,
    extra_entries: Vec<SettingEntry>,
    validators: Vec<Arc<dyn SettingValidator>>,
    hot_reload_hooks: Vec<HotReloadCallback>,
}

impl Default for SettingsRegistryBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl SettingsRegistryBuilder {
    /// Creates a builder pre-configured with Singularity's built-in 2,500+ settings catalog.
    pub fn new() -> Self {
        Self {
            include_builtin: true,
            extra_entries: Vec::new(),
            validators: Vec::new(),
            hot_reload_hooks: Vec::new(),
        }
    }

    /// Creates an empty builder without the built-in catalog (useful for isolated domains or tests).
    pub fn empty() -> Self {
        Self {
            include_builtin: false,
            extra_entries: Vec::new(),
            validators: Vec::new(),
            hot_reload_hooks: Vec::new(),
        }
    }

    /// Appends all settings supplied by `provider` to the registry being built.
    pub fn with_provider(mut self, provider: &dyn SettingsCatalogProvider) -> Self {
        provider.register_entries(&mut self.extra_entries);
        self
    }

    /// Appends raw [`SettingEntry`] items to the registry being built.
    pub fn with_entries(mut self, entries: impl IntoIterator<Item = SettingEntry>) -> Self {
        self.extra_entries.extend(entries);
        self
    }

    /// Registers a pluggable [`SettingValidator`] rule on the registry being built.
    pub fn with_validator(mut self, validator: Arc<dyn SettingValidator>) -> Self {
        self.validators.push(validator);
        self
    }

    /// Registers a live hot-reload hook on the registry being built.
    pub fn with_hot_reload_hook(mut self, hook: HotReloadCallback) -> Self {
        self.hot_reload_hooks.push(hook);
        self
    }

    /// Validates all registered entries and builds the [`SettingsRegistry`].
    pub fn build(self) -> Result<SettingsRegistry, RegistryError> {
        let mut registry = if self.include_builtin {
            SettingsRegistry::new()
        } else {
            SettingsRegistry::empty()
        };
        for validator in self.validators {
            registry.register_validator(validator);
        }
        if !self.extra_entries.is_empty() {
            registry.register_entries(self.extra_entries)?;
        }
        for hook in self.hot_reload_hooks {
            registry.register_hot_reload_hook(hook);
        }
        Ok(registry)
    }
}

/// High-performance, indexed configuration registry holding 2,500+ granular browser settings.
pub struct SettingsRegistry {
    entries: Vec<SettingEntry>,
    key_to_index: HashMap<String, usize>,
    category_indices: [Vec<usize>; 9],
    modified_indices: BTreeSet<usize>,
    search_index: OnceLock<SearchIndex>,
    hot_reload_hooks: Vec<HotReloadCallback>,
    custom_validators: Vec<Arc<dyn SettingValidator>>,
    pending_restart_keys: BTreeSet<String>,
    mandatory_locked_keys: BTreeSet<String>,
    recommended_applied_values: HashMap<String, SettingValue>,
}

impl Default for SettingsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SettingsRegistry {
    /// Initializes the full 2,500+ settings registry with O(1) key & category lookup tables.
    pub fn new() -> Self {
        let entries = build_full_settings_catalog();
        let mut key_to_index = HashMap::with_capacity(entries.len());
        let mut category_indices: [Vec<usize>; 9] = std::array::from_fn(|_| Vec::new());
        let mut modified_indices = BTreeSet::new();
        for (idx, entry) in entries.iter().enumerate() {
            key_to_index.insert(entry.key.clone(), idx);
            category_indices[entry.category.index()].push(idx);
            if entry.is_modified() {
                modified_indices.insert(idx);
            }
        }
        Self {
            entries,
            key_to_index,
            category_indices,
            modified_indices,
            search_index: OnceLock::new(),
            hot_reload_hooks: Vec::new(),
            custom_validators: Vec::new(),
            pending_restart_keys: BTreeSet::new(),
            mandatory_locked_keys: BTreeSet::new(),
            recommended_applied_values: HashMap::new(),
        }
    }

    /// Creates an empty [`SettingsRegistry`] with no built-in settings (useful with [`Self::register_provider`]).
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
            key_to_index: HashMap::new(),
            category_indices: std::array::from_fn(|_| Vec::new()),
            modified_indices: BTreeSet::new(),
            search_index: OnceLock::new(),
            hot_reload_hooks: Vec::new(),
            custom_validators: Vec::new(),
            pending_restart_keys: BTreeSet::new(),
            mandatory_locked_keys: BTreeSet::new(),
            recommended_applied_values: HashMap::new(),
        }
    }

    /// Returns a [`SettingsRegistryBuilder`] pre-loaded with the built-in catalog.
    pub fn builder() -> SettingsRegistryBuilder {
        SettingsRegistryBuilder::new()
    }

    /// Total number of registered settings (guaranteed >= 2,400).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of settings currently differing from their factory default in O(1) time.
    pub fn modified_count(&self) -> usize {
        self.modified_indices.len()
    }

    /// Returns a slice of all registered settings.
    pub fn all_entries(&self) -> &[SettingEntry] {
        &self.entries
    }

    /// Looks up a setting by its hierarchical dot-separated key in O(1) time.
    pub fn get(&self, key: &str) -> Option<&SettingEntry> {
        let &idx = self.key_to_index.get(key)?;
        self.entries.get(idx)
    }

    /// Atomically registers all settings supplied by an extensible [`SettingsCatalogProvider`].
    ///
    /// Validates every entry's key format, uniqueness, and default/current values before mutating
    /// the registry, normalizes sequential IDs, and invalidates the lazy search index.
    pub fn register_provider(
        &mut self,
        provider: &dyn SettingsCatalogProvider,
    ) -> Result<usize, RegistryError> {
        let mut incoming = Vec::new();
        provider.register_entries(&mut incoming);
        self.register_entries(incoming)
    }

    /// Atomically registers a batch of [`SettingEntry`] descriptors into the registry.
    pub fn register_entries(
        &mut self,
        entries: impl IntoIterator<Item = SettingEntry>,
    ) -> Result<usize, RegistryError> {
        let incoming: Vec<SettingEntry> = entries.into_iter().collect();
        if incoming.is_empty() {
            return Ok(0);
        }

        // Phase 1: Validate every entry before mutating any internal index or Vec.
        let mut batch_keys = HashSet::with_capacity(incoming.len());
        for entry in &incoming {
            if !is_valid_setting_key(&entry.key) {
                return Err(RegistryError::InvalidKey(entry.key.clone()));
            }
            if self.key_to_index.contains_key(&entry.key) || !batch_keys.insert(entry.key.as_str())
            {
                return Err(RegistryError::DuplicateKey(entry.key.clone()));
            }
            self.validate_entry_value(entry, &entry.default_value)?;
            if entry.current_value != entry.default_value {
                self.validate_entry_value(entry, &entry.current_value)?;
            }
        }

        // Phase 2: Commit entries and update O(1) lookup tables.
        let added = incoming.len();
        self.entries.reserve(added);
        self.key_to_index.reserve(added);
        for mut entry in incoming {
            let idx = self.entries.len();
            entry.id = idx + 1;
            self.key_to_index.insert(entry.key.clone(), idx);
            self.category_indices[entry.category.index()].push(idx);
            if entry.is_modified() {
                self.modified_indices.insert(idx);
            }
            self.entries.push(entry);
        }
        // Invalidate lazy SearchIndex so the next search includes newly registered settings.
        self.search_index = OnceLock::new();
        Ok(added)
    }

    /// Registers a pluggable [`SettingValidator`] evaluated on all subsequent setting mutations.
    pub fn register_validator(&mut self, validator: Arc<dyn SettingValidator>) {
        self.custom_validators.push(validator);
    }

    /// Returns the number of settings registered in a specific category in O(1) time.
    pub fn count_by_category(&self, category: SettingCategory) -> usize {
        self.category_indices[category.index()].len()
    }

    /// Returns a summary map of setting counts across all 9 mandatory categories in O(1) time.
    pub fn category_counts(&self) -> Vec<(SettingCategory, usize)> {
        SettingCategory::ALL
            .iter()
            .map(|&cat| (cat, self.category_indices[cat.index()].len()))
            .collect()
    }

    /// Registers a live hot-reload listener notified whenever a hot-reloadable setting is updated.
    pub fn register_hot_reload_hook(&mut self, hook: HotReloadCallback) {
        self.hot_reload_hooks.push(hook);
    }

    /// Returns `true` if one or more non-hot-reloadable settings were modified and require a restart.
    pub fn requires_restart(&self) -> bool {
        !self.pending_restart_keys.is_empty()
    }

    /// Returns the sorted list of modified setting keys waiting for a browser restart to take effect.
    pub fn pending_restart_keys(&self) -> Vec<String> {
        self.pending_restart_keys.iter().cloned().collect()
    }

    /// Clears recorded restart-required setting keys (e.g. after applying them at process restart).
    pub fn clear_pending_restart(&mut self) {
        self.pending_restart_keys.clear();
    }

    /// Returns `true` if the setting key is locked by an active `Mandatory` enterprise policy.
    pub fn is_policy_locked(&self, key: &str) -> bool {
        self.mandatory_locked_keys.contains(key)
    }

    /// Returns the sorted list of keys currently locked by `Mandatory` enterprise policies.
    pub fn policy_locked_keys(&self) -> Vec<String> {
        self.mandatory_locked_keys.iter().cloned().collect()
    }

    fn validate_entry_value(
        &self,
        entry: &SettingEntry,
        candidate: &SettingValue,
    ) -> Result<(), RegistryError> {
        if !entry.default_value.matches_type(candidate) {
            return Err(RegistryError::TypeMismatch {
                key: entry.key.clone(),
                expected: entry.default_value.clone(),
                actual: candidate.clone(),
            });
        }
        if !entry.validate_value(candidate) {
            return Err(RegistryError::ConstraintViolation {
                key: entry.key.clone(),
                value: candidate.clone(),
            });
        }
        for validator in &self.custom_validators {
            if validator.applies_to(entry) {
                if let Err(reason) = validator.validate(entry, candidate) {
                    return Err(RegistryError::ValidationRejected {
                        key: entry.key.clone(),
                        validator: validator.name().to_string(),
                        reason,
                    });
                }
            }
        }
        Ok(())
    }

    /// Pre-flight validation for a candidate `(key, value)` mutation without altering registry state.
    pub fn validate_value_for_key(
        &self,
        key: &str,
        candidate: &SettingValue,
    ) -> Result<(), RegistryError> {
        let &idx = self
            .key_to_index
            .get(key)
            .ok_or_else(|| RegistryError::KeyNotFound(key.to_string()))?;

        if self.mandatory_locked_keys.contains(key) {
            return Err(RegistryError::PolicyLocked {
                key: key.to_string(),
            });
        }

        self.validate_entry_value(&self.entries[idx], candidate)
    }

    fn commit_validated_index(
        &mut self,
        idx: usize,
        new_value: SettingValue,
    ) -> (HotReloadEvent, bool) {
        let entry = &mut self.entries[idx];
        let hot_reloadable = entry.hot_reloadable;
        let old_value = std::mem::replace(&mut entry.current_value, new_value.clone());
        let is_modified_now = entry.is_modified();
        let changed = old_value != new_value;
        let event = HotReloadEvent {
            key: entry.key.clone(),
            category: entry.category,
            subsystem: entry.subsystem,
            old_value,
            new_value,
            chromium_cli_arg: entry.to_chromium_cli_arg(),
            requires_restart: !hot_reloadable,
        };

        if is_modified_now {
            self.modified_indices.insert(idx);
        } else {
            self.modified_indices.remove(&idx);
        }

        if !hot_reloadable && changed {
            self.pending_restart_keys.insert(event.key.clone());
        }

        (event, hot_reloadable)
    }

    fn set_internal(
        &mut self,
        key: &str,
        new_value: SettingValue,
        bypass_policy_lock: bool,
    ) -> Result<HotReloadEvent, RegistryError> {
        let &idx = self
            .key_to_index
            .get(key)
            .ok_or_else(|| RegistryError::KeyNotFound(key.to_string()))?;

        if !bypass_policy_lock && self.mandatory_locked_keys.contains(key) {
            return Err(RegistryError::PolicyLocked {
                key: key.to_string(),
            });
        }

        self.validate_entry_value(&self.entries[idx], &new_value)?;
        let (event, hot_reloadable) = self.commit_validated_index(idx, new_value);

        if hot_reloadable {
            for hook in &self.hot_reload_hooks {
                hook(&event);
            }
        }

        Ok(event)
    }

    /// Mutates a setting value after verifying policy locks, type safety, range/enum constraints,
    /// security rules, and any custom [`SettingValidator`]s. Fires live hot-reload hooks only when
    /// `entry.hot_reloadable == true`; otherwise records the setting as requiring a restart without
    /// invoking hot-reload hooks.
    pub fn set(&mut self, key: &str, new_value: SettingValue) -> Result<HotReloadEvent, RegistryError> {
        let evt = self.set_internal(key, new_value, false)?;
        // User explicitly set this setting; clear any prior recommended-policy baseline marker.
        self.recommended_applied_values.remove(key);
        Ok(evt)
    }

    /// Alias for [`Self::set`] that validates and applies a setting value.
    pub fn set_value(&mut self, key: &str, new_value: SettingValue) -> Result<HotReloadEvent, RegistryError> {
        self.set(key, new_value)
    }

    /// Atomically validates and applies a batch of `(key, SettingValue)` updates.
    ///
    /// - Validates every update against key existence, mandatory policy locks, type safety,
    ///   built-in constraints/security checks, and all registered custom [`SettingValidator`]s
    ///   BEFORE mutating any setting or invoking any hot-reload hook.
    /// - If any item fails validation, zero registry state is changed and an error is returned
    ///   (preserving the exact [`RegistryError`] variant when a single item fails, or returning
    ///   [`RegistryError::BatchValidationFailed`] with all diagnostics when multiple items fail).
    /// - Commits all updates before firing hot-reload hooks so listeners never observe a half-applied batch.
    pub fn apply_batch_validated<K, I>(
        &mut self,
        updates: I,
    ) -> Result<Vec<HotReloadEvent>, RegistryError>
    where
        K: AsRef<str>,
        I: IntoIterator<Item = (K, SettingValue)>,
    {
        let items: Vec<(K, SettingValue)> = updates.into_iter().collect();
        if items.is_empty() {
            return Ok(Vec::new());
        }

        // Phase 1: Validate all updates without mutating any state (every duplicate item is validated).
        let mut resolved: Vec<(usize, SettingValue)> = Vec::with_capacity(items.len());
        let mut resolved_pos: HashMap<usize, usize> = HashMap::with_capacity(items.len());
        let mut first_error: Option<RegistryError> = None;
        let mut error_messages: Vec<String> = Vec::new();

        for (key, value) in items {
            let key_str = key.as_ref();
            match self.validate_value_for_key(key_str, &value) {
                Ok(()) => {
                    if let Some(&idx) = self.key_to_index.get(key_str) {
                        if let Some(&pos) = resolved_pos.get(&idx) {
                            resolved[pos].1 = value;
                        } else {
                            resolved_pos.insert(idx, resolved.len());
                            resolved.push((idx, value));
                        }
                    }
                }
                Err(err) => {
                    error_messages.push(err.to_string());
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
        }

        if let Some(err) = first_error {
            return if error_messages.len() == 1 {
                Err(err)
            } else {
                Err(RegistryError::BatchValidationFailed {
                    errors: error_messages,
                })
            };
        }

        // Phase 2: Commit all validated net-changing mutations atomically before invoking hooks.
        let mut events = Vec::with_capacity(resolved.len());
        let mut hot_indices = Vec::new();
        for (idx, value) in resolved {
            if self.entries[idx].current_value == value {
                continue;
            }
            let (event, hot_reloadable) = self.commit_validated_index(idx, value);
            self.recommended_applied_values.remove(&event.key);
            if hot_reloadable {
                hot_indices.push(events.len());
            }
            events.push(event);
        }

        // Phase 3: Fire hot-reload hooks now that the entire batch is committed.
        if !self.hot_reload_hooks.is_empty() {
            for event_idx in hot_indices {
                let evt = &events[event_idx];
                for hook in &self.hot_reload_hooks {
                    hook(evt);
                }
            }
        }

        Ok(events)
    }

    /// Applies all valid policies from a [`PolicyEngine`] onto this registry.
    ///
    /// - `Mandatory` policies override the current value and lock the key against user mutation/reset.
    /// - `Recommended` policies apply only when the setting is still at its default (or a prior
    ///   recommended policy value), leaving the user free to override it afterward.
    /// - Invalid or security-violating policy values are rejected without weakening validation.
    pub fn apply_policy_engine(&mut self, policy: &PolicyEngine) -> usize {
        self.mandatory_locked_keys.clear();
        let mut active_recommended_keys = HashSet::new();
        let mut applied = 0usize;

        for policy_entry in policy.iter_policies() {
            let Some(&idx) = self.key_to_index.get(&policy_entry.key) else {
                continue;
            };

            let coerced = {
                let setting = &self.entries[idx];
                coerce_value_for_target(&setting.default_value, &policy_entry.value)
            };

            match policy_entry.enforcement {
                PolicyEnforcement::Mandatory => {
                    if self.set_internal(&policy_entry.key, coerced, true).is_ok() {
                        self.mandatory_locked_keys.insert(policy_entry.key.clone());
                        self.recommended_applied_values.remove(&policy_entry.key);
                        applied += 1;
                    }
                }
                PolicyEnforcement::Recommended => {
                    active_recommended_keys.insert(policy_entry.key.as_str());
                    let can_apply_recommended = {
                        let setting = &self.entries[idx];
                        !setting.is_modified()
                            || self
                                .recommended_applied_values
                                .get(&policy_entry.key)
                                .is_some_and(|prev| *prev == setting.current_value)
                    };
                    if can_apply_recommended {
                        if let Ok(evt) = self.set_internal(&policy_entry.key, coerced, true) {
                            self.recommended_applied_values
                                .insert(policy_entry.key.clone(), evt.new_value);
                            applied += 1;
                        }
                    }
                }
            }
        }

        // Fail-closed: if mandatory system policy loading failed, lock core security keys.
        if policy.has_mandatory_load_failure() {
            for idx in 0..self.entries.len() {
                if is_fail_closed_security_key(&self.entries[idx].key) {
                    self.mandatory_locked_keys
                        .insert(self.entries[idx].key.clone());
                }
            }
        }

        // Prune stale recommended baselines for policies no longer present in `policy`.
        self.recommended_applied_values
            .retain(|k, _| active_recommended_keys.contains(k.as_str()));

        applied
    }

    /// Returns serializable diff rows for all settings whose current value differs from default,
    /// redacting sensitive secret values.
    pub fn diff_modified_settings(&self) -> Vec<SettingDiffRow> {
        self.modified_indices
            .iter()
            .map(|&idx| {
                let e = &self.entries[idx];
                let (default_value, current_value) = if e.is_sensitive() {
                    let redacted = SettingValue::Text(REDACTED_SECRET_PLACEHOLDER.to_string());
                    (redacted.clone(), redacted)
                } else {
                    (e.default_value.clone(), e.current_value.clone())
                };
                SettingDiffRow {
                    id: e.id,
                    key: e.key.clone(),
                    category: e.category,
                    subsystem: e.subsystem,
                    title: e.title.clone(),
                    default_value,
                    current_value,
                    hot_reloadable: e.hot_reloadable,
                    locked_by_policy: self.mandatory_locked_keys.contains(&e.key),
                }
            })
            .collect()
    }

    /// Returns borrowed tuples `(descriptor, default_value, current_value)` for all modified settings.
    pub fn diff_modified_entries(&self) -> Vec<(&SettingDescriptor, &SettingValue, &SettingValue)> {
        self.modified_indices
            .iter()
            .map(|&idx| {
                let e = &self.entries[idx];
                (e, &e.default_value, &e.current_value)
            })
            .collect()
    }

    /// Resets a single setting back to its schema default value (refused if locked by mandatory policy).
    pub fn reset_to_default(&mut self, key: &str) -> Result<HotReloadEvent, RegistryError> {
        let default_val = self
            .get(key)
            .ok_or_else(|| RegistryError::KeyNotFound(key.to_string()))?
            .default_value
            .clone();
        self.set(key, default_val)
    }

    fn reset_matching(&mut self, category_filter: Option<SettingCategory>) -> usize {
        let mut reset_count = 0usize;
        let has_hooks = !self.hot_reload_hooks.is_empty();
        let mut hot_reload_events = Vec::new();
        let entries = &mut self.entries;
        let mandatory_locked = &self.mandatory_locked_keys;
        let custom_validators = &self.custom_validators;
        let recommended_applied = &mut self.recommended_applied_values;
        let pending_restart = &mut self.pending_restart_keys;

        self.modified_indices.retain(|&idx| {
            let entry = &mut entries[idx];
            if category_filter.is_some_and(|cat| entry.category != cat) {
                return true;
            }
            if !entry.is_modified() {
                return false;
            }
            if mandatory_locked.contains(&entry.key) {
                return true;
            }
            if custom_validators
                .iter()
                .any(|v| v.applies_to(entry) && v.validate(entry, &entry.default_value).is_err())
            {
                return true;
            }
            reset_count += 1;
            recommended_applied.remove(&entry.key);
            if entry.hot_reloadable && has_hooks {
                let new_value = entry.default_value.clone();
                let old_value = std::mem::replace(&mut entry.current_value, new_value.clone());
                hot_reload_events.push(HotReloadEvent {
                    key: entry.key.clone(),
                    category: entry.category,
                    subsystem: entry.subsystem,
                    old_value,
                    new_value,
                    chromium_cli_arg: entry.to_chromium_cli_arg(),
                    requires_restart: false,
                });
            } else {
                entry.current_value = entry.default_value.clone();
                if !entry.hot_reloadable {
                    pending_restart.insert(entry.key.clone());
                }
            }
            false
        });

        for evt in &hot_reload_events {
            for hook in &self.hot_reload_hooks {
                hook(evt);
            }
        }
        reset_count
    }

    /// Resets all modified, non-policy-locked settings inside a single [`SettingCategory`]
    /// back to their factory defaults in O(M) time and returns the count reset.
    pub fn reset_category(&mut self, category: SettingCategory) -> usize {
        self.reset_matching(Some(category))
    }

    /// Resets all modified, non-policy-locked settings back to their factory defaults in O(M) time,
    /// firing hot-reload hooks only for hot-reloadable settings (and recording restart requirements
    /// for the rest), and returns the total count reset.
    pub fn reset_all_to_defaults(&mut self) -> usize {
        self.reset_matching(None)
    }

    /// Collects all active Chromium command-line switches generated by the registry.
    pub fn compile_chromium_command_line_switches(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(128);
        for entry in &self.entries {
            if let Some(arg) = entry.to_chromium_cli_arg() {
                out.push(arg);
            }
        }
        out
    }

    /// Executes a structured [`SettingsQuery`] against the registry with optional category,
    /// subsystem, fuzzy search, modified-only, and policy-locked-only filters.
    pub fn query<'a>(&'a self, query: SettingsQuery<'_>) -> VirtualizedViewport<'a> {
        compute_virtualized_query_indexed(
            &self.entries,
            &self.search_index,
            query
                .category
                .map(|cat| self.category_indices[cat.index()].as_slice()),
            Some(&self.modified_indices),
            &self.mandatory_locked_keys,
            query,
        )
    }

    /// Performs a virtualized fuzzy search across all 2,500+ settings for 200Hz+ UI rendering.
    pub fn query_virtualized<'a>(
        &'a self,
        category_filter: Option<SettingCategory>,
        search_query: &str,
        scroll_offset_px: usize,
        viewport_height_px: usize,
        row_height_px: usize,
    ) -> VirtualizedViewport<'a> {
        self.query_virtualized_filtered(
            category_filter,
            search_query,
            false,
            scroll_offset_px,
            viewport_height_px,
            row_height_px,
        )
    }

    /// Performs a virtualized fuzzy search with an optional `modified_only` filter.
    pub fn query_virtualized_filtered<'a>(
        &'a self,
        category: Option<SettingCategory>,
        query: &str,
        modified_only: bool,
        scroll_offset_px: usize,
        viewport_height_px: usize,
        row_height_px: usize,
    ) -> VirtualizedViewport<'a> {
        compute_virtualized_viewport_indexed(
            &self.entries,
            &self.search_index,
            category,
            category.map(|cat| self.category_indices[cat.index()].as_slice()),
            Some(&self.modified_indices),
            query,
            modified_only,
            scroll_offset_px,
            viewport_height_px,
            row_height_px,
            4,
        )
    }

    /// Exports modified or all settings to a TOML configuration document.
    pub fn export_toml(&self, only_modified: bool) -> Result<String, RegistryError> {
        if only_modified {
            Ok(export_toml_by_indices(
                &self.entries,
                self.modified_indices.iter().copied(),
            )?)
        } else {
            Ok(export_toml_borrowed(&self.entries, false)?)
        }
    }

    /// Exports only settings whose current value differs from their factory default as TOML.
    pub fn export_changed_toml(&self) -> Result<String, RegistryError> {
        self.export_toml(true)
    }

    /// Imports and applies all valid non-security-critical setting overrides from a TOML document,
    /// skipping obsolete, policy-locked, security-critical, corrupted, or invalid keys without
    /// aborting the remaining user settings.
    pub fn import_toml(&mut self, toml_str: &str) -> Result<usize, RegistryError> {
        self.import_toml_with_policy(toml_str, false)
    }

    /// Imports and applies valid setting overrides from a TOML document with explicit control over
    /// whether security-critical keys (`security.*`, `devtools.cdp.*`, `mullvad.*`, `network.*`,
    /// `vault.*`, etc.) may be mutated by the imported profile.
    pub fn import_toml_with_policy(
        &mut self,
        toml_str: &str,
        allow_security_critical: bool,
    ) -> Result<usize, RegistryError> {
        self.import_toml_with_report(toml_str, allow_security_critical)
            .map(|report| report.applied)
    }

    /// Imports valid setting overrides from a pre-parsed [`TomlSettingsSnapshot`] with scalar
    /// coercion and explicit control over whether security-critical keys may be mutated.
    pub fn import_snapshot_with_policy(
        &mut self,
        snapshot: TomlSettingsSnapshot,
        allow_security_critical: bool,
    ) -> Result<usize, RegistryError> {
        self.import_snapshot_with_report(snapshot, allow_security_critical)
            .map(|report| report.applied)
    }

    /// Imports valid setting overrides from a pre-parsed [`TomlSettingsSnapshot`] with version
    /// validation, atomic staging, scalar coercion, and a detailed [`TomlImportReport`].
    pub fn import_snapshot_with_report(
        &mut self,
        snapshot: TomlSettingsSnapshot,
        allow_security_critical: bool,
    ) -> Result<TomlImportReport, RegistryError> {
        const EXPECTED_SNAPSHOT_VERSION: &str = "1.0.0";
        if snapshot.version != EXPECTED_SNAPSHOT_VERSION {
            return Err(RegistryError::ConstraintViolation {
                key: "<snapshot.version>".to_string(),
                value: SettingValue::Text(snapshot.version),
            });
        }

        // Phase 1: Validate and stage all accepted overrides before mutating registry or firing hooks.
        let mut staged: Vec<(usize, SettingValue)> = Vec::new();
        let mut skipped_keys = Vec::new();
        for (k, v) in snapshot.overrides {
            if !allow_security_critical && is_security_critical_import_key(&k) {
                skipped_keys.push(k);
                continue;
            }
            let Some(&idx) = self.key_to_index.get(&k) else {
                skipped_keys.push(k);
                continue;
            };
            let coerced = coerce_value_for_target(&self.entries[idx].default_value, &v);
            if self.validate_value_for_key(&k, &coerced).is_ok() {
                staged.push((idx, coerced));
            } else {
                skipped_keys.push(k);
            }
        }

        // Phase 2: Commit staged entries atomically before notifying hot-reload listeners.
        let applied = staged.len();
        let mut hot_events = Vec::new();
        for (idx, value) in staged {
            let (event, hot_reloadable) = self.commit_validated_index(idx, value);
            self.recommended_applied_values.remove(&event.key);
            if hot_reloadable {
                hot_events.push(event);
            }
        }

        // Phase 3: Fire hot-reload hooks now that all updates are committed.
        if !self.hot_reload_hooks.is_empty() {
            for evt in &hot_events {
                for hook in &self.hot_reload_hooks {
                    hook(evt);
                }
            }
        }

        Ok(TomlImportReport {
            applied,
            corrupted_keys: Vec::new(),
            skipped_keys,
        })
    }

    /// Imports valid setting overrides from a TOML snapshot with per-entry corruption isolation
    /// and scalar coercion, returning a detailed [`TomlImportReport`].
    pub fn import_toml_with_report(
        &mut self,
        toml_str: &str,
        allow_security_critical: bool,
    ) -> Result<TomlImportReport, RegistryError> {
        if toml_str.len() > MAX_IMPORT_SNAPSHOT_BYTES {
            return Err(RegistryError::ConstraintViolation {
                key: "<import_toml>".to_string(),
                value: SettingValue::Int(toml_str.len() as i64),
            });
        }
        let (snap, corrupted_keys) = TomlSettingsSnapshot::from_toml_str_resilient(toml_str)?;
        let mut report = self.import_snapshot_with_report(snap, allow_security_critical)?;
        report.corrupted_keys = corrupted_keys;
        Ok(report)
    }

    /// Exports modified or all settings to a pretty-printed JSON snapshot document,
    /// omitting sensitive/secret entries.
    pub fn export_json(&self, modified_only: bool) -> Result<String, String> {
        let mut overrides = BTreeMap::new();
        if modified_only {
            for &idx in &self.modified_indices {
                let entry = &self.entries[idx];
                if !entry.is_sensitive() {
                    overrides.insert(entry.key.as_str(), &entry.current_value);
                }
            }
        } else {
            for entry in &self.entries {
                if !entry.is_sensitive() {
                    overrides.insert(entry.key.as_str(), &entry.current_value);
                }
            }
        }
        let snapshot = JsonSettingsSnapshotRef {
            version: "1.0.0",
            modified_only,
            count: overrides.len(),
            overrides,
        };
        serde_json::to_string_pretty(&snapshot)
            .map_err(|e| format!("Failed to serialize settings JSON: {}", e))
    }

    /// Exports only settings whose current value differs from their factory default as JSON.
    pub fn export_changed_json(&self) -> Result<String, String> {
        self.export_json(true)
    }

    /// Exports a rich changed-from-default JSON diff report containing both `default_value` and
    /// `current_value`, category/subsystem metadata, policy lock status, and restart state.
    pub fn export_diff_json(&self) -> Result<String, String> {
        let changes = self.diff_modified_settings();
        let report = JsonSettingsDiffExport {
            version: "1.0.0",
            modified_count: changes.len(),
            requires_restart: self.requires_restart(),
            pending_restart_keys: self.pending_restart_keys(),
            changes,
        };
        serde_json::to_string_pretty(&report)
            .map_err(|e| format!("Failed to serialize settings diff JSON: {}", e))
    }

    /// Imports and applies all valid non-security-critical setting overrides from a JSON snapshot
    /// (either the structured envelope produced by [`Self::export_json`] or a flat `{"key": value}`
    /// map), skipping unknown, invalid, policy-locked, or security-critical keys without aborting
    /// valid overrides.
    pub fn import_json(&mut self, json: &str) -> Result<usize, String> {
        self.import_json_with_policy(json, false)
    }

    /// Imports and applies valid setting overrides from a JSON snapshot with explicit control
    /// over whether security-critical keys may be mutated by the imported profile.
    pub fn import_json_with_policy(
        &mut self,
        json: &str,
        allow_security_critical: bool,
    ) -> Result<usize, String> {
        self.import_json_with_report(json, allow_security_critical)
            .map(|report| report.applied)
    }

    /// Imports valid setting overrides from a JSON snapshot with version and envelope validation,
    /// atomic staging, and a unified [`TomlImportReport`] containing applied, skipped, and
    /// corrupted keys.
    pub fn import_json_with_report(
        &mut self,
        json: &str,
        allow_security_critical: bool,
    ) -> Result<TomlImportReport, String> {
        const EXPECTED_SNAPSHOT_VERSION: &str = "1.0.0";
        if json.len() > MAX_IMPORT_SNAPSHOT_BYTES {
            return Err(format!(
                "Settings JSON exceeds maximum allowed size ({} bytes)",
                MAX_IMPORT_SNAPSHOT_BYTES
            ));
        }
        let root: JsonValue = serde_json::from_str(json)
            .map_err(|e| format!("Failed to parse settings JSON: {}", e))?;

        let Some(obj) = root.as_object() else {
            return Err("Settings JSON root must be an object".to_string());
        };

        let has_envelope_keys = obj.contains_key("version")
            || obj.contains_key("modified_only")
            || obj.contains_key("count");

        if let Some(ver_val) = obj.get("version") {
            let Some(ver_str) = ver_val.as_str() else {
                return Err("Settings JSON field 'version' must be a string".to_string());
            };
            if ver_str != EXPECTED_SNAPSHOT_VERSION {
                return Err(format!(
                    "Unsupported settings JSON snapshot version '{}' (expected '{}')",
                    ver_str, EXPECTED_SNAPSHOT_VERSION
                ));
            }
        }

        let map_obj = match obj.get("overrides") {
            Some(overrides_val) => match overrides_val.as_object() {
                Some(overrides_map) => overrides_map,
                None => {
                    return Err(
                        "Settings JSON field 'overrides' must be a JSON object".to_string()
                    );
                }
            },
            None if has_envelope_keys => {
                return Err(
                    "Settings JSON envelope missing required 'overrides' object".to_string()
                );
            }
            None => obj,
        };

        // Phase 1: Validate and stage all accepted overrides before mutating registry or firing hooks.
        let mut staged: Vec<(usize, SettingValue)> = Vec::new();
        let mut skipped_keys = Vec::new();
        let mut corrupted_keys = Vec::new();
        for (key, raw_val) in map_obj {
            if !allow_security_critical && is_security_critical_import_key(key) {
                skipped_keys.push(key.clone());
                continue;
            }
            let Some(&idx) = self.key_to_index.get(key) else {
                skipped_keys.push(key.clone());
                continue;
            };
            let Ok(parsed_val) = json_value_to_setting_value(raw_val) else {
                corrupted_keys.push(key.clone());
                continue;
            };
            let coerced = coerce_value_for_target(&self.entries[idx].default_value, &parsed_val);
            if self.validate_value_for_key(key, &coerced).is_ok() {
                staged.push((idx, coerced));
            } else {
                skipped_keys.push(key.clone());
            }
        }

        // Phase 2: Commit staged entries atomically before notifying hot-reload listeners.
        let applied = staged.len();
        let mut hot_events = Vec::new();
        for (idx, value) in staged {
            let (event, hot_reloadable) = self.commit_validated_index(idx, value);
            self.recommended_applied_values.remove(&event.key);
            if hot_reloadable {
                hot_events.push(event);
            }
        }

        // Phase 3: Fire hot-reload hooks now that all updates are committed.
        if !self.hot_reload_hooks.is_empty() {
            for evt in &hot_events {
                for hook in &self.hot_reload_hooks {
                    hook(evt);
                }
            }
        }

        Ok(TomlImportReport {
            applied,
            corrupted_keys,
            skipped_keys,
        })
    }

    /// Exports settings to a transactional SQLite SQL script (omitting sensitive entries).
    pub fn export_sqlite_sql(&self, only_modified: bool) -> String {
        if only_modified {
            export_sqlite_transaction_sql_by_indices(
                &self.entries,
                self.modified_indices.iter().copied(),
            )
        } else {
            export_sqlite_transaction_sql(&self.entries, false)
        }
    }

    /// Fallible SQLite transaction export propagating serialization errors instead of silently
    /// substituting empty strings.
    pub fn export_sqlite_sql_checked(&self, only_modified: bool) -> Result<String, String> {
        if only_modified {
            export_sqlite_transaction_sql_by_indices_checked(
                &self.entries,
                self.modified_indices.iter().copied(),
            )
        } else {
            export_sqlite_transaction_sql_checked(&self.entries, false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn test_registry_exceeds_2000_settings_and_category_minimums() {
        let registry = SettingsRegistry::new();
        assert!(
            registry.len() >= 2000,
            "Expected >= 2000 settings, got {}",
            registry.len()
        );

        let sec = registry.count_by_category(SettingCategory::SecurityHardening);
        let priv_af = registry.count_by_category(SettingCategory::PrivacyAntiFingerprinting);
        let net = registry.count_by_category(SettingCategory::NetworkDnsHttp3);
        let mullvad = registry.count_by_category(SettingCategory::MullvadWireGuard);
        let gpu = registry.count_by_category(SettingCategory::RenderingGpuPerformance);
        let vault = registry.count_by_category(SettingCategory::PasswordManagerCrypto);
        let media = registry.count_by_category(SettingCategory::MediaAudioVideo);
        let ui = registry.count_by_category(SettingCategory::ThemesCursorsUiUx);

        assert!(sec >= 400, "SecurityHardening required 400+, got {}", sec);
        assert!(priv_af >= 350, "PrivacyAntiFingerprinting required 350+, got {}", priv_af);
        assert!(net >= 300, "NetworkDnsHttp3 required 300+, got {}", net);
        assert!(mullvad >= 150, "MullvadWireGuard required 150+, got {}", mullvad);
        assert!(gpu >= 300, "RenderingGpuPerformance required 300+, got {}", gpu);
        assert!(vault >= 150, "PasswordManagerCrypto required 150+, got {}", vault);
        assert!(media >= 150, "MediaAudioVideo required 150+, got {}", media);
        assert!(ui >= 250, "ThemesCursorsUiUx required 250+, got {}", ui);

        // Ensure all setting keys are 100% unique
        assert_eq!(registry.key_to_index.len(), registry.len());
    }

    #[test]
    fn test_hot_reload_and_toml_roundtrip() {
        let mut registry = SettingsRegistry::new();
        let events_fired = Arc::new(AtomicUsize::new(0));
        let events_clone = Arc::clone(&events_fired);

        registry.register_hot_reload_hook(Arc::new(move |_evt| {
            events_clone.fetch_add(1, Ordering::SeqCst);
        }));

        registry
            .set("media.audio.volume_boost_percent", SettingValue::Float(350.0))
            .expect("Valid 350% volume boost");
        assert_eq!(events_fired.load(Ordering::SeqCst), 1);

        // Out-of-bounds constraint violation (> 400%)
        assert!(registry
            .set("media.audio.volume_boost_percent", SettingValue::Float(450.0))
            .is_err());

        let toml_out = registry.export_toml(true).expect("Export TOML");
        assert!(toml_out.contains("media.audio.volume_boost_percent"));

        let mut second_registry = SettingsRegistry::new();
        let count = second_registry.import_toml(&toml_out).expect("Import TOML");
        assert_eq!(count, 1);
        assert_eq!(
            second_registry
                .get("media.audio.volume_boost_percent")
                .unwrap()
                .current_value,
            SettingValue::Float(350.0)
        );
    }

    #[test]
    fn test_virtualized_fuzzy_search() {
        let registry = SettingsRegistry::new();
        let vp = registry.query_virtualized(None, "mullvad daita", 0, 600, 54);
        assert!(vp.total_matching_items >= 5);
        assert!(!vp.visible_slice.is_empty());
        assert!(vp.visible_slice[0].key.contains("daita"));
    }

    #[test]
    fn test_hot_reload_gated_by_hot_reloadable_flag() {
        let mut registry = SettingsRegistry::new();
        let fired_keys = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let fired_clone = Arc::clone(&fired_keys);

        registry.register_hot_reload_hook(Arc::new(move |evt| {
            fired_clone.lock().unwrap().push(evt.key.clone());
        }));

        // Non-hot-reloadable setting must NOT trigger hook and must record pending restart.
        let evt_restart = registry
            .set("security.sandbox.level", SettingValue::Int(2))
            .expect("Valid sandbox level");
        assert!(evt_restart.requires_restart);
        assert!(fired_keys.lock().unwrap().is_empty());
        assert!(registry.requires_restart());
        assert_eq!(
            registry.pending_restart_keys(),
            vec!["security.sandbox.level".to_string()]
        );

        // Hot-reloadable setting MUST trigger hook and must NOT add to pending restart keys.
        let evt_live = registry
            .set_value("media.audio.volume_boost_percent", SettingValue::Float(250.0))
            .expect("Valid volume boost");
        assert!(!evt_live.requires_restart);
        assert_eq!(
            *fired_keys.lock().unwrap(),
            vec!["media.audio.volume_boost_percent".to_string()]
        );
        assert_eq!(
            registry.pending_restart_keys(),
            vec!["security.sandbox.level".to_string()]
        );

        // Resetting all restores both settings, only firing hook for the hot-reloadable one.
        registry.clear_pending_restart();
        fired_keys.lock().unwrap().clear();
        let reset_count = registry.reset_all_to_defaults();
        assert_eq!(reset_count, 2);
        assert_eq!(
            *fired_keys.lock().unwrap(),
            vec!["media.audio.volume_boost_percent".to_string()]
        );
        assert_eq!(
            registry.pending_restart_keys(),
            vec!["security.sandbox.level".to_string()]
        );
    }

    #[test]
    fn test_set_value_and_import_toml_reject_malicious_values() {
        let mut registry = SettingsRegistry::new();

        // Direct set / set_value rejections
        assert!(registry
            .set_value(
                "network.proxy.global_socks5_endpoint",
                SettingValue::Text("socks5h://10.64.0.1:1080 --no-sandbox".into()),
            )
            .is_err());
        assert!(registry
            .set_value(
                "vault.storage.file_path",
                SettingValue::Text("../../../etc/passwd".into()),
            )
            .is_err());
        assert!(registry
            .set_value(
                "mullvad.api.endpoint_url",
                SettingValue::Text("javascript:alert(1)".into()),
            )
            .is_err());
        assert!(registry
            .set_value(
                "privacy.user_agent.uniform_frozen_string",
                SettingValue::Text("Mozilla/5.0\r\n--no-sandbox".into()),
            )
            .is_err());

        // TOML import skips malicious overrides while still applying safe ones
        let malicious_toml = r#"
version = "1.0.0"

[overrides."network.proxy.global_socks5_endpoint"]
type = "Text"
value = "socks5h://10.64.0.1:1080 --disable-web-security"

[overrides."vault.storage.file_path"]
type = "Text"
value = "../../etc/shadow"

[overrides."mullvad.api.endpoint_url"]
type = "Text"
value = "file:///etc/passwd"

[overrides."network.dns.primary_doq_endpoint"]
type = "Text"
value = "quic://dns.quad9.net:853"
"#;
        let applied_untrusted = registry.import_toml(malicious_toml).expect("Parse TOML");
        assert_eq!(applied_untrusted, 0);

        let applied = registry
            .import_toml_with_policy(malicious_toml, true)
            .expect("Parse TOML");
        assert_eq!(applied, 1);
        assert_eq!(
            registry.get("network.dns.primary_doq_endpoint").unwrap().current_value,
            SettingValue::Text("quic://dns.quad9.net:853".into())
        );
        assert_eq!(
            registry.get("network.proxy.global_socks5_endpoint").unwrap().current_value,
            SettingValue::Text(String::new())
        );
    }

    #[test]
    fn test_compiled_chromium_switches_are_safe_and_accurate() {
        let registry = SettingsRegistry::new();
        let switches = registry.compile_chromium_command_line_switches();

        assert!(
            !switches.iter().any(|s| s.ends_with("=false")),
            "Must never emit `=false` for boolean switches"
        );
        assert!(!switches.iter().any(|s| s == "--jitless" || s.starts_with("--jitless=")));
        assert!(
            !switches.iter().any(|s| s == "--proxy-server="),
            "Must never emit empty `--proxy-server=`"
        );
        assert!(
            switches.iter().any(|s| s == "--disk-cache-size=1073741824"),
            "Expected 1024 MiB disk-cache-size to be converted to 1073741824 bytes"
        );
        for sw in &switches {
            assert!(!sw.contains('\0') && !sw.contains('\r') && !sw.contains('\n'));
        }
    }

    #[test]
    fn test_roadmap_nine_categories_exceed_2400_keys_and_all_namespaces_present() {
        let registry = SettingsRegistry::new();
        assert_eq!(SettingCategory::ALL.len(), 9);
        assert_eq!(SettingCategory::all().len(), 9);
        assert!(SettingCategory::all().contains(&SettingCategory::ExtensionsPwaEcosystem));
        assert_eq!(registry.category_counts().len(), 9);

        assert!(
            registry.len() > 2400,
            "Expected > 2,400 settings after Master Roadmap expansion, got {}",
            registry.len()
        );

        let ext_count = registry.count_by_category(SettingCategory::ExtensionsPwaEcosystem);
        assert!(
            ext_count >= 45,
            "ExtensionsPwaEcosystem required >= 45 settings, got {}",
            ext_count
        );

        // Verify every single Master Roadmap namespace is populated and reachable
        for expected_prefix in [
            "extensions.",
            "userscripts.",
            "pwa.",
            "bookmarks.",
            "collections.",
            "notes.",
            "reading_list.",
            "reader.",
            "pdf.",
            "capture.",
            "print.",
            "page_tools.",
            "downloads.",
            "omnibox.",
            "search.",
            "history.",
            "session.",
            "shields.",
            "privacy.gpc.",
            "privacy.forgetful.",
            "permissions.",
            "devtools.",
            "performance.",
            "profiles.",
            "translate.",
            "accessibility.",
            "sync.",
            "ui.sidebar.",
            "ui.split_view.",
            "ui.command_palette.",
            "ui.command_chains.",
            "ui.gestures.",
            "ui.boosts.",
            "ui.custom_css.",
            "ui.ntp.",
            "ui.statusbar.",
            "ui.address_bar.",
            "ui.layout.",
            "ui.window.",
            "ui.theme.color_scheme_mode",
            "ui.theme.schedule.",
            "ui.theme.adaptive_site_accent.",
            "vault.trash.",
            "vault.biometric.",
            "vault.pin.",
            "vault.payment.",
            "vault.alias.",
        ] {
            assert!(
                registry
                    .all_entries()
                    .iter()
                    .any(|e| e.key.starts_with(expected_prefix)),
                "Missing expected Master Roadmap namespace prefix: {}",
                expected_prefix
            );
        }

        // Verify all new TargetSubsystem variants are represented in the live catalog
        for subsystem in [
            TargetSubsystem::ExtensionRuntime,
            TargetSubsystem::UserscriptEngine,
            TargetSubsystem::PwaHost,
            TargetSubsystem::SyncEngine,
            TargetSubsystem::TranslateEngine,
            TargetSubsystem::AccessibilityEngine,
            TargetSubsystem::DevToolsEngine,
        ] {
            assert!(
                registry.all_entries().iter().any(|e| e.subsystem == subsystem),
                "Subsystem {:?} has no registered settings",
                subsystem
            );
            assert!(!subsystem.slug().is_empty());
        }
    }

    #[test]
    fn test_diff_modified_settings_reset_category_and_virtualized_filtered() {
        let mut registry = SettingsRegistry::new();
        assert!(registry.diff_modified_settings().is_empty());

        registry
            .set("extensions.developer_mode.enabled", SettingValue::Bool(true))
            .unwrap();
        registry
            .set("pwa.window.tabbed_application_mode", SettingValue::Bool(true))
            .unwrap();
        registry
            .set("downloads.parallel.max_segments_per_file", SettingValue::Int(16))
            .unwrap();

        let diffs = registry.diff_modified_settings();
        assert_eq!(diffs.len(), 3);
        let serialized_diffs = serde_json::to_string(&diffs).expect("SettingDiffRow serializes to JSON");
        assert!(serialized_diffs.contains("extensions.developer_mode.enabled"));
        assert_eq!(registry.diff_modified_entries().len(), 3);

        // query_virtualized_filtered with modified_only = true returns strictly modified settings
        let vp_all_mod = registry.query_virtualized_filtered(None, "", true, 0, 800, 54);
        assert_eq!(vp_all_mod.total_matching_items, 3);

        let vp_ext_mod = registry.query_virtualized_filtered(
            Some(SettingCategory::ExtensionsPwaEcosystem),
            "",
            true,
            0,
            800,
            54,
        );
        assert_eq!(vp_ext_mod.total_matching_items, 2);

        // reset_category resets only ExtensionsPwaEcosystem, leaving NetworkDnsHttp3 intact
        let reset_ext = registry.reset_category(SettingCategory::ExtensionsPwaEcosystem);
        assert_eq!(reset_ext, 2);
        assert_eq!(registry.diff_modified_settings().len(), 1);
        assert_eq!(
            registry.diff_modified_settings()[0].key,
            "downloads.parallel.max_segments_per_file"
        );
    }

    #[test]
    fn test_export_json_and_import_json_roundtrip_and_security() {
        let mut registry = SettingsRegistry::new();
        registry
            .set("ui.theme.color_scheme_mode", SettingValue::Text("scheduled".into()))
            .unwrap();
        registry
            .set("accessibility.focus_ring.color_hex", SettingValue::ColorHex("#FF00AA".into()))
            .unwrap();
        registry
            .set("performance.limiter.ram_hard_cap_mb", SettingValue::Int(16384))
            .unwrap();

        let json_out = registry.export_json(true).expect("Export JSON");
        assert!(json_out.contains("\"count\": 3"));
        assert!(json_out.contains("ui.theme.color_scheme_mode"));

        let mut second = SettingsRegistry::new();
        let imported = second.import_json(&json_out).expect("Import JSON snapshot");
        assert_eq!(imported, 3);
        assert_eq!(
            second.get("ui.theme.color_scheme_mode").unwrap().current_value,
            SettingValue::Text("scheduled".into())
        );
        assert_eq!(
            second.get("accessibility.focus_ring.color_hex").unwrap().current_value,
            SettingValue::ColorHex("#FF00AA".into())
        );

        // Flat JSON import with scalar coercion + malicious value rejection
        let flat_json = r##"{
            "ui.gestures.trail_color_hex": "#00FFCC",
            "accessibility.tts.speech_rate": 2,
            "vault.storage.file_path": "../../etc/passwd",
            "unknown.obsolete.key": true
        }"##;
        let flat_applied = second.import_json(flat_json).expect("Import flat JSON");
        assert_eq!(flat_applied, 2);
        assert_eq!(
            second.get("ui.gestures.trail_color_hex").unwrap().current_value,
            SettingValue::ColorHex("#00FFCC".into())
        );
        assert_eq!(
            second.get("accessibility.tts.speech_rate").unwrap().current_value,
            SettingValue::Float(2.0)
        );
        assert_ne!(
            second.get("vault.storage.file_path").unwrap().current_value,
            SettingValue::Text("../../etc/passwd".into())
        );

        // Malformed JSON must return Err
        assert!(second.import_json("{ invalid json").is_err());

        // Security-critical keys must NOT be overwritten via default `import_json`
        let security_override_json = r##"{
            "security.sandbox.level": 0,
            "devtools.cdp.remote_debugging_enabled": true,
            "mullvad.killswitch.strict_socket_drop": false,
            "extensions.developer_mode.enabled": true,
            "translate.engine.custom_endpoint_url": "https://translate.example.org/v2",
            "ui.sidebar.position": "right"
        }"##;
        let orig_sandbox = second.get("security.sandbox.level").unwrap().current_value.clone();
        let orig_cdp = second
            .get("devtools.cdp.remote_debugging_enabled")
            .unwrap()
            .current_value
            .clone();
        let orig_dev = second
            .get("extensions.developer_mode.enabled")
            .unwrap()
            .current_value
            .clone();
        let applied_safe = second
            .import_json(security_override_json)
            .expect("Import JSON filtering security keys");
        assert_eq!(applied_safe, 1);
        assert_eq!(second.get("security.sandbox.level").unwrap().current_value, orig_sandbox);
        assert_eq!(
            second.get("devtools.cdp.remote_debugging_enabled").unwrap().current_value,
            orig_cdp
        );
        assert_eq!(
            second.get("extensions.developer_mode.enabled").unwrap().current_value,
            orig_dev
        );
        assert_eq!(
            second.get("ui.sidebar.position").unwrap().current_value,
            SettingValue::Text("right".into())
        );

        // Explicit opt-in policy allows valid security-critical overrides
        let applied_priv = second
            .import_json_with_policy(
                r#"{"extensions.developer_mode.enabled": true}"#,
                true,
            )
            .expect("Privileged import");
        assert_eq!(applied_priv, 1);
        assert_eq!(
            second.get("extensions.developer_mode.enabled").unwrap().current_value,
            SettingValue::Bool(true)
        );

        // Oversized JSON and TOML snapshots are rejected
        let oversized = " ".repeat(MAX_IMPORT_SNAPSHOT_BYTES + 16);
        assert!(second.import_json(&oversized).is_err());
        assert!(second.import_toml(&oversized).is_err());
    }

    #[test]
    fn test_import_toml_and_json_block_security_critical_overrides_by_default() {
        let mut registry = SettingsRegistry::new();
        let orig_sandbox = registry.get("security.sandbox.level").unwrap().current_value.clone();
        let orig_cdp = registry
            .get("devtools.cdp.remote_debugging_enabled")
            .unwrap()
            .current_value
            .clone();
        let orig_ks = registry
            .get("mullvad.killswitch.strict_socket_drop")
            .unwrap()
            .current_value
            .clone();

        let untrusted_toml = r#"
version = "1.0.0"

[overrides."security.sandbox.level"]
type = "Int"
value = 1

[overrides."devtools.cdp.remote_debugging_enabled"]
type = "Bool"
value = true

[overrides."mullvad.killswitch.strict_socket_drop"]
type = "Bool"
value = false

[overrides."ui.sidebar.position"]
type = "Text"
value = "right"
"#;

        // Default `import_toml` is fail-closed: blocks security-critical keys while applying safe UI keys.
        let applied_default = registry.import_toml(untrusted_toml).expect("Parse TOML");
        assert_eq!(applied_default, 1);
        assert_eq!(registry.get("security.sandbox.level").unwrap().current_value, orig_sandbox);
        assert_eq!(
            registry
                .get("devtools.cdp.remote_debugging_enabled")
                .unwrap()
                .current_value,
            orig_cdp
        );
        assert_eq!(
            registry
                .get("mullvad.killswitch.strict_socket_drop")
                .unwrap()
                .current_value,
            orig_ks
        );
        assert_eq!(
            registry.get("ui.sidebar.position").unwrap().current_value,
            SettingValue::Text("right".into())
        );

        // Trusted local persistence (`import_toml_with_policy(..., true)`) restores valid security-critical keys.
        let applied_trusted = registry
            .import_toml_with_policy(untrusted_toml, true)
            .expect("Parse trusted TOML");
        assert_eq!(applied_trusted, 4);
        assert_eq!(
            registry.get("security.sandbox.level").unwrap().current_value,
            SettingValue::Int(1)
        );
        assert_eq!(
            registry
                .get("mullvad.killswitch.strict_socket_drop")
                .unwrap()
                .current_value,
            SettingValue::Bool(false)
        );
        assert_eq!(
            registry
                .get("devtools.cdp.remote_debugging_enabled")
                .unwrap()
                .current_value,
            SettingValue::Bool(true)
        );

        // `import_json` blocks newly added security-critical prefixes while applying safe keys.
        let mut json_reg = SettingsRegistry::new();
        let orig_dns = json_reg
            .get("network.dns.primary_doq_endpoint")
            .unwrap()
            .current_value
            .clone();
        let orig_wg = json_reg
            .get("mullvad.wireguard.enabled")
            .unwrap()
            .current_value
            .clone();
        let orig_perm = json_reg
            .get("permissions.default.geolocation")
            .map(|e| e.current_value.clone());
        let ext_sec_key = json_reg
            .all_entries()
            .iter()
            .find(|e| e.key.starts_with("extensions.security.") && matches!(e.default_value, SettingValue::Bool(_)))
            .map(|e| (e.key.clone(), e.current_value.clone()));
        let perm_key = json_reg
            .all_entries()
            .iter()
            .find(|e| e.key.starts_with("permissions.default."))
            .map(|e| (e.key.clone(), e.current_value.clone()));

        assert!(is_security_critical_import_key("network.dns.primary_doq_endpoint"));
        assert!(is_security_critical_import_key("mullvad.wireguard.enabled"));
        assert!(is_security_critical_import_key("mullvad.account.number_16_digit"));
        assert!(is_security_critical_import_key("sync.transport.relay_url"));
        assert!(is_security_critical_import_key("extensions.security.allow_unsigned"));
        assert!(is_security_critical_import_key("extensions.permissions.auto_grant"));
        assert!(is_security_critical_import_key("extensions.store.custom_url"));
        assert!(is_security_critical_import_key("downloads.security.safe_browsing"));
        assert!(is_security_critical_import_key("downloads.storage.default_dir_path"));
        assert!(is_security_critical_import_key("permissions.default.camera"));
        assert!(is_security_critical_import_key("pdf.security.enable_javascript"));
        assert!(is_security_critical_import_key("userscripts.engine.enabled"));
        assert!(is_security_critical_import_key("userscripts.updates.auto_update"));
        assert!(is_security_critical_import_key("vault.autofill.auto_submit"));
        assert!(is_security_critical_import_key("vault.alias.api_endpoint"));

        let mut payload = serde_json::Map::new();
        payload.insert(
            "network.dns.primary_doq_endpoint".into(),
            serde_json::Value::String("quic://dns.quad9.net:853".into()),
        );
        payload.insert(
            "mullvad.wireguard.enabled".into(),
            serde_json::Value::Bool(false),
        );
        if let Some((ref k, ref v)) = ext_sec_key {
            let flipped = !v.as_bool().unwrap_or(false);
            payload.insert(k.clone(), serde_json::Value::Bool(flipped));
        }
        if let Some((ref k, ref v)) = perm_key {
            let mutated = match v {
                SettingValue::Bool(b) => serde_json::Value::Bool(!b),
                SettingValue::Text(_) => serde_json::Value::String("allow".into()),
                SettingValue::Int(i) => serde_json::Value::Number((i + 1).into()),
                _ => serde_json::Value::Bool(true),
            };
            payload.insert(k.clone(), mutated);
        }
        payload.insert(
            "ui.sidebar.position".into(),
            serde_json::Value::String("right".into()),
        );

        let raw_json = serde_json::Value::Object(payload).to_string();
        let applied_json = json_reg.import_json(&raw_json).expect("Import JSON");
        assert_eq!(applied_json, 1);
        assert_eq!(
            json_reg
                .get("network.dns.primary_doq_endpoint")
                .unwrap()
                .current_value,
            orig_dns
        );
        assert_eq!(
            json_reg
                .get("mullvad.wireguard.enabled")
                .unwrap()
                .current_value,
            orig_wg
        );
        if let Some((k, orig)) = ext_sec_key {
            assert_eq!(json_reg.get(&k).unwrap().current_value, orig);
        }
        if let Some((k, orig)) = perm_key {
            assert_eq!(json_reg.get(&k).unwrap().current_value, orig);
        }
        if let Some(orig) = orig_perm {
            assert_eq!(
                json_reg.get("permissions.default.geolocation").unwrap().current_value,
                orig
            );
        }
        assert_eq!(
            json_reg.get("ui.sidebar.position").unwrap().current_value,
            SettingValue::Text("right".into())
        );
    }

    #[test]
    fn test_policy_engine_application_and_mandatory_locking() {
        let mut registry = SettingsRegistry::new();
        let mut policy = PolicyEngine::new();

        policy
            .load_json_str(
                r#"{
                    "devtools.cdp.remote_debugging_enabled": {
                        "value": false,
                        "enforcement": "Mandatory",
                        "scope": "machine"
                    },
                    "security.sandbox.level": {
                        "value": 3,
                        "enforcement": "Mandatory",
                        "scope": "machine"
                    },
                    "ui.sidebar.position": {
                        "value": "right",
                        "enforcement": "Recommended",
                        "scope": "user"
                    },
                    "vault.storage.file_path": {
                        "value": "../../../etc/shadow",
                        "enforcement": "Mandatory",
                        "scope": "machine"
                    }
                }"#,
                PolicySource::LinuxManagedJson,
                PolicyEnforcement::Mandatory,
                "machine",
            )
            .expect("Parse policy JSON");

        let applied = policy.apply_to_registry(&mut registry);
        // 3 valid policies applied; malicious path traversal policy must be rejected
        assert_eq!(applied, 3);
        assert!(registry.is_policy_locked("devtools.cdp.remote_debugging_enabled"));
        assert!(registry.is_policy_locked("security.sandbox.level"));
        assert!(!registry.is_policy_locked("ui.sidebar.position"));
        assert!(!registry.is_policy_locked("vault.storage.file_path"));

        // Mandatory keys reject set, reset_to_default, reset_category, reset_all, import_json
        assert!(matches!(
            registry.set("security.sandbox.level", SettingValue::Int(1)),
            Err(RegistryError::PolicyLocked { .. })
        ));
        assert!(matches!(
            registry.reset_to_default("security.sandbox.level"),
            Err(RegistryError::PolicyLocked { .. })
        ));
        assert_eq!(registry.reset_category(SettingCategory::SecurityHardening), 0);
        assert_eq!(
            registry.get("security.sandbox.level").unwrap().current_value,
            SettingValue::Int(3)
        );

        // Diff reports locked_by_policy = true for modified mandatory setting
        let diffs = registry.diff_modified_settings();
        let sandbox_diff = diffs
            .iter()
            .find(|r| r.key == "security.sandbox.level")
            .expect("sandbox diff row");
        assert!(sandbox_diff.locked_by_policy);

        // Recommended policy WAS applied initially, and user CAN freely override it
        assert_eq!(
            registry.get("ui.sidebar.position").unwrap().current_value,
            SettingValue::Text("right".into())
        );
        registry
            .set("ui.sidebar.position", SettingValue::Text("left".into()))
            .expect("User may override Recommended policy");
        assert_eq!(
            registry.get("ui.sidebar.position").unwrap().current_value,
            SettingValue::Text("left".into())
        );

        // reset_all_to_defaults never resets Mandatory-locked settings
        registry
            .set("downloads.parallel.max_segments_per_file", SettingValue::Int(12))
            .unwrap();
        let reset_n = registry.reset_all_to_defaults();
        assert_eq!(reset_n, 1);
        assert_eq!(
            registry.get("security.sandbox.level").unwrap().current_value,
            SettingValue::Int(3)
        );
    }

    #[test]
    fn test_flags_store_reexported_api_end_to_end() {
        let mut store = FlagsStore::new();
        assert!(store.len() >= 35);
        assert!(store.get("enable-unsafe-webgpu").is_some());
        assert!(store.get("singularity-wgpu-shaders-200hz").is_some());
        assert!(store.get("singularity-zero-knowledge-sync").is_some());
        assert!(store.get("pwa-window-controls-overlay").is_some());
        assert!(store.get("singularity-remote-debugging-pipe-mux").is_some());

        store.set_flag("enable-unsafe-webgpu", 1).unwrap();
        store.set_flag("singularity-hover-preconnect-0rtt", 1).unwrap();
        assert!(store.has_pending_restart());

        let (en, _dis, sw) = store.compile_chromium_args();
        assert!(en.contains(&"WebGPU".to_string()));
        assert!(sw.contains(&"--enable-unsafe-webgpu".to_string()));
        assert!(sw.contains(&"--singularity-hover-preconnect-0rtt".to_string()));

        store.clear_pending_restart();
        assert!(!store.has_pending_restart());

        // Resetting after boot differs from boot state -> pending restart is true again
        store.reset_all();
        assert!(store.has_pending_restart());
    }

    fn assert_modified_indices_in_sync(registry: &SettingsRegistry, label: &str) {
        let expected: BTreeSet<usize> = registry
            .entries
            .iter()
            .enumerate()
            .filter_map(|(i, e)| e.is_modified().then_some(i))
            .collect();
        assert_eq!(
            registry.modified_indices, expected,
            "modified_indices drifted from actual modified entries at step: {label}"
        );
        // Verify diff_modified_settings / diff_modified_entries / export_*(true) parity
        let diff_rows = registry.diff_modified_settings();
        assert_eq!(diff_rows.len(), expected.len(), "diff_rows len at {label}");
        let diff_entries = registry.diff_modified_entries();
        assert_eq!(diff_entries.len(), expected.len(), "diff_entries len at {label}");
        let expected_keys: Vec<&str> = expected.iter().map(|&i| registry.entries[i].key.as_str()).collect();
        let actual_keys: Vec<&str> = diff_rows.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(actual_keys, expected_keys, "diff_rows order at {label}");

        // Export parity with full-scan storage functions
        assert_eq!(
            registry.export_toml(true).unwrap(),
            export_toml_borrowed(&registry.entries, true).unwrap(),
            "export_toml(true) mismatch at {label}"
        );
        assert_eq!(
            registry.export_sqlite_sql(true),
            export_sqlite_transaction_sql(&registry.entries, true),
            "export_sqlite_sql(true) mismatch at {label}"
        );
    }

    #[test]
    fn test_category_indices_and_modified_indices_stay_exact_across_all_mutations() {
        let mut registry = SettingsRegistry::new();

        // 1. category_indices partitions 0..registry.len() cleanly in sorted ascending order
        let mut seen = BTreeSet::new();
        for cat in SettingCategory::ALL {
            let idxs = &registry.category_indices[cat.index()];
            assert!(idxs.windows(2).all(|w| w[0] < w[1]), "category_indices must be sorted");
            for &idx in idxs {
                assert_eq!(registry.entries[idx].category, cat);
                assert!(seen.insert(idx), "duplicate index {idx} in category_indices");
            }
        }
        assert_eq!(seen.len(), registry.len());
        assert_modified_indices_in_sync(&registry, "initial");

        // 2. set -> non-default, then set back to default
        let orig_boost = registry
            .get("media.audio.volume_boost_percent")
            .unwrap()
            .default_value
            .clone();
        registry
            .set("media.audio.volume_boost_percent", SettingValue::Float(220.0))
            .unwrap();
        assert_modified_indices_in_sync(&registry, "after set non-default");
        registry
            .set("media.audio.volume_boost_percent", orig_boost)
            .unwrap();
        assert!(registry.modified_indices.is_empty());
        assert_modified_indices_in_sync(&registry, "after set back to default");

        // 3. set multiple categories + reset_to_default
        registry
            .set("extensions.developer_mode.enabled", SettingValue::Bool(true))
            .unwrap();
        registry
            .set("pwa.window.tabbed_application_mode", SettingValue::Bool(true))
            .unwrap();
        registry
            .set("downloads.parallel.max_segments_per_file", SettingValue::Int(16))
            .unwrap();
        assert_modified_indices_in_sync(&registry, "after 3 sets");

        registry
            .reset_to_default("pwa.window.tabbed_application_mode")
            .unwrap();
        assert_modified_indices_in_sync(&registry, "after reset_to_default");

        // 4. import_json
        let imported = registry
            .import_json(r#"{"ui.sidebar.position": "right", "accessibility.tts.speech_rate": 1.5}"#)
            .unwrap();
        assert_eq!(imported, 2);
        assert_modified_indices_in_sync(&registry, "after import_json");

        // 5. apply_policy_engine (Mandatory + Recommended)
        let mut policy = PolicyEngine::new();
        policy
            .load_json_str(
                r#"{
                    "security.sandbox.level": {
                        "value": 3,
                        "enforcement": "Mandatory",
                        "scope": "machine"
                    },
                    "ui.theme.color_scheme_mode": {
                        "value": "scheduled",
                        "enforcement": "Recommended",
                        "scope": "user"
                    }
                }"#,
                PolicySource::LinuxManagedJson,
                PolicyEnforcement::Mandatory,
                "machine",
            )
            .unwrap();
        policy.apply_to_registry(&mut registry);
        assert_modified_indices_in_sync(&registry, "after apply_policy_engine");

        // 6. reset_category on SecurityHardening leaves mandatory-locked key modified
        assert_eq!(registry.reset_category(SettingCategory::SecurityHardening), 0);
        assert_modified_indices_in_sync(&registry, "after reset_category mandatory");

        // 7. reset_category on ThemesCursorsUiUx resets unlocked UI keys only
        let reset_ui = registry.reset_category(SettingCategory::ThemesCursorsUiUx);
        assert!(reset_ui >= 2);
        assert_modified_indices_in_sync(&registry, "after reset_category ui");

        // 8. reset_all_to_defaults resets all unlocked keys while preserving Mandatory policy lock
        let reset_rest = registry.reset_all_to_defaults();
        assert!(reset_rest >= 2);
        assert_modified_indices_in_sync(&registry, "after reset_all_to_defaults");
        assert_eq!(registry.diff_modified_settings().len(), 1);
        assert_eq!(registry.diff_modified_settings()[0].key, "security.sandbox.level");
    }

    #[test]
    fn test_full_catalog_indexed_search_100_percent_parity_with_direct_scan() {
        let mut registry = SettingsRegistry::new();
        // Modify settings across several categories so modified_only & +25 score bonus are exercised
        registry
            .set("media.audio.volume_boost_percent", SettingValue::Float(250.0))
            .unwrap();
        registry
            .set("downloads.parallel.max_segments_per_file", SettingValue::Int(12))
            .unwrap();
        registry
            .set("ui.sidebar.position", SettingValue::Text("right".into()))
            .unwrap();
        registry
            .set("extensions.developer_mode.enabled", SettingValue::Bool(true))
            .unwrap();
        registry
            .set("mullvad.daita.constant_rate_padding", SettingValue::Bool(true))
            .ok();

        let queries = [
            "",
            "   ",
            "mullvad",
            "MULLVAD daita",
            "network.dns.primary_doq_endpoint", // exact key match
            "network.dns.",                     // prefix match
            "wg",                               // subsequence match
            "spu",                              // subsequence match
            "volume boost",                     // title/desc multi-token
            "sandbox level security",
            "nonexistent_xyz_999",
            "café_non_ascii",
        ];
        let categories = [
            None,
            Some(SettingCategory::SecurityHardening),
            Some(SettingCategory::NetworkDnsHttp3),
            Some(SettingCategory::MullvadWireGuard),
            Some(SettingCategory::ThemesCursorsUiUx),
            Some(SettingCategory::ExtensionsPwaEcosystem),
        ];

        for &q in &queries {
            for &cat in &categories {
                for modified_only in [false, true] {
                    for scroll in [0usize, 270, 50_000] {
                        let direct = crate::search::compute_virtualized_viewport_filtered(
                            registry.all_entries(),
                            cat,
                            q,
                            modified_only,
                            scroll,
                            540,
                            54,
                            4,
                        );
                        let indexed = registry.query_virtualized_filtered(
                            cat,
                            q,
                            modified_only,
                            scroll,
                            540,
                            54,
                        );
                        assert_eq!(
                            direct.total_matching_items, indexed.total_matching_items,
                            "total mismatch q={q:?} cat={cat:?} mod={modified_only} scroll={scroll}"
                        );
                        assert_eq!(
                            direct.first_visible_index, indexed.first_visible_index,
                            "first_idx mismatch q={q:?} cat={cat:?} mod={modified_only} scroll={scroll}"
                        );
                        assert_eq!(
                            direct.top_spacer_height_px, indexed.top_spacer_height_px,
                            "top_spacer mismatch q={q:?} cat={cat:?} mod={modified_only} scroll={scroll}"
                        );
                        assert_eq!(
                            direct.bottom_spacer_height_px, indexed.bottom_spacer_height_px,
                            "bottom_spacer mismatch q={q:?} cat={cat:?} mod={modified_only} scroll={scroll}"
                        );
                        let direct_keys: Vec<&str> =
                            direct.visible_slice.iter().map(|e| e.key.as_str()).collect();
                        let indexed_keys: Vec<&str> =
                            indexed.visible_slice.iter().map(|e| e.key.as_str()).collect();
                        assert_eq!(
                            direct_keys, indexed_keys,
                            "slice mismatch q={q:?} cat={cat:?} mod={modified_only} scroll={scroll}"
                        );
                    }
                }
            }
        }
    }

    struct EvenBoostValidator;
    impl SettingValidator for EvenBoostValidator {
        fn name(&self) -> &str {
            "even_volume_boost"
        }

        fn applies_to(&self, entry: &SettingEntry) -> bool {
            entry.key == "media.audio.volume_boost_percent"
        }

        fn validate(&self, _entry: &SettingEntry, candidate: &SettingValue) -> Result<(), String> {
            match candidate {
                SettingValue::Float(v) if (*v as i64) % 2 == 0 => Ok(()),
                _ => Err("volume boost must be an even percentage".to_string()),
            }
        }
    }

    #[test]
    fn test_future_proof_provider_validator_builder_query_batch_and_diff_export() {
        let custom_provider = FnCatalogProvider::new("plugin.ai_sidebar", |out| {
            out.push(SettingEntry {
                id: 0,
                key: "plugin.ai_sidebar.enabled".into(),
                category: SettingCategory::ExtensionsPwaEcosystem,
                subsystem: TargetSubsystem::ExtensionRuntime,
                title: "Enable AI Sidebar Plugin".into(),
                description: "Activates the local AI companion sidebar panel.".into(),
                default_value: SettingValue::Bool(false),
                current_value: SettingValue::Bool(false),
                constraint: ValueConstraint::Unconstrained,
                chromium_switch: None,
                hot_reloadable: true,
                sensitive: false,
                experimental: false,
            });
            out.push(SettingEntry {
                id: 0,
                key: "plugin.ai_sidebar.max_tokens".into(),
                category: SettingCategory::ExtensionsPwaEcosystem,
                subsystem: TargetSubsystem::ExtensionRuntime,
                title: "AI Sidebar Context Token Limit".into(),
                description: "Maximum context window tokens for local inference.".into(),
                default_value: SettingValue::Int(4096),
                current_value: SettingValue::Int(4096),
                constraint: ValueConstraint::IntRange {
                    min: 512,
                    max: 32768,
                },
                chromium_switch: None,
                hot_reloadable: true,
                sensitive: false,
                experimental: false,
            });
        });

        let hook_count = Arc::new(AtomicUsize::new(0));
        let hook_clone = Arc::clone(&hook_count);

        let mut registry = SettingsRegistry::builder()
            .with_provider(&custom_provider)
            .with_validator(Arc::new(EvenBoostValidator))
            .with_hot_reload_hook(Arc::new(move |_| {
                hook_clone.fetch_add(1, Ordering::SeqCst);
            }))
            .build()
            .expect("build registry with provider and validator");

        assert!(registry.get("plugin.ai_sidebar.enabled").is_some());
        assert!(registry.get("plugin.ai_sidebar.max_tokens").is_some());

        // Duplicate registration must fail atomically without polluting registry
        let before_len = registry.len();
        assert!(matches!(
            registry.register_provider(&custom_provider),
            Err(RegistryError::DuplicateKey(_))
        ));
        assert_eq!(registry.len(), before_len);

        // Newly registered provider settings are immediately searchable via SettingsQuery
        let q_vp = registry.query(
            SettingsQuery::new()
                .category(SettingCategory::ExtensionsPwaEcosystem)
                .subsystem(TargetSubsystem::ExtensionRuntime)
                .search("ai_sidebar"),
        );
        assert_eq!(q_vp.total_matching_items, 2);

        // Custom SettingValidator rejects odd volume boost and accepts even
        assert!(matches!(
            registry.set("media.audio.volume_boost_percent", SettingValue::Float(151.0)),
            Err(RegistryError::ValidationRejected { .. })
        ));
        assert_eq!(hook_count.load(Ordering::SeqCst), 0);

        // Atomic batch update: one invalid item aborts the entire batch with zero side effects
        let batch_err = registry
            .apply_batch_validated([
                ("plugin.ai_sidebar.enabled", SettingValue::Bool(true)),
                ("plugin.ai_sidebar.max_tokens", SettingValue::Int(8192)),
                ("media.audio.volume_boost_percent", SettingValue::Float(151.0)),
            ])
            .expect_err("batch with invalid validator item must fail atomically");
        assert!(matches!(batch_err, RegistryError::ValidationRejected { .. }));
        assert_eq!(
            registry.get("plugin.ai_sidebar.enabled").unwrap().current_value,
            SettingValue::Bool(false)
        );
        assert_eq!(registry.modified_count(), 0);
        assert_eq!(hook_count.load(Ordering::SeqCst), 0);

        // Multi-error batch returns BatchValidationFailed with all diagnostics
        let multi_err = registry
            .apply_batch_validated([
                ("nonexistent.key", SettingValue::Bool(true)),
                ("plugin.ai_sidebar.max_tokens", SettingValue::Int(999_999)),
            ])
            .expect_err("multi-error batch must fail");
        match multi_err {
            RegistryError::BatchValidationFailed { errors } => assert_eq!(errors.len(), 2),
            other => panic!("Expected BatchValidationFailed, got {other:?}"),
        }

        // Valid atomic batch commits all items and fires hooks
        let events = registry
            .apply_batch_validated([
                ("plugin.ai_sidebar.enabled", SettingValue::Bool(true)),
                ("plugin.ai_sidebar.max_tokens", SettingValue::Int(8192)),
                ("media.audio.volume_boost_percent", SettingValue::Float(200.0)),
            ])
            .expect("valid batch must commit atomically");
        assert_eq!(events.len(), 3);
        assert_eq!(registry.modified_count(), 3);
        assert_eq!(hook_count.load(Ordering::SeqCst), 3);

        // Changed-from-default diff JSON & TOML export helpers
        let diff_json = registry.export_diff_json().expect("export diff json");
        assert!(diff_json.contains("\"modified_count\": 3"));
        assert!(diff_json.contains("\"plugin.ai_sidebar.enabled\""));
        assert!(diff_json.contains("\"default_value\""));
        assert!(diff_json.contains("\"current_value\""));

        let changed_toml = registry.export_changed_toml().expect("export changed toml");
        assert!(changed_toml.contains("plugin.ai_sidebar.max_tokens"));
        let changed_json = registry.export_changed_json().expect("export changed json");
        assert!(changed_json.contains("\"modified_only\": true"));

        // Resilient TOML import with report recovers valid overrides despite a corrupted entry
        let mut fresh = SettingsRegistry::builder()
            .with_provider(&custom_provider)
            .build()
            .expect("fresh registry");
        let partially_corrupt_toml = r#"
version = "1.0.0"

[overrides."plugin.ai_sidebar.enabled"]
type = "Bool"
value = true

[overrides."broken.entry"]
type = "InvalidType"
value = 123

[overrides]
"media.audio.volume_boost_percent" = 220
"#;
        let report = fresh
            .import_toml_with_report(partially_corrupt_toml, false)
            .expect("resilient import");
        assert_eq!(report.applied, 2);
        assert_eq!(report.corrupted_keys, vec!["broken.entry".to_string()]);
        assert_eq!(
            fresh.get("media.audio.volume_boost_percent").unwrap().current_value,
            SettingValue::Float(220.0)
        );
    }

    #[test]
    fn test_apply_policy_engine_prunes_stale_recommended_baselines() {
        let mut registry = SettingsRegistry::new();
        let mut pol1 = PolicyEngine::new();
        pol1.load_json_str(
            r#"{"ui.sidebar.position": {"value": "right", "enforcement": "Recommended"}}"#,
            PolicySource::LinuxManagedJson,
            PolicyEnforcement::Recommended,
            "user",
        )
        .unwrap();
        assert_eq!(registry.apply_policy_engine(&pol1), 1);
        assert!(registry
            .recommended_applied_values
            .contains_key("ui.sidebar.position"));

        // Policy reloaded without ui.sidebar.position -> stale recommended baseline must be pruned
        let empty_pol = PolicyEngine::new();
        assert_eq!(registry.apply_policy_engine(&empty_pol), 0);
        assert!(registry.recommended_applied_values.is_empty());
    }
}
