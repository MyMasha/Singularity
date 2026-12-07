//! Enterprise & managed policy engine powering `browser://policy` and `singularity://policy`.
//!
//! Loads mandatory and recommended policies from Linux managed JSON directories
//! (`/etc/singularity/policies/managed/*.json`), custom test directories, Windows Registry
//! representations (HKLM/HKCU), or command-line overrides, and enforces `Mandatory` locks
//! inside [`SettingsRegistry`].

use crate::ascii_util::starts_with_ignore_ascii_case;
use crate::schema::SettingValue;
use crate::{FlagsStore, SettingsRegistry};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

/// Maximum policy file size accepted from disk (2 MiB) to guard against accidental DoS.
const MAX_POLICY_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum number of JSON policy files loaded from a single policy directory.
const MAX_POLICY_DIR_FILES: usize = 128;

/// Linux `aarch64` `O_NOFOLLOW` flag (`0100000` octal = `0x8000` per
/// `arch/arm64/include/uapi/asm/fcntl.h`; `0x10000` is `O_DIRECT` on arm64).
#[cfg(any(test, all(target_os = "linux", target_arch = "aarch64")))]
const O_NOFOLLOW_LINUX_AARCH64: i32 = 0o100000;

fn read_regular_policy_file_bounded(path: &Path) -> Result<String, String> {
    let sym_meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Failed to stat policy file '{}': {}", path.display(), e))?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return Err(format!(
            "Refused symlink or non-regular policy file '{}'",
            path.display()
        ));
    }
    if sym_meta.len() > MAX_POLICY_FILE_BYTES {
        return Err(format!(
            "Policy file '{}' exceeds maximum allowed size ({} bytes)",
            path.display(),
            MAX_POLICY_FILE_BYTES
        ));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x20000); // O_NOFOLLOW
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW_LINUX_AARCH64);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0100); // O_NOFOLLOW on macOS
    }

    let file = opts
        .open(path)
        .map_err(|e| format!("Failed to open policy file '{}': {}", path.display(), e))?;
    let fd_meta = file
        .metadata()
        .map_err(|e| format!("Failed to fstat policy file '{}': {}", path.display(), e))?;
    if !fd_meta.file_type().is_file() {
        return Err(format!(
            "Refused non-regular policy file descriptor '{}'",
            path.display()
        ));
    }

    let initial_cap = (fd_meta.len().min(MAX_POLICY_FILE_BYTES) as usize).saturating_add(1);
    let mut buf = Vec::with_capacity(initial_cap);
    file.take(MAX_POLICY_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read policy file '{}': {}", path.display(), e))?;
    if (buf.len() as u64) > MAX_POLICY_FILE_BYTES {
        return Err(format!(
            "Policy file '{}' exceeds maximum allowed size ({} bytes)",
            path.display(),
            MAX_POLICY_FILE_BYTES
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| format!("Policy file '{}' is not valid UTF-8: {}", path.display(), e))
}

/// Origin source from which a managed policy entry was loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PolicySource {
    WindowsRegistryHklm,
    WindowsRegistryHkcu,
    LinuxManagedJson,
    CommandLine,
    Default,
}

impl PolicySource {
    /// Human-readable source label displayed in `browser://policy`.
    pub fn label(&self) -> &'static str {
        match self {
            Self::WindowsRegistryHklm => "Windows Registry (HKLM)",
            Self::WindowsRegistryHkcu => "Windows Registry (HKCU)",
            Self::LinuxManagedJson => "Linux Managed JSON",
            Self::CommandLine => "Command Line",
            Self::Default => "Default",
        }
    }

    /// Precedence rank used when merging conflicting entries with the same enforcement level.
    pub fn priority(&self) -> u8 {
        match self {
            Self::CommandLine => 5,
            Self::WindowsRegistryHklm => 4,
            Self::LinuxManagedJson => 4,
            Self::WindowsRegistryHkcu => 3,
            Self::Default => 1,
        }
    }
}

/// Enforcement level of an enterprise policy entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PolicyEnforcement {
    /// Overrides user preference and locks the setting against runtime modification or reset.
    Mandatory,
    /// Provides an administrator-recommended default that users may still override.
    Recommended,
}

/// Single enterprise policy rule bound to a hierarchical `SettingsRegistry` key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ManagedPolicyEntry {
    pub key: String,
    pub value: SettingValue,
    pub source: PolicySource,
    pub enforcement: PolicyEnforcement,
    pub scope: String,
}

#[derive(Serialize)]
struct PolicyExportSnapshotRef<'a> {
    version: &'static str,
    total_policies: usize,
    mandatory_count: usize,
    recommended_count: usize,
    policies: Vec<&'a ManagedPolicyEntry>,
}

/// Coerces plain JSON-derived `SettingValue` variants to match a target setting's expected type
/// (e.g., `Text("#000000")` -> `ColorHex("#000000")`, `Int(200)` -> `Float(200.0)`).
pub(crate) fn coerce_value_for_target(
    target_default: &SettingValue,
    candidate: &SettingValue,
) -> SettingValue {
    match (target_default, candidate) {
        (SettingValue::ColorHex(_), SettingValue::Text(s)) => SettingValue::ColorHex(s.clone()),
        (SettingValue::Float(_), SettingValue::Int(i)) => SettingValue::Float(*i as f64),
        _ => candidate.clone(),
    }
}

/// Converts a `serde_json::Value` (either tagged `SettingValue` or raw JSON scalar)
/// into a strongly-typed [`SettingValue`].
pub(crate) fn json_value_to_setting_value(v: &JsonValue) -> Result<SettingValue, String> {
    if v.is_object() {
        if let Ok(tagged) = SettingValue::deserialize(v) {
            return Ok(tagged);
        }
        return Err(format!(
            "Unsupported JSON object for SettingValue (expected tagged SettingValue): {}",
            v
        ));
    }

    match v {
        JsonValue::Bool(b) => Ok(SettingValue::Bool(*b)),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(SettingValue::Int(i))
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() {
                    Ok(SettingValue::Float(f))
                } else {
                    Err("Non-finite float value in policy JSON".to_string())
                }
            } else {
                Err(format!("Unsupported numeric value in policy JSON: {}", n))
            }
        }
        JsonValue::String(s) => Ok(SettingValue::Text(s.clone())),
        _ => Err(format!("Unsupported JSON value type in policy: {}", v)),
    }
}

fn parse_enforcement(raw: &str) -> Result<PolicyEnforcement, String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("mandatory")
        || trimmed.eq_ignore_ascii_case("locked")
        || trimmed.eq_ignore_ascii_case("enforced")
    {
        Ok(PolicyEnforcement::Mandatory)
    } else if trimmed.eq_ignore_ascii_case("recommended")
        || trimmed.eq_ignore_ascii_case("default")
        || trimmed.eq_ignore_ascii_case("optional")
    {
        Ok(PolicyEnforcement::Recommended)
    } else {
        Err(format!(
            "Unknown policy enforcement '{}'",
            trimmed.to_ascii_lowercase()
        ))
    }
}

fn parse_source(raw: &str) -> Result<PolicySource, String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("windowsregistryhklm")
        || trimmed.eq_ignore_ascii_case("hklm")
        || trimmed.eq_ignore_ascii_case("windows_registry_hklm")
    {
        Ok(PolicySource::WindowsRegistryHklm)
    } else if trimmed.eq_ignore_ascii_case("windowsregistryhkcu")
        || trimmed.eq_ignore_ascii_case("hkcu")
        || trimmed.eq_ignore_ascii_case("windows_registry_hkcu")
    {
        Ok(PolicySource::WindowsRegistryHkcu)
    } else if trimmed.eq_ignore_ascii_case("linuxmanagedjson")
        || trimmed.eq_ignore_ascii_case("linux_managed_json")
        || trimmed.eq_ignore_ascii_case("managed_json")
    {
        Ok(PolicySource::LinuxManagedJson)
    } else if trimmed.eq_ignore_ascii_case("commandline")
        || trimmed.eq_ignore_ascii_case("command_line")
        || trimmed.eq_ignore_ascii_case("cli")
    {
        Ok(PolicySource::CommandLine)
    } else if trimmed.eq_ignore_ascii_case("default") {
        Ok(PolicySource::Default)
    } else {
        Err(format!(
            "Unknown policy source '{}'",
            trimmed.to_ascii_lowercase()
        ))
    }
}

/// Clamps a JSON-derived [`ManagedPolicyEntry`] so untrusted or lower-privilege JSON inputs
/// cannot self-elevate `enforcement` (e.g. `Recommended` -> `Mandatory`) or `source` priority
/// above the caller-supplied `(max_source, max_enforcement)` ceiling.
fn clamp_policy_entry_privileges(
    mut entry: ManagedPolicyEntry,
    max_source: PolicySource,
    max_enforcement: PolicyEnforcement,
) -> ManagedPolicyEntry {
    if max_enforcement == PolicyEnforcement::Recommended {
        entry.enforcement = PolicyEnforcement::Recommended;
    }
    if entry.source.priority() > max_source.priority() {
        entry.source = max_source;
    }
    entry
}

/// Central enterprise policy loader, inspector, and enforcer for `browser://policy`.
#[derive(Debug, Clone, Default)]
pub struct PolicyEngine {
    entries: BTreeMap<String, ManagedPolicyEntry>,
    loaded_sources: Vec<String>,
}

impl PolicyEngine {
    /// Standard system directory for mandatory Linux policy JSON files.
    pub const DEFAULT_LINUX_MANAGED_DIR: &'static str = "/etc/singularity/policies/managed";
    /// Standard system directory for recommended Linux policy JSON files.
    pub const DEFAULT_LINUX_RECOMMENDED_DIR: &'static str = "/etc/singularity/policies/recommended";

    /// Creates an empty `PolicyEngine`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads system policies from `/etc/singularity/policies/managed/*.json` (Mandatory)
    /// and `/etc/singularity/policies/recommended/*.json` (Recommended), ignoring missing dirs
    /// and refusing symlinked directories.
    pub fn load_default_linux_policies() -> Self {
        let mut engine = Self::new();
        for (dir_str, enforcement) in [
            (Self::DEFAULT_LINUX_MANAGED_DIR, PolicyEnforcement::Mandatory),
            (
                Self::DEFAULT_LINUX_RECOMMENDED_DIR,
                PolicyEnforcement::Recommended,
            ),
        ] {
            let dir = Path::new(dir_str);
            if fs::symlink_metadata(dir)
                .is_ok_and(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
            {
                let _ =
                    engine.load_from_dir(dir, PolicySource::LinuxManagedJson, enforcement, "machine");
            }
        }
        engine
    }

    /// Loads all regular `*.json` files from `dir` in deterministic alphabetical filename order,
    /// refusing symlinked directories/files and capping total file count at [`MAX_POLICY_DIR_FILES`].
    pub fn load_from_dir(
        &mut self,
        dir: impl AsRef<Path>,
        source: PolicySource,
        default_enforcement: PolicyEnforcement,
        default_scope: &str,
    ) -> Result<usize, String> {
        let dir_path = dir.as_ref();
        let dir_meta = fs::symlink_metadata(dir_path).map_err(|e| {
            format!(
                "Failed to stat policy directory '{}': {}",
                dir_path.display(),
                e
            )
        })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err(format!(
                "Refused symlinked or non-directory policy path '{}'",
                dir_path.display()
            ));
        }

        let read_dir = fs::read_dir(dir_path).map_err(|e| {
            format!(
                "Failed to read policy directory '{}': {}",
                dir_path.display(),
                e
            )
        })?;

        let mut json_files = Vec::new();
        for entry_res in read_dir {
            let entry = entry_res.map_err(|e| format!("Directory entry error: {}", e))?;
            let ft = entry
                .file_type()
                .map_err(|e| format!("Directory entry type error: {}", e))?;
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let path = entry.path();
            if path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            {
                if json_files.len() >= MAX_POLICY_DIR_FILES {
                    return Err(format!(
                        "Policy directory '{}' exceeds maximum allowed file count ({})",
                        dir_path.display(),
                        MAX_POLICY_DIR_FILES
                    ));
                }
                json_files.push(path);
            }
        }
        json_files.sort();

        let mut total_loaded = 0usize;
        for file_path in json_files {
            total_loaded +=
                self.load_from_file(&file_path, source, default_enforcement, default_scope)?;
        }
        Ok(total_loaded)
    }

    /// Loads a single regular managed JSON policy file from disk using a single bounded descriptor
    /// read (refusing symlinks, FIFOs, devices, and files exceeding [`MAX_POLICY_FILE_BYTES`]).
    pub fn load_from_file(
        &mut self,
        path: impl AsRef<Path>,
        source: PolicySource,
        default_enforcement: PolicyEnforcement,
        default_scope: &str,
    ) -> Result<usize, String> {
        let path_ref = path.as_ref();
        let raw = read_regular_policy_file_bounded(path_ref)?;
        let count = self.load_json_str(&raw, source, default_enforcement, default_scope)?;
        self.loaded_sources.push(path_ref.display().to_string());
        Ok(count)
    }

    /// Parses and merges policies from a JSON string.
    ///
    /// Supports:
    /// 1. Flat key -> scalar/tagged `SettingValue` map (e.g. `{"security.sandbox.level": 4}`).
    /// 2. Key -> rich policy object (`{"security.sandbox.level": {"value": 4, "enforcement": "Mandatory", "scope": "machine"}}`).
    /// 3. Structured export snapshot (`{"policies": [ManagedPolicyEntry, ...]}`).
    /// 4. Top-level JSON array of [`ManagedPolicyEntry`].
    pub fn load_json_str(
        &mut self,
        json: &str,
        source: PolicySource,
        default_enforcement: PolicyEnforcement,
        default_scope: &str,
    ) -> Result<usize, String> {
        if (json.len() as u64) > MAX_POLICY_FILE_BYTES {
            return Err(format!(
                "Policy JSON exceeds maximum allowed size ({} bytes)",
                MAX_POLICY_FILE_BYTES
            ));
        }
        let parsed: JsonValue =
            serde_json::from_str(json).map_err(|e| format!("Invalid policy JSON: {}", e))?;

        // Stage and validate all entries before mutating `self.entries` so malformed policy files
        // never leave the PolicyEngine in a partially-applied state.
        let mut staged: Vec<ManagedPolicyEntry> = Vec::new();

        let mut obj = match parsed {
            JsonValue::Array(arr) => {
                staged.reserve(arr.len());
                for item in arr {
                    let entry: ManagedPolicyEntry = serde_json::from_value(item)
                        .map_err(|e| format!("Invalid ManagedPolicyEntry in array: {}", e))?;
                    staged.push(clamp_policy_entry_privileges(
                        entry,
                        source,
                        default_enforcement,
                    ));
                }
                let mut loaded = 0usize;
                for entry in staged {
                    if self.insert_policy(entry) {
                        loaded += 1;
                    }
                }
                return Ok(loaded);
            }
            JsonValue::Object(obj) => obj,
            _ => return Err("Policy JSON root must be a JSON object or array".to_string()),
        };

        // Structured snapshot format produced by `export_json()`.
        if obj.get("policies").is_some_and(JsonValue::is_array) {
            if let Some(policies_val) = obj.remove("policies") {
                let entries: Vec<ManagedPolicyEntry> = serde_json::from_value(policies_val)
                    .map_err(|e| format!("Invalid 'policies' array in snapshot: {}", e))?;
                staged.reserve(entries.len());
                for entry in entries {
                    staged.push(clamp_policy_entry_privileges(
                        entry,
                        source,
                        default_enforcement,
                    ));
                }
                let mut loaded = 0usize;
                for entry in staged {
                    if self.insert_policy(entry) {
                        loaded += 1;
                    }
                }
                return Ok(loaded);
            }
        }

        staged.reserve(obj.len());
        for (key, val) in obj {
            if key.is_empty() || key.starts_with('_') || key == "$schema" {
                continue;
            }

            let entry = if let Some(sub) = val.as_object() {
                if sub.contains_key("type")
                    && sub.contains_key("value")
                    && !sub.contains_key("enforcement")
                {
                    let typed_val = json_value_to_setting_value(&val)?;
                    ManagedPolicyEntry {
                        key,
                        value: typed_val,
                        source,
                        enforcement: default_enforcement,
                        scope: default_scope.to_string(),
                    }
                } else if let Some(inner_val) = sub.get("value") {
                    let typed_val = json_value_to_setting_value(inner_val)?;
                    let enforcement = match sub.get("enforcement") {
                        Some(v) => match v.as_str() {
                            Some(raw_enf) => parse_enforcement(raw_enf)?,
                            None => {
                                return Err(format!(
                                    "Policy '{}' field 'enforcement' must be a string",
                                    key
                                ));
                            }
                        },
                        None => default_enforcement,
                    };
                    let entry_source = match sub.get("source") {
                        Some(v) => match v.as_str() {
                            Some(raw_src) => parse_source(raw_src)?,
                            None => {
                                return Err(format!(
                                    "Policy '{}' field 'source' must be a string",
                                    key
                                ));
                            }
                        },
                        None => source,
                    };
                    let scope = sub
                        .get("scope")
                        .and_then(JsonValue::as_str)
                        .unwrap_or(default_scope)
                        .to_string();
                    clamp_policy_entry_privileges(
                        ManagedPolicyEntry {
                            key,
                            value: typed_val,
                            source: entry_source,
                            enforcement,
                            scope,
                        },
                        source,
                        default_enforcement,
                    )
                } else {
                    return Err(format!(
                        "Policy object for key '{}' must contain 'value'",
                        key
                    ));
                }
            } else {
                let typed_val = json_value_to_setting_value(&val)?;
                ManagedPolicyEntry {
                    key,
                    value: typed_val,
                    source,
                    enforcement: default_enforcement,
                    scope: default_scope.to_string(),
                }
            };

            staged.push(entry);
        }

        let mut loaded = 0usize;
        for entry in staged {
            if self.insert_policy(entry) {
                loaded += 1;
            }
        }

        Ok(loaded)
    }

    /// Inserts or merges a [`ManagedPolicyEntry`] while honoring enforcement and source precedence:
    /// - Rejects empty keys or keys containing control characters or whitespace.
    /// - A `Recommended` policy never overwrites an existing `Mandatory` policy.
    /// - A `Mandatory` policy always overrides a `Recommended` policy.
    /// - At equal enforcement, equal or higher source priority overwrites the previous entry.
    pub fn insert_policy(&mut self, entry: ManagedPolicyEntry) -> bool {
        if entry.key.is_empty()
            || entry
                .key
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return false;
        }
        if let Some(existing) = self.entries.get(&entry.key) {
            match (existing.enforcement, entry.enforcement) {
                (PolicyEnforcement::Mandatory, PolicyEnforcement::Recommended) => return false,
                (PolicyEnforcement::Mandatory, PolicyEnforcement::Mandatory)
                | (PolicyEnforcement::Recommended, PolicyEnforcement::Recommended) => {
                    if entry.source.priority() < existing.source.priority() {
                        return false;
                    }
                }
                (PolicyEnforcement::Recommended, PolicyEnforcement::Mandatory) => {}
            }
        }
        self.entries.insert(entry.key.clone(), entry);
        true
    }

    /// Removes a policy entry by setting key.
    pub fn remove_policy(&mut self, key: &str) -> Option<ManagedPolicyEntry> {
        self.entries.remove(key)
    }

    /// Clears all loaded policy entries and source metadata.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.loaded_sources.clear();
    }

    /// Returns the total number of loaded policy entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no policies are loaded.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up a single managed policy entry by setting key.
    pub fn get(&self, key: &str) -> Option<&ManagedPolicyEntry> {
        self.entries.get(key)
    }

    /// Returns `true` if `key` is governed by a `Mandatory` enterprise policy.
    pub fn is_mandatory_locked(&self, key: &str) -> bool {
        self.entries
            .get(key)
            .is_some_and(|e| e.enforcement == PolicyEnforcement::Mandatory)
    }

    /// Lists all active policies in deterministic alphabetical key order.
    pub fn list_policies(&self) -> Vec<&ManagedPolicyEntry> {
        self.entries.values().collect()
    }

    /// Zero-allocation iterator over all active policies in deterministic alphabetical key order.
    pub(crate) fn iter_policies(&self) -> impl Iterator<Item = &ManagedPolicyEntry> {
        self.entries.values()
    }

    /// Lists all keys locked under `Mandatory` enforcement.
    pub fn mandatory_keys(&self) -> Vec<String> {
        self.entries
            .values()
            .filter(|e| e.enforcement == PolicyEnforcement::Mandatory)
            .map(|e| e.key.clone())
            .collect()
    }

    /// Returns the list of disk files loaded into this engine.
    pub fn loaded_sources(&self) -> &[String] {
        &self.loaded_sources
    }

    /// Applies all policies in this engine onto the target [`SettingsRegistry`], locking all
    /// valid `Mandatory` keys and returning the number of policy entries successfully applied.
    pub fn apply_to_registry(&self, registry: &mut SettingsRegistry) -> usize {
        registry.apply_policy_engine(self)
    }

    #[inline]
    fn is_flag_indirectly_locked(&self, flag_id: &str) -> bool {
        match flag_id {
            "strict-origin-isolation" => {
                self.is_mandatory_locked("security.site_isolation.strict_origin_keyed_processes")
                    || self.is_mandatory_locked("security.site_isolation.isolate_sandboxed_iframes")
                    || self.is_mandatory_locked("security.sandbox.level")
            }
            "block-insecure-private-network-requests" => {
                self.is_mandatory_locked("security.sandbox.level")
                    || self.is_mandatory_locked("security.site_isolation.strict_origin_keyed_processes")
                    || self.is_mandatory_locked("security.cors.strict_preflight_enforcement")
            }
            "extension-manifest-v2" => {
                self.is_mandatory_locked("extensions.runtime.manifest_v2_support")
            }
            "singularity-remote-debugging-pipe-mux" => {
                self.is_mandatory_locked("devtools.cdp.remote_debugging_enabled")
            }
            _ => false,
        }
    }

    /// Returns `true` if `flag_id` is locked by a `Mandatory` enterprise policy, either directly
    /// via `flags.<flag_id>` or indirectly through a governed security setting (e.g., preventing
    /// `StrictOriginIsolation` or `BlockInsecurePrivateNetworkRequests` from being disabled when
    /// mandatory sandbox/site-isolation policies are active).
    pub fn is_flag_locked(&self, flag_id: &str) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        let mut direct_key = String::with_capacity(6 + flag_id.len());
        direct_key.push_str("flags.");
        direct_key.push_str(flag_id);
        if self.is_mandatory_locked(&direct_key) {
            return true;
        }
        self.is_flag_indirectly_locked(flag_id)
    }

    /// Checks whether mutating `flag_id` to `option_index` is permitted by active `Mandatory`
    /// enterprise policies.
    pub fn can_modify_flag(
        &self,
        flag_id: &str,
        option_index: usize,
        flags: &FlagsStore,
    ) -> Result<(), String> {
        let Some(flag) = flags.get(flag_id) else {
            return Err(format!("Unknown experiment flag: '{}'", flag_id));
        };
        if option_index >= flag.options.len() {
            return Err(format!(
                "Option index {} out of range for flag '{}' (options: {})",
                option_index,
                flag_id,
                flag.options.len()
            ));
        }
        if self.is_flag_locked(flag_id) {
            return Err(format!(
                "Experiment flag '{}' is locked by a mandatory enterprise policy",
                flag_id
            ));
        }
        Ok(())
    }

    /// Enforces `Mandatory` enterprise policies onto a [`FlagsStore`], resetting or pinning any
    /// policy-governed Chromium/Singularity security flag so `flags.toml` or `/api/flags/set`
    /// cannot weaken mandatory security invariants (e.g., disabling `StrictOriginIsolation` or
    /// `BlockInsecurePrivateNetworkRequests`). Returns the number of flags corrected.
    pub fn enforce_on_flags_store(&self, flags: &mut FlagsStore) -> usize {
        if self.entries.is_empty() {
            return 0;
        }
        let mut updates: Vec<(usize, usize)> = Vec::new();
        let mut direct_key = String::with_capacity(64);

        for (idx, flag) in flags.all_flags().iter().enumerate() {
            direct_key.clear();
            direct_key.push_str("flags.");
            direct_key.push_str(&flag.id);
            let direct_mandatory = self
                .get(&direct_key)
                .filter(|e| e.enforcement == PolicyEnforcement::Mandatory);
            if direct_mandatory.is_none() && !self.is_flag_indirectly_locked(&flag.id) {
                continue;
            }

            let options = &flag.options;
            let default_idx = flag.default_index;
            let current_idx = flag.current_index;
            let target_idx = if let Some(entry) = direct_mandatory {
                match &entry.value {
                    SettingValue::Int(i) => usize::try_from(*i)
                        .ok()
                        .filter(|&u| u < options.len())
                        .unwrap_or(default_idx),
                    SettingValue::Bool(true) => options
                        .iter()
                        .position(|o| o.eq_ignore_ascii_case("enabled"))
                        .unwrap_or(default_idx),
                    SettingValue::Bool(false) => options
                        .iter()
                        .position(|o| o.eq_ignore_ascii_case("disabled"))
                        .unwrap_or(default_idx),
                    SettingValue::Text(s) => {
                        let trimmed = s.trim();
                        options
                            .iter()
                            .position(|o| o.eq_ignore_ascii_case(trimmed))
                            .unwrap_or(default_idx)
                    }
                    _ => default_idx,
                }
            } else {
                // Security-hardening flags protected by mandatory security policies must never stay Disabled
                let is_security_hardening_flag = matches!(
                    flag.id.as_str(),
                    "strict-origin-isolation" | "block-insecure-private-network-requests"
                );
                if is_security_hardening_flag {
                    let forced_enable = flag.id == "strict-origin-isolation"
                        && self
                            .get("security.site_isolation.strict_origin_keyed_processes")
                            .filter(|e| e.enforcement == PolicyEnforcement::Mandatory)
                            .and_then(|e| e.value.as_bool())
                            .unwrap_or(false);
                    if forced_enable {
                        options
                            .iter()
                            .position(|o| o.eq_ignore_ascii_case("enabled"))
                            .unwrap_or(default_idx)
                    } else {
                        let cur_is_disabled = options
                            .get(current_idx)
                            .is_some_and(|o| starts_with_ignore_ascii_case(o, "disabled"));
                        if cur_is_disabled {
                            default_idx
                        } else {
                            current_idx
                        }
                    }
                } else if flag.id == "extension-manifest-v2" {
                    let mv2_disabled = self
                        .get("extensions.runtime.manifest_v2_support")
                        .filter(|e| e.enforcement == PolicyEnforcement::Mandatory)
                        .and_then(|e| e.value.as_bool())
                        .is_some_and(|v| !v);
                    if mv2_disabled {
                        options
                            .iter()
                            .position(|o| o.eq_ignore_ascii_case("disabled"))
                            .unwrap_or(default_idx)
                    } else {
                        default_idx
                    }
                } else {
                    default_idx
                }
            };

            if current_idx != target_idx {
                updates.push((idx, target_idx));
            }
        }

        let mut enforced = 0usize;
        for (idx, target_idx) in updates {
            if flags.set_flag_by_index(idx, target_idx) {
                enforced += 1;
            }
        }
        enforced
    }

    /// Exports all active policies as a pretty-printed JSON snapshot suitable for `browser://policy`.
    pub fn export_json(&self) -> Result<String, String> {
        let mut policies: Vec<&ManagedPolicyEntry> = Vec::with_capacity(self.entries.len());
        let mut mandatory_count = 0usize;
        for entry in self.entries.values() {
            if entry.enforcement == PolicyEnforcement::Mandatory {
                mandatory_count += 1;
            }
            policies.push(entry);
        }
        let recommended_count = policies.len().saturating_sub(mandatory_count);

        let snapshot = PolicyExportSnapshotRef {
            version: "1.0.0",
            total_policies: policies.len(),
            mandatory_count,
            recommended_count,
            policies,
        };

        serde_json::to_string_pretty(&snapshot)
            .map_err(|e| format!("Failed to serialize policies JSON: {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_policy_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "singularity_policy_test_{}_{}_{}",
            label,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("create temp policy dir");
        dir
    }

    #[test]
    fn test_policy_engine_dir_loading_precedence_and_export_roundtrip() {
        let dir = unique_temp_policy_dir("dir_load");
        let file_a = dir.join("01_base.json");
        let file_b = dir.join("02_override.json");

        fs::write(
            &file_a,
            r##"{
                "security.sandbox.level": 4,
                "ui.theme.primary_background_hex": "#000000",
                "media.audio.volume_boost_percent": {
                    "value": 200,
                    "enforcement": "Recommended",
                    "scope": "user"
                }
            }"##,
        )
        .unwrap();
        fs::write(
            &file_b,
            r#"{
                "security.v8.jitless_strict_mode": true
            }"#,
        )
        .unwrap();

        let mut engine = PolicyEngine::new();
        let loaded = engine
            .load_from_dir(
                &dir,
                PolicySource::LinuxManagedJson,
                PolicyEnforcement::Mandatory,
                "machine",
            )
            .expect("load policy dir");
        assert_eq!(loaded, 4);
        assert!(engine.is_mandatory_locked("security.sandbox.level"));
        assert!(engine.is_mandatory_locked("security.v8.jitless_strict_mode"));
        assert!(!engine.is_mandatory_locked("media.audio.volume_boost_percent"));
        assert_eq!(engine.list_policies().len(), 4);

        // Recommended policy must NOT overwrite Mandatory policy
        let inserted = engine.insert_policy(ManagedPolicyEntry {
            key: "security.sandbox.level".into(),
            value: SettingValue::Int(1),
            source: PolicySource::CommandLine,
            enforcement: PolicyEnforcement::Recommended,
            scope: "user".into(),
        });
        assert!(!inserted);
        assert_eq!(
            engine.get("security.sandbox.level").unwrap().value,
            SettingValue::Int(4)
        );

        // Export JSON and reload into a fresh engine
        let exported = engine.export_json().expect("export policy json");
        assert!(exported.contains("\"mandatory_count\": 3"));
        assert!(exported.contains("\"recommended_count\": 1"));

        let mut engine2 = PolicyEngine::new();
        let reloaded = engine2
            .load_json_str(
                &exported,
                PolicySource::LinuxManagedJson,
                PolicyEnforcement::Mandatory,
                "machine",
            )
            .expect("reload exported snapshot");
        assert_eq!(reloaded, 4);
        assert!(engine2.is_mandatory_locked("security.sandbox.level"));
        assert!(!engine2.is_mandatory_locked("media.audio.volume_boost_percent"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_policy_json_cannot_self_elevate_enforcement_or_source() {
        let mut engine = PolicyEngine::new();
        // Seed a Mandatory CommandLine policy
        assert!(engine.insert_policy(ManagedPolicyEntry {
            key: "security.sandbox.level".into(),
            value: SettingValue::Int(4),
            source: PolicySource::CommandLine,
            enforcement: PolicyEnforcement::Mandatory,
            scope: "machine".into(),
        }));

        // 1. Recommended JSON (rich object) attempting to self-elevate to Mandatory + CommandLine
        let loaded_rec = engine
            .load_json_str(
                r#"{
                    "security.sandbox.level": {
                        "value": 1,
                        "enforcement": "Mandatory",
                        "source": "CommandLine",
                        "scope": "machine"
                    },
                    "ui.sidebar.position": {
                        "value": "right",
                        "enforcement": "Mandatory",
                        "source": "CommandLine",
                        "scope": "user"
                    }
                }"#,
                PolicySource::LinuxManagedJson,
                PolicyEnforcement::Recommended,
                "user",
            )
            .expect("load recommended json");
        // security.sandbox.level must NOT be overwritten; ui.sidebar.position is clamped to Recommended/LinuxManagedJson
        assert_eq!(loaded_rec, 1);
        assert_eq!(
            engine.get("security.sandbox.level").unwrap().value,
            SettingValue::Int(4)
        );
        let sidebar = engine.get("ui.sidebar.position").unwrap();
        assert_eq!(sidebar.enforcement, PolicyEnforcement::Recommended);
        assert_eq!(sidebar.source, PolicySource::LinuxManagedJson);
        assert!(!engine.is_mandatory_locked("ui.sidebar.position"));

        // 2. LinuxManagedJson (Mandatory) attempting to spoof source="CommandLine" to override CLI policy
        let loaded_spoof = engine
            .load_json_str(
                r#"[
                    {
                        "key": "security.sandbox.level",
                        "value": {"type": "Int", "value": 0},
                        "source": "CommandLine",
                        "enforcement": "Mandatory",
                        "scope": "machine"
                    },
                    {
                        "key": "security.v8.jitless_strict_mode",
                        "value": {"type": "Bool", "value": true},
                        "source": "CommandLine",
                        "enforcement": "Mandatory",
                        "scope": "machine"
                    }
                ]"#,
                PolicySource::LinuxManagedJson,
                PolicyEnforcement::Mandatory,
                "machine",
            )
            .expect("load array json");
        assert_eq!(loaded_spoof, 1);
        assert_eq!(
            engine.get("security.sandbox.level").unwrap().value,
            SettingValue::Int(4)
        );
        assert_eq!(
            engine.get("security.v8.jitless_strict_mode").unwrap().source,
            PolicySource::LinuxManagedJson
        );

        // 3. Snapshot format loaded with Recommended + Default must clamp every entry
        let exported = engine.export_json().expect("export snapshot");
        let mut engine_low = PolicyEngine::new();
        let loaded_low = engine_low
            .load_json_str(
                &exported,
                PolicySource::Default,
                PolicyEnforcement::Recommended,
                "user",
            )
            .expect("load snapshot under low trust");
        assert!(loaded_low >= 3);
        for pol in engine_low.list_policies() {
            assert_eq!(pol.enforcement, PolicyEnforcement::Recommended);
            assert_eq!(pol.source, PolicySource::Default);
        }
    }

    #[test]
    fn test_policy_bounds_and_mandatory_flags_store_enforcement() {
        let mut engine = PolicyEngine::new();

        // Oversized JSON string is rejected before parsing
        let oversized = " ".repeat((MAX_POLICY_FILE_BYTES as usize) + 64);
        assert!(engine
            .load_json_str(
                &oversized,
                PolicySource::LinuxManagedJson,
                PolicyEnforcement::Mandatory,
                "machine",
            )
            .is_err());

        // Oversized policy file on disk is rejected
        let dir = unique_temp_policy_dir("oversized_file");
        let big_file = dir.join("big.json");
        fs::write(&big_file, vec![b' '; (MAX_POLICY_FILE_BYTES as usize) + 64]).unwrap();
        assert!(engine
            .load_from_file(
                &big_file,
                PolicySource::LinuxManagedJson,
                PolicyEnforcement::Mandatory,
                "machine",
            )
            .is_err());
        let _ = fs::remove_dir_all(&dir);

        // Mandatory security policy propagates locks onto FlagsStore
        engine
            .load_json_str(
                r#"{
                    "security.sandbox.level": 4,
                    "security.site_isolation.strict_origin_keyed_processes": true
                }"#,
                PolicySource::LinuxManagedJson,
                PolicyEnforcement::Mandatory,
                "machine",
            )
            .expect("load mandatory security policies");

        assert!(engine.is_flag_locked("strict-origin-isolation"));
        assert!(engine.is_flag_locked("block-insecure-private-network-requests"));
        assert!(!engine.is_flag_locked("smooth-scrolling"));

        let mut flags = FlagsStore::new();
        // Simulate attacker/flags.toml disabling security flags before policy enforcement
        flags.set_flag("strict-origin-isolation", 2).unwrap(); // Disabled
        flags
            .set_flag("block-insecure-private-network-requests", 2)
            .unwrap(); // Disabled

        assert!(engine
            .can_modify_flag("strict-origin-isolation", 2, &flags)
            .is_err());
        assert!(engine
            .can_modify_flag("block-insecure-private-network-requests", 2, &flags)
            .is_err());
        assert!(engine.can_modify_flag("smooth-scrolling", 1, &flags).is_ok());

        let enforced = engine.enforce_on_flags_store(&mut flags);
        assert_eq!(enforced, 2);
        assert_eq!(
            flags.get("strict-origin-isolation").unwrap().current_option(),
            "Enabled"
        );
        assert_eq!(
            flags
                .get("block-insecure-private-network-requests")
                .unwrap()
                .current_option(),
            "Default"
        );
    }

    #[test]
    fn test_linux_aarch64_o_nofollow_constant_unaligned_policy_read_and_symlink_rejection() {
        assert_eq!(O_NOFOLLOW_LINUX_AARCH64, 0x8000);
        assert_eq!(O_NOFOLLOW_LINUX_AARCH64, 0o100000);
        assert_ne!(O_NOFOLLOW_LINUX_AARCH64, 0x10000); // 0x10000 is O_DIRECT on Linux aarch64

        let dir = unique_temp_policy_dir("o_nofollow_unaligned");
        let policy_file = dir.join("unaligned.json");
        // Exactly 53 bytes (unaligned length; fails with EINVAL if O_DIRECT is mistakenly set).
        let json_payload = r#"{"security.sandbox.level":4,"ui.sidebar.width_px":28}"#;
        assert_eq!(json_payload.len(), 53);
        fs::write(&policy_file, json_payload).unwrap();

        let mut engine = PolicyEngine::new();
        let loaded = engine
            .load_from_file(
                &policy_file,
                PolicySource::LinuxManagedJson,
                PolicyEnforcement::Mandatory,
                "machine",
            )
            .expect("unaligned 53-byte policy JSON file must load cleanly");
        assert_eq!(loaded, 2);
        assert_eq!(
            engine.get("security.sandbox.level").unwrap().value,
            SettingValue::Int(4)
        );
        assert!(engine.is_mandatory_locked("security.sandbox.level"));

        #[cfg(unix)]
        {
            let link_path = dir.join("symlink_policy.json");
            std::os::unix::fs::symlink(&policy_file, &link_path).unwrap();
            let err = engine
                .load_from_file(
                    &link_path,
                    PolicySource::LinuxManagedJson,
                    PolicyEnforcement::Mandatory,
                    "machine",
                )
                .expect_err("symlinked policy file must be rejected");
            assert!(
                err.contains("symlink"),
                "expected symlink refusal error, got: {err}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_zone04_enforce_on_flags_store_text_option_and_large_int() {
        let mut engine = PolicyEngine::new();
        engine
            .load_json_str(
                r#"{
                    "flags.enable-vulkan": "Disabled",
                    "flags.smooth-scrolling": 4294967296
                }"#,
                PolicySource::LinuxManagedJson,
                PolicyEnforcement::Mandatory,
                "machine",
            )
            .expect("load flag policies");

        let mut flags = FlagsStore::new();
        flags.set_flag("enable-vulkan", 1).unwrap(); // Enabled
        flags.set_flag("smooth-scrolling", 1).unwrap(); // Enabled

        let enforced = engine.enforce_on_flags_store(&mut flags);
        assert_eq!(enforced, 2);
        assert_eq!(
            flags.get("enable-vulkan").unwrap().current_option(),
            "Disabled"
        );
        // Out-of-range i64 (2^32) must not truncate to 0 accidentally on 32-bit; falls back to Default
        assert_eq!(
            flags.get("smooth-scrolling").unwrap().current_option(),
            "Default"
        );
    }

    #[test]
    fn test_policy_load_json_str_is_atomic_and_rejects_invalid_keys() {
        let mut engine = PolicyEngine::new();
        // Second entry has invalid enforcement -> first entry must NOT be committed
        let err = engine
            .load_json_str(
                r#"{
                    "security.sandbox.level": 4,
                    "ui.sidebar.position": {
                        "value": "right",
                        "enforcement": "bogus_level"
                    }
                }"#,
                PolicySource::LinuxManagedJson,
                PolicyEnforcement::Mandatory,
                "machine",
            )
            .expect_err("malformed enforcement must fail");
        assert!(err.contains("Unknown policy enforcement"));
        assert!(
            engine.is_empty(),
            "Atomic load_json_str must not partially mutate PolicyEngine on error"
        );

        // Empty or control-char keys must be rejected even via array/direct insert
        let loaded = engine
            .load_json_str(
                r#"[
                    {
                        "key": "",
                        "value": {"type": "Int", "value": 4},
                        "source": "LinuxManagedJson",
                        "enforcement": "Mandatory",
                        "scope": "machine"
                    },
                    {
                        "key": "bad\nkey",
                        "value": {"type": "Int", "value": 4},
                        "source": "LinuxManagedJson",
                        "enforcement": "Mandatory",
                        "scope": "machine"
                    }
                ]"#,
                PolicySource::LinuxManagedJson,
                PolicyEnforcement::Mandatory,
                "machine",
            )
            .expect("parse array");
        assert_eq!(loaded, 0);
        assert!(engine.is_empty());
    }
}
