//! Isolated Multi-Profiles, Container Tabs, Workspaces & Named Sessions,
//! Hardened Per-Site Permissions, and Advanced Customization (WCAG 2.1 Themes,
//! Pure-Rust NOAA Solar Scheduling, Site Boosts, Web Panels, OLED Dark Reader, Zoom).
//!
//! 100% pure Rust, atomic JSON persistence, zero external network dependencies.

use crate::common::{
    atomic_write_json_purge_backup as common_atomic_write_json_purge_backup,
    atomic_write_with_backup as common_atomic_write_with_backup, backup_path_for,
    domain_matches_ascii_ci as host_matches_domain_ascii_ci, starts_with_ascii_ci, unix_now,
    AtomicJsonWriteError, SyncFlag,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Maximum retained entries in [`ClosedSessionStack`].
pub const MAX_CLOSED_SESSION_ENTRIES: usize = 100;
/// Maximum persisted JSON bytes accepted when loading profile/permission/customization stores (16 MiB).
pub const MAX_PROFILE_STORE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum origins retained in [`SitePermissionsStore::grants`].
pub const MAX_SITE_PERMISSION_ORIGINS: usize = 2_048;
/// Maximum origins retained in [`PerOriginZoomStore::per_origin`].
pub const MAX_ZOOM_ORIGINS: usize = 2_048;
/// Maximum domains retained in [`CustomizationStore::per_domain_dark_mode`].
pub const MAX_DARK_MODE_DOMAINS: usize = 2_048;
/// Maximum named session snapshots retained in [`WorkspaceSessionStore::named_sessions`].
pub const MAX_NAMED_SESSIONS: usize = 64;
/// Maximum serialized byte length allowed for a single snapshot's `windows_json`.
pub const MAX_SNAPSHOT_WINDOWS_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOTAL_NAMED_SESSIONS_BYTES: usize = 10 * 1024 * 1024;

/// Errors returned by profile, container, workspace, permission, and customization stores.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProfileError {
    #[error("Invalid identifier '{0}': must contain only ASCII alphanumeric, '-' or '_'")]
    InvalidIdentifier(String),
    #[error("Profile '{0}' not found")]
    ProfileNotFound(String),
    #[error("Cannot delete the last remaining non-guest profile")]
    CannotDeleteLastProfile,
    #[error("Container '{0}' not found")]
    ContainerNotFound(String),
    #[error("Cannot delete built-in container '{0}'")]
    CannotDeleteBuiltinContainer(String),
    #[error("Workspace '{0}' not found")]
    WorkspaceNotFound(String),
    #[error("Session snapshot '{0}' not found")]
    SnapshotNotFound(String),
    #[error("Invalid hex color: '{0}'")]
    InvalidHexColor(String),
    #[error("Serialization error: {0}")]
    Serialization(String),
    #[error("I/O error: {0}")]
    Io(String),
}

fn random_hex_id(prefix: &str, bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len.clamp(4, 32)];
    OsRng.fill_bytes(&mut buf);
    format!("{}-{}", prefix, hex::encode(buf))
}

/// Validates safe filesystem identifiers (no path traversal, no separators, no control chars).
pub fn validate_safe_id(id: &str) -> Result<(), ProfileError> {
    if id.is_empty()
        || id.len() > 64
        || id.starts_with('.')
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ProfileError::InvalidIdentifier(id.to_string()));
    }
    Ok(())
}

#[inline]
fn normalize_host_slice(host: &str) -> &str {
    let trimmed = host.trim();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return &trimmed[..=end];
        }
        return "";
    }
    trimmed
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
}

#[inline]
fn domain_pattern_matches_clean_host(pattern: &str, clean_host: &str) -> bool {
    let p = pattern.trim().trim_start_matches('.');
    if p.is_empty() || clean_host.is_empty() {
        return false;
    }
    if p == "*" {
        return true;
    }
    if let Some(raw_base) = p.strip_prefix("*.") {
        let base = raw_base.trim_end_matches('.');
        if base.is_empty() {
            return false;
        }
        if !base.contains('*') && !base.contains('?') {
            return host_matches_domain_ascii_ci(clean_host, base);
        }
        return wildcard_glob_match(p.trim_end_matches('.'), clean_host);
    }
    let p_trimmed = p.trim_end_matches('.');
    if p_trimmed.is_empty() {
        return false;
    }
    if p_trimmed.contains('*') || p_trimmed.contains('?') {
        return wildcard_glob_match(p_trimmed, clean_host);
    }
    host_matches_domain_ascii_ci(clean_host, p_trimmed)
}

/// Matches a domain/host pattern (`example.com`, `*.example.com`, `*bank*`) against a hostname.
pub fn domain_pattern_matches(pattern: &str, host: &str) -> bool {
    domain_pattern_matches_clean_host(pattern, normalize_host_slice(host))
}

#[inline]
fn domain_rule_specificity(pattern: &str) -> (bool, usize) {
    let pat = pattern.trim();
    let is_exact = !pat.starts_with("*.") && !pat.contains('*') && !pat.contains('?');
    (is_exact, pat.len())
}

fn wildcard_glob_match(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        let p = pattern.as_bytes();
        let t = text.as_bytes();
        let (mut pi, mut ti) = (0usize, 0usize);
        let mut star_pi: Option<usize> = None;
        let mut star_ti = 0usize;

        while ti < t.len() {
            if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
                pi += 1;
                ti += 1;
            } else if pi < p.len() && p[pi] == b'*' {
                star_pi = Some(pi);
                pi += 1;
                star_ti = ti;
            } else if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == b'*' {
            pi += 1;
        }
        return pi == p.len();
    }

    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < text.len() {
        let Some(tc) = text[ti..].chars().next() else {
            break;
        };
        if let Some(pc) = pattern[pi..].chars().next() {
            if pc == '?' || pc.eq_ignore_ascii_case(&tc) {
                pi += pc.len_utf8();
                ti += tc.len_utf8();
                continue;
            }
            if pc == '*' {
                star_pi = Some(pi);
                pi += 1;
                star_ti = ti;
                continue;
            }
        }
        if let Some(sp) = star_pi {
            let Some(skipped) = text[star_ti..].chars().next() else {
                return false;
            };
            star_ti += skipped.len_utf8();
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pattern.as_bytes().get(pi) == Some(&b'*') {
        pi += 1;
    }
    pi == pattern.len()
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), ProfileError> {
    common_atomic_write_with_backup(path, value, false).map_err(|e| match e {
        AtomicJsonWriteError::Io(err) => ProfileError::Io(err.to_string()),
        AtomicJsonWriteError::Json(err) => ProfileError::Serialization(err.to_string()),
    })
}

fn atomic_write_json_purge_backup<T: Serialize>(path: &Path, value: &T) -> Result<(), ProfileError> {
    common_atomic_write_json_purge_backup(path, value, false).map_err(|e| match e {
        AtomicJsonWriteError::Io(err) => ProfileError::Io(err.to_string()),
        AtomicJsonWriteError::Json(err) => ProfileError::Serialization(err.to_string()),
    })
}

fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, ProfileError> {
    let file = File::open(path).map_err(|e| ProfileError::Io(e.to_string()))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| ProfileError::Io(e.to_string()))?;
    if buf.len() as u64 > max_bytes {
        return Err(ProfileError::Io(format!(
            "file exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    Ok(buf)
}

fn load_json_bounded_with_backup<T: serde::de::DeserializeOwned>(
    path: &Path,
) -> Result<T, ProfileError> {
    let primary_res = read_file_bounded(path, MAX_PROFILE_STORE_BYTES).and_then(|bytes| {
        serde_json::from_slice(&bytes).map_err(|e| ProfileError::Serialization(e.to_string()))
    });
    match primary_res {
        Ok(val) => Ok(val),
        Err(primary_err) => {
            let bak = backup_path_for(path);
            if let Ok(bytes) = read_file_bounded(&bak, MAX_PROFILE_STORE_BYTES) {
                if let Ok(val) = serde_json::from_slice(&bytes) {
                    return Ok(val);
                }
            }
            Err(primary_err)
        }
    }
}

fn sanitize_desktop_field(input: &str) -> String {
    input
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && !c.is_control())
        .collect()
}

fn escape_xdg_exec_quoted_arg(raw: &str) -> String {
    let clean = sanitize_desktop_field(raw);
    let mut out = String::with_capacity(clean.len() + 8);
    for ch in clean.chars() {
        match ch {
            '\\' => out.push_str(r"\\\\"),
            '"' => out.push_str(r#"\\""#),
            '$' => out.push_str(r"\\$"),
            '`' => out.push_str(r"\\`"),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out
}

fn escape_posix_single_quoted(raw: &str) -> String {
    let clean = sanitize_desktop_field(raw);
    let mut out = String::with_capacity(clean.len() + 2);
    out.push('\'');
    for ch in clean.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn sanitize_cmd_safe_text(raw: &str) -> String {
    sanitize_desktop_field(raw)
        .chars()
        .filter(|&c| !matches!(c, '"' | '%' | '!' | '&' | '|' | '<' | '>' | '^' | '`'))
        .collect()
}

// ============================================================================
// 1. Multi-Profiles Isolés (ProfileRegistry)
// ============================================================================

/// Descriptor of an isolated user profile stored under `<roaming_root>/profiles/<id>/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileDescriptor {
    pub id: String,
    pub name: String,
    pub avatar: String,
    pub accent_hex: String,
    pub theme_id: String,
    pub is_guest: bool,
    pub created_unix: u64,
    pub last_used_unix: u64,
}

/// Automatic domain-to-profile routing rule (e.g. `*.corp.example` -> Work profile).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRoutingRule {
    pub domain_pattern: String,
    pub target_profile_id: String,
    pub auto_switch: bool,
}

/// Manages isolated browser profiles, Guest Mode, domain routing, and OS shortcuts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRegistry {
    pub profiles: Vec<ProfileDescriptor>,
    pub active_profile_id: String,
    pub show_picker_on_startup: bool,
    #[serde(default)]
    pub routing_rules: Vec<ProfileRoutingRule>,
    #[serde(skip)]
    needs_bak_purge: SyncFlag,
}

impl Default for ProfileRegistry {
    fn default() -> Self {
        Self::new_default()
    }
}

impl ProfileRegistry {
    pub fn new_default() -> Self {
        let now = unix_now();
        Self {
            profiles: vec![ProfileDescriptor {
                id: "default".into(),
                name: "Default".into(),
                avatar: "singularity".into(),
                accent_hex: "#F0B254".into(),
                theme_id: "singularity".into(),
                is_guest: false,
                created_unix: now,
                last_used_unix: now,
            }],
            active_profile_id: "default".into(),
            show_picker_on_startup: false,
            routing_rules: Vec::new(),
            needs_bak_purge: SyncFlag::default(),
        }
    }

    /// Resolves strictly isolated storage path `<roaming_root>/profiles/<id>/`.
    pub fn profile_data_dir(roaming_root: &Path, profile_id: &str) -> Result<PathBuf, ProfileError> {
        validate_safe_id(profile_id)?;
        Ok(roaming_root.join("profiles").join(profile_id))
    }

    pub fn get(&self, profile_id: &str) -> Option<&ProfileDescriptor> {
        self.profiles.iter().find(|p| p.id == profile_id)
    }

    pub fn create_profile(
        &mut self,
        id: Option<&str>,
        name: &str,
        avatar: &str,
        accent_hex: &str,
        theme_id: &str,
    ) -> Result<ProfileDescriptor, ProfileError> {
        let final_id = match id {
            Some(explicit) => {
                validate_safe_id(explicit)?;
                explicit.to_string()
            }
            None => random_hex_id("prof", 6),
        };
        if self.profiles.iter().any(|p| p.id == final_id) {
            return Err(ProfileError::InvalidIdentifier(format!(
                "duplicate profile id '{}'",
                final_id
            )));
        }
        let now = unix_now();
        let desc = ProfileDescriptor {
            id: final_id,
            name: name.trim().to_string(),
            avatar: avatar.to_string(),
            accent_hex: accent_hex.to_string(),
            theme_id: theme_id.to_string(),
            is_guest: false,
            created_unix: now,
            last_used_unix: now,
        };
        self.profiles.push(desc.clone());
        Ok(desc)
    }

    /// Creates an ephemeral Guest Mode profile intended to be wiped completely on exit.
    pub fn create_guest_profile(&mut self) -> ProfileDescriptor {
        let now = unix_now();
        let guest = ProfileDescriptor {
            id: random_hex_id("guest", 8),
            name: "Guest".into(),
            avatar: "guest".into(),
            accent_hex: "#5C5E65".into(),
            theme_id: "singularity".into(),
            is_guest: true,
            created_unix: now,
            last_used_unix: now,
        };
        self.profiles.push(guest.clone());
        guest
    }

    /// Removes an ephemeral guest profile from the registry and deletes its isolated directory.
    pub fn cleanup_guest_profile(
        &mut self,
        roaming_root: &Path,
        guest_id: &str,
    ) -> Result<bool, ProfileError> {
        let is_guest = self
            .get(guest_id)
            .map(|p| p.is_guest)
            .unwrap_or(false);
        if !is_guest {
            return Ok(false);
        }
        let dir = Self::profile_data_dir(roaming_root, guest_id)?;
        if dir.exists() {
            fs::remove_dir_all(&dir).map_err(|e| ProfileError::Io(e.to_string()))?;
        }
        self.profiles.retain(|p| p.id != guest_id);
        self.routing_rules
            .retain(|r| r.target_profile_id != guest_id);
        if self.active_profile_id == guest_id {
            if let Some(first) = self.profiles.iter().find(|p| !p.is_guest) {
                self.active_profile_id = first.id.clone();
            }
        }
        self.needs_bak_purge.set();
        Ok(true)
    }

    pub fn delete_profile(&mut self, profile_id: &str) -> Result<ProfileDescriptor, ProfileError> {
        let idx = self
            .profiles
            .iter()
            .position(|p| p.id == profile_id)
            .ok_or_else(|| ProfileError::ProfileNotFound(profile_id.to_string()))?;

        let non_guest_count = self.profiles.iter().filter(|p| !p.is_guest).count();
        if !self.profiles[idx].is_guest && non_guest_count <= 1 {
            return Err(ProfileError::CannotDeleteLastProfile);
        }

        let removed = self.profiles.remove(idx);
        self.routing_rules
            .retain(|r| r.target_profile_id != profile_id);
        if self.active_profile_id == profile_id {
            if let Some(next) = self.profiles.iter().find(|p| !p.is_guest) {
                self.active_profile_id = next.id.clone();
            }
        }
        self.needs_bak_purge.set();
        Ok(removed)
    }

    pub fn switch_profile(&mut self, profile_id: &str) -> Result<&ProfileDescriptor, ProfileError> {
        let now = unix_now();
        let idx = self
            .profiles
            .iter()
            .position(|p| p.id == profile_id)
            .ok_or_else(|| ProfileError::ProfileNotFound(profile_id.to_string()))?;
        self.profiles[idx].last_used_unix = now;
        self.active_profile_id = profile_id.to_string();
        Ok(&self.profiles[idx])
    }

    /// Resolves the most specific profile routing rule matching `host`.
    pub fn resolve_route_for_host(&self, host: &str) -> Option<&ProfileRoutingRule> {
        let clean_host = normalize_host_slice(host);
        if clean_host.is_empty() {
            return None;
        }
        self.routing_rules
            .iter()
            .filter(|r| {
                domain_pattern_matches_clean_host(&r.domain_pattern, clean_host)
                    && self.get(&r.target_profile_id).is_some()
            })
            .max_by_key(|r| domain_rule_specificity(&r.domain_pattern))
    }

    /// Generates a Linux XDG `.desktop` launcher entry dedicated to a specific profile.
    pub fn generate_linux_desktop_entry(
        &self,
        profile_id: &str,
        executable_path: &str,
    ) -> Result<String, ProfileError> {
        validate_safe_id(profile_id)?;
        let prof = self
            .get(profile_id)
            .ok_or_else(|| ProfileError::ProfileNotFound(profile_id.to_string()))?;
        let safe_name = sanitize_desktop_field(&prof.name);
        let safe_exe = escape_xdg_exec_quoted_arg(executable_path);
        if safe_exe.is_empty() {
            return Err(ProfileError::InvalidIdentifier(
                "invalid executable path".into(),
            ));
        }
        Ok(format!(
            "[Desktop Entry]\n\
             Version=1.0\n\
             Type=Application\n\
             Name=Singularity ({name})\n\
             Comment=Singularity Browser isolated profile: {name}\n\
             Exec=\"{exe}\" --profile={id} %U\n\
             Icon=singularity\n\
             Terminal=false\n\
             Categories=Network;WebBrowser;\n\
             StartupWMClass=singularity-profile-{id}\n",
            name = safe_name,
            exe = safe_exe,
            id = prof.id
        ))
    }

    /// Generates a profile launcher script (`.cmd` for Windows or POSIX `.sh` for Linux/macOS).
    pub fn generate_shortcut_script(
        &self,
        profile_id: &str,
        executable_path: &str,
        windows_cmd: bool,
    ) -> Result<String, ProfileError> {
        validate_safe_id(profile_id)?;
        let prof = self
            .get(profile_id)
            .ok_or_else(|| ProfileError::ProfileNotFound(profile_id.to_string()))?;
        if windows_cmd {
            let safe_name = sanitize_cmd_safe_text(&prof.name);
            let safe_exe = sanitize_cmd_safe_text(executable_path);
            if safe_exe.is_empty() {
                return Err(ProfileError::InvalidIdentifier(
                    "invalid executable path".into(),
                ));
            }
            Ok(format!(
                "@echo off\r\nsetlocal disabledelayedexpansion\r\nstart \"Singularity - {name}\" \"{exe}\" --profile={id} %*\r\n",
                name = safe_name,
                exe = safe_exe,
                id = prof.id
            ))
        } else {
            let clean_exe = sanitize_desktop_field(executable_path);
            if clean_exe.is_empty() {
                return Err(ProfileError::InvalidIdentifier(
                    "invalid executable path".into(),
                ));
            }
            let safe_exe = escape_posix_single_quoted(&clean_exe);
            Ok(format!(
                "#!/usr/bin/env sh\nexec {exe} --profile={id} \"$@\"\n",
                exe = safe_exe,
                id = prof.id
            ))
        }
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), ProfileError> {
        // Persist non-guest profiles only so ephemeral guest profiles never survive restarts
        let has_guest = self.profiles.iter().any(|p| p.is_guest);
        let active_valid = self.profiles.iter().any(|p| p.id == self.active_profile_id);
        let purge = has_guest || !active_valid || self.needs_bak_purge.is_set();
        if !has_guest && active_valid {
            let res = if purge {
                atomic_write_json_purge_backup(path, self)
            } else {
                atomic_write_json(path, self)
            };
            if res.is_ok() && purge {
                self.needs_bak_purge.clear();
            }
            return res;
        }
        let mut to_save = self.clone();
        to_save.profiles.retain(|p| !p.is_guest);
        if !to_save
            .profiles
            .iter()
            .any(|p| p.id == to_save.active_profile_id)
        {
            if let Some(first) = to_save.profiles.first() {
                to_save.active_profile_id = first.id.clone();
            }
        }
        atomic_write_json_purge_backup(path, &to_save)?;
        self.needs_bak_purge.clear();
        Ok(())
    }

    pub fn load_from_path(path: &Path) -> Result<Self, ProfileError> {
        load_json_bounded_with_backup(path)
    }
}

// ============================================================================
// 2. Onglets Conteneurs (ContainerRegistry)
// ============================================================================

/// Multi-Account Container isolation descriptor (separate cookie jar, storage, optional relay/proxy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerTabProfile {
    pub id: String,
    pub name: String,
    pub color_hex: String,
    pub icon: String,
    pub ephemeral: bool,
    pub proxy_profile_id: Option<String>,
    pub mullvad_relay: Option<String>,
}

/// Always-open-in-container domain assignment rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerDomainRule {
    pub domain_pattern: String,
    pub container_id: String,
    pub ask_before_switch: bool,
}

/// Built-in and custom container tab registry with host-based auto-assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerRegistry {
    pub containers: Vec<ContainerTabProfile>,
    #[serde(default)]
    pub domain_rules: Vec<ContainerDomainRule>,
}

impl Default for ContainerRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ContainerRegistry {
    pub const BUILTIN_IDS: &'static [&'static str] = &[
        "personal",
        "work",
        "banking",
        "shopping",
        "ephemeral",
    ];

    /// Initializes the 5 built-in containers (`Personal`, `Work`, `Banking`, `Shopping`, `Ephemeral`).
    pub fn new() -> Self {
        Self {
            containers: vec![
                ContainerTabProfile {
                    id: "personal".into(),
                    name: "Personal".into(),
                    color_hex: "#38D9F5".into(),
                    icon: "user".into(),
                    ephemeral: false,
                    proxy_profile_id: None,
                    mullvad_relay: None,
                },
                ContainerTabProfile {
                    id: "work".into(),
                    name: "Work".into(),
                    color_hex: "#F0B254".into(),
                    icon: "briefcase".into(),
                    ephemeral: false,
                    proxy_profile_id: None,
                    mullvad_relay: None,
                },
                ContainerTabProfile {
                    id: "banking".into(),
                    name: "Banking".into(),
                    color_hex: "#22C55E".into(),
                    icon: "shield-lock".into(),
                    ephemeral: false,
                    proxy_profile_id: None,
                    mullvad_relay: Some("ch".into()),
                },
                ContainerTabProfile {
                    id: "shopping".into(),
                    name: "Shopping".into(),
                    color_hex: "#EC4899".into(),
                    icon: "shopping-bag".into(),
                    ephemeral: false,
                    proxy_profile_id: None,
                    mullvad_relay: None,
                },
                ContainerTabProfile {
                    id: "ephemeral".into(),
                    name: "Ephemeral".into(),
                    color_hex: "#B975FF".into(),
                    icon: "flame".into(),
                    ephemeral: true,
                    proxy_profile_id: None,
                    mullvad_relay: None,
                },
            ],
            domain_rules: Vec::new(),
        }
    }

    pub fn get(&self, id: &str) -> Option<&ContainerTabProfile> {
        self.containers.iter().find(|c| c.id == id)
    }

    pub fn add_custom(&mut self, container: ContainerTabProfile) -> Result<(), ProfileError> {
        validate_safe_id(&container.id)?;
        if self.containers.iter().any(|c| c.id == container.id) {
            return Err(ProfileError::InvalidIdentifier(format!(
                "container '{}' already exists",
                container.id
            )));
        }
        self.containers.push(container);
        Ok(())
    }

    /// Inserts a new container profile or updates an existing container with the same `id` in place.
    pub fn upsert_custom(&mut self, container: ContainerTabProfile) -> Result<(), ProfileError> {
        validate_safe_id(&container.id)?;
        if let Some(existing) = self.containers.iter_mut().find(|c| c.id == container.id) {
            *existing = container;
        } else {
            self.containers.push(container);
        }
        Ok(())
    }

    pub fn remove_custom(&mut self, id: &str) -> Result<ContainerTabProfile, ProfileError> {
        if Self::BUILTIN_IDS.contains(&id) {
            return Err(ProfileError::CannotDeleteBuiltinContainer(id.to_string()));
        }
        let idx = self
            .containers
            .iter()
            .position(|c| c.id == id)
            .ok_or_else(|| ProfileError::ContainerNotFound(id.to_string()))?;
        let removed = self.containers.remove(idx);
        self.domain_rules.retain(|r| r.container_id != id);
        Ok(removed)
    }

    pub fn add_domain_rule(&mut self, rule: ContainerDomainRule) -> Result<(), ProfileError> {
        if self.get(&rule.container_id).is_none() {
            return Err(ProfileError::ContainerNotFound(rule.container_id));
        }
        self.domain_rules
            .retain(|r| !r.domain_pattern.eq_ignore_ascii_case(&rule.domain_pattern));
        self.domain_rules.push(rule);
        Ok(())
    }

    /// Resolves the assigned container and `ask_before_switch` preference for `host`,
    /// preferring exact domain matches over wildcards, then the longest matching pattern,
    /// while ignoring rules pointing to missing/deleted containers.
    pub fn resolve_container_for_host(&self, host: &str) -> Option<(&ContainerTabProfile, bool)> {
        let clean_host = normalize_host_slice(host);
        if clean_host.is_empty() {
            return None;
        }
        let (rule, container) = self
            .domain_rules
            .iter()
            .filter_map(|r| {
                if !domain_pattern_matches_clean_host(&r.domain_pattern, clean_host) {
                    return None;
                }
                let container = self.get(&r.container_id)?;
                Some((r, container))
            })
            .max_by_key(|(r, _)| domain_rule_specificity(&r.domain_pattern))?;
        Some((container, rule.ask_before_switch))
    }

    /// Computes a deterministic storage/cookie partition key isolating a container inside a profile.
    pub fn storage_partition_key(profile_id: &str, container_id: &str) -> Result<String, ProfileError> {
        validate_safe_id(profile_id)?;
        validate_safe_id(container_id)?;
        Ok(format!("profile:{}:container:{}", profile_id, container_id))
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), ProfileError> {
        atomic_write_json(path, self)
    }

    pub fn load_from_path(path: &Path) -> Result<Self, ProfileError> {
        load_json_bounded_with_backup(path)
    }
}

// ============================================================================
// 3. Workspaces, Essentials, Saved Groups, Named Sessions & Closed Stack
// ============================================================================

/// Serialized tab record persisted inside a workspace, group, or closed window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceTabRecord {
    pub id: String,
    pub title: String,
    pub url: String,
    #[serde(default)]
    pub favicon_url: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub muted: bool,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub scroll_y: Option<u32>,
    #[serde(default)]
    pub media_time_sec: Option<u32>,
}

/// Split-view pane layout configuration attached to a workspace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SplitLayoutConfig {
    Single,
    Vertical {
        left_tab_id: String,
        right_tab_id: String,
        ratio: f32,
    },
    Horizontal {
        top_tab_id: String,
        bottom_tab_id: String,
        ratio: f32,
    },
    Grid {
        tab_ids: Vec<String>,
    },
}

/// Arc/Vivaldi-style Workspace holding independent tabs, groups, theme, container & relay.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceRecord {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub accent_hex: String,
    pub theme_override: Option<String>,
    pub container_id: Option<String>,
    pub mullvad_relay_override: Option<String>,
    #[serde(default)]
    pub routing_domains: Vec<String>,
    pub active_tab_index: usize,
    #[serde(default)]
    pub tabs: Vec<WorkspaceTabRecord>,
    #[serde(default)]
    pub groups: Vec<PersistedTabGroup>,
    pub split_layout: Option<SplitLayoutConfig>,
}

/// Arc-style globally pinned Essential Tab shared across workspaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EssentialTab {
    pub id: String,
    pub title: String,
    pub url: String,
    pub pinned_home_url: String,
    pub favicon_url: Option<String>,
}

/// Saved tab group optionally pinned to the bookmarks/tab bar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedTabGroup {
    pub id: String,
    pub title: String,
    pub color: String,
    pub pinned_to_bar: bool,
    pub tabs: Vec<WorkspaceTabRecord>,
    pub updated_unix: u64,
}

/// Named session snapshot supporting tags, automatic crash/daily backups, and export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedSessionSnapshot {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub auto_generated: bool,
    pub created_unix: u64,
    pub windows_json: String,
}

/// Entry stored inside the 100-item persistent [`ClosedSessionStack`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClosedSessionEntry {
    Tab {
        id: String,
        url: String,
        title: String,
        nav_stack: Vec<String>,
        nav_index: usize,
        group_id: Option<String>,
        closed_index: usize,
        closed_unix: u64,
    },
    Group {
        id: String,
        title: String,
        color: String,
        tabs: Vec<WorkspaceTabRecord>,
        closed_unix: u64,
    },
    Window {
        id: String,
        workspace_id: Option<String>,
        tabs: Vec<WorkspaceTabRecord>,
        groups: Vec<PersistedTabGroup>,
        closed_unix: u64,
    },
}

impl ClosedSessionEntry {
    pub fn id(&self) -> &str {
        match self {
            Self::Tab { id, .. } | Self::Group { id, .. } | Self::Window { id, .. } => id,
        }
    }
}

/// Persistent 100-entry LIFO ring buffer for recently closed tabs, groups, and windows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosedSessionStack {
    entries: Vec<ClosedSessionEntry>,
}

impl ClosedSessionStack {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Pushes a closed entry onto the top of the stack, evicting the oldest if > 100 entries.
    pub fn push(&mut self, entry: ClosedSessionEntry) {
        self.entries.push(entry);
        if self.entries.len() > MAX_CLOSED_SESSION_ENTRIES {
            let excess = self.entries.len() - MAX_CLOSED_SESSION_ENTRIES;
            self.entries.drain(0..excess);
        }
    }

    /// Pops the most recently closed entry (`Ctrl+Shift+T`).
    pub fn pop(&mut self) -> Option<ClosedSessionEntry> {
        self.entries.pop()
    }

    /// Removes and returns a specific closed entry by its unique ID.
    pub fn reopen_by_id(&mut self, id: &str) -> Option<ClosedSessionEntry> {
        let pos = self.entries.iter().rposition(|e| e.id() == id)?;
        Some(self.entries.remove(pos))
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns entries ordered oldest-to-newest (top of stack is last).
    pub fn as_slice(&self) -> &[ClosedSessionEntry] {
        &self.entries
    }

    /// Iterates entries from most recently closed to oldest.
    pub fn recent_first(&self) -> impl Iterator<Item = &ClosedSessionEntry> {
        self.entries.iter().rev()
    }
}

/// Unified store for workspaces, essentials, saved tab groups, named sessions, and closed stack.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceSessionStore {
    pub workspaces: Vec<WorkspaceRecord>,
    pub active_workspace_id: String,
    #[serde(default)]
    pub essentials: Vec<EssentialTab>,
    #[serde(default)]
    pub saved_groups: Vec<PersistedTabGroup>,
    #[serde(default)]
    pub named_sessions: Vec<NamedSessionSnapshot>,
    #[serde(default)]
    pub closed_stack: ClosedSessionStack,
}

impl Default for WorkspaceSessionStore {
    fn default() -> Self {
        Self {
            workspaces: vec![WorkspaceRecord {
                id: "ws-main".into(),
                name: "Main".into(),
                icon: "orbit".into(),
                accent_hex: "#F0B254".into(),
                theme_override: None,
                container_id: None,
                mullvad_relay_override: None,
                routing_domains: Vec::new(),
                active_tab_index: 0,
                tabs: Vec::new(),
                groups: Vec::new(),
                split_layout: None,
            }],
            active_workspace_id: "ws-main".into(),
            essentials: Vec::new(),
            saved_groups: Vec::new(),
            named_sessions: Vec::new(),
            closed_stack: ClosedSessionStack::new(),
        }
    }
}

impl WorkspaceSessionStore {
    pub fn get_workspace(&self, id: &str) -> Option<&WorkspaceRecord> {
        self.workspaces.iter().find(|w| w.id == id)
    }

    pub fn get_workspace_mut(&mut self, id: &str) -> Option<&mut WorkspaceRecord> {
        self.workspaces.iter_mut().find(|w| w.id == id)
    }

    pub fn upsert_workspace(&mut self, ws: WorkspaceRecord) -> Result<(), ProfileError> {
        validate_safe_id(&ws.id)?;
        if let Some(existing) = self.workspaces.iter_mut().find(|w| w.id == ws.id) {
            *existing = ws;
        } else {
            self.workspaces.push(ws);
        }
        Ok(())
    }

    pub fn resolve_workspace_for_host(&self, host: &str) -> Option<&WorkspaceRecord> {
        let clean_host = normalize_host_slice(host);
        if clean_host.is_empty() {
            return None;
        }
        self.workspaces
            .iter()
            .filter_map(|ws| {
                ws.routing_domains
                    .iter()
                    .filter(|pat| domain_pattern_matches_clean_host(pat, clean_host))
                    .map(|pat| (ws, domain_rule_specificity(pat)))
                    .max_by_key(|(_, spec)| *spec)
            })
            .max_by_key(|(_, spec)| *spec)
            .map(|(ws, _)| ws)
    }

    fn prune_named_sessions(&mut self) {
        let total_bytes = |sessions: &[NamedSessionSnapshot]| -> usize {
            sessions
                .iter()
                .map(|s| s.windows_json.len().saturating_add(s.name.len()))
                .fold(0usize, usize::saturating_add)
        };
        while self.named_sessions.len() > MAX_NAMED_SESSIONS
            || total_bytes(&self.named_sessions) > MAX_TOTAL_NAMED_SESSIONS_BYTES
        {
            if let Some(pos) = self.named_sessions.iter().position(|s| s.auto_generated) {
                self.named_sessions.remove(pos);
            } else if !self.named_sessions.is_empty() {
                self.named_sessions.remove(0);
            } else {
                break;
            }
        }
    }

    pub fn add_named_snapshot(
        &mut self,
        name: &str,
        tags: Vec<String>,
        auto_generated: bool,
        windows_json: String,
    ) -> NamedSessionSnapshot {
        let bounded_json = if windows_json.len() > MAX_SNAPSHOT_WINDOWS_JSON_BYTES {
            "[]".to_string()
        } else {
            windows_json
        };
        let snap = NamedSessionSnapshot {
            id: random_hex_id("sess", 6),
            name: name.to_string(),
            tags,
            auto_generated,
            created_unix: unix_now(),
            windows_json: bounded_json,
        };
        self.named_sessions.push(snap.clone());
        self.prune_named_sessions();
        snap
    }

    /// Exports a named session snapshot as compact JSON.
    pub fn export_snapshot_json(&self, snapshot_id: &str) -> Result<String, ProfileError> {
        let snap = self
            .named_sessions
            .iter()
            .find(|s| s.id == snapshot_id)
            .ok_or_else(|| ProfileError::SnapshotNotFound(snapshot_id.to_string()))?;
        serde_json::to_string(snap).map_err(|e| ProfileError::Serialization(e.to_string()))
    }

    /// Exports all URLs contained in a named session snapshot (one URL per line).
    pub fn export_snapshot_urls(&self, snapshot_id: &str) -> Result<String, ProfileError> {
        let snap = self
            .named_sessions
            .iter()
            .find(|s| s.id == snapshot_id)
            .ok_or_else(|| ProfileError::SnapshotNotFound(snapshot_id.to_string()))?;
        let items = extract_title_urls_from_windows_json(&snap.windows_json);
        let total_len: usize = items.iter().map(|(_, u)| u.len() + 1).sum();
        let mut out = String::with_capacity(total_len);
        for (idx, (_, u)) in items.into_iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            out.push_str(&u);
        }
        Ok(out)
    }

    /// Exports a named session snapshot as a Markdown checklist with clickable links.
    pub fn export_snapshot_markdown(&self, snapshot_id: &str) -> Result<String, ProfileError> {
        use std::fmt::Write as _;
        let snap = self
            .named_sessions
            .iter()
            .find(|s| s.id == snapshot_id)
            .ok_or_else(|| ProfileError::SnapshotNotFound(snapshot_id.to_string()))?;
        let items = extract_title_urls_from_windows_json(&snap.windows_json);
        let mut md = String::with_capacity(
            items
                .len()
                .saturating_mul(80)
                .saturating_add(snap.name.len())
                .saturating_add(64),
        );
        let safe_name = sanitize_markdown_inline(&snap.name, false);
        let _ = write!(md, "# {}\n\n", safe_name);
        if !snap.tags.is_empty() {
            md.push_str("Tags: `");
            for (i, tag) in snap.tags.iter().enumerate() {
                if i > 0 {
                    md.push_str("`, `");
                }
                md.push_str(&sanitize_markdown_inline(tag, true));
            }
            md.push_str("`\n\n");
        }
        for (title, url) in items {
            let safe_title = if title.trim().is_empty() {
                url.as_str()
            } else {
                title.as_str()
            };
            if let Some(encoded_url) = sanitize_markdown_link_url(&url) {
                md.push_str("- [");
                for ch in safe_title.chars() {
                    match ch {
                        '[' => md.push_str("\\["),
                        ']' => md.push_str("\\]"),
                        '\r' | '\n' => md.push(' '),
                        c if c.is_control() => {}
                        _ => md.push(ch),
                    }
                }
                let _ = writeln!(md, "]({})", encoded_url);
            } else {
                md.push_str("- ");
                md.push_str(&sanitize_markdown_inline(safe_title, false));
                md.push('\n');
            }
        }
        Ok(md)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), ProfileError> {
        let serialized_len = serde_json::to_vec(self)
            .map(|v| v.len() as u64)
            .unwrap_or(0);
        if serialized_len <= MAX_PROFILE_STORE_BYTES {
            return atomic_write_json(path, self);
        }
        let mut trimmed = self.clone();
        trimmed.prune_named_sessions();
        while serde_json::to_vec(&trimmed).map(|v| v.len() as u64).unwrap_or(0)
            > MAX_PROFILE_STORE_BYTES
            && !trimmed.named_sessions.is_empty()
        {
            if let Some(pos) = trimmed.named_sessions.iter().position(|s| s.auto_generated) {
                trimmed.named_sessions.remove(pos);
            } else {
                trimmed.named_sessions.remove(0);
            }
        }
        atomic_write_json(path, &trimmed)
    }

    pub fn load_from_path(path: &Path) -> Result<Self, ProfileError> {
        load_json_bounded_with_backup(path)
    }
}

fn sanitize_markdown_inline(raw: &str, in_code_span: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' => out.push(' '),
            c if c.is_control() => {}
            '`' if in_code_span => out.push('\''),
            '\\' | '<' | '>' | '[' | ']' | '`' if !in_code_span => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn sanitize_markdown_link_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 8192 || trimmed.chars().any(char::is_control) {
        return None;
    }
    if !starts_with_ascii_ci(trimmed, "https://") && !starts_with_ascii_ci(trimmed, "http://") {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len() + 8);
    for b in trimmed.bytes() {
        match b {
            b'(' => out.push_str("%28"),
            b')' => out.push_str("%29"),
            b'<' => out.push_str("%3C"),
            b'>' => out.push_str("%3E"),
            b'"' => out.push_str("%22"),
            b'\\' => out.push_str("%5C"),
            b' ' | b'\t' => out.push_str("%20"),
            _ => out.push(b as char),
        }
    }
    Some(out)
}

fn extract_title_urls_from_windows_json(windows_json: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(windows_json) else {
        return out;
    };
    collect_url_objects(&val, 0, &mut out);
    out
}

fn collect_url_objects(val: &serde_json::Value, depth: usize, out: &mut Vec<(String, String)>) {
    const MAX_SESSION_JSON_DEPTH: usize = 64;
    if depth > MAX_SESSION_JSON_DEPTH {
        return;
    }
    match val {
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_url_objects(item, depth + 1, out);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(url) = map.get("url").and_then(|v| v.as_str()) {
                let title = map
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or(url)
                    .to_string();
                out.push((title, url.to_string()));
            }
            for (k, v) in map {
                if k != "url" && k != "title" {
                    collect_url_objects(v, depth + 1, out);
                }
            }
        }
        _ => {}
    }
}

// ============================================================================
// 4. Permissions par site (SitePermissionsStore)
// ============================================================================

/// Complete set of privacy-sensitive web platform permissions governed per origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionKind {
    Camera,
    Microphone,
    Geolocation,
    ClipboardRead,
    ClipboardWrite,
    Notifications,
    Popups,
    Autoplay,
    Sensors,
    WebUsb,
    WebBluetooth,
    WebHid,
    WebSerial,
    WebMidi,
    PersistentStorage,
    WindowManagement,
    LocalNetworkAccess,
    ScreenShare,
    LocalFonts,
}

impl PermissionKind {
    pub const ALL: &'static [PermissionKind] = &[
        Self::Camera,
        Self::Microphone,
        Self::Geolocation,
        Self::ClipboardRead,
        Self::ClipboardWrite,
        Self::Notifications,
        Self::Popups,
        Self::Autoplay,
        Self::Sensors,
        Self::WebUsb,
        Self::WebBluetooth,
        Self::WebHid,
        Self::WebSerial,
        Self::WebMidi,
        Self::PersistentStorage,
        Self::WindowManagement,
        Self::LocalNetworkAccess,
        Self::ScreenShare,
        Self::LocalFonts,
    ];

    /// LibreWolf / Mullvad Browser hardened privacy-first default decision.
    pub fn hardened_default(&self) -> PermissionDecision {
        match self {
            // High-fingerprinting / hardware / LAN / nuisance capabilities denied by default
            Self::Popups
            | Self::Autoplay
            | Self::Sensors
            | Self::WebUsb
            | Self::WebBluetooth
            | Self::WebHid
            | Self::WebSerial
            | Self::WebMidi
            | Self::WindowManagement
            | Self::LocalNetworkAccess
            | Self::LocalFonts
            | Self::ClipboardRead => PermissionDecision::Deny,
            // Interactive capabilities prompt explicitly per origin
            Self::Camera
            | Self::Microphone
            | Self::Geolocation
            | Self::ClipboardWrite
            | Self::Notifications
            | Self::PersistentStorage
            | Self::ScreenShare => PermissionDecision::Ask,
        }
    }
}

/// Access decision for a site permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionDecision {
    Allow,
    Deny,
    Ask,
}

/// Lifetime scope of a permission grant or denial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum PermissionScope {
    Permanent,
    Session,
    UntilUnix(u64),
}

/// Single origin-permission entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SitePermissionGrant {
    pub decision: PermissionDecision,
    pub scope: PermissionScope,
    pub updated_unix: u64,
}

/// Per-origin permission store with hardened defaults, temporary grants, and expiration purge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SitePermissionsStore {
    pub default_policies: BTreeMap<PermissionKind, PermissionDecision>,
    /// Origin (normalized lowercase, e.g. `"https://meet.example.com"`) -> (Kind -> Grant).
    #[serde(default)]
    pub grants: BTreeMap<String, BTreeMap<PermissionKind, SitePermissionGrant>>,
    #[serde(skip)]
    needs_bak_purge: SyncFlag,
}

impl Default for SitePermissionsStore {
    fn default() -> Self {
        Self::new_hardened()
    }
}

impl SitePermissionsStore {
    pub fn new_hardened() -> Self {
        let mut default_policies = BTreeMap::new();
        for &kind in PermissionKind::ALL {
            default_policies.insert(kind, kind.hardened_default());
        }
        Self {
            default_policies,
            grants: BTreeMap::new(),
            needs_bak_purge: SyncFlag::default(),
        }
    }

    fn normalize_origin(origin: &str) -> std::borrow::Cow<'_, str> {
        let trimmed = origin.trim().trim_end_matches('/');
        let (scheme, rest) = match trimmed.split_once("://") {
            Some((s, r)) => (Some(s), r),
            None => (None, trimmed),
        };
        let (authority, suffix) = match rest.find(['/', '?', '#']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        let host_port = authority
            .rsplit_once('@')
            .map(|(_, hp)| hp)
            .unwrap_or(authority);
        let (host_raw, port_opt) = if host_port.starts_with('[') {
            match host_port.find(']') {
                Some(end) => (&host_port[..=end], host_port[end + 1..].strip_prefix(':')),
                None => (host_port, None),
            }
        } else {
            match host_port.rsplit_once(':') {
                Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) && !p.is_empty() => {
                    (h, Some(p))
                }
                _ => (host_port, None),
            }
        };
        let clean_host = host_raw.trim_end_matches('.');
        let drop_port = matches!(
            (scheme, port_opt),
            (Some(s), Some("443")) if s.eq_ignore_ascii_case("https")
        ) || matches!(
            (scheme, port_opt),
            (Some(s), Some("80")) if s.eq_ignore_ascii_case("http")
        );
        let effective_port = if drop_port { None } else { port_opt };

        let unchanged = scheme.is_none_or(|s| !s.bytes().any(|b| b.is_ascii_uppercase()))
            && host_port.len() == authority.len()
            && clean_host.len() == host_raw.len()
            && !clean_host.bytes().any(|b| b.is_ascii_uppercase())
            && !drop_port
            && suffix.is_empty();
        if unchanged {
            return std::borrow::Cow::Borrowed(trimmed);
        }

        let mut out = String::with_capacity(trimmed.len());
        if let Some(s) = scheme {
            for b in s.bytes() {
                out.push(b.to_ascii_lowercase() as char);
            }
            out.push_str("://");
        }
        for c in clean_host.chars() {
            out.push(c.to_ascii_lowercase());
        }
        if let Some(p) = effective_port {
            out.push(':');
            out.push_str(p);
        }
        out.push_str(suffix);
        std::borrow::Cow::Owned(out)
    }

    pub fn set_default_policy(&mut self, kind: PermissionKind, decision: PermissionDecision) {
        self.default_policies.insert(kind, decision);
    }

    pub fn set_permission(
        &mut self,
        origin: &str,
        kind: PermissionKind,
        decision: PermissionDecision,
        scope: PermissionScope,
        now_unix: u64,
    ) {
        let key = Self::normalize_origin(origin).into_owned();
        if !self.grants.contains_key(&key) && self.grants.len() >= MAX_SITE_PERMISSION_ORIGINS {
            self.purge_expired(now_unix);
            while self.grants.len() >= MAX_SITE_PERMISSION_ORIGINS {
                let oldest = self
                    .grants
                    .iter()
                    .min_by_key(|(_, m)| m.values().map(|g| g.updated_unix).max().unwrap_or(0))
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => {
                        self.grants.remove(&k);
                    }
                    None => break,
                }
            }
        }
        self.grants.entry(key).or_default().insert(
            kind,
            SitePermissionGrant {
                decision,
                scope,
                updated_unix: now_unix,
            },
        );
    }

    /// Evaluates the effective decision for `(origin, kind)` at `now_unix`, automatically
    /// falling back to the hardened default when a temporary grant has expired.
    pub fn get_effective_decision(
        &self,
        origin: &str,
        kind: PermissionKind,
        now_unix: u64,
    ) -> PermissionDecision {
        let key = Self::normalize_origin(origin);
        if let Some(grant) = self.grants.get(key.as_ref()).and_then(|m| m.get(&kind)) {
            let expired = match grant.scope {
                PermissionScope::UntilUnix(deadline) => now_unix >= deadline,
                PermissionScope::Permanent | PermissionScope::Session => false,
            };
            if !expired {
                return grant.decision;
            }
        }
        self.default_policies
            .get(&kind)
            .copied()
            .unwrap_or_else(|| kind.hardened_default())
    }

    /// True when the user blocked `kind` for this very site (the general default is not looked at).
    pub fn is_blocked_for_site(&self, origin: &str, kind: PermissionKind, now_unix: u64) -> bool {
        self.grants
            .get(Self::normalize_origin(origin).as_ref())
            .is_some_and(|m| m.contains_key(&kind))
            && self.get_effective_decision(origin, kind, now_unix) == PermissionDecision::Deny
    }

    fn retain_grants(&mut self, keep: impl Fn(&SitePermissionGrant) -> bool) -> usize {
        let mut removed = 0usize;
        for per_origin in self.grants.values_mut() {
            let before = per_origin.len();
            per_origin.retain(|_, g| keep(g));
            removed += before - per_origin.len();
        }
        self.grants.retain(|_, m| !m.is_empty());
        removed
    }

    /// Purges all expired `UntilUnix` permission entries strictly before/at `now_unix`.
    pub fn purge_expired(&mut self, now_unix: u64) -> usize {
        let removed = self.retain_grants(|grant| match grant.scope {
            PermissionScope::UntilUnix(deadline) => now_unix < deadline,
            PermissionScope::Permanent | PermissionScope::Session => true,
        });
        if removed > 0 {
            self.needs_bak_purge.set();
        }
        removed
    }

    /// Removes all session-scoped grants (called on browser shutdown).
    pub fn clear_session_permissions(&mut self) -> usize {
        let removed = self.retain_grants(|g| g.scope != PermissionScope::Session);
        if removed > 0 {
            self.needs_bak_purge.set();
        }
        removed
    }

    /// Resets all customized permissions for a single origin back to global defaults.
    pub fn reset_origin(&mut self, origin: &str) -> usize {
        let key = Self::normalize_origin(origin);
        let removed = self.grants.remove(key.as_ref()).map(|m| m.len()).unwrap_or(0);
        if removed > 0 {
            self.needs_bak_purge.set();
        }
        removed
    }

    pub fn list_for_origin(&self, origin: &str) -> BTreeMap<PermissionKind, SitePermissionGrant> {
        let key = Self::normalize_origin(origin);
        self.grants.get(key.as_ref()).cloned().unwrap_or_default()
    }

    /// Persists grants atomically while stripping ephemeral `Session` grants and purging `.bak`
    /// whenever grants were deleted or session grants stripped.
    pub fn save_to_path(&self, path: &Path) -> Result<(), ProfileError> {
        let has_session = self
            .grants
            .values()
            .any(|m| m.values().any(|g| g.scope == PermissionScope::Session));
        if !has_session {
            let purge = self.needs_bak_purge.is_set();
            let res = if purge {
                atomic_write_json_purge_backup(path, self)
            } else {
                atomic_write_json(path, self)
            };
            if res.is_ok() && purge {
                self.needs_bak_purge.clear();
            }
            return res;
        }
        let mut persisted = self.clone();
        persisted.clear_session_permissions();
        atomic_write_json_purge_backup(path, &persisted)?;
        self.needs_bak_purge.clear();
        Ok(())
    }

    pub fn load_from_path(path: &Path) -> Result<Self, ProfileError> {
        let mut store: Self = load_json_bounded_with_backup(path)?;
        while store.grants.len() > MAX_SITE_PERMISSION_ORIGINS {
            let Some(oldest) = store
                .grants
                .iter()
                .min_by_key(|(_, m)| m.values().map(|g| g.updated_unix).max().unwrap_or(0))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            store.grants.remove(&oldest);
        }
        Ok(store)
    }
}

// ============================================================================
// 5. Personnalisation Avancée (CustomizationStore)
// ============================================================================

/// Theme color mode (Light, Dark, Auto OS, or OLED Pure Black `#000000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeAppearanceMode {
    Light,
    Dark,
    AutoOs,
    OledPureBlack,
}

/// 8-bit RGBA color token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RgbaToken {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl RgbaToken {
    /// Parses `#RGB`, `#RRGGBB`, or `#RRGGBBAA` hex color strings.
    pub fn from_hex(raw: &str) -> Result<Self, ProfileError> {
        let trimmed = raw.trim();
        let s = trimmed.strip_prefix('#').unwrap_or(trimmed);
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ProfileError::InvalidHexColor(raw.to_string()));
        }
        let hex_u8 = |sub: &str| {
            u8::from_str_radix(sub, 16)
                .map_err(|_| ProfileError::InvalidHexColor(raw.to_string()))
        };
        match s.len() {
            3 => Ok(Self {
                r: hex_u8(&s[0..1])? * 17,
                g: hex_u8(&s[1..2])? * 17,
                b: hex_u8(&s[2..3])? * 17,
                a: 255,
            }),
            6 | 8 => Ok(Self {
                r: hex_u8(&s[0..2])?,
                g: hex_u8(&s[2..4])?,
                b: hex_u8(&s[4..6])?,
                a: if s.len() == 8 { hex_u8(&s[6..8])? } else { 255 },
            }),
            _ => Err(ProfileError::InvalidHexColor(raw.to_string())),
        }
    }

    pub fn to_hex(&self) -> String {
        if self.a == 255 {
            format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
        } else {
            format!("#{:02X}{:02X}{:02X}{:02X}", self.r, self.g, self.b, self.a)
        }
    }

    /// Relative luminance $L \in [0, 1]$ per WCAG 2.1 specification.
    pub fn relative_luminance(&self) -> f64 {
        fn lin(channel: u8) -> f64 {
            let s = (channel as f64) / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * lin(self.r) + 0.7152 * lin(self.g) + 0.0722 * lin(self.b)
    }
}

fn contrast_ratio_tokens(fg_c: RgbaToken, bg_c: RgbaToken) -> f64 {
    // Alpha-composite fg over bg when fg has transparency
    let eff_fg = if fg_c.a == 255 {
        fg_c
    } else {
        let alpha = (fg_c.a as f64) / 255.0;
        let inv = 1.0 - alpha;
        RgbaToken {
            r: ((fg_c.r as f64) * alpha + (bg_c.r as f64) * inv)
                .round()
                .clamp(0.0, 255.0) as u8,
            g: ((fg_c.g as f64) * alpha + (bg_c.g as f64) * inv)
                .round()
                .clamp(0.0, 255.0) as u8,
            b: ((fg_c.b as f64) * alpha + (bg_c.b as f64) * inv)
                .round()
                .clamp(0.0, 255.0) as u8,
            a: 255,
        }
    };
    let l1 = eff_fg.relative_luminance();
    let l2 = bg_c.relative_luminance();
    let (lighter, darker) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (lighter + 0.05) / (darker + 0.05)
}

/// WCAG 2.1 contrast ratio between two hex colors (`#RGB`, `#RRGGBB`, `#RRGGBBAA`),
/// returning a value in `1.0..=21.0` (or `0.0` if either color string is malformed).
pub fn contrast_ratio_hex(fg: &str, bg: &str) -> f64 {
    try_contrast_ratio_hex(fg, bg).unwrap_or(0.0)
}

/// Checked WCAG 2.1 contrast ratio helper returning an error on invalid hex syntax.
pub fn try_contrast_ratio_hex(fg: &str, bg: &str) -> Result<f64, ProfileError> {
    Ok(contrast_ratio_tokens(
        RgbaToken::from_hex(fg)?,
        RgbaToken::from_hex(bg)?,
    ))
}

/// WCAG 2.1 conformance tier for normal text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WcagContrastGrade {
    Fail,
    AaLarge,
    Aa,
    Aaa,
}

pub fn evaluate_wcag_grade(ratio: f64) -> WcagContrastGrade {
    if ratio >= 7.0 {
        WcagContrastGrade::Aaa
    } else if ratio >= 4.5 {
        WcagContrastGrade::Aa
    } else if ratio >= 3.0 {
        WcagContrastGrade::AaLarge
    } else {
        WcagContrastGrade::Fail
    }
}

/// Full user-editable theme manifest with RGBA tokens and built-in WCAG verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomThemeManifest {
    pub id: String,
    pub name: String,
    pub mode: ThemeAppearanceMode,
    pub background: RgbaToken,
    pub surface: RgbaToken,
    pub border: RgbaToken,
    pub text_primary: RgbaToken,
    pub text_muted: RgbaToken,
    pub accent_primary: RgbaToken,
    pub accent_secondary: RgbaToken,
    pub corner_radius_px: u8,
    pub ui_font_family: String,
}

impl Default for CustomThemeManifest {
    fn default() -> Self {
        Self {
            id: "oled-singularity".into(),
            name: "Singularity OLED Pure Black".into(),
            mode: ThemeAppearanceMode::OledPureBlack,
            background: RgbaToken { r: 0, g: 0, b: 0, a: 255 },
            surface: RgbaToken { r: 12, g: 13, b: 18, a: 255 },
            border: RgbaToken { r: 26, g: 27, b: 32, a: 255 },
            text_primary: RgbaToken { r: 245, g: 243, b: 238, a: 255 },
            text_muted: RgbaToken { r: 152, g: 155, b: 165, a: 255 },
            accent_primary: RgbaToken { r: 240, g: 178, b: 84, a: 255 },
            accent_secondary: RgbaToken { r: 56, g: 217, b: 245, a: 255 },
            corner_radius_px: 10,
            ui_font_family: "system-ui, -apple-system, 'Segoe UI', sans-serif".into(),
        }
    }
}

impl CustomThemeManifest {
    pub fn primary_text_contrast(&self) -> f64 {
        contrast_ratio_tokens(self.text_primary, self.background)
    }

    pub fn accent_contrast(&self) -> f64 {
        contrast_ratio_tokens(self.accent_primary, self.background)
    }
}

/// Computed astronomical sunrise/sunset times in local minutes from midnight (`0..1440`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SolarDayPhase {
    Normal {
        sunrise_minute: u16,
        sunset_minute: u16,
    },
    PolarDay,
    PolarNight,
}

/// Pure-Rust NOAA solar sunrise/sunset algorithm (zero GPS, zero network).
///
/// - `day_of_year`: `1..=366`
/// - `latitude_deg`: `-90.0..=90.0` (North positive)
/// - `longitude_deg`: `-180.0..=180.0` (East positive)
/// - `utc_offset_minutes`: local timezone offset from UTC in minutes (e.g. `+120` for CEST)
pub fn compute_noaa_sunrise_sunset(
    day_of_year: u16,
    latitude_deg: f64,
    longitude_deg: f64,
    utc_offset_minutes: i16,
) -> SolarDayPhase {
    let doy = (day_of_year.clamp(1, 366) - 1) as f64;
    let lat_deg = if latitude_deg.is_finite() {
        latitude_deg.clamp(-89.9, 89.9)
    } else {
        0.0
    };
    let lon_deg = if longitude_deg.is_finite() {
        longitude_deg.clamp(-180.0, 180.0)
    } else {
        0.0
    };

    // Fractional year gamma (radians) at solar noon
    let gamma = (2.0 * std::f64::consts::PI / 365.0) * doy;

    // Equation of time (minutes)
    let eqtime = 229.18
        * (0.000075
            + 0.001868 * gamma.cos()
            - 0.032077 * gamma.sin()
            - 0.014615 * (2.0 * gamma).cos()
            - 0.040849 * (2.0 * gamma).sin());

    // Solar declination angle (radians)
    let decl = 0.006918
        - 0.399912 * gamma.cos()
        + 0.070257 * gamma.sin()
        - 0.006758 * (2.0 * gamma).cos()
        + 0.000907 * (2.0 * gamma).sin()
        - 0.002697 * (3.0 * gamma).cos()
        + 0.00148 * (3.0 * gamma).sin();

    let lat_rad = lat_deg.to_radians();
    let zenith_rad = 90.833_f64.to_radians();
    let cos_ha = (zenith_rad.cos() / (lat_rad.cos() * decl.cos())) - lat_rad.tan() * decl.tan();

    if !cos_ha.is_finite() || cos_ha > 1.0 {
        return SolarDayPhase::PolarNight;
    }
    if cos_ha < -1.0 {
        return SolarDayPhase::PolarDay;
    }

    let ha_deg = cos_ha.clamp(-1.0, 1.0).acos().to_degrees();
    let solar_noon_utc = 720.0 - 4.0 * lon_deg - eqtime;
    let sunrise_local = (solar_noon_utc - 4.0 * ha_deg + (utc_offset_minutes as f64))
        .rem_euclid(1440.0)
        .round() as u16;
    let sunset_local = (solar_noon_utc + 4.0 * ha_deg + (utc_offset_minutes as f64))
        .rem_euclid(1440.0)
        .round() as u16;

    SolarDayPhase::Normal {
        sunrise_minute: sunrise_local % 1440,
        sunset_minute: sunset_local % 1440,
    }
}

/// Trigger strategy for automatic day/night theme switching.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ThemeScheduleTrigger {
    FixedHours {
        light_start_minute: u16,
        dark_start_minute: u16,
    },
    SolarNoaa {
        latitude_deg: f64,
        longitude_deg: f64,
        utc_offset_minutes: i16,
    },
}

/// Automated theme schedule rule (fixed clock window or NOAA astronomical sunrise/sunset).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThemeScheduleRule {
    pub enabled: bool,
    pub day_theme_id: String,
    pub night_theme_id: String,
    pub trigger: ThemeScheduleTrigger,
}

#[inline]
fn minute_in_day_window(minute: u16, start: u16, end: u16) -> bool {
    if start == end {
        false
    } else if start < end {
        minute >= start && minute < end
    } else {
        minute >= start || minute < end
    }
}

impl ThemeScheduleRule {
    /// Resolves whether the day or night theme should be active at `(day_of_year, local_minute)`.
    pub fn active_theme_id(&self, day_of_year: u16, local_minute_of_day: u16) -> &str {
        if !self.enabled {
            return &self.night_theme_id;
        }
        let minute = local_minute_of_day % 1440;
        let is_day = match self.trigger {
            ThemeScheduleTrigger::FixedHours {
                light_start_minute,
                dark_start_minute,
            } => minute_in_day_window(minute, light_start_minute % 1440, dark_start_minute % 1440),
            ThemeScheduleTrigger::SolarNoaa {
                latitude_deg,
                longitude_deg,
                utc_offset_minutes,
            } => match compute_noaa_sunrise_sunset(
                day_of_year,
                latitude_deg,
                longitude_deg,
                utc_offset_minutes,
            ) {
                SolarDayPhase::PolarDay => true,
                SolarDayPhase::PolarNight => false,
                SolarDayPhase::Normal {
                    sunrise_minute,
                    sunset_minute,
                } => minute_in_day_window(minute, sunrise_minute, sunset_minute),
            },
        };
        if is_day {
            &self.day_theme_id
        } else {
            &self.night_theme_id
        }
    }
}

/// Arc Boosts-style per-site CSS/JS injection, Element Zapper, font & palette override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteBoostRule {
    pub id: String,
    pub domain_pattern: String,
    pub enabled: bool,
    #[serde(default)]
    pub custom_css: String,
    #[serde(default)]
    pub custom_js: String,
    #[serde(default)]
    pub zapped_selectors: Vec<String>,
    #[serde(default)]
    pub font_family_override: Option<String>,
    #[serde(default)]
    pub palette_overrides: BTreeMap<String, String>,
}

impl SiteBoostRule {
    /// Compiles palette overrides, font override, zapped selectors, and custom CSS into one sheet.
    pub fn compile_css(&self) -> String {
        use std::fmt::Write as _;
        if !self.enabled {
            return String::new();
        }
        let est_cap = self.custom_css.len()
            + self.palette_overrides.len() * 40
            + self.zapped_selectors.len() * 40
            + 64;
        let mut css = String::with_capacity(est_cap);
        if !self.palette_overrides.is_empty() {
            let mut opened = false;
            for (var, val) in &self.palette_overrides {
                let clean_var = var.trim();
                let valid_var = clean_var.len() > 2
                    && clean_var.starts_with("--")
                    && clean_var[2..]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
                if !valid_var {
                    continue;
                }
                let clean_val = val.replace([';', '{', '}', '\r', '\n'], "");
                if !clean_val.trim().is_empty() {
                    if !opened {
                        css.push_str(":root {\n");
                        opened = true;
                    }
                    let _ = writeln!(css, "  {}: {} !important;", clean_var, clean_val);
                }
            }
            if opened {
                css.push_str("}\n");
            }
        }
        if let Some(font) = &self.font_family_override {
            let clean_font = font.replace([';', '{', '}', '\r', '\n'], "");
            if !clean_font.trim().is_empty() {
                let _ = writeln!(
                    css,
                    "html, body, p, li, span, div {{ font-family: {} !important; }}",
                    clean_font
                );
            }
        }
        for sel in &self.zapped_selectors {
            let trimmed = sel.trim();
            if !trimmed.is_empty() && !trimmed.contains(['{', '}', '\r', '\n']) {
                let _ = writeln!(css, "{} {{ display: none !important; }}", trimmed);
            }
        }
        if !self.custom_css.trim().is_empty() {
            css.push_str(&self.custom_css);
            css.push('\n');
        }
        css
    }
}

/// Vivaldi-style persistent sidebar Web Panel configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebPanelConfig {
    pub id: String,
    pub title: String,
    pub url: String,
    pub width_px: u32,
    pub mobile_user_agent: bool,
    pub floating: bool,
    pub auto_reload_secs: Option<u64>,
    pub muted: bool,
}

/// Customizable toolbar button ordering and density.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolbarLayout {
    pub left_items: Vec<String>,
    pub center_items: Vec<String>,
    pub right_items: Vec<String>,
    pub compact_density: bool,
    pub show_bookmarks_bar: bool,
}

impl Default for ToolbarLayout {
    fn default() -> Self {
        Self {
            left_items: vec!["back".into(), "forward".into(), "reload".into()],
            center_items: vec!["omnibox".into()],
            right_items: vec![
                "shield".into(),
                "mullvad".into(),
                "vault".into(),
                "extensions".into(),
                "profile".into(),
            ],
            compact_density: true,
            show_bookmarks_bar: false,
        }
    }
}

/// Customizable bottom status bar telemetry and quick controls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusBarConfig {
    pub visible: bool,
    pub show_zoom_slider: bool,
    pub show_mullvad_latency: bool,
    pub show_ram_usage: bool,
    pub show_clock: bool,
    pub show_capture_button: bool,
    pub show_break_mode_button: bool,
}

impl Default for StatusBarConfig {
    fn default() -> Self {
        Self {
            visible: false,
            show_zoom_slider: true,
            show_mullvad_latency: true,
            show_ram_usage: true,
            show_clock: true,
            show_capture_button: true,
            show_break_mode_button: true,
        }
    }
}

/// Single tile or folder entry inside the New Tab Speed Dial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeedDialEntry {
    pub id: String,
    pub title: String,
    pub url: Option<String>,
    pub folder_children: Vec<SpeedDialEntry>,
}

/// New Tab Page (Speed Dial + Widgets + Wallpaper) configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewTabConfig {
    pub speed_dial_columns: u8,
    #[serde(default)]
    pub speed_dial_entries: Vec<SpeedDialEntry>,
    pub widget_clock: bool,
    pub widget_weather: bool,
    pub widget_notes: bool,
    pub widget_privacy_stats: bool,
    pub widget_rss_feed: bool,
    pub wallpaper_url: Option<String>,
    pub wallpaper_dim_percent: u8,
    pub wallpaper_blur_px: u8,
}

impl Default for NewTabConfig {
    fn default() -> Self {
        Self {
            speed_dial_columns: 6,
            speed_dial_entries: Vec::new(),
            widget_clock: true,
            widget_weather: false,
            widget_notes: true,
            widget_privacy_stats: true,
            widget_rss_feed: false,
            wallpaper_url: None,
            wallpaper_dim_percent: 35,
            wallpaper_blur_px: 0,
        }
    }
}

/// Native OLED Dark Reader algorithm per domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DarkReaderMode {
    Off,
    DynamicOled,
    FilterInvert,
    AutoDetect,
}

/// Per-domain native OLED Dark Reader policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SiteDarkModePolicy {
    pub mode: DarkReaderMode,
    /// `50..=150` percent (default `100`).
    pub brightness: u16,
    /// `50..=150` percent (default `105`).
    pub contrast: u16,
    /// `0..=100` percent (default `0`).
    pub sepia: u16,
    pub skip_already_dark: bool,
    pub true_black_oled: bool,
}

impl Default for SiteDarkModePolicy {
    fn default() -> Self {
        Self {
            mode: DarkReaderMode::AutoDetect,
            brightness: 100,
            contrast: 105,
            sepia: 0,
            skip_already_dark: true,
            true_black_oled: true,
        }
    }
}

/// Per-origin persistent zoom factor store (`0.25` to `5.0`, discrete Chromium-compatible steps).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerOriginZoomStore {
    pub default_zoom: f64,
    #[serde(default)]
    pub per_origin: BTreeMap<String, f64>,
}

impl Default for PerOriginZoomStore {
    fn default() -> Self {
        Self {
            default_zoom: 1.0,
            per_origin: BTreeMap::new(),
        }
    }
}

impl PerOriginZoomStore {
    pub const ZOOM_STEPS: &'static [f64] = &[
        0.25, 0.33, 0.50, 0.67, 0.75, 0.80, 0.90, 1.00, 1.10, 1.25, 1.50, 1.75, 2.00, 2.50, 3.00,
        4.00, 5.00,
    ];

    fn norm(origin: &str) -> Cow<'_, str> {
        let trimmed = origin.trim().trim_end_matches('/');
        if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            Cow::Borrowed(trimmed)
        }
    }

    pub fn get(&self, origin: &str) -> f64 {
        self.per_origin
            .get(Self::norm(origin).as_ref())
            .copied()
            .unwrap_or(self.default_zoom)
    }

    pub fn set(&mut self, origin: &str, factor: f64) -> f64 {
        if !factor.is_finite() {
            return self.get(origin);
        }
        let clamped = factor.clamp(0.25, 5.0);
        let key = Self::norm(origin);
        if (clamped - self.default_zoom).abs() < 1e-4 {
            self.per_origin.remove(key.as_ref());
        } else if let Some(slot) = self.per_origin.get_mut(key.as_ref()) {
            *slot = clamped;
        } else {
            while self.per_origin.len() >= MAX_ZOOM_ORIGINS {
                let Some(evict) = self.per_origin.keys().next().cloned() else {
                    break;
                };
                self.per_origin.remove(&evict);
            }
            self.per_origin.insert(key.into_owned(), clamped);
        }
        clamped
    }

    pub fn zoom_in(&mut self, origin: &str) -> f64 {
        let cur = self.get(origin);
        let next = Self::ZOOM_STEPS
            .iter()
            .copied()
            .find(|&s| s > cur + 1e-4)
            .unwrap_or(5.0);
        self.set(origin, next)
    }

    pub fn zoom_out(&mut self, origin: &str) -> f64 {
        let cur = self.get(origin);
        let prev = Self::ZOOM_STEPS
            .iter()
            .rev()
            .copied()
            .find(|&s| s < cur - 1e-4)
            .unwrap_or(0.25);
        self.set(origin, prev)
    }

    pub fn reset(&mut self, origin: &str) -> f64 {
        self.per_origin.remove(Self::norm(origin).as_ref());
        self.default_zoom
    }
}

/// Complete advanced customization aggregate store persisted per profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[derive(Default)]
pub struct CustomizationStore {
    pub active_theme: CustomThemeManifest,
    #[serde(default)]
    pub saved_themes: Vec<CustomThemeManifest>,
    pub theme_schedule: Option<ThemeScheduleRule>,
    #[serde(default)]
    pub site_boosts: Vec<SiteBoostRule>,
    #[serde(default)]
    pub web_panels: Vec<WebPanelConfig>,
    pub toolbar: ToolbarLayout,
    pub status_bar: StatusBarConfig,
    pub new_tab: NewTabConfig,
    pub global_dark_mode: SiteDarkModePolicy,
    #[serde(default)]
    pub per_domain_dark_mode: BTreeMap<String, SiteDarkModePolicy>,
    #[serde(default)]
    pub zoom: PerOriginZoomStore,
}


impl CustomizationStore {
    /// Returns all active [`SiteBoostRule`]s matching `host`.
    pub fn boosts_for_host(&self, host: &str) -> Vec<&SiteBoostRule> {
        let clean_host = normalize_host_slice(host);
        if clean_host.is_empty() {
            return Vec::new();
        }
        self.site_boosts
            .iter()
            .filter(|b| b.enabled && domain_pattern_matches_clean_host(&b.domain_pattern, clean_host))
            .collect()
    }

    /// Resolves effective OLED Dark Reader policy for `host` (domain override or global policy).
    pub fn dark_mode_for_host(&self, host: &str) -> &SiteDarkModePolicy {
        let clean_host = normalize_host_slice(host);
        if clean_host.is_empty() {
            return &self.global_dark_mode;
        }
        self.per_domain_dark_mode
            .iter()
            .filter(|(pat, _)| domain_pattern_matches_clean_host(pat, clean_host))
            .max_by_key(|(pat, _)| domain_rule_specificity(pat))
            .map(|(_, policy)| policy)
            .unwrap_or(&self.global_dark_mode)
    }

    fn normalize_site_zoom_host(host: &str) -> Cow<'_, str> {
        let trimmed = host.trim();
        let after_scheme = match trimmed.split_once("://") {
            Some((_, rest)) => rest,
            None => trimmed,
        };
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("");
        let host_port = authority
            .rsplit_once('@')
            .map(|(_, hp)| hp)
            .unwrap_or(authority);
        let clean = normalize_host_slice(host_port);
        if clean.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(clean.to_ascii_lowercase())
        } else {
            Cow::Borrowed(clean)
        }
    }

    /// Returns the persisted per-site zoom percentage (`25..=500`) for `host`,
    /// or `None` when no custom zoom override is stored for that host.
    pub fn site_zoom(&self, host: &str) -> Option<u16> {
        let key = Self::normalize_site_zoom_host(host);
        if key.is_empty() {
            return None;
        }
        self.zoom
            .per_origin
            .get(key.as_ref())
            .copied()
            .filter(|f| f.is_finite() && *f > 0.0)
            .map(|f| (f.clamp(0.25, 5.0) * 100.0).round() as u16)
    }

    /// Persists a per-site zoom percentage (`25..=500`) for `host`.
    /// Setting `100` removes the override so the site returns to default zoom.
    pub fn set_site_zoom(&mut self, host: &str, pct: u16) {
        let key = Self::normalize_site_zoom_host(host);
        if key.is_empty() {
            return;
        }
        let clamped_pct = pct.clamp(25, 500);
        if clamped_pct == 100 {
            self.zoom.reset(key.as_ref());
        } else {
            self.zoom.set(key.as_ref(), f64::from(clamped_pct) / 100.0);
        }
    }

    /// Sets a per-domain OLED Dark Reader override, bounded to [`MAX_DARK_MODE_DOMAINS`].
    pub fn set_domain_dark_mode(&mut self, domain_pattern: &str, policy: SiteDarkModePolicy) {
        let key = domain_pattern.trim().to_ascii_lowercase();
        if key.is_empty() {
            return;
        }
        if !self.per_domain_dark_mode.contains_key(&key) {
            while self.per_domain_dark_mode.len() >= MAX_DARK_MODE_DOMAINS {
                let Some(evict) = self.per_domain_dark_mode.keys().next().cloned() else {
                    break;
                };
                self.per_domain_dark_mode.remove(&evict);
            }
        }
        self.per_domain_dark_mode.insert(key, policy);
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), ProfileError> {
        atomic_write_json(path, self)
    }

    pub fn load_from_path(path: &Path) -> Result<Self, ProfileError> {
        let mut store: Self = load_json_bounded_with_backup(path)?;
        while store.per_domain_dark_mode.len() > MAX_DARK_MODE_DOMAINS {
            let Some(evict) = store.per_domain_dark_mode.keys().next().cloned() else {
                break;
            };
            store.per_domain_dark_mode.remove(&evict);
        }
        while store.zoom.per_origin.len() > MAX_ZOOM_ORIGINS {
            let Some(evict) = store.zoom.per_origin.keys().next().cloned() else {
                break;
            };
            store.zoom.per_origin.remove(&evict);
        }
        Ok(store)
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_profile_registry_isolation_guest_routing_and_shortcuts() {
        let mut reg = ProfileRegistry::new_default();
        let work = reg
            .create_profile(Some("work"), "Work", "briefcase", "#38D9F5", "nebuleuse")
            .expect("create work profile");
        assert_eq!(work.id, "work");

        // Path traversal blocked strictly
        let root = std::env::temp_dir().join(format!("singularity_prof_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        assert!(ProfileRegistry::profile_data_dir(&root, "../evil").is_err());
        assert!(ProfileRegistry::profile_data_dir(&root, "a/b").is_err());
        let work_dir = ProfileRegistry::profile_data_dir(&root, "work").expect("valid dir");
        assert!(work_dir.ends_with(Path::new("profiles").join("work")));

        // Routing rules
        reg.routing_rules.push(ProfileRoutingRule {
            domain_pattern: "*.corp.example".into(),
            target_profile_id: "work".into(),
            auto_switch: true,
        });
        let matched = reg.resolve_route_for_host("jira.corp.example").expect("route");
        assert_eq!(matched.target_profile_id, "work");
        assert!(reg.resolve_route_for_host("other.org").is_none());

        // .desktop and launcher script generation
        let desktop = reg
            .generate_linux_desktop_entry("work", "/usr/bin/singularity")
            .expect("desktop");
        assert!(desktop.contains("--profile=work"));
        assert!(desktop.contains("Name=Singularity (Work)"));

        let win_script = reg
            .generate_shortcut_script("work", r"C:\Program Files\Singularity\singularity.exe", true)
            .expect("win cmd");
        assert!(win_script.contains("--profile=work"));

        // Guest profile creation & directory cleanup
        let guest = reg.create_guest_profile();
        assert!(guest.is_guest);
        let guest_dir = ProfileRegistry::profile_data_dir(&root, &guest.id).unwrap();
        fs::create_dir_all(&guest_dir).unwrap();
        fs::write(guest_dir.join("temp.dat"), b"secret").unwrap();
        assert!(reg.cleanup_guest_profile(&root, &guest.id).unwrap());
        assert!(!guest_dir.exists());

        // Cannot delete last remaining non-guest profile
        reg.delete_profile("work").expect("delete work");
        assert!(matches!(
            reg.delete_profile("default"),
            Err(ProfileError::CannotDeleteLastProfile)
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_container_registry_builtins_and_host_resolution() {
        let mut reg = ContainerRegistry::new();
        assert_eq!(reg.containers.len(), 5);
        assert!(reg.get("ephemeral").unwrap().ephemeral);
        assert!(matches!(
            reg.remove_custom("banking"),
            Err(ProfileError::CannotDeleteBuiltinContainer(_))
        ));

        reg.add_custom(ContainerTabProfile {
            id: "dev-staging".into(),
            name: "Staging".into(),
            color_hex: "#A855F7".into(),
            icon: "terminal".into(),
            ephemeral: false,
            proxy_profile_id: Some("socks-dev".into()),
            mullvad_relay: Some("se".into()),
        })
        .expect("add custom");

        reg.add_domain_rule(ContainerDomainRule {
            domain_pattern: "*.mybank.fr".into(),
            container_id: "banking".into(),
            ask_before_switch: false,
        })
        .unwrap();
        reg.add_domain_rule(ContainerDomainRule {
            domain_pattern: "shop.mybank.fr".into(),
            container_id: "shopping".into(),
            ask_before_switch: true,
        })
        .unwrap();

        let (c1, ask1) = reg.resolve_container_for_host("app.mybank.fr").unwrap();
        assert_eq!(c1.id, "banking");
        assert!(!ask1);

        // Most-specific rule wins
        let (c2, ask2) = reg.resolve_container_for_host("shop.mybank.fr").unwrap();
        assert_eq!(c2.id, "shopping");
        assert!(ask2);
    }

    #[test]
    fn test_workspace_sessions_closed_ring_buffer_and_exports() {
        let mut store = WorkspaceSessionStore::default();

        // Push 120 closed tabs -> ring buffer retains exact last 100
        for i in 0..120usize {
            store.closed_stack.push(ClosedSessionEntry::Tab {
                id: format!("closed-{}", i),
                url: format!("https://example.org/{}", i),
                title: format!("Page {}", i),
                nav_stack: vec![format!("https://example.org/{}", i)],
                nav_index: 0,
                group_id: None,
                closed_index: i,
                closed_unix: 1000 + i as u64,
            });
        }
        assert_eq!(store.closed_stack.len(), MAX_CLOSED_SESSION_ENTRIES);
        assert_eq!(store.closed_stack.pop().unwrap().id(), "closed-119");
        assert!(store.closed_stack.reopen_by_id("closed-5").is_none()); // evicted
        let reopened = store.closed_stack.reopen_by_id("closed-50").unwrap();
        assert_eq!(reopened.id(), "closed-50");

        // Named session snapshot exports (Markdown, URLs, JSON)
        let windows_json = serde_json::json!([
            {
                "window_id": "w1",
                "tabs": [
                    { "title": "Rust Lang", "url": "https://www.rust-lang.org" },
                    { "title": "Mullvad", "url": "https://mullvad.net" }
                ]
            }
        ])
        .to_string();
        let snap = store.add_named_snapshot(
            "Evening Research",
            vec!["rust".into(), "privacy".into()],
            false,
            windows_json,
        );
        let md = store.export_snapshot_markdown(&snap.id).unwrap();
        assert!(md.contains("# Evening Research"));
        assert!(md.contains("- [Rust Lang](https://www.rust-lang.org)"));

        let urls = store.export_snapshot_urls(&snap.id).unwrap();
        assert_eq!(urls, "https://www.rust-lang.org\nhttps://mullvad.net");

        let json = store.export_snapshot_json(&snap.id).unwrap();
        assert!(json.contains("Evening Research"));
    }

    #[test]
    fn test_site_permissions_hardened_defaults_expiration_and_reset() {
        let mut perms = SitePermissionsStore::new_hardened();
        assert_eq!(PermissionKind::ALL.len(), 19);

        // Hardened defaults deny WebUSB/LocalNetworkAccess/Sensors/Autoplay
        assert_eq!(
            perms.get_effective_decision("https://random.test", PermissionKind::WebUsb, 100),
            PermissionDecision::Deny
        );
        assert_eq!(
            perms.get_effective_decision("https://random.test", PermissionKind::LocalNetworkAccess, 100),
            PermissionDecision::Deny
        );
        assert_eq!(
            perms.get_effective_decision("https://random.test", PermissionKind::Camera, 100),
            PermissionDecision::Ask
        );

        // Temporary UntilUnix grant
        perms.set_permission(
            "https://meet.example.com",
            PermissionKind::Camera,
            PermissionDecision::Allow,
            PermissionScope::UntilUnix(2000),
            1000,
        );
        perms.set_permission(
            "https://meet.example.com",
            PermissionKind::Microphone,
            PermissionDecision::Allow,
            PermissionScope::Session,
            1000,
        );
        assert_eq!(
            perms.get_effective_decision("https://meet.example.com", PermissionKind::Camera, 1500),
            PermissionDecision::Allow
        );
        // Expired at t=2000 -> reverts to Ask
        assert_eq!(
            perms.get_effective_decision("https://meet.example.com", PermissionKind::Camera, 2000),
            PermissionDecision::Ask
        );
        assert_eq!(perms.purge_expired(2000), 1);
        assert_eq!(perms.reset_origin("https://meet.example.com"), 1);
    }

    #[test]
    fn test_wcag_contrast_noaa_solar_schedule_boosts_and_zoom() {
        // Pure white on pure OLED black = exact 21.0:1 (AAA)
        let ratio_bw = contrast_ratio_hex("#FFFFFF", "#000000");
        assert!((ratio_bw - 21.0).abs() < 0.01);
        assert_eq!(evaluate_wcag_grade(ratio_bw), WcagContrastGrade::Aaa);

        // Default OLED manifest passes AAA for primary text
        let manifest = CustomThemeManifest::default();
        assert!(manifest.primary_text_contrast() > 15.0);

        // NOAA solar calculation for Paris (48.8566N, 2.3522E) on June 21 (day 172, CEST UTC+120)
        let summer = compute_noaa_sunrise_sunset(172, 48.8566, 2.3522, 120);
        match summer {
            SolarDayPhase::Normal {
                sunrise_minute,
                sunset_minute,
            } => {
                // Expected ~05:46 (346 min) and ~21:58 (1318 min)
                assert!(
                    (330..=365).contains(&sunrise_minute),
                    "unexpected Paris summer sunrise minute: {}",
                    sunrise_minute
                );
                assert!(
                    (1300..=1335).contains(&sunset_minute),
                    "unexpected Paris summer sunset minute: {}",
                    sunset_minute
                );
            }
            other => panic!("expected Normal solar phase for Paris, got {:?}", other),
        }

        // Polar summer at 80N on day 172 -> PolarDay
        assert_eq!(
            compute_noaa_sunrise_sunset(172, 80.0, 15.0, 120),
            SolarDayPhase::PolarDay
        );

        let sched = ThemeScheduleRule {
            enabled: true,
            day_theme_id: "soleil".into(),
            night_theme_id: "singularity".into(),
            trigger: ThemeScheduleTrigger::SolarNoaa {
                latitude_deg: 48.8566,
                longitude_deg: 2.3522,
                utc_offset_minutes: 120,
            },
        };
        assert_eq!(sched.active_theme_id(172, 12 * 60), "soleil");
        assert_eq!(sched.active_theme_id(172, 23 * 60), "singularity");

        // SiteBoost CSS compiler & PerOriginZoomStore
        let mut custom = CustomizationStore::default();
        custom.site_boosts.push(SiteBoostRule {
            id: "clean-news".into(),
            domain_pattern: "*.news.test".into(),
            enabled: true,
            custom_css: "article { max-width: 72ch; }".into(),
            custom_js: String::new(),
            zapped_selectors: vec![".paywall-banner".into(), "#cookie-nag".into()],
            font_family_override: Some("Inter, sans-serif".into()),
            palette_overrides: BTreeMap::from([("--bg".into(), "#000000".into())]),
        });
        let boosts = custom.boosts_for_host("www.news.test");
        assert_eq!(boosts.len(), 1);
        let css = boosts[0].compile_css();
        assert!(css.contains(".paywall-banner { display: none !important; }"));
        assert!(css.contains("--bg: #000000 !important;"));

        assert_eq!(custom.zoom.zoom_in("https://docs.rs"), 1.10);
        assert_eq!(custom.zoom.zoom_in("https://docs.rs"), 1.25);
        assert_eq!(custom.zoom.zoom_out("https://docs.rs"), 1.10);
        assert_eq!(custom.zoom.reset("https://docs.rs"), 1.0);
    }

    #[test]
    fn test_rgba_from_hex_rejects_multibyte_utf8_without_panic() {
        for bad in ["€", "#€", "a€ab", "#a€ab", "a🔥abc", "#🔥🔥", "ééé"] {
            assert!(
                matches!(RgbaToken::from_hex(bad), Err(ProfileError::InvalidHexColor(_))),
                "expected InvalidHexColor for {:?}",
                bad
            );
        }
        // contrast_ratio_hex must not panic on non-ASCII inputs and returns 0.0 for malformed hex
        let ratio = contrast_ratio_hex("€", "a🔥abc");
        assert_eq!(ratio, 0.0);
        assert!(try_contrast_ratio_hex("€", "a🔥abc").is_err());
    }

    #[test]
    fn test_launcher_scripts_and_desktop_entry_neutralize_os_injection() {
        let mut reg = ProfileRegistry::new_default();
        reg.create_profile(
            Some("sec"),
            "Work & calc.exe %TEMP% !PATH! \"$(id)\" `uname`",
            "shield",
            "#38D9F5",
            "singularity",
        )
        .expect("create profile");

        let cmd = reg
            .generate_shortcut_script("sec", r#"C:\App\%TEMP%\app.exe"&calc.exe"#, true)
            .expect("cmd script");
        assert!(cmd.contains("setlocal disabledelayedexpansion"));
        assert!(!cmd.contains("%TEMP%"));
        assert!(!cmd.contains("!PATH!"));
        assert!(!cmd.contains('&'));
        assert!(!cmd.contains('`'));

        let sh = reg
            .generate_shortcut_script("sec", "/usr/bin/$(touch /tmp/pwn)'`id`", false)
            .expect("sh script");
        assert!(sh.contains("exec '/usr/bin/$(touch /tmp/pwn)'\\''`id`' --profile=sec \"$@\""));

        let desktop = reg
            .generate_linux_desktop_entry("sec", r#"/opt/bin/$HOME/`id`/"app"%f\"#)
            .expect("desktop entry");
        assert!(desktop.contains(r#"Exec="/opt/bin/\\$HOME/\\`id\\`/\\"app\\"%%f\\\\" --profile=sec %U"#));
    }

    #[test]
    fn test_opt06_domain_pattern_matches_and_zoom_cow_norm() {
        // Exact, subdomain, case-insensitivity, port stripping, trailing/leading dots
        assert!(domain_pattern_matches("example.com", "example.com"));
        assert!(domain_pattern_matches("example.com", "SUB.EXAMPLE.COM:8443"));
        assert!(domain_pattern_matches(".Example.COM", "api.example.com."));
        assert!(domain_pattern_matches("*.example.com", "example.com"));
        assert!(domain_pattern_matches("*.example.com", "a.b.EXAMPLE.com:443"));
        assert!(domain_pattern_matches("*", "anything.test"));

        // Negative cases: partial label suffix must NOT match
        assert!(!domain_pattern_matches("example.com", "notexample.com"));
        assert!(!domain_pattern_matches("*.example.com", "evil-example.com"));
        assert!(!domain_pattern_matches("", "example.com"));
        assert!(!domain_pattern_matches("example.com", ""));
        assert!(!domain_pattern_matches("*.", "example.com"));
        assert!(!domain_pattern_matches("example.com", ":8080"));

        // Wildcard glob matching (ASCII fast-path + '?' + multiple '*')
        assert!(domain_pattern_matches("*bank*", "my.online-BANK.fr"));
        assert!(domain_pattern_matches("api-?.example.*", "API-7.example.co.uk"));
        assert!(!domain_pattern_matches("api-?.example.*", "api-12.example.com"));
        assert!(domain_pattern_matches("foo*bar*baz", "FOO123BAR456BAZ"));
        assert!(!domain_pattern_matches("foo*bar*baz", "foo123bar456qux"));

        // Non-ASCII / IDN glob fallback (ASCII case-insensitive, exact Unicode)
        assert!(domain_pattern_matches("*café*", "sub.CAFé.fr"));
        assert!(domain_pattern_matches("*café.?", "SUB.café.é"));
        assert!(!domain_pattern_matches("*café*", "sub.tea.fr"));

        // PerOriginZoomStore::norm returns Cow::Borrowed for lowercase origins, Cow::Owned for uppercase
        assert!(matches!(
            PerOriginZoomStore::norm("https://docs.rs/"),
            Cow::Borrowed("https://docs.rs")
        ));
        assert!(matches!(
            PerOriginZoomStore::norm("  https://docs.rs/// "),
            Cow::Borrowed("https://docs.rs")
        ));
        assert!(matches!(
            PerOriginZoomStore::norm("https://DOCS.RS/"),
            Cow::Owned(ref s) if s == "https://docs.rs"
        ));

        let mut zoom = PerOriginZoomStore::default();
        assert_eq!(zoom.get("https://docs.rs"), 1.0);
        assert_eq!(zoom.set("https://DOCS.RS/", 1.5), 1.5);
        assert_eq!(zoom.get("https://docs.rs"), 1.5);
        assert_eq!(zoom.set("https://docs.rs", 1.25), 1.25);
        assert_eq!(zoom.get("https://DOCS.RS"), 1.25);
        assert_eq!(zoom.set("https://docs.rs", 1.0), 1.0);
        assert!(zoom.per_origin.is_empty());
    }

    #[test]
    fn test_zoom_nan_rejected_and_customization_store_roundtrips_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "singularity_profiles_zoom_nan_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("customization.json");

        let mut store = CustomizationStore::default();
        assert_eq!(store.zoom.set("https://example.com", 1.25), 1.25);

        // NaN, +Inf, and -Inf must be rejected and preserve existing finite zoom
        let after_nan = store.zoom.set("https://example.com", f64::NAN);
        assert!(after_nan.is_finite());
        assert_eq!(after_nan, 1.25);

        let after_pos_inf = store.zoom.set("https://example.com", f64::INFINITY);
        assert!(after_pos_inf.is_finite());
        assert_eq!(after_pos_inf, 1.25);

        let after_neg_inf = store.zoom.set("https://new-origin.test", f64::NEG_INFINITY);
        assert!(after_neg_inf.is_finite());
        assert_eq!(after_neg_inf, 1.0);
        assert!(!store.zoom.per_origin.contains_key("https://new-origin.test"));

        store.save_to_path(&path).expect("save CustomizationStore");
        let reloaded =
            CustomizationStore::load_from_path(&path).expect("reload CustomizationStore");
        assert_eq!(reloaded.zoom.get("https://example.com"), 1.25);
        assert_eq!(reloaded.zoom.get("https://new-origin.test"), 1.0);

        // Concurrent saves on profiles atomic_write_json must not collide or leak .tmp files
        let mut handles = Vec::new();
        for t in 0..8usize {
            let p = path.clone();
            handles.push(std::thread::spawn(move || {
                let mut s = CustomizationStore::default();
                for i in 0..20usize {
                    let z = 1.0 + ((t + i) % 5) as f64 * 0.25;
                    s.zoom.set("https://concurrent.test", z);
                    s.save_to_path(&p).expect("concurrent save_to_path");
                }
            }));
        }
        for h in handles {
            h.join().expect("thread must not panic");
        }
        let reloaded2 = CustomizationStore::load_from_path(&path).expect("valid reload");
        assert!(reloaded2.zoom.get("https://concurrent.test").is_finite());

        let leftovers: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "expected zero leftover .tmp files, found: {:?}",
            leftovers
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_zone03_profiles_domain_glob_css_injection_noaa_nan_and_hex() {
        // 1. Trailing dot, '?' without '*', multi-wildcard '*.foo.*', and IPv6 host
        assert!(domain_pattern_matches("*.example.com.", "sub.example.com"));
        assert!(domain_pattern_matches("api-?.example.com", "api-3.example.com"));
        assert!(!domain_pattern_matches("api-?.example.com", "api-34.example.com"));
        assert!(domain_pattern_matches("*.corp.*.example.com", "a.corp.eu.example.com"));
        assert!(domain_pattern_matches("[::1]", "[::1]:8080"));

        // 2. cleanup_guest_profile also cleans routing_rules referencing the guest
        let root = std::env::temp_dir().join(format!(
            "singularity_prof_zone03_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let mut reg = ProfileRegistry::new_default();
        let guest = reg.create_guest_profile();
        reg.routing_rules.push(ProfileRoutingRule {
            domain_pattern: "guest.example".into(),
            target_profile_id: guest.id.clone(),
            auto_switch: true,
        });
        assert!(reg.cleanup_guest_profile(&root, &guest.id).unwrap());
        assert!(reg.routing_rules.is_empty());

        // 3. Reject multiple leading '#' in RgbaToken::from_hex
        assert!(RgbaToken::from_hex("##FFFFFF").is_err());
        assert!(RgbaToken::from_hex("###000").is_err());
        assert!(RgbaToken::from_hex("#FFFFFF").is_ok());

        // 4. NOAA NaN/Inf does not produce 0/0 degenerate sunrise/sunset, and start==end is night
        match compute_noaa_sunrise_sunset(172, f64::NAN, f64::INFINITY, 0) {
            SolarDayPhase::Normal {
                sunrise_minute,
                sunset_minute,
            } => {
                assert_ne!(sunrise_minute, sunset_minute);
            }
            other => panic!("expected finite Normal phase for equator fallback, got {:?}", other),
        }
        let eq_sched = ThemeScheduleRule {
            enabled: true,
            day_theme_id: "day".into(),
            night_theme_id: "night".into(),
            trigger: ThemeScheduleTrigger::FixedHours {
                light_start_minute: 480,
                dark_start_minute: 480,
            },
        };
        assert_eq!(eq_sched.active_theme_id(100, 480), "night");

        // 5. SiteBoostRule::compile_css rejects CSS variable name injection
        let boost = SiteBoostRule {
            id: "sec".into(),
            domain_pattern: "example.com".into(),
            enabled: true,
            custom_css: String::new(),
            custom_js: String::new(),
            zapped_selectors: vec!["body\n{ color: red }".into()],
            font_family_override: None,
            palette_overrides: BTreeMap::from([
                ("--good-var".into(), "#112233".into()),
                ("--bad: red; } body { display: none".into(), "#000".into()),
            ]),
        };
        let compiled = boost.compile_css();
        assert!(compiled.contains("--good-var: #112233 !important;"));
        assert!(!compiled.contains("display: none"));
        assert!(!compiled.contains("--bad"));
    }
}
