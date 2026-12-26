//! Complete 2,500+-setting schema catalog for `singularity://settings` & `singularity://flags`.
//!
//! Organized into domain-grouped `.rodata` static tables under `catalog/` so related categories
//! live together while rustc/LLVM still emits parallel codegen units, then hydrated into a single
//! exact-capacity `Vec<SettingEntry>`.

mod media_rendering;
mod network_mullvad;
mod privacy_security_vault;
mod roadmap;
mod ui;

use crate::schema::{
    hydrate_static_catalog, is_sensitive_setting_key, SettingEntry, SettingsCatalogProvider,
};

/// Exact catalog keys verified as referenced by live runtime consumers outside
/// `singularity-settings-registry`. All remaining catalog keys are tagged `experimental = true`
/// with an explicit description prefix so users are not misled by unwired toggles.
const WIRED_RUNTIME_KEYS: &[&str] = &[
    "bookmarks.bar.visibility_mode",
    "downloads.storage.ask_where_to_save",
    "downloads.storage.default_dir_path",
    "extensions.ui.developer_mode",
    "media.audio.volume_boost_percent",
    "media.drm.widevine_cdm_opt_in",
    "mullvad.killswitch.block_lan_traffic",
    "mullvad.killswitch.strict_socket_drop",
    "omnibox.suggestions.search_autocomplete_enabled",
    "performance.energy.throttle_shaders_on_battery",
    "performance.tabs.freeze_exceptions_audible",
    "performance.tabs.freeze_exceptions_pinned",
    "privacy.canvas.session_master_seed",
    "rendering.frame_pacing.target_refresh_rate_hz",
    "security.sandbox.level",
    "security.site_isolation.strict_origin_keyed_processes",
    "security.v8.jit.maglev_midtier_enabled",
    "security.v8.jit.sparkplug_baseline_enabled",
    "security.v8.jit.turbofan_optimizing_enabled",
    "security.v8.jitless_strict_mode",
    "shields.bounce_tracking.auto_purge_enabled",
    "shields.cosmetic.block_cookie_consent_banners",
    "shields.global.block_scripts_default",
    "shields.global.cookie_blocking_policy",
    "shields.global.enabled",
    "shields.global.fingerprinting_protection_level",
    "shields.global.trackers_ads_blocking_level",
    "shields.global.upgrade_connections_to_https",
    "ui.sidebar.auto_hide_enabled",
    "ui.sidebar.enabled",
];

const EXPERIMENTAL_DESC_PREFIX: &str = "[Experimental — not yet wired to runtime subsystem] ";

/// Returns `true` if `key` is currently wired to an external runtime consumer crate.
pub fn is_wired_setting_key(key: &str) -> bool {
    WIRED_RUNTIME_KEYS.binary_search(&key).is_ok()
}

/// Built-in [`SettingsCatalogProvider`] that supplies Singularity's 2,500+ core browser settings.
#[derive(Debug, Clone, Copy, Default)]
pub struct BuiltinCatalogProvider;

impl SettingsCatalogProvider for BuiltinCatalogProvider {
    fn provider_id(&self) -> &str {
        "singularity.builtin"
    }

    fn register_entries(&self, out: &mut Vec<SettingEntry>) {
        out.extend(build_full_settings_catalog());
    }
}

/// Builds the complete catalog of 2,500+ settings across all 9 categories, explicitly marking
/// sensitive secrets and unwired experimental entries.
pub fn build_full_settings_catalog() -> Vec<SettingEntry> {
    let mut entries = hydrate_static_catalog(&[
        privacy_security_vault::SECURITY_SECTIONS,
        privacy_security_vault::PRIVACY_SECTIONS,
        network_mullvad::SECTIONS,
        media_rendering::RENDERING_SECTIONS,
        privacy_security_vault::VAULT_SECTIONS,
        media_rendering::MEDIA_SECTIONS,
        ui::SECTIONS,
        roadmap::SECTIONS,
    ]);
    for entry in &mut entries {
        if is_sensitive_setting_key(&entry.key) {
            entry.sensitive = true;
        }
        if !is_wired_setting_key(&entry.key) {
            entry.experimental = true;
            if !entry.description.starts_with(EXPERIMENTAL_DESC_PREFIX) {
                let mut prefixed =
                    String::with_capacity(EXPERIMENTAL_DESC_PREFIX.len() + entry.description.len());
                prefixed.push_str(EXPERIMENTAL_DESC_PREFIX);
                prefixed.push_str(&entry.description);
                entry.description = prefixed;
            }
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_catalog_keys_strict_format_uniqueness_and_valid_defaults() {
        let entries = build_full_settings_catalog();
        assert!(entries.len() >= 2000);

        let mut seen = HashSet::with_capacity(entries.len());
        for entry in &entries {
            let k = &entry.key;
            assert!(!k.is_empty(), "Empty setting key encountered");
            assert!(
                !k.chars().any(char::is_whitespace),
                "Catalog key contains whitespace: {:?}",
                k
            );
            assert!(
                !k.chars().any(char::is_uppercase),
                "Catalog key contains unexpected uppercase character: {:?}",
                k
            );
            assert!(
                k.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.'),
                "Catalog key contains invalid character: {:?}",
                k
            );
            assert!(
                !k.starts_with('.') && !k.ends_with('.') && !k.contains(".."),
                "Catalog key has malformed dot segments: {:?}",
                k
            );
            assert!(
                seen.insert(k.as_str()),
                "Duplicate catalog key detected: {:?}",
                k
            );
            assert!(
                entry.validate_value(&entry.default_value),
                "Catalog default value failed validate_value for key {:?}",
                k
            );
        }

        // Verify corrected keys are present and malformed variants are gone.
        for expected in [
            "mullvad.check.am_i_mullvad_startup_verify",
            "rendering.raster.zero_copy_rasterizer",
            "mullvad.tuning.mullvad_voucher_redeem_guard.enabled",
            "rendering.memory.devtools_protocol_detached.soft_limit_mb",
            "vault.guard.zeroize_on_drop_buffers.enabled",
            "vault.webauthn.hybrid_qr_cable_block.enabled",
        ] {
            assert!(seen.contains(expected), "Missing corrected key: {}", expected);
        }
        for obsolete in [
            "mullvad.Check.am_i_mullvad_startup_verify",
            "rendering.raster.zero_copy_izer",
            "mullvad.tuning.mullvad_ voucher_redeem_guard.enabled",
            "rendering.memory.devtools_protocol_ detached.soft_limit_mb",
            "vault.guard.zeroize_on_drop_ buffers.enabled",
            "vault.webauthn.hybrid_qr_caBLE_block.enabled",
        ] {
            assert!(
                !seen.contains(obsolete),
                "Malformed legacy key still present: {}",
                obsolete
            );
        }
    }
}
