//! Complete 2,500+-setting schema catalog for `singularity://settings` & `singularity://flags`.
//!
//! Partitioned into 10 per-category `.rodata` static tables (`catalog_*.rs`) so rustc/LLVM can
//! compile and emit codegen units in parallel across CPU cores with minimal incremental blast
//! radius, then hydrated into a single exact-capacity `Vec<SettingEntry>`.

use crate::schema::{hydrate_static_catalog, SettingEntry};

/// Builds the complete catalog of 2,500+ wired-up settings across all 9 categories.
pub fn build_full_settings_catalog() -> Vec<SettingEntry> {
    hydrate_static_catalog(&[
        crate::catalog_security::SECTIONS,
        crate::catalog_privacy::SECTIONS,
        crate::catalog_network::SECTIONS,
        crate::catalog_mullvad::SECTIONS,
        crate::catalog_rendering::SECTIONS,
        crate::catalog_vault::SECTIONS,
        crate::catalog_media::SECTIONS,
        crate::catalog_ui::SECTIONS,
        crate::catalog_roadmap_core::SECTIONS,
        crate::catalog_roadmap_ui::SECTIONS,
    ])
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
