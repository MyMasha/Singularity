//! `singularity-vault` — Local-First Zero-Knowledge Encrypted Password, TOTP/HOTP/Steam 2FA,
//! FIDO2/WebAuthn Level 3 Passkey, Payment Card, STREAM AEAD Attachments, Ephemeral Send,
//! Offline Breach/Health Auditor, FIDO CXF/CXP, and Multi-Manager Import/Export Vault.

pub mod breach;
pub mod crypto;
pub mod cxf;
pub mod format;
pub mod generator;
pub mod importers;
pub mod matcher;
pub mod passkey;
pub mod payment;
pub mod totp;
pub(crate) mod util;

// V1 Backwards-Compatible Public Re-Exports
pub use breach::{
    analyze_password_weaknesses, estimate_password_entropy_bits, generate_vault_health_report,
    lookup_site_security_support, parse_hibp_range_response, HealthIssueCategory, HealthSeverity,
    OfflineBreachBloomFilter, SiteSecuritySupport, VaultHealthIssue, VaultHealthReport,
    WeakPasswordReason,
};
pub use crypto::{
    constant_time_eq, format_recovery_key_base32, hkdf_sha256, parse_recovery_key_base32,
    seal_attachment_chunks, unseal_attachment_chunks, unseal_attachment_chunks_zeroizing,
    Argon2idConfig, DataEncryptionKey, DekSlotKind, DerivedVaultKey, RecoveryKey256,
    SealedAttachment, SendPayloadType, SendProtection, SendX25519Keypair, SingularitySendEnvelope,
    VaultCryptoError, WrappedDekSlot, ATTACHMENT_CHUNK_SIZE, DEFAULT_PIN_MAX_ATTEMPTS,
    MAX_ATTACHMENT_CHUNKS, MAX_ATTACHMENT_CHUNK_SIZE, MAX_ATTACHMENT_PLAINTEXT_SIZE,
    MIN_PIN_ARGON2_ITERATIONS, MIN_PIN_ARGON2_MEMORY_KIB, MIN_PIN_LENGTH_BYTES,
};
pub use cxf::{
    deserialize_cxf_json, export_vault_to_cxf, export_vault_to_cxf_with_warnings,
    import_cxf_to_vault_parts, import_cxf_to_vault_parts_checked, serialize_cxf_json, CxfAccount,
    CxfCollection, CxfCredential, CxfError, CxfExportDocument, CxfItem, CxpEncryptedEnvelope,
    CxpProtection,
};
pub use format::{
    detect_vault_schema_version, ApiSecretPayload, CardPayload, CustomField, CustomFieldKind,
    EncryptedSingularityVaultEnvelope, EncryptedSingularityVaultEnvelopeV2, GeneratedSecretRecord,
    IdentityPayload, LicensePayload, LoginPayload, PasswordHistoryEntry, SecureNotePayload,
    SshKeyPayload, VaultCredentialEntry, VaultFolder, VaultItem, VaultItemKind,
    VaultPlaintextPayload, VaultPlaintextPayloadV2, VaultSchemaVersion, WifiPayload,
    GENERATOR_HISTORY_CAP, PASSWORD_HISTORY_CAP, SINGULARITY_VAULT_MAGIC_HEADER,
    SINGULARITY_VAULT_V2_MAGIC_HEADER, TRASH_RETENTION_SECONDS,
};
pub use generator::{
    calculate_passphrase_entropy_bits, generate_passphrase, generate_password, GeneratedSecret,
    GeneratorError, PassphraseConfig, PasswordGeneratorConfig, WordCapitalization,
    WordlistLanguage,
};
pub use importers::{
    apply_import_atomic, detect_import_format, export_to_csv, export_to_csv_with_options,
    export_to_encrypted_json, export_to_plain_json, import_from_encrypted_json, parse_csv_rfc4180,
    preview_import, ConflictResolution, ImportApplyResult, ImportConflict, ImportError,
    ImportFormat, ImportPreview,
};
pub use matcher::{
    assess_phishing_risk, decode_punycode_label, extract_etld_plus_one, fuzzy_search_items,
    is_public_suffix, levenshtein_distance, match_items_for_uri, matches_uri_rule,
    parse_uri_components, FuzzySearchHit, ParsedUri, PhishingAssessment, PhishingRiskKind,
    UriMatchResult, UriMatchRule, VaultUriEntry,
};
pub use passkey::{
    build_authenticator_data, encode_cbor_attestation_object, encode_cose_ed25519_public_key,
    signal_all_accepted_credentials, signal_current_user_details, signal_unknown_credential,
    validate_rp_id, PasskeyAlgorithm, PasskeyAssertionResponse, PasskeyAttestationObject,
    PasskeyAuditEvent, PrfExtensionOutput, StoredPasskeyCredential, SINGULARITY_PASSKEY_AAGUID,
    WEBAUTHN_FLAG_AT, WEBAUTHN_FLAG_BE, WEBAUTHN_FLAG_BS, WEBAUTHN_FLAG_ED, WEBAUTHN_FLAG_UP,
    WEBAUTHN_FLAG_UV,
};
pub use payment::{
    detect_card_brand, is_card_expired, mask_card_number, validate_luhn, CardBrand,
    ReauthTokenGuard, DEFAULT_REAUTH_TTL_SECS,
};
pub use totp::{
    decode_base32_secret, decode_base32_secret_zeroizing, encode_base32_secret,
    format_otpauth_uri, generate_hotp_code, generate_otp_with_next, generate_steam_code,
    generate_totp_code, generate_totp_with_next, parse_otpauth_migration_uri, parse_otpauth_uri,
    verify_totp_code_with_skew, OtpAuthConfig, OtpKind, TotpAlgorithm, TotpError,
};

use util::generate_random_hex_id;

/// High-level runtime vault controller supporting V1 & V2 `.singularity-vault` containers,
/// multi-slot DEK/KEK unlock (Master Password, PIN, Biometrics, Recovery Key), polymorphic items,
/// folders, 30-day trash, TOTP/HOTP/Steam 2FA, WebAuthn Level 3 passkeys, generator history,
/// STREAM attachments, offline breach/health auditing, FIDO CXF/CXP, and multi-manager import/export.
pub struct SingularityVault {
    kdf_config: Argon2idConfig,
    vault_id: String,
    v1_projection_cache: std::sync::OnceLock<VaultPlaintextPayload>,
    domain_index_cache: std::sync::OnceLock<matcher::VaultDomainIndex>,
    unlocked_v2: Option<VaultPlaintextPayloadV2>,
    active_dek: Option<DataEncryptionKey>,
    dek_slots: Vec<WrappedDekSlot>,
    reauth_guard: Option<ReauthTokenGuard>,
}

impl Default for SingularityVault {
    fn default() -> Self {
        Self::new(Argon2idConfig::default())
    }
}

impl SingularityVault {
    pub fn new(kdf_config: Argon2idConfig) -> Self {
        Self {
            kdf_config,
            vault_id: generate_random_hex_id("vault"),
            v1_projection_cache: std::sync::OnceLock::new(),
            domain_index_cache: std::sync::OnceLock::new(),
            unlocked_v2: Some(VaultPlaintextPayloadV2::default()),
            active_dek: Some(DataEncryptionKey::generate()),
            dek_slots: Vec::new(),
            reauth_guard: None,
        }
    }

    pub fn new_locked(kdf_config: Argon2idConfig) -> Self {
        Self {
            kdf_config,
            vault_id: generate_random_hex_id("vault"),
            v1_projection_cache: std::sync::OnceLock::new(),
            domain_index_cache: std::sync::OnceLock::new(),
            unlocked_v2: None,
            active_dek: None,
            dek_slots: Vec::new(),
            reauth_guard: None,
        }
    }

    pub fn set_kdf_config(&mut self, kdf_config: Argon2idConfig) {
        self.kdf_config = kdf_config;
    }

    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    pub fn is_locked(&self) -> bool {
        self.unlocked_v2.is_none()
    }

    /// Immediately locks the vault and zeroizes all decrypted credentials, V2 items,
    /// active DEK, and step-up reauth tokens in memory.
    pub fn lock(&mut self) {
        self.invalidate_v1_projection();
        self.unlocked_v2 = None;
        self.active_dek = None;
        self.revoke_reauth_guard();
    }

    pub fn reset_unlocked_empty(&mut self) {
        self.invalidate_v1_projection();
        self.unlocked_v2 = Some(VaultPlaintextPayloadV2::default());
        self.active_dek = Some(DataEncryptionKey::generate());
        self.dek_slots.clear();
        self.revoke_reauth_guard();
    }

    fn revoke_reauth_guard(&mut self) {
        if let Some(ref mut g) = self.reauth_guard {
            g.revoke();
        }
        self.reauth_guard = None;
    }

    fn active_dek_ref(&self) -> Result<&DataEncryptionKey, VaultCryptoError> {
        self.active_dek
            .as_ref()
            .ok_or(VaultCryptoError::EncryptionFailed)
    }

    /// Invalidates all derived read caches (V1 projection + non-secret domain routing index).
    fn invalidate_v1_projection(&mut self) {
        let _ = self.v1_projection_cache.take();
        let _ = self.domain_index_cache.take();
    }

    fn unlocked_v2_mut(&mut self) -> Result<&mut VaultPlaintextPayloadV2, String> {
        self.unlocked_v2
            .as_mut()
            .ok_or_else(|| "Vault is locked".to_string())
    }

    fn domain_index(&self, v2: &VaultPlaintextPayloadV2) -> &matcher::VaultDomainIndex {
        self.domain_index_cache
            .get_or_init(|| matcher::VaultDomainIndex::build(&v2.items, &v2.passkeys))
    }

    fn record_generated_secret(
        &mut self,
        generated: GeneratedSecret,
        kind: &str,
        origin_hint: Option<String>,
        now_unix: u64,
    ) -> Result<GeneratedSecret, String> {
        let v2 = self.unlocked_v2_mut()?;
        v2.push_generator_history(GeneratedSecretRecord {
            id: generate_random_hex_id("gen"),
            secret: generated.value.clone(),
            kind: kind.to_string(),
            entropy_bits: generated.entropy_bits,
            origin_hint,
            created_at_unix: now_unix,
        });
        v2.bump_revision(now_unix);
        Ok(generated)
    }

    // ========================================================================
    // V1 BACKWARDS-COMPATIBLE API
    // ========================================================================

    pub fn credentials(&self) -> Result<&[VaultCredentialEntry], String> {
        let v2 = self.v2_payload()?;
        let payload = self.v1_projection_cache.get_or_init(|| v2.to_v1());
        Ok(&payload.credentials)
    }

    pub fn add_credential(&mut self, entry: VaultCredentialEntry) -> Result<(), String> {
        let v2 = self.unlocked_v2_mut()?;
        let ts = v2.updated_at_unix;
        let v2_item = VaultItem::from_v1_credential(&entry, ts);
        let mut need_gc = false;
        if let Some(existing) = v2.items.iter_mut().find(|it| it.id == entry.id) {
            // Preserve password history & passkey links on overwrite without cloning secret payloads
            let mut incoming = v2_item;
            if let (VaultItemKind::Login(ref mut ex_l), VaultItemKind::Login(ref mut new_l)) =
                (&mut existing.kind, &mut incoming.kind)
            {
                let password_changed = new_l.merge_from_existing_on_overwrite(ex_l, true, ts);
                existing.kind = incoming.kind;
                existing.name = incoming.name;
                existing.trashed_at = None;
                if password_changed {
                    existing.password_updated_at_unix = Some(ts);
                }
                existing.revision = existing.revision.saturating_add(1);
            } else {
                need_gc = !existing.attachment_ids.is_empty();
                *existing = incoming;
            }
        } else {
            v2.items.push(v2_item);
        }
        if need_gc {
            v2.gc_orphaned_attachments();
        }
        v2.revision = v2.revision.saturating_add(1);
        self.invalidate_v1_projection();
        Ok(())
    }

    pub fn remove_credential(&mut self, id: &str) -> Result<bool, String> {
        self.delete_item_permanently(id, 0)
    }

    pub fn enroll_passkey(
        &mut self,
        rp_id: &str,
        user_display_name: &str,
    ) -> Result<StoredPasskeyCredential, String> {
        let normalized_rp = passkey::validate_rp_id(rp_id)?;
        let v2 = self.unlocked_v2_mut()?;
        let pk = StoredPasskeyCredential::enroll_new(&normalized_rp, user_display_name)?;
        v2.passkeys.push(pk.clone());
        v2.revision = v2.revision.saturating_add(1);
        self.invalidate_v1_projection();
        Ok(pk)
    }

    pub fn audit_password_security(&self, password: &str) -> (bool, f64) {
        let breached = OfflineBreachBloomFilter::shared().is_likely_breached(password);
        let entropy = estimate_password_entropy_bits(password);
        (breached, entropy)
    }

    /// Exports the current vault to a V1 Argon2id + XChaCha20-Poly1305 encrypted `.singularity-vault` string.
    pub fn export_encrypted_vault(&self, master_password: &[u8]) -> Result<String, VaultCryptoError> {
        let v2 = self
            .unlocked_v2
            .as_ref()
            .ok_or(VaultCryptoError::EncryptionFailed)?;
        if let Some(cached) = self.v1_projection_cache.get() {
            EncryptedSingularityVaultEnvelope::seal(cached, master_password, self.kdf_config)
        } else {
            let tmp = v2.to_v1();
            EncryptedSingularityVaultEnvelope::seal(&tmp, master_password, self.kdf_config)
        }
    }

    /// Unlocks and loads either a V1 or V2 `.singularity-vault` container into memory using `master_password`.
    pub fn import_and_unlock_vault(
        &mut self,
        encrypted_vault_str: &str,
        master_password: &[u8],
    ) -> Result<usize, VaultCryptoError> {
        match detect_vault_schema_version(encrypted_vault_str) {
            Ok(VaultSchemaVersion::V2) => {
                let env = EncryptedSingularityVaultEnvelopeV2::from_json(encrypted_vault_str)?;
                self.unlock_v2_envelope_with_master_password(&env, master_password)
            }
            _ => {
                // Delegate directly to V1 unseal (preserves exact DoS InvalidArgon2Params error behavior)
                let payload =
                    EncryptedSingularityVaultEnvelope::unseal(encrypted_vault_str, master_password)?;
                let count = payload.credentials.len() + payload.passkeys.len();
                let v2 = VaultPlaintextPayloadV2::from_v1(&payload, 0);
                drop(payload);
                self.invalidate_v1_projection();
                self.unlocked_v2 = Some(v2);
                self.active_dek = Some(DataEncryptionKey::generate());
                self.dek_slots.clear();
                self.revoke_reauth_guard();
                Ok(count)
            }
        }
    }

    // ========================================================================
    // V2 MULTI-SLOT DEK/KEK ENVELOPE & UNLOCK METHODS
    // ========================================================================

    pub fn dek_slots(&self) -> &[WrappedDekSlot] {
        &self.dek_slots
    }

    /// Wraps the active 256-bit DEK in a `MasterPassword` KEK slot (replacing any prior master slot).
    pub fn setup_master_password_slot(
        &mut self,
        master_password: &[u8],
        now_unix: u64,
    ) -> Result<(), VaultCryptoError> {
        let dek = self.active_dek_ref()?;
        let slot = WrappedDekSlot::wrap_master_password(
            "master-primary",
            dek,
            master_password,
            self.kdf_config,
            now_unix,
        )?;
        self.dek_slots
            .retain(|s| !matches!(s.kind, DekSlotKind::MasterPassword { .. }));
        self.dek_slots.insert(0, slot);
        Ok(())
    }

    /// Fast master password rotation: re-wraps the existing DEK without re-encrypting vault data.
    pub fn change_master_password(
        &mut self,
        new_master_password: &[u8],
        now_unix: u64,
    ) -> Result<(), VaultCryptoError> {
        self.setup_master_password_slot(new_master_password, now_unix)
    }

    /// Adds or replaces the PIN unlock slot bound to a 32-byte OS keychain/hardware `device_pepper`
    /// with hardened Argon2id parameters (>= 64 MiB, >= 3 iterations) and automatic destruction on exhaustion.
    pub fn setup_pin_slot_with_pepper(
        &mut self,
        pin: &[u8],
        device_pepper: &[u8; 32],
        max_attempts: u8,
        now_unix: u64,
    ) -> Result<(), VaultCryptoError> {
        let dek = self.active_dek_ref()?;
        let hardened_kdf = Argon2idConfig {
            memory_kib: self.kdf_config.memory_kib.max(MIN_PIN_ARGON2_MEMORY_KIB),
            iterations: self.kdf_config.iterations.max(MIN_PIN_ARGON2_ITERATIONS),
            parallelism: self.kdf_config.parallelism,
        };
        let slot = WrappedDekSlot::wrap_pin_code_with_pepper(
            "pin-primary",
            dek,
            pin,
            device_pepper,
            hardened_kdf,
            max_attempts,
            now_unix,
        )?;
        self.dek_slots
            .retain(|s| !matches!(s.kind, DekSlotKind::PinCode { .. }));
        self.dek_slots.push(slot);
        Ok(())
    }

    /// Deprecated unpeppered PIN slot setup — fails closed to prevent offline brute-force.
    /// Use [`Self::setup_pin_slot_with_pepper`] with a 32-byte OS keychain `device_pepper`.
    #[deprecated(
        note = "Unpeppered PIN slots are vulnerable to offline brute-force; use setup_pin_slot_with_pepper"
    )]
    pub fn setup_pin_slot(
        &mut self,
        _pin: &[u8],
        _max_attempts: u8,
        _now_unix: u64,
    ) -> Result<(), VaultCryptoError> {
        Err(VaultCryptoError::InvalidKey(
            "PIN slot requires a 32-byte OS keychain device_pepper; use setup_pin_slot_with_pepper"
                .into(),
        ))
    }

    /// Adds or replaces an OS Biometric Keychain unlock slot.
    pub fn setup_biometric_slot(
        &mut self,
        key_label: &str,
        biometric_secret: &[u8],
        now_unix: u64,
    ) -> Result<(), VaultCryptoError> {
        let dek = self.active_dek_ref()?;
        let slot = WrappedDekSlot::wrap_biometric_os(
            "bio-primary",
            dek,
            key_label,
            biometric_secret,
            now_unix,
        )?;
        self.dek_slots
            .retain(|s| !matches!(s.kind, DekSlotKind::BiometricOs { .. }));
        self.dek_slots.push(slot);
        Ok(())
    }

    /// Generates a new 256-bit emergency recovery key, binds a `RecoveryKey256` slot to the active DEK,
    /// and returns the human-readable Base32 grouped recovery key string for user backup.
    pub fn generate_and_bind_recovery_key(
        &mut self,
        now_unix: u64,
    ) -> Result<String, VaultCryptoError> {
        let dek = self.active_dek_ref()?;
        let rk = RecoveryKey256::generate();
        let slot = WrappedDekSlot::wrap_recovery_key("recovery-primary", dek, &rk, now_unix)?;
        self.dek_slots
            .retain(|s| !matches!(s.kind, DekSlotKind::RecoveryKey256 { .. }));
        self.dek_slots.push(slot);
        Ok(rk.to_formatted_base32())
    }

    /// Seals the unlocked V2 vault into an [`EncryptedSingularityVaultEnvelopeV2`] using all active DEK slots.
    pub fn seal_v2_envelope(
        &self,
        now_unix: u64,
    ) -> Result<EncryptedSingularityVaultEnvelopeV2, VaultCryptoError> {
        let payload = self
            .unlocked_v2
            .as_ref()
            .ok_or(VaultCryptoError::EncryptionFailed)?;
        let dek = self.active_dek_ref()?;
        if self.dek_slots.is_empty() {
            return Err(VaultCryptoError::SlotNotFound(
                "At least one DEK slot (e.g. master password) must be configured before sealing".into(),
            ));
        }
        EncryptedSingularityVaultEnvelopeV2::seal_with_dek(
            payload,
            dek,
            self.dek_slots.clone(),
            self.vault_id.clone(),
            now_unix,
        )
    }

    /// Verifies `master_password` against an existing active `MasterPassword` slot (or creates one
    /// if none exists yet) and exports a serialized V2 envelope JSON.
    pub fn export_encrypted_vault_v2(
        &mut self,
        master_password: &[u8],
        now_unix: u64,
    ) -> Result<String, VaultCryptoError> {
        let active_dek = self.active_dek_ref()?;
        let mut had_master_slot = false;
        let mut verified = false;
        let mut last_err: Option<VaultCryptoError> = None;
        for slot in self
            .dek_slots
            .iter()
            .filter(|s| matches!(s.kind, DekSlotKind::MasterPassword { .. }) && !s.is_destroyed())
        {
            had_master_slot = true;
            match slot.unwrap_master_password(master_password) {
                Ok(unwrapped) if constant_time_eq(unwrapped.as_bytes(), active_dek.as_bytes()) => {
                    verified = true;
                    break;
                }
                Ok(_) => last_err = Some(VaultCryptoError::DecryptionFailed),
                Err(e) => last_err = Some(e),
            }
        }
        if had_master_slot {
            if !verified {
                return Err(last_err.unwrap_or(VaultCryptoError::DecryptionFailed));
            }
        } else {
            self.setup_master_password_slot(master_password, now_unix)?;
        }
        self.seal_v2_envelope(now_unix)?.to_json_pretty()
    }

    fn install_unlocked_v2(
        &mut self,
        env: &EncryptedSingularityVaultEnvelopeV2,
        payload: VaultPlaintextPayloadV2,
        dek: DataEncryptionKey,
    ) -> usize {
        let active_count = payload.items.iter().filter(|i| !i.is_trashed()).count()
            + payload.passkeys.iter().filter(|p| !p.is_trashed()).count();
        self.vault_id = env.vault_id.clone();
        self.dek_slots = env.slots.clone();
        self.active_dek = Some(dek);
        self.revoke_reauth_guard();
        self.invalidate_v1_projection();
        self.unlocked_v2 = Some(payload);
        active_count
    }

    pub fn unlock_v2_envelope_with_master_password(
        &mut self,
        env: &EncryptedSingularityVaultEnvelopeV2,
        master_password: &[u8],
    ) -> Result<usize, VaultCryptoError> {
        let (payload, dek) = env.unseal_with_master_password(master_password)?;
        Ok(self.install_unlocked_v2(env, payload, dek))
    }

    pub fn unlock_v2_envelope_with_pin_with_pepper(
        &mut self,
        env: &mut EncryptedSingularityVaultEnvelopeV2,
        pin: &[u8],
        device_pepper: &[u8; 32],
    ) -> Result<usize, VaultCryptoError> {
        let (payload, dek) = env.unseal_with_pin_with_pepper(pin, device_pepper)?;
        Ok(self.install_unlocked_v2(env, payload, dek))
    }

    #[deprecated(
        note = "Unpeppered PIN unlock is vulnerable to offline brute-force; use unlock_v2_envelope_with_pin_with_pepper"
    )]
    pub fn unlock_v2_envelope_with_pin(
        &mut self,
        _env: &mut EncryptedSingularityVaultEnvelopeV2,
        _pin: &[u8],
    ) -> Result<usize, VaultCryptoError> {
        Err(VaultCryptoError::InvalidKey(
            "PIN slot requires a 32-byte OS keychain device_pepper; use unlock_v2_envelope_with_pin_with_pepper"
                .into(),
        ))
    }

    pub fn unlock_v2_envelope_with_biometric(
        &mut self,
        env: &EncryptedSingularityVaultEnvelopeV2,
        biometric_secret: &[u8],
    ) -> Result<usize, VaultCryptoError> {
        let (payload, dek) = env.unseal_with_biometric(biometric_secret)?;
        Ok(self.install_unlocked_v2(env, payload, dek))
    }

    pub fn unlock_v2_envelope_with_recovery_key(
        &mut self,
        env: &EncryptedSingularityVaultEnvelopeV2,
        recovery_key_base32: &str,
    ) -> Result<usize, VaultCryptoError> {
        let (payload, dek) = env.unseal_with_recovery_key(recovery_key_base32)?;
        Ok(self.install_unlocked_v2(env, payload, dek))
    }

    // ========================================================================
    // V2 POLYMORPHIC ITEMS, FOLDERS, TRASH, NEVER-SAVE DOMAINS
    // ========================================================================

    pub fn v2_payload(&self) -> Result<&VaultPlaintextPayloadV2, String> {
        self.unlocked_v2
            .as_ref()
            .ok_or_else(|| "Vault is locked".to_string())
    }

    pub fn items(&self) -> Result<&[VaultItem], String> {
        Ok(&self.v2_payload()?.items)
    }

    pub fn active_items(&self) -> Result<Vec<&VaultItem>, String> {
        Ok(self
            .v2_payload()?
            .items
            .iter()
            .filter(|i| !i.is_trashed())
            .collect())
    }

    pub fn trashed_items(&self) -> Result<Vec<&VaultItem>, String> {
        Ok(self
            .v2_payload()?
            .items
            .iter()
            .filter(|i| i.is_trashed())
            .collect())
    }

    pub fn get_item(&self, id: &str) -> Result<Option<&VaultItem>, String> {
        Ok(self.v2_payload()?.items.iter().find(|i| i.id == id))
    }

    pub fn upsert_item(&mut self, mut item: VaultItem, now_unix: u64) -> Result<(), String> {
        let v2 = self.unlocked_v2_mut()?;
        let mut attachment_refs_changed = false;
        let mut unlink_passkeys_for: Option<String> = None;
        if let Some(existing) = v2.items.iter_mut().find(|i| i.id == item.id) {
            attachment_refs_changed = existing.attachment_ids != item.attachment_ids;
            item.revision = existing.revision.saturating_add(1);
            item.updated_at_unix = now_unix;
            if let (VaultItemKind::Login(ref mut ex_l), VaultItemKind::Login(ref mut new_l)) =
                (&mut existing.kind, &mut item.kind)
            {
                let password_changed = new_l.merge_from_existing_on_overwrite(ex_l, true, now_unix);
                item.password_updated_at_unix = if password_changed {
                    Some(now_unix)
                } else {
                    existing.password_updated_at_unix
                };
            } else if matches!(existing.kind, VaultItemKind::Login(_)) {
                unlink_passkeys_for = Some(item.id.clone());
            }
            *existing = item;
        } else {
            v2.items.push(item);
        }
        if let Some(unlinked_id) = unlink_passkeys_for {
            for pk in &mut v2.passkeys {
                if pk.linked_item_id.as_deref() == Some(unlinked_id.as_str()) {
                    pk.linked_item_id = None;
                }
            }
        }
        if attachment_refs_changed {
            v2.gc_orphaned_attachments();
        }
        v2.bump_revision(now_unix);
        self.invalidate_v1_projection();
        Ok(())
    }

    pub fn trash_item(&mut self, id: &str, now_unix: u64) -> Result<bool, String> {
        let v2 = self.unlocked_v2_mut()?;
        if let Some(item) = v2.items.iter_mut().find(|i| i.id == id) {
            item.move_to_trash(now_unix);
            v2.bump_revision(now_unix);
            self.invalidate_v1_projection();
            return Ok(true);
        }
        Ok(false)
    }

    pub fn restore_item(&mut self, id: &str, now_unix: u64) -> Result<bool, String> {
        let v2 = self.unlocked_v2_mut()?;
        if let Some(item) = v2.items.iter_mut().find(|i| i.id == id) {
            item.restore_from_trash(now_unix);
            v2.bump_revision(now_unix);
            self.invalidate_v1_projection();
            return Ok(true);
        }
        Ok(false)
    }

    pub fn delete_item_permanently(&mut self, id: &str, now_unix: u64) -> Result<bool, String> {
        let v2 = self.unlocked_v2_mut()?;
        let before = v2.items.len();
        v2.items.retain(|i| i.id != id);
        let removed = v2.items.len() < before;
        if removed {
            v2.gc_orphaned_attachments();
            v2.bump_revision(now_unix);
            self.invalidate_v1_projection();
        }
        Ok(removed)
    }

    pub fn purge_expired_trash(&mut self, now_unix: u64) -> Result<usize, String> {
        let v2 = self.unlocked_v2_mut()?;
        let purged = v2.purge_expired_trash(now_unix);
        if purged > 0 {
            self.invalidate_v1_projection();
        }
        Ok(purged)
    }

    pub fn folders(&self) -> Result<&[VaultFolder], String> {
        Ok(&self.v2_payload()?.folders)
    }

    pub fn upsert_folder(&mut self, mut folder: VaultFolder, now_unix: u64) -> Result<(), String> {
        let v2 = self.unlocked_v2_mut()?;
        if folder.parent_id.as_deref() == Some(folder.id.as_str()) {
            folder.parent_id = None;
        }
        // Prevent 2-node and multi-node cycles in the folder hierarchy.
        if let Some(ref proposed_parent) = folder.parent_id {
            let mut cursor: Option<&str> = Some(proposed_parent.as_str());
            let mut steps = 0usize;
            while let Some(curr) = cursor {
                if curr == folder.id.as_str() {
                    return Err(format!(
                        "Folder '{}' cannot set parent '{}' because it creates a cycle",
                        folder.id, proposed_parent
                    ));
                }
                steps += 1;
                if steps > v2.folders.len() + 1 {
                    return Err("Existing folder hierarchy cycle detected".into());
                }
                cursor = v2
                    .folders
                    .iter()
                    .find(|f| f.id == curr)
                    .and_then(|f| f.parent_id.as_deref());
            }
        }
        if let Some(existing) = v2.folders.iter_mut().find(|f| f.id == folder.id) {
            folder.revision = existing.revision.saturating_add(1);
            folder.updated_at_unix = now_unix;
            *existing = folder;
        } else {
            folder.updated_at_unix = now_unix;
            v2.folders.push(folder);
        }
        v2.bump_revision(now_unix);
        Ok(())
    }

    pub fn remove_folder(&mut self, folder_id: &str, now_unix: u64) -> Result<bool, String> {
        let v2 = self.unlocked_v2_mut()?;
        let before = v2.folders.len();
        v2.folders.retain(|f| f.id != folder_id);
        let removed = v2.folders.len() < before;
        if removed {
            for item in &mut v2.items {
                if item.folder_id.as_deref() == Some(folder_id) {
                    item.folder_id = None;
                }
            }
            for child in &mut v2.folders {
                if child.parent_id.as_deref() == Some(folder_id) {
                    child.parent_id = None;
                }
            }
            v2.bump_revision(now_unix);
        }
        Ok(removed)
    }

    pub fn add_never_save_domain(
        &mut self,
        domain_or_uri: &str,
        now_unix: u64,
    ) -> Result<bool, String> {
        Ok(self
            .unlocked_v2_mut()?
            .add_never_save_domain(domain_or_uri, now_unix))
    }

    pub fn is_never_save_domain(&self, domain_or_uri: &str) -> Result<bool, String> {
        Ok(self.v2_payload()?.is_never_save_domain(domain_or_uri))
    }

    pub fn never_save_domains(&self) -> Result<&[String], String> {
        Ok(&self.v2_payload()?.never_save_domains)
    }

    // ========================================================================
    // AUTOFILL MATCHING, ANTI-PHISHING & FUZZY SEARCH
    // ========================================================================

    pub fn match_for_uri(&self, target_uri: &str) -> Result<Vec<UriMatchResult<'_>>, String> {
        let v2 = self.v2_payload()?;
        Ok(self.domain_index(v2).match_items(&v2.items, target_uri))
    }

    pub fn assess_uri_phishing(&self, candidate_uri: &str) -> Result<PhishingAssessment, String> {
        let v2 = self.v2_payload()?;
        Ok(self.domain_index(v2).assess_phishing(candidate_uri))
    }

    pub fn search_items(
        &self,
        query: &str,
        include_trashed: bool,
    ) -> Result<Vec<FuzzySearchHit<'_>>, String> {
        Ok(fuzzy_search_items(
            &self.v2_payload()?.items,
            query,
            include_trashed,
        ))
    }

    // ========================================================================
    // GENERATOR + HISTORY (CAP 50)
    // ========================================================================

    pub fn generate_and_record_password(
        &mut self,
        cfg: &PasswordGeneratorConfig,
        origin_hint: Option<String>,
        now_unix: u64,
    ) -> Result<GeneratedSecret, String> {
        let generated = generate_password(cfg).map_err(|e| e.to_string())?;
        self.record_generated_secret(generated, "password", origin_hint, now_unix)
    }

    pub fn generate_and_record_passphrase(
        &mut self,
        cfg: &PassphraseConfig,
        origin_hint: Option<String>,
        now_unix: u64,
    ) -> Result<GeneratedSecret, String> {
        let generated = generate_passphrase(cfg).map_err(|e| e.to_string())?;
        self.record_generated_secret(generated, "passphrase", origin_hint, now_unix)
    }

    pub fn generator_history(&self) -> Result<&[GeneratedSecretRecord], String> {
        Ok(&self.v2_payload()?.generator_history)
    }

    // ========================================================================
    // STREAM AEAD ATTACHMENTS
    // ========================================================================

    pub fn seal_and_attach_file(
        &mut self,
        item_id: &str,
        attachment_id: &str,
        filename: &str,
        mime_type: &str,
        plaintext: &[u8],
        now_unix: u64,
    ) -> Result<SealedAttachment, VaultCryptoError> {
        if attachment_id.trim().is_empty() {
            return Err(VaultCryptoError::StreamAttachmentError(
                "Attachment ID must not be empty".into(),
            ));
        }
        let dek = self
            .active_dek
            .as_ref()
            .ok_or(VaultCryptoError::EncryptionFailed)?;
        let v2 = self
            .unlocked_v2
            .as_mut()
            .ok_or(VaultCryptoError::EncryptionFailed)?;
        let item_idx = v2
            .items
            .iter()
            .position(|i| i.id == item_id)
            .ok_or_else(|| {
                VaultCryptoError::StreamAttachmentError(format!(
                    "Vault item '{}' not found",
                    item_id
                ))
            })?;
        // Reject cross-item attachment_id collisions so another item's sealed data cannot be overwritten.
        let owned_by_other_item = v2.items.iter().enumerate().any(|(idx, other)| {
            idx != item_idx && other.attachment_ids.iter().any(|id| id == attachment_id)
        });
        let orphan_collision = !v2.items[item_idx]
            .attachment_ids
            .iter()
            .any(|id| id == attachment_id)
            && v2
                .attachments
                .iter()
                .any(|a| a.attachment_id == attachment_id);
        if owned_by_other_item || orphan_collision {
            return Err(VaultCryptoError::StreamAttachmentError(format!(
                "Attachment ID '{}' is already owned by another item",
                attachment_id
            )));
        }
        let sealed = seal_attachment_chunks(dek, attachment_id, filename, mime_type, plaintext)?;
        v2.attachments.retain(|a| a.attachment_id != attachment_id);
        v2.attachments.push(sealed.clone());
        let item = &mut v2.items[item_idx];
        if !item.attachment_ids.iter().any(|id| id == attachment_id) {
            item.attachment_ids.push(attachment_id.to_string());
        }
        item.updated_at_unix = now_unix;
        item.revision = item.revision.saturating_add(1);
        v2.bump_revision(now_unix);
        Ok(sealed)
    }

    /// Unseals an attachment into a `Zeroizing<Vec<u8>>` buffer with hard size bounds.
    pub fn unseal_attachment_zeroizing(
        &self,
        attachment_id: &str,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, VaultCryptoError> {
        let dek = self
            .active_dek
            .as_ref()
            .ok_or(VaultCryptoError::DecryptionFailed)?;
        let v2 = self
            .unlocked_v2
            .as_ref()
            .ok_or(VaultCryptoError::DecryptionFailed)?;
        let sealed = v2
            .attachments
            .iter()
            .find(|a| a.attachment_id == attachment_id)
            .ok_or_else(|| {
                VaultCryptoError::StreamAttachmentError(format!(
                    "Attachment '{}' not found",
                    attachment_id
                ))
            })?;
        unseal_attachment_chunks_zeroizing(dek, sealed)
    }

    /// Consuming step-up reauthenticated attachment unseal returning `Zeroizing<Vec<u8>>`.
    pub fn unseal_attachment_reauthed(
        &mut self,
        attachment_id: &str,
        token_hex: &str,
        now_unix: u64,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, VaultCryptoError> {
        if !self.verify_and_consume_reauth_token(token_hex, now_unix) {
            return Err(VaultCryptoError::DecryptionFailed);
        }
        self.unseal_attachment_zeroizing(attachment_id)
    }

    pub fn unseal_attachment(&self, attachment_id: &str) -> Result<Vec<u8>, VaultCryptoError> {
        let mut out = self.unseal_attachment_zeroizing(attachment_id)?;
        Ok(std::mem::take(&mut *out))
    }

    // ========================================================================
    // HEALTH REPORT & STEP-UP REAUTHENTICATION
    // ========================================================================

    pub fn generate_health_report(&self, now_unix: u64) -> Result<VaultHealthReport, String> {
        let v2 = self.v2_payload()?;
        let bloom = OfflineBreachBloomFilter::shared();
        Ok(generate_vault_health_report(
            &v2.items,
            &v2.passkeys,
            &bloom,
            now_unix,
        ))
    }

    pub fn issue_reauth_token(&mut self, now_unix: u64) -> String {
        let guard = ReauthTokenGuard::issue(now_unix);
        let hex_tok = guard.token_hex();
        self.reauth_guard = Some(guard);
        hex_tok
    }

    /// Non-consuming constant-time check for step-up reauth token validity.
    /// For sensitive actions (export, reveal, attachment unseal), use [`Self::verify_and_consume_reauth_token`].
    pub fn verify_reauth_token(&self, token_hex: &str, now_unix: u64) -> bool {
        self.reauth_guard
            .as_ref()
            .is_some_and(|g| g.verify(token_hex, now_unix))
    }

    /// One-shot consuming step-up reauthentication verification: revokes and zeroizes the guard
    /// immediately upon match so tokens cannot be replayed during their TTL window.
    pub fn verify_and_consume_reauth_token(&mut self, token_hex: &str, now_unix: u64) -> bool {
        let ok = self
            .reauth_guard
            .as_mut()
            .is_some_and(|g| g.verify_and_consume(token_hex, now_unix));
        if ok {
            self.reauth_guard = None;
        }
        ok
    }

    // ========================================================================
    // PASSKEY MANAGEMENT & WEBAUTHN LEVEL 3 SIGNAL API
    // ========================================================================

    pub fn passkeys(&self) -> Result<&[StoredPasskeyCredential], String> {
        Ok(&self.v2_payload()?.passkeys)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enroll_passkey_v2(
        &mut self,
        rp_id: &str,
        rp_name: &str,
        user_name: &str,
        user_display_name: &str,
        algorithm: PasskeyAlgorithm,
        linked_item_id: Option<String>,
        now_unix: u64,
    ) -> Result<StoredPasskeyCredential, String> {
        if !matches!(algorithm, PasskeyAlgorithm::Ed25519 | PasskeyAlgorithm::Es256) {
            return Err(format!(
                "Unsupported passkey algorithm {:?}: only Ed25519 (COSE -8) and ES256 (COSE -7) are supported",
                algorithm
            ));
        }
        let normalized_rp = validate_rp_id(rp_id)?;
        let v2 = self.unlocked_v2_mut()?;
        let pk = StoredPasskeyCredential::enroll_new_with_metadata(
            &normalized_rp,
            rp_name,
            user_name,
            user_display_name,
            algorithm,
            linked_item_id.clone(),
            now_unix,
        )?;
        if let Some(ref item_id) = linked_item_id {
            if let Some(item) = v2.items.iter_mut().find(|i| &i.id == item_id) {
                if let VaultItemKind::Login(ref mut l) = item.kind {
                    if !l.passkey_ids.contains(&pk.credential_id_hex) {
                        l.passkey_ids.push(pk.credential_id_hex.clone());
                    }
                }
            }
        }
        v2.passkeys.push(pk.clone());
        v2.bump_revision(now_unix);
        self.invalidate_v1_projection();
        Ok(pk)
    }

    pub fn signal_unknown_credential(
        &mut self,
        rp_id: &str,
        credential_id_hex: &str,
        now_unix: u64,
    ) -> Result<bool, String> {
        let v2 = self.unlocked_v2_mut()?;
        let found =
            signal_unknown_credential(&mut v2.passkeys, rp_id, credential_id_hex, now_unix)?;
        if found {
            v2.bump_revision(now_unix);
            self.invalidate_v1_projection();
        }
        Ok(found)
    }

    pub fn signal_all_accepted_credentials(
        &mut self,
        rp_id: &str,
        user_handle_hex: &str,
        accepted_credential_ids: &[String],
        now_unix: u64,
    ) -> Result<usize, String> {
        let v2 = self.unlocked_v2_mut()?;
        let count = signal_all_accepted_credentials(
            &mut v2.passkeys,
            rp_id,
            user_handle_hex,
            accepted_credential_ids,
            now_unix,
        )?;
        if count > 0 {
            v2.bump_revision(now_unix);
            self.invalidate_v1_projection();
        }
        Ok(count)
    }

    pub fn signal_current_user_details(
        &mut self,
        rp_id: &str,
        user_handle_hex: &str,
        new_user_name: &str,
        new_display_name: &str,
        now_unix: u64,
    ) -> Result<usize, String> {
        let v2 = self.unlocked_v2_mut()?;
        let count = signal_current_user_details(
            &mut v2.passkeys,
            rp_id,
            user_handle_hex,
            new_user_name,
            new_display_name,
            now_unix,
        )?;
        if count > 0 {
            v2.bump_revision(now_unix);
            self.invalidate_v1_projection();
        }
        Ok(count)
    }

    // ========================================================================
    // IMPORT / EXPORT & FIDO CXF
    // ========================================================================

    pub fn preview_import(
        &self,
        input: &str,
        format_override: Option<ImportFormat>,
        now_unix: u64,
    ) -> Result<ImportPreview, String> {
        let v2 = self.v2_payload()?;
        preview_import(&v2.items, input, format_override, now_unix).map_err(|e| e.to_string())
    }

    pub fn apply_import(
        &mut self,
        preview: ImportPreview,
        resolution: ConflictResolution,
        now_unix: u64,
    ) -> Result<ImportApplyResult, String> {
        let v2 = self.unlocked_v2_mut()?;
        let res = apply_import_atomic(v2, preview, resolution, now_unix);
        self.invalidate_v1_projection();
        Ok(res)
    }

    /// Consuming step-up reauthenticated CSV export (neutralizes formula injection by default).
    pub fn export_csv_reauthed(&mut self, token_hex: &str, now_unix: u64) -> Result<String, String> {
        if !self.verify_and_consume_reauth_token(token_hex, now_unix) {
            return Err("Step-up reauthentication required for CSV export".into());
        }
        self.export_csv()
    }

    /// Consuming step-up reauthenticated plaintext JSON export.
    pub fn export_plain_json_reauthed(
        &mut self,
        token_hex: &str,
        now_unix: u64,
    ) -> Result<String, String> {
        if !self.verify_and_consume_reauth_token(token_hex, now_unix) {
            return Err("Step-up reauthentication required for plaintext JSON export".into());
        }
        self.export_plain_json()
    }

    /// Consuming step-up reauthenticated FIDO CXF export.
    pub fn export_cxf_reauthed(
        &mut self,
        account_email: &str,
        token_hex: &str,
        now_unix: u64,
    ) -> Result<CxfExportDocument, String> {
        if !self.verify_and_consume_reauth_token(token_hex, now_unix) {
            return Err("Step-up reauthentication required for CXF export".into());
        }
        self.export_cxf(account_email, now_unix)
    }

    pub fn export_csv(&self) -> Result<String, String> {
        let v2 = self.v2_payload()?;
        Ok(export_to_csv(&v2.items, &v2.folders))
    }

    pub fn export_plain_json(&self) -> Result<String, String> {
        let v2 = self.v2_payload()?;
        export_to_plain_json(v2).map_err(|e| e.to_string())
    }

    pub fn export_encrypted_json(
        &self,
        export_password: &[u8],
        now_unix: u64,
    ) -> Result<String, String> {
        let v2 = self.v2_payload()?;
        export_to_encrypted_json(v2, export_password, self.kdf_config, now_unix)
            .map_err(|e| e.to_string())
    }

    pub fn export_cxf(
        &self,
        account_email: &str,
        now_unix: u64,
    ) -> Result<CxfExportDocument, String> {
        let v2 = self.v2_payload()?;
        Ok(export_vault_to_cxf(v2, account_email, now_unix))
    }

    pub fn import_cxf(
        &mut self,
        doc: &CxfExportDocument,
        resolution: ConflictResolution,
        now_unix: u64,
    ) -> Result<ImportApplyResult, String> {
        doc.validate_version().map_err(|e| e.to_string())?;
        let v2 = self.unlocked_v2_mut()?;
        let (items, folders, passkeys) = import_cxf_to_vault_parts(doc, now_unix);
        let preview = importers::preview_import_from_bundle(
            &v2.items,
            ImportFormat::FidoCxf,
            items,
            folders,
            passkeys,
            Vec::new(),
        );
        let res = apply_import_atomic(v2, preview, resolution, now_unix);
        self.invalidate_v1_projection();
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_kdf() -> Argon2idConfig {
        Argon2idConfig {
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
        }
    }

    #[test]
    fn test_argon2id_xchacha20_poly1305_vault_roundtrip() {
        let mut vault = SingularityVault::new(fast_kdf());

        vault
            .add_credential(VaultCredentialEntry {
                id: "cred-1".into(),
                origin_url: "https://mullvad.net".into(),
                username: "9876543210987654".into(),
                password_secret: "V9#xK2!mQ8@pL5$zR7&wN4*b".into(),
                totp_secret_base32: Some("JBSWY3DPEHPK3PXP".into()),
                totp_algorithm: TotpAlgorithm::Sha1,
                totp_digits: 6,
                totp_period_sec: 30,
                notes: "Mullvad Account Vault Entry".into(),
            })
            .expect("Add credential");

        vault
            .enroll_passkey("github.com", "singularity-architect")
            .expect("Enroll passkey");

        let exported = vault
            .export_encrypted_vault(b"correct-horse-battery-staple-singularity")
            .expect("Encrypt vault");

        vault.lock();
        assert!(vault.is_locked());

        // Wrong master password must fail AEAD authentication
        assert!(vault
            .import_and_unlock_vault(&exported, b"wrong-password")
            .is_err());

        // Correct master password unlocks and restores both credential and passkey
        let restored_items = vault
            .import_and_unlock_vault(&exported, b"correct-horse-battery-staple-singularity")
            .expect("Unlock vault");
        assert_eq!(restored_items, 2);
    }

    #[test]
    fn test_rfc6238_totp_and_offline_breach_bloom_filter() {
        let (code, remaining) =
            generate_totp_code("JBSWY3DPEHPK3PXP", 1700000000, 30, 6, TotpAlgorithm::Sha1)
                .expect("Generate TOTP");
        assert_eq!(code.len(), 6);
        assert!((1..=30).contains(&remaining));

        let vault = SingularityVault::default();
        let (is_breached_weak, _) = vault.audit_password_security("password123");
        assert!(is_breached_weak);

        let (is_breached_strong, entropy_strong) =
            vault.audit_password_security("Singularity#99!EventHorizon$2026^XChaCha");
        assert!(!is_breached_strong);
        assert!(entropy_strong > 180.0);

        // Repetitive password must be flagged and score low entropy
        let (is_breached_rep, entropy_rep) = vault.audit_password_security("aaaaaaaaaaaa");
        assert!(is_breached_rep);
        assert!(entropy_rep < 10.0);
    }

    #[test]
    fn test_kdf_dos_bounds_and_ed25519_passkey_verification() {
        let mut pk = StoredPasskeyCredential::enroll_new("github.com", "alice").expect("enroll");
        let client_data =
            br#"{"type":"webauthn.get","challenge":"abc","origin":"https://github.com"}"#;
        let assertion = pk
            .sign_webauthn_assertion("github.com", client_data)
            .expect("Ed25519 assertion");
        assert!(StoredPasskeyCredential::verify_webauthn_assertion(
            &pk.public_key_hex,
            "github.com",
            client_data,
            &assertion
        )
        .is_ok());
        assert!(StoredPasskeyCredential::verify_webauthn_assertion(
            &pk.public_key_hex,
            "evil.example",
            client_data,
            &assertion
        )
        .is_err());

        // Oversized Argon2id memory_kib in untrusted vault JSON must be rejected before allocation
        let malicious_vault = r#"{
            "magic": "SINGULARITY-VAULT-V1-XCHACHA20-POLY1305",
            "kdf_config": { "memory_kib": 4294967295, "iterations": 999999, "parallelism": 1 },
            "salt_base64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "xnonce_base64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "ciphertext_base64": "AAAA"
        }"#;
        assert!(matches!(
            EncryptedSingularityVaultEnvelope::unseal(malicious_vault, b"test"),
            Err(VaultCryptoError::InvalidArgon2Params(_))
        ));
    }

    #[test]
    fn test_v2_end_to_end_multi_slot_polymorphic_workflow() {
        let now = 1_750_000_000u64;
        let mut vault = SingularityVault::new(fast_kdf());

        // Setup all 4 DEK slots: MasterPassword, PIN (5 attempts + device pepper), BiometricOs, RecoveryKey256
        vault
            .setup_master_password_slot(b"InitialMaster!2026", now)
            .unwrap();
        let pin_device_pepper = [0xC3u8; 32];
        vault
            .setup_pin_slot_with_pepper(b"842691", &pin_device_pepper, 5, now)
            .unwrap();
        let os_bio = [0x99u8; 32];
        vault
            .setup_biometric_slot("windows-hello", &os_bio, now)
            .unwrap();
        let recovery_b32 = vault.generate_and_bind_recovery_key(now).unwrap();

        // Add folder, never-save domain, polymorphic Login + Card + SSH Key + Wifi + Attachment
        vault
            .upsert_folder(
                VaultFolder {
                    id: "f-dev".into(),
                    name: "Engineering".into(),
                    parent_id: None,
                    icon: Some("code".into()),
                    color: Some("#6366f1".into()),
                    revision: 1,
                    updated_at_unix: now,
                },
                now,
            )
            .unwrap();
        vault
            .add_never_save_domain("https://internal.intranet.local/login", now)
            .unwrap();
        assert!(vault.is_never_save_domain("intranet.local").unwrap());

        let gen_pw = vault
            .generate_and_record_password(
                &PasswordGeneratorConfig::default(),
                Some("github.com".into()),
                now,
            )
            .unwrap();
        let _gen_pp = vault
            .generate_and_record_passphrase(
                &PassphraseConfig {
                    language: WordlistLanguage::French,
                    ..Default::default()
                },
                None,
                now,
            )
            .unwrap();
        assert_eq!(vault.generator_history().unwrap().len(), 2);

        let mut gh_login = LoginPayload::default();
        gh_login.username = "alice@singularity.dev".into();
        gh_login.password = gen_pw.value.clone();
        gh_login.uris = vec![
            VaultUriEntry::new("https://github.com", UriMatchRule::BaseDomain),
            VaultUriEntry::new("https://gist.github.com/login", UriMatchRule::Exact),
        ];
        gh_login.totp_secret_base32 = Some("JBSWY3DPEHPK3PXP".into());
        let mut gh_item = VaultItem::new(
            "gh-1",
            "GitHub Enterprise",
            VaultItemKind::Login(gh_login),
            now,
        );
        gh_item.folder_id = Some("f-dev".into());
        gh_item.favorite = true;
        gh_item.tags = vec!["dev".into(), "oss".into()];
        vault.upsert_item(gh_item, now).unwrap();

        let mut card_payload = CardPayload::default();
        card_payload.cardholder_name = "Alice".into();
        card_payload.number = "4970 1234 5678 9012".into();
        card_payload.brand = detect_card_brand("4970 1234 5678 9012");
        card_payload.exp_month = 11;
        card_payload.exp_year = 2029;
        card_payload.cvv = "456".into();
        let card = VaultItem::new("card-1", "Corporate CB", VaultItemKind::Card(card_payload), now);
        vault.upsert_item(card, now).unwrap();

        // Attach a 96 KiB STREAM AEAD encrypted file
        let blob = vec![0xABu8; 96 * 1024];
        vault
            .seal_and_attach_file(
                "gh-1",
                "att-key",
                "recovery-codes.txt",
                "text/plain",
                &blob,
                now,
            )
            .unwrap();

        // Enroll V2 passkey linked to GitHub login
        let pk = vault
            .enroll_passkey_v2(
                "github.com",
                "GitHub",
                "alice@singularity.dev",
                "Alice",
                PasskeyAlgorithm::Ed25519,
                Some("gh-1".into()),
                now,
            )
            .unwrap();

        // Autofill matching, fuzzy search, phishing detection, health report
        let matches = vault.match_for_uri("https://gist.github.com/login").unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].match_rule, UriMatchRule::Exact);

        let hits = vault.search_items("githb", false).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].item.id, "gh-1");

        let phish = vault.assess_uri_phishing("https://githbu.com/login").unwrap();
        assert!(phish.is_suspicious);

        let health = vault.generate_health_report(now).unwrap();
        assert_eq!(health.global_score, 100);

        // Step-up reauth token (60s TTL)
        let tok = vault.issue_reauth_token(now);
        assert!(vault.verify_reauth_token(&tok, now + 59));
        assert!(!vault.verify_reauth_token(&tok, now + 60));

        // Fast master password change + seal V2 envelope
        vault.change_master_password(b"RotatedMaster!2026", now + 10).unwrap();
        let mut env = vault.seal_v2_envelope(now + 10).unwrap();
        let env_json = env.to_json_pretty().unwrap();

        // Lock vault and unlock via all 4 independent methods!
        vault.lock();
        assert!(vault.is_locked());

        // 1) Auto-detected V2 unlock via import_and_unlock_vault with new master password
        assert!(vault
            .import_and_unlock_vault(&env_json, b"InitialMaster!2026")
            .is_err());
        let cnt = vault
            .import_and_unlock_vault(&env_json, b"RotatedMaster!2026")
            .unwrap();
        assert_eq!(cnt, 3); // 2 items + 1 passkey
        assert_eq!(vault.unseal_attachment("att-key").unwrap(), blob);

        // 2) Unlock via Biometric OS slot
        vault.lock();
        assert_eq!(
            vault.unlock_v2_envelope_with_biometric(&env, &os_bio).unwrap(),
            3
        );

        // 3) Unlock via 256-bit Base32 Recovery Key
        vault.lock();
        assert_eq!(
            vault
                .unlock_v2_envelope_with_recovery_key(&env, &recovery_b32)
                .unwrap(),
            3
        );

        // 4) Unlock via PIN slot (with device pepper), then verify 5 wrong attempts auto-destroy the PIN slot
        vault.lock();
        assert_eq!(
            vault
                .unlock_v2_envelope_with_pin_with_pepper(&mut env, b"842691", &pin_device_pepper)
                .unwrap(),
            3
        );
        vault.lock();
        for _ in 0..4 {
            assert!(matches!(
                vault.unlock_v2_envelope_with_pin_with_pepper(
                    &mut env,
                    b"000000",
                    &pin_device_pepper
                ),
                Err(VaultCryptoError::DecryptionFailed)
            ));
        }
        assert!(matches!(
            vault.unlock_v2_envelope_with_pin_with_pepper(&mut env, b"000000", &pin_device_pepper),
            Err(VaultCryptoError::PinSlotDestroyed)
        ));
        // Real PIN no longer works, but Recovery Key STILL unlocks!
        assert!(matches!(
            vault.unlock_v2_envelope_with_pin_with_pepper(&mut env, b"842691", &pin_device_pepper),
            Err(VaultCryptoError::PinSlotDestroyed)
        ));
        assert_eq!(
            vault
                .unlock_v2_envelope_with_recovery_key(&env, &recovery_b32)
                .unwrap(),
            3
        );

        // Trash + 30-day purge + Signal API
        assert!(vault.trash_item("card-1", now + 100).unwrap());
        assert_eq!(vault.trashed_items().unwrap().len(), 1);
        assert!(vault
            .signal_unknown_credential("github.com", &pk.credential_id_hex, now + 100)
            .unwrap());
        assert_eq!(
            vault
                .purge_expired_trash(now + 100 + TRASH_RETENTION_SECONDS)
                .unwrap(),
            2
        );
        assert_eq!(vault.items().unwrap().len(), 1);
        assert_eq!(vault.passkeys().unwrap().len(), 0);

        // CXF Export + Import roundtrip
        let cxf_doc = vault.export_cxf("alice@singularity.dev", now + 200).unwrap();
        let mut vault2 = SingularityVault::new(fast_kdf());
        let imp_res = vault2
            .import_cxf(&cxf_doc, ConflictResolution::Overwrite, now + 200)
            .unwrap();
        assert_eq!(imp_res.added, 1);
    }

    #[test]
    fn test_export_encrypted_vault_v2_verifies_existing_master_password() {
        let now = 1_750_000_000u64;
        let mut vault = SingularityVault::new(fast_kdf());
        vault
            .setup_master_password_slot(b"CorrectMaster!2026", now)
            .unwrap();

        // Wrong password MUST be rejected instead of silently exporting under the old slot
        assert!(matches!(
            vault.export_encrypted_vault_v2(b"WrongMaster!2026", now + 1),
            Err(VaultCryptoError::DecryptionFailed)
        ));

        // Matching password succeeds and produces a decryptable V2 envelope
        let exported = vault
            .export_encrypted_vault_v2(b"CorrectMaster!2026", now + 2)
            .expect("export with matching master password");
        let mut restored = SingularityVault::new_locked(fast_kdf());
        assert!(restored
            .import_and_unlock_vault(&exported, b"CorrectMaster!2026")
            .is_ok());
    }

    #[test]
    fn test_enroll_passkey_v2_rejects_unsupported_algorithms() {
        let now = 1_750_000_000u64;
        let mut vault = SingularityVault::new(fast_kdf());

        let mut lp = LoginPayload::default();
        lp.username = "alice@example.com".into();
        lp.password = "StrongPass!2026".into();
        vault
            .upsert_item(
                VaultItem::new("login-1", "GitHub", VaultItemKind::Login(lp), now),
                now,
            )
            .unwrap();

        assert!(vault
            .enroll_passkey_v2(
                "github.com",
                "GitHub",
                "alice@example.com",
                "Alice",
                PasskeyAlgorithm::Rs256,
                Some("login-1".into()),
                now + 10,
            )
            .is_err());

        // Neither passkeys nor linked login item should have been mutated
        assert!(vault.passkeys().unwrap().is_empty());
        let item = vault.get_item("login-1").unwrap().unwrap();
        if let VaultItemKind::Login(ref l) = item.kind {
            assert!(l.passkey_ids.is_empty());
        } else {
            panic!("expected login item");
        }
    }

    #[test]
    fn test_upsert_item_preserves_password_history_and_timestamp_on_metadata_edit() {
        let t0 = 1_700_000_000u64;
        let t1 = t0 + 1_000;
        let t2 = t0 + 2_000;
        let mut vault = SingularityVault::new(fast_kdf());

        // Create login item with initial password
        let mut lp0 = LoginPayload::default();
        lp0.username = "alice@example.com".into();
        lp0.password = "OldSecret!111".into();
        lp0.notes = "initial note".into();
        vault
            .upsert_item(
                VaultItem::new("item-1", "Example", VaultItemKind::Login(lp0), t0),
                t0,
            )
            .unwrap();

        // Rotate password at t1 -> records OldSecret!111 in password_history & sets password_updated_at_unix = Some(t1)
        let mut lp1 = LoginPayload::default();
        lp1.username = "alice@example.com".into();
        lp1.password = "NewSecret!222".into();
        lp1.notes = "initial note".into();
        vault
            .upsert_item(
                VaultItem::new("item-1", "Example", VaultItemKind::Login(lp1), t1),
                t1,
            )
            .unwrap();

        // Edit only notes at t2 with a fresh VaultItem (empty password_history, password_updated_at_unix = Some(t2))
        let mut lp2 = LoginPayload::default();
        lp2.username = "alice@example.com".into();
        lp2.password = "NewSecret!222".into();
        lp2.notes = "updated note only".into();
        vault
            .upsert_item(
                VaultItem::new("item-1", "Example", VaultItemKind::Login(lp2), t2),
                t2,
            )
            .unwrap();

        let stored = vault.get_item("item-1").unwrap().unwrap();
        assert_eq!(stored.updated_at_unix, t2);
        assert_eq!(stored.password_updated_at_unix, Some(t1));
        if let VaultItemKind::Login(ref l) = stored.kind {
            assert_eq!(l.notes, "updated note only");
            assert_eq!(l.password, "NewSecret!222");
            assert_eq!(l.password_history.len(), 1);
            assert_eq!(l.password_history[0].password, "OldSecret!111");
            assert_eq!(l.password_history[0].changed_at_unix, t1);
        } else {
            panic!("expected login item");
        }
    }

    #[test]
    fn test_lazy_v1_projection_500_mutations_export_lock_and_direct_cxf() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SingularityVault>();

        let mut vault = SingularityVault::new(fast_kdf());
        assert!(!vault.is_locked());
        assert!(
            vault.v1_projection_cache.get().is_none(),
            "V1 cache must start empty"
        );

        // Perform 500 mixed V1 and V2 mutations
        for i in 0..250u64 {
            vault
                .add_credential(VaultCredentialEntry {
                    id: format!("v1-cred-{}", i),
                    origin_url: format!("https://v1-{}.example.com", i),
                    username: format!("u{}", i),
                    password_secret: format!("PwV1#{}", i),
                    totp_secret_base32: None,
                    totp_algorithm: TotpAlgorithm::Sha1,
                    totp_digits: 6,
                    totp_period_sec: 30,
                    notes: String::new(),
                })
                .unwrap();
        }
        for i in 0..250u64 {
            let mut lp = LoginPayload::default();
            lp.username = format!("v2user{}", i);
            lp.password = format!("PwV2#{}", i);
            lp.uris = vec![VaultUriEntry::base_domain(format!(
                "https://v2-{}.example.com",
                i
            ))];
            vault
                .upsert_item(
                    VaultItem::new(
                        format!("v2-item-{}", i),
                        format!("V2 Item {}", i),
                        VaultItemKind::Login(lp),
                        1_000 + i,
                    ),
                    1_000 + i,
                )
                .unwrap();
        }
        assert!(
            vault.v1_projection_cache.get().is_none(),
            "500 mutations must never eagerly populate v1_projection_cache"
        );

        // export_encrypted_vault projects locally without populating the resident cache
        let v1_exported = vault.export_encrypted_vault(b"lazy-master-pw").unwrap();
        assert!(
            vault.v1_projection_cache.get().is_none(),
            "export_encrypted_vault must not populate resident v1_projection_cache"
        );

        // credentials() populates the cache on demand and returns all 500 logins
        assert_eq!(vault.credentials().unwrap().len(), 500);
        assert!(vault.v1_projection_cache.get().is_some());

        // Trash 1 item -> invalidates cache -> next credentials() reflects 499 active logins
        assert!(vault.trash_item("v2-item-0", 2_000).unwrap());
        assert!(vault.v1_projection_cache.get().is_none());
        assert_eq!(vault.credentials().unwrap().len(), 499);
        assert!(vault.v1_projection_cache.get().is_some());

        // Restore 1 item and remove 1 credential -> cache invalidated and accurate
        assert!(vault.restore_item("v2-item-0", 2_010).unwrap());
        assert!(vault.remove_credential("v1-cred-0").unwrap());
        assert!(vault.v1_projection_cache.get().is_none());
        assert_eq!(vault.credentials().unwrap().len(), 499);

        // lock() drops and clears cache + V2 payload
        vault.lock();
        assert!(vault.is_locked());
        assert!(vault.v1_projection_cache.get().is_none());
        assert!(vault.credentials().is_err());
        assert!(vault.export_encrypted_vault(b"lazy-master-pw").is_err());

        // Re-import V1 export: unlocks all 500 items without populating cache until credentials() is called
        let restored_count = vault
            .import_and_unlock_vault(&v1_exported, b"lazy-master-pw")
            .unwrap();
        assert_eq!(restored_count, 500);
        assert!(vault.v1_projection_cache.get().is_none());
        assert_eq!(vault.credentials().unwrap().len(), 500);

        // Direct import_cxf (without JSON re-serialization) + unsupported version rejection
        let mut cxf_doc = vault.export_cxf("alice@singularity.dev", 3_000).unwrap();
        let mut target = SingularityVault::new(fast_kdf());
        let imp_res = target
            .import_cxf(&cxf_doc, ConflictResolution::Overwrite, 3_000)
            .unwrap();
        assert_eq!(imp_res.added, 500);
        assert!(target.v1_projection_cache.get().is_none());
        assert_eq!(target.credentials().unwrap().len(), 500);

        cxf_doc.version.major = 2;
        assert!(target
            .import_cxf(&cxf_doc, ConflictResolution::Skip, 3_001)
            .is_err());

        // reset_unlocked_empty clears cache
        target.reset_unlocked_empty();
        assert!(target.v1_projection_cache.get().is_none());
        assert!(target.credentials().unwrap().is_empty());
    }

    #[test]
    fn test_deleted_and_purged_items_gc_orphaned_attachments_and_reject_missing_item() {
        let now = 1_750_000_000u64;
        let mut vault = SingularityVault::new(fast_kdf());

        let make_login = |id: &str, name: &str| {
            let mut lp = LoginPayload::default();
            lp.username = format!("user-{}", id);
            lp.password = "StrongPass!2026".into();
            lp.uris = vec![VaultUriEntry::base_domain("https://example.com")];
            VaultItem::new(id, name, VaultItemKind::Login(lp), now)
        };

        // 1) Attach file to item A, link a passkey to A, then delete A permanently -> attachment GC'd & passkey unlinked
        vault.upsert_item(make_login("item-a", "Item A"), now).unwrap();
        let pk_a = vault
            .enroll_passkey_v2(
                "example.com",
                "Example",
                "alice@example.com",
                "Alice",
                PasskeyAlgorithm::Ed25519,
                Some("item-a".into()),
                now,
            )
            .unwrap();
        vault
            .seal_and_attach_file(
                "item-a",
                "att-a",
                "secret-a.txt",
                "text/plain",
                b"confidential-a",
                now,
            )
            .unwrap();
        assert_eq!(vault.unseal_attachment("att-a").unwrap(), b"confidential-a");
        assert_eq!(vault.v2_payload().unwrap().attachments.len(), 1);

        assert!(vault.delete_item_permanently("item-a", now + 10).unwrap());
        assert!(vault.unseal_attachment("att-a").is_err());
        assert!(vault.v2_payload().unwrap().attachments.is_empty());
        let remaining_pk = vault
            .passkeys()
            .unwrap()
            .iter()
            .find(|p| p.credential_id_hex == pk_a.credential_id_hex)
            .expect("passkey still exists");
        assert_eq!(
            remaining_pk.linked_item_id, None,
            "deleting item permanently must clear stale passkey linked_item_id"
        );

        // 2) Attach file to item B, trash B, expire trash via purge_expired_trash -> attachment purged
        vault.upsert_item(make_login("item-b", "Item B"), now).unwrap();
        vault
            .seal_and_attach_file(
                "item-b",
                "att-b",
                "secret-b.txt",
                "text/plain",
                b"confidential-b",
                now,
            )
            .unwrap();
        assert_eq!(vault.v2_payload().unwrap().attachments.len(), 1);
        assert!(vault.trash_item("item-b", now + 20).unwrap());
        assert_eq!(
            vault
                .purge_expired_trash(now + 20 + TRASH_RETENTION_SECONDS)
                .unwrap(),
            1
        );
        assert!(vault.unseal_attachment("att-b").is_err());
        assert!(vault.v2_payload().unwrap().attachments.is_empty());

        // 3) Attach file to item C, delete via legacy remove_credential -> attachment purged
        vault.upsert_item(make_login("item-c", "Item C"), now).unwrap();
        vault
            .seal_and_attach_file(
                "item-c",
                "att-c",
                "secret-c.txt",
                "text/plain",
                b"confidential-c",
                now,
            )
            .unwrap();
        assert_eq!(vault.v2_payload().unwrap().attachments.len(), 1);
        assert!(vault.remove_credential("item-c").unwrap());
        assert!(vault.unseal_attachment("att-c").is_err());
        assert!(vault.v2_payload().unwrap().attachments.is_empty());

        // 4) Attaching to a nonexistent item returns Err and leaves v2.attachments untouched
        let err = vault.seal_and_attach_file(
            "nonexistent-item",
            "att-orphan",
            "orphan.bin",
            "application/octet-stream",
            b"orphan-bytes",
            now + 30,
        );
        assert!(matches!(err, Err(VaultCryptoError::StreamAttachmentError(_))));
        assert!(vault.v2_payload().unwrap().attachments.is_empty());
        assert!(vault.unseal_attachment("att-orphan").is_err());
    }

    #[test]
    fn test_opt05_vault_domain_index_2000_logins_exact_parity_and_invalidation() {
        let now = 1_760_000_000u64;
        let mut vault = SingularityVault::new(fast_kdf());
        assert!(
            vault.domain_index_cache.get().is_none(),
            "domain_index_cache must start uninitialized"
        );

        let reference_phishing = |vault: &SingularityVault, candidate_uri: &str| {
            let v2 = vault.v2_payload().unwrap();
            let login_uris = v2
                .items
                .iter()
                .filter(|item| !item.is_trashed())
                .flat_map(|item| {
                    if let VaultItemKind::Login(ref l) = item.kind {
                        l.uris.as_slice()
                    } else {
                        &[]
                    }
                })
                .map(|u| u.uri.as_str());
            let passkey_rps = v2
                .passkeys
                .iter()
                .filter(|pk| !pk.is_trashed())
                .map(|pk| pk.rp_id.as_str());
            matcher::assess_phishing_risk_refs(candidate_uri, login_uris.chain(passkey_rps))
        };

        let assert_query_parity = |vault: &SingularityVault, query: &str| {
            let cached_matches = vault.match_for_uri(query).unwrap();
            let ref_matches = match_items_for_uri(vault.items().unwrap(), query);
            let cached_sig: Vec<(&str, &str, UriMatchRule, u16)> = cached_matches
                .iter()
                .map(|m| (m.item.id.as_str(), m.matched_uri.as_str(), m.match_rule, m.score))
                .collect();
            let ref_sig: Vec<(&str, &str, UriMatchRule, u16)> = ref_matches
                .iter()
                .map(|m| (m.item.id.as_str(), m.matched_uri.as_str(), m.match_rule, m.score))
                .collect();
            assert_eq!(
                cached_sig, ref_sig,
                "match_for_uri parity mismatch for query {:?}",
                query
            );

            let cached_phish = vault.assess_uri_phishing(query).unwrap();
            let ref_phish = reference_phishing(vault, query);
            assert_eq!(
                cached_phish, ref_phish,
                "assess_uri_phishing parity mismatch for query {:?}",
                query
            );
        };

        let make_login = |id: &str, name: &str, uris: Vec<VaultUriEntry>, favorite: bool| {
            let mut lp = LoginPayload::default();
            lp.username = format!("user-{}@example.test", id);
            lp.password = format!("Secret#{}!2026", id);
            lp.uris = uris;
            let mut item = VaultItem::new(id, name, VaultItemKind::Login(lp), now);
            item.favorite = favorite;
            item
        };

        // Anchor brand & edge-case logins covering every UriMatchRule, PSL, IP/localhost, Unicode, overflow len
        let special_items = vec![
            make_login(
                "sp-github-base",
                "GitHub Main",
                vec![
                    VaultUriEntry::new("https://github.com", UriMatchRule::BaseDomain),
                    VaultUriEntry::new("https://never.github.com", UriMatchRule::Never),
                ],
                false,
            ),
            make_login(
                "sp-github-exact",
                "GitHub Gist Exact",
                vec![
                    VaultUriEntry::new("https://gist.github.com/login", UriMatchRule::Exact),
                    VaultUriEntry::new("https://portal.github.com/admin", UriMatchRule::StartsWith),
                ],
                true,
            ),
            make_login(
                "sp-github-tie-a",
                "GitHub Tie",
                vec![VaultUriEntry::new("https://github.com", UriMatchRule::BaseDomain)],
                true,
            ),
            make_login(
                "sp-github-tie-b",
                "github tie",
                vec![VaultUriEntry::new("https://github.com", UriMatchRule::BaseDomain)],
                true,
            ),
            make_login(
                "sp-paypal",
                "PayPal Primary",
                vec![
                    VaultUriEntry::new("https://www.paypal.com/signin", UriMatchRule::BaseDomain),
                    VaultUriEntry::new("https://never.paypal.com/x", UriMatchRule::Never),
                ],
                true,
            ),
            make_login(
                "sp-apple",
                "Apple ID",
                vec![VaultUriEntry::new("https://apple.com", UriMatchRule::BaseDomain)],
                false,
            ),
            make_login(
                "sp-modern",
                "Modern Portal",
                vec![VaultUriEntry::new("https://modern.com", UriMatchRule::BaseDomain)],
                false,
            ),
            make_login(
                "sp-host-port",
                "Host Port Service",
                vec![
                    VaultUriEntry::new("https://app.hostonly.example:8443", UriMatchRule::Host),
                    VaultUriEntry::new("http://127.0.0.1:8080/admin", UriMatchRule::StartsWith),
                    VaultUriEntry::new("https://[::1]:8443/app", UriMatchRule::Exact),
                    VaultUriEntry::new("http://localhost:3000", UriMatchRule::Host),
                ],
                false,
            ),
            make_login(
                "sp-glob",
                "Corp Internal Glob",
                vec![
                    VaultUriEntry::new(
                        "https://*.corp-internal.example/panel/*",
                        UriMatchRule::GlobRegex,
                    ),
                    VaultUriEntry::new("https://github.com", UriMatchRule::BaseDomain),
                ],
                false,
            ),
            make_login(
                "sp-regex",
                "Edge Regex",
                vec![VaultUriEntry::new(
                    r"^https://(eu|us)\.edge\.example\.net/v[0-9]+/auth$",
                    UriMatchRule::GlobRegex,
                )],
                false,
            ),
            make_login(
                "sp-unicode-short",
                "Unicode & Short",
                vec![
                    VaultUriEntry::new("https://münchen.de/login", UriMatchRule::BaseDomain),
                    VaultUriEntry::new("https://io.dev", UriMatchRule::BaseDomain),
                    VaultUriEntry::new("https://four.net", UriMatchRule::BaseDomain),
                    VaultUriEntry::new("ftp://files.github.com/pub", UriMatchRule::BaseDomain),
                ],
                false,
            ),
            make_login(
                "sp-overflow-len",
                "Very Long Domain",
                vec![VaultUriEntry::new(
                    "https://abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz012345.example",
                    UriMatchRule::BaseDomain,
                )],
                false,
            ),
            make_login(
                "sp-trashed",
                "Trashed Login",
                vec![
                    VaultUriEntry::new("https://trashed-only.example/login", UriMatchRule::BaseDomain),
                    VaultUriEntry::new("https://github.com/trashed", UriMatchRule::Exact),
                ],
                true,
            ),
        ];

        for item in special_items {
            vault.upsert_item(item, now).unwrap();
        }
        assert!(vault.trash_item("sp-trashed", now + 1).unwrap());

        // Populate remaining logins up to 2,000 total Login items across diverse rules, TLDs, PSLs
        let bulk_count = 2_000usize - vault.items().unwrap().len();
        for i in 0..bulk_count {
            let (uri, rule) = match i % 7 {
                0 => (
                    format!("https://service{:04}.example.com/login", i),
                    UriMatchRule::BaseDomain,
                ),
                1 => (
                    format!("https://app.tenant{:04}.co.uk/auth", i),
                    UriMatchRule::BaseDomain,
                ),
                2 => (
                    format!("https://team{:04}.github.io/portal", i),
                    UriMatchRule::Host,
                ),
                3 => (
                    format!("https://vault{:04}.org/account/login", i),
                    UriMatchRule::StartsWith,
                ),
                4 => (
                    format!("https://exact{:04}.net/signin", i),
                    UriMatchRule::Exact,
                ),
                5 => (
                    format!("https://bucket{:04}.s3.amazonaws.com/console", i),
                    UriMatchRule::BaseDomain,
                ),
                _ => (
                    format!("https://never{:04}.invalid/login", i),
                    UriMatchRule::Never,
                ),
            };
            let fav = i % 13 == 0;
            vault
                .upsert_item(
                    make_login(
                        &format!("bulk-{:04}", i),
                        &format!("Bulk Service {:04}", i),
                        vec![VaultUriEntry::new(uri, rule)],
                        fav,
                    ),
                    now + 2,
                )
                .unwrap();
        }
        assert_eq!(vault.items().unwrap().len(), 2_000);

        // Add passkeys (including a trashed passkey)
        vault
            .enroll_passkey_v2(
                "passkey-only.io",
                "Passkey Only",
                "alice@passkey-only.io",
                "Alice",
                PasskeyAlgorithm::Ed25519,
                None,
                now + 3,
            )
            .unwrap();
        vault
            .enroll_passkey_v2(
                "webauthn-bank.com",
                "WebAuthn Bank",
                "alice@webauthn-bank.com",
                "Alice",
                PasskeyAlgorithm::Ed25519,
                None,
                now + 3,
            )
            .unwrap();
        vault
            .enroll_passkey_v2(
                "github.com",
                "GitHub",
                "alice@github.com",
                "Alice",
                PasskeyAlgorithm::Ed25519,
                Some("sp-github-base".into()),
                now + 3,
            )
            .unwrap();
        let trashed_pk = vault
            .enroll_passkey_v2(
                "trashed-pk.org",
                "Trashed PK",
                "alice@trashed-pk.org",
                "Alice",
                PasskeyAlgorithm::Ed25519,
                None,
                now + 3,
            )
            .unwrap();
        assert!(vault
            .signal_unknown_credential("trashed-pk.org", &trashed_pk.credential_id_hex, now + 4)
            .unwrap());

        // Cache must still be lazy (not built during 2,000 mutations!)
        assert!(
            vault.domain_index_cache.get().is_none(),
            "mutations must never eagerly populate domain_index_cache"
        );

        let queries = [
            "https://github.com/login",
            "https://gist.github.com/login",
            "https://gist.github.com/login/",
            "https://portal.github.com/admin/users",
            "https://portal.github.com/admin-evil",
            "https://sub.github.com/org",
            "http://github.com/login",
            "https://www.paypal.com/signin",
            "https://paypal.cm/login",
            "https://github.evil/login",
            "https://github.superlongspoofedtld/login",
            "https://githab.com/login",
            "https://githbu.com/login",
            "https://githubcom/login",
            "https://xn--pple-43d.com/signin",
            "https://paypa1.com/login",
            "https://rn0dern.com/login",
            "https://app.hostonly.example:8443/dashboard",
            "https://app.hostonly.example:9443/dashboard",
            "http://127.0.0.1:8080/admin/panel",
            "https://[::1]:8443/app",
            "http://localhost:3000/dev",
            "https://eu.corp-internal.example/panel/dash",
            "https://us.edge.example.net/v42/auth",
            "https://deep.sub.tenant0001.co.uk/home",
            "https://team0002.github.io/portal",
            "https://vault0003.org/account/login/step2",
            "https://exact0004.net/signin",
            "https://bucket0005.s3.amazonaws.com/console",
            "https://never0006.invalid/login",
            "https://xn--mnchen-3ya.de/login",
            "https://xn--mnchen-3ya.org/login",
            "https://four.org/login",
            "https://foux.net/login",
            "https://passkey-only.io/login",
            "https://passkey-on1y.io/login",
            "https://passkey-only.evil/login",
            "https://webauthn-bamk.com/login",
            "https://trashed-only.example/login",
            "https://trashed-pk.evil/login",
            "https://abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01234X.example/login",
            "https://completely-unknown-domain-99999.org/login",
            "ftp://files.github.com/pub",
            "not-a-valid-uri",
            "",
        ];

        for query in queries {
            assert_query_parity(&vault, query);
        }
        assert!(
            vault.domain_index_cache.get().is_some(),
            "queries must populate OnceLock<VaultDomainIndex>"
        );

        // Explicit Wave A BUG-04 TLD spoofing verification via cached VaultDomainIndex
        assert!(vault.assess_uri_phishing("https://paypal.cm/login").unwrap().is_suspicious);
        assert!(vault.assess_uri_phishing("https://github.evil/login").unwrap().is_suspicious);

        // Mutation 1: upsert_item invalidates cache immediately and updates results
        vault
            .upsert_item(
                make_login(
                    "mut-fresh",
                    "Fresh Added",
                    vec![VaultUriEntry::new(
                        "https://fresh-added.dev/login",
                        UriMatchRule::Exact,
                    )],
                    true,
                ),
                now + 10,
            )
            .unwrap();
        assert!(vault.domain_index_cache.get().is_none());
        assert_eq!(
            vault.match_for_uri("https://fresh-added.dev/login").unwrap().len(),
            1
        );
        assert_query_parity(&vault, "https://fresh-added.dev/login");
        assert_query_parity(&vault, "https://fresh-added.evil/login");
        assert!(vault
            .assess_uri_phishing("https://fresh-added.evil/login")
            .unwrap()
            .is_suspicious);

        // Mutation 2: trash_item invalidates cache immediately
        assert!(vault.trash_item("mut-fresh", now + 20).unwrap());
        assert!(vault.domain_index_cache.get().is_none());
        assert!(vault
            .match_for_uri("https://fresh-added.dev/login")
            .unwrap()
            .is_empty());
        assert_query_parity(&vault, "https://fresh-added.dev/login");
        assert_query_parity(&vault, "https://fresh-added.evil/login");
        assert!(!vault
            .assess_uri_phishing("https://fresh-added.evil/login")
            .unwrap()
            .is_suspicious);

        // Mutation 3: restore_item invalidates cache immediately
        assert!(vault.restore_item("mut-fresh", now + 30).unwrap());
        assert!(vault.domain_index_cache.get().is_none());
        assert_eq!(
            vault.match_for_uri("https://fresh-added.dev/login").unwrap().len(),
            1
        );
        assert_query_parity(&vault, "https://fresh-added.dev/login");
        assert_query_parity(&vault, "https://fresh-added.evil/login");

        // Mutation 4: enroll_passkey_v2 invalidates cache immediately
        let fresh_pk = vault
            .enroll_passkey_v2(
                "new-passkey-rp.dev",
                "New Passkey RP",
                "alice@new-passkey-rp.dev",
                "Alice",
                PasskeyAlgorithm::Ed25519,
                None,
                now + 40,
            )
            .unwrap();
        assert!(vault.domain_index_cache.get().is_none());
        assert_query_parity(&vault, "https://new-passkey-rp.evil/login");
        assert!(vault
            .assess_uri_phishing("https://new-passkey-rp.evil/login")
            .unwrap()
            .is_suspicious);

        // Mutation 5: signal_unknown_credential (trash passkey) invalidates cache immediately
        assert!(vault
            .signal_unknown_credential(
                "new-passkey-rp.dev",
                &fresh_pk.credential_id_hex,
                now + 50
            )
            .unwrap());
        assert!(vault.domain_index_cache.get().is_none());
        assert_query_parity(&vault, "https://new-passkey-rp.evil/login");
        assert!(!vault
            .assess_uri_phishing("https://new-passkey-rp.evil/login")
            .unwrap()
            .is_suspicious);

        // Mutation 6: delete_item_permanently invalidates cache immediately
        assert!(vault.delete_item_permanently("mut-fresh", now + 60).unwrap());
        assert!(vault.domain_index_cache.get().is_none());
        assert_query_parity(&vault, "https://fresh-added.dev/login");
        assert_query_parity(&vault, "https://fresh-added.evil/login");

        // Lock drops domain_index_cache completely (zero residual metadata after lock)
        assert!(vault.domain_index_cache.get().is_some());
        vault.lock();
        assert!(vault.is_locked());
        assert!(
            vault.domain_index_cache.get().is_none(),
            "lock() must immediately drop domain_index_cache"
        );
        assert!(vault.match_for_uri("https://github.com/login").is_err());
        assert!(vault.assess_uri_phishing("https://github.com/login").is_err());
        assert!(vault.domain_index_cache.get().is_none());
    }

    #[test]
    fn test_reauth_token_revoked_on_vault_unlock_and_upsert_gcs_removed_attachment() {
        let now = 1_760_000_000u64;
        let mut vault = SingularityVault::new(fast_kdf());
        let mut lp = LoginPayload::default();
        lp.username = "alice".into();
        lp.password = "StrongPass!2026".into();
        vault
            .upsert_item(
                VaultItem::new("item-att", "Docs", VaultItemKind::Login(lp.clone()), now),
                now,
            )
            .unwrap();
        vault
            .seal_and_attach_file(
                "item-att",
                "att-1",
                "key.txt",
                "text/plain",
                b"secret-file-data",
                now,
            )
            .unwrap();
        assert_eq!(vault.v2_payload().unwrap().attachments.len(), 1);

        // Upserting item-att without att-1 in attachment_ids must GC the orphaned attachment
        let updated_item = VaultItem::new("item-att", "Docs", VaultItemKind::Login(lp), now + 5);
        assert!(updated_item.attachment_ids.is_empty());
        vault.upsert_item(updated_item, now + 5).unwrap();
        assert!(vault.v2_payload().unwrap().attachments.is_empty());
        assert!(vault.unseal_attachment("att-1").is_err());

        // Step-up reauth token issued on an open vault must be revoked when unlocking another vault
        let v1_export = vault.export_encrypted_vault(b"v1-master-pw").unwrap();
        vault.setup_master_password_slot(b"v2-master-pw", now + 10).unwrap();
        let v2_env = vault.seal_v2_envelope(now + 10).unwrap();

        let tok_before_v2 = vault.issue_reauth_token(now + 20);
        assert!(vault.verify_reauth_token(&tok_before_v2, now + 25));
        vault
            .unlock_v2_envelope_with_master_password(&v2_env, b"v2-master-pw")
            .unwrap();
        assert!(
            !vault.verify_reauth_token(&tok_before_v2, now + 25),
            "Reauth token must be revoked upon unlocking a V2 vault"
        );

        let tok_before_v1 = vault.issue_reauth_token(now + 30);
        assert!(vault.verify_reauth_token(&tok_before_v1, now + 35));
        vault
            .import_and_unlock_vault(&v1_export, b"v1-master-pw")
            .unwrap();
        assert!(
            !vault.verify_reauth_token(&tok_before_v1, now + 35),
            "Reauth token must be revoked upon unlocking a V1 vault"
        );
    }

    #[test]
    fn test_reset_revokes_reauth_self_parent_folder_cleared_and_empty_attachment_id_rejected() {
        let now = 1_760_000_000u64;
        let mut vault = SingularityVault::new(fast_kdf());

        let tok = vault.issue_reauth_token(now);
        assert!(vault.verify_reauth_token(&tok, now + 1));
        vault.reset_unlocked_empty();
        assert!(!vault.verify_reauth_token(&tok, now + 1));

        // Self-parent folder loop must be sanitized to None
        vault
            .upsert_folder(
                VaultFolder {
                    id: "f-loop".into(),
                    name: "Loop".into(),
                    parent_id: Some("f-loop".into()),
                    icon: None,
                    color: None,
                    revision: 1,
                    updated_at_unix: now,
                },
                now,
            )
            .unwrap();
        assert_eq!(vault.folders().unwrap()[0].parent_id, None);

        // Empty attachment_id must be rejected cleanly
        vault
            .upsert_item(
                VaultItem::new(
                    "it-1",
                    "Note",
                    VaultItemKind::SecureNote(SecureNotePayload::default()),
                    now,
                ),
                now,
            )
            .unwrap();
        assert!(matches!(
            vault.seal_and_attach_file("it-1", "   ", "a.txt", "text/plain", b"hi", now),
            Err(VaultCryptoError::StreamAttachmentError(_))
        ));
    }
}
