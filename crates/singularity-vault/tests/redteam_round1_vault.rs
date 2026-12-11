//! Red-Team Round 1 Proof Tests for `singularity-vault` (RT10 & RT11).
//!
//! Every test exercises real, unmocked public APIs of `singularity_vault` to prove
//! verified security, data-integrity, and correctness defects.

use singularity_vault::cxf::{CxfBasicAuthCredential, CxfPasskeyCredential, CxfVersion};
use singularity_vault::generator::MIN_PASSWORD_LENGTH;
use singularity_vault::{
    detect_import_format, export_to_plain_json, generate_password, generate_vault_health_report,
    import_cxf_to_vault_parts, match_items_for_uri, matches_uri_rule, parse_otpauth_uri,
    parse_uri_components, preview_import, seal_attachment_chunks, signal_unknown_credential,
    unseal_attachment_chunks, ApiSecretPayload, Argon2idConfig, ConflictResolution, CxfAccount,
    CxfCollection, CxfCredential, CxfExportDocument, CxfItem, DataEncryptionKey, GeneratorError,
    HealthIssueCategory, IdentityPayload, ImportFormat, LoginPayload, OfflineBreachBloomFilter,
    OtpKind, PasskeyAlgorithm, PasswordGeneratorConfig, SingularityVault, StoredPasskeyCredential,
    TotpAlgorithm, UriMatchRule, VaultCredentialEntry, VaultCryptoError, VaultFolder, VaultItem,
    VaultItemKind, VaultPlaintextPayload, VaultPlaintextPayloadV2, VaultUriEntry,
};
use std::collections::{HashMap, HashSet};

fn fast_kdf() -> Argon2idConfig {
    Argon2idConfig {
        memory_kib: 4096,
        iterations: 1,
        parallelism: 1,
    }
}

fn assert_folders_acyclic(folders: &[VaultFolder]) {
    let parent_by_id: HashMap<&str, Option<&str>> = folders
        .iter()
        .map(|f| (f.id.as_str(), f.parent_id.as_deref()))
        .collect();
    for folder in folders {
        let mut visited: HashSet<&str> = HashSet::new();
        let mut cursor = Some(folder.id.as_str());
        while let Some(id) = cursor {
            assert!(
                visited.insert(id),
                "Folder hierarchy contains a cycle involving folder '{}': {:?}",
                id,
                folders
            );
            cursor = parent_by_id.get(id).copied().flatten();
        }
    }
}

/// VAULT-01 & VAULT-02: Quantified regex groups `(group)*` / `(group)+` must not leak the
/// quantifier onto the last atom inside the group, and nested groups `(...(...))` must not
/// fall through to literal-character matching causing autofill leaks.
#[test]
fn rt_b_r1_regex_quantified_group_and_nested_group_no_autofill_leak() {
    // VAULT-01: `(corp\.)*` must never degrade into `corp\.*` matching attacker domain `corpbank.com`
    assert!(
        !matches_uri_rule(
            r"^https://(corp\.)*bank\.com$",
            UriMatchRule::GlobRegex,
            "https://corpbank.com",
        ),
        "Quantified group (corp\\.)* must not match attacker domain https://corpbank.com"
    );
    assert!(
        !matches_uri_rule(
            r"^https://(login|auth)*\.example\.com$",
            UriMatchRule::GlobRegex,
            "https://logi.example.com",
        ),
        "Quantified group (login|auth)* must not allow truncating last character to match logi.example.com"
    );
    assert!(
        !matches_uri_rule(
            r"^https://(corp\.)+bank\.com$",
            UriMatchRule::GlobRegex,
            "https://corp..bank.com",
        ),
        "Quantified group (corp\\.)+ must not attach '+' only to '\\.' and match https://corp..bank.com"
    );

    // End-to-end autofill check via match_items_for_uri
    let mut login = LoginPayload::default();
    login.username = "alice".into();
    login.password = "SuperStrong#Pass2026!".into();
    login.uris = vec![VaultUriEntry::new(
        r"^https://(corp\.)*bank\.com$",
        UriMatchRule::GlobRegex,
    )];
    let item = VaultItem::new("bank-1", "Bank", VaultItemKind::Login(login), 1_750_000_000);
    let items = [item];
    let leaked = match_items_for_uri(&items, "https://corpbank.com");
    assert!(
        leaked.is_empty(),
        "Autofill must never match attacker domain https://corpbank.com via quantified group"
    );

    // VAULT-02: Nested groups must not fall through to literal matching of `(`, `|`, `)`
    assert!(
        !matches_uri_rule(
            r"^https://example\.com/(v1|(v2))$",
            UriMatchRule::GlobRegex,
            "https://example.com/(v1|(v2))",
        ),
        "Nested regex group must not match literal parentheses and pipe characters"
    );
    assert!(
        !matches_uri_rule(
            r"((login|auth)\.bank\.com)",
            UriMatchRule::GlobRegex,
            "https://evil.example/?q=((login|auth).bank.com)",
        ),
        "Nested regex group must not leak autofill onto evil.example via literal group syntax in query"
    );
}

/// VAULT-03: IPv6 glob patterns like `https://[::1]:8443/*` must not be misclassified as regex
/// character classes merely because they contain `[...]`.
#[test]
fn rt_b_r1_ipv6_glob_not_misclassified_as_regex() {
    let loopback_glob = "https://[::1]:8443/*";
    assert!(
        matches_uri_rule(
            loopback_glob,
            UriMatchRule::GlobRegex,
            "https://[::1]:8443/admin/login",
        ),
        "IPv6 glob pattern must match its legitimate IPv6 target URL"
    );
    assert!(
        !matches_uri_rule(
            loopback_glob,
            UriMatchRule::GlobRegex,
            "https://evil.example/?x=https://1:8443",
        ),
        "IPv6 glob pattern must not treat [::1] as a regex character class leaking to evil.example"
    );

    let v6_glob = "https://[2001:db8::1]/*";
    assert!(
        matches_uri_rule(
            v6_glob,
            UriMatchRule::GlobRegex,
            "https://[2001:db8::1]/settings",
        ),
        "RFC 3986 IPv6 glob pattern must match its target URL"
    );
    assert!(
        !matches_uri_rule(
            v6_glob,
            UriMatchRule::GlobRegex,
            "https://evil.example/?x=https://2",
        ),
        "RFC 3986 IPv6 glob pattern must not match arbitrary single-char host substrings"
    );

    // End-to-end autofill check
    let mut login = LoginPayload::default();
    login.username = "admin".into();
    login.password = "LocalAdmin#2026!".into();
    login.uris = vec![VaultUriEntry::new(loopback_glob, UriMatchRule::GlobRegex)];
    let item = VaultItem::new("v6-1", "Local Router", VaultItemKind::Login(login), 1_750_000_000);
    let items = [item];

    assert_eq!(
        match_items_for_uri(&items, "https://[::1]:8443/admin/login").len(),
        1,
        "Autofill must match legitimate IPv6 target"
    );
    assert!(
        match_items_for_uri(&items, "https://evil.example/?x=https://1:8443").is_empty(),
        "Autofill must never leak IPv6 glob credential to unrelated domain"
    );
}

/// VAULT-04: Both V1 `SingularityVault::enroll_passkey` and CXF passkey import must enforce
/// strict W3C WebAuthn `validate_rp_id` (rejecting public suffixes, URLs, raw IPs, wildcards).
#[test]
fn rt_b_r1_v1_enroll_passkey_and_cxf_validate_rp_id() {
    let now = 1_750_000_000u64;
    let invalid_rp_ids = [
        "com",
        "co.uk",
        "https://github.com",
        "127.0.0.1",
        "[::1]",
        "*.github.com",
        "",
    ];

    // 1. V1 SingularityVault::enroll_passkey must reject invalid rp_ids
    let mut vault = SingularityVault::new(fast_kdf());
    for bad_rp in invalid_rp_ids {
        assert!(
            vault.enroll_passkey(bad_rp, "alice").is_err(),
            "V1 enroll_passkey must reject invalid WebAuthn rp_id '{}'",
            bad_rp
        );
    }
    assert!(
        vault.passkeys().unwrap().is_empty(),
        "Rejected V1 passkey enrollments must not be persisted in the vault"
    );

    // 2. CXF import must reject/skip passkeys with invalid rp_ids while keeping valid ones
    let valid_pk = StoredPasskeyCredential::enroll_new_with_metadata(
        "github.com",
        "GitHub",
        "alice",
        "Alice",
        PasskeyAlgorithm::Ed25519,
        None,
        now,
    )
    .expect("valid passkey");

    let mut cxf_creds: Vec<CxfCredential> = vec![CxfCredential::BasicAuth(
        CxfBasicAuthCredential {
            user_name: "alice".into(),
            password: "StrongPassword#2026!".into(),
            urls: vec!["https://github.com".into()],
        },
    )];
    for (idx, bad_rp) in invalid_rp_ids.iter().enumerate() {
        cxf_creds.push(CxfCredential::Passkey(CxfPasskeyCredential {
            credential_id: format!("{:032x}", idx + 1),
            rp_id: (*bad_rp).to_string(),
            user_name: "alice".into(),
            user_display_name: "Alice".into(),
            user_handle: "00112233445566778899aabbccddeeff".into(),
            key: valid_pk.secret_seed_hex.clone(),
            public_key: Some(valid_pk.public_key_hex.clone()),
            algorithm: PasskeyAlgorithm::Ed25519.cose_alg_id(),
            sign_count: 0,
        }));
    }
    cxf_creds.push(CxfCredential::Passkey(CxfPasskeyCredential {
        credential_id: valid_pk.credential_id_hex.clone(),
        rp_id: "GitHub.COM".into(),
        user_name: "alice".into(),
        user_display_name: "Alice".into(),
        user_handle: valid_pk.user_handle_hex.clone(),
        key: valid_pk.secret_seed_hex.clone(),
        public_key: Some(valid_pk.public_key_hex.clone()),
        algorithm: PasskeyAlgorithm::Ed25519.cose_alg_id(),
        sign_count: 0,
    }));

    let doc = CxfExportDocument {
        version: CxfVersion::default(),
        exporter: "Test".into(),
        timestamp: now,
        accounts: vec![CxfAccount {
            id: "acc-1".into(),
            user_name: "alice@example.com".into(),
            email: "alice@example.com".into(),
            full_name: None,
            collections: Vec::new(),
            items: vec![CxfItem {
                id: "item-gh".into(),
                creation_at: Some(now),
                modified_at: Some(now),
                title: "GitHub".into(),
                subtitle: None,
                favorite: Some(false),
                scope: None,
                credentials: cxf_creds,
                tags: Vec::new(),
            }],
        }],
    };

    let (items, _folders, passkeys) = import_cxf_to_vault_parts(&doc, now);
    assert_eq!(
        passkeys.len(),
        1,
        "CXF import must drop all passkeys with invalid rp_id and keep only the valid one; got {:?}",
        passkeys
    );
    assert_eq!(passkeys[0].credential_id_hex, valid_pk.credential_id_hex);
    assert_eq!(passkeys[0].rp_id, "github.com");

    if let VaultItemKind::Login(ref login) = items[0].kind {
        assert_eq!(
            login.passkey_ids,
            vec![valid_pk.credential_id_hex.clone()],
            "Login item passkey_ids must not retain dropped invalid-rp_id credentials"
        );
    } else {
        panic!("Expected Login item from CXF import");
    }

    // Also verify high-level SingularityVault::import_cxf
    vault
        .import_cxf(&doc, ConflictResolution::Overwrite, now)
        .expect("import_cxf");
    assert_eq!(vault.passkeys().unwrap().len(), 1);
    assert_eq!(vault.passkeys().unwrap()[0].rp_id, "github.com");
}

/// VAULT-05: Two-node (and multi-node) folder parent cycles must be prevented in both
/// CXF collection import and `SingularityVault::upsert_folder`.
#[test]
fn rt_b_r1_two_node_folder_cycle_prevented_in_cxf_and_upsert() {
    let now = 1_750_000_000u64;

    // 1. CXF 2-node collection cycle: col-a <-> col-b
    let cyclic_doc = CxfExportDocument {
        version: CxfVersion::default(),
        exporter: "Test".into(),
        timestamp: now,
        accounts: vec![CxfAccount {
            id: "acc-1".into(),
            user_name: "alice@example.com".into(),
            email: "alice@example.com".into(),
            full_name: None,
            collections: vec![
                CxfCollection {
                    id: "col-a".into(),
                    title: "Folder A".into(),
                    sub_collections: vec!["col-b".into()],
                    items: Vec::new(),
                },
                CxfCollection {
                    id: "col-b".into(),
                    title: "Folder B".into(),
                    sub_collections: vec!["col-a".into()],
                    items: Vec::new(),
                },
            ],
            items: Vec::new(),
        }],
    };

    let (_items, cxf_folders, _passkeys) = import_cxf_to_vault_parts(&cyclic_doc, now);
    assert_folders_acyclic(&cxf_folders);

    let mut cxf_vault = SingularityVault::new(fast_kdf());
    let _ = cxf_vault.import_cxf(&cyclic_doc, ConflictResolution::Overwrite, now);
    assert_folders_acyclic(cxf_vault.folders().unwrap());

    // 2. SingularityVault::upsert_folder 2-node cycle: f-a -> f-b -> f-a
    let mut vault = SingularityVault::new(fast_kdf());
    vault
        .upsert_folder(
            VaultFolder {
                id: "f-a".into(),
                name: "Alpha".into(),
                parent_id: None,
                icon: None,
                color: None,
                revision: 1,
                updated_at_unix: now,
            },
            now,
        )
        .unwrap();
    vault
        .upsert_folder(
            VaultFolder {
                id: "f-b".into(),
                name: "Beta".into(),
                parent_id: Some("f-a".into()),
                icon: None,
                color: None,
                revision: 1,
                updated_at_unix: now,
            },
            now,
        )
        .unwrap();

    // Attempt to close a 2-node cycle by setting f-a's parent to f-b
    let _ = vault.upsert_folder(
        VaultFolder {
            id: "f-a".into(),
            name: "Alpha".into(),
            parent_id: Some("f-b".into()),
            icon: None,
            color: None,
            revision: 2,
            updated_at_unix: now + 1,
        },
        now + 1,
    );
    assert_folders_acyclic(vault.folders().unwrap());

    // Also ensure a 3-node cycle f-a -> f-b -> f-c -> f-a cannot be formed
    vault
        .upsert_folder(
            VaultFolder {
                id: "f-c".into(),
                name: "Gamma".into(),
                parent_id: Some("f-b".into()),
                icon: None,
                color: None,
                revision: 1,
                updated_at_unix: now + 2,
            },
            now + 2,
        )
        .unwrap();
    let _ = vault.upsert_folder(
        VaultFolder {
            id: "f-a".into(),
            name: "Alpha".into(),
            parent_id: Some("f-c".into()),
            icon: None,
            color: None,
            revision: 3,
            updated_at_unix: now + 3,
        },
        now + 3,
    );
    assert_folders_acyclic(vault.folders().unwrap());
}

/// VAULT-06: `SingularityVault::seal_and_attach_file` must reject attaching an `attachment_id`
/// already owned by a different vault item so cross-item collisions cannot silently overwrite data.
#[test]
fn rt_b_r1_cross_item_attachment_id_collision_rejected() {
    let now = 1_750_000_000u64;
    let mut vault = SingularityVault::new(fast_kdf());

    let item_a = VaultItem::new(
        "item-a",
        "Account A",
        VaultItemKind::Login(LoginPayload::default()),
        now,
    );
    let item_b = VaultItem::new(
        "item-b",
        "Account B",
        VaultItemKind::Login(LoginPayload::default()),
        now,
    );
    vault.upsert_item(item_a, now).unwrap();
    vault.upsert_item(item_b, now).unwrap();

    let payload_a = b"item-A-recovery-codes-do-not-overwrite";
    let payload_b = b"item-B-colliding-attachment-payload";

    vault
        .seal_and_attach_file(
            "item-a",
            "att-shared-id",
            "codes-a.txt",
            "text/plain",
            payload_a,
            now,
        )
        .expect("initial attach to item-a must succeed");

    let collision_res = vault.seal_and_attach_file(
        "item-b",
        "att-shared-id",
        "codes-b.txt",
        "text/plain",
        payload_b,
        now + 1,
    );
    assert!(
        matches!(collision_res, Err(VaultCryptoError::StreamAttachmentError(_))),
        "Attaching an existing attachment_id to a different item must fail with StreamAttachmentError, got {:?}",
        collision_res
    );

    // Item A's attachment bytes must remain completely untouched, and Item B must not reference it
    assert_eq!(
        vault.unseal_attachment("att-shared-id").unwrap(),
        payload_a,
        "Item A's attachment payload must not be overwritten by a cross-item collision"
    );
    let stored_b = vault.get_item("item-b").unwrap().unwrap();
    assert!(
        !stored_b.attachment_ids.iter().any(|id| id == "att-shared-id"),
        "Item B must not link to Item A's attachment_id after rejected collision"
    );
}

/// VAULT-07: Legacy V1 Singularity plaintext JSON (`{"credentials": [...], "passkeys": [...]}`)
/// must be auto-detected as `ImportFormat::SingularityJson` by `detect_import_format` and `preview_import`.
#[test]
fn rt_b_r1_v1_singularity_plaintext_json_auto_detected() {
    let now = 1_750_000_000u64;
    let v1_payload = VaultPlaintextPayload {
        credentials: vec![VaultCredentialEntry {
            id: "v1-cred-1".into(),
            origin_url: "https://example.org/login".into(),
            username: "alice@example.org".into(),
            password_secret: "LegacyV1#Secret2026!".into(),
            totp_secret_base32: Some("JBSWY3DPEHPK3PXP".into()),
            totp_algorithm: TotpAlgorithm::Sha1,
            totp_digits: 6,
            totp_period_sec: 30,
            notes: "Migrated from V1".into(),
        }],
        passkeys: vec![StoredPasskeyCredential::enroll_new("example.org", "Alice").expect("enroll")],
    };

    let v1_json = serde_json::to_string_pretty(&v1_payload).expect("serialize V1 payload");

    let detected = detect_import_format(&v1_json);
    assert_eq!(
        detected.ok(),
        Some(ImportFormat::SingularityJson),
        "V1 Singularity plaintext JSON must auto-detect as ImportFormat::SingularityJson"
    );

    let preview = preview_import(&[], &v1_json, None, now)
        .expect("preview_import with format_override=None must import V1 Singularity JSON");
    assert_eq!(preview.format, ImportFormat::SingularityJson);
    assert_eq!(preview.new_items.len(), 1);
    assert_eq!(preview.passkeys.len(), 1);
    if let VaultItemKind::Login(ref login) = preview.new_items[0].kind {
        assert_eq!(login.username, "alice@example.org");
        assert_eq!(login.password, "LegacyV1#Secret2026!");
    } else {
        panic!("Expected Login item from V1 Singularity JSON");
    }
}

/// VAULT-08: Duplicate CSV header names (e.g., a secondary empty or custom `password` column)
/// must preserve the first/primary column rather than silently overwriting it with the last column.
#[test]
fn rt_b_r1_duplicate_csv_header_preserves_primary_password() {
    let now = 1_750_000_000u64;

    let csv_with_empty_dup = concat!(
        "name,url,username,password,note,password\n",
        "GitHub,https://github.com,alice,PrimaryRealSecret!2026,work,\n",
    );
    let preview_empty = preview_import(&[], csv_with_empty_dup, None, now)
        .expect("preview CSV with duplicate password header");
    assert_eq!(preview_empty.new_items.len(), 1);
    if let VaultItemKind::Login(ref login) = preview_empty.new_items[0].kind {
        assert_eq!(
            login.password, "PrimaryRealSecret!2026",
            "Duplicate trailing empty 'password' header must not wipe the primary password"
        );
    } else {
        panic!("Expected Login item");
    }

    let csv_with_shadow_dup = concat!(
        "name,url,username,password,password\n",
        "GitLab,https://gitlab.com,bob,PrimaryGitLab#Secret99,ShadowSecondaryValue\n",
    );
    let preview_shadow = preview_import(&[], csv_with_shadow_dup, None, now)
        .expect("preview CSV with duplicate non-empty password header");
    assert_eq!(preview_shadow.new_items.len(), 1);
    if let VaultItemKind::Login(ref login) = preview_shadow.new_items[0].kind {
        assert_eq!(
            login.password, "PrimaryGitLab#Secret99",
            "Duplicate trailing 'password' header must not overwrite the primary password"
        );
    } else {
        panic!("Expected Login item");
    }
}

/// VAULT-09: `generate_password` must reject `html_maxlength < MIN_PASSWORD_LENGTH` instead of
/// silently clamping the generated password below the 8-character security floor.
#[test]
fn rt_b_r1_html_maxlength_below_min_password_length_rejected() {
    for too_small in [1usize, 4, MIN_PASSWORD_LENGTH - 1] {
        let cfg = PasswordGeneratorConfig {
            length: 20,
            min_uppercase: 0,
            min_lowercase: 0,
            min_digits: 0,
            min_symbols: 0,
            html_maxlength: Some(too_small),
            ..Default::default()
        };
        let res = generate_password(&cfg);
        assert!(
            matches!(res, Err(GeneratorError::InvalidLength(len)) if len == too_small),
            "html_maxlength={} (< MIN_PASSWORD_LENGTH={}) must return Err(InvalidLength), got {:?}",
            too_small,
            MIN_PASSWORD_LENGTH,
            res
        );
    }

    // Boundary check: html_maxlength == MIN_PASSWORD_LENGTH (8) must still succeed
    let at_min = PasswordGeneratorConfig {
        length: 20,
        html_maxlength: Some(MIN_PASSWORD_LENGTH),
        ..Default::default()
    };
    let ok_pw = generate_password(&at_min).expect("html_maxlength == MIN_PASSWORD_LENGTH must work");
    assert_eq!(ok_pw.value.chars().count(), MIN_PASSWORD_LENGTH);
}

/// VAULT-10: `parse_uri_components` must reject multiple trailing dots (`github.com..`) and
/// spaces inside the URI authority (`https:// github.com/login`, `https://github.com /login`).
#[test]
fn rt_b_r1_parse_uri_rejects_multi_trailing_dots_and_spaces() {
    // Single DNS root trailing dot remains valid
    let valid_fqdn = parse_uri_components("https://github.com./login");
    assert_eq!(
        valid_fqdn.as_ref().map(|p| p.host.as_str()),
        Some("github.com"),
        "Single trailing DNS root dot should normalize to github.com"
    );

    // Multi-trailing dots must be rejected
    for malformed_dots in [
        "https://github.com../login",
        "https://github.com.../login",
        "github.com..",
        "github.com...",
    ] {
        assert!(
            parse_uri_components(malformed_dots).is_none(),
            "parse_uri_components must reject multiple trailing dots in '{}'",
            malformed_dots
        );
        assert!(
            !matches_uri_rule("https://github.com", UriMatchRule::BaseDomain, malformed_dots),
            "matches_uri_rule must not match malformed multi-dot URI '{}'",
            malformed_dots
        );
    }

    // Spaces/tabs inside authority must be rejected
    for malformed_spaces in [
        "https:// github.com/login",
        "https://github.com /login",
        "https://github.com :443/login",
        "https://\tgithub.com/login",
        "https://user@ github.com/login",
    ] {
        assert!(
            parse_uri_components(malformed_spaces).is_none(),
            "parse_uri_components must reject whitespace inside authority in '{}'",
            malformed_spaces
        );
        assert!(
            !matches_uri_rule("https://github.com", UriMatchRule::BaseDomain, malformed_spaces),
            "matches_uri_rule must not match whitespace-padded authority URI '{}'",
            malformed_spaces
        );
    }
}

/// VAULT-12: `preview_import` conflict detection (`items_content_equal`) must detect changes in
/// `Identity` fields (phone, address, documents) and `ApiSecret` fields (api_secret, access_token,
/// endpoint_url, scopes) rather than silently discarding them as exact duplicates.
#[test]
fn rt_b_r1_items_content_equal_detects_identity_and_api_secret_changes() {
    let now = 1_750_000_000u64;

    let mut id_existing_payload = IdentityPayload::default();
    id_existing_payload.first_name = "Alice".into();
    id_existing_payload.last_name = "Dupont".into();
    id_existing_payload.email = "alice@example.com".into();
    id_existing_payload.phone = "+33100000001".into();
    id_existing_payload.address1 = "10 Rue Ancienne".into();
    id_existing_payload.city = "Paris".into();
    id_existing_payload.postal_code = "75001".into();
    id_existing_payload.passport_number = Some("OLD-PASSPORT-1".into());
    let existing_id = VaultItem::new(
        "id-1",
        "Personal Identity",
        VaultItemKind::Identity(id_existing_payload.clone()),
        now,
    );

    let mut id_updated_payload = id_existing_payload;
    id_updated_payload.phone = "+33699999999".into();
    id_updated_payload.address1 = "42 Avenue Nouvelle".into();
    id_updated_payload.postal_code = "69002".into();
    id_updated_payload.passport_number = Some("NEW-PASSPORT-9".into());
    let incoming_id = VaultItem::new(
        "id-1-imp",
        "Personal Identity",
        VaultItemKind::Identity(id_updated_payload),
        now + 10,
    );

    let mut api_existing_payload = ApiSecretPayload::default();
    api_existing_payload.service_name = "Stripe".into();
    api_existing_payload.api_key = "pk_live_same_key".into();
    api_existing_payload.api_secret = Some("sk_live_old_secret".into());
    api_existing_payload.access_token = Some("tok_old_111".into());
    api_existing_payload.endpoint_url = Some("https://api.old.stripe.test".into());
    api_existing_payload.scopes = vec!["read".into()];
    let existing_api = VaultItem::new(
        "api-1",
        "Stripe Production",
        VaultItemKind::ApiSecret(api_existing_payload.clone()),
        now,
    );

    let mut api_updated_payload = api_existing_payload;
    api_updated_payload.api_secret = Some("sk_live_rotated_2026".into());
    api_updated_payload.access_token = Some("tok_rotated_999".into());
    api_updated_payload.endpoint_url = Some("https://api.v2.stripe.test".into());
    api_updated_payload.scopes = vec!["read".into(), "write".into()];
    let incoming_api = VaultItem::new(
        "api-1-imp",
        "Stripe Production",
        VaultItemKind::ApiSecret(api_updated_payload),
        now + 10,
    );

    let incoming_v2 = VaultPlaintextPayloadV2 {
        items: vec![incoming_id, incoming_api],
        ..Default::default()
    };
    let import_json = export_to_plain_json(&incoming_v2).expect("export incoming v2");

    let preview = preview_import(
        &[existing_id, existing_api],
        &import_json,
        Some(ImportFormat::SingularityJson),
        now + 20,
    )
    .expect("preview_import");

    assert!(
        preview.duplicates.is_empty(),
        "Modified Identity and ApiSecret items must NOT be misclassified as exact duplicates; got {} duplicates",
        preview.duplicates.len()
    );
    assert_eq!(
        preview.conflicts.len(),
        2,
        "Both modified Identity and modified ApiSecret must be surfaced as conflicts"
    );
}

/// DEFECT-VLT-01: STREAM attachment AAD must not allow shifting bytes across the NUL boundary
/// between `filename` and `mime_type` without failing AEAD authentication (or must reject NULs).
#[test]
fn rt_b_r1_attachment_stream_aad_blocks_nul_boundary_tampering() {
    let dek = DataEncryptionKey::generate();
    let plaintext = b"top-secret-stream-attachment-contents";

    // Direction 1: shift `\0text/plain` from filename into mime_type
    if let Ok(mut sealed) = seal_attachment_chunks(
        &dek,
        "att-nul-1",
        "report.pdf\0text/plain",
        "extra",
        plaintext,
    ) {
        sealed.filename = "report.pdf".into();
        sealed.mime_type = "text/plain\0extra".into();
        assert!(
            unseal_attachment_chunks(&dek, &sealed).is_err(),
            "Shifting NUL-delimited bytes from filename into mime_type must fail AEAD authentication"
        );
    }

    // Direction 2: shift `\0evil.exe` from mime_type into filename
    if let Ok(mut sealed) = seal_attachment_chunks(
        &dek,
        "att-nul-2",
        "benign.txt",
        "text/plain\0evil.exe",
        plaintext,
    ) {
        sealed.filename = "benign.txt\0text/plain".into();
        sealed.mime_type = "evil.exe".into();
        assert!(
            unseal_attachment_chunks(&dek, &sealed).is_err(),
            "Shifting NUL-delimited bytes from mime_type into filename must fail AEAD authentication"
        );
    }
}

/// DEFECT-VLT-02 & DEFECT-VLT-03: `parse_otpauth_uri` must reject `+`-prefixed numeric params
/// (`digits=+6`, `period=+30`, `counter=+5`), `+` inside Base32 `secret`, and invalid OTP types
/// combined with `encoder=steam` (e.g. `otpauth://bogus/...&encoder=steam`).
#[test]
fn rt_b_r1_otpauth_rejects_plus_signed_numbers_plus_secret_and_bogus_steam() {
    // DEFECT-VLT-02a: '+' in numeric query parameters must not be converted to space and trimmed
    for uri in [
        "otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&digits=+6",
        "otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&period=+30",
        "otpauth://hotp/Acme:alice?secret=JBSWY3DPEHPK3PXP&counter=+5",
    ] {
        assert!(
            parse_otpauth_uri(uri).is_err(),
            "parse_otpauth_uri must reject '+'-signed numeric parameter in '{}'",
            uri
        );
    }

    // DEFECT-VLT-02b: '+' inside Base32 secret must not be silently turned into ignored space
    for uri in [
        "otpauth://totp/Acme:alice?secret=JBSWY3DP+EHPK3PXP",
        "otpauth://totp/Acme:alice?secret=+JBSWY3DPEHPK3PXP",
    ] {
        assert!(
            parse_otpauth_uri(uri).is_err(),
            "parse_otpauth_uri must reject non-Base32 '+' inside secret in '{}'",
            uri
        );
    }

    // DEFECT-VLT-03: `encoder=steam` must not bypass otp_type validation for bogus or HOTP URIs
    for uri in [
        "otpauth://bogus/Steam:alice?secret=JBSWY3DPEHPK3PXP&encoder=steam",
        "otpauth://hotp/Steam:alice?secret=JBSWY3DPEHPK3PXP&encoder=steam",
    ] {
        assert!(
            parse_otpauth_uri(uri).is_err(),
            "parse_otpauth_uri must reject invalid otp_type with encoder=steam in '{}'",
            uri
        );
    }

    // Legitimate Steam URIs must still parse cleanly
    let steam_totp = parse_otpauth_uri(
        "otpauth://totp/Steam:alice?secret=JBSWY3DPEHPK3PXP&encoder=steam",
    )
    .expect("valid totp+encoder=steam URI");
    assert_eq!(steam_totp.kind, OtpKind::Steam);

    let steam_native =
        parse_otpauth_uri("otpauth://steam/Steam:alice?secret=JBSWY3DPEHPK3PXP")
            .expect("valid steam URI");
    assert_eq!(steam_native.kind, OtpKind::Steam);
}

/// DEFECT-VLT-04: A trashed or Signal-API-revoked passkey must fail closed on
/// `build_attestation_object`, consistent with `sign_webauthn_assertion` and `derive_prf_extension`.
#[test]
fn rt_b_r1_trashed_passkey_blocks_attestation() {
    let now = 1_750_000_000u64;
    let pk = StoredPasskeyCredential::enroll_new_with_metadata(
        "github.com",
        "GitHub",
        "alice",
        "Alice",
        PasskeyAlgorithm::Ed25519,
        None,
        now,
    )
    .expect("enroll passkey");

    // Active passkey produces valid attestation
    assert!(pk.build_attestation_object(true).is_ok());

    // Revoke / trash passkey via WebAuthn Level 3 Signal API
    let cred_id = pk.credential_id_hex.clone();
    let mut passkeys = vec![pk];
    let revoked = signal_unknown_credential(&mut passkeys, "github.com", &cred_id, now + 10)
        .expect("signal_unknown_credential");
    assert!(revoked);
    assert!(passkeys[0].is_trashed());

    assert!(
        passkeys[0].build_attestation_object(true).is_err(),
        "Trashed/revoked passkey must refuse build_attestation_object(true)"
    );
    assert!(
        passkeys[0].build_attestation_object(false).is_err(),
        "Trashed/revoked passkey must refuse build_attestation_object(false)"
    );
}

/// DEFECT-VLT-05 & DEFECT-VLT-06: `generate_vault_health_report` must match linked `passkey_ids`
/// case-insensitively and fall back to the first non-empty parseable URI when `uris[0]` is empty.
#[test]
fn rt_b_r1_health_report_case_insensitive_passkey_and_nonempty_fallback_uri() {
    let now = 1_750_000_000u64;
    let bloom = OfflineBreachBloomFilter::default();

    // DEFECT-VLT-05: Linked passkey_id stored in uppercase hex must still match active passkey
    let pk = StoredPasskeyCredential::enroll_new_with_metadata(
        "sso.corp-idp.example",
        "Corp SSO",
        "alice@corp.example",
        "Alice",
        PasskeyAlgorithm::Ed25519,
        Some("login-case-pk".into()),
        now,
    )
    .expect("enroll passkey");

    let mut login_case = LoginPayload::default();
    login_case.username = "alice@corp.example".into();
    login_case.password = "V9#xK2!mQ8@pL5$zR7&wN4*b".into();
    login_case.uris = vec![VaultUriEntry::base_domain("https://github.com/login")];
    login_case.totp_secret_base32 = Some("JBSWY3DPEHPK3PXP".into());
    // Store the hex credential ID in UPPERCASE while pk.credential_id_hex is lowercase
    login_case.passkey_ids = vec![pk.credential_id_hex.to_ascii_uppercase()];
    let item_case = VaultItem::new(
        "login-case-pk",
        "GitHub SSO",
        VaultItemKind::Login(login_case),
        now,
    );

    let report_case = generate_vault_health_report(&[item_case], &[pk], &bloom, now);
    assert_eq!(
        report_case.missing_passkey_count, 0,
        "Health report must match linked passkey_ids case-insensitively; issues={:?}",
        report_case.issues
    );

    // DEFECT-VLT-06: Empty/invalid first URI must fall back to subsequent valid URI for 2FA/Passkey audit
    let mut login_fallback = LoginPayload::default();
    login_fallback.username = "bob@example.com".into();
    login_fallback.password = "Q7$mT3!vX9@cF2#hP6&kL8*n".into();
    login_fallback.uris = vec![
        VaultUriEntry::base_domain(""),
        VaultUriEntry::base_domain("https://github.com/login"),
    ];
    let item_fallback = VaultItem::new(
        "login-fallback-uri",
        "GitHub Fallback",
        VaultItemKind::Login(login_fallback),
        now,
    );

    let report_fallback = generate_vault_health_report(&[item_fallback], &[], &bloom, now);
    assert_eq!(
        report_fallback.missing_2fa_count, 1,
        "Health report must fall back to non-empty URI[1] (github.com) and detect Missing2fa"
    );
    assert_eq!(
        report_fallback.missing_passkey_count, 1,
        "Health report must fall back to non-empty URI[1] (github.com) and detect MissingPasskey"
    );
    assert!(
        report_fallback
            .issues
            .iter()
            .any(|i| i.category == HealthIssueCategory::Missing2fa),
        "Expected Missing2fa issue for fallback URI"
    );
    assert!(
        report_fallback
            .issues
            .iter()
            .any(|i| i.category == HealthIssueCategory::MissingPasskey),
        "Expected MissingPasskey issue for fallback URI"
    );
}
