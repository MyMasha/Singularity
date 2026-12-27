use super::*;
#[cfg(not(target_os = "windows"))]
use super::crypto::{read_unix_master_key, save_unix_sealed_master_key};
use super::persist_worker::sort_and_filter_persist_batch;

    fn unique_test_dir(prefix: &str) -> PathBuf {
        let mut rnd = [0u8; 6];
        OsRng.fill_bytes(&mut rnd);
        std::env::temp_dir().join(format!("{}_{}_{}", prefix, unix_now(), hex::encode(rnd)))
    }

    #[test]
    fn test_roaming_singularity_encrypted_google_microsoft_tokens_roundtrip() {
        let test_dir = unique_test_dir("singularity_roaming_test");
        let _ = std::fs::remove_dir_all(&test_dir);

        {
            let mut store = RoamingSingularityStore::open_at(test_dir.clone())
                .expect("Initialize .singularity directory");

            assert_eq!(
                classify_auth_cookie(".google.com", "__Secure-1PSID"),
                Some("Google")
            );
            assert_eq!(
                classify_auth_cookie("login.microsoftonline.com", "ESTSAUTHPERSISTENT"),
                Some("Microsoft")
            );

            store
                .upsert_token(EncryptedAuthTokenRecord {
                    id: "Google::.google.com::__Secure-1PSID".into(),
                    provider: "Google".into(),
                    domain: ".google.com".into(),
                    path: "/".into(),
                    token_name: "__Secure-1PSID".into(),
                    secret_value: "g.a000secretGoogleSessionToken998877".into(),
                    http_only: true,
                    secure: true,
                    same_site: Some("lax".into()),
                    host_only: false,
                    expires_unix: Some(1_900_000_000),
                    updated_unix: unix_now(),
                    kind: "cookie_session".into(),
                })
                .expect("Encrypt Google token");

            store
                .upsert_token(EncryptedAuthTokenRecord {
                    id: "Microsoft::login.live.com::WLSSC".into(),
                    provider: "Microsoft".into(),
                    domain: "login.live.com".into(),
                    path: "/".into(),
                    token_name: "WLSSC".into(),
                    secret_value: "msft_live_encrypted_oauth_session_token_445566".into(),
                    http_only: true,
                    secure: true,
                    same_site: Some("none".into()),
                    host_only: true,
                    expires_unix: Some(1_900_000_000),
                    updated_unix: unix_now(),
                    kind: "cookie_session".into(),
                })
                .expect("Encrypt Microsoft token");

            // Verify raw file on disk does NOT contain plaintext secrets
            let raw_disk = std::fs::read_to_string(store.tokens_file_path()).unwrap();
            assert!(!raw_disk.contains("g.a000secretGoogleSessionToken998877"));
            assert!(!raw_disk.contains("msft_live_encrypted_oauth_session_token_445566"));
        }

        // Re-open store from disk and verify AEAD decryption restores both Google & Microsoft tokens
        let reopened =
            RoamingSingularityStore::open_at(test_dir.clone()).expect("Re-open .singularity");
        assert_eq!(reopened.tokens.sessions.len(), 2);
        assert!(reopened.tokens.sessions.iter().any(|t| {
            t.provider == "Google"
                && t.secret_value == "g.a000secretGoogleSessionToken998877"
                && t.same_site.as_deref() == Some("lax")
                && !t.host_only
        }));
        assert!(reopened.tokens.sessions.iter().any(|t| {
            t.provider == "Microsoft"
                && t.secret_value == "msft_live_encrypted_oauth_session_token_445566"
                && t.same_site.as_deref() == Some("none")
                && t.host_only
        }));

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_concurrent_first_launch_never_corrupts_master_key_or_tokens() {
        let test_dir = unique_test_dir("singularity_concurrent_init");
        let _ = std::fs::remove_dir_all(&test_dir);

        let handles: Vec<_> = (0..16)
            .map(|_| {
                let dir = test_dir.clone();
                std::thread::spawn(move || {
                    let store = RoamingSingularityStore::open_at(dir)
                        .expect("Concurrent first-launch open_at must never fail");
                    store.master_key
                })
            })
            .collect();

        let keys: Vec<[u8; 32]> = handles
            .into_iter()
            .map(|h| h.join().expect("Worker thread panicked"))
            .collect();
        for k in &keys[1..] {
            assert_eq!(
                k, &keys[0],
                "All concurrent instances must converge on the exact same master key"
            );
        }

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_is_valid_window_id_and_path_traversal_rejection() {
        assert!(is_valid_window_id("win-1234-abcdef01"));
        assert!(is_valid_window_id("Main_Window-0"));
        assert!(is_valid_window_id(&"a".repeat(64)));

        for bad in [
            "",
            &"a".repeat(65),
            ".",
            "..",
            "../evil",
            "a/b",
            "a\\b",
            "C:win",
            "win\0id",
            "win id",
            "win.json",
        ] {
            assert!(
                !is_valid_window_id(bad),
                "Expected invalid window_id to be rejected: {:?}",
                bad
            );
        }

        let test_dir = unique_test_dir("singularity_winid_test");
        let _ = std::fs::remove_dir_all(&test_dir);
        let store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let res = store.save_window_session_for(
            "../escaped_session",
            &[],
            &[],
            0,
            WindowGeometry::default(),
            false,
            true,
        );
        assert!(res.is_err(), "Path traversal window_id must return Err");
        assert!(!test_dir.join("escaped_session.json").exists());
        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_debug_redacts_secrets_on_all_sensitive_structs() {
        let token_secret = "SUPER_SECRET_OAUTH_TOKEN_XYZ_987654";
        let mullvad_secret = "1122334455667788";
        let transfer_secret = "PEER_TRANSFER_TOKEN_SECRET_ABC";

        let rec = EncryptedAuthTokenRecord {
            id: "id-1".into(),
            provider: "Google".into(),
            domain: ".google.com".into(),
            path: "/".into(),
            token_name: "SID".into(),
            secret_value: token_secret.into(),
            http_only: true,
            secure: true,
            same_site: Some("strict".into()),
            host_only: true,
            expires_unix: None,
            updated_unix: 100,
            kind: "cookie_session".into(),
        };
        let rec_dbg = format!("{:?}", rec);
        assert!(rec_dbg.contains("[REDACTED]"));
        assert!(!rec_dbg.contains(token_secret));

        let plain = RoamingTokensPlaintext {
            sessions: vec![rec],
            saved_mullvad_account: Some(mullvad_secret.into()),
        };
        let plain_dbg = format!("{:?}", plain);
        assert!(plain_dbg.contains("[REDACTED]"));
        assert!(!plain_dbg.contains(token_secret));
        assert!(!plain_dbg.contains(mullvad_secret));

        let desc = LiveWindowDescriptor {
            window_id: "win-1".into(),
            pid: 42,
            port: 9999,
            hwnd: 1,
            transfer_token: transfer_secret.into(),
            updated_unix: 100,
        };
        let desc_dbg = format!("{:?}", desc);
        assert!(desc_dbg.contains("[REDACTED]"));
        assert!(!desc_dbg.contains(transfer_secret));

        let env = EncryptedTokensEnvelope {
            magic: TOKENS_ENVELOPE_MAGIC.into(),
            xnonce_base64: "NONCE_RAW_LEAK".into(),
            ciphertext_base64: "CIPHER_RAW_LEAK".into(),
        };
        let env_dbg = format!("{:?}", env);
        assert!(env_dbg.contains("[REDACTED]"));
        assert!(!env_dbg.contains("NONCE_RAW_LEAK"));
        assert!(!env_dbg.contains("CIPHER_RAW_LEAK"));

        let test_dir = unique_test_dir("singularity_dbg_store");
        let _ = std::fs::remove_dir_all(&test_dir);
        let store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let store_dbg = format!("{:?}", store);
        assert!(store_dbg.contains("master_key: \"[REDACTED]\""));
        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_ad_and_tracker_domains_override_session_cookie_name_protection() {
        assert_eq!(
            classify_tracker_or_malicious_cookie(
                ".doubleclick.net",
                "__Secure-ad_session_token",
                "val"
            ),
            Some(CookieThreatKind::Advertising)
        );
        assert_eq!(
            classify_tracker_or_malicious_cookie("ads.google.com", "session_token", "val"),
            Some(CookieThreatKind::Advertising)
        );
        assert_eq!(
            classify_tracker_or_malicious_cookie(".hotjar.com", "hj_session_token", "val"),
            Some(CookieThreatKind::Tracker)
        );
        // First-party legitimate login/session cookies remain strictly protected
        assert_eq!(
            classify_tracker_or_malicious_cookie(".google.com", "__Secure-1PSID", "val"),
            None
        );
        assert_eq!(
            classify_tracker_or_malicious_cookie("accounts.google.com", "SID", "val"),
            None
        );
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn test_unix_kek_seed_v3_and_posix_kill_process_liveness() {
        assert!(is_process_alive(std::process::id()));
        assert!(!is_process_alive(0));

        let test_dir = unique_test_dir("singularity_unix_kek_v3");
        let _ = std::fs::remove_dir_all(&test_dir);
        std::fs::create_dir_all(&test_dir).unwrap();

        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        let key_path = test_dir.join("master.key");
        save_unix_sealed_master_key(&key_path, &test_dir, &key).expect("Seal v3 master.key");

        let seed_path = test_dir.join("kek.seed");
        assert!(seed_path.is_file(), "Random 256-bit kek.seed must be created");
        assert_eq!(std::fs::read(&seed_path).unwrap().len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&seed_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "kek.seed must have strict 0600 permissions");
        }

        let raw_key_json = std::fs::read_to_string(&key_path).unwrap();
        let parsed: UnixSealedMasterKey = serde_json::from_str(&raw_key_json).unwrap();
        assert_eq!(parsed.magic, UNIX_SEALED_KEY_MAGIC);
        let dbg = format!("{:?}", parsed);
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&parsed.ciphertext_b64));

        let recovered = read_unix_master_key(&key_path, &test_dir).expect("Unseal v3 master.key");
        assert_eq!(*recovered, key);

        // Removing kek.seed must fail closed and NOT silently create a replacement seed.
        std::fs::remove_file(&seed_path).unwrap();
        assert!(read_unix_master_key(&key_path, &test_dir).is_err());
        assert!(!seed_path.exists());

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_ui_webview_slot_atomic_owner_pid_and_distinct_slots() {
        let test_dir = unique_test_dir("singularity_slots_test");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store_a = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let mut store_b = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let slot_a = store_a.allocate_ui_webview_slot();
        let slot_b = store_b.allocate_ui_webview_slot();
        assert_ne!(slot_a, slot_b, "Distinct window instances must receive distinct slots");

        let pid_str = std::process::id().to_string();
        for (slot, win_id) in [(&slot_a, store_a.window_id()), (&slot_b, store_b.window_id())] {
            let owner = std::fs::read_to_string(slot.join(".owner.pid")).unwrap();
            assert!(!owner.trim().is_empty());
            assert!(owner.contains(&pid_str));
            assert!(owner.contains(win_id));
        }

        drop(store_a);
        drop(store_b);
        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_profile_persist_worker_concurrent_multi_window_convergence() {
        let dir_a = unique_test_dir("singularity_persist_a");
        let dir_b = unique_test_dir("singularity_persist_b");
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);

        let mut store_a = RoamingSingularityStore::open_at(dir_a.clone()).unwrap();
        let mut store_b = RoamingSingularityStore::open_at(dir_b.clone()).unwrap();

        store_a.profile.default_search_engine = "brave".into();
        store_b.profile.default_search_engine = "startpage".into();
        store_a.profile.saved_tabs.push(SavedTabEntry {
            title: "Alpha".into(),
            url: "https://alpha.example".into(),
            media_time_sec: None,
            scroll_y: None,
            group_id: None,
            favicon_url: None,
            pinned: false,
        });
        store_b.profile.saved_tabs.push(SavedTabEntry {
            title: "Beta".into(),
            url: "https://beta.example".into(),
            media_time_sec: None,
            scroll_y: None,
            group_id: None,
            favicon_url: None,
            pinned: false,
        });

        // Back-to-back async schedules for distinct windows must BOTH converge on disk.
        store_a.schedule_save_profile();
        store_b.schedule_save_profile();
        store_b.flush_async_persistence();

        let loaded_a = load_profile(&dir_a).unwrap();
        let loaded_b = load_profile(&dir_b).unwrap();
        assert_eq!(loaded_a.default_search_engine, "brave");
        assert_eq!(loaded_b.default_search_engine, "startpage");
        assert!(loaded_a.saved_tabs.iter().any(|t| t.url == "https://alpha.example"));
        assert!(loaded_b.saved_tabs.iter().any(|t| t.url == "https://beta.example"));

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[cfg(all(not(unix), target_os = "windows"))]
    #[test]
    fn test_inter_process_file_lock_pid_nonce_and_drop_ownership_guard() {
        let test_dir = unique_test_dir("singularity_lock_guard");
        let _ = std::fs::remove_dir_all(&test_dir);
        std::fs::create_dir_all(&test_dir).unwrap();
        let lock_path = test_dir.join(".guard.lock");

        // Windows now uses persistent handle-based LockFileEx exclusive locking:
        // verify mutual exclusion across threads, persistent 0-byte file, and clean unlock on Drop.
        {
            let lock = InterProcessFileLock::acquire(&lock_path).expect("acquire fresh LockFileEx lock");
            assert!(lock_path.exists(), "persistent lock file must exist while held");
            let lock_path_clone = lock_path.clone();
            let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flag_clone = std::sync::Arc::clone(&flag);
            let waiter = std::thread::spawn(move || {
                let _second = InterProcessFileLock::acquire(&lock_path_clone).expect("acquire after release");
                flag_clone.store(true, std::sync::atomic::Ordering::SeqCst);
            });
            std::thread::sleep(std::time::Duration::from_millis(60));
            assert!(!flag.load(std::sync::atomic::Ordering::SeqCst), "second acquirer must block while held");
            drop(lock);
            waiter.join().expect("waiter join");
            assert!(flag.load(std::sync::atomic::Ordering::SeqCst), "second acquirer must proceed after Drop");
        }
        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[cfg(all(not(unix), not(target_os = "windows")))]
    #[test]
    fn test_inter_process_file_lock_pid_nonce_and_drop_ownership_guard() {
        let test_dir = unique_test_dir("singularity_lock_guard");
        let _ = std::fs::remove_dir_all(&test_dir);
        std::fs::create_dir_all(&test_dir).unwrap();
        let lock_path = test_dir.join(".guard.lock");

        // 1. Acquired lock writes `pid\nunix\npid:nonce\n` and cleans up on Drop
        let active_token = {
            let lock = InterProcessFileLock::acquire(&lock_path).expect("acquire fresh lock");
            let raw = std::fs::read_to_string(&lock_path).expect("read live lock");
            let (pid, ts, token) = parse_lock_file_metadata(&raw);
            assert_eq!(pid, std::process::id());
            assert!(ts > 0);
            assert_eq!(token, Some(lock.owner_token.as_str()));
            assert!(lock_file_matches_owner(&lock_path, &lock.owner_token));
            assert!(!lock_file_matches_owner(&lock_path, "999999:deadbeef"));
            lock.owner_token.clone()
        };
        assert!(!lock_path.exists(), "owned lock must be removed on Drop");

        // 2. Stale lock from a dead PID is atomically reclaimed
        std::fs::write(&lock_path, "4294967294\n1\n4294967294:stale0001\n").unwrap();
        {
            let lock = InterProcessFileLock::acquire(&lock_path).expect("reclaim stale lock");
            assert_ne!(lock.owner_token, active_token);
            assert!(lock_file_matches_owner(&lock_path, &lock.owner_token));

            // 3. Dropping a stale/foreign lock guard with a different owner_token MUST NOT
            //    delete the currently held lock file!
            let foreign = InterProcessFileLock {
                path: lock_path.clone(),
                owner_token: "123456:foreign_nonce".to_string(),
                #[cfg(target_os = "windows")]
                handle: None,
                _intra_guard: None,
            };
            drop(foreign);

            assert!(
                lock_path.exists(),
                "dropping a non-owner lock guard must never delete another process's lock"
            );
            assert!(lock_file_matches_owner(&lock_path, &lock.owner_token));
        }
        assert!(!lock_path.exists());

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_persist_batch_sorts_by_gen_id_and_skips_stale_generations() {
        let dir = PathBuf::from("test_root");
        let mut last_written: HashMap<(PathBuf, String), u64> = HashMap::new();
        last_written.insert((dir.clone(), "win-a".into()), 5);

        let batch = vec![
            (dir.clone(), "win-b".into(), UserProfile::default(), WindowGeometry::default(), 9),
            (dir.clone(), "win-a".into(), UserProfile::default(), WindowGeometry::default(), 4),
            (dir.clone(), "win-a".into(), UserProfile::default(), WindowGeometry::default(), 5),
            (dir.clone(), "win-c".into(), UserProfile::default(), WindowGeometry::default(), 2),
            (dir.clone(), "win-a".into(), UserProfile::default(), WindowGeometry::default(), 7),
        ];

        let ordered = sort_and_filter_persist_batch(batch, &last_written);
        let gens: Vec<(&str, u64)> = ordered
            .iter()
            .map(|(_, wid, _, _, g)| (wid.as_str(), *g))
            .collect();
        assert_eq!(gens, vec![("win-c", 2), ("win-a", 7), ("win-b", 9)]);
    }

    #[test]
    fn test_oauth_tokens_prevent_deleted_resurrection_and_stale_rotation_overwrite() {
        let test_dir = unique_test_dir("singularity_token_merge_test");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mk_token = |id: &str, secret: &str, updated_unix: u64| EncryptedAuthTokenRecord {
            id: id.into(),
            provider: "Google".into(),
            domain: ".google.com".into(),
            path: "/".into(),
            token_name: "SID".into(),
            secret_value: secret.into(),
            http_only: true,
            secure: true,
            same_site: Some("lax".into()),
            host_only: false,
            expires_unix: Some(2_000_000_000),
            updated_unix,
            kind: "cookie_session".into(),
        };

        let mut store_a = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        store_a
            .upsert_token(mk_token("tok-1", "secret-v1", 1000))
            .unwrap();
        let mut store_b = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();

        // 1. store_b rotates tok-1 to v2 (t=2000). A stale write from store_a must NOT clobber v2.
        store_b
            .upsert_token(mk_token("tok-1", "secret-v2", 2000))
            .unwrap();
        store_a
            .upsert_token(mk_token("tok-1", "secret-v1-stale", 1500))
            .unwrap();
        let reopened1 = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let tok1 = reopened1
            .tokens
            .sessions
            .iter()
            .find(|t| t.id == "tok-1")
            .expect("tok-1 present");
        assert_eq!(tok1.secret_value, "secret-v2");
        assert_eq!(tok1.updated_unix, 2000);

        // 2. store_a deletes tok-1; store_b writes unrelated tok-2 (re-persisting its stale tok-1@2000);
        //    store_a then upserts tok-3 and must NOT resurrect tok-1@2000.
        assert_eq!(store_a.remove_tokens_by_provider_or_id("tok-1").unwrap(), 1);
        store_b
            .upsert_token(mk_token("tok-2", "other-secret", 2100))
            .unwrap();
        store_a
            .upsert_token(mk_token("tok-3", "third-secret", 2200))
            .unwrap();

        let reopened2 = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert!(
            !reopened2.tokens.sessions.iter().any(|t| t.id == "tok-1"),
            "Deleted token must not be resurrected by stale disk copy"
        );
        assert!(reopened2.tokens.sessions.iter().any(|t| t.id == "tok-2"));
        assert!(reopened2.tokens.sessions.iter().any(|t| t.id == "tok-3"));

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_google_transient_cookies_not_resurrected_and_snapshot_reconcile_prunes_deleted() {
        let test_dir = unique_test_dir("singularity_google_cookie_reconcile");
        let _ = std::fs::remove_dir_all(&test_dir);

        // 1. accounts.google.com and transient Google login cookies are protected from tracker
        //    deletion AND flagged as non-resurrectable login-flow cookies.
        assert!(is_google_accounts_domain("accounts.google.com"));
        assert!(is_google_accounts_domain(".accounts.youtube.com"));
        assert!(is_protected_session_or_functional_cookie(
            "accounts.google.com",
            "GAPS"
        ));
        assert!(is_protected_session_or_functional_cookie(
            "accounts.google.com",
            "GALX"
        ));
        assert!(is_protected_session_or_functional_cookie(
            ".google.com",
            "SIDCC"
        ));
        for (dom, name) in [
            ("accounts.google.com", "__Host-GAPS"),
            ("accounts.google.com", "GAPS"),
            ("accounts.google.com", "GALX"),
            (".accounts.google.com", "LSID"),
            (".accounts.google.com", "__Host-1PLSID"),
            (".accounts.google.com", "__Host-3PLSID"),
            (".accounts.google.com", "ACCOUNT_CHOOSER"),
            (".google.com", "LSID"),
            (".google.com", "__Secure-1PSIDTS"),
            (".google.com", "__Secure-3PSIDTS"),
            (".google.com", "__Secure-1PSIDCC"),
            (".google.com", "__Secure-3PSIDCC"),
            (".google.com", "OTZ"),
            (".google.com", "SMSV"),
            (".google.com", "NID"),
            (".google.com", "AEC"),
            (".google.com", "SOCS"),
        ] {
            assert!(
                is_transient_google_login_cookie(dom, name),
                "Expected ({dom}, {name}) to be marked transient"
            );
        }
        assert!(!is_transient_google_login_cookie(".google.com", "__Secure-1PSID"));
        assert!(!is_transient_google_login_cookie(".google.com", "SID"));
        // Host-only persistent accounts.google.com session cookies are allowed for encrypted backup
        for name in ["LSID", "__Host-1PLSID", "__Host-3PLSID", "ACCOUNT_CHOOSER"] {
            assert!(
                !is_transient_google_login_cookie("accounts.google.com", name),
                "Expected host-only (accounts.google.com, {name}) to be allowed for persistence"
            );
        }

        let now = unix_now();
        let future = Some(now as i64 + 86_400);
        let past = Some(now as i64 - 60);

        let mk = |id: &str, dom: &str, name: &str, secret: &str, exp: Option<i64>, ts: u64| {
            EncryptedAuthTokenRecord {
                id: id.into(),
                provider: "Google".into(),
                domain: dom.into(),
                path: "/".into(),
                token_name: name.into(),
                secret_value: secret.into(),
                http_only: true,
                secure: true,
                same_site: Some("unspecified".into()),
                host_only: !dom.starts_with('.'),
                expires_unix: exp,
                updated_unix: ts,
                kind: "cookie_session".into(),
            }
        };

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();

        // 2. upsert_tokens_batch must ignore transient Google login cookies, non-host-only
        //    accounts.google.com cookies, and expired cookies while saving valid long-lived auth
        //    cookies (including host-only accounts.google.com LSID).
        let batch = vec![
            mk("Google::.google.com::__Secure-1PSID", ".google.com", "__Secure-1PSID", "live-1", future, now),
            mk("Google::.google.com::SID", ".google.com", "SID", "live-sid", future, now),
            mk("Google::accounts.google.com::__Host-GAPS", "accounts.google.com", "__Host-GAPS", "gaps-1", future, now),
            mk("Google::accounts.google.com::LSID", "accounts.google.com", "LSID", "lsid-1", future, now),
            mk("Google::.accounts.google.com::LSID", ".accounts.google.com", "LSID", "bad-dot-lsid", future, now),
            mk("Google::.google.com::HSID", ".google.com", "HSID", "expired-hsid", past, now),
        ];
        store.upsert_tokens_batch(batch).unwrap();
        assert_eq!(store.tokens.sessions.len(), 3);
        assert!(store.tokens.sessions.iter().any(|t| t.token_name == "__Secure-1PSID"));
        assert!(store.tokens.sessions.iter().any(|t| t.token_name == "SID"));
        assert!(store
            .tokens
            .sessions
            .iter()
            .any(|t| t.domain == "accounts.google.com" && t.token_name == "LSID"));

        // 3. Full Chromium snapshot reconciliation prunes cookies that Chromium/Google deleted
        //    so they can never be resurrected on next boot.
        let remaining_live = vec![mk(
            "Google::.google.com::__Secure-1PSID",
            ".google.com",
            "__Secure-1PSID",
            "live-2",
            future,
            now + 10,
        )];
        store
            .reconcile_cookie_tokens_snapshot(remaining_live, true)
            .unwrap();
        let reopened = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert_eq!(reopened.tokens.sessions.len(), 1);
        assert_eq!(reopened.tokens.sessions[0].token_name, "__Secure-1PSID");
        assert_eq!(reopened.tokens.sessions[0].secret_value, "live-2");

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_atomic_write_and_inter_process_lock_parallel_contention() {
        let test_dir = unique_test_dir("singularity_win_lock_retry");
        let _ = std::fs::remove_dir_all(&test_dir);
        std::fs::create_dir_all(&test_dir).unwrap();

        let target = test_dir.join("profile.json");
        let lock_path = test_dir.join(".profile.lock");

        let handles: Vec<_> = (0..12)
            .map(|tid| {
                let target = target.clone();
                let lock_path = lock_path.clone();
                std::thread::spawn(move || {
                    for iter in 0..8 {
                        let _lock = InterProcessFileLock::acquire(&lock_path)
                            .expect("InterProcessFileLock::acquire must not time out under intra-process contention");
                        let payload = format!(r#"{{"tid":{},"iter":{}}}"#, tid, iter);
                        atomic_write(&target, payload.as_bytes())
                            .expect("atomic_write must succeed cleanly with Windows rename retry");
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().expect("worker thread panicked");
        }

        assert!(target.is_file(), "target file must exist after parallel writes");
        #[cfg(target_os = "windows")]
        {
            // Windows uses persistent 0-byte handle-based `LockFileEx` locking (matching Unix `flock`):
            // the lock file remains at 0 bytes and must be immediately re-acquirable after Drop.
            assert_eq!(
                std::fs::metadata(&lock_path)
                    .expect("persistent lock file must exist")
                    .len(),
                0,
                "persistent Windows LockFileEx lock file must stay 0 bytes"
            );
            let _relock = InterProcessFileLock::acquire(&lock_path)
                .expect("InterProcessFileLock::drop must release LockFileEx handle cleanly");
        }
        #[cfg(all(not(unix), not(target_os = "windows")))]
        assert!(
            !lock_path.exists(),
            "InterProcessFileLock::drop must never leave an orphaned .lock file on disk"
        );

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_master_key_fails_closed_when_tokens_enc_exists_without_key() {
        let test_dir = unique_test_dir("singularity_master_key_fail_closed");
        let _ = std::fs::remove_dir_all(&test_dir);
        std::fs::create_dir_all(&test_dir).unwrap();

        // Simulate existing encrypted tokens.enc while master key is missing/unavailable.
        std::fs::write(test_dir.join("tokens.enc"), b"{\"magic\":\"encrypted\"}").unwrap();
        let err = load_or_create_master_key(&test_dir)
            .expect_err("must refuse regenerating master key when tokens.enc already exists");
        assert!(
            err.contains("tokens.enc"),
            "unexpected fail-closed error: {err}"
        );
        #[cfg(target_os = "windows")]
        assert!(!test_dir.join("master.dpapi").exists());
        #[cfg(not(target_os = "windows"))]
        assert!(!test_dir.join("master.key").exists());

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_nature_themes_surface_modes_and_profile_backwards_compat() {
        for id in [
            "singularity",
            "soleil",
            "pulsar",
            "nebuleuse",
            "eclipse",
            "aurore",
            "foret",
            "ocean",
            "riviere",
            "montagnes",
        ] {
            assert!(is_valid_theme_id(id), "expected valid theme id: {id}");
        }
        assert!(!is_valid_theme_id("invalid_theme"));

        for mode in ["trou_noir", "soleil_dark", "soleil_light"] {
            assert!(is_valid_surface_mode(mode), "expected valid surface mode: {mode}");
        }
        assert!(!is_valid_surface_mode("invalid_surface"));

        let legacy_json = r#"{
            "onboarding_completed": true,
            "default_search_engine": "ddg",
            "strict_mullvad_killswitch": false,
            "mullvad_auto_connect": false,
            "mullvad_entry_relay": "se-got-wg-001",
            "mullvad_exit_relay": "ch-zrh-wg-001",
            "mullvad_multihop": true,
            "bookmarks": [],
            "history": [],
            "saved_tabs": []
        }"#;
        let parsed: UserProfile = serde_json::from_str(legacy_json).expect("legacy UserProfile JSON must parse");
        assert_eq!(parsed.surface_mode, "trou_noir");
        assert!(!parsed.power_saver_mode);
        assert!(!parsed.mullvad_linked);
        assert!(parsed.mullvad_bypass_domains.is_empty());
        assert!(parsed.adblock_disabled_domains.is_empty());
        assert!(parsed.ignored_update_version.is_empty());
        assert!(parsed.password_never_save_domains.is_empty());
        assert!(parsed.password_dismiss_counts.is_empty());
    }

    #[test]
    fn test_derive_hybrid_dynamic_master_key_distinct_and_nonzero() {
        let key_a = derive_hybrid_dynamic_master_key();
        let key_b = derive_hybrid_dynamic_master_key();
        assert_ne!(*key_a, [0u8; 32], "derived master key A must be non-zero");
        assert_ne!(*key_b, [0u8; 32], "derived master key B must be non-zero");
        assert_ne!(
            *key_a, *key_b,
            "two calls to derive_hybrid_dynamic_master_key must produce distinct 256-bit keys"
        );
    }

    #[test]
    fn test_rotate_master_key_reencrypts_tokens_and_backup_without_session_loss() {
        let test_dir = unique_test_dir("singularity_rotate_master_key");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let old_key = store.master_key;
        let now = unix_now();
        store
            .upsert_token(EncryptedAuthTokenRecord {
                id: "Google::.google.com::__Secure-1PSID".into(),
                provider: "Google".into(),
                domain: ".google.com".into(),
                path: "/".into(),
                token_name: "__Secure-1PSID".into(),
                secret_value: "rotate-session-secret-xyz".into(),
                http_only: true,
                secure: true,
                same_site: Some("lax".into()),
                host_only: false,
                expires_unix: Some(now as i64 + 86_400),
                updated_unix: now,
                kind: "cookie_session".into(),
            })
            .unwrap();
        store.save_pre_update_tokens_backup().unwrap();

        store.rotate_master_key().expect("rotate_master_key must succeed");
        assert_ne!(store.master_key, old_key, "rotated master key must differ from previous key");
        assert_ne!(store.master_key, [0u8; 32]);

        // Re-opening from disk must unseal the rotated master key and decrypt tokens.enc intact
        let reopened = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert_eq!(reopened.master_key, store.master_key);
        assert_eq!(reopened.tokens.sessions.len(), 1);
        assert_eq!(reopened.tokens.sessions[0].secret_value, "rotate-session-secret-xyz");

        // Corrupt primary tokens.enc -> tokens.enc.bak must also decrypt under the rotated key
        std::fs::write(store.tokens_file_path(), b"{corrupted").unwrap();
        let reopened_bak = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert_eq!(reopened_bak.tokens.sessions.len(), 1);
        assert_eq!(reopened_bak.tokens.sessions[0].secret_value, "rotate-session-secret-xyz");

        // Corrupt both tokens.enc and tokens.enc.bak -> tokens.pre-update.enc must also decrypt
        std::fs::write(store.tokens_backup_file_path(), b"{corrupted").unwrap();
        let reopened_pre = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert_eq!(reopened_pre.tokens.sessions.len(), 1);
        assert_eq!(reopened_pre.tokens.sessions[0].secret_value, "rotate-session-secret-xyz");

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_tokens_redundant_backup_pre_update_and_downloads_history_persistence() {
        let test_dir = unique_test_dir("singularity_tokens_backup_and_dl_history");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let now = unix_now();
        store
            .upsert_token(EncryptedAuthTokenRecord {
                id: "Google::accounts.google.com::LSID".into(),
                provider: "Google".into(),
                domain: "accounts.google.com".into(),
                path: "/".into(),
                token_name: "LSID".into(),
                secret_value: "lsid-secret-v1".into(),
                http_only: true,
                secure: true,
                same_site: Some("lax".into()),
                host_only: true,
                expires_unix: Some(now as i64 + 86_400),
                updated_unix: now,
                kind: "cookie_session".into(),
            })
            .unwrap();
        assert!(store.tokens_file_path().is_file());
        assert!(store.tokens_backup_file_path().is_file());

        store.save_pre_update_tokens_backup().unwrap();
        assert!(store.tokens_pre_update_backup_file_path().is_file());

        // Corrupt primary tokens.enc -> must recover from tokens.enc.bak
        std::fs::write(store.tokens_file_path(), b"{truncated").unwrap();
        let recovered_from_bak = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert_eq!(recovered_from_bak.tokens.sessions.len(), 1);
        assert_eq!(recovered_from_bak.tokens.sessions[0].secret_value, "lsid-secret-v1");

        // Corrupt both tokens.enc and tokens.enc.bak -> must recover from tokens.pre-update.enc
        std::fs::write(store.tokens_backup_file_path(), b"{corrupt").unwrap();
        let recovered_from_pre = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert_eq!(recovered_from_pre.tokens.sessions.len(), 1);
        assert_eq!(recovered_from_pre.tokens.sessions[0].secret_value, "lsid-secret-v1");

        // Lightweight downloads_history.json round-trip
        let mut dm = singularity_core::DownloadManager::default();
        dm.enqueue_download(
            "https://example.org/file.pdf",
            "file.pdf",
            None,
            Some("application/pdf"),
            Some(2048),
            true,
            None,
            now,
        );
        store.save_downloads_history(dm.records()).unwrap();
        let loaded_dl = store.load_downloads_history();
        assert_eq!(loaded_dl.len(), 1);
        assert_eq!(loaded_dl[0].filename, "file.pdf");

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_s1_pre_update_backup_purged_on_delete_clear_startup_and_transient_upsert_filtered() {
        let test_dir = unique_test_dir("singularity_s1_pre_update_and_upsert");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let now = unix_now();

        // 1. upsert_token must reject transient Google login cookies when kind == "cookie_session"
        store
            .upsert_token(EncryptedAuthTokenRecord {
                id: "Google::.accounts.google.com::__Host-GAPS".into(),
                provider: "Google".into(),
                domain: ".accounts.google.com".into(),
                path: "/".into(),
                token_name: "__Host-GAPS".into(),
                secret_value: "transient-challenge-cookie".into(),
                http_only: true,
                secure: true,
                same_site: Some("lax".into()),
                host_only: false,
                expires_unix: Some(now as i64 + 3600),
                updated_unix: now,
                kind: "cookie_session".into(),
            })
            .unwrap();
        assert!(
            store.tokens.sessions.is_empty(),
            "upsert_token must filter transient .accounts.google.com login cookies"
        );

        // 2. remove_tokens_by_provider_or_id must purge tokens.pre-update.enc so deleted tokens cannot resurrect
        store
            .upsert_token(EncryptedAuthTokenRecord {
                id: "Google::.google.com::__Secure-1PSID".into(),
                provider: "Google".into(),
                domain: ".google.com".into(),
                path: "/".into(),
                token_name: "__Secure-1PSID".into(),
                secret_value: "secret-a".into(),
                http_only: true,
                secure: true,
                same_site: Some("lax".into()),
                host_only: false,
                expires_unix: Some(now as i64 + 86_400),
                updated_unix: now,
                kind: "cookie_session".into(),
            })
            .unwrap();
        store.save_pre_update_tokens_backup().unwrap();
        assert!(store.tokens_pre_update_backup_file_path().is_file());
        assert_eq!(store.remove_tokens_by_provider_or_id("Google").unwrap(), 1);
        assert!(
            !store.tokens_pre_update_backup_file_path().exists(),
            "remove_tokens_by_provider_or_id must delete tokens.pre-update.enc"
        );

        // 3. clear_all_tokens must also purge tokens.pre-update.enc
        store
            .upsert_token(EncryptedAuthTokenRecord {
                id: "GitHub::.github.com::user_session".into(),
                provider: "GitHub".into(),
                domain: ".github.com".into(),
                path: "/".into(),
                token_name: "user_session".into(),
                secret_value: "secret-b".into(),
                http_only: true,
                secure: true,
                same_site: Some("lax".into()),
                host_only: false,
                expires_unix: Some(now as i64 + 86_400),
                updated_unix: now + 1,
                kind: "cookie_session".into(),
            })
            .unwrap();
        store.save_pre_update_tokens_backup().unwrap();
        assert!(store.tokens_pre_update_backup_file_path().is_file());
        store.clear_all_tokens().unwrap();
        assert!(
            !store.tokens_pre_update_backup_file_path().exists(),
            "clear_all_tokens must delete tokens.pre-update.enc"
        );

        // 4. purge_stale_pre_update_tokens_backup_at removes pre-update when tokens.enc is valid,
        //    but preserves it if both tokens.enc and tokens.enc.bak are corrupted.
        store.save_pre_update_tokens_backup().unwrap();
        purge_stale_pre_update_tokens_backup_at(&test_dir);
        assert!(
            !store.tokens_pre_update_backup_file_path().exists(),
            "startup maintenance must purge stale tokens.pre-update.enc when tokens.enc is healthy"
        );

        store.save_pre_update_tokens_backup().unwrap();
        std::fs::write(store.tokens_file_path(), b"{corrupt").unwrap();
        std::fs::write(store.tokens_backup_file_path(), b"{corrupt").unwrap();
        purge_stale_pre_update_tokens_backup_at(&test_dir);
        assert!(
            store.tokens_pre_update_backup_file_path().is_file(),
            "startup maintenance must preserve tokens.pre-update.enc if primary & backup are corrupted"
        );

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_sync_save_profile_and_delete_session_cancel_pending_async_snapshot() {
        let test_dir = unique_test_dir("singularity_fix05_sync_profile_race");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        store.record_history_in_memory("Sensitive Page", "https://sensitive.example/secret");
        store.profile.saved_tabs.push(SavedTabEntry {
            title: "Sensitive Tab".into(),
            url: "https://sensitive.example/secret".into(),
            media_time_sec: None,
            scroll_y: None,
            group_id: None,
            favicon_url: None,
            pinned: false,
        });

        // 1. Enqueue async profile snapshot with history, then immediately clear history and
        //    save synchronously before the 220ms coalescing window elapses.
        store.schedule_save_profile();
        store.profile.history.clear();
        store.save_profile().unwrap();
        store.flush_async_persistence();

        let loaded = load_profile(&test_dir).unwrap();
        assert!(
            loaded.history.is_empty(),
            "stale async profile snapshot must never resurrect history cleared by save_profile()"
        );
        let reopened = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert!(
            reopened.profile.history.is_empty(),
            "reopened store must observe empty history after sync save_profile()"
        );

        // 2. Enqueue async profile snapshot, then immediately delete the window session file.
        //    Flushing the async worker must NOT recreate the deleted session file.
        store.schedule_save_profile();
        store.delete_window_session();
        store.flush_async_persistence();
        assert!(
            !store.window_session_file_path().exists(),
            "stale async profile snapshot must never recreate a deleted window session file"
        );

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_async_save_profile_after_sync_save_invalidates_digest_cache() {
        let test_dir = unique_test_dir("singularity_fix05_digest_cache");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();

        // State A persisted asynchronously -> populates worker digest cache for (root, window_id).
        store.profile.default_search_engine = "brave".into();
        store.profile.history = vec![HistoryItem {
            title: "State A".into(),
            url: "https://state-a.example".into(),
            visited_unix: 1_700_000_001,
        }];
        let profile_a = store.profile.clone();
        store.schedule_save_profile();
        store.flush_async_persistence();
        assert_eq!(load_profile(&test_dir).unwrap().default_search_engine, "brave");

        // State B persisted synchronously -> must invalidate worker digest cache.
        store.profile.default_search_engine = "startpage".into();
        store.profile.history = vec![HistoryItem {
            title: "State B".into(),
            url: "https://state-b.example".into(),
            visited_unix: 1_700_000_002,
        }];
        store.save_profile().unwrap();
        assert_eq!(
            load_profile(&test_dir).unwrap().default_search_engine,
            "startpage"
        );

        // Revert back to exact State A and persist asynchronously -> worker must NOT skip write!
        store.profile = profile_a;
        store.schedule_save_profile();
        store.flush_async_persistence();

        let loaded = load_profile(&test_dir).unwrap();
        assert_eq!(
            loaded.default_search_engine, "brave",
            "async A -> sync B -> async A must persist A instead of skipping via stale digest cache"
        );
        assert_eq!(loaded.history.len(), 1);
        assert_eq!(loaded.history[0].url, "https://state-a.example");

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_sync_tokens_and_settings_cancel_pending_async_writes() {
        let test_dir = unique_test_dir("singularity_fix05_tokens_settings_race");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let now = unix_now();
        let tok = EncryptedAuthTokenRecord {
            id: "Google::.google.com::__Secure-1PSID".into(),
            provider: "Google".into(),
            domain: ".google.com".into(),
            path: "/".into(),
            token_name: "__Secure-1PSID".into(),
            secret_value: "secret-async-token".into(),
            http_only: true,
            secure: true,
            same_site: Some("lax".into()),
            host_only: false,
            expires_unix: Some(now as i64 + 86_400),
            updated_unix: now,
            kind: "cookie_session".into(),
        };

        // 1. Schedule async token save, then immediately clear_all_tokens() synchronously.
        store.tokens.sessions.push(tok.clone());
        store.schedule_save_tokens();
        store.clear_all_tokens().unwrap();
        store.flush_async_persistence();

        let reopened = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert!(
            reopened.tokens.sessions.is_empty(),
            "stale async tokens snapshot must never resurrect tokens wiped by clear_all_tokens()"
        );

        // 2. Schedule async settings write, then immediately overwrite via save_settings_toml().
        store.schedule_save_settings_toml("theme = \"stale\"\n".into());
        store.save_settings_toml("theme = \"fresh\"\n").unwrap();
        store.flush_async_persistence();
        assert_eq!(
            store.load_settings_toml().as_deref(),
            Some("theme = \"fresh\"\n"),
            "stale async settings.toml snapshot must never overwrite synchronous save_settings_toml()"
        );

        // 3. If a pending async token snapshot is superseded by an idempotent upsert_token(),
        //    the pending in-memory token must still be flushed synchronously and not lost.
        let tok2 = EncryptedAuthTokenRecord {
            id: "GitHub::.github.com::user_session".into(),
            provider: "GitHub".into(),
            domain: ".github.com".into(),
            path: "/".into(),
            token_name: "user_session".into(),
            secret_value: "secret-pending-gh".into(),
            http_only: true,
            secure: true,
            same_site: Some("lax".into()),
            host_only: false,
            expires_unix: Some(now as i64 + 86_400),
            updated_unix: now + 10,
            kind: "cookie_session".into(),
        };
        store.tokens.sessions.push(tok2.clone());
        store.schedule_save_tokens();
        store.upsert_token(tok2.clone()).unwrap();
        store.flush_async_persistence();

        let reopened2 = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert!(
            reopened2.tokens.sessions.iter().any(|t| t.id == tok2.id),
            "superseding a pending async token save with an idempotent upsert_token must still persist it"
        );

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_opt08_session_digest_skips_session_rewrite_on_history_only_edit() {
        let test_dir = unique_test_dir("singularity_opt08_session_digest");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        store.profile.saved_tabs = vec![SavedTabEntry {
            title: "Singularity".into(),
            url: "https://singularity.example/home".into(),
            media_time_sec: None,
            scroll_y: Some(100),
            group_id: None,
            favicon_url: None,
            pinned: false,
        }];
        store.save_profile().unwrap();

        let session_path = test_dir
            .join("sessions")
            .join(format!("{}.json", store.window_id()));
        assert!(session_path.is_file(), "window session file must exist after save_profile");
        let mtime_before = std::fs::metadata(&session_path)
            .unwrap()
            .modified()
            .unwrap();

        // Wait briefly so any rewrite would produce a distinct filesystem mtime
        std::thread::sleep(Duration::from_millis(35));

        // Mutate ONLY profile.history (session tabs/groups/geometry unchanged)
        store.record_history_in_memory("Rust Docs", "https://doc.rust-lang.org/std/");
        store.schedule_save_profile();
        store.flush_async_persistence();

        let mtime_after_history = std::fs::metadata(&session_path)
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(
            mtime_before, mtime_after_history,
            "history-only async save must NOT rewrite/fsync sessions/<wid>.json"
        );
        let profile_raw = std::fs::read_to_string(store.profile_file_path()).unwrap();
        assert!(
            profile_raw.contains("https://doc.rust-lang.org/std/"),
            "profile.json must still persist the updated history entry"
        );

        // Now mutate saved_tabs -> sessions/<wid>.json MUST be updated
        std::thread::sleep(Duration::from_millis(35));
        store.profile.saved_tabs.push(SavedTabEntry {
            title: "Second Tab".into(),
            url: "https://example.org/second".into(),
            media_time_sec: None,
            scroll_y: None,
            group_id: None,
            favicon_url: None,
            pinned: false,
        });
        store.schedule_save_profile();
        store.flush_async_persistence();

        let session_raw = std::fs::read_to_string(&session_path).unwrap();
        assert!(
            session_raw.contains("https://example.org/second"),
            "session file must update when saved_tabs changes"
        );

        // Verify schedule_atomic_file_write + backup mirror + flush_async_persistence
        let custom_file = test_dir.join("opt08_custom.json");
        let custom_bak = test_dir.join("opt08_custom.json.bak");
        store.schedule_atomic_file_write(custom_file.clone(), b"{\"ok\":true}".to_vec(), true);
        store.flush_async_persistence();
        assert_eq!(std::fs::read(&custom_file).unwrap(), b"{\"ok\":true}");
        assert_eq!(std::fs::read(&custom_bak).unwrap(), b"{\"ok\":true}");

        // Verify has_other_live_windows_at skips crash_checkpoint.json and own window_id
        std::fs::write(
            test_dir.join("sessions").join("crash_checkpoint.json"),
            b"{\"window_id\":\"crash_checkpoint\",\"pid\":1}",
        )
        .unwrap();
        assert!(!RoamingSingularityStore::has_other_live_windows_at(
            &test_dir,
            store.window_id()
        ));

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_rotate_master_key_and_purge_stale_pre_update_backup_no_deadlock() {
        let test_dir = unique_test_dir("singularity_bug05_rotate_purge_deadlock");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let now = unix_now();
        store
            .upsert_token(EncryptedAuthTokenRecord {
                id: "Google::.google.com::__Secure-1PSID".into(),
                provider: "Google".into(),
                domain: ".google.com".into(),
                path: "/".into(),
                token_name: "__Secure-1PSID".into(),
                secret_value: "bug05-concurrent-rotate-secret".into(),
                http_only: true,
                secure: true,
                same_site: Some("lax".into()),
                host_only: false,
                expires_unix: Some(now as i64 + 86_400),
                updated_unix: now,
                kind: "cookie_session".into(),
            })
            .unwrap();
        store.save_pre_update_tokens_backup().unwrap();
        let seed_pre_bytes = std::fs::read(store.tokens_pre_update_backup_file_path()).unwrap();

        const ITERATIONS: usize = 15;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let (done_tx, done_rx) = std::sync::mpsc::channel::<Result<RoamingSingularityStore, String>>();

        let purger_dir = test_dir.clone();
        let purger_barrier = std::sync::Arc::clone(&barrier);
        let purger_handle = std::thread::spawn(move || {
            let pre_path = purger_dir.join("tokens.pre-update.enc");
            for _ in 0..ITERATIONS {
                if !pre_path.is_file() {
                    let _ = atomic_write(&pre_path, &seed_pre_bytes);
                }
                purger_barrier.wait();
                purge_stale_pre_update_tokens_backup_at(&purger_dir);
            }
        });

        let rotator_barrier = std::sync::Arc::clone(&barrier);
        let rotator_handle = std::thread::spawn(move || {
            for iter in 0..ITERATIONS {
                rotator_barrier.wait();
                if let Err(err) = store.rotate_master_key() {
                    let _ = done_tx.send(Err(format!(
                        "rotate_master_key failed on iteration {iter}: {err}"
                    )));
                    return;
                }
            }
            let _ = done_tx.send(Ok(store));
        });

        let start = Instant::now();
        let rotated_store = done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("concurrent rotate_master_key and purge_stale_pre_update_tokens_backup_at must not deadlock")
            .expect("rotate_master_key must never fail or time out acquiring .tokens.lock");
        rotator_handle.join().expect("rotator thread panicked");
        purger_handle.join().expect("purger thread panicked");
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "15 concurrent rotate/purge iterations took unexpectedly long: {:?}",
            start.elapsed()
        );

        let reopened = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert_eq!(reopened.master_key, rotated_store.master_key);
        assert_eq!(reopened.tokens.sessions.len(), 1);
        assert_eq!(
            reopened.tokens.sessions[0].secret_value,
            "bug05-concurrent-rotate-secret"
        );

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_upsert_token_does_not_resurrect_revoked_token_at_equal_timestamp() {
        let test_dir = unique_test_dir("singularity_bug05_token_tombstone_eq");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let future_exp = unix_now() as i64 + 86_400;
        let make_tok = |updated_unix: u64, secret: &str| EncryptedAuthTokenRecord {
            id: "tok-1".into(),
            provider: "Google".into(),
            domain: ".google.com".into(),
            path: "/".into(),
            token_name: "__Secure-1PSID".into(),
            secret_value: secret.into(),
            http_only: true,
            secure: true,
            same_site: Some("lax".into()),
            host_only: false,
            expires_unix: Some(future_exp),
            updated_unix,
            kind: "cookie_session".into(),
        };

        store.upsert_token(make_tok(2000, "initial-secret")).unwrap();
        assert_eq!(store.tokens.sessions.len(), 1);

        let removed = store.remove_tokens_by_provider_or_id("tok-1").unwrap();
        assert_eq!(removed, 1);
        assert!(store.tokens.sessions.is_empty());

        // An in-flight upsert carrying the revoked token at the exact same updated_unix must NOT resurrect it.
        store.upsert_token(make_tok(2000, "initial-secret")).unwrap();
        assert!(
            store.tokens.sessions.is_empty(),
            "upsert_token must not resurrect a revoked token at equal updated_unix"
        );
        let reopened = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert!(
            reopened.tokens.sessions.is_empty(),
            "reopened store must not contain a token resurrected at equal updated_unix"
        );

        // An older stale upsert must also remain rejected.
        store.upsert_token(make_tok(1999, "older-secret")).unwrap();
        assert!(store.tokens.sessions.is_empty());

        // A strictly newer re-login (updated_unix = 2001) MUST succeed and persist to disk.
        store.upsert_token(make_tok(2001, "relogin-secret")).unwrap();
        assert_eq!(store.tokens.sessions.len(), 1);
        assert_eq!(store.tokens.sessions[0].updated_unix, 2001);
        assert_eq!(store.tokens.sessions[0].secret_value, "relogin-secret");

        let reopened_after_relogin = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert_eq!(reopened_after_relogin.tokens.sessions.len(), 1);
        assert_eq!(
            reopened_after_relogin.tokens.sessions[0].secret_value,
            "relogin-secret"
        );

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_feat01_saved_tab_entry_pinned_serde_and_legacy_compat() {
        // 1. Legacy JSON without `pinned` deserializes with `pinned == false`
        let legacy_json = r#"{"title":"Legacy","url":"https://legacy.example/page","scroll_y":120}"#;
        let legacy: SavedTabEntry = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.title, "Legacy");
        assert_eq!(legacy.url, "https://legacy.example/page");
        assert_eq!(legacy.scroll_y, Some(120));
        assert!(!legacy.pinned, "legacy SavedTabEntry JSON without `pinned` must default to false");

        // 2. JSON with `pinned: true` round-trips cleanly
        let pinned_entry = SavedTabEntry {
            title: "Dashboard".into(),
            url: "https://dash.example/app".into(),
            media_time_sec: None,
            scroll_y: None,
            group_id: None,
            favicon_url: Some("https://dash.example/favicon.ico".into()),
            pinned: true,
        };
        let serialized = serde_json::to_string(&pinned_entry).unwrap();
        assert!(serialized.contains("\"pinned\":true"));
        let decoded: SavedTabEntry = serde_json::from_str(&serialized).unwrap();
        assert!(decoded.pinned);
        assert_eq!(decoded.url, "https://dash.example/app");

        // 3. Session persistence round-trips pinned flag on disk and ignores legacy `pinned_tab_urls`
        let test_dir = unique_test_dir("singularity_feat01_pinned_tabs");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        store.profile.saved_tabs = vec![
            pinned_entry,
            SavedTabEntry {
                title: "Normal".into(),
                url: "https://normal.example/".into(),
                media_time_sec: None,
                scroll_y: None,
                group_id: None,
                favicon_url: None,
                pinned: false,
            },
        ];
        store.save_profile().unwrap();

        let loaded = load_profile(&test_dir).unwrap();
        assert_eq!(loaded.saved_tabs.len(), 2);
        assert!(loaded.saved_tabs[0].pinned);
        assert!(!loaded.saved_tabs[1].pinned);

        // Old profile JSON containing removed orphan `pinned_tab_urls` still deserializes cleanly
        let mut legacy_profile_val = serde_json::to_value(&loaded).unwrap();
        legacy_profile_val
            .as_object_mut()
            .unwrap()
            .insert("pinned_tab_urls".to_string(), serde_json::json!(["https://old.example"]));
        let parsed_legacy: UserProfile = serde_json::from_value(legacy_profile_val).unwrap();
        assert_eq!(parsed_legacy.saved_tabs.len(), 2);
        assert!(parsed_legacy.saved_tabs[0].pinned);

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_zone10_persist_worker_survives_panicking_custom_save() {
        let test_dir = unique_test_dir("singularity_zone10_worker_panic");
        let _ = std::fs::remove_dir_all(&test_dir);
        let store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();

        // Schedule a panicking custom save callback followed by a real atomic write
        store.schedule_file_save_fn(
            test_dir.join("panic_trigger.json"),
            Box::new(|| {
                panic!("simulated custom save panic");
            }),
        );
        let target = test_dir.join("after_panic.txt");
        store.schedule_atomic_file_write(target.clone(), b"still-alive".to_vec(), false);

        let t0 = Instant::now();
        store.flush_async_persistence();
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "flush_async_persistence must not hang after a panicking CustomSave"
        );
        assert_eq!(
            std::fs::read(&target).expect("worker must keep processing subsequent writes"),
            b"still-alive"
        );

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_zone10_atomic_write_and_symlink_hardening() {
        // atomic_write must reject paths without a filename
        assert!(atomic_write(Path::new("/"), b"nope").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let test_dir = unique_test_dir("singularity_zone10_symlinks");
            let _ = std::fs::remove_dir_all(&test_dir);
            std::fs::create_dir_all(&test_dir).unwrap();

            // Broken symlink at master.key must fail closed instead of regenerating a key
            symlink(test_dir.join("does_not_exist"), test_dir.join("master.key")).unwrap();
            let err = load_or_create_master_key(&test_dir)
                .expect_err("broken symlink master.key must fail closed");
            assert!(err.contains("non-regular"), "unexpected error: {err}");

            // Symlink at tokens.enc must be refused by load_encrypted_tokens_from_path
            let dummy_target = test_dir.join("dummy.bin");
            std::fs::write(&dummy_target, b"{}").unwrap();
            let tok_link = test_dir.join("tokens.enc");
            symlink(&dummy_target, &tok_link).unwrap();
            let err2 = load_encrypted_tokens_from_path(&tok_link, &[7u8; 32])
                .expect_err("symlink tokens.enc must fail closed");
            assert!(err2.contains("non-regular"), "unexpected error: {err2}");

            let _ = std::fs::remove_dir_all(&test_dir);
        }
    }

    #[test]
    fn test_zone10_tokens_batch_scrubs_disk_and_tombstone_prevents_resurrection() {
        let test_dir = unique_test_dir("singularity_zone10_tokens_scrub");
        let _ = std::fs::remove_dir_all(&test_dir);
        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();

        let now = unix_now();
        let future = Some(now as i64 + 86_400);
        let past = Some(now as i64 - 120);

        let valid_rec = EncryptedAuthTokenRecord {
            id: "Google::.google.com::SID".into(),
            provider: "Google".into(),
            domain: ".google.com".into(),
            path: "/".into(),
            token_name: "SID".into(),
            secret_value: "sid-secret-v1".into(),
            http_only: true,
            secure: true,
            same_site: Some("lax".into()),
            host_only: false,
            expires_unix: future,
            updated_unix: now.saturating_sub(10),
            kind: "cookie_session".into(),
        };
        let expired_rec = EncryptedAuthTokenRecord {
            id: "Google::.google.com::EXPIRED".into(),
            provider: "Google".into(),
            domain: ".google.com".into(),
            path: "/".into(),
            token_name: "HSID".into(),
            secret_value: "expired-secret".into(),
            http_only: true,
            secure: true,
            same_site: Some("lax".into()),
            host_only: false,
            expires_unix: past,
            updated_unix: now.saturating_sub(10),
            kind: "cookie_session".into(),
        };

        // Write both valid + expired directly to disk tokens.enc
        let disk_payload = RoamingTokensPlaintext {
            sessions: vec![valid_rec.clone(), expired_rec],
            saved_mullvad_account: None,
        };
        let encoded = encode_tokens_envelope(&disk_payload, &store.master_key).unwrap();
        write_tokens_encoded_with_backup(&test_dir, &encoded).unwrap();

        // Keep store in sync with valid_rec, then pass identical valid_rec in upsert_tokens_batch:
        // changed == 0, yet disk_needs_rewrite == true must scrub the expired record from disk!
        store.tokens.sessions = vec![valid_rec.clone()];
        let changed = store.upsert_tokens_batch(vec![valid_rec.clone()]).unwrap();
        assert_eq!(changed, 0);

        let raw_disk = load_encrypted_tokens(&test_dir, &store.master_key).unwrap();
        assert_eq!(
            raw_disk.sessions.len(),
            1,
            "expired disk record must be scrubbed when disk_needs_rewrite is true"
        );
        assert_eq!(raw_disk.sessions[0].id, valid_rec.id);

        // Metadata-only update (e.g. provider change at same updated_unix) must be detected and persisted
        let mut updated_meta = valid_rec.clone();
        updated_meta.provider = "Google Workspace".into();
        let meta_changed = store.upsert_tokens_batch(vec![updated_meta]).unwrap();
        assert_eq!(meta_changed, 1);
        let reloaded = load_encrypted_tokens(&test_dir, &store.master_key).unwrap();
        assert_eq!(reloaded.sessions[0].provider, "Google Workspace");

        let _ = std::fs::remove_dir_all(&test_dir);
    }

/// A crash or kill during startup used to leave the old checkpoint entry next to the restored
/// window's new session id, so the next launch opened the same window twice.
#[test]
fn restart_interrupted_during_startup_never_duplicates_or_loses_windows() {
    let dir = std::env::temp_dir().join(format!(
        "singularity-restore-dup-{}-{}",
        std::process::id(),
        generate_window_id()
    ));
    let sessions = dir.join("sessions");
    std::fs::create_dir_all(&sessions).unwrap();
    let session = |id: &str, host: &str, closed: bool, age: u64| {
        serde_json::json!({
            "window_id": id, "pid": 999_999_999u32, "updated_unix": unix_now() - age,
            "active_tab_index": 0, "tab_groups": [], "geometry": {},
            "tabs": [{ "title": host, "url": format!("https://{host}.example/") }],
            "closed_while_other_live": closed
        })
    };
    let a = session("win-1-aaaaaaaaaaaa", "a", false, 100);
    let b = session("win-1-bbbbbbbbbbbb", "b", false, 99);
    // Closed by the user long before the crash, but still listed by an older checkpoint.
    let closed = session("win-1-cccccccccccc", "c", true, 5_000);
    for s in [&a, &b, &closed] {
        let path = sessions.join(format!("{}.json", s["window_id"].as_str().unwrap()));
        std::fs::write(path, s.to_string()).unwrap();
    }
    let stale = session("win-1-cccccccccccc", "c", false, 5_000);
    std::fs::write(
        sessions.join("crash_checkpoint.json"),
        serde_json::json!([a, b, stale]).to_string(),
    )
    .unwrap();

    // Each launch dies before any window saves again.
    for launch in 0..3 {
        crate::crash_guard::mark_planned_restart(&dir);
        let store = RoamingSingularityStore::open_at(dir.clone()).expect("open");
        let mut urls: Vec<String> =
            store.profile.saved_tabs.iter().map(|t| t.url.clone()).collect();
        for id in &store.pending_restore_window_ids {
            let rp = RoamingSingularityStore::consume_window_restore_handoff(&dir, id).unwrap();
            assert!(is_valid_window_id(&rp.window_id) && rp.window_id != store.window_id());
            urls.extend(rp.tabs.into_iter().map(|t| t.url));
        }
        urls.sort();
        assert_eq!(urls, ["https://a.example/", "https://b.example/"], "launch {launch}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// After a crash, Windows gave the browser's old process id to another application. The dead windows
/// then counted as still open and the next launch started empty.
#[cfg(target_os = "windows")]
#[test]
fn windows_come_back_when_another_application_took_the_old_process_id() {
    let dir = std::env::temp_dir().join(format!(
        "singularity-restore-pid-{}-{}",
        std::process::id(),
        generate_window_id()
    ));
    let sessions = dir.join("sessions");
    std::fs::create_dir_all(&sessions).unwrap();
    let mut other = std::process::Command::new("ping")
        .args(["-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::fs::write(
        sessions.join("win-1-aaaaaaaaaaaa.json"),
        serde_json::json!({
            "window_id": "win-1-aaaaaaaaaaaa", "pid": other.id(), "updated_unix": unix_now(),
            "active_tab_index": 0, "tab_groups": [], "geometry": {},
            "tabs": [{ "title": "a", "url": "https://a.example/" }],
            "closed_while_other_live": false
        })
        .to_string(),
    )
    .unwrap();
    assert!(is_process_alive(other.id()));
    let store = RoamingSingularityStore::open_at(dir.clone()).expect("open");
    let urls: Vec<&str> = store.profile.saved_tabs.iter().map(|t| t.url.as_str()).collect();
    let _ = other.kill();
    let _ = other.wait();
    assert_eq!(urls, ["https://a.example/"]);
    let _ = std::fs::remove_dir_all(&dir);
}
