# Feuille de Route — Singularity Browser (`v3.0.66` → `v3.x`)

Le workspace **Singularity Browser v3.0.66** regroupe **17 crates Rust** modulaires (`singularity-core`, `singularity-vault`, `singularity-sync`, `singularity-translate`, `singularity-media`, `singularity-cast`, `singularity-chromium-ffi`, `singularity-net-mullvad`, `singularity-settings-registry`, `singularity-browser-stores`, `singularity-omnibox`, `singularity-page-tools`, `singularity-browser-extras`, `singularity-browser-data`, `singularity-ui`, `singularity-installer`), avec CI automatisée (`cargo test --workspace --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `node --check`), 6 suites d'intégration (`tests/*`), 285 routes `"/api/`, 36 pages `browser://`, et interface modulaire (`assets/ui/` + `src/server/`).

---

## Éléments Terminés (`v3.0.4` → `v3.0.30`)

- [x] **Découpage de `ui_app.rs` & `server.rs`** : assets séparés dans `crates/singularity-ui/assets/ui/{head.html,styles.css,body.html,app.js,tail.html}` et serveur découpé en 11 sous-modules (`src/server/{mod,http,routes,proxy,favicon,local_media,win32_native,windows_state,windows_tabs,windows_loop,tests}.rs`) + 5 crates domaine extraits.
- [x] **Nettoyage du warning Linux `WINHTTP_OPTION_CONNECTION_INFO` & Zéro warning Clippy** : tous les crates compilent sans warning sous `clippy --all-targets -- -D warnings`.
- [x] **Migration GitHub Actions Node 24 + Workflow CI dédié** : `.github/workflows/release.yml` migré sur les SHAs Node 24 vérifiés (`actions/checkout`, `actions/cache`, `actions/upload-artifact`, `actions/download-artifact`), `sparse-checkout` sur le job de signature, clé éphémère Ed25519 en dry-run (`publish: false`), et création de `.github/workflows/ci.yml`.
- [x] **Durcissement Cryptographique & Sécurité Core (`v3.0.30`)** :
  - `singularity-installer` : remplacement de la crypto maison par `sha2` + `ed25519-dalek::VerifyingKey::verify_strict`.
  - `singularity-vault` : support complet **ES256 (COSE -7, NIST P-256 + SHA-256 + RFC 6979)** en Rust pur + défaut Argon2id relevé à **64 MiB / 3 itérations / 2 threads** + validation stricte `rp_id` dans `enroll_new`.
  - `singularity-sync` : chiffrement des trames LAN TCP par **X25519 éphémère/statique + HKDF-SHA256 + XChaCha20-Poly1305** (zéro fuite de `chain_id`/`device_id`/`collection`/`seq`) et `accept()` non bloquant avec deadline stricte.
  - `singularity-core` : `CREATE_NO_WINDOW` sur les sous-processus DoH Windows, bootstrap IP explicite / rejet fail-closed des endpoints DoH custom non bootstrappés, consultation de `DnsFallbackPolicy`, et garde explicite `u32::MAX` dans `compress_lossless`.
  - `singularity-chromium-ffi` : suppression de l'UB C-ABI `bool` (`u8` dans `CChromiumInitParams`), scan C-string borné dans `validate_c_str_bounded`, `build.rs` fail-closed sur `chromium/args.gn`, UA aligné `Chrome/150.0.0.0`.
  - `singularity-translate` / `singularity-media` / `singularity-cast` : écritures atomiques + framing préfixé en longueur anti-NUL, `HardwareDecodeBackend::VideoToolbox` macOS, nettoyage du fichier partiel dans `DirectStreamRecorder::start_recording`, filtre passe-bas anti-aliasing avant décimation 48k→16k, UA UPnP `Singularity/3.0`.
- [x] **Finitions UX & Branchements CEF (`v3.0.5` → `v3.0.66`)** : indicateur audio/sourdine par onglet, onglets épinglés, Hover Cards, barre de favoris persistante, panneau Sécurité/SSL sur le cadenas Omnibar, enregistrement navigateur par défaut Windows 11 24H2 (`UserChoiceLatest`), sauvegarde `config.toml` dans `scripts/setup-fast-build.ps1`, 4 thèmes nature (`foret`, `ocean`, `riviere`, `montagnes`) + modes de surface `soleil_dark` / `soleil_light`, 3 suites `redteam_round1_*.rs`, et primitive backend CDP `cdp_capture_screenshot_for_url` (`Page.captureScreenshot`) dans `crates/singularity-ui/src/cef_runtime.rs:17300-17322`.

---

## Prochaines Étapes (`v3.1+`)

### P1 — Branchements Natifs CEF & Expérience Quotidienne
- [ ] **Capture d'écran intégrée — UI & Export** *(backend CDP déjà livré via `cdp_capture_screenshot_for_url` dans `crates/singularity-ui/src/cef_runtime.rs:17300-17322`)* : finaliser le câblage de `crates/singularity-page-tools/src/page_tools.rs` et de l'éditeur de sélection de zone, copie presse-papiers et export PNG/PDF/MHTML.
- [ ] **Lecteur PDF natif enrichi** : barre PDF cohérente avec les 10 thèmes et le mode clair (zoom, recherche, table des matières, rotation, annotations légères).
- [ ] **Relais WAN optionnel pour `singularity-sync`** : compléter la synchronisation LAN chiffrée et le dossier chiffré par un relais WebSocket/QUIC zero-knowledge auto-hébergeable entre réseaux distants (`self_hosted_relay_url` actuellement `None`).
- [ ] **Téléchargements CEF → `singularity-core::downloader`** : unifier totalement la progression temps réel, pause/reprise et vérification SHA-256 entre le gestionnaire natif CEF et le popover Downloads (`Ctrl+J`).

### P2 — Multi-Plateforme & Distribution Production
- [ ] **Interface native Linux Desktop (CEF Linux / GTK / Wayland-X11)** : porter la boucle de fenêtrage native `tao` + CEF (aujourd'hui `#[cfg(target_os = "windows")]`) sous Linux.
- [ ] **Support macOS (`aarch64-apple-darwin` / `x86_64-apple-darwin`)** : intégration CEF macOS + VideoToolbox natif + bundle `.app` / `.dmg`.
- [ ] **Signature Authenticode Windows** : signer `singularity.exe` et `Singularity-setup.exe` avec un certificat code-signing EV / Azure Trusted Signing (en plus d'Ed25519 interne) pour éliminer les alertes Windows Defender SmartScreen. **Priorité relevée** : Defender a bloqué l'installeur v3.0.65 (voir `KNOWN_ISSUES.md`).

### P3 — Qualité & Tests Visuels Automatisés
- [ ] **Tests E2E visuels automatisés** : harnais headless Chromium/Playwright optionnel en CI vérifiant les captures visuelles (1 onglet, 35 onglets, mode `bar-only`, Sidebar, Omnibox dropdown, Find Bar, **10 thèmes + modes de surface dont `soleil_light`**).
