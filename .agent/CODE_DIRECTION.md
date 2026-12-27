# Direction de Code, Sécurité & Workflow — Singularity Browser

---

## 1. Principes d'architecture Rust

* **100 % Rust natif (Edition 2021, resolver 2)** : zéro Electron, zéro Node.js au runtime, zéro bundler frontend.
* **Dépendances centralisées** dans le `[workspace.dependencies]` du `Cargo.toml` racine ; toujours exécuter builds et tests avec `--locked`.
* **Profil release durci** (`Cargo.toml` `[profile.release]`) : `opt-level = 2`, `lto = "thin"`, `codegen-units = 16`, `panic = "abort"`, `strip = "symbols"`, `debug = 0`, `overflow-checks = true` (avec surcharges ciblées `opt-level = 3` pour les crates crypto/compression/DSP/adblock chauds et `opt-level = "z"` pour les crates froids ; seul `[profile.dist]` utilise `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`).
* **Séparation des responsabilités par crate** :
  * Logique métier pure (cryptographie, filtres réseau, DNS, CRDT, traduction, media DSP, registre paramètres, stores, omnibox, page tools, browser extras) → 14 crates dédiés sans dépendance Win32/GUI, 100 % testables sur Linux et Windows.
  * Orchestration OS, CEF 150, WebView2 DRM, boucle `tao` et serveur HTTP loopback → `crates/singularity-ui`.
* **Zéro panic silencieux sur entrées non fiables** : gérer toutes les erreurs réseau, parsing JSON/HTML/manifest, I/O disque et FFI proprement (`Result`, `Option`, fail-closed sur la sécurité).

---

## 2. Invariants de Sécurité Non-Négociables

Ces invariants sont vérifiés automatiquement par les tests dans `crates/singularity-ui/tests/source_invariants.rs` (ainsi que `win32_invariants.rs`, `ui_app_js_fixes.rs` et les 3 suites `redteam_round1_*.rs`) :

1. **Sandbox strict des iframes** : `SINGULARITY_UI_HTML` ne doit **jamais** contenir `allow-same-origin`.
2. **Zéro secret maître en JS** : ne **jamais** stocker `sessionMasterCache` ou le mot de passe maître du Vault côté JavaScript ; le chiffrement Argon2id + XChaCha20-Poly1305 vit exclusivement en Rust avec `zeroize::Zeroizing`.
3. **IPC Loopback authentifié** : chaque requête `/api/*` exige le header `X-Singularity-Token` (jeton aléatoire 256-bit généré au démarrage, remplacé dans `__SINGULARITY_IPC_TOKEN__`) + protection contre le DNS rebinding.
4. **Auto-updater fail-closed** : vérification obligatoire de l'hôte HTTPS GitHub allowlisté, du hash `SHA256SUMS.txt` (en-tête signé `# Singularity-Release:`) et de la signature **Ed25519** (`SHA256SUMS.txt.sig`). Les builds release (`#[cfg(not(debug_assertions))]`) refusent toujours les mises à jour non signées ; seuls les builds debug/test exposent `SINGULARITY_ALLOW_UNSIGNED_DEV_UPDATE=1`, et les scripts `dist/` exposent `-AllowUnsigned` / `SINGULARITY_ALLOW_UNSIGNED=1` uniquement si la clé effective est vidée en dev/test.
5. **Confidentialité par défaut** :
   * Cast (`singularity-cast`) : **0 socket réseau ouvert** tant que l'utilisateur n'a pas déclenché une découverte opt-in.
   * Traduction (`singularity-translate`) & Breach Bloom : 100 % local/offline.
   * `Sec-GPC: 1` injecté dans CEF ; zéro télémétrie Chromium (`chromium/args.gn`).
6. **Sécurité DOM frontend** : préférer `textContent`, `createElement` et `replaceChildren()` à `innerHTML` sur toute donnée venant d'URLs, titres de pages, historique, extensions ou API.

---

## 3. Règles Frontend (`crates/singularity-ui/assets/ui/*` via `src/ui_app.rs`)

* **Vanilla HTML/CSS/JS modulaire** : réparti dans `crates/singularity-ui/assets/ui/{head.html,styles.css,body.html,app.js,tail.html}`, chargé dynamiquement en debug et embarqué byte-à-byte (`concat!(include_str!(...))`) dans `SINGULARITY_UI_HTML` en release par `crates/singularity-ui/src/ui_app.rs` (501 lignes).
* **Performance haute densité (30–50+ onglets)** :
  * Réconciliation DOM incrémentale par clé (`data-tab-id`) dans `renderTabs()` et mise à jour O(1) d'un onglet unique via `updateSingleTabPill()` — ne jamais reconstruire tout le strip sur un changement de titre/favicon.
  * Aucun reflow coûteux sur `scroll` / `mousemove` ; écouteurs `passive: true` lorsque `preventDefault()` n'est pas nécessaire.
* **Synchronisation `bar-only` ↔ `set_overlay` / `set_chrome_layout`** :
  * Quand une page web CEF est active (`body.bar-only`), `ui_browser` est réduit à `80px` de haut.
  * Tout menu qui déborde sous les `80px` (suggestions Omnibox, popovers, modales, palette) **doit** passer par `anyOverlayActive()` + `syncOverlayState()` (`set_overlay: true/false`) et activer `#v3-overlay-scrim` pour fermeture au clic extérieur.
  * Tout bandeau persistant qui doit laisser la page web visible dessous (ex. `Ctrl+F` Find Bar) **doit** utiliser `set_chrome_layout { top_bar_extra_px }` au lieu de `set_overlay: true`.
  * Toute sidebar ancrée (Sidebar `340px`, Rail vertical `230px`) **doit** synchroniser `left_sidebar_px` via `syncChromeInsets()` ET décaler `#stage-viewport` / `#settings-modal` via classes `body.v3-sb-open` / `body.vertical-tabs`.
* **Validation obligatoire avant commit** :
  * `node --check crates/singularity-ui/assets/ui/app.js` (0 erreur syntaxique).
  * Vérifier l'équilibre des accolades `{` / `}` de `crates/singularity-ui/assets/ui/styles.css`.
  * Vérifier l'unicité de tous les `id="..."` HTML dans `assets/ui/*.html` (0 doublon).

---

## 4. Règles Windows CEF 150 & Stabilité Processus

* **Pure Chromium CEF Alloy** : toujours définir `wi.runtime_style = RuntimeStyle::ALLOY` et attacher un `SingularityCefClient` valide sur tous les navigateurs et popups (y compris popups d'extensions). Architecture multi-processus Chromium avec un seul Browser Process partagé.
* **Win32 Compositing** : conserver `WS_CLIPCHILDREN` (`ensure_win32_clip_children`) sur la fenêtre parente `tao` afin qu'elle ne repeigne jamais en noir par-dessus les `HWND` enfants CEF/WebView2.
* **Shutdown propre garanti** :
  * Conserver `Win32ShutdownSentinel` (`WM_QUERYENDSESSION` / `WM_ENDSESSION`) dans `crash_guard.rs`.
  * Dans `Event::LoopDestroyed` (`crates/singularity-ui/src/server/windows_loop.rs`), appeler `flush_live_crash_checkpoint` et `mark_planned_restart` **AVANT** `st.close_cleanly()` afin qu'un redémarrage Windows ne génère jamais de faux rapport de crash.
* **Hybrid DRM** : router les domaines Widevine VMP / PlayReady (Netflix, etc.) vers `drm_webview.rs` (WebView2 signé via `wry 0.57` / `webview2-com 0.39`) et les autres sites vers `cef_runtime.rs`.

---

## 5. Invariants de Tests à Préserver (`crates/singularity-ui/tests/source_invariants.rs`)

Avant toute modification de `crates/singularity-ui/assets/ui/*`, `src/ui_app.rs` ou `src/server/*`, vérifier que les assertions suivantes restent intactes :
* `APPLE_BAR_LOGICAL_HEIGHT: f64 = 80.0` et `APPLE_BAR_LOGICAL_HEIGHT + (self.top_bar_extra_logical_px as f64)` (`src/server/{mod.rs,windows_state.rs}`)
* `app-region: drag;` / `-webkit-app-region: drag;` / `app-region: no-drag;` / `-webkit-app-region: no-drag;`
* `body.is-maximized .rz`, `triggerTitlebarMaximize`
* `body.bar-only #toast` avec `top: 7px;` et `height: 32px;`
* `.tab-pill` de base conservant `flex: 0 1 172px;` et `width: 172px;` (surchargé par `.tab-strip-row .tab-pill { flex: 1 1 220px; width: 220px; ... }`)
* `.apple-bar.tabs-expanded`, `function syncOmnibarLayout(`
* `grid-template-columns: minmax(0, 1fr)` sur `.nav-toolbar-row`
* Absence de `|| strip.scrollWidth > strip.clientWidth + 4`, `top: 46px;`, `top: 48px;`, `top: 50px;`, `max-width: 48px;`, `max-width: 82px;`, `max-width: 132px;`
* Marqueurs v3 (`initSingularityV3Shell`, `window.__v3`), motion (`--ease-spring:`, `initSingularitySatisfyingMotion`, `prefers-reduced-motion: reduce`) et version synchronisée (`env!("CARGO_PKG_VERSION")` et `vX.Y.Z` dans `#sidebar-ver-label`).

---

## 6. Procédure de Release Canonique (alignée sur `AGENT.md`)

Lors du passage en version `X.Y.Z`, suivre **exactement** cette checklist unique :
1. Commiter le correctif proprement (`fix(...)`, `feat(...)`, `perf(...)`) avec un test de non-régression dédié.
2. Incrémenter la version (`vX.Y.Z` → `vX.Y.(Z+1)`) dans **tous** les emplacements synchronisés :
   - `Cargo.toml` (`[workspace.package] version = "X.Y.Z"`)
   - `Cargo.lock` (régénérer uniquement le workspace via `cargo update --workspace`)
   - `.github/workflows/release.yml` (description d'exemple `e.g. vX.Y.Z`)
   - `crates/singularity-ui/assets/ui/body.html` (`#sidebar-ver-label` → `vX.Y.Z`)
   - `crates/singularity-ui/tests/source_invariants.rs` (assertions `CARGO_PKG_VERSION` et `vX.Y.Z`, L640–L3543)
   - *(Note : `crates/singularity-ui/build.rs` et `crates/singularity-installer/build.rs` lisent `CARGO_PKG_VERSION_MAJOR/MINOR/PATCH` automatiquement — ne pas éditer `FILEVERSION`/`PRODUCTVERSION` à la main.)*
3. Vérifier localement :
   ```bash
   node --check crates/singularity-ui/assets/ui/app.js
   cargo test --workspace --locked
   cargo build --release --locked -p singularity-app   # Windows (Linux : --bin singularity)
   ```
4. Commiter le bump, créer le tag annoté et pousser `main` + le tag :
   ```bash
   git commit -m "chore(release): bump version to vX.Y.Z"
   git tag -a vX.Y.Z -m "Singularity Browser vX.Y.Z"
   git push origin main
   git push origin vX.Y.Z
   ```
5. Surveiller le workflow GitHub Actions (`Build & Publish Verified Release Assets`) jusqu'à publication complète :
   ```bash
   gh run list -R MyMasha/Singularity --limit 3
   gh run watch <run-id> -R MyMasha/Singularity --interval 15 --exit-status
   gh release view vX.Y.Z -R MyMasha/Singularity
   ```
6. Analyser l'installeur publié avec Windows Defender : commandes dans [`../AGENT.md`](../AGENT.md) §1.3.
