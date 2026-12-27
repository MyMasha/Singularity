# AGENT.md — Règles & Workflow Agent pour Singularity Browser

Ce fichier définit les règles opérationnelles obligatoires pour tout agent travaillant sur **Singularity Browser** (`MyMasha/Singularity`). Complète la documentation détaillée du dossier [`.agent/`](.agent/README.md).

---

## 1. Règles d'Or du Projet

### 1.1 Lancer les tâches en `/swarm` via des sub-agents
- Pour toute tâche non triviale (multi-fichiers, bug complexe, feature complète, refactor, audit), **déléguer le travail en mode `/swarm` avec des sub-agents spécialisés** (ou `invoke_subagent` si `/swarm` n'est pas actif).
- **Découpage sans collision** : un worker par zone/fichier indépendant (ex. `cef-runtime`, `win32-ui`, `frontend-js`, `tests`), en précisant explicitement ce que chaque worker possède et ne doit pas toucher.
- **Vérificateur dédié** : assigner au moins un worker `verifier` chargé de relire le diff, lancer `cargo test --workspace --locked`, vérifier la syntaxe JS/CSS/Win32 et tester l'application avant validation.
- **Briefs autonomes** : chaque worker démarre à froid — fournir le contexte exact, les fichiers cibles et le critère de fin (`[done]`).

### 1.2 Tester le navigateur en local dès que possible
Avant de considérer un changement terminé, tester le plus près possible des conditions réelles :
- **Sur Windows (environnement local avec CEF 150 — mode debug offline recommandé)** :
  1. Préparer une seule fois le cache offline (CEF 150 + `cargo fetch --locked`) :
     ```powershell
     .\scripts\prepare-local-offline.ps1
     ```
  2. Boucle debug/test/patch 100 % hors-ligne (profil isolé dans `.debug-offline/`, registre Windows & `%APPDATA%\.singularity` intacts, voir [`.agent/LOCAL_OFFLINE_DEBUG.md`](.agent/LOCAL_OFFLINE_DEBUG.md)) :
     ```powershell
     .\scripts\debug-offline.ps1 -Mode test
     .\scripts\debug-offline.ps1 -Mode smoke
     .\scripts\debug-offline.ps1 -Mode launch
     ```
  3. Vérifier visuellement les zones touchées : fenêtres principales, menus contextuels (`page_context_menu`, `tab_context_menu`), popovers flottants, popups d'extensions, barre d'onglets, téléchargements et permissions (avec le test lab loopback `http://127.0.0.1:4173/`).
  4. Vérifier l'absence de tout rapport `crash-*.txt` dans `.debug-offline\profile\crashes\` et inspecter `.debug-offline\cef.log`.
- **Sur Linux / VM distante (sans GUI Windows)** :
  1. Exécuter la suite complète : `./scripts/debug-offline.sh test` (ou `cargo test --workspace --locked --offline`).
  2. Compiler le binaire release : `cargo build --release --locked --bin singularity`.
  3. Valider le boot moteur isolé (`./scripts/debug-offline.sh verify`), le serveur test lab local (`python3 scripts/offline-test-server.py`), la syntaxe JS (`node --check crates/singularity-ui/assets/ui/app.js`) ainsi que le parsing Rust des fichiers Windows-only (`rustfmt --edition 2021 --emit stdout crates/singularity-ui/src/cef_runtime.rs crates/singularity-ui/src/server/windows_state.rs crates/singularity-ui/src/server/windows_loop.rs >/dev/null`).
  4. S'appuyer sur le job `build-windows` de GitHub Actions qui exécute de vrais smoke tests CEF Windows end-to-end.

### 1.2 bis Ne jamais toucher au navigateur de l'utilisateur
- Il tourne souvent pendant les tests. **Arrêter uniquement le PID exact lancé par le test** ; jamais `taskkill /T`, jamais `timeout`/`kill` de Git Bash autour d'un navigateur, jamais d'arrêt par nom.
- `%APPDATA%\.singularity` et `%LOCALAPPDATA%\Programs\Singularity` sont en lecture seule : toujours `--roaming-dir` avec un profil isolé.
- Reprise par un nouvel agent : [`.agent/PROMPT_REPRISE.md`](.agent/PROMPT_REPRISE.md).

### 1.3 Toujours Release après validation
Après chaque correctif de bug, amélioration UI ou nouvelle fonctionnalité validée, **toujours enchaîner jusqu'à la release GitHub complète** (sauf demande explicite contraire) :
1. Commiter le correctif proprement (`fix(...)`, `feat(...)`, `perf(...)`) avec un test de non-régression dédié.
2. Incrémenter la version (`vX.Y.Z` → `vX.Y.(Z+1)`) dans **tous** les emplacements synchronisés :
   - `Cargo.toml` (`[workspace.package] version = "X.Y.Z"`)
   - `Cargo.lock` (régénérer uniquement le workspace via `cargo update --workspace`)
   - `.github/workflows/release.yml` (description d'exemple `e.g. vX.Y.Z`)
   - `crates/singularity-ui/assets/ui/body.html` (`#sidebar-ver-label` → `vX.Y.Z`)
   - `crates/singularity-ui/tests/source_invariants.rs` (assertions `CARGO_PKG_VERSION` et `vX.Y.Z`)
   - *(Note : `crates/singularity-ui/build.rs` et `crates/singularity-installer/build.rs` lisent `CARGO_PKG_VERSION` automatiquement.)*
3. Vérifier localement :
   ```bash
   cargo test --workspace --locked
   cargo build --release --locked -p singularity-app   # Windows (Linux : --bin singularity)
   ```
4. Commiter le bump, créer le tag annoté et pousser `main` + le tag :
   ```bash
   git commit -m "chore(release): bump version to vX.Y.Z"
   git tag -a vX.Y.Z -m "Singularity Browser vX.Y.Z"
   git push origin main
   # Attendre que la CI de `main` soit verte sur ce commit : elle prépare le build release
   # (`release-build-windows`) que le tag réutilise au lieu de tout recompiler.
   git push origin vX.Y.Z
   ```
5. **Surveiller le workflow GitHub Actions** (`Build & Publish Verified Release Assets`) jusqu'à publication complète :
   ```bash
   gh run list -R MyMasha/Singularity --limit 3
   gh run watch <run-id> -R MyMasha/Singularity --interval 15 --exit-status
   gh release view vX.Y.Z -R MyMasha/Singularity
   ```
   Si un job échoue (ex. compilation MSVC Windows), corriger immédiatement avant de conclure.
6. **Analyser l'installeur publié avec Windows Defender** (la v3.0.65 a été bloquée chez l'utilisateur), dans un dossier vide et sans le lancer :
   ```powershell
   gh release download vX.Y.Z -p Singularity-setup.exe -D <dossier-vide>
   & "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -DisableRemediation -File <dossier-vide>\Singularity-setup.exe
   ```
   En cas d'alerte : prévenir l'utilisateur, comparer le SHA-256, ne jamais désactiver Defender ni ajouter d'exclusion.

### 1.4 Singularity BETA (branche `BETA`)
- La branche `BETA` porte le moteur Chromium le plus récent et les options en test. `main` reste la version stable.
- **C'est le numéro de version qui décide** : `X.Y.Z-beta.N` = BETA, `X.Y.Z` = stable. Ne jamais mettre une version `-beta` sur `main`.
- Les deux versions s'installent côte à côte : la BETA utilise `%APPDATA%\.singularity-beta`, `Programs\Singularity-BETA`, ses propres clés de registre et raccourcis. Tout nom visible par Windows vient de `singularity-channel`, jamais d'un texte en dur.
- **Ne jamais ouvrir un profil stable avec la BETA** : un profil Chromium ouvert par un moteur plus récent ne se rouvre plus avec l'ancien.
- Un tag `vX.Y.Z-beta.N` publie une « pre-release » GitHub : `releases/latest`, lu par la version stable, ne la propose pas. La BETA ne prend que des versions `-beta`.
- Une option ajoutée à la page BETA (`BETA_OPTIONS` dans `app.js`) doit avoir un effet réel ; `tests/beta_channel.rs` le vérifie.

---

## 2. Architecture Actuelle du Workspace

Workspace 100 % Rust (Edition 2021, 18 crates sous `crates/`), Pure Chromium CEF 150 (Alloy) + Hybrid DRM WebView2 + UI OLED embarquée :

| Zone | Fichiers clés |
| :--- | :--- |
| **UI Frontend (HTML/CSS/JS)** | `crates/singularity-ui/assets/ui/{head.html,body.html,tail.html,styles.css,app.js}` (chargés/embarqués par `crates/singularity-ui/src/ui_app.rs`) |
| **CEF 150 Runtime & Hybrid DRM** | `crates/singularity-ui/src/{cef_runtime.rs,drm_webview.rs,extensions.rs,adblock_cache.rs,wasapi_loopback.rs}` |
| **Serveur Loopback & Boucle Win32 / `tao`** | `crates/singularity-ui/src/server/{mod.rs,http.rs,routes.rs,proxy.rs,favicon.rs,local_media.rs,win32_native.rs,windows_state.rs,windows_tabs.rs,windows_loop.rs,tests.rs}` |
| **API REST v3 (285 routes `/api/*`)** | `crates/singularity-ui/src/api_v3/{mod.rs,routes_browsing.rs,routes_downloads_media.rs,routes_extensions_perf.rs,routes_internal.rs,routes_tools_privacy.rs,routes_vault.rs,routes_workspace_sync.rs,tests.rs}` |
| **Stockage chiffré & Persistance** | `crates/singularity-ui/src/roaming_store/{mod.rs,cookies.rs,crypto.rs,persist_worker.rs,tests.rs}` |
| **Crash Guard, Updater Ed25519 & Utilitaires** | `crates/singularity-ui/src/{crash_guard.rs,updater.rs,winhttp_client.rs,default_browser.rs,offline_debug.rs,mullvad_cli.rs,prism.rs,tab_snapshot.rs,common.rs,shell.rs}` |
| **Crates Domaine (14)** | `singularity-{core,vault,net-mullvad,media,settings-registry,chromium-ffi,sync,translate,cast,browser-stores,omnibox,page-tools,browser-extras,browser-data}` |
| **Canal stable / BETA (noms Windows, profil, mises à jour)** | `crates/singularity-channel/src/lib.rs` |
| **Installeur SFX Windows** | `crates/singularity-installer/src/main.rs` |
| **Tests d'intégration, Red Team & Invariants (6 suites)** | `crates/singularity-ui/tests/{source_invariants.rs,ui_app_js_fixes.rs,win32_invariants.rs,redteam_round1_api_server.rs,redteam_round1_frontend_ux.rs,redteam_round1_scripts_installer.rs}` |

---

## 3. Pièges Critiques & Invariants à Respecter Absolument

### 3.1 Win32 / `tao` — Popovers, Menus contextuels et Popups d'extensions
- **Jamais `.with_undecorated_shadow(true)` sur une fenêtre `WS_POPUP` non redimensionnable** (`floating_popover`, `ext_popup` sans décorations) : dans `tao 0.37`, cette option ajoute une marge `WM_NCCALCSIZE` de `7px` gauche/droite/bas + `1px` haut qui s'affiche en contour blanc/Aero Basic dès que `WS_CAPTION | WS_THICKFRAME` sont retirés. Toujours utiliser `.with_undecorated_shadow(false)`.
- **Nettoyage des styles Win32** (`enforce_floating_popover_style_win32`) : retirer `WS_CAPTION | WS_BORDER | WS_DLGFRAME | WS_THICKFRAME | WS_SYSMENU | WS_MAXIMIZEBOX | WS_MINIMIZEBOX | WS_MAXIMIZE | WS_MINIMIZE` et les styles étendus `WS_EX_APPWINDOW | WS_EX_WINDOWEDGE | WS_EX_DLGMODALFRAME | WS_EX_CLIENTEDGE | WS_EX_STATICEDGE`, tout en ré-appliquant `DWMWA_BORDER_COLOR = DWMWA_COLOR_NONE` et `DWMWA_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND`.
- **Démasquage sans flash** : toujours appliquer `set_visible(true)` + `enforce_floating_popover_style_win32(hwnd)` **avant** `set_win32_window_cloaked(hwnd, false)`.
- **Interdit dans `src/server/`** : ne jamais utiliser (ni même mentionner en commentaire) `WM_NCPAINT` ou `SetWindowSubclass` (vérifié par `source_invariants.rs`).

### 3.2 CEF 150 — Interdiction absolue de ré-entrance `RefCell`
- **Ne jamais invoquer un callback CEF** (`callback.cont(...)`, `callback.cancel()`, `.resolve(...)`, `.dismiss(...)`) ni `Drop` un objet FFI CEF tant qu'un `RefCell::borrow()` / `borrow_mut()` est vivant sur un `thread_local!` (`PENDING_PERMISSION_PROMPTS`, `ACTIVE_DOWNLOAD_CALLBACKS`, `RENDERER_CONFIGS`).
- CEF rappelle fréquemment nos handlers **de manière synchrone sur le même thread `main`** (ex. `callback.cont(...)` → `on_dismiss_permission_prompt`), provoquant un panic fatal `RefCell already borrowed`.
- **Pattern obligatoire** : extraire/cloner les entrées hors de `CELL.with(|c| { ... })`, laisser le `RefMut` se libérer, puis seulement appeler les callbacks CEF.

### 3.3 Sécurité & Confidentialité
- Zéro `allow-same-origin` dans l'UI sandboxée.
- Zéro mot de passe maître / secret Vault en JavaScript (`zeroize` côté Rust uniquement).
- Authentification IPC loopback stricte via `X-Singularity-Token` et protection DNS rebinding.
- Auto-updater fail-closed : signature Ed25519 obligatoire (`SHA256SUMS.txt.sig`).
- Zéro télémétrie Chromium ; Cast opt-in (0 socket ouvert au repos).

### 3.4 Tests de non-régression obligatoires
- Chaque correction de bug ou crash doit s'accompagner d'un test ciblé dans :
  - `crates/singularity-ui/tests/win32_invariants.rs` (Win32, DWM, CEF, lifecycle)
  - `crates/singularity-ui/tests/ui_app_js_fixes.rs` (comportement JS/CSS vérifié via Node)
  - `crates/singularity-ui/tests/source_invariants.rs` (invariants sécurité/layout globaux)
- Ne jamais affaiblir ou supprimer un test existant pour faire passer un build.
