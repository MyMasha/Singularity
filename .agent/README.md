# Singularity Browser — Contexte Agent & Reprise Locale (`.agent/`)

> **Version actuelle :** `v3.0.69` (branche `main`)
> **Stack :** 100 % Rust (workspace 17 crates, Edition 2021) · Pure Chromium CEF 150 (OBS 7871, codecs H.264/AAC) · Hybrid DRM Windows WebView2 · UI embarquée OLED cosmique / 10 thèmes + modes de surface dont mode clair (`crates/singularity-ui/assets/ui/`)
> **Tests :** suite workspace `cargo test --workspace --locked --offline` sur Linux & Windows MSVC + 6 suites d'intégration (`source_invariants`, `win32_invariants`, `ui_app_js_fixes`, 3 suites `redteam_round1_*`) + smoke tests CEF 150 Windows end-to-end.

---

## Index du dossier `.agent/`

| Fichier | Contenu |
| :--- | :--- |
| [`LOCAL_OFFLINE_DEBUG.md`](./LOCAL_OFFLINE_DEBUG.md) | **Guide prioritaire** : préparation locale unique, mode `--debug-offline`, scripts `debug-offline.ps1`/`.sh`, test lab loopback et logs. |
| [`ARCHITECTURE_TREE.md`](./ARCHITECTURE_TREE.md) | Arborescence complète du projet (`v3.0.69`, 17 crates, ~294k lignes), rôle de chaque crate/fichier et flux IPC/rendu. |
| [`ART_DIRECTION.md`](./ART_DIRECTION.md) | Direction artistique OLED cosmique, **10 thèmes 3D** (6 cosmiques + 4 nature) + 3 modes de surface (dont mode clair `soleil_light`), architecture deux barres (`80px`), motion design 120–200Hz et règles visuelles. |
| [`CODE_DIRECTION.md`](./CODE_DIRECTION.md) | Conventions Rust/JS/CSS, invariants de sécurité, règles CEF/Win32 et procédure stricte de release. |
| [`PROMPT_REPRISE.md`](./PROMPT_REPRISE.md) | **À donner au prochain agent** : état actuel, priorités, règles et outils de test. |
| [`plugins/`](./plugins/) | Plugins Antigravity (`context-restart-meter`, `lean-max-orchestrator`), auparavant dans `.agents/`. |
| [`ROADMAP_TODO.md`](./ROADMAP_TODO.md) | Feuille de route priorisée de `P0` à `P3`. |
| [`KNOWN_ISSUES.md`](./KNOWN_ISSUES.md) | Problèmes connus, limites actuelles, pièges techniques CEF/Win32/CSS et régressions à éviter. |

---

## Démarrage rapide en local (Mode Debug Offline)

### 1. Cloner et préparer le cache offline (1 fois avec Internet)
```powershell
git clone https://github.com/MyMasha/Singularity.git
cd Singularity
.\scripts\prepare-local-offline.ps1
```
*(Sur Linux/macOS : `./scripts/prepare-local-offline.sh`)*

### 2. Lancer les tests et le mode debug 100 % hors-ligne
```powershell
# Suite complète offline
.\scripts\debug-offline.ps1 -Mode test

# Smoke test réel Windows CEF 150 (profil isolé)
.\scripts\debug-offline.ps1 -Mode smoke

# Navigateur debug isolé + serveur de test loopback http://127.0.0.1:4173/
.\scripts\debug-offline.ps1 -Mode launch
```

### 3. Vérifier la syntaxe JS et le parsing Rust Windows-only
```bash
node --check crates/singularity-ui/assets/ui/app.js
rustfmt --edition 2021 --emit stdout \
  crates/singularity-ui/src/cef_runtime.rs \
  crates/singularity-ui/src/server/windows_state.rs \
  crates/singularity-ui/src/server/windows_loop.rs >/dev/null
```

### 4. Compiler sous Windows (Release & Installeur SFX)
```powershell
python scripts/prepare-cef-win64.py .cef-sdk
cargo build --release --locked -p singularity-app -p singularity-installer
python scripts/package-windows-cef.py
```

> **Au quotidien** : `cargo b-fast` (ou `scripts/debug-offline.ps1`) — build optimisé et incrémental, ~25 s après une modification contre ~2 min en `--release` (ThinLTO, réservé à la publication).

### 5. Compiler sous Linux (binaire statique musl)
```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl --bin singularity
```

---

## Règles projet importantes

1. **Release systématique** : à chaque correctif validé ou modification binaire Rust, incrémenter la version (`v3.0.x`), mettre à jour `Cargo.lock` + workflow + UI + tests, pousser le tag sur GitHub et suivre `.github/workflows/release.yml` jusqu'à publication complète (cf. [`../AGENT.md`](../AGENT.md)).
2. **Identité visuelle conservée** : navigateur à **deux barres** (`38px` onglets pleine largeur + `42px` navigation/omnibar/outils) en style OLED cosmique sombre, **10 thèmes 3D** (6 cosmiques + 4 nature) + 3 modes de surface (OLED noir pur, `soleil_dark`, `soleil_light` clair), feux tricolores Apple et animations fluides.
3. **UI modulaire** : HTML/CSS/JS résident dans `crates/singularity-ui/assets/ui/{head.html,body.html,tail.html,styles.css,app.js}` (chargés/embarqués par `crates/singularity-ui/src/ui_app.rs`).
4. **Zéro régression de tests** : ne jamais supprimer ou affaiblir les invariants et tests red-team dans `crates/singularity-ui/tests/{source_invariants.rs,win32_invariants.rs,ui_app_js_fixes.rs,redteam_round1_api_server.rs,redteam_round1_frontend_ux.rs,redteam_round1_scripts_installer.rs}`.
