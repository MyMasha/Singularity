# Singularity Browser — Guide Local & Mode Debug Offline

Ce guide explique comment **préparer une fois le projet en local** (avec Internet), puis permettre au **prochain agent de déboguer, tester et patcher 100 % hors-ligne** sans jamais toucher au profil utilisateur réel (`%APPDATA%\.singularity`) ni au registre Windows.

---

## 1. Préparation unique en local (avec Internet)

### Prérequis (Windows 10/11 — recommandé pour tester CEF 150)
- `git`
- Rust toolchain MSVC (`rustup default stable-x86_64-pc-windows-msvc`)
- Visual Studio Build Tools avec **Desktop development with C++** + **C++ CMake tools for Windows** (`ninja.exe`)
- Python 3.10+ (`python`)
- Node.js 18+ (`node`)

### Cloner et préparer le cache offline
```powershell
git clone https://github.com/MyMasha/Singularity.git
cd Singularity

# Télécharge CEF 150 (OBS 7871 H.264/AAC, SHA-256 vérifié), met en cache Cargo (`cargo fetch --locked`),
# configure le build rapide et vérifie la compilation 100 % offline.
.\scripts\prepare-local-offline.ps1
```

Sur **Linux / macOS** (tests unitaires, JS, syntaxe Win32, serveur de test local, `--verify-only`) :
```bash
git clone https://github.com/MyMasha/Singularity.git
cd Singularity
./scripts/prepare-local-offline.sh
```

Ce qui est mis en cache localement :
- `.cef-sdk/` : SDK Pure Chromium CEF 150 Windows (codecs H.264/AAC inclus, zéro fallback Spotify)
- `~/.cargo/` : toutes les crates Rust verrouillées par `Cargo.lock`
- Optionnel : `scripts/setup-fast-build.ps1` / `.sh` (sccache, jobs parallèles, exclusions Defender)

Une fois cette étape terminée, **plus aucun accès Internet n'est requis** pour compiler, tester, lancer ou patcher Singularity.

---

## 2. Boucle Debug & Patch 100 % Offline (pour le prochain agent)

### Commandes principales (Windows PowerShell)

| Objectif | Commande |
| :--- | :--- |
| Suite de tests complète offline | `.\scripts\debug-offline.ps1 -Mode test` |
| Test ciblé rapide (itération patch) | `.\scripts\debug-offline.ps1 -Mode test -Crate singularity-ui -Filter tab_capture` |
| Vérification boot moteur isolé (`--verify-only`) | `.\scripts\debug-offline.ps1 -Mode verify` |
| Compiler + stager CEF sans lancer | `.\scripts\debug-offline.ps1 -Mode stage` |
| Smoke test réel Windows CEF 150 (offline, timeout 60s) | `.\scripts\debug-offline.ps1 -Mode smoke` |
| Lancer le navigateur debug isolé + test lab local | `.\scripts\debug-offline.ps1 -Mode launch` |
| Tester une extension décompressée locale | `.\scripts\debug-offline.ps1 -Mode launch -ExtensionDir C:\chemin\vers\mon-ext` |
| Réinitialiser le profil debug avant lancement | `.\scripts\debug-offline.ps1 -Mode launch -CleanProfile` |
| Réutiliser le dernier binaire sans recompiler | `.\scripts\debug-offline.ps1 -Mode launch -NoBuild` |
| Lancer uniquement le serveur de test loopback | `.\scripts\debug-offline.ps1 -Mode lab -Port 4173` |
| Nettoyer `.debug-offline\` et `dist\debug-offline\` | `.\scripts\debug-offline.ps1 -Mode clean` |

*(Profil par défaut : `-Profile release-fast` pour un excellent compromis vitesse de compilation / fluidité. Utiliser `-Profile debug` pour les symboles debug complets ou `-Profile release` pour tester la build finale.)*

### Commandes principales (Linux / macOS)

```bash
./scripts/debug-offline.sh test
./scripts/debug-offline.sh test --crate singularity-ui --filter offline
./scripts/debug-offline.sh build --profile release-fast
./scripts/debug-offline.sh verify
./scripts/debug-offline.sh lab --port 4173
./scripts/debug-offline.sh clean
```

---

## 3. Flags CLI intégrés au binaire `singularity`

| Flag / Variable | Effet |
| :--- | :--- |
| `--debug-offline` / `SINGULARITY_OFFLINE_DEBUG=1` | Active le mode debug offline : court-circuite `/api/updater/check`, `/api/updater/run`, `check_for_updates()` et `--update`, désactive l'auto-bootstrap réseau si `libcef.dll` manque, active automatiquement les logs CEF verbeux (`SINGULARITY_CEF_VERBOSE=1`) et ignore l'écriture registre `register_default_browser_capabilities()`. |
| `--roaming-dir <PATH>` | Chemin **absolu** strictement isolé (rejette relatif, `..`, UNC, caractères de contrôle et symlinks/reparse points) appliqué avant `perform_startup_maintenance()`. |
| `--cef-log <PATH>` | Chemin explicite du fichier `cef.log` (rejette symlinks/reparse points). |
| `--verify-only` | Valide le boot du moteur et affiche le répertoire roaming + état offline sans consommer les fichiers de session/handoff. |
| `--smoke-test-cef` | Lance le smoke test réel CEF 150 (en release, requiert `SINGULARITY_ALLOW_SMOKE_TEST_CEF=1`). |
| `--help` / `-h` | Affiche toutes les options CLI. |

Un endpoint loopback **authentifié** (`X-Singularity-Token`) est également disponible pour les diagnostics locaux :
- `GET /api/debug/offline-status` : version, `offline_debug`, `roaming_dir`, `chromium_profile_dir`, `extensions_dir`, `cef_log_path`, `cef_verbose`, `installed_extensions_count`, `saved_tabs_count`.

---

## 4. Test Lab Loopback Offline (`scripts/offline-test-server.py`)

Serveur Python 3 **zéro dépendance externe**, strictement limité à loopback (`127.0.0.1` / `localhost` / `::1`, refuse tout autre hôte) :

- `/` : tableau de bord sombre
- `/health` : JSON `{ "ok": true, "mode": "offline-test-lab", ... }`
- `/audio` & `/tone.wav` : générateur Web Audio (440Hz / accord) et lecteur WAV PCM local pour tester `chrome.tabCapture`, `chrome.offscreen`, BetterSound, Shazam et Volume Master sans Internet
- `/permissions` : micro, caméra, géolocalisation, notifications, presse-papiers, plein écran, `window.open`
- `/forms` : formulaire login/mot de passe/email pour Vault et Proton Pass
- `/csp-sandbox` : sous-frame loopback, `target="_blank"`, clic droit contextuel, titre dynamique
- `/download` : téléchargement déterministe (`singularity-offline-test.txt`) avec SHA-256

---

## 5. Logs et artefacts de diagnostic

Tout reste cantonné dans `.debug-offline/` et `dist/debug-offline/` (ignorés par Git) :
- `.debug-offline/cef.log` : log CEF 150 verbeux des sessions interactives
- `.debug-offline/smoke.log` : résumé PASS/FAIL du smoke test CEF
- `.debug-offline/smoke-cef.log` : log CEF complet du smoke test
- `.debug-offline/profile/crashes/` : éventuels rapports `crash-*.txt` (les crash handlers restent **actifs** en mode offline debug)
- `.debug-offline/profile/extensions/` : extensions locales chargées via `-ExtensionDir`

---

## 6. Garanties de sécurité préservées

Le mode debug offline **n'affaiblit aucun garde-fou de production** :
- Le profil réel `%APPDATA%\.singularity` n'est jamais touché avec `--roaming-dir`.
- Les clés registre Windows de navigateur par défaut ne sont jamais modifiées.
- Sandbox Chromium, authentification IPC `X-Singularity-Token`, anti-DNS rebinding, vérifications symlink/reparse point et signature Ed25519 restent intacts.
- L'auto-bootstrap réseau `bootstrap_missing_cef_runtime()` reste actif en usage normal uniquement.
- Les DLL CEF dans `dist/debug-offline/` sont toujours copiées comme fichiers réguliers (jamais de symlinks), conformément à `updater::has_local_cef_runtime()`.

---

## 7. Cohabiter avec le navigateur de l'utilisateur

- Arrêter uniquement le PID exact lancé par le test. Jamais `taskkill /T`, `timeout`/`kill` de Git Bash, ni arrêt par nom : Windows réutilise les PID et un arrêt « par arbre » peut fermer un autre programme.
- Donner à chaque essai son propre `--roaming-dir`, puis supprimer seulement ce dossier.

---

## 8. Checklist avant de pousser un patch

1. Vérifier les tests ciblés puis la suite complète offline :
   `.\scripts\debug-offline.ps1 -Mode test` (ou `./scripts/debug-offline.sh test`)
2. Sur Windows : exécuter `.\scripts\debug-offline.ps1 -Mode smoke` et vérifier l'absence de `running.lock` / `crashes\last_crash.json`.
3. Reproduire puis valider manuellement le correctif dans `.\scripts\debug-offline.ps1 -Mode launch`.
4. Si du code binaire Rust a été modifié, suivre la procédure de version/release de [`../AGENT.md`](../AGENT.md).
