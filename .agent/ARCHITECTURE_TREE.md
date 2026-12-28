# Arborescence & Architecture Technique — Singularity Browser (`v3.0.68`)

Total codebase sous `crates/` : **294 419 lignes** (`.rs`/`.js`/`.css`/`.html`, via `Measure-Object -Line`) réparties sur **154 fichiers** et **17 crates Cargo** + scripts de build/packaging/debug multi-OS.

---

## 1. Arborescence complète du dépôt

```text
Singularity/
├── .agent/                               # Contexte persistant & documentation de reprise (ce dossier)
│   ├── README.md                         # Point d'entrée, commandes locales et règles projet
│   ├── LOCAL_OFFLINE_DEBUG.md            # Guide debug/test 100 % hors-ligne et test lab loopback
│   ├── ARCHITECTURE_TREE.md              # Arborescence détaillée des 17 crates (ce fichier)
│   ├── ART_DIRECTION.md                  # Direction artistique (10 thèmes 3D + 3 surfaces dont mode clair)
│   ├── CODE_DIRECTION.md                 # Standards de code, sécurité, invariants et workflow release
│   ├── ROADMAP_TODO.md                   # Backlog priorisé (P1 → P3)
│   ├── PROMPT_REPRISE.md                 # Prompt à donner au prochain agent
│   ├── plugins/                          # Plugins Antigravity (orchestrateur & context-restart-meter)
│   └── KNOWN_ISSUES.md                   # Problèmes connus, pièges CEF/Win32/CSS et historique
├── .cargo/config.toml                    # Configuration Cargo workspace
├── .github/workflows/
│   ├── ci.yml                            # CI PR/push : tests workspace, clippy, node --check
│   └── release.yml                       # CI/CD : signature Ed25519 obligatoire, Linux musl (.deb/.rpm), Windows CEF 150 + smoke tests + Release
├── assets/                               # Logo source & icône Windows (.ico / .png)
├── chromium/                             # Configuration de durcissement Chromium
│   ├── args.gn                           # Flags GN Chromium (zéro télémétrie)
│   └── strip_telemetry.rs                # Règles de suppression télémétrie
├── dist/                                 # Scripts utilitaires utilisateur (Launch / Update .bat/.ps1/.sh)
├── scripts/                              # 12 scripts build, packaging & debug offline
│   ├── prepare-cef-win64.py              # Téléchargement & staging SDK CEF 150 (OBS 7871 H.264/AAC, SHA-256 vérifié)
│   ├── package-windows-cef.py            # Assemblage du bundle Windows + scellement SFX SGX1
│   ├── package-linux.sh                  # Packaging Debian, Ubuntu, Mint (.deb) et Bazzite (.rpm)
│   ├── install-local-release.ps1         # Installation locale d'un build release Windows
│   ├── dev-env-win64.ps1                 # Environnement dev MSVC/CMake/CEF Windows
│   ├── prepare-local-offline.{ps1,sh}    # Préparation unique du cache offline (CEF + cargo fetch)
│   ├── debug-offline.{ps1,sh}            # Boucle test/verify/stage/smoke/launch/lab hors-ligne
│   ├── offline-test-server.py            # Serveur test lab loopback (127.0.0.1:4173)
│   └── setup-fast-build.{ps1,sh}         # Accélération builds (sccache, jobs, exclusions Defender)
├── Cargo.toml                            # Manifeste workspace (17 crates, version 3.0.68, [profile.release] opt-level=2 / lto="thin", [profile.dist] opt-level=3 / lto="fat")
├── Cargo.lock                            # Verrouillage exact des dépendances (--locked obligatoire)
├── AGENT.md / README.md / SECURITY.md / THIRD_PARTY_NOTICES.md / LICENSE
└── crates/
    ├── singularity-ui/                   # [Binaire `singularity`] Shell natif CEF 150 + Hybrid DRM WebView2 + serveur IPC + Frontend
    ├── singularity-installer/            # [Binaire `Singularity-setup.exe`] Installeur SFX auto-extractible SGX1 signé Ed25519
    ├── singularity-core/                 # Moteur cœur : onglets, bloqueur, DNS chiffré, téléchargements, RAM/énergie
    ├── singularity-vault/                # Coffre-fort Zero-Knowledge (Argon2id + XChaCha20-Poly1305), Passkeys (Ed25519/ES256), TOTP
    ├── singularity-settings-registry/    # Registre 2 580+ paramètres, flags expérimentaux, politiques & recherche
    ├── singularity-net-mullvad/          # WireGuard, Kill-Switch, DAITA (simulation locale), relais, pont proxy par profil/onglet
    ├── singularity-media/                # EQ 10 bandes 600%, MediaSession, TTS offline, Live Captions, Capture/Rec, decode backend
    ├── singularity-chromium-ffi/         # Durcissement FFI C-ABI & profils sécurité Chromium
    ├── singularity-sync/                 # Sync P2P E2EE Zero-Knowledge (24+1 mots BIP-39, CRDT, TCP LAN chiffré + dossier)
    ├── singularity-translate/            # Détection de langue & traduction 100 % hors-ligne
    ├── singularity-cast/                 # Découverte Cast/DLNA strictement opt-in (0 socket par défaut)
    ├── singularity-browser-stores/       # Bookmarks, historique, profils, conteneurs, workspaces & import multi-navigateurs
    ├── singularity-omnibox/              # Moteur Omnibox (frecency, bangs, réponses instantanées, QR Code SVG)
    ├── singularity-page-tools/           # Mode Lecture, collections, notes, liste de lecture, PDF & 36 pages browser://*
    ├── singularity-browser-extras/       # Appearance, thèmes, shaders WGSL, keybinds, Vim, userscripts, curseurs, PWA
    └── singularity-browser-data/         # Façade umbrella ré-exportant stores, omnibox, page-tools & browser-extras
```

---

## 2. Détail des 17 crates et modules clés

### `crates/singularity-app/` — point d'entrée Windows sandboxé
`cdylib` livré sous le nom `singularity.dll`. `singularity.exe` est le `bootstrap.exe` de CEF (icône/version/manifeste copiés par `scripts/package-windows-cef.py --stage-bootstrap`) : il crée la sandbox Chromium puis appelle `RunWinMain`, qui exécute `singularity-ui/src/main.rs`.

### `crates/singularity-ui/` — 162 079 lignes (56 fichiers, 51 `.rs`)

#### Modules Rust racine (`crates/singularity-ui/src/`)
| Fichier | Lignes | Rôle exact |
| :--- | ---: | :--- |
| `cef_runtime.rs` | 24 485 | Intégration Pure Chromium CEF 150 (`RuntimeStyle::ALLOY`, un seul Browser Process partagé + processus GPU/Network/Storage/renderer séparés, `SingularityCefClient`, `Sec-GPC`, `cdp_capture_screenshot_for_url`, PiP). |
| `extensions.rs` | 5 956 | Gestionnaire extensions Chrome (Web Store CRX3, dossiers locaux `manifest.json`, hot-reload, permissions par site, popups natifs). |
| `updater.rs` | 3 230 | Auto-updater GitHub Releases fail-closed (SHA-256 + Ed25519 obligatoire en release ; opt-out debug `SINGULARITY_ALLOW_UNSIGNED_DEV_UPDATE=1`). |
| `shell.rs` | 2 782 | État partagé `SingularityBrowserShell` & orchestration des sous-systèmes. |
| `drm_webview.rs` | 2 568 | Moteur Hybrid DRM Windows (WebView2 via `wry 0.57` / `webview2-com 0.39` pour Widevine VMP / PlayReady, zéro `window.ipc`). |
| `prism.rs` | 2 295 | Isolation/rendu spécialisé Prism & utilitaires navigateur. |
| `winhttp_client.rs` | 2 016 | Client HTTPS natif WinHTTP (zéro terminal, protection DNS rebinding). |
| `crash_guard.rs` | 1 766 | Détection crash réel, `Win32ShutdownSentinel` (`WM_QUERYENDSESSION`/`WM_ENDSESSION`), rapport copiable avec fin de `cef.log`. |
| `default_browser.rs` | 1 606 | Détection & enregistrement navigateur par défaut (incl. Windows 11 24H2 `UserChoiceLatest`). |
| `wasapi_loopback.rs` | 1 377 | Capture audio loopback WASAPI Windows (support onglets / tabCapture). |
| `device_chooser.rs` | 470 | Choix d’appareil WebHID : liste native, demandes en cours, autorisations par site (session seulement). |
| `adblock_cache.rs` | 1 275 | Cache et compilation persistante des listes de blocage réseau/cosmétiques. |
| `mullvad_cli.rs` | 1 695 | Intégration CLI / diagnostics Mullvad locaux. |
| `common.rs` | 1 437 | Helpers partagés cross-modules côté `singularity-ui`. |
| `tab_snapshot.rs` | 829 | Captures/instantanés légers d'onglets & métadonnées de prévisualisation. |
| `main.rs` | 760 | Point d'entrée CLI (`--debug-offline`, `--roaming-dir`, `--cef-log`, `--verify-only`, `--smoke-test-cef`, `--update`). |
| `lib.rs` | 683 | Exports crate + **9 tests `#[test]`** (les suites d'invariants et red-team sont dans `tests/`). |
| `ui_app.rs` | 497 | Chargeur/embedder de `assets/ui/*` (`include_str!` en release, rechargement disque en debug). |
| `offline_debug.rs` | 287 | Garde-fous et état du mode `--debug-offline` (isolation profil, blocage réseau updater/bootstrap). |

#### Sous-répertoires `crates/singularity-ui/src/`
| Répertoire | Lignes | Fichiers | Rôle exact |
| :--- | ---: | :--- | :--- |
| `server/` | 33 505 | `mod.rs`, `http.rs`, `routes.rs`, `proxy.rs`, `favicon.rs`, `local_media.rs`, `win32_native.rs`, `windows_state.rs`, `windows_tabs.rs`, `windows_loop.rs`, `tests.rs` | Boucle `tao`/Win32 (`APPLE_BAR_LOGICAL_HEIGHT = 80.0`), multi-fenêtres/onglets/Split View, serveur HTTP loopback authentifié (`X-Singularity-Token`), proxy favicons, médias locaux. |
| `api_v3/` | 14 952 | `mod.rs`, `routes_browsing.rs`, `routes_downloads_media.rs`, `routes_extensions_perf.rs`, `routes_internal.rs`, `routes_tools_privacy.rs`, `routes_vault.rs`, `routes_workspace_sync.rs`, `tests.rs` | **285** littéraux de routes `"/api/` répartis dans les 7 fichiers `routes_*.rs`. |
| `roaming_store/` | 7 746 | `mod.rs`, `cookies.rs`, `crypto.rs`, `persist_worker.rs`, `tests.rs` | Stockage chiffré `%APPDATA%\.singularity` (tokens OAuth, hygiène cookies, worker de persistance atomique, 4 modes RAM unloader). |

#### Assets Frontend (`crates/singularity-ui/assets/ui/`)
| Fichier | Lignes | Rôle exact |
| :--- | ---: | :--- |
| `app.js` | 22 746 | Logique UI, shaders WebGL2 3D (`hash33` L11988), 10 thèmes (`COSMIC_THEMES`), onboarding, i18n EN/FR, paramètres, onglets, sidebar, motion. |
| `styles.css` | 6 772 | Design system 2 barres (`80px`), 10 thèmes (`:root[data-theme="..."]`) + 3 modes de surface (`soleil_dark`, `soleil_light`), animations GPU. |
| `body.html` | 2 147 | DOM shell, header 2 barres, paramètres (`#sidebar-ver-label` L618), modales, onboarding, SVG inline. |
| `head.html` | 9 | En-tête HTML et ouverture `<style>`. |
| `tail.html` | 3 | Fermeture `</script></body></html>`. |

#### Suites de tests d'intégration (`crates/singularity-ui/tests/`)
| Fichier | Lignes | Rôle exact |
| :--- | ---: | :--- |
| `ui_app_js_fixes.rs` | 11 341 | Tests comportementaux JS/CSS/DOM exécutés via Node. |
| `win32_invariants.rs` | 3 719 | Invariants Win32, DWM, popovers, CEF, cycle de vie fenêtres. |
| `source_invariants.rs` | 3 390 | Invariants globaux de sécurité, sandbox, layout, version `3.0.68` et docs offline. |
| `redteam_round1_frontend_ux.rs` | 1 475 | Audit red-team frontend/UX (XSS DOM, overlays, sandboxing). |
| `redteam_round1_api_server.rs` | 1 329 | Audit red-team serveur loopback & routes API v3. |
| `redteam_round1_scripts_installer.rs` | 843 | Audit red-team scripts `dist/`/`scripts/` et installeur SFX. |

### Les 15 autres crates du workspace
| Crate | Lignes | Fichiers `.rs` | Modules & rôle exact |
| :--- | ---: | ---: | :--- |
| `singularity-core` | 23 879 | 15 | `blocker.rs`, `cache.rs`, `dns.rs`, `downloader.rs`, `lib.rs`, `limiter.rs`, `memory_pressure.rs`, `net_util.rs`, `power.rs`, `preconnect.rs`, `tab_organizer.rs`, `tabs.rs`, `telemetry.rs`, `threat_guard.rs` (+ 1 fichier) |
| `singularity-vault` | 19 706 | 13 | `breach.rs`, `crypto.rs` (Argon2id + XChaCha20-Poly1305), `cxf.rs`, `format.rs`, `generator.rs`, `importers.rs`, `lib.rs`, `matcher.rs`, `passkey.rs` (Ed25519 / ES256 ; RS256 fail-closed), `payment.rs`, `totp.rs`, `util.rs` |
| `singularity-browser-stores` | 13 969 | 7 | `bookmarks_store.rs`, `browser_import.rs`, `common.rs`, `history_store.rs`, `lib.rs`, `profiles.rs` (extrait de `singularity-ui`) |
| `singularity-settings-registry` | 11 611 | 14 | `flags.rs`, `lib.rs`, `macros.rs`, `media_rendering.rs`, `mod.rs`, `network_mullvad.rs`, `policy.rs`, `privacy_security_vault.rs`, `roadmap.rs`, `schema.rs`, `search.rs`, `storage.rs`, `ui.rs` (2 580+ réglages) |
| `singularity-page-tools` | 10 946 | 4 | `internal_pages.rs` (**36** pages `browser://*` dans `INTERNAL_PAGE_REGISTRY`), `lib.rs`, `page_tools.rs` (Mode Lecture, collections, notes, PDF) |
| `singularity-browser-extras` | 8 491 | 8 | `appearance.rs`, `cursor.rs`, `keybinds.rs`, `lib.rs`, `pwa.rs`, `userscripts.rs`, `vim.rs` (extrait de `singularity-ui`) |
| `singularity-net-mullvad` | 8 121 | 6 | `killswitch.rs`, `lib.rs`, `proxy_bridge.rs`, `relays.rs`, `wireguard.rs` (simulation crypto locale + kill-switch SSRF) |
| `singularity-media` | 7 985 | 9 | `decoder.rs`, `equalizer.rs` (10 bandes + boost 600 %), `lib.rs`, `live_captions.rs`, `media_session.rs`, `player.rs`, `recorder.rs`, `tts_engine.rs` |
| `singularity-omnibox` | 7 205 | 3 | `lib.rs`, `omnibox.rs` (frecency, bangs, calculs, QR SVG) |
| `singularity-sync` | 7 057 | 5 | `crdt.rs`, `lib.rs`, `mnemonic.rs` (24+1 mots), `transport.rs` (TCP LAN X25519+XChaCha20-Poly1305 & dossier chiffré) |
| `singularity-installer` | 5 724 | 2 | `main.rs` + `build.rs` — Installeur natif Win32 auto-extractible (`SGX1` overlay + `sha2` + `ed25519-dalek::verify_strict`) |
| `singularity-translate` | 3 847 | 4 | `detect.rs`, `engine.rs`, `lib.rs` (détection & traduction offline) |
| `singularity-cast` | 2 248 | 2 | `lib.rs` (découverte mDNS/SSDP strictement opt-in, 0 socket au repos) |
| `singularity-chromium-ffi` | 1 484 | 5 | `ffi.rs`, `hardening.rs`, `lib.rs` (C-ABI durci, flags `u8`, `validate_c_str_bounded`) |
| `singularity-browser-data` | 67 | 1 | `lib.rs` — Façade de ré-export unifiant `browser-stores`, `omnibox`, `page-tools` & `browser-extras` |

---

## 3. Architecture d'exécution & Flux de données (Windows CEF 150)

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ Fenêtre Frameless tao (Win32 HWND + WS_CLIPCHILDREN + DWM dark)        │
├─────────────────────────────────────────────────────────────────────────┤
│ ui_browser (CEF Alloy) — Charge http://127.0.0.1:<port>/ (assets/ui/*)  │
│  ├─ Mode NTP / Paramètres / Overlay : plein écran (0, 0, W, H)          │
│  ├─ Mode Web (`body.bar-only`)      : bande top (0, 0, W, bar_h)        │
│  │   • bar_h = (80px + top_bar_extra_px) * scale                        │
│  │   • Si sidebar/vertical-rail ouvert : (0, 0, W, H)                   │
│  └─ IPC natif : window.ipc.postMessage(JSON) → UiIpcCmd (server/*)      │
├─────────────────────────────────────────────────────────────────────────┤
│ tab_browsers[tab_id] (enfants Win32 positionnés sous bar_h)             │
│  ├─ TabBrowser::Cef(CefBrowserHandle)  → Sites web standard (CEF 150,   │
│  │   1 Browser Process partagé + GPU/Network/Storage/renderer séparés)  │
│  ├─ TabBrowser::Drm(DrmWebViewHandle)  → Sites DRM VMP (WebView2 signé) │
│  └─ Split View : 2+ panneaux calculés via SplitLayoutTree::compute_rects│
├─────────────────────────────────────────────────────────────────────────┤
│ Serveur HTTP Loopback 127.0.0.1:<ephemeral_port> (src/server/*)         │
│  ├─ Exige header `X-Singularity-Token` (256-bit aléatoire par session)  │
│  └─ /api/* (roaming, vault, mullvad, extensions, updater, 285 routes v3)│
└─────────────────────────────────────────────────────────────────────────┘
```
