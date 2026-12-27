# Problèmes Connus, Pièges Techniques & Historique des Correctifs (`v3.0.65`)

Ce document recense **les limites actuelles**, les **pièges subtils spécifiques à CEF 150 / Win32 / CSS** dans Singularity (`v3.0.65`), ainsi que les incidents majeurs résolus afin d'éviter toute régression.

---

## 1. Limitations & Problèmes Ouverts Actuels (`v3.0.65`)

| Sévérité | Zone | Description | Piste de résolution |
| :---: | :--- | :--- | :--- |
| **Moyenne** | Linux GUI | Sur Linux, `singularity` compile en binaire statique musl et sert l'interface HTTP loopback, mais le fenêtrage natif `tao` + CEF 150 reste `#[cfg(target_os = "windows")]` (`crates/singularity-ui/src/server/mod.rs:60-66,90`). | Porter `windows_loop` / CEF Linux (X11/Wayland) derrière un feature flag dédié. |
| **Moyenne** | macOS Desktop | Le backend de décodage matériel macOS (`HardwareDecodeBackend::VideoToolbox`) est modélisé dans `crates/singularity-media/src/decoder.rs:14,31`, mais le shell natif CEF macOS (`.app` / `.dmg`) reste à packager. | Intégrer CEF macOS (`aarch64-apple-darwin` / `x86_64-apple-darwin`) et le packaging `.dmg`. |
| **Moyenne** | Passkeys RS256 | `singularity-vault` prend en charge nativement **Ed25519 (COSE -8)** et **ES256 / NIST P-256 + RFC 6979 (COSE -7)** ; les clés legacy **RS256 (COSE -257)** échouent volontairement en fail-closed (`crates/singularity-vault/src/passkey.rs:38,50,1225,1447`). | Ajouter la signature RS256 uniquement si une compatibilité Relying Party legacy l'exige. |
| **Basse** | Relais WAN Sync | `singularity-sync` chiffre intégralement les trames TCP LAN via **X25519 + HKDF-SHA256 + XChaCha20-Poly1305** avec `accept()` non bloquant borné, en plus du backend dossier chiffré ; `self_hosted_relay_url` reste `None` par défaut (`crates/singularity-sync/src/transport.rs:99,111`) sans serveur relais WAN hébergé. | Ajouter un relais WebSocket/QUIC E2EE auto-hébergeable pour la synchronisation hors LAN. |
| **Basse** | SmartScreen Windows | `Singularity-setup.exe` est vérifié en **Ed25519 strict (`ed25519-dalek`)** par l'installeur et l'auto-updater, mais sans certificat Authenticode payant Microsoft. | Signer via certificat EV / Azure Trusted Signing lors d'une diffusion grand public. |
| **Haute** | Moteur Chromium en retard | Le moteur embarqué reste CEF 150 (build OBS 7871, H.264/AAC), en retard sur Chrome stable : les correctifs de sécurité Chromium plus récents manquent. | Migrer vers un SDK CEF plus récent avec codecs propriétaires et la version correspondante du crate `cef`. |

---

## 2. Pièges Techniques Critiques (À connaître absolument avant de modifier le code)

### A. Le mode `body.bar-only` et le découpage des fenêtres Win32
* Quand l'utilisateur navigue sur un site web (`https://...`), `ui_browser` (la couche HTML de Singularity) est **redimensionné à `(0, 0, W, 80px * scale)`** pour laisser toute la place au `HWND` enfant CEF/WebView2 en dessous.
* **Conséquence directe :** tout élément HTML positionné sous `y = 80px` est **totalement invisible/coupé** tant que :
  1. `set_overlay { open: true }` n'a pas été envoyé (ce qui cache temporairement la page web et étend `ui_browser` en plein écran — utilisé par Omnibox dropdown, popovers, Palette, Tab Search, Modales), **OU**
  2. `set_chrome_layout { top_bar_extra_px, left_sidebar_px, ... }` n'a pas été envoyé (ce qui réserve de la place autour de la page web sans la cacher — utilisé par la barre `Ctrl+F`, la Barre de Favoris persistante, la Sidebar `340px` et le Rail vertical `230px`).
* **Attention au focus & fermeture :** toujours remettre `set_overlay { open: false }` dès qu'un popup/dropdown se ferme (clic sur `#v3-overlay-scrim`, `Escape`, `blur`, changement d'onglet), sinon la page web reste masquée.

### B. WebGL2 Canvas (`#singularity-canvas`) en mode `bar-only`
* Lorsqu'on ouvre `Ctrl+F` sur une page web, `window.innerHeight` de `ui_browser` passe de `80px` à `122px` (`80 + 42`).
* **Piège :** ne jamais réduire le seuil de garde WebGL2 sous `160px` et toujours garder `document.body.classList.contains("bar-only")` dans `syncCanvasSize()` / `revealCanvasAfterDraw()` / `scheduleNextFrame()` pour éviter de réveiller le shader 3D en arrière-plan d'une page web.

### C. Flexbox de la barre d'onglets (`#tabs-strip` & `.tab-pill`)
* **Règle :** garder `.tab-strip-row .tab-pill { flex: 1 1 220px; width: 220px; max-width: 220px; min-width: 34px; }` et ne modifier que padding/gap/visibilité du bouton `×` via `syncTabDensityClasses()`.
* **Piège bouton `×` :** ne jamais utiliser `top: 50%; transform: translateY(-50%)` avec `:hover { transform: scale(1.12) }` — `scale()` écrase `translateY(-50%)` et fait sauter la croix vers le bas. Toujours centrer avec `top: 0; bottom: 0; margin: auto 0;`.

### D. `position: relative` sur `.apple-bar` & Offsets d'overlays
* `.apple-bar` **doit** conserver `position: relative;` : sinon `#v3-load-progress` et `#topbar-update-line` (`position: absolute; bottom: 0;`) se collent tout en bas de l'écran au lieu du bas de la barre de navigation.
* Tous les overlays doivent utiliser `var(--bar-height)` (`80px`), jamais de pixels en dur.

### E. CEF 150, FFI C-ABI & Windows Shutdown
* **Popups CEF sans client :** créer un navigateur CEF sans `SingularityCefClient` ou sans `RuntimeStyle::ALLOY` provoque des warnings et des instabilités de frames spéculatifs.
* **Shutdown Windows :** Windows ferme les processus via `WM_ENDSESSION` sans déclencher `CloseRequested`. `Event::LoopDestroyed` doit nettoyer `running.lock` (`mark_planned_restart`) **avant** tout teardown CEF/COM lent.
* **Sous-processus Windows GUI :** tout `Command::new(...)` invoqué sous Windows (ex. fallback DoH dans `singularity-core/src/dns.rs`) doit impérativement appliquer `.creation_flags(0x0800_0000)` (`CREATE_NO_WINDOW`) pour ne jamais flasher de console.
* **C-ABI FFI :** les drapeaux booléens dans `#[repr(C)] pub struct CChromiumInitParams` utilisent `u8` (`0` / non-zéro) afin d'éliminer tout UB C-ABI sur les motifs binaires de `bool`.

---

## 3. Incidents & Éléments Résolus (Historique `v2.0.9` → `v3.0.65`)

| Version | Problème / Élément initial | Correctif appliqué |
| :--- | :--- | :--- |
| **v2.0.9** | Erreur Netflix `M7701-1003` (Widevine VMP absent sur CEF non signé) + 58 points d'audit sécurité | Moteur **Hybrid DRM** (`drm_webview.rs` WebView2 signé) + signature Ed25519 + durcissement complet. |
| **v2.0.10** | Échecs vérif update WinHTTP + crashs renderer CEF | Correctifs client WinHTTP natif et cycle de vie renderer CEF. |
| **v3.0.0** | Parité fonctionnelle navigateur moderne (10 domaines) | Ajout de `sync`, `translate`, `cast`, 161 endpoints API v3, 25 pages `browser://`, Vault v2, Split View, Sidebar, Palette. |
| **v3.0.1** | Faux crash report `unclean_shutdown` au redémarrage Windows + popups CEF sans client + UX statique | `Win32ShutdownSentinel`, réordonnancement `Event::LoopDestroyed`, `RuntimeStyle::ALLOY` sur tous les popups, animations GPU à ressort. |
| **v3.0.2** | Barre unique `46px` trop chargée + overlays coupés en `bar-only` + scrollbars blancs | Refonte **classique deux barres (`80px`)**, `position: relative`, `var(--bar-height)`, scrim overlay, Find Bar ancrée `42px`, `color-scheme: dark`. |
| **v3.0.3** | 31 % d'espace vide à droite des onglets sur écran large | Distribution fluide `flex: 1 1 220px; width: 220px;` + `syncTabDensityClasses()` + Omnibar jusqu'à `1080px`. |
| **v3.0.4–v3.0.29** | Monolithes `ui_app.rs` / `server.rs`, warning Linux `WINHTTP_OPTION_CONNECTION_INFO`, UX barre d'onglets, DOM Reader, Vault Autofill, Default Browser Win11 24H2 | Découpage modulaire complet (`assets/ui/{head.html,styles.css,body.html,app.js,tail.html}`, `src/server/*`, 16 crates workspace), suppression du warning Linux, onglets épinglés, indicateur audio/sourdine, barre de favoris persistante, Hover Cards, panneau SSL/Sécurité, Reader Mode sur DOM CEF réel, Autofill Vault, traduction de page, enregistrement Win11 24H2. |
| **v3.0.30** | Crypto maison dans l'installeur, absence ES256 Passkeys, DoH custom non bootstrappé, trames LAN Sync en clair + `accept()` bloquant, CI PR absente, Node 20 Actions dépréciées, dry-run release cassé | Remplacement de `crypto_verify` maison par `sha2` + `ed25519-dalek::verify_strict`, implémentation pure-Rust **ES256 (P-256 + RFC 6979)** + Argon2id 64 MiB/3 iter, DoH bootstrap strict + `CREATE_NO_WINDOW` Windows, chiffrement LAN TCP **X25519 + HKDF-SHA256 + XChaCha20-Poly1305** + `accept()` borné, filtre anti-aliasing décimation audio, écritures atomiques packs Translate + framing préfixé en longueur, `CChromiumInitParams` C-ABI `u8` + `validate_c_str_bounded` borné + `build.rs` fail-closed, `release.yml` Node 24 + clé éphémère dry-run + `sparse-checkout`, ajout de `.github/workflows/ci.yml`, sauvegarde automatique `config.toml` dans `setup-fast-build.ps1`. |
| **v3.0.31–v3.0.57** | Stabilisation CEF 150 / Win32, capture CDP, thèmes nature & mode clair, audits red-team, réconciliation docs | Ajout de 4 thèmes nature (`foret`, `ocean`, `riviere`, `montagnes`) + modes de surface `soleil_dark`/`soleil_light`, primitive `cdp_capture_screenshot_for_url` (`Page.captureScreenshot`) dans `cef_runtime.rs`, 3 suites d'intégration `redteam_round1_*.rs`, 285 routes `"/api/` et 36 pages `browser://`, réconciliation complète de la documentation (`v3.0.57`). |
| **v3.0.65** | Après une mise à jour, les fenêtres restaurées se volaient le premier plan en boucle (clignotement de plusieurs secondes) ; une fenêtre dont l’interface était rechargée au démarrage perdait `window.ipc` et tous ses onglets restaient noirs. | Une page ou un événement de focus périmé ne ramène plus une fenêtre arrière devant (`is_sibling_window_active`, `QuietBrowserCreation`) ; réglages du renderer conservés tant qu’une vue du navigateur existe (`RendererViewCounts`) ; le chien de garde de l’interface compte depuis le démarrage de la boucle. |
| **v3.0.64** | Les extensions épinglées avaient disparu de la barre d'outils (depuis la v3.0.57) ; menus peu lisibles : lettres tassées, barre de défilement inutile, cartes encadrées. | `/api/state` lisait un cache d'extensions rempli sans la liste des épinglées : `with_pinned_flags` l'applique à chaque réponse ; la barre montre jusqu'à 10 icônes entières ; menus en `text-rendering: geometricPrecision` et Segoe UI Variable Text ; lignes d'extensions sans cadre et hauteur selon leur nombre. |
| **v3.0.63** | Avec une extension active, « Se connecter avec Google » ouvrait une fenêtre blanche et figeait la page d'origine, même après un rechargement. | `Target.setAutoAttach` sur le navigateur fait démarrer en pause toute fenêtre ouverte par `window.open`, quel que soit le filtre (`ShouldThrottlePopups`), et rien ne la relançait. Les service workers d'extensions sont surveillés par `Target.autoAttachRelated` sur la cible navigateur, qui n'a pas cet effet ; test `extension_worker_watch_never_pauses_windows_opened_by_pages`. |
| **v3.0.62** | Rectangle sombre sur YouTube avec Dark Reader ; plus aucune suggestion de recherche ; cliquer une proposition de remplissage automatique ne faisait rien ; page noire après la fermeture rapide de plusieurs onglets ; Ctrl+Maj+R sans effet sur un onglet sans page. | Les processus d'extensions repassent en priorité normale à leur démarrage (`boost_extension_processes`) : le service worker mettait 5 à 16 s à répondre ; `boot_settings` envoie des valeurs brutes et non des objets `{type,value}` que l'UI lisait comme `false` ; en pompe externe, CEF n'émet `DoIdleWork` que sans aucune tâche différée, alors que Chromium ne débloque ses propositions qu'à ce signal : `signal_idle_for_native_popup` le provoque tant que la liste est affichée ; `MissingPageWatch` redemande la page active quand elle manque, et le rechargement fait de même. |
| **v3.0.61** | Saisie lettre par lettre dans la barre d'adresse (la page reprenait le focus), fenêtres restaurées en double après un arrêt pendant le démarrage, fenêtres fermées à la main qui revenaient, flashs noir/gris au lancement. | `set_overlay` transmet `keep_focus` ; le point de reprise est réécrit avec les nouveaux `window_id` avant l'ouverture des fenêtres ; les `save_tabs` tardifs d'une fenêtre fermée sont ignorés ; la fenêtre reste masquée (DWM cloak) jusqu'à `startup_painted` ou 3 s ; `CanvasOopRasterization` et `DirectCompositionLetterboxVideoOptimization` ne sont plus forcés (zones non peintes sur YouTube : cause probable, non reproduite) ; les flux vidéo refusés sont tracés (`media_http_error`, hôte et statut seulement) pour diagnostiquer TikTok, non reproduit. |
| **v3.0.60** | Tous les menus et popups (clic droit, menu, bouclier, téléchargements…) restaient des rectangles noirs depuis la v3.0.57 : ils recevaient une page réduite sans `#apple-titlebar`, `app.js` levait une exception au chargement et ne définissait jamais `__sgOpenPopover`. | La page des popups est de nouveau la page du shell avec `body.popover-mode` (`build.rs`, `ui_app.rs`) ; test `test_popover_document_has_every_shell_element_app_js_binds_at_load`. |
| **v3.0.59** | Une sauvegarde de store (favoris, historique, profils) pouvait échouer sur disque lent : les threads se disputaient le fichier `.lock` sans file d'attente et l'un d'eux expirait après 5 s. | File d'attente en mémoire par store (`InProcessGuard`, `common.rs`) ; le délai de 5 s ne vaut plus que pour un autre processus. |
| **v3.0.58** | Tous les processus Chromium Windows tournaient avec `--no-sandbox` (depuis M138, la sandbox exige le `bootstrap.exe` de CEF) | Nouveau crate `singularity-app` (`singularity.dll`, export `RunWinMain`) lancé par le bootstrap CEF renommé `singularity.exe` ; la CI de release échoue si un renderer démarre avec `--no-sandbox` ; tests Windows ajoutés à la CI. |
