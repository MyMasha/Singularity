# Prompt de reprise — Singularity Browser

> À copier tel quel au début d'une nouvelle conversation. État au 27/12/2026, version `v3.0.69`.

---

Tu reprends **Singularity Browser** (`MyMasha/Singularity`, branche `main`) : navigateur Windows en Rust (17 crates) sur CEF 150. L'utilisateur parle français : réponds en français, simplement.

**Lis d'abord** : [`../AGENT.md`](../AGENT.md) (règles, release), [`KNOWN_ISSUES.md`](./KNOWN_ISSUES.md) (pièges, historique), [`LOCAL_OFFLINE_DEBUG.md`](./LOCAL_OFFLINE_DEBUG.md) (tests isolés). L'architecture est dans [`ARCHITECTURE_TREE.md`](./ARCHITECTURE_TREE.md).

## Règles à ne jamais enfreindre

1. **Le navigateur de l'utilisateur tourne pendant que tu travailles.** N'arrête que le PID exact que tu as lancé (`p.kill()` en Python). Interdits : `timeout` ou `kill` de Git Bash autour d'un navigateur, `taskkill /T`, tout arrêt par nom. Windows réutilise les PID : un arrêt « par arbre » a très probablement déjà fermé son navigateur pendant un test.
2. **Son profil `%APPDATA%\.singularity` et son installation `%LOCALAPPDATA%\Programs\Singularity` sont en lecture seule.** Tous les tests passent par `--roaming-dir` avec un profil isolé.
3. Ne supprime ni n'affaiblis aucun test. Ne désactive jamais Windows Defender et n'y ajoute pas d'exclusion.
4. `.debug-offline/` est ignoré par Git et peut contenir des sauvegardes privées (`sauvegarde-*`) : ne les commite pas, et ne les supprime pas sans accord.
5. Garde les fins de ligne de chaque fichier et ne lance pas `rustfmt` sur le dépôt : il n'est pas formaté.

## Où en est le projet

| Version | Contenu |
| :--- | :--- |
| `v3.0.66` | Onglets restaurés même si Windows a réattribué le PID ; mise à jour téléchargée en parallèle ; `.agents/` fusionné dans `.agent/`. |
| `v3.0.67` | Fenêtre de choix pour les appareils HID (`navigator.hid.requestDevice`) : CEF Alloy n’en a pas et répondait « aucun appareil ». |
| `v3.0.68` | Réglage `ui.window.controls_style` (Apparence) : boutons Windows par défaut, ou points de couleur à gauche. |
| `v3.0.69` | Connexion Google sur Figma et sites similaires : les petites fenêtres de connexion du même site gardent leur lien avec la page (`is_same_site_gesture_popup`). |
| `v3.0.65` | Fin du clignotement au redémarrage et des onglets entièrement noirs. |
| `v3.0.64` | Extensions épinglées de retour, menus nettoyés. |

Vérifie l'état réel avant de commencer : `git status`, `git log -5`, `gh release list -L 3`.

## À faire en priorité

1. **Alerte antivirus sur l'installeur.** Defender a classé `Singularity-setup.exe` v3.0.65 en `Trojan:Script/Wacatac.H!ml` et bloqué la mise à jour. Le stub et les 19 fichiers du paquet sont sains analysés séparément, et la v3.0.64 n'est pas signalée : probable faux positif, non confirmé par Microsoft. Après chaque release, analyse l'installeur publié (commande dans `AGENT.md`). La vraie solution est la signature Authenticode, puis une déclaration de faux positif à Microsoft : les deux dépendent de l'utilisateur.
2. **TikTok** : « Nous éprouvons des difficultés à lancer cette vidéo ». Cause non trouvée.
3. **`Ctrl+Maj+R`** : ajouté, mais jamais essayé avec un vrai clavier.
4. **Mise à jour réelle** (installer par-dessus une version ouverte) : jamais testée de bout en bout.
5. Moteur CEF 150 en retard sur les correctifs de sécurité de Chromium.

## Compiler et tester

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/debug-offline.ps1 -Mode stage   # ~1 à 2 min -> dist/debug-offline/
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

- Le code est dans `singularity.dll` ; `singularity.exe` n'est qu'un lanceur. Pour garder une ancienne version, copie tout le dossier.
- « Accès refusé » à la compilation : `attrib -R 'target\debug\*' /S /D`.
- Un exécutable de test lancé hors de `cargo test` ne trouve pas `libcef.dll`.
- Tests parfois instables, sans lien avec une régression : `test_opt06_favicon_ram_hit_and_miss…` et `test_feat06_sync_runtime…`. Relance-les seuls avant de conclure.

Scripts d'essai, présents seulement sur ce PC, dans `.debug-offline/pop/` :

| Script | Vérifie |
| :--- | :--- |
| `sess.py <exe> clean\|crash\|close1 <cycles>` | restauration des fenêtres (`FOREIGN_PID=<pid>` simule un PID réattribué) |
| `flick.py <exe> <tag> <fenêtres> <onglets> <secondes>` | clignotement, ordre des fenêtres, focus |
| `pop.py <exe> <tag> 1 1 .4 --menus\|--sugg\|--spam` | menus, suggestions, fermeture rapide d'onglets |
| `sw.py`, `boot.py`, `pins.py`, `oa.py` | focus entre fenêtres, démarrage, extensions épinglées, connexion par popup |

Vrai téléchargement par le code de mise à jour :

```powershell
$env:SG_DL_URL='https://github.com/MyMasha/Singularity/releases/download/vX.Y.Z/Singularity-setup.exe'; $env:SG_DL_SIZE='<octets>'
cargo test -p singularity-ui --lib --locked -- --ignored --nocapture real_parallel_download
```

Le fichier reste dans `%TEMP%\sg-dl-*.exe` : compare son SHA-256, puis supprime-le.

## Publier

Suis `AGENT.md` §1.3 : commit et push sur `main`, CI verte, tag annoté, workflow de release, 8 fichiers publiés, `latest` à jour, puis analyse antivirus. Dis toujours à l'utilisateur ce qui n'a pas été testé.
