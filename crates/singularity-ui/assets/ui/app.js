(function () {
  "use strict";

  /* ============================================================================
   * AUTHENTICATED LOOPBACK IPC CLIENT (PER-SESSION 256-BIT TOKEN + POST JSON)
   * ============================================================================ */
  const SINGULARITY_IPC_TOKEN = "__SINGULARITY_IPC_TOKEN__";
  const BOOT_PARAMS = (() => {
    try { return new URLSearchParams(window.location.search || ""); } catch (_) { return null; }
  })();
  const IS_POPOVER_MODE = !!(BOOT_PARAMS && BOOT_PARAMS.get("popover") === "1");
  const WINDOW_SESSION_ID = (BOOT_PARAMS && BOOT_PARAMS.get("win")) || "";
  if (IS_POPOVER_MODE && document.body) {
    document.body.classList.add("popover-mode");
  }
  try {
    const qs = String((window.location && window.location.search) || "");
    if (!IS_POPOVER_MODE && (qs.includes("boot=") || qs.includes("win="))) {
      window.history.replaceState(null, "", "/");
    }
  } catch (_) {}

  /* ============================================================================
   * UI SHELL EXTENSION STYLE GUARD (DEFENSE-IN-DEPTH AGAINST DARK READER, ETC.)
   * ============================================================================ */
  function isExtensionInjectedUiStyleNode(node) {
    if (!node || node.nodeType !== 1) return false;
    const tag = String(node.tagName || "").toUpperCase();
    if (tag === "STYLE") {
      if (node.classList && node.classList.contains("darkreader")) return true;
      const cls = String(node.className || "");
      if (/\bdarkreader\b/i.test(cls)) return true;
    } else if (tag === "META") {
      const name = String((node.getAttribute && node.getAttribute("name")) || "").toLowerCase();
      if (name === "darkreader") return true;
    } else if (tag === "LINK") {
      const href = String((node.getAttribute && node.getAttribute("href")) || "");
      if (/^chrome-extension:\/\//i.test(href)) return true;
    }
    return false;
  }

  function purgeExtensionInjectedUiStyles(doc) {
    const targetDoc = doc || (typeof document !== "undefined" ? document : null);
    if (!targetDoc) return 0;
    let removed = 0;
    try {
      const containers = [targetDoc.head, targetDoc.documentElement];
      for (let c = 0; c < containers.length; c++) {
        const container = containers[c];
        if (container && container.children) {
          const kids = Array.from(container.children);
          for (let i = 0; i < kids.length; i++) {
            if (isExtensionInjectedUiStyleNode(kids[i])) {
              try { kids[i].remove(); removed++; } catch (_) {}
            }
          }
        }
      }
      const root = targetDoc.documentElement;
      if (root && root.getAttributeNames) {
        const attrs = root.getAttributeNames();
        for (let i = 0; i < attrs.length; i++) {
          if (/^data-darkreader-/i.test(attrs[i])) {
            try { root.removeAttribute(attrs[i]); removed++; } catch (_) {}
          }
        }
      }
    } catch (_) {}
    return removed;
  }

  (function installUiShellExtensionStyleGuard() {
    purgeExtensionInjectedUiStyles(typeof document !== "undefined" ? document : null);
    try {
      if (typeof MutationObserver !== "function" || typeof document === "undefined") return;
      const onChildList = (mutations) => {
        for (let i = 0; i < mutations.length; i++) {
          const added = mutations[i].addedNodes;
          if (!added) continue;
          for (let j = 0; j < added.length; j++) {
            if (isExtensionInjectedUiStyleNode(added[j])) {
              try { added[j].remove(); } catch (_) {}
            }
          }
        }
      };
      if (document.head) {
        new MutationObserver(onChildList).observe(document.head, { childList: true });
      }
      if (document.documentElement) {
        new MutationObserver((mutations) => {
          for (let i = 0; i < mutations.length; i++) {
            const m = mutations[i];
            if (
              m.type === "attributes" &&
              m.attributeName &&
              /^data-darkreader-/i.test(m.attributeName) &&
              document.documentElement.hasAttribute(m.attributeName)
            ) {
              try { document.documentElement.removeAttribute(m.attributeName); } catch (_) {}
            } else if (m.type === "childList" && m.addedNodes) {
              for (let j = 0; j < m.addedNodes.length; j++) {
                if (isExtensionInjectedUiStyleNode(m.addedNodes[j])) {
                  try { m.addedNodes[j].remove(); } catch (_) {}
                }
              }
            }
          }
        }).observe(document.documentElement, { attributes: true, childList: true });
      }
    } catch (_) {}
  })();

  function apiFetch(url, opts) {
    const o = Object.assign({}, opts || {});
    const headers = Object.assign({}, o.headers || {}, {
      "X-Singularity-Token": SINGULARITY_IPC_TOKEN
    });
    if (WINDOW_SESSION_ID) {
      headers["X-Singularity-Window"] = WINDOW_SESSION_ID;
    }
    o.headers = headers;
    return fetch(url, o);
  }

  function apiPost(url, payload) {
    return apiFetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {})
    });
  }

  const byId = (id) => document.getElementById(id);

  function apiJsonGet(url, fallback) {
    return apiFetch(url).then(r => r.json()).catch(() => fallback);
  }

  function apiPostJson(url, payload, fallback) {
    return apiPost(url, payload).then(r => r.json()).catch(() => fallback);
  }

  function formatByteSize(bytes, kbDecimals) {
    const b = Number(bytes || 0);
    if (!Number.isFinite(b) || b <= 0) return "0 B";
    if (b < 1024) return Math.round(b) + " B";
    if (b < 1048576) return (b / 1024).toFixed(kbDecimals == null ? 1 : kbDecimals) + " KB";
    if (b < 1073741824) return (b / 1048576).toFixed(1) + " MB";
    return (b / 1073741824).toFixed(2) + " GB";
  }

  /* ============================================================================
   * NATIVE IPC BRIDGE (TAO + PURE CHROMIUM CEF SINGLE-PROCESS SHELL)
   * ============================================================================ */
  function hasNativeIpc() {
    return !!(window.ipc && typeof window.ipc.postMessage === "function");
  }

  function sendNativeIpc(payload) {
    if (hasNativeIpc()) {
      window.ipc.postMessage(JSON.stringify(payload));
      return true;
    }
    return false;
  }

  let activeSurfaceMode = "trou_noir";
  let toastClickActionCb = null;
  let toastAnimRaf = 0;
  let toastRenderSeq = 0;
  let relayingPopoverToast = false;

  function dismissToast() {
    toastRenderSeq += 1;
    clearTimeout(window.__toastTimer);
    window.__toastTimer = null;
    if (toastAnimRaf) {
      cancelAnimationFrame(toastAnimRaf);
      toastAnimRaf = 0;
    }
    const el = document.getElementById("toast");
    const wasShown = !!(el && el.classList && el.classList.contains("show"));
    if (el) {
      el.classList.remove("show", "clickable", "hiding");
      el.onclick = null;
      el.onmouseenter = null;
      el.onmouseleave = null;
    }
    const fillEl = document.getElementById("toast-progress-fill");
    if (fillEl && fillEl.style) {
      fillEl.style.transform = "scaleX(0)";
    }
    if (wasShown) {
      toastClickActionCb = null;
    }
    return wasShown;
  }

  function showToast(msg, onClickOrDur, durationOrOpts) {
    const text = String(msg == null ? "" : msg);
    if (!text) return;
    let onClick = typeof onClickOrDur === "function" ? onClickOrDur : null;
    let durationMs = 3000;
    let opts = {};
    for (const arg of [onClickOrDur, durationOrOpts]) {
      if (typeof arg === "number" && arg > 0) durationMs = arg;
      else if (arg && typeof arg === "object") {
        opts = arg;
        if (typeof arg.durationMs === "number" && arg.durationMs > 0) durationMs = arg.durationMs;
        if (!onClick && typeof arg.onClick === "function") onClick = arg.onClick;
      }
    }

    const isPopoverMode =
      (typeof IS_POPOVER_MODE !== "undefined" && IS_POPOVER_MODE) ||
      !!(typeof document !== "undefined" && document.body && document.body.classList && document.body.classList.contains("popover-mode"));
    if (isPopoverMode && !relayingPopoverToast) {
      const relayFn =
        typeof sendPopoverAction === "function"
          ? sendPopoverAction
          : (typeof window !== "undefined" && typeof window.__sgSendPopoverAction === "function"
              ? window.__sgSendPopoverAction
              : null);
      if (relayFn) {
        relayingPopoverToast = true;
        try {
          const relayPayload = {
            message: text,
            duration_ms: Math.max(800, Math.round(durationMs))
          };
          if (opts.actionKind) {
            relayPayload.action_kind = String(opts.actionKind);
            relayPayload.action_arg = String(opts.actionArg || "");
          }
          relayFn("show_toast", relayPayload, false);
        } finally {
          relayingPopoverToast = false;
        }
        return;
      }
    }

    toastClickActionCb = typeof onClick === "function" ? onClick : null;

    if (hasNativeIpc() && !IS_POPOVER_MODE) {
      const ipcPayload = {
        cmd: "show_toast",
        msg: text,
        duration_ms: Math.max(800, Math.round(durationMs)),
        surface_mode: activeSurfaceMode
      };
      if (opts.actionKind) {
        ipcPayload.action_kind = String(opts.actionKind);
        ipcPayload.action_arg = String(opts.actionArg || "");
      } else if (toastClickActionCb) {
        ipcPayload.action_kind = "custom_cb";
        ipcPayload.action_arg = "";
      }
      sendNativeIpc(ipcPayload);
      return;
    }

    const el = document.getElementById("toast");
    if (!el) return;
    const msgEl = document.getElementById("toast-msg");
    const fillEl = document.getElementById("toast-progress-fill");

    const mySeq = ++toastRenderSeq;
    clearTimeout(window.__toastTimer);
    window.__toastTimer = null;
    if (toastAnimRaf) {
      cancelAnimationFrame(toastAnimRaf);
      toastAnimRaf = 0;
    }
    el.classList.remove("hiding", "clickable");
    el.onclick = null;
    el.onmouseenter = null;
    el.onmouseleave = null;

    if (msgEl) msgEl.textContent = text;
    else el.textContent = text;

    if (typeof onClick === "function") {
      el.classList.add("clickable");
      el.onclick = (ev) => {
        if (ev && ev.target && typeof ev.target.closest === "function" && ev.target.closest("#toast-close")) {
          return;
        }
        dismissToast();
        try { onClick(); } catch (_) {}
      };
    }

    el.classList.add("show");

    let elapsed = 0;
    let lastTs = performance.now();
    let paused = false;
    el.onmouseenter = () => { paused = true; };
    el.onmouseleave = () => { paused = false; lastTs = performance.now(); };

    const step = (now) => {
      if (mySeq !== toastRenderSeq || !el.classList.contains("show")) return;
      if (!paused) {
        elapsed += Math.max(0, now - lastTs);
      }
      lastTs = now;
      const ratio = Math.min(1, elapsed / durationMs);
      if (fillEl && fillEl.style) fillEl.style.transform = "scaleX(" + ratio.toFixed(4) + ")";
      if (elapsed >= durationMs) {
        toastAnimRaf = 0;
        el.classList.add("hiding");
        window.__toastTimer = setTimeout(() => {
          if (mySeq !== toastRenderSeq) return;
          dismissToast();
        }, 230);
        return;
      }
      toastAnimRaf = requestAnimationFrame(step);
    };
    if (fillEl && fillEl.style) fillEl.style.transform = "scaleX(0)";
    toastAnimRaf = requestAnimationFrame(step);
  }

  /* ============================================================================
   * LIVE INTERNATIONALIZATION ENGINE (DEFAULT: ENGLISH, LIVE SWITCH: EN / FR)
   * ============================================================================ */
  let currentLang = "en";

  function L(enText, frText) {
    return currentLang === "fr" ? frText : enText;
  }

  const I18N_FR = {
    win_controls: "Contrôles de fenêtre",
    win_close: "Fermer",
    win_min: "Réduire",
    win_max: "Agrandir",
    nav_home: "Accueil Singularity",
    nav_back: "Précédent",
    nav_forward: "Suivant",
    tabs_scroll_left: "Faire défiler les onglets vers la gauche",
    tabs_scroll_right: "Faire défiler les onglets vers la droite",
    nav_new_tab: "Nouvel onglet (Ctrl+T)",
    omnibar_placeholder: "Rechercher ou saisir une adresse",
    nav_bookmark: "Ajouter aux favoris (Ctrl+D)",
    nav_reload: "Actualiser (Ctrl+R)",
    nav_extensions: "Extensions Chrome (Web Store & locales)",
    nav_private: "Navigation Privée (éphémère)",
    nav_tokens: "Sessions & Tokens chiffrés (.singularity)",
    nav_shield: "Bouclier Réseau & WireGuard",
    nav_vault: "Coffre-fort Argon2id & 2FA",
    nav_settings: "Centre de contrôle & Paramètres (Ctrl+,)",
    ntp_placeholder: "Rechercher sur le Web ou saisir une URL...",
    ntp_recent_title: "Récemment visités",
    omni_badge_bookmark: "Favori",
    omni_badge_history: "Récent",
    omni_badge_tab: "Onglet",
    omni_badge_search: "Recherche",
    omni_badge_url: "Site",
    omni_badge_bang: "Raccourci",
    omni_badge_instant: "Instantané",
    omni_badge_action: "Action",
    omni_badge_setting: "Paramètre",
    omni_badge_extension: "Extension",
    search_engine_aria: "Moteur de recherche",
    tuto_skip: "Passer la suite",
    tuto0_title: "Bienvenue sur Singularity",
    tuto0_sub: "Choisissez votre langue d'affichage et votre thème couleur pour commencer. Ces deux choix sont obligatoires avant de continuer.",
    tuto0_lang_label: "1. Langue d'affichage",
    tuto0_theme_label: "2. Thème couleur & Arrière-plan 3D",
    tuto_required: "Obligatoire",
    tuto0_hint: "Sélectionnez une langue et un thème couleur pour déverrouiller Continuer.",
    tuto1_title: "Importer vos onglets ouverts & favoris ?",
    tuto1_sub: "Navigateurs détectés sur ce PC (lecture locale seule, aucun fichier modifié). Les onglets importés démarrent en veille RAM sans lancer les vidéos.",
    btn_refresh: "Actualiser",
    tuto1_scanning: "Analyse des navigateurs installés sur ce PC...",
    tuto1_also_bookmarks: "Importer aussi les favoris des navigateurs sélectionnés",
    tuto1_import_btn: "Importer les onglets sélectionnés",
    tuto2_title: "Moteur de recherche & Économie de RAM",
    tuto2_sub: "Personnalisez votre moteur par défaut et la mise en veille automatique des onglets inactifs.",
    tuto2_engine_label: "Moteur de recherche par défaut",
    tuto2_ram_label: "Déchargement RAM des onglets inactifs",
    ram_low_short_title: "Faible",
    ram_low_short: "Décharge après 2h",
    ram_med_short_title: "Modéré",
    ram_med_short: "Décharge après 15 min",
    ram_hard_short_title: "Agressif",
    ram_hard_short: "Décharge après 3 min",
    ram_custom_title: "Personnalisé",
    ram_custom_short: "Configurable dans Paramètres",
    tuto_f1_title: "Restauration anti-coupure",
    tuto_f1_desc: "Éteignez votre PC sans fermer : vos onglets et la seconde exacte de vos vidéos reviennent au lancement suivant.",
    tuto_f2_title: "Cookies sélectifs",
    tuto_f2_desc: "Supprime traqueurs, cookies publicitaires et malveillants tout en gardant vos comptes connectés.",
    tuto_f3_title: "Barre adaptative & Groupes",
    tuto_f3_desc: "Clic droit sur les onglets pour les grouper, clic molette pour fermer, Ctrl+, pour les Paramètres.",
    btn_back: "Précédent",
    settings_brand: "Paramètres",
    settings_nav_aria: "Sections des paramètres",
    stab_general: "Premiers pas",
    stab_appearance: "Apparence",
    stab_extensions: "Extensions",
    stab_tokens: "Comptes & .singularity",
    stab_bookmarks: "Favoris & Historique",
    stab_vault: "Coffre-fort & 2FA",
    stab_mullvad: "Boucliers & WireGuard",
    stab_engine: "Avancé (2 580+)",
    stab_profiles: "Profils & Conteneurs",
    stab_performance: "Système & Performances",
    stab_ecosystem: "Médias, Traduction & PWA",
    stab_sync: "Synchronisation",
    stab_internals: "Diagnostics & Raccourcis",
    about_singularity: "À propos de Singularity",
    settings_search_ph: "Rechercher dans les paramètres",
    sg_open_engine_search: "Voir tous les 2 580+ réglages avancés",
    gen_default_browser_title: "Navigateur par défaut",
    gen_default_browser_not_set: "Singularity n'est pas encore votre navigateur par défaut",
    gen_default_browser_desc: "Définissez Singularity par défaut pour ouvrir directement les liens depuis Discord, vos e-mails et vos applications.",
    btn_set_default_browser: "Définir par défaut",
    gen_on_startup_title: "Au démarrage",
    gen_startup_ntp: "Ouvrir la page Nouvel onglet",
    gen_startup_restore: "Reprendre là où vous vous êtes arrêté",
    gen_startup_specific: "Ouvrir une page ou un ensemble de pages spécifiques",
    btn_add_page: "Ajouter une page",
    btn_use_current_pages: "Utiliser les onglets actuels",
    gen_restore_desc: "Conserve chaque onglet ouvert et la seconde exacte de lecture vidéo après un redémarrage.",
    gen_lazy_restore_title: "Charger les onglets restaurés à la demande",
    gen_lazy_restore_desc: "Seul l'onglet actif se charge au démarrage ; les autres s'activent au clic pour économiser la RAM.",
    gen_active_profile: "Profil chiffré actif :",
    btn_check_updates: "Vérifier les mises à jour",
    btn_update_now: "Mettre à jour",
    gen_startup_card: "Langue, Recherche & Import Navigateur",
    gen_lang_row: "Langue d'affichage",
    gen_lang_desc: "S'applique instantanément à toute l'interface du navigateur.",
    gen_engine_row: "Moteur de recherche par défaut",
    gen_engine_desc: "Utilisé dans la barre d'adresse et sur la page Nouvel onglet.",
    gen_private_engine_row: "Moteur de recherche en Navigation Privée",
    gen_private_engine_desc: "Utilisé dans les fenêtres de navigation privée et les sessions éphémères.",
    gen_custom_engines_title: "Moteurs de recherche personnalisés",
    gen_custom_engines_desc: "Saisissez un mot-clé suivi d'un espace dans la barre d'adresse (ex. mdn fetch) pour rechercher directement.",
    gen_se_name_ph: "Nom (ex. MDN)",
    gen_se_kw_ph: "Mot-clé (mdn)",
    gen_se_url_ph: "https://exemple.com/search?q=%s",
    btn_se_add: "Ajouter",
    gen_restore_row: "Restaurer les onglets et le moment exact des vidéos après redémarrage ou coupure PC",
    gen_import_row: "Importer les favoris et les onglets ouverts",
    gen_import_desc: "Récupérez vos onglets et favoris depuis Chrome, Brave, Edge, Firefox, Vivaldi ou Opera.",
    btn_import_tabs: "Importer...",
    btn_reopen_wizard: "Assistant",
    btn_configure_shields: "Configurer les boucliers",
    gen_cleanup_title: "Nettoyage des données de navigation",
    gen_cleanup_desc: "Supprime les traqueurs sans vous déconnecter, ou réinitialise complètement toutes les sessions.",
    ram_card_title: "Mémoire & Déchargement automatique des onglets",
    ram_card_desc: "Chaque onglet conserve son URL exacte, le moment de la vidéo et sa session. Les onglets inactifs sont libérés de la RAM après le délai choisi et reprennent exactement où vous étiez.",
    ram_low_title: "Faible (2h)",
    ram_low_desc: "Garde plus d'onglets en RAM (décharge après 2h).",
    ram_med_title: "Modéré (15 min)",
    ram_med_desc: "Équilibré : décharge après 15 min (max 6 onglets en arrière-plan).",
    ram_hard_title: "Agressif (3 min)",
    ram_hard_desc: "Ultra-basse RAM : décharge après 3 min (max 3 onglets en arrière-plan).",
    ram_custom_desc: "Choisissez exactement le délai d'inactivité avant déchargement.",
    ram_unload_after: "Décharger après :",
    unit_minutes: "minutes",
    unit_hours: "heures",
    btn_apply: "Appliquer",
    ram_presets: "Raccourcis :",
    btn_unload_now: "Décharger les onglets inactifs maintenant",
    shield_card_title: "Bouclier Anti-Pistage & Cookies Sélectifs",
    shield_blocked_lbl: "Requêtes publicitaires et traqueurs bloqués cette session :",
    shield_card_desc: "Nettoyage chirurgical actif : seuls les traqueurs, cookies publicitaires et cookies malveillants sont supprimés automatiquement. Vos tokens et sessions Google/YouTube/Discord/GitHub restent intacts.",
    btn_purge_trackers: "Nettoyer les traqueurs (garder mes sessions)",
    btn_full_reset: "Réinitialisation complète",
    app_themes_title: "Thèmes Cosmiques & Nouvel onglet 3D",
    app_themes_desc: "Chaque thème transforme instantanément la palette du navigateur et l'astre 3D du Nouvel onglet (Trou Noir, Soleil ardent, Éclipse sanguine, Pulsar Cyan, Nébuleuse Violette, Aurore Émeraude).",
    btn_preview_ntp: "Aperçu Nouvel onglet",
    app_webgl_title: "Scène WebGL2 3D en temps réel sur Nouvel onglet",
    app_webgl_desc: "Affiche le shader gravitationnel interactif sur Nouvel onglet (se met en veille automatiquement en navigation web).",
    app_ntp_recent_title: "Afficher les sites récemment visités sur Nouvel onglet",
    app_ntp_recent_desc: "Affiche vos raccourcis rapides sous la barre de recherche du Nouvel onglet.",
    app_toolbar_title: "Barre d'outils & Onglets",
    app_vertical_tabs_title: "Utiliser les onglets verticaux",
    app_vertical_tabs_desc: "Déplace vos onglets ouverts dans un rail latéral dédié sur le côté gauche.",
    app_bm_bar_title: "Afficher la barre de favoris",
    app_bm_bar_desc: "Choisissez quand la barre d'accès rapide aux favoris est visible.",
    opt_bm_ntp_only: "Uniquement sur Nouvel onglet",
    opt_bm_always: "Toujours",
    opt_bm_never: "Jamais",
    app_bm_compact_title: "Barre de favoris compacte (icônes seules)",
    app_bm_compact_desc: "Masque les titres des favoris pour afficher davantage d'icônes épinglées.",
    app_full_url_title: "Toujours afficher les URL complètes",
    app_full_url_desc: "Conserve les préfixes https:// et www. dans la barre d'adresse contre le phishing.",
    app_bar_title: "Barre d'adresse adaptative",
    app_bar_desc: "Avec peu d'onglets, la barre d'URL reste centrée. Dès 4 onglets ouverts, elle s'ajuste automatiquement pour laisser un maximum d'espace aux onglets.",
    app_omnibox_title: "Barre d'adresse & Autocomplétion",
    app_omni_suggest_title: "Afficher les suggestions dans la barre d'adresse",
    app_omni_suggest_desc: "Propose des complétions instantanées et résultats locaux pendant la saisie.",
    omni_sub_history: "Historique de navigation",
    omni_sub_bookmarks: "Favoris",
    omni_sub_tabs: "Onglets ouverts (Basculer vers l'onglet)",
    omni_sub_calc: "Calculatrice et convertisseur hors-ligne",
    omni_sub_bangs: "Raccourcis !bang instantanés (!w, !gh, !ddg)",
    omni_sub_search: "Suggestions en direct du moteur de recherche",
    app_omni_latency_title: "Afficher le badge de télémétrie de chargement",
    app_omni_latency_desc: "Affiche les temps de cache et préconnexion dans la barre d'adresse.",
    ext_install_title: "Installer une Extension Chrome",
    ext_install_desc: "Collez une URL du Chrome Web Store ou un ID à 32 lettres : Singularity télécharge le paquet .crx officiel, le vérifie et le charge nativement dans Chromium pur",
    ext_store_ph: "URL Chrome Web Store ou ID à 32 lettres (ex: ddkjiahejlhfcafbddmgiahcphecmpfh)",
    btn_install: "Installer",
    ext_local_ph: "Ou chemin vers manifest.json, un dossier décompressé, .crx ou .zip",
    btn_load_local: "Charger en local",
    btn_pick_ext_file: "Choisir un fichier",
    btn_pick_ext_folder: "Choisir un dossier",
    ext_restart_banner_text: "Extensions modifiées — redémarrez Singularity pour les activer dans Chromium (vos onglets et vidéos seront restaurés automatiquement).",
    btn_restart_now: "Redémarrer pour activer",
    ext_installed_title: "Extensions Installées & Épinglées",
    ext_catalog_title: "Installation Rapide — Extensions Chrome Populaires",
    ext_detected_title: "Importer en 1 Clic depuis Chrome / Brave / Edge",
    tok_vault_title: "Coffre de Sessions Chiffré (.singularity)",
    tok_vault_desc: "Vos tokens de connexion (Google, Microsoft, GitHub, Discord, Twitch, etc.) sont automatiquement sauvegardés chiffrés dans :",
    tok_quick_connect: "Connexion rapide par fournisseur",
    btn_sync_now: "Synchroniser",
    tok_saved_title: "Tokens & Sessions Chiffrés Enregistrés",
    tok_manual_title: "Ajouter un Token OAuth / Clé Manuellement",
    tok_dom_ph: "Domaine (ex: google.com)",
    tok_name_ph: "Nom (ex: oauth_token)",
    tok_sec_ph: "Valeur du token à chiffrer...",
    btn_encrypt_save: "Chiffrer & Sauvegarder",
    bm_bar_aria: "Barre de favoris",
    bm_bar_import: "Importer",
    bm_bar_add_title: "Ajouter ou gérer les favoris",
    bm_import_card_title: "Importer & Exporter des Favoris",
    bm_file_ops_title: "Fichier de favoris & détection des navigateurs",
    bm_import_card_desc: "Importez vos favoris depuis un autre navigateur installé (Chrome, Edge, Brave, Opera, Firefox, Vivaldi, Arc...) ou depuis un fichier exporté (.html / .json).",
    bm_btn_import_file: "Importer un fichier",
    bm_btn_export_html: "Exporter (.html)",
    bm_btn_rescan_browsers: "Actualiser",
    bm_filter_ph: "Rechercher dans vos favoris...",
    bm_add_title: "Vos Favoris",
    bm_folders_title: "Dossiers",
    bm_btn_new_folder: "+ Nouveau dossier",
    bm_folder_name_ph: "Nom du dossier...",
    bm_btn_undo: "Annuler",
    bm_btn_redo: "Rétablir",
    bm_btn_merge_dupes: "Fusionner doublons",
    bm_btn_add_bookmark: "+ Ajouter un favori",
    btn_cancel: "Annuler",
    bm_title_ph: "Nom (ex: ProtonMail)",
    bm_url_ph: "URL (ex: https://mail.proton.me)",
    btn_add: "Ajouter",
    bm_open_newtab_title: "Ouvrir les favoris cliqués dans un nouvel onglet",
    bm_open_newtab_desc: "Conserve votre page actuelle ouverte lorsque vous lancez un favori.",
    hist_title: "Historique de Navigation Récent",
    btn_clear_hist: "Effacer l'historique",
    hist_clear_exit_title: "Effacer l'historique à la fermeture",
    hist_clear_exit_desc: "Supprime automatiquement l'historique local de visites en quittant Singularity.",
    vault_title: "Coffre-fort Zero-Knowledge (Argon2id + XChaCha20-Poly1305)",
    vault_master_ph: "Mot de passe maître du coffre-fort...",
    btn_lock: "Verrouiller",
    vault_save_title: "Enregistrer un Identifiant & Clé 2FA TOTP",
    v_origin_ph: "Site (ex: https://github.com)",
    v_user_ph: "Identifiant / E-mail",
    v_pass_ph: "Mot de passe",
    btn_generate: "Générer",
    v_totp_ph: "Clé 2FA Base32 (optionnel)",
    btn_save: "Sauvegarder",
    btn_copy: "Copier",
    vault_adv_gen_title: "Générateur avancé de mots de passe & phrases secrètes",
    vault_gen_mode_lbl: "Mode",
    vault_gen_mode_pw: "Mot de passe aléatoire",
    vault_gen_mode_pp: "Phrase secrète (Diceware)",
    vault_gen_len_lbl: "Longueur",
    vault_gen_upper: "Majuscules (A-Z)",
    vault_gen_lower: "Minuscules (a-z)",
    vault_gen_digits: "Chiffres (0-9)",
    vault_gen_symbols: "Symboles (!@#$)",
    vault_gen_words_lbl: "Mots",
    vault_gen_sep_lbl: "Séparateur",
    vault_gen_pp_num: "Inclure un chiffre",
    vault_gen_out_ph: "Secret généré...",
    vault_gen_use: "Insérer dans le formulaire",
    vault_search_ph: "Rechercher un identifiant (site ou utilisateur)...",
    vault_ie_title: "Importer & Exporter le coffre-fort",
    vault_import_sub: "Importer depuis un navigateur ou gestionnaire",
    vault_import_desc: "Prend en charge Chrome / Brave CSV, Firefox CSV, Bitwarden JSON/CSV, 1Password et KeePass.",
    vault_btn_import_pick: "Choisir un fichier à importer...",
    vault_import_conflict_lbl: "Conflits",
    vault_conflict_skip: "Ignorer les doublons",
    vault_conflict_overwrite: "Remplacer les existants",
    vault_conflict_keep_both: "Conserver les deux",
    vault_btn_import_confirm: "Confirmer l'import",
    vault_export_sub: "Exporter une sauvegarde du coffre",
    vault_btn_export_enc: "Exporter chiffré (.singularity-vault)",
    vault_export_warn: "Avertissement : les exports JSON et CSV sont en texte clair NON CHIFFRÉ. Conservez-les en lieu sûr et supprimez-les après migration.",
    vault_export_confirm_chk: "Je comprends que cet export n'est pas chiffré",
    vault_btn_export_plain: "Exporter non chiffré",
    vault_audit_title: "Audit d'entropie & filtre de fuites hors-ligne",
    vault_audit_ph: "Vérifier la robustesse d'un mot de passe hors-ligne...",
    btn_analyze: "Analyser",
    shields_section_title: "Boucliers de Confidentialité Singularity",
    sh_global_title: "Activer les boucliers Singularity globalement",
    sh_global_desc: "Protection globale contre les traqueurs, publicités intrusives, empreintes numériques et HTTP non chiffré.",
    sh_trackers_title: "Blocage des traqueurs et publicités",
    sh_trackers_desc: "Le mode Agressif bloque également les traqueurs déguisés par CNAME.",
    sh_cookies_title: "Blocage des cookies",
    sh_cookies_desc: "Bloque les cookies de pistage intersites tout en conservant vos connexions.",
    sh_fp_title: "Protection contre l'empreinte numérique",
    sh_fp_desc: "Randomise les empreintes Canvas, WebGL, AudioContext et les polices système.",
    sh_https_title: "Passer les connexions en HTTPS",
    sh_https_desc: "Met automatiquement à niveau la navigation HTTP vers HTTPS chiffré.",
    sh_consent_title: "Bloquer les bannières de consentement aux cookies",
    sh_consent_desc: "Masque les fenêtres RGPD intrusives et refuse automatiquement le pistage non essentiel.",
    sh_bounce_title: "Purger automatiquement les traqueurs de rebond",
    sh_bounce_desc: "Nettoie le stockage laissé par les domaines de redirection publicitaire.",
    sh_lists_section_title: "Listes de filtres (EasyList / EasyPrivacy) & Règles personnalisées",
    sh_lists_title: "Listes de filtres abonnées",
    sh_lists_desc: "EasyList, EasyPrivacy et uBlock s'exécutent nativement en Rust sur la couche réseau Chromium.",
    sh_lists_update: "Mettre à jour les listes",
    sh_custom_rules_title: "Règles personnalisées (Réseau & Cosmétique)",
    sh_custom_rules_desc: "Une règle uBlock / Adblock Plus par ligne (ex. ||tracker.example^ ou example.com##.ad-banner).",
    sh_custom_rules_save: "Enregistrer les règles",
    priv_cookies_section_title: "Cookies par Site & Données de Navigation",
    priv_cookies_title: "Cookies stockés par site (métadonnées uniquement)",
    priv_cookies_desc: "Consultez le nombre de cookies et les attributs par domaine sans jamais exposer leurs valeurs.",
    priv_cookies_search_ph: "Filtrer par domaine (ex. github.com)...",
    cd_btn_open: "Effacer les données...",
    cd_title: "Effacer les données de navigation",
    cd_sub: "Choisissez la plage temporelle et les catégories de données à supprimer de Singularity.",
    cd_range_label: "Plage temporelle",
    cd_range_1h: "Dernière heure",
    cd_range_24h: "Dernières 24 heures",
    cd_range_7d: "7 derniers jours",
    cd_range_4w: "4 dernières semaines",
    cd_range_all: "Depuis le début",
    cd_chk_history: "Historique de navigation",
    cd_chk_history_desc: "URL visitées, horodatages et liens récents.",
    cd_chk_downloads: "Historique des téléchargements",
    cd_chk_downloads_desc: "Liste des téléchargements terminés (les fichiers sur disque sont conservés).",
    cd_chk_cookies: "Cookies et données de site",
    cd_chk_cookies_desc: "Vous déconnecte de la plupart des sites web et efface les cookies.",
    cd_chk_cache: "Images, fichiers en cache et cache DNS",
    cd_chk_cache_desc: "Vide le cache Chromium, le cache RAM et le cache DNS chiffré.",
    cd_chk_perms: "Permissions des sites",
    cd_chk_perms_desc: "Réinitialise caméra, micro, géolocalisation et notifications.",
    cd_chk_tokens: "Jetons de session chiffrés (.singularity)",
    cd_chk_tokens_desc: "Supprime les sauvegardes chiffrées de session dans Roaming.",
    cd_btn_confirm: "Effacer les données",
    sh_perms_section_title: "Permissions des sites",
    sh_perms_title: "Permissions par site",
    sh_perms_desc: "Gérez l'accès à la caméra, au micro, aux notifications, à la géolocalisation, au presse-papiers et à l'autoplay par site.",
    sh_perms_reset_all: "Tout réinitialiser",
    sh_perms_filter_all: "Tous",
    sh_perms_filter_camera: "Caméra",
    sh_perms_filter_microphone: "Micro",
    sh_perms_filter_notifications: "Notifications",
    sh_perms_filter_geolocation: "Géolocalisation",
    sh_perms_filter_clipboard: "Presse-papiers",
    sh_perms_filter_autoplay: "Autoplay",
    opt_aggressive: "Agressif",
    opt_standard: "Standard",
    opt_strict: "Strict",
    opt_disabled: "Désactivé",
    opt_cookies_3p: "Bloquer les cookies tiers",
    opt_cookies_all: "Bloquer tous les cookies",
    opt_cookies_allow: "Autoriser tous les cookies",
    mv_title: "Moteur Mullvad WireGuard + DAITA (Simulation Cryptographique Locale)",
    mv_notice: "Singularity protège votre navigation via son bouclier anti-traqueurs et son kill-switch applicatif. Note : le moteur WireGuard embarqué fonctionne actuellement en simulation cryptographique locale (aucune interface TUN système ne redirige le trafic Chromium CEF). Pour un routage VPN système complet, utilisez l'application officielle Mullvad VPN.",
    mv_btn_connect: "Activer la session WireGuard",
    mv_btn_disconnect: "Déconnecter",
    mv_btn_forget: "Oublier le compte",
    mv_route_title: "État de la Route & Relais Multi-Hop",
    mv_entry: "Entrée :",
    mv_exit: "Sortie :",
    mv_apply_route: "Appliquer la route",
    mv_sec_title: "Sécurité Socket & Inspection",
    mv_strict_ks_title: "Kill-Switch Strict",
    mv_strict_ks_desc: "Bloque les requêtes sortantes si la session WireGuard se coupe.",
    mv_diag_title: "Verrouillage d'urgence & Diagnostics DAITA",
    mv_diag_desc: "Coupe immédiatement tout trafic réseau ou inspecte une trame DAITA de 1360 octets.",
    mv_emergency: "Verrouillage d'urgence",
    mv_inspect: "Inspecter trame DAITA",
    prof_section_title: "Multi-Profils & Conteneurs",
    prof_active_title: "Profils actifs",
    prof_new_ph: "Nom du nouveau profil (Travail, Gaming...)",
    btn_create: "Créer",
    prof_containers_title: "Onglets Conteneurs (Cookies isolés)",
    prof_ws_shred_title: "Espaces de travail & Broyeur de site",
    prof_ws_label: "Espaces de travail actifs",
    prof_shred_label: "Supprimer toutes les données d'un domaine",
    prof_shred_ph: "Domaine à broyer (ex: tracker.example.com)",
    btn_shred_site: "Broyer le site",
    perf_profiles_title: "Profils de Performance & Limiteurs de Ressources",
    perf_ultra: "Ultra 200Hz",
    perf_balanced: "Équilibré",
    perf_gaming: "Gaming Basse Latence",
    perf_eco: "Éco / Batterie",
    perf_saver_title: "Économiseur de Mémoire & Énergie",
    perf_memsaver_title: "Économiseur de mémoire automatique",
    perf_memsaver_desc: "Gèle et libère les onglets inactifs en arrière-plan pour maintenir une RAM légère.",
    perf_exc_audio_title: "Ne jamais geler les onglets audio ou en appel",
    perf_exc_audio_desc: "Protège les onglets avec musique, vidéo, micro ou flux WebRTC actifs.",
    perf_exc_pinned_title: "Ne jamais geler les onglets épinglés",
    perf_exc_pinned_desc: "Conserve vos tableaux de bord et messageries épinglés toujours réactifs.",
    perf_bfcache_title: "Cache Précédent / Suivant (BFCache)",
    perf_bfcache_desc: "Navigation instantanée sans latence dans l'historique de l'onglet.",
    perf_battery_shader_title: "Ralentir les shaders 3D sur batterie",
    perf_battery_shader_desc: "Réduit la fréquence du shader Nouvel onglet sur batterie pour prolonger l'autonomie.",
    perf_dns_title: "DNS Chiffré (DoH / DoT / DoQ) & Organiseur d'onglets",
    btn_dns_clear: "Vider le cache DNS",
    btn_tab_organize: "Suggérer des groupes & doublons",
    eco_us_title: "Moteur Userscripts natif (Sandbox GM_* isolée)",
    btn_install_us: "Installer le Userscript",
    eco_pwa_title: "Applications Web Progressives (PWA)",
    eco_pwa_name_ph: "Nom de l'application",
    btn_install_pwa: "Installer en application",
    eco_tr_title: "Traduction 100 % Hors-Ligne",
    eco_tr_ph: "Tester la traduction hors-ligne (EN/FR/ES/DE)...",
    btn_tr_run: "Détecter & Traduire hors-ligne",
    sync_section_title: "Synchronisation P2P Zero-Knowledge",
    sync_status_title: "État de la chaîne Sync (24+1 mots · XChaCha20-Poly1305)",
    btn_sync_create: "Créer une chaîne Sync",
    btn_sync_leave: "Quitter la chaîne",
    sync_join_title: "Rejoindre une chaîne existante",
    sync_phrase_ph: "Saisissez la phrase de récupération de 24 ou 25 mots...",
    btn_sync_join: "Rejoindre",
    int_kb_title: "Profils de Raccourcis Clavier",
    int_flags_title: "Drapeaux Expérimentaux (browser://flags)",
    btn_flags_reset: "Réinitialiser les flags",
    int_pages_title: "Pages de Diagnostic Internes (browser://) & DevTools",
    btn_export_toml: "Exporter settings.toml",
    btn_reset_all: "Réinitialiser tout",
    grp_edit_aria: "Modifier le groupe d'onglets",
    grp_name_ph: "Nom du groupe...",
    btn_ungroup: "Dissocier",
    site_info_title: "Informations sur le site et certificat SSL",
    addr_adblock_title: "Bouclier Anti-Pub Singularity",
    addr_vault_key_title: "Enregistrer ou gérer le mot de passe pour ce site",
    nav_downloads: "Téléchargements (Ctrl+J)",
    nav_media: "Hub Média (Audio & Vidéo actifs)",
    nav_split_view: "Vue séparée (Côte à côte)",
    nav_power_saver: "Mode Économie d'énergie (Batterie PC portable)",
    nav_main_menu: "Menu principal",
    private_badge_label: "Privé",
    private_ntp_desc: "Fenêtre de navigation privée — Aucun historique, aucun cookie ni cache ne sera conservé sur ce PC après fermeture.",
    bm_bar_more: "Autres favoris",
    split_left_tag: "Gauche",
    split_right_tag: "Droite",
    split_picker_title: "Ouvrir dans le panneau droit",
    split_picker_sub: "Saisissez une adresse, lancez une recherche ou choisissez un onglet / favori.",
    btn_open: "Ouvrir",
    split_picker_tabs: "Onglets ouverts",
    split_picker_quick: "Sites rapides & Favoris",
    tuto0_surface_label: "2. Mode d'interface (Trou noir vs Soleil)",
    surface_trou_noir: "Trou noir (OLED)",
    surface_trou_noir_desc: "Noir profond OLED authentique",
    surface_soleil_dark: "Soleil Sombre (Gris doux)",
    surface_soleil_dark_desc: "Gris ardoise équilibré façon Brave",
    surface_soleil_light: "Soleil Clair",
    surface_soleil_light_desc: "Interface claire douce de jour",
    eng_recommended: "Recommandé",
    tuto2_engine_search_ph: "Rechercher un moteur (DuckDuckGo, Qwant, Kagi, Perplexity...)",
    tuto2_mullvad_detected: "Mullvad VPN PC détecté — Lier à Singularity",
    tuto2_mullvad_sub: "Routez Singularity via votre client Mullvad VPN installé (SOCKS5 10.64.0.1:1080) avec exceptions Split-Tunnel par site.",
    btn_link_mullvad: "Lier Mullvad PC",
    gen_downloads_title: "Téléchargements",
    gen_dl_prism_title: "Prism Download Manager (Accélérateur natif)",
    gen_dl_prism_desc: "Accélère automatiquement vos téléchargements (jusqu'à 32 connexions parallèles) via Prism installé directement depuis GitHub avec vérification SHA-256.",
    btn_prism_install: "Installer / Mettre à jour",
    btn_prism_open: "Ouvrir Prism",
    gen_dl_dir_title: "Dossier de téléchargement",
    btn_choose_folder: "Choisir un dossier...",
    btn_open_downloads: "Ouvrir les téléchargements",
    gen_dl_ask_title: "Demander où enregistrer chaque fichier avant le téléchargement",
    gen_dl_ask_desc: "Affiche une boîte de dialogue avant de démarrer chaque téléchargement.",
    gen_dl_auto_open_title: "Ouvrir automatiquement les types de fichiers sûrs",
    gen_dl_auto_open_desc: "Extensions sûres séparées par des virgules (ex. pdf, png, txt — exécutables toujours bloqués).",
    app_surface_title: "Surface de l'interface (Trou noir vs Soleil)",
    app_surface_desc: "Basculez entre Trou noir OLED pur, Soleil Sombre gris doux façon Brave, ou Soleil Clair.",
    vault_never_title: "Sites en « Jamais » (mots de passe)",
    vault_never_desc: "Singularity ne proposera plus d'enregistrer vos mots de passe sur ces domaines. Retirez un site pour réactiver la demande.",
    mv_pc_split_title: "Lien Mullvad PC & Exceptions Split-Tunnel",
    mv_pc_detect_title: "Client Mullvad VPN PC local",
    mv_pc_detect_desc: "Liez Singularity directement à votre application Mullvad VPN installée (SOCKS5h 10.64.0.1:1080).",
    mv_bypass_title: "Exceptions VPN par domaine (Connexion directe)",
    mv_bypass_desc: "Les sites listés ici contournent le tunnel Mullvad (ex. netflix.com, banques).",
    mv_bypass_ph: "Domaine à exclure du VPN (ex. netflix.com)",
    perf_powersaver_title: "Mode Économie d'énergie (PC portable)",
    perf_powersaver_desc: "Active EcoQoS Windows, met en pause les shaders 3D et flous GPU, masque les onglets en arrière-plan et met en veille après 2 min.",
    perf_powersaver_policy_title: "Politique d'activation automatique",
    perf_powersaver_policy_desc: "Active automatiquement l'économie d'énergie sur batterie, batterie faible ou avec l'Économiseur Windows.",
    perf_policy_below_20: "Batterie ≤ 20 % ou Économiseur Windows",
    perf_policy_below_30: "Batterie ≤ 30 % ou Économiseur Windows",
    perf_policy_on_battery: "Toujours sur batterie",
    perf_policy_follow_os: "Suivre l'Économiseur Windows",
    perf_policy_off: "Manuel uniquement",
    perf_policy_always: "Toujours actif",
    btn_kb_reset_all: "Tout réinitialiser",
    kb_filter_ph: "Filtrer les raccourcis (ex. onglet, split, téléchargements, privé)...",
    btn_close: "Fermer",
    btn_close_esc: "Fermer (Échap)",
    nav_tab_search: "Rechercher dans les onglets ouverts (Ctrl+Maj+A)",
    nav_sidebar: "Panneaux latéraux (F4)",
    nav_vertical_tabs: "Onglets verticaux & Espaces de travail",
    nav_drm_mode: "Mode lecture protégée DRM (PlayReady / Widevine VMP)",
    nav_page_zoom: "Zoom de la page",
    nav_reader_mode: "Mode Lecteur (F9)",
    nav_qr_share: "Partager par QR code",
    split_new_right: "Nouvel onglet dans le panneau droit",
    split_swap: "Inverser les panneaux gauche et droit",
    split_close: "Fermer la vue séparée",
    sb_tab_bookmarks: "Favoris",
    sb_tab_history: "Historique",
    sb_tab_downloads: "Téléchargements",
    sb_tab_reading: "À lire",
    sb_tab_notes: "Notes",
    sb_tab_collections: "Collections",
    cmd_palette_ph: "Taper une commande (Ctrl+K / F2)...",
    tab_search_ph: "Rechercher dans les onglets ouverts et récemment fermés (Ctrl+Maj+A)...",
    find_in_page_ph: "Rechercher dans la page (Ctrl+F)...",
    find_match_case: "Respecter la casse",
    find_prev_match: "Occurrence précédente (Maj+Entrée)",
    find_next_match: "Occurrence suivante (Entrée)",
    imgv_aria: "Visionneuse d'image",
    imgv_zoom_out: "Zoom arrière (-)",
    imgv_zoom_in: "Zoom avant (+)",
    imgv_fit_label: "Ajuster",
    imgv_fit_title: "Ajuster à la fenêtre (0)",
    imgv_actual_title: "Taille réelle (1:1)",
    imgv_rotate: "Pivoter de 90° (R)",
    imgv_checker: "Afficher / masquer la grille de transparence",
    imgv_save_copy: "Enregistrer une copie",
    imgv_close: "Fermer la visionneuse (Échap)",
    crash_btn_copy: "Copier le rapport d'erreur"
  };

  const I18N_EN_CACHE = { btn_close: "Close" };
  let enDefaultsCaptured = false;
  let lastAppliedLang = "en";
  function captureEnglishDefaults() {
    if (enDefaultsCaptured) return;
    enDefaultsCaptured = true;
    document.querySelectorAll("[data-i18n]").forEach(el => {
      const k = el.getAttribute("data-i18n");
      if (k && !(k in I18N_EN_CACHE)) I18N_EN_CACHE[k] = el.textContent;
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach(el => {
      const k = el.getAttribute("data-i18n-placeholder");
      if (k && !(k in I18N_EN_CACHE)) I18N_EN_CACHE[k] = el.getAttribute("placeholder") || "";
    });
    document.querySelectorAll("[data-i18n-title]").forEach(el => {
      const k = el.getAttribute("data-i18n-title");
      if (k && !(k in I18N_EN_CACHE)) I18N_EN_CACHE[k] = el.getAttribute("title") || "";
    });
    document.querySelectorAll("[data-i18n-aria]").forEach(el => {
      const k = el.getAttribute("data-i18n-aria");
      if (k && !(k in I18N_EN_CACHE)) I18N_EN_CACHE[k] = el.getAttribute("aria-label") || "";
    });
  }

  function applyLanguage(lang) {
    const opts = arguments.length > 1 ? arguments[1] : null;
    const targetLang = (lang === "fr") ? "fr" : "en";
    if (targetLang === lastAppliedLang && currentLang === targetLang && !(opts && opts.force)) {
      const langSel = document.getElementById("gen-language-select");
      if (langSel && langSel.value !== currentLang) {
        langSel.value = currentLang;
        if (window.__sgRefreshSelect) window.__sgRefreshSelect(langSel);
      }
      return;
    }
    captureEnglishDefaults();
    currentLang = targetLang;
    lastAppliedLang = targetLang;
    document.documentElement.lang = currentLang;
    if (typeof invalidateSettingsSearchIndex === "function") invalidateSettingsSearchIndex();

    if (!IS_POPOVER_MODE) {
      const dict = currentLang === "fr" ? I18N_FR : I18N_EN_CACHE;
      document.querySelectorAll("[data-i18n]").forEach(el => {
        const k = el.getAttribute("data-i18n");
        if (k && k in dict) el.textContent = dict[k];
      });
      document.querySelectorAll("[data-i18n-placeholder]").forEach(el => {
        const k = el.getAttribute("data-i18n-placeholder");
        if (k && k in dict) el.setAttribute("placeholder", dict[k]);
      });
      document.querySelectorAll("[data-i18n-title]").forEach(el => {
        const k = el.getAttribute("data-i18n-title");
        if (k && k in dict) el.setAttribute("title", dict[k]);
      });
      document.querySelectorAll("[data-i18n-aria]").forEach(el => {
        const k = el.getAttribute("data-i18n-aria");
        if (k && k in dict) el.setAttribute("aria-label", dict[k]);
      });
    }
    const zoomPillEl = document.getElementById("btn-addr-zoom");
    if (zoomPillEl) zoomPillEl.setAttribute("title", L("Page zoom", "Zoom de la page"));
    const findCaseEl = document.getElementById("btn-find-case");
    if (findCaseEl) findCaseEl.setAttribute("title", L("Match case", "Respecter la casse"));

    const langSel = document.getElementById("gen-language-select");
    if (langSel) {
      langSel.value = currentLang;
      if (window.__sgRefreshSelect) window.__sgRefreshSelect(langSel);
    }

    if (IS_POPOVER_MODE) return;

    // Retranslate blank default tabs & settings tabs smoothly
    for (const t of tabs) {
      if (!t.url && (t.title === "New Tab" || t.title === "Nouvel onglet")) {
        t.title = L("New Tab", "Nouvel onglet");
      } else if (isInternalSettingsUrl(t.url)) {
        t.title = tabTitleForSection(sectionFromInternalUrl(t.url));
      }
    }

    const headingEl = document.getElementById("settings-page-heading");
    if (headingEl && typeof getSettingsSectionHeading === "function") {
      headingEl.textContent = getSettingsSectionHeading(currentSettingsSection);
    }

    const fromBoot = !!(opts && opts.fromBoot);
    applyMaximizedState(isWindowMaximized);
    if (typeof renderThemeGalleries === "function") renderThemeGalleries();
    if (!fromBoot && typeof syncRamModeUI === "function") syncRamModeUI();
    if (!fromBoot && typeof renderBookmarksStrip === "function") renderBookmarksStrip();
    if (!fromBoot && typeof renderTabs === "function") renderTabs(false);
    if (!fromBoot && typeof updateDrmBadge === "function") updateDrmBadge(getActiveTab());
    if (typeof updateOnboardingSummaryText === "function") updateOnboardingSummaryText();
    if (typeof renderTutorialStep === "function" && anyModalOpen()) {
      renderTutorialStep();
      renderTutorialBrowsersList();
    }
    if (!fromBoot && typeof refreshHeaderState === "function" && bootInitialized) {
      refreshHeaderState();
    }
    if (window.__sgRefreshSelect) {
      document.querySelectorAll("select.sg-select-native").forEach(s => window.__sgRefreshSelect(s));
    }
    if (typeof window.__sgSyncPowerSaverUI === "function") window.__sgSyncPowerSaverUI();
  }

  async function selectLanguage(lang) {
    const clean = (lang === "fr") ? "fr" : "en";
    applyLanguage(clean);
    await apiPost("/api/profile/update_prefs", { language: clean }).catch(() => {});
    showToast(clean === "fr" ? "Langue définie : Français" : "Language set to English");
  }

  let isWindowMaximized = false;

  function applyMaximizedState(maximized) {
    isWindowMaximized = !!maximized;
    document.body.classList.toggle("is-maximized", isWindowMaximized);
    const maxBtn = document.querySelector(".tl-max");
    if (maxBtn) {
      maxBtn.title = isWindowMaximized ? L("Restore", "Restaurer") : L("Maximize", "Agrandir");
      maxBtn.setAttribute("aria-pressed", String(isWindowMaximized));
    }
  }

  if (!IS_POPOVER_MODE) {
    document.addEventListener("fullscreenchange", () => {
      if (!hasNativeIpc()) {
        applyMaximizedState(!!document.fullscreenElement);
      }
    });
  }

  function winAction(action) {
    if (!sendNativeIpc({ cmd: action })) {
      if (action === "close") window.close();
      else if (action === "toggle_maximize") {
        if (!document.fullscreenElement) document.documentElement.requestFullscreen().catch(() => {});
        else document.exitFullscreen().catch(() => {});
      }
    }
  }

  function startResize(direction, e) {
    if (e.button !== 0 || isWindowMaximized) return;
    if (sendNativeIpc({ cmd: "drag_resize", direction })) {
      e.preventDefault();
    }
  }

  // Fallback titlebar double-click & drag handler (native WebView2 uses CSS `app-region: drag`
  // directly for Win11 Snap Bar, Aero Snap, drag-from-maximized, and double-click maximize).
  const appleBar = document.getElementById("apple-titlebar");
  const TITLEBAR_INTERACTIVE_SELECTOR =
    "button, input, select, a, .nav-toolbar-row, .tab-strip-right, .tab-pill, .tab-group-pill, #group-editor-bar, #tab-context-menu, .traffic-lights, .safari-nav-group, .safari-omnibar, .toolbar-right";
  let lastTitlebarClick = { time: 0, x: 0, y: 0 };
  let lastTitlebarToggleAt = 0;

  function triggerTitlebarMaximize() {
    const now = performance.now();
    if (now - lastTitlebarToggleAt < 350) return;
    lastTitlebarToggleAt = now;
    winAction("toggle_maximize");
  }

  let activeTitlebarDragCleanup = null;

  appleBar.addEventListener("mousedown", (e) => {
    if (e.button !== 0) return;
    if (e.target.closest(TITLEBAR_INTERACTIVE_SELECTOR)) return;

    if (activeTitlebarDragCleanup) {
      activeTitlebarDragCleanup();
      activeTitlebarDragCleanup = null;
    }

    const now = performance.now();
    const isDoubleClick =
      e.detail >= 2 ||
      (now - lastTitlebarClick.time <= 400 &&
        Math.hypot(e.screenX - lastTitlebarClick.x, e.screenY - lastTitlebarClick.y) <= 8);

    if (isDoubleClick) {
      lastTitlebarClick = { time: 0, x: 0, y: 0 };
      e.preventDefault();
      triggerTitlebarMaximize();
      return;
    }

    lastTitlebarClick = { time: now, x: e.screenX, y: e.screenY };

    // Only invoke fallback drag_window once pointer actually moves >= 5px, never on click #1
    // so double-click is never swallowed.
    const startX = e.screenX;
    const startY = e.screenY;
    const onMove = (mv) => {
      if ((mv.buttons & 1) === 0) {
        cleanup();
        return;
      }
      if (Math.hypot(mv.screenX - startX, mv.screenY - startY) >= 5) {
        cleanup();
        sendNativeIpc({ cmd: "drag_window" });
      }
    };
    const cleanup = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", cleanup);
      window.removeEventListener("blur", cleanup);
      if (activeTitlebarDragCleanup === cleanup) activeTitlebarDragCleanup = null;
    };
    activeTitlebarDragCleanup = cleanup;
    window.addEventListener("mousemove", onMove, { passive: true });
    window.addEventListener("mouseup", cleanup);
    window.addEventListener("blur", cleanup);
  });

  appleBar.addEventListener("dblclick", (e) => {
    if (e.target.closest(TITLEBAR_INTERACTIVE_SELECTOR)) return;
    e.preventDefault();
    triggerTitlebarMaximize();
  });

  /* ============================================================================
   * BROWSER STATE, TABS, TAB GROUPS, RAM UNLOADER (4 MODES), EXTENSIONS & ONBOARDING
   * ============================================================================ */
  const TAB_GROUP_COLORS = [
    { hex: "#f0b254", nameEn: "Gold", nameFr: "Or" },
    { hex: "#3b82f6", nameEn: "Blue", nameFr: "Bleu" },
    { hex: "#ef4444", nameEn: "Red", nameFr: "Rouge" },
    { hex: "#22c55e", nameEn: "Green", nameFr: "Vert" },
    { hex: "#a855f7", nameEn: "Purple", nameFr: "Violet" },
    { hex: "#06b6d4", nameEn: "Cyan", nameFr: "Cyan" },
    { hex: "#ec4899", nameEn: "Pink", nameFr: "Rose" },
    { hex: "#f97316", nameEn: "Orange", nameFr: "Orange" }
  ];
  let tabs = [{ id: 1, title: "New Tab", url: "", mediaTimeSec: 0, scrollY: 0, groupId: null, faviconUrl: "", lastActiveAt: Date.now(), unloaded: false, pinned: false, isPrivate: false, drmEngine: false, drmService: null, audioMuted: false, audible: false, isLoading: false }];
  let tabGroups = [];
  let closedTabsStack = [];
  let editingGroupId = null;
  const faviconLoadCache = new Map();
  const FAVICON_CACHE_MAX = 512;
  function setFaviconLoadCache(key, status) {
    if (!key) return;
    if (faviconLoadCache.has(key)) {
      faviconLoadCache.delete(key);
    } else if (faviconLoadCache.size >= FAVICON_CACHE_MAX) {
      const oldestKey = faviconLoadCache.keys().next().value;
      if (oldestKey !== undefined) faviconLoadCache.delete(oldestKey);
    }
    faviconLoadCache.set(key, status);
  }
  let powerSaverMode = false;
  let powerSaverPolicy = "below_20";
  let livePowerTelemetry = null;
  let currentZoomPct = 100;
  let activeMuted = false;
  let bhCanvasSizeDirty = true;
  let activeTabId = 1;
  let nextTabId = 2;
  let bhSuspended = false;
  let bhResumeFn = null;
  let bhReleaseFn = null;
  let bhReleaseTimer = null;
  let bhRendererActive = false;
  let bhPowerSaverChangeFn = null;
  let activeSettingsCat = "";
  let currentBookmarks = [];
  let installedExtensions = [];
  let privateMode = false;
  let restoreSessionEnabled = true;
  let tabUnloadMode = "medium";
  let tabUnloadCustomMinutes = 15;
  let tabUnloadEffectiveSeconds = 900;
  let nativeRamActiveCount = 0;
  let onboardEngine = "ddg";
  let vaultTotpTimer = null;
  let settingsScrollRaf = 0;
  let settingsScrollTimer = 0;
  let settingsQuerySeq = 0;
  let settingsQueryAbort = null;
  let persistTabsTimer = null;
  let userMutatedTabsBeforeBoot = false;
  let lastKnownVaultLocked = true;
  let viewportSyncSeq = 0;
  const SETTINGS_ROW_H = 62;

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatMediaTimestamp(sec) {
    const s = Math.max(0, Math.floor(sec || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    if (h > 0) return `${h}:${String(m).padStart(2, "0")}:${String(r).padStart(2, "0")}`;
    return `${m}:${String(r).padStart(2, "0")}`;
  }

  function normalizeUrlNoTime(raw) {
    try {
      const u = new URL(raw);
      u.searchParams.delete("t");
      u.searchParams.delete("time_continue");
      u.searchParams.delete("start");
      u.hash = "";
      return u.toString();
    } catch (_) {
      return String(raw || "");
    }
  }

  function canonicalTabUrlKey(raw) {
    try {
      const u = new URL(raw);
      const host = u.hostname.toLowerCase();
      if (host === "www.youtube.com" || host === "youtube.com" || host === "m.youtube.com" || host === "music.youtube.com") {
        const pathLow = u.pathname.toLowerCase();
        if (pathLow === "/watch" || pathLow === "/watch/") {
          const vid = u.searchParams.get("v");
          if (vid && /^[A-Za-z0-9_-]{6,32}$/.test(vid)) {
            const canonHost = host === "music.youtube.com" ? "music.youtube.com" : "www.youtube.com";
            return `https://${canonHost}/watch?v=${vid}`;
          }
        } else if (pathLow.startsWith("/shorts/")) {
          const id = u.pathname.slice(8).split("/")[0] || "";
          if (/^[A-Za-z0-9_-]{6,32}$/.test(id)) return `https://www.youtube.com/shorts/${id}`;
        } else if (pathLow.startsWith("/live/")) {
          const id = u.pathname.slice(6).split("/")[0] || "";
          if (/^[A-Za-z0-9_-]{6,32}$/.test(id)) return `https://www.youtube.com/live/${id}`;
        }
      } else if (host === "youtu.be" || host === "www.youtu.be") {
        const id = u.pathname.replace(/^\/+/, "").split("/")[0] || "";
        if (/^[A-Za-z0-9_-]{6,32}$/.test(id)) return `https://www.youtube.com/watch?v=${id}`;
      }
    } catch (_) {}
    return normalizeUrlNoTime(raw);
  }

  function isPlaceholderTabTitle(url, title) {
    const trimmed = String(title || "").trim();
    if (!trimmed) return true;
    const tLow = trimmed.toLowerCase();
    if (
      tLow === "new tab"
      || tLow === "nouvel onglet"
      || tLow === "about:blank"
      || tLow === "loading..."
      || tLow === "chargement..."
      || tLow === "youtube · standby"
      || tLow === "youtube · en attente"
    ) {
      return true;
    }
    if (/^(https?:\/\/|file:\/\/\/)/i.test(trimmed)) return true;
    try {
      const u = new URL(url);
      const host = u.hostname.toLowerCase();
      const bareHost = host.replace(/^www\./, "");
      if (
        tLow === host
        || tLow === bareHost
        || tLow.startsWith(host + "/")
        || tLow.startsWith(bareHost + "/")
        || tLow.startsWith(host + "?")
        || tLow.startsWith(bareHost + "?")
      ) {
        return true;
      }
      if (bareHost === "youtube.com" || bareHost === "m.youtube.com" || bareHost === "music.youtube.com" || bareHost === "youtu.be") {
        const p = u.pathname.toLowerCase();
        const isSpecificYt = (bareHost === "youtu.be" && p.length > 1)
          || p.startsWith("/watch")
          || p.startsWith("/shorts/")
          || p.startsWith("/live/")
          || p.startsWith("/embed/")
          || p.startsWith("/playlist")
          || p.startsWith("/@")
          || p.startsWith("/channel/")
          || p.startsWith("/c/")
          || p.startsWith("/user/")
          || p.startsWith("/results");
        if (isSpecificYt) {
          const stripped = tLow.replace(/^\(\d+\)\s*/, "");
          if (stripped === "youtube" || stripped === "youtube music" || stripped === "youtube.com" || stripped === "youtu.be") {
            return true;
          }
        }
      }
    } catch (_) {}
    return false;
  }

  const tabTitleCache = new Map();
  const MAX_TAB_TITLE_CACHE = 2000;

  function rememberTabTitle(url, title) {
    if (!url || !/^https?:\/\//i.test(url)) return;
    const clean = String(title || "").trim();
    if (!clean || isPlaceholderTabTitle(url, clean)) return;
    const key = canonicalTabUrlKey(url);
    if (!key) return;
    if (tabTitleCache.has(key)) tabTitleCache.delete(key);
    tabTitleCache.set(key, clean);
    if (tabTitleCache.size > MAX_TAB_TITLE_CACHE) {
      const oldest = tabTitleCache.keys().next().value;
      if (oldest !== undefined) tabTitleCache.delete(oldest);
    }
  }

  function lookupRememberedTabTitle(url) {
    if (!url || !/^https?:\/\//i.test(url)) return "";
    const key = canonicalTabUrlKey(url);
    return key ? (tabTitleCache.get(key) || "") : "";
  }

  function copySensitiveToClipboard(secret, label) {
    if (!navigator.clipboard || !navigator.clipboard.writeText) {
      showToast(L("Clipboard unavailable", "Presse-papiers indisponible"));
      return;
    }
    navigator.clipboard.writeText(secret).then(() => {
      showToast(label + L(" (auto-clears in 30s)", " (effacement auto dans 30s)"));
      clearTimeout(window.__clipClearTimer);
      window.__clipClearTimer = setTimeout(() => {
        Promise.resolve()
          .then(() => navigator.clipboard.writeText(""))
          .catch(() => {
            apiFetch("/api/clipboard/clear", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: "{}"
            }).catch(() => {});
          });
      }, 30000);
    }).catch(() => {
      showToast(L("Unable to copy to clipboard", "Impossible de copier dans le presse-papiers"));
    });
  }

  const localImageRegistry = new Map();
  let localImageSeq = 1;
  const imageViewerState = {
    activeId: "",
    scale: 1,
    fitMode: true,
    rotation: 0,
    tx: 0,
    ty: 0,
    checkerboard: false,
    naturalW: 0,
    naturalH: 0
  };

  function isInternalImageUrl(url) {
    return typeof url === "string" && url.startsWith("singularity://image/");
  }

  function extractInternalImageId(url) {
    if (!isInternalImageUrl(url)) return "";
    return url.slice("singularity://image/".length).trim();
  }

  function isInternalSettingsUrl(url) {
    return typeof url === "string" && url.startsWith("singularity://") && !isInternalImageUrl(url);
  }

  function isInternalUiUrl(url) {
    return isInternalSettingsUrl(url) || isInternalImageUrl(url);
  }

  function formatImageByteSize(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return "";
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(2) + " MB";
  }

  function releaseLocalImageEntry(imgId, opts) {
    if (!imgId) return;
    const rec = localImageRegistry.get(imgId);
    if (!rec) return;
    localImageRegistry.delete(imgId);
    if (rec.isObjectUrl && rec.src && rec.src.startsWith("blob:")) {
      try { URL.revokeObjectURL(rec.src); } catch (_) {}
    }
    const keepServerMedia = !!(opts && opts.keepServerMedia);
    if (!keepServerMedia && rec.serverMediaId && /^[0-9a-f]{32}$/.test(rec.serverMediaId)) {
      sendNativeIpc({ cmd: "release_local_media", id: rec.serverMediaId });
    }
  }

  function releaseLocalImageForTab(tab, opts) {
    if (!tab || !isInternalImageUrl(tab.url)) return;
    const imgId = extractInternalImageId(tab.url);
    if (!imgId) return;
    const stillUsedElsewhere = tabs.some(t => t.id !== tab.id && extractInternalImageId(t.url) === imgId);
    if (!stillUsedElsewhere) {
      releaseLocalImageEntry(imgId, opts);
    }
  }

  function cleanupClosedTabResources(tab, { keepLocalImage = false, keepServerMedia = false } = {}) {
    if (!tab) return;
    if (!keepLocalImage) {
      releaseLocalImageForTab(tab, keepServerMedia ? { keepServerMedia: true } : undefined);
    }
    if (typeof window.__sgCleanupTabTelemetry === "function") {
      window.__sgCleanupTabTelemetry(tab.id);
    }
    if (window.__v3 && typeof window.__v3.onTabClosedInSplit === "function") {
      window.__v3.onTabClosedInSplit(tab.id);
    }
  }

  function applyImageViewerTransform(noAnim) {
    const img = document.getElementById("image-viewer-img");
    const wrap = document.getElementById("image-viewer-canvas");
    const zoomLbl = document.getElementById("image-viewer-zoom-label");
    const fitBtn = document.getElementById("btn-imgv-fit");
    const actBtn = document.getElementById("btn-imgv-actual");
    if (!img || !wrap) return;
    img.classList.toggle("no-anim", !!noAnim);
    img.classList.toggle("free-zoom", !imageViewerState.fitMode);
    wrap.classList.toggle("checkerboard", !!imageViewerState.checkerboard);
    wrap.classList.toggle("zoomed", !imageViewerState.fitMode && imageViewerState.scale > 1.01);
    const s = imageViewerState.fitMode ? 1 : imageViewerState.scale;
    const tx = imageViewerState.fitMode ? 0 : imageViewerState.tx;
    const ty = imageViewerState.fitMode ? 0 : imageViewerState.ty;
    img.style.transform = `translate3d(${tx}px, ${ty}px, 0) scale(${s}) rotate(${imageViewerState.rotation}deg)`;
    if (zoomLbl) {
      zoomLbl.textContent = imageViewerState.fitMode
        ? L("Fit", "Ajuster")
        : Math.round(imageViewerState.scale * 100) + "%";
    }
    if (fitBtn) fitBtn.classList.toggle("active", imageViewerState.fitMode);
    if (actBtn) actBtn.classList.toggle("active", !imageViewerState.fitMode && Math.abs(imageViewerState.scale - 1) < 0.02);
  }

  function updateImageViewerMetaLabel(rec) {
    const metaEl = document.getElementById("image-viewer-meta");
    if (!metaEl) return;
    const parts = [];
    if (imageViewerState.naturalW > 0 && imageViewerState.naturalH > 0) {
      parts.push(`${imageViewerState.naturalW} × ${imageViewerState.naturalH}`);
    }
    if (rec && rec.mime) {
      parts.push(String(rec.mime).replace(/^image\//i, "").toUpperCase());
    }
    if (rec && rec.size > 0) {
      parts.push(formatImageByteSize(rec.size));
    }
    metaEl.textContent = parts.join(" · ");
  }

  function renderActiveImageViewer(tab) {
    const stage = document.getElementById("image-viewer-stage");
    const img = document.getElementById("image-viewer-img");
    const nameEl = document.getElementById("image-viewer-name");
    const chkBtn = document.getElementById("btn-imgv-checker");
    if (!stage || !img) return;
    const imgId = extractInternalImageId(tab && tab.url);
    const rec = localImageRegistry.get(imgId);
    if (!rec) {
      stage.classList.remove("open");
      openHomeInActiveTab();
      return;
    }
    stage.classList.add("open");
    if (imageViewerState.activeId !== imgId) {
      imageViewerState.activeId = imgId;
      imageViewerState.scale = 1;
      imageViewerState.fitMode = true;
      imageViewerState.rotation = 0;
      imageViewerState.tx = 0;
      imageViewerState.ty = 0;
      imageViewerState.naturalW = 0;
      imageViewerState.naturalH = 0;
      img.src = rec.src;
    }
    if (nameEl) nameEl.textContent = rec.name || L("Image", "Image");
    if (chkBtn) chkBtn.classList.toggle("active", !!imageViewerState.checkerboard);
    updateImageViewerMetaLabel(rec);
    applyImageViewerTransform(false);
  }

  function stepImageViewerZoom(factor) {
    const stage = document.getElementById("image-viewer-stage");
    if (!stage || !stage.classList.contains("open")) return;
    if (imageViewerState.fitMode) {
      imageViewerState.fitMode = false;
      imageViewerState.scale = 1;
      imageViewerState.tx = 0;
      imageViewerState.ty = 0;
    }
    imageViewerState.scale = Math.max(0.2, Math.min(8, imageViewerState.scale * factor));
    applyImageViewerTransform(false);
  }

  function closeOrReturnFromImageViewer() {
    const tab = getActiveTab();
    if (!tab || !isInternalImageUrl(tab.url)) return;
    const rec = localImageRegistry.get(extractInternalImageId(tab.url));
    if (rec && rec.prevWebUrl && /^https?:\/\//i.test(rec.prevWebUrl)) {
      const prev = rec.prevWebUrl;
      openUrlInTab(tab.id, prev);
      return;
    }
    closeTab(tab.id);
  }

  function openLocalImageInTab(targetTabId, recInput, opts) {
    if (!recInput || !recInput.src) return null;
    if (!bootInitialized) userMutatedTabsBeforeBoot = true;
    const id = (recInput.id && /^[0-9a-z_-]{4,64}$/i.test(recInput.id))
      ? recInput.id
      : ("loc_" + (localImageSeq++) + "_" + Date.now().toString(36));
    const url = "singularity://image/" + id;
    const cleanName = String(recInput.name || L("Image", "Image")).trim() || L("Image", "Image");
    const rec = {
      id,
      src: recInput.src,
      isObjectUrl: !!recInput.isObjectUrl,
      serverMediaId: recInput.serverMediaId || "",
      name: cleanName,
      mime: recInput.mime || "",
      size: Number(recInput.size) || 0,
      prevWebUrl: ""
    };

    const mode = (opts && opts.mode) || (targetTabId ? "specific_tab" : "new_tab");
    if (mode === "new_tab") {
      localImageRegistry.set(id, rec);
      return createNewTab(url, cleanName, opts);
    }

    const tab = (targetTabId ? tabs.find(t => t.id === targetTabId) : null) || getActiveTab();
    if (!tab) {
      localImageRegistry.set(id, rec);
      return createNewTab(url, cleanName, opts);
    }
    if (tab.url && /^https?:\/\//i.test(tab.url)) {
      rec.prevWebUrl = tab.url;
    }
    releaseLocalImageForTab(tab);
    localImageRegistry.set(id, rec);
    tab.url = url;
    tab.title = cleanName;
    tab.faviconUrl = "";
    tab.mediaTimeSec = 0;
    tab.scrollY = 0;
    tab.unloaded = false;
    tab.drmEngine = false;
    tab.drmService = null;
    tab.lastActiveAt = Date.now();
    activeTabId = tab.id;
    syncViewportToActiveTab("activate", { prechecked: true });
    return tab.id;
  }

  (function wireImageViewerControls() {
    if (IS_POPOVER_MODE) return;
    const stage = document.getElementById("image-viewer-stage");
    const wrap = document.getElementById("image-viewer-canvas");
    const img = document.getElementById("image-viewer-img");
    if (!stage || !wrap || !img) return;

    img.addEventListener("load", () => {
      imageViewerState.naturalW = img.naturalWidth || 0;
      imageViewerState.naturalH = img.naturalHeight || 0;
      const rec = localImageRegistry.get(imageViewerState.activeId);
      updateImageViewerMetaLabel(rec);
    });

    document.getElementById("btn-imgv-zoom-out")?.addEventListener("click", () => stepImageViewerZoom(1 / 1.25));
    document.getElementById("btn-imgv-zoom-in")?.addEventListener("click", () => stepImageViewerZoom(1.25));
    const resetImageViewerTransform = (fitMode) => {
      imageViewerState.fitMode = fitMode;
      imageViewerState.scale = 1;
      imageViewerState.tx = 0;
      imageViewerState.ty = 0;
      applyImageViewerTransform(false);
    };
    document.getElementById("btn-imgv-fit")?.addEventListener("click", () => resetImageViewerTransform(true));
    document.getElementById("btn-imgv-actual")?.addEventListener("click", () => resetImageViewerTransform(false));
    document.getElementById("btn-imgv-rotate")?.addEventListener("click", () => {
      imageViewerState.rotation = (imageViewerState.rotation + 90) % 360;
      applyImageViewerTransform(false);
    });
    document.getElementById("btn-imgv-checker")?.addEventListener("click", () => {
      imageViewerState.checkerboard = !imageViewerState.checkerboard;
      document.getElementById("btn-imgv-checker")?.classList.toggle("active", imageViewerState.checkerboard);
      applyImageViewerTransform(false);
    });
    document.getElementById("btn-imgv-download")?.addEventListener("click", () => {
      const rec = localImageRegistry.get(imageViewerState.activeId);
      if (!rec || !rec.src) return;
      const a = document.createElement("a");
      a.href = rec.src;
      a.download = rec.name || "image";
      document.body.appendChild(a);
      a.click();
      a.remove();
    });
    document.getElementById("btn-imgv-close")?.addEventListener("click", () => {
      closeOrReturnFromImageViewer();
    });

    wrap.addEventListener("wheel", (e) => {
      if (!stage.classList.contains("open")) return;
      e.preventDefault();
      stepImageViewerZoom(e.deltaY < 0 ? 1.16 : 1 / 1.16);
    }, { passive: false });

    wrap.addEventListener("dblclick", () => {
      if (!stage.classList.contains("open")) return;
      resetImageViewerTransform(!imageViewerState.fitMode);
    });

    let panning = false;
    let panStartX = 0;
    let panStartY = 0;
    let baseTx = 0;
    let baseTy = 0;
    let panRafId = 0;
    const flushPanTransform = () => {
      panRafId = 0;
      if (!panning) return;
      img.style.transform = `translate3d(${imageViewerState.tx}px, ${imageViewerState.ty}px, 0) scale(${imageViewerState.scale}) rotate(${imageViewerState.rotation}deg)`;
    };
    wrap.addEventListener("pointerdown", (e) => {
      if (e.button !== 0 || imageViewerState.fitMode) return;
      panning = true;
      panStartX = e.clientX;
      panStartY = e.clientY;
      baseTx = imageViewerState.tx;
      baseTy = imageViewerState.ty;
      wrap.classList.add("panning");
      img.classList.add("no-anim");
      try { wrap.setPointerCapture(e.pointerId); } catch (_) {}
    });
    wrap.addEventListener("pointermove", (e) => {
      if (!panning) return;
      imageViewerState.tx = baseTx + (e.clientX - panStartX);
      imageViewerState.ty = baseTy + (e.clientY - panStartY);
      if (!panRafId) {
        panRafId = requestAnimationFrame(flushPanTransform);
      }
    });
    const endPan = () => {
      if (!panning) return;
      panning = false;
      if (panRafId) {
        cancelAnimationFrame(panRafId);
        panRafId = 0;
      }
      wrap.classList.remove("panning");
      applyImageViewerTransform(false);
    };
    wrap.addEventListener("pointerup", endPan);
    wrap.addEventListener("pointercancel", endPan);

    window.addEventListener("keydown", (e) => {
      if (!stage.classList.contains("open")) return;
      const ae = document.activeElement;
      if (ae && (ae.tagName === "INPUT" || ae.tagName === "TEXTAREA" || ae.isContentEditable)) return;
      if (e.key === "+" || e.key === "=") {
        e.preventDefault();
        stepImageViewerZoom(1.25);
      } else if (e.key === "-") {
        e.preventDefault();
        stepImageViewerZoom(1 / 1.25);
      } else if (e.key === "0") {
        e.preventDefault();
        resetImageViewerTransform(true);
      } else if (e.key === "r" || e.key === "R") {
        if (!e.ctrlKey && !e.metaKey) {
          e.preventDefault();
          imageViewerState.rotation = (imageViewerState.rotation + 90) % 360;
          applyImageViewerTransform(false);
        }
      } else if (e.key === "Escape") {
        if (e.defaultPrevented) return;
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        closeOrReturnFromImageViewer();
        return;
      }
    });
  })();

  function sectionFromInternalUrl(url) {
    const u = String(url || "").toLowerCase();
    if (u.includes("appearance") || u.includes("themes")) return "appearance";
    if (u.includes("extensions")) return "extensions";
    if (u.includes("tokens")) return "tokens";
    if (u.includes("bookmarks") || u.includes("history")) return "bookmarks";
    if (u.includes("vault")) return "vault";
    if (u.includes("mullvad") || u.includes("vpn")) return "mullvad";
    if (u.includes("engine")) return "settings";
    if (u.includes("profiles") || u.includes("containers")) return "profiles";
    if (u.includes("performance") || u.includes("dns")) return "performance";
    if (u.includes("ecosystem") || u.includes("pwa") || u.includes("userscripts")) return "ecosystem";
    if (u.includes("sync")) return "sync";
    if (u.includes("internals") || u.includes("flags") || u.includes("keybinds")) return "internals";
    return "general";
  }

  function internalUrlForSection(sec) {
    if (sec === "appearance") return "singularity://settings/appearance";
    if (sec === "extensions") return "singularity://settings/extensions";
    if (sec === "tokens") return "singularity://settings/tokens";
    if (sec === "bookmarks") return "singularity://settings/bookmarks";
    if (sec === "vault") return "singularity://settings/vault";
    if (sec === "mullvad") return "singularity://settings/mullvad";
    if (sec === "settings") return "singularity://settings/engine";
    if (sec === "profiles") return "singularity://settings/profiles";
    if (sec === "performance") return "singularity://settings/performance";
    if (sec === "ecosystem") return "singularity://settings/ecosystem";
    if (sec === "sync") return "singularity://settings/sync";
    if (sec === "internals") return "singularity://settings/internals";
    return "singularity://settings";
  }

  function tabTitleForSection(sec) {
    if (sec === "appearance") return L("Settings · Themes", "Paramètres · Thèmes");
    if (sec === "extensions") return L("Chrome Extensions", "Extensions Chrome");
    if (sec === "tokens") return L("Accounts & .singularity", "Comptes & .singularity");
    if (sec === "bookmarks") return L("Bookmarks & History", "Favoris & Historique");
    if (sec === "vault") return L("Vault & 2FA", "Coffre-fort & 2FA");
    if (sec === "mullvad") return L("Shield & WireGuard", "Bouclier & WireGuard");
    if (sec === "settings") return L("Settings · Engine", "Paramètres · Moteur");
    if (sec === "profiles") return L("Profiles & Containers", "Profils & Conteneurs");
    if (sec === "performance") return L("Performance & DNS", "Performance & DNS");
    if (sec === "ecosystem") return L("Userscripts & PWAs", "Userscripts & PWAs");
    if (sec === "sync") return L("Zero-Knowledge Sync", "Sync Zero-Knowledge");
    if (sec === "internals") return L("Flags & browser://", "Flags & browser://");
    return L("Settings", "Paramètres");
  }

  function getActiveTab() {
    return tabs.find(t => t.id === activeTabId) || tabs[0];
  }

  let lastSavedTabsJson = "";

  function buildSaveTabsPayload() {
    const webTabs = tabs.filter(t => !t.isPrivate && !!t.url && /^https?:\/\//i.test(t.url));
    const activeWebIdx = Math.max(0, webTabs.findIndex(t => t.id === activeTabId));
    const usedGroupIds = new Set();
    const clean = webTabs.map(t => {
      let bestTitle = t.title || "";
      const isPh = typeof isPlaceholderTabTitle === "function" ? isPlaceholderTabTitle(t.url, bestTitle) : false;
      if (!bestTitle || isPh) {
        const cached = typeof lookupRememberedTabTitle === "function" ? lookupRememberedTabTitle(t.url) : "";
        if (cached) bestTitle = cached;
      } else if (typeof rememberTabTitle === "function") {
        rememberTabTitle(t.url, bestTitle);
      }
      const entry = { title: bestTitle || t.url, url: t.url, pinned: !!t.pinned };
      if (t.mediaTimeSec && t.mediaTimeSec >= 1) entry.media_time_sec = Math.floor(t.mediaTimeSec);
      if (t.scrollY && t.scrollY > 0) entry.scroll_y = Math.floor(t.scrollY);
      if (t.groupId && !t.pinned) {
        entry.group_id = t.groupId;
        usedGroupIds.add(t.groupId);
      }
      if (t.faviconUrl && /^https?:\/\//i.test(t.faviconUrl)) {
        entry.favicon_url = t.faviconUrl;
      }
      return entry;
    });
    const cleanGroups = tabGroups
      .filter(g => usedGroupIds.has(g.id))
      .map(g => ({
        id: g.id,
        title: g.title || "",
        color: g.color || "#f0b254",
        collapsed: !!g.collapsed
      }));
    return {
      tabs: clean,
      tab_groups: cleanGroups,
      active_index: activeWebIdx
    };
  }

  function flushOpenTabsNow(force) {
    if (privateMode || !bootInitialized || !restoreSessionEnabled) return;
    if (persistTabsTimer) {
      clearTimeout(persistTabsTimer);
      persistTabsTimer = null;
    }
    const payload = buildSaveTabsPayload();
    const json = JSON.stringify(payload);
    if (!force && json === lastSavedTabsJson) return;
    lastSavedTabsJson = json;
    apiPost("/api/profile/save_tabs", payload).then((res) => {
      if (res && res.ok === false && lastSavedTabsJson === json) {
        lastSavedTabsJson = "";
      }
    }).catch(() => {
      if (lastSavedTabsJson === json) lastSavedTabsJson = "";
    });
  }

  function persistOpenTabsIfEnabled(deferred) {
    if (privateMode || !bootInitialized || !restoreSessionEnabled) return;
    if (deferred) {
      if (persistTabsTimer) return;
      persistTabsTimer = setTimeout(() => {
        persistTabsTimer = null;
        flushOpenTabsNow(false);
      }, 2000);
    } else {
      flushOpenTabsNow(false);
    }
  }

  if (!IS_POPOVER_MODE) {
    window.addEventListener("beforeunload", () => {
      flushOpenTabsNow();
    });
  }

  function updateBookmarkStarState() {
    const tab = getActiveTab();
    const btn = document.getElementById("btn-bookmark-star");
    const isStarred = !!(tab && tab.url && !isInternalUiUrl(tab.url) && currentBookmarks.some(b => b.url === tab.url));
    btn.classList.toggle("starred", isStarred);
    btn.querySelector("polygon").setAttribute("fill", isStarred ? "currentColor" : "none");
  }

  function isWebHttpUrl(url) {
    return !!(url && /^https?:\/\//i.test(url) && !isInternalUiUrl(url));
  }

  function updateDrmBadge(tab) {
    const btn = document.getElementById("btn-drm-mode");
    if (!btn) return;
    const t = tab || getActiveTab();
    if (!t || !isWebHttpUrl(t.url)) {
      btn.style.display = "none";
      btn.classList.remove("active");
      btn.setAttribute("aria-pressed", "false");
      return;
    }
    const active = !!t.drmEngine;
    btn.style.display = "inline-flex";
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-pressed", String(active));
    btn.textContent = "DRM";
    if (active) {
      let svc = (t.drmService && String(t.drmService).trim()) ? String(t.drmService).trim() : "";
      if (!svc) {
        try {
          svc = new URL(t.url).hostname.replace(/^www\./, "");
        } catch (_) {}
      }
      if (!svc) svc = L("Streaming", "Streaming");
      btn.title = L(
        "Protected DRM Engine active (PlayReady / Widevine VMP — " + svc + "). Click to switch back to Chromium CEF.",
        "Moteur DRM protégé actif (PlayReady / Widevine VMP — " + svc + "). Cliquer pour revenir à Chromium CEF."
      );
    } else {
      btn.title = L(
        "Standard Chromium CEF engine (Widevine L3). Click to enable signed DRM engine for Netflix/Disney+/Prime.",
        "Moteur Chromium CEF standard (Widevine L3). Cliquer pour activer le moteur DRM signé (Netflix/Disney+/Prime)."
      );
    }
  }

  function toggleActiveTabDrmMode() {
    const tab = getActiveTab();
    if (!tab || !isWebHttpUrl(tab.url)) return;
    const enabling = !tab.drmEngine;
    if (!sendNativeIpc({ cmd: "toggle_tab_drm", tab_id: activeTabId })) {
      showToast(L(
        "DRM Hybrid Engine is only available in the native desktop browser",
        "Le moteur Hybride DRM est disponible uniquement dans l'application native"
      ));
      return;
    }
    showToast(
      enabling
        ? L(
            "Enabling Protected DRM Engine (PlayReady / Widevine VMP) for this tab...",
            "Activation du moteur DRM protégé (PlayReady / Widevine VMP) pour cet onglet..."
          )
        : L(
            "Switching tab back to Chromium CEF engine...",
            "Retour de l'onglet vers le moteur Chromium CEF..."
          ),
      null,
      3200
    );
  }

  function createBookmarkIconNode(url) {
    const wrap = document.createElement("span");
    wrap.className = "bm-icon-wrap";
    const brand = brandIconForUrl(url);
    wrap.style.background = brand.bg;

    const fb = document.createElement("span");
    fb.innerHTML = brand.html;
    wrap.appendChild(fb);

    if (url && /^https?:\/\//i.test(url)) {
      let host = "";
      try { host = new URL(url).hostname.toLowerCase(); } catch (_) {}
      if (host) {
        const src = "/api/favicon?host=" + encodeURIComponent(host);
        const cached = faviconLoadCache.get(src);
        if (cached !== "err") {
          const img = document.createElement("img");
          img.alt = "";
          img.loading = "lazy";
          img.decoding = "async";
          if (cached === "ok") {
            img.classList.add("loaded");
            fb.style.opacity = "0";
          }
          img.addEventListener("load", () => {
            if (img.naturalWidth > 0) {
              setFaviconLoadCache(src, "ok");
              img.classList.add("loaded");
              fb.style.opacity = "0";
            }
          });
          img.addEventListener("error", () => {
            setFaviconLoadCache(src, "err");
            img.remove();
            fb.style.opacity = "1";
          });
          img.src = src;
          wrap.appendChild(img);
        }
      }
    }
    return wrap;
  }

  function deriveTitleFromUrl(url) {
    if (isInternalImageUrl(url)) {
      const rec = localImageRegistry.get(extractInternalImageId(url));
      return (rec && rec.name) ? rec.name : L("Image", "Image");
    }
    if (isInternalSettingsUrl(url)) return tabTitleForSection(sectionFromInternalUrl(url));
    if (typeof url === "string" && /^file:\/\/\//i.test(url)) {
      try {
        const clean = url.split(/[?#]/)[0];
        const seg = clean.split("/").filter(Boolean).pop();
        if (seg) return decodeURIComponent(seg);
      } catch (_) {}
      return url;
    }
    const remembered = typeof lookupRememberedTabTitle === "function" ? lookupRememberedTabTitle(url) : "";
    if (remembered) return remembered;
    try {
      const u = new URL(url);
      const host = u.hostname.replace(/^www\./, "");
      if (host.includes("youtube.com") && u.pathname === "/watch") {
        return L("YouTube · Standby", "YouTube · En attente");
      }
      return host || url;
    } catch (_) {
      return url || L("New Tab", "Nouvel onglet");
    }
  }

  let bookmarksBarTree = [];
  let bookmarksBarOverflowItems = [];
  let chromeBookmarksBarOverflowItems = [];
  let bookmarksBarResizeObs = null;

  function createFolderSvgNode() {
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("width", "13");
    svg.setAttribute("height", "13");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.85");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    const p = document.createElementNS(NS, "path");
    p.setAttribute("d", "M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z");
    svg.appendChild(p);
    return svg;
  }

  let bmOverflowRafId = 0;
  function scheduleBookmarksBarOverflow() {
    if (bmOverflowRafId) return;
    bmOverflowRafId = requestAnimationFrame(() => {
      bmOverflowRafId = 0;
      updateBookmarksBarOverflow();
    });
  }

  function updateBookmarksStripOverflowFor(stripId, overflowBtnId) {
    const strip = document.getElementById(stripId);
    const overflowBtn = document.getElementById(overflowBtnId);
    if (!strip || !overflowBtn) return [];
    const children = [];
    for (let i = 0; i < strip.children.length; i++) {
      const ch = strip.children[i];
      if (ch.classList.contains("ntp-bm-item")) children.push(ch);
    }
    // Pass 1 (writes): ensure all bookmark items are visible for a single layout measurement
    for (let i = 0; i < children.length; i++) {
      if (children[i].style.display !== "") children[i].style.display = "";
    }
    const overflowItems = [];
    if (!children.length) {
      overflowBtn.style.display = "none";
      return overflowItems;
    }
    // Pass 2 (reads only): batch clientWidth + all offsetWidth reads in a single layout pass
    const maxW = strip.clientWidth;
    if (maxW <= 40) {
      overflowBtn.style.display = "none";
      return overflowItems;
    }
    const widths = new Array(children.length);
    for (let i = 0; i < children.length; i++) {
      widths[i] = children[i].offsetWidth;
    }
    // Pass 3 (writes only): hide overflowing items without interleaving layout reads
    let usedW = 0;
    const gap = 3;
    const limitW = maxW - 4;
    for (let i = 0; i < children.length; i++) {
      const ch = children[i];
      const w = widths[i] + (i > 0 ? gap : 0);
      if (usedW + w <= limitW) {
        usedW += w;
      } else {
        ch.style.display = "none";
        if (ch.__bmNode) overflowItems.push(ch.__bmNode);
      }
    }
    overflowBtn.style.display = overflowItems.length > 0 ? "inline-flex" : "none";
    if (overflowItems.length > 0) {
      overflowBtn.title = L(
        `More bookmarks (${overflowItems.length})`,
        `Autres favoris (${overflowItems.length})`
      );
    }
    return overflowItems;
  }

  function updateBookmarksBarOverflow() {
    bookmarksBarOverflowItems = updateBookmarksStripOverflowFor("ntp-bookmarks-strip", "btn-ntp-bm-overflow");
    chromeBookmarksBarOverflowItems = updateBookmarksStripOverflowFor("chrome-bookmarks-strip", "btn-chrome-bm-overflow");
  }

  function buildBookmarkBarButton(node) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.__bmNode = node;
    if (node.kind === "folder") {
      btn.className = "ntp-bm-item ntp-bm-folder";
      const count = Array.isArray(node.children) ? node.children.length : 0;
      btn.title = `${node.title || L("Folder", "Dossier")} (${count})`;
      btn.appendChild(createFolderSvgNode());
      const sp = document.createElement("span");
      sp.className = "ntp-bm-label";
      sp.textContent = node.title || L("Folder", "Dossier");
      btn.appendChild(sp);
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        if (typeof window.__sgOpenFloatingPopover === "function") {
          window.__sgOpenFloatingPopover(btn, "bookmark_folder", 280, Math.min(380, Math.max(120, 62 + count * 34)), {
            folder_id: node.id,
            title: node.title || L("Folder", "Dossier"),
            children: node.children || []
          });
        }
      });
    } else {
      btn.className = "ntp-bm-item";
      btn.title = node.title ? `${node.title}\n${node.url}` : node.url;
      btn.appendChild(createBookmarkIconNode(node.url));
      const sp = document.createElement("span");
      sp.className = "ntp-bm-label";
      sp.textContent = node.title || node.url;
      btn.appendChild(sp);
      btn.addEventListener("click", (e) => {
        if (window.__v3 && window.__v3.recordUrlUsage) {
          window.__v3.recordUrlUsage(node.url, node.title, { typed: true, source: "bookmark" });
        }
        if (e.ctrlKey || e.metaKey) {
          e.preventDefault();
          openBackgroundLazyTab(node.url, node.title);
          return;
        }
        openUrlInActiveTab(node.url, node.title);
      });
      btn.addEventListener("mousedown", (e) => { if (e.button === 1) e.preventDefault(); });
      btn.addEventListener("auxclick", (e) => {
        if (e.button === 1) {
          e.preventDefault();
          if (window.__v3 && window.__v3.recordUrlUsage) {
            window.__v3.recordUrlUsage(node.url, node.title, { typed: true, source: "bookmark" });
          }
          openBackgroundLazyTab(node.url, node.title);
        }
      });
    }
    return btn;
  }

  function renderBookmarksStrip() {
    if (IS_POPOVER_MODE) return;
    const strip = document.getElementById("ntp-bookmarks-strip");
    const chromeStrip = document.getElementById("chrome-bookmarks-strip");
    if (!strip && !chromeStrip) return;
    if (!bookmarksBarResizeObs && typeof ResizeObserver === "function") {
      bookmarksBarResizeObs = new ResizeObserver(() => {
        scheduleBookmarksBarOverflow();
      });
      if (strip) bookmarksBarResizeObs.observe(strip);
      if (chromeStrip) bookmarksBarResizeObs.observe(chromeStrip);
    }

    // Prefer structured bookmarks_bar_tree (folders first on left, then root bookmarks)
    const nodes = (Array.isArray(bookmarksBarTree) && bookmarksBarTree.length > 0)
      ? bookmarksBarTree
      : (Array.isArray(currentBookmarks)
        ? currentBookmarks.map(b => ({ id: b.id, kind: "url", title: b.title, url: b.url, children: [] }))
        : []);

    if (nodes.length === 0) {
      const emptyText = L(
        "No bookmarks yet — import from Chrome, Firefox, Edge or an exported .html file",
        "Aucun favori — importez depuis Chrome, Firefox, Edge ou un fichier .html exporté"
      );
      if (strip) {
        const hint = document.createElement("span");
        hint.className = "ntp-bm-empty-hint";
        hint.textContent = emptyText;
        strip.replaceChildren(hint);
      }
      if (chromeStrip) {
        const chromeHint = document.createElement("span");
        chromeHint.className = "ntp-bm-empty-hint";
        chromeHint.textContent = emptyText;
        chromeStrip.replaceChildren(chromeHint);
      }
      const ov = document.getElementById("btn-ntp-bm-overflow");
      if (ov) ov.style.display = "none";
      const chromeOv = document.getElementById("btn-chrome-bm-overflow");
      if (chromeOv) chromeOv.style.display = "none";
      bookmarksBarOverflowItems = [];
      chromeBookmarksBarOverflowItems = [];
      updateBookmarkStarState();
      return;
    }

    const folders = nodes.filter(n => n && n.kind === "folder");
    const links = nodes.filter(n => n && n.kind !== "folder" && n.kind !== "separator" && n.url);
    const ordered = folders.concat(links);

    if (strip) {
      const frag = document.createDocumentFragment();
      for (const node of ordered) {
        frag.appendChild(buildBookmarkBarButton(node));
      }
      strip.replaceChildren(frag);
    }
    if (chromeStrip) {
      const chromeFrag = document.createDocumentFragment();
      for (const node of ordered) {
        chromeFrag.appendChild(buildBookmarkBarButton(node));
      }
      chromeStrip.replaceChildren(chromeFrag);
    }
    scheduleBookmarksBarOverflow();
    updateBookmarkStarState();
  }

  let tabsScrollArrowsRafId = 0;
  function scheduleUpdateTabsScrollArrows() {
    if (tabsScrollArrowsRafId) return;
    tabsScrollArrowsRafId = requestAnimationFrame(() => {
      tabsScrollArrowsRafId = 0;
      updateTabsScrollArrows();
    });
  }

  function updateTabsScrollArrows() {
    const strip = document.getElementById("tabs-strip");
    const leftBtn = document.getElementById("tabs-scroll-left");
    const rightBtn = document.getElementById("tabs-scroll-right");
    if (!strip || !leftBtn || !rightBtn) return;
    const overflows = strip.scrollWidth > strip.clientWidth + 6;
    leftBtn.classList.toggle("visible", overflows && strip.scrollLeft > 4);
    rightBtn.classList.toggle("visible", overflows && (strip.scrollLeft + strip.clientWidth < strip.scrollWidth - 4));
  }

  function scrollTabsStrip(deltaPx) {
    const strip = document.getElementById("tabs-strip");
    if (!strip) return;
    strip.scrollBy({ left: deltaPx, behavior: "smooth" });
    setTimeout(scheduleUpdateTabsScrollArrows, 220);
  }

  // In classic two-bar mode, tabs own the full-width Row 1 strip so the Row 2 omnibar stays
  // calmly centered without jumping sideways when opening additional tabs.
  let isOmnibarDockedRight = false;
  function syncOmnibarLayout(allowAnimate) {
    if (!appleBar) return;
    const strip = document.getElementById("tabs-strip");
    if (!strip) return;

    const wantExpanded = tabs.length >= 10;
    if (wantExpanded !== isOmnibarDockedRight) {
      isOmnibarDockedRight = wantExpanded;
      appleBar.classList.toggle("tabs-expanded", wantExpanded);
    }
    scheduleUpdateTabsScrollArrows();
  }

  /* ============================================================================
   * TAB GROUPS, FAVICONS, RIGHT-CLICK CONTEXT MENU & GLOBAL SHORTCUTS ENGINE
   * ============================================================================ */
  function findTabGroup(groupId) {
    if (!groupId) return null;
    return tabGroups.find(g => g.id === groupId) || null;
  }

  function pruneEmptyGroups() {
    const used = new Set(tabs.map(t => t.groupId).filter(Boolean));
    tabGroups = tabGroups.filter(g => used.has(g.id));
    if (editingGroupId && !used.has(editingGroupId)) {
      closeGroupEditor();
    }
  }

  function normalizePinnedTabsOrder() {
    if (!tabs.length) return;
    const pinnedList = [];
    const unpinnedList = [];
    for (let i = 0; i < tabs.length; i++) {
      const t = tabs[i];
      if (t.pinned) {
        if (t.groupId) t.groupId = null;
        pinnedList.push(t);
      } else {
        unpinnedList.push(t);
      }
    }
    if (pinnedList.length === 0 || unpinnedList.length === 0) return;
    const merged = pinnedList.concat(unpinnedList);
    let changed = false;
    for (let i = 0; i < tabs.length; i++) {
      if (tabs[i] !== merged[i]) {
        changed = true;
        break;
      }
    }
    if (changed) tabs = merged;
  }

  function togglePinTab(tabId) {
    const tab = tabs.find(t => t.id === tabId);
    if (!tab) return false;
    tab.pinned = !tab.pinned;
    if (tab.pinned) {
      tab.groupId = null;
    }
    normalizePinnedTabsOrder();
    pruneEmptyGroups();
    normalizeTabGroupContiguity();
    renderTabs(false);
    updateSingleTabPill(tab);
    persistOpenTabsIfEnabled(false);
    showToast(tab.pinned ? L("Tab pinned", "Onglet épinglé") : L("Tab unpinned", "Onglet désépinglé"));
    return tab.pinned;
  }

  function normalizeTabGroupContiguity() {
    if (!tabs.length) return;
    normalizePinnedTabsOrder();
    if (!tabGroups.length) {
      for (let i = 0; i < tabs.length; i++) {
        if (tabs[i].groupId) tabs[i].groupId = null;
      }
      return;
    }
    const validIds = new Set();
    for (let i = 0; i < tabGroups.length; i++) validIds.add(tabGroups[i].id);
    const grouped = new Map();
    for (let i = 0; i < tabs.length; i++) {
      const t = tabs[i];
      if (!t.pinned && t.groupId && validIds.has(t.groupId)) {
        let arr = grouped.get(t.groupId);
        if (!arr) {
          arr = [];
          grouped.set(t.groupId, arr);
        }
        arr.push(t);
      } else if (t.groupId) {
        t.groupId = null;
      }
    }
    if (!grouped.size) return;
    const emitted = new Set();
    const normalized = [];
    for (let i = 0; i < tabs.length; i++) {
      const t = tabs[i];
      const gid = t.groupId;
      if (!gid) {
        normalized.push(t);
      } else if (!emitted.has(gid)) {
        emitted.add(gid);
        const members = grouped.get(gid);
        for (let j = 0; j < members.length; j++) {
          normalized.push(members[j]);
        }
      }
    }
    if (normalized.length === tabs.length) {
      tabs = normalized;
    }
  }

  function nextGroupColor() {
    const used = new Set(tabGroups.map(g => g.color));
    for (const c of TAB_GROUP_COLORS) {
      if (!used.has(c.hex)) return c.hex;
    }
    return TAB_GROUP_COLORS[tabGroups.length % TAB_GROUP_COLORS.length].hex;
  }

  function createTabGroupForTab(tabId, openEditorNow) {
    const tab = tabs.find(t => t.id === tabId);
    if (!tab) return null;
    if (tab.pinned) tab.pinned = false;
    const grp = {
      id: "grp-" + Date.now().toString(36) + "-" + Math.floor(Math.random() * 1e5).toString(36),
      title: "",
      color: nextGroupColor(),
      collapsed: false
    };
    tabGroups.push(grp);
    tab.groupId = grp.id;
    commitTabGroupsChange();
    if (openEditorNow !== false) {
      openGroupEditor(grp.id);
    }
    return grp;
  }

  function commitTabGroupsChange() {
    pruneEmptyGroups();
    normalizeTabGroupContiguity();
    renderTabs(false);
    persistOpenTabsIfEnabled(false);
  }

  function assignTabToGroup(tabId, groupId) {
    const idx = tabs.findIndex(t => t.id === tabId);
    const grp = findTabGroup(groupId);
    if (idx === -1 || !grp) return;
    const [tab] = tabs.splice(idx, 1);
    tab.pinned = false;
    tab.groupId = grp.id;
    let lastInGrp = -1;
    for (let i = 0; i < tabs.length; i++) {
      if (tabs[i].groupId === grp.id) lastInGrp = i;
    }
    if (lastInGrp >= 0) {
      tabs.splice(lastInGrp + 1, 0, tab);
    } else {
      tabs.splice(Math.min(idx, tabs.length), 0, tab);
    }
    grp.collapsed = false;
    commitTabGroupsChange();
  }

  function removeTabFromGroup(tabId) {
    const idx = tabs.findIndex(t => t.id === tabId);
    if (idx === -1 || !tabs[idx].groupId) return;
    const prevGroupId = tabs[idx].groupId;
    const [tab] = tabs.splice(idx, 1);
    tab.groupId = null;
    let lastInPrevGrp = -1;
    for (let i = 0; i < tabs.length; i++) {
      if (tabs[i].groupId === prevGroupId) lastInPrevGrp = i;
    }
    if (lastInPrevGrp >= 0) {
      tabs.splice(lastInPrevGrp + 1, 0, tab);
    } else {
      tabs.splice(Math.min(idx, tabs.length), 0, tab);
    }
    commitTabGroupsChange();
  }

  function toggleTabGroupCollapsed(groupId) {
    const grp = findTabGroup(groupId);
    if (!grp) return;
    grp.collapsed = !grp.collapsed;
    if (grp.collapsed) {
      const act = getActiveTab();
      if (act && act.groupId === grp.id) {
        const visibleOther = tabs.find(t => {
          if (t.groupId === grp.id) return false;
          const tg = findTabGroup(t.groupId);
          return !tg || !tg.collapsed;
        });
        if (visibleOther) {
          activeTabId = visibleOther.id;
          syncViewportToActiveTab("activate");
          return;
        }
      }
    }
    renderTabs(false);
    persistOpenTabsIfEnabled(false);
  }

  function ungroupTabs(groupId) {
    if (!groupId) return;
    for (const t of tabs) {
      if (t.groupId === groupId) t.groupId = null;
    }
    tabGroups = tabGroups.filter(g => g.id !== groupId);
    if (editingGroupId === groupId) closeGroupEditor();
    renderTabs(false);
    persistOpenTabsIfEnabled(false);
  }

  function closeTabGroup(groupId) {
    const members = tabs.filter(t => t.groupId === groupId);
    if (members.length === 0) return;
    for (const m of members) {
      pushClosedTab(m, tabs.indexOf(m));
      sendNativeIpc({ cmd: "close_tab", tab_id: m.id });
    }
    tabs = tabs.filter(t => t.groupId !== groupId);
    tabGroups = tabGroups.filter(g => g.id !== groupId);
    if (editingGroupId === groupId) closeGroupEditor();
    if (tabs.length === 0) {
      const nid = nextTabId++;
      tabs = [{ id: nid, title: L("New Tab", "Nouvel onglet"), url: "", mediaTimeSec: 0, scrollY: 0, groupId: null, faviconUrl: "", lastActiveAt: Date.now(), unloaded: false, pinned: false, drmEngine: false, drmService: null }];
      activeTabId = nid;
      for (const m of members) {
        cleanupClosedTabResources(m);
      }
      syncViewportToActiveTab("view");
      focusSearchForNewTab();
      return;
    }
    for (const m of members) {
      cleanupClosedTabResources(m);
    }
    if (!tabs.some(t => t.id === activeTabId)) {
      activeTabId = tabs[0].id;
      const g = findTabGroup(tabs[0].groupId);
      if (g) g.collapsed = false;
      syncViewportToActiveTab("activate");
    } else {
      renderTabs(false);
      persistOpenTabsIfEnabled(false);
    }
  }

  function openGroupEditor(groupId) {
    const grp = findTabGroup(groupId);
    const bar = document.getElementById("group-editor-bar");
    const inp = document.getElementById("group-editor-name");
    const pal = document.getElementById("group-editor-colors");
    if (!grp || !bar || !inp || !pal) return;
    editingGroupId = grp.id;
    inp.value = grp.title || "";
    pal.replaceChildren();
    for (const c of TAB_GROUP_COLORS) {
      const dot = document.createElement("button");
      dot.type = "button";
      dot.className = "grp-color-dot" + (grp.color === c.hex ? " selected" : "");
      dot.style.background = c.hex;
      dot.title = L(c.nameEn, c.nameFr);
      dot.addEventListener("click", () => {
        grp.color = c.hex;
        pal.querySelectorAll(".grp-color-dot").forEach(el => el.classList.remove("selected"));
        dot.classList.add("selected");
        renderTabs(false);
        persistOpenTabsIfEnabled(false);
      });
      pal.appendChild(dot);
    }
    bar.classList.add("open");
    if (typeof window !== "undefined" && window.__v3 && typeof window.__v3.syncOverlayState === "function") {
      window.__v3.syncOverlayState(false);
    }
    setTimeout(() => {
      inp.focus();
      inp.select();
    }, 10);
  }

  function closeGroupEditor() {
    const bar = document.getElementById("group-editor-bar");
    const wasOpen = !!(bar && bar.classList.contains("open"));
    if (bar) bar.classList.remove("open");
    editingGroupId = null;
    if (wasOpen && typeof window !== "undefined" && window.__v3 && typeof window.__v3.syncOverlayState === "function") {
      window.__v3.syncOverlayState(false);
    }
    return wasOpen;
  }

  function ungroupEditingGroup() {
    if (editingGroupId) {
      ungroupTabs(editingGroupId);
    }
  }

  (function wireGroupEditor() {
    if (IS_POPOVER_MODE) return;
    const inp = document.getElementById("group-editor-name");
    if (!inp) return;
    inp.addEventListener("input", () => {
      const grp = findTabGroup(editingGroupId);
      if (!grp) return;
      grp.title = inp.value.slice(0, 40);
      renderTabs(false);
      persistOpenTabsIfEnabled(true);
    });
    inp.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === "Escape") {
        ev.preventDefault();
        ev.stopImmediatePropagation();
        ev.stopPropagation();
        closeGroupEditor();
        persistOpenTabsIfEnabled(false);
        return;
      }
    });
    document.addEventListener("mousedown", (ev) => {
      const bar = document.getElementById("group-editor-bar");
      if (bar && bar.classList.contains("open") && !bar.contains(ev.target)) {
        closeGroupEditor();
        persistOpenTabsIfEnabled(false);
      }
    });
    window.addEventListener("blur", () => {
      const bar = document.getElementById("group-editor-bar");
      if (bar && bar.classList.contains("open")) {
        closeGroupEditor();
        persistOpenTabsIfEnabled(false);
      }
    });
  })();

  // Clean monogram letter-badge fallbacks (zero bundled third-party brand SVGs;
  // live favicons are always fetched from `/api/favicon` and seamlessly replace the badge).
  function brandIconForUrl(url) {
    if (!url) {
      return { bg: "transparent", html: `<img src="/api/logo.png" alt="" />`, preferFallback: true };
    }
    if (isInternalImageUrl(url)) {
      return {
        bg: "var(--gold-soft-bg)",
        html: `<svg viewBox="0 0 24 24" fill="none" stroke="var(--gold-core)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>`,
        preferFallback: true
      };
    }
    if (isInternalSettingsUrl(url)) {
      return {
        bg: "rgba(240, 178, 84, 0.18)",
        html: `<svg viewBox="0 0 24 24" fill="none" stroke="#f0b254" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09c-.66 0-1.25.4-1.51 1z"/></svg>`,
        preferFallback: true
      };
    }
    let host = "";
    try { host = new URL(url).hostname.toLowerCase(); } catch (_) { host = ""; }
    const h = host.replace(/^www\./, "");
    if (h === "youtube.com" || h.endsWith(".youtube.com") || h === "youtu.be") {
      return { bg: "#dc2626", html: `<span style="color:#fff;font-weight:900;font-size:10px;">Y</span>`, preferFallback: false };
    }
    if (h === "github.com" || h.endsWith(".github.com")) {
      return { bg: "#24292f", html: `<span style="color:#f0f2f5;font-weight:800;font-size:9px;">GH</span>`, preferFallback: false };
    }
    if (h === "twitch.tv" || h.endsWith(".twitch.tv")) {
      return { bg: "#7c3aed", html: `<span style="color:#fff;font-weight:800;font-size:10px;">T</span>`, preferFallback: false };
    }
    if (h === "discord.com" || h.endsWith(".discord.com")) {
      return { bg: "#5865f2", html: `<span style="color:#fff;font-weight:800;font-size:10px;">D</span>`, preferFallback: false };
    }
    if (h === "google.com" || h === "google.fr" || /^google\.[a-z.]{2,6}$/.test(h) || h.endsWith(".google.com")) {
      return { bg: "#2563eb", html: `<span style="color:#fff;font-weight:800;font-size:10px;">G</span>`, preferFallback: false };
    }
    if (h.includes("wikipedia.org")) {
      return { bg: "#eceef2", html: `<span style="color:#111;font-family:Georgia,serif;font-weight:900;font-size:11px;">W</span>`, preferFallback: false };
    }
    if (h === "duckduckgo.com" || h.endsWith(".duckduckgo.com")) {
      return { bg: "#de5833", html: `<span style="color:#fff;font-weight:800;font-size:10px;">D</span>`, preferFallback: false };
    }
    if (h === "reddit.com" || h.endsWith(".reddit.com")) {
      return { bg: "#ff4500", html: `<span style="color:#fff;font-weight:800;font-size:10px;">r</span>`, preferFallback: false };
    }
    if (h === "x.com" || h === "twitter.com") {
      return { bg: "#111216", html: `<span style="color:#fff;font-weight:800;font-size:10px;">X</span>`, preferFallback: false };
    }
    if (h === "netflix.com" || h.endsWith(".netflix.com")) {
      return { bg: "#141414", html: `<span style="color:#e50914;font-weight:900;font-size:11px;">N</span>`, preferFallback: false };
    }
    if (h === "spotify.com" || h.endsWith(".spotify.com")) {
      return { bg: "#1db954", html: `<span style="color:#0a0b0e;font-weight:900;font-size:10px;">S</span>`, preferFallback: false };
    }
    if (h === "chatgpt.com" || h.endsWith(".openai.com")) {
      return { bg: "#10a37f", html: `<span style="color:#fff;font-weight:800;font-size:10px;">AI</span>`, preferFallback: false };
    }
    const label = (h || "S").replace(/^m\./, "");
    const letter = (label.charAt(0) || "S").toUpperCase();
    let hash = 0;
    for (let i = 0; i < label.length; i++) hash = ((hash << 5) - hash + label.charCodeAt(i)) | 0;
    const palette = ["#3b82f6", "#8b5cf6", "#10b981", "#f59e0b", "#ec4899", "#06b6d4", "#f97316", "#6366f1"];
    const bg = palette[Math.abs(hash) % palette.length];
    return { bg, html: `<span>${escapeHtml(letter)}</span>`, preferFallback: false };
  }

  function createTabFaviconNode(tab) {
    const wrap = document.createElement("span");
    wrap.className = "tab-icon-wrap";
    const brand = brandIconForUrl(tab.url);

    const fb = document.createElement("span");
    fb.className = "tab-icon-fallback";
    fb.style.background = brand.bg;
    fb.innerHTML = brand.html;
    wrap.appendChild(fb);

    if (tab.url && /^https?:\/\//i.test(tab.url) && !brand.preferFallback) {
      let host = "";
      try { host = new URL(tab.url).hostname.toLowerCase(); } catch (_) {}
      if (host) {
        let src = "/api/favicon?host=" + encodeURIComponent(host);
        if (tab.faviconUrl && /^https?:\/\//i.test(tab.faviconUrl)) {
          src += "&icon=" + encodeURIComponent(tab.faviconUrl);
        }
        const cached = faviconLoadCache.get(src);
        if (cached !== "err") {
          const img = document.createElement("img");
          img.className = "tab-favicon" + (cached === "ok" ? " loaded" : "");
          img.alt = "";
          img.loading = "lazy";
          img.decoding = "async";
          if (cached === "ok") fb.style.opacity = "0";
          img.addEventListener("load", () => {
            if (img.naturalWidth > 0) {
              setFaviconLoadCache(src, "ok");
              img.classList.add("loaded");
              fb.style.opacity = "0";
            }
          });
          img.addEventListener("error", () => {
            setFaviconLoadCache(src, "err");
            img.remove();
            fb.style.opacity = "1";
          });
          img.src = src;
          wrap.appendChild(img);
        }
      }
    }

    if (tab.unloaded) {
      const badge = document.createElement("span");
      badge.className = "tab-sleep-badge";
      wrap.appendChild(badge);
    }
    return wrap;
  }

  function closeHtmlTabContextMenu() {
    const menu = document.getElementById("tab-context-menu");
    if (menu) menu.classList.remove("open");
  }

  function openHtmlTabContextMenu(x, y, opts) {
    const menu = document.getElementById("tab-context-menu");
    if (!menu) return;
    menu.replaceChildren();
    const addBtn = (label, kbd, onClick, disabled, danger) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "tctx-item" + (danger ? " danger" : "");
      b.disabled = !!disabled;
      const left = document.createElement("span");
      left.textContent = label;
      b.appendChild(left);
      if (kbd) {
        const right = document.createElement("span");
        right.className = "tctx-kbd";
        right.textContent = kbd;
        b.appendChild(right);
      }
      b.addEventListener("click", () => {
        closeHtmlTabContextMenu();
        onClick();
      });
      menu.appendChild(b);
    };
    const addSep = () => {
      const s = document.createElement("div");
      s.className = "tctx-sep";
      menu.appendChild(s);
    };

    if (opts.kind === "tab") {
      const t = tabs.find(x => x.id === opts.tabId);
      if (!t) return;
      addBtn(L("New tab to the right", "Nouvel onglet à droite"), "", () => executeTabContextAction("new_tab_right", t.id, null, null));
      addBtn(L("Duplicate tab", "Dupliquer l'onglet"), "", () => executeTabContextAction("duplicate_tab", t.id, null, null));
      addBtn(t.pinned ? L("Unpin tab", "Désépingler l'onglet") : L("Pin tab", "Épingler l'onglet"), "", () => executeTabContextAction("toggle_pin_tab", t.id, null, null));
      addBtn(t.audioMuted ? L("Unmute tab", "Rétablir le son de l'onglet") : L("Mute tab", "Couper le son de l'onglet"), "", () => executeTabContextAction("toggle_mute_tab", t.id, null, null));
      addBtn(L("Reload", "Recharger"), "Ctrl+R", () => executeTabContextAction("reload_tab", t.id, null, null));
      if (!t.unloaded && !t.frozen && !t.audible && t.id !== activeTabId && t.url && !isInternalUiUrl(t.url) && !isMediaFreezeExemptUrl(t.url) && Number(t.mediaTimeSec || 0) <= 0) {
        addBtn(L("Freeze tab (0% CPU · instant)", "Geler l'onglet (0 % CPU · instantané)"), "", () => executeTabContextAction("freeze_tab", t.id, null, null));
      }
      addBtn(t.unloaded ? L("Restore tab", "Restaurer l'onglet") : L("Save & sleep tab (0 RAM)", "Sauvegarder et libérer la RAM"), "", () => executeTabContextAction("unload_tab", t.id, null, null));
      addSep();
      addBtn(L("Move tab to new window", "Déplacer dans une nouvelle fenêtre"), "", () => executeTabContextAction("move_tab_new_window", t.id, null, null, null));
      addSep();
      const hdr = document.createElement("div");
      hdr.className = "tctx-header";
      hdr.textContent = L("Tab groups", "Groupes d'onglets");
      menu.appendChild(hdr);
      addBtn(L("+ New group...", "+ Nouveau groupe..."), "", () => executeTabContextAction("add_to_new_group", t.id, null, null));
      for (const g of tabGroups) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "tctx-item";
        const sp = document.createElement("span");
        sp.style.cssText = "display:inline-flex;align-items:center;";
        const dot = document.createElement("span");
        dot.className = "tctx-dot";
        dot.style.background = g.color || "#f0b254";
        sp.appendChild(dot);
        sp.appendChild(document.createTextNode(g.title || L("Unnamed group", "Groupe sans nom")));
        b.appendChild(sp);
        b.addEventListener("click", () => {
          closeHtmlTabContextMenu();
          executeTabContextAction("add_to_group", t.id, null, g.id);
        });
        menu.appendChild(b);
      }
      if (t.groupId) {
        addBtn(L("Remove from group", "Retirer du groupe"), "", () => executeTabContextAction("remove_from_group", t.id, null, null));
      }
      addSep();
      addBtn(L("Reopen closed tab", "Rouvrir l'onglet fermé"), "Ctrl+Shift+T", () => executeTabContextAction("reopen_closed_tab", null, null, null), closedTabsStack.length === 0);
      addSep();
      addBtn(L("Close tab", "Fermer l'onglet"), "Ctrl+W", () => executeTabContextAction("close_tab", t.id, null, null), false, true);
      addBtn(L("Close other tabs", "Fermer les autres onglets"), "", () => executeTabContextAction("close_other_tabs", t.id, null, null), !tabs.some(x => x.id !== t.id && !x.pinned));
      addBtn(L("Close tabs to the right", "Fermer les onglets à droite"), "", () => executeTabContextAction("close_tabs_right", t.id, null, null));
    } else if (opts.kind === "group") {
      const g = findTabGroup(opts.groupId);
      if (!g) return;
      addBtn(L("Rename / Color...", "Renommer / Couleur..."), "", () => executeTabContextAction("edit_group", null, g.id, null));
      addBtn(L("New tab in group", "Nouvel onglet dans ce groupe"), "", () => executeTabContextAction("new_tab_in_group", null, g.id, null));
      addBtn(g.collapsed ? L("Expand group", "Déplier le groupe") : L("Collapse group", "Réduire le groupe"), "", () => executeTabContextAction("toggle_group_collapse", null, g.id, null));
      addSep();
      addBtn(L("Ungroup", "Dissocier le groupe"), "", () => executeTabContextAction("ungroup", null, g.id, null));
      addBtn(L("Close group", "Fermer le groupe"), "", () => executeTabContextAction("close_group", null, g.id, null), false, true);
    } else {
      addBtn(L("New tab", "Nouvel onglet"), "Ctrl+T", () => executeTabContextAction("new_tab", null, null, null));
      addBtn(L("New window", "Nouvelle fenêtre"), "Ctrl+N", () => executeTabContextAction("new_window", null, null, null));
      addBtn(L("Reopen closed tab", "Rouvrir l'onglet fermé"), "Ctrl+Shift+T", () => executeTabContextAction("reopen_closed_tab", null, null, null), closedTabsStack.length === 0);
      addSep();
      addBtn(L("Create new group", "Créer un nouveau groupe"), "", () => executeTabContextAction("new_group_empty", null, null, null));
      addBtn(L("Sleep inactive tabs", "Mettre en veille les inactifs"), "", () => executeTabContextAction("unload_inactive", null, null, null));
      addSep();
      addBtn(L("Singularity Settings", "Paramètres Singularity"), "Ctrl+,", () => executeTabContextAction("open_settings", null, null, null));
    }

    menu.classList.add("open");
    const rect = menu.getBoundingClientRect();
    const px = Math.max(8, Math.min(x, window.innerWidth - rect.width - 8));
    const py = Math.max(8, Math.min(y, window.innerHeight - rect.height - 8));
    menu.style.left = px + "px";
    menu.style.top = py + "px";
  }

  function detachTabToWindow(tabId, opts) {
    const t = tabs.find(x => x.id === tabId);
    if (!t) return;
    const forceNewWindow = !!(opts && opts.forceNewWindow);
    const targetWindowId = (opts && opts.targetWindowId) ? String(opts.targetWindowId) : null;
    if (hasNativeIpc()) {
      sendNativeIpc({
        cmd: "detach_tab",
        tab_id: t.id,
        url: (t.url && /^https?:\/\//i.test(t.url)) ? t.url : "",
        title: t.title || "",
        favicon_url: (t.faviconUrl && /^https?:\/\//i.test(t.faviconUrl)) ? t.faviconUrl : null,
        media_time_sec: t.mediaTimeSec >= 2 ? Math.floor(t.mediaTimeSec) : null,
        scroll_y: t.scrollY > 0 ? Math.floor(t.scrollY) : null,
        force_new_window: forceNewWindow,
        target_window_id: targetWindowId,
        is_only_tab: tabs.length <= 1
      });
    } else if (t.url && /^https?:\/\//i.test(t.url)) {
      const targetTabId = t.id;
      const targetUrl = t.url;
      checkNavigationAllowed(targetUrl).then((verdict) => {
        if (!verdict.allowed) {
          showBlockedNavigationState(targetUrl, verdict.reason);
          return;
        }
        window.open(verdict.url, "_blank", "noopener");
        if (tabs.length > 1) removeDetachedTabFromList(targetTabId);
      });
    }
  }

  function removeDetachedTabFromList(tabId) {
    const idx = tabs.findIndex(t => t.id === tabId);
    if (idx === -1) return;
    const detachedTab = tabs[idx];
    if (tabs.length <= 1) {
      cleanupClosedTabResources(detachedTab, { keepServerMedia: true });
      sendNativeIpc({ cmd: "close" });
      return;
    }
    tabs.splice(idx, 1);
    cleanupClosedTabResources(detachedTab, { keepServerMedia: true });
    pruneEmptyGroups();
    if (activeTabId === tabId) {
      const next = tabs[Math.min(idx, tabs.length - 1)];
      activeTabId = next.id;
      syncViewportToActiveTab("activate");
    } else {
      renderTabs(false);
      persistOpenTabsIfEnabled(false);
    }
  }

  function openNewBrowserWindow() {
    if (hasNativeIpc()) {
      sendNativeIpc({ cmd: "open_new_window" });
      return;
    }
    showToast(L(
      "Multiple windows are available in native Chromium CEF mode",
      "Les fenêtres multiples sont disponibles en mode natif Chromium CEF"
    ));
  }

  function executeTabContextAction(action, tabId, groupId, targetGroupId, targetWindowId) {
    switch (action) {
      case "new_tab":
        createNewTab();
        break;
      case "new_window":
        openNewBrowserWindow();
        break;
      case "move_tab_new_window":
        if (tabId) detachTabToWindow(tabId, { forceNewWindow: true });
        break;
      case "move_tab_to_window":
        if (tabId && targetWindowId) detachTabToWindow(tabId, { targetWindowId });
        break;
      case "new_tab_right": {
        const idx = tabs.findIndex(t => t.id === tabId);
        const ref = idx >= 0 ? tabs[idx] : null;
        createNewTab("", "", { insertIndex: idx >= 0 ? idx + 1 : tabs.length, groupId: ref ? ref.groupId : null });
        break;
      }
      case "new_tab_in_group": {
        const grp = findTabGroup(groupId);
        if (!grp) return;
        grp.collapsed = false;
        let lastIdx = -1;
        for (let i = 0; i < tabs.length; i++) {
          if (tabs[i].groupId === grp.id) lastIdx = i;
        }
        createNewTab("", "", { insertIndex: lastIdx >= 0 ? lastIdx + 1 : tabs.length, groupId: grp.id });
        break;
      }
      case "duplicate_tab": {
        const idx = tabs.findIndex(t => t.id === tabId);
        if (idx === -1) return;
        const src = tabs[idx];
        createNewTab(src.url || "", src.title || "", { insertIndex: idx + 1, groupId: src.pinned ? null : (src.groupId || null) });
        break;
      }
      case "toggle_pin_tab":
        if (tabId) togglePinTab(tabId);
        break;
      case "toggle_mute_tab":
        if (tabId) toggleTabAudioMuted(tabId);
        break;
      case "reload_tab":
        if (tabId && tabId !== activeTabId) activateTab(tabId);
        reloadActivePage();
        break;
      case "freeze_tab": {
        const t = tabs.find(x => x.id === tabId);
        if (!t || t.unloaded || t.frozen) return;
        if (t.id === activeTabId) {
          showToast(L("Active tab cannot be frozen", "L'onglet actif ne peut pas être gelé"));
          return;
        }
        if (!t.url || isInternalUiUrl(t.url)) return;
        t.frozen = true;
        t.frozenAt = Date.now();
        sendNativeIpc({ cmd: "freeze_tab", tab_id: t.id });
        updateSingleTabPill(t);
        updateRamStatusUI();
        showToast(L(`Tab frozen (instant resume): ${t.title || t.url}`, `Onglet gelé (reprise instantanée) : ${t.title || t.url}`));
        break;
      }
      case "unload_tab": {
        const t = tabs.find(x => x.id === tabId);
        if (!t) return;
        if (t.unloaded) {
          activateTab(t.id);
        } else {
          if (t.id === activeTabId) {
            showToast(L("Active tab cannot be put to sleep", "L'onglet actif ne peut pas être mis en veille"));
            return;
          }
          if (!t.url || isInternalUiUrl(t.url)) return;
          t.unloaded = true;
          t.frozen = false;
          t.frozenAt = 0;
          sendNativeIpc({ cmd: "unload_tab", tab_id: t.id });
          updateSingleTabPill(t);
          updateRamStatusUI();
          showToast(L(`Tab saved & slept: ${t.title || t.url}`, `Onglet sauvegardé hors RAM : ${t.title || t.url}`));
        }
        break;
      }
      case "unload_inactive":
        unloadInactiveTabsNow();
        break;
      case "add_to_new_group":
        if (tabId) createTabGroupForTab(tabId, true);
        break;
      case "new_group_empty": {
        const id = createNewTab();
        createTabGroupForTab(id, true);
        break;
      }
      case "add_to_group":
        if (tabId && targetGroupId) assignTabToGroup(tabId, targetGroupId);
        break;
      case "remove_from_group":
        if (tabId) removeTabFromGroup(tabId);
        break;
      case "edit_group":
        if (groupId) openGroupEditor(groupId);
        break;
      case "toggle_group_collapse":
        if (groupId) toggleTabGroupCollapsed(groupId);
        break;
      case "ungroup":
        if (groupId) ungroupTabs(groupId);
        break;
      case "close_group":
        if (groupId) closeTabGroup(groupId);
        break;
      case "reopen_closed_tab":
        reopenLastClosedTab();
        break;
      case "close_tab":
        if (tabId) closeTab(tabId);
        break;
      case "close_other_tabs": {
        const keep = tabs.find(t => t.id === tabId);
        if (!keep) return;
        const kept = [];
        const removed = [];
        for (let i = tabs.length - 1; i >= 0; i--) {
          if (tabs[i].id !== keep.id && !tabs[i].pinned) {
            pushClosedTab(tabs[i], i);
            sendNativeIpc({ cmd: "close_tab", tab_id: tabs[i].id });
            removed.push(tabs[i]);
          }
        }
        if (removed.length === 0) return;
        for (let i = 0; i < tabs.length; i++) {
          if (tabs[i].id === keep.id || tabs[i].pinned) kept.push(tabs[i]);
        }
        tabs = kept;
        pruneEmptyGroups();
        activeTabId = keep.id;
        for (const t of removed) {
          cleanupClosedTabResources(t);
        }
        syncViewportToActiveTab("activate");
        break;
      }
      case "close_tabs_right": {
        const idx = tabs.findIndex(t => t.id === tabId);
        if (idx === -1 || idx >= tabs.length - 1) return;
        const kept = tabs.slice(0, idx + 1);
        const removed = [];
        const removedIndices = [];
        for (let i = idx + 1; i < tabs.length; i++) {
          if (tabs[i].pinned) {
            kept.push(tabs[i]);
          } else {
            removed.push(tabs[i]);
            removedIndices.push(i);
          }
        }
        if (removed.length === 0) return;
        tabs = kept;
        for (let i = 0; i < removed.length; i++) {
          pushClosedTab(removed[i], removedIndices[i]);
          sendNativeIpc({ cmd: "close_tab", tab_id: removed[i].id });
          cleanupClosedTabResources(removed[i]);
        }
        pruneEmptyGroups();
        if (!tabs.some(t => t.id === activeTabId)) {
          activeTabId = tabs[idx].id;
          syncViewportToActiveTab("activate");
        } else {
          renderTabs(false);
          persistOpenTabsIfEnabled(false);
        }
        break;
      }
      case "open_settings":
        openSheet("general");
        break;
    }
  }

  let suppressTabClickUntil = 0;

  // Delegated clicks, pointer-capture tab dragging (reorder + tear-off + cross-window drop),
  // bulletproof middle-click tab close, wheel scroll & native right-click context menu
  (function wireTabsStripInteractions() {
    if (IS_POPOVER_MODE) return;
    const strip = document.getElementById("tabs-strip");
    const barWrap = document.querySelector(".tabs-bar-wrap");
    if (!strip || !barWrap) return;

    let midDownTabId = null;
    let midHandled = false;

    function onMidDown(ev) {
      if (ev.button !== 1) return;
      const pill = ev.target && ev.target.closest ? ev.target.closest(".tab-pill") : null;
      midDownTabId = pill ? (Number(pill.dataset.tabId || 0) || null) : null;
      midHandled = false;
      if (!pill) return;
      ev.preventDefault();
      ev.stopPropagation();
    }

    function onMidUpOrAux(ev) {
      if (ev.button !== 1) return;
      if (midHandled) {
        ev.preventDefault();
        ev.stopPropagation();
        return;
      }
      const downId = midDownTabId;
      midDownTabId = null;
      const pill = ev.target && ev.target.closest ? ev.target.closest(".tab-pill") : null;
      const pillId = pill ? (Number(pill.dataset.tabId || 0) || null) : null;
      if (!downId || !pillId || downId !== pillId) {
        return;
      }
      midHandled = true;
      ev.preventDefault();
      ev.stopPropagation();
      closeTab(downId);
    }

    strip.addEventListener("pointerdown", onMidDown, true);
    strip.addEventListener("mousedown", onMidDown, true);
    strip.addEventListener("pointerup", onMidUpOrAux, true);
    strip.addEventListener("mouseup", onMidUpOrAux, true);
    strip.addEventListener("auxclick", onMidUpOrAux, true);
    window.addEventListener("mouseup", (ev) => {
      if (ev.button === 1 && !strip.contains(ev.target)) midDownTabId = null;
    });

    // Delegated left-click handler for tabs, close buttons, and group pills (zero per-tab closures!)
    strip.addEventListener("click", (ev) => {
      if (ev.button !== 0) return;
      if (performance.now() < suppressTabClickUntil) {
        ev.preventDefault();
        ev.stopPropagation();
        return;
      }
      const closeBtn = ev.target && ev.target.closest ? ev.target.closest(".tab-close-btn") : null;
      if (closeBtn) {
        const p = closeBtn.closest(".tab-pill");
        const tid = p ? Number(p.dataset.tabId || 0) : 0;
        if (tid) {
          ev.stopPropagation();
          closeTab(tid);
        }
        return;
      }
      const grpBtn = ev.target && ev.target.closest ? ev.target.closest(".tab-group-pill") : null;
      if (grpBtn && grpBtn.dataset.groupId) {
        ev.stopPropagation();
        toggleTabGroupCollapsed(grpBtn.dataset.groupId);
        return;
      }
      const pill = ev.target && ev.target.closest ? ev.target.closest(".tab-pill") : null;
      if (pill) {
        const tid = Number(pill.dataset.tabId || 0);
        if (tid) activateTab(tid);
      }
    });

    strip.addEventListener("dblclick", (ev) => {
      const grpBtn = ev.target && ev.target.closest ? ev.target.closest(".tab-group-pill") : null;
      if (grpBtn && grpBtn.dataset.groupId) {
        ev.stopPropagation();
        openGroupEditor(grpBtn.dataset.groupId);
      }
    });

    // Chrome-grade Pointer-Capture Tab Drag Engine:
    // - Drag horizontally along the tab strip => smooth live reorder (zero forced reflow in pointermove!)
    // - Drag vertically out of the tab bar (or outside the window) => release on another Singularity
    //   window to move the tab there, OR release on the desktop to tear off into a brand-new window!
    let dragState = null;
    let dragRafId = 0;
    let activeDropPill = null;
    let activeDropClass = "";
    let stripResizeRafId = 0;

    function clearDropMarkers() {
      if (activeDropPill && activeDropClass) {
        activeDropPill.classList.remove(activeDropClass);
      }
      activeDropPill = null;
      activeDropClass = "";
    }

    function setDropMarker(pill, cls) {
      if (activeDropPill === pill && activeDropClass === cls) return;
      clearDropMarkers();
      if (pill && cls) {
        pill.classList.add(cls);
        activeDropPill = pill;
        activeDropClass = cls;
      }
    }

    function captureDragGeometry(st) {
      const r = barWrap.getBoundingClientRect();
      st.barTop = r.top;
      st.barBottom = r.bottom;
      st.winWidth = window.innerWidth;
      const draggedTab = tabs.find(t => t.id === st.tabId);
      const draggedPinned = !!(draggedTab && draggedTab.pinned);
      const pills = strip.querySelectorAll(".tab-pill");
      const cached = [];
      for (let i = 0; i < pills.length; i++) {
        const p = pills[i];
        const pid = Number(p.dataset.tabId || 0);
        if (!pid || pid === st.tabId) continue;
        const candidateTab = tabs.find(t => t.id === pid);
        if (candidateTab && !!candidateTab.pinned !== draggedPinned) continue;
        const pr = p.getBoundingClientRect();
        cached.push({ pill: p, tabId: pid, mid: (pr.left + pr.right) * 0.5 });
      }
      st.cachedPills = cached;
      st.geometryDirty = false;
    }

    function flushTabDragFrame() {
      dragRafId = 0;
      const st = dragState;
      if (!st || !st.started) return;
      if (st.geometryDirty) {
        captureDragGeometry(st);
      }

      const clientX = st.lastX;
      const clientY = st.lastY;
      const dy = clientY - st.startY;
      const outVert = clientY > st.barBottom + 26 || clientY < st.barTop - 22 || Math.abs(dy) >= 34;
      const outHoriz = clientX < -20 || clientX > st.winWidth + 20;
      const wantDetach = outVert || outHoriz;

      if (wantDetach !== st.detaching) {
        st.detaching = wantDetach;
        st.pill.classList.toggle("detaching", wantDetach);
        if (wantDetach) {
          clearDropMarkers();
          st.targetTabId = null;
          showToast(
            L("Release to move tab to another window or open a new window", "Relâchez pour déplacer vers une autre fenêtre ou en créer une nouvelle"),
            null,
            1800
          );
        }
      }

      if (st.detaching) return;

      // Compute horizontal insertion marker using cached pill midpoints (0 layout reflow!)
      let bestItem = null;
      let bestDist = Infinity;
      let after = false;
      const items = st.cachedPills;
      for (let i = 0; i < items.length; i++) {
        const item = items[i];
        const dist = Math.abs(clientX - item.mid);
        if (dist < bestDist) {
          bestDist = dist;
          bestItem = item;
          after = clientX >= item.mid;
        }
      }
      if (bestItem) {
        st.targetTabId = bestItem.tabId;
        st.insertAfter = after;
        setDropMarker(bestItem.pill, after ? "drop-after" : "drop-before");
      } else {
        st.targetTabId = null;
        clearDropMarkers();
      }
    }

    function finishTabDrag(cancelled) {
      if (dragRafId) {
        cancelAnimationFrame(dragRafId);
        dragRafId = 0;
      }
      if (!dragState) return;
      const st = dragState;
      dragState = null;
      clearDropMarkers();
      if (st.pill) {
        st.pill.classList.remove("dragging", "detaching");
      }
      try {
        if (strip.hasPointerCapture && strip.hasPointerCapture(st.pointerId)) {
          strip.releasePointerCapture(st.pointerId);
        }
      } catch (_) {}

      if (!st.started || cancelled) {
        if (!st.started && !cancelled && st.tabId === activeTabId) {
          const cur = getActiveTab();
          if (cur && cur.url && !isInternalUiUrl(cur.url) && !anyModalOpen() && hasNativeIpc()) {
            sendNativeIpc({ cmd: "focus_active_web", toggle_media_play: false });
          }
        }
        return;
      }
      suppressTabClickUntil = performance.now() + 200;

      if (st.detaching) {
        detachTabToWindow(st.tabId, { forceNewWindow: false });
        return;
      }

      if (st.targetTabId && st.targetTabId !== st.tabId) {
        const fromIdx = tabs.findIndex(t => t.id === st.tabId);
        const toIdxOrig = tabs.findIndex(t => t.id === st.targetTabId);
        if (fromIdx !== -1 && toIdxOrig !== -1 && fromIdx !== toIdxOrig) {
          if (!!tabs[fromIdx].pinned !== !!tabs[toIdxOrig].pinned) {
            return;
          }
          const targetGroup = tabs[fromIdx].pinned ? null : (tabs[toIdxOrig].groupId || null);
          const [moved] = tabs.splice(fromIdx, 1);
          let insertIdx = tabs.findIndex(t => t.id === st.targetTabId);
          if (insertIdx === -1) insertIdx = tabs.length;
          else if (st.insertAfter) insertIdx += 1;
          const pinnedCount = tabs.filter(t => t.pinned).length;
          if (moved.pinned) {
            insertIdx = Math.max(0, Math.min(insertIdx, pinnedCount));
          } else {
            insertIdx = Math.max(pinnedCount, Math.min(insertIdx, tabs.length));
          }
          moved.groupId = targetGroup;
          tabs.splice(insertIdx, 0, moved);
          pruneEmptyGroups();
          normalizeTabGroupContiguity();
          renderTabs(false);
          persistOpenTabsIfEnabled(false);
        }
      }
    }

    strip.addEventListener("pointerdown", (ev) => {
      if (ev.button !== 0) return;
      if (ev.target && ev.target.closest && (ev.target.closest(".tab-close-btn") || ev.target.closest(".tab-audio-btn"))) return;
      const pill = ev.target && ev.target.closest ? ev.target.closest(".tab-pill") : null;
      if (!pill) return;
      const tabId = Number(pill.dataset.tabId || 0);
      if (!tabId) return;
      // Chrome/Brave-grade instant tab switching: switch viewport on pointerdown (frame 0) with
      // deferred web focus so rapid tab switching never waits for mouseup or loses clicks to
      // slight mouse drift while keeping tab drag/tear-off pointer capture intact.
      if (tabId !== activeTabId && performance.now() >= suppressTabClickUntil) {
        activateTab(tabId, { deferFocus: true });
      }
      dragState = {
        tabId,
        pill,
        pointerId: ev.pointerId,
        startX: ev.clientX,
        startY: ev.clientY,
        lastX: ev.clientX,
        lastY: ev.clientY,
        started: false,
        detaching: false,
        targetTabId: null,
        insertAfter: false,
        barTop: 0,
        barBottom: 0,
        winWidth: window.innerWidth,
        cachedPills: [],
        geometryDirty: true
      };
    });

    strip.addEventListener("pointermove", (ev) => {
      if (!dragState || ev.pointerId !== dragState.pointerId) return;
      // Guard against stuck drag state if mouseup happened over a child CEF HWND or outside strip
      if ((ev.buttons & 1) === 0) {
        finishTabDrag(true);
        return;
      }
      dragState.lastX = ev.clientX;
      dragState.lastY = ev.clientY;
      const dx = ev.clientX - dragState.startX;
      const dy = ev.clientY - dragState.startY;
      if (!dragState.started) {
        if (dx * dx + dy * dy < 81) return; // 9px deadzone keeps normal clicks rock-steady
        dragState.started = true;
        // Cache layout geometry once when drag begins (zero reflow during subsequent pointermove)
        captureDragGeometry(dragState);
        dragState.pill.classList.add("dragging");
        try { strip.setPointerCapture(ev.pointerId); } catch (_) {}
      }

      if (!dragRafId) {
        dragRafId = requestAnimationFrame(flushTabDragFrame);
      }
    });

    window.addEventListener("pointerup", (ev) => {
      if (ev.button === 1 && !strip.contains(ev.target)) midDownTabId = null;
      if (!dragState || ev.pointerId !== dragState.pointerId) return;
      finishTabDrag(false);
    });
    window.addEventListener("pointercancel", (ev) => {
      if (!dragState || ev.pointerId !== dragState.pointerId) return;
      finishTabDrag(true);
    });
    strip.addEventListener("lostpointercapture", () => {
      if (dragState) finishTabDrag(true);
    });
    window.addEventListener("blur", () => {
      midDownTabId = null;
      if (dragState) finishTabDrag(true);
    });
    document.addEventListener("visibilitychange", () => {
      if (document.hidden && dragState) finishTabDrag(true);
    });

    barWrap.addEventListener("contextmenu", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      const grpEl = ev.target && ev.target.closest ? ev.target.closest(".tab-group-pill") : null;
      const tabEl = ev.target && ev.target.closest ? ev.target.closest(".tab-pill") : null;
      const kind = grpEl ? "group" : (tabEl ? "tab" : "strip");
      const tabId = tabEl ? (Number(tabEl.dataset.tabId || 0) || null) : null;
      const groupId = grpEl ? (grpEl.dataset.groupId || null) : null;
      const tabObj = tabId ? tabs.find(t => t.id === tabId) : null;
      const grpObj = groupId ? findTabGroup(groupId) : null;

      if (hasNativeIpc()) {
        sendNativeIpc({
          cmd: "show_tab_context_menu",
          kind,
          tab_id: tabId,
          group_id: groupId,
          tab_in_group: !!(tabObj && tabObj.groupId),
          can_reopen: closedTabsStack.length > 0,
          is_unloaded: !!(tabObj && tabObj.unloaded),
          is_pinned: !!(tabObj && tabObj.pinned),
          is_muted: !!(tabObj && tabObj.audioMuted),
          group_collapsed: !!(grpObj && grpObj.collapsed),
          groups: tabGroups.map(g => ({ id: g.id, title: g.title || L("Unnamed group", "Groupe sans nom") })),
          lang: currentLang,
          anchor_x: Math.round(ev.clientX || 0),
          anchor_y: Math.round(ev.clientY || 0)
        });
      } else {
        openHtmlTabContextMenu(ev.clientX, ev.clientY, { kind, tabId, groupId });
      }
    });

    document.addEventListener("mousedown", (ev) => {
      const m = document.getElementById("tab-context-menu");
      if (m && m.classList.contains("open") && !m.contains(ev.target)) {
        closeHtmlTabContextMenu();
      }
    });
    window.addEventListener("blur", () => {
      const m = document.getElementById("tab-context-menu");
      if (m && m.classList.contains("open")) {
        closeHtmlTabContextMenu();
      }
    });

    strip.addEventListener("wheel", (e) => {
      if (strip.scrollWidth > strip.clientWidth + 2) {
        e.preventDefault();
        strip.scrollLeft += (Math.abs(e.deltaY) > Math.abs(e.deltaX) ? e.deltaY : e.deltaX);
        scheduleUpdateTabsScrollArrows();
      }
    }, { passive: false });
    strip.addEventListener("scroll", () => {
      if (dragState) dragState.geometryDirty = true;
      scheduleUpdateTabsScrollArrows();
    }, { passive: true });
    window.addEventListener("resize", () => {
      if (dragState) dragState.geometryDirty = true;
      if (stripResizeRafId) return;
      stripResizeRafId = requestAnimationFrame(() => {
        stripResizeRafId = 0;
        syncOmnibarLayout(false);
        syncTabDensityClasses();
      });
    }, { passive: true });
  })();

  let lastTabDensityBucket = -1;
  function syncTabDensityClasses(visibleTabCount) {
    const strip = document.getElementById("tabs-strip");
    const wrap = strip && strip.parentElement;
    if (!strip || !wrap) return;
    const count = typeof visibleTabCount === "number"
      ? visibleTabCount
      : strip.querySelectorAll(".tab-pill").length;
    const availW = Math.max(200, (wrap.clientWidth || window.innerWidth) - 36);
    const perTab = count > 0 ? availW / count : 220;
    const bucket = perTab < 58 ? 3 : (perTab < 96 ? 2 : (perTab < 145 ? 1 : 0));
    if (bucket === lastTabDensityBucket) return;
    lastTabDensityBucket = bucket;
    strip.classList.toggle("compact-tabs", bucket >= 1);
    strip.classList.toggle("very-compact", bucket >= 2);
    strip.classList.toggle("ultra-compact", bucket >= 3);
  }

  const TAB_CLOSE_SVG = `<svg width="9" height="9" viewBox="0 0 10 10" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><path d="M2 2l6 6M8 2L2 8"/></svg>`;
  const TAB_LOADING_SPINNER_SVG = `<svg class="tab-loading-spinner" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9" opacity="0.2"/><path d="M21 12a9 9 0 0 0-9-9"/></svg>`;
  const TAB_AUDIO_ON_SVG = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/></svg>`;
  const TAB_AUDIO_MUTED_SVG = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><line x1="23" y1="9" x2="17" y2="15"/><line x1="17" y1="9" x2="23" y2="15"/></svg>`;
  const NAV_RELOAD_SVG = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>`;
  const NAV_STOP_SVG = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`;

  function toggleTabAudioMuted(tabId) {
    const targetTab = tabs.find(x => x.id === tabId);
    if (!targetTab) return;
    const nextMuted = !targetTab.audioMuted;
    targetTab.audioMuted = nextMuted;
    updateSingleTabPill(targetTab);
    if (tabId === activeTabId) {
      activeMuted = nextMuted;
      syncActiveMuteVisualState(targetTab);
    }
    sendNativeIpc({ cmd: "set_tab_audio_muted", tab_id: tabId, muted: nextMuted });
    if (typeof apiPost === "function") {
      apiPost("/api/media/control", { tab_id: tabId, action: { SetMuted: nextMuted } }).catch(() => {});
    }
  }

  function syncReloadStopButton(tab) {
    const btn = document.getElementById("btn-reload-page");
    if (!btn) return;
    const t = tab || getActiveTab();
    const loading = !!(t && t.isLoading && t.url && !isInternalUiUrl(t.url));
    const wasLoading = btn.dataset.loading === "1";
    if (loading) {
      btn.dataset.loading = "1";
      btn.classList.add("is-loading");
      if (!wasLoading) btn.innerHTML = NAV_STOP_SVG;
      const stopTitle = L("Stop loading (Esc)", "Arrêter le chargement (Échap)");
      btn.title = stopTitle;
      btn.setAttribute("aria-label", stopTitle);
    } else {
      btn.dataset.loading = "0";
      btn.classList.remove("is-loading");
      if (wasLoading) btn.innerHTML = NAV_RELOAD_SVG;
      const reloadTitle = L("Reload (Ctrl+R)", "Actualiser (Ctrl+R)");
      btn.title = reloadTitle;
      btn.setAttribute("aria-label", reloadTitle);
    }
  }

  function buildTabPillTooltip(t, grp) {
    const timeHint = t.mediaTimeSec >= 3
      ? L(` · resumes at ${formatMediaTimestamp(t.mediaTimeSec)}`, ` · reprise à ${formatMediaTimestamp(t.mediaTimeSec)}`)
      : "";
    const grpHint = grp && grp.title ? ` [${grp.title}]` : "";
    const pinHint = t.pinned ? L(" (pinned)", " (épinglé)") : "";
    const stateHint = t.unloaded
      ? L(" (saved off-RAM · scroll & forms preserved — click to restore)", " (sauvegardé hors RAM · position et champs conservés — cliquez pour restaurer)")
      : (t.frozen ? L(" (frozen · 0% CPU · instant resume)", " (gelé · 0 % CPU · reprise instantanée)") : "");
    return (t.title || L("New Tab", "Nouvel onglet"))
      + pinHint
      + grpHint
      + timeHint
      + stateHint
      + L(" · Drag out: move to new/other window · Middle-click: close", " · Glisser hors barre : nouvelle/autre fenêtre · Clic molette : fermer");
  }

  function faviconSignatureForTab(t) {
    return `${t.url || ""}|${t.faviconUrl || ""}|${t.unloaded ? "1" : "0"}`;
  }

  function syncTabPillElement(pill, t, grp) {
    const isAct = t.id === activeTabId;
    pill.classList.toggle("active", isAct);
    pill.classList.toggle("pinned", !!t.pinned);
    pill.classList.toggle("sleeping", !!t.unloaded);
    pill.classList.toggle("frozen", !!t.frozen && !t.unloaded);
    pill.classList.toggle("is-loading", !!t.isLoading);
    pill.classList.toggle("audible", !!t.audible);
    pill.classList.toggle("muted", !!t.audioMuted);
    pill.classList.toggle("in-group", !t.pinned && !!grp);
    if (grp) {
      pill.style.setProperty("--group-color", grp.color || "#f0b254");
    } else {
      pill.style.removeProperty("--group-color");
    }
    const nextTitle = buildTabPillTooltip(t, grp);
    if (pill.title !== nextTitle) pill.title = nextTitle;

    const favSig = faviconSignatureForTab(t);
    if (pill.dataset.favSig !== favSig) {
      pill.dataset.favSig = favSig;
      const oldIcon = pill._sgIconEl || pill.querySelector(".tab-icon-wrap");
      const newIcon = createTabFaviconNode(t);
      if (oldIcon) oldIcon.replaceWith(newIcon);
      else pill.prepend(newIcon);
      pill._sgIconEl = newIcon;
    }
    let lbl = pill._sgLabelEl;
    if (!lbl) {
      lbl = pill.querySelector(".tab-label");
      if (lbl) pill._sgLabelEl = lbl;
    }
    const nextLabel = t.title || L("New Tab", "Nouvel onglet");
    if (lbl && lbl.textContent !== nextLabel) lbl.textContent = nextLabel;

    let audioBtn = pill._sgAudioBtn;
    if (!audioBtn) {
      audioBtn = pill.querySelector(".tab-audio-btn");
      if (audioBtn) pill._sgAudioBtn = audioBtn;
    }
    if (audioBtn) {
      const showAudio = !!(t.audible || t.audioMuted);
      const nextMode = !showAudio ? "hidden" : (t.audioMuted ? "muted" : "audible");
      if (audioBtn.dataset.audioState !== nextMode) {
        audioBtn.dataset.audioState = nextMode;
        audioBtn.style.display = showAudio ? "inline-flex" : "none";
        audioBtn.classList.toggle("is-muted", !!t.audioMuted);
        audioBtn.innerHTML = t.audioMuted ? TAB_AUDIO_MUTED_SVG : TAB_AUDIO_ON_SVG;
        const audioTitle = t.audioMuted
          ? L("Unmute tab", "Rétablir le son de l'onglet")
          : L("Mute tab", "Couper le son de l'onglet");
        audioBtn.title = audioTitle;
        audioBtn.setAttribute("aria-label", audioTitle);
      }
    }
  }

  // O(1) in-place update for a single tab's title / favicon / sleep state without touching other tabs!
  function updateSingleTabPill(t) {
    if (!t) return;
    const strip = document.getElementById("tabs-strip");
    if (strip) {
      const pill = strip.querySelector(`.tab-pill[data-tab-id="${t.id}"]`);
      if (pill) syncTabPillElement(pill, t, findTabGroup(t.groupId));
    }
    if (window.__v3 && window.__v3.updateSingleVerticalTab && document.body.classList.contains("vertical-tabs")) {
      window.__v3.updateSingleVerticalTab(t);
    }
  }

  function createTabPillElement(t, grp) {
    const pill = document.createElement("div");
    pill.dataset.tabId = String(t.id);
    pill.className = "tab-pill";
    pill.dataset.favSig = faviconSignatureForTab(t);

    const iconNode = createTabFaviconNode(t);
    pill.appendChild(iconNode);
    pill._sgIconEl = iconNode;

    const spinnerNode = document.createElement("span");
    spinnerNode.className = "tab-spinner-wrap";
    spinnerNode.innerHTML = TAB_LOADING_SPINNER_SVG;
    pill.appendChild(spinnerNode);
    pill._sgSpinnerEl = spinnerNode;

    const lbl = document.createElement("span");
    lbl.className = "tab-label";
    lbl.textContent = t.title || L("New Tab", "Nouvel onglet");
    pill.appendChild(lbl);
    pill._sgLabelEl = lbl;

    const audioBtn = document.createElement("button");
    audioBtn.type = "button";
    audioBtn.className = "tab-audio-btn";
    audioBtn.tabIndex = -1;
    audioBtn.style.display = "none";
    audioBtn.innerHTML = TAB_AUDIO_ON_SVG;
    audioBtn.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      toggleTabAudioMuted(t.id);
    });
    pill.appendChild(audioBtn);
    pill._sgAudioBtn = audioBtn;

    const cls = document.createElement("span");
    cls.className = "tab-close-btn";
    cls.title = L("Close tab (Ctrl+W)", "Fermer l'onglet (Ctrl+W)");
    cls.innerHTML = TAB_CLOSE_SVG;
    pill.appendChild(cls);

    syncTabPillElement(pill, t, grp);
    if (typeof bootInitialized !== "undefined" && bootInitialized) {
      pill.classList.add("tab-entering");
      pill.addEventListener("animationend", () => pill.classList.remove("tab-entering"), { once: true });
    }
    return pill;
  }

  let tabScrollIntoViewRafId = 0;

  // Keyed incremental DOM reconciliation: reuses existing `.tab-pill` elements & cached favicons
  // so 38+ open tabs never suffer full DOM destruction/rebuild jank!
  function renderTabs(scrollActiveIntoView) {
    normalizeTabGroupContiguity();
    const groupById = new Map();
    for (let i = 0; i < tabGroups.length; i++) {
      groupById.set(tabGroups[i].id, tabGroups[i]);
    }
    const strip = document.getElementById("tabs-strip");
    const existingPills = new Map();
    const existingGroups = new Map();
    for (let i = 0; i < strip.children.length; i++) {
      const ch = strip.children[i];
      if (ch.dataset && ch.dataset.tabId) existingPills.set(Number(ch.dataset.tabId), ch);
      else if (ch.dataset && ch.dataset.groupId) existingGroups.set(ch.dataset.groupId, ch);
    }

    let visibleTabCount = 0;
    const groupMemberCounts = new Map();
    for (let i = 0; i < tabs.length; i++) {
      const t = tabs[i];
      const g = t.groupId ? (groupById.get(t.groupId) || null) : null;
      if (!g || !g.collapsed) visibleTabCount++;
      if (t.groupId) groupMemberCounts.set(t.groupId, (groupMemberCounts.get(t.groupId) || 0) + 1);
    }
    syncTabDensityClasses(visibleTabCount);

    const desiredNodes = [];
    const emittedGroupHeaders = new Set();
    let activePill = null;
    let lastGroupId = null;

    for (let i = 0; i < tabs.length; i++) {
      const t = tabs[i];
      const grp = t.groupId ? (groupById.get(t.groupId) || null) : null;
      const curGroupId = grp ? grp.id : null;

      if (curGroupId && curGroupId !== lastGroupId && !emittedGroupHeaders.has(curGroupId)) {
        emittedGroupHeaders.add(curGroupId);
        let gBtn = existingGroups.get(grp.id);
        if (!gBtn) {
          gBtn = document.createElement("button");
          gBtn.type = "button";
          gBtn.dataset.groupId = grp.id;
        }
        const hasTitle = !!(grp.title && grp.title.trim());
        gBtn.className = "tab-group-pill"
          + (grp.collapsed ? " collapsed" : "")
          + (!hasTitle && !grp.collapsed ? " dot-only" : "");
        gBtn.style.setProperty("--group-color", grp.color || "#f0b254");
        const cnt = groupMemberCounts.get(grp.id) || 0;
        gBtn.title = L(
          `${hasTitle ? grp.title : "Group"} (${cnt} tab${cnt > 1 ? "s" : ""}) · Click: collapse/expand · Double-click: rename · Right-click: menu`,
          `${hasTitle ? grp.title : "Groupe"} (${cnt} onglet${cnt > 1 ? "s" : ""}) · Clic: réduire/déplier · Double-clic: renommer · Clic droit: options`
        );
        const gSig = `${hasTitle ? grp.title.trim() : ""}|${grp.collapsed ? cnt : ""}`;
        if (gBtn.dataset.gSig !== gSig) {
          gBtn.dataset.gSig = gSig;
          gBtn.replaceChildren();
          if (hasTitle) {
            const sp = document.createElement("span");
            sp.textContent = grp.title.trim();
            gBtn.appendChild(sp);
          }
          if (grp.collapsed) {
            const cntEl = document.createElement("span");
            cntEl.className = "tab-group-count";
            cntEl.textContent = String(cnt);
            gBtn.appendChild(cntEl);
          }
        }
        desiredNodes.push(gBtn);
      }
      lastGroupId = curGroupId;

      if (grp && grp.collapsed) continue;

      let pill = existingPills.get(t.id);
      if (pill) {
        syncTabPillElement(pill, t, grp);
      } else {
        pill = createTabPillElement(t, grp);
      }
      desiredNodes.push(pill);
      if (t.id === activeTabId) activePill = pill;
    }

    // Only snapshot FLIP positions when tab membership or order actually changes
    let structureChanged = strip.children.length !== desiredNodes.length;
    if (!structureChanged) {
      for (let i = 0; i < desiredNodes.length; i++) {
        if (strip.children[i] !== desiredNodes[i]) {
          structureChanged = true;
          break;
        }
      }
    }

    const prevLefts = new Map();
    if (bootInitialized && structureChanged) {
      for (const [tid, el] of existingPills.entries()) {
        if (el && el.isConnected) {
          prevLefts.set(tid, el.getBoundingClientRect().left);
        }
      }
    }

    // Minimal DOM reconciliation: only move/insert/remove nodes that actually changed order!
    let removedAny = false;
    let movedAny = false;
    if (structureChanged) {
      const desiredSet = new Set(desiredNodes);
      for (let i = strip.children.length - 1; i >= 0; i--) {
        if (!desiredSet.has(strip.children[i])) {
          strip.children[i].remove();
          removedAny = true;
        }
      }
      for (let i = 0; i < desiredNodes.length; i++) {
        const node = desiredNodes[i];
        if (strip.children[i] !== node) {
          strip.insertBefore(node, strip.children[i] || null);
          movedAny = true;
        }
      }
    }

    if (bootInitialized && (removedAny || movedAny) && prevLefts.size > 0) {
      // FLIP Pass 1 (READ ONLY): measure all final left offsets before mutating any inline style
      const pendingMoves = [];
      for (let i = 0; i < desiredNodes.length; i++) {
        const node = desiredNodes[i];
        if (!node.dataset || !node.dataset.tabId) continue;
        const tid = Number(node.dataset.tabId);
        const oldLeft = prevLefts.get(tid);
        if (typeof oldLeft !== "number") continue;
        const newLeft = node.getBoundingClientRect().left;
        const dx = oldLeft - newLeft;
        if (Math.abs(dx) > 1.5 && Math.abs(dx) < 640) {
          pendingMoves.push({ node, dx });
        }
      }
      // FLIP Pass 2 (WRITE ONLY): apply initial inverted transforms in a single batch
      if (pendingMoves.length > 0) {
        const animated = new Array(pendingMoves.length);
        for (let i = 0; i < pendingMoves.length; i++) {
          const item = pendingMoves[i];
          item.node.style.transition = "none";
          item.node.style.transform = `translateX(${item.dx.toFixed(1)}px)`;
          animated[i] = item.node;
        }
        void strip.offsetWidth;
        requestAnimationFrame(() => {
          for (let i = 0; i < animated.length; i++) {
            const node = animated[i];
            node.style.transition = "transform 200ms cubic-bezier(0.22, 1, 0.36, 1)";
            node.style.transform = "";
          }
          setTimeout(() => {
            for (let i = 0; i < animated.length; i++) {
              const node = animated[i];
              if (node && node.style) node.style.transition = "";
            }
          }, 220);
        });
      }
    }

    syncOmnibarLayout(bootInitialized);
    if (scrollActiveIntoView && activePill) {
      if (tabScrollIntoViewRafId) {
        cancelAnimationFrame(tabScrollIntoViewRafId);
      }
      const targetPill = activePill;
      tabScrollIntoViewRafId = requestAnimationFrame(() => {
        tabScrollIntoViewRafId = 0;
        if (!strip.isConnected || !targetPill.isConnected) return;
        if (strip.scrollWidth > strip.clientWidth + 4) {
          const sRect = strip.getBoundingClientRect();
          const pRect = targetPill.getBoundingClientRect();
          if (pRect.left < sRect.left - 1) {
            strip.scrollTo({ left: Math.max(0, strip.scrollLeft - (sRect.left - pRect.left) - 6), behavior: "smooth" });
          } else if (pRect.right > sRect.right + 1) {
            strip.scrollTo({ left: strip.scrollLeft + (pRect.right - sRect.right) + 6, behavior: "smooth" });
          }
        }
      });
    }
    if (window.__v3 && window.__v3.renderVerticalRail && document.body.classList.contains("vertical-tabs")) {
      window.__v3.renderVerticalRail();
    }
    if (window.__v3 && window.__v3.syncSplitBarTabs) {
      window.__v3.syncSplitBarTabs();
    }
    updateRamStatusUI();
  }

  function setBlackHoleSuspended(susp) {
    if (bhSuspended === susp) return;
    bhSuspended = susp;
    const c = document.getElementById("singularity-canvas");
    const v = document.getElementById("cinema-vignette");
    if (susp) {
      // Immediately shrink the backing framebuffer to 1x1 to release ~15-30 MB of GPU VRAM,
      // then after a short idle window release the entire WebGL2 context (`WEBGL_lose_context`)
      // and purge UI shell V8/Blink memory so watching YouTube pays 0 MB WebGL2 overhead!
      if (c) {
        c.style.opacity = "0";
        c.style.visibility = "hidden";
        c.width = 1;
        c.height = 1;
        bhCanvasSizeDirty = true;
      }
      if (v) { v.style.opacity = "0"; v.style.visibility = "hidden"; }
      if (bhReleaseTimer) {
        clearTimeout(bhReleaseTimer);
        bhReleaseTimer = null;
      }
      const releaseDelayMs = (typeof powerSaverMode !== "undefined" && powerSaverMode) ? 2000 : 8000;
      bhReleaseTimer = setTimeout(() => {
        bhReleaseTimer = null;
        if (!bhSuspended) return;
        if (typeof bhReleaseFn === "function") {
          bhReleaseFn();
        }
        if (typeof sendNativeIpc === "function") {
          sendNativeIpc({ cmd: "purge_ui_memory" });
        }
      }, releaseDelayMs);
    } else {
      if (bhReleaseTimer) {
        clearTimeout(bhReleaseTimer);
        bhReleaseTimer = null;
      }
      if (v) { v.style.visibility = "visible"; v.style.opacity = "1"; }
      if (!bhRendererActive && typeof initBlackHoleRenderer === "function") {
        initBlackHoleRenderer();
      } else if (typeof bhResumeFn === "function") {
        bhResumeFn();
      } else if (c) {
        c.style.visibility = "visible";
        c.style.opacity = "1";
      }
    }
  }

  function anyModalOpen() {
    const ob = document.getElementById("onboarding-overlay");
    const cr = document.getElementById("crash-report-modal");
    return (ob && ob.classList.contains("open")) || (cr && cr.classList.contains("open"));
  }

  function anyOverlayActive() {
    if (anyModalOpen()) return true;
    const ids = ["omnibox-dropdown", "command-palette-modal", "tab-search-modal", "v3-popover-panel", "v3-internal-frame-modal", "clear-data-modal", "group-editor-bar", "tab-context-menu"];
    for (let i = 0; i < ids.length; i++) {
      const el = document.getElementById(ids[i]);
      if (el && el.classList.contains("open")) return true;
    }
    return !!document.querySelector(".sg-select-menu.open");
  }

  async function checkNavigationAllowed(rawUrl) {
    if (!rawUrl || isInternalUiUrl(rawUrl)) {
      return { allowed: true, url: rawUrl || "" };
    }
    try {
      const res = await apiFetch("/api/navigate_check?url=" + encodeURIComponent(rawUrl));
      if (!res || !res.ok) {
        return {
          allowed: false,
          reason: L(
            `Security check failed (HTTP ${res ? res.status : "error"})`,
            `Échec du contrôle de sécurité (HTTP ${res ? res.status : "erreur"})`
          )
        };
      }
      const check = await res.json();
      if (!check || check.allowed !== true) {
        return {
          allowed: false,
          reason: (check && check.reason) || L("Blocked by security policy", "Bloqué par la politique de sécurité")
        };
      }
      return {
        allowed: true,
        url: (typeof check.scrubbed_url === "string" && check.scrubbed_url) ? check.scrubbed_url : rawUrl
      };
    } catch (_) {
      return {
        allowed: false,
        reason: L(
          "Navigation check unavailable (fail-closed)",
          "Vérification de navigation indisponible (blocage de sécurité)"
        )
      };
    }
  }

  function isOmnibarActivelyEditing(omni) {
    if (!omni) return false;
    // In dual-HWND CEF desktop mode (`ui_browser` + child `tab_browser`), moving OS focus
    // into the web page sets `document.hasFocus() === false` while leaving
    // `document.activeElement === omni`. Only suppress URL bar sync while the UI shell itself
    // genuinely holds OS keyboard focus.
    return document.activeElement === omni && (typeof document.hasFocus !== "function" || document.hasFocus());
  }

  function showBlockedNavigationState(url, reason) {
    const msg = L("Navigation blocked: ", "Navigation bloquée : ")
      + (reason || L("Blocked by security policy", "Bloqué par la politique de sécurité"));
    showToast(msg, null, 5200);
    const cur = getActiveTab();
    const omni = document.getElementById("omnibar-input");
    if (omni && !isOmnibarActivelyEditing(omni) && cur) {
      omni.value = cur.url || "";
    }
  }

  function syncActiveMuteVisualState(tab) {
    const t = tab || getActiveTab();
    const muted = !!(t && t.audioMuted);
    activeMuted = muted;
    const mediaBtn = document.getElementById("btn-v3-media");
    if (mediaBtn) {
      mediaBtn.classList.toggle("muted", muted);
      mediaBtn.setAttribute("aria-pressed", muted ? "true" : "false");
    }
  }

  // `actionMode`: "navigate" (new URL in active tab), "activate" (zero-reload tab switch), or "view" (overlay/home)
  function syncViewportToActiveTab(actionMode, opts) {
    const syncSeq = ++viewportSyncSeq;
    if (typeof window !== "undefined" && typeof window.__sgCloseCustomSelectMenus === "function") {
      window.__sgCloseCustomSelectMenus();
    }
    if (window.__v3 && window.__v3.closeAllV3Popups) {
      window.__v3.closeAllV3Popups(true);
    }
    const groupEditorBar = document.getElementById("group-editor-bar");
    if (groupEditorBar && groupEditorBar.classList.contains("open")) {
      closeGroupEditor();
    }
    const tabCtxMenu = document.getElementById("tab-context-menu");
    if (tabCtxMenu && tabCtxMenu.classList.contains("open") && typeof closeHtmlTabContextMenu === "function") {
      closeHtmlTabContextMenu();
    }
    ["v3-internal-frame-modal", "clear-data-modal"].forEach((modalId) => {
      const m = document.getElementById(modalId);
      if (m && m.classList.contains("open")) {
        m.classList.remove("open");
        if (modalId === "v3-internal-frame-modal") {
          const iframe = document.getElementById("v3-internal-iframe");
          if (iframe) {
            try { iframe.removeAttribute("srcdoc"); } catch (_) {}
            try { iframe.src = "about:blank"; } catch (_) {}
          }
        }
      }
    });
    const tab = getActiveTab();
    if (window.__sgMotion && typeof window.__sgMotion.setLoadProgress === "function" && (!tab || !tab.isLoading)) {
      window.__sgMotion.setLoadProgress(0);
    }
    tab.lastActiveAt = Date.now();
    currentZoomPct = (tab && typeof tab.zoomPct === "number") ? tab.zoomPct : 100;
    activeMuted = !!(tab && tab.audioMuted);
    syncActiveMuteVisualState(tab);
    const grp = findTabGroup(tab.groupId);
    if (grp && grp.collapsed) grp.collapsed = false;
    const tutorialOpen = anyModalOpen();
    const overlayOpen = anyOverlayActive();
    const sendActiveWebIpc = (targetTab, overlayFlag) => {
      const shouldStartPaused = !!targetTab.startPaused;
      targetTab.unloaded = false;
      targetTab.frozen = false;
      targetTab.frozenAt = 0;
      targetTab.startPaused = false;
      sendNativeIpc({
        cmd: "activate_tab",
        tab_id: targetTab.id,
        url: targetTab.url,
        web_visible: true,
        overlay_open: overlayFlag,
        resume_time_sec: targetTab.mediaTimeSec >= 1 ? Math.floor(targetTab.mediaTimeSec) : null,
        resume_scroll_y: targetTab.scrollY >= 40 ? Math.floor(targetTab.scrollY) : null,
        start_paused: shouldStartPaused,
        defer_focus: !!(opts && opts.deferFocus)
      });
    };

    // Zero-latency desktop fast-path: fire native `activate_tab` IPC BEFORE any UI DOM rebuild
    // (`renderTabs`, omnibar badges, session persistence) so Win32 raises the live hot-pool HWND
    // on frame 0 in parallel with JS bar updates. Rust's `UiIpcCmd::ActivateTab` enforces
    // `check_navigation_policy` synchronously for unloaded tabs and CEF enforces kill-switch/adblock
    // on loaded tabs, so no blocking loopback `/api/nav/check` HTTP round-trip is needed.
    const isInstantNativeActivate =
      actionMode === "activate" &&
      hasNativeIpc() &&
      !!tab.url &&
      !isInternalUiUrl(tab.url);
    if (isInstantNativeActivate) {
      sendActiveWebIpc(tab, overlayOpen);
    }

    const omni = document.getElementById("omnibar-input");
    omni.value = tab.url || "";
    renderTabs(true);
    updateBookmarkStarState();
    updateDrmBadge(tab);
    updateNavArrowsState(tab.canGoBack, tab.canGoForward);
    syncReloadStopButton(tab);
    if (typeof window.__sgSyncOmnibarRightIndicators === "function") window.__sgSyncOmnibarRightIndicators();
    persistOpenTabsIfEnabled(actionMode === "activate");

    const settingsPageEl = document.getElementById("settings-modal");
    const imgStageEl = document.getElementById("image-viewer-stage");
    const ntpViewEl = document.getElementById("ntp-view");
    const webViewEl = document.getElementById("web-view");
    const webFrameEl = document.getElementById("web-frame");

    const showNonWebSurface = (targetTab, { ntpDisplay, suspendBh, hideImg, closeSettings, clearSyncDom, syncInsets, overlayFlag }) => {
      if (hideImg && imgStageEl) imgStageEl.classList.remove("open");
      if (closeSettings) {
        settingsPageEl.classList.remove("open");
        if (clearSyncDom && window.__v3 && window.__v3.clearSyncRecoveryDom) window.__v3.clearSyncRecoveryDom();
        stopVaultTotpTicker();
      }
      document.body.classList.remove("bar-only");
      ntpViewEl.style.display = ntpDisplay;
      webViewEl.style.display = "none";
      webFrameEl.src = "about:blank";
      setBlackHoleSuspended(suspendBh);
      if (typeof syncUpdateFloatingBarVisibility === "function") syncUpdateFloatingBarVisibility();
      if (syncInsets && window.__v3 && window.__v3.syncChromeInsets) window.__v3.syncChromeInsets();
      sendNativeIpc({
        cmd: "activate_tab",
        tab_id: targetTab.id,
        url: "",
        web_visible: false,
        overlay_open: overlayFlag
      });
    };

    if (isInternalImageUrl(tab.url)) {
      showNonWebSurface(tab, { ntpDisplay: "none", suspendBh: true, hideImg: false, closeSettings: true, clearSyncDom: true, syncInsets: true, overlayFlag: overlayOpen });
      renderActiveImageViewer(tab);
    } else if (isInternalSettingsUrl(tab.url)) {
      settingsPageEl.classList.add("open");
      showNonWebSurface(tab, { ntpDisplay: "none", suspendBh: !tutorialOpen, hideImg: true, closeSettings: false, clearSyncDom: false, syncInsets: true, overlayFlag: overlayOpen });
      switchSheetTab(sectionFromInternalUrl(tab.url), true);
    } else if (!tab.url) {
      if (window.__v3 && window.__v3.refreshNtpRecentLinks) window.__v3.refreshNtpRecentLinks(false);
      showNonWebSurface(tab, { ntpDisplay: "flex", suspendBh: false, hideImg: true, closeSettings: true, clearSyncDom: true, syncInsets: true, overlayFlag: overlayOpen });
    } else {
      const commitWebViewport = (targetTab, checkedUrl, skipActivateIpc) => {
        if (imgStageEl) imgStageEl.classList.remove("open");
        if (checkedUrl && targetTab.url !== checkedUrl) {
          targetTab.url = checkedUrl;
          if (omni && !isOmnibarActivelyEditing(omni)) omni.value = checkedUrl;
          if (targetTab.id === activeTabId) {
            updateDrmBadge(targetTab);
            if (typeof window.__sgUpdateSiteSecurityIndicator === "function") {
              window.__sgUpdateSiteSecurityIndicator(targetTab);
            }
          }
        }
        const modalNow = anyModalOpen();
        const overlayNow = anyOverlayActive();
        settingsPageEl.classList.remove("open");
        stopVaultTotpTicker();
        ntpViewEl.style.display = "none";
        if (hasNativeIpc()) {
          const wantBarOnly = !modalNow;
          const barOnlyChanged = document.body.classList.contains("bar-only") !== wantBarOnly;
          if (barOnlyChanged) {
            document.body.classList.toggle("bar-only", wantBarOnly);
            setBlackHoleSuspended(wantBarOnly);
          }
          if (actionMode === "navigate") {
            targetTab.unloaded = false;
            targetTab.startPaused = false;
            sendNativeIpc({
              cmd: "navigate_web",
              tab_id: targetTab.id,
              url: targetTab.url,
              overlay_open: overlayNow
            });
          } else if (!skipActivateIpc) {
            sendActiveWebIpc(targetTab, overlayNow);
          }
          if (barOnlyChanged) {
            if (typeof syncUpdateFloatingBarVisibility === "function") syncUpdateFloatingBarVisibility();
            if (window.__v3 && window.__v3.syncChromeInsets) window.__v3.syncChromeInsets();
          }
          if (window.__sgRamSweepTimer) clearTimeout(window.__sgRamSweepTimer);
          window.__sgRamSweepTimer = setTimeout(() => {
            window.__sgRamSweepTimer = 0;
            if (typeof sweepInactiveTabsForRam === "function") sweepInactiveTabsForRam();
          }, 400);
        } else {
          document.body.classList.remove("bar-only");
          setBlackHoleSuspended(true);
          if (typeof syncUpdateFloatingBarVisibility === "function") syncUpdateFloatingBarVisibility();
          webViewEl.style.display = "block";
          if (actionMode === "navigate" || actionMode === "activate") {
            webFrameEl.src = "/api/web_proxy?url=" + encodeURIComponent(targetTab.url);
          }
        }
      };

      if (isInstantNativeActivate) {
        commitWebViewport(tab, tab.url, true);
        return;
      }
      if (opts && opts.prechecked) {
        commitWebViewport(tab, tab.url, false);
        return;
      }

      const targetTabId = tab.id;
      const targetUrl = tab.url;
      checkNavigationAllowed(targetUrl).then((verdict) => {
        if (syncSeq !== viewportSyncSeq || activeTabId !== targetTabId) return;
        const curTab = tabs.find(t => t.id === targetTabId);
        if (!curTab || curTab.url !== targetUrl) return;
        if (!verdict.allowed) {
          curTab.unloaded = true;
          showNonWebSurface(curTab, { ntpDisplay: "flex", suspendBh: false, hideImg: true, closeSettings: true, clearSyncDom: false, syncInsets: false, overlayFlag: anyOverlayActive() });
          renderTabs(false);
          showBlockedNavigationState(targetUrl, verdict.reason);
          return;
        }
        commitWebViewport(curTab, verdict.url);
      });
    }
  }

  // Opens a link in a deferred background tab (middle-click / Ctrl+click):
  // stays strictly on the current tab and NEVER loads or autoplays media until clicked!
  async function openBackgroundLazyTab(url, explicitTitle) {
    if (!url || (!/^https?:\/\//i.test(url) && !/^file:\/\/\//i.test(url))) return;
    if (!bootInitialized) userMutatedTabsBeforeBoot = true;
    const openerId = activeTabId;
    const verdict = await checkNavigationAllowed(url);
    if (!verdict.allowed) {
      showBlockedNavigationState(url, verdict.reason);
      return;
    }
    const finalUrl = verdict.url;
    const id = nextTabId++;
    const rawExplicit = (explicitTitle && explicitTitle.trim()) ? explicitTitle.trim() : "";
    if (rawExplicit && !isPlaceholderTabTitle(finalUrl, rawExplicit)) {
      rememberTabTitle(finalUrl, rawExplicit);
    }
    const title = (rawExplicit && !isPlaceholderTabTitle(finalUrl, rawExplicit))
      ? rawExplicit
      : deriveTitleFromUrl(finalUrl);
    const activeIdx = tabs.findIndex(t => t.id === openerId);
    const opener = activeIdx >= 0 ? tabs[activeIdx] : null;
    const pinnedCount = tabs.filter(t => t.pinned).length;
    let insertIdx = activeIdx >= 0 ? activeIdx + 1 : tabs.length;
    while (insertIdx < tabs.length && tabs[insertIdx].openerTabId === openerId) {
      insertIdx++;
    }
    insertIdx = Math.max(pinnedCount, insertIdx);
    tabs.splice(insertIdx, 0, {
      id,
      title,
      titleUrl: canonicalTabUrlKey(finalUrl),
      url: finalUrl,
      mediaTimeSec: 0,
      scrollY: 0,
      groupId: (opener && !opener.pinned) ? (opener.groupId || null) : null,
      faviconUrl: "",
      openerTabId: openerId,
      lastActiveAt: Date.now(),
      unloaded: true,
      pinned: false,
      isPrivate: !!privateMode,
      drmEngine: false,
      drmService: null
    });
    normalizeTabGroupContiguity();
    renderTabs(false);
    persistOpenTabsIfEnabled(false);
  }

  function focusSearchForNewTab() {
    if (anyModalOpen() || IS_POPOVER_MODE) return;
    const focusNow = () => {
      const omni = document.getElementById("omnibar-input");
      const ntpInput = document.getElementById("ntp-search-input");
      const target = omni || ntpInput;
      if (target) {
        target.value = "";
        const ntpDd = document.getElementById("ntp-omnibox-dropdown");
        if (ntpDd) ntpDd.classList.remove("open");
        target.focus();
        if (typeof target.select === "function") target.select();
      }
    };
    focusNow();
    requestAnimationFrame(focusNow);
    setTimeout(focusNow, 45);
  }

  function createNewTab(initialUrl, initialTitle, opts) {
    if (!bootInitialized) userMutatedTabsBeforeBoot = true;
    const insertTabAndActivate = (finalUrl) => {
      const prev = getActiveTab();
      if (prev) prev.lastActiveAt = Date.now();
      const id = nextTabId++;
      const isPinned = !!(opts && opts.pinned);
      const rawInit = (initialTitle && initialTitle.trim()) ? initialTitle.trim() : "";
      if (finalUrl && rawInit && !isPlaceholderTabTitle(finalUrl, rawInit)) {
        rememberTabTitle(finalUrl, rawInit);
      }
      const label = (rawInit && (!finalUrl || !isPlaceholderTabTitle(finalUrl, rawInit)))
        ? rawInit
        : (finalUrl ? deriveTitleFromUrl(finalUrl) : L("New Tab", "Nouvel onglet"));
      const entry = {
        id,
        title: label,
        titleUrl: finalUrl ? canonicalTabUrlKey(finalUrl) : "",
        url: finalUrl || "",
        mediaTimeSec: 0,
        scrollY: 0,
        groupId: isPinned ? null : (opts && opts.groupId ? opts.groupId : null),
        faviconUrl: "",
        lastActiveAt: Date.now(),
        unloaded: false,
        pinned: isPinned,
        isPrivate: !!privateMode,
        drmEngine: false,
        drmService: null,
        audioMuted: false,
        audible: false,
        isLoading: false
      };
      const pinnedCount = tabs.filter(t => t.pinned).length;
      if (opts && typeof opts.insertIndex === "number") {
        let idx = Math.max(0, Math.min(opts.insertIndex, tabs.length));
        idx = entry.pinned ? Math.min(idx, pinnedCount) : Math.max(pinnedCount, idx);
        tabs.splice(idx, 0, entry);
      } else if (entry.pinned) {
        tabs.splice(pinnedCount, 0, entry);
      } else {
        tabs.push(entry);
      }
      normalizeTabGroupContiguity();
      activeTabId = id;
      syncViewportToActiveTab(finalUrl ? "navigate" : "activate", { prechecked: true });
      if (!finalUrl) {
        focusSearchForNewTab();
      }
      return id;
    };

    if (!initialUrl || isInternalUiUrl(initialUrl)) {
      return insertTabAndActivate(initialUrl || "");
    }

    (async () => {
      const verdict = await checkNavigationAllowed(initialUrl);
      if (!verdict.allowed) {
        showBlockedNavigationState(initialUrl, verdict.reason);
        return;
      }
      insertTabAndActivate(verdict.url);
    })();
    return null;
  }

  function activateTab(id, opts) {
    if (activeTabId === id) {
      if (!(opts && opts.deferFocus)) {
        const cur = getActiveTab();
        if (cur && cur.url && !isInternalUiUrl(cur.url) && !anyModalOpen() && hasNativeIpc()) {
          sendNativeIpc({ cmd: "focus_active_web", toggle_media_play: false });
        }
      }
      return;
    }
    const prev = getActiveTab();
    if (prev) prev.lastActiveAt = Date.now();
    if (typeof window.__sgCancelKeybindCapture === "function") window.__sgCancelKeybindCapture();
    activeTabId = id;
    syncViewportToActiveTab("activate", opts);
  }

  function pushClosedTab(tab, closedIndex) {
    if (privateMode || !tab || tab.isPrivate || !tab.url || !/^https?:\/\//i.test(tab.url)) return;
    closedTabsStack.push({
      title: tab.title || deriveTitleFromUrl(tab.url),
      url: tab.url,
      mediaTimeSec: tab.mediaTimeSec || 0,
      scrollY: tab.scrollY || 0,
      groupId: tab.pinned ? null : (tab.groupId || null),
      faviconUrl: tab.faviconUrl || "",
      pinned: !!tab.pinned,
      closedIndex: Math.max(0, closedIndex || 0),
      isPrivate: false
    });
    if (closedTabsStack.length > 30) {
      closedTabsStack.shift();
    }
  }

  async function reopenLastClosedTab(recentIdx) {
    if (closedTabsStack.length === 0) {
      showToast(L("No recently closed tabs", "Aucun onglet fermé récemment"));
      return;
    }
    if (!bootInitialized) userMutatedTabsBeforeBoot = true;
    const useIndexed = Number.isInteger(recentIdx) && recentIdx >= 0 && recentIdx < closedTabsStack.length;
    const stackPos = useIndexed ? (closedTabsStack.length - 1 - recentIdx) : (closedTabsStack.length - 1);
    const item = useIndexed ? closedTabsStack.splice(stackPos, 1)[0] : closedTabsStack.pop();
    if (!item) return;
    let finalUrl = item.url;
    if (item.url && !isInternalUiUrl(item.url)) {
      const verdict = await checkNavigationAllowed(item.url);
      if (!verdict.allowed) {
        closedTabsStack.splice(Math.min(stackPos, closedTabsStack.length), 0, item);
        showBlockedNavigationState(item.url, verdict.reason);
        return;
      }
      finalUrl = verdict.url;
    }
    const isPinned = !!item.pinned;
    const grp = isPinned ? null : findTabGroup(item.groupId);
    if (grp) grp.collapsed = false;
    const id = nextTabId++;
    const pinnedCount = tabs.filter(t => t.pinned).length;
    let idx = Math.max(0, Math.min(item.closedIndex, tabs.length));
    idx = isPinned ? Math.min(idx, pinnedCount) : Math.max(pinnedCount, idx);
    tabs.splice(idx, 0, {
      id,
      title: item.title,
      url: finalUrl,
      mediaTimeSec: item.mediaTimeSec || 0,
      scrollY: item.scrollY || 0,
      groupId: grp ? grp.id : null,
      faviconUrl: item.faviconUrl || "",
      lastActiveAt: Date.now(),
      unloaded: false,
      pinned: isPinned,
      isPrivate: !!privateMode,
      drmEngine: false,
      drmService: null
    });
    normalizeTabGroupContiguity();
    activeTabId = id;
    syncViewportToActiveTab("activate", { prechecked: true });
  }

  function getVisibleTabsList() {
    return tabs.filter(t => {
      const g = findTabGroup(t.groupId);
      return !g || !g.collapsed || t.id === activeTabId;
    });
  }

  function handleBrowserShortcut(action, index) {
    switch (action) {
      case "reopen_closed_tab":
        reopenLastClosedTab();
        break;
      case "new_tab":
        createNewTab();
        break;
      case "new_window":
        openNewBrowserWindow();
        break;
      case "close_active_tab":
        closeTab(activeTabId);
        break;
      case "next_tab": {
        const list = getVisibleTabsList();
        if (list.length <= 1) break;
        const cur = list.findIndex(t => t.id === activeTabId);
        activateTab(list[(cur + 1) % list.length].id);
        break;
      }
      case "prev_tab": {
        const list = getVisibleTabsList();
        if (list.length <= 1) break;
        const cur = list.findIndex(t => t.id === activeTabId);
        activateTab(list[(cur - 1 + list.length) % list.length].id);
        break;
      }
      case "jump_tab": {
        const list = getVisibleTabsList();
        if (list.length === 0 || !index) break;
        const target = index === 9 ? list[list.length - 1] : list[index - 1];
        if (target) activateTab(target.id);
        break;
      }
      case "focus_omnibar": {
        const omni = document.getElementById("omnibar-input");
        if (omni) {
          omni.focus();
          omni.select();
        }
        break;
      }
      case "reload_tab":
        if (window.__sgMotion) window.__sgMotion.spinReload();
        reloadActivePage();
        break;
      case "toggle_bookmark":
        if (window.__sgMotion) window.__sgMotion.popBookmarkStar();
        toggleActiveBookmark();
        break;
      case "open_history":
        if (window.__v3 && window.__v3.openInternalPage) window.__v3.openInternalPage("history");
        else openSheet("bookmarks");
        break;
      case "open_settings":
        openSheet("general");
        break;
      case "toggle_private":
        togglePrivateMode();
        break;
      case "open_private_window":
        if (hasNativeIpc()) sendNativeIpc({ cmd: "open_private_window" });
        else togglePrivateMode();
        break;
      case "move_tab_left": {
        const idx = tabs.findIndex(t => t.id === activeTabId);
        if (idx > 0 && !!tabs[idx].pinned === !!tabs[idx - 1].pinned) {
          const [m] = tabs.splice(idx, 1);
          tabs.splice(idx - 1, 0, m);
          renderTabs(true);
          persistOpenTabsIfEnabled(false);
        }
        break;
      }
      case "move_tab_right": {
        const idx = tabs.findIndex(t => t.id === activeTabId);
        if (idx >= 0 && idx < tabs.length - 1 && !!tabs[idx].pinned === !!tabs[idx + 1].pinned) {
          const [m] = tabs.splice(idx, 1);
          tabs.splice(idx + 1, 0, m);
          renderTabs(true);
          persistOpenTabsIfEnabled(false);
        }
        break;
      }
      case "toggle_split_view":
        if (window.__v3 && window.__v3.toggleSplitView) window.__v3.toggleSplitView();
        break;
      case "toggle_power_saver":
        if (typeof window.__sgTogglePowerSaver === "function") window.__sgTogglePowerSaver();
        break;
      case "toggle_fullscreen":
        toggleNativeFullscreen();
        break;
      case "web_back":
        historyBack();
        break;
      case "web_forward":
        historyForward();
        break;
      case "open_command_palette":
        if (window.__v3) window.__v3.openPalette();
        break;
      case "open_tab_search":
        if (window.__v3) window.__v3.openTabSearch();
        break;
      case "toggle_sidebar":
        if (window.__v3) window.__v3.toggleSidebar();
        break;
      case "find_in_page":
        if (window.__v3) window.__v3.openFindBar();
        break;
      case "find_next":
        if (window.__v3) window.__v3.stepFind(true);
        break;
      case "find_prev":
        if (window.__v3) window.__v3.stepFind(false);
        break;
      case "open_downloads":
        if (window.__v3 && window.__v3.openInternalPage) window.__v3.openInternalPage("downloads");
        else if (window.__v3) window.__v3.openPopover("downloads");
        break;
      case "open_audio_equalizer":
        if (window.__v3) window.__v3.openPopover("media");
        break;
      case "toggle_reader_mode":
        if (window.__v3) window.__v3.openReaderPreview();
        break;
      case "open_task_manager":
        if (window.__v3) window.__v3.openInternalPage("process-manager");
        break;
      case "open_bookmarks_manager":
        openSheet("bookmarks");
        break;
      case "bookmark_all_tabs":
        if (window.__v3) window.__v3.bookmarkAllTabs();
        break;
      case "hard_reload_tab":
        if (window.__sgMotion) window.__sgMotion.spinReload();
        sendNativeIpc({ cmd: "hard_reload" });
        break;
      case "new_private_window":
        if (hasNativeIpc()) sendNativeIpc({ cmd: "open_private_window" });
        else togglePrivateMode();
        break;
      case "devtools_toggle":
        sendNativeIpc({ cmd: "dev_tools_action", action: "toggle", dock_width_px: 0 });
        break;
      case "toggle_mute_tab":
        if (window.__v3) window.__v3.toggleActiveMute();
        break;
      case "toggle_bookmarks_bar":
        toggleBookmarksBarVisibility();
        break;
      case "print_page":
        sendNativeIpc({ cmd: "print_page" });
        break;
      case "view_source":
        sendNativeIpc({ cmd: "view_source" });
        break;
      case "devtools_inspect":
        sendNativeIpc({ cmd: "dev_tools_action", action: "toggle", dock_width_px: 0 });
        break;
      case "save_page":
        sendNativeIpc({ cmd: "save_page" });
        break;
      case "export_pdf":
        sendNativeIpc({ cmd: "export_page_pdf" });
        break;
      case "open_clear_data":
        openClearDataModal();
        break;
      default:
        if (action && typeof window.__sgDispatchKeybindCommand === "function") {
          window.__sgDispatchKeybindCommand(action);
        }
        break;
    }
  }

  function closeTab(id) {
    if (tabs.length <= 1) {
      const onlyTab = tabs[0];
      if (!onlyTab) return;
      const closedSnapshot = { id: onlyTab.id, url: onlyTab.url };
      pushClosedTab(onlyTab, 0);
      sendNativeIpc({ cmd: "close_tab", tab_id: onlyTab.id });
      onlyTab.url = "";
      onlyTab.title = L("New Tab", "Nouvel onglet");
      onlyTab.mediaTimeSec = 0;
      onlyTab.scrollY = 0;
      onlyTab.groupId = null;
      onlyTab.faviconUrl = "";
      onlyTab.unloaded = false;
      onlyTab.pinned = false;
      onlyTab.isPrivate = !!privateMode;
      onlyTab.drmEngine = false;
      onlyTab.drmService = null;
      onlyTab.audioMuted = false;
      onlyTab.audible = false;
      onlyTab.isLoading = false;
      onlyTab.lastActiveAt = Date.now();
      cleanupClosedTabResources(closedSnapshot);
      pruneEmptyGroups();
      syncViewportToActiveTab("view");
      return;
    }
    const idx = tabs.findIndex(t => t.id === id);
    if (idx === -1) return;
    const closedTab = tabs[idx];
    pushClosedTab(closedTab, idx);
    sendNativeIpc({ cmd: "close_tab", tab_id: id });
    tabs.splice(idx, 1);
    cleanupClosedTabResources(closedTab);
    pruneEmptyGroups();
    if (activeTabId === id) {
      const next = tabs[Math.min(idx, tabs.length - 1)];
      activeTabId = next.id;
      const g = findTabGroup(next.groupId);
      if (g) g.collapsed = false;
      syncViewportToActiveTab("activate");
    } else {
      renderTabs(false);
      persistOpenTabsIfEnabled(false);
    }
  }

  function openHomeInActiveTab() {
    const tab = getActiveTab();
    releaseLocalImageForTab(tab);
    if (typeof window.__sgCleanupTabTelemetry === "function") window.__sgCleanupTabTelemetry(tab.id);
    sendNativeIpc({ cmd: "close_tab", tab_id: tab.id });
    tab.url = "";
    tab.title = L("New Tab", "Nouvel onglet");
    tab.mediaTimeSec = 0;
    tab.scrollY = 0;
    tab.faviconUrl = "";
    tab.unloaded = false;
    tab.isPrivate = !!privateMode;
    tab.drmEngine = false;
    tab.drmService = null;
    tab.audioMuted = false;
    tab.audible = false;
    tab.isLoading = false;
    tab.lastActiveAt = Date.now();
    syncViewportToActiveTab("view");
    focusSearchForNewTab();
  }

  async function openUrlInTab(targetTabId, rawUrl, explicitTitle, opts) {
    if (!rawUrl) return;
    if (!bootInitialized) userMutatedTabsBeforeBoot = true;
    const resolvedTabId = targetTabId || (getActiveTab() ? getActiveTab().id : activeTabId);
    const tabAtStart = tabs.find(t => t.id === resolvedTabId);
    if (!tabAtStart) return;
    const myNavSeq = (tabAtStart._navSeq = (tabAtStart._navSeq || 0) + 1);

    const verdict = await checkNavigationAllowed(rawUrl);
    const tab = tabs.find(t => t.id === resolvedTabId);
    if (!tab || tab._navSeq !== myNavSeq) return;
    if (!verdict.allowed) {
      showBlockedNavigationState(rawUrl, verdict.reason);
      return;
    }
    const finalUrl = verdict.url;

    const urlKeyFn = typeof canonicalTabUrlKey === "function" ? canonicalTabUrlKey : normalizeUrlNoTime;
    const sameCanonicalUrl = urlKeyFn(tab.url) === urlKeyFn(finalUrl);
    if (!sameCanonicalUrl) {
      releaseLocalImageForTab(tab);
      tab.mediaTimeSec = 0;
      tab.scrollY = 0;
      tab.faviconUrl = "";
    }
    tab.url = finalUrl;
    if (privateMode) tab.isPrivate = true;
    tab.lastActiveAt = Date.now();
    const isPhFn = typeof isPlaceholderTabTitle === "function" ? isPlaceholderTabTitle : () => false;
    if (explicitTitle && !isPhFn(finalUrl, explicitTitle)) {
      tab.title = explicitTitle;
      tab.titleUrl = urlKeyFn(finalUrl);
      if (typeof rememberTabTitle === "function") rememberTabTitle(finalUrl, explicitTitle);
    } else if (!sameCanonicalUrl || !tab.title || isPhFn(finalUrl, tab.title)) {
      tab.title = deriveTitleFromUrl(finalUrl);
      tab.titleUrl = urlKeyFn(finalUrl);
    }
    const shouldActivate = !(opts && opts.background);
    if (shouldActivate) {
      activeTabId = tab.id;
      tab.unloaded = false;
      syncViewportToActiveTab("navigate", { prechecked: true });
    } else if (tab.id === activeTabId) {
      tab.unloaded = false;
      syncViewportToActiveTab("navigate", { prechecked: true });
    } else {
      tab.unloaded = true;
      updateSingleTabPill(tab);
      persistOpenTabsIfEnabled(false);
    }
  }

  async function openUrlInActiveTab(rawUrl, explicitTitle) {
    if (!rawUrl) return;
    const activeAtStart = getActiveTab();
    const targetTabId = activeAtStart ? activeAtStart.id : activeTabId;
    return openUrlInTab(targetTabId, rawUrl, explicitTitle, { background: false });
  }

  const SEARCH_ENGINES_CATALOG = [
    { id: "ecosia", name: "Ecosia", keyword: "eco", recommended: true, url: "https://www.ecosia.org/search?q=" },
    { id: "google", name: "Google", keyword: "g", url: "https://www.google.com/search?q=" },
    { id: "brave", name: "Brave Search", keyword: "br", url: "https://search.brave.com/search?q=" },
    { id: "bing", name: "Bing (Edge)", keyword: "bing", url: "https://www.bing.com/search?q=" },
    { id: "ddg", name: "DuckDuckGo", keyword: "ddg", url: "https://duckduckgo.com/?q=" },
    { id: "qwant", name: "Qwant", keyword: "qw", url: "https://www.qwant.com/?q=" },
    { id: "startpage", name: "Startpage", keyword: "sp", url: "https://www.startpage.com/sp/search?query=" },
    { id: "kagi", name: "Kagi", keyword: "kagi", url: "https://kagi.com/search?q=" },
    { id: "yahoo", name: "Yahoo", keyword: "yahoo", url: "https://search.yahoo.com/search?p=" },
    { id: "perplexity", name: "Perplexity", keyword: "perplexity", url: "https://www.perplexity.ai/search?q=" }
  ];

  let customSearchEngines = [];
  let defaultPrivateSearchEngine = "ddg";
  let defaultNormalSearchEngineId = "duckduckgo";
  let defaultPrivateSearchEngineId = "startpage";
  let startupMode = "restore";
  let startupUrls = [];

  function expandSearchTemplate(template, query) {
    const q = encodeURIComponent(String(query || ""));
    const tmpl = String(template || "");
    if (!tmpl) return "https://duckduckgo.com/?q=" + q;
    if (tmpl.includes("{searchTerms}")) return tmpl.replace(/\{searchTerms\}/g, q);
    if (tmpl.includes("{query}")) return tmpl.replace(/\{query\}/g, q);
    if (tmpl.includes("%s")) return tmpl.replace(/%s/g, q);
    return tmpl + q;
  }

  function findRegisteredSearchEngine(idOrKeyword) {
    const clean = String(idOrKeyword || "").trim().toLowerCase();
    if (!clean) return null;
    if (Array.isArray(customSearchEngines) && customSearchEngines.length > 0) {
      const hit = customSearchEngines.find((e) => {
        if (!e || e.enabled === false) return false;
        const eid = String(e.id || "").toLowerCase();
        const ekw = String(e.keyword || "").toLowerCase();
        if (eid === clean || ekw === clean) return true;
        if (clean === "ddg" && eid === "duckduckgo") return true;
        if (clean === "duckduckgo" && eid === "ddg") return true;
        return false;
      });
      if (hit) return hit;
    }
    return null;
  }

  function resolveKeywordPrefixSearch(rawText) {
    const trimmed = String(rawText || "").trim();
    const spaceIdx = trimmed.indexOf(" ");
    if (spaceIdx <= 0) return null;
    const kw = trimmed.slice(0, spaceIdx).trim().toLowerCase();
    const rest = trimmed.slice(spaceIdx + 1).trim();
    if (!kw || !rest || /[/:.]/.test(kw)) return null;
    if (Array.isArray(customSearchEngines) && customSearchEngines.length > 0) {
      const hit = customSearchEngines.find(
        (e) => e && e.enabled !== false && String(e.keyword || "").trim().toLowerCase() === kw
      );
      if (hit && hit.search_url_template) {
        return expandSearchTemplate(hit.search_url_template, rest);
      }
    }
    const fallbackBuiltin = SEARCH_ENGINES_CATALOG.find((e) => e.keyword === kw);
    if (fallbackBuiltin) {
      return fallbackBuiltin.url + encodeURIComponent(rest);
    }
    return null;
  }

  function getActiveSearchEngineId() {
    if (privateMode && defaultPrivateSearchEngine) {
      return defaultPrivateSearchEngine;
    }
    return document.getElementById("search-engine")?.value || "ddg";
  }

  function searchUrlForEngine(query, eng) {
    const q = encodeURIComponent(query);
    const clean = String(eng || "ddg").toLowerCase();
    const regHit = findRegisteredSearchEngine(clean);
    if (regHit && regHit.search_url_template) {
      return expandSearchTemplate(regHit.search_url_template, query);
    }
    if (clean === "duckduckgo") return "https://duckduckgo.com/?q=" + q;
    const found = SEARCH_ENGINES_CATALOG.find(e => e.id === clean);
    if (found) return found.url + q;
    return "https://duckduckgo.com/?q=" + q;
  }

  function navigateInput(raw) {
    if (!raw) return;
    const omniEl = document.getElementById("omnibar-input");
    if (omniEl && document.activeElement === omniEl && typeof omniEl.blur === "function") {
      omniEl.blur();
    }
    const val = raw.trim();
    if (!val || val === "singularity://newtab" || val === "about:newtab" || val === "about:blank") {
      openHomeInActiveTab();
      return;
    }
    if (isInternalImageUrl(val)) {
      const imgId = extractInternalImageId(val);
      if (localImageRegistry.has(imgId)) {
        const cur = getActiveTab();
        if (cur && cur.url === val) {
          syncViewportToActiveTab("activate", { prechecked: true });
        }
      } else {
        showToast(L("Image session expired", "Session image expirée"));
      }
      return;
    }
    if (val.startsWith("singularity://extensions") || val.startsWith("chrome://extensions")) {
      openSheet("extensions");
      return;
    }
    if (val.startsWith("singularity://")) {
      openSheet(sectionFromInternalUrl(val));
      return;
    }
    let url = val;
    let isDirectUrl = /^(https?:\/\/|file:\/\/\/)/i.test(url);
    if (!isDirectUrl) {
      const kwUrl = resolveKeywordPrefixSearch(url);
      if (kwUrl) {
        url = kwUrl;
      } else if (url.includes(".") && !url.includes(" ")) {
        url = "https://" + url;
        isDirectUrl = true;
      } else {
        const eng = getActiveSearchEngineId();
        url = searchUrlForEngine(url, eng);
      }
    }
    if (isDirectUrl && window.__v3 && window.__v3.recordUrlUsage) {
      window.__v3.recordUrlUsage(url, "", { typed: true, source: "typed" });
    }
    openUrlInActiveTab(url);
  }

  function executeNtpSearch(q) {
    if (!q || !q.trim()) return;
    const query = q.trim();
    if (/^https?:\/\//i.test(query) || (query.includes(".") && !query.includes(" "))) {
      navigateInput(query);
      return;
    }
    const kwUrl = resolveKeywordPrefixSearch(query);
    if (kwUrl) {
      openUrlInActiveTab(kwUrl, query);
      return;
    }
    const eng = getActiveSearchEngineId();
    openUrlInActiveTab(searchUrlForEngine(query, eng), query);
  }

  function updateNavArrowsState(canBack, canFwd) {
    const bBtn = document.getElementById("btn-nav-back");
    const fBtn = document.getElementById("btn-nav-fwd");
    if (bBtn) bBtn.classList.toggle("nav-dim", canBack === false);
    if (fBtn) fBtn.classList.toggle("nav-dim", canFwd === false);
  }

  function historyBack() {
    const tab = getActiveTab();
    if (!tab) return;
    if (isInternalImageUrl(tab.url)) {
      closeOrReturnFromImageViewer();
      return;
    }
    if (isInternalSettingsUrl(tab.url)) {
      closeSheet();
      return;
    }
    if (!sendNativeIpc({ cmd: "web_back" })) {
      if (tab.url) openHomeInActiveTab();
    }
  }

  function historyForward() {
    const tab = getActiveTab();
    if (!tab) return;
    sendNativeIpc({ cmd: "web_forward" });
  }

  async function reloadActivePage() {
    const tab = getActiveTab();
    if (!tab || !tab.url || isInternalUiUrl(tab.url)) return;
    const targetTabId = tab.id;
    const targetUrl = tab.url;
    const verdict = await checkNavigationAllowed(targetUrl);
    if (!verdict.allowed) {
      showBlockedNavigationState(targetUrl, verdict.reason);
      return;
    }
    const cur = getActiveTab();
    if (!cur || cur.id !== targetTabId) return;
    cur.url = verdict.url;
    if (!sendNativeIpc({ cmd: "web_reload" })) {
      document.getElementById("web-frame").src = "/api/web_proxy?url=" + encodeURIComponent(cur.url);
    }
  }

  async function toggleActiveBookmark() {
    const tab = getActiveTab();
    if (!tab || !tab.url || isInternalImageUrl(tab.url)) {
      if (!tab || !tab.url) openSheet("bookmarks");
      return;
    }
    const findInBookmarkTree = (nodes, targetUrl, parentId) => {
      if (!Array.isArray(nodes)) return null;
      for (const n of nodes) {
        if (!n) continue;
        if (n.kind === "url" && n.url === targetUrl) {
          return { id: n.id || "", title: n.title || "", url: n.url, parent_id: parentId };
        }
        if (n.kind === "folder" && Array.isArray(n.children)) {
          const found = findInBookmarkTree(n.children, targetUrl, n.id || parentId);
          if (found) return found;
        }
      }
      return null;
    };
    const starBtn = document.getElementById("btn-bookmark-star");
    const treeExisting = findInBookmarkTree(bookmarksBarTree, tab.url, "bookmark_bar");
    const flatExisting = (currentBookmarks || []).find(b => b && b.url === tab.url);
    const existing = treeExisting || flatExisting;
    if (typeof window.__sgOpenFloatingPopover === "function" && starBtn) {
      let bmEntry = existing;
      if (!bmEntry) {
        try {
          const res = await apiPost("/api/bookmarks/add", {
            url: tab.url,
            title: tab.title || tab.url,
            parent_id: "bookmark_bar"
          });
          const d = await res.json();
          if (Array.isArray(d.bookmarks)) currentBookmarks = d.bookmarks;
          const addedId = (d && (d.id || (d.node && d.node.id))) || "";
          await refreshHeaderState(true);
          bmEntry = findInBookmarkTree(bookmarksBarTree, tab.url, "bookmark_bar")
            || (addedId ? { id: addedId, title: tab.title || tab.url, url: tab.url, parent_id: "bookmark_bar" } : null)
            || (currentBookmarks || []).find(b => b && b.url === tab.url)
            || { id: "", title: tab.title || tab.url, url: tab.url, parent_id: "bookmark_bar" };
        } catch (_) {}
      }
      const folders = [];
      const collectFolders = (nodes, prefix) => {
        if (!Array.isArray(nodes)) return;
        for (const n of nodes) {
          if (n && n.kind === "folder") {
            const label = prefix ? (prefix + " / " + n.title) : n.title;
            folders.push({ id: n.id, title: label });
            if (Array.isArray(n.children)) collectFolders(n.children, label);
          }
        }
      };
      collectFolders(bookmarksBarTree, "");
      window.__sgOpenFloatingPopover(starBtn, "bookmark_editor", 340, 290, {
        id: bmEntry ? bmEntry.id : "",
        parent_id: (bmEntry && bmEntry.parent_id) || "bookmark_bar",
        title: (bmEntry && bmEntry.title) || tab.title || tab.url,
        url: tab.url,
        folders,
        is_new: !existing
      });
      return;
    }
    try {
      const res = await apiPost("/api/bookmarks/toggle", {
        url: tab.url,
        title: tab.title || tab.url
      });
      const d = await res.json();
      currentBookmarks = d.bookmarks || [];
      renderBookmarksStrip();
      if (window.__v3 && window.__v3.refreshNtpRecentLinks) window.__v3.refreshNtpRecentLinks(true);
      showToast(d.added ? L("Added to bookmarks", "Ajouté aux favoris") : L("Removed from bookmarks", "Retiré des favoris"));
    } catch (_) {}
  }

  function applyPrivateWindowChrome(isPriv) {
    document.body.classList.toggle("private-window", !!isPriv);
    const privBadge = document.getElementById("private-window-badge");
    if (privBadge) privBadge.style.display = isPriv ? "inline-flex" : "none";
    const privBanner = document.getElementById("private-ntp-banner");
    if (privBanner) privBanner.style.display = isPriv ? "block" : "none";
    const heroTitle = document.getElementById("ntp-hero-title");
    if (heroTitle) {
      heroTitle.textContent = isPriv
        ? L("PRIVATE WINDOW", "NAVIGATION PRIVÉE")
        : "SINGULARITY";
    }
  }

  async function togglePrivateMode() {
    privateMode = !privateMode;
    closedTabsStack = closedTabsStack.filter(it => it && !it.isPrivate);
    applyPrivateWindowChrome(privateMode);
    await apiPost("/api/profile/update_prefs", { private_browsing: privateMode });
    sendNativeIpc({ cmd: "set_private_mode", enabled: privateMode });
    showToast(privateMode
      ? L("Private Browsing enabled (isolated ephemeral session)", "Mode Navigation Privée activé (session éphémère isolée)")
      : L("Standard browsing mode restored", "Mode standard réactivé"));
    refreshHeaderState();
  }

  async function saveDefaultEngine(eng) {
    const clean = String(eng || "ddg").trim().toLowerCase();
    const s1 = document.getElementById("search-engine");
    const s2 = document.getElementById("gen-engine-select");
    if (s1) { s1.value = clean; if (window.__sgRefreshSelect) window.__sgRefreshSelect(s1); }
    if (s2) { s2.value = clean; if (window.__sgRefreshSelect) window.__sgRefreshSelect(s2); }
    await apiPost("/api/profile/update_prefs", { engine: clean });
    const regId = clean === "ddg" ? "duckduckgo" : clean;
    await apiPost("/api/search_engines/set_default", { id: regId, private: false }).catch(() => {});
    defaultNormalSearchEngineId = regId;
    renderCustomSearchEnginesList();
  }

  async function savePrivateSearchEngine(eng) {
    const clean = String(eng || "ddg").trim().toLowerCase();
    defaultPrivateSearchEngine = clean;
    const sp = document.getElementById("gen-private-engine-select");
    if (sp) { sp.value = clean; if (window.__sgRefreshSelect) window.__sgRefreshSelect(sp); }
    await apiPost("/api/profile/update_prefs", { private_search_engine: clean });
    const regId = clean === "ddg" ? "duckduckgo" : clean;
    await apiPost("/api/search_engines/set_default", { id: regId, private: true }).catch(() => {});
    defaultPrivateSearchEngineId = regId;
    renderCustomSearchEnginesList();
    showToast(L("Private search engine updated", "Moteur de recherche privé mis à jour"));
  }

  function syncSearchEngineSelectOptions(selectEl, engines, selectedVal) {
    if (!selectEl || !Array.isArray(engines)) return;
    const existingVals = new Set(Array.from(selectEl.options || []).map((o) => String(o.value || "").toLowerCase()));
    for (const eng of engines) {
      if (!eng || !eng.id || eng.enabled === false) continue;
      const val = eng.id === "duckduckgo" ? "ddg" : String(eng.id).toLowerCase();
      if (!existingVals.has(val)) {
        const opt = document.createElement("option");
        opt.value = val;
        opt.textContent = eng.name || val;
        selectEl.appendChild(opt);
        existingVals.add(val);
      }
    }
    if (selectedVal) {
      const normalized = selectedVal === "duckduckgo" ? "ddg" : String(selectedVal).toLowerCase();
      if (existingVals.has(normalized)) {
        selectEl.value = normalized;
      }
    }
    if (window.__sgRefreshSelect) window.__sgRefreshSelect(selectEl);
  }

  function renderCustomSearchEnginesList() {
    const list = document.getElementById("sg-custom-engines-list");
    if (!list) return;
    list.replaceChildren();
    const engines = Array.isArray(customSearchEngines) ? customSearchEngines : [];
    if (engines.length === 0) {
      const empty = document.createElement("div");
      empty.className = "sg-row-desc";
      empty.textContent = L("No search engines loaded yet.", "Aucun moteur de recherche chargé.");
      list.appendChild(empty);
      return;
    }
    for (const eng of engines) {
      if (!eng || !eng.id) continue;
      const row = document.createElement("div");
      row.className = "sg-row";
      row.style.padding = "8px 0";
      row.style.borderBottom = "1px solid rgba(255,255,255,0.06)";

      const info = document.createElement("div");
      info.className = "sg-row-text";

      const titleLine = document.createElement("div");
      titleLine.className = "sg-row-title";
      titleLine.style.display = "flex";
      titleLine.style.alignItems = "center";
      titleLine.style.gap = "8px";
      const nameSpan = document.createElement("span");
      nameSpan.textContent = eng.name || eng.id;
      titleLine.appendChild(nameSpan);

      if (eng.keyword) {
        const kwBadge = document.createElement("span");
        kwBadge.className = "sg-title-meta";
        kwBadge.textContent = eng.keyword;
        titleLine.appendChild(kwBadge);
      }

      const isDefNormal = eng.id === defaultNormalSearchEngineId;
      const isDefPrivate = eng.id === defaultPrivateSearchEngineId;
      if (isDefNormal) {
        const b = document.createElement("span");
        b.className = "sg-title-meta";
        b.textContent = L("Default", "Par défaut");
        titleLine.appendChild(b);
      }
      if (isDefPrivate) {
        const b = document.createElement("span");
        b.className = "sg-title-meta";
        b.textContent = L("Private", "Privé");
        titleLine.appendChild(b);
      }

      const desc = document.createElement("div");
      desc.className = "sg-row-desc";
      desc.textContent = eng.search_url_template || "";

      info.appendChild(titleLine);
      info.appendChild(desc);

      const ctrl = document.createElement("div");
      ctrl.className = "sg-row-ctrl";
      ctrl.style.gap = "6px";

      if (!isDefNormal) {
        const btnDef = document.createElement("button");
        btnDef.type = "button";
        btnDef.className = "btn-subtle sg-btn-sm";
        btnDef.textContent = L("Set default", "Définir par défaut");
        btnDef.addEventListener("click", async () => {
          const r = await apiPost("/api/search_engines/set_default", { id: eng.id, private: false });
          const j = await r.json().catch(() => ({}));
          if (j && j.ok) {
            const profileVal = eng.id === "duckduckgo" ? "ddg" : eng.id;
            const s1 = document.getElementById("search-engine");
            const s2 = document.getElementById("gen-engine-select");
            if (s1) { s1.value = profileVal; if (window.__sgRefreshSelect) window.__sgRefreshSelect(s1); }
            if (s2) { s2.value = profileVal; if (window.__sgRefreshSelect) window.__sgRefreshSelect(s2); }
            await hydrateSearchEnginesFromApi();
            showToast(L("Default search engine updated", "Moteur par défaut mis à jour"));
          } else {
            showToast((j && j.error) || L("Could not update default engine", "Impossible de définir par défaut"));
          }
        });
        ctrl.appendChild(btnDef);
      }

      if (!isDefNormal && !isDefPrivate) {
        const btnDel = document.createElement("button");
        btnDel.type = "button";
        btnDel.className = "btn-subtle sg-btn-sm";
        btnDel.textContent = L("Delete", "Supprimer");
        btnDel.addEventListener("click", async () => {
          const r = await apiPost("/api/search_engines/delete", { id: eng.id });
          const j = await r.json().catch(() => ({}));
          if (j && j.ok) {
            await hydrateSearchEnginesFromApi();
            showToast(L("Search engine removed", "Moteur de recherche supprimé"));
          } else {
            showToast((j && j.error) || L("Could not delete engine", "Impossible de supprimer le moteur"));
          }
        });
        ctrl.appendChild(btnDel);
      }

      row.appendChild(info);
      row.appendChild(ctrl);
      list.appendChild(row);
    }
  }

  async function hydrateSearchEnginesFromApi() {
    try {
      const res = await apiFetch("/api/search_engines/list");
      const data = await res.json();
      if (!data || !Array.isArray(data.engines)) return;
      customSearchEngines = data.engines;
      if (data.default_normal && data.default_normal.id) {
        defaultNormalSearchEngineId = data.default_normal.id;
      }
      if (data.default_private && data.default_private.id) {
        defaultPrivateSearchEngineId = data.default_private.id;
      }
      syncSearchEngineSelectOptions(
        document.getElementById("search-engine"),
        customSearchEngines,
        document.getElementById("search-engine")?.value || defaultNormalSearchEngineId
      );
      syncSearchEngineSelectOptions(
        document.getElementById("gen-engine-select"),
        customSearchEngines,
        document.getElementById("gen-engine-select")?.value || defaultNormalSearchEngineId
      );
      syncSearchEngineSelectOptions(
        document.getElementById("gen-private-engine-select"),
        customSearchEngines,
        defaultPrivateSearchEngine || defaultPrivateSearchEngineId
      );
      renderCustomSearchEnginesList();
    } catch (_) {}
  }

  async function addCustomSearchEngineFromForm() {
    const nameEl = document.getElementById("sg-se-name");
    const kwEl = document.getElementById("sg-se-keyword");
    const urlEl = document.getElementById("sg-se-url");
    const name = String(nameEl?.value || "").trim();
    const keyword = String(kwEl?.value || "").trim().toLowerCase();
    const url = String(urlEl?.value || "").trim();
    if (!name || !keyword || !url) {
      showToast(L("Fill in name, keyword, and search URL (%s)", "Remplissez le nom, le mot-clé et l'URL (%s)"));
      return;
    }
    if (!/^https?:\/\//i.test(url) || (!url.includes("%s") && !url.includes("{searchTerms}"))) {
      showToast(L("URL must start with https:// or http:// and contain %s or {searchTerms}", "L'URL doit commencer par https:// ou http:// et contenir %s ou {searchTerms}"));
      return;
    }
    const slug = keyword.replace(/[^a-z0-9_-]/g, "") || ("custom_" + Date.now());
    const id = "custom_" + slug;
    try {
      const res = await apiPost("/api/search_engines/upsert", {
        id,
        name,
        keyword,
        search_url_template: url,
        enabled: true,
        is_builtin: false,
        show_in_one_off_bar: true
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data && data.ok) {
        if (nameEl) nameEl.value = "";
        if (kwEl) kwEl.value = "";
        if (urlEl) urlEl.value = "";
        await hydrateSearchEnginesFromApi();
        showToast(L("Custom search engine saved", "Moteur de recherche personnalisé enregistré"));
      } else {
        showToast((data && data.error) || L("Invalid search engine", "Moteur de recherche invalide"));
      }
    } catch (_) {
      showToast(L("Could not save custom search engine", "Impossible d'enregistrer le moteur"));
    }
  }

  function renderStartupUrlsList() {
    const list = document.getElementById("sg-startup-urls-list");
    if (!list) return;
    list.replaceChildren();
    if (!Array.isArray(startupUrls) || startupUrls.length === 0) {
      const empty = document.createElement("div");
      empty.className = "sg-row-desc";
      empty.textContent = L("No startup pages configured yet.", "Aucune page de démarrage configurée.");
      list.appendChild(empty);
      return;
    }
    startupUrls.forEach((u, idx) => {
      const row = document.createElement("div");
      row.className = "sg-row";
      row.style.padding = "6px 0";
      row.style.borderBottom = "1px solid rgba(255,255,255,0.06)";

      const txt = document.createElement("div");
      txt.className = "sg-row-text";
      const urlDiv = document.createElement("div");
      urlDiv.className = "sg-row-desc";
      urlDiv.style.wordBreak = "break-all";
      urlDiv.textContent = u;
      txt.appendChild(urlDiv);

      const ctrl = document.createElement("div");
      ctrl.className = "sg-row-ctrl";
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn-subtle sg-btn-sm";
      delBtn.textContent = L("Remove", "Supprimer");
      delBtn.addEventListener("click", () => removeStartupUrl(idx));
      ctrl.appendChild(delBtn);

      row.appendChild(txt);
      row.appendChild(ctrl);
      list.appendChild(row);
    });
  }

  function syncStartupModeUI() {
    const mode = (startupMode === "ntp" || startupMode === "specific_urls" || startupMode === "restore")
      ? startupMode
      : (restoreSessionEnabled ? "restore" : "ntp");
    const btn = document.getElementById("btn-restore-session");
    if (btn) {
      btn.classList.toggle("on", mode === "restore");
      btn.textContent = mode === "restore" ? "ON" : "OFF";
    }
    const rNtp = document.getElementById("sg-startup-ntp");
    const rRes = document.getElementById("sg-startup-restore");
    const rSpec = document.getElementById("sg-startup-specific");
    if (rNtp) rNtp.checked = mode === "ntp";
    if (rRes) rRes.checked = mode === "restore";
    if (rSpec) rSpec.checked = mode === "specific_urls";
    const panel = document.getElementById("sg-startup-urls-panel");
    if (panel) panel.style.display = mode === "specific_urls" ? "flex" : "none";
    renderStartupUrlsList();
  }

  async function persistStartupUrls() {
    const res = await apiPost("/api/profile/update_prefs", {
      startup_mode: startupMode,
      startup_urls: startupUrls,
      restore_session: startupMode === "restore"
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data && Array.isArray(data.startup_urls)) {
      startupUrls = data.startup_urls;
    }
    syncStartupModeUI();
    return res.ok && data && data.ok;
  }

  async function setStartupMode(nextMode) {
    const cleanMode = (nextMode === "ntp" || nextMode === "specific_urls" || nextMode === "restore")
      ? nextMode
      : "restore";
    startupMode = cleanMode;
    restoreSessionEnabled = cleanMode === "restore";
    syncStartupModeUI();
    await apiPost("/api/profile/update_prefs", {
      startup_mode: cleanMode,
      restore_session: restoreSessionEnabled
    });
    if (cleanMode === "restore") {
      lastSavedTabsJson = "";
      persistOpenTabsIfEnabled(false);
      showToast(L("Automatic tab & video timestamp restore enabled", "Sauvegarde automatique des onglets et positions vidéo activée"));
    } else if (cleanMode === "specific_urls") {
      lastSavedTabsJson = "";
      if (persistTabsTimer) {
        clearTimeout(persistTabsTimer);
        persistTabsTimer = null;
      }
      showToast(L("Startup set to specific pages", "Démarrage défini sur des pages spécifiques"));
    } else {
      lastSavedTabsJson = "";
      if (persistTabsTimer) {
        clearTimeout(persistTabsTimer);
        persistTabsTimer = null;
      }
      showToast(L("Startup set to New Tab page", "Démarrage défini sur la page Nouvel onglet"));
    }
  }

  async function addStartupUrl(rawUrl) {
    let val = String(rawUrl || "").trim();
    if (!val) return;
    if (!/^https?:\/\//i.test(val) && val.includes(".") && !val.includes(" ")) {
      val = "https://" + val;
    }
    if (!/^https?:\/\//i.test(val) || /\s/.test(val)) {
      showToast(L("Enter a valid http:// or https:// URL", "Saisissez une URL http:// ou https:// valide"));
      return;
    }
    if (startupUrls.length >= 20) {
      showToast(L("Maximum 20 startup URLs reached", "Maximum de 20 URLs de démarrage atteint"));
      return;
    }
    if (!startupUrls.includes(val)) {
      startupUrls = startupUrls.concat([val]);
    }
    startupMode = "specific_urls";
    restoreSessionEnabled = false;
    const ok = await persistStartupUrls();
    if (ok) {
      const inp = document.getElementById("sg-startup-url-input");
      if (inp) inp.value = "";
      showToast(L("Startup page added", "Page de démarrage ajoutée"));
    } else {
      showToast(L("Invalid startup URL", "URL de démarrage invalide"));
    }
  }

  async function removeStartupUrl(idx) {
    if (idx < 0 || idx >= startupUrls.length) return;
    startupUrls = startupUrls.filter((_, i) => i !== idx);
    await persistStartupUrls();
  }

  async function useCurrentTabsAsStartupUrls() {
    const current = [];
    for (const t of tabs) {
      const u = String(t && t.url ? t.url : "").trim();
      if (/^https?:\/\//i.test(u) && !current.includes(u)) {
        current.push(u);
        if (current.length >= 20) break;
      }
    }
    if (current.length === 0) {
      showToast(L("No open web pages to add", "Aucun onglet web ouvert à ajouter"));
      return;
    }
    startupUrls = current;
    startupMode = "specific_urls";
    restoreSessionEnabled = false;
    await persistStartupUrls();
    showToast(L(`Saved ${current.length} current page(s) for startup`, `${current.length} onglet(s) actuel(s) enregistré(s) pour le démarrage`));
  }

  async function toggleRestoreSession() {
    await setStartupMode(startupMode === "restore" ? "ntp" : "restore");
  }

  /* --- 4-MODE RAM TAB UNLOADER (LOW / MEDIUM 24H / HARD 1H30 / CUSTOM) --- */
  function formatDurationLocalized(seconds) {
    const mins = Math.max(1, Math.round(seconds / 60));
    if (mins >= 1440 && mins % 1440 === 0) {
      const d = mins / 1440;
      return currentLang === "fr"
        ? d + (d > 1 ? " jours" : " jour")
        : d + (d > 1 ? " days" : " day");
    }
    if (mins >= 60) {
      const h = Math.floor(mins / 60);
      const r = mins % 60;
      return r > 0 ? `${h}h${String(r).padStart(2, "0")}` : `${h}h`;
    }
    return `${mins} min`;
  }

  function syncRamModeUI() {
    document.querySelectorAll("#ram-mode-grid .ram-mode-btn, #tuto-ram-grid .ram-mode-btn").forEach(btn => {
      btn.classList.toggle("selected", btn.dataset.ramMode === tabUnloadMode);
    });
    const customRow = document.getElementById("ram-custom-row");
    if (customRow) {
      customRow.style.display = tabUnloadMode === "custom" ? "flex" : "none";
    }
    const valInp = document.getElementById("ram-custom-val");
    const unitSel = document.getElementById("ram-custom-unit");
    if (valInp && unitSel && document.activeElement !== valInp) {
      if (tabUnloadCustomMinutes >= 60 && tabUnloadCustomMinutes % 60 === 0) {
        unitSel.value = "hours";
        valInp.value = String(tabUnloadCustomMinutes / 60);
      } else {
        unitSel.value = "minutes";
        valInp.value = String(tabUnloadCustomMinutes);
      }
      if (window.__sgRefreshSelect) window.__sgRefreshSelect(unitSel);
    }
    const lbl = document.getElementById("ram-effective-label");
    if (lbl) {
      const names = currentLang === "fr"
        ? { low: "Faible", medium: "Modéré (Équilibré)", hard: "Agressif", custom: "Personnalisé" }
        : { low: "Low", medium: "Medium (Balanced)", hard: "Hard (Aggressive)", custom: "Custom" };
      const dur = formatDurationLocalized(tabUnloadEffectiveSeconds);
      lbl.textContent = currentLang === "fr"
        ? `Mode actif : ${names[tabUnloadMode] || tabUnloadMode} — décharge après ${dur} d'inactivité`
        : `Active mode: ${names[tabUnloadMode] || tabUnloadMode} — unloads after ${dur} idle`;
    }
    updateRamStatusUI();
  }

  function updateRamStatusUI() {
    const badge = document.getElementById("ram-status-badge");
    if (!badge) return;
    const webTabs = tabs.filter(t => !!t.url && !isInternalUiUrl(t.url));
    const unloadedCount = webTabs.filter(t => t.unloaded).length;
    const frozenCount = webTabs.filter(t => t.frozen && !t.unloaded).length;
    const liveCount = hasNativeIpc()
      ? nativeRamActiveCount
      : Math.max(0, webTabs.length - unloadedCount);
    const activeCount = Math.max(0, liveCount - frozenCount);
    badge.textContent = currentLang === "fr"
      ? `${activeCount} actif${activeCount > 1 ? "s" : ""} · ${frozenCount} gelé${frozenCount > 1 ? "s" : ""} · ${unloadedCount} sauvegardé${unloadedCount > 1 ? "s" : ""}`
      : `${activeCount} active · ${frozenCount} frozen · ${unloadedCount} saved`;
  }

  async function selectRamMode(mode) {
    tabUnloadMode = mode;
    const res = await apiPost("/api/profile/update_prefs", {
      tab_unload_mode: mode,
      tab_unload_custom_minutes: tabUnloadCustomMinutes
    });
    try {
      const d = await res.json();
      if (d.tab_unload_effective_seconds) {
        tabUnloadEffectiveSeconds = d.tab_unload_effective_seconds;
      }
    } catch (_) {}
    syncRamModeUI();
    sweepInactiveTabsForRam();
    showToast(L(`RAM mode saved: ${formatDurationLocalized(tabUnloadEffectiveSeconds)}`, `Mode RAM enregistré : ${formatDurationLocalized(tabUnloadEffectiveSeconds)}`));
  }

  async function applyRamPresetMinutes(mins) {
    tabUnloadMode = "custom";
    tabUnloadCustomMinutes = Math.max(1, Math.min(43200, Math.floor(mins)));
    const res = await apiPost("/api/profile/update_prefs", {
      tab_unload_mode: "custom",
      tab_unload_custom_minutes: tabUnloadCustomMinutes
    });
    try {
      const d = await res.json();
      if (d.tab_unload_effective_seconds) {
        tabUnloadEffectiveSeconds = d.tab_unload_effective_seconds;
      }
    } catch (_) {}
    syncRamModeUI();
    sweepInactiveTabsForRam();
    showToast(L(`Custom unload delay: ${formatDurationLocalized(tabUnloadEffectiveSeconds)}`, `Déchargement personnalisé : ${formatDurationLocalized(tabUnloadEffectiveSeconds)}`));
  }

  async function saveCustomRamDelay() {
    const raw = parseInt(document.getElementById("ram-custom-val")?.value || "60", 10);
    const unit = document.getElementById("ram-custom-unit")?.value || "minutes";
    if (!Number.isFinite(raw) || raw < 1) {
      showToast(L("Enter a valid duration (>= 1)", "Saisissez une durée valide (>= 1)"));
      return;
    }
    const mins = unit === "hours" ? raw * 60 : raw;
    await applyRamPresetMinutes(mins);
  }

  function maxActiveBackgroundTabsForMode() {
    let base = 12;
    if (tabUnloadMode === "hard") base = 3;
    else if (tabUnloadMode === "medium") base = 6;
    const eco = typeof powerSaverMode !== "undefined" && !!powerSaverMode;
    return eco ? Math.min(base, 2) : base;
  }

  function isPinnedFreezeExceptionEnabled() {
    if (typeof visualRegistryState === "object" && visualRegistryState
        && Object.prototype.hasOwnProperty.call(visualRegistryState, "performance.tabs.freeze_exceptions_pinned")) {
      const raw = visualRegistryState["performance.tabs.freeze_exceptions_pinned"];
      if (typeof raw === "boolean") return raw;
      if (raw !== undefined && raw !== null && raw !== "") {
        return String(raw).toLowerCase() !== "false";
      }
    }
    return true;
  }

  function isAudibleFreezeExceptionEnabled() {
    if (typeof visualRegistryState === "object" && visualRegistryState
        && Object.prototype.hasOwnProperty.call(visualRegistryState, "performance.tabs.freeze_exceptions_audible")) {
      const raw = visualRegistryState["performance.tabs.freeze_exceptions_audible"];
      if (typeof raw === "boolean") return raw;
      if (raw !== undefined && raw !== null && raw !== "") {
        return String(raw).toLowerCase() !== "false";
      }
    }
    return true;
  }

  function sweepInactiveTabsForRam() {
    const baseThresholdMs = Math.max(60, tabUnloadEffectiveSeconds) * 1000;
    const eco = typeof powerSaverMode !== "undefined" && !!powerSaverMode;
    const thresholdMs = eco ? Math.min(baseThresholdMs, 120000) : baseThresholdMs;
    const deepUnloadMs = Math.max(thresholdMs * 2, thresholdMs + 60000);
    const now = Date.now();
    const protectPinned = isPinnedFreezeExceptionEnabled();
    const protectAudible = isAudibleFreezeExceptionEnabled();
    const visibleTabIds = new Set([activeTabId]);
    if (typeof splitActive !== "undefined" && splitActive) {
      if (typeof splitLeftTabId !== "undefined" && splitLeftTabId != null) visibleTabIds.add(splitLeftTabId);
      if (typeof splitRightTabId !== "undefined" && splitRightTabId != null) visibleTabIds.add(splitRightTabId);
    }
    const visibleUrls = new Set();
    for (const vt of tabs) {
      if (vt && visibleTabIds.has(vt.id) && typeof vt.url === "string" && vt.url.trim()) {
        visibleUrls.add(vt.url.trim());
      }
    }
    const canFreezeZeroReload = (t) => (
      !t.isLoading
      && !isMediaFreezeExemptUrl(t.url)
      && Number(t.mediaTimeSec || 0) <= 0
      && !visibleUrls.has(String(t.url || "").trim())
    );
    const unloadTabStage3 = (t) => {
      if (typeof rememberTabTitle === "function") rememberTabTitle(t.url, t.title);
      t.unloaded = true;
      t.frozen = false;
      t.frozenAt = 0;
      sendNativeIpc({ cmd: "unload_tab", tab_id: t.id });
    };
    const freezeTabStage2 = (t) => {
      t.frozen = true;
      t.frozenAt = now;
      sendNativeIpc({ cmd: "freeze_tab", tab_id: t.id });
    };

    let unloadedNow = 0;
    let frozenNow = 0;
    const activeBackground = [];
    const frozenBackground = [];

    // Brave-style progressive 3-stage pipeline:
    //   Stage 1 (Active) -> Stage 2 (Frozen: 0% CPU + GC/cache purge + disk snapshot + 0ms wake)
    //                    -> Stage 3 (Deep Unload: 0 B RAM + saved scroll/form/JPEG state on disk)
    for (const t of tabs) {
      if (!t || visibleTabIds.has(t.id) || !t.url || isInternalUiUrl(t.url) || t.unloaded) continue;
      if (protectPinned && t.pinned) continue;
      if (protectAudible && t.audible) continue;
      const idleMs = now - (t.lastActiveAt || now);
      if (t.frozen) {
        const frozenElapsed = now - (t.frozenAt || t.lastActiveAt || now);
        if (frozenElapsed >= thresholdMs || idleMs >= deepUnloadMs) {
          unloadTabStage3(t);
          unloadedNow++;
        } else {
          frozenBackground.push(t);
        }
      } else if (idleMs >= deepUnloadMs) {
        unloadTabStage3(t);
        unloadedNow++;
      } else if (idleMs >= thresholdMs) {
        if (canFreezeZeroReload(t)) {
          freezeTabStage2(t);
          frozenNow++;
          frozenBackground.push(t);
        } else {
          unloadTabStage3(t);
          unloadedNow++;
        }
      } else {
        activeBackground.push(t);
      }
    }

    // Active unfrozen background cap: progressively FREEZE oldest excess renderers first
    // (zero reload!) instead of immediately destroying them.
    const maxBg = maxActiveBackgroundTabsForMode();
    if (activeBackground.length > maxBg) {
      activeBackground.sort((a, b) => (a.lastActiveAt || 0) - (b.lastActiveAt || 0));
      const excess = activeBackground.length - maxBg;
      for (let i = 0; i < excess; i++) {
        const victim = activeBackground[i];
        if (canFreezeZeroReload(victim)) {
          freezeTabStage2(victim);
          frozenNow++;
          frozenBackground.push(victim);
        } else {
          unloadTabStage3(victim);
          unloadedNow++;
        }
      }
    }

    // Total live background cap (active + frozen): only evict the oldest already-frozen tabs
    // to Stage 3 (0 B RAM, state already preserved on disk at Stage 2) when total live tabs
    // exceed 2x the active cap.
    const maxTotalLiveBg = maxBg * 2;
    const liveActiveRemaining = Math.min(activeBackground.length, maxBg);
    const totalLiveBg = liveActiveRemaining + frozenBackground.length;
    if (totalLiveBg > maxTotalLiveBg) {
      frozenBackground.sort((a, b) => (a.frozenAt || a.lastActiveAt || 0) - (b.frozenAt || b.lastActiveAt || 0));
      const excessFrozen = Math.min(frozenBackground.length, totalLiveBg - maxTotalLiveBg);
      for (let i = 0; i < excessFrozen; i++) {
        unloadTabStage3(frozenBackground[i]);
        unloadedNow++;
      }
    }

    frozenNow += freezeInactiveTabsZeroReload(true);
    if (unloadedNow > 0 || frozenNow > 0) {
      renderTabs(false);
      if (unloadedNow > 0 && typeof persistOpenTabsIfEnabled === "function") persistOpenTabsIfEnabled(true);
    }
  }

  function isMediaFreezeExemptUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return false;
    try {
      const host = new URL(rawUrl).hostname.toLowerCase().replace(/\.+$/, "");
      if (!host) return false;
      const exemptDomains = [
        "youtube.com",
        "youtu.be",
        "twitch.tv",
        "spotify.com",
        "soundcloud.com",
        "vimeo.com",
        "dailymotion.com",
        "netflix.com",
        "disneyplus.com",
        "primevideo.com",
        "max.com",
        "crunchyroll.com",
        "kick.com",
        "deezer.com",
        "music.apple.com",
        "tidal.com",
        "pandora.com",
        "bandcamp.com",
        "discord.com",
        "meet.google.com",
        "teams.microsoft.com",
        "zoom.us",
        "webex.com",
      ];
      for (let i = 0; i < exemptDomains.length; i++) {
        const d = exemptDomains[i];
        if (host === d || host.endsWith("." + d)) return true;
      }
    } catch (_) {}
    return false;
  }

  function freezeInactiveTabsZeroReload(suppressRender) {
    const eco = typeof powerSaverMode !== "undefined" && !!powerSaverMode;
    const freezeAfterMs = eco ? 20000 : 45000;
    const now = Date.now();
    const protectPinned = isPinnedFreezeExceptionEnabled();
    const protectAudible = isAudibleFreezeExceptionEnabled();
    const visibleTabIds = new Set([activeTabId]);
    if (typeof splitActive !== "undefined" && splitActive) {
      if (typeof splitLeftTabId !== "undefined" && splitLeftTabId != null) visibleTabIds.add(splitLeftTabId);
      if (typeof splitRightTabId !== "undefined" && splitRightTabId != null) visibleTabIds.add(splitRightTabId);
    }
    const visibleUrls = new Set();
    for (const vt of tabs) {
      if (vt && visibleTabIds.has(vt.id) && typeof vt.url === "string" && vt.url.trim()) {
        visibleUrls.add(vt.url.trim());
      }
    }
    let frozenNow = 0;
    for (const t of tabs) {
      if (!t || visibleTabIds.has(t.id) || !t.url || isInternalUiUrl(t.url) || t.unloaded || t.frozen || t.isLoading) {
        continue;
      }
      if (protectPinned && t.pinned) continue;
      if (protectAudible && t.audible) continue;
      // Never CDP-freeze streaming/video/audio/meeting tabs or tabs with paused media progress
      // (freezing tears down Chromium's Windows WASAPI audio pipeline -> YouTube AUDIO_RENDERER_ERROR).
      if (isMediaFreezeExemptUrl(t.url) || Number(t.mediaTimeSec || 0) > 0) continue;
      // Never freeze a background tab whose URL duplicates any visible foreground/split pane tab.
      if (visibleUrls.has(String(t.url).trim())) continue;
      if (now - (t.lastActiveAt || now) >= freezeAfterMs) {
        t.frozen = true;
        t.frozenAt = now;
        sendNativeIpc({ cmd: "freeze_tab", tab_id: t.id });
        frozenNow++;
      }
    }
    if (frozenNow > 0 && !suppressRender) {
      renderTabs(false);
    }
    return frozenNow;
  }

  function unloadInactiveTabsNow() {
    const protectPinned = isPinnedFreezeExceptionEnabled();
    let count = 0;
    for (const t of tabs) {
      if (t.id === activeTabId || !t.url || isInternalUiUrl(t.url) || t.unloaded) continue;
      if (protectPinned && t.pinned) continue;
      if (typeof rememberTabTitle === "function") rememberTabTitle(t.url, t.title);
      t.unloaded = true;
      t.frozen = false;
      sendNativeIpc({ cmd: "unload_tab", tab_id: t.id });
      count++;
    }
    renderTabs(false);
    if (count > 0 && typeof persistOpenTabsIfEnabled === "function") persistOpenTabsIfEnabled(true);
    showToast(count > 0
      ? L(`${count} inactive tab(s) unloaded from RAM`, `${count} onglet(s) inactif(s) déchargé(s) de la RAM`)
      : L("No inactive tabs to unload", "Aucun onglet inactif à décharger"));
  }

  /* ============================================================================
   * 6 COSMIC 3D THEMES ENGINE (BLACK HOLE / SOLAR / PULSAR / NEBULA / ECLIPSE / AURORA)
   * ============================================================================ */
  const COSMIC_THEMES = [
    {
      id: "singularity",
      nameEn: "Black Hole",
      nameFr: "Trou Noir",
      descEn: "Gargantua golden accretion disk & pure OLED black.",
      descFr: "Disque d'accrétion doré Gargantua & OLED noir pur.",
      preview: "radial-gradient(circle at 50% 50%, #000 0%, #000 22%, #f0b254 34%, #7a2d08 58%, #040407 82%)",
      shaderMode: 0,
      colHot: [1.44, 1.28, 0.98],
      colMid: [1.08, 0.65, 0.22],
      colOuter: [0.58, 0.18, 0.04],
      colGlow: [1.18, 0.88, 0.52],
      bgTint: [0.00, 0.00, 0.00]
    },
    {
      id: "soleil",
      nameEn: "Solar Corona",
      nameFr: "Soleil",
      descEn: "Blazing 3D star, turbulent plasma & golden corona.",
      descFr: "Étoile 3D ardente, plasma bouillonnant & couronne solaire.",
      preview: "radial-gradient(circle at 50% 50%, #fff6cc 0%, #ffc44d 28%, #e85d04 54%, #3d0f02 80%, #120602 100%)",
      shaderMode: 1,
      colHot: [1.65, 1.48, 1.02],
      colMid: [1.35, 0.68, 0.14],
      colOuter: [0.92, 0.22, 0.03],
      colGlow: [1.45, 0.84, 0.28],
      bgTint: [0.06, 0.025, 0.005]
    },
    {
      id: "pulsar",
      nameEn: "Cyan Pulsar",
      nameFr: "Pulsar Cyan",
      descEn: "Electric cyan relativistic ring & deep abyssal space.",
      descFr: "Anneau relativiste bleu-cyan électrique & espace abyssal.",
      preview: "radial-gradient(circle at 50% 50%, #020810 0%, #020810 21%, #7df3ff 33%, #0ea5e9 56%, #030914 82%)",
      shaderMode: 0,
      colHot: [1.20, 1.50, 1.60],
      colMid: [0.22, 0.82, 1.18],
      colOuter: [0.05, 0.24, 0.64],
      colGlow: [0.46, 0.96, 1.28],
      bgTint: [0.005, 0.025, 0.05]
    },
    {
      id: "nebuleuse",
      nameEn: "Amethyst Nebula",
      nameFr: "Nébuleuse",
      descEn: "Amethyst violet quasar & cosmic nebula glow.",
      descFr: "Quasar violet améthyste & halo nébulaire cosmique.",
      preview: "radial-gradient(circle at 50% 50%, #05020c 0%, #05020c 21%, #e4b4ff 33%, #9333ea 56%, #090414 82%)",
      shaderMode: 0,
      colHot: [1.48, 1.18, 1.56],
      colMid: [0.84, 0.36, 1.22],
      colOuter: [0.36, 0.08, 0.62],
      colGlow: [0.96, 0.56, 1.32],
      bgTint: [0.028, 0.01, 0.05]
    },
    {
      id: "eclipse",
      nameEn: "Blood Eclipse",
      nameFr: "Éclipse",
      descEn: "Total crimson eclipse with blazing diamond ring.",
      descFr: "Éclipse totale sanguine avec anneau de diamant incandescent.",
      preview: "radial-gradient(circle at 50% 50%, #050203 0%, #050203 28%, #ff4d5e 37%, #8b0c1e 60%, #100305 85%)",
      shaderMode: 2,
      colHot: [1.55, 1.18, 1.05],
      colMid: [1.28, 0.20, 0.24],
      colOuter: [0.68, 0.05, 0.10],
      colGlow: [1.32, 0.28, 0.34],
      bgTint: [0.045, 0.008, 0.012]
    },
    {
      id: "aurore",
      category: "space",
      nameEn: "Emerald Aurora",
      nameFr: "Aurore",
      descEn: "Boreal emerald-jade ring & polar shimmer.",
      descFr: "Anneau boréal émeraude-jade & reflets polaires.",
      preview: "radial-gradient(circle at 50% 50%, #020806 0%, #020806 21%, #86efac 33%, #10b981 56%, #030d09 82%)",
      shaderMode: 0,
      colHot: [1.18, 1.52, 1.34],
      colMid: [0.18, 0.98, 0.68],
      colOuter: [0.04, 0.38, 0.34],
      colGlow: [0.36, 1.18, 0.84],
      bgTint: [0.005, 0.032, 0.022]
    },
    {
      id: "foret",
      category: "nature",
      nameEn: "Emerald Forest",
      nameFr: "Forêt",
      descEn: "Misty twilight pines, golden sunbeams & fireflies.",
      descFr: "Pins brumeux, rayons de soleil & lucioles dorées.",
      preview: "linear-gradient(160deg, #062112 0%, #14532d 42%, #4ade80 76%, #05160c 100%)",
      shaderMode: 3,
      colHot: [0.88, 1.24, 0.72],
      colMid: [0.16, 0.54, 0.28],
      colOuter: [0.03, 0.16, 0.08],
      colGlow: [0.64, 1.05, 0.56],
      bgTint: [0.02, 0.08, 0.04]
    },
    {
      id: "ocean",
      category: "nature",
      nameEn: "Deep Ocean",
      nameFr: "Océan",
      descEn: "Rolling twilight waves & shimmering horizon.",
      descFr: "Houle nocturne apaisante & reflets argentés à l'horizon.",
      preview: "linear-gradient(165deg, #061b33 0%, #0369a1 45%, #7dd3fc 74%, #020c1a 100%)",
      shaderMode: 4,
      colHot: [0.85, 1.15, 1.40],
      colMid: [0.10, 0.44, 0.72],
      colOuter: [0.02, 0.10, 0.24],
      colGlow: [0.42, 0.82, 1.15],
      bgTint: [0.015, 0.05, 0.11]
    },
    {
      id: "riviere",
      category: "nature",
      nameEn: "Crystal River",
      nameFr: "Rivière",
      descEn: "Flowing turquoise valley stream & water caustics.",
      descFr: "Rivière turquoise cristalline & reflets fluides.",
      preview: "linear-gradient(160deg, #052627 0%, #0f766e 44%, #5eead4 76%, #031516 100%)",
      shaderMode: 5,
      colHot: [0.76, 1.32, 1.24],
      colMid: [0.12, 0.62, 0.58],
      colOuter: [0.02, 0.18, 0.20],
      colGlow: [0.36, 0.96, 0.88],
      bgTint: [0.015, 0.075, 0.08]
    },
    {
      id: "montagnes",
      category: "nature",
      nameEn: "Alpine Mountains",
      nameFr: "Montagnes",
      descEn: "Layered alpine ridges, mist & alpenglow sky.",
      descFr: "Crêtes alpines brumeuses, neige & lueur crépusculaire.",
      preview: "linear-gradient(160deg, #171b33 0%, #4338ca 44%, #c7d2fe 76%, #0a0c18 100%)",
      shaderMode: 6,
      colHot: [1.18, 1.02, 1.34],
      colMid: [0.32, 0.36, 0.68],
      colOuter: [0.07, 0.09, 0.20],
      colGlow: [0.72, 0.78, 1.18],
      bgTint: [0.04, 0.045, 0.11]
    }
  ];

  let activeThemeId = "singularity";
  function getActiveThemeConfig() {
    return COSMIC_THEMES.find(t => t.id === activeThemeId) || COSMIC_THEMES[0];
  }
  function themeDisplayName(t) {
    return currentLang === "fr" ? t.nameFr : t.nameEn;
  }
  function themeDisplayDesc(t) {
    return currentLang === "fr" ? t.descFr : t.descEn;
  }

  let appliedSurfaceMode = null;
  function applySurfaceMode(mode) {
    const valid = (mode === "soleil_dark" || mode === "soleil_light" || mode === "trou_noir") ? mode : "trou_noir";
    if (valid === appliedSurfaceMode && valid === activeSurfaceMode) return;
    activeSurfaceMode = valid;
    appliedSurfaceMode = valid;
    if (valid === "trou_noir") {
      document.documentElement.removeAttribute("data-surface");
    } else {
      document.documentElement.setAttribute("data-surface", valid);
    }
    if (IS_POPOVER_MODE) return;
    document.querySelectorAll(".surface-choice-card[data-surface]").forEach(btn => {
      btn.classList.toggle("selected", btn.dataset.surface === valid);
    });
    try {
      const iframe = document.getElementById("v3-internal-iframe");
      if (iframe && iframe.contentWindow) {
        iframe.contentWindow.postMessage({
          type: "sg-theme",
          theme: activeThemeId,
          surface_mode: valid
        }, "*");
      }
    } catch (_) {}
  }

  async function selectSurfaceMode(mode, silent) {
    applySurfaceMode(mode);
    await apiPost("/api/profile/update_prefs", { surface_mode: activeSurfaceMode }).catch(() => {});
    if (!silent) {
      const lbl = activeSurfaceMode === "soleil_light"
        ? L("Sun Light", "Soleil Clair")
        : (activeSurfaceMode === "soleil_dark" ? L("Sun Dark", "Soleil Sombre") : L("Black Hole (OLED)", "Trou noir (OLED)"));
      showToast(L(`Surface mode: ${lbl}`, `Mode d'interface : ${lbl}`));
    }
  }

  let appliedThemeId = null;
  function applyCosmicTheme(themeId) {
    const found = COSMIC_THEMES.find(t => t.id === themeId) || COSMIC_THEMES[0];
    if (found.id === appliedThemeId && found.id === activeThemeId) return;
    activeThemeId = found.id;
    appliedThemeId = found.id;
    if (found.id === "singularity") {
      document.documentElement.removeAttribute("data-theme");
    } else {
      document.documentElement.setAttribute("data-theme", found.id);
    }
    try {
      const iframe = document.getElementById("v3-internal-iframe");
      if (iframe && iframe.contentWindow) {
        iframe.contentWindow.postMessage({
          type: "sg-theme",
          theme: activeThemeId,
          surface_mode: activeSurfaceMode
        }, "*");
      }
    } catch (_) {}
    renderThemeGalleries();
  }

  async function selectCosmicTheme(themeId, fromOnboarding) {
    const targetTheme = COSMIC_THEMES.find(t => t.id === themeId) || COSMIC_THEMES[0];
    const alreadyActive = targetTheme.id === activeThemeId && targetTheme.id === appliedThemeId;
    if (fromOnboarding) {
      onboardThemePicked = true;
    }
    applyCosmicTheme(themeId);
    if (fromOnboarding && alreadyActive) {
      renderThemeGalleries();
    }
    updateOnboardingSummaryText();
    const t = getActiveThemeConfig();
    await apiPost("/api/profile/update_prefs", { theme_id: t.id }).catch(() => {});
    if (fromOnboarding) {
      updateMandatoryStep1Gate();
    } else {
      showToast(L(`Theme applied: ${themeDisplayName(t)}`, `Thème appliqué : ${themeDisplayName(t)}`));
    }
  }

  function renderThemeGalleries() {
    if (IS_POPOVER_MODE) return;
    const settingsOpen = !!document.getElementById("settings-modal")?.classList.contains("open");
    const tutoOpen = !!document.getElementById("onboarding-overlay")?.classList.contains("open");
    if (!settingsOpen && !tutoOpen) return;

    const targetGrids = [];
    if (settingsOpen) targetGrids.push("settings-theme-grid");
    if (tutoOpen) targetGrids.push("tuto-theme-grid");

    const spaceThemes = COSMIC_THEMES.filter(t => t.category !== "nature");
    const natureThemes = COSMIC_THEMES.filter(t => t.category === "nature");
    targetGrids.forEach(gridId => {
      const grid = document.getElementById(gridId);
      if (!grid) return;
      const isTutoGrid = gridId === "tuto-theme-grid";
      const hidePreselection = isTutoGrid && tutorialMandatoryLock && !onboardThemePicked;
      const frag = document.createDocumentFragment();

      const appendGroup = (titleText, list) => {
        const hdr = document.createElement("div");
        hdr.className = "theme-cat-header";
        hdr.textContent = titleText;
        frag.appendChild(hdr);

        for (const t of list) {
          const isSelected = !hidePreselection && t.id === activeThemeId;
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "theme-card" + (isSelected ? " selected" : "");
          btn.dataset.themeId = t.id;
          btn.addEventListener("click", () => selectCosmicTheme(t.id, isTutoGrid));

          const orb = document.createElement("div");
          orb.className = "theme-preview-orb";
          orb.style.background = t.preview;
          btn.appendChild(orb);

          const nm = document.createElement("div");
          nm.className = "theme-card-name";
          const sp = document.createElement("span");
          sp.textContent = themeDisplayName(t);
          nm.appendChild(sp);
          if (isSelected) {
            const tag = document.createElement("span");
            tag.style.cssText = "font-size:10px;color:var(--gold-bright);font-family:var(--font-mono);";
            tag.textContent = L("ACTIVE", "ACTIF");
            nm.appendChild(tag);
          }
          btn.appendChild(nm);

          const ds = document.createElement("div");
          ds.className = "theme-card-desc";
          ds.textContent = themeDisplayDesc(t);
          btn.appendChild(ds);
          frag.appendChild(btn);
        }
      };

      appendGroup(L("Space", "Espace"), spaceThemes);
      appendGroup(L("Nature", "Nature"), natureThemes);
      grid.replaceChildren(frag);
    });
  }

  /* ============================================================================
   * 3-STEP ONBOARDING WIZARD (STEP 1 MANDATORY: LANGUAGE & COLOR THEME)
   * ============================================================================ */
  let tutorialStep = 0;
  let tutorialMandatoryLock = false;
  let onboardLanguagePicked = false;
  let onboardThemePicked = false;
  let detectedImportBrowsers = [];
  let selectedImportBrowserIds = new Set();
  let tutorialImportedTabsCount = 0;
  let tutorialImportedBookmarksCount = 0;

  function updateOnboardingSummaryText() {
    const sumEl = document.getElementById("tuto-summary-text");
    if (!sumEl) return;
    const themeName = themeDisplayName(getActiveThemeConfig());
    const langLabel = currentLang === "fr" ? "Français" : "English";
    const impPart = tutorialImportedTabsCount > 0
      ? L(` · ${tutorialImportedTabsCount} tab(s) imported`, ` · ${tutorialImportedTabsCount} onglet(s) importé(s)`)
      : "";
    sumEl.textContent = L(
      `Language: ${langLabel} · Theme: ${themeName} · Engine: ${onboardEngine.toUpperCase()}${impPart}`,
      `Langue : ${langLabel} · Thème : ${themeName} · Moteur : ${onboardEngine.toUpperCase()}${impPart}`
    );
  }

  function pickOnboardEngine(eng, btn) {
    onboardEngine = eng || "ecosia";
    document.querySelectorAll("#onboard-engines .eng-choice[data-eng], #onboard-engines-all-list .eng-choice[data-eng]").forEach(b => {
      b.classList.toggle("selected", b.dataset.eng === onboardEngine);
    });
    updateOnboardingSummaryText();
  }

  function renderOnboardMoreEngines(filterQuery) {
    const box = document.getElementById("onboard-engines-all-list");
    if (!box) return;
    const q = String(filterQuery || "").trim().toLowerCase();
    box.replaceChildren();
    for (const eng of SEARCH_ENGINES_CATALOG) {
      if (q && !eng.name.toLowerCase().includes(q) && !eng.id.toLowerCase().includes(q)) continue;
      const b = document.createElement("button");
      b.type = "button";
      b.className = "eng-choice" + (eng.id === onboardEngine ? " selected" : "");
      b.dataset.eng = eng.id;
      b.textContent = eng.name + (eng.recommended ? " ★" : "");
      b.addEventListener("click", () => pickOnboardEngine(eng.id, b));
      box.appendChild(b);
    }
  }

  function suggestEngineFromDetectedBrowsers(browsers) {
    if (!Array.isArray(browsers) || !browsers.length) return;
    const ids = browsers.map(b => String(b.id || b.name || "").toLowerCase());
    if (ids.some(s => s.includes("edge"))) {
      if (!onboardEngine || onboardEngine === "ddg") pickOnboardEngine("bing");
    } else if (ids.some(s => s.includes("brave"))) {
      if (!onboardEngine || onboardEngine === "ddg") pickOnboardEngine("brave");
    } else if (ids.some(s => s.includes("chrome"))) {
      if (!onboardEngine || onboardEngine === "ddg") pickOnboardEngine("google");
    } else if (!onboardEngine || onboardEngine === "ddg") {
      pickOnboardEngine("ecosia");
    }
  }

  async function pickOnboardLanguage(lang) {
    const clean = (lang === "fr") ? "fr" : "en";
    onboardLanguagePicked = true;
    applyLanguage(clean);
    await apiPost("/api/profile/update_prefs", { language: clean }).catch(() => {});
    updateMandatoryStep1Gate();
  }

  function updateMandatoryStep1Gate() {
    const hideLangPre = tutorialMandatoryLock && !onboardLanguagePicked;
    document.querySelectorAll("#onboard-lang-grid .lang-choice-card").forEach(card => {
      const code = card.getAttribute("data-lang");
      const isSel = !hideLangPre && code === currentLang;
      card.classList.toggle("selected", isSel);
      const chk = card.querySelector("[data-lang-check]");
      if (chk) {
        chk.classList.toggle("done", isSel);
        chk.textContent = isSel ? "✓" : "";
      }
    });

    const langReq = document.getElementById("tuto-req-lang");
    if (langReq) {
      const done = onboardLanguagePicked || !tutorialMandatoryLock;
      langReq.classList.toggle("done", done);
      langReq.textContent = done ? L("✓ Selected", "✓ Choisi") : L("Required", "Obligatoire");
    }
    const themeReq = document.getElementById("tuto-req-theme");
    if (themeReq) {
      const done = onboardThemePicked || !tutorialMandatoryLock;
      themeReq.classList.toggle("done", done);
      themeReq.textContent = done ? L("✓ Selected", "✓ Choisi") : L("Required", "Obligatoire");
    }

    const canAdvanceStep1 = !tutorialMandatoryLock || (onboardLanguagePicked && onboardThemePicked);
    const hint = document.getElementById("tuto-mandatory-hint");
    if (hint) {
      hint.style.display = (tutorialStep === 0 && !canAdvanceStep1) ? "block" : "none";
      if (!onboardLanguagePicked && !onboardThemePicked) {
        hint.textContent = L(
          "Select both a language and a color theme to unlock Continue.",
          "Sélectionnez une langue et un thème couleur pour déverrouiller Continuer."
        );
      } else if (!onboardLanguagePicked) {
        hint.textContent = L(
          "Please select a display language above to continue.",
          "Veuillez sélectionner une langue d'affichage ci-dessus pour continuer."
        );
      } else if (!onboardThemePicked) {
        hint.textContent = L(
          "Please select a color theme above to continue.",
          "Veuillez sélectionner un thème couleur ci-dessus pour continuer."
        );
      }
    }

    const skipBtn = document.getElementById("btn-tuto-skip");
    if (skipBtn) {
      // Strictly hide Skip on mandatory Step 1; allow skipping optional Steps 2 & 3 once Step 1 is done
      skipBtn.style.display = (tutorialStep === 0 && tutorialMandatoryLock) ? "none" : "inline-flex";
    }

    const nextBtn = document.getElementById("btn-tuto-next");
    if (nextBtn && tutorialStep === 0) {
      nextBtn.disabled = !canAdvanceStep1;
    }
  }

  function openTutorialWizard(startStep, isFirstLaunchMandatory) {
    tutorialMandatoryLock = !!isFirstLaunchMandatory;
    if (tutorialMandatoryLock) {
      tutorialStep = 0;
      onboardLanguagePicked = false;
      onboardThemePicked = false;
    } else {
      tutorialStep = Math.max(0, Math.min(2, Number(startStep || 0)));
      onboardLanguagePicked = true;
      onboardThemePicked = true;
    }
    document.getElementById("onboarding-overlay")?.classList.add("open");
    document.body.classList.remove("bar-only");
    setBlackHoleSuspended(false);
    if (typeof syncUpdateFloatingBarVisibility === "function") syncUpdateFloatingBarVisibility();
    sendNativeIpc({ cmd: "set_overlay", open: true });
    renderThemeGalleries();
    if (typeof window.__sgFlushExtendedSettings === "function") window.__sgFlushExtendedSettings("onboarding");
    syncRamModeUI();
    pickOnboardEngine(onboardEngine);
    renderTutorialStep();
    scanInstalledBrowsersForTutorial();
  }

  function reopenTutorialAtStep(step) {
    openTutorialWizard(step || 0, false);
  }

  function renderTutorialStep() {
    for (let i = 0; i < 3; i++) {
      const pane = document.getElementById("tuto-step-" + i);
      if (pane) pane.classList.toggle("active", i === tutorialStep);
    }
    document.querySelectorAll("#tuto-step-dots .tuto-dot").forEach((dot, idx) => {
      dot.classList.toggle("active", idx === tutorialStep);
      dot.classList.toggle("done", idx < tutorialStep);
    });
    const prevBtn = document.getElementById("btn-tuto-prev");
    const nextBtn = document.getElementById("btn-tuto-next");
    const lbl = document.getElementById("tuto-step-label");
    if (prevBtn) prevBtn.style.visibility = tutorialStep > 0 ? "visible" : "hidden";
    if (lbl) lbl.textContent = L(`Step ${tutorialStep + 1} / 3`, `Étape ${tutorialStep + 1} / 3`);
    if (nextBtn) {
      if (tutorialStep === 0) {
        nextBtn.textContent = L("Continue →", "Continuer →");
      } else if (tutorialStep === 1) {
        nextBtn.textContent = L("Next", "Suivant");
        nextBtn.disabled = false;
      } else {
        nextBtn.textContent = L("Start Browsing", "Commencer à naviguer");
        nextBtn.disabled = false;
      }
    }
    updateOnboardingSummaryText();
    updateMandatoryStep1Gate();
  }

  function tutorialPrevStep() {
    if (tutorialStep > 0) {
      tutorialStep--;
      renderTutorialStep();
    }
  }

  async function tutorialNextStep() {
    if (tutorialStep === 0) {
      if (tutorialMandatoryLock && !(onboardLanguagePicked && onboardThemePicked)) {
        showToast(L("Please select both a language and a color theme first", "Choisissez d'abord une langue et un thème couleur"));
        return;
      }
      await apiPost("/api/profile/update_prefs", {
        language: currentLang,
        theme_id: activeThemeId
      }).catch(() => {});
      tutorialMandatoryLock = false;
      tutorialStep = 1;
      renderTutorialStep();
    } else if (tutorialStep < 2) {
      tutorialStep++;
      renderTutorialStep();
    } else {
      await finishOnboarding();
    }
  }

  async function skipTutorial() {
    if (tutorialMandatoryLock && !(onboardLanguagePicked && onboardThemePicked)) {
      showToast(L("Language and color theme are required before continuing", "La langue et le thème couleur sont obligatoires avant de continuer"));
      return;
    }
    await finishOnboarding();
  }

  async function scanInstalledBrowsersForTutorial() {
    const listEl = document.getElementById("tuto-browsers-list");
    if (!listEl) return;
    listEl.replaceChildren();
    const loading = document.createElement("div");
    loading.style.cssText = "font-size:12px;color:var(--text-muted);padding:14px;text-align:center;";
    loading.textContent = L("Scanning installed browsers on this PC...", "Analyse des navigateurs installés sur ce PC...");
    listEl.appendChild(loading);

    try {
      const res = await apiFetch("/api/import/browsers");
      const d = await res.json();
      detectedImportBrowsers = Array.isArray(d.browsers) ? d.browsers : [];
      selectedImportBrowserIds = new Set();
      const firstWithTabs = detectedImportBrowsers.find(b => b.open_tabs_count > 0);
      if (firstWithTabs) selectedImportBrowserIds.add(firstWithTabs.id);
      suggestEngineFromDetectedBrowsers(detectedImportBrowsers);
      renderTutorialBrowsersList();
    } catch (_) {
      listEl.replaceChildren();
      const err = document.createElement("div");
      err.style.cssText = "font-size:12px;color:var(--text-muted);padding:12px;text-align:center;";
      err.textContent = L("Unable to scan local browsers.", "Impossible d'analyser les navigateurs locaux.");
      listEl.appendChild(err);
    }
  }

  function renderTutorialBrowsersList() {
    const listEl = document.getElementById("tuto-browsers-list");
    const importBtn = document.getElementById("btn-tuto-import-now");
    if (!listEl) return;
    listEl.replaceChildren();

    if (!detectedImportBrowsers.length) {
      const empty = document.createElement("div");
      empty.style.cssText = "font-size:12px;color:var(--text-muted);padding:16px;text-align:center;border:1px dashed rgba(255,255,255,0.1);border-radius:10px;";
      empty.textContent = L(
        "No other browser detected on this PC (Chrome, Edge, Opera GX, Opera, Brave, Firefox, Vivaldi, Arc, Zen...).",
        "Aucun autre navigateur détecté sur ce PC (Chrome, Edge, Opera GX, Opera, Brave, Firefox, Vivaldi, Arc, Zen...)."
      );
      listEl.appendChild(empty);
      if (importBtn) {
        importBtn.disabled = true;
        importBtn.textContent = L("No browser detected", "Aucun navigateur détecté");
      }
      return;
    }

    let totalSelTabs = 0;
    for (const b of detectedImportBrowsers) {
      const isSel = selectedImportBrowserIds.has(b.id);
      if (isSel) totalSelTabs += Number(b.open_tabs_count || 0);

      const card = document.createElement("div");
      card.className = "import-browser-card" + (isSel ? " selected" : "");
      card.onclick = () => {
        if (selectedImportBrowserIds.has(b.id)) selectedImportBrowserIds.delete(b.id);
        else selectedImportBrowserIds.add(b.id);
        renderTutorialBrowsersList();
      };

      const left = document.createElement("div");
      left.style.cssText = "display:flex;align-items:center;gap:11px;min-width:0;flex:1;";

      const badge = document.createElement("span");
      badge.className = "import-browser-badge";
      badge.style.background = b.accent || "var(--gold-core)";
      badge.textContent = (b.name || "?").slice(0, 2).toUpperCase();
      left.appendChild(badge);

      const meta = document.createElement("div");
      meta.style.cssText = "min-width:0;flex:1;";
      const nameRow = document.createElement("div");
      nameRow.style.cssText = "font-size:13px;font-weight:600;color:var(--text-primary);display:flex;align-items:center;gap:8px;flex-wrap:wrap;";
      const nm = document.createElement("span");
      nm.textContent = b.name;
      nameRow.appendChild(nm);

      const stats = document.createElement("span");
      stats.style.cssText = "font-size:11px;font-family:var(--font-mono);color:var(--gold-bright);";
      stats.textContent = currentLang === "fr"
        ? `${b.open_tabs_count} onglet${b.open_tabs_count > 1 ? "s" : ""} · ${b.bookmarks_count} favori${b.bookmarks_count > 1 ? "s" : ""}`
        : `${b.open_tabs_count} tab${b.open_tabs_count === 1 ? "" : "s"} · ${b.bookmarks_count} bookmark${b.bookmarks_count === 1 ? "" : "s"}`;
      nameRow.appendChild(stats);
      meta.appendChild(nameRow);

      const preview = document.createElement("div");
      preview.style.cssText = "font-size:11px;color:var(--text-muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px;";
      preview.textContent = Array.isArray(b.sample_titles) && b.sample_titles.length > 0
        ? b.sample_titles.join(" · ")
        : (b.open_tabs_count > 0
          ? L("Active session detected", "Session active détectée")
          : L("Installed (no open tabs right now)", "Installé (aucun onglet ouvert actuellement)"));
      meta.appendChild(preview);

      left.appendChild(meta);
      card.appendChild(left);

      const chk = document.createElement("span");
      chk.className = "import-check-box";
      chk.textContent = isSel ? "✓" : "";
      card.appendChild(chk);

      listEl.appendChild(card);
    }

    if (importBtn) {
      importBtn.disabled = selectedImportBrowserIds.size === 0;
      importBtn.textContent = totalSelTabs > 0
        ? L(`Import my tabs (${totalSelTabs})`, `Récupérer mes onglets (${totalSelTabs})`)
        : L("Import selection", "Importer la sélection");
    }
  }

  async function executeTutorialBrowserImport() {
    const ids = Array.from(selectedImportBrowserIds);
    if (!ids.length) {
      showToast(L("Select at least one browser from the list", "Sélectionnez au moins un navigateur dans la liste"));
      return;
    }
    const importBookmarks = !!document.getElementById("tuto-import-bookmarks")?.checked;
    const btn = document.getElementById("btn-tuto-import-now");
    if (btn) { btn.disabled = true; btn.textContent = L("Importing...", "Importation en cours..."); }
    try {
      const res = await apiPost("/api/import/execute", {
        browser_ids: ids,
        import_tabs: true,
        import_bookmarks: importBookmarks
      });
      const d = await res.json();
      if (d.ok) {
        const imported = Array.isArray(d.imported_tabs) ? d.imported_tabs : [];
        if (Array.isArray(d.bookmarks)) {
          currentBookmarks = d.bookmarks;
          renderBookmarksStrip();
        if (window.__v3 && window.__v3.refreshNtpRecentLinks) window.__v3.refreshNtpRecentLinks(true);
        }
        if (imported.length > 0) {
          const existingUrls = new Set(tabs.map(t => t.url));
          const now = Date.now();
          const hadOnlyBlank = tabs.length === 1 && !tabs[0].url;
          if (hadOnlyBlank) tabs = [];
          for (const it of imported) {
            if (!it.url || existingUrls.has(it.url)) continue;
            existingUrls.add(it.url);
            tabs.push({
              id: nextTabId++,
              title: it.title || deriveTitleFromUrl(it.url),
              url: it.url,
              mediaTimeSec: 0,
              scrollY: 0,
              groupId: null,
              faviconUrl: "",
              lastActiveAt: now,
              unloaded: true,
              pinned: false,
              drmEngine: false,
              drmService: null
            });
          }
          if (tabs.length === 0) {
            tabs.push({ id: nextTabId++, title: L("New Tab", "Nouvel onglet"), url: "", mediaTimeSec: 0, scrollY: 0, groupId: null, faviconUrl: "", lastActiveAt: now, unloaded: false, pinned: false, drmEngine: false, drmService: null });
          }
          if (hadOnlyBlank && tabs.length > 0) {
            activeTabId = tabs[0].id;
          }
          renderTabs(false);
        }
        tutorialImportedTabsCount += Number(d.imported_tabs_count || 0);
        tutorialImportedBookmarksCount += Number(d.imported_bookmarks_count || 0);

        const resEl = document.getElementById("tuto-import-result");
        if (resEl) {
          resEl.style.display = "block";
          resEl.textContent = L(
            `Imported ${d.imported_tabs_count} tab(s) and ${d.imported_bookmarks_count} bookmark(s) successfully!`,
            `${d.imported_tabs_count} onglet(s) et ${d.imported_bookmarks_count} favori(s) importé(s) avec succès !`
          );
        }
        showToast(L(`${d.imported_tabs_count} tab(s) imported (sleeping in RAM)`, `${d.imported_tabs_count} onglet(s) récupéré(s) en veille RAM`));
        if (tutorialStep === 1) {
          setTimeout(() => {
            if (tutorialStep === 1) {
              tutorialStep = 2;
              renderTutorialStep();
            }
          }, 650);
        }
      }
    } catch (_) {
      showToast(L("Error importing tabs", "Erreur lors de l'import des onglets"));
    } finally {
      renderTutorialBrowsersList();
    }
  }

  async function finishOnboarding() {
    try {
      await apiPost("/api/profile/complete_onboarding", {
        language: currentLang,
        engine: onboardEngine,
        theme_id: activeThemeId,
        surface_mode: activeSurfaceMode,
        tab_unload_mode: tabUnloadMode,
        tab_unload_custom_minutes: tabUnloadCustomMinutes
      });
    } catch (_) {}
    tutorialMandatoryLock = false;
    const obEl = document.getElementById("onboarding-overlay");
    if (obEl) obEl.classList.remove("open");
    const se = document.getElementById("search-engine");
    const ge = document.getElementById("gen-engine-select");
    if (se) { se.value = onboardEngine; if (window.__sgRefreshSelect) window.__sgRefreshSelect(se); }
    if (ge) { ge.value = onboardEngine; if (window.__sgRefreshSelect) window.__sgRefreshSelect(ge); }
    sendNativeIpc({ cmd: "set_overlay", open: anyOverlayActive() });
    syncViewportToActiveTab("activate");
    showToast(L("Welcome to Singularity! Preferences saved", "Bienvenue sur Singularity ! Configuration enregistrée"));
  }

  let lastCrashReportText = "";

  function openCrashReportModal(rep) {
    if (!rep || !rep.text) return;
    const modal = document.getElementById("crash-report-modal");
    const ta = document.getElementById("crash-report-text");
    const badge = document.getElementById("crash-modal-badge");
    const title = document.getElementById("crash-modal-title");
    const sub = document.getElementById("crash-modal-sub");
    const copyBtn = document.getElementById("btn-crash-copy");
    const closeBtn = document.getElementById("btn-crash-close");
    if (!modal || !ta) return;

    lastCrashReportText = String(rep.text);
    ta.value = lastCrashReportText;
    const isRenderer = rep.kind && String(rep.kind).includes("renderer");
    if (badge) badge.textContent = L("Crash Detection", "Détection de crash");
    if (title) {
      title.textContent = isRenderer
        ? L("A tab process crashed", "Un onglet a rencontré un crash")
        : L("Singularity recovered from a crash", "Singularity a récupéré après un crash");
    }
    if (sub) {
      sub.textContent = isRenderer
        ? L("Copy the error report below and share it with us so we can fix it. Your other tabs remain safe.",
            "Copiez le rapport d'erreur ci-dessous pour nous l'envoyer. Vos autres onglets restent intacts.")
        : L("Your open windows, tabs, and video timestamps were automatically restored. Copy the error report below and send it to us.",
            "Vos fenêtres, onglets et positions vidéo ont été restaurés automatiquement. Copiez le rapport d'erreur ci-dessous pour nous l'envoyer.");
    }
    if (copyBtn) copyBtn.textContent = L("Copy Error Report", "Copier l'erreur");
    if (closeBtn) closeBtn.textContent = L("Close", "Fermer");

    modal.classList.add("open");
    document.body.classList.remove("bar-only");
    setBlackHoleSuspended(false);
    if (typeof syncUpdateFloatingBarVisibility === "function") syncUpdateFloatingBarVisibility();
    sendNativeIpc({ cmd: "set_overlay", open: true });
    setTimeout(() => {
      try { ta.focus(); ta.select(); } catch (_) {}
    }, 40);
  }

  function copyCrashReport() {
    const ta = document.getElementById("crash-report-text");
    const text = (ta && ta.value) ? ta.value : lastCrashReportText;
    if (!text) return;
    sendNativeIpc({ cmd: "copy_text", text });
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).catch(() => {});
      } else if (ta) {
        ta.select();
        document.execCommand("copy");
      }
    } catch (_) {}
    const copyBtn = document.getElementById("btn-crash-copy");
    if (copyBtn) {
      copyBtn.textContent = L("✓ Copied!", "✓ Erreur copiée !");
      setTimeout(() => {
        if (copyBtn) copyBtn.textContent = L("Copy Error Report", "Copier l'erreur");
      }, 2200);
    }
    showToast(L("Crash report copied to clipboard", "Rapport d'erreur copié dans le presse-papiers"));
  }

  function closeCrashReportModal() {
    const modal = document.getElementById("crash-report-modal");
    if (modal) modal.classList.remove("open");
    sendNativeIpc({ cmd: "set_overlay", open: anyOverlayActive() });
    syncViewportToActiveTab("activate");
  }

  // Native Chromium per-tab synchronization callback
  window.__singularitySyncWeb = function(msg) {
    if (!msg) return;
    if (msg.picked_local_ext_path && typeof msg.picked_local_ext_path === "string") {
      const inp = document.getElementById("ext-local-input");
      if (inp) inp.value = msg.picked_local_ext_path;
      installExtensionFromLocalUI();
      return;
    }
    if (msg.crash_report && msg.crash_report.kind !== "unclean_shutdown") {
      openCrashReportModal(msg.crash_report);
    }
    if (typeof msg.maximized === "boolean") {
      applyMaximizedState(msg.maximized);
    }
    if (typeof msg.fullscreen === "boolean") {
      document.documentElement.classList.toggle("is-fullscreen", msg.fullscreen);
    }
    if (typeof msg.loading_progress === "number" && window.__sgMotion && window.__sgMotion.setLoadProgress) {
      window.__sgMotion.setLoadProgress(msg.loading_progress);
    }
    if (typeof msg.status_message === "string" && window.__sgMotion && window.__sgMotion.setStatusBubble) {
      window.__sgMotion.setStatusBubble(msg.status_message);
    }
    if (typeof msg.ram_active_count === "number") {
      nativeRamActiveCount = msg.ram_active_count;
      updateRamStatusUI();
    }
    if (msg.power_telemetry && typeof msg.power_telemetry === "object") {
      livePowerTelemetry = msg.power_telemetry;
      if (typeof window.__sgSyncPowerSaverUI === "function") window.__sgSyncPowerSaverUI();
    }
    if (typeof msg.power_saver_mode === "boolean") {
      const changed = powerSaverMode !== msg.power_saver_mode;
      powerSaverMode = msg.power_saver_mode;
      if (typeof window.__sgSyncPowerSaverUI === "function") window.__sgSyncPowerSaverUI();
      if (changed && powerSaverMode && typeof sweepInactiveTabsForRam === "function") {
        sweepInactiveTabsForRam();
      }
      if (changed && msg.power_saver_auto) {
        const pct = livePowerTelemetry && typeof livePowerTelemetry.battery_percent === "number"
          ? ` (${livePowerTelemetry.battery_percent}%)`
          : "";
        showToast(powerSaverMode
          ? L(`Power Saver auto-enabled${pct}`, `Mode Économie d'énergie activé automatiquement${pct}`)
          : L(`Power Saver auto-disabled (AC power)`, `Mode Économie d'énergie désactivé automatiquement (secteur)`));
      }
    }
    if (msg.shortcut) {
      handleBrowserShortcut(msg.shortcut, msg.shortcut_index || 0);
      return;
    }
    if (msg.ctx_action) {
      executeTabContextAction(
        msg.ctx_action,
        msg.ctx_tab_id || null,
        msg.ctx_group_id || null,
        msg.ctx_target_group_id || null,
        msg.ctx_target_window_id || null
      );
      return;
    }
    if (typeof msg.tab_detached === "number") {
      removeDetachedTabFromList(Number(msg.tab_detached));
      return;
    }
    if (msg.adopt_external_tab) {
      if (!bootInitialized) userMutatedTabsBeforeBoot = true;
      const ext = msg.adopt_external_tab;
      const rawUrl = typeof ext.url === "string" ? ext.url.trim() : "";
      const safeUrl = (/^https?:\/\//i.test(rawUrl) || isInternalSettingsUrl(rawUrl)) ? rawUrl : "";
      const id = nextTabId++;
      tabs.push({
        id,
        title: (ext.title && String(ext.title).trim()) || (safeUrl ? deriveTitleFromUrl(safeUrl) : L("New Tab", "Nouvel onglet")),
        url: safeUrl,
        mediaTimeSec: Math.max(0, Math.floor(Number(ext.media_time_sec || 0))),
        scrollY: Math.max(0, Math.floor(Number(ext.scroll_y || 0))),
        groupId: null,
        faviconUrl: (ext.favicon_url && /^https?:\/\//i.test(ext.favicon_url)) ? ext.favicon_url : "",
        lastActiveAt: Date.now(),
        unloaded: false,
        pinned: false,
        isPrivate: !!privateMode,
        drmEngine: !!ext.drm_engine,
        drmService: (typeof ext.drm_service === "string" && ext.drm_service.trim()) ? ext.drm_service.trim() : null
      });
      normalizeTabGroupContiguity();
      activeTabId = id;
      syncViewportToActiveTab("activate");
      if (!safeUrl) focusSearchForNewTab();
      showToast(L("Tab moved to this window", "Onglet déplacé dans cette fenêtre"));
      return;
    }
    if (msg.ext_ctx_action && msg.ext_ctx_id) {
      executeExtensionContextAction(msg.ext_ctx_action, msg.ext_ctx_id);
      return;
    }
    if (msg.ext_popup_fallback) {
      const extObj = installedExtensions.find(e => e.id === msg.ext_popup_fallback);
      showToast(extObj
        ? L(`${extObj.name} runs in the background (no dedicated popup menu)`, `${extObj.name} fonctionne en arrière-plan (sans menu popup dédié)`)
        : L("This extension runs in the background — opening manager", "Cette extension fonctionne en arrière-plan — ouverture du gestionnaire"));
      openSheet("extensions");
      return;
    }
    // Silent background token encryption sync (never interrupts browsing with a noisy pop-up)
    if (msg.tokens_synced && msg.tokens_synced > 0) {
      refreshHeaderState();
      if (document.getElementById("pane-tokens")?.style.display === "flex") loadTokensPanel();
    }
    if (msg.tokens_purged) {
      refreshHeaderState();
      loadTokensPanel();
      showToast(L("Session removed from .singularity store", "Session supprimée du coffre .singularity"));
    }
    if (msg.browsing_cleared) {
      refreshHeaderState();
      if (msg.mode === "trackers_only") {
        const tr = Number(msg.trackers_removed || 0);
        const ad = Number(msg.ads_removed || 0);
        const mal = Number(msg.malicious_removed || 0);
        const total = tr + ad + mal;
        showToast(total > 0
          ? L(
              `${total} unwanted cookie(s) purged (${tr} tracker, ${ad} ad, ${mal} malicious) — sessions kept`,
              `${total} cookie(s) nuisible(s) supprimé(s) (${tr} traqueur, ${ad} pub, ${mal} malveillant) — sessions intactes`
            )
          : L(
              "No trackers, ad cookies, or malicious cookies found — all sessions intact",
              "Aucun tracker, cookie pub ou malveillant détecté — toutes vos sessions sont intactes"
            ));
      } else {
        showToast(L("Full reset completed", "Réinitialisation complète effectuée"));
      }
    }
    if (msg.popover_action && typeof window.__sgHandlePopoverAction === "function") {
      window.__sgHandlePopoverAction(msg.popover_action.action, msg.popover_action.payload || {});
      return;
    }
    if (msg.open_downloads_page) {
      if (window.__v3 && window.__v3.openInternalPage) window.__v3.openInternalPage("downloads");
      return;
    }
    if (msg.toast_action) {
      const tk = String(msg.toast_action.kind || "");
      const ta = String(msg.toast_action.arg || "");
      if (tk === "reveal_download" && ta) {
        sendNativeIpc({ cmd: "reveal_download", path: ta });
      } else if (tk === "open_downloads") {
        if (window.__v3 && window.__v3.openInternalPage) window.__v3.openInternalPage("downloads");
      } else if (tk === "open_settings") {
        openSheet(ta || "general");
      } else if (tk === "custom_cb" && typeof toastClickActionCb === "function") {
        const cb = toastClickActionCb;
        toastClickActionCb = null;
        try { cb(); } catch (_) {}
      }
      return;
    }
    if (typeof msg.media_focus_tab === "number" && msg.media_focus_tab > 0) {
      activateTab(Number(msg.media_focus_tab));
      return;
    }
    if (typeof msg.media_close_tab === "number" && msg.media_close_tab > 0) {
      closeTab(Number(msg.media_close_tab));
      return;
    }
    if (msg.download_dir_picked || typeof msg.effective_download_dir === "string") {
      const dirVal = String(msg.effective_download_dir || msg.download_dir || "");
      const el = document.getElementById("gen-download-dir-val");
      if (el && dirVal) el.textContent = dirVal;
      if (msg.download_dir_picked && dirVal) {
        showToast(L(`Download folder updated: ${dirVal}`, `Dossier de téléchargement mis à jour : ${dirVal}`));
      }
      if (msg.download_dir_picked) return;
    }
    if (msg.downloads_changed || msg.download_update) {
      if (typeof window.__sgOnDownloadUpdate === "function") {
        window.__sgOnDownloadUpdate(msg.download_update || null);
      }
      if (IS_POPOVER_MODE) return;
    }
    if (msg.extensions_changed || msg.cws_extension_event) {
      if (typeof window.__sgOnExtensionsChanged === "function") {
        window.__sgOnExtensionsChanged();
      }
      if (!IS_POPOVER_MODE) {
        loadExtensionsPanel();
        if (typeof msg.cws_toast === "string" && msg.cws_toast.trim()) {
          showToast(msg.cws_toast.trim());
        }
      }
      if (IS_POPOVER_MODE) return;
    } else if (!IS_POPOVER_MODE && typeof msg.cws_toast === "string" && msg.cws_toast.trim()) {
      showToast(msg.cws_toast.trim());
    }
    if (msg.adblock_tab_stats) {
      if (typeof window.__sgOnAdblockTabStats === "function") {
        window.__sgOnAdblockTabStats(msg.adblock_tab_stats);
      }
      if (IS_POPOVER_MODE) return;
    }
    if (msg.password_save_prompt) {
      if (typeof window.__sgOnPasswordSavePrompt === "function") {
        window.__sgOnPasswordSavePrompt(msg.password_save_prompt);
      }
      return;
    }
    if (msg.permission_prompt) {
      if (typeof window.__sgOnPermissionPrompt === "function") {
        window.__sgOnPermissionPrompt(msg.permission_prompt);
      }
      return;
    }
    if (msg.external_protocol_prompt) {
      if (typeof window.__sgOnExternalProtocolPrompt === "function") {
        window.__sgOnExternalProtocolPrompt(msg.external_protocol_prompt);
      }
      return;
    }
    if (msg.open_page_context_menu) {
      if (!IS_POPOVER_MODE && typeof window.__sgOpenPageContextMenu === "function") {
        window.__sgOpenPageContextMenu(msg.open_page_context_menu);
      }
      return;
    }
    if (msg.open_tab_context_menu) {
      if (!IS_POPOVER_MODE && typeof window.__sgOpenTabContextMenu === "function") {
        window.__sgOpenTabContextMenu(msg.open_tab_context_menu);
      }
      return;
    }
    if (msg.open_ext_context_menu) {
      if (!IS_POPOVER_MODE && typeof window.__sgOpenExtContextMenu === "function") {
        window.__sgOpenExtContextMenu(msg.open_ext_context_menu);
      }
      return;
    }
    if (IS_POPOVER_MODE) return;

    if (msg.prism_download_handoff) {
      const fn = String(msg.prism_download_handoff.filename || "").trim() || L("file", "fichier");
      showToast(
        L(`Optimized download sent to Prism: ${fn}`, `Téléchargement optimisé envoyé à Prism : ${fn}`),
        () => { apiPost("/api/downloads/prism/open", {}).catch(() => {}); },
        4500
      );
      return;
    }
    if (msg.download_started && msg.download_started.filename) {
      const fn = String(msg.download_started.filename);
      showToast(L(`Downloading ${fn}...`, `Téléchargement de ${fn}...`), null, 3400);
      return;
    }
    if (msg.download_completed && msg.download_completed.filename) {
      const fn = String(msg.download_completed.filename);
      const dlPath = String(msg.download_completed.path || "");
      if (msg.download_completed.success) {
        showToast(
          L(`Downloaded ${fn} — click to open folder`, `${fn} téléchargé — cliquer pour ouvrir le dossier`),
          dlPath ? () => sendNativeIpc({ cmd: "reveal_download", path: dlPath }) : null,
          { durationMs: 6500, actionKind: dlPath ? "reveal_download" : "open_downloads", actionArg: dlPath }
        );
      } else {
        showToast(L(`Download failed: ${fn}`, `Échec du téléchargement : ${fn}`), null, 4500);
      }
      return;
    }
    if (msg.new_tab_url && (/^https?:\/\//i.test(msg.new_tab_url) || /^file:\/\/\//i.test(msg.new_tab_url))) {
      if (msg.new_tab_background) {
        openBackgroundLazyTab(msg.new_tab_url, msg.new_tab_title || "");
      } else {
        createNewTab(msg.new_tab_url, msg.new_tab_title || "");
      }
      return;
    }
    if (msg.open_local_image && typeof msg.open_local_image.id === "string" && /^[0-9a-f]{32}$/.test(msg.open_local_image.id)) {
      const info = msg.open_local_image;
      const targetTabId = typeof info.target_tab_id === "number" && info.target_tab_id > 0
        ? info.target_tab_id
        : null;
      const targetExists = !!(targetTabId && tabs.some(t => t.id === targetTabId));
      openLocalImageInTab(
        targetExists ? targetTabId : null,
        {
          id: info.id,
          src: "/api/local_media?id=" + info.id,
          isObjectUrl: false,
          serverMediaId: info.id,
          name: String(info.name || L("Image", "Image")),
          mime: String(info.mime || ""),
          size: Number(info.size) || 0
        },
        { mode: targetExists ? "specific_tab" : "new_tab" }
      );
      return;
    }
    if (typeof msg.open_local_image_error === "string" && msg.open_local_image_error) {
      showToast(L("Image blocked: ", "Image bloquée : ") + msg.open_local_image_error, null, 4200);
      return;
    }

    if (msg.find_result && typeof msg.find_result === "object") {
      if (!msg.tab_id || msg.tab_id === activeTabId) {
        if (window.__v3 && typeof window.__v3.onFindResult === "function") {
          window.__v3.onFindResult(
            msg.find_result.count,
            msg.find_result.active_match_ordinal,
            msg.find_result.final_update
          );
        }
      }
      return;
    }

    if (typeof msg.zoom_pct === "number") {
      const targetTab = (msg.tab_id
        ? tabs.find(t => t.id === msg.tab_id)
        : tabs.find(t => t.id === activeTabId));
      if (targetTab) targetTab.zoomPct = msg.zoom_pct;
      if (!msg.tab_id || msg.tab_id === activeTabId) {
        currentZoomPct = msg.zoom_pct;
        if (typeof window.__sgPatchMainMenuZoom === "function") {
          window.__sgPatchMainMenuZoom(msg.zoom_pct);
        }
        if (typeof window.__sgSyncOmnibarZoomPill === "function") {
          window.__sgSyncOmnibarZoomPill(msg.zoom_pct);
        }
      }
      if (!msg.zoom_silent) {
        showToast(L(`Zoom ${msg.zoom_pct}%`, `Zoom ${msg.zoom_pct} %`), null, 1100);
      }
      return;
    }

    if (typeof msg.audio_muted === "boolean") {
      const targetTabId = (typeof msg.tab_id === "number" && msg.tab_id > 0) ? msg.tab_id : activeTabId;
      const targetTab = tabs.find(t => t.id === targetTabId);
      if (targetTab) {
        targetTab.audioMuted = msg.audio_muted;
        updateSingleTabPill(targetTab);
      }
      if (targetTabId === activeTabId) {
        activeMuted = msg.audio_muted;
        syncActiveMuteVisualState(targetTab);
      }
      if (!msg.url && !msg.title && !msg.nav_to_home && !msg.nav_restore_web && typeof msg.audible !== "boolean" && typeof msg.is_loading !== "boolean") return;
    }

    if (typeof msg.audible === "boolean") {
      const targetTabId = (typeof msg.tab_id === "number" && msg.tab_id > 0) ? msg.tab_id : activeTabId;
      const targetTab = tabs.find(t => t.id === targetTabId);
      if (targetTab && (!!targetTab.audible !== msg.audible || (msg.audible && targetTab.frozen))) {
        targetTab.audible = !!msg.audible;
        if (targetTab.audible) targetTab.frozen = false;
        updateSingleTabPill(targetTab);
      }
      if (!msg.url && !msg.title && !msg.nav_to_home && !msg.nav_restore_web && typeof msg.is_loading !== "boolean" && typeof msg.unloaded !== "boolean" && typeof msg.frozen !== "boolean") return;
    }

    if (typeof msg.frozen === "boolean") {
      const targetTabId = (typeof msg.tab_id === "number" && msg.tab_id > 0) ? msg.tab_id : activeTabId;
      const targetTab = tabs.find(t => t.id === targetTabId);
      if (targetTab && !!targetTab.frozen !== msg.frozen) {
        targetTab.frozen = !!msg.frozen;
        targetTab.frozenAt = targetTab.frozen ? (targetTab.frozenAt || Date.now()) : 0;
        updateSingleTabPill(targetTab);
        updateRamStatusUI();
      }
      if (!msg.url && !msg.title && !msg.nav_to_home && !msg.nav_restore_web && typeof msg.is_loading !== "boolean" && typeof msg.unloaded !== "boolean") return;
    }

    if (msg.drm_fallback === true) {
      showToast(
        L(
          "Windows WebView2 DRM Runtime is not installed — using Chromium CEF Widevine instead",
          "Le runtime WebView2 DRM Windows n'est pas installé — cet onglet utilise Chromium CEF Widevine"
        ),
        null,
        5600
      );
    }

    const targetTab = typeof msg.tab_id === "number"
      ? tabs.find(t => t.id === msg.tab_id)
      : getActiveTab();
    if (!targetTab) return;

    let drmMetaUpdated = false;
    if (typeof msg.drm_engine === "boolean") {
      targetTab.drmEngine = msg.drm_engine;
      if (!msg.drm_engine && msg.drm_service === undefined) {
        targetTab.drmService = null;
      }
      drmMetaUpdated = true;
    } else if (msg.drm_fallback === true) {
      targetTab.drmEngine = false;
      drmMetaUpdated = true;
    }
    if (msg.drm_service !== undefined) {
      targetTab.drmService = (typeof msg.drm_service === "string" && msg.drm_service.trim())
        ? msg.drm_service.trim()
        : null;
      drmMetaUpdated = true;
    }

    if (typeof msg.can_go_back === "boolean") {
      targetTab.canGoBack = msg.can_go_back;
    }
    if (typeof msg.can_go_forward === "boolean") {
      targetTab.canGoForward = msg.can_go_forward;
    }
    let loadingStateChanged = false;
    if (typeof msg.is_loading === "boolean") {
      const nextLoading = !!msg.is_loading;
      if (!!targetTab.isLoading !== nextLoading) {
        targetTab.isLoading = nextLoading;
        loadingStateChanged = true;
      }
    }
    if (targetTab.id === activeTabId && (typeof msg.can_go_back === "boolean" || typeof msg.can_go_forward === "boolean" || typeof msg.is_loading === "boolean")) {
      updateNavArrowsState(targetTab.canGoBack, targetTab.canGoForward);
      syncReloadStopButton(targetTab);
      if (msg.is_loading === false && window.__sgMotion && typeof window.__sgMotion.setLoadProgress === "function") {
        window.__sgMotion.setLoadProgress(0);
      }
    }
    if (loadingStateChanged) {
      updateSingleTabPill(targetTab);
    }

    if (msg.nav_to_home) {
      releaseLocalImageForTab(targetTab);
      if (typeof window.__sgCleanupTabTelemetry === "function") window.__sgCleanupTabTelemetry(targetTab.id);
      targetTab.url = "";
      targetTab.title = L("New Tab", "Nouvel onglet");
      targetTab.mediaTimeSec = 0;
      targetTab.scrollY = 0;
      targetTab.faviconUrl = "";
      targetTab.unloaded = false;
      targetTab.drmEngine = false;
      targetTab.drmService = null;
      targetTab.zoomPct = 100;
      targetTab.isLoading = false;
      targetTab.audible = false;
      if (targetTab.id === activeTabId) {
        currentZoomPct = 100;
        document.getElementById("image-viewer-stage")?.classList.remove("open");
        imageViewerState.activeId = "";
        document.getElementById("settings-modal")?.classList.remove("open");
        if (window.__v3 && window.__v3.clearSyncRecoveryDom) window.__v3.clearSyncRecoveryDom();
        stopVaultTotpTicker();
        document.body.classList.remove("bar-only");
        const ntpViewEl = document.getElementById("ntp-view");
        if (ntpViewEl) ntpViewEl.style.display = "flex";
        const webViewEl = document.getElementById("web-view");
        if (webViewEl) webViewEl.style.display = "none";
        const omniHomeEl = document.getElementById("omnibar-input");
        if (omniHomeEl) omniHomeEl.value = "";
        setBlackHoleSuspended(false);
        if (typeof syncUpdateFloatingBarVisibility === "function") syncUpdateFloatingBarVisibility();
        if (window.__v3 && window.__v3.syncChromeInsets) window.__v3.syncChromeInsets();
        renderTabs(true);
        updateBookmarkStarState();
        updateDrmBadge(targetTab);
        updateNavArrowsState(targetTab.canGoBack, targetTab.canGoForward);
        syncReloadStopButton(targetTab);
        if (typeof window.__sgSyncOmnibarRightIndicators === "function") window.__sgSyncOmnibarRightIndicators();
      } else {
        updateSingleTabPill(targetTab);
      }
      persistOpenTabsIfEnabled(true);
      return;
    }

    if (msg.nav_restore_web && msg.url && /^https?:\/\//i.test(msg.url)) {
      releaseLocalImageForTab(targetTab);
      targetTab.url = msg.url;
      targetTab.title = deriveTitleFromUrl(msg.url);
      targetTab.titleUrl = canonicalTabUrlKey(msg.url);
      targetTab.unloaded = false;
      if (targetTab.id === activeTabId) {
        const tutorialOpen = anyModalOpen();
        document.getElementById("image-viewer-stage")?.classList.remove("open");
        imageViewerState.activeId = "";
        document.getElementById("settings-modal")?.classList.remove("open");
        if (window.__v3 && window.__v3.clearSyncRecoveryDom) window.__v3.clearSyncRecoveryDom();
        stopVaultTotpTicker();
        const ntpRestoreEl = document.getElementById("ntp-view");
        if (ntpRestoreEl) ntpRestoreEl.style.display = "none";
        document.body.classList.toggle("bar-only", !tutorialOpen);
        setBlackHoleSuspended(!tutorialOpen);
        if (typeof syncUpdateFloatingBarVisibility === "function") syncUpdateFloatingBarVisibility();
        if (window.__v3 && window.__v3.syncChromeInsets) window.__v3.syncChromeInsets();
        const omni = document.getElementById("omnibar-input");
        if (omni && !isOmnibarActivelyEditing(omni)) omni.value = msg.url;
        renderTabs(true);
        updateBookmarkStarState();
        updateDrmBadge(targetTab);
        updateNavArrowsState(targetTab.canGoBack, targetTab.canGoForward);
        syncReloadStopButton(targetTab);
        if (typeof window.__sgSyncOmnibarRightIndicators === "function") window.__sgSyncOmnibarRightIndicators();
      } else {
        updateSingleTabPill(targetTab);
      }
      persistOpenTabsIfEnabled(true);
      return;
    }

    let pillDirty = false;
    let persistDirty = false;
    if (typeof msg.unloaded === "boolean" && targetTab.unloaded !== msg.unloaded) {
      targetTab.unloaded = msg.unloaded;
      if (msg.unloaded) {
        targetTab.isLoading = false;
        targetTab.audible = false;
        if (targetTab.url && isPlaceholderTabTitle(targetTab.url, targetTab.title)) {
          const cached = lookupRememberedTabTitle(targetTab.url);
          if (cached) {
            targetTab.title = cached;
            targetTab.titleUrl = canonicalTabUrlKey(targetTab.url);
            persistDirty = true;
          }
        }
      }
      pillDirty = true;
    }
    if (msg.favicon_url && /^https?:\/\//i.test(msg.favicon_url) && targetTab.url) {
      if (targetTab.faviconUrl !== msg.favicon_url) {
        targetTab.faviconUrl = msg.favicon_url;
        pillDirty = true;
        persistDirty = true;
      }
    }
    if (msg.url && (/^https?:\/\//i.test(msg.url) || /^file:\/\/\//i.test(msg.url)) && targetTab.url) {
      let urlChanged = false;
      if (targetTab.url !== msg.url) {
        urlChanged = true;
        let hostChanged = false;
        let originChanged = false;
        try {
          const prevParsed = new URL(targetTab.url);
          const nextParsed = new URL(msg.url);
          hostChanged = prevParsed.hostname !== nextParsed.hostname;
          originChanged = prevParsed.origin !== nextParsed.origin;
        } catch (_) {}
        const prevCanon = canonicalTabUrlKey(targetTab.url);
        const nextCanon = canonicalTabUrlKey(msg.url);
        if (prevCanon !== nextCanon) {
          targetTab.mediaTimeSec = 0;
          targetTab.scrollY = 0;
          const cachedForNext = lookupRememberedTabTitle(msg.url);
          if (cachedForNext && targetTab.title !== cachedForNext) {
            targetTab.title = cachedForNext;
            targetTab.titleUrl = nextCanon;
            pillDirty = true;
          }
        }
        if (hostChanged) {
          targetTab.faviconUrl = "";
          pillDirty = true;
        }
        if (originChanged && typeof window.__sgClearTabSecurityInfo === "function") {
          window.__sgClearTabSecurityInfo(targetTab.id);
        }
        targetTab.url = msg.url;
        persistDirty = true;
      }
      if (targetTab.id === activeTabId) {
        const omni = document.getElementById("omnibar-input");
        if (!isOmnibarActivelyEditing(omni)) omni.value = msg.url;
        updateBookmarkStarState();
        updateDrmBadge(targetTab);
        if (urlChanged && typeof window.__sgSyncOmnibarRightIndicators === "function") {
          window.__sgSyncOmnibarRightIndicators();
        }
      }
    } else if (drmMetaUpdated && targetTab.id === activeTabId) {
      updateDrmBadge(targetTab);
    }
    if (msg.security_info && typeof msg.security_info === "object") {
      if (typeof window.__sgSetTabSecurityInfo === "function") {
        window.__sgSetTabSecurityInfo(targetTab.id, msg.security_info, targetTab.url || "");
      }
      if (targetTab.id === activeTabId && typeof window.__sgUpdateSiteSecurityIndicator === "function") {
        window.__sgUpdateSiteSecurityIndicator(targetTab);
      }
    }
    if (typeof msg.media_time_sec === "number" && msg.media_time_sec >= 0) {
      const sec = Math.floor(msg.media_time_sec);
      if (sec >= 1) {
        if (targetTab.mediaTimeSec !== sec) {
          targetTab.mediaTimeSec = sec;
          persistDirty = true;
        }
      } else if (sec === 0 && msg.scroll_y !== undefined && targetTab.mediaTimeSec !== 0) {
        targetTab.mediaTimeSec = 0;
        persistDirty = true;
      }
    }
    if (typeof msg.scroll_y === "number" && msg.scroll_y > 0) {
      const sy = Math.floor(msg.scroll_y);
      if (targetTab.scrollY !== sy) {
        targetTab.scrollY = sy;
        persistDirty = true;
      }
    }
    if (msg.title && msg.title.trim() && targetTab.url) {
      const cleanTitle = msg.title.trim();
      const urlKey = canonicalTabUrlKey(targetTab.url);
      const incomingPlaceholder = isPlaceholderTabTitle(targetTab.url, cleanTitle);
      if (incomingPlaceholder) {
        const hasRealCurrent = !!targetTab.title
          && !isPlaceholderTabTitle(targetTab.url, targetTab.title)
          && (!targetTab.titleUrl || targetTab.titleUrl === urlKey);
        if (!hasRealCurrent) {
          const cached = lookupRememberedTabTitle(targetTab.url);
          const nextTitle = cached || cleanTitle;
          if (targetTab.title !== nextTitle) {
            targetTab.title = nextTitle;
            targetTab.titleUrl = urlKey;
            pillDirty = true;
            if (cached) persistDirty = true;
          }
        }
      } else {
        rememberTabTitle(targetTab.url, cleanTitle);
        targetTab.titleUrl = urlKey;
        if (targetTab.title !== cleanTitle) {
          targetTab.title = cleanTitle;
          pillDirty = true;
          persistDirty = true;
        }
      }
    }
    if (persistDirty) {
      persistOpenTabsIfEnabled(true);
    }
    if (pillDirty) {
      // O(1) single-pill DOM sync instead of re-rendering the entire tab strip
      updateSingleTabPill(targetTab);
    }
  };
  window.__singularitySync = window.__singularitySyncWeb;

  function toggleNativeFullscreen() {
    if (hasNativeIpc()) {
      sendNativeIpc({ cmd: "toggle_fullscreen" });
    } else if (document.fullscreenElement) {
      document.exitFullscreen && document.exitFullscreen().catch(() => {});
    } else if (document.documentElement && document.documentElement.requestFullscreen) {
      document.documentElement.requestFullscreen().catch(() => {});
    }
  }

  if (!IS_POPOVER_MODE) {
  window.addEventListener("keydown", (e) => {
    if (tutorialMandatoryLock && anyModalOpen()) {
      const kLock = String(e.key || "").toLowerCase();
      if (
        e.key === "Escape"
        || e.key === "F2"
        || e.key === "F4"
        || e.key === "F9"
        || ((e.ctrlKey || e.metaKey) && !e.altKey && (kLock === "k" || kLock === "a" || kLock === "f" || kLock === "j"))
      ) {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
      }
      return;
    }
    if (typeof document.querySelector === "function" && document.querySelector(".sg-kb-btn.capturing")) {
      return;
    }
    const ctrl = (e.ctrlKey || e.metaKey) && !e.altKey;
    const alt = e.altKey && !e.ctrlKey && !e.metaKey;
    const k = String(e.key || "").toLowerCase();
    const code = String(e.code || "");

    // Yield to user-remapped or explicitly unbound keybinds in the live keymap table.
    if (typeof window.__sgHasUserKeybindOverride === "function" && window.__sgHasUserKeybindOverride(e)) {
      return;
    }

    if (!e.ctrlKey && !e.altKey && !e.metaKey && !e.shiftKey && (code === "F11" || e.key === "F11")) {
      e.preventDefault();
      handleBrowserShortcut("toggle_fullscreen", 0);
    } else if ((!e.ctrlKey && !e.altKey && !e.metaKey && !e.shiftKey && (code === "F12" || e.key === "F12")) || (ctrl && e.shiftKey && (k === "i" || code === "KeyI"))) {
      e.preventDefault();
      handleBrowserShortcut("devtools_toggle", 0);
    } else if (ctrl && e.shiftKey && (k === "c" || code === "KeyC")) {
      e.preventDefault();
      handleBrowserShortcut("devtools_inspect", 0);
    } else if (ctrl && e.shiftKey && (k === "t" || code === "KeyT")) {
      e.preventDefault();
      handleBrowserShortcut("reopen_closed_tab", 0);
    } else if (ctrl && !e.shiftKey && (k === "t" || code === "KeyT")) {
      e.preventDefault();
      handleBrowserShortcut("new_tab", 0);
    } else if (ctrl && !e.shiftKey && (k === "n" || code === "KeyN")) {
      e.preventDefault();
      handleBrowserShortcut("new_window", 0);
    } else if (ctrl && !e.shiftKey && (k === "w" || code === "F4")) {
      e.preventDefault();
      handleBrowserShortcut("close_active_tab", 0);
    } else if (ctrl && e.shiftKey && (k === "tab" || code === "Tab")) {
      e.preventDefault();
      handleBrowserShortcut("prev_tab", 0);
    } else if (ctrl && !e.shiftKey && (k === "tab" || code === "Tab" || code === "PageDown")) {
      e.preventDefault();
      handleBrowserShortcut("next_tab", 0);
    } else if (ctrl && !e.shiftKey && code === "PageUp") {
      e.preventDefault();
      handleBrowserShortcut("prev_tab", 0);
    } else if ((ctrl && !e.shiftKey && (k === "l" || code === "KeyL")) || (alt && !e.shiftKey && (k === "d" || code === "KeyD")) || (!e.ctrlKey && !e.altKey && !e.metaKey && !e.shiftKey && code === "F6")) {
      e.preventDefault();
      handleBrowserShortcut("focus_omnibar", 0);
    } else if ((ctrl && e.shiftKey && (k === "r" || code === "KeyR")) || (ctrl && !e.shiftKey && (code === "F5" || e.key === "F5"))) {
      e.preventDefault();
      handleBrowserShortcut("hard_reload_tab", 0);
    } else if ((ctrl && !e.shiftKey && (k === "r" || code === "KeyR")) || (!e.ctrlKey && !e.altKey && !e.metaKey && !e.shiftKey && (code === "F5" || e.key === "F5"))) {
      e.preventDefault();
      handleBrowserShortcut("reload_tab", 0);
    } else if (ctrl && !e.shiftKey && (k === "p" || code === "KeyP")) {
      e.preventDefault();
      handleBrowserShortcut("print_page", 0);
    } else if (ctrl && !e.shiftKey && (k === "u" || code === "KeyU")) {
      e.preventDefault();
      handleBrowserShortcut("view_source", 0);
    } else if (ctrl && !e.shiftKey && (k === "s" || code === "KeyS")) {
      e.preventDefault();
      handleBrowserShortcut("save_page", 0);
    } else if (ctrl && e.shiftKey && (k === "delete" || code === "Delete")) {
      e.preventDefault();
      handleBrowserShortcut("open_clear_data", 0);
    } else if (ctrl && !e.shiftKey && (k === "d" || code === "KeyD")) {
      e.preventDefault();
      handleBrowserShortcut("toggle_bookmark", 0);
    } else if (ctrl && e.shiftKey && (k === "b" || code === "KeyB")) {
      e.preventDefault();
      handleBrowserShortcut("toggle_bookmarks_bar", 0);
    } else if (ctrl && e.shiftKey && (k === "o" || code === "KeyO")) {
      e.preventDefault();
      handleBrowserShortcut("open_bookmarks_manager", 0);
    } else if (ctrl && !e.shiftKey && (k === "h" || code === "KeyH")) {
      e.preventDefault();
      handleBrowserShortcut("open_history", 0);
    } else if (ctrl && !e.shiftKey && k === ",") {
      e.preventDefault();
      handleBrowserShortcut("open_settings", 0);
    } else if (ctrl && e.shiftKey && (k === "n" || code === "KeyN")) {
      e.preventDefault();
      handleBrowserShortcut("open_private_window", 0);
    } else if (ctrl && (k === "+" || code === "NumpadAdd" || (!e.shiftKey && (k === "=" || code === "Equal")))) {
      e.preventDefault();
      sendNativeIpc({ cmd: "web_zoom", action: "zoom_in" });
    } else if (ctrl && !e.shiftKey && (k === "-" || code === "Minus" || code === "NumpadSubtract")) {
      e.preventDefault();
      sendNativeIpc({ cmd: "web_zoom", action: "zoom_out" });
    } else if (ctrl && !e.shiftKey && (k === "0" || code === "Digit0" || code === "Numpad0")) {
      e.preventDefault();
      sendNativeIpc({ cmd: "web_zoom", action: "zoom_reset" });
    } else if (ctrl && !e.shiftKey && /^[1-9]$/.test(k)) {
      e.preventDefault();
      handleBrowserShortcut("jump_tab", parseInt(k, 10));
    } else if (ctrl && !e.shiftKey && /^Digit[1-9]$/.test(code)) {
      e.preventDefault();
      handleBrowserShortcut("jump_tab", parseInt(code.slice(5), 10));
    } else if ((alt && !e.shiftKey && e.key === "ArrowLeft") || e.key === "BrowserBack" || code === "BrowserBack") {
      e.preventDefault();
      handleBrowserShortcut("web_back", 0);
    } else if ((alt && !e.shiftKey && e.key === "ArrowRight") || e.key === "BrowserForward" || code === "BrowserForward") {
      e.preventDefault();
      handleBrowserShortcut("web_forward", 0);
    } else if (
      !e.ctrlKey && !e.altKey && !e.metaKey && !e.shiftKey && !e.repeat
      && (code === "Space" || e.key === " ")
      && document.body.classList.contains("bar-only")
      && !anyOverlayActive()
      && hasNativeIpc()
    ) {
      const ae = document.activeElement;
      const tag = ae && ae.tagName ? ae.tagName.toUpperCase() : "";
      const isEditing = !!(ae && (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || tag === "BUTTON" || ae.isContentEditable));
      if (!isEditing) {
        e.preventDefault();
        sendNativeIpc({ cmd: "focus_active_web", toggle_media_play: true });
      }
    } else if (e.key === "Escape") {
      if (typeof document.querySelector === "function") {
        if (document.querySelector(".sg-kb-btn.capturing")) {
          return;
        }
        if (document.querySelector(".sg-select-menu.open") && typeof window.__sgCloseCustomSelectMenus === "function") {
          e.preventDefault();
          e.stopImmediatePropagation();
          e.stopPropagation();
          window.__sgCloseCustomSelectMenus();
          return;
        }
        if (document.querySelector(".sg-split-btn-menu.open")) {
          return;
        }
      }
      const ctxMenu = document.getElementById("tab-context-menu");
      if (ctxMenu && ctxMenu.classList.contains("open")) {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        closeHtmlTabContextMenu();
        return;
      }
      const grpBar = document.getElementById("group-editor-bar");
      if (grpBar && grpBar.classList.contains("open")) {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        closeGroupEditor();
        persistOpenTabsIfEnabled(false);
        return;
      }
      const crashModal = document.getElementById("crash-report-modal");
      if (crashModal && crashModal.classList.contains("open")) {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        closeCrashReportModal();
        return;
      }
      const clearDataModal = document.getElementById("clear-data-modal");
      if (clearDataModal && clearDataModal.classList.contains("open")) {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        closeClearDataModal();
        return;
      }
      const onboardOverlay = document.getElementById("onboarding-overlay");
      if (onboardOverlay && onboardOverlay.classList.contains("open")) {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        if (!tutorialMandatoryLock) {
          onboardOverlay.classList.remove("open");
          if (typeof window !== "undefined" && window.__v3 && typeof window.__v3.syncOverlayState === "function") {
            window.__v3.syncOverlayState(false);
          } else if (typeof sendNativeIpc === "function") {
            sendNativeIpc({ cmd: "set_overlay", open: anyOverlayActive() });
          }
          if (typeof syncViewportToActiveTab === "function") {
            syncViewportToActiveTab("activate");
          }
        }
        return;
      }
      const internalModal = document.getElementById("v3-internal-frame-modal");
      if (internalModal && internalModal.classList.contains("open")) {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        if (window.__v3 && window.__v3.closeInternalPage) window.__v3.closeInternalPage();
        return;
      }
      const aeForOmni = document.activeElement;
      const aeOmniId = aeForOmni && aeForOmni.id ? aeForOmni.id : "";
      if (aeOmniId === "omnibar-input" || aeOmniId === "ntp-search-input") {
        const ddEl = document.getElementById(aeOmniId === "omnibar-input" ? "omnibox-dropdown" : "ntp-omnibox-dropdown");
        const hasInlineSel = typeof aeForOmni.selectionStart === "number"
          && typeof aeForOmni.selectionEnd === "number"
          && aeForOmni.selectionEnd > aeForOmni.selectionStart;
        if ((ddEl && ddEl.classList.contains("open")) || hasInlineSel) {
          // Yield to attachAutocompleteInput's capture listener on the input so it restores
          // lastTyped, aborts in-flight remote_suggest fetches, and bumps remoteSeq.
          return;
        }
      }
      const v3PopupIds = ["omnibox-dropdown", "ntp-omnibox-dropdown", "command-palette-modal", "tab-search-modal", "v3-popover-panel"];
      if (v3PopupIds.some((id) => document.getElementById(id)?.classList.contains("open"))) {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        if (window.__v3 && window.__v3.closeAllV3Popups) window.__v3.closeAllV3Popups(false);
        return;
      }
      const findBar = document.getElementById("find-in-page-bar");
      if (findBar && findBar.classList.contains("open")) {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        if (window.__v3 && window.__v3.closeFindBar) window.__v3.closeFindBar(false);
        return;
      }
      const bmEditPanel = document.getElementById("bm-edit-panel");
      if (bmEditPanel && bmEditPanel.style && bmEditPanel.style.display && bmEditPanel.style.display !== "none") {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        if (typeof bmMgrCloseEditPanel === "function") bmMgrCloseEditPanel();
        else bmEditPanel.style.display = "none";
        return;
      }
      const bmNewFolderBar = document.getElementById("bm-new-folder-bar");
      if (bmNewFolderBar && bmNewFolderBar.style && bmNewFolderBar.style.display && bmNewFolderBar.style.display !== "none") {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        bmNewFolderBar.style.display = "none";
        return;
      }
      const ae = document.activeElement;
      const tag = ae && ae.tagName ? ae.tagName.toUpperCase() : "";
      if (ae && (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || ae.isContentEditable)) {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        if (typeof ae.blur === "function") ae.blur();
        return;
      }
      const toastEl = document.getElementById("toast");
      if (toastEl && toastEl.classList && toastEl.classList.contains("show")) {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        if (typeof dismissToast === "function") dismissToast();
        else toastEl.classList.remove("show", "clickable", "hiding");
        return;
      }
      const sidebarEl = document.getElementById("v3-sidebar");
      if (sidebarEl && sidebarEl.classList && sidebarEl.classList.contains("open")) {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        if (typeof window !== "undefined" && window.__v3 && typeof window.__v3.setSidebarOpen === "function") {
          window.__v3.setSidebarOpen(false);
        } else {
          sidebarEl.classList.remove("open");
        }
        return;
      }
      if (closeSheet()) {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        return;
      }
    }
  }, true);

  // Mouse side buttons (XButton1 = Back / button 3, XButton2 = Forward / button 4) over top bar & New Tab
  window.addEventListener("mousedown", (e) => {
    if (!e || e.isTrusted === false) return;
    if (e.button === 3) {
      e.preventDefault();
      e.stopPropagation();
      historyBack();
    } else if (e.button === 4) {
      e.preventDefault();
      e.stopPropagation();
      historyForward();
    }
  }, true);
  window.addEventListener("mouseup", (e) => {
    if (e && e.isTrusted !== false && (e.button === 3 || e.button === 4)) {
      e.preventDefault();
      e.stopPropagation();
    }
  }, true);
  window.addEventListener("auxclick", (e) => {
    if (e && e.isTrusted !== false && (e.button === 3 || e.button === 4)) {
      e.preventDefault();
      e.stopPropagation();
    }
  }, true);
  }

  /* ============================================================================
   * CHROME EXTENSIONS TOOLBAR & MANAGER UI
   * ============================================================================ */
  function getExtensionIconSrc(ext) {
    if (!ext) return "";
    if (typeof ext.icon_data_url === "string" && ext.icon_data_url.startsWith("data:image/")) {
      return ext.icon_data_url;
    }
    if (ext.has_icon && ext.id) {
      return "/api/extensions/icon?id=" + encodeURIComponent(ext.id) + "&v=" + encodeURIComponent(ext.version || "0");
    }
    return "";
  }

  function makeExtensionPuzzleFallback(sizePx) {
    const sz = sizePx || 18;
    const ph = document.createElement("span");
    ph.style.cssText = `width:${sz}px;height:${sz}px;display:inline-flex;align-items:center;justify-content:center;color:var(--text-secondary);flex-shrink:0;`;
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.75");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    const svgSz = Math.max(12, sz - 4);
    svg.style.cssText = `width:${svgSz}px;height:${svgSz}px;display:block;`;
    for (const d of [
      "M14 3h6a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-6a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z",
      "M10 21V8a1 1 0 0 0-1-1H4a1 1 0 0 0-1 1v12a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-5a1 1 0 0 0-1-1H3"
    ]) {
      const p = document.createElementNS(ns, "path");
      p.setAttribute("d", d);
      svg.appendChild(p);
    }
    ph.appendChild(svg);
    return ph;
  }

  function buildExtensionIconNode(ext, sizePx, fallbackKind) {
    const fallbackLetter = ((ext && ext.name) || "E").slice(0, 1).toUpperCase();
    const makeFallback = () => {
      if (fallbackKind === "puzzle") {
        return makeExtensionPuzzleFallback(sizePx || 18);
      }
      if (fallbackKind === "toolbar") {
        const fb = document.createElement("span");
        fb.className = "ext-pin-fallback";
        fb.textContent = fallbackLetter;
        return fb;
      }
      return document.createTextNode(fallbackLetter);
    };

    const src = getExtensionIconSrc(ext);
    if (!src) return makeFallback();

    const img = document.createElement("img");
    img.src = src;
    img.alt = "";
    img.decoding = "async";
    if (sizePx) {
      img.style.cssText = `width:${sizePx}px;height:${sizePx}px;border-radius:4px;object-fit:contain;flex-shrink:0;`;
    }
    img.addEventListener("error", () => {
      if (fallbackKind === "settings") {
        const parent = img.parentNode;
        if (parent) parent.textContent = fallbackLetter;
      } else if (img.parentNode) {
        img.replaceWith(makeFallback());
      }
    }, { once: true });
    return img;
  }

  function openExtensionPopupUI(ext, anchorEl, openOptions) {
    if (!ext || !ext.id) return;
    if (!hasNativeIpc()) {
      openSheet("extensions");
      return;
    }
    if (!ext.popup_path && !ext.side_panel_path && !ext.options_path) {
      showToast(L(
        `${ext.name || ext.id} runs in the background (no dedicated popup menu)`,
        `${ext.name || ext.id} fonctionne en arrière-plan (sans menu popup dédié)`
      ));
      openSheet("extensions");
      return;
    }
    let anchorX = null;
    let anchorBottom = null;
    if (anchorEl && typeof anchorEl.getBoundingClientRect === "function") {
      const r = anchorEl.getBoundingClientRect();
      if (r && isFinite(r.right) && r.right > 0) anchorX = r.right;
      if (r && isFinite(r.bottom) && r.bottom > 0) anchorBottom = r.bottom;
    }
    sendNativeIpc({
      cmd: "toggle_extension_popup",
      ext_id: ext.id,
      anchor_x: anchorX,
      anchor_bottom: anchorBottom,
      viewport_w: window.innerWidth || null,
      open_options: !!openOptions
    });
  }

  function executeExtensionContextAction(action, extId) {
    const ext = installedExtensions.find(e => e.id === extId);
    const btn = document.querySelector(`.ext-pin-btn[data-ext-id="${CSS.escape ? CSS.escape(extId) : extId}"]`);
    if (action === "open_popup") {
      if (ext) openExtensionPopupUI(ext, btn, false);
    } else if (action === "open_options") {
      if (ext) openExtensionPopupUI(ext, btn, true);
    } else if (action === "reload_ext") {
      reloadExtensionUI(extId, ext ? ext.name : extId, null);
    } else if (action === "unpin_ext") {
      toggleExtensionPinnedUI(extId, false);
    } else if (action === "disable_ext") {
      toggleExtensionEnabledUI(extId, false);
    } else if (action === "manage_ext") {
      openSheet("extensions");
    }
  }

  let lastExtToolbarSig = "";
  let extToolbarDelegated = false;

  function renderExtensionsToolbar(list) {
    installedExtensions = Array.isArray(list) ? list : [];
    const strip = document.getElementById("ext-toolbar-strip");
    const badge = document.getElementById("ext-count-badge");
    const activeExts = installedExtensions.filter(e => e.enabled);
    if (badge) {
      if (activeExts.length > 0) {
        badge.style.display = "inline-flex";
        badge.textContent = String(activeExts.length);
      } else {
        badge.style.display = "none";
      }
    }
    if (!strip) return;

    if (!extToolbarDelegated) {
      extToolbarDelegated = true;
      strip.addEventListener("click", (e) => {
        const btn = e.target && e.target.closest ? e.target.closest(".ext-pin-btn") : null;
        if (!btn) return;
        e.stopPropagation();
        const ext = installedExtensions.find(x => x.id === btn.dataset.extId);
        if (ext) openExtensionPopupUI(ext, btn, false);
      });
      strip.addEventListener("contextmenu", (e) => {
        const btn = e.target && e.target.closest ? e.target.closest(".ext-pin-btn") : null;
        if (!btn) return;
        e.preventDefault();
        e.stopPropagation();
        const ext = installedExtensions.find(x => x.id === btn.dataset.extId);
        if (!ext) return;
        if (hasNativeIpc()) {
          const rect = btn.getBoundingClientRect ? btn.getBoundingClientRect() : null;
          sendNativeIpc({
            cmd: "show_extension_context_menu",
            ext_id: ext.id,
            has_popup: !!(ext.popup_path || ext.side_panel_path),
            has_options: !!ext.options_path,
            lang: currentLang,
            anchor_x: rect ? Math.round(Math.max(8, rect.right - 240)) : Math.round(e.clientX || 0),
            anchor_y: rect ? Math.round(Math.max(80, rect.bottom + 4)) : Math.round(e.clientY || 0)
          });
        } else {
          openSheet("extensions");
        }
      });
    }

    const pinnedActive = activeExts.filter(e => e.pinned);
    const sig = currentLang + "|" + pinnedActive
      .map(e => `${e.id}:${e.name}:${e.version}:${e.has_icon ? 1 : 0}:${e.icon_data_url ? 1 : 0}:${e.popup_path ? 1 : 0}:${e.side_panel_path ? 1 : 0}:${e.options_path ? 1 : 0}`)
      .join(",");
    if (sig === lastExtToolbarSig) return;
    lastExtToolbarSig = sig;

    const frag = document.createDocumentFragment();
    for (const ext of pinnedActive) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "ext-pin-btn";
      btn.dataset.extId = ext.id;
      const hasMenu = !!(ext.popup_path || ext.side_panel_path || ext.options_path);
      btn.title = hasMenu
        ? L(
            `${ext.name} v${ext.version} — Left-click: menu · Right-click: options`,
            `${ext.name} v${ext.version} — Clic gauche : menu · Clic droit : options`
          )
        : L(
            `${ext.name} v${ext.version} (Active in background — Right-click: options)`,
            `${ext.name} v${ext.version} (Active en arrière-plan — Clic droit : options)`
          );
      btn.appendChild(buildExtensionIconNode(ext, 0, "toolbar"));
      frag.appendChild(btn);
    }
    strip.replaceChildren(frag);
  }

  let dynamicExtensionsSupported = false;
  let extensionRestartPending = false;

  async function loadExtensionsPanel() {
    try {
      const d = await apiJsonGet("/api/extensions/list", null);
      if (!d) return;
      dynamicExtensionsSupported = !!d.dynamic_supported;
      if (extensionRestartPending) showExtensionRestartBanner();
      else if (dynamicExtensionsSupported) hideExtensionRestartBanner();
      const dirEl = byId("ext-dir-path");
      if (dirEl) dirEl.textContent = d.extensions_dir || "";
      const installed = d.installed || [];
      renderExtensionsToolbar(installed);

      const mkExtBtn = (cls, text, onClick, style, title) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = cls;
        if (style) b.style.cssText = style;
        if (title) b.title = title;
        b.textContent = text;
        b.addEventListener("click", () => onClick(b));
        return b;
      };
      const mkExtMeta = (nameText, badgeText, descText, wrapStyle, topGap, descStyle) => {
        const info = document.createElement("div");
        if (wrapStyle) info.style.cssText = wrapStyle;
        const top = document.createElement("div");
        top.style.cssText = `display:flex;align-items:center;gap:${topGap}px;flex-wrap:wrap;`;
        const nm = document.createElement("span");
        nm.style.fontWeight = "600";
        nm.textContent = nameText;
        const badge = document.createElement("span");
        badge.className = "prov-badge";
        badge.textContent = badgeText;
        top.appendChild(nm);
        top.appendChild(badge);
        const desc = document.createElement("div");
        desc.style.cssText = descStyle;
        desc.textContent = descText;
        info.appendChild(top);
        info.appendChild(desc);
        return info;
      };

      const instBox = byId("ext-installed-list");
      instBox.replaceChildren();
      if (installed.length === 0) {
        const empty = document.createElement("div");
        empty.style.cssText = "font-size:12px;color:var(--text-muted);";
        empty.textContent = L(
          "No Chrome extensions installed yet. Install one from the Chrome Web Store or import your Chrome/Brave/Edge extensions below.",
          "Aucune extension Chrome installée pour le moment. Installez-en une depuis le Chrome Web Store ou importez vos extensions Chrome/Brave/Edge ci-dessous."
        );
        instBox.appendChild(empty);
      } else {
        for (const ext of installed) {
          const row = document.createElement("div");
          row.className = "token-row";
          const left = document.createElement("div");
          left.style.cssText = "display:flex;align-items:center;gap:10px;min-width:0;flex:1;";

          const ico = document.createElement("div");
          ico.className = "ext-icon-lg";
          ico.appendChild(buildExtensionIconNode(ext, 0, "settings"));
          left.appendChild(ico);

          const meta = mkExtMeta(
            ext.name || ext.id,
            `v${ext.version} · MV${ext.manifest_version || 3}`,
            ext.description || ext.id,
            "min-width:0;", 7, "font-size:11px;color:var(--text-muted);margin-top:2px;"
          );
          if (ext.source_path) {
            const srcLine = document.createElement("div");
            srcLine.style.cssText = "font-size:10.5px;color:var(--text-secondary);font-family:var(--font-mono);margin-top:2px;opacity:0.78;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:460px;";
            srcLine.title = ext.source_path;
            srcLine.textContent = L(`Source: ${ext.source_path}`, `Source : ${ext.source_path}`);
            meta.appendChild(srcLine);
          }
          left.appendChild(meta);

          const acts = document.createElement("div");
          acts.style.cssText = "display:flex;align-items:center;gap:6px;flex-wrap:wrap;";
          const hasPrimaryMenu = !!(ext.popup_path || ext.side_panel_path);
          if (ext.enabled && (hasPrimaryMenu || ext.options_path)) {
            acts.appendChild(mkExtBtn("btn-subtle", hasPrimaryMenu ? "Menu" : "Options", (b) => openExtensionPopupUI(ext, b, !hasPrimaryMenu), "height:26px;"));
          }
          if (ext.enabled && hasPrimaryMenu && ext.options_path) {
            acts.appendChild(mkExtBtn("btn-subtle", "Options", (b) => openExtensionPopupUI(ext, b, true), "height:26px;"));
          }
          acts.appendChild(mkExtBtn(
            "btn-subtle",
            L("↻ Reload", "↻ Actualiser"),
            (b) => reloadExtensionUI(ext.id, ext.name, b),
            "height:26px;",
            L("Re-read updated files from source and reload this extension live", "Recharger les fichiers modifiés depuis la source et actualiser l'extension à chaud")
          ));
          acts.appendChild(mkExtBtn("toggle-pill sg-pill-text" + (ext.pinned ? " on" : ""), ext.pinned ? L("Pinned", "Épinglée") : L("Pin", "Épingler"), () => toggleExtensionPinnedUI(ext.id, !ext.pinned)));
          acts.appendChild(mkExtBtn("toggle-pill" + (ext.enabled ? " on" : ""), ext.enabled ? "ON" : "OFF", () => toggleExtensionEnabledUI(ext.id, !ext.enabled)));
          acts.appendChild(mkExtBtn("btn-subtle btn-danger", L("Remove", "Supprimer"), () => removeExtensionUI(ext.id), "height:26px;"));

          row.appendChild(left);
          row.appendChild(acts);
          instBox.appendChild(row);
        }
      }

      const installedIds = new Set(installed.map(e => e.id));
      const catBox = byId("ext-catalog-list");
      catBox.replaceChildren();
      for (const c of (d.catalog || [])) {
        const row = document.createElement("div");
        row.className = "token-row";
        row.appendChild(mkExtMeta(c.name, c.category, c.description, "display:flex;flex-direction:column;gap:2px;flex:1;min-width:200px;", 8, "font-size:11px;color:var(--text-muted);"));
        row.appendChild(mkExtBtn(
          installedIds.has(c.id) ? "btn-subtle" : "btn-gold",
          installedIds.has(c.id) ? L("Reinstall", "Réinstaller") : L("Install", "Installer"),
          (b) => installExtensionByIdUI(c.id, c.name, b),
          "height:28px;padding:0 12px;"
        ));
        catBox.appendChild(row);
      }

      const detCard = byId("ext-detected-card");
      const detList = byId("ext-detected-list");
      const detected = (d.detected_browsers || []).filter(x => !installedIds.has(x.id));
      detList.replaceChildren();
      if (detected.length > 0) {
        detCard.style.display = "flex";
        for (const ext of detected) {
          const row = document.createElement("div");
          row.className = "token-row";
          row.appendChild(mkExtMeta(ext.name, `${ext.browser} · v${ext.version}`, ext.description || ext.id, "display:flex;flex-direction:column;gap:2px;flex:1;min-width:0;", 8, "font-size:11px;color:var(--text-muted);"));
          row.appendChild(mkExtBtn("btn-subtle", L("Import", "Importer"), async (btn) => {
            btn.disabled = true;
            btn.textContent = L("Importing...", "Import...");
            const out = await apiPostJson("/api/extensions/install_local", { path: ext.source_dir, id: ext.id }, null);
            if (out && out.ok) {
              sendNativeIpc({ cmd: "reload_extensions" });
              if (out.dynamic) {
                if (!extensionRestartPending) hideExtensionRestartBanner();
                showToast(L(`Extension "${ext.name}" imported and active immediately!`, `Extension « ${ext.name} » importée et active immédiatement !`));
              } else {
                showExtensionRestartBanner();
                showToast(L(`Extension "${ext.name}" imported — restart Singularity to activate`, `Extension « ${ext.name} » importée — redémarrez Singularity pour l'activer`));
              }
              await loadExtensionsPanel();
            } else {
              btn.disabled = false;
              btn.textContent = L("Import", "Importer");
              showToast((out && out.error) || L("Import failed", "Erreur d'importation"));
            }
          }, "height:28px;"));
          detList.appendChild(row);
        }
      } else {
        detCard.style.display = "none";
      }
    } catch (_) {}
  }

  function showExtensionRestartBanner() {
    extensionRestartPending = true;
    const banner = document.getElementById("ext-restart-banner");
    if (banner) banner.style.display = "flex";
  }

  function hideExtensionRestartBanner() {
    extensionRestartPending = false;
    const banner = document.getElementById("ext-restart-banner");
    if (banner) banner.style.display = "none";
  }

  function pickLocalExtensionUI(mode) {
    const pickMode = mode === "folder" ? "folder" : "file";
    if (!sendNativeIpc({ cmd: "pick_local_extension_path", mode: pickMode })) {
      const inp = document.getElementById("ext-local-input");
      if (inp) inp.focus();
      showToast(L(
        "Paste the full path to manifest.json, an unpacked folder, .crx, or .zip",
        "Collez le chemin complet vers manifest.json, un dossier décompressé, .crx ou .zip"
      ));
    }
  }

  function restartBrowserForExtensions() {
    const btn = document.getElementById("btn-ext-restart-now");
    if (btn) {
      btn.disabled = true;
      btn.textContent = L("Restarting...", "Redémarrage...");
    }
    if (!sendNativeIpc({ cmd: "restart_browser" })) {
      if (btn) {
        btn.disabled = false;
        btn.textContent = L("Restart Singularity to activate", "Redémarrer Singularity pour activer");
      }
      showToast(L("Please close and reopen Singularity to activate extensions", "Fermez puis rouvrez Singularity pour activer les extensions"));
    }
  }

  async function reloadExtensionUI(id, label, btn) {
    const origText = btn ? btn.textContent : "";
    if (btn) {
      btn.disabled = true;
      btn.textContent = L("Reloading...", "Actualisation...");
    }
    try {
      const res = await apiPost("/api/extensions/reload", { id });
      const d = await res.json();
      if (d.ok) {
        renderExtensionsToolbar(d.installed || []);
        sendNativeIpc({ cmd: "reload_extensions" });
        const extName = (d.extension && d.extension.name) || label || id;
        if (d.dynamic) {
          if (!extensionRestartPending) hideExtensionRestartBanner();
          showToast(L(
            `Extension "${extName}" reloaded live!`,
            `Extension « ${extName} » actualisée à chaud !`
          ));
        } else {
          showExtensionRestartBanner();
          showToast(L(
            `Extension "${extName}" refreshed — restart Singularity to apply`,
            `Extension « ${extName} » rafraîchie — redémarrez Singularity pour appliquer`
          ));
        }
        await loadExtensionsPanel();
      } else {
        showToast(d.error || L("Reload failed", "Échec de l'actualisation"));
        if (btn) { btn.disabled = false; btn.textContent = origText; }
      }
    } catch (_) {
      showToast(L("Error while reloading extension", "Erreur lors de l'actualisation de l'extension"));
      if (btn) { btn.disabled = false; btn.textContent = origText; }
    }
  }

  async function installExtensionByIdUI(id, label, btn) {
    if (btn) { btn.disabled = true; btn.textContent = L("Downloading...", "Téléchargement..."); }
    showToast(L(`Downloading ${label || id} from Chrome Web Store...`, `Téléchargement de ${label || id} depuis le Chrome Web Store...`));
    try {
      const res = await apiPost("/api/extensions/install_store", { input: id });
      const d = await res.json();
      if (d && d.ok) {
        sendNativeIpc({ cmd: "reload_extensions" });
        const extName = (d.extension && d.extension.name) || label || id;
        if (d.dynamic) {
          if (!extensionRestartPending) hideExtensionRestartBanner();
          showToast(L(
            `Extension "${extName}" installed and active immediately!`,
            `Extension « ${extName} » installée et active immédiatement !`
          ));
        } else {
          showExtensionRestartBanner();
          showToast(L(`Extension "${extName}" installed — restart Singularity to activate`, `Extension « ${extName} » installée — redémarrez Singularity pour l'activer`));
        }
        await loadExtensionsPanel();
      } else {
        showToast((d && d.error) || L("Installation failed", "Échec d'installation"));
        if (btn) { btn.disabled = false; btn.textContent = L("Install", "Installer"); }
      }
    } catch (_) {
      showToast(L("Network error while downloading", "Erreur réseau lors du téléchargement"));
      if (btn) { btn.disabled = false; btn.textContent = L("Install", "Installer"); }
    }
  }

  async function installExtensionFromStoreUI() {
    const inp = document.getElementById("ext-store-input");
    const val = (inp ? inp.value : "").trim();
    if (!val) { showToast(L("Paste a Chrome Web Store URL or 32-letter ID", "Collez une URL Chrome Web Store ou un ID à 32 lettres")); return; }
    const btn = document.getElementById("btn-ext-install-store");
    await installExtensionByIdUI(val, val, btn);
    if (inp) inp.value = "";
    if (btn) { btn.disabled = false; btn.textContent = L("Install", "Installer"); }
  }

  async function installExtensionFromLocalUI() {
    const inp = document.getElementById("ext-local-input");
    const val = (inp ? inp.value : "").trim();
    if (!val) {
      showToast(L(
        "Select or paste a manifest.json file, unpacked folder, or .crx/.zip path",
        "Sélectionnez ou collez un fichier manifest.json, un dossier décompressé ou un .crx/.zip"
      ));
      return;
    }
    try {
      const res = await apiPost("/api/extensions/install_local", { path: val });
      const d = await res.json();
      if (d && d.ok) {
        if (inp) inp.value = "";
        sendNativeIpc({ cmd: "reload_extensions" });
        const extName = (d.extension && d.extension.name) || val;
        if (d.dynamic) {
          if (!extensionRestartPending) hideExtensionRestartBanner();
          showToast(L(
            `Extension "${extName}" loaded and active immediately!`,
            `Extension « ${extName} » chargée et active immédiatement !`
          ));
        } else {
          showExtensionRestartBanner();
          showToast(L(
            `Extension "${extName}" loaded — restart Singularity to activate`,
            `Extension « ${extName} » chargée — redémarrez Singularity pour l'activer`
          ));
        }
        await loadExtensionsPanel();
      } else {
        showToast((d && d.error) || L("Local load failed", "Erreur de chargement local"));
      }
    } catch (_) {
      showToast(L("Local load failed", "Erreur de chargement local"));
    }
  }

  async function toggleExtensionEnabledUI(id, enabled) {
    try {
      const res = await apiPost("/api/extensions/toggle", { id, enabled });
      const d = await res.json();
      if (d && d.ok) {
        renderExtensionsToolbar(d.installed || []);
        sendNativeIpc({ cmd: "reload_extensions" });
        if (d.dynamic) {
          if (!extensionRestartPending) hideExtensionRestartBanner();
          showToast(enabled
            ? L("Extension enabled immediately!", "Extension activée immédiatement !")
            : L("Extension disabled immediately!", "Extension désactivée immédiatement !"));
        } else {
          showExtensionRestartBanner();
          showToast(enabled
            ? L("Extension enabled — restart Singularity to activate", "Extension activée — redémarrez Singularity pour l'activer")
            : L("Extension disabled — restart Singularity to apply", "Extension désactivée — redémarrez Singularity pour appliquer"));
        }
        await loadExtensionsPanel();
      } else {
        showToast((d && d.error) || L("Error", "Erreur"));
      }
    } catch (_) {
      showToast(L("Error updating extension", "Erreur lors de la mise à jour de l'extension"));
    }
  }

  async function toggleExtensionPinnedUI(id, pinned) {
    try {
      const res = await apiPost("/api/extensions/pin", { id, pinned });
      const d = await res.json();
      if (d && d.ok) {
        renderExtensionsToolbar(d.installed || []);
        await loadExtensionsPanel();
      }
    } catch (_) {
      showToast(L("Failed to update pin state", "Échec de mise à jour de l'épinglage"));
    }
  }

  async function removeExtensionUI(id) {
    try {
      const res = await apiPost("/api/extensions/remove", { id });
      const d = await res.json();
      if (d && d.ok) {
        renderExtensionsToolbar(d.installed || []);
        if (d.dynamic) {
          if (!extensionRestartPending) hideExtensionRestartBanner();
          showToast(L("Extension removed immediately!", "Extension supprimée immédiatement !"));
        } else {
          showExtensionRestartBanner();
          showToast(L("Extension removed — restart Singularity to apply", "Extension supprimée — redémarrez Singularity pour appliquer"));
        }
        await loadExtensionsPanel();
      } else {
        showToast((d && d.error) || L("Failed to remove extension", "Erreur de suppression"));
      }
    } catch (_) {
      showToast(L("Failed to remove extension", "Erreur de suppression"));
    }
  }

  /* ============================================================================
   * UNIFIED CONTROL SHEET LOGIC
   * ============================================================================ */
  function stopVaultTotpTicker() {
    if (vaultTotpTimer) {
      clearInterval(vaultTotpTimer);
      vaultTotpTimer = null;
    }
  }

  async function openSheet(tabName) {
    if (!bootInitialized) userMutatedTabsBeforeBoot = true;
    const sec = tabName || "general";
    const targetUrl = internalUrlForSection(sec);
    const targetTitle = tabTitleForSection(sec);

    // Reuse an already-open Settings tab if one exists; otherwise open a fresh tab
    // (or turn the current blank New Tab into the Settings tab, just like Brave/Chrome).
    let settingsTab = tabs.find(t => isInternalSettingsUrl(t.url));
    if (settingsTab) {
      const prev = getActiveTab();
      if (prev && prev.id !== settingsTab.id) prev.lastActiveAt = Date.now();
      settingsTab.url = targetUrl;
      settingsTab.title = targetTitle;
      settingsTab.unloaded = false;
      settingsTab.drmEngine = false;
      settingsTab.drmService = null;
      activeTabId = settingsTab.id;
    } else {
      const cur = getActiveTab();
      if (cur && !cur.url) {
        cur.url = targetUrl;
        cur.title = targetTitle;
        cur.unloaded = false;
        cur.drmEngine = false;
        cur.drmService = null;
        activeTabId = cur.id;
      } else {
        if (cur) cur.lastActiveAt = Date.now();
        const id = nextTabId++;
        tabs.push({
          id,
          title: targetTitle,
          url: targetUrl,
          mediaTimeSec: 0,
          scrollY: 0,
          groupId: null,
          faviconUrl: "",
          lastActiveAt: Date.now(),
          unloaded: false,
          pinned: false,
          isPrivate: !!privateMode,
          drmEngine: false,
          drmService: null
        });
        activeTabId = id;
      }
    }
    syncViewportToActiveTab("activate");
  }

  function closeSheet() {
    if (typeof window.__sgCancelKeybindCapture === "function") window.__sgCancelKeybindCapture();
    const ob = document.getElementById("onboarding-overlay");
    if (ob && ob.classList.contains("open")) {
      return false;
    }
    if (window.__v3 && window.__v3.clearSyncRecoveryDom) window.__v3.clearSyncRecoveryDom();
    const tab = getActiveTab();
    if (tab && isInternalSettingsUrl(tab.url)) {
      closeTab(tab.id);
      return true;
    }
    return false;
  }

  let currentSettingsSection = "general";
  const visualRegistryState = {};
  let lastVisibleBookmarksBarMode = (visualRegistryState["bookmarks.bar.visibility_mode"] === "always" || window.__sgBookmarksBarMode === "always")
    ? "always"
    : "new_tab_only";
  let visualRegistryHydrated = false;
  let settingsSearchSeq = 0;
  let settingsSearchAbort = null;

  window.__sgOmniPrefs = {
    inline_enabled: true,
    include_history: true,
    include_bookmarks: true,
    include_open_tabs: true,
    calculator: true,
    bangs: true,
    search_autocomplete: false
  };

  function getSettingsSectionHeading(sec) {
    const map = {
      general: L("Get started", "Premiers pas"),
      appearance: L("Appearance", "Apparence"),
      extensions: L("Extensions", "Extensions"),
      tokens: L("Accounts & .singularity", "Comptes & .singularity"),
      bookmarks: L("Bookmarks & History", "Favoris & Historique"),
      vault: L("Passwords & Vault", "Coffre-fort & 2FA"),
      mullvad: L("Shields & WireGuard", "Boucliers & WireGuard"),
      settings: L("Advanced Settings (2,580+)", "Réglages Avancés (2 580+)"),
      profiles: L("Profiles & Containers", "Profils & Conteneurs"),
      performance: L("System & Performance", "Système & Performances"),
      ecosystem: L("Media, Translate & PWA", "Médias, Traduction & PWA"),
      sync: L("Sync", "Synchronisation"),
      internals: L("Diagnostics & Keybinds", "Diagnostics & Raccourcis")
    };
    return map[sec] || L("Settings", "Paramètres");
  }

  function normalizeSearchText(str) {
    return String(str || "")
      .toLowerCase()
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "");
  }

  function applyLiveVisualSettingEffect(key, val) {
    visualRegistryState[key] = val;
    if (key === "bookmarks.bar.visibility_mode") {
      const mode = (val === "always" || val === "new_tab_only" || val === "never")
        ? val
        : "new_tab_only";
      visualRegistryState[key] = mode;
      if (mode === "always" || mode === "new_tab_only") {
        lastVisibleBookmarksBarMode = mode;
      }
      window.__sgBookmarksBarMode = mode;
      const bmBar = document.getElementById("ntp-bookmarks-bar");
      if (bmBar) bmBar.style.display = mode === "never" ? "none" : "";
      if (window.__v3 && typeof window.__v3.syncChromeInsets === "function") {
        window.__v3.syncChromeInsets();
      }
    } else if (key === "bookmarks.bar.show_favicons_only") {
      document.body.classList.toggle("bm-favicons-only", val === "true" || val === true);
    } else if (key === "ui.ntp.black_hole_gravitational_lensing_shader") {
      const enabled = val === "true" || val === true;
      const cvs = document.getElementById("singularity-canvas");
      if (cvs) cvs.style.opacity = enabled ? "" : "0";
      if (typeof setBlackHoleSuspended === "function") {
        if (!enabled) setBlackHoleSuspended(true);
        else {
          const active = typeof getActiveTab === "function" ? getActiveTab() : null;
          if (active && !active.url) setBlackHoleSuspended(false);
        }
      }
    } else if (key === "omnibox.autocomplete.inline_enabled") {
      const on = val === "true" || val === true;
      window.__sgOmniPrefs.inline_enabled = on;
      const sub = document.getElementById("sg-omni-sub-checks");
      if (sub) sub.classList.toggle("dimmed", !on);
    } else if (key === "omnibox.suggestions.include_history") {
      window.__sgOmniPrefs.include_history = val === "true" || val === true;
    } else if (key === "omnibox.suggestions.include_bookmarks") {
      window.__sgOmniPrefs.include_bookmarks = val === "true" || val === true;
    } else if (key === "omnibox.suggestions.include_open_tabs") {
      window.__sgOmniPrefs.include_open_tabs = val === "true" || val === true;
    } else if (key === "omnibox.tools.inline_calculator_converter") {
      window.__sgOmniPrefs.calculator = val === "true" || val === true;
    } else if (key === "omnibox.bangs.shortcuts_enabled") {
      window.__sgOmniPrefs.bangs = val === "true" || val === true;
    } else if (key === "omnibox.suggestions.search_autocomplete_enabled") {
      window.__sgOmniPrefs.search_autocomplete = val === "true" || val === true;
    } else if (key === "ui.sidebar.enabled" || key === "ui.sidebar.auto_hide_enabled") {
      if (window.__v3 && typeof window.__v3.syncSidebarModeFromRegistry === "function") {
        window.__v3.syncSidebarModeFromRegistry(visualRegistryState);
      }
    }
  }

  function applyRegistryValueToControl(el, rawVal) {
    const strVal = String(rawVal);
    if (el.tagName === "SELECT") {
      el.value = strVal;
      if (window.__sgRefreshSelect) window.__sgRefreshSelect(el);
    } else if (el.type === "checkbox") {
      el.checked = strVal === "true";
    } else if (el.classList.contains("toggle-pill")) {
      const isOn = strVal === "true";
      el.classList.toggle("on", isOn);
      el.textContent = isOn ? "ON" : "OFF";
      el.setAttribute("aria-pressed", isOn ? "true" : "false");
    }
  }

  function toggleBookmarksBarVisibility() {
    const bar = document.getElementById("ntp-bookmarks-bar");
    const curMode = visualRegistryState["bookmarks.bar.visibility_mode"] || window.__sgBookmarksBarMode;
    const isCurrentlyVisible = curMode
      ? curMode !== "never"
      : (bar ? bar.style.display !== "none" : true);
    let nextMode;
    if (isCurrentlyVisible) {
      if (curMode === "always" || curMode === "new_tab_only") {
        lastVisibleBookmarksBarMode = curMode;
      }
      nextMode = "never";
    } else {
      nextMode = lastVisibleBookmarksBarMode === "always" ? "always" : "new_tab_only";
    }
    window.__sgBookmarksBarMode = nextMode;
    applyLiveVisualSettingEffect("bookmarks.bar.visibility_mode", nextMode);
    const sel = document.getElementById("sg-bm-bar-mode");
    if (sel) applyRegistryValueToControl(sel, nextMode);
    apiPost("/api/settings/set", {
      key: "bookmarks.bar.visibility_mode",
      type: "Text",
      val: nextMode
    }).catch(() => {});
    if (window.__v3 && window.__v3.syncChromeInsets) window.__v3.syncChromeInsets();
    return nextMode;
  }

  let liveVisualRegistryHydrated = false;
  async function hydrateVisualRegistrySettings(force, liveOnly) {
    if (liveOnly) {
      if (liveVisualRegistryHydrated && !force) return;
    } else {
      if (visualRegistryHydrated && !force) return;
    }
    const controls = Array.from(document.querySelectorAll("#settings-modal [data-setting-key]"));
    if (!controls.length) return;
    const livePrefixes = ["omnibox.", "bookmarks.", "ui."];
    const lazyPrefixes = ["shields.", "performance.", "history."];
    let prefixes;
    if (liveOnly) {
      liveVisualRegistryHydrated = true;
      prefixes = livePrefixes;
    } else {
      const needLive = !!force || !liveVisualRegistryHydrated;
      liveVisualRegistryHydrated = true;
      visualRegistryHydrated = true;
      prefixes = needLive ? livePrefixes.concat(lazyPrefixes) : lazyPrefixes;
    }
    const keysWanted = new Set(controls.map(el => el.dataset.settingKey).filter(Boolean));
    try {
      const results = await Promise.all(
        prefixes.map(p => apiFetch(`/api/settings/query?cat=&q=${encodeURIComponent(p)}&scroll=0&height=6000&row_h=40`).then(r => r.json()).catch(() => null))
      );
      for (const vp of results) {
        if (!vp || !Array.isArray(vp.rows)) continue;
        for (const row of vp.rows) {
          if (!keysWanted.has(row.key)) continue;
          visualRegistryState[row.key] = row.val_raw;
          applyLiveVisualSettingEffect(row.key, row.val_raw);
        }
      }
      for (const el of controls) {
        const k = el.dataset.settingKey;
        if (k && Object.prototype.hasOwnProperty.call(visualRegistryState, k)) {
          applyRegistryValueToControl(el, visualRegistryState[k]);
        }
      }
    } catch (_) {}
  }

  function syncAppearanceLiveToggles() {
    const vtBtn = document.getElementById("sg-toggle-vertical-tabs");
    if (vtBtn) {
      const on = !!(window.__v3 && window.__v3.isVerticalTabsEnabled && window.__v3.isVerticalTabsEnabled())
        || document.body.classList.contains("vertical-tabs");
      vtBtn.classList.toggle("on", on);
      vtBtn.textContent = on ? "ON" : "OFF";
    }
    const recBtn = document.getElementById("sg-toggle-ntp-recent");
    if (recBtn) {
      let showRec = true;
      try { showRec = localStorage.getItem("sg_show_ntp_recent") !== "0"; } catch (_) {}
      recBtn.classList.toggle("on", showRec);
      recBtn.textContent = showRec ? "ON" : "OFF";
      const recSec = document.getElementById("ntp-recent-section");
      if (recSec && !showRec) recSec.style.display = "none";
    }
  }

  function clearSettingsSearchOverlay() {
    if (settingsSearchAbort) {
      try { settingsSearchAbort.abort(); } catch (_) {}
      settingsSearchAbort = null;
    }
    const resPane = document.getElementById("sg-search-results-pane");
    if (resPane) resPane.style.display = "none";
    const activePane = document.getElementById("pane-" + currentSettingsSection);
    if (activePane) activePane.style.display = "flex";
    const headingEl = document.getElementById("settings-page-heading");
    if (headingEl) headingEl.textContent = getSettingsSectionHeading(currentSettingsSection);
  }

  let settingsVisualSearchIndex = null;
  let settingsVisualSearchIndexLang = "";
  function invalidateSettingsSearchIndex() {
    settingsVisualSearchIndex = null;
    settingsVisualSearchIndexLang = "";
  }
  function getSettingsVisualSearchIndex() {
    if (settingsVisualSearchIndex && settingsVisualSearchIndexLang === currentLang) {
      return settingsVisualSearchIndex;
    }
    const visualTabs = ["general", "appearance", "bookmarks", "extensions", "profiles", "mullvad", "vault", "tokens", "sync", "performance", "ecosystem", "internals"];
    const idx = [];
    for (const tabKey of visualTabs) {
      const pane = document.getElementById("pane-" + tabKey);
      if (!pane) continue;
      const sectionLabel = getSettingsSectionHeading(tabKey);
      const groups = pane.querySelectorAll(".sg-group");
      groups.forEach((grp) => {
        const grpTitle = (grp.querySelector(".sg-section-title")?.textContent || "").trim();
        const kw = grp.getAttribute("data-search-keywords") || "";
        const rowEntries = [];
        grp.querySelectorAll(".sg-row").forEach((row) => {
          const titleText = (row.querySelector(".sg-row-title")?.textContent || "").trim();
          const descText = (row.querySelector(".sg-row-desc")?.textContent || "").trim();
          if (titleText) {
            rowEntries.push({
              title: titleText,
              desc: descText || grpTitle,
              targetEl: row,
              haystack: normalizeSearchText(`${sectionLabel} ${grpTitle} ${titleText} ${descText} ${kw}`)
            });
          }
        });
        idx.push({
          tabKey,
          sectionLabel,
          grpTitle,
          grpTargetEl: grp,
          grpHaystack: grpTitle ? normalizeSearchText(`${sectionLabel} ${grpTitle} ${grp.textContent} ${kw}`) : "",
          rows: rowEntries
        });
      });
    }
    settingsVisualSearchIndex = idx;
    settingsVisualSearchIndexLang = currentLang;
    return idx;
  }

  async function onSettingsGlobalSearch(q) {
    const raw = String(q || "");
    const trimmed = raw.trim();
    const clearBtn = document.getElementById("btn-settings-search-clear");
    if (clearBtn) clearBtn.style.display = trimmed ? "inline-flex" : "none";

    if (currentSettingsSection === "settings") {
      if (settingsSearchAbort) {
        try { settingsSearchAbort.abort(); } catch (_) {}
        settingsSearchAbort = null;
      }
      const resPane = document.getElementById("sg-search-results-pane");
      if (resPane) resPane.style.display = "none";
      await querySettings(true);
      return;
    }

    if (!trimmed) {
      settingsSearchSeq++;
      clearSettingsSearchOverlay();
      return;
    }

    const normQ = normalizeSearchText(trimmed);
    const terms = normQ.split(/\s+/).filter(Boolean);
    const hits = [];
    const indexGroups = getSettingsVisualSearchIndex();

    for (let gi = 0; gi < indexGroups.length; gi++) {
      const g = indexGroups[gi];
      let matchedRowInGroup = false;
      for (let ri = 0; ri < g.rows.length; ri++) {
        const r = g.rows[ri];
        if (terms.every(t => r.haystack.includes(t))) {
          matchedRowInGroup = true;
          hits.push({ tabKey: g.tabKey, sectionLabel: g.sectionLabel, title: r.title, desc: r.desc, targetEl: r.targetEl });
        }
      }
      if (!matchedRowInGroup && g.grpTitle && terms.every(t => g.grpHaystack.includes(t))) {
        hits.push({ tabKey: g.tabKey, sectionLabel: g.sectionLabel, title: g.grpTitle, desc: g.sectionLabel, targetEl: g.grpTargetEl });
      }
    }

    // Hide active pane and show live search results pane
    const allTabs = ["general", "appearance", "extensions", "tokens", "bookmarks", "vault", "mullvad", "settings", "profiles", "performance", "ecosystem", "sync", "internals"];
    allTabs.forEach(k => {
      const p = document.getElementById("pane-" + k);
      if (p) p.style.display = "none";
    });
    const resPane = document.getElementById("sg-search-results-pane");
    const resList = document.getElementById("sg-search-results-list");
    const sumEl = document.getElementById("sg-search-summary");
    const engBtn = document.getElementById("btn-sg-search-engine");
    const headingEl = document.getElementById("settings-page-heading");

    if (headingEl) {
      headingEl.textContent = L(`Search results for "${trimmed}"`, `Résultats pour « ${trimmed} »`);
    }
    if (resPane) resPane.style.display = "flex";
    if (sumEl) {
      sumEl.textContent = hits.length
        ? L(`${hits.length} matching setting${hits.length > 1 ? "s" : ""}`, `${hits.length} réglage${hits.length > 1 ? "s" : ""} trouvé${hits.length > 1 ? "s" : ""}`)
        : L("No direct matches in quick panels", "Aucun résultat direct dans les panneaux rapides");
    }

    if (resList) {
      if (hits.length) {
        const card = document.createElement("div");
        card.className = "sg-card";
        for (const h of hits.slice(0, 24)) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "sg-search-hit";
          const left = document.createElement("div");
          left.className = "sg-row-text";
          const tEl = document.createElement("div");
          tEl.className = "sg-row-title";
          tEl.textContent = h.title;
          left.appendChild(tEl);
          if (h.desc) {
            const dEl = document.createElement("div");
            dEl.className = "sg-row-desc";
            dEl.textContent = h.desc;
            left.appendChild(dEl);
          }
          const badge = document.createElement("span");
          badge.className = "sg-search-hit-badge";
          badge.textContent = h.sectionLabel;
          btn.appendChild(left);
          btn.appendChild(badge);
          btn.addEventListener("click", async () => {
            const inp = document.getElementById("settings-search");
            if (inp) inp.value = "";
            if (clearBtn) clearBtn.style.display = "none";
            await switchSheetTab(h.tabKey, false);
            if (h.targetEl) {
              setTimeout(() => {
                h.targetEl.scrollIntoView({ behavior: "smooth", block: "center" });
                h.targetEl.classList.add("sg-jump-highlight");
                setTimeout(() => h.targetEl.classList.remove("sg-jump-highlight"), 1400);
              }, 60);
            }
          });
          card.appendChild(btn);
        }
        resList.replaceChildren(card);
      } else {
        resList.replaceChildren();
      }
    }

    // Also query the 2,580+ Engine Registry count asynchronously
    const mySeq = ++settingsSearchSeq;
    if (settingsSearchAbort) {
      try { settingsSearchAbort.abort(); } catch (_) {}
    }
    const ctrl = (typeof AbortController === "function") ? new AbortController() : null;
    settingsSearchAbort = ctrl;
    try {
      const r = await apiFetch(
        `/api/settings/query?cat=&q=${encodeURIComponent(trimmed)}&scroll=0&height=120&row_h=62`,
        ctrl ? { signal: ctrl.signal } : undefined
      );
      const vp = await r.json();
      if (mySeq !== settingsSearchSeq) return;
      const engCount = Number(vp && vp.total_matching || 0);
      if (engBtn) {
        engBtn.textContent = engCount > 0
          ? L(`View ${engCount} match${engCount > 1 ? "es" : ""} in Advanced (2,580+) →`, `Voir ${engCount} résultat${engCount > 1 ? "s" : ""} dans Avancé (2 580+) →`)
          : L("Browse all 2,580+ advanced settings", "Parcourir les 2 580+ réglages avancés");
      }
    } catch (err) {
      if (err && err.name === "AbortError") return;
    } finally {
      if (settingsSearchAbort === ctrl) settingsSearchAbort = null;
    }
  }

  async function switchSheetTab(tab, fromSync) {
    const sec = tab || "general";
    currentSettingsSection = sec;
    if (typeof window.__sgCancelKeybindCapture === "function") window.__sgCancelKeybindCapture();
    stopVaultTotpTicker();
    if (sec !== "sync" && window.__v3 && window.__v3.clearSyncRecoveryDom) {
      window.__v3.clearSyncRecoveryDom();
    }

    const resPane = document.getElementById("sg-search-results-pane");
    if (resPane) resPane.style.display = "none";
    const searchInp = document.getElementById("settings-search");
    if (sec !== "settings" && searchInp && searchInp.value) {
      searchInp.value = "";
      const clearBtn = document.getElementById("btn-settings-search-clear");
      if (clearBtn) clearBtn.style.display = "none";
    }

    const allTabs = ["general", "appearance", "extensions", "tokens", "bookmarks", "vault", "mullvad", "settings", "profiles", "performance", "ecosystem", "sync", "internals"];
    allTabs.forEach(k => {
      const btn = document.getElementById("stab-" + k);
      const pane = document.getElementById("pane-" + k);
      if (btn) btn.classList.toggle("active", k === sec);
      if (pane) {
        const isActive = k === sec;
        pane.style.display = isActive ? "flex" : "none";
        if (isActive) {
          pane.classList.remove("pane-entering");
          void pane.offsetWidth;
          pane.classList.add("pane-entering");
        }
      }
    });
    syncUpdateFloatingBarVisibility();

    const headingEl = document.getElementById("settings-page-heading");
    if (headingEl) {
      headingEl.textContent = getSettingsSectionHeading(sec);
    }

    // Keep the active settings tab URL & title synchronized with the chosen sidebar section
    if (!fromSync) {
      const active = getActiveTab();
      if (active && isInternalSettingsUrl(active.url)) {
        active.url = internalUrlForSection(sec);
        active.title = tabTitleForSection(sec);
        const omni = document.getElementById("omnibar-input");
        if (omni && !isOmnibarActivelyEditing(omni)) omni.value = active.url;
        renderTabs(false);
      }
    }

    if (sec !== "bookmarks" && typeof bmMgrCloseEditPanel === "function") {
      bmMgrCloseEditPanel();
    }
    if (typeof window.__sgFlushExtendedSettings === "function") {
      window.__sgFlushExtendedSettings(sec);
    }

    if (sec === "general") {
      await refreshHeaderState();
      syncStartupModeUI();
      syncUpdateProgressOnce();
      hydrateVisualRegistrySettings(false);
    }
    else if (sec === "appearance") {
      renderThemeGalleries();
      syncAppearanceLiveToggles();
      hydrateVisualRegistrySettings(false);
    }
    else if (sec === "extensions") await loadExtensionsPanel();
    else if (sec === "tokens") await loadTokensPanel();
    else if (sec === "bookmarks") {
      await loadBookmarksAndHistoryPanel();
      hydrateVisualRegistrySettings(false);
    }
    else if (sec === "vault") await loadVaultPanel();
    else if (sec === "mullvad") {
      await loadMullvadPanel();
      hydrateVisualRegistrySettings(false);
    }
    else if (sec === "settings") { await loadCategories(); await querySettings(true); }
    else if (window.__v3 && window.__v3.loadSettingsPane) {
      await window.__v3.loadSettingsPane(sec);
      if (sec === "performance") hydrateVisualRegistrySettings(false);
    }
  }

  /* --- TAB 1: GENERAL & UPDATES (REAL-TIME DOWNLOAD PROGRESS BAR) --- */
  let updateProgressTimer = null;
  let lastUpdateSnapActive = false;
  let updateFloatingBarDismissed = false;

  function syncUpdateFloatingBarVisibility() {
    const flBar = document.getElementById("update-floating-bar");
    const generalVisible = !!(
      document.getElementById("settings-modal")?.classList.contains("open")
      && document.getElementById("pane-general")?.style.display === "flex"
    );
    const shouldShow = !!lastUpdateSnapActive && !generalVisible && !updateFloatingBarDismissed;
    if (flBar) {
      flBar.classList.toggle("visible", shouldShow);
    }
    document.body.classList.toggle("has-update-bar", shouldShow);
  }

  function dismissUpdateFloatingBar() {
    updateFloatingBarDismissed = true;
    syncUpdateFloatingBarVisibility();
  }

  function formatUpdateBytes(bytes) {
    return formatByteSize(bytes, 0);
  }

  function formatUpdateSpeed(bps) {
    const n = Number(bps || 0);
    return (!isFinite(n) || n <= 0) ? "" : formatByteSize(n, 0) + "/s";
  }

  function localizedUpdatePhaseLabel(snap) {
    const ver = snap.latest_version ? ` v${snap.latest_version}` : "";
    switch (snap.phase) {
      case "checking":
        return L("Checking GitHub Releases...", "Vérification sur GitHub Releases...");
      case "downloading":
        return L(`Downloading Singularity${ver}...`, `Téléchargement de Singularity${ver}...`);
      case "verifying":
        return L(`Verifying SHA-256 checksum${ver}...`, `Vérification SHA-256${ver}...`);
      case "installing":
        return L(`Installing Singularity${ver} & restarting...`, `Installation de Singularity${ver} et redémarrage...`);
      case "done":
        return L(`Update${ver} ready`, `Mise à jour${ver} terminée`);
      case "error":
        return L("Update failed", "Échec de la mise à jour");
      default:
        return "";
    }
  }

  function renderUpdateProgress(snap) {
    if (!snap || !snap.phase || snap.phase === "idle") return;

    const wrap = document.getElementById("update-progress-wrap");
    const phaseEl = document.getElementById("update-progress-phase");
    const pctEl = document.getElementById("update-progress-pct");
    const fillEl = document.getElementById("update-progress-bar-fill");
    const metaEl = document.getElementById("update-progress-meta");
    const speedEl = document.getElementById("update-progress-speed");
    const btn = document.getElementById("btn-trigger-update");

    const flBar = document.getElementById("update-floating-bar");
    const flPhase = document.getElementById("update-floating-phase");
    const flPct = document.getElementById("update-floating-pct");
    const flFill = document.getElementById("update-floating-fill");
    const flMeta = document.getElementById("update-floating-meta");

    const phaseText = localizedUpdatePhaseLabel(snap);
    const pctNum = Math.max(0, Math.min(100, Math.round(Number(snap.percent || 0))));
    const indeterminate = snap.phase === "checking" || (snap.phase === "downloading" && Number(snap.total_bytes || 0) === 0);
    const pctText = indeterminate ? "…" : `${pctNum}%`;

    let metaText = snap.message || "";
    if (snap.phase === "downloading") {
      if (snap.total_bytes > 0) {
        metaText = `${formatUpdateBytes(snap.downloaded_bytes)} / ${formatUpdateBytes(snap.total_bytes)}`;
      } else if (snap.downloaded_bytes > 0) {
        metaText = `${formatUpdateBytes(snap.downloaded_bytes)} ${L("downloaded", "téléchargés")}`;
      }
    } else if (snap.phase === "error") {
      metaText = snap.error || L("Update error", "Erreur de mise à jour");
    }
    const speedText = snap.phase === "downloading" ? formatUpdateSpeed(snap.speed_bps) : "";

    if (wrap) wrap.style.display = "flex";
    if (phaseEl) {
      phaseEl.textContent = phaseText;
      phaseEl.style.color = snap.phase === "error"
        ? "#ff6b6b"
        : (snap.phase === "done" || snap.phase === "installing" ? "var(--status-ok)" : "var(--gold-bright)");
    }
    if (pctEl) pctEl.textContent = pctText;
    if (fillEl) {
      fillEl.classList.toggle("indeterminate", indeterminate);
      if (!indeterminate) fillEl.style.width = `${pctNum}%`;
    }
    if (metaEl) metaEl.textContent = metaText || "—";
    if (speedEl) speedEl.textContent = speedText;

    if (btn) {
      btn.disabled = !!snap.active;
    }

    lastUpdateSnapActive = !!snap.active;
    if (!lastUpdateSnapActive) updateFloatingBarDismissed = false;
    if (flBar) {
      if (flPhase) flPhase.textContent = phaseText;
      if (flPct) flPct.textContent = pctText;
      if (flFill) {
        flFill.classList.toggle("indeterminate", indeterminate);
        if (!indeterminate) flFill.style.width = `${pctNum}%`;
      }
      if (flMeta) {
        flMeta.textContent = speedText ? `${metaText} · ${speedText}` : (metaText || "—");
      }
    }
    syncUpdateFloatingBarVisibility();

    const topLine = document.getElementById("topbar-update-line");
    const topFill = document.getElementById("topbar-update-fill");
    if (topLine && topFill) {
      topLine.classList.toggle("visible", !!snap.active);
      topFill.classList.toggle("indeterminate", indeterminate);
      if (!indeterminate) topFill.style.width = `${pctNum}%`;
    }
  }

  function stopUpdateProgressPolling() {
    if (updateProgressTimer) {
      clearInterval(updateProgressTimer);
      updateProgressTimer = null;
    }
  }

  async function syncUpdateProgressOnce() {
    try {
      const res = await apiFetch("/api/updater/progress");
      const snap = await res.json();
      if (snap && snap.phase && snap.phase !== "idle") {
        renderUpdateProgress(snap);
        if (snap.active) {
          startUpdateProgressPolling();
        } else {
          stopUpdateProgressPolling();
          if (snap.phase === "error" && snap.error) {
            showToast(snap.error, null, 5000);
          }
        }
      }
    } catch (_) {}
  }

  let updateProgressInFlight = false;
  function startUpdateProgressPolling() {
    if (updateProgressTimer) return;
    updateProgressTimer = setInterval(async () => {
      if (document.hidden || updateProgressInFlight) return;
      updateProgressInFlight = true;
      try {
        const res = await apiFetch("/api/updater/progress");
        const snap = await res.json();
        renderUpdateProgress(snap);
        if (!snap.active) {
          stopUpdateProgressPolling();
          if (snap.phase === "error" && snap.error) {
            showToast(snap.error, null, 5000);
          } else if (snap.phase === "done" && snap.message) {
            showToast(snap.message, null, 4500);
          }
        }
      } catch (_) {
      } finally {
        updateProgressInFlight = false;
      }
    }, 250);
  }

  async function checkUpdatesUI() {
    const box = document.getElementById("update-check-banner");
    if (!box) return;
    box.style.display = "flex";
    box.textContent = L("Checking GitHub Releases...", "Vérification auprès de GitHub Releases...");
    try {
      const res = await apiFetch("/api/updater/check");
      const d = await res.json();
      box.replaceChildren();
      if (d.error) {
        box.textContent = d.error;
      } else if (d.update_available) {
        const sp = document.createElement("span");
        sp.style.color = "var(--gold-bright)";
        sp.textContent = L(
          `New version available: v${d.latest_version} (current: v${d.current_version})`,
          `Nouvelle version disponible : v${d.latest_version} (actuelle : v${d.current_version})`
        );
        const dlBtn = document.createElement("button");
        dlBtn.type = "button";
        dlBtn.className = "btn-gold";
        dlBtn.style.cssText = "height:28px;padding:0 12px;white-space:nowrap;";
        dlBtn.textContent = L(`Download & Install v${d.latest_version}`, `Télécharger et installer v${d.latest_version}`);
        dlBtn.addEventListener("click", () => triggerUpdate());
        box.appendChild(sp);
        box.appendChild(dlBtn);
      } else {
        const sp = document.createElement("span");
        sp.style.color = "var(--status-ok)";
        sp.textContent = L(
          `Singularity is up to date (v${d.current_version}).`,
          `Singularity est à jour (v${d.current_version}).`
        );
        box.appendChild(sp);
      }
    } catch (_) {
      box.textContent = L("Unable to check for updates.", "Impossible de vérifier les mises à jour.");
    }
  }

  async function triggerUpdate() {
    updateFloatingBarDismissed = false;
    renderUpdateProgress({
      phase: "checking",
      active: true,
      downloaded_bytes: 0,
      total_bytes: 0,
      percent: 0,
      speed_bps: 0,
      message: L("Connecting to GitHub Releases...", "Connexion à GitHub Releases...")
    });
    try {
      const res = await apiPost("/api/updater/run", {});
      const data = await res.json();
      if (data && data.progress) {
        renderUpdateProgress(data.progress);
      }
      startUpdateProgressPolling();
    } catch (_) {
      renderUpdateProgress({
        phase: "error",
        active: false,
        percent: 0,
        error: L("Unable to start update download.", "Impossible de démarrer le téléchargement de la mise à jour.")
      });
    }
  }

  async function clearBrowsingDataUI(clearTokens) {
    if (clearTokens) {
      if (!window.confirm(L(
        "Sign out of all accounts and remove all saved sessions?",
        "Déconnecter tous vos comptes et supprimer toutes les sessions enregistrées ?"
      ))) {
        return;
      }
    }
    if (!sendNativeIpc({ cmd: "clear_browsing_data", clear_tokens: clearTokens })) {
      if (clearTokens) {
        await apiPost("/api/history/clear", {});
        await apiPost("/api/tokens/clear_all", {});
        if (window.__v3 && window.__v3.refreshNtpRecentLinks) window.__v3.refreshNtpRecentLinks("clear");
      }
      await refreshHeaderState();
      showToast(clearTokens
        ? L("History and encrypted sessions cleared", "Historique et sessions chiffrées effacés")
        : L("Trackers, ad cookies, and malicious cookies purged (sessions kept)", "Nettoyage trackers/pubs/malveillants terminé (sessions conservées)"));
    }
  }

  function openClearDataModal() {
    const modal = document.getElementById("clear-data-modal");
    if (!modal) return;
    if (window.__v3 && typeof window.__v3.closeAllV3Popups === "function") {
      window.__v3.closeAllV3Popups(true);
    }
    const statusEl = document.getElementById("clear-data-status");
    if (statusEl) statusEl.textContent = "";
    const confirmBtn = document.getElementById("btn-clear-data-confirm");
    if (confirmBtn) confirmBtn.disabled = false;
    modal.classList.add("open");
    document.body.classList.remove("bar-only");
    if (window.__v3 && typeof window.__v3.syncOverlayState === "function") {
      window.__v3.syncOverlayState(false);
    } else {
      sendNativeIpc({ cmd: "set_overlay", open: true });
    }
    const rangeSel = document.getElementById("clear-data-range");
    if (rangeSel && typeof window.__sgRefreshSelect === "function") {
      window.__sgRefreshSelect(rangeSel);
    }
    setTimeout(() => {
      try { (confirmBtn || rangeSel)?.focus(); } catch (_) {}
    }, 30);
  }

  function closeClearDataModal() {
    const modal = document.getElementById("clear-data-modal");
    if (!modal || !modal.classList.contains("open")) return false;
    if (typeof window !== "undefined" && typeof window.__sgCloseCustomSelectMenus === "function") {
      window.__sgCloseCustomSelectMenus();
    }
    modal.classList.remove("open");
    if (window.__v3 && typeof window.__v3.syncOverlayState === "function") {
      window.__v3.syncOverlayState(false);
    } else {
      sendNativeIpc({ cmd: "set_overlay", open: anyOverlayActive() });
    }
    const settingsOpen = !!document.getElementById("settings-modal")?.classList.contains("open");
    if (!settingsOpen && !anyOverlayActive()) {
      syncViewportToActiveTab("activate");
    }
    return true;
  }

  async function submitClearBrowsingDataModal() {
    const rangeSel = document.getElementById("clear-data-range");
    const range = (rangeSel && rangeSel.value) ? String(rangeSel.value) : "all";
    const payload = {
      range,
      history: !!document.getElementById("cd-chk-history")?.checked,
      downloads: !!document.getElementById("cd-chk-downloads")?.checked,
      cookies: !!document.getElementById("cd-chk-cookies")?.checked,
      cache: !!document.getElementById("cd-chk-cache")?.checked,
      site_permissions: !!document.getElementById("cd-chk-site-permissions")?.checked,
      auth_tokens: !!document.getElementById("cd-chk-auth-tokens")?.checked,
    };
    const statusEl = document.getElementById("clear-data-status");
    if (!payload.history && !payload.downloads && !payload.cookies && !payload.cache && !payload.site_permissions && !payload.auth_tokens) {
      if (statusEl) statusEl.textContent = L("Select at least one category to clear.", "Sélectionnez au moins une catégorie à effacer.");
      return null;
    }
    const confirmBtn = document.getElementById("btn-clear-data-confirm");
    if (confirmBtn) confirmBtn.disabled = true;
    try {
      const res = await apiPost("/api/privacy/clear_browsing_data", payload);
      const data = await res.json().catch(() => ({ ok: false }));
      if (!data || data.ok === false) {
        if (statusEl) statusEl.textContent = (data && data.error) || L("Failed to clear browsing data.", "Échec de l'effacement des données.");
        return data;
      }
      if (payload.history && window.__v3 && typeof window.__v3.refreshNtpRecentLinks === "function") {
        window.__v3.refreshNtpRecentLinks("clear");
      }
      if (typeof refreshHeaderState === "function") {
        await refreshHeaderState();
      }
      if (typeof window.__sgLoadPrivacyCookies === "function") {
        window.__sgLoadPrivacyCookies();
      }
      closeClearDataModal();
      showToast(L("Selected browsing data cleared", "Données de navigation sélectionnées effacées"));
      return data;
    } catch (_) {
      if (statusEl) statusEl.textContent = L("Failed to clear browsing data.", "Échec de l'effacement des données.");
      return null;
    } finally {
      if (confirmBtn) confirmBtn.disabled = false;
    }
  }

  /* --- TAB 2: ENCRYPTED ROAMING\.SINGULARITY TOKENS --- */
  function connectProviderLogin(url, title) {
    createNewTab(url, title);
    showToast(L("Sign in: your session tokens will be encrypted automatically in .singularity", "Connectez-vous : vos tokens seront chiffrés automatiquement dans .singularity"));
  }

  function forceSyncTokens() {
    if (!sendNativeIpc({ cmd: "sync_tokens" })) {
      loadTokensPanel();
      showToast(L("Sync completed", "Synchronisation terminée"));
    }
  }

  async function loadTokensPanel() {
    try {
      const res = await apiFetch("/api/tokens/list");
      const d = await res.json();
      const pathEl = document.getElementById("tok-file-path");
      if (pathEl) pathEl.textContent = d.roaming_tokens_file || "";
      const cipherEl = document.getElementById("tok-cipher-label");
      if (cipherEl) cipherEl.textContent = L("Active cipher: ", "Chiffrement actif : ") + (d.cipher || "");
      const list = document.getElementById("tok-list");
      if (!list) return;
      list.replaceChildren();
      if (!d.items || d.items.length === 0) {
        const empty = document.createElement("div");
        empty.style.fontSize = "12px";
        empty.style.color = "var(--text-muted)";
        empty.textContent = L(
          "No saved sessions yet. Sign in to Google, Microsoft, GitHub, or Discord to automatically encrypt your session tokens.",
          "Aucune session enregistrée pour le moment. Connectez-vous à Google, Microsoft, GitHub ou Discord pour chiffrer automatiquement vos tokens de session."
        );
        list.appendChild(empty);
        return;
      }
      for (const it of d.items) {
        const row = document.createElement("div");
        row.className = "token-row";

        const meta = document.createElement("div");
        meta.style.cssText = "display:flex;align-items:center;gap:10px;flex-wrap:wrap;";

        const badge = document.createElement("span");
        badge.className = "prov-badge";
        badge.textContent = it.provider || "";
        meta.appendChild(badge);

        const nameEl = document.createElement("span");
        nameEl.style.fontWeight = "500";
        nameEl.textContent = it.token_name || "";
        meta.appendChild(nameEl);

        const domEl = document.createElement("span");
        domEl.style.cssText = "font-size:11px;color:var(--text-muted);";
        domEl.textContent = it.domain || "";
        meta.appendChild(domEl);

        const maskEl = document.createElement("span");
        maskEl.className = "mono-val";
        maskEl.style.fontSize = "11px";
        maskEl.textContent = it.masked_preview || "";
        meta.appendChild(maskEl);

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn-subtle btn-danger";
        delBtn.style.height = "26px";
        delBtn.textContent = L("Remove", "Supprimer");
        delBtn.addEventListener("click", () => purgeTokenItem(it.id));

        row.appendChild(meta);
        row.appendChild(delBtn);
        list.appendChild(row);
      }
    } catch (_) {}
  }

  async function addManualEncryptedToken() {
    const prov = document.getElementById("manual-tok-provider")?.value || "custom";
    const dom = document.getElementById("manual-tok-domain")?.value || "local.oauth";
    const name = document.getElementById("manual-tok-name")?.value || "oauth_token";
    const secEl = document.getElementById("manual-tok-secret");
    const sec = secEl ? (secEl.value || "") : "";
    if (!sec.trim()) { showToast(L("Enter a token to encrypt", "Saisissez un token à chiffrer")); return; }
    try {
      const res = await apiPost("/api/tokens/add_manual", {
        provider: prov,
        domain: dom,
        name: name,
        secret: sec
      });
      const d = await res.json().catch(() => ({}));
      if (!res.ok || d.error) { showToast(d.error || L("Failed to encrypt token", "Échec du chiffrement du token")); return; }
      if (secEl) secEl.value = "";
      await loadTokensPanel();
      await refreshHeaderState();
      showToast(L("Token encrypted in .singularity/tokens.enc", "Token chiffré dans .singularity/tokens.enc"));
    } catch (_) {
      showToast(L("Failed to encrypt token", "Échec du chiffrement du token"));
    }
  }

  async function purgeTokenItem(targetId) {
    if (!sendNativeIpc({ cmd: "purge_provider_tokens", target: targetId })) {
      await apiPost("/api/tokens/delete", { target: targetId });
      await loadTokensPanel();
      await refreshHeaderState();
    }
  }

  /* --- TAB 3: BOOKMARKS & HISTORY (2-COLUMN HIERARCHICAL MANAGER) --- */
  let cachedBookmarkBrowsers = null;
  let bmMgrActiveFolderId = "bookmark_bar";
  const bmMgrExpandedFolders = new Set(["bookmark_bar", "other_bookmarks"]);
  const bmMgrTreeCache = new Map();
  const bmMgrNodesById = new Map();
  let bmMgrCanUndo = false;
  let bmMgrCanRedo = false;
  let bmMgrEditingNode = null;
  let bmMgrLoadSeq = 0;
  let bmMgrSearchSeq = 0;

  function bmMgrRootMeta(rootId) {
    if (rootId === "other_bookmarks") {
      return { id: "other_bookmarks", parent_id: null, kind: "folder", title: L("Other Bookmarks", "Autres favoris"), isRoot: true };
    }
    return { id: "bookmark_bar", parent_id: null, kind: "folder", title: L("Bookmarks Bar", "Barre de favoris"), isRoot: true };
  }

  function bmMgrIsRootId(id) {
    return id === "bookmark_bar" || id === "other_bookmarks" || id === "mobile_bookmarks" || id === "trash";
  }

  function bmMgrSyncToolbarButtons() {
    const undoBtn = document.getElementById("btn-bm-undo");
    const redoBtn = document.getElementById("btn-bm-redo");
    if (undoBtn) undoBtn.disabled = !bmMgrCanUndo;
    if (redoBtn) redoBtn.disabled = !bmMgrCanRedo;
  }

  function bmMgrCollectFolderOptions(excludeId) {
    const excluded = new Set();
    if (excludeId) {
      const markSubtree = (fid, depth) => {
        if (depth > 32 || excluded.has(fid)) return;
        excluded.add(fid);
        const kids = bmMgrTreeCache.get(fid) || [];
        for (const k of kids) {
          if (k && k.kind === "folder") markSubtree(k.id, depth + 1);
        }
      };
      markSubtree(excludeId, 0);
    }
    const opts = [];
    const walk = (folderId, prefix, depth) => {
      if (depth > 24 || excluded.has(folderId)) return;
      const meta = bmMgrIsRootId(folderId) ? bmMgrRootMeta(folderId) : bmMgrNodesById.get(folderId);
      const label = prefix ? `${prefix} / ${(meta && meta.title) || folderId}` : ((meta && meta.title) || folderId);
      opts.push({ id: folderId, label });
      const kids = bmMgrTreeCache.get(folderId) || [];
      for (const child of kids) {
        if (child && child.kind === "folder" && !excluded.has(child.id)) {
          walk(child.id, label, depth + 1);
        }
      }
    };
    walk("bookmark_bar", "", 0);
    walk("other_bookmarks", "", 0);
    return opts;
  }

  async function bmMgrLoadTreeRecursive() {
    const mySeq = ++bmMgrLoadSeq;
    const nextTree = new Map();
    const nextNodes = new Map();
    const visited = new Set();
    nextNodes.set("bookmark_bar", bmMgrRootMeta("bookmark_bar"));
    nextNodes.set("other_bookmarks", bmMgrRootMeta("other_bookmarks"));

    let canUndo = bmMgrCanUndo;
    let canRedo = bmMgrCanRedo;
    let urlCount = 0;

    const loadFolder = async (folderId, depth) => {
      if (depth > 20 || visited.has(folderId)) return;
      visited.add(folderId);
      try {
        const res = await apiFetch("/api/bookmarks/tree?parent_id=" + encodeURIComponent(folderId));
        if (!res.ok) return;
        const data = await res.json();
        if (mySeq !== bmMgrLoadSeq) return;
        if (typeof data.can_undo === "boolean") canUndo = data.can_undo;
        if (typeof data.can_redo === "boolean") canRedo = data.can_redo;
        const children = Array.isArray(data.children) ? data.children : [];
        nextTree.set(folderId, children);
        const subFolders = [];
        for (const node of children) {
          if (!node || !node.id) continue;
          const normalized = Object.assign({}, node, { parent_id: node.parent_id || folderId });
          nextNodes.set(normalized.id, normalized);
          if (normalized.kind === "folder") {
            subFolders.push(normalized.id);
          } else if (normalized.kind === "url") {
            urlCount++;
          }
        }
        for (const subId of subFolders) {
          await loadFolder(subId, depth + 1);
          if (mySeq !== bmMgrLoadSeq) return;
        }
      } catch (_) {}
    };

    await loadFolder("bookmark_bar", 0);
    if (mySeq !== bmMgrLoadSeq) return false;
    await loadFolder("other_bookmarks", 0);
    if (mySeq !== bmMgrLoadSeq) return false;

    bmMgrTreeCache.clear();
    nextTree.forEach((v, k) => bmMgrTreeCache.set(k, v));
    bmMgrNodesById.clear();
    nextNodes.forEach((v, k) => bmMgrNodesById.set(k, v));
    bmMgrCanUndo = canUndo;
    bmMgrCanRedo = canRedo;
    if (!bmMgrNodesById.has(bmMgrActiveFolderId)) {
      bmMgrActiveFolderId = "bookmark_bar";
    }
    bmMgrSyncToolbarButtons();

    const badge = document.getElementById("bm-count-badge");
    if (badge) {
      const displayCount = urlCount > 0 ? urlCount : currentBookmarks.length;
      badge.textContent = L(`${displayCount} saved`, `${displayCount} favoris`);
    }
    return true;
  }

  function bmMgrRenderFolderTree() {
    const treeBox = document.getElementById("bm-folder-tree");
    if (!treeBox) return;
    const frag = document.createDocumentFragment();

    const renderFolderNode = (folderId, depth) => {
      const isRoot = bmMgrIsRootId(folderId);
      const node = isRoot ? bmMgrRootMeta(folderId) : bmMgrNodesById.get(folderId);
      if (!node) return;
      const children = bmMgrTreeCache.get(folderId) || [];
      const subFolders = children.filter((c) => c && c.kind === "folder");
      const hasSubFolders = subFolders.length > 0;
      const isExpanded = bmMgrExpandedFolders.has(folderId);

      const row = document.createElement("div");
      row.className = "bm-tree-row" + (bmMgrActiveFolderId === folderId ? " active" : "");
      row.setAttribute("role", "treeitem");
      row.setAttribute("aria-expanded", hasSubFolders ? (isExpanded ? "true" : "false") : "false");
      row.dataset.folderId = folderId;
      row.style.paddingLeft = (8 + depth * 14) + "px";

      const twisty = document.createElement("button");
      twisty.type = "button";
      twisty.className = "bm-tree-twisty" + (hasSubFolders ? "" : " empty");
      twisty.textContent = isExpanded ? "▾" : "▸";
      twisty.setAttribute("aria-label", isExpanded ? L("Collapse folder", "Replier le dossier") : L("Expand folder", "Déplier le dossier"));
      twisty.addEventListener("click", (e) => {
        e.stopPropagation();
        if (!hasSubFolders) return;
        if (bmMgrExpandedFolders.has(folderId)) bmMgrExpandedFolders.delete(folderId);
        else bmMgrExpandedFolders.add(folderId);
        bmMgrRenderFolderTree();
      });
      row.appendChild(twisty);
      row.appendChild(createFolderSvgNode());

      const label = document.createElement("span");
      label.className = "bm-tree-label";
      label.textContent = node.title || L("Folder", "Dossier");
      label.title = node.title || "";
      row.appendChild(label);

      if (!isRoot) {
        const actions = document.createElement("span");
        actions.className = "bm-tree-actions";

        const renBtn = document.createElement("button");
        renBtn.type = "button";
        renBtn.className = "bm-mini-btn";
        renBtn.textContent = "✎";
        renBtn.title = L("Rename or move folder", "Renommer ou déplacer le dossier");
        renBtn.addEventListener("click", (e) => {
          e.stopPropagation();
          bmMgrOpenEditPanel(node);
        });

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "bm-mini-btn danger";
        delBtn.textContent = "✕";
        delBtn.title = L("Delete folder", "Supprimer le dossier");
        delBtn.addEventListener("click", (e) => {
          e.stopPropagation();
          deleteBookmarkById(folderId);
        });

        actions.appendChild(renBtn);
        actions.appendChild(delBtn);
        row.appendChild(actions);
      }

      row.addEventListener("click", () => bmMgrNavigateFolder(folderId, true, hasSubFolders));

      frag.appendChild(row);
      if (hasSubFolders && isExpanded) {
        for (const sub of subFolders) {
          renderFolderNode(sub.id, depth + 1);
        }
      }
    };

    renderFolderNode("bookmark_bar", 0);
    renderFolderNode("other_bookmarks", 0);
    treeBox.replaceChildren(frag);
  }

  function bmMgrNavigateFolder(folderId, clearFilter, expand) {
    bmMgrActiveFolderId = folderId;
    if (expand) bmMgrExpandedFolders.add(folderId);
    if (clearFilter) {
      const filterEl = document.getElementById("bm-filter-input");
      if (filterEl && filterEl.value.trim()) filterEl.value = "";
    }
    bmMgrCloseEditPanel();
    bmMgrRenderFolderTree();
    bmMgrRenderBreadcrumb("");
    bmMgrRenderActiveItems();
  }

  function bmMgrRenderBreadcrumb(searchQuery) {
    const bc = document.getElementById("bm-breadcrumb");
    if (!bc) return;
    const frag = document.createDocumentFragment();
    if (searchQuery) {
      const lbl = document.createElement("span");
      lbl.className = "bm-crumb-btn current";
      lbl.textContent = L(`Search: "${searchQuery}"`, `Recherche : « ${searchQuery} »`);
      frag.appendChild(lbl);
      bc.replaceChildren(frag);
      return;
    }

    const chain = [];
    let curId = bmMgrActiveFolderId;
    const seen = new Set();
    while (curId && !seen.has(curId)) {
      seen.add(curId);
      const node = bmMgrIsRootId(curId) ? bmMgrRootMeta(curId) : bmMgrNodesById.get(curId);
      if (!node) break;
      chain.unshift(node);
      curId = node.parent_id;
    }
    if (chain.length === 0) {
      chain.push(bmMgrRootMeta("bookmark_bar"));
    }

    chain.forEach((crumb, idx) => {
      if (idx > 0) {
        const sep = document.createElement("span");
        sep.className = "bm-crumb-sep";
        sep.textContent = "/";
        frag.appendChild(sep);
      }
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "bm-crumb-btn" + (idx === chain.length - 1 ? " current" : "");
      btn.textContent = crumb.title || crumb.id;
      btn.addEventListener("click", () => bmMgrNavigateFolder(crumb.id, false, true));
      frag.appendChild(btn);
    });
    bc.replaceChildren(frag);
  }

  function bmMgrCloseEditPanel() {
    bmMgrEditingNode = null;
    const panel = document.getElementById("bm-edit-panel");
    if (panel) panel.style.display = "none";
  }

  function bmMgrOpenEditPanel(node) {
    if (!node || !node.id || bmMgrIsRootId(node.id)) return;
    bmMgrEditingNode = Object.assign({}, node);
    const panel = document.getElementById("bm-edit-panel");
    const heading = document.getElementById("bm-edit-panel-title");
    const titleInp = document.getElementById("bm-edit-title");
    const urlInp = document.getElementById("bm-edit-url");
    const parentSel = document.getElementById("bm-edit-parent");
    if (!panel || !titleInp || !urlInp || !parentSel) return;

    const isFolder = node.kind === "folder";
    if (heading) {
      heading.textContent = isFolder
        ? L("Edit folder", "Modifier le dossier")
        : L("Edit bookmark", "Modifier le favori");
    }
    titleInp.value = node.title || "";
    urlInp.value = node.url || "";
    urlInp.style.display = isFolder ? "none" : "";

    const opts = bmMgrCollectFolderOptions(isFolder ? node.id : null);
    parentSel.replaceChildren();
    for (const opt of opts) {
      const o = document.createElement("option");
      o.value = opt.id;
      o.textContent = opt.label;
      parentSel.appendChild(o);
    }
    const targetParent = node.parent_id || bmMgrActiveFolderId || "bookmark_bar";
    parentSel.value = opts.some((o) => o.id === targetParent) ? targetParent : "bookmark_bar";
    if (typeof window.__sgRefreshSelect === "function") {
      window.__sgRefreshSelect(parentSel);
    }

    panel.style.display = "flex";
    titleInp.focus();
    titleInp.select();
  }

  async function bmMgrSaveEditPanel() {
    if (!bmMgrEditingNode || !bmMgrEditingNode.id) return;
    const titleInp = document.getElementById("bm-edit-title");
    const urlInp = document.getElementById("bm-edit-url");
    const parentSel = document.getElementById("bm-edit-parent");
    const isFolder = bmMgrEditingNode.kind === "folder";
    const newTitle = (titleInp ? titleInp.value : "").trim();
    const newUrl = (urlInp ? urlInp.value : "").trim();
    const newParent = (parentSel ? parentSel.value : "") || "bookmark_bar";

    if (!newTitle) {
      showToast(L("Title cannot be empty", "Le titre ne peut pas être vide"));
      return;
    }
    if (!isFolder && !newUrl) {
      showToast(L("URL cannot be empty", "L'URL ne peut pas être vide"));
      return;
    }

    try {
      const updatePayload = isFolder
        ? { id: bmMgrEditingNode.id, title: newTitle }
        : { id: bmMgrEditingNode.id, title: newTitle, url: newUrl };
      const updRes = await apiPost("/api/bookmarks/update", updatePayload);
      const updJson = await updRes.json().catch(() => ({}));
      if (!updRes.ok || updJson.error) {
        showToast(updJson.error || L("Failed to update bookmark", "Échec de la mise à jour du favori"));
        return;
      }

      const oldParent = bmMgrEditingNode.parent_id || bmMgrActiveFolderId || "bookmark_bar";
      if (newParent && newParent !== oldParent) {
        const mvRes = await apiPost("/api/bookmarks/move", {
          id: bmMgrEditingNode.id,
          parent_id: newParent,
          position: 0
        });
        const mvJson = await mvRes.json().catch(() => ({}));
        if (!mvRes.ok || mvJson.error) {
          showToast(mvJson.error || L("Failed to move bookmark", "Échec du déplacement du favori"));
          return;
        }
        bmMgrExpandedFolders.add(newParent);
      }

      bmMgrCloseEditPanel();
      await bmMgrAfterMutation();
      showToast(isFolder ? L("Folder updated", "Dossier mis à jour") : L("Bookmark updated", "Favori mis à jour"));
    } catch (_) {
      showToast(L("Failed to save changes", "Impossible d'enregistrer les modifications"));
    }
  }

  async function bmMgrCreateFolderFromBar() {
    const inp = document.getElementById("bm-new-folder-input");
    const bar = document.getElementById("bm-new-folder-bar");
    const title = (inp ? inp.value : "").trim();
    if (!title) {
      showToast(L("Enter a folder name", "Entrez un nom de dossier"));
      return;
    }
    try {
      const res = await apiPost("/api/bookmarks/create", {
        is_folder: true,
        parent_id: bmMgrActiveFolderId || "bookmark_bar",
        title
      });
      const d = await res.json().catch(() => ({}));
      if (!res.ok || d.error) {
        showToast(d.error || L("Failed to create folder", "Échec de la création du dossier"));
        return;
      }
      if (inp) inp.value = "";
      if (bar) bar.style.display = "none";
      bmMgrExpandedFolders.add(bmMgrActiveFolderId || "bookmark_bar");
      if (d.id) bmMgrExpandedFolders.add(d.id);
      await bmMgrAfterMutation();
      showToast(L(`Folder "${title}" created`, `Dossier « ${title} » créé`));
    } catch (_) {
      showToast(L("Failed to create folder", "Échec de la création du dossier"));
    }
  }

  async function bmMgrUndo() {
    try {
      const res = await apiPost("/api/bookmarks/undo", {});
      const d = await res.json().catch(() => ({}));
      if (Array.isArray(d.bookmarks)) currentBookmarks = d.bookmarks;
      await bmMgrAfterMutation();
      if (d.ok) showToast(L("Undid last bookmark change", "Dernière modification annulée"));
    } catch (_) {
      showToast(L("Undo failed", "Échec de l'annulation"));
    }
  }

  async function bmMgrRedo() {
    try {
      const res = await apiPost("/api/bookmarks/redo", {});
      const d = await res.json().catch(() => ({}));
      if (Array.isArray(d.bookmarks)) currentBookmarks = d.bookmarks;
      await bmMgrAfterMutation();
      if (d.ok) showToast(L("Redid bookmark change", "Modification rétablie"));
    } catch (_) {
      showToast(L("Redo failed", "Échec du rétablissement"));
    }
  }

  async function bmMgrMergeDuplicates() {
    try {
      const res = await apiPost("/api/bookmarks/merge_duplicates", {});
      const d = await res.json().catch(() => ({}));
      if (Array.isArray(d.bookmarks)) currentBookmarks = d.bookmarks;
      const merged = Number(d.merged || 0);
      await bmMgrAfterMutation();
      showToast(
        merged > 0
          ? L(`Merged ${merged} duplicate bookmark(s)`, `${merged} doublon(s) fusionné(s)`)
          : L("No duplicate bookmarks found", "Aucun favori en double trouvé")
      );
    } catch (_) {
      showToast(L("Duplicate merge failed", "Échec de la fusion des doublons"));
    }
  }

  async function bmMgrAfterMutation() {
    try {
      await refreshHeaderState(true);
    } catch (_) {}
    renderBookmarksStrip();
    await renderBookmarksSheetList();
    if (window.__v3 && window.__v3.refreshNtpRecentLinks) {
      window.__v3.refreshNtpRecentLinks(true);
    }
  }

  function bmMgrRenderItemRows(items, q) {
    const bmBox = document.getElementById("bm-sheet-list");
    if (!bmBox) return;
    const filtered = (items || []).filter((n) => n && n.kind !== "separator");
    if (filtered.length === 0) {
      const empty = document.createElement("div");
      empty.style.cssText = "font-size:12px;color:var(--text-muted);padding:10px 4px;";
      empty.textContent = q
        ? L("No bookmarks match this filter.", "Aucun favori ne correspond à cette recherche.")
        : L("This folder is empty. Add a bookmark or subfolder above, or import a .html / .json file.", "Ce dossier est vide. Ajoutez un favori ou sous-dossier ci-dessus, ou importez un fichier .html / .json.");
      bmBox.replaceChildren(empty);
      return;
    }

    const folders = filtered.filter((n) => n.kind === "folder");
    const links = filtered.filter((n) => n.kind !== "folder");
    const ordered = folders.concat(links);
    const frag = document.createDocumentFragment();

    for (const item of ordered.slice(0, 300)) {
      const isFolder = item.kind === "folder";
      const row = document.createElement("div");
      row.className = "token-row bm-item-row";

      const main = document.createElement("div");
      main.className = "bm-item-main";
      if (isFolder) {
        main.appendChild(createFolderSvgNode());
        const titleEl = document.createElement("span");
        titleEl.className = "bm-item-title";
        titleEl.textContent = item.title || L("Folder", "Dossier");
        main.appendChild(titleEl);
        const kidsCount = (bmMgrTreeCache.get(item.id) || []).length;
        const metaEl = document.createElement("span");
        metaEl.className = "mono-val bm-item-url";
        metaEl.textContent = L(`${kidsCount} item(s)`, `${kidsCount} élément(s)`);
        main.appendChild(metaEl);
        main.addEventListener("click", () => bmMgrNavigateFolder(item.id, true, true));
      } else {
        main.appendChild(createBookmarkIconNode(item.url));
        const titleEl = document.createElement("span");
        titleEl.className = "bm-item-title";
        titleEl.textContent = item.title || item.url;
        main.appendChild(titleEl);
        const urlEl = document.createElement("span");
        urlEl.className = "mono-val bm-item-url";
        urlEl.textContent = item.url || "";
        main.appendChild(urlEl);
        main.addEventListener("click", () => {
          createNewTab(item.url, item.title);
        });
      }

      const actions = document.createElement("div");
      actions.className = "bm-item-actions";

      if (!isFolder) {
        const openBtn = document.createElement("button");
        openBtn.type = "button";
        openBtn.className = "btn-subtle";
        openBtn.textContent = L("Open", "Ouvrir");
        openBtn.addEventListener("click", () => createNewTab(item.url, item.title));
        actions.appendChild(openBtn);
      }

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn-subtle";
      editBtn.textContent = L("Edit", "Éditer");
      editBtn.addEventListener("click", () => bmMgrOpenEditPanel(item));
      actions.appendChild(editBtn);

      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "btn-subtle btn-danger";
      rmBtn.textContent = L("Remove", "Supprimer");
      rmBtn.addEventListener("click", () => deleteBookmarkById(item.id));
      actions.appendChild(rmBtn);

      row.appendChild(main);
      row.appendChild(actions);
      frag.appendChild(row);
    }
    bmBox.replaceChildren(frag);
  }

  async function bmMgrRenderActiveItems() {
    const filterEl = document.getElementById("bm-filter-input");
    const q = (filterEl ? filterEl.value : "").trim();
    bmMgrRenderBreadcrumb(q);
    if (q) {
      const mySearch = ++bmMgrSearchSeq;
      try {
        const res = await apiFetch("/api/bookmarks/search?q=" + encodeURIComponent(q));
        if (mySearch !== bmMgrSearchSeq) return;
        if (res.ok) {
          const data = await res.json();
          if (mySearch !== bmMgrSearchSeq) return;
          bmMgrRenderItemRows(Array.isArray(data.items) ? data.items : [], q);
          return;
        }
      } catch (_) {}
      if (mySearch !== bmMgrSearchSeq) return;
      const ql = q.toLowerCase();
      const fallback = currentBookmarks
        .filter((b) => (b.title || "").toLowerCase().includes(ql) || (b.url || "").toLowerCase().includes(ql))
        .map((b) => ({ id: b.id, kind: "url", title: b.title, url: b.url, parent_id: "bookmark_bar" }));
      bmMgrRenderItemRows(fallback, q);
      return;
    }
    const children = bmMgrTreeCache.get(bmMgrActiveFolderId) || [];
    if (children.length === 0 && bmMgrActiveFolderId === "bookmark_bar" && currentBookmarks.length > 0 && bmMgrTreeCache.size === 0) {
      bmMgrRenderItemRows(
        currentBookmarks.map((b) => ({ id: b.id, kind: "url", title: b.title, url: b.url, parent_id: "bookmark_bar" })),
        ""
      );
      return;
    }
    bmMgrRenderItemRows(children, "");
  }

  async function renderBookmarksSheetList() {
    const bmBox = document.getElementById("bm-sheet-list");
    if (!bmBox) return;
    const loaded = await bmMgrLoadTreeRecursive();
    if (!loaded) return;
    bmMgrRenderFolderTree();
    await bmMgrRenderActiveItems();
  }

  async function loadBookmarkImportBrowsers(forceRefresh) {
    const box = document.getElementById("bm-import-browsers-list");
    if (!box) return;
    if (forceRefresh || !cachedBookmarkBrowsers) {
      box.replaceChildren();
      const loading = document.createElement("div");
      loading.style.cssText = "font-size:12px;color:var(--text-muted);padding:4px 0;";
      loading.textContent = L("Scanning installed browsers...", "Recherche des navigateurs installés...");
      box.appendChild(loading);
      try {
        const res = await apiFetch("/api/import/browsers");
        const data = await res.json();
        cachedBookmarkBrowsers = Array.isArray(data.browsers) ? data.browsers : [];
      } catch (_) {
        cachedBookmarkBrowsers = [];
      }
    }
    box.replaceChildren();
    if (!cachedBookmarkBrowsers || cachedBookmarkBrowsers.length === 0) {
      const empty = document.createElement("div");
      empty.style.cssText = "font-size:12px;color:var(--text-muted);padding:4px 0;";
      empty.textContent = L(
        "No other installed browser profiles detected. Use 'Import file (.html / .json)' to import exported bookmarks.",
        "Aucun autre navigateur installé détecté. Utilisez « Importer un fichier (.html / .json) » pour importer vos favoris exportés."
      );
      box.appendChild(empty);
      return;
    }
    for (const b of cachedBookmarkBrowsers) {
      const row = document.createElement("div");
      row.className = "token-row";
      row.style.cssText = "padding:7px 10px;";

      const info = document.createElement("div");
      info.style.cssText = "display:flex;align-items:center;gap:8px;min-width:0;";
      const dot = document.createElement("span");
      dot.style.cssText = `width:8px;height:8px;border-radius:50%;flex-shrink:0;background:${b.accent || "#d4a853"};`;
      const nameEl = document.createElement("span");
      nameEl.style.fontWeight = "500";
      nameEl.textContent = b.name;
      const countEl = document.createElement("span");
      countEl.className = "mono-val";
      countEl.style.fontSize = "11px";
      countEl.textContent = L(
        `${b.bookmarks_count || 0} bookmarks`,
        `${b.bookmarks_count || 0} favoris`
      );
      info.appendChild(dot);
      info.appendChild(nameEl);
      info.appendChild(countEl);

      const impBtn = document.createElement("button");
      impBtn.type = "button";
      impBtn.className = "btn-subtle";
      impBtn.style.height = "26px";
      impBtn.disabled = !b.bookmarks_count;
      impBtn.textContent = b.bookmarks_count
        ? L("Import bookmarks", "Importer les favoris")
        : L("None", "Aucun");
      impBtn.addEventListener("click", () => importBookmarksFromBrowser(b.id, b.name, impBtn));

      row.appendChild(info);
      row.appendChild(impBtn);
      box.appendChild(row);
    }
  }

  async function importBookmarksFromBrowser(browserId, browserName, btnEl) {
    if (btnEl) btnEl.disabled = true;
    try {
      const res = await apiPost("/api/import/execute", {
        browser_ids: [browserId],
        import_tabs: false,
        import_bookmarks: true
      });
      const d = await res.json();
      if (Array.isArray(d.bookmarks)) {
        currentBookmarks = d.bookmarks;
      }
      await bmMgrAfterMutation();
      const added = Number(d.imported_bookmarks_count || 0);
      showToast(
        added > 0
          ? L(`${added} bookmarks imported from ${browserName}`, `${added} favoris importés depuis ${browserName}`)
          : L(`All bookmarks from ${browserName} are already imported`, `Tous les favoris de ${browserName} sont déjà importés`)
      );
    } catch (_) {
      showToast(L("Bookmark import failed", "Échec de l'import des favoris"));
    } finally {
      if (btnEl) btnEl.disabled = false;
    }
  }

  async function handleBookmarksFileSelected(inputEl) {
    const file = inputEl && inputEl.files && inputEl.files[0];
    if (!file) return;
    try {
      let text = await file.text();
      // Strip embedded base64 favicon blobs from Chrome/Firefox HTML exports to keep upload instant
      text = text.replace(/\s+ICON=(?:"data:[^"]*"|'data:[^']*')/gi, "");
      if (text.length > 7_500_000) {
        showToast(L("Bookmarks file is too large (max 7.5 MB)", "Fichier de favoris trop volumineux (max 7,5 Mo)"));
        return;
      }
      const lowerName = String(file.name || "").toLowerCase();
      const isJsonFile = lowerName.endsWith(".json") || (!lowerName.endsWith(".html") && !lowerName.endsWith(".htm") && text.trimStart().startsWith("{"));
      if (isJsonFile) {
        const res = await apiPost("/api/bookmarks/import-file", {
          filename: file.name || "bookmarks.json",
          content: text
        });
        const d = await res.json();
        if (!res.ok || d.error) {
          showToast(d.error || L("Invalid bookmarks file", "Fichier de favoris invalide"));
          return;
        }
        if (Array.isArray(d.bookmarks)) currentBookmarks = d.bookmarks;
        await bmMgrAfterMutation();
        const added = Number(d.imported_count || 0);
        const dupes = Number(d.skipped_duplicates || 0);
        if (added > 0) {
          showToast(L(`${added} bookmarks imported from ${file.name}`, `${added} favoris importés depuis ${file.name}`));
        } else if (dupes > 0) {
          showToast(L(`All ${dupes} bookmarks from ${file.name} were already saved`, `Les ${dupes} favoris de ${file.name} étaient déjà enregistrés`));
        } else {
          showToast(L("No valid HTTP/HTTPS bookmarks found in this file", "Aucun favori HTTP/HTTPS valide trouvé dans ce fichier"));
        }
      } else {
        const res = await apiPost("/api/bookmarks/import_netscape", {
          html: text
        });
        const d = await res.json();
        if (!res.ok || d.error) {
          showToast(d.error || L("Invalid Netscape HTML bookmarks file", "Fichier HTML de favoris invalide"));
          return;
        }
        if (Array.isArray(d.bookmarks)) currentBookmarks = d.bookmarks;
        await bmMgrAfterMutation();
        const imported = Number(d.imported || 0);
        if (imported > 0) {
          showToast(L(
            `${imported} bookmark node(s) imported from ${file.name}`,
            `${imported} élément(s) de favoris importé(s) depuis ${file.name}`
          ));
        } else {
          showToast(L(
            "No valid HTTP/HTTPS bookmarks found in this file",
            "Aucun favori HTTP/HTTPS valide trouvé dans ce fichier"
          ));
        }
      }
    } catch (_) {
      showToast(L("Failed reading bookmarks file", "Impossible de lire le fichier de favoris"));
    } finally {
      if (inputEl) inputEl.value = "";
    }
  }

  async function exportBookmarksToHtml() {
    try {
      let res = await apiFetch("/api/bookmarks/export_netscape");
      if (!res.ok) {
        res = await apiFetch("/api/bookmarks/export-html");
      }
      if (!res.ok) throw new Error("export failed");
      const html = await res.text();
      const blob = new Blob([html], { type: "text/html;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "singularity-bookmarks.html";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast(L("Exported singularity-bookmarks.html", "Favoris exportés dans singularity-bookmarks.html"));
    } catch (_) {
      showToast(L("Export failed", "Échec de l'exportation"));
    }
  }

  async function loadBookmarksAndHistoryPanel() {
    renderBookmarksSheetList();
    loadBookmarkImportBrowsers(false);

    try {
      const hRes = await apiFetch("/api/history/list");
      const hist = await hRes.json();
      const hBox = document.getElementById("hist-sheet-list");
      hBox.replaceChildren();
      if (!hist || hist.length === 0) {
        const empty = document.createElement("div");
        empty.style.cssText = "font-size:12px;color:var(--text-muted);";
        empty.textContent = L("No browsing history recorded.", "Aucun historique enregistré.");
        hBox.appendChild(empty);
      } else {
        for (const h of hist.slice(0, 80)) {
          const row = document.createElement("div");
          row.className = "token-row";
          row.style.cssText = "padding:7px 10px;cursor:pointer;";
          row.addEventListener("click", () => {
            createNewTab(h.url, h.title);
          });

          const tEl = document.createElement("span");
          tEl.style.fontWeight = "500";
          tEl.textContent = h.title || h.url;
          row.appendChild(tEl);

          const uEl = document.createElement("span");
          uEl.className = "mono-val";
          uEl.style.fontSize = "11px";
          uEl.textContent = h.url || "";
          row.appendChild(uEl);
          hBox.appendChild(row);
        }
      }
    } catch (_) {}
  }

  async function addBookmarkFromSheet() {
    const titleEl = document.getElementById("bm-new-title");
    const urlEl = document.getElementById("bm-new-url");
    const t = titleEl ? titleEl.value.trim() : "";
    const u = urlEl ? urlEl.value.trim() : "";
    if (!u) return;
    try {
      const res = await apiPost("/api/bookmarks/create", {
        is_folder: false,
        parent_id: bmMgrActiveFolderId || "bookmark_bar",
        title: t || u,
        url: u
      });
      const d = await res.json().catch(() => ({}));
      if (!res.ok || d.error) {
        showToast(d.error || L("Invalid bookmark URL", "URL de favori invalide"));
        return;
      }
      if (Array.isArray(d.bookmarks)) currentBookmarks = d.bookmarks;
      if (titleEl) titleEl.value = "";
      if (urlEl) urlEl.value = "";
      await bmMgrAfterMutation();
      showToast(L("Bookmark added", "Favori ajouté"));
    } catch (_) {
      showToast(L("Failed to add bookmark", "Échec de l'ajout du favori"));
    }
  }

  async function deleteBookmarkById(id) {
    try {
      const res = await apiPost("/api/bookmarks/delete", { id });
      const d = await res.json().catch(() => ({}));
      if (Array.isArray(d.bookmarks)) currentBookmarks = d.bookmarks;
      if (bmMgrEditingNode && bmMgrEditingNode.id === id) bmMgrCloseEditPanel();
      if (bmMgrActiveFolderId === id) bmMgrActiveFolderId = "bookmark_bar";
      await bmMgrAfterMutation();
    } catch (_) {
      showToast(L("Failed to delete bookmark", "Échec de la suppression du favori"));
    }
  }

  async function clearHistoryOnly() {
    await apiPost("/api/history/clear", {});
    loadBookmarksAndHistoryPanel();
    if (window.__v3 && window.__v3.refreshNtpRecentLinks) window.__v3.refreshNtpRecentLinks("clear");
    showToast(L("History cleared", "Historique effacé"));
  }

  /* --- TAB 4: ZERO-KNOWLEDGE VAULT (MASTER KEPT STRICTLY IN ZEROIZED RUST MEMORY) --- */
  let vaultEntriesCache = [];
  const vaultRevealTimers = new Map();
  const VAULT_REVEAL_TIMEOUT_MS = 20000;
  let vaultPendingImportData = "";

  function clearVaultRevealTimers() {
    for (const t of vaultRevealTimers.values()) {
      clearTimeout(t);
    }
    vaultRevealTimers.clear();
  }

  function clearVaultDomSensitiveFields() {
    clearVaultRevealTimers();
    vaultEntriesCache = [];
    vaultPendingImportData = "";
    const entries = document.getElementById("vault-entries");
    if (entries) entries.textContent = "";
    const cntEl = document.getElementById("vault-entries-count");
    if (cntEl) cntEl.textContent = "";
    const searchEl = document.getElementById("vault-search-input");
    if (searchEl) searchEl.value = "";
    const genOut = document.getElementById("vault-gen-output");
    if (genOut) genOut.value = "";
    const genEnt = document.getElementById("vault-gen-entropy");
    if (genEnt) genEnt.textContent = "";
    const impFile = document.getElementById("vault-import-file");
    if (impFile) impFile.value = "";
    const impBox = document.getElementById("vault-import-preview-box");
    if (impBox) impBox.style.display = "none";
    const impText = document.getElementById("vault-import-preview-text");
    if (impText) impText.textContent = "";
    const expChk = document.getElementById("vault-export-plain-confirm");
    if (expChk) expChk.checked = false;
    const expBtn = document.getElementById("btn-vault-export-plain");
    if (expBtn) expBtn.disabled = true;
    const vPass = document.getElementById("v-pass");
    if (vPass) {
      vPass.value = "";
      vPass.type = "password";
    }
    const vUser = document.getElementById("v-user");
    if (vUser) vUser.value = "";
    const vTotp = document.getElementById("v-totp");
    if (vTotp) vTotp.value = "";
    const vOrigin = document.getElementById("v-origin");
    if (vOrigin) vOrigin.value = "";
    const masterInp = document.getElementById("vault-master-input");
    if (masterInp) masterInp.value = "";
    const auditInp = document.getElementById("vault-audit-input");
    if (auditInp) auditInp.value = "";
    const area = document.getElementById("vault-unlocked-area");
    if (area) area.style.display = "none";
  }

  let vaultPanelLoadSeq = 0;

  async function loadVaultPanel() {
    const mySeq = ++vaultPanelLoadSeq;
    stopVaultTotpTicker();
    try {
      const stRes = await apiFetch("/api/vault/status");
      const st = await stRes.json();
      if (mySeq !== vaultPanelLoadSeq) return;
      const desc = document.getElementById("vault-status-desc");
      const btnUnlock = document.getElementById("btn-vault-unlock");
      const btnLock = document.getElementById("btn-vault-lock");
      const area = document.getElementById("vault-unlocked-area");

      if (!st.has_file) {
        clearVaultDomSensitiveFields();
        lastKnownVaultLocked = true;
        desc.textContent = L(
          "No vault on disk yet. Set a master password to create your encrypted vault in .singularity/vault.singularity-vault.",
          "Aucun coffre-fort sur le disque. Définissez un mot de passe maître pour créer votre coffre chiffré dans .singularity/vault.singularity-vault."
        );
        btnUnlock.textContent = L("Create Vault", "Créer mon coffre-fort");
        btnUnlock.style.display = "inline-flex";
        btnLock.style.display = "none";
        area.style.display = "none";
      } else if (st.locked) {
        clearVaultDomSensitiveFields();
        lastKnownVaultLocked = true;
        desc.textContent = L(
          "Encrypted vault locked (" + st.vault_path + "). Enter your master password.",
          "Coffre-fort chiffré verrouillé (" + st.vault_path + "). Saisissez votre mot de passe maître."
        );
        btnUnlock.textContent = L("Unlock", "Déverrouiller");
        btnUnlock.style.display = "inline-flex";
        btnLock.style.display = "none";
        area.style.display = "none";
      } else {
        lastKnownVaultLocked = false;
        desc.textContent = L(
          "Vault unlocked in RAM (" + st.count + " encrypted credential(s)).",
          "Coffre-fort déverrouillé en mémoire vive (" + st.count + " identifiant(s) chiffré(s))."
        );
        btnUnlock.style.display = "none";
        btnLock.style.display = "inline-flex";
        area.style.display = "flex";
        await refreshVaultEntries();
        if (mySeq !== vaultPanelLoadSeq || lastKnownVaultLocked) return;
        stopVaultTotpTicker();
        vaultTotpTimer = setInterval(tickVaultTotpCountdowns, 1000);
      }
      if (window.__sgRefreshVaultAutofill) {
        window.__sgRefreshVaultAutofill(true);
      }
    } catch (_) {}
  }

  function tickVaultTotpCountdowns() {
    if (document.hidden) return;
    const vaultPane = document.getElementById("pane-vault");
    if (!vaultPane || vaultPane.style.display !== "flex") return;
    const badges = vaultPane.querySelectorAll("[data-totp-rem]");
    if (!badges.length) return;
    let needsRefresh = false;
    badges.forEach(el => {
      const cur = parseInt(el.dataset.totpRem || "0", 10);
      const next = cur - 1;
      if (next <= 0) {
        needsRefresh = true;
      } else {
        el.dataset.totpRem = String(next);
        el.textContent = ` (${next}s)`;
      }
    });
    if (needsRefresh) {
      refreshVaultEntries();
    }
  }

  async function unlockOrCreateVault() {
    const inp = document.getElementById("vault-master-input");
    const pw = inp ? inp.value : "";
    if (!pw || pw.length < 4) {
      if (inp) inp.value = "";
      showToast(L("Minimum 4 characters required", "4 caractères minimum requis"));
      return;
    }
    try {
      if (inp) inp.value = "";
      const res = await apiPost("/api/vault/unlock", { master: pw });
      const rawText = await res.text();
      let d = null;
      try {
        d = rawText ? JSON.parse(rawText) : null;
      } catch (_) {
        d = null;
      }
      if (!res.ok || !d || typeof d !== "object") {
        const msg = (d && typeof d === "object" && d.error)
          ? String(d.error)
          : (rawText ? rawText.slice(0, 240) : L(`Vault unlock failed (HTTP ${res.status})`, `Échec du déverrouillage (HTTP ${res.status})`));
        showToast(msg);
        return;
      }
      if (d.error) { showToast(d.error); return; }
      await loadVaultPanel();
      showToast(d.created
        ? L("Encrypted vault created!", "Coffre-fort chiffré créé !")
        : L("Vault unlocked", "Coffre-fort déverrouillé"));
    } catch (_) {
      showToast(L("Vault unlock request failed", "Échec de la requête de déverrouillage"));
    } finally {
      if (inp) inp.value = "";
    }
  }

  async function lockVaultUI(fromAutoLock) {
    vaultPanelLoadSeq++;
    stopVaultTotpTicker();
    clearVaultDomSensitiveFields();
    lastKnownVaultLocked = true;
    if (!fromAutoLock) {
      await apiPost("/api/vault/lock", {}).catch(() => {});
    }
    await loadVaultPanel();
    showToast(fromAutoLock
      ? L("Vault automatically locked due to inactivity", "Coffre-fort verrouillé automatiquement après inactivité")
      : L("Vault locked and memory wiped", "Coffre-fort verrouillé et mémoire nettoyée"));
  }

  function generateStrongPassword() {
    const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+";
    const len = charset.length;
    const limit = Math.floor(0x100000000 / len) * len;
    const buf = new Uint32Array(1);
    let out = "";
    while (out.length < 24) {
      crypto.getRandomValues(buf);
      if (buf[0] < limit) {
        out += charset[buf[0] % len];
      }
    }
    const inp = document.getElementById("v-pass");
    if (inp) {
      inp.type = "text";
      inp.value = out;
    }
  }

  async function addVaultEntryUI() {
    const originEl = document.getElementById("v-origin");
    const userEl = document.getElementById("v-user");
    const passEl = document.getElementById("v-pass");
    const totpEl = document.getElementById("v-totp");
    const origin = (originEl ? originEl.value : "").trim();
    const user = (userEl ? userEl.value : "").trim();
    const pass = passEl ? passEl.value : "";
    const totp = (totpEl ? totpEl.value : "").trim();
    if (!origin || !pass) { showToast(L("Site and password are required", "Site et mot de passe requis")); return; }
    try {
      const res = await apiPost("/api/vault/add", { origin, user, pass, totp });
      const d = await res.json().catch(() => ({}));
      if (!res.ok || d.error) { showToast(d.error || L("Failed to save credential", "Impossible d'enregistrer l'identifiant")); return; }
      if (originEl) originEl.value = "";
      if (userEl) userEl.value = "";
      if (passEl) {
        passEl.value = "";
        passEl.type = "password";
      }
      if (totpEl) totpEl.value = "";
      await refreshVaultEntries();
      if (window.__sgRefreshVaultAutofill) window.__sgRefreshVaultAutofill(true);
      showToast(L("Credential encrypted and saved", "Identifiant chiffré et sauvegardé"));
    } catch (_) {
      showToast(L("Failed to save credential", "Impossible d'enregistrer l'identifiant"));
    }
  }

  async function refreshVaultEntries() {
    const res = await apiFetch("/api/vault/list");
    if (res && res.headers && typeof res.headers.get === "function" && res.headers.get("X-Vault-Locked") === "1") {
      await lockVaultUI(true);
      return;
    }
    const items = await res.json();
    const box = document.getElementById("vault-entries");
    if (!box) return;
    box.replaceChildren();
    if (!items || items.length === 0) {
      if (typeof vaultEntriesCache !== "undefined") vaultEntriesCache = [];
      const cntEl = document.getElementById("vault-entries-count");
      if (cntEl) cntEl.textContent = "";
      const empty = document.createElement("div");
      empty.style.cssText = "font-size:12px;color:var(--text-muted);";
      empty.textContent = L("No credentials saved yet.", "Aucun identifiant enregistré.");
      box.appendChild(empty);
      return;
    }
    vaultEntriesCache = items.slice();
    renderVaultEntriesList(vaultEntriesCache);
  }

  async function copyVaultPassword(id) {
    const res = await apiPost("/api/vault/secret", { id });
    const d = await res.json();
    if (d.ok && d.secret) {
      copySensitiveToClipboard(d.secret, L("Password copied", "Mot de passe copié"));
    }
  }

  async function deleteVaultEntryUI(id) {
    const res = await apiPost("/api/vault/delete", { id });
    const d = await res.json();
    if (d.error) showToast(d.error);
    await refreshVaultEntries();
    if (window.__sgRefreshVaultAutofill) window.__sgRefreshVaultAutofill(true);
  }

  function renderVaultEntriesList(sourceItems) {
    clearVaultRevealTimers();
    const box = byId("vault-entries");
    if (!box) return;
    box.replaceChildren();
    const allItems = Array.isArray(sourceItems) ? sourceItems : vaultEntriesCache;
    const searchEl = byId("vault-search-input");
    const q = searchEl ? String(searchEl.value || "").trim().toLowerCase() : "";
    const filtered = q
      ? allItems.filter(it => String(it.origin || "").toLowerCase().includes(q) || String(it.username || "").toLowerCase().includes(q))
      : allItems;

    const cntEl = byId("vault-entries-count");
    if (cntEl) {
      cntEl.textContent = q
        ? `${filtered.length} / ${allItems.length}`
        : L(`${allItems.length} item(s)`, `${allItems.length} entrée(s)`);
    }

    if (!filtered.length) {
      const empty = document.createElement("div");
      empty.style.cssText = "font-size:12px;color:var(--text-muted);";
      empty.textContent = q
        ? L("No matching credentials.", "Aucun identifiant correspondant.")
        : L("No credentials saved yet.", "Aucun identifiant enregistré.");
      box.appendChild(empty);
      return;
    }

    const mkVBtn = (cls, text, onClick, title) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = cls;
      if (text) b.textContent = text;
      if (title) b.title = title;
      if (onClick) b.addEventListener("click", () => onClick(b));
      return b;
    };
    const mkVInput = (type, placeholder, style, val, sensitive) => {
      const inp = document.createElement("input");
      inp.type = type;
      inp.className = "text-field";
      if (style) inp.style.cssText = style;
      if (val) inp.value = val;
      inp.placeholder = placeholder;
      if (sensitive) { inp.autocomplete = "off"; inp.spellcheck = false; }
      return inp;
    };

    for (const it of filtered) {
      const wrap = document.createElement("div");
      wrap.style.cssText = "display:flex;flex-direction:column;gap:8px;";

      const row = document.createElement("div");
      row.className = "token-row";
      row.style.flexWrap = "wrap";

      const info = document.createElement("div");
      info.style.minWidth = "180px";
      const origEl = document.createElement("div");
      origEl.style.fontWeight = "500";
      origEl.textContent = it.origin || "";
      const userEl = document.createElement("div");
      userEl.style.cssText = "font-size:11.5px;color:var(--text-secondary);";
      userEl.textContent = it.username || "";
      const pwEl = document.createElement("div");
      pwEl.className = "mono-val";
      pwEl.style.cssText = "font-size:11.5px;color:var(--text-muted);margin-top:2px;letter-spacing:0.06em;";
      pwEl.dataset.vaultPwRevealed = "0";
      pwEl.textContent = "••••••••";
      info.appendChild(origEl);
      info.appendChild(userEl);
      info.appendChild(pwEl);

      const actions = document.createElement("div");
      actions.style.cssText = "display:flex;align-items:center;gap:6px;flex-wrap:wrap;";

      if (it.totp_code) {
        const totpBtn = mkVBtn("btn-subtle", "", () => copySensitiveToClipboard(it.totp_code, L("2FA code copied", "Code 2FA copié")), L("Copy 2FA code", "Copier le code 2FA"));
        const codeSpan = document.createElement("span");
        codeSpan.className = "mono-val";
        codeSpan.textContent = it.totp_code;
        const remSpan = document.createElement("span");
        remSpan.dataset.totpRem = String(it.totp_rem || 30);
        remSpan.textContent = ` (${it.totp_rem || 30}s)`;
        totpBtn.appendChild(codeSpan);
        totpBtn.appendChild(remSpan);
        actions.appendChild(totpBtn);
      }

      const eyeBtn = mkVBtn("btn-subtle", "👁", null, L("Show password (auto-hides after 20s)", "Afficher le mot de passe (masquage auto après 20 s)"));
      const maskRowPassword = () => {
        const existingTimer = vaultRevealTimers.get(it.id);
        if (existingTimer) {
          clearTimeout(existingTimer);
          vaultRevealTimers.delete(it.id);
        }
        pwEl.textContent = "••••••••";
        pwEl.dataset.vaultPwRevealed = "0";
        pwEl.style.color = "var(--text-muted)";
        eyeBtn.textContent = "👁";
      };
      eyeBtn.addEventListener("click", async () => {
        if (pwEl.dataset.vaultPwRevealed === "1") {
          maskRowPassword();
          return;
        }
        try {
          const r = await apiPost("/api/vault/secret", { id: it.id });
          const d = await r.json();
          if (lastKnownVaultLocked || !pwEl.isConnected) return;
          if (!d || !d.ok || typeof d.secret !== "string") {
            showToast(L("Vault is locked or entry unavailable", "Coffre verrouillé ou entrée indisponible"));
            return;
          }
          pwEl.textContent = d.secret;
          pwEl.dataset.vaultPwRevealed = "1";
          pwEl.style.color = "var(--gold-bright)";
          eyeBtn.textContent = "🙈";
          const prevT = vaultRevealTimers.get(it.id);
          if (prevT) clearTimeout(prevT);
          const tid = setTimeout(() => { maskRowPassword(); }, VAULT_REVEAL_TIMEOUT_MS);
          vaultRevealTimers.set(it.id, tid);
        } catch (_) {}
      });
      actions.appendChild(eyeBtn);
      actions.appendChild(mkVBtn("btn-subtle", L("Copy", "Copier"), () => copyVaultPassword(it.id)));

      actions.appendChild(mkVBtn("btn-subtle", L("Edit", "Éditer"), () => {
        const existingEd = wrap.querySelector(".vault-inline-editor");
        if (existingEd) { existingEd.remove(); return; }
        const ed = document.createElement("div");
        ed.className = "vault-inline-editor sg-inline-form";
        ed.style.cssText = "padding:8px 10px;border:1px solid var(--border-hairline);border-radius:10px;background:rgba(255,255,255,0.025);";

        const edOrigin = mkVInput("text", L("Site URL", "Site URL"), "width:180px;", it.origin || "");
        const edUser = mkVInput("text", L("Username / Email", "Identifiant / E-mail"), "width:160px;", it.username || "");
        const edPass = mkVInput("password", L("New password (blank = keep)", "Nouveau MDP (vide = conserver)"), "flex:1;min-width:150px;");
        const edTotp = mkVInput("password", L("2FA Base32 (blank = keep)", "Clé 2FA (vide = conserver)"), "width:160px;", "", true);

        const edSave = mkVBtn("btn-gold", L("Save", "Enregistrer"), async (btn) => {
          const nextOrigin = edOrigin.value.trim();
          const nextUser = edUser.value.trim();
          const nextPass = edPass.value;
          const nextTotp = edTotp.value.trim();
          if (!nextOrigin) { showToast(L("Site is required", "Le site est requis")); return; }
          btn.disabled = true;
          try {
            const payload = { id: it.id, origin: nextOrigin, username: nextUser };
            if (nextPass) payload.password = nextPass;
            if (nextTotp) payload.totp = nextTotp;
            const res = await apiPost("/api/vault/items/upsert", payload);
            const d = await res.json().catch(() => ({ ok: false }));
            if (!res.ok || d.error || d.ok === false) {
              showToast((d && d.error) || L("Failed to update credential", "Échec de la mise à jour"));
              btn.disabled = false;
              return;
            }
            edPass.value = "";
            edTotp.value = "";
            await refreshVaultEntries();
            if (window.__sgRefreshVaultAutofill) window.__sgRefreshVaultAutofill(true);
            showToast(L("Credential updated", "Identifiant mis à jour"));
          } catch (_) {
            btn.disabled = false;
            showToast(L("Failed to update credential", "Échec de la mise à jour"));
          }
        });
        const edCancel = mkVBtn("btn-subtle", L("Cancel", "Annuler"), () => {
          edPass.value = "";
          edTotp.value = "";
          ed.remove();
        });

        ed.appendChild(edOrigin);
        ed.appendChild(edUser);
        ed.appendChild(edPass);
        ed.appendChild(edTotp);
        ed.appendChild(edSave);
        ed.appendChild(edCancel);
        wrap.appendChild(ed);
      }));

      actions.appendChild(mkVBtn("btn-subtle btn-danger", L("Delete", "Supprimer"), () => deleteVaultEntryUI(it.id)));

      row.appendChild(info);
      row.appendChild(actions);
      wrap.appendChild(row);
      box.appendChild(wrap);
    }
  }

  function syncVaultAdvGenModeUI() {
    const modeSel = document.getElementById("vault-gen-mode");
    const pwOpts = document.getElementById("vault-gen-pw-opts");
    const ppOpts = document.getElementById("vault-gen-pp-opts");
    const isPp = modeSel && modeSel.value === "passphrase";
    if (pwOpts) pwOpts.style.display = isPp ? "none" : "flex";
    if (ppOpts) ppOpts.style.display = isPp ? "flex" : "none";
  }

  async function runVaultAdvGenerator() {
    const modeSel = document.getElementById("vault-gen-mode");
    const mode = modeSel ? modeSel.value : "password";
    let payload;
    if (mode === "passphrase") {
      const words = Math.max(3, Math.min(10, parseInt(document.getElementById("vault-gen-words")?.value || "5", 10) || 5));
      const separator = document.getElementById("vault-gen-sep")?.value ?? "-";
      const include_number = !!document.getElementById("vault-gen-pp-num")?.checked;
      payload = {
        mode: "passphrase",
        words,
        separator,
        include_number,
        language: currentLang === "fr" ? "fr" : "en"
      };
    } else {
      const length = Math.max(8, Math.min(64, parseInt(document.getElementById("vault-gen-length")?.value || "20", 10) || 20));
      const uppercase = !!document.getElementById("vault-gen-upper")?.checked;
      const lowercase = !!document.getElementById("vault-gen-lower")?.checked;
      const digits = !!document.getElementById("vault-gen-digits")?.checked;
      const symbols = !!document.getElementById("vault-gen-symbols")?.checked;
      if (!uppercase && !lowercase && !digits && !symbols) {
        showToast(L("Select at least one character set", "Sélectionnez au moins un jeu de caractères"));
        return;
      }
      payload = {
        mode: "password",
        length,
        uppercase,
        lowercase,
        digits,
        symbols
      };
    }
    try {
      const res = await apiPost("/api/vault/generate", payload);
      const d = await res.json();
      if (!res.ok || d.error || !d.secret) {
        showToast((d && d.error) || L("Generation failed", "Échec de la génération"));
        return;
      }
      const outEl = document.getElementById("vault-gen-output");
      if (outEl) outEl.value = d.secret;
      const entEl = document.getElementById("vault-gen-entropy");
      if (entEl && typeof d.entropy_bits === "number") {
        entEl.textContent = L(
          `Entropy: ${d.entropy_bits.toFixed(1)} bits`,
          `Entropie : ${d.entropy_bits.toFixed(1)} bits`
        );
      }
    } catch (_) {
      showToast(L("Generation request failed", "Échec de la requête de génération"));
    }
  }

  function copyVaultAdvGenerated() {
    const outEl = document.getElementById("vault-gen-output");
    const val = outEl ? outEl.value : "";
    if (!val) {
      showToast(L("Generate a secret first", "Générez d'abord un secret"));
      return;
    }
    copySensitiveToClipboard(val, L("Generated secret copied", "Secret généré copié"));
  }

  function insertVaultAdvGenerated() {
    const outEl = document.getElementById("vault-gen-output");
    const val = outEl ? outEl.value : "";
    if (!val) {
      showToast(L("Generate a secret first", "Générez d'abord un secret"));
      return;
    }
    const inp = document.getElementById("v-pass");
    if (inp) {
      inp.value = val;
      inp.type = "text";
      showToast(L("Inserted into password field", "Inséré dans le champ mot de passe"));
    }
  }

  async function handleVaultImportFileSelected(file) {
    if (!file) return;
    try {
      const rawText = await file.text();
      if (!rawText || !rawText.trim()) {
        showToast(L("Selected file is empty", "Le fichier sélectionné est vide"));
        return;
      }
      const res = await apiPost("/api/vault/import_preview", { data: rawText });
      const prev = await res.json().catch(() => null);
      if (!res.ok || !prev || prev.error) {
        vaultPendingImportData = "";
        showToast((prev && prev.error) || L("Unsupported or invalid import file", "Fichier d'import invalide ou non pris en charge"));
        return;
      }
      vaultPendingImportData = rawText;
      const newCnt = Array.isArray(prev.new_items) ? prev.new_items.length : 0;
      const dupCnt = Array.isArray(prev.duplicates) ? prev.duplicates.length : 0;
      const confCnt = Array.isArray(prev.conflicts) ? prev.conflicts.length : 0;
      const fmt = prev.format || "Auto";
      const previewText = document.getElementById("vault-import-preview-text");
      if (previewText) {
        previewText.textContent = L(
          `Detected format: ${fmt} — ${newCnt} new, ${dupCnt} duplicate(s), ${confCnt} conflict(s).`,
          `Format détecté : ${fmt} — ${newCnt} nouveau(x), ${dupCnt} doublon(s), ${confCnt} conflit(s).`
        );
      }
      const box = document.getElementById("vault-import-preview-box");
      if (box) box.style.display = "flex";
    } catch (_) {
      vaultPendingImportData = "";
      showToast(L("Failed to read import file", "Échec de la lecture du fichier d'import"));
    }
  }

  async function commitVaultImportUI() {
    if (!vaultPendingImportData) return;
    const strategy = document.getElementById("vault-import-strategy")?.value || "skip";
    const commitBtn = document.getElementById("btn-vault-import-commit");
    if (commitBtn) commitBtn.disabled = true;
    try {
      const res = await apiPost("/api/vault/import_commit", {
        data: vaultPendingImportData,
        strategy
      });
      const d = await res.json().catch(() => null);
      if (!res.ok || !d || d.error) {
        showToast((d && d.error) || L("Import failed", "Échec de l'import"));
        return;
      }
      cancelVaultImportUI();
      await refreshVaultEntries();
      if (window.__sgRefreshVaultAutofill) window.__sgRefreshVaultAutofill(true);
      showToast(L(
        `Imported ${d.added || 0} new, ${d.overwritten || 0} overwritten, ${d.skipped || 0} skipped.`,
        `Importé : ${d.added || 0} ajouté(s), ${d.overwritten || 0} remplacé(s), ${d.skipped || 0} ignoré(s).`
      ));
    } catch (_) {
      showToast(L("Import request failed", "Échec de la requête d'import"));
    } finally {
      if (commitBtn) commitBtn.disabled = false;
    }
  }

  function cancelVaultImportUI() {
    vaultPendingImportData = "";
    const inp = document.getElementById("vault-import-file");
    if (inp) inp.value = "";
    const box = document.getElementById("vault-import-preview-box");
    if (box) box.style.display = "none";
    const previewText = document.getElementById("vault-import-preview-text");
    if (previewText) previewText.textContent = "";
  }

  function triggerVaultTextDownload(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType || "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function exportVaultEncryptedUI() {
    try {
      const res = await apiPost("/api/vault/export", {});
      if (!res.ok) {
        const msg = await res.text().catch(() => "");
        showToast(msg || L("Encrypted export failed", "Échec de l'export chiffré"));
        return;
      }
      const data = await res.text();
      triggerVaultTextDownload("singularity-vault-backup.singularity-vault", data, "application/octet-stream");
      showToast(L("Encrypted vault exported (.singularity-vault)", "Coffre chiffré exporté (.singularity-vault)"));
    } catch (_) {
      showToast(L("Encrypted export failed", "Échec de l'export chiffré"));
    }
  }

  async function exportVaultPlainFormatUI() {
    const chk = document.getElementById("vault-export-plain-confirm");
    if (!chk || !chk.checked) {
      showToast(L("Please acknowledge the unencrypted export warning first", "Veuillez confirmer l'avertissement de sécurité d'abord"));
      return;
    }
    const fmt = document.getElementById("vault-export-format")?.value || "json";
    try {
      const res = await apiPost("/api/vault/export_format", { format: fmt });
      const d = await res.json().catch(() => null);
      if (!res.ok || !d || !d.ok || typeof d.data !== "string") {
        showToast((d && d.error) || L("Export failed", "Échec de l'export"));
        return;
      }
      const ext = fmt === "csv" ? "csv" : "json";
      const mime = fmt === "csv" ? "text/csv;charset=utf-8" : "application/json;charset=utf-8";
      triggerVaultTextDownload(`singularity-vault-export.${ext}`, d.data, mime);
      chk.checked = false;
      const btn = document.getElementById("btn-vault-export-plain");
      if (btn) btn.disabled = true;
      showToast(L(`Unencrypted ${ext.toUpperCase()} exported — delete after use`, `Export ${ext.toUpperCase()} non chiffré téléchargé — supprimez après usage`));
    } catch (_) {
      showToast(L("Export failed", "Échec de l'export"));
    }
  }

  async function runVaultAudit() {
    const pw = document.getElementById("vault-audit-input")?.value || "";
    try {
      const res = await apiPost("/api/vault/audit", { pw });
      const d = await res.json().catch(() => ({}));
      const outEl = document.getElementById("vault-audit-result");
      if (outEl) {
        outEl.textContent = L(
          `Entropy: ${Number(d.entropy || 0).toFixed(1)} bits — ${d.breached ? "Found in offline k-anonymity breach filter" : "No known offline breach detected"}`,
          `Entropie : ${Number(d.entropy || 0).toFixed(1)} bits — ${d.breached ? "Compromis dans le filtre k-anonymat" : "Aucune fuite connue détectée hors-ligne"}`
        );
      }
    } catch (_) {
      showToast(L("Password audit unavailable", "Audit du mot de passe indisponible"));
    }
  }

  /* --- TAB 5: MULLVAD WIREGUARD --- */
  async function loadMullvadPanel() {
    try {
      const res = await apiFetch("/api/mullvad/status");
      const d = await res.json();
      const modeTag = d.real_tunnel
        ? L("OS tunnel active", "Tunnel système actif")
        : L("Local cryptographic simulation", "Simulation cryptographique locale");
      const routeEl = document.getElementById("mv-route");
      if (routeEl) {
        routeEl.textContent = d.connected
          ? L(`${d.route_badge} [${modeTag}] • Account ${d.masked_account}`, `${d.route_badge} [${modeTag}] • Compte ${d.masked_account}`)
          : L(`Direct Mode (Anti-Tracker Shield Active) • Account: ${d.masked_account}`, `Mode Direct (Bouclier Anti-Traqueurs Actif) • Compte : ${d.masked_account}`);
      }
      const endpointsEl = document.getElementById("mv-endpoints");
      if (endpointsEl) {
        endpointsEl.textContent = `IPv4: ${d.ipv4}  •  DNS: ${d.dns}`;
      }

      const ksBtn = document.getElementById("btn-strict-ks");
      if (ksBtn) {
        ksBtn.classList.toggle("on", !!d.strict_killswitch);
        ksBtn.textContent = d.strict_killswitch
          ? L("Strict Kill-Switch: ON", "Kill-Switch Strict: ON")
          : L("Strict Kill-Switch: OFF", "Kill-Switch Strict: OFF");
      }

      const relays = d.relays || [];
      const enSel = document.getElementById("mv-entry-sel");
      const exSel = document.getElementById("mv-exit-sel");
      if (enSel && exSel) {
        enSel.replaceChildren();
        exSel.replaceChildren();
        for (const r of relays) {
          const label = `${(r.country_code || "").toUpperCase()} - ${r.city_name || r.hostname} (${r.hostname})`;
          const opt1 = document.createElement("option");
          opt1.value = r.hostname;
          opt1.textContent = label;
          const opt2 = opt1.cloneNode(true);
          enSel.appendChild(opt1);
          exSel.appendChild(opt2);
        }
        if (d.entry_hostname) enSel.value = d.entry_hostname;
        if (d.exit_hostname) exSel.value = d.exit_hostname;
        if (window.__sgRefreshSelect) {
          window.__sgRefreshSelect(enSel);
          window.__sgRefreshSelect(exSel);
        }
      }
    } catch (_) {}
  }

  async function connectMullvadUI() {
    const accInp = document.getElementById("mv-account-input");
    const acc = (accInp ? accInp.value : "").trim();
    if (!acc) { showToast(L("Enter your 16-digit Mullvad account number", "Saisissez vos 16 chiffres Mullvad")); return; }
    try {
      const res = await apiPost("/api/mullvad/auth", { account: acc, remember: true });
      const d = await res.json().catch(() => ({}));
      if (!res.ok || d.error) { showToast(d.error || L("Mullvad authentication failed", "Échec d'authentification Mullvad")); return; }
      if (accInp) accInp.value = "";
      await loadMullvadPanel();
      await refreshHeaderState();
      showToast(d.real_tunnel
        ? L("WireGuard + DAITA tunnel connected", "Tunnel WireGuard + DAITA connecté")
        : L("WireGuard session (local cryptographic simulation) enabled", "Session WireGuard (simulation cryptographique) activée"));
    } catch (_) {
      showToast(L("Mullvad authentication failed", "Échec d'authentification Mullvad"));
    }
  }

  async function disconnectMullvadUI() {
    try {
      await apiPost("/api/mullvad/disconnect", {});
      await loadMullvadPanel();
      await refreshHeaderState();
      showToast(L("WireGuard session disconnected", "Session WireGuard déconnectée"));
    } catch (_) {
      showToast(L("Failed to disconnect WireGuard", "Échec de la déconnexion WireGuard"));
    }
  }

  async function logoutMullvadUI() {
    try {
      await apiPost("/api/mullvad/logout", {});
      await loadMullvadPanel();
      await refreshHeaderState();
      showToast(L("Mullvad account forgotten", "Compte Mullvad oublié"));
    } catch (_) {
      showToast(L("Failed to forget Mullvad account", "Impossible d'oublier le compte Mullvad"));
    }
  }

  async function applyMullvadRelays() {
    const en = document.getElementById("mv-entry-sel")?.value || "";
    const ex = document.getElementById("mv-exit-sel")?.value || "";
    if (!en || !ex) return;
    try {
      await apiPost("/api/mullvad/switch", { entry: en, exit: ex, multihop: true });
      await loadMullvadPanel();
      await refreshHeaderState();
      showToast(L("Multi-Hop route updated", "Route Multi-Hop mise à jour"));
    } catch (_) {
      showToast(L("Failed to update Multi-Hop route", "Échec de la mise à jour Multi-Hop"));
    }
  }

  async function toggleStrictKillSwitchUI() {
    const ksBtn = document.getElementById("btn-strict-ks");
    const next = !ksBtn.classList.contains("on");
    await apiPost("/api/mullvad/set_strict_ks", { strict: next });
    await loadMullvadPanel();
    await refreshHeaderState();
  }

  async function toggleKillSwitch() {
    const res = await apiPost("/api/mullvad/toggle_killswitch", {});
    const d = await res.json();
    await refreshHeaderState();
    const out = document.getElementById("mv-packet-out");
    out.style.display = "block";
    out.textContent = d.lockdown
      ? L("Emergency lockdown ACTIVE (all outbound traffic blocked).", "Verrouillage d'urgence ACTIF (tout trafic sortant bloqué).")
      : L("Emergency lockdown disabled.", "Verrouillage d'urgence désactivé.");
  }

  async function testWireGuardPacket() {
    const res = await apiFetch("/api/mullvad/test_packet");
    const txt = await res.text();
    const out = document.getElementById("mv-packet-out");
    out.style.display = "block";
    out.textContent = txt;
  }

  /* --- TAB 6: ENGINE SETTINGS REGISTRY WITH TRUE VIRTUALIZED SCROLLING --- */
  async function loadCategories() {
    try {
      const res = await apiFetch("/api/settings/categories");
      const cats = await res.json();
      const total = cats.reduce((sum, c) => sum + (c.count || 0), 0);
      const formattedTotal = total.toLocaleString(currentLang === "fr" ? "fr-FR" : "en-US");
      const stabLbl = document.getElementById("stab-settings-label");
      if (stabLbl) stabLbl.textContent = L(`Advanced (${formattedTotal})`, `Avancé (${formattedTotal})`);
      const searchEl = document.getElementById("settings-search");
      if (searchEl && currentSettingsSection === "settings") {
        searchEl.placeholder = L(
          `Search ${formattedTotal} browser settings`,
          `Rechercher dans les ${formattedTotal} réglages`
        );
      }
      const resetBtn = document.getElementById("btn-reset-all-settings");
      if (resetBtn) resetBtn.textContent = L(`Reset all (${formattedTotal})`, `Réinitialiser (${formattedTotal})`);

      const box = document.getElementById("modal-cats-list");
      box.replaceChildren();

      const allBtn = document.createElement("button");
      allBtn.type = "button";
      allBtn.className = "cat-btn" + (activeSettingsCat === "" ? " active" : "");
      const allLbl = document.createElement("span");
      allLbl.textContent = L("All settings", "Tous les réglages");
      const allCnt = document.createElement("span");
      allCnt.className = "cat-count";
      allCnt.textContent = String(total);
      allBtn.appendChild(allLbl);
      allBtn.appendChild(allCnt);
      allBtn.addEventListener("click", () => selectCat("", allBtn));
      box.appendChild(allBtn);

      for (const c of cats) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "cat-btn" + (activeSettingsCat === c.slug ? " active" : "");
        const lbl = document.createElement("span");
        lbl.textContent = c.name;
        const cnt = document.createElement("span");
        cnt.className = "cat-count";
        cnt.textContent = String(c.count);
        btn.appendChild(lbl);
        btn.appendChild(cnt);
        btn.addEventListener("click", () => selectCat(c.slug, btn));
        box.appendChild(btn);
      }
    } catch (_) {}
  }

  function selectCat(slug, btn) {
    activeSettingsCat = slug;
    document.querySelectorAll(".cat-btn").forEach(b => b.classList.remove("active"));
    if (btn) btn.classList.add("active");
    querySettings(true);
  }

  let lastSettingsQueryKey = "";
  const settingsRowsPane = document.getElementById("modal-rows-list");
  if (settingsRowsPane) {
    settingsRowsPane.addEventListener("scroll", () => {
      if (settingsScrollTimer) clearTimeout(settingsScrollTimer);
      settingsScrollTimer = setTimeout(() => {
        settingsScrollTimer = 0;
        if (settingsScrollRaf) return;
        settingsScrollRaf = requestAnimationFrame(() => {
          settingsScrollRaf = 0;
          const scrollPx = Math.max(0, Math.floor(settingsRowsPane.scrollTop || 0));
          const viewH = Math.max(500, Math.floor(settingsRowsPane.clientHeight || 560));
          const q = (document.getElementById("settings-search")?.value) || "";
          const rowBucket = Math.floor(scrollPx / SETTINGS_ROW_H);
          const viewRows = Math.ceil(viewH / SETTINGS_ROW_H);
          const nextKey = `${activeSettingsCat}|${q}|${rowBucket}|${viewRows}`;
          if (nextKey === lastSettingsQueryKey) return;
          querySettings(false);
        });
      }, 32);
    }, { passive: true });

    // Delegated row interactions (avoids re-attaching per-row closures on every virtualized slice)
    settingsRowsPane.addEventListener("click", (ev) => {
      const btn = ev.target && ev.target.closest ? ev.target.closest("button.toggle-pill[data-vsetting-key]") : null;
      if (!btn) return;
      const key = btn.dataset.vsettingKey;
      const nextVal = btn.dataset.vsettingOn === "1" ? "false" : "true";
      if (key) updateSetting(key, "Bool", nextVal);
    });
    settingsRowsPane.addEventListener("change", (ev) => {
      const inp = ev.target && ev.target.closest ? ev.target.closest("input[data-vsetting-key]") : null;
      if (!inp) return;
      const key = inp.dataset.vsettingKey;
      const vtype = inp.dataset.vsettingType || "Text";
      if (key) updateSetting(key, vtype, inp.value);
    });
  }

  async function querySettings(resetScroll, forceRefresh) {
    if (resetScroll && settingsScrollTimer) {
      clearTimeout(settingsScrollTimer);
      settingsScrollTimer = 0;
    }
    const q = document.getElementById("settings-search")?.value || "";
    const list = document.getElementById("modal-rows-list");
    if (!list) return;
    if (resetScroll) {
      list.scrollTop = 0;
      lastSettingsQueryKey = "";
    }
    const scrollPx = Math.max(0, Math.floor(list.scrollTop || 0));
    const viewH = Math.max(500, Math.floor(list.clientHeight || 560));
    const rowBucket = Math.floor(scrollPx / SETTINGS_ROW_H);
    const viewRows = Math.ceil(viewH / SETTINGS_ROW_H);
    const queryKey = `${activeSettingsCat}|${q}|${rowBucket}|${viewRows}`;
    if (!resetScroll && !forceRefresh && queryKey === lastSettingsQueryKey) return;
    const seq = ++settingsQuerySeq;
    if (settingsQueryAbort) {
      try { settingsQueryAbort.abort(); } catch (_) {}
    }
    const ctrl = (typeof AbortController === "function") ? new AbortController() : null;
    settingsQueryAbort = ctrl;

    try {
      const res = await apiFetch(
        `/api/settings/query?cat=${encodeURIComponent(activeSettingsCat)}&q=${encodeURIComponent(q)}&scroll=${scrollPx}&height=${viewH}&row_h=${SETTINGS_ROW_H}`,
        ctrl ? { signal: ctrl.signal } : undefined
      );
      const vp = await res.json();
      if (seq !== settingsQuerySeq) return;
      lastSettingsQueryKey = queryKey;

      const frag = document.createDocumentFragment();
      if (vp.top_spacer_px > 0) {
        const topSpacer = document.createElement("div");
        topSpacer.style.height = vp.top_spacer_px + "px";
        frag.appendChild(topSpacer);
      }

      for (const r of (vp.rows || [])) {
        const item = document.createElement("div");
        item.className = "setting-item";
        item.style.minHeight = SETTINGS_ROW_H + "px";

        const meta = document.createElement("div");
        const titleEl = document.createElement("div");
        titleEl.className = "setting-title";
        titleEl.textContent = r.title + " ";
        if (r.is_modified) {
          const mod = document.createElement("span");
          mod.style.cssText = "color:var(--gold-bright);font-size:10px;";
          mod.textContent = L("● modified", "● modifié");
          titleEl.appendChild(mod);
        }
        const descEl = document.createElement("div");
        descEl.className = "setting-desc";
        descEl.textContent = r.description || "";
        meta.appendChild(titleEl);
        meta.appendChild(descEl);
        item.appendChild(meta);

        if (r.val_type === "Bool") {
          const isOn = r.val_raw === "true";
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "toggle-pill" + (isOn ? " on" : "");
          btn.textContent = isOn ? "ON" : "OFF";
          btn.dataset.vsettingKey = r.key;
          btn.dataset.vsettingOn = isOn ? "1" : "0";
          item.appendChild(btn);
        } else if (r.val_type === "Int" || r.val_type === "Float") {
          const inp = document.createElement("input");
          inp.type = "number";
          inp.step = r.val_type === "Float" ? "0.1" : "1";
          inp.className = "text-field";
          inp.style.cssText = "width:110px;text-align:right;font-family:var(--font-mono);";
          inp.value = r.val_raw;
          inp.dataset.vsettingKey = r.key;
          inp.dataset.vsettingType = r.val_type;
          item.appendChild(inp);
        } else if (r.val_type === "ColorHex") {
          const inp = document.createElement("input");
          inp.type = "color";
          inp.value = (r.val_raw && r.val_raw.startsWith("#") && r.val_raw.length >= 7) ? r.val_raw.slice(0, 7) : "#f0b254";
          inp.style.cssText = "width:42px;height:28px;border:none;background:transparent;cursor:pointer;";
          inp.dataset.vsettingKey = r.key;
          inp.dataset.vsettingType = "ColorHex";
          item.appendChild(inp);
        } else {
          const inp = document.createElement("input");
          inp.type = "text";
          inp.className = "text-field";
          inp.style.cssText = "width:170px;font-family:var(--font-mono);";
          inp.value = r.val_raw || "";
          inp.dataset.vsettingKey = r.key;
          inp.dataset.vsettingType = "Text";
          item.appendChild(inp);
        }
        frag.appendChild(item);
      }

      if (vp.bottom_spacer_px > 0) {
        const botSpacer = document.createElement("div");
        botSpacer.style.height = vp.bottom_spacer_px + "px";
        frag.appendChild(botSpacer);
      }

      list.replaceChildren(frag);
    } catch (err) {
      if (err && err.name === "AbortError") return;
    } finally {
      if (settingsQueryAbort === ctrl) settingsQueryAbort = null;
    }
  }

  async function updateSetting(key, vtype, nextVal) {
    const res = await apiPost("/api/settings/set", {
      key: key,
      type: vtype,
      val: String(nextVal)
    });
    const d = await res.json();
    if (d.error) showToast(d.error);
    else {
      if (key === "ui.sidebar.enabled" || key === "ui.sidebar.auto_hide_enabled") {
        applyLiveVisualSettingEffect(key, String(nextVal));
      }
      await querySettings(false, true);
    }
  }

  async function exportSettingsToml() {
    try {
      const res = await apiFetch("/api/settings/export_toml");
      const tomlTxt = await res.text();
      const blob = new Blob([tomlTxt], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "singularity-settings.toml";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
      showToast(L("settings.toml exported", "settings.toml exporté"));
    } catch (_) {
      showToast(L("Error exporting TOML", "Erreur lors de l'export TOML"));
    }
  }

  async function resetAllSettingsUI() {
    const res = await apiPost("/api/settings/reset_all", {});
    const d = await res.json();
    await querySettings(true);
    await hydrateVisualRegistrySettings(true);
    showToast(L(`${d.reset_count || 0} setting(s) reset`, `${d.reset_count || 0} réglage(s) réinitialisé(s)`));
  }

  /* ============================================================================
   * BOOTSTRAP & LIVE STATE SYNC
   * ============================================================================ */
  let bootInitialized = false;
  let lastStateRev = 0;
  let stateFetchInFlight = false;

  async function refreshHeaderState(forceFull) {
    if (stateFetchInFlight && !forceFull) return;
    stateFetchInFlight = true;
    try {
      const qs = (bootInitialized && !forceFull && lastStateRev > 0) ? `?rev=${lastStateRev}` : "";
      const res = await apiFetch("/api/state" + qs);
      const st = await res.json();
      if (typeof st.rev === "number") lastStateRev = st.rev;
      if (st.unchanged && bootInitialized) return;

      if (!bootInitialized && typeof st.language === "string") {
        currentLang = st.language === "fr" ? "fr" : "en";
      }

      const ver = st.version || "";
      const genVer = document.getElementById("gen-ver");
      if (genVer) genVer.textContent = ver ? ("v" + ver) : "";
      const sideVer = document.getElementById("sidebar-ver-label");
      if (sideVer && ver) sideVer.textContent = "v" + ver;
      const genRoaming = document.getElementById("gen-roaming-dir");
      if (genRoaming) genRoaming.textContent = st.roaming_dir || "";
      const genBlocked = document.getElementById("gen-blocked-count");
      if (genBlocked) genBlocked.textContent = st.blocked_requests || 0;

      const dot = document.getElementById("vpn-dot");
      const kdot = document.getElementById("ntp-kicker-dot");
      const lbl = document.getElementById("vpn-label");
      const ktext = document.getElementById("ntp-kicker-text");

      if (dot && kdot && lbl && ktext) {
        if (st.killswitch_blocked) {
          dot.classList.add("locked");
          kdot.classList.add("locked");
          lbl.textContent = "Kill-Switch";
          ktext.textContent = L(`Singularity ${ver} · Kill-Switch Active`, `Singularity ${ver} · Kill-Switch Actif`);
        } else if (st.mullvad_connected || st.mullvad_linked) {
          dot.classList.remove("locked");
          kdot.classList.remove("locked");
          lbl.textContent = st.mullvad_linked ? "Mullvad PC" : (st.mullvad_real_tunnel ? "WireGuard" : "WG (Sim)");
          ktext.textContent = st.mullvad_linked
            ? `Singularity ${ver} · Mullvad PC (10.64.0.1:1080)`
            : (st.mullvad_real_tunnel
              ? `Singularity ${ver} · WireGuard (${st.mullvad_route})`
              : `Singularity ${ver} · WireGuard Simulation (${st.mullvad_route})`);
        } else {
          dot.classList.remove("locked");
          kdot.classList.remove("locked");
          lbl.textContent = L("Shield", "Bouclier");
          ktext.textContent = L(
            `Singularity ${ver} · .singularity Vault (${st.encrypted_tokens_count} session${st.encrypted_tokens_count === 1 ? "" : "s"})`,
            `Singularity ${ver} · Coffre .singularity (${st.encrypted_tokens_count} session${st.encrypted_tokens_count > 1 ? "s" : ""})`
          );
        }
      }

      if (Array.isArray(st.bookmarks_bar_tree)) {
        bookmarksBarTree = st.bookmarks_bar_tree;
      }
      if (Array.isArray(st.bookmarks)) {
        currentBookmarks = st.bookmarks;
      }
      if (typeof window.__sgSyncExtendedState === "function") {
        try {
          window.__sgSyncExtendedState(st);
        } catch (err) {
          console.error("[singularity-ui] __sgSyncExtendedState failed:", err);
        }
      }

      if (Array.isArray(st.extensions)) {
        renderExtensionsToolbar(st.extensions);
      }
      if (st.tab_unload_mode) {
        tabUnloadMode = st.tab_unload_mode;
      }
      if (typeof st.tab_unload_custom_minutes === "number") {
        tabUnloadCustomMinutes = st.tab_unload_custom_minutes;
      }
      if (typeof st.tab_unload_effective_seconds === "number") {
        tabUnloadEffectiveSeconds = st.tab_unload_effective_seconds;
      }
      syncRamModeUI();

      if (typeof st.vault_locked === "boolean") {
        const unlockedArea = document.getElementById("vault-unlocked-area");
        const uiShowsUnlocked = !!(unlockedArea && unlockedArea.style.display === "flex");
        if (st.vault_locked && (!lastKnownVaultLocked || uiShowsUnlocked)) {
          lastKnownVaultLocked = true;
          lockVaultUI(true);
        } else {
          lastKnownVaultLocked = st.vault_locked;
        }
      }

      if (!bootInitialized) {
        bootInitialized = true;
        currentBookmarks = st.bookmarks || [];
        if (Array.isArray(st.bookmarks_bar_tree)) bookmarksBarTree = st.bookmarks_bar_tree;
        restoreSessionEnabled = !!st.restore_session;
        startupMode = (st.startup_mode === "ntp" || st.startup_mode === "restore" || st.startup_mode === "specific_urls")
          ? st.startup_mode
          : (restoreSessionEnabled ? "restore" : "ntp");
        restoreSessionEnabled = startupMode === "restore";
        startupUrls = Array.isArray(st.startup_urls)
          ? st.startup_urls.filter((u) => typeof u === "string" && /^https?:\/\//i.test(u.trim())).slice(0, 20)
          : [];
        privateMode = !!st.private_browsing;
        const bootLang = (st.language === "fr") ? "fr" : "en";
        if (bootLang !== "en") {
          applyLanguage(bootLang, { fromBoot: true });
        } else {
          currentLang = "en";
          lastAppliedLang = "en";
          document.documentElement.lang = "en";
          const langSel = document.getElementById("gen-language-select");
          if (langSel) {
            langSel.value = "en";
            if (window.__sgRefreshSelect) window.__sgRefreshSelect(langSel);
          }
        }
        applySurfaceMode(st.surface_mode || "trou_noir");
        applyCosmicTheme(st.theme_id || "singularity");
        applyPrivateWindowChrome(privateMode);
        const eng = st.default_search_engine || "ecosia";
        defaultPrivateSearchEngine = st.private_search_engine || eng || "ddg";
        onboardEngine = eng;
        const se = document.getElementById("search-engine");
        const ge = document.getElementById("gen-engine-select");
        const pe = document.getElementById("gen-private-engine-select");
        if (se) { se.value = eng; if (window.__sgRefreshSelect) window.__sgRefreshSelect(se); }
        if (ge) { ge.value = eng; if (window.__sgRefreshSelect) window.__sgRefreshSelect(ge); }
        if (pe) { pe.value = defaultPrivateSearchEngine; if (window.__sgRefreshSelect) window.__sgRefreshSelect(pe); }
        hydrateSearchEnginesFromApi();
        syncStartupModeUI();
        syncAppearanceLiveToggles();
        hydrateVisualRegistrySettings(false, true);
        renderBookmarksStrip();
        if (window.__v3 && window.__v3.refreshNtpRecentLinks) window.__v3.refreshNtpRecentLinks(true);
        if (!IS_POPOVER_MODE && typeof window.__sgScheduleStartupUpdateCheck === "function") {
          window.__sgScheduleStartupUpdateCheck();
        }

        let restoredCount = 0;
        let restoredActiveMedia = 0;
        let openedSpecificStartupUrls = false;
        const restoredWins = Math.floor(Number(st.restored_windows_count || 0));
        const isDetachedHandoff = !!st.is_detached_handoff;
        const preBootManualTabs = tabs.filter(t => !!t.url || t.id !== 1);
        const hadUserTabs = userMutatedTabsBeforeBoot || preBootManualTabs.length > 0;
        if ((restoreSessionEnabled || isDetachedHandoff) && Array.isArray(st.saved_tabs) && st.saved_tabs.length > 0) {
          const now = Date.now();
          const existingGroupIds = new Set(tabGroups.map(g => g.id));
          if (Array.isArray(st.saved_tab_groups)) {
            const restoredGroups = st.saved_tab_groups
              .filter(g => g && g.id && !existingGroupIds.has(String(g.id)))
              .map(g => ({
                id: String(g.id),
                title: String(g.title || ""),
                color: /^#[0-9a-fA-F]{6}$/.test(g.color || "") ? g.color : "#f0b254",
                collapsed: !!g.collapsed
              }));
            tabGroups = hadUserTabs ? tabGroups.concat(restoredGroups) : restoredGroups;
          }
          const validGroupIds = new Set(tabGroups.map(g => g.id));
          const savedActiveIdx = Math.max(
            0,
            Math.min(Math.floor(Number(st.active_tab_index || 0)), st.saved_tabs.length - 1)
          );
          const restoredTabs = st.saved_tabs.map((t, idx) => {
            if (t.title && !isPlaceholderTabTitle(t.url, t.title)) {
              rememberTabTitle(t.url, t.title);
            }
            const resolvedTitle = (t.title && !isPlaceholderTabTitle(t.url, t.title))
              ? t.title
              : (lookupRememberedTabTitle(t.url) || t.title || deriveTitleFromUrl(t.url));
            return {
              id: nextTabId++,
              title: resolvedTitle,
              titleUrl: canonicalTabUrlKey(t.url),
              url: t.url,
              mediaTimeSec: Math.max(0, Math.floor(Number(t.media_time_sec || 0))),
              scrollY: Math.max(0, Math.floor(Number(t.scroll_y || 0))),
              groupId: (!t.pinned && t.group_id && validGroupIds.has(t.group_id)) ? t.group_id : null,
              faviconUrl: (t.favicon_url && /^https?:\/\//i.test(t.favicon_url)) ? t.favicon_url : "",
              lastActiveAt: now,
              unloaded: hadUserTabs ? true : (idx !== savedActiveIdx),
              pinned: !!t.pinned,
              startPaused: !isDetachedHandoff,
              isPrivate: !!privateMode,
              drmEngine: false,
              drmService: null
            };
          });
          if (hadUserTabs) {
            tabs = tabs.concat(restoredTabs);
            pruneEmptyGroups();
            normalizeTabGroupContiguity();
            restoredCount = restoredTabs.length;
            restoredActiveMedia = 0;
          } else {
            const activeRestoredTab = restoredTabs[savedActiveIdx] || restoredTabs[0];
            tabs = restoredTabs;
            pruneEmptyGroups();
            normalizeTabGroupContiguity();
            activeTabId = activeRestoredTab.id;
            restoredCount = tabs.length;
            restoredActiveMedia = activeRestoredTab.mediaTimeSec;
            lastSavedTabsJson = JSON.stringify(buildSaveTabsPayload());
          }
        } else if (startupMode === "specific_urls" && startupUrls.length > 0 && !privateMode && !isDetachedHandoff && !hadUserTabs) {
          const now = Date.now();
          const specificTabs = startupUrls.map((u, idx) => ({
            id: nextTabId++,
            title: deriveTitleFromUrl(u),
            url: u,
            mediaTimeSec: 0,
            scrollY: 0,
            groupId: null,
            faviconUrl: "",
            lastActiveAt: now,
            unloaded: idx !== 0,
            pinned: false,
            startPaused: false,
            isPrivate: false,
            drmEngine: false,
            drmService: null
          }));
          if (specificTabs.length > 0) {
            tabs = specificTabs;
            activeTabId = specificTabs[0].id;
            restoredCount = tabs.length;
            openedSpecificStartupUrls = true;
          }
        }

        if (!st.onboarding_completed || !st.tutorial_v1_completed) {
          renderTabs(false);
          openTutorialWizard(0, true);
        } else if (restoredCount > 0) {
          if (hadUserTabs) {
            renderTabs(false);
          } else {
            syncViewportToActiveTab("activate");
          }
          if (!isDetachedHandoff && !openedSpecificStartupUrls) {
            const mediaNote = restoredActiveMedia >= 3
              ? L(` · video paused at ${formatMediaTimestamp(restoredActiveMedia)}`, ` · vidéo en pause à ${formatMediaTimestamp(restoredActiveMedia)}`)
              : "";
            const winNote = restoredWins > 1
              ? L(`${restoredWins} windows · `, `${restoredWins} fenêtres · `)
              : "";
            showToast(L(
              `Session restored (${winNote}${restoredCount} tab${restoredCount === 1 ? "" : "s"}${mediaNote})`,
              `Session restaurée (${winNote}${restoredCount} onglet${restoredCount > 1 ? "s" : ""}${mediaNote})`
            ));
          }
        } else if (!hadUserTabs) {
          focusSearchForNewTab();
        }
      }
    } catch (_) {
    } finally {
      stateFetchInFlight = false;
    }
  }

  /* ============================================================================
   * 3D COSMIC WEBGL2 RENDERER (BLACK HOLE / SOLAR CORONA / ECLIPSE / PULSAR / AURORA)
   * ============================================================================ */
  let mouseTargetX = 0.0, mouseTargetY = 0.0;
  let mouseSmoothX = 0.0, mouseSmoothY = 0.0;
  let cachedParallaxW = Math.max(1, window.innerWidth || 1);
  let cachedParallaxH = Math.max(1, window.innerHeight || 1);

  if (!IS_POPOVER_MODE) {
    window.addEventListener("resize", () => {
      cachedParallaxW = Math.max(1, window.innerWidth || 1);
      cachedParallaxH = Math.max(1, window.innerHeight || 1);
    }, { passive: true });

    window.addEventListener("mousemove", (e) => {
      if (bhSuspended || document.hidden) return;
      mouseTargetX = (e.clientX / cachedParallaxW - 0.5) * 2.0;
      mouseTargetY = (0.5 - e.clientY / cachedParallaxH) * 2.0;
    }, { passive: true });
  }

  function buildTileableNoiseRGBA(size) {
    const pxCount = size * size;
    const coarseBuf = new Float32Array(pxCount);
    const fineBuf = new Float32Array(pxCount);
    const ridgeBuf = new Float32Array(pxCount);
    const ix0Arr = new Int32Array(size);
    const ix1Arr = new Int32Array(size);
    const sxArr = new Float32Array(size);

    function accumulateTileFbm(outBuf, basePeriod, seed) {
      let amp = 0.52, norm = 0.0, p = basePeriod;
      for (let o = 0; o < 5; o++) {
        const octSeed = seed + o * 31;
        const lut = new Float32Array(p * p);
        for (let gy = 0; gy < p; gy++) {
          const yTerm = (gy * 668265263 + octSeed * 1442695041) | 0;
          const rowOff = gy * p;
          for (let gx = 0; gx < p; gx++) {
            let h = (gx * 374761393 + yTerm) | 0;
            h = Math.imul(h ^ (h >>> 13), 1274126177);
            lut[rowOff + gx] = ((h ^ (h >>> 16)) >>> 0) / 4294967295.0;
          }
        }
        const scale = p / size;
        for (let i = 0; i < size; i++) {
          const coord = i * scale;
          const i0 = coord | 0;
          const f = coord - i0;
          ix0Arr[i] = i0 % p;
          ix1Arr[i] = (i0 + 1) % p;
          sxArr[i] = f * f * (3.0 - 2.0 * f);
        }
        let ptr = 0;
        for (let y = 0; y < size; y++) {
          const r0 = ix0Arr[y] * p;
          const r1 = ix1Arr[y] * p;
          const sy = sxArr[y];
          for (let x = 0; x < size; x++) {
            const x0 = ix0Arr[x], x1 = ix1Arr[x], sx = sxArr[x];
            const a = lut[r0 + x0];
            const b = lut[r0 + x1];
            const c = lut[r1 + x0];
            const d = lut[r1 + x1];
            const ab = a + (b - a) * sx;
            const cd = c + (d - c) * sx;
            outBuf[ptr++] += amp * (ab + (cd - ab) * sy);
          }
        }
        norm += amp;
        p *= 2;
        amp *= 0.5;
      }
      const invNorm = 1.0 / norm;
      for (let i = 0; i < pxCount; i++) outBuf[i] *= invNorm;
    }

    accumulateTileFbm(coarseBuf, 8, 101);
    accumulateTileFbm(fineBuf, 20, 409);
    accumulateTileFbm(ridgeBuf, 12, 733);

    const data = new Uint8Array(pxCount * 4);
    for (let i = 0, ptr = 0; i < pxCount; i++) {
      const coarse = coarseBuf[i];
      const fine = fineBuf[i];
      const ridge = 1.0 - Math.abs(ridgeBuf[i] * 2.0 - 1.0);
      data[ptr++] = Math.max(0, Math.min(255, (coarse * 255.0) | 0));
      data[ptr++] = Math.max(0, Math.min(255, (fine * 255.0) | 0));
      data[ptr++] = Math.max(0, Math.min(255, (ridge * 255.0) | 0));
      data[ptr++] = 255;
    }
    return data;
  }

  function initBlackHoleRenderer() {
    if (bhRendererActive) return;
    const canvas = document.getElementById("singularity-canvas");
    if (!canvas) return;
    const ctxOpts = {
      antialias: false,
      depth: false,
      stencil: false,
      alpha: false,
      premultipliedAlpha: false,
      // Always prefer the integrated GPU on hybrid-GPU laptops (Optimus / Switchable Graphics):
      // keeping a "high-performance" WebGL2 context alive prevents the discrete GPU from entering
      // D3cold sleep, draining 10-25W continuously during YouTube playback and background idle.
      powerPreference: "low-power"
    };
    const gl = canvas.getContext("webgl2", ctxOpts) || canvas.getContext("webgl", ctxOpts);
    if (!gl) { initCanvas2DFallback(canvas); return; }
    bhRendererActive = true;
    let bhDisposed = false;
    gl.clearColor(0.0, 0.0, 0.0, 1.0);
    gl.clear(gl.COLOR_BUFFER_BIT);

    const vsSource = `attribute vec2 a_pos; void main() { gl_Position = vec4(a_pos, 0.0, 1.0); }`;
    const fsSource = `
      precision highp float;
      uniform vec2 u_res;
      uniform float u_time;
      uniform float u_plunge;
      uniform vec2 u_mouse;
      uniform float u_offsetX;
      uniform float u_themeMode;
      uniform vec3 u_colHot;
      uniform vec3 u_colMid;
      uniform vec3 u_colOuter;
      uniform vec3 u_colGlow;
      uniform vec3 u_bgTint;
      uniform sampler2D u_noise;

      vec3 hash33(vec3 p) {
        p = fract(p * vec3(0.1031, 0.1030, 0.0973));
        p += dot(p, p.yxz + 33.33);
        return fract((p.xxy + p.yxx) * p.zyx);
      }

      vec3 renderStarfield(vec3 dir, float plunge) {
        vec3 d = normalize(dir);
        vec3 col = vec3(0.0);
        vec3 grid1 = d * 78.0;
        vec3 id1 = floor(grid1);
        vec3 f1 = fract(grid1) - 0.5;
        vec3 rnd1 = hash33(id1);
        if (rnd1.x > 0.968) {
          vec3 jitter = (rnd1 - 0.5) * 0.52;
          float dist2 = dot(f1 - jitter, f1 - jitter);
          float core = exp(-dist2 * 95.0) * smoothstep(0.968, 0.999, rnd1.x);
          vec3 tint = mix(vec3(0.84, 0.90, 1.0), vec3(1.0, 0.90, 0.74), rnd1.y);
          col += tint * core * (0.95 + plunge * 0.65);
        }
        vec3 grid2 = d * 142.0 + 19.3;
        vec3 id2 = floor(grid2);
        vec3 f2 = fract(grid2) - 0.5;
        vec3 rnd2 = hash33(id2);
        if (rnd2.x > 0.976) {
          vec3 jitter2 = (rnd2 - 0.5) * 0.48;
          float dist2 = dot(f2 - jitter2, f2 - jitter2);
          float core2 = exp(-dist2 * 125.0) * smoothstep(0.976, 0.999, rnd2.x);
          col += vec3(0.92, 0.94, 0.98) * core2 * 0.58;
        }
        return col;
      }

      vec3 geodesicAccel(vec3 p, float h2) {
        float r2 = max(dot(p, p), 0.04);
        float r = sqrt(r2);
        return (-1.5 * h2 / (r2 * r2 * r)) * p;
      }

      vec4 evaluateAccretionDisk(vec3 hit, vec3 rayDir, float spinPhase) {
        float r = length(hit.xz);
        const float rIn = 1.82;
        const float rOut = 9.60;
        if (r < rIn || r > rOut) return vec4(0.0);

        float normR = clamp((r - rIn) / (rOut - rIn), 0.0, 1.0);
        float angle = atan(hit.z, hit.x);
        float omega = 2.70 / pow(max(r, 1.5), 1.35);
        float theta = angle + spinPhase * omega;

        vec2 uv1 = vec2(normR * 2.35 - spinPhase * 0.032, theta * 0.318309886);
        vec2 uv2 = vec2(normR * 5.20 + spinPhase * 0.021, theta * 0.795774715);
        vec3 tex1 = texture2D(u_noise, uv1).rgb;
        vec3 tex2 = texture2D(u_noise, uv2).rgb;
        float filaments = smoothstep(0.16, 0.88, tex1.r * 0.56 + tex2.g * 0.30 + tex1.b * 0.14);

        float innerFade = smoothstep(rIn, rIn + 0.56, r);
        float outerFade = pow(max(1.0 - normR, 0.0), 1.95);
        float iscoRing = exp(-pow((r - 2.26) / 0.42, 2.0)) * 0.86;
        float density = (innerFade * outerFade * (0.38 + 0.86 * filaments) + iscoRing) * 0.94;

        vec3 tangent = normalize(vec3(-hit.z, 0.0, hit.x));
        float beta = clamp(0.66 / sqrt(max(r - 0.85, 0.40)), 0.0, 0.78);
        float cosTheta = dot(tangent, -normalize(rayDir));
        float gamma = inversesqrt(max(1.0 - beta * beta, 0.12));
        float doppler = 1.0 / max(gamma * (1.0 - beta * cosTheta), 0.24);
        float beaming = pow(clamp(doppler, 0.28, 2.35), 2.50);

        vec3 baseCol = mix(u_colHot, u_colMid, smoothstep(0.0, 0.35, normR));
        baseCol = mix(baseCol, u_colOuter, smoothstep(0.33, 0.94, normR));

        float shiftT = clamp((doppler - 0.74) * 0.64, 0.0, 1.0);
        vec3 beamedCol = mix(
          baseCol * vec3(0.95, 0.62, 0.52),
          mix(baseCol, vec3(1.14, 1.18, 1.26), 0.34),
          shiftT
        );

        float alpha = clamp(density * clamp(0.42 + 0.50 * beaming, 0.22, 1.55), 0.0, 0.96);
        return vec4(beamedCol * density * beaming * 1.10, alpha);
      }

      vec3 renderSolarOrEclipse(vec3 ro, vec3 rd, vec2 uv, bool isEclipse) {
        float radius = isEclipse ? 2.48 : 2.72;
        float b = dot(ro, rd);
        float c = dot(ro, ro) - radius * radius;
        float disc = b * b - c;
        float minD = length(cross(ro, rd));
        float dOut = max(minD - radius, 0.0);

        float cAng = atan(uv.y, uv.x);
        vec3 cn1 = texture2D(u_noise, vec2(cAng * 0.318309 + u_time * 0.012, minD * 0.13 - u_time * 0.036)).rgb;
        vec3 cn2 = texture2D(u_noise, vec2(cAng * 0.9549 - u_time * 0.020, minD * 0.25 - u_time * 0.055)).rgb;
        float rays = smoothstep(0.14, 0.90, cn1.r * 0.54 + cn2.b * 0.46);
        float streamers = smoothstep(0.32, 0.94, cn1.b * 0.60 + cn2.g * 0.40);

        vec3 corona = u_colHot * exp(-dOut * 2.4) * (0.72 + 0.95 * rays)
                    + u_colMid * exp(-dOut * 0.62) * (0.34 + 0.68 * streamers)
                    + u_colOuter * exp(-dOut * 0.24) * (0.18 + 0.36 * rays);

        if (isEclipse) {
          // Diamond-ring solar prominence flare at upper-right limb
          vec2 flareDir = normalize(vec2(0.74, 0.58));
          vec2 uvDir = normalize(uv + vec2(1e-5));
          float align = pow(max(dot(uvDir, flareDir), 0.0), 18.0);
          float ringDist = abs(minD - (radius + 0.06));
          float diamond = exp(-ringDist * 5.2) * align * 3.4;
          corona += u_colHot * diamond + u_colGlow * exp(-dOut * 5.8) * 1.15;
        }

        vec3 result = vec3(0.0);
        if (disc > 0.0) {
          float tHit = -b - sqrt(disc);
          vec3 hitP = ro + rd * tHit;
          vec3 n = normalize(hitP);
          float ndv = clamp(dot(n, -rd), 0.0, 1.0);

          if (isEclipse) {
            float rim = pow(1.0 - ndv, 5.5);
            vec3 moonNoise = texture2D(u_noise, vec2(atan(n.z, n.x) * 0.45, asin(clamp(n.y, -1.0, 1.0)) * 0.8)).rgb;
            vec3 earthshine = vec3(0.022, 0.008, 0.012) * (0.6 + 0.6 * moonNoise.r);
            result = earthshine + u_colGlow * rim * 1.65;
          } else {
            float lon = atan(n.z, n.x) + u_time * 0.065;
            float lat = asin(clamp(n.y, -1.0, 1.0));
            vec2 suv1 = vec2(lon * 0.318309, lat * 0.63662 + u_time * 0.010);
            vec2 suv2 = vec2(lon * 0.79577 - u_time * 0.024, lat * 1.48 - u_time * 0.015);
            vec3 s1 = texture2D(u_noise, suv1).rgb;
            vec3 s2 = texture2D(u_noise, suv2).rgb;
            float gran = s1.r * 0.48 + s2.g * 0.34 + s2.b * 0.18;
            float spots = smoothstep(0.22, 0.35, s1.r * 0.62 + s1.b * 0.38);
            float activeFlares = smoothstep(0.66, 0.92, s1.b * 0.56 + s2.r * 0.44);
            float limbDark = pow(ndv, 0.44);
            float chromoRim = pow(1.0 - ndv, 3.0);

            vec3 surf = mix(u_colOuter, u_colMid, clamp(gran * 1.30 * spots, 0.0, 1.0));
            surf = mix(surf, u_colHot, clamp(limbDark * (0.42 + 0.58 * gran) + activeFlares * 0.88, 0.0, 1.0));
            surf += u_colGlow * chromoRim * 1.35;
            result = surf * 1.24;
          }
        } else {
          vec3 sky = renderStarfield(rd, 0.0) * 0.78 + u_bgTint * exp(-length(uv) * 1.25);
          result = sky + corona;
        }
        return result;
      }

      vec3 renderNatureScene(vec2 uv, float mode) {
        vec3 result = vec3(0.0);
        float t = u_time;
        vec2 p = uv + vec2(u_mouse.x * 0.04, u_mouse.y * 0.025);

        if (mode < 3.5) {
          // Mode 3: Emerald Forest (layered pines, mist, sunlit god rays, fireflies)
          float skyGrad = clamp(p.y * 0.9 + 0.55, 0.0, 1.0);
          vec3 col = mix(u_colOuter * 1.4, u_colMid * 0.55, skyGrad);
          float rayAngle = p.x * 1.6 - p.y * 0.65 + 0.25;
          float nRay = texture2D(u_noise, vec2(rayAngle * 0.35 + t * 0.008, 0.2)).r;
          float beams = pow(max(0.0, 1.0 - abs(rayAngle) * 0.72), 2.0) * (0.45 + 0.85 * nRay) * smoothstep(-0.25, 0.55, p.y);
          col += u_colHot * beams * 0.42;

          for (int l = 0; l < 4; l++) {
            float fl = float(l);
            float scale = 2.6 + fl * 1.9;
            float baseH = 0.04 - fl * 0.13;
            float sway = sin(t * (0.35 + fl * 0.08) + p.x * scale) * 0.006;
            vec3 tn = texture2D(u_noise, vec2((p.x + sway) * (0.18 + fl * 0.09) + fl * 0.23, 0.4 + fl * 0.11)).rgb;
            float ridge = baseH + (tn.r * 0.14 + tn.g * 0.08) + sin(p.x * scale * 5.0 + fl * 2.1) * 0.024;
            float mask = smoothstep(ridge + 0.012, ridge - 0.008, p.y);
            float mist = exp(-max(p.y - (baseH - 0.06), 0.0) * 7.0) * (0.28 - fl * 0.04);
            col += u_colGlow * mist * 0.18;
            vec3 layerCol = mix(u_colOuter * (1.2 - fl * 0.22), u_colMid * 0.42, (3.0 - fl) * 0.25);
            col = mix(col, layerCol, mask);
          }

          vec2 fUv = p * 9.0 + vec2(t * 0.06, -t * 0.08);
          vec3 fn = texture2D(u_noise, fUv * 0.09).rgb;
          float firefly = smoothstep(0.84, 0.98, fn.r * fn.g) * (0.5 + 0.5 * sin(t * 2.4 + fn.b * 12.0));
          col += u_colHot * firefly * 0.95;
          result = col;
        } else if (mode < 4.5) {
          // Mode 4: Deep Ocean (horizon, animated swells, moonlight/sunlight shimmer path)
          float horizon = 0.06;
          if (p.y >= horizon) {
            float sy = clamp((p.y - horizon) * 1.6, 0.0, 1.0);
            vec3 sky = mix(u_colMid * 0.65, u_colOuter * 1.1, pow(sy, 0.65));
            float moonDist = length(p - vec2(0.18, 0.28));
            sky += u_colHot * exp(-moonDist * 8.5) * 1.15 + u_colGlow * exp(-moonDist * 2.4) * 0.35;
            vec3 cl = texture2D(u_noise, vec2(p.x * 0.25 + t * 0.008, p.y * 0.45)).rgb;
            sky += u_colGlow * smoothstep(0.45, 0.85, cl.r) * (1.0 - sy) * 0.16;
            result = sky;
          } else {
            float depth = max(horizon - p.y, 0.004);
            vec2 wp = vec2(p.x / (depth * 1.85), 0.35 / depth);
            vec3 w1 = texture2D(u_noise, wp * vec2(0.22, 0.16) + vec2(t * 0.025, -t * 0.065)).rgb;
            vec3 w2 = texture2D(u_noise, wp * vec2(0.48, 0.34) + vec2(-t * 0.032, -t * 0.095)).rgb;
            float wave = w1.r * 0.6 + w2.g * 0.4;
            vec3 water = mix(u_colOuter * 1.1, u_colMid * 0.82, clamp(wave * 1.15, 0.0, 1.0));
            float reflSpread = 0.06 + depth * 0.55;
            float reflMask = exp(-pow((p.x - 0.18 + (wave - 0.5) * 0.14) / reflSpread, 2.0));
            float sparkle = pow(clamp(wave, 0.0, 1.0), 3.0) * reflMask;
            water += u_colHot * sparkle * 1.45 + u_colGlow * exp(-depth * 7.5) * 0.36;
            result = water;
          }
        } else if (mode < 5.5) {
          // Mode 5: Crystal River (winding stream valley with flowing turquoise caustics)
          float curve = sin(p.y * 3.4 + 0.5) * 0.18 + cos(p.y * 1.8) * 0.08;
          float riverHalfW = mix(0.08, 0.34, clamp(0.55 - p.y, 0.0, 1.0));
          float distR = abs(p.x - curve);
          float inRiver = smoothstep(riverHalfW + 0.05, riverHalfW - 0.03, distR);

          vec2 flowUv1 = vec2((p.x - curve) * 1.4, p.y * 1.6 + t * 0.18);
          vec2 flowUv2 = vec2((p.x - curve) * 2.6 + 0.3, p.y * 2.8 + t * 0.27);
          vec3 c1 = texture2D(u_noise, flowUv1 * 0.28).rgb;
          vec3 c2 = texture2D(u_noise, flowUv2 * 0.28).rgb;
          float caustics = pow(clamp(c1.r * 0.55 + c2.g * 0.55, 0.0, 1.0), 2.4);

          vec3 riverCol = mix(u_colOuter * 1.4, u_colMid * 0.95, 0.45 + 0.55 * c1.b);
          riverCol += u_colHot * caustics * 0.95 + u_colGlow * smoothstep(riverHalfW - 0.06, riverHalfW, distR) * 0.22;

          vec3 bankN = texture2D(u_noise, vec2(p.x * 0.32, p.y * 0.32 + 0.15)).rgb;
          vec3 bankCol = mix(u_colOuter * 0.85, u_colMid * 0.35, bankN.r * 0.7);
          float mist = exp(-max(p.y + 0.15, 0.0) * 2.2) * 0.16;
          vec3 col = mix(bankCol, riverCol, inRiver) + u_colGlow * mist;
          float skyMask = smoothstep(0.18, 0.46, p.y);
          vec3 skyCol = mix(u_colMid * 0.55, u_colOuter * 1.1, clamp(p.y, 0.0, 1.0));
          result = mix(col, skyCol, skyMask);
        } else {
          // Mode 6: Alpine Mountains (layered ridges, snow peaks, drifting clouds & alpenglow)
          float sy = clamp(p.y * 0.85 + 0.48, 0.0, 1.0);
          vec3 col = mix(u_colHot * 0.48, u_colOuter * 1.15, pow(sy, 0.78));
          vec3 cl1 = texture2D(u_noise, vec2(p.x * 0.22 + t * 0.010, p.y * 0.35)).rgb;
          col += u_colGlow * smoothstep(0.46, 0.88, cl1.r) * smoothstep(0.02, 0.48, p.y) * 0.22;

          for (int m = 0; m < 4; m++) {
            float fm = float(m);
            vec3 mn1 = texture2D(u_noise, vec2(p.x * (0.14 + fm * 0.07) + fm * 0.31, 0.25 + fm * 0.17)).rgb;
            vec3 mn2 = texture2D(u_noise, vec2(p.x * (0.34 + fm * 0.12) + fm * 0.19, 0.65)).rgb;
            float ridgeH = (0.14 - fm * 0.12) + abs(mn1.r - 0.45) * (0.36 - fm * 0.05) + mn2.g * 0.07;
            float mask = smoothstep(ridgeH + 0.008, ridgeH - 0.006, p.y);
            float snow = smoothstep(ridgeH - 0.055, ridgeH - 0.010, p.y) * smoothstep(0.02, 0.18, ridgeH);
            vec3 mCol = mix(u_colMid * (0.62 - fm * 0.12), u_colOuter * (1.2 - fm * 0.16), fm * 0.3);
            mCol = mix(mCol, u_colHot * 0.92, snow * (0.65 - fm * 0.12));
            float fog = exp(-max(p.y - (ridgeH - 0.18), 0.0) * 6.5) * 0.16;
            col += u_colGlow * fog;
            col = mix(col, mCol, mask);
          }
          result = col;
        }
        return result;
      }

      void main() {
        vec2 uv = (gl_FragCoord.xy - 0.5 * u_res) / max(min(u_res.x, u_res.y), 1.0);
        float p = clamp(u_plunge, 0.0, 1.0);
        float pSmooth = p * p * (3.0 - 2.0 * p);
        float pDive = pow(p, 1.85);

        uv.x -= u_offsetX * (1.0 - pSmooth);

        float camDist = mix(15.6, 0.82, pDive);
        float elev = mix(0.176 + u_mouse.y * 0.04, 0.052, pSmooth);
        float azim = u_time * 0.032 + u_mouse.x * 0.07 * (1.0 - pSmooth) + pDive * 0.65;

        vec3 ro = vec3(
          camDist * cos(elev) * sin(azim),
          camDist * sin(elev),
          camDist * cos(elev) * cos(azim)
        );

        vec3 forward = normalize(-ro);
        vec3 worldUp = vec3(0.0, 1.0, 0.0);
        float roll = -0.155 * (1.0 - pSmooth) + pDive * 0.42;
        vec3 right0 = normalize(cross(forward, worldUp));
        vec3 up0 = cross(right0, forward);
        vec3 right = right0 * cos(roll) + up0 * sin(roll);
        vec3 up = -right0 * sin(roll) + up0 * cos(roll);

        float focal = mix(1.56, 0.64, clamp(pow(p, 0.82), 0.0, 1.0));
        vec3 rd = normalize(forward * focal + uv.x * right + uv.y * up);

        vec3 accumColor = vec3(0.0);

        if (u_themeMode >= 2.5) {
          accumColor = renderNatureScene(uv, u_themeMode);
        } else if (u_themeMode >= 0.5) {
          accumColor = renderSolarOrEclipse(ro, rd, uv, u_themeMode >= 1.5);
        } else {
          vec3 pos = ro;
          vec3 vel = rd;
          vec3 hVec = cross(pos, vel);
          float h2 = dot(hVec, hVec);

          float transmittance = 1.0;
          float captured = 0.0;
          float closestR = 100.0;
          float spinPhase = u_time * 0.56 + pDive * 2.2;

          for (int i = 0; i < 32; i++) {
            float r = length(pos);
            closestR = min(closestR, r);
            if (r <= 1.015) { captured = 1.0; break; }
            if (r > 26.0 && i > 6) { break; }

            float dt = clamp(0.22 * (r - 0.90), 0.075, 1.15);
            vec3 a1 = geodesicAccel(pos, h2);
            vec3 midPos = pos + vel * (0.5 * dt);
            vec3 midVel = vel + a1 * (0.5 * dt);
            vec3 a2 = geodesicAccel(midPos, h2);

            vec3 prevPos = pos;
            pos += midVel * dt;
            vel = normalize(vel + a2 * dt);

            if (prevPos.y * pos.y <= 0.0) {
              float frac = abs(prevPos.y) / (abs(prevPos.y) + abs(pos.y) + 1e-6);
              vec3 hit = mix(prevPos, pos, frac);
              if (length(hit) > 1.03) {
                vec4 disk = evaluateAccretionDisk(hit, vel, spinPhase);
                accumColor += disk.rgb * transmittance;
                transmittance *= (1.0 - disk.a);
                if (transmittance < 0.025) break;
              }
            }
          }

          float photonGlow = exp(-max(closestR - 1.50, 0.0) * 8.4) * (1.0 - captured);
          accumColor += u_colGlow * photonGlow * 0.44 * transmittance;

          if (captured < 0.5 && transmittance > 0.01) {
            float nebGlow = exp(-length(uv) * 1.6);
            accumColor += (renderStarfield(vel, pSmooth) + u_bgTint * nebGlow) * transmittance;
          }
        }

        vec3 x = max(vec3(0.0), accumColor);
        vec3 mapped = (x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14);
        mapped = pow(clamp(mapped, 0.0, 1.0), vec3(0.92));
        gl_FragColor = vec4(mapped, 1.0);
      }
    `;

    function compileShader(type, src) {
      const s = gl.createShader(type);
      gl.shaderSource(s, src);
      gl.compileShader(s);
      if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) { gl.deleteShader(s); return null; }
      return s;
    }

    const vs = compileShader(gl.VERTEX_SHADER, vsSource);
    const fs = compileShader(gl.FRAGMENT_SHADER, fsSource);
    if (!vs || !fs) { initCanvas2DFallback(canvas); return; }

    const prog = gl.createProgram();
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) { initCanvas2DFallback(canvas); return; }

    const NOISE_DIM = 128;
    const noiseTex = gl.createTexture();
    gl.activeTexture(gl.TEXTURE0);
    gl.bindTexture(gl.TEXTURE_2D, noiseTex);
    gl.texImage2D(
      gl.TEXTURE_2D, 0, gl.RGBA, 1, 1, 0, gl.RGBA, gl.UNSIGNED_BYTE,
      new Uint8Array([128, 128, 128, 255])
    );
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.REPEAT);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.REPEAT);

    // Build tileable 128x128 FBM/ridge noise off the initial paint critical path (4x faster boot)
    const noiseUploadTimer = setTimeout(() => {
      if (bhDisposed) return;
      try {
        const data = buildTileableNoiseRGBA(NOISE_DIM);
        gl.activeTexture(gl.TEXTURE0);
        gl.bindTexture(gl.TEXTURE_2D, noiseTex);
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, NOISE_DIM, NOISE_DIM, 0, gl.RGBA, gl.UNSIGNED_BYTE, data);
      } catch (_) {}
    }, 80);

    const quadBuf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, quadBuf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);

    const aPos = gl.getAttribLocation(prog, "a_pos");
    const uRes = gl.getUniformLocation(prog, "u_res");
    const uTime = gl.getUniformLocation(prog, "u_time");
    const uPlunge = gl.getUniformLocation(prog, "u_plunge");
    const uMouse = gl.getUniformLocation(prog, "u_mouse");
    const uOffsetX = gl.getUniformLocation(prog, "u_offsetX");
    const uThemeMode = gl.getUniformLocation(prog, "u_themeMode");
    const uColHot = gl.getUniformLocation(prog, "u_colHot");
    const uColMid = gl.getUniformLocation(prog, "u_colMid");
    const uColOuter = gl.getUniformLocation(prog, "u_colOuter");
    const uColGlow = gl.getUniformLocation(prog, "u_colGlow");
    const uBgTint = gl.getUniformLocation(prog, "u_bgTint");
    const uNoise = gl.getUniformLocation(prog, "u_noise");

    // Static WebGL pipeline state bound once instead of every frame
    gl.useProgram(prog);
    gl.uniform1i(uNoise, 0);
    gl.uniform1f(uPlunge, 0.0);
    gl.enableVertexAttribArray(aPos);
    gl.vertexAttribPointer(aPos, 2, gl.FLOAT, false, 0, 0);

    const MIN_FRAME_MS = 15.8; // Smooth 60fps cap so 144Hz/240Hz monitors never burn excess GPU
    const bootMs = performance.now();
    let lastFrameMs = bootMs;
    let lastDrawMs = 0;
    let rafPending = false;
    let lensOffsetCurrentX = 0.14;
    let cachedUniformThemeId = "";
    let cachedUniformResW = -1;
    let cachedUniformResH = -1;
    bhCanvasSizeDirty = true;

    function syncCanvasSize() {
      const iw = Math.max(1, window.innerWidth);
      const ih = Math.max(1, window.innerHeight);
      // Do not shrink or wake the WebGL2 backing buffer while browsing a webpage (bar-only / Find strip)!
      if (document.body.classList.contains("bar-only") || ih < 160) return false;
      bhCanvasSizeDirty = false;
      const dpr = Math.min(window.devicePixelRatio || 1, 1.0, 1280 / iw, 720 / ih);
      const w = Math.max(1, Math.floor(iw * dpr));
      const h = Math.max(1, Math.floor(ih * dpr));
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
        gl.viewport(0, 0, w, h);
        gl.clearColor(0.0, 0.0, 0.0, 1.0);
        gl.clear(gl.COLOR_BUFFER_BIT);
        cachedUniformResW = -1;
        cachedUniformResH = -1;
        return true;
      }
      return false;
    }

    function drawScene(nowMs) {
      const rawDtMs = Math.max(0.0, nowMs - lastFrameMs);
      const clampedDtMs = Math.min(rawDtMs, 33.34);
      lastFrameMs = nowMs;
      lastDrawMs = nowMs;

      const smoothFactor = 1.0 - Math.exp(-clampedDtMs * 0.0045);
      mouseSmoothX += (mouseTargetX - mouseSmoothX) * smoothFactor;
      mouseSmoothY += (mouseTargetY - mouseSmoothY) * smoothFactor;

      const targetOffsetX = anyModalOpen() ? 0.0 : 0.14;
      lensOffsetCurrentX += (targetOffsetX - lensOffsetCurrentX) * (1.0 - Math.exp(-clampedDtMs * 0.006));

      const tSec = (nowMs - bootMs) * 0.001;
      const th = getActiveThemeConfig();

      if (canvas.width !== cachedUniformResW || canvas.height !== cachedUniformResH) {
        cachedUniformResW = canvas.width;
        cachedUniformResH = canvas.height;
        gl.uniform2f(uRes, cachedUniformResW, cachedUniformResH);
      }
      gl.uniform1f(uTime, tSec);
      gl.uniform2f(uMouse, mouseSmoothX, mouseSmoothY);
      gl.uniform1f(uOffsetX, lensOffsetCurrentX);
      if (th.id !== cachedUniformThemeId) {
        cachedUniformThemeId = th.id;
        gl.uniform1f(uThemeMode, th.shaderMode || 0);
        gl.uniform3fv(uColHot, th.colHot);
        gl.uniform3fv(uColMid, th.colMid);
        gl.uniform3fv(uColOuter, th.colOuter);
        gl.uniform3fv(uColGlow, th.colGlow);
        gl.uniform3fv(uBgTint, th.bgTint);
      }

      gl.drawArrays(gl.TRIANGLES, 0, 3);
    }

    function revealCanvasAfterDraw() {
      if (document.hidden || document.body.classList.contains("bar-only") || window.innerHeight < 160) return;
      if (bhCanvasSizeDirty) syncCanvasSize();
      drawScene(performance.now());
      canvas.style.visibility = "visible";
      canvas.style.opacity = "1";
    }

    function isShaderStaticEcoPaused() {
      if (!powerSaverMode) return false;
      if (typeof visualRegistryState === "object" && visualRegistryState
          && Object.prototype.hasOwnProperty.call(visualRegistryState, "performance.energy.throttle_shaders_on_battery")) {
        const raw = visualRegistryState["performance.energy.throttle_shaders_on_battery"];
        if (raw === false || String(raw).toLowerCase() === "false") return false;
      }
      return true;
    }

    function scheduleNextFrame() {
      if (bhDisposed) return;
      if (isShaderStaticEcoPaused() && !bhCanvasSizeDirty) return;
      if (!rafPending && !bhSuspended && !document.hidden && !document.body.classList.contains("bar-only") && window.innerHeight >= 160) {
        rafPending = true;
        requestAnimationFrame(frame);
      }
    }

    const bhAbort = typeof AbortController === "function" ? new AbortController() : null;
    window.addEventListener("resize", () => {
      if (bhDisposed) return;
      bhCanvasSizeDirty = true;
      if (!document.body.classList.contains("bar-only") && window.innerHeight >= 160 && !bhSuspended && !document.hidden) {
        scheduleNextFrame();
      }
    }, bhAbort ? { passive: true, signal: bhAbort.signal } : { passive: true });

    document.addEventListener("visibilitychange", () => {
      if (bhDisposed) return;
      if (!document.hidden && !bhSuspended && !document.body.classList.contains("bar-only") && window.innerHeight >= 160) {
        bhCanvasSizeDirty = true;
        lastFrameMs = performance.now();
        lastDrawMs = 0;
        revealCanvasAfterDraw();
        scheduleNextFrame();
      }
    }, bhAbort ? { signal: bhAbort.signal } : false);

    bhResumeFn = function() {
      if (bhDisposed) return;
      bhCanvasSizeDirty = true;
      lastFrameMs = performance.now();
      lastDrawMs = 0;
      if (!document.hidden && !document.body.classList.contains("bar-only") && window.innerHeight >= 160) {
        revealCanvasAfterDraw();
      }
      scheduleNextFrame();
    };

    bhReleaseFn = function() {
      if (bhDisposed) return;
      bhDisposed = true;
      bhRendererActive = false;
      clearTimeout(noiseUploadTimer);
      if (bhAbort) {
        try { bhAbort.abort(); } catch (_) {}
      }
      try {
        gl.deleteTexture(noiseTex);
        gl.deleteBuffer(quadBuf);
        gl.deleteProgram(prog);
        const loseExt = gl.getExtension("WEBGL_lose_context");
        if (loseExt && typeof loseExt.loseContext === "function") {
          loseExt.loseContext();
        }
      } catch (_) {}
      try {
        if (canvas && canvas.parentNode && typeof canvas.cloneNode === "function") {
          const fresh = canvas.cloneNode(false);
          fresh.width = 1;
          fresh.height = 1;
          fresh.style.opacity = "0";
          fresh.style.visibility = "hidden";
          canvas.parentNode.replaceChild(fresh, canvas);
        }
      } catch (_) {}
      bhResumeFn = null;
      bhReleaseFn = null;
      bhPowerSaverChangeFn = null;
    };

    function frame(nowMs) {
      rafPending = false;
      if (bhDisposed || bhSuspended || document.hidden || document.body.classList.contains("bar-only") || window.innerHeight < 160) return;
      if (isShaderStaticEcoPaused()) {
        if (bhCanvasSizeDirty) syncCanvasSize();
        drawScene(nowMs);
        if (canvas.style.visibility === "hidden" || canvas.style.opacity === "0") {
          canvas.style.visibility = "visible";
          canvas.style.opacity = "1";
        }
        return;
      }
      const targetFrameMs = powerSaverMode ? 32.5 : MIN_FRAME_MS;
      if (lastDrawMs > 0 && (nowMs - lastDrawMs) < targetFrameMs) {
        scheduleNextFrame();
        return;
      }
      if (bhCanvasSizeDirty) syncCanvasSize();
      drawScene(nowMs);
      if (canvas.style.visibility === "hidden" || canvas.style.opacity === "0") {
        canvas.style.visibility = "visible";
        canvas.style.opacity = "1";
      }
      scheduleNextFrame();
    }

    bhPowerSaverChangeFn = function() {
      if (!bhDisposed && !bhSuspended && typeof bhResumeFn === "function") bhResumeFn();
    };

    syncCanvasSize();
    frame(bootMs);
  }

  function initCanvas2DFallback(canvas) {
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    ctx.fillStyle = "#000000";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
  }

  (function wireStaticUiHandlers() {
    if (IS_POPOVER_MODE) return;
    const onId = (id, evt, fn) => {
      const el = document.getElementById(id);
      if (el) el.addEventListener(evt, fn);
    };
    const onClick = (id, fn) => onId(id, "click", fn);
    const onEnter = (id, fn) => onId(id, "keydown", (e) => {
      if (e.defaultPrevented) return;
      if (e.key === "Enter") fn(e.currentTarget, e);
    });

    document.querySelectorAll(".rz[data-resize]").forEach(el => {
      el.addEventListener("mousedown", (e) => startResize(el.dataset.resize, e));
    });
    document.querySelectorAll(".tl-dot[data-win-action]").forEach(el => {
      el.addEventListener("click", () => winAction(el.dataset.winAction));
    });

    onClick("btn-brand-home", () => openHomeInActiveTab());
    onClick("btn-nav-back", () => historyBack());
    onClick("btn-nav-fwd", () => historyForward());
    onClick("tabs-scroll-left", () => scrollTabsStrip(-200));
    onClick("tabs-scroll-right", () => scrollTabsStrip(200));
    onClick("btn-new-tab", () => createNewTab());

    onEnter("omnibar-input", (el) => navigateInput(el.value));
    onClick("btn-drm-mode", () => toggleActiveTabDrmMode());
    onClick("btn-bookmark-star", () => toggleActiveBookmark());
    onClick("btn-reload-page", () => {
      const activeTab = getActiveTab();
      if (activeTab && activeTab.isLoading) {
        activeTab.isLoading = false;
        updateSingleTabPill(activeTab);
        syncReloadStopButton(activeTab);
        sendNativeIpc({ cmd: "stop_load" });
        return;
      }
      reloadActivePage();
    });

    document.querySelectorAll("[data-open-sheet]").forEach(el => {
      el.addEventListener("click", () => openSheet(el.dataset.openSheet));
    });

    onEnter("ntp-search-input", (el) => executeNtpSearch(el.value));
    onId("search-engine", "change", (e) => saveDefaultEngine(e.currentTarget.value));

    // Redirect clicks / focus / typing on NTP search bar cleanly to top-center #omnibar-input
    const redirectNtpToOmnibar = (seedChar) => {
      const omni = document.getElementById("omnibar-input");
      if (!omni) return;
      if (typeof seedChar === "string" && seedChar) {
        omni.value = (omni.value || "") + seedChar;
        omni.dispatchEvent(new Event("input", { bubbles: true }));
      }
      omni.focus();
      try { omni.setSelectionRange(omni.value.length, omni.value.length); } catch (_) {}
    };
    const ntpBar = document.getElementById("ntp-search-bar");
    if (ntpBar) {
      ntpBar.addEventListener("mousedown", (e) => {
        if (e.target && e.target.closest && e.target.closest("select, .sg-select")) return;
        e.preventDefault();
        redirectNtpToOmnibar("");
      });
    }
    const ntpInp = document.getElementById("ntp-search-input");
    if (ntpInp) {
      ntpInp.addEventListener("focus", () => {
        if (!anyModalOpen()) redirectNtpToOmnibar("");
      });
      ntpInp.addEventListener("input", () => {
        const val = ntpInp.value;
        if (val) {
          ntpInp.value = "";
          redirectNtpToOmnibar(val);
        }
      });
    }

    // Surface mode buttons (Appearance Settings + Onboarding Step 1)
    document.querySelectorAll(".surface-choice-card[data-surface]").forEach(el => {
      el.addEventListener("click", () => {
        const inOnboard = !!el.closest("#onboarding-overlay");
        selectSurfaceMode(el.dataset.surface, inOnboard);
      });
    });

    // Onboarding "+" more engines button + search filter
    onClick("btn-onboard-more-engines", () => {
      const drawer = document.getElementById("onboard-engines-more");
      if (!drawer) return;
      const open = drawer.style.display === "none" || !drawer.style.display;
      drawer.style.display = open ? "flex" : "none";
      if (open) {
        renderOnboardMoreEngines("");
        document.getElementById("onboard-engine-search")?.focus();
      }
    });
    onId("onboard-engine-search", "input", (e) => renderOnboardMoreEngines(e.currentTarget.value));

    onClick("btn-tuto-skip", () => skipTutorial());
    document.querySelectorAll("#onboard-lang-grid .lang-choice-card[data-lang]").forEach(el => {
      el.addEventListener("click", () => pickOnboardLanguage(el.dataset.lang));
    });
    onClick("btn-tuto-refresh-browsers", () => scanInstalledBrowsersForTutorial());
    onClick("btn-tuto-import-now", () => executeTutorialBrowserImport());
    document.querySelectorAll("#onboard-engines .eng-choice[data-eng]").forEach(el => {
      el.addEventListener("click", () => pickOnboardEngine(el.dataset.eng, el));
    });
    document.querySelectorAll(".ram-mode-btn[data-ram-mode]").forEach(el => {
      el.addEventListener("click", () => selectRamMode(el.dataset.ramMode));
    });
    onClick("btn-tuto-prev", () => tutorialPrevStep());
    onClick("btn-tuto-next", () => tutorialNextStep());

    document.querySelectorAll(".sheet-tab-btn[data-sheet-tab]").forEach(el => {
      el.addEventListener("click", () => switchSheetTab(el.dataset.sheetTab));
    });
    let settingsSearchTimer = 0;
    onId("settings-search", "input", (e) => {
      const val = e.currentTarget.value;
      clearTimeout(settingsSearchTimer);
      if (!String(val || "").trim()) {
        onSettingsGlobalSearch("");
        return;
      }
      settingsSearchTimer = setTimeout(() => {
        settingsSearchTimer = 0;
        onSettingsGlobalSearch(val);
      }, 140);
    });
    onClick("btn-settings-search-clear", () => {
      clearTimeout(settingsSearchTimer);
      settingsSearchTimer = 0;
      const inp = document.getElementById("settings-search");
      if (inp) {
        inp.value = "";
        inp.focus();
      }
      onSettingsGlobalSearch("");
    });
    onClick("btn-sg-search-engine", async () => {
      const inp = document.getElementById("settings-search");
      const savedQ = inp ? inp.value : "";
      await switchSheetTab("settings", false);
      if (inp && savedQ) {
        inp.value = savedQ;
        const clearBtn = document.getElementById("btn-settings-search-clear");
        if (clearBtn) clearBtn.style.display = "inline-flex";
        await querySettings(true);
      }
    });
    const aboutFooter = document.getElementById("sg-sidebar-about-btn");
    if (aboutFooter) {
      const goAbout = async () => {
        await switchSheetTab("general", false);
        const target = document.getElementById("btn-check-updates");
        if (target) target.scrollIntoView({ behavior: "smooth", block: "center" });
      };
      aboutFooter.addEventListener("click", goAbout);
      aboutFooter.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); goAbout(); }
      });
    }
    onId("sg-startup-ntp", "change", (e) => { if (e.currentTarget.checked) setStartupMode("ntp"); });
    onId("sg-startup-restore", "change", (e) => { if (e.currentTarget.checked) setStartupMode("restore"); });
    onId("sg-startup-specific", "change", (e) => { if (e.currentTarget.checked) setStartupMode("specific_urls"); });
    onClick("btn-startup-url-add", () => {
      const inp = document.getElementById("sg-startup-url-input");
      if (inp) addStartupUrl(inp.value);
    });
    onEnter("sg-startup-url-input", (el) => addStartupUrl(el.value));
    onClick("btn-startup-use-current", () => useCurrentTabsAsStartupUrls());

    onClick("sg-toggle-vertical-tabs", async () => {
      if (window.__v3 && window.__v3.toggleVerticalTabs) {
        window.__v3.toggleVerticalTabs();
      }
      const on = document.body.classList.contains("vertical-tabs");
      syncAppearanceLiveToggles();
      await apiPost("/api/settings/set", {
        key: "ui.tabs.bar_position",
        type: "Text",
        val: on ? "vertical_left_collapsible" : "top_compact"
      }).catch(() => {});
    });
    onClick("sg-toggle-ntp-recent", () => {
      let cur = true;
      try { cur = localStorage.getItem("sg_show_ntp_recent") !== "0"; } catch (_) {}
      const next = !cur;
      try { localStorage.setItem("sg_show_ntp_recent", next ? "1" : "0"); } catch (_) {}
      syncAppearanceLiveToggles();
      const recSec = document.getElementById("ntp-recent-section");
      if (recSec) {
        if (!next) recSec.style.display = "none";
        else if (window.__v3 && window.__v3.refreshNtpRecentLinks) window.__v3.refreshNtpRecentLinks(true);
      }
      showToast(next ? L("Recently visited shortcuts shown", "Sites récemment visités affichés") : L("Recently visited shortcuts hidden", "Sites récemment visités masqués"));
    });

    document.querySelectorAll("#settings-modal [data-setting-key]").forEach((el) => {
      const key = el.dataset.settingKey;
      const vtype = el.dataset.settingType || "Bool";
      if (!key) return;
      const commitSetting = async (nextVal) => {
        applyLiveVisualSettingEffect(key, nextVal);
        try {
          const res = await apiPost("/api/settings/set", { key, type: vtype, val: String(nextVal) });
          const d = await res.json();
          if (d && d.error) showToast(d.error);
        } catch (_) {}
      };
      if (el.tagName === "SELECT") {
        el.addEventListener("change", () => commitSetting(el.value));
      } else if (el.type === "checkbox") {
        el.addEventListener("change", () => commitSetting(el.checked ? "true" : "false"));
      } else if (el.classList.contains("toggle-pill")) {
        el.addEventListener("click", () => {
          const nextOn = !el.classList.contains("on");
          applyRegistryValueToControl(el, nextOn ? "true" : "false");
          commitSetting(nextOn ? "true" : "false");
        });
      }
    });

    onClick("btn-check-updates", () => checkUpdatesUI());
    onClick("btn-trigger-update", () => triggerUpdate());
    onId("gen-language-select", "change", (e) => selectLanguage(e.currentTarget.value));
    onId("gen-engine-select", "change", (e) => saveDefaultEngine(e.currentTarget.value));
    onId("gen-private-engine-select", "change", (e) => savePrivateSearchEngine(e.currentTarget.value));
    onClick("btn-se-add", () => addCustomSearchEngineFromForm());
    onEnter("sg-se-url", () => addCustomSearchEngineFromForm());
    onClick("btn-restore-session", () => toggleRestoreSession());
    document.querySelectorAll("[data-reopen-tuto]").forEach(el => {
      el.addEventListener("click", () => reopenTutorialAtStep(Number(el.dataset.reopenTuto)));
    });

    onClick("btn-ram-apply", () => saveCustomRamDelay());
    document.querySelectorAll("[data-ram-preset]").forEach(el => {
      el.addEventListener("click", () => applyRamPresetMinutes(Number(el.dataset.ramPreset)));
    });
    onClick("btn-ram-unload-now", () => unloadInactiveTabsNow());

    onClick("btn-purge-trackers", () => clearBrowsingDataUI(false));
    onClick("btn-full-reset", () => clearBrowsingDataUI(true));
    onClick("btn-preview-ntp", () => createNewTab());

    onEnter("ext-store-input", () => installExtensionFromStoreUI());
    onClick("btn-ext-install-store", () => installExtensionFromStoreUI());
    onEnter("ext-local-input", () => installExtensionFromLocalUI());
    onClick("btn-pick-ext-file", () => pickLocalExtensionUI("file"));
    onClick("btn-pick-ext-folder", () => pickLocalExtensionUI("folder"));
    onClick("btn-ext-load-local", () => installExtensionFromLocalUI());
    onClick("btn-ext-restart-now", () => restartBrowserForExtensions());

    document.querySelectorAll("[data-provider-url]").forEach(el => {
      el.addEventListener("click", () => connectProviderLogin(el.dataset.providerUrl, el.dataset.providerTitle));
    });
    onClick("btn-sync-tokens", () => forceSyncTokens());
    onClick("btn-add-manual-token", () => addManualEncryptedToken());

    onId("bm-file-input", "change", (e) => handleBookmarksFileSelected(e.currentTarget));
    onClick("btn-bm-import-file", () => {
      const inp = document.getElementById("bm-file-input");
      if (inp) inp.click();
    });
    onClick("btn-bm-export-html", () => exportBookmarksToHtml());
    onClick("btn-bm-rescan-browsers", () => loadBookmarkImportBrowsers(true));
    onClick("btn-bm-add-sheet", () => addBookmarkFromSheet());
    onEnter("bm-new-title", () => addBookmarkFromSheet());
    onEnter("bm-new-url", () => addBookmarkFromSheet());
    onClick("btn-bm-new-folder", () => {
      const bar = document.getElementById("bm-new-folder-bar");
      const inp = document.getElementById("bm-new-folder-input");
      if (!bar) return;
      const opening = bar.style.display === "none";
      bar.style.display = opening ? "flex" : "none";
      if (opening && inp) {
        inp.value = "";
        inp.focus();
      }
    });
    onClick("btn-bm-new-folder-save", () => bmMgrCreateFolderFromBar());
    onEnter("bm-new-folder-input", () => bmMgrCreateFolderFromBar());
    onClick("btn-bm-new-folder-cancel", () => {
      const bar = document.getElementById("bm-new-folder-bar");
      if (bar) bar.style.display = "none";
    });
    onClick("btn-bm-undo", () => bmMgrUndo());
    onClick("btn-bm-redo", () => bmMgrRedo());
    onClick("btn-bm-merge-dupes", () => bmMgrMergeDuplicates());
    onClick("btn-bm-toggle-add", () => {
      const form = document.getElementById("bm-add-form");
      if (form) form.style.display = "flex";
      const titleInp = document.getElementById("bm-new-title");
      if (titleInp) titleInp.focus();
    });
    onClick("btn-bm-edit-save", () => bmMgrSaveEditPanel());
    onClick("btn-bm-edit-cancel", () => bmMgrCloseEditPanel());
    onEnter("bm-edit-title", () => bmMgrSaveEditPanel());
    onEnter("bm-edit-url", () => bmMgrSaveEditPanel());
    let bmFilterTimer = 0;
    onId("bm-filter-input", "input", () => {
      clearTimeout(bmFilterTimer);
      bmFilterTimer = setTimeout(() => {
        bmFilterTimer = 0;
        bmMgrRenderActiveItems();
      }, 120);
    });
    onClick("btn-clear-history", () => clearHistoryOnly());

    onEnter("vault-master-input", () => unlockOrCreateVault());
    onClick("btn-vault-unlock", () => unlockOrCreateVault());
    onClick("btn-vault-lock", () => lockVaultUI(false));
    onClick("btn-vault-generate", () => generateStrongPassword());
    onClick("btn-vault-save", () => addVaultEntryUI());
    onClick("btn-vault-audit", () => runVaultAudit());
    document.getElementById("vault-search-input")?.addEventListener("input", () => renderVaultEntriesList());
    document.getElementById("vault-gen-mode")?.addEventListener("change", () => syncVaultAdvGenModeUI());
    document.getElementById("vault-gen-length")?.addEventListener("input", (e) => {
      const valEl = document.getElementById("vault-gen-length-val");
      if (valEl) valEl.textContent = String(e.target.value || "20");
    });
    onClick("btn-vault-adv-generate", () => runVaultAdvGenerator());
    onClick("btn-vault-adv-copy", () => copyVaultAdvGenerated());
    onClick("btn-vault-adv-insert", () => insertVaultAdvGenerated());
    onClick("btn-vault-import-pick", () => document.getElementById("vault-import-file")?.click());
    document.getElementById("vault-import-file")?.addEventListener("change", (e) => {
      const f = e.target && e.target.files && e.target.files[0];
      if (f) handleVaultImportFileSelected(f);
    });
    onClick("btn-vault-import-commit", () => commitVaultImportUI());
    onClick("btn-vault-import-cancel", () => cancelVaultImportUI());
    onClick("btn-vault-export-encrypted", () => exportVaultEncryptedUI());
    document.getElementById("vault-export-plain-confirm")?.addEventListener("change", (e) => {
      const btn = document.getElementById("btn-vault-export-plain");
      if (btn) btn.disabled = !(e.target && e.target.checked);
    });
    onClick("btn-vault-export-plain", () => exportVaultPlainFormatUI());

    onClick("btn-mv-connect", () => connectMullvadUI());
    onClick("btn-mv-disconnect", () => disconnectMullvadUI());
    onClick("btn-mv-forget", () => logoutMullvadUI());
    onClick("btn-mv-apply-route", () => applyMullvadRelays());
    onClick("btn-strict-ks", () => toggleStrictKillSwitchUI());
    onClick("btn-mv-emergency", () => toggleKillSwitch());
    onClick("btn-mv-inspect", () => testWireGuardPacket());

    onClick("btn-export-toml", () => exportSettingsToml());
    onClick("btn-reset-all-settings", () => resetAllSettingsUI());

    onClick("btn-grp-ed-ok", () => {
      closeGroupEditor();
      persistOpenTabsIfEnabled(false);
    });
    onClick("btn-grp-ed-close", () => {
      closeGroupEditor();
      persistOpenTabsIfEnabled(false);
    });
    onClick("btn-grp-ed-ungroup", () => ungroupEditingGroup());

    onClick("btn-crash-copy", () => copyCrashReport());
    onClick("btn-crash-x", () => closeCrashReportModal());
    onClick("btn-crash-close", () => closeCrashReportModal());
    const crashModalEl = document.getElementById("crash-report-modal");
    if (crashModalEl) {
      crashModalEl.addEventListener("click", (e) => {
        if (e.target === e.currentTarget) closeCrashReportModal();
      });
    }

    onClick("btn-clear-data-close", () => closeClearDataModal());
    onClick("btn-clear-data-cancel", () => closeClearDataModal());
    onClick("btn-clear-data-confirm", () => submitClearBrowsingDataModal());
    const clearDataModalEl = document.getElementById("clear-data-modal");
    if (clearDataModalEl) {
      clearDataModalEl.addEventListener("click", (e) => {
        if (e.target === e.currentTarget) closeClearDataModal();
      });
    }

    onClick("btn-update-floating-close", () => dismissUpdateFloatingBar());
    const toastCloseBtn = document.getElementById("toast-close");
    if (toastCloseBtn) {
      toastCloseBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        dismissToast();
      });
    }
  })();

  if (!IS_POPOVER_MODE) {
    renderTabs(false);
    updateDrmBadge(getActiveTab());
    if (!document.body.classList.contains("bar-only") && !bhSuspended && window.innerHeight >= 160) {
      initBlackHoleRenderer();
    }
    refreshHeaderState();
    let lastHeaderPollMs = Date.now();
    let lastTabUrlSyncMs = Date.now();
    // Ultra-low-frequency fallback header sync (native IPC pushes live updates automatically)
    setInterval(() => {
      if (document.hidden) return;
      const nowMs = Date.now();
      const intervalMs = powerSaverMode ? 120000 : 45000;
      if (nowMs - lastHeaderPollMs >= intervalMs) {
        lastHeaderPollMs = nowMs;
        refreshHeaderState(false);
      }
    }, 45000);
    // Fallback SPA URL sync (CEF on_address_change pushes SPA URLs natively; keep polling ultra-low-frequency)
    setInterval(() => {
      if (document.hidden) return;
      const nowMs = Date.now();
      const intervalMs = powerSaverMode ? 120000 : 60000;
      if (nowMs - lastTabUrlSyncMs < intervalMs) return;
      lastTabUrlSyncMs = nowMs;
      const t = getActiveTab();
      if (t && t.url && !isInternalUiUrl(t.url) && !anyModalOpen()) {
        sendNativeIpc({ cmd: "sync_tab_url", tab_id: t.id });
      }
    }, 60000);
    // Zero-reload native Chromium tab freezer (0% background CPU + 40-65% RAM reclaimed, <10ms instant wake)
    setInterval(() => {
      let unfrozenBg = 0;
      for (let i = 0; i < tabs.length; i++) {
        const tb = tabs[i];
        if (tb && tb.id !== activeTabId && !tb.unloaded && !tb.frozen && !isInternalUiUrl(tb.url)) {
          unfrozenBg++;
        }
      }
      if (unfrozenBg > 0) {
        freezeInactiveTabsZeroReload(false);
      }
    }, 15000);
    // Periodically unload inactive tabs from RAM according to the active 4-mode RAM policy
    setInterval(() => {
      if (document.hidden) {
        let liveBg = 0;
        for (let i = 0; i < tabs.length; i++) {
          const tb = tabs[i];
          if (tb && tb.id !== activeTabId && !tb.unloaded && !isInternalUiUrl(tb.url)) liveBg++;
        }
        if (liveBg === 0) return;
      }
      sweepInactiveTabsForRam();
    }, 30000);
  } else {
    // Lightweight state hydration for ?popover=1 (theme, language, surface mode)
    apiFetch("/api/state").then(r => r.json()).then(st => {
      if (st && st.language && st.language !== currentLang) applyLanguage(st.language);
      if (st && st.surface_mode) applySurfaceMode(st.surface_mode);
      if (st && st.theme_id) applyCosmicTheme(st.theme_id);
      if (st && st.private_browsing) applyPrivateWindowChrome(true);
    }).catch(() => {});
  }
  /* ============================================================================
   * SINGULARITY v3.0 PARITY CONTROLLER (ALL 10 DOMAINS LIVE API WIRING)
   * ============================================================================ */
  (function initSingularityV3Shell() {
    if (IS_POPOVER_MODE) return;
    const SIDEBAR_MODE_STORAGE_KEY = "sg_sidebar_mode";
    function normalizeSidebarMode(mode) {
      const m = String(mode || "").trim().toLowerCase();
      return (m === "on" || m === "auto" || m === "off") ? m : "auto";
    }
    function readPersistedSidebarMode() {
      try {
        const saved = localStorage.getItem(SIDEBAR_MODE_STORAGE_KEY);
        if (saved === "on" || saved === "auto" || saved === "off") return saved;
      } catch (_) {}
      return null;
    }
    let sbOpen = false;
    let sbMode = readPersistedSidebarMode() || "auto";
    let sbTab = "bookmarks";
    let verticalMode = false;
    let splitActive = false;
    let findBarOpen = false;
    let findMatchCase = false;
    let omniIdx = -1;
    let omniItems = [];
    let paletteSeq = 0;
    let paletteDebounceTimer = 0;
    let paletteAbort = null;
    let palSelIdx = -1;
    let palEntries = [];
    let tabSearchSelIdx = -1;
    let tabSearchEntries = [];

    const byId = (id) => document.getElementById(id);
    const mk = (tag, cls, text) => {
      const el = document.createElement(tag);
      if (cls) el.className = cls;
      if (text !== undefined && text !== null) el.textContent = String(text);
      return el;
    };

    async function apiJson(url, method, payload, signal) {
      const opts = { method: method || "GET" };
      if (payload !== undefined) {
        opts.headers = { "Content-Type": "application/json" };
        opts.body = JSON.stringify(payload);
      }
      if (signal) {
        opts.signal = signal;
      }
      try {
        const res = await apiFetch(url, opts);
        const rawText = await res.text();
        let data = null;
        let jsonOk = false;
        if (rawText) {
          try {
            data = JSON.parse(rawText);
            jsonOk = true;
          } catch (_) {
            jsonOk = false;
          }
        } else {
          data = {};
          jsonOk = true;
        }
        if (!res.ok) {
          const errMsg = (jsonOk && data && typeof data === "object" && data.error)
            ? String(data.error)
            : (rawText ? rawText.slice(0, 240) : ("HTTP " + res.status));
          return Object.assign(
            (jsonOk && data && typeof data === "object" && !Array.isArray(data)) ? data : {},
            { ok: false, status: res.status, error: errMsg }
          );
        }
        if (!jsonOk) {
          return { ok: false, status: res.status, error: "Invalid JSON response" };
        }
        if (data && typeof data === "object") {
          return data;
        }
        return { ok: true, status: res.status, data };
      } catch (err) {
        if (err && err.name === "AbortError") {
          return { ok: false, aborted: true, status: 0, error: "AbortError" };
        }
        return {
          ok: false,
          status: 0,
          error: String(err && err.message ? err.message : err)
        };
      }
    }

    function syncChromeInsets() {
      const leftPx = (sbOpen ? 340 : 0) + (verticalMode && !sbOpen ? 230 : 0);
      const isBarOnly = !!(document.body && document.body.classList && document.body.classList.contains("bar-only"));
      const bmBarAlwaysVisible = isBarOnly && typeof window !== "undefined" && window.__sgBookmarksBarMode === "always";
      const bmBarExtra = bmBarAlwaysVisible ? 32 : 0;
      const splitExtra = splitActive ? 34 : 0;
      const findExtra = (findBarOpen && isBarOnly) ? 42 : 0;
      const topExtraPx = bmBarExtra + splitExtra + findExtra;
      if (document.documentElement && document.documentElement.style) {
        document.documentElement.style.setProperty("--v3-left-inset", `${leftPx}px`);
        document.documentElement.style.setProperty("--v3-bm-bar-offset", `${bmBarExtra}px`);
        document.documentElement.style.setProperty("--v3-split-top-offset", `${splitExtra}px`);
      }
      if (document.body && document.body.classList) {
        document.body.classList.toggle("v3-bm-bar-always", bmBarAlwaysVisible);
        document.body.classList.toggle("v3-split-active", !!splitActive);
      }
      if (bmBarAlwaysVisible && typeof scheduleBookmarksBarOverflow === "function") {
        scheduleBookmarksBarOverflow();
      }
      sendNativeIpc({
        cmd: "set_chrome_layout",
        top_bar_extra_px: topExtraPx,
        left_sidebar_px: leftPx,
        right_sidebar_px: 0,
        bottom_bar_px: 0
      });
    }

    function syncOverlayState(silent) {
      const ddOpen = !!byId("omnibox-dropdown")?.classList.contains("open");
      const popOpen = !!byId("v3-popover-panel")?.classList.contains("open");
      const scrim = byId("v3-overlay-scrim");
      if (scrim) scrim.classList.toggle("open", ddOpen || popOpen);
      if (!silent) {
        sendNativeIpc({ cmd: "set_overlay", open: anyOverlayActive() });
      }
    }

    function openInternalPage(slug) {
      const clean = String(slug || "urls").replace(/^(browser|singularity|chrome):\/\//i, "").replace(/^\/+/, "");
      openInternalFrameModal("browser://" + clean, {
        sandbox: "allow-scripts",
        src: "/browser/" + encodeURIComponent(clean)
      });
    }

    function closeInternalPage() {
      const modal = byId("v3-internal-frame-modal");
      const wasOpen = !!(modal && modal.classList.contains("open"));
      const iframe = byId("v3-internal-iframe");
      const rBar = byId("v3-reader-typo-bar");
      if (rBar) rBar.style.display = "none";
      if (modal) modal.classList.remove("open");
      if (iframe) {
        iframe.removeAttribute("srcdoc");
        iframe.setAttribute("sandbox", "");
        iframe.src = "about:blank";
      }
      if (wasOpen) syncOverlayState(false);
      return wasOpen;
    }

    function openInternalFrameModal(titleText, opts) {
      const modal = byId("v3-internal-frame-modal");
      const iframe = byId("v3-internal-iframe");
      const title = byId("v3-internal-frame-title");
      if (!modal || !iframe) return false;
      closeAllV3Popups(true);
      const rBar = byId("v3-reader-typo-bar");
      if (rBar && !(opts && opts.readerMode)) rBar.style.display = "none";
      if (title) title.textContent = titleText;
      iframe.setAttribute("sandbox", (opts && opts.sandbox) ? String(opts.sandbox) : "");
      if (opts && typeof opts.srcdoc === "string") {
        iframe.removeAttribute("src");
        iframe.srcdoc = opts.srcdoc;
      } else {
        iframe.removeAttribute("srcdoc");
        iframe.src = (opts && opts.src) ? String(opts.src) : "about:blank";
      }
      modal.classList.add("open");
      syncOverlayState(false);
      return true;
    }

    function closeFindBar(silent) {
      const bar = byId("find-in-page-bar");
      const wasOpen = !!(findBarOpen || (bar && bar.classList.contains("open")));
      if (bar) bar.classList.remove("open");
      const countBadge = byId("find-in-page-count");
      if (countBadge) {
        countBadge.textContent = "";
        countBadge.classList.remove("no-match");
      }
      if (findBarOpen) {
        findBarOpen = false;
        sendNativeIpc({ cmd: "find_in_page", text: "", forward: true, match_case: false, find_next: false, stop: true });
        if (!silent) syncChromeInsets();
      }
      return wasOpen;
    }

    function closeAllV3Popups(silent) {
      let closedAny = false;
      clearTimeout(paletteDebounceTimer);
      paletteDebounceTimer = 0;
      if (paletteAbort) {
        try { paletteAbort.abort(); } catch (_) {}
        paletteAbort = null;
      }
      const popPanel = byId("v3-popover-panel");
      const popWasOpen = !!(popPanel && popPanel.classList.contains("open"));
      const popKind = popWasOpen && popPanel.dataset ? popPanel.dataset.kind : "";
      if (typeof window !== "undefined" && typeof window.__sgCloseOmniboxDropdowns === "function") {
        if (window.__sgCloseOmniboxDropdowns(true)) closedAny = true;
      }
      ["omnibox-dropdown", "ntp-omnibox-dropdown", "command-palette-modal", "tab-search-modal", "v3-popover-panel"].forEach((id) => {
        const el = byId(id);
        if (el) {
          if (el.classList.contains("open")) closedAny = true;
          el.classList.remove("open");
        }
      });
      if (popWasOpen && typeof window !== "undefined") {
        if (typeof window.__sgFlushPopoverCleanups === "function") {
          window.__sgFlushPopoverCleanups();
        }
        if (popKind === "permission_prompt" && typeof window.__sgCancelActivePermissionPrompt === "function") {
          const cancelFn = window.__sgCancelActivePermissionPrompt;
          window.__sgCancelActivePermissionPrompt = null;
          cancelFn();
        } else if (popKind === "external_protocol_prompt" && typeof window.__sgCancelActiveExternalProtocolPrompt === "function") {
          const cancelFn = window.__sgCancelActiveExternalProtocolPrompt;
          window.__sgCancelActiveExternalProtocolPrompt = null;
          cancelFn();
        }
      }
      omniIdx = -1;
      syncOverlayState(!!silent);
      return closedAny;
    }

    const SVG_NS = "http://www.w3.org/2000/svg";
    let recentHistoryCache = [];
    let recentHistoryFetched = false;
    let ntpRecentSeq = 0;

    function normalizeCanonicalUrlKey(raw) {
      const s = String(raw || "").trim().toLowerCase();
      if (!s) return "";
      try {
        const u = new URL(/^https?:\/\//i.test(s) ? s : ("https://" + s));
        const host = u.hostname.replace(/^www\./, "");
        const path = (u.pathname || "/").replace(/\/+$/, "");
        return host + path + (u.search || "");
      } catch (_) {
        return s.replace(/^https?:\/\//, "").replace(/^www\./, "").replace(/\/+$/, "");
      }
    }

    function extractCleanHost(raw) {
      try {
        return new URL(raw).hostname.replace(/^www\./, "");
      } catch (_) {
        return String(raw || "").replace(/^https?:\/\//i, "").split("/")[0] || "";
      }
    }

    function createInlineStarSvg(cls) {
      const svg = document.createElementNS(SVG_NS, "svg");
      svg.setAttribute("viewBox", "0 0 24 24");
      svg.setAttribute("fill", "currentColor");
      svg.setAttribute("aria-hidden", "true");
      if (cls) svg.setAttribute("class", cls);
      const poly = document.createElementNS(SVG_NS, "polygon");
      poly.setAttribute("points", "12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2");
      svg.appendChild(poly);
      return svg;
    }

    function createOmniLeadingIconNode(it) {
      const wrap = mk("span", "omni-item-icon");
      const targetUrl = (it && (it.url || it.target_url)) || "";
      if (targetUrl && /^https?:\/\//i.test(targetUrl) && it.kind !== "search" && it.kind !== "bang_search" && it.kind !== "search_suggestion") {
        wrap.appendChild(createBookmarkIconNode(targetUrl));
        return wrap;
      }
      const svg = document.createElementNS(SVG_NS, "svg");
      svg.setAttribute("width", "13");
      svg.setAttribute("height", "13");
      svg.setAttribute("viewBox", "0 0 24 24");
      svg.setAttribute("fill", "none");
      svg.setAttribute("stroke", "currentColor");
      svg.setAttribute("stroke-width", "1.9");
      svg.setAttribute("stroke-linecap", "round");
      svg.setAttribute("stroke-linejoin", "round");
      svg.setAttribute("aria-hidden", "true");
      const k = String((it && it.kind) || "");
      if (k === "switch_to_tab" || k === "open_tab") {
        const rect = document.createElementNS(SVG_NS, "rect");
        rect.setAttribute("x", "3");
        rect.setAttribute("y", "4");
        rect.setAttribute("width", "18");
        rect.setAttribute("height", "16");
        rect.setAttribute("rx", "2");
        const line = document.createElementNS(SVG_NS, "line");
        line.setAttribute("x1", "3");
        line.setAttribute("y1", "9");
        line.setAttribute("x2", "21");
        line.setAttribute("y2", "9");
        svg.appendChild(rect);
        svg.appendChild(line);
      } else if (k === "instant_answer" || k === "quick_action") {
        const poly = document.createElementNS(SVG_NS, "polygon");
        poly.setAttribute("points", "13 2 3 14 12 14 11 22 21 10 12 10 13 2");
        svg.appendChild(poly);
      } else {
        const circle = document.createElementNS(SVG_NS, "circle");
        circle.setAttribute("cx", "11");
        circle.setAttribute("cy", "11");
        circle.setAttribute("r", "7");
        const line = document.createElementNS(SVG_NS, "line");
        line.setAttribute("x1", "20");
        line.setAttribute("y1", "20");
        line.setAttribute("x2", "16.2");
        line.setAttribute("y2", "16.2");
        svg.appendChild(circle);
        svg.appendChild(line);
      }
      wrap.appendChild(svg);
      return wrap;
    }

    function labelForOmniKind(kind) {
      const k = String(kind || "");
      if (k === "bookmark") return L("Bookmark", I18N_FR.omni_badge_bookmark);
      if (k === "history") return L("Recent", I18N_FR.omni_badge_history);
      if (k === "switch_to_tab" || k === "open_tab") return L("Tab", I18N_FR.omni_badge_tab);
      if (k === "navigate_url") return L("Site", I18N_FR.omni_badge_url);
      if (k === "search" || k === "search_suggestion") return L("Search", I18N_FR.omni_badge_search);
      if (k === "bang_search") return L("Bang", I18N_FR.omni_badge_bang);
      if (k === "instant_answer") return L("Instant", I18N_FR.omni_badge_instant);
      if (k === "quick_action") return L("Action", I18N_FR.omni_badge_action);
      if (k === "setting") return L("Setting", I18N_FR.omni_badge_setting);
      if (k === "extension") return L("Extension", I18N_FR.omni_badge_extension);
      return k.replace(/_/g, " ") || "item";
    }

    function recordUrlUsage(url, title, opts) {
      if (privateMode || !url) return;
      const cleanUrl = String(url).trim();
      if (!/^https?:\/\//i.test(cleanUrl) || isInternalUiUrl(cleanUrl)) return;
      const cleanTitle = String(title || "").trim();
      const key = normalizeCanonicalUrlKey(cleanUrl);
      if (key) {
        recentHistoryCache = recentHistoryCache.filter((h) => normalizeCanonicalUrlKey(h && h.url) !== key);
        recentHistoryCache.unshift({
          url: cleanUrl,
          title: cleanTitle || extractCleanHost(cleanUrl),
          visited_unix: Math.floor(Date.now() / 1000)
        });
        if (recentHistoryCache.length > 48) recentHistoryCache.length = 48;
      }
      apiPost("/api/history/record", {
        url: cleanUrl,
        title: cleanTitle,
        typed: !!(opts && opts.typed),
        source: (opts && opts.source) || "link"
      }).catch(() => {});
    }

    function buildBookmarkKeySet() {
      const set = new Set();
      if (Array.isArray(currentBookmarks)) {
        for (const b of currentBookmarks) {
          if (b && b.url) set.add(normalizeCanonicalUrlKey(b.url));
        }
      }
      return set;
    }

    function buildFallbackRecentLinks(limit) {
      const maxItems = limit || 8;
      const bmKeys = buildBookmarkKeySet();
      const seen = new Set();
      const out = [];
      const pushCandidate = (url, title, isBm) => {
        if (out.length >= maxItems || !url) return;
        const cleanUrl = String(url).trim();
        if (!/^https?:\/\//i.test(cleanUrl) || isInternalUiUrl(cleanUrl)) return;
        const key = normalizeCanonicalUrlKey(cleanUrl);
        if (!key || seen.has(key)) return;
        seen.add(key);
        const host = extractCleanHost(cleanUrl);
        out.push({
          url: cleanUrl,
          title: String(title || "").trim() || host || cleanUrl,
          host,
          is_bookmark: !!(isBm || bmKeys.has(key))
        });
      };
      if (Array.isArray(recentHistoryCache)) {
        for (const h of recentHistoryCache) {
          if (h && h.url) pushCandidate(h.url, h.title, false);
        }
      }
      if (Array.isArray(currentBookmarks)) {
        for (const b of currentBookmarks) {
          if (b && b.url) pushCandidate(b.url, b.title, true);
        }
      }
      return out;
    }

    function renderNtpRecentGrid(items) {
      const sec = byId("ntp-recent-section");
      const grid = byId("ntp-recent-grid");
      if (!sec || !grid) return;
      let showRecent = true;
      try { showRecent = localStorage.getItem("sg_show_ntp_recent") !== "0"; } catch (_) {}
      if (!showRecent) {
        sec.style.display = "none";
        return;
      }
      grid.replaceChildren();
      if (!Array.isArray(items) || !items.length) {
        sec.style.display = "none";
        return;
      }
      for (const item of items.slice(0, 8)) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "ntp-recent-chip";
        const host = item.host || extractCleanHost(item.url);
        const shortTitle = (item.title && item.title.trim()) ? item.title.trim() : (host || item.url);
        btn.title = shortTitle !== item.url ? `${shortTitle}\n${item.url}` : item.url;
        btn.appendChild(createBookmarkIconNode(item.url));

        const meta = mk("span", "ntp-recent-meta");
        meta.appendChild(mk("span", "ntp-recent-name", shortTitle));
        meta.appendChild(mk("span", "ntp-recent-host", host || item.url));
        btn.appendChild(meta);

        if (item.is_bookmark) {
          btn.appendChild(createInlineStarSvg("ntp-recent-star"));
        }

        const source = item.is_bookmark ? "bookmark" : "link";
        btn.addEventListener("click", (e) => {
          recordUrlUsage(item.url, shortTitle, { typed: true, source });
          if (e.ctrlKey || e.metaKey) {
            e.preventDefault();
            openBackgroundLazyTab(item.url, shortTitle);
            return;
          }
          openUrlInActiveTab(item.url, shortTitle);
        });
        btn.addEventListener("mousedown", (e) => { if (e.button === 1) e.preventDefault(); });
        btn.addEventListener("auxclick", (e) => {
          if (e.button === 1) {
            e.preventDefault();
            recordUrlUsage(item.url, shortTitle, { typed: true, source });
            openBackgroundLazyTab(item.url, shortTitle);
          }
        });
        grid.appendChild(btn);
      }
      sec.style.display = "flex";
    }

    async function refreshNtpRecentLinks(mode) {
      const grid = byId("ntp-recent-grid");
      if (!grid) return;
      if (mode === "clear") {
        recentHistoryCache = [];
        recentHistoryFetched = false;
      }
      const seq = ++ntpRecentSeq;
      if (grid.childElementCount === 0) {
        const instant = buildFallbackRecentLinks(8);
        if (instant.length) renderNtpRecentGrid(instant);
      }
      const bmKeys = buildBookmarkKeySet();
      const seen = new Set();
      const merged = [];
      const addItem = (url, title, isBm) => {
        if (merged.length >= 8 || !url) return;
        const cleanUrl = String(url).trim();
        if (!/^https?:\/\//i.test(cleanUrl) || isInternalUiUrl(cleanUrl)) return;
        const key = normalizeCanonicalUrlKey(cleanUrl);
        if (!key || seen.has(key)) return;
        seen.add(key);
        const host = extractCleanHost(cleanUrl);
        merged.push({
          url: cleanUrl,
          title: String(title || "").trim() || host || cleanUrl,
          host,
          is_bookmark: !!(isBm || bmKeys.has(key))
        });
      };

      try {
        const resp = await apiJson("/api/omnibox/suggest?q=&limit=8&exclude_tabs=1");
        if (seq !== ntpRecentSeq) return;
        const apiItems = Array.isArray(resp && resp.items) ? resp.items : [];
        for (const it of apiItems) {
          if (!it) continue;
          const k = String(it.kind || "");
          if (k === "switch_to_tab" || k === "open_tab" || k === "instant_answer" || k === "search" || k === "quick_action" || k === "setting" || k === "extension") {
            continue;
          }
          addItem(it.url || it.target_url, it.title, it.is_bookmark || k === "bookmark");
        }
      } catch (_) {}

      if (seq !== ntpRecentSeq) return;
      if (merged.length < 8 && !recentHistoryFetched) {
        recentHistoryFetched = true;
        try {
          const hRes = await apiFetch("/api/history/list");
          if (hRes && hRes.ok) {
            const hList = await hRes.json();
            if (Array.isArray(hList)) {
              recentHistoryCache = hList.slice(0, 48);
            }
          }
        } catch (_) {}
      }
      if (seq !== ntpRecentSeq) return;
      if (merged.length < 8) {
        for (const fb of buildFallbackRecentLinks(8)) {
          addItem(fb.url, fb.title, fb.is_bookmark);
        }
      }
      renderNtpRecentGrid(merged);
    }

    function activateOmniboxSuggestion(it, ctx) {
      if (!it) return;
      if (ctx && typeof ctx.closeDropdown === "function") {
        ctx.closeDropdown();
      } else {
        const dd = byId("omnibox-dropdown");
        if (dd) dd.classList.remove("open");
        const ntpDd = byId("ntp-omnibox-dropdown");
        if (ntpDd) ntpDd.classList.remove("open");
        omniIdx = -1;
        syncOverlayState(false);
      }
      const targetUrl = it.url || it.target_url || "";
      if (/^(browser|chrome):\/\//i.test(targetUrl)) {
        openInternalPage(targetUrl);
      } else if (it.kind === "switch_to_tab" || it.kind === "open_tab") {
        let matchedTab = null;
        if (targetUrl && Array.isArray(tabs)) {
          const normTarget = normalizeCanonicalUrlKey(targetUrl);
          matchedTab = tabs.find((t) => t && t.url && (t.url === targetUrl || normalizeCanonicalUrlKey(t.url) === normTarget)) || null;
        }
        if (!matchedTab && it.tab_id && Array.isArray(tabs)) {
          const numId = Number(it.tab_id);
          matchedTab = tabs.find((t) => t && t.id === numId) || tabs[numId - 1] || null;
        }
        if (matchedTab) {
          activateTab(matchedTab.id);
        } else if (targetUrl && typeof navigateInput === "function") {
          navigateInput(targetUrl);
        }
      } else if (it.kind === "instant_answer" && it.subtitle) {
        navigator.clipboard?.writeText(String(it.title || "")).catch(() => {});
        showToast(L("Copied instant answer", "Réponse instantanée copiée"));
      } else if (targetUrl) {
        const shouldRecord = it.is_bookmark || it.kind === "bookmark" || it.kind === "history" || it.kind === "navigate_url";
        if (shouldRecord) {
          recordUrlUsage(targetUrl, it.title || "", {
            typed: true,
            source: (it.is_bookmark || it.kind === "bookmark") ? "bookmark" : "autocomplete"
          });
        }
        if (ctx && ctx.inputEl) {
          ctx.inputEl.value = ctx.isTopBar ? targetUrl : "";
        } else {
          const inp = byId("omnibar-input");
          if (inp) inp.value = targetUrl;
        }
        if (typeof navigateInput === "function") navigateInput(targetUrl);
      } else if (it.kind === "search_suggestion" && it.title) {
        if (ctx && ctx.inputEl) {
          ctx.inputEl.value = ctx.isTopBar ? it.title : "";
        } else {
          const inp = byId("omnibar-input");
          if (inp) inp.value = it.title;
        }
        if (typeof navigateInput === "function") navigateInput(it.title);
      }
    }

    // --- 1. UNIFIED LIVE AUTOCOMPLETE (OMNIBAR + NTP SEARCH, INLINE COMPLETION + DROPDOWN) ---
    function attachAutocompleteInput({ inputEl, dropdownEl, isTopBar }) {
      if (!inputEl || !dropdownEl) return null;
      const state = {
        timer: null,
        abort: null,
        remoteTimer: null,
        remoteAbort: null,
        remoteSeq: 0,
        pendingRemote: null,
        seq: 0,
        idx: -1,
        items: [],
        lastTyped: "",
        activeInline: "",
        lastKeyWasDelete: false,
        isComposing: false
      };

      const abortInFlight = () => {
        if (state.abort) {
          try { state.abort.abort(); } catch (_) {}
          state.abort = null;
        }
      };

      const abortRemoteInFlight = () => {
        clearTimeout(state.remoteTimer);
        state.remoteTimer = null;
        if (state.remoteAbort) {
          try { state.remoteAbort.abort(); } catch (_) {}
          state.remoteAbort = null;
        }
      };

      const shouldFetchRemoteSuggest = (rawVal) => {
        const omniPrefs = (typeof window !== "undefined" && window.__sgOmniPrefs) || {};
        if (!omniPrefs.search_autocomplete || omniPrefs.inline_enabled === false) return false;
        if (typeof privateMode !== "undefined" && privateMode) return false;
        const q = String(rawVal || "").trim();
        if (q.length < 2 || q.length > 160) return false;
        if (q.startsWith("!") || q.startsWith("@") || q.startsWith(">")) return false;
        if (q.includes("://")) return false;
        const lower = q.toLowerCase();
        if (
          lower === "localhost" ||
          lower.startsWith("localhost:") ||
          lower.startsWith("localhost/") ||
          lower.includes(".localhost") ||
          lower.startsWith("browser:") ||
          lower.startsWith("singularity:") ||
          lower.startsWith("chrome:") ||
          lower.startsWith("about:") ||
          lower.startsWith("file:") ||
          lower.startsWith("data:") ||
          lower.startsWith("javascript:") ||
          lower.startsWith("mailto:") ||
          lower.startsWith("www.")
        ) {
          return false;
        }
        if (!/\s/.test(q) && /^(\d{1,3}\.){3}\d{1,3}(:\d+)?(\/.*)?$/.test(q)) {
          return false;
        }
        return true;
      };

      const closeDropdown = (silent) => {
        clearTimeout(state.timer);
        state.timer = null;
        abortInFlight();
        abortRemoteInFlight();
        state.seq++;
        state.remoteSeq++;
        state.pendingRemote = null;
        const wasOpen = dropdownEl.classList.contains("open");
        dropdownEl.classList.remove("open");
        state.idx = -1;
        state.items = [];
        if (isTopBar) {
          omniIdx = -1;
          omniItems = [];
          if (wasOpen && !silent) syncOverlayState(false);
        }
        return wasOpen;
      };

      const highlightIdx = (nextIdx) => {
        if (!state.items.length) return;
        const rows = dropdownEl.querySelectorAll(".omni-item");
        if (!rows.length) return;
        state.idx = ((nextIdx % rows.length) + rows.length) % rows.length;
        if (isTopBar) omniIdx = state.idx;
        rows.forEach((r, idx) => r.classList.toggle("active", idx === state.idx));
        rows[state.idx]?.scrollIntoView({ block: "nearest" });
        const picked = state.items[state.idx];
        if (picked) {
          const preview = (picked.kind === "search_suggestion" || picked.kind === "search")
            ? (picked.title || picked.url || picked.target_url || "")
            : (picked.url || picked.target_url || picked.title || "");
          if (preview && picked.kind !== "instant_answer") {
            inputEl.value = preview;
            state.activeInline = "";
          }
        }
      };

      const applyInlineCompletion = (typedVal, inlineText) => {
        state.activeInline = "";
        if (!inlineText || typeof inlineText !== "string") return;
        if (state.lastKeyWasDelete || state.isComposing) return;
        if (typedVal.trim().length < 2 || /\s/.test(typedVal)) return;
        if (inputEl.selectionStart !== typedVal.length || inputEl.selectionEnd !== typedVal.length) return;

        const lowerTyped = typedVal.toLowerCase();
        const lowerInline = inlineText.toLowerCase();
        let completed = "";
        if (lowerInline.startsWith(lowerTyped) && inlineText.length > typedVal.length) {
          completed = typedVal + inlineText.slice(typedVal.length);
        } else {
          const schemeMatch = typedVal.match(/^(https?:\/\/)(.+)$/i);
          if (schemeMatch) {
            const scheme = schemeMatch[1];
            const rest = schemeMatch[2];
            if (rest.length >= 2 && lowerInline.startsWith(rest.toLowerCase()) && inlineText.length > rest.length) {
              completed = scheme + rest + inlineText.slice(rest.length);
            }
          }
        }
        if (!completed || completed.length <= typedVal.length) return;
        inputEl.value = completed;
        try {
          inputEl.setSelectionRange(typedVal.length, completed.length);
        } catch (_) {}
        state.activeInline = completed;
      };

      const createOmniItemRow = (it, i, bmKeys) => {
        const row = mk("div", "omni-item");
        row.setAttribute("role", "option");
        row.appendChild(createOmniLeadingIconNode(it));
        const main = mk("div", "omni-item-main");
        main.appendChild(mk("div", "omni-item-title", it.title || it.text || it.url || ""));
        main.appendChild(mk("div", "omni-item-sub", it.subtitle || it.url || ""));
        row.appendChild(main);

        const right = mk("div", "omni-item-right");
        const itemUrl = it.url || it.target_url || "";
        const isBm = !!(it.is_bookmark || it.kind === "bookmark" || (itemUrl && bmKeys.has(normalizeCanonicalUrlKey(itemUrl))));
        if (isBm) {
          right.appendChild(createInlineStarSvg("omni-star-badge"));
        }
        right.appendChild(mk("span", "omni-badge", labelForOmniKind(it.kind)));
        row.appendChild(right);

        row.addEventListener("mousedown", (e) => {
          e.preventDefault();
          activateOmniboxSuggestion(it, { inputEl, isTopBar, closeDropdown });
        });
        row.dataset.idx = String(i);
        return row;
      };

      const mergeRemoteSuggestions = (typedVal, remoteItems) => {
        if (!Array.isArray(remoteItems) || !remoteItems.length) return;
        if (!shouldFetchRemoteSuggest(typedVal)) return;
        if (state.lastTyped !== typedVal) return;
        if (document.activeElement !== inputEl) return;

        const existingTitles = new Set();
        const existingUrls = new Set();
        for (const it of state.items) {
          if (!it) continue;
          const t = String(it.title || it.text || "").trim().toLowerCase();
          if (t) existingTitles.add(t);
          const u = it.url || it.target_url || "";
          if (u) existingUrls.add(normalizeCanonicalUrlKey(u));
        }

        const toAppend = [];
        for (const cand of remoteItems) {
          if (toAppend.length >= 5) break;
          if (!cand) continue;
          const title = String(cand.title || "").trim();
          if (!title) continue;
          const normTitle = title.toLowerCase();
          const url = String(cand.url || cand.target_url || "").trim();
          const normUrl = url ? normalizeCanonicalUrlKey(url) : "";
          if (existingTitles.has(normTitle) || (normUrl && existingUrls.has(normUrl))) {
            continue;
          }
          existingTitles.add(normTitle);
          if (normUrl) existingUrls.add(normUrl);
          toAppend.push({
            kind: "search_suggestion",
            title,
            subtitle: cand.subtitle || "Search suggestion",
            url,
            __remoteSuggest: true
          });
        }
        if (!toAppend.length) return;

        // Append at the bottom without replacing existing rows or disturbing state.idx (selectedIndex).
        const bmKeys = buildBookmarkKeySet();
        const startIdx = state.items.length;
        for (let k = 0; k < toAppend.length; k++) {
          const item = toAppend[k];
          const idx = startIdx + k;
          state.items.push(item);
          dropdownEl.appendChild(createOmniItemRow(item, idx, bmKeys));
        }
        if (isTopBar) {
          omniItems = state.items;
        }
        if (!dropdownEl.classList.contains("open")) {
          dropdownEl.classList.add("open");
          if (isTopBar) syncOverlayState(false);
        }
      };

      const renderDropdown = (resp, typedVal) => {
        dropdownEl.replaceChildren();
        const omniPrefs = window.__sgOmniPrefs || {};
        if (omniPrefs.inline_enabled === false) {
          state.items = [];
          dropdownEl.classList.remove("open");
          if (isTopBar) syncOverlayState(false);
          return;
        }
        const rawItems = Array.isArray(resp && resp.items) ? resp.items : [];
        state.items = rawItems.filter((it) => {
          const k = String((it && it.kind) || "");
          if (k === "history" && omniPrefs.include_history === false) return false;
          if (k === "bookmark" && omniPrefs.include_bookmarks === false) return false;
          if ((k === "switch_to_tab" || k === "open_tab") && omniPrefs.include_open_tabs === false) return false;
          if (k === "instant_answer" && omniPrefs.calculator === false) return false;
          if ((k === "bang_search" || k === "bang") && omniPrefs.bangs === false) return false;
          return true;
        });
        state.idx = -1;
        if (isTopBar) {
          omniItems = state.items;
          omniIdx = -1;
        }
        if (resp && resp.inline_completion) {
          applyInlineCompletion(typedVal, resp.inline_completion);
        }
        const bmKeys = buildBookmarkKeySet();
        state.items.forEach((it, i) => {
          dropdownEl.appendChild(createOmniItemRow(it, i, bmKeys));
        });
        if (state.pendingRemote && state.pendingRemote.query === typedVal) {
          mergeRemoteSuggestions(typedVal, state.pendingRemote.items);
        }
        if (!state.items.length) {
          dropdownEl.classList.remove("open");
          if (isTopBar) syncOverlayState(false);
          return;
        }
        dropdownEl.classList.add("open");
        if (isTopBar) syncOverlayState(false);
      };

      const fetchSuggestions = async (typedVal, allowEmpty) => {
        const mySeq = ++state.seq;
        abortInFlight();
        const ctrl = (typeof AbortController === "function") ? new AbortController() : null;
        state.abort = ctrl;
        try {
          const url = "/api/omnibox/suggest?limit=10&q=" + encodeURIComponent(typedVal) + (!isTopBar && !typedVal.trim() ? "&exclude_tabs=1" : "");
          const resp = await apiJson(url, "GET", undefined, ctrl ? ctrl.signal : undefined);
          if (!resp || resp.aborted || mySeq !== state.seq) return;
          if (document.activeElement !== inputEl) return;
          if (!allowEmpty && inputEl.value !== typedVal) return;
          renderDropdown(resp, typedVal);
        } catch (err) {
          if (err && err.name === "AbortError") return;
        } finally {
          if (state.abort === ctrl) state.abort = null;
        }
      };

      const fetchRemoteSuggestions = async (typedVal) => {
        if (!shouldFetchRemoteSuggest(typedVal)) return;
        const myRemoteSeq = ++state.remoteSeq;
        if (state.remoteAbort) {
          try { state.remoteAbort.abort(); } catch (_) {}
          state.remoteAbort = null;
        }
        const ctrl = (typeof AbortController === "function") ? new AbortController() : null;
        state.remoteAbort = ctrl;
        try {
          const url = "/api/omnibox/remote_suggest?q=" + encodeURIComponent(typedVal);
          const res = await apiFetch(url, {
            method: "GET",
            signal: ctrl ? ctrl.signal : undefined
          });
          if (!res || !res.ok || myRemoteSeq !== state.remoteSeq) return;
          const data = await res.json();
          if (!data || data.disabled || myRemoteSeq !== state.remoteSeq) return;
          if (document.activeElement !== inputEl || state.lastTyped !== typedVal) return;
          const engineName = data.engine_name ? ("Search with " + data.engine_name) : "Search suggestion";
          let normalized = [];
          if (Array.isArray(data.items) && data.items.length) {
            normalized = data.items.map((it) => ({
              kind: "search_suggestion",
              title: String((it && it.title) || "").trim(),
              subtitle: (it && it.subtitle) || engineName,
              url: String((it && it.url) || "").trim()
            }));
          } else if (Array.isArray(data.suggestions) && data.suggestions.length) {
            normalized = data.suggestions.map((s) => ({
              kind: "search_suggestion",
              title: String(s || "").trim(),
              subtitle: engineName,
              url: ""
            }));
          }
          if (!normalized.length) return;
          state.pendingRemote = { query: typedVal, items: normalized };
          mergeRemoteSuggestions(typedVal, normalized);
        } catch (err) {
          if (err && err.name === "AbortError") return;
        } finally {
          if (state.remoteAbort === ctrl) state.remoteAbort = null;
        }
      };

      const scheduleRemoteSuggestions = (typedVal) => {
        abortRemoteInFlight();
        state.pendingRemote = null;
        if (!shouldFetchRemoteSuggest(typedVal)) return;
        state.remoteTimer = setTimeout(() => {
          state.remoteTimer = null;
          fetchRemoteSuggestions(typedVal);
        }, 120);
      };

      inputEl.addEventListener("compositionstart", () => { state.isComposing = true; });
      inputEl.addEventListener("compositionend", () => { state.isComposing = false; });

      inputEl.addEventListener("input", () => {
        clearTimeout(state.timer);
        state.timer = null;
        abortInFlight();
        abortRemoteInFlight();
        state.pendingRemote = null;
        const val = inputEl.value || "";
        state.lastTyped = val;
        state.activeInline = "";
        if (!val.trim()) {
          state.seq++;
          state.remoteSeq++;
          closeDropdown();
          return;
        }
        state.timer = setTimeout(() => {
          fetchSuggestions(val, false);
        }, 55);
        scheduleRemoteSuggestions(val);
      });

      inputEl.addEventListener("keydown", (e) => {
        state.lastKeyWasDelete = (
          e.key === "Backspace" ||
          e.key === "Delete" ||
          ((e.ctrlKey || e.metaKey) && (e.key.toLowerCase() === "z" || e.key.toLowerCase() === "x"))
        );

        const ddOpen = dropdownEl.classList.contains("open");
        const hasInlineSel = !!(
          state.activeInline &&
          inputEl.selectionEnd > inputEl.selectionStart &&
          inputEl.selectionEnd === inputEl.value.length
        );

        if (e.key === "ArrowRight" && hasInlineSel) {
          state.activeInline = "";
          return;
        }

        if (e.key === "Tab") {
          if (hasInlineSel) {
            e.preventDefault();
            const len = inputEl.value.length;
            try { inputEl.setSelectionRange(len, len); } catch (_) {}
            state.lastTyped = inputEl.value;
            state.activeInline = "";
            fetchSuggestions(inputEl.value, false);
            return;
          }
          if (ddOpen && state.items.length) {
            e.preventDefault();
            highlightIdx(e.shiftKey ? (state.idx <= 0 ? state.items.length - 1 : state.idx - 1) : (state.idx + 1));
            return;
          }
        }

        if (e.key === "ArrowDown") {
          if (ddOpen && state.items.length) {
            e.preventDefault();
            highlightIdx(state.idx + 1);
            return;
          }
          e.preventDefault();
          fetchSuggestions(inputEl.value || "", true);
          return;
        }

        if (e.key === "ArrowUp" && ddOpen && state.items.length) {
          e.preventDefault();
          highlightIdx(state.idx <= 0 ? state.items.length - 1 : state.idx - 1);
          return;
        }

        if (e.key === "Enter") {
          if (ddOpen && state.idx >= 0 && state.idx < state.items.length) {
            e.preventDefault();
            e.stopImmediatePropagation();
            activateOmniboxSuggestion(state.items[state.idx], { inputEl, isTopBar, closeDropdown });
            return;
          }
          const raw = (inputEl.value || "").trim();
          state.seq++;
          state.activeInline = "";
          closeDropdown();
          if (/^(browser|chrome):\/\//i.test(raw)) {
            e.preventDefault();
            e.stopImmediatePropagation();
            openInternalPage(raw);
          }
        } else if (e.key === "Escape") {
          clearTimeout(state.timer);
          state.timer = null;
          abortInFlight();
          abortRemoteInFlight();
          state.seq++;
          state.remoteSeq++;
          if (ddOpen || hasInlineSel || state.idx >= 0) {
            e.preventDefault();
            if (typeof e.stopImmediatePropagation === "function") e.stopImmediatePropagation();
            if (typeof e.stopPropagation === "function") e.stopPropagation();
            if (state.idx >= 0 || hasInlineSel) {
              inputEl.value = state.lastTyped;
              const len = inputEl.value.length;
              try { inputEl.setSelectionRange(len, len); } catch (_) {}
            }
            state.activeInline = "";
            closeDropdown();
            return;
          }
        }
      }, true);

      inputEl.addEventListener("blur", () => {
        setTimeout(() => {
          if (document.activeElement !== inputEl && dropdownEl.classList.contains("open")) {
            closeDropdown();
          }
        }, 160);
      });

      if (typeof window !== "undefined") {
        window.__sgOmniboxClosers = window.__sgOmniboxClosers || [];
        window.__sgOmniboxClosers.push(closeDropdown);
        window.__sgCloseOmniboxDropdowns = (silent) => {
          let closed = false;
          const list = window.__sgOmniboxClosers || [];
          for (let i = 0; i < list.length; i++) {
            try {
              if (list[i](!!silent)) closed = true;
            } catch (_) {}
          }
          return closed;
        };
      }

      return { closeDropdown };
    }

    attachAutocompleteInput({
      inputEl: byId("omnibar-input"),
      dropdownEl: byId("omnibox-dropdown"),
      isTopBar: true
    });
    attachAutocompleteInput({
      inputEl: byId("ntp-search-input"),
      dropdownEl: byId("ntp-omnibox-dropdown"),
      isTopBar: false
    });

    // --- 2. COMMAND PALETTE (Ctrl+K / F2) ---
    function applyModalListSelection(entries, idx, scroll) {
      for (let i = 0; i < entries.length; i++) {
        const row = entries[i].row;
        const isAct = i === idx;
        row.classList.toggle("active", isAct);
        row.setAttribute("aria-selected", isAct ? "true" : "false");
        if (isAct && scroll && typeof row.scrollIntoView === "function") {
          row.scrollIntoView({ block: "nearest" });
        }
      }
    }

    function handleModalListKeydown(e, getEntries, getIdx, setIdx) {
      const entries = getEntries();
      if (!entries.length) {
        if (e.key === "Enter") e.preventDefault();
        return;
      }
      if (e.key === "ArrowDown") {
        e.preventDefault();
        const cur = getIdx();
        const next = cur < 0 ? 0 : (cur + 1) % entries.length;
        setIdx(next);
        applyModalListSelection(entries, next, true);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        const cur = getIdx();
        const next = cur <= 0 ? (entries.length - 1) : (cur - 1);
        setIdx(next);
        applyModalListSelection(entries, next, true);
      } else if (e.key === "Enter") {
        e.preventDefault();
        const cur = getIdx();
        const target = entries[cur >= 0 && cur < entries.length ? cur : 0];
        if (target && typeof target.activate === "function") target.activate();
      }
    }

    async function queryPalette(q) {
      const list = byId("command-palette-list");
      if (!list) return;
      const mySeq = ++paletteSeq;
      if (paletteAbort) {
        try { paletteAbort.abort(); } catch (_) {}
      }
      const ctrl = (typeof AbortController === "function") ? new AbortController() : null;
      paletteAbort = ctrl;
      try {
        const resp = await apiJson(
          "/api/palette/query?limit=25&q=" + encodeURIComponent(q || ""),
          "GET",
          undefined,
          ctrl ? ctrl.signal : undefined
        );
        if (!resp || resp.aborted || mySeq !== paletteSeq) return;
        const frag = document.createDocumentFragment();
        const nextEntries = [];
        (resp.commands || []).forEach((cmd, idx) => {
          const row = mk("div", "omni-item");
          row.setAttribute("role", "option");
          const main = mk("div", "omni-item-main");
          main.appendChild(mk("div", "omni-item-title", currentLang === "fr" ? cmd.label_fr : cmd.label_en));
          main.appendChild(mk("div", "omni-item-sub", cmd.id));
          row.appendChild(main);
          if (cmd.shortcut) row.appendChild(mk("span", "v3-kbd", cmd.shortcut));
          const activate = () => {
            closeAllV3Popups();
            executePaletteCommand(cmd.id);
          };
          row.addEventListener("click", activate);
          row.addEventListener("mouseenter", () => {
            palSelIdx = idx;
            applyModalListSelection(palEntries, palSelIdx, false);
          });
          nextEntries.push({ row, cmd, activate });
          frag.appendChild(row);
        });
        palEntries = nextEntries;
        palSelIdx = palEntries.length > 0 ? 0 : -1;
        applyModalListSelection(palEntries, palSelIdx, false);
        if (palEntries.length === 0) {
          frag.appendChild(mk("div", "omni-item-sub", L("No matching commands", "Aucune commande correspondante")));
        }
        list.replaceChildren(frag);
      } catch (err) {
        if (err && err.name === "AbortError") return;
      } finally {
        if (paletteAbort === ctrl) paletteAbort = null;
      }
    }

    function executePaletteCommand(cmdId) {
      const id = String(cmdId || "");
      const activeTab = typeof getActiveTab === "function" ? getActiveTab() : null;
      const openSidebarTab = (kind) => {
        sbTab = kind;
        if (!sbOpen) toggleSidebar();
        else renderSidebarPanel(kind);
      };
      switch (id) {
        // --- Navigation ---
        case "nav.back":
          handleBrowserShortcut("web_back", 0);
          break;
        case "nav.forward":
          handleBrowserShortcut("web_forward", 0);
          break;
        case "nav.reload":
          handleBrowserShortcut("reload_tab", 0);
          break;
        case "nav.hard_reload":
          handleBrowserShortcut("hard_reload_tab", 0);
          break;
        case "nav.stop":
          sendNativeIpc({ cmd: "stop_load" });
          break;
        case "nav.home":
          openHomeInActiveTab();
          break;
        case "nav.focus_omnibox":
          handleBrowserShortcut("focus_omnibar", 0);
          break;
        case "nav.copy_url": {
          const url = (activeTab && activeTab.url) || "";
          if (!url) {
            showToast(L("No active page URL to copy", "Aucune URL active à copier"));
          } else {
            if (hasNativeIpc()) sendNativeIpc({ cmd: "copy_text", text: url });
            else if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(url).catch(() => {});
            showToast(L("URL copied to clipboard", "URL copiée dans le presse-papiers"));
          }
          break;
        }
        case "nav.open_file":
          handleBrowserShortcut("focus_omnibar", 0);
          break;
        case "nav.save_page":
          sendNativeIpc({ cmd: "save_page" });
          break;

        // --- Tabs ---
        case "tab.new":
        case "tabs.new":
          handleBrowserShortcut("new_tab", 0);
          break;
        case "tab.close":
        case "tabs.close":
          handleBrowserShortcut("close_active_tab", 0);
          break;
        case "tab.reopen_closed":
        case "tabs.reopen_closed":
          handleBrowserShortcut("reopen_closed_tab", 0);
          break;
        case "tab.duplicate":
          executeTabContextAction("duplicate_tab", activeTabId, null, null);
          break;
        case "tab.pin_toggle":
          if (activeTab) {
            togglePinTab(activeTab.id);
          }
          break;
        case "tab.mute_toggle":
          handleBrowserShortcut("toggle_mute_tab", 0);
          break;
        case "tab.next":
          handleBrowserShortcut("next_tab", 0);
          break;
        case "tab.prev":
        case "tab.mru_next":
          handleBrowserShortcut("prev_tab", 0);
          break;
        case "tab.move_left":
        case "move_tab_left":
          handleBrowserShortcut("move_tab_left", 0);
          break;
        case "tab.move_right":
        case "move_tab_right":
          handleBrowserShortcut("move_tab_right", 0);
          break;
        case "tab.close_others":
          executeTabContextAction("close_other_tabs", activeTabId, null, null);
          break;
        case "tab.close_right":
          executeTabContextAction("close_tabs_right", activeTabId, null, null);
          break;
        case "tab.hibernate":
          executeTabContextAction("unload_inactive", activeTabId, null, null);
          break;
        case "tab.group_new":
          executeTabContextAction("add_to_new_group", activeTabId, null, null);
          break;
        case "tab.group_toggle_collapse":
          if (activeTab && activeTab.groupId) {
            executeTabContextAction("toggle_group_collapse", activeTabId, activeTab.groupId, null);
          } else {
            showToast(L("Active tab is not in a group", "L'onglet actif n'est pas dans un groupe"));
          }
          break;
        case "tab.search":
        case "tabs.search":
          openTabSearch();
          break;
        case "tab.jump_last":
          handleBrowserShortcut("jump_tab", 9);
          break;
        case "tab.toggle_vertical":
        case "tabs.toggle_vertical":
          toggleVerticalTabs();
          break;

        // --- Split View ---
        case "split.vertical":
        case "split.horizontal":
        case "split.grid":
        case "tabs.split_toggle":
        case "toggle_split_view":
          toggleSplitView();
          break;
        case "split.swap":
          if (splitActive) {
            const tmp = splitLeftTabId;
            splitLeftTabId = splitRightTabId || splitLeftTabId;
            splitRightTabId = tmp === splitLeftTabId ? null : tmp;
            applySplitLayoutNow();
          } else {
            toggleSplitView();
          }
          break;
        case "split.close":
          if (splitActive) toggleSplitView();
          break;

        // --- Workspaces ---
        case "workspace.next":
          cycleWorkspace(1);
          break;
        case "workspace.prev":
          cycleWorkspace(-1);
          break;
        case "workspace.new":
          createWorkspaceInteractive();
          break;
        case "workspace.picker":
        case "workspace.move_tab":
          openSheet("profiles");
          break;

        // --- Sidebar ---
        case "sidebar.toggle":
        case "sidebar.web_panel":
        case "view.toggle_sidebar":
          toggleSidebar();
          break;
        case "sidebar.bookmarks":
          openSidebarTab("bookmarks");
          break;
        case "sidebar.history":
          openSidebarTab("history");
          break;
        case "sidebar.downloads":
        case "downloads.open":
        case "open_downloads":
          openPopover("downloads");
          break;
        case "sidebar.notes":
          openSidebarTab("notes");
          break;
        case "sidebar.reading_list":
          openSidebarTab("reading");
          break;

        // --- Zoom ---
        case "zoom.in":
          sendNativeIpc({ cmd: "web_zoom", action: "zoom_in" });
          break;
        case "zoom.out":
          sendNativeIpc({ cmd: "web_zoom", action: "zoom_out" });
          break;
        case "zoom.reset":
          sendNativeIpc({ cmd: "web_zoom", action: "zoom_reset" });
          break;

        // --- Reader / Translate / TTS ---
        case "reader.toggle":
        case "view.reader_mode":
          openReaderPreview();
          break;
        case "translate.page":
        case "translate.selection":
          if (typeof window.__sgOpenFloatingPopover === "function") {
            window.__sgOpenFloatingPopover(
              byId("btn-main-menu"),
              "translate_page",
              360,
              300,
              { url: (activeTab && activeTab.url) || "", text: "" },
              { forceReopen: true }
            );
          } else {
            openSheet("ecosystem");
          }
          break;
        case "tts.read_aloud":
          apiJson("/api/media/tts/control", "POST", { action: "play" }).catch(() => {});
          openPopover("media");
          break;
        case "tts.stop":
          apiJson("/api/media/tts/control", "POST", { action: "stop" }).catch(() => {});
          showToast(L("Read Aloud stopped", "Lecture vocale arrêtée"));
          break;

        // --- Capture & Print ---
        case "capture.visible":
        case "capture.full_page":
        case "capture.region":
        case "capture.open_editor":
          openSheet("ecosystem");
          break;
        case "page.print":
          sendNativeIpc({ cmd: "print_page" });
          break;
        case "page.export_pdf":
          sendNativeIpc({ cmd: "export_page_pdf" });
          break;
        case "page.find":
        case "page.find_in_page":
          openFindBar();
          break;

        // --- DevTools ---
        case "devtools.toggle":
        case "devtools.elements":
        case "devtools.console":
        case "devtools.network":
          sendNativeIpc({ cmd: "dev_tools_action", action: "toggle", dock_width_px: 0 });
          break;
        case "page.view_source":
          sendNativeIpc({ cmd: "view_source" });
          break;

        // --- Profiles & Window ---
        case "profile.switch":
        case "profile.new_guest":
          openSheet("profiles");
          break;
        case "window.new":
          handleBrowserShortcut("new_window", 0);
          break;
        case "window.new_private":
        case "open_private_window":
          if (hasNativeIpc()) sendNativeIpc({ cmd: "open_private_window" });
          else togglePrivateMode();
          break;
        case "window.toggle_private":
        case "privacy.toggle_private":
          togglePrivateMode();
          break;
        case "window.fullscreen":
        case "window.zen_mode":
          handleBrowserShortcut("toggle_fullscreen", 0);
          break;
        case "window.pip":
          openPopover("media");
          break;
        case "toggle_power_saver":
        case "perf.power_saver":
          handleBrowserShortcut("toggle_power_saver", 0);
          break;

        // --- Vault ---
        case "vault.open":
        case "vault.autofill":
        case "vault.generate_password":
          openSheet("vault");
          break;
        case "vault.lock":
          if (typeof lockVaultUI === "function") lockVaultUI(false);
          else openSheet("vault");
          break;

        // --- Shield ---
        case "shield.toggle_site":
        case "shield.element_zapper": {
          const btn = byId("btn-addr-adblock");
          if (btn) btn.click();
          else openSheet("mullvad");
          break;
        }
        case "shield.clear_browsing_data":
          if (typeof openClearDataModal === "function") openClearDataModal();
          else clearBrowsingDataUI(false);
          break;
        case "shield.toggle_dark_reader":
          openSheet("appearance");
          break;

        // --- Mullvad VPN ---
        case "mullvad.toggle":
        case "mullvad.quick_hop": {
          const btn = byId("btn-v3-vpn-shield");
          if (btn) btn.click();
          else openSheet("mullvad");
          break;
        }
        case "mullvad.toggle_killswitch":
          if (typeof toggleKillSwitch === "function") toggleKillSwitch();
          else openSheet("mullvad");
          break;

        // --- Sync & Themes ---
        case "sync.now":
        case "sync.settings":
          openSheet("sync");
          break;
        case "theme.cycle":
          if (Array.isArray(COSMIC_THEMES) && COSMIC_THEMES.length > 0 && typeof selectCosmicTheme === "function") {
            const curIdx = COSMIC_THEMES.findIndex(t => t.id === activeThemeId);
            const nextTheme = COSMIC_THEMES[(curIdx + 1) % COSMIC_THEMES.length];
            if (nextTheme) selectCosmicTheme(nextTheme.id, false);
          } else {
            openSheet("appearance");
          }
          break;
        case "theme.open_customizer":
          openSheet("appearance");
          break;

        // --- Flags, Internal Pages & Task Manager ---
        case "ui.command_palette":
          openPalette();
          break;
        case "ui.shortcuts_help":
          openSheet("internals");
          break;
        case "internal.settings":
        case "app.settings":
          openSheet("general");
          break;
        case "internal.flags":
        case "app.flags":
          openInternalPage("flags");
          break;
        case "internal.urls":
          openInternalPage("urls");
          break;
        case "internal.extensions":
          openSheet("extensions");
          break;
        case "internal.userscripts":
        case "internal.apps":
          openSheet("ecosystem");
          break;
        case "internal.process_manager":
        case "app.task_manager":
          openInternalPage("process-manager");
          break;
        case "internal.performance":
          openSheet("performance");
          break;
        case "media.equalizer":
          openPopover("media");
          break;
        default:
          showToast(L("Unknown command: ", "Commande inconnue : ") + id);
          break;
      }
    }

    function openPalette() {
      clearTimeout(paletteDebounceTimer);
      paletteDebounceTimer = 0;
      palEntries = [];
      palSelIdx = -1;
      if (!openSearchableModal("command-palette-modal", "command-palette-input")) return;
      queryPalette("");
    }

    // --- 3. TAB SEARCH (Ctrl+Shift+A) ---
    function renderTabSearch(q) {
      const list = byId("tab-search-list");
      if (!list) return;
      const frag = document.createDocumentFragment();
      const nextEntries = [];
      const needle = String(q || "").trim().toLowerCase();
      tabs.forEach((t) => {
        const hay = ((t.title || "") + " " + (t.url || "")).toLowerCase();
        if (needle && !hay.includes(needle)) return;
        const row = mk("div", "omni-item");
        row.setAttribute("role", "option");
        const main = mk("div", "omni-item-main");
        main.appendChild(mk("div", "omni-item-title", t.title || L("New Tab", "Nouvel onglet")));
        main.appendChild(mk("div", "omni-item-sub", t.url || "singularity://newtab"));
        row.appendChild(main);
        row.appendChild(mk("span", "omni-badge", t.id === activeTabId ? L("Active", "Actif") : L("Tab", "Onglet")));
        const idx = nextEntries.length;
        const activate = () => {
          closeAllV3Popups();
          activateTab(t.id);
        };
        row.addEventListener("click", activate);
        row.addEventListener("mouseenter", () => {
          tabSearchSelIdx = idx;
          applyModalListSelection(tabSearchEntries, tabSearchSelIdx, false);
        });
        nextEntries.push({ row, kind: "open", tabId: t.id, activate });
        frag.appendChild(row);
      });
      const closedMatches = [];
      if (Array.isArray(closedTabsStack) && closedTabsStack.length > 0) {
        for (let recentIdx = 0; recentIdx < closedTabsStack.length; recentIdx++) {
          const item = closedTabsStack[closedTabsStack.length - 1 - recentIdx];
          if (!item) continue;
          const hay = ((item.title || "") + " " + (item.url || "")).toLowerCase();
          if (needle && !hay.includes(needle)) continue;
          closedMatches.push({ item, recentIdx });
        }
      }
      if (closedMatches.length > 0) {
        frag.appendChild(mk("div", "v3-modal-section-hdr", L("Recently closed", "Récemment fermés")));
        closedMatches.forEach(({ item, recentIdx }) => {
          const row = mk("div", "omni-item");
          row.setAttribute("role", "option");
          const main = mk("div", "omni-item-main");
          main.appendChild(mk("div", "omni-item-title", item.title || item.url || L("Closed Tab", "Onglet fermé")));
          main.appendChild(mk("div", "omni-item-sub", item.url || ""));
          row.appendChild(main);
          row.appendChild(mk("span", "omni-badge", L("Closed", "Fermé")));
          const idx = nextEntries.length;
          const activate = () => {
            closeAllV3Popups();
            reopenLastClosedTab(recentIdx);
          };
          row.addEventListener("click", activate);
          row.addEventListener("mouseenter", () => {
            tabSearchSelIdx = idx;
            applyModalListSelection(tabSearchEntries, tabSearchSelIdx, false);
          });
          nextEntries.push({ row, kind: "closed", recentIdx, activate });
          frag.appendChild(row);
        });
      }
      tabSearchEntries = nextEntries;
      tabSearchSelIdx = tabSearchEntries.length > 0 ? 0 : -1;
      applyModalListSelection(tabSearchEntries, tabSearchSelIdx, false);
      if (tabSearchEntries.length === 0) {
        frag.appendChild(mk("div", "omni-item-sub", L("No matching tabs", "Aucun onglet correspondant")));
      }
      list.replaceChildren(frag);
    }

    function openTabSearch() {
      tabSearchEntries = [];
      tabSearchSelIdx = -1;
      if (!openSearchableModal("tab-search-modal", "tab-search-input")) return;
      renderTabSearch("");
    }

    function openSearchableModal(modalId, inputId) {
      const m = byId(modalId);
      const inp = byId(inputId);
      if (!m || !inp) return false;
      closeAllV3Popups(true);
      m.classList.add("open");
      syncOverlayState(false);
      inp.value = "";
      inp.focus();
      return true;
    }

    // --- 4. VERTICAL TABS & SPLIT VIEW ---
    let verticalRailDelegated = false;
    function ensureVerticalRailShell(rail) {
      if (!verticalRailDelegated) {
        verticalRailDelegated = true;
        rail.addEventListener("click", (ev) => {
          const target = ev.target;
          if (!target || !target.closest) return;
          if (target.closest(".v3-vtab-add")) {
            createNewTab();
            return;
          }
          const clsBtn = target.closest(".v3-vtab-close");
          if (clsBtn) {
            ev.stopPropagation();
            const row = clsBtn.closest(".v3-vtab-row[data-tab-id]");
            if (row) closeTab(Number(row.dataset.tabId));
            return;
          }
          const row = target.closest(".v3-vtab-row[data-tab-id]");
          if (row) {
            activateTab(Number(row.dataset.tabId));
          }
        });
      }
      let hdr = rail.querySelector(":scope > .v3-vtab-hdr");
      let countSpan = hdr ? hdr.querySelector(".v3-vtab-count") : null;
      if (!hdr) {
        hdr = mk("div", "v3-vtab-hdr", "");
        hdr.style.cssText = "display:flex;justify-content:space-between;align-items:center;padding:4px 6px 8px;border-bottom:1px solid rgba(255,255,255,0.1);margin-bottom:4px;font-size:11.5px;font-weight:600;color:var(--text-secondary);";
        countSpan = mk("span", "v3-vtab-count", "");
        const addBtn = mk("button", "v3-chip-btn v3-vtab-add", "+");
        addBtn.type = "button";
        hdr.appendChild(countSpan);
        hdr.appendChild(addBtn);
        rail.prepend(hdr);
      }
      return { hdr, countSpan };
    }

    function updateSingleVerticalTab(t) {
      if (!verticalMode || !t) return;
      const rail = byId("v3-vertical-rail");
      if (!rail) return;
      const row = rail.querySelector(`.v3-vtab-row[data-tab-id="${t.id}"]`);
      if (!row) return;
      row.classList.toggle("active", t.id === activeTabId);
      const ttl = row.querySelector(".omni-item-title");
      const nextTitle = t.title || L("New Tab", "Nouvel onglet");
      if (ttl && ttl.textContent !== nextTitle) ttl.textContent = nextTitle;
    }

    function renderVerticalRail() {
      const rail = byId("v3-vertical-rail");
      if (!rail) return;
      const { hdr, countSpan } = ensureVerticalRailShell(rail);
      const nextHdrText = L("Tabs", "Onglets") + " (" + tabs.length + ")";
      if (countSpan && countSpan.textContent !== nextHdrText) {
        countSpan.textContent = nextHdrText;
      }

      const existingRows = new Map();
      for (let i = 0; i < rail.children.length; i++) {
        const ch = rail.children[i];
        if (ch.dataset && ch.dataset.tabId) existingRows.set(Number(ch.dataset.tabId), ch);
      }

      const desiredRows = new Array(tabs.length);
      for (let i = 0; i < tabs.length; i++) {
        const t = tabs[i];
        let row = existingRows.get(t.id);
        const nextTitle = t.title || L("New Tab", "Nouvel onglet");
        if (!row) {
          row = mk("div", "v3-vtab-row" + (t.id === activeTabId ? " active" : ""));
          row.dataset.tabId = String(t.id);
          const ttl = mk("span", "omni-item-title", nextTitle);
          ttl.style.flex = "1";
          ttl.style.minWidth = "0";
          row.appendChild(ttl);
          const cls = mk("button", "v3-vtab-close", "✕");
          cls.type = "button";
          cls.title = L("Close tab", "Fermer l'onglet");
          row.appendChild(cls);
        } else {
          row.classList.toggle("active", t.id === activeTabId);
          const ttl = row.querySelector(".omni-item-title");
          if (ttl && ttl.textContent !== nextTitle) ttl.textContent = nextTitle;
        }
        desiredRows[i] = row;
      }

      const desiredSet = new Set(desiredRows);
      for (let i = rail.children.length - 1; i >= 0; i--) {
        const ch = rail.children[i];
        if (ch !== hdr && !desiredSet.has(ch)) ch.remove();
      }
      for (let i = 0; i < desiredRows.length; i++) {
        const row = desiredRows[i];
        const targetPos = i + 1; // index 0 is hdr
        if (rail.children[targetPos] !== row) {
          rail.insertBefore(row, rail.children[targetPos] || null);
        }
      }
    }

    function toggleVerticalTabs() {
      verticalMode = !verticalMode;
      document.body.classList.toggle("vertical-tabs", verticalMode);
      byId("btn-v3-vertical-tabs")?.classList.toggle("active-gold", verticalMode);
      if (verticalMode) renderVerticalRail();
      syncChromeInsets();
      if (typeof syncAppearanceLiveToggles === "function") syncAppearanceLiveToggles();
      showToast(verticalMode ? L("Vertical Tabs enabled", "Onglets verticaux activés") : L("Horizontal Tabs restored", "Onglets horizontaux restaurés"));
    }

    let splitLeftTabId = null;
    let splitRightTabId = null;
    let splitActiveSide = "left";

    function renderSplitRightPicker() {
      const picker = byId("v3-split-right-picker");
      if (!picker) return;
      const rightTab = tabs.find(t => t.id === splitRightTabId) || null;
      const showPicker = !!(splitActive && (!rightTab || !rightTab.url || isInternalUiUrl(rightTab.url)));
      picker.classList.toggle("open", showPicker);
      if (!showPicker) return;

      const tabsBox = byId("split-picker-tabs");
      if (tabsBox) {
        tabsBox.replaceChildren();
        const others = tabs.filter(t => t.id !== splitLeftTabId && t.url && !isInternalUiUrl(t.url));
        if (!others.length) {
          tabsBox.appendChild(mk("div", "sg-pop-sub", L("No other web tabs open — enter a URL above or pick a site below.", "Aucun autre onglet web ouvert — saisissez une URL ci-dessus ou choisissez un site.")));
        } else {
          others.slice(0, 8).forEach(t => {
            const btn = mk("button", "split-picker-row");
            btn.type = "button";
            btn.appendChild(createBookmarkIconNode(t.url));
            const sp = mk("span", "sg-pop-item-label", t.title || t.url);
            btn.appendChild(sp);
            btn.addEventListener("click", () => {
              splitRightTabId = t.id;
              splitActiveSide = "right";
              applySplitLayoutNow();
            });
            tabsBox.appendChild(btn);
          });
        }
      }

      const quickBox = byId("split-picker-quick");
      if (quickBox) {
        quickBox.replaceChildren();
        const defaults = [
          { title: "YouTube", url: "https://www.youtube.com" },
          { title: "GitHub", url: "https://github.com" },
          { title: "Wikipedia", url: "https://www.wikipedia.org" },
          { title: "Ecosia", url: "https://www.ecosia.org" }
        ];
        const items = (currentBookmarks || []).slice(0, 6).concat(defaults);
        const seen = new Set();
        items.forEach(item => {
          if (!item || !item.url || seen.has(item.url)) return;
          seen.add(item.url);
          const chip = mk("button", "v3-chip-btn", item.title || item.url);
          chip.type = "button";
          chip.addEventListener("click", () => openUrlInSplitRight(item.url, item.title));
          quickBox.appendChild(chip);
        });
      }
    }

    async function openUrlInSplitRight(rawInput, titleHint) {
      let url = String(rawInput || "").trim();
      if (!url) return;
      if (!/^https?:\/\//i.test(url)) {
        if (url.includes(".") && !url.includes(" ")) url = "https://" + url;
        else url = searchUrlForEngine(url, document.getElementById("search-engine")?.value || "ecosia");
      }
      const verdict = await checkNavigationAllowed(url);
      if (!verdict.allowed) {
        showBlockedNavigationState(url, verdict.reason);
        return;
      }
      url = verdict.url || url;
      let rightTab = tabs.find(t => t.id === splitRightTabId && t.id !== splitLeftTabId) || null;
      if (!rightTab) {
        const id = nextTabId++;
        rightTab = {
          id,
          title: titleHint || deriveTitleFromUrl(url),
          url,
          mediaTimeSec: 0,
          scrollY: 0,
          groupId: null,
          faviconUrl: "",
          lastActiveAt: Date.now(),
          unloaded: false,
          isPrivate: !!privateMode,
          drmEngine: false,
          drmService: null
        };
        tabs.push(rightTab);
        splitRightTabId = id;
      } else {
        releaseLocalImageForTab(rightTab);
        rightTab.url = url;
        rightTab.title = titleHint || deriveTitleFromUrl(url);
        rightTab.mediaTimeSec = 0;
        rightTab.scrollY = 0;
        rightTab.faviconUrl = "";
        rightTab.drmEngine = false;
        rightTab.drmService = null;
        rightTab.lastActiveAt = Date.now();
        rightTab.unloaded = false;
      }
      splitActiveSide = "right";
      activeTabId = rightTab.id;
      renderTabs(true);
      applySplitLayoutNow();
      persistOpenTabsIfEnabled(false);
    }

    function syncSplitBarTabs() {
      if (!splitActive) return;
      const leftSel = byId("split-left-select");
      const rightSel = byId("split-right-select");
      const leftCtrl = byId("split-left-ctrl");
      const rightCtrl = byId("split-right-ctrl");
      if (leftCtrl) leftCtrl.classList.toggle("active-side", splitActiveSide === "left");
      if (rightCtrl) rightCtrl.classList.toggle("active-side", splitActiveSide === "right");
      if (!leftSel || !rightSel) return;

      const fillSel = (sel, selectedId, allowEmpty) => {
        sel.replaceChildren();
        if (allowEmpty) {
          const opt0 = document.createElement("option");
          opt0.value = "";
          opt0.textContent = L("— Choose a tab or site —", "— Choisir un onglet ou un site —");
          sel.appendChild(opt0);
        }
        tabs.forEach(t => {
          const opt = document.createElement("option");
          opt.value = String(t.id);
          opt.textContent = (t.title || deriveTitleFromUrl(t.url) || L("New Tab", "Nouvel onglet")).slice(0, 44);
          if (t.id === selectedId) opt.selected = true;
          sel.appendChild(opt);
        });
        sel.value = selectedId ? String(selectedId) : "";
        if (window.__sgRefreshSelect) window.__sgRefreshSelect(sel);
      };
      fillSel(leftSel, splitLeftTabId, false);
      fillSel(rightSel, splitRightTabId, true);
    }

    function applySplitLayoutNow() {
      document.body.classList.toggle("split-view-active", splitActive);
      byId("btn-v3-split-view")?.classList.toggle("active-gold", splitActive);
      syncChromeInsets();
      if (!splitActive) {
        const picker = byId("v3-split-right-picker");
        if (picker) picker.classList.remove("open");
        sendNativeIpc({ cmd: "set_split_layout", tab_ids: [], pane_urls: [], orientation: "horizontal", ratio: 0.5 });
        return;
      }
      const leftTab = tabs.find(t => t.id === splitLeftTabId) || getActiveTab();
      if (leftTab) splitLeftTabId = leftTab.id;
      const rightTab = tabs.find(t => t.id === splitRightTabId && t.id !== splitLeftTabId) || null;
      if (!rightTab) splitRightTabId = null;

      const ids = [];
      const urls = [];
      if (leftTab) {
        ids.push(leftTab.id);
        urls.push(leftTab.url && isWebHttpUrl(leftTab.url) ? leftTab.url : "");
      }
      if (rightTab && rightTab.url && isWebHttpUrl(rightTab.url)) {
        ids.push(rightTab.id);
        urls.push(rightTab.url);
      } else {
        ids.push(0);
        urls.push("");
      }

      sendNativeIpc({
        cmd: "set_split_layout",
        tab_ids: ids,
        pane_urls: urls,
        orientation: "horizontal",
        ratio: 0.5
      });
      syncSplitBarTabs();
      renderSplitRightPicker();
    }

    function toggleSplitView() {
      splitActive = !splitActive;
      if (splitActive) {
        splitLeftTabId = activeTabId;
        const second = tabs.find((t) => t.id !== activeTabId && t.url && isWebHttpUrl(t.url)) || null;
        splitRightTabId = second ? second.id : null;
        splitActiveSide = second ? "left" : "right";
        applySplitLayoutNow();
        showToast(L("Split View active (50/50)", "Vue séparée active (50/50)"));
      } else {
        splitLeftTabId = null;
        splitRightTabId = null;
        applySplitLayoutNow();
        showToast(L("Split View closed", "Vue séparée fermée"));
      }
    }

    function onTabClosedInSplit(closedId) {
      if (!splitActive) return;
      if (closedId === splitLeftTabId) {
        const nextLeft = tabs.find(t => t.id !== splitRightTabId) || tabs[0] || null;
        splitLeftTabId = nextLeft ? nextLeft.id : null;
      }
      if (closedId === splitRightTabId) {
        splitRightTabId = null;
      }
      applySplitLayoutNow();
    }

    byId("split-left-ctrl")?.addEventListener("click", () => {
      splitActiveSide = "left";
      if (splitLeftTabId) activeTabId = splitLeftTabId;
      syncSplitBarTabs();
      const t = getActiveTab();
      const omni = byId("omnibar-input");
      if (omni && t) omni.value = t.url || "";
    });
    byId("split-right-ctrl")?.addEventListener("click", () => {
      splitActiveSide = "right";
      if (splitRightTabId) activeTabId = splitRightTabId;
      syncSplitBarTabs();
      const t = tabs.find(x => x.id === splitRightTabId);
      const omni = byId("omnibar-input");
      if (omni) omni.value = (t && t.url) || "";
    });
    byId("split-left-select")?.addEventListener("change", (e) => {
      const id = Number(e.currentTarget.value);
      if (id > 0) {
        splitLeftTabId = id;
        if (splitRightTabId === id) splitRightTabId = null;
        splitActiveSide = "left";
        activeTabId = id;
        applySplitLayoutNow();
      }
    });
    byId("split-right-select")?.addEventListener("change", (e) => {
      const id = Number(e.currentTarget.value);
      splitRightTabId = id > 0 && id !== splitLeftTabId ? id : null;
      splitActiveSide = "right";
      if (splitRightTabId) activeTabId = splitRightTabId;
      applySplitLayoutNow();
    });
    byId("btn-split-new-right")?.addEventListener("click", () => {
      splitRightTabId = null;
      splitActiveSide = "right";
      applySplitLayoutNow();
      byId("split-picker-url")?.focus();
    });
    byId("btn-split-swap")?.addEventListener("click", () => {
      const tmp = splitLeftTabId;
      splitLeftTabId = splitRightTabId || splitLeftTabId;
      splitRightTabId = tmp === splitLeftTabId ? null : tmp;
      applySplitLayoutNow();
    });
    byId("btn-split-close")?.addEventListener("click", () => {
      if (splitActive) toggleSplitView();
    });
    byId("btn-split-picker-go")?.addEventListener("click", () => {
      const inp = byId("split-picker-url");
      if (inp && inp.value.trim()) {
        openUrlInSplitRight(inp.value.trim());
        inp.value = "";
      }
    });
    byId("split-picker-url")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        byId("btn-split-picker-go")?.click();
      }
    });

    // --- 5. DOCKABLE SIDEBAR (6 NATIVE PANELS) ---
    let sbRenderSeq = 0;
    const sbExpandedBookmarkFolders = new Set();
    const sbExpandedCollections = new Set();

    function openSidebarUrl(url, title, inNewTab) {
      if (!url) return;
      if (inNewTab && typeof createNewTab === "function") {
        createNewTab(url, title || "");
      } else if (typeof navigateInput === "function") {
        navigateInput(url);
      } else if (typeof createNewTab === "function") {
        createNewTab(url, title || "");
      }
    }

    function formatSidebarBytes(bytes) {
      const b = Number(bytes || 0);
      if (!Number.isFinite(b) || b <= 0) return "0 B";
      if (b < 1024) return Math.round(b) + " B";
      if (b < 1048576) return (b / 1024).toFixed(1) + " KB";
      if (b < 1073741824) return (b / 1048576).toFixed(1) + " MB";
      return (b / 1073741824).toFixed(2) + " GB";
    }

    function formatSidebarDownloadEta(totalBytes, receivedBytes, speedBps) {
      const total = Number(totalBytes || 0), recv = Number(receivedBytes || 0), speed = Number(speedBps || 0);
      if (!Number.isFinite(total) || !Number.isFinite(recv) || !Number.isFinite(speed) || total <= recv || speed <= 0) return "";
      const secs = Math.max(1, Math.ceil((total - recv) / speed));
      if (secs < 60) return "~" + secs + "s";
      const mins = Math.floor(secs / 60);
      if (mins < 60) return "~" + mins + "m " + String(secs % 60).padStart(2, "0") + "s";
      return "~" + Math.floor(mins / 60) + "h " + String(mins % 60).padStart(2, "0") + "m";
    }

    function localizeSidebarDownloadState(stStr, missing) {
      if (missing) return L("Deleted", "Supprimé");
      const m = { completed: L("Completed", "Terminé"), paused: L("Paused", "En pause"), canceled: L("Canceled", "Annulé"), cancelled: L("Canceled", "Annulé"), failed: L("Failed", "Échec"), queued: L("Queued", "En attente") };
      return m[stStr] || L("Downloading", "Téléchargement");
    }

    function formatSidebarDownloadSub(total, recv, speedBps, stStr, isComplete, isActive, missing) {
      const parts = [];
      if (total > 0) parts.push(isComplete ? formatSidebarBytes(total) : (formatSidebarBytes(recv) + " / " + formatSidebarBytes(total)));
      else if (recv > 0) parts.push(formatSidebarBytes(recv));
      if (isActive && speedBps > 0) parts.push(formatSidebarBytes(speedBps) + "/s");
      const etaTxt = (isActive && total > recv && speedBps > 0) ? formatSidebarDownloadEta(total, recv, speedBps) : "";
      if (etaTxt) parts.push(etaTxt);
      parts.push(localizeSidebarDownloadState(stStr, missing));
      return parts.join(" · ");
    }

    function computeSidebarDownloadPct(d, total, recv) {
      return (typeof d.percent === "number" && d.percent >= 0)
        ? Math.min(100, Math.max(0, Math.round(d.percent)))
        : (total > 0 ? Math.min(100, Math.round((recv / total) * 100)) : 0);
    }

    async function renderSidebarPanel(kind) {
      const mySeq = ++sbRenderSeq;
      sbTab = kind || sbTab;
      document.querySelectorAll(".v3-sb-tab[data-sb]").forEach((b) => b.classList.toggle("active", b.dataset.sb === sbTab));
      const body = byId("v3-sb-body");
      if (!body) return;
      const mkSbBtn = (label, onClick, opts) => {
        const b = mk("button", "v3-chip-btn", label);
        b.type = "button";
        if (opts) {
          if (opts.title) {
            b.title = opts.title;
            if (opts.aria) b.setAttribute("aria-label", opts.title);
          }
          if (opts.style) b.style.cssText = opts.style;
          if (opts.dataset) Object.assign(b.dataset, opts.dataset);
        }
        if (typeof onClick === "function") {
          b.addEventListener("click", (ev) => {
            if (opts && opts.stop) ev.stopPropagation();
            return onClick(ev);
          });
        }
        return b;
      };
      const showSbErr = (res) => {
        if (res && res.ok === false && res.error) {
          if (typeof showToast === "function") showToast(String(res.error));
          return true;
        }
        return false;
      };
      body.textContent = L("Loading...", "Chargement...");
      try {
        if (sbTab === "bookmarks") {
          const r = await apiJson("/api/bookmarks/tree");
          if (mySeq !== sbRenderSeq) return;
          body.replaceChildren();
          body.appendChild(mkSbBtn(L("+ Bookmark Active Tab", "+ Ajouter l'onglet actif"), async () => {
            const t = getActiveTab();
            if (t && t.url) {
              await apiJson("/api/bookmarks/add", "POST", { title: t.title || t.url, url: t.url });
              if (mySeq !== sbRenderSeq) return;
              if (typeof loadBookmarksBarTree === "function") loadBookmarksBarTree();
              renderSidebarPanel("bookmarks");
            }
          }));

          const searchInp = mk("input", "sheet-search");
          searchInp.type = "search";
          searchInp.placeholder = L("Search bookmarks...", "Rechercher dans les favoris...");
          searchInp.setAttribute("aria-label", searchInp.placeholder);
          searchInp.dataset.sbBookmarksSearch = "1";
          body.appendChild(searchInp);

          const listBox = mk("div", "");
          listBox.style.cssText = "display:flex;flex-direction:column;gap:4px;";
          body.appendChild(listBox);

          const rootNodes = Array.isArray(r && r.children) ? r.children : [];

          const renderBookmarkRow = (n, container, depth) => {
            const row = mk("div", "omni-item");
            if (depth > 0) row.style.paddingLeft = (10 + depth * 14) + "px";
            const main = mk("div", "omni-item-main");
            main.appendChild(mk("div", "omni-item-title", "★ " + (n.title || n.url || "")));
            if (n.url) main.appendChild(mk("div", "omni-item-sub", n.url));
            row.appendChild(main);
            row.addEventListener("click", () => openSidebarUrl(n.url, n.title, false));

            const acts = mk("div", "omni-item-right");
            acts.appendChild(mkSbBtn("↗", () => openSidebarUrl(n.url, n.title, true), {
              title: L("Open in new tab", "Ouvrir dans un nouvel onglet"),
              aria: true,
              stop: true,
              style: "padding:2px 6px;font-size:11px;flex-shrink:0;"
            }));
            acts.appendChild(mkSbBtn("×", async () => {
              let res;
              if (n.id) {
                res = await apiJson("/api/bookmarks/delete", "POST", { id: n.id });
              } else if (n.url) {
                res = await apiJson("/api/bookmarks/toggle", "POST", { url: n.url, title: n.title || n.url });
              }
              if (mySeq !== sbRenderSeq || showSbErr(res)) return;
              if (typeof loadBookmarksBarTree === "function") loadBookmarksBarTree();
              renderSidebarPanel("bookmarks");
            }, {
              title: L("Delete bookmark", "Supprimer ce favori"),
              aria: true,
              stop: true,
              style: "padding:2px 7px;font-size:12px;flex-shrink:0;"
            }));
            row.appendChild(acts);
            container.appendChild(row);
          };

          const collectMatchingBookmarks = (nodes, needle, out) => {
            (nodes || []).forEach((n) => {
              if (!n || n.kind === "separator") return;
              const isFolder = n.kind === "folder" || !n.url;
              if (isFolder) {
                if (Array.isArray(n.children)) collectMatchingBookmarks(n.children, needle, out);
              } else {
                const hay = (String(n.title || "") + " " + String(n.url || "")).toLowerCase();
                if (hay.includes(needle)) out.push(n);
              }
            });
          };

          const renderBookmarkNodes = (nodes, container, depth) => {
            (nodes || []).forEach((n) => {
              if (!n || n.kind === "separator") return;
              const isFolder = n.kind === "folder" || !n.url;
              if (isFolder) {
                const wrap = mk("div", "");
                const row = mk("div", "omni-item");
                row.setAttribute("role", "button");
                if (n.id) row.dataset.folderId = String(n.id);
                if (depth > 0) row.style.paddingLeft = (10 + depth * 14) + "px";
                let expanded = !!(n.id && sbExpandedBookmarkFolders.has(n.id));
                let loaded = false;
                const folderLabel = n.title || L("Folder", "Dossier");
                const titleEl = mk("div", "omni-item-title", (expanded ? "▾ 📁 " : "▸ 📁 ") + folderLabel);
                row.setAttribute("aria-expanded", expanded ? "true" : "false");
                row.appendChild(titleEl);
                const childBox = mk("div", "");
                childBox.style.cssText = "display:flex;flex-direction:column;gap:4px;";
                childBox.style.display = expanded ? "flex" : "none";
                const renderFolderChildren = (kids) => {
                  childBox.replaceChildren();
                  if (!kids.length) {
                    const emptyEl = mk("div", "omni-item-sub", L("Empty folder", "Dossier vide"));
                    emptyEl.style.paddingLeft = (10 + (depth + 1) * 14) + "px";
                    childBox.appendChild(emptyEl);
                  } else {
                    renderBookmarkNodes(kids, childBox, depth + 1);
                  }
                };
                const loadChildren = async () => {
                  loaded = true;
                  if (Array.isArray(n.children)) { renderFolderChildren(n.children); return; }
                  if (!n.id) return;
                  const loadingEl = mk("div", "omni-item-sub", L("Loading...", "Chargement..."));
                  loadingEl.style.paddingLeft = (10 + (depth + 1) * 14) + "px";
                  childBox.replaceChildren(loadingEl);
                  const sub = await apiJson("/api/bookmarks/tree?parent_id=" + encodeURIComponent(n.id));
                  if (mySeq !== sbRenderSeq) return;
                  renderFolderChildren(Array.isArray(sub && sub.children) ? sub.children : []);
                };
                if (expanded) loadChildren();
                row.addEventListener("click", async () => {
                  expanded = !expanded;
                  if (n.id) {
                    if (expanded) sbExpandedBookmarkFolders.add(n.id);
                    else sbExpandedBookmarkFolders.delete(n.id);
                  }
                  row.setAttribute("aria-expanded", expanded ? "true" : "false");
                  titleEl.textContent = (expanded ? "▾ 📁 " : "▸ 📁 ") + folderLabel;
                  childBox.style.display = expanded ? "flex" : "none";
                  if (expanded && !loaded) await loadChildren();
                });
                wrap.appendChild(row);
                wrap.appendChild(childBox);
                container.appendChild(wrap);
              } else {
                renderBookmarkRow(n, container, depth);
              }
            });
          };

          const renderBookmarksList = () => {
            listBox.replaceChildren();
            const q = String(searchInp.value || "").trim().toLowerCase();
            if (q) {
              const matches = [];
              collectMatchingBookmarks(rootNodes, q, matches);
              if (!matches.length) {
                listBox.appendChild(mk("div", "omni-item-sub", L("No matching bookmarks.", "Aucun favori correspondant.")));
              } else {
                matches.forEach((m) => renderBookmarkRow(m, listBox, 0));
              }
            } else {
              if (!rootNodes.length) {
                listBox.appendChild(mk("div", "omni-item-sub", L("No bookmarks yet.", "Aucun favori pour le moment.")));
              } else {
                renderBookmarkNodes(rootNodes, listBox, 0);
              }
            }
          };

          searchInp.addEventListener("input", renderBookmarksList);
          renderBookmarksList();
        } else if (sbTab === "history") {
          const r = await apiJson("/api/history/query?limit=40");
          if (mySeq !== sbRenderSeq) return;
          body.replaceChildren();

          const searchInp = mk("input", "sheet-search");
          searchInp.type = "search";
          searchInp.placeholder = L("Search history...", "Rechercher dans l'historique...");
          searchInp.setAttribute("aria-label", searchInp.placeholder);
          searchInp.dataset.sbHistorySearch = "1";
          body.appendChild(searchInp);

          const listBox = mk("div", "");
          listBox.style.cssText = "display:flex;flex-direction:column;gap:4px;";
          body.appendChild(listBox);

          let allItems = Array.isArray(r && r.items) ? r.items.slice() : [];
          let activeItems = allItems.slice();
          let histQuerySeq = 0;
          let histSearchTimer = null;

          const matchesHistQuery = (h, needle) => !needle ||
            (String(h.title || "") + " " + String(h.domain || "") + " " + String(h.url || "")).toLowerCase().includes(needle);

          const renderHistRows = (list) => {
            listBox.replaceChildren();
            if (!list.length) {
              listBox.appendChild(mk("div", "omni-item-sub", L("No history entries.", "Aucune entrée d'historique.")));
              return;
            }
            list.forEach((h) => {
              const row = mk("div", "omni-item");
              const main = mk("div", "omni-item-main");
              main.appendChild(mk("div", "omni-item-title", h.title || h.url || ""));
              main.appendChild(mk("div", "omni-item-sub", h.domain || h.url || ""));
              row.appendChild(main);
              row.addEventListener("click", () => openSidebarUrl(h.url, h.title, true));

              const rawId = h.visit_id != null ? h.visit_id : h.id;
              row.appendChild(mkSbBtn("×", async () => {
                const numId = Number(rawId);
                let res;
                if (rawId != null && rawId !== "" && Number.isFinite(numId)) {
                  res = await apiJson("/api/history/delete", "POST", { id: numId, visit_ids: [numId] });
                } else if (rawId != null && String(rawId).trim()) {
                  res = await apiJson("/api/history/delete", "POST", { id: String(rawId).trim() });
                } else if (h.url) {
                  res = await apiJson("/api/history/delete_batch", "POST", { urls: [h.url] });
                }
                if (mySeq !== sbRenderSeq || showSbErr(res)) return;
                allItems = allItems.filter((it) => it !== h);
                activeItems = activeItems.filter((it) => it !== h);
                const q = String(searchInp.value || "").trim().toLowerCase();
                renderHistRows(q ? activeItems.filter((it) => matchesHistQuery(it, q)) : allItems);
              }, {
                title: L("Delete history entry", "Supprimer cette entrée"),
                aria: true,
                stop: true,
                style: "padding:2px 7px;min-width:24px;opacity:0.75;flex-shrink:0;",
                dataset: rawId != null ? { sbHistDel: String(rawId) } : null
              }));
              listBox.appendChild(row);
            });
          };

          renderHistRows(allItems);

          searchInp.addEventListener("input", () => {
            const rawQ = String(searchInp.value || "").trim();
            const q = rawQ.toLowerCase();
            renderHistRows(q ? allItems.filter((it) => matchesHistQuery(it, q)) : allItems);
            if (histSearchTimer) clearTimeout(histSearchTimer);
            const qSeq = ++histQuerySeq;
            if (!rawQ) { activeItems = allItems.slice(); return; }
            histSearchTimer = setTimeout(async () => {
              const sr = await apiJson("/api/history/query?q=" + encodeURIComponent(rawQ) + "&limit=40").catch(() => null);
              if (mySeq !== sbRenderSeq || qSeq !== histQuerySeq) return;
              if (sr && Array.isArray(sr.items)) {
                activeItems = sr.items.slice();
                renderHistRows(activeItems);
              }
            }, 150);
          });
        } else if (sbTab === "downloads") {
          const r = await apiJson("/api/downloads/list");
          if (mySeq !== sbRenderSeq) return;
          body.replaceChildren();
          body.appendChild(mk("div", "omni-item-sub", L(`Active: ${(r && r.active_count) || 0} · Queued: ${(r && r.queued_count) || 0}`, `Actifs : ${(r && r.active_count) || 0} · En attente : ${(r && r.queued_count) || 0}`)));
          const recs = (Array.isArray(r && r.records) ? r.records.slice() : []).sort((a, b) => {
            const at = Math.max(Number(a.updated_at_unix || 0), Number(a.created_at_unix || 0));
            const bt = Math.max(Number(b.updated_at_unix || 0), Number(b.created_at_unix || 0));
            return (bt - at) || (Number(b.id || 0) - Number(a.id || 0));
          });
          if (!recs.length) {
            body.appendChild(mk("div", "omni-item-sub", L("No downloads yet.", "Aucun téléchargement pour le moment.")));
          }
          recs.slice(0, 30).forEach((d) => {
            const stStr = String(d.state || "").toLowerCase();
            const isActive = stStr === "inprogress" || stStr === "in_progress" || stStr === "queued";
            const isPaused = stStr === "paused";
            const isComplete = stStr === "completed";
            const missing = isComplete && d.file_exists === false;
            const phase = isComplete ? "completed" : (isPaused ? "paused" : (isActive ? "active" : "other"));
            const total = Number(d.total_bytes || 0);
            const recv = Number(d.received_bytes != null ? d.received_bytes : (d.bytes_downloaded || 0));
            const speedBps = Number(d.speed_bps || 0);
            const pct = computeSidebarDownloadPct(d, total, recv);

            const row = mk("div", "omni-item");
            row.style.cssText = "flex-direction:column;align-items:stretch;gap:6px;";
            row.dataset.sbDlId = String(d.id);
            if (d.cef_download_id != null) row.dataset.cefId = String(d.cef_download_id);
            row.dataset.dlPhase = phase;

            const top = mk("div", "");
            top.style.cssText = "display:flex;align-items:center;justify-content:space-between;gap:8px;min-width:0;";
            const main = mk("div", "omni-item-main");
            main.appendChild(mk("div", "omni-item-title", d.filename || "download"));
            main.appendChild(mk("div", "omni-item-sub sb-dl-sub", formatSidebarDownloadSub(total, recv, speedBps, stStr, isComplete, isActive, missing)));
            top.appendChild(main);
            if (isActive || isPaused) {
              const pctEl = mk("span", "omni-item-sub sb-dl-pct", pct + "%");
              pctEl.style.cssText = "flex-shrink:0;font-weight:600;";
              top.appendChild(pctEl);
            }
            row.appendChild(top);

            if (isActive || isPaused) {
              const bar = mk("div", "sg-dl-progress");
              const fill = mk("div", "sg-dl-progress-fill");
              fill.style.width = pct + "%";
              bar.appendChild(fill);
              row.appendChild(bar);
            }

            const runSbDlAction = async (action) => {
              const res = await apiPost("/api/downloads/action", { id: d.id, action })
                .then((x) => x.json().catch(() => ({})))
                .catch(() => ({ ok: false }));
              if (action === "open" && res && res.blocked_executable) {
                await apiPost("/api/downloads/action", { id: d.id, action: "reveal" }).catch(() => {});
                if (typeof showToast === "function") showToast(L("Executable opened in folder for safety", "Fichier exécutable ouvert dans le dossier par sécurité"));
                return;
              }
              if (showSbErr(res)) return;
              if ((action === "pause" || action === "resume" || action === "cancel") && mySeq === sbRenderSeq) {
                renderSidebarPanel("downloads");
              }
            };

            const acts = mk("div", "");
            acts.style.cssText = "display:inline-flex;flex-wrap:wrap;gap:4px;flex-shrink:0;";
            const addDlChip = (action, label) => {
              acts.appendChild(mkSbBtn(label, () => runSbDlAction(action), { stop: true, dataset: { sbDlAction: action } }));
            };
            if (isActive) addDlChip("pause", L("Pause", "Pause"));
            if (isPaused) addDlChip("resume", L("Resume", "Reprendre"));
            if (isActive || isPaused) addDlChip("cancel", L("Cancel", "Annuler"));
            if (isComplete && d.file_exists !== false) addDlChip("open", L("Open", "Ouvrir"));
            if (d.file_exists !== false && d.destination_path) addDlChip("reveal", L("Folder", "Dossier"));
            if (acts.children.length > 0) row.appendChild(acts);
            body.appendChild(row);
          });
        } else if (sbTab === "reading") {
          const r = await apiJson("/api/reading_list/list");
          if (mySeq !== sbRenderSeq) return;
          body.replaceChildren();
          body.appendChild(mkSbBtn(L("+ Save Active Page Offline", "+ Sauvegarder la page"), async () => {
            const t = getActiveTab();
            if (t && t.url) {
              await apiJson("/api/reading_list/add", "POST", { url: t.url, title: t.title || t.url });
              if (mySeq === sbRenderSeq) renderSidebarPanel("reading");
            }
          }));
          const items = (r && r.items) || [];
          if (!items.length) body.appendChild(mk("div", "omni-item-sub", L("Reading list is empty.", "La liste de lecture est vide.")));
          items.forEach((it) => {
            const row = mk("div", "omni-item");
            const main = mk("div", "omni-item-main");
            main.appendChild(mk("div", "omni-item-title", it.title || it.url || ""));
            if (it.url) main.appendChild(mk("div", "omni-item-sub", it.url));
            row.appendChild(main);
            row.addEventListener("click", () => openSidebarUrl(it.url, it.title, true));
            row.appendChild(mkSbBtn("×", async () => {
              const res = await apiJson("/api/reading_list/delete", "POST", { id: it.id });
              if (mySeq !== sbRenderSeq || showSbErr(res)) return;
              renderSidebarPanel("reading");
            }, { title: L("Remove from Reading List", "Retirer de la liste de lecture"), aria: true, stop: true }));
            body.appendChild(row);
          });
        } else if (sbTab === "notes") {
          const r = await apiJson("/api/notes/list");
          if (mySeq !== sbRenderSeq) return;
          body.replaceChildren();
          const ta = mk("textarea", "sheet-search");
          ta.rows = 3;
          ta.placeholder = L("Quick Markdown note...", "Note Markdown rapide...");
          body.appendChild(ta);
          body.appendChild(mkSbBtn(L("Save Note", "Enregistrer la note"), async () => {
            if (!ta.value.trim()) return;
            await apiJson("/api/notes/create", "POST", { title: ta.value.trim().slice(0, 36), markdown: ta.value });
            if (mySeq === sbRenderSeq) renderSidebarPanel("notes");
          }));
          const notes = (r && r.notes) || [];
          if (!notes.length) body.appendChild(mk("div", "omni-item-sub", L("No notes yet.", "Aucune note pour le moment.")));
          notes.forEach((n) => {
            const wrap = mk("div", "");
            const row = mk("div", "omni-item");
            row.setAttribute("role", "button");
            row.setAttribute("aria-expanded", "false");
            const main = mk("div", "omni-item-main");
            main.appendChild(mk("div", "omni-item-title", n.title || L("Untitled Note", "Note sans titre")));
            if (n.markdown) main.appendChild(mk("div", "omni-item-sub", String(n.markdown).replace(/\s+/g, " ").slice(0, 80)));
            row.appendChild(main);
            const acts = mk("div", "");
            acts.style.cssText = "display:inline-flex;gap:4px;flex-shrink:0;";
            acts.appendChild(mkSbBtn(L("Copy", "Copier"), async () => {
              const text = n.markdown || n.title || "";
              if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
                await navigator.clipboard.writeText(text).catch(() => {});
              }
              if (typeof showToast === "function") showToast(L("Note copied", "Note copiée"));
            }, { title: L("Copy note", "Copier la note"), stop: true }));
            acts.appendChild(mkSbBtn("×", async () => {
              const res = await apiJson("/api/notes/delete", "POST", { id: n.id });
              if (mySeq !== sbRenderSeq || showSbErr(res)) return;
              renderSidebarPanel("notes");
            }, { title: L("Delete note", "Supprimer la note"), aria: true, stop: true }));
            row.appendChild(acts);

            const detail = mk("div", "");
            detail.style.cssText = "display:none;flex-direction:column;gap:6px;padding:6px 8px;";
            const editTa = mk("textarea", "sheet-search");
            editTa.rows = 4;
            editTa.value = n.markdown || "";
            detail.appendChild(editTa);
            detail.appendChild(mkSbBtn(L("Save Changes", "Enregistrer"), async () => {
              const nextMd = editTa.value;
              const firstLine = nextMd.trim().split("\n")[0];
              const nextTitle = (firstLine || n.title || L("Untitled Note", "Note sans titre")).slice(0, 36);
              const res = await apiJson("/api/notes/update", "POST", { id: n.id, title: nextTitle, markdown: nextMd });
              if (mySeq !== sbRenderSeq || showSbErr(res)) return;
              renderSidebarPanel("notes");
            }, { stop: true }));

            let openNote = false;
            row.addEventListener("click", () => {
              openNote = !openNote;
              row.setAttribute("aria-expanded", openNote ? "true" : "false");
              detail.style.display = openNote ? "flex" : "none";
            });
            wrap.appendChild(row);
            wrap.appendChild(detail);
            body.appendChild(wrap);
          });
        } else if (sbTab === "collections") {
          const r = await apiJson("/api/collections/list");
          if (mySeq !== sbRenderSeq) return;
          body.replaceChildren();
          body.appendChild(mkSbBtn(L("+ New Collection", "+ Nouvelle collection"), async () => {
            await apiJson("/api/collections/create", "POST", { title: "Research " + new Date().toLocaleTimeString() });
            if (mySeq === sbRenderSeq) renderSidebarPanel("collections");
          }));
          const cols = (r && r.collections) || [];
          if (!cols.length) body.appendChild(mk("div", "omni-item-sub", L("No collections yet.", "Aucune collection pour le moment.")));
          cols.forEach((c) => {
            const wrap = mk("div", "");
            const items = Array.isArray(c.items) ? c.items : [];
            let expanded = !!(c.id && sbExpandedCollections.has(c.id));
            const row = mk("div", "omni-item");
            row.setAttribute("role", "button");
            row.setAttribute("aria-expanded", expanded ? "true" : "false");
            const colLabel = (c.title || L("Collection", "Collection")) + " (" + items.length + ")";
            const titleEl = mk("div", "omni-item-title", (expanded ? "▾ " : "▸ ") + colLabel);
            const main = mk("div", "omni-item-main");
            main.appendChild(titleEl);
            row.appendChild(main);
            const acts = mk("div", "");
            acts.style.cssText = "display:inline-flex;gap:4px;flex-shrink:0;";
            acts.appendChild(mkSbBtn("+", async () => {
              const t = typeof getActiveTab === "function" ? getActiveTab() : null;
              if (!t || !t.url) return;
              await apiJson("/api/collections/add_item", "POST", {
                collection_id: c.id,
                kind: "page_link",
                url: t.url,
                title: t.title || t.url
              });
              if (mySeq !== sbRenderSeq) return;
              if (c.id) sbExpandedCollections.add(c.id);
              renderSidebarPanel("collections");
            }, { title: L("Add active tab to collection", "Ajouter l'onglet actif à la collection"), aria: true, stop: true }));
            acts.appendChild(mkSbBtn("×", async () => {
              const res = await apiJson("/api/collections/delete", "POST", { id: c.id });
              if (mySeq !== sbRenderSeq || showSbErr(res)) return;
              if (c.id) sbExpandedCollections.delete(c.id);
              renderSidebarPanel("collections");
            }, { title: L("Delete collection", "Supprimer la collection"), aria: true, stop: true }));
            row.appendChild(acts);

            const itemsBox = mk("div", "");
            itemsBox.style.cssText = "display:flex;flex-direction:column;gap:4px;padding-left:14px;";
            itemsBox.style.display = expanded ? "flex" : "none";
            if (!items.length) {
              itemsBox.appendChild(mk("div", "omni-item-sub", L("Empty collection", "Collection vide")));
            } else {
              items.forEach((it) => {
                const k = (it && it.kind && typeof it.kind === "object") ? it.kind : {};
                const itemUrl = k.url || k.source_url || k.image_url || it.url || "";
                const itemTitle = k.title || k.source_title || k.alt || k.text || k.markdown || it.title || itemUrl || it.id || "";
                const itemRow = mk("div", "omni-item");
                const itemMain = mk("div", "omni-item-main");
                itemMain.appendChild(mk("div", "omni-item-title", itemTitle));
                if (itemUrl) itemMain.appendChild(mk("div", "omni-item-sub", itemUrl));
                itemRow.appendChild(itemMain);
                if (itemUrl) itemRow.addEventListener("click", () => openSidebarUrl(itemUrl, itemTitle, true));
                itemRow.appendChild(mkSbBtn("×", async () => {
                  const res = await apiJson("/api/collections/remove_item", "POST", { collection_id: c.id, item_id: it.id });
                  if (mySeq !== sbRenderSeq || showSbErr(res)) return;
                  renderSidebarPanel("collections");
                }, { title: L("Remove item", "Retirer l'élément"), aria: true, stop: true }));
                itemsBox.appendChild(itemRow);
              });
            }

            row.addEventListener("click", () => {
              expanded = !expanded;
              if (c.id) {
                if (expanded) sbExpandedCollections.add(c.id);
                else sbExpandedCollections.delete(c.id);
              }
              row.setAttribute("aria-expanded", expanded ? "true" : "false");
              titleEl.textContent = (expanded ? "▾ " : "▸ ") + colLabel;
              itemsBox.style.display = expanded ? "flex" : "none";
            });
            wrap.appendChild(row);
            wrap.appendChild(itemsBox);
            body.appendChild(wrap);
          });
        }
      } catch (e) {
        if (mySeq !== sbRenderSeq) return;
        body.textContent = String(e);
      }
    }

    function patchSidebarDownloadInPlace(upd) {
      if (!upd || typeof upd !== "object") return false;
      if ((typeof sbOpen !== "undefined" && !sbOpen) || sbTab !== "downloads") return false;
      const body = byId("v3-sb-body");
      if (!body || typeof body.querySelectorAll !== "function") return false;
      const targetId = upd.id != null ? String(upd.id) : "";
      const targetCefId = upd.cef_download_id != null ? String(upd.cef_download_id) : "";
      let row = null;
      const rows = body.querySelectorAll(".omni-item[data-sb-dl-id]");
      for (let i = 0; i < rows.length; i++) {
        const r = rows[i];
        if ((targetId && r.dataset.sbDlId === targetId) || (targetCefId && r.dataset.cefId === targetCefId)) {
          row = r;
          break;
        }
      }
      const stStr = String(upd.state || (upd.is_complete ? "completed" : (upd.is_canceled ? "canceled" : (upd.is_paused ? "paused" : "inprogress")))).toLowerCase();
      const nextPhase = stStr === "completed"
        ? "completed"
        : (stStr === "paused"
          ? "paused"
          : ((stStr === "inprogress" || stStr === "in_progress" || stStr === "queued") ? "active" : "other"));
      if (!row || row.dataset.dlPhase !== nextPhase || (nextPhase !== "active" && nextPhase !== "paused")) {
        renderSidebarPanel("downloads");
        return false;
      }
      const total = Number(upd.total_bytes || 0);
      const recv = Number(upd.received_bytes != null ? upd.received_bytes : (upd.bytes_downloaded || 0));
      const speedBps = Number(upd.speed_bps || 0);
      const pct = computeSidebarDownloadPct(upd, total, recv);
      const pctEl = row.querySelector(".sb-dl-pct");
      if (pctEl) pctEl.textContent = pct + "%";
      const fillEl = row.querySelector(".sg-dl-progress-fill");
      if (fillEl) fillEl.style.width = pct + "%";
      const subEl = row.querySelector(".sb-dl-sub");
      if (subEl) subEl.textContent = formatSidebarDownloadSub(total, recv, speedBps, stStr, false, nextPhase === "active", false);
      return true;
    }

    function setSidebarOpen(nextOpen) {
      const want = !!nextOpen;
      const changed = sbOpen !== want;
      sbOpen = want;
      const sb = byId("v3-sidebar");
      if (sb) sb.classList.toggle("open", sbOpen);
      document.body.classList.toggle("v3-sb-open", sbOpen);
      byId("btn-v3-sidebar")?.classList.toggle("active-gold", sbOpen);
      if (changed) {
        if (sbOpen) renderSidebarPanel(sbTab);
        syncChromeInsets();
      }
      return sbOpen;
    }

    function toggleSidebar() {
      return setSidebarOpen(!sbOpen);
    }

    function setSidebarMode(mode, opts) {
      const options = opts || {};
      const next = normalizeSidebarMode(mode);
      sbMode = next;
      if (document.body && document.body.dataset) {
        document.body.dataset.sidebarMode = next;
      }
      if (options.persist !== false) {
        try { localStorage.setItem(SIDEBAR_MODE_STORAGE_KEY, next); } catch (_) {}
      }
      if (options.syncRegistry !== false && typeof apiPost === "function") {
        const enabledVal = next === "off" ? "false" : "true";
        const autoHideVal = next === "auto" ? "true" : "false";
        if (typeof visualRegistryState === "object" && visualRegistryState) {
          visualRegistryState["ui.sidebar.enabled"] = enabledVal;
          visualRegistryState["ui.sidebar.auto_hide_enabled"] = autoHideVal;
        }
        apiPost("/api/settings/set", {
          key: "ui.sidebar.enabled",
          type: "Bool",
          val: enabledVal
        }).catch(() => {});
        apiPost("/api/settings/set", {
          key: "ui.sidebar.auto_hide_enabled",
          type: "Bool",
          val: autoHideVal
        }).catch(() => {});
      }
      if (options.applyVisibility !== false) {
        if (next === "on") {
          setSidebarOpen(true);
        } else if (next === "off") {
          setSidebarOpen(false);
        } else if (next === "auto" && sbOpen) {
          setSidebarOpen(false);
        }
      }
      return next;
    }

    function syncSidebarModeFromRegistry(regState) {
      if (!regState || typeof regState !== "object") return sbMode;
      const hasEnabled = Object.prototype.hasOwnProperty.call(regState, "ui.sidebar.enabled");
      const hasAutoHide = Object.prototype.hasOwnProperty.call(regState, "ui.sidebar.auto_hide_enabled");
      if (!hasEnabled && !hasAutoHide) return sbMode;
      const enabled = hasEnabled
        ? (regState["ui.sidebar.enabled"] === true || regState["ui.sidebar.enabled"] === "true")
        : (sbMode !== "off");
      const autoHide = hasAutoHide
        ? (regState["ui.sidebar.auto_hide_enabled"] === true || regState["ui.sidebar.auto_hide_enabled"] === "true")
        : (sbMode === "auto");
      const derived = !enabled ? "off" : (autoHide ? "auto" : "on");
      return setSidebarMode(derived, { persist: true, syncRegistry: false, applyVisibility: true });
    }

    function maybeAutoCollapseSidebar(target) {
      if (sbMode !== "auto" || !sbOpen) return false;
      const sb = byId("v3-sidebar");
      const sbBtn = byId("btn-v3-sidebar");
      if (target) {
        if (sb && typeof sb.contains === "function" && sb.contains(target)) return false;
        if (sbBtn && typeof sbBtn.contains === "function" && sbBtn.contains(target)) return false;
        if (typeof target.closest === "function" && target.closest("#v3-sidebar, #btn-v3-sidebar")) return false;
      }
      setSidebarOpen(false);
      return true;
    }

    // --- 6. POPOVER HUB (DOWNLOADS, MEDIA/EQ/TTS/CAST, QR, READER) ---
    async function openPopover(kind) {
      if (kind === "downloads" && typeof window.__sgOpenFloatingPopover === "function") {
        window.__sgOpenFloatingPopover(byId("btn-v3-downloads"), "downloads", 410, 490, {});
        return;
      }
      if (kind === "qr" && typeof window.__sgOpenFloatingPopover === "function") {
        const t = getActiveTab();
        const url = (t && t.url) || "https://singularity.browser";
        window.__sgOpenFloatingPopover(byId("btn-qr-share") || byId("omnibar-input"), "qr", 310, 360, { url });
        return;
      }
      const pop = byId("v3-popover-panel");
      if (!pop) return;
      if (pop.classList.contains("open") && pop.dataset.kind === kind) {
        closeAllV3Popups();
        return;
      }
      closeAllV3Popups(true);
      const myPopSeq = (window.__sgLegacyPopSeq = (window.__sgLegacyPopSeq || 0) + 1);
      pop.dataset.kind = kind;
      pop.textContent = "";
      pop.classList.add("open");
      syncOverlayState(false);
      const head = mk("div", "");
      head.style.cssText = "display:flex;justify-content:space-between;align-items:center;";
      head.appendChild(mk("strong", "", kind.toUpperCase()));
      const closeBtn = mk("button", "v3-chip-btn", "✕");
      closeBtn.addEventListener("click", () => closeAllV3Popups(false));
      head.appendChild(closeBtn);
      pop.appendChild(head);

      const isPopStillCurrent = () =>
        window.__sgLegacyPopSeq === myPopSeq && pop.classList.contains("open") && pop.dataset.kind === kind;

      if (kind === "downloads") {
        const r = await apiJson("/api/downloads/list");
        if (isPopStillCurrent() && r) {
          pop.appendChild(mk("div", "omni-item-sub", "Active: " + (r.active_count || 0) + " | Queued: " + (r.queued_count || 0)));
          (r.records || []).slice(0, 12).forEach((d) => {
            const row = mk("div", "omni-item");
            row.appendChild(mk("div", "omni-item-title", d.filename + " [" + d.state + "]"));
            pop.appendChild(row);
          });
        }
      } else if (kind === "media") {
        const [ms, cast, caps] = await Promise.all([
          apiJson("/api/media/sessions"),
          apiJson("/api/cast/status"),
          apiJson("/api/media/capabilities")
        ]);
        if (isPopStillCurrent()) {
          pop.appendChild(mk("div", "omni-item-sub", "Global Media Sessions: " + ((ms && ms.sessions) || []).length + " | Cast sockets: " + ((cast && cast.active_sockets) || 0)));
          const boostLabel = mk("div", "omni-item-sub", "Volume Boost (0-600%) & 10-Band EQ Presets:");
          pop.appendChild(boostLabel);
          const eqRow = mk("div", "");
          eqRow.style.cssText = "display:flex;gap:6px;flex-wrap:wrap;";
          ["flat", "event_horizon", "harman", "vocal", "cinema", "gaming"].forEach((p) => {
            const b = mk("button", "v3-chip-btn", p);
            b.addEventListener("click", async () => {
              await apiJson("/api/media/equalizer", "POST", { preset: p });
              showToast("EQ preset: " + p);
            });
            eqRow.appendChild(b);
          });
          pop.appendChild(eqRow);
          const slider = mk("input");
          slider.type = "range"; slider.min = "0"; slider.max = "600"; slider.value = "100";
          slider.addEventListener("change", async () => {
            await apiJson("/api/media/equalizer", "POST", { volume_boost_percent: Number(slider.value) });
            showToast("Volume Boost: " + slider.value + "%");
          });
          pop.appendChild(slider);
          const castRow = mk("div", "");
          castRow.style.cssText = "display:flex;gap:6px;flex-wrap:wrap;";
          const bStart = mk("button", "v3-chip-btn", "Opt-In Cast Scan");
          bStart.addEventListener("click", async () => { await apiJson("/api/cast/discover_start", "POST", {}); showToast("Opt-in Cast discovery started"); });
          const bStop = mk("button", "v3-chip-btn", "Stop Cast Scan");
          bStop.addEventListener("click", async () => { await apiJson("/api/cast/discover_stop", "POST", {}); showToast("Cast sockets closed (0 active)"); });
          castRow.appendChild(bStart);
          castRow.appendChild(bStop);
          pop.appendChild(castRow);
          pop.appendChild(mk("div", "omni-item-sub", "HW Codecs: " + JSON.stringify(caps || {}).slice(0, 180)));
        }
      } else if (kind === "qr") {
        const t = getActiveTab();
        const url = (t && t.url) || "https://singularity.browser";
        const r = await apiJson("/api/omnibox/qr?data=" + encodeURIComponent(url));
        if (isPopStillCurrent()) {
          pop.appendChild(mk("div", "omni-item-sub", url));
          if (r && r.svg) {
            const img = mk("img");
            img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(r.svg);
            img.style.cssText = "width:220px;height:220px;align-self:center;border-radius:10px;background:#fff;padding:8px;";
            pop.appendChild(img);
          }
        }
      }
    }

    const readerPrefs = { font: "sans", fontSizePx: 18, theme: "oled" };
    const READER_FONT_CSS = {
      sans: '-apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif',
      serif: 'Georgia, "Iowan Old Style", "Palatino Linotype", Cambria, serif',
      mono: '"SF Mono", "Cascadia Code", Consolas, ui-monospace, monospace'
    };
    function injectReaderTypographyCss(rawHtml, fontKey, fontSizePx) {
      const fam = READER_FONT_CSS[fontKey] || READER_FONT_CSS.sans;
      const sz = Math.max(12, Math.min(32, Number(fontSizePx) || 18));
      const override = `<style id="sg-reader-typo">body,article,main,p,li,blockquote{font-family:${fam} !important;font-size:${sz}px !important;line-height:1.72 !important;}</style>`;
      const idx = rawHtml.indexOf("</head>");
      return idx >= 0 ? (rawHtml.slice(0, idx) + override + rawHtml.slice(idx)) : (override + rawHtml);
    }

    async function openReaderPreview() {
      const t = getActiveTab();
      if (!t || !isWebHttpUrl(t.url)) {
        showToast(L("Reader Mode requires an open web page", "Le mode Lecteur nécessite une page web ouverte"));
        return;
      }
      const myReaderSeq = (window.__sgReaderPreviewSeq = (window.__sgReaderPreviewSeq || 0) + 1);
      const targetTabId = t.id;
      const title = t.title || deriveTitleFromUrl(t.url) || "Singularity Reader Mode";
      const url = t.url;
      let pageHtml = "";
      try {
        const proxyRes = await apiFetch("/api/web_proxy?url=" + encodeURIComponent(url), { method: "GET" });
        const ct = String(proxyRes.headers.get("content-type") || "").toLowerCase();
        if (proxyRes.ok && (!ct || ct.includes("html") || ct.startsWith("text/"))) {
          const rawHtml = await proxyRes.text();
          if (rawHtml && rawHtml.trim()) {
            pageHtml = rawHtml.slice(0, 360000);
          }
        }
      } catch (_) {}
      if (window.__sgReaderPreviewSeq !== myReaderSeq) return;
      const curAfterFetch = getActiveTab();
      if (!curAfterFetch || curAfterFetch.id !== targetTabId || curAfterFetch.url !== url) return;
      if (!pageHtml) {
        showToast(L(
          "Unable to extract readable content for this page",
          "Impossible d'extraire le contenu lisible de cette page"
        ));
        return;
      }
      const r = await apiJson("/api/reader/extract", "POST", {
        url,
        html: pageHtml,
        theme: readerPrefs.theme,
        font_size_px: readerPrefs.fontSizePx
      });
      if (window.__sgReaderPreviewSeq !== myReaderSeq) return;
      const curAfterExtract = getActiveTab();
      if (!curAfterExtract || curAfterExtract.id !== targetTabId || curAfterExtract.url !== url) return;
      if (!r || !r.html || !openInternalFrameModal("Reader Mode · " + title, { sandbox: "", srcdoc: r.html })) {
        showToast((r && r.error) || L("Reader Mode extraction failed", "Échec de l'extraction du mode Lecteur"));
        return;
      }
      const iframe = byId("v3-internal-iframe");
      const rBar = byId("v3-reader-typo-bar");
      if (iframe && readerPrefs.font !== "sans") {
        iframe.srcdoc = injectReaderTypographyCss(r.html, readerPrefs.font, readerPrefs.fontSizePx);
      }
      if (rBar) {
        rBar.style.display = "inline-flex";
        const rerenderReader = async () => {
          const next = await apiJson("/api/reader/extract", "POST", {
            url,
            html: pageHtml,
            theme: readerPrefs.theme,
            font_size_px: readerPrefs.fontSizePx
          });
          if (window.__sgReaderPreviewSeq !== myReaderSeq) return;
          if (next && next.html && iframe) {
            iframe.setAttribute("sandbox", "");
            iframe.srcdoc = injectReaderTypographyCss(next.html, readerPrefs.font, readerPrefs.fontSizePx);
          }
        };
        const paintBar = () => {
          rBar.replaceChildren();
          const fontGrp = mk("div", "v3-reader-typo-group");
          [["sans", "Sans"], ["serif", "Serif"], ["mono", "Mono"]].forEach(([fk, fl]) => {
            const b = mk("button", "v3-reader-typo-btn" + (readerPrefs.font === fk ? " active" : ""), fl);
            b.type = "button";
            b.addEventListener("click", () => {
              readerPrefs.font = fk;
              paintBar();
              rerenderReader();
            });
            fontGrp.appendChild(b);
          });

          const sizeGrp = mk("div", "v3-reader-typo-group");
          const bMinus = mk("button", "v3-reader-typo-btn", "A-");
          bMinus.type = "button";
          bMinus.title = L("Decrease font size", "Réduire la taille du texte");
          bMinus.addEventListener("click", () => {
            readerPrefs.fontSizePx = Math.max(12, readerPrefs.fontSizePx - 2);
            paintBar();
            rerenderReader();
          });
          const szLbl = mk("span", "v3-reader-typo-size", readerPrefs.fontSizePx + "px");
          const bPlus = mk("button", "v3-reader-typo-btn", "A+");
          bPlus.type = "button";
          bPlus.title = L("Increase font size", "Agrandir la taille du texte");
          bPlus.addEventListener("click", () => {
            readerPrefs.fontSizePx = Math.min(32, readerPrefs.fontSizePx + 2);
            paintBar();
            rerenderReader();
          });
          sizeGrp.append(bMinus, szLbl, bPlus);

          const themeGrp = mk("div", "v3-reader-typo-group");
          [
            ["oled", "OLED"],
            ["sepia", L("Sepia", "Sépia")],
            ["light", L("Daylight", "Jour")]
          ].forEach(([tk, tl]) => {
            const b = mk("button", "v3-reader-typo-btn" + (readerPrefs.theme === tk ? " active" : ""), tl);
            b.type = "button";
            b.addEventListener("click", () => {
              readerPrefs.theme = tk;
              paintBar();
              rerenderReader();
            });
            themeGrp.appendChild(b);
          });

          rBar.append(fontGrp, sizeGrp, themeGrp);
        };
        paintBar();
      }
    }

    // --- 7. FIND IN PAGE (Ctrl+F — Docked 42px strip in bar-only mode so live page stays visible!) ---
    function updateFindMatchCount(count, activeOrdinal) {
      const badge = byId("find-in-page-count");
      if (!badge) return;
      const inp = byId("find-in-page-input");
      const query = inp ? String(inp.value || "") : "";
      if (!query) {
        badge.textContent = "";
        badge.classList.remove("no-match");
        return;
      }
      const total = Math.max(0, Number(count) || 0);
      if (total === 0) {
        badge.textContent = "0 / 0";
        badge.classList.add("no-match");
      } else {
        const active = Math.max(1, Math.min(total, Number(activeOrdinal) || 1));
        badge.textContent = `${active} / ${total}`;
        badge.classList.remove("no-match");
      }
    }

    function toggleFindMatchCase() {
      findMatchCase = !findMatchCase;
      const btn = byId("btn-find-case");
      if (btn) {
        btn.setAttribute("aria-pressed", findMatchCase ? "true" : "false");
        btn.classList.toggle("active", findMatchCase);
      }
      const inp = byId("find-in-page-input");
      if (inp && inp.value) {
        stepFind(true, false);
      }
    }

    function openFindBar() {
      const bar = byId("find-in-page-bar");
      const inp = byId("find-in-page-input");
      if (!bar || !inp) return;
      findBarOpen = true;
      bar.classList.add("open");
      syncChromeInsets();
      inp.focus();
      inp.select();
    }

    function stepFind(forward, isFindNext) {
      const inp = byId("find-in-page-input");
      if (!inp) return;
      const text = inp.value || "";
      if (!text) {
        const badge = byId("find-in-page-count");
        if (badge) {
          badge.textContent = "";
          badge.classList.remove("no-match");
        }
        sendNativeIpc({
          cmd: "find_in_page",
          text: "",
          forward: true,
          match_case: !!findMatchCase,
          find_next: false,
          stop: true
        });
        return;
      }
      const findNextFlag = typeof isFindNext === "boolean" ? isFindNext : true;
      sendNativeIpc({
        cmd: "find_in_page",
        text,
        forward: !!forward,
        match_case: !!findMatchCase,
        find_next: findNextFlag,
        stop: false
      });
    }

    // --- 7B. INTERACTIVE WORKSPACES HELPERS ---
    let workspacesCache = [];
    let activeWorkspaceId = "ws-main";

    async function ensureWorkspacesLoaded(force) {
      if (!force && workspacesCache.length > 0) return workspacesCache;
      const wss = await apiJson("/api/workspaces/list");
      if (wss && Array.isArray(wss.workspaces)) {
        workspacesCache = wss.workspaces.slice();
        if (wss.active_workspace_id && !workspacesCache.some((w) => w.id === activeWorkspaceId)) {
          activeWorkspaceId = String(wss.active_workspace_id);
        }
      }
      return workspacesCache;
    }

    function buildWorkspaceRecordPayload(base) {
      return {
        id: String(base.id || ("ws-" + Date.now().toString(36))),
        name: String(base.name || L("Workspace", "Espace")),
        icon: String(base.icon || "orbit"),
        accent_hex: String(base.accent_hex || "#F0B254"),
        theme_override: base.theme_override || null,
        container_id: base.container_id || null,
        mullvad_relay_override: base.mullvad_relay_override || null,
        routing_domains: Array.isArray(base.routing_domains) ? base.routing_domains : [],
        active_tab_index: Number(base.active_tab_index || 0),
        tabs: Array.isArray(base.tabs) ? base.tabs : [],
        groups: Array.isArray(base.groups) ? base.groups : [],
        split_layout: base.split_layout || null
      };
    }

    async function switchWorkspace(wsId) {
      await ensureWorkspacesLoaded(false);
      const target = workspacesCache.find((w) => w.id === wsId);
      if (!target) return false;
      activeWorkspaceId = target.id;
      if (target.theme_override && typeof applyCosmicTheme === "function") {
        applyCosmicTheme(target.theme_override);
      }
      renderWorkspacesListUI();
      showToast(L(`Workspace: ${target.name}`, `Espace de travail : ${target.name}`));
      return true;
    }

    async function cycleWorkspace(delta) {
      await ensureWorkspacesLoaded(false);
      if (workspacesCache.length <= 1) {
        showToast(L("Only one workspace active — create another in Settings > Profiles", "Un seul espace actif — créez-en un autre dans Paramètres > Profils"));
        return false;
      }
      const curIdx = Math.max(0, workspacesCache.findIndex((w) => w.id === activeWorkspaceId));
      const nextIdx = (curIdx + delta + workspacesCache.length) % workspacesCache.length;
      return switchWorkspace(workspacesCache[nextIdx].id);
    }

    async function createWorkspaceInteractive(customName) {
      await ensureWorkspacesLoaded(false);
      const name = String(customName || "").trim() || L(`Workspace ${workspacesCache.length + 1}`, `Espace ${workspacesCache.length + 1}`);
      const slug = "ws-" + Date.now().toString(36);
      const record = buildWorkspaceRecordPayload({ id: slug, name });
      const res = await apiJson("/api/workspaces/upsert", "POST", record);
      if (res && res.ok === false && res.error) {
        showToast(String(res.error));
        return false;
      }
      await ensureWorkspacesLoaded(true);
      activeWorkspaceId = record.id;
      renderWorkspacesListUI();
      showToast(L(`Workspace created: ${name}`, `Espace créé : ${name}`));
      return true;
    }

    function renderWorkspacesListUI() {
      const wl = byId("v3-workspaces-list");
      if (!wl) return;
      wl.textContent = "";
      const list = workspacesCache.length ? workspacesCache : [buildWorkspaceRecordPayload({ id: "ws-main", name: "Main" })];
      list.forEach((w) => {
        const isActive = w.id === activeWorkspaceId;
        const wrap = mk("span", "");
        wrap.style.cssText = "display:inline-flex;align-items:center;gap:4px;";
        const tabCount = Array.isArray(w.tabs) ? w.tabs.length : 0;
        const label = (isActive ? "● " : "") + (w.name || w.id) + (tabCount > 0 ? ` (${tabCount})` : "");
        const chip = mk("button", "v3-chip-btn" + (isActive ? " active" : ""), label);
        chip.type = "button";
        chip.dataset.workspaceId = w.id;
        chip.addEventListener("click", () => switchWorkspace(w.id));
        wrap.appendChild(chip);
        if (w.id !== "ws-main") {
          const del = mk("button", "v3-chip-btn", "×");
          del.type = "button";
          del.title = L("Remove workspace", "Retirer l'espace");
          del.style.cssText = "padding:0 6px;";
          del.addEventListener("click", async (ev) => {
            ev.stopPropagation();
            await apiJson("/api/workspaces/delete", "POST", { id: w.id }).catch(() => null);
            workspacesCache = workspacesCache.filter((x) => x.id !== w.id);
            if (activeWorkspaceId === w.id) {
              activeWorkspaceId = (workspacesCache[0] && workspacesCache[0].id) || "ws-main";
            }
            renderWorkspacesListUI();
            showToast(L(`Workspace removed: ${w.name}`, `Espace retiré : ${w.name}`));
          });
          wrap.appendChild(del);
        }
        wl.appendChild(wrap);
      });

      const addForm = mk("div", "sg-inline-form");
      addForm.style.cssText = "width:100%;margin-top:8px;";
      const wsInp = mk("input", "sheet-search");
      wsInp.type = "text";
      wsInp.style.cssText = "flex:1;min-width:140px;";
      wsInp.placeholder = L("New workspace name (Work, Research...)", "Nom du nouvel espace (Travail, Recherche...)");
      const addBtn = mk("button", "v3-chip-btn", L("+ New Workspace", "+ Nouvel espace"));
      addBtn.type = "button";
      const submitNewWs = async () => {
        const nm = String(wsInp.value || "").trim();
        wsInp.value = "";
        await createWorkspaceInteractive(nm);
      };
      addBtn.addEventListener("click", submitNewWs);
      wsInp.addEventListener("keydown", (ev) => { if (ev.key === "Enter") { ev.preventDefault(); submitNewWs(); } });
      addForm.append(wsInp, addBtn);
      wl.appendChild(addForm);
    }

    // --- 8. NEW SETTINGS PANES LOADER ---
    async function loadSettingsPane(sec) {
      if (sec === "profiles") {
        const [profs, conts] = await Promise.all([
          apiJson("/api/profiles/list"),
          apiJson("/api/containers/list"),
          ensureWorkspacesLoaded(true)
        ]);
        const pl = byId("v3-profiles-list");
        if (pl) {
          pl.textContent = "";
          (profs.profiles || []).forEach((p) => {
            const b = mk("button", "v3-chip-btn", (p.id === profs.active_profile_id ? "● " : "") + p.name + " (" + p.id + ")");
            b.addEventListener("click", async () => { await apiJson("/api/profiles/switch", "POST", { id: p.id }); loadSettingsPane("profiles"); });
            pl.appendChild(b);
          });
        }
        const cl = byId("v3-containers-list");
        if (cl) {
          cl.textContent = "";
          (conts.containers || []).forEach((c) => cl.appendChild(mk("div", "omni-item-sub", "● " + c.name + " [" + c.id + "]")));
        }
        renderWorkspacesListUI();
      } else if (sec === "performance") {
        const [st, dns] = await Promise.all([apiJson("/api/performance/status"), apiJson("/api/dns/presets")]);
        if (st && st.telemetry && typeof st.telemetry === "object") livePowerTelemetry = st.telemetry;
        if (st && typeof st.power_saver_policy === "string" && st.power_saver_policy) powerSaverPolicy = st.power_saver_policy;
        if (st && typeof st.power_saver_mode === "boolean") powerSaverMode = st.power_saver_mode;
        if (typeof window.__sgSyncPowerSaverUI === "function") window.__sgSyncPowerSaverUI();
        const out = byId("v3-perf-status");
        if (out) out.textContent = JSON.stringify(st, null, 2);
        const dp = byId("v3-dns-presets");
        if (dp) {
          dp.textContent = "";
          const activeEndpoint = String((visualRegistryState && visualRegistryState["network.dns.primary_doq_endpoint"]) || "");
          const dnsBtns = [];
          (dns.presets || []).forEach((p) => {
            if (!p || !p.display_name) return;
            const endpoint = String(p.endpoint_url || "");
            const isActive = !!(endpoint && activeEndpoint && endpoint === activeEndpoint);
            const btn = mk("button", "v3-chip-btn" + (isActive ? " active" : ""), p.display_name);
            btn.type = "button";
            btn.dataset.dnsPreset = String(p.preset || "");
            if (endpoint) btn.title = endpoint;
            btn.addEventListener("click", async () => {
              if (!endpoint) return;
              const res = await apiJson("/api/settings/set", "POST", {
                key: "network.dns.primary_doq_endpoint",
                type: "Text",
                val: endpoint
              });
              if (res && res.ok === false && res.error) {
                showToast(String(res.error));
                return;
              }
              if (visualRegistryState) visualRegistryState["network.dns.primary_doq_endpoint"] = endpoint;
              dnsBtns.forEach((b) => b.classList.toggle("active", b === btn));
              showToast(L(`Encrypted DNS set: ${p.display_name}`, `DNS chiffré défini : ${p.display_name}`));
            });
            dnsBtns.push(btn);
            dp.appendChild(btn);
          });
        }
      } else if (sec === "ecosystem") {
        const [us, pwas] = await Promise.all([apiJson("/api/userscripts/list"), apiJson("/api/pwa/list")]);
        const ul = byId("v3-userscripts-list");
        if (ul) {
          ul.textContent = "";
          (us.scripts || []).forEach((s) => {
            if (!s) return;
            const sName = (s.meta && s.meta.name) || s.id || "Userscript";
            ul.appendChild(mk("div", "omni-item-sub", (s.enabled ? "✓ " : "○ ") + sName + " (" + (s.id || "") + ")"));
          });
        }
        const pl = byId("v3-pwa-list");
        if (pl) {
          pl.textContent = "";
          (pwas.apps || []).forEach((a) => pl.appendChild(mk("div", "omni-item-sub", "▣ " + (a.manifest && a.manifest.name) + " — " + (a.manifest && a.manifest.start_url))));
        }
      } else if (sec === "sync") {
        const st = await apiJson("/api/sync/status");
        const el = byId("v3-sync-status");
        if (el) el.textContent = st.linked ? ("Linked Chain: " + st.chain_id + " · Device: " + st.device_id + " · Peers: " + (st.devices || []).length) : "Not linked (Zero-Knowledge local only)";
      } else if (sec === "internals") {
        const [urls, fl, kb] = await Promise.all([
          apiJson("/api/internal/urls"),
          apiJson("/api/internal/flags"),
          apiJson("/api/keybinds/list")
        ]);
        const il = byId("v3-internal-links");
        if (il) {
          il.textContent = "";
          (urls.pages || []).slice(0, 24).forEach((p) => {
            const b = mk("button", "v3-chip-btn", p.url);
            b.addEventListener("click", () => openInternalPage(p.slug));
            il.appendChild(b);
          });
        }
        const flEl = byId("v3-flags-list");
        if (flEl) {
          flEl.textContent = "";
          (fl.flags || []).forEach((f) => {
            const row = mk("div", "omni-item");
            row.appendChild(mk("div", "omni-item-title", f.title + " (" + f.id + ")"));
            const sel = mk("select", "v3-chip-btn");
            (f.options || []).forEach((opt, oi) => {
              const o = mk("option", "", opt);
              o.value = String(oi);
              if (oi === f.current_index) o.selected = true;
              sel.appendChild(o);
            });
            sel.addEventListener("change", async () => {
              await apiJson("/api/flags/set", "POST", { id: f.id, option_index: Number(sel.value) });
              showToast("Flag updated: " + f.id);
            });
            row.appendChild(sel);
            flEl.appendChild(row);
          });
        }
        const kbEl = byId("v3-keybinds-summary");
        const conflictsCount = (kb.conflicts || []).length;
        if (kbEl) {
          kbEl.textContent = L(
            `Active preset: ${kb.preset || "chrome_edge"} · Bound commands: ${Object.keys(kb.bindings || {}).length} · Conflicts: ${conflictsCount}`,
            `Profil actif : ${kb.preset || "chrome_edge"} · Commandes liées : ${Object.keys(kb.bindings || {}).length} · Conflits : ${conflictsCount}`
          );
        }
        window.__sgKeybindData = kb;
        if (typeof window.__sgRenderKeybindsEditor === "function") {
          window.__sgRenderKeybindsEditor(kb);
        }
        if (typeof window.__sgUpgradeSelects === "function") {
          window.__sgUpgradeSelects(byId("pane-internals"));
        }
      }
    }

    // Wire buttons & events
    byId("v3-overlay-scrim")?.addEventListener("click", () => closeAllV3Popups(false));
    byId("btn-tab-search-chevron")?.addEventListener("click", openTabSearch);
    byId("btn-v3-sidebar")?.addEventListener("click", toggleSidebar);
    byId("btn-v3-sb-close")?.addEventListener("click", toggleSidebar);
    document.addEventListener("mousedown", (ev) => {
      maybeAutoCollapseSidebar(ev && ev.target);
    });
    window.addEventListener("blur", () => {
      if (sbMode === "auto" && sbOpen) {
        setSidebarOpen(false);
      }
    });
    setSidebarMode(sbMode, { persist: false, syncRegistry: false, applyVisibility: true });
    if (!readPersistedSidebarMode()) {
      apiJson("/api/settings/query?cat=&q=ui.sidebar.&scroll=0&height=400&row_h=40").then((vp) => {
        if (!vp || !Array.isArray(vp.rows)) return;
        let anyMod = false;
        const reg = {};
        for (const row of vp.rows) {
          if (row && (row.key === "ui.sidebar.enabled" || row.key === "ui.sidebar.auto_hide_enabled")) {
            reg[row.key] = row.val_raw;
            if (row.is_modified) anyMod = true;
          }
        }
        if (anyMod) syncSidebarModeFromRegistry(reg);
      }).catch(() => {});
    }
    byId("btn-v3-vertical-tabs")?.addEventListener("click", toggleVerticalTabs);
    byId("btn-v3-split-view")?.addEventListener("click", toggleSplitView);
    byId("btn-v3-downloads")?.addEventListener("click", (e) => {
      if (typeof window.__sgOpenFloatingPopover === "function") {
        window.__sgOpenFloatingPopover(e.currentTarget, "downloads", 410, 490, {});
      } else {
        openPopover("downloads");
      }
    });
    byId("btn-v3-media")?.addEventListener("click", (e) => {
      if (typeof window.__sgOpenFloatingPopover === "function") {
        const mediaHints = tabs.filter(t => t && t.url && !t.unloaded && (
          t.audible
          || t.audioMuted
          || t.mediaTimeSec > 0
          || /\b(youtube\.com|youtu\.be|twitch\.tv|spotify\.com|soundcloud\.com|music\.youtube\.com|netflix\.com|vimeo\.com|deezer\.com|dailymotion\.com|kick\.com|tiktok\.com)\b/i.test(t.url)
        )).map(t => ({
          id: t.id,
          title: t.title || deriveTitleFromUrl(t.url),
          url: t.url,
          host: extractCleanHost(t.url),
          muted: !!t.audioMuted
        }));
        window.__sgOpenFloatingPopover(e.currentTarget, "media", 360, 400, { media_tabs: mediaHints });
      } else {
        openPopover("media");
      }
    });
    byId("btn-qr-share")?.addEventListener("click", (e) => {
      if (typeof window.__sgOpenFloatingPopover === "function") {
        const t = getActiveTab();
        window.__sgOpenFloatingPopover(e.currentTarget, "qr", 290, 320, { url: (t && t.url) || "https://singularity.browser" }, { alignCenter: true });
      } else {
        openPopover("qr");
      }
    });
    byId("btn-reader-mode")?.addEventListener("click", openReaderPreview);
    byId("btn-v3-internal-close")?.addEventListener("click", closeInternalPage);
    byId("v3-internal-iframe")?.addEventListener("load", () => {
      try {
        const iframe = byId("v3-internal-iframe");
        if (iframe && iframe.contentWindow) {
          iframe.contentWindow.postMessage({
            type: "sg-theme",
            theme: activeThemeId,
            surface_mode: activeSurfaceMode
          }, "*");
        }
      } catch (_) {}
    });
    byId("btn-find-case")?.addEventListener("click", toggleFindMatchCase);
    byId("btn-find-prev")?.addEventListener("click", () => stepFind(false, true));
    byId("btn-find-next")?.addEventListener("click", () => stepFind(true, true));
    byId("btn-find-close")?.addEventListener("click", () => closeFindBar(false));
    byId("find-in-page-input")?.addEventListener("input", () => stepFind(true, false));
    byId("find-in-page-input")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); stepFind(!e.shiftKey, true); }
      else if (e.key === "Escape") {
        e.preventDefault();
        e.stopImmediatePropagation();
        e.stopPropagation();
        closeFindBar(false);
        return;
      }
    });
    byId("command-palette-input")?.addEventListener("input", (e) => {
      const qVal = e.currentTarget.value;
      clearTimeout(paletteDebounceTimer);
      if (paletteAbort) {
        try { paletteAbort.abort(); } catch (_) {}
        paletteAbort = null;
      }
      paletteDebounceTimer = setTimeout(() => {
        paletteDebounceTimer = 0;
        queryPalette(qVal);
      }, 120);
    });
    byId("command-palette-input")?.addEventListener("keydown", (e) => {
      handleModalListKeydown(e, () => palEntries, () => palSelIdx, (i) => { palSelIdx = i; });
    });
    byId("tab-search-input")?.addEventListener("input", (e) => renderTabSearch(e.currentTarget.value));
    byId("tab-search-input")?.addEventListener("keydown", (e) => {
      handleModalListKeydown(e, () => tabSearchEntries, () => tabSearchSelIdx, (i) => { tabSearchSelIdx = i; });
    });
    byId("btn-command-palette-close")?.addEventListener("click", () => closeAllV3Popups(false));
    byId("btn-tab-search-close")?.addEventListener("click", () => closeAllV3Popups(false));
    byId("command-palette-modal")?.addEventListener("click", (e) => { if (e.target === e.currentTarget) closeAllV3Popups(false); });
    byId("tab-search-modal")?.addEventListener("click", (e) => { if (e.target === e.currentTarget) closeAllV3Popups(false); });
    byId("v3-internal-frame-modal")?.addEventListener("click", (e) => { if (e.target === e.currentTarget) closeInternalPage(); });

    const INTERNAL_IFRAME_API_ALLOWLIST = new Map([
      ["/api/flags/reset_all", new Set(["POST"])],
      ["/api/flags/set", new Set(["POST"])],
      ["/api/process/action", new Set(["POST"])],
      ["/api/dns/clear_cache", new Set(["POST"])],
      ["/api/crashes/purge", new Set(["POST"])],
      ["/api/internal/components", new Set(["GET"])],
      ["/api/tracing/toggle", new Set(["POST"])],
      ["/api/tabs/discard", new Set(["POST"])],
      ["/api/omnibox/suggest", new Set(["GET"])],
      ["/api/devtools/inspect", new Set(["POST"])],
      ["/api/shields/logger_toggle", new Set(["POST"])],
      ["/api/settings/reset_key", new Set(["POST"])],
      ["/api/pwa/launch", new Set(["POST"])],
      ["/api/pwa/uninstall", new Set(["POST"])],
      ["/api/userscripts/toggle", new Set(["POST"])],
      ["/api/userscripts/delete", new Set(["POST"])],
      ["/api/security/cert_bypass", new Set(["POST"])],
      ["/api/security/allow_http_once", new Set(["POST"])],
      ["/api/downloads/list", new Set(["GET"])],
      ["/api/downloads/action", new Set(["POST"])],
      ["/api/history/query", new Set(["GET"])],
      ["/api/history/delete_batch", new Set(["POST"])],
      ["/api/history/delete", new Set(["POST"])],
      ["/api/history/delete_range", new Set(["POST"])],
      ["/api/history/clear", new Set(["POST"])],
    ]);

    // Authenticated postMessage relay for sandboxed browser:// pages inside #v3-internal-iframe
    window.addEventListener("message", async (ev) => {
      const modal = byId("v3-internal-frame-modal");
      const iframe = byId("v3-internal-iframe");
      if (!modal || !modal.classList.contains("open")) return;
      if (!iframe || !iframe.contentWindow || ev.source !== iframe.contentWindow) return;
      if (ev.origin !== "null" || iframe.hasAttribute("srcdoc")) return;
      const msg = ev.data;
      if (!msg || typeof msg !== "object") return;
      if (msg.type === "sg-open-internal") {
        const rawSlug = String(msg.slug || "").replace(/^(browser|singularity|chrome):\/\//i, "").replace(/^\/+/, "");
        if (/^[a-z0-9][a-z0-9/_-]{0,63}$/i.test(rawSlug) && !rawSlug.includes("..")) {
          const slugLower = rawSlug.toLowerCase().split("/")[0];
          if (slugLower === "start" || slugLower === "newtab" || slugLower === "ntp") {
            closeInternalPage();
            if (typeof openUrlInActiveTab === "function") openUrlInActiveTab("singularity://newtab");
            else if (typeof syncViewportToActiveTab === "function") syncViewportToActiveTab("view");
            return;
          }
          if (slugLower === "settings") {
            closeInternalPage();
            if (typeof openSheet === "function") openSheet("general");
            else if (typeof handleBrowserShortcut === "function") handleBrowserShortcut("open_settings", 0);
            return;
          }
          if (slugLower === "bookmarks") {
            closeInternalPage();
            if (typeof openSheet === "function") openSheet("bookmarks");
            else if (typeof handleBrowserShortcut === "function") handleBrowserShortcut("open_bookmarks_manager", 0);
            return;
          }
          if (slugLower === "collections" || slugLower === "notes" || slugLower === "reading-list") {
            closeInternalPage();
            const sbTab = slugLower === "reading-list" ? "reading" : slugLower;
            if (typeof setSidebarOpen === "function") setSidebarOpen(true);
            if (typeof renderSidebarPanel === "function") renderSidebarPanel(sbTab);
            return;
          }
          if (slugLower === "sessions") {
            closeInternalPage();
            if (typeof openSheet === "function") openSheet("general");
            return;
          }
          if (slugLower === "reader") {
            closeInternalPage();
            if (typeof openReaderPreview === "function") openReaderPreview();
            return;
          }
          if (slugLower === "pdf" || slugLower === "capture-editor") {
            closeInternalPage();
            return;
          }
          openInternalPage(rawSlug);
        }
        return;
      }
      if (msg.type !== "sg-internal-api") return;
      const reqId = typeof msg.reqId === "string" ? msg.reqId.slice(0, 128) : "";
      const reply = (payload) => {
        try {
          if (iframe.contentWindow && ev.source === iframe.contentWindow) {
            ev.source.postMessage(Object.assign({ type: "sg-internal-api-reply", reqId }, payload), "*");
          }
        } catch (_) {}
      };
      if (typeof msg.path !== "string" || !msg.path.startsWith("/api/") || msg.path.includes("\\") || /(?:^|\/)\.\.(?:\/|$)|%2e/i.test(msg.path)) {
        reply({ ok: false, status: 403, data: null, error: "Forbidden API path" });
        return;
      }
      let parsedUrl;
      try {
        parsedUrl = new URL(msg.path, window.location.origin);
      } catch (_) {
        reply({ ok: false, status: 400, data: null, error: "Invalid API path" });
        return;
      }
      if (parsedUrl.origin !== window.location.origin) {
        reply({ ok: false, status: 403, data: null, error: "Cross-origin path denied" });
        return;
      }
      const method = (typeof msg.method === "string" && msg.method.trim())
        ? msg.method.trim().toUpperCase()
        : "POST";
      const allowedMethods = INTERNAL_IFRAME_API_ALLOWLIST.get(parsedUrl.pathname);
      if (!allowedMethods || !allowedMethods.has(method)) {
        reply({ ok: false, status: 403, data: null, error: "API route not permitted for internal iframe" });
        return;
      }
      const safePath = parsedUrl.pathname + parsedUrl.search;
      try {
        const bodyData = msg.payload !== undefined ? msg.payload : msg.body;
        let res;
        if (method === "GET") {
          res = await apiFetch(safePath, { method: "GET" });
        } else {
          const parsedBody = typeof bodyData === "string" ? JSON.parse(bodyData || "{}") : (bodyData !== undefined ? bodyData : {});
          res = await apiPost(safePath, parsedBody);
        }
        const rawText = await res.text();
        let data = rawText;
        try {
          data = rawText ? JSON.parse(rawText) : null;
        } catch (_) {
          data = rawText;
        }
        const errMsg = res.ok
          ? null
          : ((data && typeof data === "object" && data.error) ? String(data.error) : (rawText || ("HTTP " + res.status)));
        reply({ ok: res.ok, status: res.status, data, error: errMsg });
      } catch (err) {
        reply({ ok: false, status: 0, data: null, error: String(err) });
      }
    });
    document.querySelectorAll(".v3-sb-tab[data-sb]").forEach((b) => b.addEventListener("click", () => renderSidebarPanel(b.dataset.sb)));
    document.querySelectorAll("[data-perf-preset]").forEach((b) => b.addEventListener("click", async () => {
      const resp = await apiJson("/api/performance/profile", "POST", { preset: b.dataset.perfPreset });
      if (resp && typeof resp.power_saver_mode === "boolean") {
        powerSaverMode = resp.power_saver_mode;
        sendNativeIpc({ cmd: "set_power_saver", enabled: powerSaverMode });
        if (typeof window.__sgSyncPowerSaverUI === "function") window.__sgSyncPowerSaverUI();
        if (powerSaverMode && typeof sweepInactiveTabsForRam === "function") sweepInactiveTabsForRam();
      }
      loadSettingsPane("performance");
      showToast(L("Performance profile: ", "Profil de performance : ") + b.dataset.perfPreset);
    }));
    document.querySelectorAll("[data-kb-preset]").forEach((b) => b.addEventListener("click", async () => {
      await apiJson("/api/keybinds/preset", "POST", { preset: b.dataset.kbPreset });
      loadSettingsPane("internals");
      showToast("Keymap preset: " + b.dataset.kbPreset);
    }));
    byId("btn-v3-create-profile")?.addEventListener("click", async () => {
      const name = (byId("v3-new-profile-name")?.value || "").trim();
      if (!name) return;
      await apiJson("/api/profiles/create", "POST", { name });
      loadSettingsPane("profiles");
    });
    byId("btn-v3-shred-site")?.addEventListener("click", async () => {
      const domain = (byId("v3-shred-domain")?.value || "").trim();
      if (!domain) return;
      const r = await apiJson("/api/privacy/shred_site", "POST", { domain });
      showToast("Shredded " + domain + " (" + (r.history_removed || 0) + " visits)");
    });
    byId("btn-v3-dns-clear")?.addEventListener("click", async () => {
      await apiJson("/api/dns/clear_cache", "POST", {});
      showToast("DNS cache cleared");
    });
    byId("btn-v3-tab-organize")?.addEventListener("click", async () => {
      const r = await apiJson("/api/tabs/organize_suggest");
      const out = byId("v3-tab-org-out");
      if (out) { out.style.display = "block"; out.textContent = JSON.stringify(r, null, 2); }
    });
    byId("btn-v3-install-us")?.addEventListener("click", async () => {
      const source = byId("v3-userscript-src")?.value || "";
      const r = await apiJson("/api/userscripts/install", "POST", { source });
      showToast(r.ok ? "Userscript installed" : (r.error || "Install failed"));
      loadSettingsPane("ecosystem");
    });
    byId("btn-v3-install-pwa")?.addEventListener("click", async () => {
      const url = byId("v3-pwa-url")?.value || "";
      const title = byId("v3-pwa-title")?.value || "App";
      const r = await apiJson("/api/pwa/install", "POST", { url, title });
      showToast(r.ok ? "PWA installed" : (r.error || "Install failed"));
      loadSettingsPane("ecosystem");
    });
    byId("btn-v3-tr-run")?.addEventListener("click", async () => {
      const text = byId("v3-tr-input")?.value || "";
      if (!text.trim()) return;
      const det = await apiJson("/api/translate/detect", "POST", { text });
      if (!det || !det.language) {
        showToast((det && det.error) || L("Translation detection failed", "Échec de la détection de langue"));
        return;
      }
      const target = det.language === "fr" ? "en" : "fr";
      const tr = await apiJson("/api/translate/batch", "POST", { source_lang: det.language, target_lang: target, segments: [text] });
      const out = byId("v3-tr-out");
      if (out) out.textContent = "[" + det.language + " -> " + target + "] " + ((tr.segments && tr.segments[0]) || "");
    });
    let syncWordsAutoClearTimer = null;
    function clearSyncRecoveryDom() {
      if (syncWordsAutoClearTimer) {
        clearTimeout(syncWordsAutoClearTimer);
        syncWordsAutoClearTimer = null;
      }
      const out = byId("v3-sync-words-out");
      if (out) {
        out.textContent = "";
        out.style.display = "none";
      }
      const inp = byId("v3-sync-phrase");
      if (inp) inp.value = "";
    }
    byId("btn-v3-sync-create")?.addEventListener("click", async () => {
      const r = await apiJson("/api/sync/create_chain", "POST", { device_name: "Singularity Desktop" });
      const out = byId("v3-sync-words-out");
      if (out && r.ok) {
        if (syncWordsAutoClearTimer) clearTimeout(syncWordsAutoClearTimer);
        out.style.display = "block";
        out.textContent = "24-Word Permanent Key:\n" + r.permanent_24_words + "\n\nToday's 25-Word Enrollment Phrase:\n" + r.daily_25_words;
        syncWordsAutoClearTimer = setTimeout(() => {
          clearSyncRecoveryDom();
        }, 60000);
      }
      loadSettingsPane("sync");
    });
    byId("btn-v3-sync-join")?.addEventListener("click", async () => {
      const inp = byId("v3-sync-phrase");
      const phrase = inp ? inp.value : "";
      try {
        const r = await apiJson("/api/sync/join_chain", "POST", { phrase, device_name: "Singularity Desktop" });
        showToast(r.ok ? "Joined sync chain!" : (r.error || "Invalid phrase"));
        loadSettingsPane("sync");
      } finally {
        if (inp) inp.value = "";
      }
    });
    byId("btn-v3-sync-leave")?.addEventListener("click", async () => {
      clearSyncRecoveryDom();
      await apiJson("/api/sync/leave_chain", "POST", {});
      clearSyncRecoveryDom();
      loadSettingsPane("sync");
    });
    byId("btn-v3-flags-reset")?.addEventListener("click", async () => {
      await apiJson("/api/flags/reset_all", "POST", {});
      loadSettingsPane("internals");
      showToast("All flags reset to default");
    });

    document.addEventListener("keydown", (e) => {
      if (tutorialMandatoryLock && anyModalOpen()) {
        return;
      }
      if (e.key === "Escape") {
        if (closeAllV3Popups(false) || closeFindBar(false) || closeInternalPage()) {
          e.preventDefault();
          e.stopImmediatePropagation();
          e.stopPropagation();
          return;
        }
      } else if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        openPalette();
      } else if (e.key === "F2" && !e.ctrlKey && !e.altKey && !e.metaKey && !e.shiftKey) {
        const tgt = e.target || document.activeElement;
        const tag = tgt && tgt.tagName ? String(tgt.tagName).toUpperCase() : "";
        const isEditable = !!(tgt && (
          tag === "INPUT"
          || tag === "TEXTAREA"
          || tgt.isContentEditable
          || (typeof tgt.closest === "function" && tgt.closest("[contenteditable='true'],[contenteditable='']"))
        ));
        if (!isEditable) {
          e.preventDefault();
          openPalette();
        }
      } else if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === "a") {
        e.preventDefault();
        openTabSearch();
      } else if (e.key === "F4" && !e.ctrlKey && !e.altKey) {
        e.preventDefault();
        toggleSidebar();
      } else if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "f") {
        e.preventDefault();
        openFindBar();
      } else if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "j") {
        e.preventDefault();
        openPopover("downloads");
      } else if (e.key === "F9" && !e.ctrlKey && !e.altKey) {
        e.preventDefault();
        openReaderPreview();
      }
    });

    window.__v3 = {
      openPalette,
      executePaletteCommand,
      openTabSearch,
      toggleSidebar,
      setSidebarOpen,
      setSidebarMode,
      getSidebarMode: () => sbMode,
      isSidebarOpen: () => !!sbOpen,
      syncSidebarModeFromRegistry,
      maybeAutoCollapseSidebar,
      onDownloadUpdate: patchSidebarDownloadInPlace,
      toggleVerticalTabs,
      toggleSplitView,
      syncSplitBarTabs,
      onTabClosedInSplit,
      openUrlInSplitRight,
      isSplitActive: () => !!splitActive,
      isVerticalTabsEnabled: () => !!verticalMode,
      openFindBar,
      closeFindBar,
      stepFind,
      onFindResult: updateFindMatchCount,
      toggleFindMatchCase,
      openPopover,
      openReaderPreview,
      openInternalPage,
      closeInternalPage,
      clearSyncRecoveryDom,
      loadSettingsPane,
      renderVerticalRail,
      updateSingleVerticalTab,
      closeAllV3Popups,
      syncOverlayState,
      syncChromeInsets,
      refreshNtpRecentLinks,
      recordUrlUsage,
      bookmarkAllTabs: async () => {
        const liveTabs = tabs
          .filter(t => t && t.url && /^https?:\/\//i.test(t.url))
          .map(t => ({ title: t.title || t.url, url: t.url }));
        const r = await apiJson("/api/bookmarks/bookmark_all_tabs", "POST", {
          folder_name: "Session " + new Date().toLocaleDateString(),
          tabs: liveTabs
        });
        showToast("Bookmarked " + (r.count || 0) + " tabs");
      },
      toggleActiveMute: () => {
        const activeTab = getActiveTab();
        const tabId = activeTab ? activeTab.id : activeTabId;
        const nextMuted = !(activeTab ? !!activeTab.audioMuted : !!activeMuted);
        if (activeTab) {
          activeTab.audioMuted = nextMuted;
          updateSingleTabPill(activeTab);
        }
        activeMuted = nextMuted;
        syncActiveMuteVisualState(activeTab);
        sendNativeIpc({ cmd: "set_tab_audio_muted", tab_id: tabId, muted: nextMuted });
        showToast(nextMuted ? L("Tab muted", "Onglet coupé") : L("Tab unmuted", "Son de l'onglet rétabli"));
      }
    };
  })();

  /* ============================================================================
   * SINGULARITY SATISFYING MOTION ENGINE (RIPPLES, SPRING MICRO-INTERACTIONS)
   * ============================================================================ */
  (function initSingularitySatisfyingMotion() {
    const RIPPLE_SEL = ".btn-primary, .btn-subtle, .v3-chip-btn, .toggle-pill, .sheet-tab-btn, .v3-sb-tab, .eng-choice, .ntp-bm-action-btn, .theme-card";
    let loadFadeTimer = null;
    let statusHideTimer = null;

    const triggerOneShot = (el, cls, fallbackMs) => {
      if (!el) return;
      el.classList.remove(cls);
      void el.offsetWidth;
      el.classList.add(cls);
      const cleanup = () => el.classList.remove(cls);
      el.addEventListener("animationend", cleanup, { once: true });
      setTimeout(cleanup, fallbackMs || 650);
    };

    document.addEventListener("pointerdown", (ev) => {
      if (ev.button !== 0 || !ev.target || !ev.target.closest) return;
      const host = ev.target.closest(RIPPLE_SEL);
      if (!host || host.disabled) return;
      const rect = host.getBoundingClientRect();
      if (rect.width < 12 || rect.height < 12) return;
      const r = document.createElement("span");
      r.className = "sg-ripple";
      r.style.left = Math.round(ev.clientX - rect.left) + "px";
      r.style.top = Math.round(ev.clientY - rect.top) + "px";
      host.appendChild(r);
      const rm = () => { if (r.parentNode) r.parentNode.removeChild(r); };
      r.addEventListener("animationend", rm, { once: true });
      setTimeout(rm, 520);
    }, { passive: true });

    document.addEventListener("click", (ev) => {
      if (!ev.target || !ev.target.closest) return;
      const tog = ev.target.closest(".toggle-pill");
      if (tog) triggerOneShot(tog, "toggling", 340);
      const reloadBtn = ev.target.closest("#btn-reload-page");
      if (reloadBtn && reloadBtn.dataset.loading !== "1") triggerOneShot(reloadBtn, "spinning", 640);
      const starBtn = ev.target.closest("#btn-bookmark-star");
      if (starBtn) triggerOneShot(starBtn, "star-pop", 560);
    }, true);

    const ntpCluster = document.querySelector(".ntp-cluster");
    if (ntpCluster) {
      ntpCluster.classList.add("ntp-animate");
    }

    function setLoadProgress(p) {
      const bar = document.getElementById("v3-load-progress");
      if (!bar) return;
      clearTimeout(loadFadeTimer);
      const clamped = Math.max(0, Math.min(1, Number(p) || 0));
      if (clamped <= 0.01) {
        bar.classList.remove("loading");
        bar.style.transform = "scaleX(0)";
        return;
      }
      bar.classList.add("loading");
      bar.style.transform = "scaleX(" + Math.max(0.08, clamped).toFixed(3) + ")";
      if (clamped >= 0.995) {
        loadFadeTimer = setTimeout(() => {
          bar.classList.remove("loading");
          setTimeout(() => {
            if (!bar.classList.contains("loading")) bar.style.transform = "scaleX(0)";
          }, 280);
        }, 180);
      }
    }

    function setStatusBubble(text) {
      const el = document.getElementById("v3-status-bubble");
      if (!el) return;
      clearTimeout(statusHideTimer);
      const clean = String(text || "").trim();
      if (!clean) {
        el.classList.remove("visible");
        return;
      }
      el.textContent = clean;
      el.classList.add("visible");
      statusHideTimer = setTimeout(() => el.classList.remove("visible"), 4500);
    }

    window.__sgMotion = {
      setLoadProgress,
      setStatusBubble,
      spinReload: () => triggerOneShot(document.getElementById("btn-reload-page"), "spinning", 640),
      popBookmarkStar: () => triggerOneShot(document.getElementById("btn-bookmark-star"), "star-pop", 560),
    };
  })();

  // Hard drop guard on `ui_browser`: prevents Chromium's default drop-to-navigate from ever
  // replacing the chrome shell (tabs, omnibar, window controls) while enabling seamless,
  // security-hardened drag-and-drop of web images, local PC images, and links onto specific
  // tabs, tab strip / `+`, vertical rail, omnibar, New Tab Page, or OLED image viewer.
  // Tab drag-and-drop uses Pointer Events and is completely unaffected.
  (function wireUiBrowserDropGuard() {
    if (IS_POPOVER_MODE) return;
    const MAX_DROPPED_FILES = 8;
    const MAX_DROPPED_FILE_BYTES = 50 * 1024 * 1024;
    const MAX_DROPPED_SVG_BYTES = 8 * 1024 * 1024;
    const ALLOWED_IMAGE_EXT_RE = /\.(png|jpe?g|webp|gif|bmp|ico|avif|svg)$/i;
    const SAFE_RASTER_DATA_IMG_RE = /^data:image\/(png|jpeg|jpg|webp|gif|bmp|avif|x-icon|vnd\.microsoft\.icon);base64,[A-Za-z0-9+/=\s]+$/i;
    let activeDropHighlight = null;

    function clearDropHighlight() {
      if (activeDropHighlight && activeDropHighlight.el) {
        activeDropHighlight.el.classList.remove(activeDropHighlight.cls);
      }
      activeDropHighlight = null;
    }

    function setDropHighlight(el, cls) {
      if (activeDropHighlight && activeDropHighlight.el === el && activeDropHighlight.cls === cls) {
        return;
      }
      clearDropHighlight();
      if (el && cls) {
        el.classList.add(cls);
        activeDropHighlight = { el, cls };
      }
    }

    function isEditableDropTarget(target) {
      if (!target || target.nodeType !== 1) return false;
      const el = target.closest ? target.closest("input, textarea, [contenteditable]") : target;
      if (!el) return false;
      const tag = (el.tagName || "").toUpperCase();
      if (tag === "INPUT" || tag === "TEXTAREA") {
        return !el.disabled && !el.readOnly;
      }
      return el.isContentEditable === true || el.getAttribute("contenteditable") === "true";
    }

    function isFileInputTarget(target) {
      return !!(target && target.nodeType === 1 && target.tagName === "INPUT" && target.type === "file");
    }

    function isSafeExternalHttpUrl(raw) {
      if (!raw || !/^https?:\/\//i.test(raw)) return false;
      if (/[\x00-\x1f\x7f]/.test(raw)) return false;
      try {
        const parsed = new URL(raw);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
        if (window.location && window.location.origin && parsed.origin === window.location.origin) {
          return false;
        }
        return true;
      } catch (_) {
        return false;
      }
    }

    function isSafeRasterDataImageUrl(raw) {
      if (typeof raw !== "string") return false;
      const t = raw.trim();
      return t.length > 22 && t.length <= 32 * 1024 * 1024 && SAFE_RASTER_DATA_IMG_RE.test(t);
    }

    function detectClientImageMagicMime(u8) {
      if (!u8 || u8.length < 4) return "";
      if (u8.length >= 8 && u8[0] === 0x89 && u8[1] === 0x50 && u8[2] === 0x4E && u8[3] === 0x47
        && u8[4] === 0x0D && u8[5] === 0x0A && u8[6] === 0x1A && u8[7] === 0x0A) {
        return "image/png";
      }
      if (u8[0] === 0xFF && u8[1] === 0xD8 && u8[2] === 0xFF) return "image/jpeg";
      if (u8.length >= 6 && u8[0] === 0x47 && u8[1] === 0x49 && u8[2] === 0x46 && u8[3] === 0x38
        && (u8[4] === 0x37 || u8[4] === 0x39) && u8[5] === 0x61) {
        return "image/gif";
      }
      if (u8.length >= 12 && u8[0] === 0x52 && u8[1] === 0x49 && u8[2] === 0x46 && u8[3] === 0x46
        && u8[8] === 0x57 && u8[9] === 0x45 && u8[10] === 0x42 && u8[11] === 0x50) {
        return "image/webp";
      }
      if (u8.length >= 14 && u8[0] === 0x42 && u8[1] === 0x4D) return "image/bmp";
      if (u8[0] === 0x00 && u8[1] === 0x00 && (u8[2] === 0x01 || u8[2] === 0x02) && u8[3] === 0x00) {
        return "image/x-icon";
      }
      if (u8.length >= 12 && u8[4] === 0x66 && u8[5] === 0x74 && u8[6] === 0x79 && u8[7] === 0x70
        && u8[8] === 0x61 && u8[9] === 0x76 && u8[10] === 0x69 && (u8[11] === 0x66 || u8[11] === 0x73)) {
        return "image/avif";
      }
      return "";
    }

    const SAFE_SVG_NS = "http://www.w3.org/2000/svg";
    const ALLOWED_SVG_TAGS = new Set([
      "svg", "g", "defs", "title", "desc",
      "path", "circle", "ellipse", "rect", "line", "polyline", "polygon",
      "text", "tspan",
      "linearGradient", "radialGradient", "stop",
      "clipPath", "mask", "pattern", "marker",
      "filter", "feGaussianBlur", "feOffset", "feBlend", "feColorMatrix",
      "feComposite", "feFlood", "feMerge", "feMergeNode", "feDropShadow"
    ]);
    const ALLOWED_SVG_TEXT_TAGS = new Set(["text", "tspan", "title", "desc"]);
    const ALLOWED_SVG_ATTRS = new Set([
      "viewBox", "width", "height", "x", "y", "x1", "y1", "x2", "y2",
      "cx", "cy", "r", "rx", "ry", "d", "points", "transform",
      "preserveAspectRatio", "id",
      "fill", "fill-opacity", "fill-rule",
      "stroke", "stroke-width", "stroke-opacity", "stroke-linecap",
      "stroke-linejoin", "stroke-miterlimit", "stroke-dasharray", "stroke-dashoffset",
      "opacity", "color", "display", "visibility",
      "clip-rule", "clip-path", "mask", "filter",
      "offset", "stop-color", "stop-opacity",
      "gradientUnits", "gradientTransform", "spreadMethod", "fx", "fy", "fr",
      "font-family", "font-size", "font-weight", "font-style",
      "text-anchor", "dominant-baseline", "letter-spacing", "dx", "dy", "rotate",
      "stdDeviation", "in", "in2", "result", "mode", "type", "values", "operator",
      "flood-color", "flood-opacity", "color-interpolation-filters",
      "filterUnits", "primitiveUnits", "maskUnits", "clipPathUnits",
      "patternUnits", "patternTransform", "markerWidth", "markerHeight", "refX", "refY", "orient"
    ]);
    const SVG_URL_REF_ATTRS = new Set(["fill", "stroke", "clip-path", "mask", "filter"]);

    function isSafeSvgAttrValue(name, rawVal) {
      const val = String(rawVal || "").trim();
      if (val.length > 65536) return false;
      if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(val)) return false;
      if (/(?:javascript|vbscript|data|file|https?)\s*:|\/\/|@import\b|expression\s*\(/i.test(val)) {
        return false;
      }
      if (name === "id") {
        return /^[A-Za-z_][A-Za-z0-9_.:-]{0,127}$/.test(val);
      }
      if (/url\s*\(/i.test(val)) {
        if (!SVG_URL_REF_ATTRS.has(name)) return false;
        return /^url\(\s*#[A-Za-z_][A-Za-z0-9_.:-]{0,127}\s*\)$/.test(val);
      }
      return true;
    }

    function sanitizeClientSvgText(rawText) {
      if (typeof rawText !== "string") return null;
      const txt = rawText.replace(/^\uFEFF/, "").trim();
      if (!txt || txt.length > MAX_DROPPED_SVG_BYTES) return null;
      if (/<!(?:doctype|entity)\b/i.test(txt)) return null;
      let parsed;
      try {
        parsed = new DOMParser().parseFromString(txt, "image/svg+xml");
      } catch (_) {
        return null;
      }
      if (!parsed) return null;
      if (parsed.getElementsByTagName("parsererror").length > 0 || parsed.getElementsByTagNameNS("*", "parsererror").length > 0) {
        return null;
      }
      const srcRoot = parsed.documentElement;
      if (!srcRoot || srcRoot.localName !== "svg" || srcRoot.namespaceURI !== SAFE_SVG_NS) {
        return null;
      }
      const cleanDoc = document.implementation.createDocument(SAFE_SVG_NS, "svg", null);
      const dstRoot = cleanDoc.documentElement;
      let nodeBudget = 10000;

      function copySafeAttrs(srcEl, dstEl) {
        const attrs = srcEl.attributes;
        for (let i = 0; i < attrs.length; i++) {
          const a = attrs[i];
          if (a.namespaceURI) continue;
          const attrName = a.localName;
          if (!ALLOWED_SVG_ATTRS.has(attrName)) continue;
          if (!isSafeSvgAttrValue(attrName, a.value)) continue;
          dstEl.setAttribute(attrName, a.value);
        }
      }

      function cloneCleanSubtree(srcEl, dstEl, depth) {
        if (depth > 64 || nodeBudget <= 0) return false;
        copySafeAttrs(srcEl, dstEl);
        const allowText = ALLOWED_SVG_TEXT_TAGS.has(srcEl.localName);
        for (let child = srcEl.firstChild; child; child = child.nextSibling) {
          if (child.nodeType === 1) {
            if (child.namespaceURI !== SAFE_SVG_NS) continue;
            if (!ALLOWED_SVG_TAGS.has(child.localName) || child.localName === "svg") continue;
            if (--nodeBudget <= 0) return false;
            const nextEl = cleanDoc.createElementNS(SAFE_SVG_NS, child.localName);
            if (!cloneCleanSubtree(child, nextEl, depth + 1)) return false;
            dstEl.appendChild(nextEl);
          } else if (allowText && (child.nodeType === 3 || child.nodeType === 4)) {
            if (--nodeBudget <= 0) return false;
            dstEl.appendChild(cleanDoc.createTextNode(child.nodeValue || ""));
          }
        }
        return true;
      }

      if (!cloneCleanSubtree(srcRoot, dstRoot, 0)) return null;
      dstRoot.setAttribute("xmlns", SAFE_SVG_NS);
      try {
        const serialized = new XMLSerializer().serializeToString(cleanDoc);
        if (!serialized || serialized.length > MAX_DROPPED_SVG_BYTES) return null;
        return serialized;
      } catch (_) {
        return null;
      }
    }

    function extractDropPayload(dt) {
      if (!dt) return null;
      try {
        const uriList = dt.getData("text/uri-list") || "";
        if (uriList) {
          const lines = uriList.split(/\r?\n/);
          for (let i = 0; i < lines.length; i++) {
            const line = lines[i].trim();
            if (!line || line.startsWith("#")) continue;
            if (isSafeExternalHttpUrl(line)) {
              return { kind: "url", url: line, title: "" };
            }
            if (isSafeRasterDataImageUrl(line)) {
              return { kind: "data_image", dataUrl: line, title: L("Image", "Image") };
            }
            break;
          }
        }
      } catch (_) {}

      try {
        const html = dt.getData("text/html") || "";
        if (html && html.length <= 262144) {
          const doc = new DOMParser().parseFromString(html, "text/html");
          const imgs = doc.querySelectorAll("img[src]");
          let fallbackImg = null;
          for (let i = 0; i < imgs.length; i++) {
            const im = imgs[i];
            const src = (im.getAttribute("src") || "").trim();
            const alt = (im.getAttribute("alt") || "").trim();
            const w = parseInt(im.getAttribute("width") || "0", 10);
            const h = parseInt(im.getAttribute("height") || "0", 10);
            const isTinySpacer = (w === 1 && h === 1);
            let candidate = null;
            if (isSafeExternalHttpUrl(src)) {
              candidate = { kind: "url", url: src, title: alt };
            } else if (isSafeRasterDataImageUrl(src)) {
              candidate = { kind: "data_image", dataUrl: src, title: alt || L("Image", "Image") };
            }
            if (candidate) {
              if (!isTinySpacer) return candidate;
              if (!fallbackImg) fallbackImg = candidate;
            }
          }
          if (fallbackImg) return fallbackImg;

          const links = doc.querySelectorAll("a[href]");
          for (let i = 0; i < links.length; i++) {
            const href = (links[i].getAttribute("href") || "").trim();
            if (isSafeExternalHttpUrl(href)) {
              return { kind: "url", url: href, title: (links[i].textContent || "").trim() };
            }
          }
        }
      } catch (_) {}

      try {
        if (dt.files && dt.files.length > 0) {
          const accepted = [];
          for (let i = 0; i < dt.files.length && accepted.length < MAX_DROPPED_FILES; i++) {
            const f = dt.files[i];
            if (!f || f.size <= 0 || f.size > MAX_DROPPED_FILE_BYTES) continue;
            const byExt = ALLOWED_IMAGE_EXT_RE.test(f.name || "");
            const byMime = typeof f.type === "string" && /^image\/(png|jpeg|jpg|webp|gif|bmp|x-icon|vnd\.microsoft\.icon|avif|svg\+xml)$/i.test(f.type);
            if (byExt || byMime) {
              accepted.push(f);
            }
          }
          if (accepted.length > 0) {
            return { kind: "local_files", files: accepted };
          }
        }
      } catch (_) {}

      try {
        const plain = (dt.getData("text/plain") || "").trim();
        if (plain && /^https?:\/\/\S+$/i.test(plain) && isSafeExternalHttpUrl(plain)) {
          return { kind: "url", url: plain, title: "" };
        }
        if (isSafeRasterDataImageUrl(plain)) {
          return { kind: "data_image", dataUrl: plain, title: L("Image", "Image") };
        }
      } catch (_) {}

      return null;
    }

    let cachedDropStripPills = null;
    function invalidateDropStripGeometry() {
      cachedDropStripPills = null;
    }
    function getDropStripPillGeometry() {
      if (cachedDropStripPills) return cachedDropStripPills;
      const strip = document.getElementById("tabs-strip");
      if (!strip) return [];
      const pills = strip.querySelectorAll(".tab-pill[data-tab-id]");
      const out = [];
      for (let i = 0; i < pills.length; i++) {
        const p = pills[i];
        const rect = p.getBoundingClientRect();
        const tid = Number(p.dataset.tabId);
        out.push({ pill: p, tid, left: rect.left, width: rect.width, mid: rect.left + rect.width * 0.5 });
      }
      cachedDropStripPills = out;
      return out;
    }

    function computeStripInsertIndex(clientX) {
      const items = getDropStripPillGeometry();
      for (let i = 0; i < items.length; i++) {
        if (clientX < items[i].mid) {
          const idx = tabs.findIndex(t => t.id === items[i].tid);
          return idx >= 0 ? idx : i;
        }
      }
      return tabs.length;
    }

    function resolveDropZone(target, clientX) {
      const el = (target && target.nodeType === 1) ? target : (target && target.parentElement ? target.parentElement : null);
      if (!el || !el.closest) {
        return { mode: "new_tab", insertIndex: tabs.length, highlightEl: null, highlightClass: "" };
      }

      const omniWrap = el.closest(".safari-omnibar") || (el.id === "omnibar-input" ? el.closest(".safari-omnibar") : null);
      if (omniWrap) {
        return { mode: "active_tab", highlightEl: omniWrap, highlightClass: "omnibar-drop-target", isOmni: true };
      }

      const hPill = el.closest(".tab-pill[data-tab-id]");
      if (hPill) {
        const tid = Number(hPill.dataset.tabId);
        const idx = tabs.findIndex(t => t.id === tid);
        const items = getDropStripPillGeometry();
        let entry = null;
        for (let i = 0; i < items.length; i++) {
          if (items[i].tid === tid) { entry = items[i]; break; }
        }
        const rect = entry || hPill.getBoundingClientRect();
        const rel = rect.width > 0 ? (clientX - rect.left) / rect.width : 0.5;
        if (idx >= 0 && rel < 0.15) {
          return { mode: "new_tab", insertIndex: idx, highlightEl: hPill, highlightClass: "drop-before" };
        }
        if (idx >= 0 && rel > 0.85) {
          return { mode: "new_tab", insertIndex: idx + 1, highlightEl: hPill, highlightClass: "drop-after" };
        }
        if (tid > 0) {
          return { mode: "specific_tab", tabId: tid, highlightEl: hPill, highlightClass: "tab-drop-target" };
        }
      }

      const vRow = el.closest(".v3-vtab-row[data-tab-id]");
      if (vRow) {
        const tid = Number(vRow.dataset.tabId);
        if (tid > 0) {
          return { mode: "specific_tab", tabId: tid, highlightEl: vRow, highlightClass: "tab-drop-target" };
        }
      }

      const newTabBtn = el.closest("#btn-new-tab");
      if (newTabBtn) {
        return { mode: "new_tab", insertIndex: tabs.length, highlightEl: newTabBtn, highlightClass: "strip-drop-target" };
      }

      const strip = el.closest("#tabs-strip");
      if (strip) {
        return {
          mode: "new_tab",
          insertIndex: computeStripInsertIndex(clientX),
          highlightEl: strip,
          highlightClass: "strip-drop-target"
        };
      }

      const vRail = el.closest("#v3-vertical-rail");
      if (vRail) {
        return { mode: "new_tab", insertIndex: tabs.length, highlightEl: vRail, highlightClass: "strip-drop-target" };
      }

      const topBar = el.closest("#tab-strip-row, .tabs-bar-wrap");
      if (topBar) {
        return {
          mode: "new_tab",
          insertIndex: computeStripInsertIndex(clientX),
          highlightEl: document.getElementById("tabs-strip"),
          highlightClass: "strip-drop-target"
        };
      }

      const imgStage = el.closest("#image-viewer-stage");
      if (imgStage && imgStage.classList.contains("open")) {
        return { mode: "active_tab", highlightEl: imgStage, highlightClass: "imgv-drop-target" };
      }

      const ntp = el.closest("#ntp-view");
      if (ntp) {
        const cur = getActiveTab();
        const useActive = !!(cur && !cur.url);
        return {
          mode: useActive ? "active_tab" : "new_tab",
          insertIndex: tabs.length,
          highlightEl: ntp,
          highlightClass: "ntp-drop-target"
        };
      }

      return { mode: "new_tab", insertIndex: tabs.length, highlightEl: null, highlightClass: "" };
    }

    async function handleDroppedLocalFiles(files, zone) {
      let opened = 0;
      let rejected = 0;
      for (let i = 0; i < files.length; i++) {
        const file = files[i];
        try {
          const buf = await file.arrayBuffer();
          const u8 = new Uint8Array(buf);
          let detectedMime = detectClientImageMagicMime(u8);
          let blobPayload = buf;
          let finalSize = u8.length;
          if (!detectedMime && /\.svg$/i.test(file.name || "") && u8.length <= MAX_DROPPED_SVG_BYTES) {
            const text = new TextDecoder("utf-8", { fatal: false }).decode(u8);
            const sanitizedSvg = sanitizeClientSvgText(text);
            if (sanitizedSvg) {
              detectedMime = "image/svg+xml";
              blobPayload = sanitizedSvg;
              finalSize = new TextEncoder().encode(sanitizedSvg).length;
            }
          }
          if (!detectedMime) {
            rejected++;
            continue;
          }
          const blob = new Blob([blobPayload], { type: detectedMime });
          const objectUrl = URL.createObjectURL(blob);
          const rec = {
            src: objectUrl,
            isObjectUrl: true,
            serverMediaId: "",
            name: file.name || L("Image", "Image"),
            mime: detectedMime,
            size: finalSize
          };
          if (opened === 0 && zone.mode === "specific_tab" && zone.tabId) {
            openLocalImageInTab(zone.tabId, rec, { mode: "specific_tab" });
          } else if (opened === 0 && zone.mode === "active_tab") {
            const cur = getActiveTab();
            openLocalImageInTab(cur ? cur.id : null, rec, { mode: "active_tab" });
          } else {
            const idx = (typeof zone.insertIndex === "number") ? zone.insertIndex + opened : undefined;
            openLocalImageInTab(null, rec, { mode: "new_tab", insertIndex: idx });
          }
          opened++;
        } catch (_) {
          rejected++;
        }
      }
      if (rejected > 0 && opened === 0) {
        showToast(L(
          "Dropped file is not a valid or safe image",
          "Le fichier déposé n'est pas une image valide ou sûre"
        ), null, 4000);
      }
    }

    function dispatchDropUrl(url, title, zone) {
      if (zone.mode === "specific_tab" && zone.tabId) {
        openUrlInTab(zone.tabId, url, title || "");
      } else if (zone.mode === "active_tab") {
        const omni = document.getElementById("omnibar-input");
        if (zone.isOmni && omni) omni.value = url;
        openUrlInActiveTab(url, title || "");
      } else {
        createNewTab(url, title || "", {
          insertIndex: typeof zone.insertIndex === "number" ? zone.insertIndex : undefined
        });
      }
    }

    function dispatchDropDataImage(dataUrl, title, zone) {
      const mimeMatch = /^data:(image\/[a-z0-9.+-]+);base64,/i.exec(dataUrl);
      const rec = {
        src: dataUrl,
        isObjectUrl: false,
        serverMediaId: "",
        name: title || L("Image", "Image"),
        mime: mimeMatch ? mimeMatch[1].toLowerCase() : "image/png",
        size: Math.floor((dataUrl.length * 3) / 4)
      };
      if (zone.mode === "specific_tab" && zone.tabId) {
        openLocalImageInTab(zone.tabId, rec, { mode: "specific_tab" });
      } else if (zone.mode === "active_tab") {
        const cur = getActiveTab();
        openLocalImageInTab(cur ? cur.id : null, rec, { mode: "active_tab" });
      } else {
        openLocalImageInTab(null, rec, {
          mode: "new_tab",
          insertIndex: typeof zone.insertIndex === "number" ? zone.insertIndex : undefined
        });
      }
    }

    window.addEventListener("dragover", (e) => {
      const target = e.target;
      if (isFileInputTarget(target)) {
        clearDropHighlight();
        return;
      }
      const dt = e.dataTransfer;
      const types = dt && dt.types ? Array.from(dt.types) : [];
      const hasFiles = types.includes("Files");
      const hasHtml = types.includes("text/html");
      const hasUri = types.includes("text/uri-list");
      const hasPlain = types.includes("text/plain");
      const isOmniTarget = !!(target && target.closest && target.closest("#omnibar-input, .safari-omnibar"));
      const isOtherEditable = isEditableDropTarget(target) && !isOmniTarget;

      if (isOtherEditable && !hasFiles && !hasUri) {
        clearDropHighlight();
        return;
      }
      e.preventDefault();
      const zone = resolveDropZone(target, e.clientX);
      const canAccept = hasFiles || hasUri || hasHtml || hasPlain;
      if (dt) {
        try {
          dt.dropEffect = hasFiles ? "copy" : (canAccept ? "link" : "none");
        } catch (_) {}
      }
      if (canAccept && zone.highlightEl && zone.highlightClass) {
        setDropHighlight(zone.highlightEl, zone.highlightClass);
      } else {
        clearDropHighlight();
      }
    }, true);

    window.addEventListener("dragleave", (e) => {
      if (!e.relatedTarget) {
        clearDropHighlight();
        invalidateDropStripGeometry();
      }
    }, true);
    window.addEventListener("dragend", () => {
      clearDropHighlight();
      invalidateDropStripGeometry();
    }, true);
    window.addEventListener("blur", () => {
      clearDropHighlight();
      invalidateDropStripGeometry();
    });
    window.addEventListener("resize", invalidateDropStripGeometry, { passive: true });

    window.addEventListener("drop", (e) => {
      clearDropHighlight();
      invalidateDropStripGeometry();
      const target = e.target;
      if (isFileInputTarget(target)) return;
      const dt = e.dataTransfer;
      const payload = extractDropPayload(dt);
      const isOmniTarget = !!(target && target.closest && target.closest("#omnibar-input, .safari-omnibar"));
      const isNtpInput = !!(target && target.closest && target.closest("#ntp-search-input"));
      const hasRawFiles = !!(dt && dt.files && dt.files.length > 0);

      // Preserve normal plain-text drops in editable inputs (omnibar / NTP search / settings fields)
      if (isEditableDropTarget(target) && !payload && !hasRawFiles) {
        return;
      }

      e.preventDefault();
      e.stopPropagation();

      if (!payload) {
        if (hasRawFiles) {
          showToast(L(
            "Only image files can be dropped here",
            "Seuls les fichiers image peuvent être déposés ici"
          ), null, 3400);
        }
        return;
      }

      const zone = isNtpInput
        ? { mode: (getActiveTab() && !getActiveTab().url) ? "active_tab" : "new_tab", insertIndex: tabs.length }
        : (isOmniTarget ? { mode: "active_tab", isOmni: true } : resolveDropZone(target, e.clientX));

      if (payload.kind === "url") {
        dispatchDropUrl(payload.url, payload.title, zone);
      } else if (payload.kind === "data_image") {
        dispatchDropDataImage(payload.dataUrl, payload.title, zone);
      } else if (payload.kind === "local_files") {
        handleDroppedLocalFiles(payload.files, zone);
      }
    }, true);
  })();

  /* ============================================================================
   * PHASE 3 UNIFIED FRONTEND CONTROLLER:
   * FLOATING POPOVERS (?popover=1), OMNIBAR SHIELDS/KEY, EXTENSIONS/DOWNLOADS/
   * MEDIA/MULLVAD/MAIN-MENU/UPDATE POPOVERS, SETTINGS SECTIONS, KEYBIND EDITOR,
   * AND CUSTOM ANIMATED <select> COMPONENTS
   * ============================================================================ */
  (function initSingularityPhase3Controller() {
    const byId = (id) => document.getElementById(id);
    const el = (tag, cls, text) => {
      const n = document.createElement(tag);
      if (cls) n.className = cls;
      if (text !== undefined && text !== null) n.textContent = String(text);
      return n;
    };

    // Extended reactive state from /api/state & live CEF sync
    // (`powerSaverMode` and `currentZoomPct` live in outer scope so WebGL2/tab sync read them live)
    let mullvadLinked = false;
    let mullvadPcDetected = false;
    let mullvadPcPath = "";
    let mullvadBypassDomains = [];
    let adblockDisabledDomains = [];
    let passwordNeverSaveDomains = [];
    let ignoredUpdateVersion = "";
    let askWhereToSave = false;
    let prismDownloadManagerEnabled = true;
    let prismStatusCache = null;
    let prismPollTimer = 0;
    let autoOpenSafeExtensions = [];
    let effectiveDownloadDir = "";
    const SIDEBAR_MODE_STORAGE_KEY = "sg_sidebar_mode";
    function normalizeSidebarModeValue(mode) {
      const m = String(mode || "").trim().toLowerCase();
      return (m === "on" || m === "auto" || m === "off") ? m : "auto";
    }
    function readSidebarModeValue() {
      if (window.__v3 && typeof window.__v3.getSidebarMode === "function") {
        return normalizeSidebarModeValue(window.__v3.getSidebarMode());
      }
      try {
        const saved = localStorage.getItem(SIDEBAR_MODE_STORAGE_KEY);
        if (saved === "on" || saved === "auto" || saved === "off") return saved;
      } catch (_) {}
      return "auto";
    }
    let sidebarMode = readSidebarModeValue();

    // Per-tab live telemetry (cleaned up on tab close/detach & bounded as defense-in-depth)
    const TAB_TELEMETRY_MAX = 256;
    const adblockStatsByTab = new Map(); // tabId -> { count, recent: [] }
    const passwordPromptByTab = new Map(); // tabId -> promptObj
    const autofillMatchesByTab = new Map(); // tabId -> { url, safe, locked, matches: [] }
    const securityInfoByTab = new Map(); // tabId -> { status, scheme, is_secure, cert_status_bits, tls_version, subject, issuer, valid_start_unix, valid_expiry_unix, origin, url }
    const activeDownloadsMap = new Map(); // id/cefId -> rec
    let currentPopoverKind = "";
    let currentPopoverPayload = null;
    let lastMainMenuPopoverPayload = null;
    let mainMenuZoomSyncPendingAt = 0;
    let popoverRenderSeq = 0;
    let activeKeybindCapture = null;
    let userKeybindMap = new Map(); // normalized combo -> command_id

    function setBoundedMapEntry(map, key, val) {
      if (map.has(key)) {
        map.delete(key);
      } else if (map.size >= TAB_TELEMETRY_MAX) {
        const oldest = map.keys().next().value;
        if (oldest !== undefined) map.delete(oldest);
      }
      map.set(key, val);
    }

    function cleanupTabTelemetry(tabId) {
      const tid = Number(tabId);
      if (!tid) return;
      adblockStatsByTab.delete(tid);
      passwordPromptByTab.delete(tid);
      autofillMatchesByTab.delete(tid);
      securityInfoByTab.delete(tid);
    }
    window.__sgCleanupTabTelemetry = cleanupTabTelemetry;

    function activeTabHost() {
      const t = getActiveTab();
      if (!t || !t.url || !isWebHttpUrl(t.url)) return "";
      try {
        return new URL(t.url).hostname.toLowerCase().replace(/^www\./, "");
      } catch (_) {
        return "";
      }
    }

    function classifyUrlSecurityClient(rawUrl, certStatusBits) {
      if (Number(certStatusBits || 0) !== 0) return "cert_error";
      const u = String(rawUrl || "").trim();
      if (!u) return "internal";
      if (/^(singularity|browser|chrome|chrome-extension|file):\/\//i.test(u) || /^(about|data|blob):/i.test(u)) {
        return "internal";
      }
      if (/^https:\/\//i.test(u)) return "secure";
      if (/^http:\/\//i.test(u)) {
        try {
          const parsed = new URL(u);
          const host = String(parsed.hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
          if (
            host === "localhost"
            || host.endsWith(".localhost")
            || host === "127.0.0.1"
            || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)
            || host === "::1"
          ) {
            return "secure";
          }
        } catch (_) {}
        return "insecure";
      }
      return "internal";
    }
    window.__sgClassifyUrlSecurity = classifyUrlSecurityClient;

    function extractUrlOriginClient(rawUrl) {
      const u = String(rawUrl || "").trim();
      if (!/^https?:\/\//i.test(u)) return "";
      try {
        const parsed = new URL(u);
        return parsed.origin && parsed.origin !== "null" ? parsed.origin : "";
      } catch (_) {
        return "";
      }
    }

    function buildSiteSecuritySvg(status, size) {
      const NS = "http://www.w3.org/2000/svg";
      const s = Number(size || 12);
      const svg = document.createElementNS(NS, "svg");
      svg.setAttribute("width", String(s));
      svg.setAttribute("height", String(s));
      svg.setAttribute("viewBox", "0 0 24 24");
      svg.setAttribute("fill", "none");
      svg.setAttribute("stroke", "currentColor");
      svg.setAttribute("stroke-width", "1.85");
      svg.setAttribute("stroke-linecap", "round");
      svg.setAttribute("stroke-linejoin", "round");
      const addEl = (tag, attrs) => {
        const n = document.createElementNS(NS, tag);
        Object.keys(attrs).forEach((k) => n.setAttribute(k, attrs[k]));
        svg.appendChild(n);
      };
      if (status === "secure") {
        addEl("rect", { x: "5", y: "11", width: "14", height: "10", rx: "2" });
        addEl("path", { d: "M8 11V7a4 4 0 0 1 8 0v4" });
      } else if (status === "cert_error") {
        addEl("path", { d: "M12 3 4 7v6c0 5 3.4 8.5 8 10 4.6-1.5 8-5 8-10V7l-8-4z" });
        addEl("line", { x1: "12", y1: "9", x2: "12", y2: "13" });
        addEl("line", { x1: "12", y1: "16.5", x2: "12.01", y2: "16.5" });
      } else if (status === "insecure") {
        addEl("path", { d: "M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" });
        addEl("line", { x1: "12", y1: "9", x2: "12", y2: "13.5" });
        addEl("line", { x1: "12", y1: "17", x2: "12.01", y2: "17" });
      } else {
        addEl("circle", { cx: "12", cy: "12", r: "9" });
        addEl("line", { x1: "12", y1: "8", x2: "12.01", y2: "8" });
        addEl("line", { x1: "12", y1: "12", x2: "12", y2: "16" });
      }
      return svg;
    }

    function setTabSecurityInfo(tabId, info, tabUrl) {
      const tid = Number(tabId);
      if (!tid || !info || typeof info !== "object") return;
      const urlStr = String(tabUrl || "");
      const origin = extractUrlOriginClient(urlStr);
      const certBits = Number(info.cert_status_bits || 0) || 0;
      const status = (info.status === "secure" || info.status === "insecure" || info.status === "cert_error" || info.status === "internal")
        ? info.status
        : classifyUrlSecurityClient(urlStr, certBits);
      setBoundedMapEntry(securityInfoByTab, tid, {
        status,
        scheme: String(info.scheme || ""),
        is_secure: status === "secure",
        cert_status_bits: certBits,
        tls_version: String(info.tls_version || ""),
        subject: String(info.subject || ""),
        issuer: String(info.issuer || ""),
        valid_start_unix: Number(info.valid_start_unix || 0) || 0,
        valid_expiry_unix: Number(info.valid_expiry_unix || 0) || 0,
        origin,
        url: urlStr
      });
    }
    window.__sgSetTabSecurityInfo = setTabSecurityInfo;
    window.__sgClearTabSecurityInfo = (tabId) => {
      const tid = Number(tabId);
      if (tid) securityInfoByTab.delete(tid);
    };

    function resolveEffectiveSecurityInfo(tab) {
      const urlStr = tab && tab.url ? String(tab.url) : "";
      const origin = extractUrlOriginClient(urlStr);
      const cached = tab ? securityInfoByTab.get(tab.id) : null;
      if (cached && (!cached.origin || !origin || cached.origin === origin)) {
        const effectiveStatus = cached.cert_status_bits
          ? "cert_error"
          : (urlStr ? classifyUrlSecurityClient(urlStr, cached.cert_status_bits) : cached.status);
        return Object.assign({}, cached, {
          status: effectiveStatus,
          is_secure: effectiveStatus === "secure",
          origin: origin || cached.origin || "",
          url: urlStr || cached.url || ""
        });
      }
      const status = classifyUrlSecurityClient(urlStr, 0);
      let scheme = "";
      const m = urlStr.trim().match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
      if (m) scheme = m[1].toLowerCase();
      return {
        status,
        scheme,
        is_secure: status === "secure",
        cert_status_bits: 0,
        tls_version: "",
        subject: "",
        issuer: "",
        valid_start_unix: 0,
        valid_expiry_unix: 0,
        origin,
        url: urlStr
      };
    }

    function updateSiteSecurityIndicator(tabOverride) {
      const btn = byId("btn-site-info");
      if (!btn) return;
      const tab = tabOverride || getActiveTab();
      const info = resolveEffectiveSecurityInfo(tab);
      const st = info.status || "internal";
      btn.classList.remove("site-sec-secure", "site-sec-insecure", "site-sec-cert-error", "site-sec-internal");
      const cls = st === "cert_error" ? "site-sec-cert-error" : ("site-sec-" + st);
      btn.classList.add(cls);
      btn.dataset.securityState = st;

      const icoWrap = byId("site-info-icon");
      if (icoWrap && typeof icoWrap.replaceChildren === "function") {
        icoWrap.replaceChildren(buildSiteSecuritySvg(st, 12));
      }
      const lbl = byId("site-info-label");
      if (lbl) {
        if (st === "insecure") lbl.textContent = L("Not secure", "Non sécurisé");
        else if (st === "cert_error") lbl.textContent = L("Cert error", "Erreur SSL");
        else lbl.textContent = "";
      }
      const titleText = st === "secure"
        ? L("Connection is secure — Click for site info & certificate", "Connexion sécurisée — Cliquer pour les infos du site et le certificat")
        : st === "insecure"
          ? L("Connection is not secure (HTTP) — Click for site info", "Connexion non sécurisée (HTTP) — Cliquer pour les infos du site")
          : st === "cert_error"
            ? L("Certificate error — Click to inspect certificate", "Erreur de certificat SSL — Cliquer pour inspecter le certificat")
            : L("Singularity internal page — Click for site info", "Page interne Singularity — Cliquer pour les infos du site");
      btn.title = titleText;
      btn.setAttribute("aria-label", titleText);
    }
    window.__sgUpdateSiteSecurityIndicator = updateSiteSecurityIndicator;

    function formatBytesShort(bytes) {
      const b = Number(bytes || 0);
      if (!isFinite(b) || b <= 0) return "0 B";
      if (b < 1024) return Math.round(b) + " B";
      if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KB";
      if (b < 1024 * 1024 * 1024) return (b / (1024 * 1024)).toFixed(1) + " MB";
      return (b / (1024 * 1024 * 1024)).toFixed(2) + " GB";
    }

    function formatDownloadEta(totalBytes, receivedBytes, speedBps) {
      const total = Number(totalBytes || 0);
      const recv = Number(receivedBytes || 0);
      const speed = Number(speedBps || 0);
      if (!Number.isFinite(total) || !Number.isFinite(recv) || !Number.isFinite(speed)) return "";
      if (total <= recv || speed <= 0) return "";
      const secs = Math.max(1, Math.ceil((total - recv) / speed));
      if (secs < 60) return "~" + secs + "s";
      const mins = Math.floor(secs / 60);
      const remS = secs % 60;
      if (mins < 60) return "~" + mins + "m " + String(remS).padStart(2, "0") + "s";
      const hrs = Math.floor(mins / 60);
      const remM = mins % 60;
      return "~" + hrs + "h " + String(remM).padStart(2, "0") + "m";
    }

    function isDomainInList(domain, list) {
      if (!domain || !Array.isArray(list)) return false;
      const d = domain.toLowerCase().replace(/^www\./, "");
      return list.some(x => {
        const clean = String(x || "").toLowerCase().replace(/^www\./, "");
        return clean && (d === clean || d.endsWith("." + clean));
      });
    }

    // ------------------------------------------------------------------------
    // 1. OMNIBAR ADBLOCK SHIELD & VAULT KEY LIVE INDICATORS
    // ------------------------------------------------------------------------
    function syncOmnibarRightIndicators() {
      const tab = getActiveTab();
      const host = activeTabHost();
      const adBtn = byId("btn-addr-adblock");
      const adBadge = byId("addr-adblock-badge");
      if (adBtn && adBadge) {
        const disabled = host ? isDomainInList(host, adblockDisabledDomains) : false;
        adBtn.classList.toggle("disabled-site", disabled);
        const st = tab ? adblockStatsByTab.get(tab.id) : null;
        const cnt = (st && typeof st.count === "number") ? st.count : 0;
        if (!disabled && cnt > 0) {
          adBadge.textContent = cnt > 99 ? "99+" : String(cnt);
          adBadge.classList.add("visible");
        } else {
          adBadge.textContent = "";
          adBadge.classList.remove("visible");
        }
        adBtn.title = disabled
          ? L(`Singularity Shield OFF on ${host}`, `Bouclier Singularity désactivé sur ${host}`)
          : (host
            ? L(`Singularity Shield ON on ${host} (${cnt} blocked)`, `Bouclier Singularity actif sur ${host} (${cnt} bloquées)`)
            : L("Singularity Adblock Shield", "Bouclier Anti-Pub Singularity"));
      }

      const keyBtn = byId("btn-addr-vault-key");
      if (keyBtn) {
        const prompt = tab ? passwordPromptByTab.get(tab.id) : null;
        const normHost = host ? String(host).toLowerCase().replace(/\.$/, "").replace(/^www\./, "") : "";
        const normPromptDom = prompt && prompt.domain ? String(prompt.domain).toLowerCase().replace(/\.$/, "").replace(/^www\./, "") : "";
        const hasPrompt = !!(prompt && normPromptDom && (!normHost || normPromptDom === normHost));
        const afState = tab ? autofillMatchesByTab.get(tab.id) : null;
        const hasAutofillMatches = !!(afState && afState.url === (tab && tab.url) && afState.safe && !afState.locked && Array.isArray(afState.matches) && afState.matches.length > 0);
        const showKey = hasPrompt || hasAutofillMatches;
        keyBtn.style.display = showKey ? "inline-flex" : "none";
        keyBtn.style.opacity = (!hasPrompt && hasAutofillMatches) ? "0.78" : "";
        keyBtn.classList.toggle("has-prompt", hasPrompt);
        keyBtn.classList.toggle("has-matches", !hasPrompt && hasAutofillMatches);
        if (hasPrompt) {
          keyBtn.title = prompt.is_update
            ? L("Update password for this site", "Mettre à jour le mot de passe pour ce site")
            : L("Save password for this site", "Enregistrer le mot de passe pour ce site");
        } else if (hasAutofillMatches) {
          keyBtn.title = L(
            `Autofill credentials (${afState.matches.length} account(s))`,
            `Remplissage automatique (${afState.matches.length} compte(s))`
          );
        }
        if (tab && tab.url && !isInternalUiUrl(tab.url) && isWebHttpUrl(tab.url)) {
          const stale = !afState || afState.url !== tab.url || afState.locked !== lastKnownVaultLocked;
          if (stale) scheduleActiveTabVaultAutofillCheck();
        }
      }

      updateSiteSecurityIndicator(tab);
      syncOmnibarZoomPill();
    }

    let autofillCheckTimer = 0;
    let autofillCheckSeq = 0;
    function isSafeClientAutofillUrl(rawUrl) {
      if (!rawUrl || typeof rawUrl !== "string") return false;
      try {
        const u = new URL(rawUrl);
        if (u.protocol === "https:") return true;
        if (u.protocol === "http:") {
          const h = String(u.hostname || "").toLowerCase();
          return h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]";
        }
        return false;
      } catch (_) {
        return false;
      }
    }
    async function refreshActiveTabVaultAutofillState(forceRefresh) {
      if (IS_POPOVER_MODE) return;
      const tab = getActiveTab();
      if (!tab || !tab.url || isInternalUiUrl(tab.url) || !isSafeClientAutofillUrl(tab.url)) {
        return;
      }
      const prev = autofillMatchesByTab.get(tab.id);
      if (!forceRefresh && prev && prev.url === tab.url && prev.locked === lastKnownVaultLocked) {
        return;
      }
      const seq = ++autofillCheckSeq;
      const targetTabId = tab.id;
      const targetUrl = tab.url;
      try {
        const res = await apiFetch("/api/vault/autofill/matches?url=" + encodeURIComponent(targetUrl));
        const d = await res.json().catch(() => null);
        if (seq !== autofillCheckSeq || !d || typeof d !== "object") return;
        setBoundedMapEntry(autofillMatchesByTab, targetTabId, {
          url: targetUrl,
          safe: !!d.safe,
          locked: !!d.locked,
          matches: Array.isArray(d.matches) ? d.matches : []
        });
        const curTab = getActiveTab();
        if (curTab && curTab.id === targetTabId && curTab.url === targetUrl) {
          syncOmnibarRightIndicators();
        }
      } catch (_) {}
    }
    function scheduleActiveTabVaultAutofillCheck() {
      if (IS_POPOVER_MODE) return;
      if (autofillCheckTimer) clearTimeout(autofillCheckTimer);
      autofillCheckTimer = setTimeout(() => {
        autofillCheckTimer = 0;
        refreshActiveTabVaultAutofillState(false);
      }, 150);
    }
    window.__sgRefreshVaultAutofill = refreshActiveTabVaultAutofillState;

    function syncOmnibarZoomPill(zoomPctOverride) {
      const btn = byId("btn-addr-zoom");
      if (!btn) return;
      const tab = getActiveTab();
      const hasWeb = !!(tab && tab.url && !isInternalUiUrl(tab.url));
      const raw = (typeof zoomPctOverride === "number" && isFinite(zoomPctOverride))
        ? zoomPctOverride
        : ((tab && typeof tab.zoomPct === "number" && isFinite(tab.zoomPct)) ? tab.zoomPct : currentZoomPct);
      const pct = Math.round(raw || 100);
      if (hasWeb && pct !== 100) {
        btn.textContent = `${pct}%`;
        btn.style.display = "inline-flex";
        btn.title = L(`Page zoom: ${pct}%`, `Zoom de la page : ${pct} %`);
      } else {
        btn.textContent = "100%";
        btn.style.display = "none";
        btn.title = L("Page zoom", "Zoom de la page");
      }
    }
    window.__sgSyncOmnibarZoomPill = syncOmnibarZoomPill;
    window.__sgSyncOmnibarRightIndicators = syncOmnibarRightIndicators;

    let adblockPopoverThrottleTimer = 0;
    let lastAdblockPopoverRenderMs = 0;
    function scheduleAdblockPopoverRefresh() {
      const now = performance.now();
      const wait = Math.max(0, 200 - (now - lastAdblockPopoverRenderMs));
      if (wait === 0 && !adblockPopoverThrottleTimer) {
        lastAdblockPopoverRenderMs = now;
        if (currentPopoverKind === "adblock" && currentPopoverPayload) {
          window.__sgOpenPopover("adblock", currentPopoverPayload);
        }
        return;
      }
      if (adblockPopoverThrottleTimer) return;
      adblockPopoverThrottleTimer = setTimeout(() => {
        adblockPopoverThrottleTimer = 0;
        lastAdblockPopoverRenderMs = performance.now();
        if (currentPopoverKind === "adblock" && currentPopoverPayload) {
          window.__sgOpenPopover("adblock", currentPopoverPayload);
        }
      }, wait);
    }

    window.__sgOnAdblockTabStats = (stats) => {
      if (!stats || typeof stats.tab_id !== "number") return;
      setBoundedMapEntry(adblockStatsByTab, stats.tab_id, {
        count: Number(stats.count || 0),
        recent: Array.isArray(stats.recent) ? stats.recent : []
      });
      if (!IS_POPOVER_MODE) {
        if (stats.tab_id === activeTabId) syncOmnibarRightIndicators();
      } else if (currentPopoverKind === "adblock" && currentPopoverPayload && currentPopoverPayload.tab_id === stats.tab_id) {
        currentPopoverPayload.count = Number(stats.count || 0);
        currentPopoverPayload.recent = Array.isArray(stats.recent) ? stats.recent : [];
        scheduleAdblockPopoverRefresh();
      }
    };

    window.__sgOnPasswordSavePrompt = (prompt) => {
      if (!prompt || !prompt.domain) return;
      const tid = Number(prompt.tab_id || activeTabId);
      setBoundedMapEntry(passwordPromptByTab, tid, prompt);
      syncOmnibarRightIndicators();
      const keyBtn = byId("btn-addr-vault-key") || byId("btn-bookmark-star");
      if (keyBtn) {
        openFloatingPopover(keyBtn, "password_save", 352, prompt.suggest_never ? 316 : 264, prompt, { autoDismiss: false });
      }
    };

    function formatPermissionKindLabel(kind) {
      const k = String(kind || "").trim().toLowerCase();
      switch (k) {
        case "camera": return L("Camera", "Caméra");
        case "microphone": return L("Microphone", "Micro");
        case "notifications": return L("Notifications", "Notifications");
        case "geolocation": return L("Geolocation", "Géolocalisation");
        case "clipboard_read": return L("Clipboard", "Presse-papiers");
        case "clipboard_write": return L("Clipboard (write)", "Presse-papiers (écriture)");
        case "autoplay": return L("Autoplay", "Autoplay");
        case "screen_share": return L("Screen sharing", "Partage d'écran");
        case "web_midi": return L("MIDI devices", "Appareils MIDI");
        case "local_fonts": return L("Local fonts", "Polices locales");
        case "persistent_storage": return L("Persistent storage", "Stockage persistant");
        case "window_management": return L("Window management", "Gestion des fenêtres");
        case "local_network_access": return L("Local network", "Réseau local");
        case "sensors": return L("Sensors", "Capteurs");
        case "popups": return L("Pop-ups", "Fenêtres pop-up");
        case "web_usb": return L("USB devices", "Périphériques USB");
        case "web_bluetooth": return L("Bluetooth", "Bluetooth");
        case "web_hid": return L("HID devices", "Périphériques HID");
        case "web_serial": return L("Serial ports", "Ports série");
        default: return k || L("Permission", "Permission");
      }
    }

    window.__sgOnPermissionPrompt = (prompt) => {
      if (!prompt || !prompt.origin) return;
      const anchor = byId("btn-site-info") || byId("omnibar-input");
      const kinds = Array.isArray(prompt.kinds) ? prompt.kinds : [];
      const estHeight = Math.min(340, Math.max(220, 186 + kinds.length * 24));
      if (anchor) {
        openFloatingPopover(anchor, "permission_prompt", 364, estHeight, {
          tab_id: Number(prompt.tab_id || activeTabId || 0),
          prompt_id: Number(prompt.prompt_id || 0),
          origin: String(prompt.origin || ""),
          kinds
        }, { alignLeft: true, autoDismiss: false, forceReopen: true });
      }
    };

    window.__sgOnExternalProtocolPrompt = (prompt) => {
      if (!prompt || !prompt.scheme) return;
      const anchor = byId("btn-site-info") || byId("omnibar-input");
      if (anchor) {
        openFloatingPopover(anchor, "external_protocol_prompt", 376, 242, {
          tab_id: Number(prompt.tab_id || activeTabId || 0),
          prompt_id: Number(prompt.prompt_id || 0),
          origin: String(prompt.origin || ""),
          scheme: String(prompt.scheme || ""),
          app_name: String(prompt.app_name || prompt.scheme || "")
        }, { alignLeft: true, autoDismiss: false, forceReopen: true });
      }
    };

    // ------------------------------------------------------------------------
    // 2. DOWNLOADS TOOLBAR RING & LIVE UPDATES
    // ------------------------------------------------------------------------
    function syncDownloadsRing() {
      const btn = byId("btn-v3-downloads");
      const circle = byId("dl-ring-circle");
      const badge = byId("dl-active-badge");
      if (!btn || !circle) return;
      let activeCount = 0;
      let sumReceived = 0;
      let sumTotal = 0;
      let fallbackPct = 0;
      for (const rec of activeDownloadsMap.values()) {
        if (rec && !rec.is_complete && !rec.is_canceled && String(rec.state || "").toLowerCase() !== "completed" && String(rec.state || "").toLowerCase() !== "canceled") {
          activeCount++;
          sumReceived += Number(rec.received_bytes || 0);
          if (rec.total_bytes && rec.total_bytes > 0) sumTotal += Number(rec.total_bytes);
          if (typeof rec.percent === "number" && rec.percent >= 0) fallbackPct = Math.max(fallbackPct, rec.percent);
        }
      }
      btn.classList.toggle("downloading", activeCount > 0);
      if (badge) {
        badge.style.display = activeCount > 0 ? "inline-flex" : "none";
        badge.textContent = String(activeCount);
      }
      const circ = 69.115;
      const pct = sumTotal > 0 ? Math.min(100, (sumReceived / sumTotal) * 100) : Math.min(100, fallbackPct);
      circle.style.strokeDashoffset = (circ * (1 - pct / 100)).toFixed(2);
    }

    let dlPopoverThrottleTimer = 0;
    let lastDlPopoverRenderMs = 0;
    function getOpenDownloadsPopoverRoot() {
      if (IS_POPOVER_MODE && currentPopoverKind === "downloads") {
        return byId("floating-popover-root");
      }
      if (!hasNativeIpc()) {
        const pop = byId("v3-popover-panel");
        if (pop && pop.classList.contains("open") && pop.dataset.kind === "downloads") {
          return pop;
        }
      }
      return null;
    }
    function patchDownloadCardInPlace(upd) {
      if (!upd || typeof upd !== "object") return false;
      const root = getOpenDownloadsPopoverRoot();
      if (!root) return false;
      const targetId = upd.id != null ? String(upd.id) : "";
      const targetCefId = upd.cef_download_id != null ? String(upd.cef_download_id) : "";
      let card = null;
      const cards = root.querySelectorAll(".sg-dl-card[data-dl-id]");
      for (let i = 0; i < cards.length; i++) {
        const c = cards[i];
        if ((targetId && c.dataset.dlId === targetId) || (targetCefId && c.dataset.cefId === targetCefId)) {
          card = c;
          break;
        }
      }
      if (!card) return false;
      const stStr = String(upd.state || (upd.is_complete ? "completed" : (upd.is_canceled ? "canceled" : (upd.is_paused ? "paused" : "inprogress")))).toLowerCase();
      const nextPhase = stStr === "completed"
        ? "completed"
        : (stStr === "paused"
          ? "paused"
          : ((stStr === "inprogress" || stStr === "in_progress" || stStr === "queued") ? "active" : "other"));
      // Only perform in-place patch while staying in the exact same phase (no button swap needed).
      if (card.dataset.dlPhase !== nextPhase || (nextPhase !== "active" && nextPhase !== "paused")) {
        return false;
      }
      const total = Number(upd.total_bytes || 0);
      const recv = Number(upd.received_bytes || upd.bytes_downloaded || 0);
      const pct = (typeof upd.percent === "number" && upd.percent >= 0)
        ? Math.min(100, Math.max(0, Math.round(upd.percent)))
        : (total > 0 ? Math.min(100, Math.round((recv / total) * 100)) : 0);
      const pctEl = card.querySelector(".sg-dl-pct");
      if (pctEl) pctEl.textContent = pct + "%";
      const fillEl = card.querySelector(".sg-dl-progress-fill");
      if (fillEl) fillEl.style.width = pct + "%";
      const subEl = card.querySelector(".sg-dl-sub");
      if (subEl) {
        const speedBps = Number(upd.speed_bps || 0);
        const speedTxt = (nextPhase === "active" && speedBps > 0)
          ? ` · ${formatBytesShort(speedBps)}/s`
          : "";
        const etaRaw = (nextPhase === "active" && total > recv && speedBps > 0)
          ? formatDownloadEta(total, recv, speedBps)
          : "";
        const etaTxt = etaRaw ? ` · ${etaRaw}` : "";
        const sizeTxt = total > 0
          ? `${formatBytesShort(recv)} / ${formatBytesShort(total)}`
          : formatBytesShort(recv);
        const stateLbl = nextPhase === "paused"
          ? L("Paused", "En pause")
          : L("Downloading", "Téléchargement");
        subEl.textContent = `${sizeTxt}${speedTxt}${etaTxt} · ${stateLbl}`;
      }
      return true;
    }
    function flushDownloadsPopoverRender() {
      lastDlPopoverRenderMs = performance.now();
      const root = getOpenDownloadsPopoverRoot();
      if (root) {
        renderPopoverContent(root, "downloads", currentPopoverPayload || {});
      }
    }
    function scheduleDownloadsPopoverRender() {
      const now = performance.now();
      const wait = Math.max(0, 220 - (now - lastDlPopoverRenderMs));
      if (wait === 0 && !dlPopoverThrottleTimer) {
        flushDownloadsPopoverRender();
        return;
      }
      if (dlPopoverThrottleTimer) return;
      dlPopoverThrottleTimer = setTimeout(() => {
        dlPopoverThrottleTimer = 0;
        flushDownloadsPopoverRender();
      }, wait);
    }

    let lastInternalDlNotifyMs = 0;
    window.__sgOnDownloadUpdate = (upd) => {
      if (upd) {
        const key = String(upd.id || upd.cef_download_id || upd.filename || "dl");
        activeDownloadsMap.set(key, upd);
        syncDownloadsRing();
        if (window.__v3 && typeof window.__v3.onDownloadUpdate === "function") {
          window.__v3.onDownloadUpdate(upd);
        }
      }
      const intModal = byId("v3-internal-frame-modal");
      const intFrame = byId("v3-internal-iframe");
      if (intModal && intModal.classList.contains("open") && intFrame && intFrame.contentWindow) {
        const nowMs = performance.now();
        const isTerminal = !!(upd && (upd.is_complete || upd.is_canceled || upd.is_paused));
        if (isTerminal || (nowMs - lastInternalDlNotifyMs) >= 250) {
          lastInternalDlNotifyMs = nowMs;
          try {
            intFrame.contentWindow.postMessage({ type: "sg-downloads-changed" }, "*");
          } catch (_) {}
        }
      }
      if (getOpenDownloadsPopoverRoot()) {
        if (patchDownloadCardInPlace(upd)) return;
        scheduleDownloadsPopoverRender();
      }
    };

    window.__sgOnExtensionsChanged = () => {
      if (IS_POPOVER_MODE && currentPopoverKind === "extensions") {
        const root = byId("floating-popover-root");
        if (root) renderPopoverContent(root, "extensions", currentPopoverPayload || {});
        return;
      }
      if (!hasNativeIpc()) {
        const pop = byId("v3-popover-panel");
        if (pop && pop.classList.contains("open") && pop.dataset.kind === "extensions") {
          renderPopoverContent(pop, "extensions", currentPopoverPayload || {});
        }
      }
    };

    // ------------------------------------------------------------------------
    // 3. POWER SAVER TOGGLE, POLICY & LIVE ENERGY TELEMETRY
    // ------------------------------------------------------------------------
    function formatPowerSourceLabel() {
      const t = livePowerTelemetry;
      if (!t || typeof t !== "object") {
        return L("Host power: AC / Desktop", "Alimentation : Secteur / Bureau");
      }
      if (typeof t.battery_percent === "number") {
        const pct = Math.max(0, Math.min(100, Math.round(t.battery_percent)));
        if (t.on_ac_power) {
          return t.is_charging
            ? L(`Charging · ${pct}%`, `En charge · ${pct} %`)
            : L(`AC Power · ${pct}%`, `Sur secteur · ${pct} %`);
        }
        const osTag = t.os_battery_saver ? L(" · Windows Saver", " · Économiseur Windows") : "";
        return L(`On Battery · ${pct}%${osTag}`, `Sur batterie · ${pct} %${osTag}`);
      }
      return t.on_ac_power
        ? L("AC Power (Desktop)", "Sur secteur (PC fixe)")
        : L("On Battery", "Sur batterie");
    }

    function renderPowerSaverSummary() {
      const box = byId("v3-power-saver-summary");
      if (!box) return;
      box.textContent = "";
      const head = el("div", "eco-summary-head");
      const statusText = powerSaverMode
        ? L("Energy Saver ACTIVE", "Économie d'énergie ACTIVE")
        : L("Standard Performance", "Performances standard");
      head.appendChild(el("strong", "", statusText));
      head.appendChild(el("span", "", formatPowerSourceLabel()));
      box.appendChild(head);

      const pills = el("div", "eco-summary-pills");
      const features = [
        [L("Zero-Reload Freeze (20s/45s)", "Gel sans recharge (20s/45s)"), true],
        [L("BG EcoQoS (Race-to-Idle)", "EcoQoS arrière-plan"), powerSaverMode],
        [L("0% Idle GPU Shader", "Shader GPU 0 % en pause"), powerSaverMode],
        [L("No Blur / FX", "Sans flou / effets"), powerSaverMode],
        [L("Hide BG Tabs", "Onglets masqués"), powerSaverMode],
        [L("2m Sleep · Max 2 BG", "Veille 2 min · Max 2"), powerSaverMode],
        [L("1Hz Idle · 0.5Hz Min", "1 Hz repos · 0,5 Hz min"), powerSaverMode],
        [L("No Speculative Preload", "Préchargement coupé"), powerSaverMode],
        [L("HW Video · No Ambient", "Vidéo HW · Sans Ambient"), powerSaverMode],
      ];
      features.forEach(([label, on]) => {
        pills.appendChild(el("span", on ? "eco-pill active" : "eco-pill", (on ? "✓ " : "○ ") + label));
      });
      box.appendChild(pills);
    }

    function syncPowerSaverUI() {
      document.body.classList.toggle("power-saver-active", !!powerSaverMode);
      const tb = byId("btn-v3-power-saver");
      if (tb) {
        tb.classList.toggle("active-eco", !!powerSaverMode);
        const srcLabel = formatPowerSourceLabel();
        const tip = powerSaverMode
          ? L(`Power Saver: ON (${srcLabel}) — EcoQoS, paused shaders & fast tab sleep`, `Économie d'énergie : ACTIF (${srcLabel}) — EcoQoS, shaders en pause et veille rapide`)
          : L(`Power Saver: OFF (${srcLabel})`, `Économie d'énergie : INACTIF (${srcLabel})`);
        tb.title = tip;
        tb.setAttribute("aria-label", tip);
      }
      const sb = byId("btn-perf-power-saver");
      if (sb) {
        sb.classList.toggle("on", !!powerSaverMode);
        sb.textContent = powerSaverMode ? "ON" : "OFF";
      }
      const polSel = byId("sel-perf-power-policy");
      if (polSel && powerSaverPolicy && polSel.value !== powerSaverPolicy) {
        polSel.value = powerSaverPolicy;
        if (window.__sgRefreshSelect) window.__sgRefreshSelect(polSel);
      }
      renderPowerSaverSummary();
      if (typeof bhPowerSaverChangeFn === "function") bhPowerSaverChangeFn();
    }
    window.__sgSyncPowerSaverUI = syncPowerSaverUI;

    async function applyPowerSaverPolicy(policyKey) {
      const normalized = String(policyKey || "below_20").trim().toLowerCase();
      powerSaverPolicy = normalized;
      const resp = await apiPostJson("/api/performance/power_policy", { policy: normalized }, null);
      if (resp && typeof resp.policy === "string") powerSaverPolicy = resp.policy;
      if (resp && resp.telemetry && typeof resp.telemetry === "object") livePowerTelemetry = resp.telemetry;
      if (resp && resp.decision && typeof resp.decision.energy_saver_engaged === "boolean") {
        if (normalized !== "off" && resp.decision.energy_saver_engaged !== powerSaverMode) {
          powerSaverMode = resp.decision.energy_saver_engaged;
          sendNativeIpc({ cmd: "set_power_saver", enabled: powerSaverMode });
          if (powerSaverMode && typeof sweepInactiveTabsForRam === "function") {
            sweepInactiveTabsForRam();
          }
        }
      }
      syncPowerSaverUI();
      showToast(L("Power Saver auto-policy updated", "Politique automatique d'économie d'énergie mise à jour"));
    }

    async function togglePowerSaverMode() {
      powerSaverMode = !powerSaverMode;
      syncPowerSaverUI();
      sendNativeIpc({ cmd: "set_power_saver", enabled: powerSaverMode });
      await apiPost("/api/profile/update_prefs", { power_saver_mode: powerSaverMode }).catch(() => {});
      if (powerSaverMode && typeof sweepInactiveTabsForRam === "function") {
        sweepInactiveTabsForRam();
      }
      showToast(powerSaverMode
        ? L("Power Saver ON (EcoQoS, static shaders, fast 2m tab sleep)", "Mode Économie d'énergie activé (EcoQoS, shaders en pause, veille 2 min)")
        : L("Power Saver OFF (full performance restored)", "Mode Économie d'énergie désactivé (performances complètes)"));
    }
    window.__sgTogglePowerSaver = togglePowerSaverMode;

    // ------------------------------------------------------------------------
    // 4. FLOATING POPOVER ENGINE (NATIVE WS_POPUP + DOM INLINE FALLBACK)
    // ------------------------------------------------------------------------
    function sendPopoverAction(action, payload, close) {
      const p = payload || {};
      if (IS_POPOVER_MODE && hasNativeIpc()) {
        sendNativeIpc({
          cmd: "popover_action",
          action,
          payload: p,
          close: close === undefined ? true : !!close
        });
      } else {
        handlePopoverActionInMain(action, p);
        if (close !== false) {
          if (window.__v3 && window.__v3.closeAllV3Popups) window.__v3.closeAllV3Popups(false);
        }
      }
    }
    window.__sgSendPopoverAction = sendPopoverAction;

    function openFloatingPopover(anchorEl, kind, width, height, payload, opts) {
      const w = Math.max(220, Math.round(Number(width || 340)));
      const h = Math.max(120, Math.round(Number(height || 360)));
      const options = opts || {};
      const nativeMode = hasNativeIpc();
      const anchorCorner = typeof options.anchorCorner === "string" && options.anchorCorner.trim()
        ? options.anchorCorner.trim()
        : null;
      const alignMode = options.alignLeft ? "left" : (options.alignCenter ? "center" : "right");
      let ax = typeof options.anchorX === "number" ? options.anchorX : 12;
      let ay = typeof options.anchorY === "number" ? options.anchorY : 82;
      let anchorRect = null;
      const vw = (typeof window !== "undefined" && typeof window.innerWidth === "number" && window.innerWidth > 0)
        ? window.innerWidth
        : 0;
      if (anchorEl && typeof anchorEl.getBoundingClientRect === "function") {
        const r = anchorEl.getBoundingClientRect();
        if (r && isFinite(r.left) && isFinite(r.right) && isFinite(r.bottom) && (r.width > 0 || r.right > 0)) {
          anchorRect = { left: r.left, right: r.right, bottom: r.bottom };
        }
        const rawAx = options.alignLeft
          ? r.left
          : (options.alignCenter ? (r.left + (r.width || 0) / 2 - w / 2) : (r.right - w));
        ax = Math.round(Math.max(8, Math.min(Math.max(8, (vw || 1280) - w - 8), rawAx)));
        if (nativeMode) {
          // Native WS_POPUP floating popover is a separate Win32 window clamped to the full monitor
          // in `windows_loop.rs`: NEVER clamp against `window.innerHeight` (only 80px in bar-only)!
          ay = Math.round(Math.max(r.bottom + 4, 80));
        } else {
          ay = Math.round(Math.max(8, Math.min(Math.max(8, window.innerHeight - h - 8), r.bottom + 6)));
        }
      } else if (!nativeMode && anchorCorner === "bottom_right") {
        ax = Math.round(Math.max(16, window.innerWidth - w - 16));
        ay = Math.round(Math.max(88, window.innerHeight - h - 16));
      }
      const enrichedPayload = Object.assign({
        lang: currentLang,
        surface_mode: activeSurfaceMode,
        theme_id: activeThemeId
      }, payload || {});

      if (nativeMode) {
        // NEVER calls set_overlay(true): web page stays 100% visible behind the floating popup!
        sendNativeIpc({
          cmd: "open_floating_popover",
          kind,
          anchor_x: ax,
          anchor_y: ay,
          width: w,
          height: h,
          auto_dismiss: options.autoDismiss !== false,
          ...(anchorCorner ? { anchor_corner: anchorCorner } : {}),
          ...(anchorRect ? {
            anchor_left: anchorRect.left,
            anchor_right: anchorRect.right,
            anchor_bottom: anchorRect.bottom,
            align: alignMode
          } : {}),
          ...(vw > 0 ? { viewport_w: vw } : {}),
          ...(options.forceReopen ? { force_reopen: true } : {}),
          payload: enrichedPayload
        });
        return;
      }

      // Non-native fallback: render same UI inline inside #v3-popover-panel positioned near anchor
      const pop = byId("v3-popover-panel");
      if (!pop) return;
      if (pop.classList.contains("open") && pop.dataset.kind === kind && !options.forceReopen) {
        if (window.__v3 && window.__v3.closeAllV3Popups) window.__v3.closeAllV3Popups(false);
        return;
      }
      if (window.__v3 && window.__v3.closeAllV3Popups) window.__v3.closeAllV3Popups(true);
      pop.dataset.kind = kind;
      pop.style.width = w + "px";
      pop.style.maxHeight = Math.min(h + 24, window.innerHeight - 24) + "px";
      if (anchorCorner === "bottom_right" && window.innerHeight >= h + 104) {
        pop.style.left = "auto";
        pop.style.right = "16px";
        pop.style.top = "auto";
        pop.style.bottom = "16px";
      } else {
        pop.style.left = ax + "px";
        pop.style.right = "auto";
        pop.style.top = ay + "px";
        pop.style.bottom = "auto";
      }
      pop.style.padding = "0";
      pop.classList.add("open");
      if (window.__v3 && window.__v3.syncOverlayState) window.__v3.syncOverlayState(false);
      currentPopoverKind = kind;
      currentPopoverPayload = enrichedPayload;
      Promise.resolve(renderPopoverContent(pop, kind, enrichedPayload)).catch(() => {});
    }
    window.__sgOpenFloatingPopover = openFloatingPopover;

    let popoverCleanupFns = [];
    function registerPopoverCleanup(fn) {
      if (typeof fn === "function") popoverCleanupFns.push(fn);
    }
    function flushPopoverCleanups() {
      if (!popoverCleanupFns.length) return;
      const fns = popoverCleanupFns;
      popoverCleanupFns = [];
      for (let i = 0; i < fns.length; i++) {
        try { fns[i](); } catch (_) {}
      }
    }
    window.__sgFlushPopoverCleanups = flushPopoverCleanups;

    function updateFloatingPopoverPayload(kind, patch) {
      if (!patch || typeof patch !== "object") return false;
      if (IS_POPOVER_MODE) {
        if (currentPopoverKind === kind && currentPopoverPayload) {
          Object.assign(currentPopoverPayload, patch);
          return true;
        }
        return false;
      }
      if (!hasNativeIpc()) {
        const pop = byId("v3-popover-panel");
        if (pop && pop.classList.contains("open") && pop.dataset.kind === kind) {
          if (currentPopoverPayload && typeof currentPopoverPayload === "object") {
            Object.assign(currentPopoverPayload, patch);
          }
          return true;
        }
        return false;
      }
      if (
        kind === "main_menu" &&
        lastMainMenuPopoverPayload &&
        mainMenuZoomSyncPendingAt > 0 &&
        (Date.now() - mainMenuZoomSyncPendingAt) < 1500
      ) {
        mainMenuZoomSyncPendingAt = 0;
        const nextPayload = Object.assign({}, lastMainMenuPopoverPayload, patch);
        delete nextPayload.__patch_zoom_only;
        lastMainMenuPopoverPayload = nextPayload;
        openFloatingPopover(
          byId("btn-main-menu"),
          "main_menu",
          368,
          744,
          Object.assign({}, nextPayload, { __patch_zoom_only: true }),
          { forceReopen: true }
        );
        return true;
      }
      if (
        kind === "zoom_control" &&
        window.__sgLastZoomPopPayload &&
        window.__sgZoomPopSyncPendingAt > 0 &&
        (Date.now() - window.__sgZoomPopSyncPendingAt) < 1500
      ) {
        window.__sgZoomPopSyncPendingAt = 0;
        const nextPayload = Object.assign({}, window.__sgLastZoomPopPayload, patch);
        delete nextPayload.__patch_zoom_only;
        window.__sgLastZoomPopPayload = nextPayload;
        openFloatingPopover(
          byId("btn-addr-zoom"),
          "zoom_control",
          248,
          156,
          Object.assign({}, nextPayload, { __patch_zoom_only: true }),
          { forceReopen: true }
        );
        return true;
      }
      return false;
    }

    function patchMainMenuZoomDom(zoomPct) {
      if (typeof zoomPct !== "number" || !isFinite(zoomPct)) return false;
      const pct = Math.round(zoomPct);
      currentZoomPct = pct;
      if ((currentPopoverKind === "main_menu" || currentPopoverKind === "zoom_control") && currentPopoverPayload) {
        currentPopoverPayload.zoom_pct = pct;
        currentPopoverPayload.zoomPct = pct;
      }
      const zPopEl = byId("sg-zoom-pop-val");
      if (zPopEl) {
        zPopEl.textContent = pct + "%";
        const zSubEl = byId("sg-zoom-pop-sub");
        if (zSubEl) {
          const host = (zSubEl.dataset && zSubEl.dataset.host) || "";
          zSubEl.textContent = host ? `${pct}% · ${host}` : `${pct}%`;
        }
        return true;
      }
      const zEl = byId("sg-menu-zoom-val") || document.querySelector(".sg-bm-zoom-val");
      if (zEl) {
        zEl.textContent = pct + " %";
        return true;
      }
      return false;
    }

    window.__sgPatchMainMenuZoom = (zoomPct) => {
      if (typeof zoomPct !== "number" || !isFinite(zoomPct)) return;
      const pct = Math.round(zoomPct);
      currentZoomPct = pct;
      const patch = { zoom_pct: pct, zoomPct: pct };
      if (IS_POPOVER_MODE || !hasNativeIpc()) {
        updateFloatingPopoverPayload("main_menu", patch);
        updateFloatingPopoverPayload("zoom_control", patch);
        patchMainMenuZoomDom(pct);
      } else {
        updateFloatingPopoverPayload("main_menu", patch);
        updateFloatingPopoverPayload("zoom_control", patch);
      }
    };

    function notifyPopoverPainted(revealSeq, renderSeq) {
      if (!IS_POPOVER_MODE || !hasNativeIpc()) return;
      const seqNum = Number(revealSeq || 0);
      let sent = false;
      let fallbackTimer = 0;
      const clearFb = () => {
        if (fallbackTimer) {
          try { clearTimeout(fallbackTimer); } catch (_) {}
          fallbackTimer = 0;
        }
      };
      const notify = () => {
        clearFb();
        if (sent) return;
        if (renderSeq !== undefined && renderSeq !== popoverRenderSeq) return;
        sent = true;
        sendNativeIpc({ cmd: "popover_painted", seq: seqNum });
      };
      if (typeof requestAnimationFrame === "function") {
        if (typeof setTimeout === "function") {
          fallbackTimer = setTimeout(notify, 90);
        }
        requestAnimationFrame(() => {
          if (renderSeq !== undefined && renderSeq !== popoverRenderSeq) {
            clearFb();
            return;
          }
          requestAnimationFrame(notify);
        });
      } else {
        notify();
      }
    }

    async function renderPopoverContent(root, kind, payload) {
      if (!root) return;
      const mySeq = ++popoverRenderSeq;
      if (typeof flushPopoverCleanups === "function") flushPopoverCleanups();
      const p = payload || {};
      if (p.lang && p.lang !== currentLang) currentLang = p.lang;
      if (p.surface_mode && p.surface_mode !== activeSurfaceMode) applySurfaceMode(p.surface_mode);
      if (p.theme_id && p.theme_id !== activeThemeId) applyCosmicTheme(p.theme_id);
      currentPopoverKind = kind;
      currentPopoverPayload = p;

      const closePopoverNow = () => {
        if (IS_POPOVER_MODE && hasNativeIpc()) sendNativeIpc({ cmd: "close_floating_popover" });
        else if (window.__v3 && window.__v3.closeAllV3Popups) window.__v3.closeAllV3Popups(false);
      };
      const mkBtn = (cls, text, onClick, opts) => {
        const b = el("button", cls, text);
        b.type = "button";
        if (opts) {
          if (opts.style) b.style.cssText = opts.style;
          if (opts.title) {
            b.title = opts.title;
            if (opts.ariaLabel) b.setAttribute("aria-label", opts.title);
          }
          if (opts.disabled) b.disabled = true;
          if (opts.id) b.id = opts.id;
          if (opts.dataset) Object.assign(b.dataset, opts.dataset);
        }
        if (typeof onClick === "function") b.addEventListener("click", onClick);
        return b;
      };
      const mkSvgPaths = (paths, strokeWidth, vb) => {
        const ns = "http://www.w3.org/2000/svg";
        const svg = document.createElementNS(ns, "svg");
        svg.setAttribute("viewBox", vb || "0 0 24 24");
        svg.setAttribute("fill", "none");
        svg.setAttribute("stroke", "currentColor");
        svg.setAttribute("stroke-width", strokeWidth || "1.8");
        svg.setAttribute("stroke-linecap", "round");
        svg.setAttribute("stroke-linejoin", "round");
        for (let i = 0; i < paths.length; i++) {
          const pt = document.createElementNS(ns, "path");
          pt.setAttribute("d", paths[i]);
          svg.appendChild(pt);
        }
        return svg;
      };
      const resolveZoomPct = (obj) => (typeof obj.zoomPct === "number")
        ? obj.zoomPct
        : ((typeof obj.zoom_pct === "number") ? obj.zoom_pct : currentZoomPct);

      // --- POPOVER: AUTO-UPDATE PROMPT (BOTTOM-RIGHT, WHITE LOADING BAR + HOVER PAUSE) ---
      if (kind === "update_prompt") {
        const card = el("div", "sg-upd-popup");
        const top = el("div", "");
        top.style.cssText = "display:flex;align-items:center;gap:10px;";
        const logo = el("img");
        logo.src = "/api/logo.png";
        logo.alt = "Singularity";
        logo.style.cssText = "width:28px;height:28px;border-radius:7px;flex-shrink:0;";
        const meta = el("div", "");
        meta.style.cssText = "min-width:0;flex:1;";
        meta.append(
          el("div", "sg-pop-title", L(`Singularity v${p.latest_version || ""} available`, `Singularity v${p.latest_version || ""} disponible`)),
          el("div", "sg-pop-sub", L(`Current: v${p.current_version || ""} · Ready to install`, `Actuelle : v${p.current_version || ""} · Prête à installer`))
        );
        top.append(logo, meta);

        const acts = el("div", "");
        acts.style.cssText = "display:flex;align-items:center;gap:6px;flex-wrap:nowrap;";
        acts.append(
          mkBtn("btn-gold", L("Update now", "Mettre à jour maintenant"), () => sendPopoverAction("update_now", p, true), { style: "height:29px;padding:0 11px;font-size:11.5px;white-space:nowrap;" }),
          mkBtn("btn-subtle", L("Later", "Rappeler plus tard"), () => sendPopoverAction("update_later", p, true), { style: "height:29px;padding:0 9px;font-size:11.5px;white-space:nowrap;" }),
          mkBtn("btn-subtle", L("Ignore", "Ignorer"), () => sendPopoverAction("update_ignore", { version: p.latest_tag || p.latest_version || "" }, true), { style: "height:29px;padding:0 9px;font-size:11.5px;white-space:nowrap;" })
        );

        const barTrack = el("div", "sg-upd-bar-track");
        const barFill = el("div", "sg-upd-bar-fill");
        barFill.style.transform = "scaleX(0)";
        barTrack.appendChild(barFill);
        card.append(top, acts, barTrack);
        closeAllCustomSelectMenus();
        root.replaceChildren(card);
        notifyPopoverPainted(p.__reveal_seq, mySeq);

        // Animate white bar 0->100% over 12s, pausing smoothly on hover, then fade out
        const totalMs = 12000;
        let elapsed = 0;
        let last = performance.now();
        let hovered = false;
        card.addEventListener("mouseenter", () => { hovered = true; });
        card.addEventListener("mouseleave", () => { hovered = false; last = performance.now(); });
        const tick = (now) => {
          if (!card.isConnected || mySeq !== popoverRenderSeq) return;
          if (!hovered) elapsed += Math.max(0, now - last);
          last = now;
          const ratio = Math.min(1, elapsed / totalMs);
          barFill.style.transform = "scaleX(" + ratio.toFixed(4) + ")";
          if (elapsed >= totalMs) {
            card.classList.add("fading-out");
            setTimeout(() => {
              if (!card.isConnected || mySeq !== popoverRenderSeq) return;
              closePopoverNow();
            }, 260);
            return;
          }
          requestAnimationFrame(tick);
        };
        requestAnimationFrame(tick);
        return;
      }

      const shell = el("div", "sg-pop-shell");
      const header = el("div", "sg-pop-header");
      const body = el("div", "sg-pop-body");
      const footer = el("div", "sg-pop-footer");
      let hasFooter = false;

      const closeBtn = mkBtn("sg-dl-act", "✕", closePopoverNow);
      const addCtxRow = (label, shortcut, onClick, opts) => {
        const o = opts || {};
        const btn = mkBtn(
          "sg-pctx-row" + (o.disabled ? " disabled" : "") + (o.danger ? " danger" : ""),
          "",
          o.disabled ? null : onClick,
          { disabled: !!o.disabled }
        );
        if (o.bare) {
          btn.appendChild(el("span", "sg-pctx-label", label));
        } else {
          const left = el("span", "sg-pctx-left");
          if (o.iconEl) left.appendChild(o.iconEl);
          left.appendChild(el("span", "sg-pctx-label", label));
          btn.appendChild(left);
        }
        if (shortcut) btn.appendChild(el("span", "sg-pctx-kbd", shortcut));
        body.appendChild(btn);
        return btn;
      };
      const addCtxSep = () => body.appendChild(el("div", "sg-pctx-sep"));

      // --- POPOVER 1: ADBLOCK SHIELD PER-SITE ---
      if (kind === "adblock") {
        const domain = String(p.domain || "");
        let enabled = p.enabled !== false;
        const count = Number(p.count || 0);
        const recent = Array.isArray(p.recent) ? p.recent : [];

        const titleWrap = el("div", "sg-pop-title");
        const im = el("img");
        im.src = "/api/logo.png";
        im.style.cssText = "width:16px;height:16px;border-radius:4px;" + (enabled ? "" : "filter:grayscale(1);opacity:0.55;");
        titleWrap.append(im, el("span", "", L("Singularity Shield", "Bouclier Singularity")));
        header.append(titleWrap, closeBtn);

        const card = el("div", "sg-pop-card");
        const row = el("div", "");
        row.style.cssText = "display:flex;align-items:center;justify-content:space-between;gap:10px;min-width:0;";
        const left = el("div", "");
        left.style.cssText = "min-width:0;flex:1;overflow:hidden;";
        left.append(
          el("div", "sg-dl-name", domain || L("Current site", "Site actuel")),
          el("div", "sg-pop-sub", enabled
            ? L(`${count} ad/tracker(s) blocked on this tab`, `${count} pub(s)/traqueur(s) bloqué(s) sur cet onglet`)
            : L("Shields are DOWN for this site", "Bouclier désactivé pour ce site"))
        );
        const tog = mkBtn("toggle-pill" + (enabled ? " on" : ""), enabled ? "ON" : "OFF", async () => {
          enabled = !enabled;
          tog.classList.toggle("on", enabled);
          tog.textContent = enabled ? "ON" : "OFF";
          im.style.filter = enabled ? "" : "grayscale(1)";
          im.style.opacity = enabled ? "1" : "0.55";
          const r = await apiPost("/api/adblock/site_toggle", { domain, enabled }).then(x => x.json()).catch(() => ({}));
          sendPopoverAction("adblock_toggled", { domain, enabled, disabled_domains: r.disabled_domains || null }, false);
        }, { disabled: !domain });
        row.append(left, tog);
        card.appendChild(row);
        body.appendChild(card);

        // Collapsible Brave-grade per-site advanced controls connected to /api/shields/site_policy
        if (domain) {
          const advWrap = el("div", "sg-pop-card");
          advWrap.style.cssText = "padding:8px 10px;display:flex;flex-direction:column;gap:8px;";
          const advBtn = mkBtn("btn-subtle", L("▸ Advanced controls for this site", "▸ Contrôles avancés pour ce site"), null, {
            id: "sg-adblock-adv-toggle",
            style: "width:100%;text-align:left;height:28px;padding:0 10px;font-size:11.5px;display:flex;align-items:center;justify-content:space-between;"
          });

          const advPanel = el("div", "");
          advPanel.id = "sg-adblock-adv-panel";
          advPanel.style.cssText = "display:none;flex-direction:column;gap:8px;padding-top:4px;";
          const advStatus = el("div", "sg-pop-sub", "");
          advStatus.style.fontSize = "11px";

          const makeSelectRow = (labelText, options, onChange) => {
            const r = el("div", "");
            r.style.cssText = "display:flex;align-items:center;justify-content:space-between;gap:8px;min-width:0;";
            const lbl = el("span", "sg-dl-meta", labelText);
            lbl.style.cssText = "min-width:0;flex:1;";
            r.appendChild(lbl);
            const sel = el("select", "engine-pill-select");
            sel.style.cssText = "height:26px;font-size:11.5px;padding:0 8px;min-width:132px;";
            options.forEach(([val, lbl]) => {
              const o = el("option", "", lbl);
              o.value = val;
              sel.appendChild(o);
            });
            sel.addEventListener("change", () => onChange(sel.value));
            r.appendChild(sel);
            return { row: r, select: sel };
          };

          const makeToggleRow = (labelText, onToggle) => {
            const r = el("div", "");
            r.style.cssText = "display:flex;align-items:center;justify-content:space-between;gap:8px;min-width:0;";
            const lbl = el("span", "sg-dl-meta", labelText);
            lbl.style.cssText = "min-width:0;flex:1;";
            r.appendChild(lbl);
            const btn = mkBtn("toggle-pill", "OFF", () => {
              const next = !btn.classList.contains("on");
              btn.classList.toggle("on", next);
              btn.textContent = next ? "ON" : "OFF";
              onToggle(next);
            });
            r.appendChild(btn);
            return { row: r, button: btn };
          };

          const saveSitePolicyPatch = async (patch) => {
            advStatus.textContent = L("Saving…", "Enregistrement…");
            const res = await apiPost("/api/shields/site_policy", Object.assign({ site: domain }, patch)).then(x => x.json()).catch(() => ({ ok: false }));
            advStatus.textContent = res && res.ok !== false
              ? L("Saved — reload tab to apply", "Enregistré — rechargez l'onglet pour appliquer")
              : L("Failed to save site policy", "Échec d'enregistrement");
          };

          const adRow = makeSelectRow(L("Trackers & Ads", "Traqueurs & Pubs"), [
            ["aggressive", L("Aggressive", "Agressif")],
            ["standard", L("Standard", "Standard")],
            ["disabled", L("Disabled", "Désactivé")]
          ], (v) => saveSitePolicyPatch({ adblock_level: v }));

          const fpRow = makeSelectRow(L("Anti-Fingerprinting", "Anti-Empreinte"), [
            ["strict", L("Strict", "Strict")],
            ["standard", L("Standard", "Standard")],
            ["disabled", L("Disabled", "Désactivé")]
          ], (v) => saveSitePolicyPatch({ fingerprint_level: v }));

          const ckRow = makeSelectRow(L("Cookies", "Cookies"), [
            ["block_third_party", L("Block cross-site", "Bloquer tiers")],
            ["block_all", L("Block all", "Tout bloquer")],
            ["allow_all", L("Allow all", "Tout autoriser")]
          ], (v) => saveSitePolicyPatch({ cookie_level: v }));

          const scriptsRow = makeToggleRow(L("Block scripts", "Bloquer scripts"), (v) => saveSitePolicyPatch({ block_all_scripts: v }));
          const forgetRow = makeToggleRow(L("Forgetful browsing", "Navigation oublieuse"), (v) => saveSitePolicyPatch({ forgetful_browsing: v }));

          advPanel.append(adRow.row, fpRow.row, ckRow.row, scriptsRow.row, forgetRow.row, advStatus);

          let advLoaded = false;
          let advLoading = false;
          const normLvl = (v, hi, def) => {
            const s = String(v || def).toLowerCase();
            if (s === "off" || s === "disabled") return "disabled";
            return s === hi ? hi : def;
          };
          const normCk = (v) => {
            const s = String(v || "block_third_party").toLowerCase();
            if (s === "allowall" || s === "allow_all") return "allow_all";
            if (s === "blockall" || s === "block_all") return "block_all";
            return "block_third_party";
          };

          const loadSitePolicy = async () => {
            if (advLoaded || advLoading) return;
            advLoading = true;
            try {
              const res = await apiFetch(`/api/shields/site_policy?site=${encodeURIComponent(domain)}`).then(x => x.json()).catch(() => null);
              if (mySeq !== popoverRenderSeq) return;
              const pol = res && res.policy ? res.policy : null;
              if (!pol) return;
              advLoaded = true;
              adRow.select.value = normLvl(pol.adblock_level, "aggressive", "standard");
              fpRow.select.value = normLvl(pol.fingerprint_level, "strict", "standard");
              ckRow.select.value = normCk(pol.cookie_level);
              if (typeof window.__sgRefreshSelect === "function") {
                window.__sgRefreshSelect(adRow.select);
                window.__sgRefreshSelect(fpRow.select);
                window.__sgRefreshSelect(ckRow.select);
              }
              const bs = !!pol.block_all_scripts;
              scriptsRow.button.classList.toggle("on", bs);
              scriptsRow.button.textContent = bs ? "ON" : "OFF";
              const fb = !!pol.forgetful_browsing;
              forgetRow.button.classList.toggle("on", fb);
              forgetRow.button.textContent = fb ? "ON" : "OFF";
            } finally {
              advLoading = false;
            }
          };

          let advOpen = false;
          advBtn.addEventListener("click", () => {
            advOpen = !advOpen;
            advPanel.style.display = advOpen ? "flex" : "none";
            advBtn.textContent = advOpen
              ? L("▾ Advanced controls for this site", "▾ Contrôles avancés pour ce site")
              : L("▸ Advanced controls for this site", "▸ Contrôles avancés pour ce site");
            if (advOpen) loadSitePolicy();
          });

          advWrap.append(advBtn, advPanel);
          body.appendChild(advWrap);
        }

        if (recent.length > 0) {
          body.appendChild(el("div", "sg-pop-sub", L("Recently blocked requests:", "Requêtes bloquées récemment :")));
          recent.slice(0, 12).forEach(item => {
            const it = el("div", "sg-pop-card");
            it.style.cssText = "padding:6px 8px;min-width:0;overflow:hidden;";
            const meta = el("div", "sg-dl-meta", String(item));
            meta.style.cssText = "min-width:0;overflow-wrap:anywhere;word-break:break-word;white-space:normal;";
            it.appendChild(meta);
            body.appendChild(it);
          });
        } else {
          body.appendChild(el("div", "sg-pop-sub", L("No blocked ad requests recorded on this page yet.", "Aucune requête publicitaire bloquée sur cette page pour le moment.")));
        }

        hasFooter = true;
        footer.append(
          mkBtn("btn-subtle", L("Shield settings", "Réglages"), () => sendPopoverAction("open_settings", { section: "mullvad" }, true), { style: "height:28px;padding:0 10px;font-size:11.5px;" }),
          mkBtn("btn-gold", L("Reload page", "Recharger la page"), () => sendPopoverAction("reload_active_tab", {}, true), { style: "height:28px;padding:0 12px;font-size:11.5px;" })
        );
      }

      // --- POPOVER 2: PASSWORD SAVE PROMPT ("Oui" / "Non ▾ Jamais") ---
      else if (kind === "password_save") {
        const isUpdatePrompt = !!p.is_update;
        header.append(
          el("div", "sg-pop-title", isUpdatePrompt ? L("Update password?", "Mettre à jour le mot de passe ?") : L("Save this password?", "Voulez-vous enregistrer ce mot de passe ?")),
          closeBtn
        );

        if (Number(p.dismiss_count || 0) >= 6 || p.suggest_never) {
          body.appendChild(el("div", "sg-pw-hint-banner", L(
            `You've dismissed saving for ${p.domain} ${p.dismiss_count || 6} times. Click the ▾ arrow next to No to select "Never for this site".`,
            `Vous avez refusé ${p.dismiss_count || 6} fois sur ${p.domain}. Cliquez sur la flèche ▾ à côté de Non pour choisir « Non, ne plus jamais demander ».`
          )));
        }

        body.appendChild(el("div", "sg-pop-sub", `${p.domain || ""}`));
        const userInp = el("input", "text-field");
        userInp.type = "text";
        userInp.value = String(p.username || "");
        userInp.placeholder = L("Username / Email", "Identifiant / Email");
        body.appendChild(userInp);

        const passRow = el("div", "");
        passRow.style.cssText = "display:flex;gap:6px;align-items:center;";
        const passInp = el("input", "text-field");
        passInp.type = "password";
        passInp.style.flex = "1";
        passInp.style.minWidth = "0";
        passInp.value = String(p.password || "");
        if (!passInp.value && p.prompt_id) {
          passInp.placeholder = "•".repeat(Math.min(Math.max(Number(p.password_len || 8), 4), 24));
        }
        const eyeBtn = mkBtn("btn-subtle", "", async () => {
          if (passInp.type === "password") {
            if (!passInp.value && p.prompt_id) {
              const rev = await apiPost("/api/vault/prompt_reveal", { prompt_id: p.prompt_id }).then(x => x.json()).catch(() => ({ ok: false }));
              if (rev && rev.ok && typeof rev.password === "string") passInp.value = rev.password;
            }
            passInp.type = "text";
          } else {
            passInp.type = "password";
          }
        }, { style: "height:34px;padding:0 10px;display:inline-flex;align-items:center;justify-content:center;", title: L("Show / hide password", "Afficher / masquer le mot de passe") });
        const eyeSvg = mkSvgPaths(["M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z", "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z"], "1.8");
        eyeSvg.style.cssText = "width:15px;height:15px;display:block;";
        eyeBtn.appendChild(eyeSvg);
        passRow.append(passInp, eyeBtn);
        body.appendChild(passRow);

        const statusLine = el("div", "sg-pop-sub", "");
        body.appendChild(statusLine);

        hasFooter = true;
        const splitWrap = el("div", "sg-split-btn-wrap");
        const noBtn = el("button", "btn-subtle sg-split-btn-main", L("No", "Non"));
        noBtn.type = "button";
        const arrowBtn = el("button", "btn-subtle sg-split-btn-arrow", "▾");
        arrowBtn.type = "button";
        arrowBtn.title = L("More options", "Plus d'options");
        const dropMenu = el("div", "sg-split-btn-menu");
        const neverBtn = el("button", "sg-pop-item danger", L("No, never ask for this site", "Non, ne plus jamais demander"));
        neverBtn.type = "button";
        dropMenu.appendChild(neverBtn);

        const closeDropMenu = () => dropMenu.classList.remove("open");

        arrowBtn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          dropMenu.classList.toggle("open");
        });

        shell.addEventListener("pointerdown", (ev) => {
          if (dropMenu.classList.contains("open") && !splitWrap.contains(ev.target)) closeDropMenu();
        });

        const onDropMenuEscape = (ev) => {
          if (!shell.isConnected) {
            document.removeEventListener("keydown", onDropMenuEscape, true);
            return;
          }
          if (ev.key === "Escape" && dropMenu.classList.contains("open")) {
            ev.preventDefault();
            if (typeof ev.stopImmediatePropagation === "function") ev.stopImmediatePropagation();
            ev.stopPropagation();
            closeDropMenu();
          }
        };
        document.addEventListener("keydown", onDropMenuEscape, true);
        if (typeof registerPopoverCleanup === "function") {
          registerPopoverCleanup(() => document.removeEventListener("keydown", onDropMenuEscape, true));
        }

        let decisionInFlight = false;
        const setDecisionDisabled = (v) => { noBtn.disabled = v; neverBtn.disabled = v; yesBtn.disabled = v; };
        const commitDecision = async (decision) => {
          if (decisionInFlight) return;
          closeDropMenu();
          decisionInFlight = true;
          setDecisionDisabled(true);
          let r = { ok: false };
          try {
            r = await apiPost("/api/vault/save_prompt_decision", {
              prompt_id: p.prompt_id || "",
              existing_id: p.existing_id || "",
              domain: p.domain || "",
              url: p.origin || "",
              username: userInp.value || "",
              password: passInp.value || "",
              decision
            }).then(x => x.json()).catch(() => ({ ok: false }));
          } catch (_) {
            r = { ok: false };
          }
          if (decision === "save" && r && r.locked) {
            decisionInFlight = false;
            setDecisionDisabled(false);
            statusLine.style.color = "var(--gold-bright)";
            statusLine.textContent = L("Vault is locked — unlock it in Settings > Passwords.", "Coffre verrouillé — déverrouillez-le dans Paramètres > Coffre-fort.");
            statusLine.appendChild(document.createElement("br"));
            statusLine.appendChild(mkBtn("btn-gold", L("Unlock Vault", "Déverrouiller le coffre"), () => sendPopoverAction("open_settings", { section: "vault" }, true), { style: "height:26px;margin-top:4px;font-size:11px;" }));
            return;
          }
          if (decision === "save" && (!r || r.ok === false || r.error)) {
            decisionInFlight = false;
            setDecisionDisabled(false);
            statusLine.style.color = "var(--danger, #f87171)";
            statusLine.textContent = (r && r.error)
              ? String(r.error)
              : L("Failed to save password to Vault. Please try again.", "Échec de l'enregistrement dans le coffre. Veuillez réessayer.");
            return;
          }
          sendPopoverAction("password_decision", { decision, domain: p.domain, tab_id: p.tab_id, result: r }, true);
        };

        noBtn.addEventListener("click", () => commitDecision("dismiss"));
        neverBtn.addEventListener("click", () => commitDecision("never"));
        const yesBtn = mkBtn("btn-gold", isUpdatePrompt ? L("Update", "Mettre à jour") : L("Yes", "Oui"), () => commitDecision("save"), { style: "height:31px;padding:0 18px;" });

        splitWrap.appendChild(noBtn);
        splitWrap.appendChild(arrowBtn);
        splitWrap.appendChild(dropMenu);
        footer.appendChild(splitWrap);
        footer.appendChild(yesBtn);
      }

      // --- POPOVER 3: BOOKMARK EDITOR (TITLE + FOLDER SELECTOR + INLINE FOLDER CREATE) ---
      else if (kind === "bookmark_editor") {
        header.appendChild(el("div", "sg-pop-title", p.is_new ? L("Bookmark added", "Favori ajouté") : L("Edit bookmark", "Modifier le favori")));
        header.appendChild(closeBtn);

        body.appendChild(el("div", "sg-pop-sub", L("Name", "Nom")));
        const titleInp = el("input", "text-field");
        titleInp.type = "text";
        titleInp.value = String(p.title || "");
        body.appendChild(titleInp);

        body.appendChild(el("div", "sg-pop-sub", L("Folder / Group", "Dossier / Groupe")));
        const folderSel = el("select", "engine-pill-select");
        folderSel.style.width = "100%";
        const appendOpt = (val, lbl) => {
          const o = document.createElement("option");
          o.value = val;
          o.textContent = lbl;
          folderSel.appendChild(o);
        };
        appendOpt("bookmark_bar", L("Bookmarks bar", "Barre de favoris"));
        (p.folders || []).forEach(f => appendOpt(f.id, f.title));
        if (p.parent_id && Array.from(folderSel.options).some(o => o.value === p.parent_id)) {
          folderSel.value = p.parent_id;
        } else {
          folderSel.value = "bookmark_bar";
        }
        body.appendChild(folderSel);

        const newFolderRow = el("div", "");
        newFolderRow.style.cssText = "display:flex;gap:6px;margin-top:4px;";
        const newFolderInp = el("input", "text-field");
        newFolderInp.style.flex = "1";
        newFolderInp.style.minWidth = "0";
        newFolderInp.placeholder = L("New folder (e.g. YouTube, Spotify)...", "Nouveau dossier (ex. YouTube, Spotify)...");
        const addFolderBtn = mkBtn("btn-subtle", "+ " + L("Folder", "Dossier"), async () => {
          const fn = (newFolderInp.value || "").trim();
          if (!fn) return;
          const res = await apiPost("/api/bookmarks/add", { kind: "folder", parent_id: "bookmark_bar", title: fn }).then(x => x.json()).catch(() => null);
          const fid = (res && (res.id || (res.node && res.node.id))) || "";
          if (fid) {
            appendOpt(fid, fn);
            folderSel.value = fid;
            newFolderInp.value = "";
            if (window.__sgRefreshSelect) window.__sgRefreshSelect(folderSel);
          }
        });
        newFolderRow.append(newFolderInp, addFolderBtn);
        body.appendChild(newFolderRow);

        hasFooter = true;
        footer.append(
          mkBtn("btn-subtle btn-danger", L("Remove", "Supprimer"), async () => {
            if (p.id) await apiPost("/api/bookmarks/delete", { id: p.id }).catch(() => {});
            else await apiPost("/api/bookmarks/toggle", { url: p.url, title: p.title }).catch(() => {});
            sendPopoverAction("bookmark_deleted", { id: p.id, url: p.url }, true);
          }),
          mkBtn("btn-gold", L("Done", "Terminé"), async () => {
            const newTitle = (titleInp.value || "").trim() || p.url;
            const targetFolder = folderSel.value || "bookmark_bar";
            if (p.id) {
              await apiPost("/api/bookmarks/update", { id: p.id, title: newTitle, url: p.url }).catch(() => {});
              if (targetFolder && targetFolder !== (p.parent_id || "")) {
                await apiPost("/api/bookmarks/move", { id: p.id, parent_id: targetFolder }).catch(() => {});
              }
            } else {
              await apiPost("/api/bookmarks/add", { title: newTitle, url: p.url, parent_id: targetFolder }).catch(() => {});
            }
            sendPopoverAction("bookmark_saved", { url: p.url, title: newTitle, folder: targetFolder }, true);
          })
        );
      }

      // --- POPOVER 4: BOOKMARK FOLDER & OVERFLOW (`»`) ---
      else if (kind === "bookmark_folder" || kind === "bookmark_overflow") {
        header.append(el("div", "sg-pop-title", kind === "bookmark_folder" ? (p.title || L("Folder", "Dossier")) : L("More bookmarks", "Autres favoris")), closeBtn);
        const items = Array.isArray(p.children) ? p.children : (Array.isArray(p.items) ? p.items : []);
        if (!items.length) {
          body.appendChild(el("div", "sg-pop-sub", L("Empty folder", "Dossier vide")));
        } else {
          const renderList = (nodes, depth) => {
            nodes.forEach(n => {
              if (!n || n.kind === "separator") return;
              if (n.kind === "folder") {
                const subHdr = el("div", "sg-pop-sub", "");
                subHdr.style.cssText = "display:inline-flex;align-items:center;gap:6px;min-width:0;padding-left:" + (depth * 10) + "px;";
                const fIco = mkSvgPaths(["M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"], "1.8");
                fIco.style.cssText = "width:13px;height:13px;flex-shrink:0;color:var(--gold-core);";
                subHdr.append(fIco, el("span", "sg-pop-item-label", n.title || L("Folder", "Dossier")));
                body.appendChild(subHdr);
                if (Array.isArray(n.children)) renderList(n.children, depth + 1);
                return;
              }
              if (!n.url) return;
              const btn = mkBtn("sg-pop-item", "", () => sendPopoverAction("navigate", { url: n.url, title: n.title }, true));
              btn.style.paddingLeft = (10 + depth * 10) + "px";
              const left = el("span", "sg-pop-item-left");
              left.append(createBookmarkIconNode(n.url), el("span", "sg-pop-item-label", n.title || n.url));
              btn.appendChild(left);
              body.appendChild(btn);
            });
          };
          renderList(items, 0);
        }
      }

      // --- POPOVER 5: EXTENSIONS MENU (PUZZLE BRAVE/CHROME STYLE) ---
      else if (kind === "extensions") {
        header.append(el("div", "sg-pop-title", L("Extensions", "Extensions")), closeBtn);
        const seedList = Array.isArray(p.installed) ? p.installed : [];
        const resp = await apiFetch("/api/extensions/list").then(r => r.json()).catch(() => ({ installed: [] }));
        if (mySeq !== popoverRenderSeq) return;
        const fetched = Array.isArray(resp.installed) ? resp.installed : (Array.isArray(resp.extensions) ? resp.extensions : []);
        const list = fetched.length > 0 ? fetched : seedList;
        if (!list.length) {
          body.appendChild(el("div", "sg-pop-sub", L("No extensions installed yet.", "Aucune extension installée.")));
        } else {
          list.forEach(ext => {
            const row = el("div", "sg-pop-card");
            row.style.cssText = "flex-direction:row;align-items:center;justify-content:space-between;gap:8px;padding:7px 9px;min-width:0;overflow:hidden;";
            const left = mkBtn("sg-pop-item", "", () => sendPopoverAction("open_extension_popup", { ext_id: ext.id }, true), { style: "padding:2px 4px;flex:1;width:auto;min-width:0;overflow:hidden;" });
            const ic = el("span", "sg-pop-item-left");
            ic.appendChild(buildExtensionIconNode(ext, 18, "puzzle"));
            ic.appendChild(el("span", "sg-pop-item-label", ext.name || ext.id));
            left.appendChild(ic);

            const ctrls = el("div", "");
            ctrls.style.cssText = "display:inline-flex;align-items:center;gap:4px;flex-shrink:0;";
            const subMenu = el("div", "sg-pop-submenu");
            if (ext.options_path) {
              subMenu.appendChild(mkBtn("sg-pop-item", L("Options", "Options"), () => sendPopoverAction("open_extension_options", { ext_id: ext.id }, true)));
            }
            subMenu.append(
              mkBtn("sg-pop-item", L("Manage & Permissions", "Gérer & Autorisations"), () => sendPopoverAction("open_settings", { section: "extensions" }, true)),
              mkBtn("sg-pop-item", L("Reload extension", "Recharger l'extension"), () => sendPopoverAction("reload_extension", { ext_id: ext.id, name: ext.name }, true)),
              mkBtn("sg-pop-item danger", L("Remove from Singularity", "Supprimer de Singularity"), () => sendPopoverAction("remove_extension", { ext_id: ext.id }, true))
            );
            const pinBtn = mkBtn("sg-dl-act" + (ext.pinned ? " active" : ""), "", async () => {
              const nextPinned = !ext.pinned;
              ext.pinned = nextPinned;
              await apiPost("/api/extensions/pin", { id: ext.id, pinned: nextPinned }).catch(() => {});
              sendPopoverAction("toggle_ext_pin", { id: ext.id, pinned: nextPinned }, false);
              if (mySeq === popoverRenderSeq) renderPopoverContent(root, "extensions", Object.assign({}, p, { installed: list }));
            }, { title: ext.pinned ? L("Unpin", "Désépingler") : L("Pin to toolbar", "Épingler à la barre"), ariaLabel: true });
            pinBtn.appendChild(mkSvgPaths(["M12 17v5", "M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"], "1.8"));
            const moreBtn = mkBtn("sg-dl-act", "", () => subMenu.classList.toggle("open"), { title: L("More actions", "Plus d'actions"), ariaLabel: true });
            moreBtn.appendChild(mkSvgPaths(["M12 5h.01", "M12 12h.01", "M12 19h.01"], "2.6"));
            ctrls.append(pinBtn, moreBtn);
            row.append(left, ctrls);
            body.append(row, subMenu);
          });
        }
        hasFooter = true;
        footer.appendChild(mkBtn("sg-pop-item", L("Manage extensions", "Gérer les extensions"), () => sendPopoverAction("open_settings", { section: "extensions" }, true)));
      }

      // --- POPOVER 6: DOWNLOADS (BRAVE-STYLE DARK OLED UI) ---
      else if (kind === "downloads") {
        const mkDlSvg = (paths, vb) => mkSvgPaths(paths, "1.8", vb);
        const DL_GROUPS = [
          [["pdf","doc","docx","xls","xlsx","ppt","pptx","txt","md","csv","rtf","odt","epub"], { cls: "ico-doc", paths: ["M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z", "M14 2v6h6", "M8 13h8", "M8 17h5"] }],
          [["png","jpg","jpeg","gif","webp","svg","bmp","avif","ico"], { cls: "ico-img", paths: ["M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z", "M8.5 10a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3z", "M21 15l-5-5L5 21"] }],
          [["mp4","mkv","webm","mov","avi","m4v"], { cls: "ico-vid", paths: ["M4 5h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2z", "M10 9l5 3-5 3V9z"] }],
          [["mp3","wav","flac","ogg","m4a","aac","opus"], { cls: "ico-aud", paths: ["M9 18V5l12-2v13", "M6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6z", "M18 19a3 3 0 1 0 0-6 3 3 0 0 0 0 6z"] }],
          [["zip","rar","7z","tar","gz","xz","bz2","zst","iso"], { cls: "ico-arc", paths: ["M21 8v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8", "M3 8l2-5h14l2 5", "M10 12h4"] }],
          [["exe","msi","msix","dmg","pkg","deb","rpm","appimage","apk"], { cls: "ico-app", paths: ["M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z", "M12 12l8-4.5", "M12 12v9", "M12 12L4 7.5"] }]
        ];
        const DL_EXT_MAP = new Map();
        for (const [exts, meta] of DL_GROUPS) for (const ex of exts) DL_EXT_MAP.set(ex, meta);
        const DL_BIN_META = { cls: "ico-bin", paths: ["M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z", "M14 2v6h6"] };
        const dlTypeMeta = (filename) => DL_EXT_MAP.get(String(filename || "").toLowerCase().split(".").pop() || "") || DL_BIN_META;
        const notifyDlToast = (message) => {
          if (message) sendPopoverAction("show_toast", { message: String(message) }, false);
        };
        const postDlAction = async (payload) => {
          try {
            const resp = await apiPost("/api/downloads/action", payload);
            const data = await resp.json().catch(() => ({}));
            return { httpOk: resp.ok, data };
          } catch (_) {
            return { httpOk: false, data: { ok: false, error: L("Download action failed.", "Échec de l'action de téléchargement.") } };
          }
        };
        const renderEmptyState = (listHost) => {
          listHost.textContent = "";
          const empty = el("div", "sg-dl-empty");
          const ico = el("div", "sg-dl-empty-ico");
          ico.appendChild(mkDlSvg(["M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4", "M7 10l5 5 5-5", "M12 15V3"]));
          empty.append(ico, el("div", "", L("No recent downloads", "Aucun téléchargement récent")));
          listHost.appendChild(empty);
        };

        header.appendChild(el("div", "sg-pop-title", L("Downloads", "Téléchargements")));
        const headRight = el("div", "sg-dl-head-actions");
        const listEl = el("div", "sg-dl-list");

        const openDirBtn = mkBtn("sg-dl-head-btn", "", async () => {
          const { httpOk, data } = await postDlAction({ action: "open_folder" });
          if (!httpOk || data.ok === false) notifyDlToast(data.error || L("Unable to open Downloads folder.", "Impossible d'ouvrir le dossier Téléchargements."));
        }, { title: L("Open downloads folder", "Ouvrir le dossier des téléchargements"), ariaLabel: true });
        openDirBtn.appendChild(mkDlSvg(["M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"]));

        const clrBtn = mkBtn("sg-dl-head-btn", "", async () => {
          const { httpOk, data } = await postDlAction({ action: "clear_completed" });
          if (!httpOk || data.ok === false) {
            notifyDlToast(data.error || L("Unable to clear downloads.", "Impossible d'effacer les téléchargements."));
            return;
          }
          listEl.querySelectorAll(".sg-dl-card").forEach((c) => {
            if (c.dataset.dlPhase !== "active" && c.dataset.dlPhase !== "paused") c.remove();
          });
          if (!listEl.querySelector(".sg-dl-card")) renderEmptyState(listEl);
        }, { title: L("Clear completed downloads", "Effacer les téléchargements terminés"), ariaLabel: true });
        clrBtn.appendChild(mkDlSvg(["M3 6h18", "M8 6V4h8v2", "M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"]));

        const openPrismBtn = mkBtn("sg-dl-head-btn", "", async () => {
          const st = await apiFetch("/api/downloads/prism/status").then(x => x.json()).catch(() => null);
          if (st && st.installed) {
            const res = await apiPostJson("/api/downloads/prism/open", {}, { ok: false });
            if (!res || res.ok === false) {
              notifyDlToast((res && res.error) || L("Unable to open Prism.", "Impossible d'ouvrir Prism."));
            }
          } else {
            const res = await apiPostJson("/api/downloads/prism/install", { force: false }, { ok: false });
            if (res && res.ok !== false) {
              notifyDlToast(L("Installing Prism from GitHub...", "Installation de Prism depuis GitHub..."));
            } else {
              notifyDlToast((res && res.error) || L("Prism installation requires Windows x64.", "L'installation de Prism nécessite Windows x64."));
            }
          }
        }, { title: L("Open Prism Download Manager", "Ouvrir Prism Download Manager"), ariaLabel: true });
        openPrismBtn.appendChild(mkDlSvg(["M13 2L3 14h9l-1 8 10-12h-9l1-8z"]));

        headRight.append(openPrismBtn, openDirBtn, clrBtn, closeBtn);
        header.appendChild(headRight);

        const r = await apiFetch("/api/downloads/list").then(x => x.json()).catch(() => ({ records: [] }));
        if (mySeq !== popoverRenderSeq) return;
        const records = (Array.isArray(r.records) ? r.records.slice() : []).sort((a, b) => {
          const at = Math.max(Number(a.updated_at_unix || 0), Number(a.created_at_unix || 0));
          const bt = Math.max(Number(b.updated_at_unix || 0), Number(b.created_at_unix || 0));
          return (bt - at) || (Number(b.created_at_unix || 0) - Number(a.created_at_unix || 0)) || (Number(b.id || 0) - Number(a.id || 0));
        });

        const dlStateMap = {
          completed: L("Completed", "Terminé"),
          paused: L("Paused", "En pause"),
          canceled: L("Canceled", "Annulé"),
          cancelled: L("Canceled", "Annulé"),
          failed: L("Failed", "Échec"),
          queued: L("Queued", "En attente")
        };
        const localizeState = (stStr, missing) => missing ? L("Deleted", "Supprimé") : (dlStateMap[stStr] || L("Downloading", "Téléchargement"));

        if (!records.length) {
          renderEmptyState(listEl);
        } else {
          records.slice(0, 25).forEach((d) => {
            const stStr = String(d.state || "").toLowerCase();
            const isActive = stStr === "inprogress" || stStr === "in_progress" || stStr === "queued";
            const isPaused = stStr === "paused";
            const isComplete = stStr === "completed";
            const missing = isComplete && d.file_exists === false;
            const phase = isComplete ? "completed" : (isPaused ? "paused" : (isActive ? "active" : "other"));

            const card = el("div", "sg-dl-card" + (missing ? " deleted" : ""));
            card.dataset.dlId = String(d.id);
            if (d.cef_download_id != null) card.dataset.cefId = String(d.cef_download_id);
            card.dataset.dlPhase = phase;

            const tMeta = dlTypeMeta(d.filename);
            const ico = el("div", "sg-dl-ico " + tMeta.cls);
            ico.appendChild(mkDlSvg(tMeta.paths));
            card.appendChild(ico);

            const canOpen = isComplete && !missing;
            const main = el("div", "sg-dl-main" + (canOpen ? " clickable" : ""));
            const titleRow = el("div", "sg-dl-title-row");
            const titleEl = el("div", "sg-dl-title", d.filename || "download");
            titleEl.title = d.filename || "download";
            titleRow.appendChild(titleEl);
            const pct = (typeof d.percent === "number" && d.percent >= 0)
              ? Math.min(100, Math.max(0, Math.round(d.percent)))
              : (d.total_bytes > 0 ? Math.min(100, Math.round((Number(d.received_bytes || 0) / Number(d.total_bytes)) * 100)) : 0);
            if (isActive || isPaused) titleRow.appendChild(el("span", "sg-dl-pct", pct + "%"));
            main.appendChild(titleRow);

            const totalBytes = Number(d.total_bytes || 0);
            const recvBytes = Number(d.received_bytes != null ? d.received_bytes : (d.bytes_downloaded || 0));
            const speedBps = Number(d.speed_bps || 0);
            const speedTxt = (isActive && speedBps > 0) ? ` · ${formatBytesShort(speedBps)}/s` : "";
            const etaRaw = (isActive && totalBytes > recvBytes && speedBps > 0)
              ? formatDownloadEta(totalBytes, recvBytes, speedBps)
              : "";
            const etaTxt = etaRaw ? ` · ${etaRaw}` : "";
            const sizeTxt = totalBytes > 0
              ? (isComplete ? formatBytesShort(totalBytes) : `${formatBytesShort(recvBytes)} / ${formatBytesShort(totalBytes)}`)
              : formatBytesShort(recvBytes);
            main.appendChild(el("div", "sg-dl-sub", `${sizeTxt}${speedTxt}${etaTxt} · ${localizeState(stStr, missing)}`));

            if (isActive || isPaused) {
              const bar = el("div", "sg-dl-progress");
              const fill = el("div", "sg-dl-progress-fill");
              fill.style.width = pct + "%";
              bar.appendChild(fill);
              main.appendChild(bar);
            }

            const runOpen = async () => {
              const { httpOk, data } = await postDlAction({ id: d.id, action: "open" });
              if (data && data.blocked_executable) {
                await postDlAction({ id: d.id, action: "reveal" });
                notifyDlToast(L("Executable opened in folder for safety", "Fichier exécutable ouvert dans le dossier par sécurité"));
                return;
              }
              if (!httpOk || data.ok === false) notifyDlToast(data.error || L("Unable to open file.", "Impossible d'ouvrir le fichier."));
            };
            const runReveal = async () => {
              const { httpOk, data } = await postDlAction({ id: d.id, action: "reveal" });
              if (!httpOk || data.ok === false) notifyDlToast(data.error || L("Unable to show file in folder.", "Impossible d'afficher le fichier dans le dossier."));
            };

            if (canOpen) main.addEventListener("click", runOpen);
            card.appendChild(main);

            const acts = el("div", "sg-dl-card-acts");
            const mkIconBtn = (paths, title, onClick, extraCls) => {
              const b = mkBtn("sg-dl-icon-btn" + (extraCls ? " " + extraCls : ""), "", (ev) => {
                ev.stopPropagation();
                onClick(ev, b);
              }, { title, ariaLabel: true });
              b.appendChild(mkDlSvg(paths));
              return b;
            };

            if (canOpen) {
              acts.appendChild(mkIconBtn(["M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6", "M15 3h6v6", "M10 14L21 3"], L("Open file", "Ouvrir le fichier"), runOpen));
            }
            if (isActive || isPaused) {
              acts.appendChild(mkIconBtn(
                isPaused ? ["M6 4l14 8-14 8V4z"] : ["M6 4h4v16H6z", "M14 4h4v16h-4z"],
                isPaused ? L("Resume", "Reprendre") : L("Pause", "Pause"),
                async () => {
                  const { httpOk, data } = await postDlAction({ id: d.id, action: isPaused ? "resume" : "pause" });
                  if (!httpOk || data.ok === false) notifyDlToast(data.error || L("Unable to update download.", "Impossible de mettre à jour le téléchargement."));
                  else if (mySeq === popoverRenderSeq) renderPopoverContent(root, "downloads", p);
                }
              ));
              acts.appendChild(mkIconBtn(
                ["M18 6L6 18", "M6 6l12 12"],
                L("Cancel download", "Annuler le téléchargement"),
                async () => {
                  const { httpOk, data } = await postDlAction({ id: d.id, action: "cancel" });
                  if (!httpOk || data.ok === false) notifyDlToast(data.error || L("Unable to cancel download.", "Impossible d'annuler le téléchargement."));
                  else {
                    sendPopoverAction("download_action", { id: d.id, cef_download_id: d.cef_download_id, action: "cancel", keep_open: true }, false);
                    if (mySeq === popoverRenderSeq) renderPopoverContent(root, "downloads", p);
                  }
                },
                "danger"
              ));
            }
            if (!missing && d.destination_path) {
              acts.appendChild(mkIconBtn(["M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"], L("Show in folder", "Afficher dans le dossier"), runReveal));
            }
            if (d.url && !isActive && !isPaused) {
              acts.appendChild(mkIconBtn(
                ["M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71", "M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"],
                L("Copy download link", "Copier le lien de téléchargement"),
                () => {
                  sendNativeIpc({ cmd: "copy_text", text: d.url });
                  navigator.clipboard?.writeText(d.url).catch(() => {});
                  notifyDlToast(L("Download link copied", "Lien de téléchargement copié"));
                }
              ));
            }
            if (!isActive && !isPaused) {
              acts.appendChild(mkIconBtn(
                ["M18 6L6 18", "M6 6l12 12"],
                L("Remove from list", "Retirer de la liste"),
                async () => {
                  const { httpOk, data } = await postDlAction({ id: d.id, action: "remove" });
                  if (!httpOk || data.ok === false) {
                    notifyDlToast(data.error || L("Unable to remove entry.", "Impossible de retirer l'entrée."));
                    return;
                  }
                  card.remove();
                  if (!listEl.querySelector(".sg-dl-card")) renderEmptyState(listEl);
                },
                "danger"
              ));
            }
            card.appendChild(acts);
            listEl.appendChild(card);
          });
        }
        body.appendChild(listEl);

        hasFooter = true;
        const allBtn = mkBtn("sg-dl-footer-btn", "", () => sendPopoverAction("open_downloads_page", {}, true));
        allBtn.append(el("span", "", L("Show all downloads", "Afficher tous les téléchargements")), el("span", "sg-pctx-kbd", "Ctrl+J"));
        footer.appendChild(allBtn);
      }

      // --- POPOVER 7: MEDIA HUB (ONLY TABS WITH AUDIO/VIDEO) ---
      else if (kind === "media") {
        header.append(el("div", "sg-pop-title", L("Media Hub", "Hub Média")), closeBtn);
        const ms = await apiFetch("/api/media/sessions").then(r => r.json()).catch(() => ({ sessions: [] }));
        if (mySeq !== popoverRenderSeq) return;
        const mediaTabs = [];
        const seenTabIds = new Set();
        (Array.isArray(ms.sessions) ? ms.sessions : []).forEach(s => {
          const tid = Number(s.tab_id || 0);
          if (tid > 0 && !seenTabIds.has(tid)) {
            seenTabIds.add(tid);
            mediaTabs.push({
              tab_id: tid,
              title: s.title || s.origin || `Tab #${tid}`,
              artist: s.artist || s.origin || "",
              playing: String(s.state || "").toLowerCase() === "playing",
              muted: !!s.muted,
              volume: typeof s.volume === "number" ? s.volume : 1.0
            });
          }
        });
        (Array.isArray(p.media_tabs) ? p.media_tabs : []).forEach(t => {
          const tid = Number(t.id || t.tab_id || 0);
          if (tid > 0 && !seenTabIds.has(tid)) {
            seenTabIds.add(tid);
            mediaTabs.push({
              tab_id: tid,
              title: t.title || t.url || `Tab #${tid}`,
              artist: t.host || "",
              playing: true,
              muted: !!t.muted,
              volume: 1.0
            });
          }
        });

        if (!mediaTabs.length) {
          body.appendChild(el("div", "sg-pop-sub", L("No tabs are currently playing audio or video.", "Aucun onglet ne lit d'audio ou de vidéo actuellement.")));
        } else {
          mediaTabs.forEach(m => {
            const card = el("div", "sg-pop-card");
            const titleBtn = mkBtn("sg-pop-item", "", () => sendPopoverAction("activate_tab", { tab_id: m.tab_id }, true), { style: "padding:2px 0;" });
            titleBtn.append(el("span", "sg-dl-name", m.title), el("span", "sg-pop-kbd", L("Go →", "Aller →")));
            card.appendChild(titleBtn);
            if (m.artist) card.appendChild(el("div", "sg-pop-sub", m.artist));

            const ctrls = el("div", "sg-dl-actions");
            const MEDIA_ICONS = {
              toggle: ["M5 5l7 7-7 7V5z", "M15 5v14", "M19 5v14"],
              replay: ["M3 12a9 9 0 1 0 3-6.7L3 8", "M3 3v5h5"],
              volOn: ["M11 5L6 9H2v6h4l5 4V5z", "M15.54 8.46a5 5 0 0 1 0 7.07", "M19.07 4.93a10 10 0 0 1 0 14.14"],
              volMuted: ["M11 5L6 9H2v6h4l5 4V5z", "M22 9l-6 6", "M16 9l6 6"],
              close: ["M18 6L6 18", "M6 6l12 12"]
            };
            const mkMediaSvg = (paths) => {
              const s = mkSvgPaths(paths, "1.8");
              s.style.cssText = "width:13px;height:13px;display:block;flex-shrink:0;";
              return s;
            };
            const ctlIcon = (iconKey, title, action, value) => {
              const b = mkBtn("sg-dl-act", "", () => {
                if (action === "toggle_mute") {
                  m.muted = !m.muted;
                  b.replaceChildren(mkMediaSvg(m.muted ? MEDIA_ICONS.volMuted : MEDIA_ICONS.volOn));
                  const nextTitle = m.muted ? L("Unmute", "Réactiver le son") : L("Mute", "Couper le son");
                  b.title = nextTitle;
                  b.setAttribute("aria-label", nextTitle);
                }
                sendPopoverAction("media_control", { tab_id: m.tab_id, action, value }, false);
              }, { title, ariaLabel: true, style: "display:inline-flex;align-items:center;justify-content:center;gap:4px;" });
              b.appendChild(mkMediaSvg(MEDIA_ICONS[iconKey]));
              return b;
            };
            const ctlText = (label, action, value) => mkBtn("sg-dl-act", label, () => {
              sendPopoverAction("media_control", { tab_id: m.tab_id, action, value }, false);
            });
            const closeTabBtn = mkBtn("sg-dl-act", "", () => {
              sendPopoverAction("media_control", { tab_id: m.tab_id, action: "close" }, false);
            }, { title: L("Close tab", "Fermer l'onglet"), style: "margin-left:auto;display:inline-flex;align-items:center;gap:4px;" });
            closeTabBtn.append(mkMediaSvg(MEDIA_ICONS.close), el("span", "", L("Close", "Fermer")));
            ctrls.append(
              ctlIcon("toggle", L("Play / Pause", "Lecture / Pause"), "toggle"),
              ctlText("-10s", "seek_rel", -10),
              ctlIcon("replay", L("Replay", "Rejouer"), "replay"),
              ctlText("+10s", "seek_rel", 10),
              ctlIcon(m.muted ? "volMuted" : "volOn", m.muted ? L("Unmute", "Réactiver le son") : L("Mute", "Couper le son"), "toggle_mute"),
              closeTabBtn
            );
            card.appendChild(ctrls);

            const volRow = el("div", "");
            volRow.style.cssText = "display:flex;align-items:center;gap:8px;";
            const volLbl = el("span", "sg-dl-meta", Math.round((m.volume || 1) * 100) + "%");
            const slider = el("input");
            slider.type = "range";
            slider.min = "0";
            slider.max = "100";
            slider.value = String(Math.round((m.volume || 1) * 100));
            slider.style.flex = "1";
            slider.style.minWidth = "0";
            slider.addEventListener("input", () => {
              volLbl.textContent = slider.value + "%";
              sendPopoverAction("media_control", { tab_id: m.tab_id, action: "volume", value: Number(slider.value) / 100 }, false);
            });
            volRow.append(el("span", "sg-dl-meta", L("Vol", "Vol")), slider, volLbl);
            card.appendChild(volRow);
            body.appendChild(card);
          });
        }
      }

      // --- POPOVER 8: MULLVAD VPN & SPLIT-TUNNEL EXCEPTIONS ---
      else if (kind === "mullvad") {
        header.append(el("div", "sg-pop-title", L("Mullvad VPN & Split-Tunnel", "Mullvad VPN & Exceptions")), closeBtn);
        const [det, st] = await Promise.all([
          apiFetch("/api/mullvad/detect_local").then(r => r.json()).catch(() => ({})),
          apiFetch("/api/state").then(r => r.json()).catch(() => ({}))
        ]);
        if (mySeq !== popoverRenderSeq) return;
        const linked = !!(det.mullvad_linked || st.mullvad_linked);
        const daemonConnected = !!det.daemon_connected;
        const daemonState = String(det.daemon_state || "unavailable");
        const bypassList = Array.isArray(st.mullvad_bypass_domains) ? st.mullvad_bypass_domains : [];
        const curDomain = String(p.domain || "");
        const feedbackEl = el("div", "sg-pop-sub", "");
        feedbackEl.style.cssText = "display:none;color:#f59e0b;padding:2px 2px 0;font-size:11.5px;";

        const mutateMullvad = async (url, reqBody, triggerBtn) => {
          if (triggerBtn) {
            triggerBtn.disabled = true;
            triggerBtn.textContent = "…";
          }
          try {
            const resp = await apiPost(url, reqBody).then(r => r.json()).catch(() => ({ ok: false, error: L("Network error", "Erreur réseau") }));
            if (resp && resp.ok === false) {
              feedbackEl.textContent = String(resp.error || L("Operation failed", "Opération échouée"));
              feedbackEl.style.display = "block";
              if (triggerBtn) triggerBtn.disabled = false;
              return;
            }
            sendPopoverAction("mullvad_updated", {}, false);
            if (mySeq === popoverRenderSeq) renderPopoverContent(root, "mullvad", p);
          } catch (_) {
            feedbackEl.textContent = L("Unable to reach Mullvad service", "Impossible de joindre le service Mullvad");
            feedbackEl.style.display = "block";
            if (triggerBtn) triggerBtn.disabled = false;
          }
        };

        // 1. Real Mullvad VPN Desktop Tunnel Connect / Disconnect + Location Selector
        const vpnCard = el("div", "sg-pop-card");
        const vpnRow = el("div", "");
        vpnRow.style.cssText = "display:flex;align-items:center;justify-content:space-between;gap:10px;min-width:0;";
        const vpnTxt = el("div", "");
        vpnTxt.style.cssText = "min-width:0;flex:1;overflow:hidden;";
        const vpnTitleText = !det.detected
          ? L("Mullvad VPN not detected", "Mullvad VPN non détecté")
          : daemonConnected
            ? L("Mullvad VPN Connected", "Mullvad VPN Connecté")
            : daemonState === "connecting"
              ? L("Mullvad VPN Connecting…", "Connexion Mullvad…")
              : L("Mullvad VPN Disconnected", "Mullvad VPN Déconnecté");
        const vpnSubText = !det.detected
          ? L("Install Mullvad VPN desktop app to control tunnel here", "Installe l'app Mullvad VPN PC pour contrôler le tunnel ici")
          : daemonConnected
            ? [det.daemon_location, det.daemon_relay, det.daemon_ipv4].filter(Boolean).join(" · ") || "WireGuard Tunnel Active"
            : (det.daemon_raw || L("Click ON to connect your Mullvad VPN", "Clique sur ON pour activer Mullvad VPN"));
        const vpnSub = el("div", "sg-pop-sub", vpnSubText);
        vpnSub.style.wordBreak = "break-word";
        vpnTxt.append(el("div", "sg-dl-name", vpnTitleText), vpnSub);
        const vpnToggleBtn = mkBtn(
          "toggle-pill" + (daemonConnected ? " on" : ""),
          daemonConnected ? "ON" : "OFF",
          () => {
            const loc = locSel ? String(locSel.value || "auto") : "auto";
            if (daemonConnected) {
              mutateMullvad("/api/mullvad/cli_disconnect", {}, vpnToggleBtn);
            } else {
              mutateMullvad("/api/mullvad/cli_connect", { location: loc }, vpnToggleBtn);
            }
          }
        );
        if (!det.detected) vpnToggleBtn.disabled = true;
        vpnRow.append(vpnTxt, vpnToggleBtn);
        vpnCard.appendChild(vpnRow);

        const locRow = el("div", "");
        locRow.style.cssText = "display:flex;align-items:center;gap:6px;margin-top:8px;";
        const locSel = el("select", "engine-pill-select");
        locSel.style.cssText = "flex:1;min-width:0;height:28px;font-size:11.5px;";
        [
          ["auto", L("Location: Auto", "Pays : Auto")],
          ["fr", "France (FR)"],
          ["ch", L("Switzerland (CH)", "Suisse (CH)")],
          ["de", L("Germany (DE)", "Allemagne (DE)")],
          ["nl", L("Netherlands (NL)", "Pays-Bas (NL)")],
          ["se", L("Sweden (SE)", "Suède (SE)")],
          ["gb", "UK (GB)"],
          ["us", "USA (US)"],
          ["ca", "Canada (CA)"],
          ["jp", L("Japan (JP)", "Japon (JP)")],
        ].forEach(([val, lbl]) => {
          const opt = el("option", "", lbl);
          opt.value = val;
          locSel.appendChild(opt);
        });
        if (det.daemon_relay && /^[a-z]{2}-/i.test(det.daemon_relay)) {
          const cc = det.daemon_relay.slice(0, 2).toLowerCase();
          if ([...locSel.options].some(o => o.value === cc)) locSel.value = cc;
        }
        const locApplyBtn = mkBtn("btn-subtle", L("Switch", "Changer"), () => {
          mutateMullvad("/api/mullvad/cli_connect", { location: String(locSel.value || "auto") }, locApplyBtn);
        }, { style: "height:28px;padding:0 10px;font-size:11.5px;flex-shrink:0;" });
        if (!det.detected) { locSel.disabled = true; locApplyBtn.disabled = true; }
        locRow.append(locSel, locApplyBtn);
        vpnCard.appendChild(locRow);
        vpnCard.appendChild(feedbackEl);
        body.appendChild(vpnCard);

        // 2. Quick 1-click exclusion for current site
        if (curDomain) {
          const alreadyBypassed = isDomainInList(curDomain, bypassList);
          const siteBtn = mkBtn(
            alreadyBypassed ? "btn-subtle" : "btn-gold",
            alreadyBypassed ? L(`Re-enable VPN on ${curDomain}`, `Réactiver le VPN sur ${curDomain}`) : L(`Exclude ${curDomain} from VPN`, `Exclure ${curDomain} du VPN`),
            () => mutateMullvad("/api/mullvad/bypass", { action: alreadyBypassed ? "remove" : "add", domain: curDomain }, siteBtn),
            { style: "width:100%;height:31px;" }
          );
          body.appendChild(siteBtn);
        }

        // 3. Per-domain Split-Tunnel Exclusions list + live direct-proxy status
        const excCard = el("div", "sg-pop-card");
        const excHead = el("div", "sg-dl-name", L("Excluded Sites (Bypass VPN)", "Sites exclus du VPN (IP directe)"));
        excCard.appendChild(excHead);
        if (bypassList.length > 0) {
          const stLine = det.direct_proxy_active && det.split_tunnel_registered
            ? L(`✓ Split-tunnel direct proxy active (127.0.0.1:${det.direct_proxy_port})`, `✓ Split-tunnel actif · IP directe (port ${det.direct_proxy_port})`)
            : det.direct_proxy_active
              ? L(`Direct proxy running (port ${det.direct_proxy_port}) · enable Mullvad Split Tunnel`, `Proxy direct actif (port ${det.direct_proxy_port}) · activer Split Tunnel dans Mullvad`)
              : L("Applying browser bypass rules…", "Règles d'exclusion navigateur actives");
          excCard.appendChild(el("div", "sg-pop-sub", stLine));
        }
        const addRow = el("div", "");
        addRow.style.cssText = "display:flex;gap:6px;margin-top:6px;";
        const domInp = el("input", "text-field");
        domInp.style.flex = "1";
        domInp.style.minWidth = "0";
        domInp.placeholder = "netflix.com";
        const doAdd = async () => {
          const d = (domInp.value || "").trim();
          if (!d) return;
          domInp.value = "";
          await mutateMullvad("/api/mullvad/bypass", { action: "add", domain: d });
        };
        domInp.addEventListener("keydown", (e) => { if (e.key === "Enter") doAdd(); });
        addRow.append(domInp, mkBtn("btn-subtle", "+", doAdd));
        excCard.appendChild(addRow);

        const chips = el("div", "sg-chip-list");
        if (!bypassList.length) {
          chips.appendChild(el("div", "sg-pop-sub", L("No excluded domains yet.", "Aucun domaine exclu.")));
        } else {
          bypassList.forEach(dom => {
            const c = el("span", "sg-domain-chip", dom);
            c.appendChild(mkBtn("", "×", () => mutateMullvad("/api/mullvad/bypass", { action: "remove", domain: dom })));
            chips.appendChild(c);
          });
        }
        excCard.appendChild(chips);
        body.appendChild(excCard);

        // 4. Optional Browser SOCKS5h Proxy (10.64.0.1:1080)
        const pcCard = el("div", "sg-pop-card");
        const pcRow = el("div", "");
        pcRow.style.cssText = "display:flex;align-items:center;justify-content:space-between;gap:10px;min-width:0;";
        const pcTxt = el("div", "");
        pcTxt.style.cssText = "min-width:0;flex:1;overflow:hidden;";
        pcTxt.append(
          el("div", "sg-dl-name", L("Browser SOCKS5h Proxy", "Proxy navigateur SOCKS5h")),
          el("div", "sg-pop-sub", linked ? L("Active · 10.64.0.1:1080", "Actif · 10.64.0.1:1080") : L("Optional in-tunnel proxy (10.64.0.1:1080)", "Proxy optionnel dans le tunnel (10.64.0.1:1080)"))
        );
        const linkBtn = mkBtn("toggle-pill" + (linked ? " on" : ""), linked ? "ON" : "OFF", () => mutateMullvad("/api/mullvad/link_local", { linked: !linked }, linkBtn));
        pcRow.append(pcTxt, linkBtn);
        pcCard.appendChild(pcRow);
        body.appendChild(pcCard);

        hasFooter = true;
        footer.appendChild(mkBtn("sg-pop-item", L("Full VPN & WireGuard settings", "Paramètres complets VPN & WireGuard"), () => sendPopoverAction("open_settings", { section: "mullvad" }, true)));
      }

      // --- POPOVER 9: MAIN MENU `≡` (BRAVE STYLE — FULL SECTIONS, ICONS & SUBPANELS) ---
      else if (kind === "main_menu") {
        shell.classList.add("sg-brave-menu");

        const mkIcon = (paths) => {
          const wrap = el("span", "sg-bm-ico");
          wrap.appendChild(mkSvgPaths(paths, "1.75"));
          return wrap;
        };

        const ICONS = {
          newTab: ["M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z", "M8 12h8", "M12 8v8"],
          newWin: ["M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z", "M2 8h20", "M6 6h.01", "M10 6h.01"],
          privWin: ["M3 11h18", "M5 11l1.8-5.4A2 2 0 0 1 8.7 4h6.6a2 2 0 0 1 1.9 1.6L19 11", "M7.5 14a3 3 0 1 0 0 6 3 3 0 0 0 0-6z", "M16.5 14a3 3 0 1 0 0 6 3 3 0 0 0 0-6z", "M10.5 17h3"],
          shield: ["M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z", "M9 12l2 2 4-4"],
          vault: ["M5 10h14a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2z", "M7 10V7a5 5 0 0 1 10 0v3", "M12 15a1 1 0 1 0 0 2 1 1 0 0 0 0-2z"],
          vpn: ["M12 2a10 10 0 1 0 0 20 10 10 0 1 0 0-20z", "M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20z", "M2 12h20"],
          sidebar: ["M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z", "M9 3v18"],
          key: ["M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z", "M16.5 7.5a.5.5 0 1 0 0 .01"],
          history: ["M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8", "M3 3v5h5", "M12 7v5l4 2"],
          bookmarks: ["M19 21l-7-4-7 4V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v16z"],
          downloads: ["M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4", "M7 10l5 5 5-5", "M12 15V3"],
          extensions: ["M15 3h5a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1h-5a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z", "M10 21V8a1 1 0 0 0-1-1H4a1 1 0 0 0-1 1v12a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-5a1 1 0 0 0-1-1H3"],
          trash: ["M3 6h18", "M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6", "M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2", "M10 11v6", "M14 11v6"],
          zoom: ["M11 3a8 8 0 1 0 0 16 8 8 0 1 0 0-16z", "M21 21l-4.35-4.35", "M11 8v6", "M8 11h6"],
          fullscreen: ["M15 3h6v6", "M9 21H3v-6", "M21 3l-7 7", "M3 21l7-7"],
          print: ["M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2", "M6 9V3a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v6", "M7 14h10a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1z"],
          pdf: ["M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z", "M14 2v4a2 2 0 0 0 2 2h4", "M12 18v-6", "M9 15l3 3 3-3"],
          find: ["M11 3a8 8 0 1 0 0 16 8 8 0 1 0 0-16z", "M21 21l-4.3-4.3"],
          reader: ["M12 7v14", "M3 18a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h5a4 4 0 0 1 4 4 4 4 0 0 1 4-4h5a1 1 0 0 1 1 1v13a1 1 0 0 1-1 1h-6a3 3 0 0 0-3 3 3 3 0 0 0-3-3z"],
          tools: ["M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"],
          devtools: ["M18 16l4-4-4-4", "M6 8l-4 4 4 4", "M14.5 4l-5 16"],
          sync: ["M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8", "M21 3v5h-5", "M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16", "M8 16H3v5"],
          perf: ["M12 14l4-4", "M3.34 19a10 10 0 1 1 17.32 0"],
          help: ["M12 2a10 10 0 1 0 0 20 10 10 0 1 0 0-20z", "M12 16v-4", "M12 8h.01"],
          settings: ["M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z", "M12 9a3 3 0 1 0 0 6 3 3 0 1 0 0-6z"],
          quit: ["M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4", "M16 17l5-5-5-5", "M21 12H9"],
          plus: ["M12 5v14", "M5 12h14"]
        };

        const openSubPanels = [];
        const addSep = () => body.appendChild(el("div", "sg-bm-sep"));

        const addRow = (iconKey, label, kbd, action, actPayload, opts) => {
          const b = mkBtn("sg-bm-row" + (opts && opts.danger ? " danger" : ""), "", () => sendPopoverAction(action, actPayload || {}, opts ? opts.close !== false : true));
          const left = el("span", "sg-bm-left");
          if (iconKey && ICONS[iconKey]) left.appendChild(mkIcon(ICONS[iconKey]));
          left.appendChild(el("span", "sg-bm-label", label));
          b.appendChild(left);
          if (kbd) b.appendChild(el("span", "sg-bm-kbd", kbd));
          body.appendChild(b);
          return b;
        };

        const addExpandRow = (iconKey, label, buildSub) => {
          const sub = el("div", "sg-bm-subpanel");
          let built = false;
          const b = mkBtn("sg-bm-row", "", () => {
            const willOpen = !sub.classList.contains("open");
            openSubPanels.forEach(([ob, os]) => {
              if (os !== sub) {
                os.classList.remove("open");
                ob.classList.remove("active-sub");
              }
            });
            if (willOpen && !built) {
              built = true;
              buildSub(sub);
            }
            sub.classList.toggle("open", willOpen);
            b.classList.toggle("active-sub", willOpen);
          });
          const left = el("span", "sg-bm-left");
          if (iconKey && ICONS[iconKey]) left.appendChild(mkIcon(ICONS[iconKey]));
          left.appendChild(el("span", "sg-bm-label", label));
          b.append(left, el("span", "sg-bm-chev", "›"));
          openSubPanels.push([b, sub]);
          body.append(b, sub);
          return b;
        };

        const addSubRow = (sub, label, kbd, onClick, opts) => {
          const b = mkBtn("sg-bm-row" + (opts && opts.danger ? " danger" : ""), "", onClick);
          const left = el("span", "sg-bm-left");
          if (opts && opts.faviconUrl) {
            const im = el("img", "sg-bm-fav-ico");
            im.src = opts.faviconUrl;
            im.onerror = () => { im.style.display = "none"; };
            left.appendChild(im);
          } else if (opts && opts.iconKey && ICONS[opts.iconKey]) {
            left.appendChild(mkIcon(ICONS[opts.iconKey]));
          }
          left.appendChild(el("span", "sg-bm-label", label));
          b.appendChild(left);
          if (kbd) b.appendChild(el("span", "sg-bm-kbd", kbd));
          sub.appendChild(b);
        };

        // Section 1 — Tabs & Windows
        addRow("newTab", L("New tab", "Nouvel onglet"), "Ctrl+T", "new_tab");
        addRow("newWin", L("New window", "Nouvelle fenêtre"), "Ctrl+N", "new_window");
        addRow("privWin", L("New Private Window", "Nouvelle fenêtre de navigation privée"), L("Ctrl+Shift+N", "Ctrl+Maj+N"), "open_private_window");
        addSep();

        // Section 2 — Singularity Core Tools (mirrors Brave's top 3 tools)
        addRow("shield", L("Singularity Shield", "Bouclier Singularity"), "", "open_adblock_popover");
        addRow("vault", L("Vault & 2FA", "Coffre-fort & 2FA"), "", "open_settings", { section: "vault" });
        addRow("vpn", L("Mullvad VPN", "Mullvad VPN"), "", "open_mullvad_popover");

        // Section 3 — Sidebar segmented control (Brave style inline bar)
        const sbRow = el("div", "sg-bm-row static sg-bm-sidebar-row");
        const sbLeft = el("span", "sg-bm-left");
        sbLeft.appendChild(mkIcon(ICONS.sidebar));
        sbLeft.appendChild(el("span", "sg-bm-label", L("Sidebar", "Barre latérale")));
        sbRow.appendChild(sbLeft);
        const seg = el("div", "sg-bm-seg");
        const activeSidebarMode = normalizeSidebarModeValue(p.sidebar_mode || p.sidebarMode || readSidebarModeValue());
        sidebarMode = activeSidebarMode;
        [
          { id: "on", lbl: L("On", "Activé") },
          { id: "auto", lbl: "Auto" },
          { id: "off", lbl: L("Off", "Désactivé") }
        ].forEach(opt => {
          const isActive = activeSidebarMode === opt.id;
          const sbBtn = el("button", isActive ? "active" : "", opt.lbl);
          sbBtn.type = "button";
          sbBtn.dataset.sidebarMode = opt.id;
          sbBtn.setAttribute("aria-pressed", isActive ? "true" : "false");
          sbBtn.addEventListener("click", () => {
            seg.querySelectorAll("button").forEach(x => {
              x.classList.remove("active");
              x.setAttribute("aria-pressed", "false");
            });
            sbBtn.classList.add("active");
            sbBtn.setAttribute("aria-pressed", "true");
            sidebarMode = opt.id;
            p.sidebar_mode = opt.id;
            p.sidebarMode = opt.id;
            try { localStorage.setItem(SIDEBAR_MODE_STORAGE_KEY, opt.id); } catch (_) {}
            sendPopoverAction("set_sidebar_mode", { mode: opt.id }, false);
          });
          seg.appendChild(sbBtn);
        });
        sbRow.appendChild(seg);
        body.appendChild(sbRow);

        // Section 4 — Passwords, History, Bookmarks, Downloads, Extensions, Clear data
        addExpandRow("key", L("Passwords and autofill", "Mots de passe et saisie automatique"), (sub) => {
          addSubRow(sub, L("Singularity Vault & Passkeys", "Coffre-fort Singularity & Passkeys"), "", () => sendPopoverAction("open_settings", { section: "vault" }, true), { iconKey: "vault" });
          addSubRow(sub, L("Import passwords...", "Importer des mots de passe..."), "", () => sendPopoverAction("open_settings", { section: "vault" }, true), { iconKey: "downloads" });
        });

        const faviconApiUrl = (pageUrl, iconUrl) => {
          if (iconUrl && (/^data:/i.test(iconUrl) || iconUrl.startsWith("/"))) return iconUrl;
          if (!pageUrl || !/^https?:\/\//i.test(pageUrl)) return "";
          let host = "";
          try { host = new URL(pageUrl).hostname.toLowerCase(); } catch (_) {}
          if (!host) return "";
          let src = "/api/favicon?host=" + encodeURIComponent(host);
          if (iconUrl && /^https?:\/\//i.test(iconUrl)) src += "&icon=" + encodeURIComponent(iconUrl);
          return src;
        };

        addExpandRow("history", L("History", "Historique"), (sub) => {
          addSubRow(sub, L("Open History", "Ouvrir l'historique"), "Ctrl+H", () => sendPopoverAction("open_history_page", {}, true), { iconKey: "history" });
          addSubRow(sub, L("Delete last 5 minutes", "Supprimer les 5 dernières minutes"), "", () => sendPopoverAction("history_delete_range", { minutes: 5 }, true), { iconKey: "trash", danger: true });
          addSubRow(sub, L("Delete last 15 minutes", "Supprimer les 15 dernières minutes"), "", () => sendPopoverAction("history_delete_range", { minutes: 15 }, true), { iconKey: "trash", danger: true });
          const closedList = Array.isArray(p.recent_closed) ? p.recent_closed : [];
          if (closedList.length > 0) {
            sub.appendChild(el("div", "sg-bm-subhdr", L("Recently closed", "Onglets récents")));
            closedList.slice(0, 8).forEach((ct, idx) => {
              addSubRow(sub, ct.title || ct.url, idx === 0 ? L("Ctrl+Shift+T", "Ctrl+Maj+T") : "", () => sendPopoverAction("reopen_closed_tab", { index: idx }, true), { faviconUrl: faviconApiUrl(ct.url, ct.faviconUrl) });
            });
          }
        });

        addExpandRow("bookmarks", L("Bookmarks and lists", "Favoris et listes"), (sub) => {
          addSubRow(sub, L("Bookmark this tab...", "Ajouter cet onglet aux favoris..."), "Ctrl+D", () => sendPopoverAction("add_current_bookmark", {}, true), { iconKey: "bookmarks" });
          addSubRow(sub, p.bookmarks_bar_visible === false ? L("Show bookmarks bar", "Afficher la barre de favoris") : L("Hide bookmarks bar", "Masquer la barre de favoris"), "", () => sendPopoverAction("toggle_bookmarks_bar", {}, true), { iconKey: "sidebar" });
          addSubRow(sub, L("Bookmark Manager", "Ouvrir le gestionnaire de favoris"), L("Ctrl+Shift+O", "Ctrl+Maj+O"), () => sendPopoverAction("open_settings", { section: "bookmarks" }, true), { iconKey: "bookmarks" });
          addSubRow(sub, L("Import bookmarks and settings...", "Importer les favoris et les paramètres..."), "", () => sendPopoverAction("open_settings", { section: "general" }, true), { iconKey: "downloads" });
          const bmList = Array.isArray(p.bookmarks) ? p.bookmarks : [];
          if (bmList.length > 0) {
            sub.appendChild(el("div", "sg-bm-subhdr", L("Bookmarks", "Favoris")));
            bmList.slice(0, 18).forEach((bm) => {
              if (!bm || !bm.url) return;
              addSubRow(sub, bm.title || bm.url, "", () => sendPopoverAction("navigate", { url: bm.url, title: bm.title || "" }, true), { faviconUrl: faviconApiUrl(bm.url) });
            });
          }
        });

        addRow("downloads", L("Downloads", "Téléchargements"), "Ctrl+J", "open_downloads_page");
        addRow("extensions", L("Extensions", "Extensions"), "", "open_settings", { section: "extensions" });
        addRow("trash", L("Delete browsing data...", "Supprimer les données de navigation..."), L("Ctrl+Shift+Del", "Ctrl+Maj+Suppr"), "clear_browsing_data", { clear_tokens: false });
        addSep();

        // Section 5 — Zoom (- 100 % + | ⛶)
        const zRow = el("div", "sg-bm-row static");
        const zLeft = el("span", "sg-bm-left");
        zLeft.appendChild(mkIcon(ICONS.zoom));
        zLeft.appendChild(el("span", "sg-bm-label", L("Zoom", "Zoom")));
        const zCtrls = el("div", "sg-bm-zoom-ctrls");
        const initialZoomPct = resolveZoomPct(p);
        currentZoomPct = initialZoomPct;
        p.zoom_pct = initialZoomPct;
        p.zoomPct = initialZoomPct;
        const zVal = el("span", "sg-bm-zoom-val", initialZoomPct + " %");
        zVal.id = "sg-menu-zoom-val";
        const applyMenuZoom = (nextZoom) => {
          const activeTab = getActiveTab();
          if (activeTab) activeTab.zoomPct = nextZoom;
          currentZoomPct = nextZoom;
          p.zoom_pct = nextZoom;
          p.zoomPct = nextZoom;
          zVal.textContent = nextZoom + " %";
          if (typeof window.__sgSyncOmnibarZoomPill === "function") window.__sgSyncOmnibarZoomPill(nextZoom);
        };
        zCtrls.appendChild(mkBtn("sg-bm-zoom-btn", "−", () => {
          if (!hasNativeIpc()) { applyMenuZoom(Math.max(25, resolveZoomPct(p) - 10)); }
          sendPopoverAction("zoom_out", {}, false);
        }, { title: L("Zoom out", "Zoom arrière") }));
        zCtrls.appendChild(zVal);
        zCtrls.appendChild(mkBtn("sg-bm-zoom-btn", "+", () => {
          if (!hasNativeIpc()) { applyMenuZoom(Math.min(300, resolveZoomPct(p) + 10)); }
          sendPopoverAction("zoom_in", {}, false);
        }, { title: L("Zoom in", "Zoom avant") }));
        zCtrls.appendChild(el("span", "sg-bm-zoom-div"));
        const fsBtn = mkBtn("sg-bm-zoom-btn", "", () => sendPopoverAction("toggle_fullscreen", {}, true), { title: L("Fullscreen (F11)", "Plein écran (F11)"), ariaLabel: true });
        const fsSvg = mkSvgPaths(ICONS.fullscreen, "1.8");
        fsSvg.style.cssText = "width:13px;height:13px;display:block;";
        fsBtn.appendChild(fsSvg);
        zCtrls.appendChild(fsBtn);
        zRow.appendChild(zLeft);
        zRow.appendChild(zCtrls);
        body.appendChild(zRow);
        addSep();

        // Section 6 — Print, Find, Reader, More tools
        addRow("print", L("Print...", "Imprimer..."), "Ctrl+P", "print_page");
        addRow("pdf", L("Export as PDF...", "Exporter en PDF..."), "", "export_pdf");
        addRow("find", L("Find in page...", "Rechercher dans la page"), "Ctrl+F", "find_in_page");
        addRow("reader", L("Reader Mode", "Mode Lecture"), "", "open_reader_mode");
        addExpandRow("tools", L("More tools", "Plus d'outils"), (sub) => {
          addSubRow(sub, L("Developer Tools", "Outils de développement"), "F12", () => sendPopoverAction("devtools_toggle", {}, true), { iconKey: "devtools" });
          addSubRow(sub, L("Command Palette", "Palette de commandes"), "Ctrl+K", () => sendPopoverAction("open_command_palette", {}, true), { iconKey: "find" });
          addSubRow(sub, L("Sync & Devices", "Synchronisation"), "", () => sendPopoverAction("open_settings", { section: "sync" }, true), { iconKey: "sync" });
          addSubRow(sub, L("Performance & RAM", "Performances & RAM"), "", () => sendPopoverAction("open_settings", { section: "performance" }, true), { iconKey: "perf" });
        });
        addSep();

        // Section 7 — Help, Settings, Quit
        addRow("help", L("About Singularity", "À propos / Aide"), "", "open_about_modal");
        addRow("settings", L("Settings", "Paramètres"), "Ctrl+,", "open_settings", { section: "general" });
        addRow("quit", L("Exit", "Quitter"), "", "quit_app", {}, { danger: true });
      }

      // --- POPOVER 10: QR SHARE ---
      else if (kind === "qr") {
        header.append(el("div", "sg-pop-title", L("Create QR code for this page", "Créer un QR code pour cette page")), closeBtn);
        const url = String(p.url || "https://singularity.browser");
        const r = await apiFetch("/api/omnibox/qr?data=" + encodeURIComponent(url)).then(x => x.json()).catch(() => ({}));
        if (mySeq !== popoverRenderSeq) return;
        const urlEl = el("div", "sg-pop-sub", url);
        urlEl.style.cssText = "word-break:break-all;max-height:40px;overflow:hidden;";
        body.appendChild(urlEl);
        if (r && r.svg) {
          const im = el("img");
          im.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(r.svg);
          im.style.cssText = "width:210px;height:210px;align-self:center;border-radius:10px;background:#fff;padding:8px;";
          body.appendChild(im);
        }
        hasFooter = true;
        footer.appendChild(mkBtn("sg-pop-item", L("Copy link", "Copier le lien"), () => sendPopoverAction("copy_text_value", { text: url }, true)));
      }

      // --- POPOVER 11: BRAVE/CHROME-STYLE DARK WEB PAGE RIGHT-CLICK CONTEXT MENU ---
      else if (kind === "page_context_menu") {
        body.classList.add("sg-page-ctx");
        const SVG_NS = "http://www.w3.org/2000/svg";
        const mkCtxIcon = (kindKey) => {
          const wrap = el("span", "sg-pctx-ico");
          if (!kindKey) return wrap;
          const svg = mkSvgPaths(
            kindKey === "translate"
              ? ["M4 5h9M8.5 3v2M6 5c0 4 2.5 7.5 6 9.5M11 5c-.7 3.2-3.2 6.8-7 9.5M13.5 20l3.8-9.5L21 20M14.8 17h4.9"]
              : ["M21 14h-1v4h-3M21 21h-4"],
            "1.75"
          );
          if (kindKey === "qr") {
            [[3, 3, 7, 7, 1.2], [14, 3, 7, 7, 1.2], [3, 14, 7, 7, 1.2], [14, 14, 3, 3, 0.5]].forEach(([x, y, w, h, rx]) => {
              const rc = document.createElementNS(SVG_NS, "rect");
              rc.setAttribute("x", String(x));
              rc.setAttribute("y", String(y));
              rc.setAttribute("width", String(w));
              rc.setAttribute("height", String(h));
              rc.setAttribute("rx", String(rx));
              svg.appendChild(rc);
            });
          }
          wrap.appendChild(svg);
          return wrap;
        };

        const addPageRow = (label, shortcut, onClick, opts) => {
          const o = opts || {};
          return addCtxRow(label, shortcut, onClick, Object.assign({}, o, { iconEl: mkCtxIcon(o.icon || "") }));
        };

        const linkUrl = String(p.link_url || "").trim();
        const srcUrl = String(p.src_url || "").trim();
        const pageUrl = String(p.page_url || "").trim();
        const selText = String(p.selection_text || "").trim();
        const isEditable = !!p.is_editable;
        let hasContextualTop = false;

        if (linkUrl) {
          const linkTitle = String(p.link_title || "").trim();
          addPageRow(L("Open link in new tab", "Ouvrir le lien dans un nouvel onglet"), "", () => sendPopoverAction("open_url_new_tab", { url: linkUrl, title: linkTitle, active: false }, true));
          addPageRow(L("Open link in new window", "Ouvrir le lien dans une nouvelle fenêtre"), "", () => sendPopoverAction("open_url_new_window", { url: linkUrl }, true));
          addPageRow(L("Open link in private window", "Ouvrir le lien dans une fenêtre privée"), "", () => sendPopoverAction("open_url_private_window", { url: linkUrl }, true));
          if (/^https?:\/\//i.test(linkUrl)) {
            addPageRow(L("Download link with Prism", "Télécharger le lien avec Prism"), "", () => sendPopoverAction("prism_download_url", { url: linkUrl, referrer: pageUrl }, true));
          }
          addPageRow(L("Copy link address", "Copier l'adresse du lien"), "", () => sendPopoverAction("copy_text_value", { text: linkUrl }, true));
          hasContextualTop = true;
        }
        if (srcUrl && srcUrl !== linkUrl) {
          addPageRow(L("Open image in new tab", "Ouvrir l'image dans un nouvel onglet"), "", () => sendPopoverAction("open_url_new_tab", { url: srcUrl, active: true }, true));
          addPageRow(L("Save image as...", "Enregistrer l'image sous..."), "", () => sendPopoverAction("page_ctx_action", { action: "save_as", url: srcUrl }, true));
          addPageRow(L("Copy image", "Copier l'image"), "", () => sendPopoverAction("page_ctx_action", { action: "copy_image", url: srcUrl }, true));
          addPageRow(L("Copy image address", "Copier l'adresse de l'image"), "", () => sendPopoverAction("copy_text_value", { text: srcUrl }, true));
          hasContextualTop = true;
        }
        if (isEditable) {
          addPageRow(L("Cut", "Couper"), "Ctrl+X", () => sendPopoverAction("page_ctx_action", { action: "cut" }, true));
          addPageRow(L("Copy", "Copier"), "Ctrl+C", () => sendPopoverAction("page_ctx_action", { action: "copy" }, true));
          addPageRow(L("Paste", "Coller"), "Ctrl+V", () => sendPopoverAction("page_ctx_action", { action: "paste" }, true));
          addPageRow(L("Select all", "Tout sélectionner"), "Ctrl+A", () => sendPopoverAction("page_ctx_action", { action: "select_all" }, true));
          hasContextualTop = true;
        } else if (selText) {
          const shortSel = selText.length > 26 ? selText.slice(0, 25) + "…" : selText;
          addPageRow(L("Copy", "Copier"), "Ctrl+C", () => sendPopoverAction("copy_text_value", { text: selText }, true));
          addPageRow(L(`Search for "${shortSel}"`, `Rechercher « ${shortSel} »`), "", () => sendPopoverAction("search_text_new_tab", { text: selText }, true));
          hasContextualTop = true;
        }
        if (hasContextualTop) addCtxSep();

        // Section 1 — Retour / Avancer / Actualiser
        addPageRow(L("Back", "Retour"), L("Alt+Left", "Alt+Gauche"), () => sendPopoverAction("page_ctx_action", { action: "back" }, true), { disabled: !p.can_go_back });
        addPageRow(L("Forward", "Avancer"), L("Alt+Right", "Alt+Droite"), () => sendPopoverAction("page_ctx_action", { action: "forward" }, true), { disabled: !p.can_go_forward });
        addPageRow(L("Reload", "Actualiser"), "Ctrl+R", () => sendPopoverAction("page_ctx_action", { action: "reload" }, true));
        addCtxSep();

        // Section 2 — Enregistrer sous... / Imprimer... / Exporter en PDF... / Caster...
        addPageRow(L("Save as...", "Enregistrer sous..."), "Ctrl+S", () => sendPopoverAction("save_page", {}, true));
        addPageRow(L("Print...", "Imprimer..."), "Ctrl+P", () => sendPopoverAction("page_ctx_action", { action: "print" }, true));
        addPageRow(L("Export as PDF...", "Exporter en PDF..."), "", () => sendPopoverAction("export_pdf", {}, true));
        addPageRow(L("Cast...", "Caster..."), "", () => sendPopoverAction("open_cast_popover", { url: pageUrl }, true));
        addCtxSep();

        // Section 3 — Créer un QR code pour cette page
        addPageRow(L("Create QR code for this page", "Créer un QR code pour cette page"), "", () => sendPopoverAction("open_qr_popover", { url: pageUrl }, true), { icon: "qr" });
        addCtxSep();

        // Section 4 — Traduire en français / Translate to English
        addPageRow(L("Translate to English", "Traduire en français"), "", () => sendPopoverAction("open_translate_popover", { url: pageUrl, text: selText }, true), { icon: "translate" });
        addCtxSep();

        // Section 5 — Afficher le code source / Éléments bloqués / Inspecter
        addPageRow(L("View page source", "Afficher le code source de la page"), "Ctrl+U", () => sendPopoverAction("page_ctx_action", { action: "view_source" }, true));
        addPageRow(L("Blocked elements", "Éléments bloqués"), "", () => sendPopoverAction("open_adblock_popover", {}, true));
        addPageRow(L("Inspect", "Inspecter"), "", () => sendPopoverAction("page_ctx_action", { action: "inspect", x: p.inspect_x, y: p.inspect_y }, true));
      }

      // --- POPOVER 11B: BRAVE/CHROME-STYLE DARK TAB / GROUP / STRIP CONTEXT MENU ---
      else if (kind === "tab_context_menu") {
        body.classList.add("sg-page-ctx");
        const tabId = p.tab_id != null ? Number(p.tab_id) : null;
        const groupId = p.group_id != null ? String(p.group_id) : null;
        const menuKind = String(p.kind || "strip");
        const groups = Array.isArray(p.groups) ? p.groups : [];
        const otherWindows = Array.isArray(p.other_window_ids) ? p.other_window_ids : [];
        const sendTabAct = (action, extra) => sendPopoverAction(
          "tab_ctx_action",
          Object.assign({ action, tab_id: tabId, group_id: groupId }, extra || {}),
          true
        );

        if (menuKind === "tab") {
          addCtxRow(L("New tab to the right", "Nouvel onglet à droite"), "", () => sendTabAct("new_tab_right"));
          addCtxRow(L("Duplicate tab", "Dupliquer l'onglet"), "", () => sendTabAct("duplicate_tab"));
          addCtxRow(p.is_pinned ? L("Unpin tab", "Désépingler l'onglet") : L("Pin tab", "Épingler l'onglet"), "", () => sendTabAct("toggle_pin_tab"));
          addCtxRow(p.is_muted ? L("Unmute tab", "Rétablir le son de l'onglet") : L("Mute tab", "Couper le son de l'onglet"), "", () => sendTabAct("toggle_mute_tab"));
          addCtxRow(L("Reload", "Recharger"), "Ctrl+R", () => sendTabAct("reload_tab"));
          addCtxRow(p.is_unloaded ? L("Wake tab", "Réveiller l'onglet") : L("Put to sleep (free RAM)", "Mettre en veille (libérer RAM)"), "", () => sendTabAct("unload_tab"));
          addCtxSep();
          addCtxRow(L("Move tab to new window", "Déplacer dans une nouvelle fenêtre"), "", () => sendTabAct("move_tab_new_window"));
          const addSubItem = (sub, lbl, onClick, danger) => {
            const b = mkBtn("sg-pctx-row" + (danger ? " danger" : ""), "", onClick);
            b.appendChild(el("span", "sg-pctx-label", lbl));
            sub.appendChild(b);
          };
          if (otherWindows.length > 0) {
            const wSub = el("div", "sg-pctx-sub");
            wSub.style.display = "none";
            const wToggle = addCtxRow(L("Move tab to another window", "Déplacer vers une autre fenêtre"), "▸", () => {
              wSub.style.display = wSub.style.display === "none" ? "flex" : "none";
            });
            otherWindows.slice(0, 12).forEach((widStr, idx) => {
              addSubItem(wSub, L(`Singularity Window #${idx + 1}`, `Fenêtre Singularity #${idx + 1}`), () => sendTabAct("move_tab_to_window", { target_window_id: String(widStr) }));
            });
            wToggle.insertAdjacentElement("afterend", wSub);
          }
          const gSub = el("div", "sg-pctx-sub");
          gSub.style.display = "none";
          const gToggle = addCtxRow(L("Add tab to group", "Ajouter à un groupe"), "▸", () => {
            gSub.style.display = gSub.style.display === "none" ? "flex" : "none";
          });
          addSubItem(gSub, L("+ New group...", "+ Nouveau groupe..."), () => sendTabAct("add_to_new_group"));
          groups.slice(0, 24).forEach((g) => {
            addSubItem(gSub, String(g.title || L("Unnamed group", "Groupe sans nom")), () => sendTabAct("add_to_group", { target_group_id: String(g.id) }));
          });
          if (p.tab_in_group) addSubItem(gSub, L("Remove from group", "Retirer du groupe"), () => sendTabAct("remove_from_group"), true);
          gToggle.insertAdjacentElement("afterend", gSub);

          addCtxSep();
          addCtxRow(L("Reopen closed tab", "Rouvrir l'onglet fermé"), "Ctrl+Shift+T", () => sendTabAct("reopen_closed_tab"), { disabled: !p.can_reopen });
          addCtxSep();
          addCtxRow(L("Close tab", "Fermer l'onglet"), "Ctrl+W", () => sendTabAct("close_tab"), { danger: true });
          addCtxRow(L("Close other tabs", "Fermer les autres onglets"), "", () => sendTabAct("close_other_tabs"));
          addCtxRow(L("Close tabs to the right", "Fermer les onglets à droite"), "", () => sendTabAct("close_tabs_right"));
        } else if (menuKind === "group") {
          addCtxRow(L("Rename / Group color...", "Renommer / Couleur du groupe..."), "", () => sendTabAct("edit_group"));
          addCtxRow(L("New tab in group", "Nouvel onglet dans ce groupe"), "", () => sendTabAct("new_tab_in_group"));
          addCtxRow(p.group_collapsed ? L("Expand group", "Déplier le groupe") : L("Collapse group", "Réduire le groupe"), "", () => sendTabAct("toggle_group_collapse"));
          addCtxSep();
          addCtxRow(L("Ungroup", "Dissocier le groupe"), "", () => sendTabAct("ungroup"));
          addCtxRow(L("Close group", "Fermer le groupe"), "", () => sendTabAct("close_group"), { danger: true });
        } else {
          addCtxRow(L("New tab", "Nouvel onglet"), "Ctrl+T", () => sendTabAct("new_tab"));
          addCtxRow(L("New window", "Nouvelle fenêtre"), "Ctrl+N", () => sendTabAct("new_window"));
          addCtxRow(L("Reopen closed tab", "Rouvrir l'onglet fermé"), "Ctrl+Shift+T", () => sendTabAct("reopen_closed_tab"), { disabled: !p.can_reopen });
          addCtxSep();
          addCtxRow(L("Create new group", "Créer un nouveau groupe"), "", () => sendTabAct("new_group_empty"));
          addCtxRow(L("Sleep inactive tabs", "Mettre en veille les onglets inactifs"), "", () => sendTabAct("unload_inactive"));
          addCtxSep();
          addCtxRow(L("Singularity Settings", "Paramètres Singularity"), "Ctrl+,", () => sendTabAct("open_settings"));
        }
      }

      // --- POPOVER 11C: BRAVE/CHROME-STYLE DARK EXTENSION TOOLBAR CONTEXT MENU ---
      else if (kind === "ext_context_menu") {
        body.classList.add("sg-page-ctx");
        const extId = String(p.ext_id || "");
        const sendExtAct = (action) => sendPopoverAction("ext_ctx_action", { action, ext_id: extId }, true);
        addCtxRow(L("Open extension popup", "Ouvrir le menu de l'extension"), "", () => sendExtAct("open_popup"), { disabled: !p.has_popup && !p.has_options, bare: true });
        if (p.has_options) addCtxRow(L("Extension options", "Options de l'extension"), "", () => sendExtAct("open_options"), { bare: true });
        addCtxRow(L("Reload extension", "Actualiser l'extension"), "", () => sendExtAct("reload_ext"), { bare: true });
        addCtxSep();
        addCtxRow(L("Unpin from toolbar", "Détacher de la barre d'outils"), "", () => sendExtAct("unpin_ext"), { bare: true });
        addCtxRow(L("Disable extension", "Désactiver l'extension"), "", () => sendExtAct("disable_ext"), { danger: true, bare: true });
        addCtxSep();
        addCtxRow(L("Manage extensions...", "Gérer les extensions..."), "", () => sendExtAct("manage_ext"), { bare: true });
      }

      // --- POPOVER 12: CAST ---
      else if (kind === "cast_page") {
        header.append(el("div", "sg-pop-title", L("Cast", "Caster")), closeBtn);
        const st = await apiFetch("/api/cast/status").then(x => x.json()).catch(() => ({ active_sockets: 0 }));
        if (mySeq !== popoverRenderSeq) return;
        const statusLine = el("div", "sg-pop-sub", L(`Active discovery sockets: ${st.active_sockets || 0}`, `Sockets de découverte actifs : ${st.active_sockets || 0}`));
        body.append(
          statusLine,
          mkBtn("sg-pop-item", L("Search for Cast devices", "Rechercher des appareils Cast"), async () => {
            await apiPost("/api/cast/discover_start", {}).catch(() => {});
            statusLine.textContent = L("Scanning local network for Cast devices...", "Recherche d'appareils Cast sur le réseau local...");
          }),
          mkBtn("sg-pop-item", L("Stop Cast discovery", "Arrêter la découverte Cast"), async () => {
            await apiPost("/api/cast/discover_stop", {}).catch(() => {});
            statusLine.textContent = L("Cast discovery stopped (0 active sockets).", "Découverte Cast arrêtée (0 socket actif).");
          })
        );
      }

      // --- POPOVER 13: TRANSLATE ---
      else if (kind === "translate_page") {
        header.append(el("div", "sg-pop-title", L("Translate", "Traduire")), closeBtn);
        const targetLang = currentLang === "fr" ? "fr" : "en";
        const ta = el("textarea");
        ta.rows = 3;
        ta.value = String(p.text || "");
        ta.placeholder = L("Paste or select text to translate...", "Texte sélectionné ou à traduire...");
        ta.style.cssText = "width:100%;resize:vertical;border-radius:8px;border:1px solid var(--border-hairline);background:rgba(255,255,255,0.04);color:var(--text-primary);padding:8px;font-size:12.5px;";
        const out = el("div", "sg-pop-card");
        out.style.cssText = "min-height:64px;font-size:12.5px;line-height:1.45;white-space:pre-wrap;word-break:break-word;";
        out.textContent = L("Ready for offline translation.", "Prêt pour la traduction locale.");
        let trSeq = 0;
        const runTr = async () => {
          const txt = ta.value.trim();
          if (!txt) return;
          const reqSeq = ++trSeq;
          out.textContent = L("Translating...", "Traduction en cours...");
          const det = await apiPost("/api/translate/detect", { text: txt }).then(x => x.json()).catch(() => ({}));
          if (reqSeq !== trSeq || mySeq !== popoverRenderSeq) return;
          const src = (det && det.language) || (targetLang === "fr" ? "en" : "fr");
          const tgt = src === targetLang ? (targetLang === "fr" ? "en" : "fr") : targetLang;
          const tr = await apiPost("/api/translate/batch", { source_lang: src, target_lang: tgt, segments: [txt] }).then(x => x.json()).catch(() => ({}));
          if (reqSeq !== trSeq || mySeq !== popoverRenderSeq) return;
          out.textContent = (tr && Array.isArray(tr.segments) && tr.segments[0]) || L("Translation unavailable.", "Traduction indisponible.");
        };
        body.append(ta, mkBtn("sg-pop-item", L("Translate now", "Traduire maintenant"), runTr), out);
        if (ta.value.trim()) runTr();
      }

      // --- POPOVER 14: SITE INFO / HTTPS CERTIFICATE & PERMISSIONS ---
      else if (kind === "site_info") {
        const sec = (p.security_info && typeof p.security_info === "object") ? p.security_info : {};
        const urlStr = String(p.url || sec.url || "");
        const origin = String(p.origin || sec.origin || extractUrlOriginClient(urlStr) || "");
        const host = String(p.host || "");
        const certBits = Number(sec.cert_status_bits || 0) || 0;
        const status = (sec.status === "secure" || sec.status === "insecure" || sec.status === "cert_error" || sec.status === "internal")
          ? sec.status
          : classifyUrlSecurityClient(urlStr, certBits);
        const cssState = status === "cert_error" ? "is-cert-error" : ("is-" + status);
        const mkSiteBtn = (cls, text, onClick, style) => {
          const b = el("button", cls, text);
          b.type = "button";
          if (style) b.style.cssText = style;
          if (onClick) b.addEventListener("click", onClick);
          return b;
        };

        const titleWrap = el("div", "sg-pop-title");
        titleWrap.appendChild(buildSiteSecuritySvg(status, 14));
        titleWrap.appendChild(el("span", "", host || (origin ? origin.replace(/^https?:\/\//i, "") : L("Singularity", "Singularity"))));
        header.appendChild(titleWrap);
        header.appendChild(closeBtn);

        const banner = el("div", "sg-site-sec-banner " + cssState);
        const icoBox = el("div", "sg-site-sec-ico");
        icoBox.appendChild(buildSiteSecuritySvg(status, 15));
        const metaBox = el("div", "sg-site-sec-meta");
        const headingRow = el("div", "sg-site-sec-heading");
        const statusCopy = {
          secure: [
            L("Connection is secure", "La connexion est sécurisée"),
            L("Your data (passwords, cookies, payment details) is encrypted in transit.", "Vos informations (mots de passe, cookies) sont chiffrées lors du transfert.")
          ],
          insecure: [
            L("Connection is not secure", "La connexion n'est pas sécurisée"),
            L("Avoid entering sensitive data on unencrypted HTTP pages.", "Évitez de saisir des données sensibles sur une page HTTP non chiffrée.")
          ],
          cert_error: [
            L("Certificate warning", "Avertissement de certificat"),
            L("The server certificate could not be verified safely.", "Le certificat du serveur n'a pas pu être vérifié de manière sûre.")
          ]
        };
        const [headingText, descText] = statusCopy[status] || [
          L("Singularity internal page", "Page interne Singularity"),
          L("Built-in local page served safely inside Singularity.", "Page locale intégrée servie de façon sécurisée par Singularity.")
        ];
        headingRow.appendChild(el("span", "", headingText));
        if (sec.tls_version) headingRow.appendChild(el("span", "sg-site-tls-pill", String(sec.tls_version)));
        metaBox.appendChild(headingRow);
        metaBox.appendChild(el("div", "sg-pop-sub", descText));
        if (origin || urlStr) metaBox.appendChild(el("div", "sg-site-origin", origin || urlStr));
        banner.appendChild(icoBox);
        banner.appendChild(metaBox);
        body.appendChild(banner);

        const formatCertUnixDate = (ts) => {
          const n = Number(ts || 0);
          if (!Number.isFinite(n) || n <= 0) return "—";
          try {
            return new Date(n * 1000).toLocaleDateString(currentLang === "fr" ? "fr-FR" : "en-US", { year: "numeric", month: "short", day: "numeric" });
          } catch (_) {
            return new Date(n * 1000).toISOString().slice(0, 10);
          }
        };

        if (status === "secure" || status === "cert_error" || !!(sec.issuer || sec.subject || sec.tls_version || sec.valid_start_unix || sec.valid_expiry_unix)) {
          const details = el("details", "sg-site-cert-details");
          if (status === "cert_error") details.open = true;
          const summary = el("summary");
          const sumTail = el("span", "");
          sumTail.style.cssText = "display:inline-flex;align-items:center;gap:6px;min-width:0;overflow:hidden;";
          const issuerLbl = el("span", "sg-pop-sub", sec.issuer || sec.tls_version || L("Details", "Détails"));
          issuerLbl.style.cssText = "overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;";
          sumTail.appendChild(issuerLbl);
          sumTail.appendChild(el("span", "sg-site-cert-chevron", "▸"));
          summary.appendChild(el("span", "", L("Certificate", "Certificat")));
          summary.appendChild(sumTail);
          details.appendChild(summary);

          const grid = el("div", "sg-site-cert-grid");
          const addCertRow = (k, v) => {
            grid.appendChild(el("div", "sg-site-cert-k", k));
            grid.appendChild(el("div", "sg-site-cert-v", v || "—"));
          };
          addCertRow(L("Subject", "Sujet"), sec.subject || host || "—");
          addCertRow(L("Issuer", "Émetteur"), sec.issuer || "—");
          addCertRow(L("Valid from", "Valide du"), formatCertUnixDate(sec.valid_start_unix));
          addCertRow(L("Valid until", "Valide jusqu'au"), formatCertUnixDate(sec.valid_expiry_unix));
          addCertRow(L("Protocol", "Protocole"), sec.tls_version || (status === "secure" ? "HTTPS / TLS" : "—"));
          if (certBits !== 0) addCertRow(L("Status flags", "Codes d'erreur"), "0x" + (certBits >>> 0).toString(16).toUpperCase());
          details.appendChild(grid);
          body.appendChild(details);
        }

        if (origin) {
          const permSpec = [
            { kind: "camera", label: L("Camera", "Caméra"), def: "ask" },
            { kind: "microphone", label: L("Microphone", "Micro"), def: "ask" },
            { kind: "notifications", label: L("Notifications", "Notifications"), def: "ask" },
            { kind: "geolocation", label: L("Geolocation", "Géolocalisation"), def: "ask" },
            { kind: "clipboard_read", label: L("Clipboard", "Presse-papiers"), def: "deny" },
            { kind: "autoplay", label: L("Autoplay", "Autoplay"), def: "deny" }
          ];
          let grantsMap = {};
          try {
            const resp = await apiFetch("/api/permissions/list?origin=" + encodeURIComponent(origin)).then((x) => x.json()).catch(() => ({}));
            if (mySeq !== popoverRenderSeq) return;
            if (resp && resp.grants && typeof resp.grants === "object") grantsMap = resp.grants;
          } catch (_) {}

          const permHead = el("div", "sg-site-perm-header");
          const rowControllers = [];
          const resetBtn = mkSiteBtn("sg-site-perm-reset", L("Reset site", "Réinitialiser"), async () => {
            const res = await apiPost("/api/permissions/reset_site", { origin }).then((x) => x.json()).catch(() => ({ ok: false }));
            if (res && res.ok !== false) {
              rowControllers.forEach((ctrl) => ctrl.reset());
              sendPopoverAction("show_toast", {
                message: L(`Permissions reset for ${host || origin}`, `Permissions réinitialisées pour ${host || origin}`),
                duration_ms: 2400
              }, false);
            } else {
              sendPopoverAction("show_toast", {
                message: (res && res.error) || L("Failed to reset permissions", "Échec de réinitialisation des permissions"),
                duration_ms: 2600
              }, false);
            }
          });
          permHead.appendChild(el("span", "sg-site-perm-title", L("Site permissions", "Permissions du site")));
          permHead.appendChild(resetBtn);
          body.appendChild(permHead);

          const permList = el("div", "sg-site-perm-list");
          const decisions = [
            { id: "ask", label: L("Ask", "Demander") },
            { id: "allow", label: L("Allow", "Autoriser") },
            { id: "deny", label: L("Block", "Bloquer") }
          ];

          permSpec.forEach((spec) => {
            const row = el("div", "sg-site-perm-row");
            row.dataset.permissionKind = spec.kind;
            row.appendChild(el("span", "sg-site-perm-label", spec.label));
            const seg = el("div", "sg-pop-seg");
            const grantEntry = grantsMap[spec.kind];
            let activeDec = (grantEntry && typeof grantEntry.decision === "string") ? grantEntry.decision : spec.def;
            const btns = [];
            const paintSeg = () => {
              btns.forEach(({ id, btn }) => {
                btn.classList.toggle("active", id === activeDec);
                btn.setAttribute("aria-pressed", id === activeDec ? "true" : "false");
              });
            };
            decisions.forEach((dec) => {
              const b = mkSiteBtn("", dec.label, async () => {
                const prevDec = activeDec;
                activeDec = dec.id;
                paintSeg();
                const res = await apiPost("/api/permissions/set", { origin, kind: spec.kind, decision: dec.id }).then((x) => x.json()).catch(() => ({ ok: false }));
                if (!res || res.ok === false) {
                  activeDec = prevDec;
                  paintSeg();
                  sendPopoverAction("show_toast", {
                    message: (res && res.error) || L("Failed to update permission", "Échec de mise à jour de la permission"),
                    duration_ms: 2600
                  }, false);
                }
              });
              b.dataset.decision = dec.id;
              btns.push({ id: dec.id, btn: b });
              seg.appendChild(b);
            });
            paintSeg();
            rowControllers.push({ reset: () => { activeDec = spec.def; paintSeg(); } });
            row.appendChild(seg);
            permList.appendChild(row);
          });
          body.appendChild(permList);
        }

        hasFooter = true;
        const siteFootStyle = "height:28px;padding:0 10px;font-size:11.5px;";
        footer.appendChild(mkSiteBtn("btn-subtle", L("Shields settings", "Paramètres Boucliers"), () => sendPopoverAction("open_settings", { section: "mullvad" }, true), siteFootStyle));
        footer.appendChild(mkSiteBtn("btn-subtle", L("Cookies & Site Data", "Cookies & Données"), () => sendPopoverAction("open_settings", { section: "mullvad" }, true), siteFootStyle));
      }
      // --- POPOVER: OMNIBAR ZOOM CONTROL (FEAT-11) ---
      else if (kind === "zoom_control") {
        shell.classList.add("sg-zoom-pop");
        const readZoom = () => (typeof p.zoomPct === "number")
          ? p.zoomPct
          : ((typeof p.zoom_pct === "number") ? p.zoom_pct : currentZoomPct);
        const initialZoomPct = Math.round(readZoom() || 100);
        currentZoomPct = initialZoomPct;
        p.zoom_pct = initialZoomPct;
        p.zoomPct = initialZoomPct;

        const hostLabel = p.host ? String(p.host) : "";
        const titleWrap = el("div", "");
        titleWrap.style.cssText = "display:flex;flex-direction:column;gap:2px;min-width:0;";
        titleWrap.appendChild(el("div", "sg-pop-title", L("Page zoom", "Zoom de la page")));
        const zoomSub = el("div", "sg-pop-sub", hostLabel ? `${initialZoomPct}% · ${hostLabel}` : `${initialZoomPct}%`);
        zoomSub.id = "sg-zoom-pop-sub";
        if (hostLabel) zoomSub.dataset.host = hostLabel;
        titleWrap.appendChild(zoomSub);
        header.appendChild(titleWrap);
        header.appendChild(closeBtn);

        const row = el("div", "sg-zoom-pop-row");
        const zVal = el("span", "sg-bm-zoom-val sg-zoom-pop-val", `${initialZoomPct}%`);
        zVal.id = "sg-zoom-pop-val";

        const presetBtns = [];
        const syncPresetActive = (pct) => {
          presetBtns.forEach(({ val, btn }) => {
            if (btn.classList && typeof btn.classList.toggle === "function") {
              btn.classList.toggle("active", Math.round(pct) === val);
            }
          });
        };

        const applyFallbackZoom = (nextZoom) => {
          const activeTab = getActiveTab();
          if (activeTab) activeTab.zoomPct = nextZoom;
          currentZoomPct = nextZoom;
          p.zoom_pct = nextZoom;
          p.zoomPct = nextZoom;
          zVal.textContent = `${nextZoom}%`;
          zoomSub.textContent = hostLabel ? `${nextZoom}% · ${hostLabel}` : `${nextZoom}%`;
          syncPresetActive(nextZoom);
          if (typeof window.__sgSyncOmnibarZoomPill === "function") window.__sgSyncOmnibarZoomPill(nextZoom);
        };
        const mkZoomBtn = (cls, text, title, onClick) => {
          const b = el("button", cls, text);
          b.type = "button";
          if (title) b.title = title;
          b.addEventListener("click", onClick);
          return b;
        };

        row.appendChild(mkZoomBtn("sg-bm-zoom-btn", "−", L("Zoom out", "Zoom arrière"), () => {
          if (!hasNativeIpc()) applyFallbackZoom(Math.max(25, Math.round(readZoom() - 10)));
          sendPopoverAction("zoom_out", { source: "zoom_control" }, false);
        }));
        row.appendChild(zVal);
        row.appendChild(mkZoomBtn("sg-bm-zoom-btn", "+", L("Zoom in", "Zoom avant"), () => {
          if (!hasNativeIpc()) applyFallbackZoom(Math.min(500, Math.round(readZoom() + 10)));
          sendPopoverAction("zoom_in", { source: "zoom_control" }, false);
        }));
        body.appendChild(row);

        const presetsRow = el("div", "sg-zoom-presets");
        [75, 100, 125, 150].forEach((presetPct) => {
          const pb = mkZoomBtn(
            "sg-zoom-preset-btn" + (initialZoomPct === presetPct ? " active" : ""),
            `${presetPct}%`,
            L(`Set zoom to ${presetPct}%`, `Définir le zoom à ${presetPct} %`),
            () => {
              if (!hasNativeIpc()) applyFallbackZoom(presetPct);
              else syncPresetActive(presetPct);
              sendPopoverAction("zoom_set", { pct: presetPct, source: "zoom_control" }, false);
            }
          );
          if (pb.dataset) pb.dataset.zoomPreset = String(presetPct);
          presetBtns.push({ val: presetPct, btn: pb });
          presetsRow.appendChild(pb);
        });
        body.appendChild(presetsRow);

        body.appendChild(mkZoomBtn("btn-subtle sg-zoom-reset-btn", L("Reset 100%", "Réinitialiser 100 %"), "", () => {
          if (!hasNativeIpc()) applyFallbackZoom(100);
          sendPopoverAction("zoom_reset", { source: "zoom_control" }, true);
        }));
      }
      // --- POPOVER: SITE PERMISSION PROMPT (FEAT-13) ---
      else if (kind === "permission_prompt") {
        const originStr = String(p.origin || "").trim();
        const promptId = Number(p.prompt_id || 0);
        const kindsArr = Array.isArray(p.kinds)
          ? p.kinds.map((k) => String(k || "").trim()).filter(Boolean)
          : [];
        const labels = kindsArr.map((k) => formatPermissionKindLabel(k));
        const kindsSummary = labels.length ? labels.join(", ") : L("site capabilities", "des autorisations");
        let resolved = false;
        let onInlineEsc = null;

        const dispatchDecision = (decision, remember) => {
          if (resolved) return;
          resolved = true;
          window.__sgCancelActivePermissionPrompt = null;
          if (onInlineEsc && typeof document !== "undefined" && document.removeEventListener) {
            document.removeEventListener("keydown", onInlineEsc, true);
            onInlineEsc = null;
          }
          const outPayload = { prompt_id: promptId, origin: originStr, kinds: kindsArr, decision, remember: !!remember };
          if (IS_POPOVER_MODE && hasNativeIpc()) {
            sendNativeIpc(Object.assign({ cmd: "permission_prompt_decision" }, outPayload));
            sendNativeIpc({ cmd: "close_floating_popover" });
          } else {
            sendPopoverAction("permission_prompt_decision", outPayload, true);
          }
        };

        const cancelPermissionPrompt = () => dispatchDecision("dismiss", false);
        window.__sgCancelActivePermissionPrompt = cancelPermissionPrompt;

        const mkPermBtn = (cls, text, action, onClick, style) => {
          const b = el("button", cls, text);
          b.type = "button";
          if (action) b.dataset.permAction = action;
          if (style) b.style.cssText = style;
          b.addEventListener("click", onClick);
          return b;
        };
        const permCloseBtn = mkPermBtn("sg-dl-act", "✕", "", cancelPermissionPrompt);
        permCloseBtn.title = L("Dismiss", "Fermer");

        const titleWrap = el("div", "sg-pop-title");
        titleWrap.appendChild(el("span", "", L("Permission request", "Demande d'autorisation")));
        header.appendChild(titleWrap);
        header.appendChild(permCloseBtn);

        const card = el("div", "sg-pop-card");
        card.style.cssText = "display:flex;flex-direction:column;gap:10px;";
        const promptMsg = el("div", "sg-pop-sub", L(`${originStr} wants to use: ${kindsSummary}`, `${originStr} souhaite utiliser : ${kindsSummary}`));
        promptMsg.style.cssText = "font-size:12.5px;color:var(--text-primary);line-height:1.45;word-break:break-word;";
        card.appendChild(promptMsg);

        if (labels.length) {
          const chipsWrap = el("div", "");
          chipsWrap.style.cssText = "display:flex;flex-wrap:wrap;gap:6px;";
          labels.forEach((lbl, idx) => {
            const chip = el("span", "sg-domain-chip", lbl);
            chip.dataset.permissionKind = kindsArr[idx] || "";
            chipsWrap.appendChild(chip);
          });
          card.appendChild(chipsWrap);
        }

        const btnCol = el("div", "");
        btnCol.style.cssText = "display:flex;flex-direction:column;gap:6px;margin-top:4px;";
        const permBtnStyle = "width:100%;justify-content:center;height:31px;font-size:12px;";
        btnCol.appendChild(mkPermBtn("btn-gold", L("Allow", "Autoriser"), "allow", () => dispatchDecision("allow", true), permBtnStyle));
        btnCol.appendChild(mkPermBtn("btn-subtle", L("Allow this time", "Autoriser cette fois"), "allow_once", () => dispatchDecision("allow", false), permBtnStyle));
        btnCol.appendChild(mkPermBtn("btn-subtle btn-danger", L("Block", "Bloquer"), "deny", () => dispatchDecision("deny", true), permBtnStyle));
        card.appendChild(btnCol);
        body.appendChild(card);

        if (!IS_POPOVER_MODE) {
          onInlineEsc = (ev) => {
            if (!card.isConnected) {
              document.removeEventListener("keydown", onInlineEsc, true);
              onInlineEsc = null;
              return;
            }
            if (ev.key === "Escape") {
              ev.preventDefault();
              ev.stopImmediatePropagation();
              document.removeEventListener("keydown", onInlineEsc, true);
              onInlineEsc = null;
              cancelPermissionPrompt();
            }
          };
          document.addEventListener("keydown", onInlineEsc, true);
          if (typeof registerPopoverCleanup === "function") {
            registerPopoverCleanup(() => {
              if (onInlineEsc) {
                document.removeEventListener("keydown", onInlineEsc, true);
                onInlineEsc = null;
              }
            });
          }
        }
      }

      // --- POPOVER: EXTERNAL PROTOCOL APP LAUNCH PROMPT (roblox-player:, antigravity://, etc.) ---
      else if (kind === "external_protocol_prompt") {
        const originStr = String(p.origin || "").trim();
        const schemeStr = String(p.scheme || "").trim();
        const appName = String(p.app_name || schemeStr || L("External application", "Application externe")).trim();
        const promptId = Number(p.prompt_id || 0);
        let resolved = false;
        let rememberChecked = false;
        let onInlineEsc = null;

        const dispatchDecision = (allow) => {
          if (resolved) return;
          resolved = true;
          window.__sgCancelActiveExternalProtocolPrompt = null;
          if (onInlineEsc && typeof document !== "undefined" && document.removeEventListener) {
            document.removeEventListener("keydown", onInlineEsc, true);
            onInlineEsc = null;
          }
          const outPayload = { prompt_id: promptId, allow: !!allow, remember: !!(allow && rememberChecked && originStr) };
          if (IS_POPOVER_MODE && hasNativeIpc()) {
            sendNativeIpc(Object.assign({ cmd: "external_protocol_decision" }, outPayload));
            sendNativeIpc({ cmd: "close_floating_popover" });
          } else {
            sendPopoverAction("external_protocol_decision", outPayload, true);
          }
        };

        const cancelExternalPrompt = () => dispatchDecision(false);
        window.__sgCancelActiveExternalProtocolPrompt = cancelExternalPrompt;

        const mkProtoBtn = (cls, text, action, onClick, style) => {
          const b = el("button", cls, text);
          b.type = "button";
          if (action) b.dataset.extProtoAction = action;
          if (style) b.style.cssText = style;
          b.addEventListener("click", onClick);
          return b;
        };
        const extCloseBtn = mkProtoBtn("sg-dl-act", "✕", "", cancelExternalPrompt);
        extCloseBtn.title = L("Cancel", "Annuler");

        const titleWrap = el("div", "sg-pop-title");
        titleWrap.appendChild(el("span", "", L(`Open ${appName}?`, `Ouvrir ${appName} ?`)));
        header.appendChild(titleWrap);
        header.appendChild(extCloseBtn);

        const card = el("div", "sg-pop-card");
        card.style.cssText = "display:flex;flex-direction:column;gap:10px;";

        const msgText = originStr
          ? L(`${originStr} wants to open this application.`, `${originStr} souhaite ouvrir cette application.`)
          : L(`Open external application registered for ${schemeStr}:?`, `Ouvrir l'application externe associée à ${schemeStr}: ?`);
        const promptMsg = el("div", "sg-pop-sub", msgText);
        promptMsg.style.cssText = "font-size:12.5px;color:var(--text-primary);line-height:1.45;word-break:break-word;";
        card.appendChild(promptMsg);

        if (schemeStr) {
          const chipsWrap = el("div", "");
          chipsWrap.style.cssText = "display:flex;flex-wrap:wrap;gap:6px;";
          const chip = el("span", "sg-domain-chip", `${schemeStr}:`);
          chip.dataset.externalScheme = schemeStr;
          chipsWrap.appendChild(chip);
          card.appendChild(chipsWrap);
        }

        if (originStr) {
          const remLabel = el("label", "");
          remLabel.style.cssText = "display:flex;align-items:flex-start;gap:8px;font-size:11.5px;color:var(--text-secondary);cursor:pointer;line-height:1.35;user-select:none;";
          const remCb = el("input");
          remCb.type = "checkbox";
          remCb.style.cssText = "margin-top:2px;accent-color:var(--accent-gold, #c9a86c);cursor:pointer;";
          remCb.addEventListener("change", () => { rememberChecked = !!remCb.checked; });
          remLabel.appendChild(remCb);
          remLabel.appendChild(el("span", "", L(
            `Always allow ${originStr} to open links of this type`,
            `Toujours autoriser ${originStr} à ouvrir ce type de liens`
          )));
          card.appendChild(remLabel);
        }

        const btnRow = el("div", "");
        btnRow.style.cssText = "display:flex;align-items:center;gap:8px;margin-top:4px;";
        btnRow.appendChild(mkProtoBtn("btn-gold", L(`Open ${appName}`, `Ouvrir ${appName}`), "allow", () => dispatchDecision(true), "flex:1;justify-content:center;height:31px;font-size:12px;"));
        btnRow.appendChild(mkProtoBtn("btn-subtle", L("Cancel", "Annuler"), "cancel", () => dispatchDecision(false), "justify-content:center;height:31px;padding:0 14px;font-size:12px;"));
        card.appendChild(btnRow);
        body.appendChild(card);

        if (!IS_POPOVER_MODE) {
          onInlineEsc = (ev) => {
            if (!card.isConnected) {
              document.removeEventListener("keydown", onInlineEsc, true);
              onInlineEsc = null;
              return;
            }
            if (ev.key === "Escape") {
              ev.preventDefault();
              ev.stopImmediatePropagation();
              document.removeEventListener("keydown", onInlineEsc, true);
              onInlineEsc = null;
              cancelExternalPrompt();
            }
          };
          document.addEventListener("keydown", onInlineEsc, true);
          if (typeof registerPopoverCleanup === "function") {
            registerPopoverCleanup(() => {
              if (onInlineEsc) {
                document.removeEventListener("keydown", onInlineEsc, true);
                onInlineEsc = null;
              }
            });
          }
        }
      }

      // --- POPOVER: VAULT CLICK-TO-AUTOFILL ---
      else if (kind === "vault_autofill") {
        header.appendChild(el("div", "sg-pop-title", L("Autofill credentials", "Remplissage automatique")));
        header.appendChild(closeBtn);
        if (p.domain) body.appendChild(el("div", "sg-pop-sub", String(p.domain)));

        const listBox = el("div", "");
        listBox.style.cssText = "display:flex;flex-direction:column;gap:6px;";
        body.appendChild(listBox);

        const renderAutofillState = (state) => {
          listBox.replaceChildren();
          if (state.safe === false) {
            listBox.appendChild(el("div", "sg-pop-sub", L(
              "Autofill is disabled on non-HTTPS pages.",
              "Le remplissage automatique est désactivé sur les pages HTTP non sécurisées."
            )));
            return;
          }
          if (state.locked) {
            listBox.appendChild(el("div", "sg-pop-sub", L(
              "Vault is locked. Unlock it to autofill your saved credentials.",
              "Le coffre-fort est verrouillé. Déverrouillez-le pour remplir vos identifiants."
            )));
            listBox.appendChild(mkBtn("btn-gold", L("Unlock Vault", "Déverrouiller le coffre"), () => sendPopoverAction("open_settings", { section: "vault" }, true), {
              style: "height:30px;margin-top:4px;"
            }));
            return;
          }
          const matches = Array.isArray(state.matches) ? state.matches : [];
          if (!matches.length) {
            listBox.appendChild(el("div", "sg-pop-sub", L(
              "No saved accounts match this site.",
              "Aucun compte enregistré ne correspond à ce site."
            )));
            return;
          }
          for (const m of matches) {
            const itemBtn = mkBtn("sg-pop-item", "", () => sendPopoverAction("vault_autofill_fill", {
              tab_id: Number(p.tab_id || 0),
              entry_id: String(m.id || "")
            }, true), { style: "display:flex;flex-direction:column;align-items:flex-start;gap:2px;text-align:left;width:100%;" });
            const uLine = el("div", "", String(m.username || L("(no username)", "(sans identifiant)")));
            uLine.style.cssText = "font-weight:500;font-size:12.5px;color:var(--text-primary);";
            const sLine = el("div", "", String(m.site || p.domain || ""));
            sLine.style.cssText = "font-size:11px;color:var(--text-secondary);";
            itemBtn.appendChild(uLine);
            itemBtn.appendChild(sLine);
            listBox.appendChild(itemBtn);
          }
        };

        renderAutofillState({
          safe: p.safe !== false,
          locked: !!p.locked,
          matches: Array.isArray(p.matches) ? p.matches : []
        });

        if (p.url) {
          apiFetch("/api/vault/autofill/matches?url=" + encodeURIComponent(String(p.url)))
            .then(r => r.json())
            .then(d => {
              if (mySeq !== popoverRenderSeq || !d || typeof d !== "object") return;
              renderAutofillState(d);
            })
            .catch(() => {});
        }

        hasFooter = true;
        footer.appendChild(mkBtn("btn-subtle", L("Manage passwords", "Gérer les mots de passe"), () => sendPopoverAction("open_settings", { section: "vault" }, true), {
          style: "width:100%;justify-content:center;"
        }));
      }

      if (mySeq !== popoverRenderSeq) return;
      if (header.childNodes.length > 0) shell.appendChild(header);
      shell.appendChild(body);
      if (hasFooter) shell.appendChild(footer);
      closeAllCustomSelectMenus();
      root.replaceChildren(shell);
      upgradeAllNativeSelects(root);
      notifyPopoverPainted(p.__reveal_seq, mySeq);
    }

    window.__sgOpenPageContextMenu = (ctx) => {
      if (!ctx || typeof ctx !== "object") return;
      let extraRows = 0;
      const linkUrl = String(ctx.link_url || "").trim();
      const srcUrl = String(ctx.src_url || "").trim();
      const selText = String(ctx.selection_text || "").trim();
      if (linkUrl) extraRows += (/^https?:\/\//i.test(linkUrl) ? 5 : 4);
      if (srcUrl && srcUrl !== linkUrl) extraRows += 4;
      if (ctx.is_editable) extraRows += 4;
      else if (selText) extraRows += 2;
      const sepCount = 4 + (extraRows > 0 ? 1 : 0);
      const totalRows = 12 + extraRows;
      const estHeight = Math.min(720, Math.max(392, totalRows * 32 + sepCount * 11 + 16));
      openFloatingPopover(null, "page_context_menu", 324, estHeight, ctx, {
        anchorX: typeof ctx.anchor_x === "number" ? ctx.anchor_x : 120,
        anchorY: typeof ctx.anchor_y === "number" ? ctx.anchor_y : 120,
        autoDismiss: true,
        forceReopen: true
      });
    };

    window.__sgOpenTabContextMenu = (ctx) => {
      if (!ctx || typeof ctx !== "object") return;
      const k = String(ctx.kind || "strip");
      const rows = k === "tab"
        ? (12 + (Array.isArray(ctx.other_window_ids) && ctx.other_window_ids.length ? 1 : 0))
        : (k === "group" ? 5 : 6);
      const seps = k === "tab" ? 3 : (k === "group" ? 1 : 2);
      const estHeight = Math.min(540, Math.max(185, rows * 33 + seps * 11 + 20));
      openFloatingPopover(null, "tab_context_menu", 296, estHeight, ctx, {
        anchorX: typeof ctx.anchor_x === "number" ? ctx.anchor_x : 80,
        anchorY: typeof ctx.anchor_y === "number" ? ctx.anchor_y : 42,
        autoDismiss: true,
        forceReopen: true
      });
    };

    window.__sgOpenExtContextMenu = (ctx) => {
      if (!ctx || typeof ctx !== "object") return;
      const rows = 5 + (ctx.has_options ? 1 : 0);
      const estHeight = rows * 33 + 2 * 11 + 20;
      openFloatingPopover(null, "ext_context_menu", 252, estHeight, ctx, {
        anchorX: typeof ctx.anchor_x === "number" ? ctx.anchor_x : 120,
        anchorY: typeof ctx.anchor_y === "number" ? ctx.anchor_y : 80,
        autoDismiss: true,
        forceReopen: true
      });
    };

    window.__sgOpenPopover = (kind, payload) => {
      const root = byId("floating-popover-root");
      if (!root) return;
      const p = payload || {};
      if ((kind === "main_menu" || kind === "zoom_control") && currentPopoverKind === kind && p.__patch_zoom_only) {
        const zp = (typeof p.zoomPct === "number") ? p.zoomPct : p.zoom_pct;
        if (patchMainMenuZoomDom(zp)) {
          if (p.__reveal_seq) notifyPopoverPainted(p.__reveal_seq, popoverRenderSeq);
          return;
        }
      }
      renderPopoverContent(root, kind, p);
    };

    window.__sgClosePopover = () => {
      popoverRenderSeq++;
      flushPopoverCleanups();
      currentPopoverKind = "";
      currentPopoverPayload = null;
      window.__sgCancelActivePermissionPrompt = null;
      window.__sgCancelActiveExternalProtocolPrompt = null;
      closeAllCustomSelectMenus();
      const root = byId("floating-popover-root");
      if (root) root.textContent = "";
    };

    if (IS_POPOVER_MODE) {
      window.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
          if (e.defaultPrevented) return;
          e.preventDefault();
          e.stopImmediatePropagation();
          e.stopPropagation();
          if (currentPopoverKind === "permission_prompt" && typeof window.__sgCancelActivePermissionPrompt === "function") {
            window.__sgCancelActivePermissionPrompt();
            return;
          }
          if (currentPopoverKind === "external_protocol_prompt" && typeof window.__sgCancelActiveExternalProtocolPrompt === "function") {
            window.__sgCancelActiveExternalProtocolPrompt();
            return;
          }
          sendNativeIpc({ cmd: "close_floating_popover" });
          return;
        }
      });
      if (window.__sgPendingPopover) {
        const pend = window.__sgPendingPopover;
        window.__sgPendingPopover = null;
        window.__sgOpenPopover(pend.kind, pend.payload);
      }
    }

    // ------------------------------------------------------------------------
    // 5. MAIN WINDOW POPOVER ACTION DISPATCHER
    // ------------------------------------------------------------------------
    async function handlePopoverActionInMain(action, payload) {
      const p = payload || {};
      switch (action) {
        case "prism_download_url":
          if (p.url) {
            const res = await apiPostJson("/api/downloads/prism/send", {
              url: String(p.url),
              referrer: p.referrer ? String(p.referrer) : undefined
            }, { ok: false, accepted: false });
            if (res && res.accepted) {
              showToast(L("Link sent to Prism Download Manager", "Lien envoyé à Prism Download Manager"), () => {
                apiPost("/api/downloads/prism/open", {}).catch(() => {});
              }, 4200);
            } else {
              showToast((res && (res.reason || res.error)) || L("Prism is not ready yet — check Settings > Downloads.", "Prism n'est pas encore prêt — vérifiez Paramètres > Téléchargements."), null, 4200);
            }
          }
          break;
        case "external_protocol_decision":
          if (hasNativeIpc()) {
            sendNativeIpc({
              cmd: "external_protocol_decision",
              prompt_id: Number(p.prompt_id || 0),
              allow: !!p.allow,
              remember: !!p.remember
            });
          }
          break;
        case "permission_prompt_decision":
          if (hasNativeIpc()) {
            sendNativeIpc({
              cmd: "permission_prompt_decision",
              prompt_id: Number(p.prompt_id || 0),
              origin: String(p.origin || ""),
              kinds: Array.isArray(p.kinds) ? p.kinds : [],
              decision: String(p.decision || "dismiss"),
              remember: !!p.remember
            });
          } else if (p.remember && p.origin && Array.isArray(p.kinds) && (p.decision === "allow" || p.decision === "deny")) {
            Promise.all(p.kinds.map((k) => apiPost("/api/permissions/set", {
              origin: String(p.origin),
              kind: String(k),
              decision: String(p.decision)
            }).catch(() => {}))).then(() => {
              if (typeof window.__sgLoadSitePermissionsSettings === "function") {
                window.__sgLoadSitePermissionsSettings();
              }
            });
          }
          break;
        case "navigate":
          if (p.url) openUrlInActiveTab(p.url, p.title || "");
          break;
        case "activate_tab":
          if (p.tab_id) activateTab(Number(p.tab_id));
          break;
        case "media_control": {
          const parsedTabId = Number(p.tab_id);
          const tabId = (isFinite(parsedTabId) && parsedTabId > 0) ? parsedTabId : activeTabId;
          const mediaAct = String(p.action || "").trim().toLowerCase();
          const targetTab = tabs.find(t => t.id === tabId) || null;
          if (mediaAct === "toggle_mute" || mediaAct === "mute" || mediaAct === "unmute") {
            const nextMuted = mediaAct === "mute"
              ? true
              : (mediaAct === "unmute"
                ? false
                : !(targetTab ? !!targetTab.audioMuted : (tabId === activeTabId ? !!activeMuted : false)));
            if (targetTab) {
              targetTab.audioMuted = nextMuted;
              updateSingleTabPill(targetTab);
            }
            if (tabId === activeTabId) {
              activeMuted = nextMuted;
              syncActiveMuteVisualState(targetTab);
            }
            sendNativeIpc({ cmd: "set_tab_audio_muted", tab_id: tabId, muted: nextMuted });
            apiPost("/api/media/control", { tab_id: tabId, action: { SetMuted: nextMuted } }).catch(() => {});
          } else if (mediaAct === "focus" || mediaAct === "focus_tab") {
            if (tabId > 0) activateTab(tabId);
          } else if (mediaAct === "close" || mediaAct === "close_tab") {
            if (tabId > 0) closeTab(tabId);
          } else if (mediaAct === "seek_rel") {
            const delta = Number(p.value) || 0;
            sendNativeIpc({ cmd: "media_tab_control", tab_id: tabId, action: "seek_rel", value: delta });
            apiPost("/api/media/control", { tab_id: tabId, action: { SeekDelta: delta } }).catch(() => {});
          } else if (mediaAct === "volume") {
            const vol = (typeof p.value === "number" && isFinite(p.value)) ? Math.max(0, Math.min(1, p.value)) : 1.0;
            sendNativeIpc({ cmd: "media_tab_control", tab_id: tabId, action: "volume", value: vol });
            apiPost("/api/media/control", { tab_id: tabId, action: { SetVolume: vol } }).catch(() => {});
          } else {
            const mediaDispatch = {
              toggle: ["toggle", "TogglePlayPause"],
              play_pause: ["toggle", "TogglePlayPause"],
              play: ["play", "Play"],
              pause: ["pause", "Pause"],
              replay: ["replay", { SeekTo: 0 }],
              next: [null, "NextTrack"],
              next_track: [null, "NextTrack"],
              prev: [null, "PrevTrack"],
              prev_track: [null, "PrevTrack"],
              toggle_pip: [null, "TogglePip"]
            };
            const pair = mediaDispatch[mediaAct];
            if (pair) {
              if (pair[0]) sendNativeIpc({ cmd: "media_tab_control", tab_id: tabId, action: pair[0] });
              apiPost("/api/media/control", { tab_id: tabId, action: pair[1] }).catch(() => {});
            }
          }
          break;
        }
        case "new_tab":
          createNewTab();
          break;
        case "new_window":
          openNewBrowserWindow();
          break;
        case "open_private_window":
          if (hasNativeIpc()) sendNativeIpc({ cmd: "open_private_window" });
          else togglePrivateMode();
          break;
        case "open_settings":
          openSheet(p.section || "general");
          break;
        case "open_downloads_page":
        case "open_history_page":
          if (window.__v3 && window.__v3.openInternalPage) {
            window.__v3.openInternalPage(action === "open_downloads_page" ? "downloads" : "history");
          }
          break;
        case "download_action":
          if (p && p.action === "cancel") {
            if (p.id != null) activeDownloadsMap.delete(String(p.id));
            if (p.cef_download_id != null) activeDownloadsMap.delete(String(p.cef_download_id));
            syncDownloadsRing();
          }
          break;
        case "set_sidebar_mode": {
          const nextMode = normalizeSidebarModeValue(p.mode);
          sidebarMode = nextMode;
          if (window.__v3 && typeof window.__v3.setSidebarMode === "function") {
            sidebarMode = window.__v3.setSidebarMode(nextMode, { persist: true, syncRegistry: true, applyVisibility: true });
          } else {
            try { localStorage.setItem(SIDEBAR_MODE_STORAGE_KEY, nextMode); } catch (_) {}
            if (document.body && document.body.dataset) document.body.dataset.sidebarMode = nextMode;
            if (window.__v3 && window.__v3.toggleSidebar) {
              const isOpen = document.body.classList.contains("v3-sb-open");
              if (nextMode === "on" && !isOpen) window.__v3.toggleSidebar();
              else if ((nextMode === "off" || nextMode === "auto") && isOpen) window.__v3.toggleSidebar();
            }
          }
          if (lastMainMenuPopoverPayload) {
            lastMainMenuPopoverPayload.sidebar_mode = sidebarMode;
            lastMainMenuPopoverPayload.sidebarMode = sidebarMode;
          }
          if (currentPopoverKind === "main_menu" && currentPopoverPayload) {
            currentPopoverPayload.sidebar_mode = sidebarMode;
            currentPopoverPayload.sidebarMode = sidebarMode;
          }
          break;
        }
        case "history_delete_range": {
          const mins = Number(p.minutes || 5);
          const r = await apiPostJson("/api/history/delete_range", { minutes: mins }, {});
          if (window.__v3 && window.__v3.refreshNtpRecentLinks) window.__v3.refreshNtpRecentLinks("clear");
          showToast(L(`Deleted last ${mins} min of history (${r.removed || 0} entries)`, `Historique des ${mins} dernières minutes supprimé (${r.removed || 0})`));
          break;
        }
        case "reopen_closed_tab":
          reopenLastClosedTab(p.index);
          break;
        case "clear_browsing_data":
          openClearDataModal();
          break;
        case "zoom_in":
        case "zoom_out":
        case "zoom_reset":
          if (p && p.source === "zoom_control") window.__sgZoomPopSyncPendingAt = Date.now();
          else mainMenuZoomSyncPendingAt = Date.now();
          sendNativeIpc({ cmd: "web_zoom", action });
          if (action === "zoom_reset" && !hasNativeIpc()) {
            const activeTab = getActiveTab();
            if (activeTab) activeTab.zoomPct = 100;
            currentZoomPct = 100;
            if (typeof window.__sgPatchMainMenuZoom === "function") window.__sgPatchMainMenuZoom(100);
            if (typeof window.__sgSyncOmnibarZoomPill === "function") window.__sgSyncOmnibarZoomPill(100);
          }
          break;
        case "zoom_set": {
          const targetPct = Math.max(25, Math.min(500, Math.round(Number(p && p.pct) || 100)));
          if (p && p.source === "zoom_control") window.__sgZoomPopSyncPendingAt = Date.now();
          else mainMenuZoomSyncPendingAt = Date.now();
          if (hasNativeIpc()) {
            sendNativeIpc({ cmd: "web_zoom", action: "zoom_reset" });
            if (targetPct !== 100) {
              const steps = Math.round((Math.log(targetPct / 100) / Math.log(1.2)) * 2);
              const stepAct = steps > 0 ? "zoom_in" : "zoom_out";
              for (let i = 0; i < Math.abs(steps); i++) {
                sendNativeIpc({ cmd: "web_zoom", action: stepAct });
              }
            }
          } else {
            const activeTab = getActiveTab();
            if (activeTab) activeTab.zoomPct = targetPct;
            currentZoomPct = targetPct;
            if (typeof window.__sgPatchMainMenuZoom === "function") window.__sgPatchMainMenuZoom(targetPct);
            if (typeof window.__sgSyncOmnibarZoomPill === "function") window.__sgSyncOmnibarZoomPill(targetPct);
          }
          break;
        }
        case "toggle_fullscreen":
          toggleNativeFullscreen();
          break;
        case "print_page":
        case "save_page":
          sendNativeIpc({ cmd: action });
          break;
        case "export_pdf":
          sendNativeIpc({ cmd: "export_page_pdf" });
          break;
        case "find_in_page":
          if (window.__v3 && window.__v3.openFindBar) window.__v3.openFindBar();
          break;
        case "devtools_toggle":
          sendNativeIpc({ cmd: "dev_tools_action", action: "toggle", dock_width_px: 0 });
          break;
        case "page_ctx_action":
          sendNativeIpc({
            cmd: "page_context_action",
            action: String(p.action || ""),
            url: p.url ? String(p.url) : null,
            x: typeof p.x === "number" ? Math.round(p.x) : null,
            y: typeof p.y === "number" ? Math.round(p.y) : null
          });
          break;
        case "tab_ctx_action":
          if (p.action === "new_window") {
            openNewBrowserWindow();
          } else if (typeof executeTabContextAction === "function") {
            executeTabContextAction(
              String(p.action || ""),
              p.tab_id != null ? Number(p.tab_id) : null,
              p.group_id != null ? String(p.group_id) : null,
              p.target_group_id != null ? String(p.target_group_id) : null,
              p.target_window_id != null ? String(p.target_window_id) : null
            );
          }
          break;
        case "ext_ctx_action":
          if (typeof executeExtensionContextAction === "function") {
            executeExtensionContextAction(String(p.action || ""), String(p.ext_id || ""));
          }
          break;
        case "show_toast":
          if (p.message) {
            const toastOpts = { durationMs: typeof p.duration_ms === "number" ? p.duration_ms : 4000 };
            if (p.action_kind) {
              toastOpts.actionKind = String(p.action_kind);
              toastOpts.actionArg = String(p.action_arg || "");
            }
            showToast(String(p.message), null, toastOpts);
          }
          break;
        case "open_qr_popover": {
          const tab = getActiveTab();
          const targetUrl = String(p.url || (tab && tab.url) || "https://singularity.browser");
          openFloatingPopover(byId("btn-addr-adblock") || byId("btn-main-menu"), "qr", 300, 340, { url: targetUrl }, { forceReopen: true });
          break;
        }
        case "open_cast_popover": {
          const tab = getActiveTab();
          const targetUrl = String(p.url || (tab && tab.url) || "");
          openFloatingPopover(byId("btn-main-menu"), "cast_page", 320, 210, { url: targetUrl }, { forceReopen: true });
          break;
        }
        case "open_translate_popover": {
          const tab = getActiveTab();
          const targetUrl = String(p.url || (tab && tab.url) || "");
          openFloatingPopover(byId("btn-main-menu"), "translate_page", 360, 300, { url: targetUrl, text: String(p.text || "") }, { forceReopen: true });
          break;
        }
        case "open_url_new_tab":
          if (p.url) {
            const linkTitle = typeof p.title === "string" ? p.title.trim() : "";
            if (p.active === false) openBackgroundLazyTab(String(p.url), linkTitle);
            else createNewTab(String(p.url), linkTitle);
          }
          break;
        case "open_url_new_window":
        case "open_url_private_window": {
          const targetUrl = p.url ? String(p.url).trim() : "";
          if (targetUrl) {
            const cmd = action === "open_url_private_window" ? "open_private_window_with_url" : "open_new_window_with_url";
            if (hasNativeIpc()) sendNativeIpc({ cmd, url: targetUrl });
            else createNewTab(targetUrl, "");
          }
          break;
        }
        case "search_text_new_tab":
          if (p.text) {
            const q = String(p.text).trim();
            if (q) {
              const target = searchUrlForEngine(q, document.getElementById("search-engine")?.value || "ecosia");
              createNewTab(target, q);
            }
          }
          break;
        case "copy_text_value":
          if (p.text != null) {
            const txt = String(p.text);
            if (hasNativeIpc()) sendNativeIpc({ cmd: "copy_text", text: txt });
            else if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(txt).catch(() => {});
            showToast(L("Copied to clipboard", "Copié dans le presse-papiers"));
          }
          break;
        case "open_adblock_popover":
        case "open_mullvad_popover":
        case "add_current_bookmark": {
          const targetId = action === "open_adblock_popover" ? "btn-addr-adblock" : (action === "open_mullvad_popover" ? "btn-v3-vpn-shield" : "btn-bookmark-star");
          const btn = byId(targetId) || (action !== "add_current_bookmark" ? byId("btn-main-menu") : null);
          if (btn) btn.click();
          break;
        }
        case "toggle_bookmarks_bar": {
          const bar = byId("ntp-bookmarks-bar");
          const curMode = visualRegistryState["bookmarks.bar.visibility_mode"] || window.__sgBookmarksBarMode;
          const isCurrentlyVisible = curMode
            ? curMode !== "never"
            : (bar ? bar.style.display !== "none" : true);
          let nextMode;
          if (isCurrentlyVisible) {
            if (curMode === "always" || curMode === "new_tab_only") {
              lastVisibleBookmarksBarMode = curMode;
            }
            nextMode = "never";
          } else {
            nextMode = lastVisibleBookmarksBarMode === "always" ? "always" : "new_tab_only";
          }
          window.__sgBookmarksBarMode = nextMode;
          applyLiveVisualSettingEffect("bookmarks.bar.visibility_mode", nextMode);
          const sel = byId("sg-bm-bar-mode");
          if (sel) applyRegistryValueToControl(sel, nextMode);
          apiPost("/api/settings/set", {
            key: "bookmarks.bar.visibility_mode",
            type: "Text",
            val: nextMode
          }).catch(() => {});
          if (window.__v3 && window.__v3.syncChromeInsets) window.__v3.syncChromeInsets();
          break;
        }
        case "open_reader_mode":
          if (window.__v3 && window.__v3.openReaderPreview) window.__v3.openReaderPreview();
          else openSheet("ecosystem");
          break;
        case "open_command_palette":
          if (window.__v3 && window.__v3.openPalette) window.__v3.openPalette();
          break;
        case "open_about_modal":
          await openSheet("general");
          setTimeout(() => {
            const target = byId("btn-check-updates");
            if (target) target.scrollIntoView({ behavior: "smooth", block: "center" });
          }, 80);
          break;
        case "quit_app":
          winAction("close");
          break;
        case "open_extension_popup":
        case "open_extension_options": {
          const ext = installedExtensions.find(x => x.id === p.ext_id);
          if (ext) openExtensionPopupUI(ext, byId("btn-v3-extensions-menu"), action === "open_extension_options");
          break;
        }
        case "reload_extension":
          reloadExtensionUI(p.ext_id, p.name || p.ext_id, null);
          break;
        case "toggle_ext_pin":
          refreshHeaderState(true);
          break;
        case "remove_extension":
          removeExtensionUI(p.ext_id);
          break;
        case "reload_active_tab":
          reloadActivePage();
          break;
        case "adblock_toggled":
          if (Array.isArray(p.disabled_domains)) adblockDisabledDomains = p.disabled_domains;
          else await refreshHeaderState(true);
          syncOmnibarRightIndicators();
          showToast(p.enabled
            ? L(`Singularity Shield ON for ${p.domain}`, `Bouclier activé pour ${p.domain}`)
            : L(`Singularity Shield OFF for ${p.domain}`, `Bouclier désactivé pour ${p.domain}`));
          break;
        case "bookmark_saved":
        case "bookmark_deleted":
          await refreshHeaderState(true);
          renderBookmarksStrip();
          showToast(action === "bookmark_saved" ? L("Bookmark saved", "Favori enregistré") : L("Bookmark removed", "Favori supprimé"));
          break;
        case "mullvad_updated":
          await refreshHeaderState(true);
          renderMullvadExtendedSettings();
          break;
        case "password_decision":
          if (p.decision === "save" && (!p.result || p.result.ok === false || p.result.error)) {
            const errMsg = (p.result && p.result.error)
              ? String(p.result.error)
              : L("Failed to save password to Vault", "Échec de l'enregistrement du mot de passe dans le coffre");
            showToast(errMsg);
            break;
          }
          if (p.tab_id) passwordPromptByTab.delete(Number(p.tab_id));
          syncOmnibarRightIndicators();
          if (window.__sgRefreshVaultAutofill) window.__sgRefreshVaultAutofill(true);
          await refreshHeaderState(true);
          if (p.decision === "save") {
            showToast((p.result && p.result.updated)
              ? L("Password updated in encrypted Vault", "Mot de passe mis à jour dans le coffre chiffré")
              : L("Password saved to encrypted Vault", "Mot de passe enregistré dans le coffre chiffré"));
          } else if (p.decision === "never") showToast(L(`Never asking for ${p.domain}`, `Ne plus demander pour ${p.domain}`));
          break;
        case "update_now":
          triggerUpdate();
          break;
        case "update_later":
          break;
        case "update_ignore":
          if (p.version) {
            ignoredUpdateVersion = String(p.version);
            await apiPost("/api/profile/update_prefs", { ignored_update_version: ignoredUpdateVersion }).catch(() => {});
            showToast(L(`Ignored update ${ignoredUpdateVersion}`, `Mise à jour ${ignoredUpdateVersion} ignorée`));
          }
          break;
        case "vault_autofill_fill":
          if (p.entry_id) {
            sendNativeIpc({
              cmd: "vault_autofill_fill",
              tab_id: Number(p.tab_id || activeTabId || 0),
              entry_id: String(p.entry_id)
            });
          }
          break;
      }
    }
    window.__sgHandlePopoverAction = handlePopoverActionInMain;

    // ------------------------------------------------------------------------
    // 6. SETTINGS EXTENDED PANELS (DOWNLOADS, MULLVAD BYPASS, VAULT NEVER, KEYBINDS)
    // ------------------------------------------------------------------------
    let mullvadDaemonConnected = false;
    async function refreshMullvadCliSettingsStatus() {
      const det = await apiFetch("/api/mullvad/detect_local").then(r => r.json()).catch(() => null);
      if (!det || det.ok === false) return;
      mullvadDaemonConnected = !!det.daemon_connected;
      if (typeof det.detected === "boolean") mullvadPcDetected = det.detected;
      if (typeof det.path === "string") mullvadPcPath = det.path;
      const cliBtn = byId("btn-mv-cli-toggle");
      const cliTitle = byId("mv-cli-status-title");
      const cliDesc = byId("mv-cli-status-desc");
      const cliSel = byId("sel-mv-cli-location");
      if (cliBtn) {
        cliBtn.classList.toggle("on", mullvadDaemonConnected);
        cliBtn.textContent = mullvadDaemonConnected ? "ON" : "OFF";
        cliBtn.disabled = !mullvadPcDetected;
      }
      if (cliSel) {
        cliSel.disabled = !mullvadPcDetected;
        if (det.daemon_relay && /^[a-z]{2}-/i.test(det.daemon_relay)) {
          const cc = det.daemon_relay.slice(0, 2).toLowerCase();
          if ([...cliSel.options].some(o => o.value === cc)) {
            cliSel.value = cc;
            if (window.__sgRefreshSelect) window.__sgRefreshSelect(cliSel);
          }
        }
      }
      if (cliTitle) {
        cliTitle.textContent = !mullvadPcDetected
          ? L("Mullvad VPN (Not Installed)", "Mullvad VPN (Non installé)")
          : mullvadDaemonConnected
            ? L("Mullvad VPN — Connected", "Mullvad VPN — Connecté")
            : L("Mullvad VPN — Disconnected", "Mullvad VPN — Déconnecté");
      }
      if (cliDesc) {
        cliDesc.textContent = !mullvadPcDetected
          ? L("Install the official Mullvad VPN desktop app to toggle VPN directly from Singularity.", "Installe l'app officielle Mullvad VPN PC pour activer/désactiver le VPN depuis Singularity.")
          : mullvadDaemonConnected
            ? ([det.daemon_location, det.daemon_relay, det.daemon_ipv4].filter(Boolean).join(" · ") || L("WireGuard tunnel active", "Tunnel WireGuard actif"))
            : (det.daemon_raw || L("Click ON to connect Mullvad VPN from Singularity.", "Clique sur ON pour activer Mullvad VPN depuis Singularity."));
      }
      const rtDesc = byId("mv-bypass-runtime-desc");
      if (rtDesc && mullvadBypassDomains.length > 0) {
        rtDesc.textContent = det.direct_proxy_active && det.split_tunnel_registered
          ? L(`✓ Split-tunnel direct proxy active (127.0.0.1:${det.direct_proxy_port}) — excluded sites use your real ISP IP.`, `✓ Split-tunnel actif (port ${det.direct_proxy_port}) — les sites exclus utilisent ton IP directe.`)
          : L("Websites listed here bypass the Mullvad tunnel directly via split-tunnel (e.g. netflix.com, banking sites).", "Les sites listés ici contournent le tunnel Mullvad via split-tunnel (ex : netflix.com, banques).");
      }
    }

    function renderMullvadExtendedSettings() {
      const pcBtn = byId("btn-mv-link-pc");
      const pcTitle = byId("mv-pc-detect-title");
      const pcDesc = byId("mv-pc-detect-desc");
      if (pcBtn) {
        pcBtn.classList.toggle("on", !!mullvadLinked);
        pcBtn.textContent = mullvadLinked ? "ON" : "OFF";
      }
      if (pcTitle && mullvadPcDetected) {
        pcTitle.textContent = L("Local Mullvad VPN PC Client (Detected)", "Client Mullvad VPN PC local (Détecté)");
      }
      if (pcDesc && mullvadPcPath) {
        pcDesc.textContent = L(`Detected at ${mullvadPcPath} · SOCKS5h 10.64.0.1:1080`, `Détecté : ${mullvadPcPath} · SOCKS5h 10.64.0.1:1080`);
      }

      const obCard = byId("onboard-mullvad-pc-card");
      if (obCard) {
        obCard.style.display = mullvadPcDetected ? "flex" : "none";
        const obBtn = byId("btn-onboard-link-mullvad");
        if (obBtn) {
          obBtn.textContent = mullvadLinked ? L("✓ Linked to Mullvad PC", "✓ Lié à Mullvad PC") : L("Link Mullvad PC", "Lier Mullvad PC");
        }
      }

      const listEl = byId("mv-bypass-list");
      if (listEl) {
        listEl.replaceChildren();
        if (!mullvadBypassDomains.length) {
          listEl.appendChild(el("div", "sg-row-desc", L("No VPN bypass exceptions configured.", "Aucune exception VPN configurée.")));
        } else {
          mullvadBypassDomains.forEach(dom => {
            const chip = el("span", "sg-domain-chip", dom);
            const rm = el("button", "", "×");
            rm.type = "button";
            rm.addEventListener("click", async () => {
              const r = await apiPost("/api/mullvad/bypass", { action: "remove", domain: dom }).then(x => x.json()).catch(() => ({}));
              if (Array.isArray(r.domains)) mullvadBypassDomains = r.domains;
              renderMullvadExtendedSettings();
            });
            chip.appendChild(rm);
            listEl.appendChild(chip);
          });
        }
      }
      refreshMullvadCliSettingsStatus();
    }

    let shieldsListsLoading = false;
    function renderShieldsFilterLists(lists) {
      const box = byId("sh-filter-lists-container");
      if (!box) return;
      box.replaceChildren();
      const arr = Array.isArray(lists) ? lists : [];
      const sumEl = byId("sh-lists-summary");
      if (sumEl && arr.length) {
        const enabledCount = arr.filter(x => x && x.enabled).length;
        const totalRules = arr.reduce((acc, x) => acc + (Number(x && x.rule_count) || 0), 0);
        sumEl.textContent = L(
          `${enabledCount}/${arr.length} lists active · ${totalRules.toLocaleString()} rules loaded`,
          `${enabledCount}/${arr.length} listes actives · ${totalRules.toLocaleString()} règles chargées`
        );
      }
      if (!arr.length) {
        box.appendChild(el("div", "sg-row-desc", L("No filter lists configured.", "Aucune liste de filtres configurée.")));
        return;
      }
      arr.forEach((sub) => {
        const row = el("div", "token-row");
        row.style.cssText = "display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 10px;";
        const left = el("div", "");
        left.style.cssText = "display:flex;flex-direction:column;gap:2px;min-width:0;";
        left.appendChild(el("div", "sg-row-title", String(sub.name || sub.id || "")));
        const ruleCnt = Number(sub.rule_count || 0);
        const updTxt = sub.last_updated_unix
          ? new Date(Number(sub.last_updated_unix) * 1000).toLocaleDateString()
          : L("Built-in / Not fetched yet", "Intégrée / Non téléchargée");
        left.appendChild(el("div", "sg-row-desc", `${ruleCnt.toLocaleString()} ${L("rules", "règles")} · ${updTxt}`));
        const tog = el("button", "toggle-pill" + (sub.enabled ? " on" : ""), sub.enabled ? "ON" : "OFF");
        tog.type = "button";
        tog.addEventListener("click", async () => {
          const next = !tog.classList.contains("on");
          tog.disabled = true;
          const res = await apiPost("/api/shields/filter_lists/toggle", { id: sub.id, enabled: next })
            .then(x => x.json())
            .catch(() => ({ ok: false }));
          tog.disabled = false;
          if (res && res.ok !== false && Array.isArray(res.lists)) {
            renderShieldsFilterLists(res.lists);
          } else if (res && res.ok !== false) {
            tog.classList.toggle("on", next);
            tog.textContent = next ? "ON" : "OFF";
          } else if (typeof showToast === "function") {
            showToast((res && res.error) || L("Failed to update filter list", "Échec de mise à jour de la liste"));
          }
        });
        row.appendChild(left);
        row.appendChild(tog);
        box.appendChild(row);
      });
    }

    let shieldsListsPendingReload = false;
    async function loadShieldsFilterListsAndCustomRules() {
      if (IS_POPOVER_MODE) return;
      if (shieldsListsLoading) {
        shieldsListsPendingReload = true;
        return;
      }
      const box = byId("sh-filter-lists-container");
      const inp = byId("sh-custom-rules-input");
      if (!box && !inp) return;
      shieldsListsLoading = true;
      try {
        const [listsRes, rulesRes] = await Promise.all([
          apiFetch("/api/shields/filter_lists").then(x => x.json()).catch(() => null),
          apiFetch("/api/shields/custom_rules").then(x => x.json()).catch(() => null)
        ]);
        if (listsRes && Array.isArray(listsRes.lists)) {
          renderShieldsFilterLists(listsRes.lists);
        }
        if (rulesRes && inp && document.activeElement !== inp) {
          inp.value = String(rulesRes.rules_text || "");
          const stEl = byId("sh-custom-rules-status");
          if (stEl) {
            const cnt = Number(rulesRes.count || 0);
            stEl.textContent = L(`${cnt} active custom rule(s)`, `${cnt} règle(s) personnalisée(s) active(s)`);
          }
        }
      } finally {
        shieldsListsLoading = false;
        if (shieldsListsPendingReload) {
          shieldsListsPendingReload = false;
          loadShieldsFilterListsAndCustomRules();
        }
      }
    }

    let privacyCookiesLoading = false;
    let privacyCookiesCache = [];

    function renderPrivacyCookiesPanel(domains) {
      const box = byId("priv-cookies-domains-list");
      const badge = byId("priv-cookies-count-badge");
      const sumEl = byId("priv-cookies-summary");
      const searchEl = byId("priv-cookies-search");
      if (!box) return;
      const source = Array.isArray(domains) ? domains : privacyCookiesCache;
      const needle = String((searchEl && searchEl.value) || "").trim().toLowerCase();
      const filtered = source.filter((entry) => {
        if (!entry || !entry.domain) return false;
        if (!needle) return true;
        if (String(entry.domain).toLowerCase().includes(needle)) return true;
        const list = Array.isArray(entry.cookies) ? entry.cookies : [];
        return list.some((c) => c && String(c.name || "").toLowerCase().includes(needle));
      });
      const totalDomains = filtered.length;
      const totalCookies = filtered.reduce((acc, d) => acc + (Number(d.count) || (Array.isArray(d.cookies) ? d.cookies.length : 0)), 0);
      if (badge) {
        badge.textContent = L(
          `${totalCookies} cookie(s) · ${totalDomains} site(s)`,
          `${totalCookies} cookie(s) · ${totalDomains} site(s)`
        );
      }
      if (sumEl) {
        sumEl.textContent = L(
          `${totalDomains} site(s), ${totalCookies} stored cookie(s) (metadata only, values never exposed).`,
          `${totalDomains} site(s), ${totalCookies} cookie(s) stocké(s) (métadonnées seules, valeurs jamais exposées).`
        );
      }
      box.replaceChildren();
      if (!filtered.length) {
        box.appendChild(el("div", "sg-row-desc", needle
          ? L("No matching site cookies.", "Aucun cookie correspondant à ce filtre.")
          : L("No site cookies stored.", "Aucun cookie de site enregistré.")));
        return;
      }
      filtered.forEach((entry) => {
        const det = el("details", "sg-cookie-domain-details");
        det.dataset.cookieDomain = String(entry.domain);
        const sum = el("summary", "sg-cookie-domain-summary");
        const meta = el("div", "sg-cookie-domain-meta");
        meta.appendChild(el("span", "mono-val", String(entry.domain)));
        const cnt = Number(entry.count) || (Array.isArray(entry.cookies) ? entry.cookies.length : 0);
        meta.appendChild(el("span", "v3-kbd", String(cnt)));
        sum.appendChild(meta);

        const delDomBtn = el("button", "btn-subtle btn-danger sg-btn-sm", L("Delete site", "Supprimer le site"));
        delDomBtn.type = "button";
        delDomBtn.addEventListener("click", async (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          delDomBtn.disabled = true;
          const r = await apiPost("/api/privacy/cookies/delete_domain", { domain: entry.domain })
            .then(x => x.json())
            .catch(() => ({ ok: false }));
          delDomBtn.disabled = false;
          if (r && r.ok !== false) {
            privacyCookiesCache = privacyCookiesCache.filter((d) => d && d.domain !== entry.domain);
            renderPrivacyCookiesPanel(privacyCookiesCache);
            showToast(L(`Deleted cookies for ${entry.domain}`, `Cookies supprimés pour ${entry.domain}`));
          } else {
            showToast((r && r.error) || L("Failed to delete site cookies", "Échec de suppression des cookies"));
          }
        });
        sum.appendChild(delDomBtn);
        det.appendChild(sum);

        const wrap = el("div", "sg-cookie-items-wrap");
        const cookies = Array.isArray(entry.cookies) ? entry.cookies : [];
        cookies.forEach((ck) => {
          if (!ck || !ck.name) return;
          const row = el("div", "sg-cookie-item-row");
          const info = el("div", "sg-cookie-item-info");
          const ckPath = String(ck.path || "/");
          info.appendChild(el("div", "sg-cookie-item-name", `${ck.name} (${ckPath})`));
          const flags = [];
          if (ck.secure) flags.push("Secure");
          if (ck.http_only) flags.push("HttpOnly");
          if (ck.same_site) flags.push(`SameSite=${ck.same_site}`);
          if (ck.expires_unix) {
            flags.push(new Date(Number(ck.expires_unix) * 1000).toLocaleDateString());
          } else {
            flags.push(L("Session", "Session"));
          }
          info.appendChild(el("div", "sg-cookie-item-flags", flags.join(" · ")));
          row.appendChild(info);

          const delOneBtn = el("button", "btn-subtle btn-danger sg-btn-sm", "×");
          delOneBtn.type = "button";
          delOneBtn.title = L("Delete cookie", "Supprimer ce cookie");
          delOneBtn.addEventListener("click", async (ev) => {
            ev.preventDefault();
            ev.stopPropagation();
            delOneBtn.disabled = true;
            const ckDomain = String(ck.domain || entry.domain);
            const r = await apiPost("/api/privacy/cookies/delete_one", {
              domain: ckDomain,
              name: String(ck.name),
              path: ckPath
            }).then(x => x.json()).catch(() => ({ ok: false }));
            delOneBtn.disabled = false;
            if (r && r.ok !== false) {
              const liveList = Array.isArray(entry.cookies) ? entry.cookies : [];
              entry.cookies = liveList.filter((item) => !(item.name === ck.name && String(item.path || "/") === ckPath && String(item.domain || entry.domain) === ckDomain));
              entry.count = entry.cookies.length;
              if (entry.count === 0) {
                privacyCookiesCache = privacyCookiesCache.filter((d) => d && d.domain !== entry.domain);
              }
              renderPrivacyCookiesPanel(privacyCookiesCache);
              showToast(L(`Deleted cookie ${ck.name}`, `Cookie ${ck.name} supprimé`));
            } else {
              showToast((r && r.error) || L("Failed to delete cookie", "Échec de suppression du cookie"));
            }
          });
          row.appendChild(delOneBtn);
          wrap.appendChild(row);
        });
        det.appendChild(wrap);
        box.appendChild(det);
      });
    }

    let privacyCookiesPendingReload = false;
    async function loadPrivacyCookiesPanel() {
      if (IS_POPOVER_MODE) return;
      if (privacyCookiesLoading) {
        privacyCookiesPendingReload = true;
        return;
      }
      const box = byId("priv-cookies-domains-list");
      if (!box) return;
      privacyCookiesLoading = true;
      try {
        const res = await apiFetch("/api/privacy/cookies").then(x => x.json()).catch(() => null);
        if (res && Array.isArray(res.domains)) {
          privacyCookiesCache = res.domains;
          renderPrivacyCookiesPanel(privacyCookiesCache);
        }
      } finally {
        privacyCookiesLoading = false;
        if (privacyCookiesPendingReload) {
          privacyCookiesPendingReload = false;
          loadPrivacyCookiesPanel();
        }
      }
    }
    window.__sgLoadPrivacyCookies = loadPrivacyCookiesPanel;
    let sitePermissionsAllCache = { sites: [], default_policies: {} };
    let activeSitePermFilter = "all";
    let sitePermissionsLoading = false;
    let sitePermissionsPendingReload = false;

    function renderSitePermissionsSettings() {
      const box = byId("sh-perms-sites-list");
      if (!box) return;
      const filterBar = byId("sh-perms-filter-bar");
      if (filterBar) {
        filterBar.querySelectorAll("button[data-perm-filter]").forEach((btn) => {
          btn.classList.toggle("active", btn.dataset.permFilter === activeSitePermFilter);
        });
      }

      const sites = Array.isArray(sitePermissionsAllCache.sites) ? sitePermissionsAllCache.sites : [];
      const rows = [];
      sites.forEach((siteObj) => {
        const origin = String((siteObj && siteObj.origin) || "").trim();
        const grants = (siteObj && siteObj.grants && typeof siteObj.grants === "object") ? siteObj.grants : {};
        if (!origin) return;
        Object.keys(grants).forEach((kind) => {
          const entry = grants[kind];
          if (!entry || typeof entry.decision !== "string") return;
          const matchesFilter = activeSitePermFilter === "all"
            || kind === activeSitePermFilter
            || (activeSitePermFilter === "clipboard_read" && kind === "clipboard_write");
          if (!matchesFilter) return;
          rows.push({ origin, kind, decision: entry.decision });
        });
      });

      const sumEl = byId("sh-perms-summary");
      if (sumEl) {
        sumEl.textContent = sites.length
          ? L(
              `${sites.length} site(s) with custom permissions · ${rows.length} rule(s) shown`,
              `${sites.length} site(s) configuré(s) · ${rows.length} permission(s) affichée(s)`
            )
          : L(
              "Manage camera, microphone, notifications, location, clipboard and autoplay access per website.",
              "Gérez l'accès à la caméra, au micro, aux notifications, à la géolocalisation, au presse-papiers et à l'autoplay par site."
            );
      }

      box.replaceChildren();
      if (!rows.length) {
        box.appendChild(el("div", "sg-row-desc", L(
          "No custom site permissions for this filter.",
          "Aucune permission personnalisée pour ce filtre."
        )));
        return;
      }

      const decisions = [
        { id: "ask", label: L("Ask", "Demander") },
        { id: "allow", label: L("Allow", "Autoriser") },
        { id: "deny", label: L("Block", "Bloquer") }
      ];

      rows.forEach((item) => {
        const row = el("div", "token-row sg-site-perm-settings-row");
        row.dataset.origin = item.origin;
        row.dataset.permissionKind = item.kind;
        row.style.cssText = "display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 10px;flex-wrap:wrap;";

        const left = el("div", "");
        left.style.cssText = "display:flex;flex-direction:column;gap:2px;min-width:0;flex:1;";
        left.appendChild(el("div", "sg-row-title", item.origin));
        left.appendChild(el("div", "sg-row-desc", formatPermissionKindLabel(item.kind)));

        const right = el("div", "");
        right.style.cssText = "display:flex;align-items:center;gap:8px;flex-shrink:0;";
        const seg = el("div", "sg-pop-seg");
        let activeDec = item.decision;
        const segBtns = [];
        const paintSeg = () => {
          segBtns.forEach(({ id, btn }) => {
            btn.classList.toggle("active", id === activeDec);
            btn.setAttribute("aria-pressed", id === activeDec ? "true" : "false");
          });
        };
        decisions.forEach((dec) => {
          const b = el("button", "", dec.label);
          b.type = "button";
          b.dataset.decision = dec.id;
          b.addEventListener("click", async () => {
            const prevDec = activeDec;
            activeDec = dec.id;
            paintSeg();
            const res = await apiPost("/api/permissions/set", {
              origin: item.origin,
              kind: item.kind,
              decision: dec.id
            }).then((x) => x.json()).catch(() => ({ ok: false }));
            if (res && res.ok !== false) {
              const targetSite = sites.find((s) => s && s.origin === item.origin);
              if (targetSite && targetSite.grants && targetSite.grants[item.kind]) {
                targetSite.grants[item.kind].decision = dec.id;
              }
            } else {
              activeDec = prevDec;
              paintSeg();
              if (typeof showToast === "function") {
                showToast((res && res.error) || L("Failed to update permission", "Échec de mise à jour de la permission"));
              }
            }
          });
          segBtns.push({ id: dec.id, btn: b });
          seg.appendChild(b);
        });
        paintSeg();

        const rmBtn = el("button", "btn-subtle sg-btn-sm", "×");
        rmBtn.type = "button";
        rmBtn.title = L("Reset site permissions", "Réinitialiser ce site");
        rmBtn.addEventListener("click", async () => {
          await apiPost("/api/permissions/reset_site", { origin: item.origin }).catch(() => {});
          await loadSitePermissionsSettings();
        });

        right.appendChild(seg);
        right.appendChild(rmBtn);
        row.appendChild(left);
        row.appendChild(right);
        box.appendChild(row);
      });
    }

    async function loadSitePermissionsSettings() {
      if (IS_POPOVER_MODE) return;
      if (sitePermissionsLoading) {
        sitePermissionsPendingReload = true;
        return;
      }
      const box = byId("sh-perms-sites-list");
      if (!box) return;
      sitePermissionsLoading = true;
      try {
        const res = await apiFetch("/api/permissions/all").then((x) => x.json()).catch(() => null);
        if (res && typeof res === "object") {
          sitePermissionsAllCache = {
            sites: Array.isArray(res.sites) ? res.sites : [],
            default_policies: (res.default_policies && typeof res.default_policies === "object")
              ? res.default_policies
              : {}
          };
          renderSitePermissionsSettings();
        }
      } finally {
        sitePermissionsLoading = false;
        if (sitePermissionsPendingReload) {
          sitePermissionsPendingReload = false;
          loadSitePermissionsSettings();
        }
      }
    }
    window.__sgLoadSitePermissionsSettings = loadSitePermissionsSettings;
    window.__sgRenderSitePermissionsSettings = renderSitePermissionsSettings;

    function renderVaultNeverSaveSettings() {
      const box = byId("vault-never-save-list");
      if (!box) return;
      box.replaceChildren();
      if (!passwordNeverSaveDomains.length) {
        box.appendChild(el("div", "sg-row-desc", L("No excluded sites.", "Aucun site exclu.")));
        return;
      }
      passwordNeverSaveDomains.forEach(dom => {
        const row = el("div", "token-row");
        row.style.cssText = "display:flex;align-items:center;justify-content:space-between;padding:7px 10px;";
        row.appendChild(el("span", "mono-val", dom));
        const btn = el("button", "btn-subtle sg-btn-sm", L("Re-enable", "Réactiver"));
        btn.type = "button";
        btn.addEventListener("click", async () => {
          const r = await apiPost("/api/vault/never_save_remove", { domain: dom }).then(x => x.json()).catch(() => ({}));
          if (Array.isArray(r.password_never_save_domains)) passwordNeverSaveDomains = r.password_never_save_domains;
          renderVaultNeverSaveSettings();
          showToast(L(`Password prompts re-enabled for ${dom}`, `Propositions réactivées pour ${dom}`));
        });
        row.appendChild(btn);
        box.appendChild(row);
      });
    }

    function renderPrismDownloadStatus() {
      const toggleBtn = byId("btn-dl-prism-toggle");
      if (toggleBtn) {
        toggleBtn.classList.toggle("on", !!prismDownloadManagerEnabled);
        toggleBtn.textContent = prismDownloadManagerEnabled ? "ON" : "OFF";
      }
      const statusEl = byId("gen-prism-status-val");
      const installBtn = byId("btn-dl-prism-install");
      const openBtn = byId("btn-dl-prism-open");
      const st = prismStatusCache;
      if (!statusEl) return;
      if (!st) {
        statusEl.textContent = L("Checking Prism status...", "Vérification de l'état de Prism...");
        return;
      }
      if (st.installing) {
        const pct = Math.max(0, Math.min(100, Number(st.progress_pct || 0)));
        const stageLabels = {
          checking: L("Checking GitHub release...", "Vérification de la release GitHub..."),
          downloading: L("Downloading Prism from GitHub...", "Téléchargement de Prism depuis GitHub..."),
          verifying: L("Verifying SHA-256 signature...", "Vérification SHA-256..."),
          extracting: L("Installing portable package...", "Installation du paquet portable..."),
        };
        statusEl.textContent = `${stageLabels[st.stage] || L("Installing Prism...", "Installation de Prism...")} (${pct}%)`;
        if (installBtn) installBtn.disabled = true;
        if (openBtn) openBtn.disabled = !st.installed;
      } else if (st.installed) {
        const ver = st.installed_version ? `v${st.installed_version}` : "";
        const src = st.source === "system" ? L("System", "Système") : L("Native", "Natif");
        const stateStr = st.running ? L("Connected", "Connecté") : L("Ready", "Prêt");
        statusEl.textContent = `Prism ${ver} (${src}) — ${stateStr}`.replace(/\s+/g, " ").trim();
        if (installBtn) {
          installBtn.disabled = false;
          installBtn.textContent = L("Check update", "Mettre à jour");
        }
        if (openBtn) openBtn.disabled = false;
      } else if (st.last_error) {
        statusEl.textContent = L(`Install error: ${st.last_error}`, `Erreur d'installation : ${st.last_error}`);
        if (installBtn) {
          installBtn.disabled = false;
          installBtn.textContent = L("Retry install", "Réessayer");
        }
        if (openBtn) openBtn.disabled = true;
      } else {
        statusEl.textContent = st.platform_supported
          ? L("Not installed yet — click Install to download from GitHub.", "Pas encore installé — cliquez sur Installer depuis GitHub.")
          : L("Native Prism portable installer is Windows x64 only.", "L'installeur portable natif Prism est réservé à Windows x64.");
        if (installBtn) {
          installBtn.disabled = !st.platform_supported;
          installBtn.textContent = L("Install from GitHub", "Installer depuis GitHub");
        }
        if (openBtn) openBtn.disabled = true;
      }
    }

    async function refreshPrismDownloadStatus() {
      const st = await apiFetch("/api/downloads/prism/status").then(x => x.json()).catch(() => null);
      if (st && typeof st === "object") {
        prismStatusCache = st;
        if (typeof st.enabled === "boolean") prismDownloadManagerEnabled = st.enabled;
        renderPrismDownloadStatus();
        if (st.installing && !prismPollTimer) {
          prismPollTimer = setTimeout(() => {
            prismPollTimer = 0;
            refreshPrismDownloadStatus();
          }, 900);
        }
      }
    }

    function renderDownloadsSettings() {
      const dirEl = byId("gen-download-dir-val");
      if (dirEl && effectiveDownloadDir) dirEl.textContent = effectiveDownloadDir;
      const askBtn = byId("btn-dl-ask-save");
      if (askBtn) {
        askBtn.classList.toggle("on", !!askWhereToSave);
        askBtn.textContent = askWhereToSave ? "ON" : "OFF";
      }
      const extInp = byId("gen-dl-auto-open-input");
      if (extInp && document.activeElement !== extInp) {
        extInp.value = (autoOpenSafeExtensions || []).join(", ");
      }
      renderPrismDownloadStatus();
      refreshPrismDownloadStatus();
    }

    // --- INTERACTIVE KEYBINDS EDITOR + LIVE DYNAMIC DISPATCH ---
    function normalizeEventToCombo(e) {
      const key = String(e.key || "");
      if (["Control", "Shift", "Alt", "Meta"].includes(key)) return "";
      const parts = [];
      if (e.ctrlKey || e.metaKey) parts.push("Ctrl");
      if (e.altKey) parts.push("Alt");
      if (e.shiftKey) parts.push("Shift");
      let k = key.length === 1 ? key.toUpperCase() : key;
      if (k === " ") k = "Space";
      else if (k === "Esc") k = "Escape";
      else if (k === "Left") k = "ArrowLeft";
      else if (k === "Right") k = "ArrowRight";
      else if (k === "Up") k = "ArrowUp";
      else if (k === "Down") k = "ArrowDown";
      parts.push(k);
      return parts.join("+");
    }

    function normalizeComboString(raw) {
      const trimmed = String(raw || "").trim();
      if (!trimmed || /[^+],/.test(trimmed)) return "";
      let trailingPlus = false;
      let body = trimmed;
      if (body === "+") {
        body = "";
        trailingPlus = true;
      } else if (body.endsWith("++")) {
        body = body.slice(0, -2);
        trailingPlus = true;
      }
      let ctrl = false;
      let alt = false;
      let shift = false;
      let primary = trailingPlus ? "+" : "";
      for (const seg of body.split("+")) {
        const s = seg.trim();
        if (!s) continue;
        const low = s.toLowerCase();
        if (low === "ctrl" || low === "control" || low === "meta" || low === "cmd" || low === "command" || low === "super" || low === "win") {
          ctrl = true;
        } else if (low === "alt" || low === "option") {
          alt = true;
        } else if (low === "shift") {
          shift = true;
        } else if (low === "left" || low === "arrowleft") {
          primary = "ArrowLeft";
        } else if (low === "right" || low === "arrowright") {
          primary = "ArrowRight";
        } else if (low === "up" || low === "arrowup") {
          primary = "ArrowUp";
        } else if (low === "down" || low === "arrowdown") {
          primary = "ArrowDown";
        } else if (low === "esc" || low === "escape") {
          primary = "Escape";
        } else if (low === "del" || low === "delete") {
          primary = "Delete";
        } else if (low === "pgup" || low === "pageup") {
          primary = "PageUp";
        } else if (low === "pgdn" || low === "pagedown") {
          primary = "PageDown";
        } else if (low === "space" || low === "spacebar" || s === " ") {
          primary = "Space";
        } else if (low === "plus") {
          primary = "+";
        } else if (low === "minus") {
          primary = "-";
        } else if (low === "comma") {
          primary = ",";
        } else if (s.length === 1) {
          primary = s.toUpperCase();
        } else {
          primary = s;
        }
      }
      if (!primary) return "";
      const parts = [];
      if (ctrl) parts.push("Ctrl");
      if (alt) parts.push("Alt");
      if (shift) parts.push("Shift");
      parts.push(primary);
      return parts.join("+").toLowerCase();
    }

    function rebuildUserKeybindMap(kb) {
      userKeybindMap.clear();
      const overriddenCombos = new Set();
      const bindings = (kb && kb.bindings) || {};
      const overrides = (kb && kb.user_overrides) || {};
      for (const [cmdId, combo] of Object.entries(bindings)) {
        if (Object.prototype.hasOwnProperty.call(overrides, cmdId)) continue;
        const norm = normalizeComboString(combo);
        if (norm) userKeybindMap.set(norm, cmdId);
      }
      for (const [cmdId, combo] of Object.entries(overrides)) {
        const norm = normalizeComboString(combo);
        if (norm) {
          userKeybindMap.set(norm, cmdId);
          overriddenCombos.add(norm);
        }
      }
      userKeybindMap._overriddenCombos = overriddenCombos;
    }
    window.__sgRebuildUserKeybindMap = rebuildUserKeybindMap;
    window.__sgHasUserKeybindOverride = function (e) {
      if (!userKeybindMap._overriddenCombos || userKeybindMap._overriddenCombos.size === 0) return false;
      const combo = normalizeEventToCombo(e).toLowerCase();
      return !!combo && userKeybindMap._overriddenCombos.has(combo);
    };

    function cancelActiveKeybindCapture(restoreLabel = true) {
      if (!activeKeybindCapture) return false;
      const cap = activeKeybindCapture;
      activeKeybindCapture = null;
      if (typeof cap.cleanup === "function") {
        cap.cleanup(restoreLabel);
      }
      return true;
    }
    window.__sgCancelKeybindCapture = cancelActiveKeybindCapture;

    const KEYBIND_SHORTCUT_MAP = {
      // Navigation
      "nav.back": "web_back",
      go_back: "web_back",
      web_back: "web_back",
      "nav.forward": "web_forward",
      go_forward: "web_forward",
      web_forward: "web_forward",
      "nav.reload": "reload_tab",
      reload: "reload_tab",
      reload_tab: "reload_tab",
      "nav.hard_reload": "hard_reload_tab",
      hard_reload: "hard_reload_tab",
      hard_reload_tab: "hard_reload_tab",
      "nav.focus_omnibox": "focus_omnibar",
      focus_omnibox: "focus_omnibar",
      focus_omnibar: "focus_omnibar",

      // Tabs
      "tab.new": "new_tab",
      "tabs.new": "new_tab",
      new_tab: "new_tab",
      "tab.close": "close_active_tab",
      "tabs.close": "close_active_tab",
      close_tab: "close_active_tab",
      close_active_tab: "close_active_tab",
      "tab.reopen_closed": "reopen_closed_tab",
      "tabs.reopen_closed": "reopen_closed_tab",
      reopen_tab: "reopen_closed_tab",
      reopen_closed_tab: "reopen_closed_tab",
      "tab.next": "next_tab",
      next_tab: "next_tab",
      "tab.prev": "prev_tab",
      "tab.mru_next": "prev_tab",
      prev_tab: "prev_tab",
      "tab.move_left": "move_tab_left",
      move_tab_left: "move_tab_left",
      "tab.move_right": "move_tab_right",
      move_tab_right: "move_tab_right",
      "tab.mute_toggle": "toggle_mute_tab",
      toggle_mute: "toggle_mute_tab",
      toggle_mute_tab: "toggle_mute_tab",
      "tab.search": "open_tab_search",
      "tabs.search": "open_tab_search",
      open_tab_search: "open_tab_search",

      // Split View, Sidebar & Bookmarks
      toggle_split_view: "toggle_split_view",
      "sidebar.toggle": "toggle_sidebar",
      "view.toggle_sidebar": "toggle_sidebar",
      toggle_sidebar: "toggle_sidebar",
      "sidebar.history": "open_history",
      open_history: "open_history",
      open_bookmarks: "open_bookmarks_manager",
      open_bookmarks_manager: "open_bookmarks_manager",
      "sidebar.downloads": "open_downloads",
      "downloads.open": "open_downloads",
      open_downloads: "open_downloads",
      toggle_bookmark: "toggle_bookmark",
      bookmark_all_tabs: "bookmark_all_tabs",

      // Page, DevTools, Window & Settings
      "page.find": "find_in_page",
      "page.find_in_page": "find_in_page",
      find_in_page: "find_in_page",
      find_next: "find_next",
      find_prev: "find_prev",
      "reader.toggle": "toggle_reader_mode",
      "view.reader_mode": "toggle_reader_mode",
      toggle_reader_mode: "toggle_reader_mode",
      "devtools.toggle": "devtools_toggle",
      toggle_devtools: "devtools_toggle",
      devtools_toggle: "devtools_toggle",
      "window.new": "new_window",
      new_window: "new_window",
      "window.new_private": "open_private_window",
      open_private_window: "open_private_window",
      new_private_window: "open_private_window",
      toggle_private: "toggle_private",
      "window.fullscreen": "toggle_fullscreen",
      "window.zen_mode": "toggle_fullscreen",
      toggle_fullscreen: "toggle_fullscreen",
      toggle_power_saver: "toggle_power_saver",
      "perf.power_saver": "toggle_power_saver",
      "ui.command_palette": "open_command_palette",
      open_palette: "open_command_palette",
      open_command_palette: "open_command_palette",
      "internal.settings": "open_settings",
      "app.settings": "open_settings",
      open_settings: "open_settings",
      "internal.process_manager": "open_task_manager",
      "app.task_manager": "open_task_manager",
      open_task_manager: "open_task_manager",
      open_audio_equalizer: "open_audio_equalizer"
    };

    const KEYBIND_PALETTE_ALIASES = {
      duplicate_tab: "tab.duplicate",
      pin_tab: "tab.pin_toggle",
      close_other_tabs: "tab.close_others",
      close_tabs_right: "tab.close_right",
      hibernate_tab: "tab.hibernate",
      toggle_vertical_tabs: "tab.toggle_vertical",
      zoom_in: "zoom.in",
      zoom_out: "zoom.out",
      zoom_reset: "zoom.reset",
      print_page: "page.print",
      export_pdf: "page.export_pdf",
      view_source: "page.view_source",
      save_page: "nav.save_page",
      copy_url: "nav.copy_url",
      stop_loading: "nav.stop",
      open_home: "nav.home",
      open_file: "nav.open_file",
      split_vertical: "split.vertical",
      split_horizontal: "split.horizontal",
      split_grid: "split.grid",
      split_swap: "split.swap",
      split_close: "split.close",
      clear_browsing_data: "shield.clear_browsing_data",
      cycle_theme: "theme.cycle",
      shortcuts_help: "ui.shortcuts_help"
    };

    const KNOWN_PALETTE_COMMAND_IDS = new Set([
      "nav.back", "nav.forward", "nav.reload", "nav.hard_reload", "nav.stop",
      "nav.home", "nav.focus_omnibox", "nav.copy_url", "nav.open_file", "nav.save_page",
      "tab.new", "tab.close", "tab.reopen_closed", "tab.duplicate", "tab.pin_toggle",
      "tab.mute_toggle", "tab.next", "tab.prev", "tab.mru_next", "tab.move_left",
      "tab.move_right", "tab.close_others", "tab.close_right", "tab.hibernate",
      "tab.group_new", "tab.group_toggle_collapse", "tab.search", "tab.jump_last",
      "tab.toggle_vertical",
      "split.vertical", "split.horizontal", "split.grid", "split.swap", "split.close",
      "workspace.picker", "workspace.next", "workspace.prev", "workspace.new", "workspace.move_tab",
      "sidebar.toggle", "sidebar.bookmarks", "sidebar.history", "sidebar.downloads",
      "sidebar.notes", "sidebar.reading_list", "sidebar.web_panel",
      "zoom.in", "zoom.out", "zoom.reset",
      "reader.toggle", "translate.page", "translate.selection", "tts.read_aloud", "tts.stop",
      "capture.visible", "capture.full_page", "capture.region", "capture.open_editor",
      "page.print", "page.export_pdf", "page.find_in_page",
      "devtools.toggle", "devtools.elements", "devtools.console", "devtools.network", "page.view_source",
      "profile.switch", "profile.new_guest",
      "window.new", "window.new_private", "window.fullscreen", "window.zen_mode", "window.pip",
      "vault.open", "vault.lock", "vault.autofill", "vault.generate_password",
      "shield.toggle_site", "shield.element_zapper", "shield.clear_browsing_data", "shield.toggle_dark_reader",
      "mullvad.toggle", "mullvad.quick_hop", "mullvad.toggle_killswitch",
      "sync.now", "sync.settings", "theme.cycle", "theme.open_customizer",
      "ui.command_palette", "ui.shortcuts_help",
      "internal.settings", "internal.flags", "internal.urls", "internal.extensions",
      "internal.userscripts", "internal.apps", "internal.process_manager", "internal.performance"
    ]);

    function hasOpenUiDismissibleOnEscape() {
      if (typeof anyModalOpen === "function" && anyModalOpen()) return true;
      if (activeOpenSelectMenu) return true;
      const ids = [
        "tab-context-menu",
        "group-editor-bar",
        "find-in-page-bar",
        "command-palette-modal",
        "tab-search-modal",
        "omnibox-dropdown",
        "ntp-omnibox-dropdown",
        "v3-popover-panel",
        "v3-internal-frame-modal",
        "clear-data-modal",
        "v3-sidebar",
        "image-viewer-stage"
      ];
      for (const elId of ids) {
        const node = byId(elId);
        if (node && node.classList && node.classList.contains("open")) return true;
      }
      const bmEdit = byId("bm-edit-panel");
      if (bmEdit && bmEdit.style && bmEdit.style.display && bmEdit.style.display !== "none") return true;
      const bmFolder = byId("bm-new-folder-bar");
      if (bmFolder && bmFolder.style && bmFolder.style.display && bmFolder.style.display !== "none") return true;
      const toastEl = byId("toast");
      if (toastEl && toastEl.classList && toastEl.classList.contains("show")) return true;
      return false;
    }

    function dispatchKeybindCommand(cmdId) {
      const id = String(cmdId || "").trim();
      if (!id) return false;
      if (id === "toggle_bookmarks_bar" || id === "ui.toggle_bookmarks_bar" || id === "sidebar.bookmarks_bar") {
        handlePopoverActionInMain("toggle_bookmarks_bar", {});
        return true;
      }
      if (id === "tab.jump_last" || id === "jump_last_tab") {
        handleBrowserShortcut("jump_tab", 9);
        return true;
      }
      if (Object.prototype.hasOwnProperty.call(KEYBIND_SHORTCUT_MAP, id)) {
        handleBrowserShortcut(KEYBIND_SHORTCUT_MAP[id], 0);
        return true;
      }
      const paletteId = Object.prototype.hasOwnProperty.call(KEYBIND_PALETTE_ALIASES, id)
        ? KEYBIND_PALETTE_ALIASES[id]
        : id;
      if (KNOWN_PALETTE_COMMAND_IDS.has(paletteId)) {
        if (window.__v3 && typeof window.__v3.executePaletteCommand === "function") {
          window.__v3.executePaletteCommand(paletteId);
          return true;
        }
      }
      return false;
    }
    window.__sgDispatchKeybindCommand = dispatchKeybindCommand;

    function renderKeybindsEditor(kb) {
      const box = byId("v3-keybinds-editor");
      if (!box || !kb) return;
      cancelActiveKeybindCapture(true);
      rebuildUserKeybindMap(kb);
      const q = String(byId("v3-kb-filter")?.value || "").trim().toLowerCase();
      const bindings = kb.bindings || {};
      const overrides = kb.user_overrides || {};
      const cmds = Array.isArray(kb.commands) ? kb.commands : Object.keys(bindings).map(id => ({ id, label_en: id, label_fr: id }));
      box.replaceChildren();

      cmds.forEach(c => {
        const id = typeof c === "string" ? c : c.id;
        const lbl = typeof c === "string"
          ? c
          : (currentLang === "fr"
            ? (c.title_fr || c.label_fr || c.title_en || c.label_en || id)
            : (c.title_en || c.label_en || id));
        const curShortcut = (overrides[id] !== undefined ? overrides[id] : bindings[id]) || "";
        if (q && !id.toLowerCase().includes(q) && !lbl.toLowerCase().includes(q) && !curShortcut.toLowerCase().includes(q)) return;

        const row = el("div", "sg-kb-row");
        const meta = el("div", "sg-kb-meta");
        meta.appendChild(el("span", "sg-kb-title", lbl));
        meta.appendChild(el("span", "sg-kb-id", id));

        const ctrl = el("div", "sg-kb-ctrl");
        const prevLabel = curShortcut || L("Unbound", "Non assigné");
        const kbBtn = el("button", "sg-kb-btn", prevLabel);
        kbBtn.type = "button";
        kbBtn.addEventListener("click", () => {
          const wasSameButton = !!(activeKeybindCapture && activeKeybindCapture.button === kbBtn);
          cancelActiveKeybindCapture(true);
          if (wasSameButton) return;
          kbBtn.classList.add("capturing");
          kbBtn.textContent = L("Press shortcut...", "Appuyez...");
          const onBlur = () => {
            cancelActiveKeybindCapture(true);
          };
          const onVisibilityChange = () => {
            if (typeof document !== "undefined" && document.hidden) {
              cancelActiveKeybindCapture(true);
            }
          };
          const onPointerDown = (ev) => {
            const target = ev && ev.target;
            if (target && (target === kbBtn || (typeof kbBtn.contains === "function" && kbBtn.contains(target)))) {
              return;
            }
            cancelActiveKeybindCapture(true);
          };
          const onKey = async (ev) => {
            ev.preventDefault();
            ev.stopImmediatePropagation();
            ev.stopPropagation();
            if (typeof ev.stopImmediatePropagation === "function") ev.stopImmediatePropagation();
            if (ev.key === "Escape") {
              cancelActiveKeybindCapture(true);
              return;
            }
            const combo = normalizeEventToCombo(ev);
            if (!combo) return;
            cancelActiveKeybindCapture(false);
            const res = await apiPost("/api/keybinds/set", { command_id: id, sequence: combo }).then(r => r.json()).catch(() => ({}));
            if (res && res.ok !== false) {
              kbBtn.textContent = combo;
              showToast(L(`Shortcut saved: ${combo}`, `Raccourci enregistré : ${combo}`));
              if (window.__v3 && window.__v3.loadSettingsPane) window.__v3.loadSettingsPane("internals");
            } else {
              kbBtn.textContent = prevLabel;
              showToast((res && res.error) || L("Could not save shortcut", "Impossible d'enregistrer ce raccourci"));
            }
          };
          const cleanup = (restoreLabel = true) => {
            kbBtn.classList.remove("capturing");
            if (restoreLabel) {
              kbBtn.textContent = prevLabel;
            }
            window.removeEventListener("keydown", onKey, true);
            window.removeEventListener("blur", onBlur);
            window.removeEventListener("pointerdown", onPointerDown, true);
            if (typeof document !== "undefined" && document.removeEventListener) {
              document.removeEventListener("visibilitychange", onVisibilityChange);
            }
            if (activeKeybindCapture && activeKeybindCapture.cleanup === cleanup) {
              activeKeybindCapture = null;
            }
          };
          activeKeybindCapture = { cleanup, button: kbBtn, commandId: id, prevLabel };
          window.addEventListener("keydown", onKey, true);
          window.addEventListener("blur", onBlur);
          window.addEventListener("pointerdown", onPointerDown, true);
          if (typeof document !== "undefined" && document.addEventListener) {
            document.addEventListener("visibilitychange", onVisibilityChange);
          }
        });
        ctrl.appendChild(kbBtn);

        if (overrides[id] !== undefined) {
          const rst = el("button", "sg-dl-act", "↺");
          rst.type = "button";
          rst.title = L("Reset shortcut", "Réinitialiser");
          rst.addEventListener("click", async () => {
            await apiPost("/api/keybinds/reset", { command_id: id }).catch(() => {});
            if (window.__v3 && window.__v3.loadSettingsPane) window.__v3.loadSettingsPane("internals");
          });
          ctrl.appendChild(rst);
        }
        row.appendChild(meta);
        row.appendChild(ctrl);
        box.appendChild(row);
      });
    }
    window.__sgRenderKeybindsEditor = renderKeybindsEditor;

    // ------------------------------------------------------------------------
    // 7. CUSTOM ANIMATED <select> UPGRADER (SINGLETON MENU, ZERO DOM LEAKS)
    // ------------------------------------------------------------------------
    let activeOpenSelectMenu = null;
    let sharedSelectMenu = null;
    function getSharedSelectMenu() {
      if (!sharedSelectMenu) {
        sharedSelectMenu = el("div", "sg-select-menu");
        sharedSelectMenu.setAttribute("role", "listbox");
      }
      return sharedSelectMenu;
    }
    function ensureSharedSelectMenuConnected() {
      const menu = getSharedSelectMenu();
      if (!menu.isConnected && document.body) {
        document.body.appendChild(menu);
      }
      return menu;
    }
    function closeAllCustomSelectMenus() {
      if (activeOpenSelectMenu) {
        activeOpenSelectMenu.menu.classList.remove("open");
        activeOpenSelectMenu.wrap.classList.remove("open");
        activeOpenSelectMenu = null;
        if (!IS_POPOVER_MODE && window.__v3 && typeof window.__v3.syncOverlayState === "function") {
          window.__v3.syncOverlayState(false);
        }
        return true;
      }
      return false;
    }
    window.__sgCloseCustomSelectMenus = closeAllCustomSelectMenus;

    function syncCustomSelectLabel(sel) {
      if (!sel || !sel.__sgSelectUi) return;
      const { triggerLabel } = sel.__sgSelectUi;
      const opt = sel.options[sel.selectedIndex];
      triggerLabel.textContent = opt ? opt.textContent : "";
    }

    function cleanupRemovedSelect(sel) {
      if (!sel || sel.isConnected) return;
      const menu = sel._sgSelectMenu || (sel.__sgSelectUi && sel.__sgSelectUi.menu);
      if (!menu) return;
      if (activeOpenSelectMenu && activeOpenSelectMenu.menu === menu) {
        if (!activeOpenSelectMenu.sel || activeOpenSelectMenu.sel === sel) {
          closeAllCustomSelectMenus();
        }
      }
      if (menu !== sharedSelectMenu) {
        menu.remove();
      }
    }

    function upgradeSingleSelect(sel) {
      if (!sel || sel.tagName !== "SELECT" || sel.dataset.sgUpgraded === "1") {
        syncCustomSelectLabel(sel);
        return;
      }
      if (!sel.parentNode) return;
      sel.dataset.sgUpgraded = "1";
      sel.classList.add("sg-select-native");
      sel.tabIndex = -1;

      const wrap = el("div", "sg-select");
      if (sel.classList.contains("split-tab-select")) {
        wrap.style.flex = "1";
        wrap.style.minWidth = "0";
        wrap.style.maxWidth = "320px";
        wrap.style.overflow = "hidden";
      }

      const trigger = el("button", "sg-select-trigger");
      trigger.type = "button";
      trigger.setAttribute("aria-haspopup", "listbox");
      const triggerLabel = el("span", "sg-pop-item-label", "");
      const caret = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      caret.setAttribute("class", "sg-select-caret");
      caret.setAttribute("viewBox", "0 0 24 24");
      caret.setAttribute("fill", "none");
      caret.setAttribute("stroke", "currentColor");
      caret.setAttribute("stroke-width", "2");
      caret.setAttribute("stroke-linecap", "round");
      caret.setAttribute("stroke-linejoin", "round");
      const poly = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
      poly.setAttribute("points", "6 9 12 15 18 9");
      caret.appendChild(poly);
      trigger.appendChild(triggerLabel);
      trigger.appendChild(caret);

      const menu = getSharedSelectMenu();

      sel.parentNode.insertBefore(wrap, sel);
      wrap.appendChild(sel);
      wrap.appendChild(trigger);

      sel._sgSelectMenu = menu;
      sel.__sgSelectUi = { wrap, trigger, triggerLabel, menu };
      syncCustomSelectLabel(sel);

      const openMenu = () => {
        if (activeOpenSelectMenu && activeOpenSelectMenu.sel === sel) {
          closeAllCustomSelectMenus();
          return;
        }
        closeAllCustomSelectMenus();
        const activeMenu = ensureSharedSelectMenuConnected();
        const frag = document.createDocumentFragment();
        Array.from(sel.options).forEach((opt, idx) => {
          const item = el("button", "sg-select-opt" + (opt.selected ? " selected" : ""), opt.textContent);
          item.type = "button";
          item.style.setProperty("--opt-idx", String(Math.min(idx, 12)));
          item.addEventListener("click", (ev) => {
            ev.stopPropagation();
            sel.value = opt.value;
            syncCustomSelectLabel(sel);
            closeAllCustomSelectMenus();
            sel.dispatchEvent(new Event("change", { bubbles: true }));
          });
          frag.appendChild(item);
        });
        activeMenu.replaceChildren(frag);
        const r = trigger.getBoundingClientRect();
        const menuW = Math.max(r.width, 150);
        const spaceBelow = window.innerHeight - r.bottom - 12;
        activeMenu.style.minWidth = menuW + "px";
        activeMenu.style.left = Math.max(8, Math.min(window.innerWidth - menuW - 8, r.left)) + "px";
        if (spaceBelow < 160 && r.top > 180) {
          activeMenu.style.top = "auto";
          activeMenu.style.bottom = (window.innerHeight - r.top + 4) + "px";
        } else {
          activeMenu.style.bottom = "auto";
          activeMenu.style.top = (r.bottom + 4) + "px";
        }
        wrap.classList.add("open");
        activeMenu.classList.add("open");
        activeOpenSelectMenu = { sel, wrap, menu: activeMenu, openedAt: Date.now(), openWidth: window.innerWidth };
        if (!IS_POPOVER_MODE && window.__v3 && typeof window.__v3.syncOverlayState === "function") {
          window.__v3.syncOverlayState(false);
        }
      };

      trigger.addEventListener("click", (e) => {
        e.stopPropagation();
        openMenu();
      });
      trigger.addEventListener("keydown", (e) => {
        if (e.key === "ArrowDown" || e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          openMenu();
        } else if (e.key === "Escape" && activeOpenSelectMenu) {
          e.preventDefault();
          if (typeof e.stopImmediatePropagation === "function") e.stopImmediatePropagation();
          e.stopPropagation();
          closeAllCustomSelectMenus();
          return;
        }
      });
      sel.addEventListener("change", () => syncCustomSelectLabel(sel));
    }

    function upgradeAllNativeSelects(container) {
      const scope = container || document;
      scope.querySelectorAll("select").forEach(upgradeSingleSelect);
    }
    window.__sgUpgradeSelects = upgradeAllNativeSelects;
    window.__sgRefreshSelect = syncCustomSelectLabel;

    document.addEventListener("click", () => closeAllCustomSelectMenus());
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && activeOpenSelectMenu) {
        e.preventDefault();
        if (typeof e.stopImmediatePropagation === "function") e.stopImmediatePropagation();
        e.stopPropagation();
        closeAllCustomSelectMenus();
        return;
      }
    }, true);
    window.addEventListener("resize", () => {
      if (
        activeOpenSelectMenu &&
        window.innerWidth === activeOpenSelectMenu.openWidth &&
        Date.now() - activeOpenSelectMenu.openedAt < 400
      ) {
        return;
      }
      closeAllCustomSelectMenus();
    }, { passive: true });

    // ------------------------------------------------------------------------
    // 8. STATE SYNC & STARTUP AUTO-UPDATE CHECK
    // ------------------------------------------------------------------------
    let dirtyExtDownloads = true;
    let dirtyExtMullvad = true;
    let dirtyExtVault = true;

    let defaultBrowserWiringDone = false;
    async function refreshDefaultBrowserUI() {
      const titleEl = byId("default-browser-status-title");
      const descEl = byId("default-browser-status-desc");
      const btn = byId("btn-set-default-browser");
      if (!titleEl || !btn) return;
      if (!defaultBrowserWiringDone) {
        defaultBrowserWiringDone = true;
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          try {
            const res = await apiPost("/api/default_browser/set", {}).then(x => x.json()).catch(() => ({ ok: false }));
            if (res && res.ok) {
              if (res.is_default) {
                showToast(L("Singularity is now your default browser!", "Singularity est maintenant votre navigateur par défaut !"));
              } else if (res.opened_settings) {
                showToast(L(
                  "Windows Default Apps opened — click \"Set default\" for Singularity Browser.",
                  "Paramètres Windows ouverts — cliquez sur « Définir par défaut » pour Singularity Browser."
                ), null, 6000);
              }
              applyDefaultBrowserStatus(res);
            } else {
              showToast(String((res && res.error) || L("Unable to open Default Apps settings.", "Impossible d'ouvrir les paramètres des applications par défaut.")));
            }
          } finally {
            btn.disabled = false;
          }
        });
        window.addEventListener("focus", () => {
          if (byId("settings-modal")?.classList.contains("open") && currentSettingsSection === "general") {
            refreshDefaultBrowserUI();
          }
        });
      }
      try {
        const st = await apiFetch("/api/default_browser/status").then(x => x.json());
        if (st && st.ok) applyDefaultBrowserStatus(st);
      } catch (_) {}
    }

    function applyDefaultBrowserStatus(st) {
      const titleEl = byId("default-browser-status-title");
      const descEl = byId("default-browser-status-desc");
      const btn = byId("btn-set-default-browser");
      if (!titleEl || !btn) return;
      if (st && st.is_default) {
        const full = st.all_defaults_set !== false;
        titleEl.textContent = full
          ? L("✓ Singularity is your complete default browser", "✓ Singularity est votre navigateur par défaut complet")
          : L("✓ Singularity is your default browser", "✓ Singularity est votre navigateur par défaut");
        titleEl.style.color = "var(--gold-bright)";
        if (descEl) {
          if (full) {
            descEl.textContent = L(
              "Web links (HTTP/HTTPS), HTML documents, and PDF files open automatically in Singularity.",
              "Les liens web (HTTP/HTTPS), documents HTML et fichiers PDF s'ouvrent automatiquement dans Singularity."
            );
          } else {
            const missing = [];
            if (st.html_default === false) missing.push(".html");
            if (st.pdf_default === false) missing.push(".pdf");
            descEl.textContent = missing.length
              ? L(
                  `Web links open in Singularity. Click "Manage in Windows" to also assign ${missing.join(" / ")}.`,
                  `Les liens web s'ouvrent dans Singularity. Cliquez sur « Gérer dans Windows » pour associer aussi ${missing.join(" / ")}.`
                )
              : L(
                  "Links from external apps (Discord, emails, documents) open automatically in Singularity.",
                  "Les liens depuis vos applications externes (Discord, e-mails, documents) s'ouvrent automatiquement dans Singularity."
                );
          }
        }
        btn.className = "btn-subtle";
        btn.textContent = L("Manage in Windows", "Gérer dans Windows");
      } else {
        titleEl.textContent = L("Singularity is not currently your default browser", "Singularity n'est pas encore votre navigateur par défaut");
        titleEl.style.color = "";
        if (descEl) {
          descEl.textContent = L(
            "Set Singularity as your default browser so web links, HTML pages, and PDFs open directly in Singularity.",
            "Définissez Singularity par défaut pour ouvrir directement les liens web, pages HTML et fichiers PDF dans Singularity."
          );
        }
        btn.className = "btn-gold";
        btn.textContent = L("Make default", "Définir par défaut");
      }
    }

    function flushExtendedSettingsIfDirty(sectionHint) {
      const flushMullvad = () => { if (dirtyExtMullvad) { renderMullvadExtendedSettings(); dirtyExtMullvad = false; } };
      const flushDownloads = () => { if (dirtyExtDownloads) { renderDownloadsSettings(); dirtyExtDownloads = false; } };
      const flushVault = () => { if (dirtyExtVault) { renderVaultNeverSaveSettings(); dirtyExtVault = false; } };
      const loadMullvadPanels = () => {
        loadShieldsFilterListsAndCustomRules();
        loadPrivacyCookiesPanel();
        loadSitePermissionsSettings();
      };
      if (sectionHint === "onboarding") { flushMullvad(); return; }
      if (!sectionHint || sectionHint === "general") { refreshDefaultBrowserUI(); flushDownloads(); }
      if (!sectionHint || sectionHint === "mullvad") { flushMullvad(); loadMullvadPanels(); }
      if (!sectionHint || sectionHint === "vault") flushVault();
    }
    window.__sgFlushExtendedSettings = flushExtendedSettingsIfDirty;

    window.__sgSyncExtendedState = (st) => {
      if (!st) return;
      if (typeof st.surface_mode === "string") applySurfaceMode(st.surface_mode);
      if (typeof st.power_saver_policy === "string" && st.power_saver_policy) {
        powerSaverPolicy = st.power_saver_policy;
      }
      if (typeof st.power_saver_mode === "boolean") {
        powerSaverMode = st.power_saver_mode;
        syncPowerSaverUI();
      } else if (typeof st.power_saver_policy === "string") {
        syncPowerSaverUI();
      }
      if (typeof st.mullvad_linked === "boolean") mullvadLinked = st.mullvad_linked;
      if (typeof st.mullvad_pc_detected === "boolean") mullvadPcDetected = st.mullvad_pc_detected;
      if (typeof st.mullvad_pc_path === "string") mullvadPcPath = st.mullvad_pc_path;
      if (Array.isArray(st.mullvad_bypass_domains)) mullvadBypassDomains = st.mullvad_bypass_domains;
      if (Array.isArray(st.adblock_disabled_domains)) adblockDisabledDomains = st.adblock_disabled_domains;
      if (Array.isArray(st.password_never_save_domains)) passwordNeverSaveDomains = st.password_never_save_domains;
      if (typeof st.ignored_update_version === "string") ignoredUpdateVersion = st.ignored_update_version;
      if (typeof st.ask_where_to_save === "boolean") askWhereToSave = st.ask_where_to_save;
      if (typeof st.prism_download_manager_enabled === "boolean") prismDownloadManagerEnabled = st.prism_download_manager_enabled;
      if (Array.isArray(st.auto_open_safe_extensions)) autoOpenSafeExtensions = st.auto_open_safe_extensions;
      if (typeof st.effective_download_dir === "string" && st.effective_download_dir) effectiveDownloadDir = st.effective_download_dir;
      else if (typeof st.download_dir === "string" && st.download_dir) effectiveDownloadDir = st.download_dir;
      if (typeof st.private_browsing === "boolean") applyPrivateWindowChrome(st.private_browsing);

      dirtyExtDownloads = true;
      dirtyExtMullvad = true;
      dirtyExtVault = true;

      if (!IS_POPOVER_MODE) {
        const settingsOpen = !!byId("settings-modal")?.classList.contains("open");
        const tutoOpen = !!byId("onboarding-overlay")?.classList.contains("open");
        if (settingsOpen) flushExtendedSettingsIfDirty(currentSettingsSection);
        else if (tutoOpen) flushExtendedSettingsIfDirty("onboarding");
        syncOmnibarRightIndicators();
      }
    };

    let startupUpdateChecked = false;
    window.__sgScheduleStartupUpdateCheck = () => {
      if (startupUpdateChecked || IS_POPOVER_MODE) return;
      startupUpdateChecked = true;
      setTimeout(async () => {
        if (anyModalOpen()) return;
        const d = await apiJsonGet("/api/updater/check", null);
        if (!d || !d.update_available) return;
        const tag = String(d.latest_tag || d.latest_version || "");
        if (tag && ignoredUpdateVersion && (tag === ignoredUpdateVersion || d.latest_version === ignoredUpdateVersion)) return;
        openFloatingPopover(null, "update_prompt", 360, 126, {
          current_version: d.current_version || "",
          latest_version: d.latest_version || tag,
          latest_tag: tag
        }, {
          anchorCorner: "bottom_right",
          anchorX: Math.max(12, window.innerWidth - 376),
          anchorY: Math.max(88, window.innerHeight - 142),
          autoDismiss: false,
          forceReopen: true
        });
      }, 2500);
    };

    // ------------------------------------------------------------------------
    // 9. WIRE ALL NEW TOOLBAR, OMNIBAR & SETTINGS BUTTONS
    // ------------------------------------------------------------------------
    if (!IS_POPOVER_MODE) {
      byId("btn-site-info")?.addEventListener("click", (e) => {
        const tab = getActiveTab();
        const urlStr = tab && tab.url ? String(tab.url) : "";
        const host = activeTabHost();
        const secInfo = resolveEffectiveSecurityInfo(tab);
        const origin = secInfo.origin || extractUrlOriginClient(urlStr);
        const estHeight = origin ? 492 : 244;
        openFloatingPopover(e.currentTarget, "site_info", 364, estHeight, {
          tab_id: tab ? tab.id : 0,
          url: urlStr,
          origin,
          host,
          security_info: secInfo
        }, { alignLeft: true });
      });
      updateSiteSecurityIndicator();

      byId("btn-addr-adblock")?.addEventListener("click", (e) => {
        const tab = getActiveTab();
        const host = activeTabHost();
        const st = tab ? adblockStatsByTab.get(tab.id) : null;
        openFloatingPopover(e.currentTarget, "adblock", 356, 440, {
          domain: host,
          tab_id: tab ? tab.id : 0,
          enabled: host ? !isDomainInList(host, adblockDisabledDomains) : true,
          count: st ? st.count : 0,
          recent: st ? st.recent : []
        }, { alignCenter: true });
      });

      byId("btn-addr-vault-key")?.addEventListener("click", (e) => {
        const tab = getActiveTab();
        const prompt = tab ? passwordPromptByTab.get(tab.id) : null;
        if (prompt) {
          openFloatingPopover(e.currentTarget, "password_save", 352, prompt.suggest_never ? 316 : 264, prompt, { autoDismiss: false, alignCenter: true });
        } else if (tab && tab.url && !isInternalUiUrl(tab.url)) {
          const afState = autofillMatchesByTab.get(tab.id);
          openFloatingPopover(e.currentTarget, "vault_autofill", 340, 290, {
            tab_id: tab.id,
            url: tab.url,
            domain: activeTabHost(),
            safe: afState ? afState.safe : isSafeClientAutofillUrl(tab.url),
            locked: afState ? !!afState.locked : lastKnownVaultLocked,
            matches: (afState && afState.url === tab.url && Array.isArray(afState.matches)) ? afState.matches : []
          }, { alignCenter: true });
        } else {
          openSheet("vault");
        }
      });

      byId("btn-addr-zoom")?.addEventListener("click", (e) => {
        const activeTab = getActiveTab();
        const activeZoomPct = (activeTab && typeof activeTab.zoomPct === "number") ? activeTab.zoomPct : currentZoomPct;
        currentZoomPct = activeZoomPct;
        const zoomPayload = {
          zoom_pct: activeZoomPct,
          zoomPct: activeZoomPct,
          host: activeTabHost()
        };
        window.__sgLastZoomPopPayload = zoomPayload;
        openFloatingPopover(e.currentTarget, "zoom_control", 248, 156, zoomPayload, { alignCenter: true });
      });

      byId("btn-v3-extensions-menu")?.addEventListener("click", (e) => {
        openFloatingPopover(e.currentTarget, "extensions", 350, 440, {
          installed: Array.isArray(installedExtensions) ? installedExtensions.slice() : []
        });
      });

      byId("btn-v3-power-saver")?.addEventListener("click", togglePowerSaverMode);
      byId("btn-perf-power-saver")?.addEventListener("click", togglePowerSaverMode);
      byId("sel-perf-power-policy")?.addEventListener("change", (e) => {
        applyPowerSaverPolicy(e.target.value);
      });

      byId("btn-v3-vpn-shield")?.addEventListener("click", (e) => {
        openFloatingPopover(e.currentTarget, "mullvad", 360, 470, { domain: activeTabHost() });
      });

      byId("btn-main-menu")?.addEventListener("click", (e) => {
        const flatBms = [];
        const walkBm = (nodes) => {
          if (!Array.isArray(nodes) || flatBms.length >= 24) return;
          for (const n of nodes) {
            if (!n || flatBms.length >= 24) break;
            if (n.kind === "folder" && Array.isArray(n.children)) walkBm(n.children);
            else if (n.url) flatBms.push({ title: n.title || n.url, url: n.url });
          }
        };
        walkBm(bookmarksBarTree);
        if (!flatBms.length && Array.isArray(currentBookmarks)) {
          currentBookmarks.slice(0, 24).forEach((b) => {
            if (b && b.url) flatBms.push({ title: b.title || b.url, url: b.url });
          });
        }
        const bmBarEl = byId("ntp-bookmarks-bar");
        const bmMode = visualRegistryState["bookmarks.bar.visibility_mode"];
        const bmBarVisible = bmMode
          ? bmMode !== "never"
          : (bmBarEl ? bmBarEl.style.display !== "none" : true);
        const activeTab = getActiveTab();
        const activeZoomPct = (activeTab && typeof activeTab.zoomPct === "number") ? activeTab.zoomPct : currentZoomPct;
        currentZoomPct = activeZoomPct;
        sidebarMode = readSidebarModeValue();
        const menuPayload = {
          zoom_pct: activeZoomPct,
          zoomPct: activeZoomPct,
          sidebar_mode: sidebarMode,
          sidebarMode: sidebarMode,
          recent_closed: closedTabsStack.slice(-8).reverse(),
          bookmarks: flatBms,
          bookmarks_bar_visible: bmBarVisible
        };
        lastMainMenuPopoverPayload = menuPayload;
        openFloatingPopover(e.currentTarget, "main_menu", 368, 744, menuPayload);
      });

      byId("btn-ntp-bm-overflow")?.addEventListener("click", (e) => {
        openFloatingPopover(e.currentTarget, "bookmark_overflow", 290, Math.min(400, Math.max(140, 62 + bookmarksBarOverflowItems.length * 34)), {
          items: bookmarksBarOverflowItems
        });
      });

      byId("btn-chrome-bm-overflow")?.addEventListener("click", (e) => {
        openFloatingPopover(e.currentTarget, "bookmark_overflow", 290, Math.min(400, Math.max(140, 62 + chromeBookmarksBarOverflowItems.length * 34)), {
          items: chromeBookmarksBarOverflowItems
        });
      });

      // Downloads Settings controls
      byId("btn-dl-prism-toggle")?.addEventListener("click", async () => {
        prismDownloadManagerEnabled = !prismDownloadManagerEnabled;
        renderPrismDownloadStatus();
        const r = await apiPostJson("/api/downloads/prism/toggle", { enabled: prismDownloadManagerEnabled }, null);
        if (r && r.status) {
          prismStatusCache = r.status;
          renderPrismDownloadStatus();
          if (r.status.installing) refreshPrismDownloadStatus();
        }
        showToast(prismDownloadManagerEnabled
          ? L("Prism Download Manager enabled", "Prism Download Manager activé")
          : L("Prism Download Manager disabled (browser downloads active)", "Prism Download Manager désactivé (téléchargements navigateur actifs)"));
      });
      byId("btn-dl-prism-install")?.addEventListener("click", async () => {
        const force = !!(prismStatusCache && prismStatusCache.installed);
        const r = await apiPostJson("/api/downloads/prism/install", { force }, null);
        if (r && r.status) {
          prismStatusCache = r.status;
          renderPrismDownloadStatus();
        }
        showToast(L("Downloading & verifying Prism from GitHub...", "Téléchargement et vérification de Prism depuis GitHub..."));
        refreshPrismDownloadStatus();
      });
      byId("btn-dl-prism-open")?.addEventListener("click", async () => {
        const r = await apiPostJson("/api/downloads/prism/open", {}, { ok: false });
        if (!r || r.ok === false) {
          showToast((r && r.error) || L("Prism is not installed yet.", "Prism n'est pas encore installé."));
        }
      });
      byId("btn-pick-download-dir")?.addEventListener("click", () => {
        if (!sendNativeIpc({ cmd: "pick_download_dir" })) {
          showToast(L("Folder picker requires desktop mode", "Le sélecteur de dossier nécessite le mode bureau"));
        }
      });
      byId("btn-open-downloads-page")?.addEventListener("click", () => {
        if (window.__v3 && window.__v3.openInternalPage) window.__v3.openInternalPage("downloads");
      });
      byId("btn-dl-ask-save")?.addEventListener("click", async () => {
        askWhereToSave = !askWhereToSave;
        renderDownloadsSettings();
        await apiPost("/api/profile/update_prefs", { ask_where_to_save: askWhereToSave }).catch(() => {});
      });
      byId("btn-dl-auto-open-save")?.addEventListener("click", async () => {
        const raw = byId("gen-dl-auto-open-input")?.value || "";
        const exts = raw.split(",").map(s => s.trim().replace(/^\./, "").toLowerCase()).filter(Boolean);
        const r = await apiPostJson("/api/profile/update_prefs", { auto_open_safe_extensions: exts }, {});
        autoOpenSafeExtensions = Array.isArray(r.auto_open_safe_extensions) ? r.auto_open_safe_extensions : exts;
        renderDownloadsSettings();
        showToast(L("Auto-open extensions updated", "Extensions à ouverture auto mises à jour"));
      });

      // Real Mullvad VPN Desktop CLI Connect / Disconnect & Location switch (#pane-mullvad)
      const toggleMullvadCliVpn = async () => {
        const btn = byId("btn-mv-cli-toggle");
        const loc = byId("sel-mv-cli-location")?.value || "auto";
        if (btn) { btn.disabled = true; btn.textContent = "…"; }
        try {
          const r = mullvadDaemonConnected
            ? await apiPostJson("/api/mullvad/cli_disconnect", {}, { ok: false })
            : await apiPostJson("/api/mullvad/cli_connect", { location: loc }, { ok: false });
          if (r && r.ok !== false) {
            mullvadDaemonConnected = !!r.daemon_connected;
            await refreshMullvadCliSettingsStatus();
            showToast(mullvadDaemonConnected
              ? L(`Mullvad VPN connected (${r.daemon_location || r.daemon_relay || "active"})`, `Mullvad VPN connecté (${r.daemon_location || r.daemon_relay || "actif"})`)
              : L("Mullvad VPN disconnected", "Mullvad VPN déconnecté"));
          } else {
            await refreshMullvadCliSettingsStatus();
            showToast((r && r.error) || L("Unable to toggle Mullvad VPN", "Impossible de basculer Mullvad VPN"));
          }
        } finally {
          if (btn) btn.disabled = !mullvadPcDetected;
        }
      };
      byId("btn-mv-cli-toggle")?.addEventListener("click", toggleMullvadCliVpn);
      byId("sel-mv-cli-location")?.addEventListener("change", async () => {
        if (!mullvadDaemonConnected) return;
        const loc = byId("sel-mv-cli-location")?.value || "auto";
        const r = await apiPostJson("/api/mullvad/cli_connect", { location: loc }, { ok: false });
        await refreshMullvadCliSettingsStatus();
        if (r && r.ok !== false) {
          showToast(L(`Switched Mullvad location (${r.daemon_location || loc.toUpperCase()})`, `Localisation Mullvad changée (${r.daemon_location || loc.toUpperCase()})`));
        } else {
          showToast((r && r.error) || L("Failed to switch Mullvad location", "Échec du changement de localisation Mullvad"));
        }
      });

      // Mullvad PC Link + Split-Tunnel Settings controls
      const toggleMullvadLink = async () => {
        const next = !mullvadLinked;
        const r = await apiPostJson("/api/mullvad/link_local", { linked: next }, {});
        if (r && r.ok !== false) {
          mullvadLinked = next;
          renderMullvadExtendedSettings();
          refreshHeaderState(true);
          showToast(next ? L("Linked to local Mullvad VPN PC", "Lié à Mullvad VPN PC") : L("Unlinked from Mullvad VPN PC", "Délié de Mullvad VPN PC"));
        }
      };
      byId("btn-mv-link-pc")?.addEventListener("click", toggleMullvadLink);
      byId("btn-onboard-link-mullvad")?.addEventListener("click", toggleMullvadLink);

      const addBypassFromSettings = async () => {
        const inp = byId("mv-bypass-input");
        const dom = (inp?.value || "").trim();
        if (!dom) return;
        const r = await apiPostJson("/api/mullvad/bypass", { action: "add", domain: dom }, {});
        if (r && r.ok !== false) {
          if (Array.isArray(r.domains)) mullvadBypassDomains = r.domains;
          if (inp) inp.value = "";
          renderMullvadExtendedSettings();
          showToast(L(`Excluded ${dom} from VPN`, `${dom} exclu du VPN`));
        } else {
          showToast((r && r.error) || L("Invalid domain for VPN bypass", "Domaine invalide pour l'exception VPN"));
        }
      };
      byId("btn-mv-bypass-add")?.addEventListener("click", addBypassFromSettings);
      byId("mv-bypass-input")?.addEventListener("keydown", (e) => { if (e.key === "Enter") addBypassFromSettings(); });

      // Shields Filter Lists & Custom Rules controls
      byId("btn-sh-update-lists")?.addEventListener("click", async () => {
        const btn = byId("btn-sh-update-lists");
        if (btn) { btn.disabled = true; btn.textContent = L("Updating…", "Mise à jour…"); }
        try {
          const r = await apiPost("/api/shields/filter_lists/update", {}).then(x => x.json()).catch(() => ({ ok: false }));
          if (r && Array.isArray(r.lists)) renderShieldsFilterLists(r.lists);
          const updCount = Array.isArray(r && r.updated) ? r.updated.length : 0;
          const errCount = Array.isArray(r && r.errors) ? r.errors.length : 0;
          showToast(updCount > 0
            ? L(`Updated ${updCount} filter list(s)`, `${updCount} liste(s) de filtres mise(s) à jour`)
            : (errCount > 0
              ? L(`Filter list update failed (${errCount} error(s))`, `Échec de mise à jour (${errCount} erreur(s))`)
              : L("No enabled filter lists to update", "Aucune liste active à mettre à jour")));
        } finally {
          if (btn) { btn.disabled = false; btn.textContent = L("Update lists", "Mettre à jour les listes"); }
        }
      });
      byId("btn-sh-save-custom-rules")?.addEventListener("click", async () => {
        const inp = byId("sh-custom-rules-input");
        const stEl = byId("sh-custom-rules-status");
        const rules = inp ? String(inp.value || "") : "";
        const r = await apiPost("/api/shields/custom_rules", { rules }).then(x => x.json()).catch(() => ({ ok: false }));
        if (r && r.ok !== false) {
          const cnt = Number(r.count || 0);
          if (stEl) stEl.textContent = L(`${cnt} active custom rule(s)`, `${cnt} règle(s) personnalisée(s) active(s)`);
          showToast(L(`Saved ${cnt} custom filter rule(s)`, `${cnt} règle(s) personnalisée(s) enregistrée(s)`));
        } else {
          showToast((r && r.error) || L("Failed to save custom rules", "Échec d'enregistrement des règles"));
        }
      });

      // Site Cookies Manager & Clear Browsing Data controls (#pane-mullvad)
      byId("priv-cookies-search")?.addEventListener("input", () => renderPrivacyCookiesPanel(privacyCookiesCache));
      byId("btn-priv-cookies-refresh")?.addEventListener("click", loadPrivacyCookiesPanel);
      byId("btn-priv-open-clear-data")?.addEventListener("click", openClearDataModal);

      // Site Permissions Settings controls (FEAT-13)
      byId("sh-perms-filter-bar")?.querySelectorAll("button[data-perm-filter]").forEach((btn) => {
        btn.addEventListener("click", () => {
          activeSitePermFilter = String(btn.dataset.permFilter || "all");
          renderSitePermissionsSettings();
        });
      });
      byId("btn-sh-perms-reset-all")?.addEventListener("click", async () => {
        const res = await apiPostJson("/api/permissions/reset_all", {}, { ok: false });
        if (res && res.ok !== false) {
          sitePermissionsAllCache.sites = [];
          renderSitePermissionsSettings();
          showToast(L("All site permissions reset", "Toutes les permissions des sites ont été réinitialisées"));
        }
      });

      // Keybind filter & Reset All
      byId("v3-kb-filter")?.addEventListener("input", () => {
        if (window.__sgKeybindData) renderKeybindsEditor(window.__sgKeybindData);
      });
      byId("btn-v3-kb-reset-all")?.addEventListener("click", async () => {
        await apiPost("/api/keybinds/reset", { all: true }).catch(() => {});
        if (window.__v3 && window.__v3.loadSettingsPane) window.__v3.loadSettingsPane("internals");
        showToast(L("All shortcuts reset to defaults", "Tous les raccourcis ont été réinitialisés"));
      });

      // Load user keybinds at boot for live custom shortcut dispatch
      apiJsonGet("/api/keybinds/list", null).then(kb => {
        if (kb) {
          window.__sgKeybindData = kb;
          rebuildUserKeybindMap(kb);
        }
      }).catch(() => {});

      window.addEventListener("keydown", (e) => {
        if (e.defaultPrevented || activeKeybindCapture || (tutorialMandatoryLock && anyModalOpen())) return;
        const ae = document.activeElement;
        const tag = ae && ae.tagName ? ae.tagName.toUpperCase() : "";
        if (ae && (tag === "INPUT" || tag === "TEXTAREA" || ae.isContentEditable) && !e.ctrlKey && !e.altKey && !e.metaKey) return;
        const combo = normalizeEventToCombo(e).toLowerCase();
        if (!combo || !userKeybindMap.has(combo)) return;
        const cmdId = userKeybindMap.get(combo);
        if (combo === "escape" && cmdId === "nav.stop" && hasOpenUiDismissibleOnEscape()) return;
        if (dispatchKeybindCommand(cmdId)) {
          e.preventDefault();
          e.stopPropagation();
        }
      }, true);

      // Omnibar indicators are updated event-driven on tab activation, navigation, and telemetry IPC
      syncOmnibarRightIndicators();
    }

    // Upgrade existing native <select> elements in main window (popovers upgrade on render).
    // Singleton shared `.sg-select-menu` prevents DOM leaks; explicit upgradeAllNativeSelects()
    // calls handle dynamic <select> mounts without registering a global document.body MutationObserver.
    if (!IS_POPOVER_MODE) {
      upgradeAllNativeSelects(document);
    }
    const ENABLE_GLOBAL_SELECT_OBSERVER = false;
    if (ENABLE_GLOBAL_SELECT_OBSERVER && typeof MutationObserver === "function") {
      const selObs = new MutationObserver((muts) => {
        for (const m of muts) {
          if (m.type === "childList") {
            m.removedNodes.forEach(n => {
              if (n && n.nodeType === 1) {
                if (n.tagName === "SELECT") cleanupRemovedSelect(n);
                else if (n.querySelectorAll) n.querySelectorAll("select").forEach(cleanupRemovedSelect);
              }
            });
            m.addedNodes.forEach(n => {
              if (n && n.nodeType === 1) {
                if (n.tagName === "SELECT") upgradeSingleSelect(n);
                else if (n.querySelectorAll) n.querySelectorAll("select").forEach(upgradeSingleSelect);
              }
            });
          }
        }
      });
      selObs.observe(document.body, { childList: true, subtree: true });
    }
  })();

  sendNativeIpc({ cmd: "ui_ready" });
})();
