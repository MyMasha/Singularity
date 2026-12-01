//! Regression tests for FIX-20 (`BUG-Z10-01`..`BUG-Z10-08`) in `assets/ui/app.js`.
//!
//! Each test asserts invariants that would have FAILED before the corresponding fix
//! and PASS after the fix, plus syntax/DOM/behavioral verification when `node` is available.

use singularity_ui::SINGULARITY_UI_HTML;
use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

fn read_ui_asset(rel: &str) -> String {
    let full = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", full.display(), e))
        .replace("\r\n", "\n")
}

fn app_js() -> String {
    read_ui_asset("assets/ui/app.js")
}

/// Extract a contiguous slice of `src` starting at `start_marker` up to `end_marker` (exclusive).
fn slice_between<'a>(src: &'a str, start_marker: &str, end_marker: &str) -> &'a str {
    let start = src
        .find(start_marker)
        .unwrap_or_else(|| panic!("start marker not found: {start_marker}"));
    let rest = &src[start..];
    let end = rest
        .find(end_marker)
        .unwrap_or_else(|| panic!("end marker not found after `{start_marker}`: {end_marker}"));
    &rest[..end]
}

#[test]
fn test_app_js_syntax_css_braces_and_html_unique_ids() {
    // 1. CSS brace balance
    let css = read_ui_asset("assets/ui/styles.css");
    let open_braces = css.bytes().filter(|&b| b == b'{').count();
    let close_braces = css.bytes().filter(|&b| b == b'}').count();
    assert_eq!(
        open_braces, close_braces,
        "styles.css braces must be balanced"
    );

    // 2. HTML id="..." uniqueness in body.html
    let body = read_ui_asset("assets/ui/body.html");
    let mut seen = HashSet::new();
    let mut cursor = body.as_str();
    while let Some(pos) = cursor.find("id=\"") {
        let before = &cursor[..pos];
        let is_attr = before
            .bytes()
            .last()
            .map(|b| b.is_ascii_whitespace())
            .unwrap_or(true);
        let after = &cursor[pos + 4..];
        if let Some(end) = after.find('"') {
            if is_attr {
                let id = &after[..end];
                assert!(
                    seen.insert(id.to_string()),
                    "duplicate HTML id in body.html: {id}"
                );
            }
            cursor = &after[end + 1..];
        } else {
            break;
        }
    }
    assert!(
        !seen.is_empty(),
        "body.html should define non-empty set of element IDs"
    );

    // 3. Ensure the assembled 5-file UI bundle contains the patched app.js and valid HTML wrapper
    let assembled = [
        "assets/ui/head.html",
        "assets/ui/styles.css",
        "assets/ui/body.html",
        "assets/ui/app.js",
        "assets/ui/tail.html",
    ]
    .iter()
    .map(|rel| read_ui_asset(rel))
    .collect::<String>();
    assert!(assembled.starts_with("<!DOCTYPE html>"));
    assert!(assembled.contains("e.stopImmediatePropagation()"));
    assert!(SINGULARITY_UI_HTML.starts_with("<!DOCTYPE html>"));

    // 4. Validate JS syntax using `node --check` if node is available
    let js_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/ui/app.js");
    if let Ok(output) = Command::new("node").arg("--check").arg(&js_path).output() {
        assert!(
            output.status.success(),
            "node --check failed on app.js:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn test_bug_z10_01_omnibox_enter_stops_immediate_propagation_and_respects_default_prevented() {
    let js = app_js();

    // 1. onEnter must bail out if e.defaultPrevented is already set
    let on_enter_block = slice_between(&js, "const onEnter =", "document.querySelectorAll(\".rz");
    assert!(
        on_enter_block.contains("if (e.defaultPrevented) return;"),
        "onEnter must guard against already-handled events via e.defaultPrevented"
    );

    // 2. Capture-phase Enter handler on omnibox input must call stopImmediatePropagation()
    let enter_block = slice_between(
        &js,
        "if (e.key === \"Enter\") {\n          if (ddOpen && state.idx >= 0",
        "} else if (e.key === \"Escape\")",
    );
    assert_eq!(
        enter_block.matches("e.stopImmediatePropagation()").count(),
        2,
        "both suggestion activation and browser:// internal page Enter paths must call e.stopImmediatePropagation()"
    );
    assert!(
        !enter_block.contains("e.stopPropagation()"),
        "Enter block must not rely on e.stopPropagation() which fails to stop same-target listeners"
    );
}

#[test]
fn test_bug_z10_02_extensions_popover_reads_installed_array() {
    let js = app_js();
    let ext_popover = slice_between(
        &js,
        "else if (kind === \"extensions\") {",
        "// --- POPOVER 6:",
    );
    assert!(
        ext_popover.contains(".catch(() => ({ installed: [] }))"),
        "extensions popover fallback must default to {{ installed: [] }}"
    );
    assert!(
        ext_popover.contains("Array.isArray(resp.installed) ? resp.installed"),
        "extensions popover must read resp.installed returned by /api/extensions/list"
    );
}

#[test]
fn test_bug_z10_03_keybinds_editor_uses_sequence_and_title_fields() {
    let js = app_js();
    let kb_editor = slice_between(
        &js,
        "function renderKeybindsEditor(kb) {",
        "window.__sgRenderKeybindsEditor = renderKeybindsEditor;",
    );
    assert!(
        kb_editor.contains("apiPost(\"/api/keybinds/set\", { command_id: id, sequence: combo })"),
        "keybinds editor must POST `sequence: combo` instead of `shortcut: combo`"
    );
    assert!(
        !kb_editor.contains("shortcut: combo"),
        "keybinds editor must never send wrong `shortcut` key that causes backend unbind"
    );
    assert!(
        kb_editor.contains("c.title_fr || c.label_fr || c.title_en || c.label_en || id"),
        "FR keybind label must read c.title_fr before legacy fallbacks"
    );
    assert!(
        kb_editor.contains("c.title_en || c.label_en || id"),
        "EN keybind label must read c.title_en before legacy fallback"
    );
}

#[test]
fn test_bug_z10_04_bookmark_editor_id_resolution_parent_preselect_and_move_to_bar() {
    let js = app_js();

    // 1. toggleActiveBookmark resolves canonical id + parent_id from bookmarksBarTree
    let toggle_bm = slice_between(
        &js,
        "async function toggleActiveBookmark() {",
        "function applyPrivateWindowChrome(",
    );
    assert!(
        toggle_bm.contains("findInBookmarkTree(bookmarksBarTree, tab.url, \"bookmark_bar\")"),
        "toggleActiveBookmark must recursively search bookmarksBarTree for canonical id & parent_id"
    );
    assert!(
        toggle_bm.contains("d && (d.id || (d.node && d.node.id))"),
        "toggleActiveBookmark must read top-level `d.id` returned by /api/bookmarks/add"
    );
    assert!(
        toggle_bm.contains("parent_id: (bmEntry && bmEntry.parent_id) || \"bookmark_bar\""),
        "toggleActiveBookmark must pass current parent_id to bookmark_editor popover"
    );

    // 2. bookmark_editor pre-selects parent_id, reads res.id on folder create, and moves back to bookmark_bar
    let bm_pop = slice_between(
        &js,
        "else if (kind === \"bookmark_editor\") {",
        "// --- POPOVER 4:",
    );
    assert!(
        bm_pop.contains("folderSel.value = p.parent_id;"),
        "bookmark_editor must pre-select current folder p.parent_id"
    );
    assert!(
        bm_pop.contains("const fid = (res && (res.id || (res.node && res.node.id))) || \"\";"),
        "inline folder creation must read top-level res.id from /api/bookmarks/add"
    );
    assert!(
        bm_pop.contains("if (targetFolder && targetFolder !== (p.parent_id || \"\"))"),
        "bookmark_editor must call /api/bookmarks/move whenever targetFolder differs from p.parent_id (including moving back to bookmark_bar)"
    );
    assert!(
        !bm_pop.contains("if (targetFolder !== \"bookmark_bar\")"),
        "old guard preventing moves back to bookmark_bar must be removed"
    );
}

#[test]
fn test_bug_z10_05_reopen_closed_tab_honors_recent_index() {
    let js = app_js();

    let reopen_fn = slice_between(
        &js,
        "async function reopenLastClosedTab(",
        "function getVisibleTabsList()",
    );
    assert!(
        reopen_fn.starts_with("async function reopenLastClosedTab(recentIdx)"),
        "reopenLastClosedTab must accept optional recentIdx parameter"
    );
    assert!(
        reopen_fn.contains("closedTabsStack.length - 1 - recentIdx"),
        "reopenLastClosedTab must index from top of closedTabsStack using recentIdx"
    );
    assert!(
        reopen_fn.contains("closedTabsStack.splice(Math.min(stackPos, closedTabsStack.length), 0, item)"),
        "blocked navigation must re-insert item at its original stack position"
    );

    let main_dispatch = slice_between(
        &js,
        "case \"reopen_closed_tab\":",
        "case \"clear_browsing_data\":",
    );
    assert!(
        main_dispatch.contains("reopenLastClosedTab(p.index);"),
        "handlePopoverActionInMain must forward p.index to reopenLastClosedTab"
    );

    // Execute the extracted reopenLastClosedTab function in Node to verify runtime stack behavior
    let probe = format!(
        r#"
let closedTabsStack = [
  {{ title: "Tab A", url: "https://a.example", closedIndex: 0 }},
  {{ title: "Tab B", url: "https://b.example", closedIndex: 1 }},
  {{ title: "Tab C", url: "https://c.example", closedIndex: 2 }}
];
let tabs = [];
let nextTabId = 1;
let activeTabId = 0;
let bootInitialized = true;
let userMutatedTabsBeforeBoot = false;
let privateMode = false;
let blockUrl = null;
const L = (a) => a;
const showToast = () => {{}};
const isInternalUiUrl = () => false;
const checkNavigationAllowed = async (url) => (url === blockUrl ? {{ allowed: false, reason: "blocked" }} : {{ allowed: true, url }});
const showBlockedNavigationState = () => {{}};
const findTabGroup = () => null;
const normalizeTabGroupContiguity = () => {{}};
const syncViewportToActiveTab = () => {{}};

{reopen_fn}

(async () => {{
  // 1. Blocked navigation on index 1 (Tab B) must preserve exact stack order [A, B, C]
  blockUrl = "https://b.example";
  await reopenLastClosedTab(1);
  if (closedTabsStack.map(x => x.title).join(",") !== "Tab A,Tab B,Tab C") {{
    throw new Error("Blocked reopen corrupted stack order: " + closedTabsStack.map(x => x.title).join(","));
  }}
  if (tabs.length !== 0) throw new Error("Blocked tab should not be added to tabs");

  // 2. Allowed reopen on index 1 must reopen Tab B and leave [Tab A, Tab C]
  blockUrl = null;
  await reopenLastClosedTab(1);
  if (tabs.length !== 1 || tabs[0].title !== "Tab B") {{
    throw new Error("Expected Tab B reopened, got: " + JSON.stringify(tabs));
  }}
  if (closedTabsStack.map(x => x.title).join(",") !== "Tab A,Tab C") {{
    throw new Error("Unexpected remaining stack: " + closedTabsStack.map(x => x.title).join(","));
  }}

  // 3. Default call without index pops most recent (Tab C) leaving [Tab A]
  await reopenLastClosedTab();
  if (tabs.length !== 2 || tabs[1].title !== "Tab C") {{
    throw new Error("Expected Tab C reopened by default pop, got: " + JSON.stringify(tabs));
  }}
  if (closedTabsStack.map(x => x.title).join(",") !== "Tab A") {{
    throw new Error("Expected only Tab A left");
  }}
}})().catch(err => {{ console.error(err); process.exit(1); }});
"#
    );

    if let Ok(output) = Command::new("node").arg("-e").arg(&probe).output() {
        assert!(
            output.status.success(),
            "Node behavioral test for reopenLastClosedTab failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn test_bug_z10_06_omnibox_bang_preference_filters_bang_search() {
    let js = app_js();
    let filter_block = slice_between(
        &js,
        "state.items = rawItems.filter((it) => {",
        "state.idx = -1;",
    );
    assert!(
        filter_block.contains("if ((k === \"bang_search\" || k === \"bang\") && omniPrefs.bangs === false) return false;"),
        "omnibox filter must check k === \"bang_search\" when omniPrefs.bangs is false"
    );
}

#[test]
fn test_bug_z10_07_custom_select_menu_cleanup_on_dom_removal() {
    let js = app_js();

    let select_block = slice_between(
        &js,
        "function cleanupRemovedSelect(sel)",
        "window.__sgUpgradeSelects = upgradeAllNativeSelects;",
    );
    assert!(
        select_block.contains("if (!sel || sel.isConnected) return;"),
        "cleanupRemovedSelect must guard on !sel.isConnected to avoid removing menus during synchronous DOM moves"
    );
    assert!(
        select_block.contains("sel._sgSelectMenu = menu;"),
        "upgradeSingleSelect must store sel._sgSelectMenu = menu"
    );
    assert!(
        select_block.contains("if (activeOpenSelectMenu && activeOpenSelectMenu.menu === menu)"),
        "cleanupRemovedSelect must close activeOpenSelectMenu if the removed select's menu is currently open"
    );
    assert!(
        select_block.contains("menu.remove();"),
        "cleanupRemovedSelect must remove detached .sg-select-menu from document.body"
    );

    let obs_block = slice_between(
        &js,
        "const selObs = new MutationObserver((muts) => {",
        "selObs.observe(document.body",
    );
    assert!(
        obs_block.contains("m.removedNodes.forEach"),
        "MutationObserver must observe m.removedNodes to prevent .sg-select-menu leaks"
    );
    assert!(
        obs_block.contains("cleanupRemovedSelect(n)")
            && obs_block.contains("querySelectorAll(\"select\").forEach(cleanupRemovedSelect)"),
        "MutationObserver must clean up both removed <select> nodes and descendant <select> nodes"
    );
}

#[test]
fn test_bug_z10_08_programmatic_select_updates_refresh_custom_triggers() {
    let js = app_js();

    // 1. applyLanguage refreshes gen-language-select and all upgraded selects
    let apply_lang = slice_between(&js, "function applyLanguage(lang) {", "async function selectLanguage(");
    assert!(
        apply_lang.contains("window.__sgRefreshSelect(langSel)"),
        "applyLanguage must refresh #gen-language-select custom trigger"
    );
    assert!(
        apply_lang.contains("document.querySelectorAll(\"select.sg-select-native\").forEach(s => window.__sgRefreshSelect(s))"),
        "applyLanguage must refresh all select.sg-select-native triggers after translating options"
    );

    // 2. syncRamModeUI refreshes unitSel
    let sync_ram = slice_between(&js, "function syncRamModeUI() {", "function updateRamStatusUI()");
    assert!(
        sync_ram.contains("window.__sgRefreshSelect(unitSel)"),
        "syncRamModeUI must refresh #ram-custom-unit custom trigger"
    );

    // 3. applyRegistryValueToControl refreshes SELECT control
    let apply_reg = slice_between(
        &js,
        "function applyRegistryValueToControl(el, rawVal) {",
        "async function hydrateVisualRegistrySettings(",
    );
    assert!(
        apply_reg.contains("window.__sgRefreshSelect(el)"),
        "applyRegistryValueToControl must refresh upgraded SELECT custom trigger"
    );

    // 4. loadMullvadPanel refreshes enSel and exSel
    let load_mv = slice_between(&js, "async function loadMullvadPanel() {", "async function connectMullvadUI()");
    assert!(
        load_mv.contains("window.__sgRefreshSelect(enSel)")
            && load_mv.contains("window.__sgRefreshSelect(exSel)"),
        "loadMullvadPanel must refresh both #mv-entry-sel and #mv-exit-sel custom triggers"
    );
}

#[test]
fn test_v3_0_10_popover_downward_drop_brave_menu_and_settings_docked_sidebar() {
    let js = app_js();
    let css = read_ui_asset("assets/ui/styles.css");
    let loop_src = read_ui_asset("src/server/windows_loop.rs");

    // 1. Native WS_POPUP popovers must NOT clamp Y against bar-only 80px innerHeight
    let open_pop = slice_between(&js, "function openFloatingPopover(", "// Non-native fallback:");
    assert!(
        open_pop.contains("Math.round(Math.max(r.bottom + 4, 80))"),
        "openFloatingPopover must place native WS_POPUP popovers below the 80px toolbar"
    );
    assert!(
        css.contains("@keyframes sgPopDrop"),
        "styles.css must define downward deployment animation @keyframes sgPopDrop"
    );
    assert!(
        loop_src.contains("if anchor_y >= 72"),
        "windows_loop.rs must keep toolbar-anchored floating popovers below the top bar"
    );

    // 2. Brave-style hamburger menu + toolbar extensions seed fallback
    assert!(
        js.contains("sg-brave-menu") && css.contains(".sg-brave-menu"),
        "Brave-style main menu classes must exist in app.js and styles.css"
    );
    assert!(
        js.contains("const seedList = Array.isArray(p.installed) ? p.installed : [];"),
        "extensions popover must accept toolbar installed seed list fallback"
    );

    // 3. Settings page left sidebar docked flush left with zero floating margin bands
    let glass_sheet = slice_between(&css, ".glass-sheet {", ".settings-sidebar {");
    assert!(
        glass_sheet.contains("width: 100%;")
            && glass_sheet.contains("max-width: none;")
            && glass_sheet.contains("margin: 0;"),
        ".glass-sheet must span full viewport width with zero centering bands"
    );
}

#[test]
fn test_v3_0_10_extension_shims_for_ublock_and_proton_pass() {
    let cef_src = read_ui_asset("src/cef_runtime.rs");
    let loop_src = read_ui_asset("src/server/windows_loop.rs");

    // Proton Pass OAuth popup allowlist + first-party ecosystem
    assert!(
        cef_src.contains("\"account.proton.me\"") && cef_src.contains("\"pass.proton.me\""),
        "is_legitimate_oauth_popup_url must allow account.proton.me and pass.proton.me"
    );
    assert!(
        cef_src.contains("\"proton.me\"") && cef_src.contains("\"protonmail.com\""),
        "is_same_platform_ecosystem must include Proton domains"
    );

    // Safe empty-target Proxy (never violates ES Proxy invariant on read-only Chromium bindings)
    assert!(
        cef_src.matches("new Proxy(Object.create(null),").count() >= 2,
        "both popup and Service Worker shims must use Proxy(Object.create(null), ...)"
    );

    // CDP Service Worker / Background Page bridge + onMessageExternal sender.tab synthesis
    assert!(
        cef_src.contains("pub fn sync_extension_workers_active_tab_cef(")
            && cef_src.contains("Runtime.bindingCalled")
            && cef_src.contains("__sgSwBridge")
            && cef_src.contains("onMessageExternal"),
        "cef_runtime.rs must provide CDP extension Service Worker bridge and onMessageExternal sender.tab shim"
    );
    assert!(
        loop_src.contains("cef_runtime::register_ext_worker_sink_cef(")
            && loop_src.contains("cef_runtime::sync_extension_workers_active_tab_cef("),
        "windows_loop.rs must register the worker sink and sync active tabs to extension workers"
    );
}

#[test]
fn test_v3_0_10_instant_zero_black_screen_tab_switching() {
    let js = app_js();
    let cef_src = read_ui_asset("src/cef_runtime.rs");
    let state_src = read_ui_asset("src/server/windows_state.rs");
    let loop_src = read_ui_asset("src/server/windows_loop.rs");

    // 1. JS fast-path fires activate_tab IPC BEFORE renderTabs DOM rebuild (zero /api/nav/check stall)
    let sync_vp = slice_between(
        &js,
        "function syncViewportToActiveTab(actionMode, opts) {",
        "function openBackgroundLazyTab(",
    );
    let ipc_pos = sync_vp
        .find("const isInstantNativeActivate =")
        .expect("isInstantNativeActivate fast-path missing");
    let render_pos = sync_vp
        .find("renderTabs(true);")
        .expect("renderTabs(true) missing");
    assert!(
        ipc_pos < render_pos,
        "native activate_tab IPC must fire BEFORE renderTabs(true) for frame-0 switching"
    );

    // 2. CEF child HWNDs use WS_CLIPSIBLINGS and no blocking UpdateWindow GDI stall
    assert!(
        cef_src.contains("window_info.style |= 0x0400_0000u32; // WS_CLIPSIBLINGS"),
        "child CEF HWNDs must enable WS_CLIPSIBLINGS for Z-order hot pool"
    );
    assert!(
        !cef_src.contains("UpdateWindow("),
        "CefBrowserHandle::set_visible must not call blocking GDI UpdateWindow"
    );

    // 3. Hot MRU Z-order pool keeps top 6 CEF tabs GPU-warm behind active tab (zero WasHidden black screen)
    assert!(
        state_src.contains("HOT_TAB_ZORDER_POOL_LIMIT: usize = 6")
            && state_src.contains("pub(super) recent_hot_tabs: VecDeque<u64>")
            && state_src.contains("let keep_hot ="),
        "windows_state.rs must keep recent hot CEF tabs GPU-warm via Z-order pool"
    );
    assert!(
        loop_src.contains("st.touch_hot_tab(tab_id)")
            && loop_src.contains("st.remove_hot_tab(tab_id)"),
        "windows_loop.rs must maintain recent_hot_tabs on activate/close/unload"
    );
}

#[test]
fn test_v3_0_11_self_healing_ext_shims_cdp_auto_attach_and_zero_churn_tab_switch() {
    let js = app_js();
    let cef_src = read_ui_asset("src/cef_runtime.rs");
    let state_src = read_ui_asset("src/server/windows_state.rs");
    let loop_src = read_ui_asset("src/server/windows_loop.rs");

    // 1. Self-healing extension popup shim defeats NativeExtensionBindingsSystem running after on_context_created
    assert!(
        cef_src.contains("__sgRepatchExtApi")
            && cef_src.contains("queueMicrotask(() => repatch(true))")
            && cef_src.contains("singularity://init/ext_popup_repatch.js"),
        "cef_runtime.rs must re-patch extension popup chrome.tabs via microtask and on_load_start"
    );

    // 2. CDP Service Worker bridge passes explicit service_worker filter and arms Target.setAutoAttach
    //    with waitForDebuggerOnStart: true BEFORE Extensions.loadUnpacked
    let auto_attach_pos = cef_src
        .find("\"Target.setAutoAttach\"")
        .expect("Target.setAutoAttach missing");
    let load_unpacked_pos = cef_src
        .find("\"Extensions.loadUnpacked\"")
        .expect("Extensions.loadUnpacked missing");
    assert!(
        auto_attach_pos < load_unpacked_pos,
        "Target.setAutoAttach must be armed BEFORE Extensions.loadUnpacked so Proton Pass / uBOL SWs are shimmed before line 1"
    );
    assert!(
        cef_src.contains("cdp_extension_target_filter()")
            && cef_src.contains("\"Target.attachedToTarget\"")
            && cef_src.contains("\"Runtime.runIfWaitingForDebugger\""),
        "cef_runtime.rs must pass explicit service_worker filter and handle Target.attachedToTarget + Runtime.runIfWaitingForDebugger"
    );
    assert!(
        loop_src.contains("sync_extension_workers_active_tab_cef_urgent("),
        "ToggleExtensionPopup must trigger urgent zero-debounce worker sync"
    );

    // 3. Rapid tab switching: 1 Z-order call via top_tab_id cache, no syncChromeInsets reflow on web->web, debounced RAM sweep
    assert!(
        state_src.contains("pub(super) top_tab_id: Option<u64>")
            && state_src.contains("pub(super) ui_full_bg: Option<bool>"),
        "WebViewLayoutCache must cache top_tab_id and ui_full_bg to avoid Win32 SetWindowPos storms on rapid tab switching"
    );
    assert!(
        js.contains("const barOnlyChanged = document.body.classList.contains(\"bar-only\") !== wantBarOnly;")
            && js.contains("window.__sgRamSweepTimer"),
        "app.js must skip syncChromeInsets reflow on web->web switches and debounce sweepInactiveTabsForRam"
    );
}

#[test]
fn test_v3_0_12_brave_style_page_context_menu() {
    let js = app_js();
    let css = read_ui_asset("assets/ui/styles.css");
    let cef_src = read_ui_asset("src/cef_runtime.rs");
    let loop_src = read_ui_asset("src/server/windows_loop.rs");

    assert!(
        cef_src.contains("CefCallbackEvent::PageContextMenu")
            && cef_src.contains("pub fn exec_edit_command(")
            && cef_src.contains("pub fn start_download("),
        "cef_runtime.rs must intercept web page context menus and expose edit/download helpers"
    );
    assert!(
        loop_src.contains("CefCallbackEvent::PageContextMenu {")
            && loop_src.contains("UiIpcCmd::PageContextAction {"),
        "windows_loop.rs must forward PageContextMenu to UI and execute PageContextAction commands"
    );
    assert!(
        js.contains("else if (kind === \"page_context_menu\")")
            && js.contains("Créer un QR code pour cette page")
            && js.contains("Traduire en français")
            && js.contains("Afficher le code source de la page")
            && js.contains("Éléments bloqués")
            && js.contains("Inspecter")
            && js.contains("Alt+Gauche")
            && js.contains("Alt+Droite"),
        "app.js must render the complete Brave-style dark page right-click context menu"
    );
    assert!(
        css.contains(".sg-page-ctx") && css.contains(".sg-pctx-row.disabled"),
        "styles.css must define .sg-page-ctx dark context menu styling"
    );
}

#[test]
fn test_bug_02_main_menu_uses_current_bookmarks_and_ntp_bookmarks_bar() {
    let js = app_js();
    let menu_handler = slice_between(
        &js,
        "byId(\"btn-main-menu\")?.addEventListener(\"click\",",
        "byId(\"btn-ntp-bm-overflow\")?.addEventListener(",
    );

    assert!(
        menu_handler.contains("Array.isArray(currentBookmarks)")
            && menu_handler.contains("currentBookmarks.slice(0, 24)"),
        "#btn-main-menu must read currentBookmarks instead of undeclared `bookmarks`"
    );
    assert!(
        !menu_handler.contains("Array.isArray(bookmarks)")
            && !menu_handler.contains("bookmarks.slice("),
        "#btn-main-menu must never reference undeclared `bookmarks` (ReferenceError in strict mode)"
    );
    assert!(
        menu_handler.contains("byId(\"ntp-bookmarks-bar\")")
            && menu_handler.contains("visualRegistryState[\"bookmarks.bar.visibility_mode\"]"),
        "#btn-main-menu must query #ntp-bookmarks-bar and bookmarks.bar.visibility_mode"
    );
    assert!(
        !menu_handler.contains("bookmarks-bar-strip"),
        "#btn-main-menu must not reference nonexistent #bookmarks-bar-strip"
    );
}

#[test]
fn test_bug_02_split_view_nav_check_tab_reset_and_session_persist() {
    let js = app_js();
    let split_fn = slice_between(
        &js,
        "async function openUrlInSplitRight(",
        "function syncSplitBarTabs()",
    );

    assert!(
        split_fn.contains("const verdict = await checkNavigationAllowed(url);")
            && split_fn.contains("showBlockedNavigationState(url, verdict.reason);")
            && split_fn.contains("url = verdict.url || url;"),
        "openUrlInSplitRight must await checkNavigationAllowed, block on !verdict.allowed, and use scrubbed verdict.url"
    );
    assert!(
        split_fn.contains("releaseLocalImageForTab(rightTab);")
            && split_fn.contains("rightTab.mediaTimeSec = 0;")
            && split_fn.contains("rightTab.scrollY = 0;")
            && split_fn.contains("rightTab.faviconUrl = \"\";")
            && split_fn.contains("rightTab.drmEngine = false;")
            && split_fn.contains("rightTab.drmService = null;"),
        "reusing an existing rightTab in openUrlInSplitRight must release local image and reset stale tab metadata"
    );
    assert!(
        split_fn.contains("persistOpenTabsIfEnabled(false);"),
        "openUrlInSplitRight must persist open tabs after updating/creating rightTab"
    );

    // Runtime Node behavioral probe for openUrlInSplitRight
    let probe = format!(
        r#"
let tabs = [
  {{ id: 1, title: "Left", url: "https://left.example", mediaTimeSec: 0, scrollY: 0, faviconUrl: "", drmEngine: false, drmService: null }},
  {{ id: 2, title: "Old Right", url: "https://old.example", mediaTimeSec: 99, scrollY: 420, faviconUrl: "https://old.example/fav.ico", drmEngine: true, drmService: "netflix", unloaded: true }}
];
let nextTabId = 3;
let splitLeftTabId = 1;
let splitRightTabId = 2;
let splitActiveSide = "left";
let activeTabId = 1;
let privateMode = false;
let blockedCalls = [];
let releasedIds = [];
let persistCalls = 0;
let layoutCalls = 0;
let nextVerdict = {{ allowed: false, reason: "policy" }};
const document = {{ getElementById: () => null }};
const searchUrlForEngine = (q) => "https://www.ecosia.org/search?q=" + encodeURIComponent(q);
const deriveTitleFromUrl = (u) => u;
const checkNavigationAllowed = async () => nextVerdict;
const showBlockedNavigationState = (u, r) => blockedCalls.push({{ u, r }});
const releaseLocalImageForTab = (t) => releasedIds.push(t.id);
const renderTabs = () => {{}};
const applySplitLayoutNow = () => {{ layoutCalls++; }};
const persistOpenTabsIfEnabled = (d) => {{ if (d === false) persistCalls++; }};

{split_fn}

(async () => {{
  // 1. Blocked URL must not mutate rightTab or persist
  await openUrlInSplitRight("https://blocked.example");
  if (blockedCalls.length !== 1 || blockedCalls[0].r !== "policy") throw new Error("Expected blocked state");
  if (tabs[1].url !== "https://old.example") throw new Error("Blocked nav mutated rightTab");
  if (layoutCalls !== 0 || persistCalls !== 0) throw new Error("Blocked nav triggered layout or persist");

  // 2. Allowed URL must use scrubbed URL, release local image, reset metadata, and persist
  nextVerdict = {{ allowed: true, url: "https://clean.example/path" }};
  await openUrlInSplitRight("https://clean.example/path?utm_source=tracker", "Clean");
  if (releasedIds.join(",") !== "2") throw new Error("Expected releaseLocalImageForTab(rightTab)");
  if (tabs[1].url !== "https://clean.example/path") throw new Error("Expected scrubbed URL");
  if (tabs[1].mediaTimeSec !== 0 || tabs[1].scrollY !== 0 || tabs[1].faviconUrl !== "" || tabs[1].drmEngine !== false || tabs[1].drmService !== null) {{
    throw new Error("Stale rightTab metadata not reset: " + JSON.stringify(tabs[1]));
  }}
  if (layoutCalls !== 1 || persistCalls !== 1) throw new Error("Expected layout + persist");
}})().catch(err => {{ console.error(err); process.exit(1); }});
"#
    );

    if let Ok(output) = Command::new("node").arg("-e").arg(&probe).output() {
        assert!(
            output.status.success(),
            "Node behavioral test for openUrlInSplitRight failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn test_bug_02_password_save_error_handling_in_commit_decision_and_main() {
    let js = app_js();

    // 1. commitDecision must guard against failed save responses before emitting password_decision
    let commit_fn = slice_between(
        &js,
        "const commitDecision = async (decision) => {",
        "noBtn.addEventListener(\"click\"",
    );
    let err_guard_pos = commit_fn
        .find("if (decision === \"save\" && (!r || r.ok === false || r.error))")
        .expect("commitDecision must check (!r || r.ok === false || r.error) on save");
    let emit_pos = commit_fn
        .find("sendPopoverAction(\"password_decision\"")
        .expect("commitDecision must emit password_decision on success");
    assert!(
        err_guard_pos < emit_pos,
        "commitDecision error check must run before sendPopoverAction(\"password_decision\")"
    );
    assert!(
        commit_fn[err_guard_pos..emit_pos].contains("return;"),
        "commitDecision must return early on save failure so popover stays open"
    );

    // 2. handlePopoverActionInMain defense-in-depth on failed save result
    let main_pw = slice_between(&js, "case \"password_decision\":", "case \"update_now\":");
    let main_guard_pos = main_pw
        .find("if (p.decision === \"save\" && (!p.result || p.result.ok === false || p.result.error))")
        .expect("password_decision handler must guard against failed save result");
    let del_pos = main_pw
        .find("passwordPromptByTab.delete(Number(p.tab_id))")
        .expect("passwordPromptByTab.delete missing");
    assert!(
        main_guard_pos < del_pos,
        "password_decision error guard must run before deleting passwordPromptByTab and showing success toast"
    );
    assert!(
        main_pw[main_guard_pos..del_pos].contains("showToast(")
            && main_pw[main_guard_pos..del_pos].contains("break;"),
        "password_decision error guard must show error toast and break without showing false success toast"
    );
}

#[test]
fn test_bug_02_popover_actions_search_bookmarks_bar_palette_and_about() {
    let js = app_js();

    // 1. search_text_new_tab uses searchUrlForEngine (never nonexistent buildSearchUrl)
    let search_case = slice_between(&js, "case \"search_text_new_tab\":", "case \"copy_text_value\":");
    assert!(
        search_case.contains("searchUrlForEngine(q, document.getElementById(\"search-engine\")?.value || \"ecosia\")"),
        "search_text_new_tab must use searchUrlForEngine with active search engine"
    );
    assert!(
        !search_case.contains("buildSearchUrl"),
        "search_text_new_tab must not reference nonexistent buildSearchUrl"
    );

    // 2. toggle_bookmarks_bar targets #ntp-bookmarks-bar and persists bookmarks.bar.visibility_mode
    let bm_bar_case = slice_between(&js, "case \"toggle_bookmarks_bar\":", "case \"open_reader_mode\":");
    assert!(
        bm_bar_case.contains("byId(\"ntp-bookmarks-bar\")")
            && bm_bar_case.contains("applyLiveVisualSettingEffect(\"bookmarks.bar.visibility_mode\", nextMode)")
            && bm_bar_case.contains("apiPost(\"/api/settings/set\"")
            && bm_bar_case.contains("key: \"bookmarks.bar.visibility_mode\"")
            && bm_bar_case.contains("type: \"Text\"")
            && bm_bar_case.contains("val: nextMode"),
        "toggle_bookmarks_bar must toggle #ntp-bookmarks-bar via applyLiveVisualSettingEffect and persist bookmarks.bar.visibility_mode"
    );
    assert!(
        !bm_bar_case.contains("bookmarks-bar-strip"),
        "toggle_bookmarks_bar must not target nonexistent #bookmarks-bar-strip"
    );

    // 3. open_command_palette calls window.__v3.openPalette()
    let palette_case = slice_between(&js, "case \"open_command_palette\":", "case \"open_about_modal\":");
    assert!(
        palette_case.contains("window.__v3.openPalette()"),
        "open_command_palette must call window.__v3.openPalette()"
    );
    assert!(
        !palette_case.contains("openCommandPalette"),
        "open_command_palette must not call nonexistent openCommandPalette"
    );

    // 4. open_about_modal opens Settings general pane and scrolls #btn-check-updates into view
    let about_case = slice_between(&js, "case \"open_about_modal\":", "case \"quit_app\":");
    assert!(
        about_case.contains("openSheet(\"general\")")
            && about_case.contains("byId(\"btn-check-updates\")")
            && about_case.contains("scrollIntoView("),
        "open_about_modal must open Settings general via openSheet(\"general\") and scroll #btn-check-updates into view"
    );
}



