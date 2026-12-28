//! Regression tests for FIX-20 (`BUG-Z10-01`..`BUG-Z10-08`) in `assets/ui/app.js`.
//!
//! Each test asserts invariants that would have FAILED before the corresponding fix
//! and PASS after the fix, plus syntax/DOM/behavioral verification when `node` is available.

mod common;

use common::{read_crate_file as read_ui_asset, run_node_script, slice_between};
use singularity_ui::SINGULARITY_UI_HTML;
use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

fn app_js() -> String {
    read_ui_asset("assets/ui/app.js")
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

    // 4. Validate JS syntax using `node --check` (required)
    let js_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/ui/app.js");
    let output = Command::new("node")
        .arg("--check")
        .arg(&js_path)
        .output()
        .expect("node must be installed to run app.js syntax check");
    assert!(
        output.status.success(),
        "node --check failed on app.js:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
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

    let output = run_node_script(&probe)
        .expect("node must be installed to run reopenLastClosedTab behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for reopenLastClosedTab failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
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
            && loop_src.contains("cef_runtime::sync_extension_workers_tabs_cef("),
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

    // 3. Hot MRU Z-order pool keeps top 2 CEF tabs GPU-warm behind active tab (zero WasHidden black screen)
    assert!(
        state_src.contains("HOT_TAB_ZORDER_POOL_LIMIT: usize = 2")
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
    //    without prematurely writing stubs before NativeExtensionBindingsSystem runs (uses microtask non-stub repatch + MutationObserver + setTimeout + on_load_start).
    assert!(
        cef_src.contains("__sgRepatchExtApi")
            && cef_src.contains("queueMicrotask(() => repatch(false))")
            && cef_src.contains("new MutationObserver(")
            && cef_src.contains("setTimeout(() => repatch(true), 0)")
            && cef_src.contains("singularity://init/ext_popup_repatch.js"),
        "cef_runtime.rs must re-patch extension popup chrome.tabs via non-premature microtask, MutationObserver, setTimeout, and on_load_start"
    );

    // 2. CDP Service Worker bridge passes explicit service_worker filter and arms Target.autoAttachRelated
    //    with waitForDebuggerOnStart: true BEFORE Extensions.loadUnpacked
    let auto_attach_pos = cef_src
        .find("\"Target.autoAttachRelated\"")
        .expect("Target.autoAttachRelated missing");
    let load_unpacked_pos = cef_src
        .find("\"Extensions.loadUnpacked\"")
        .expect("Extensions.loadUnpacked missing");
    assert!(
        auto_attach_pos < load_unpacked_pos,
        "Target.autoAttachRelated must be armed BEFORE Extensions.loadUnpacked so Proton Pass / uBOL SWs are shimmed before line 1"
    );
    assert!(
        cef_src.contains("cdp_extension_target_filter()")
            && cef_src.contains("\"Target.attachedToTarget\"")
            && cef_src.contains("\"Runtime.runIfWaitingForDebugger\""),
        "cef_runtime.rs must pass explicit service_worker filter and handle Target.attachedToTarget + Runtime.runIfWaitingForDebugger"
    );
    assert!(
        loop_src.contains("cef_runtime::sync_extension_workers_tabs_cef_wait("),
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

    let output = run_node_script(&probe)
        .expect("node must be installed to run openUrlInSplitRight behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for openUrlInSplitRight failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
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
    let pop_handler = slice_between(&js, "async function handlePopoverActionInMain(", "case \"open_reader_mode\":");
    let bm_bar_case = slice_between(pop_handler, "case \"toggle_bookmarks_bar\":", "break;");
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

#[test]
fn test_opt07_frontend_perf_invariants() {
    let js = app_js();

    // 1. renderTabs: O(1) Map for tabGroups, cached pill._sgLabelEl, single FLIP timer, coalesced rAF scrollActiveIntoView
    let sync_pill_fn = slice_between(
        &js,
        "function syncTabPillElement(pill, t, grp) {",
        "function updateSingleTabPill(t) {",
    );
    assert!(
        sync_pill_fn.contains("pill._sgLabelEl") && sync_pill_fn.contains("pill._sgIconEl"),
        "syncTabPillElement must reuse cached pill._sgLabelEl and pill._sgIconEl references"
    );

    let create_pill_fn = slice_between(
        &js,
        "function createTabPillElement(t, grp) {",
        "let tabScrollIntoViewRafId = 0;",
    );
    assert!(
        create_pill_fn.contains("pill._sgLabelEl = lbl;")
            && create_pill_fn.contains("pill._sgIconEl = iconNode;"),
        "createTabPillElement must cache pill._sgLabelEl and pill._sgIconEl"
    );

    let render_tabs_fn = slice_between(
        &js,
        "function renderTabs(scrollActiveIntoView) {",
        "function setBlackHoleSuspended(susp) {",
    );
    assert!(
        render_tabs_fn.contains("const groupById = new Map();"),
        "renderTabs must build a groupById Map once instead of O(N*G) findTabGroup scans"
    );
    assert!(
        !render_tabs_fn.contains("findTabGroup("),
        "renderTabs must not call linear findTabGroup() inside tab loops"
    );
    assert!(
        render_tabs_fn.contains("cancelAnimationFrame(tabScrollIntoViewRafId);")
            && render_tabs_fn.contains("tabScrollIntoViewRafId = requestAnimationFrame(() => {"),
        "renderTabs must defer scrollActiveIntoView layout reads into a coalesced requestAnimationFrame"
    );
    let flip_raf = slice_between(
        render_tabs_fn,
        "requestAnimationFrame(() => {",
        "syncOmnibarLayout(bootInitialized);",
    );
    assert_eq!(
        flip_raf.matches("setTimeout(").count(),
        1,
        "FLIP cleanup must schedule a single setTimeout for all animated nodes"
    );
    let set_timeout_pos = flip_raf.find("setTimeout(").expect("FLIP setTimeout missing");
    let first_loop_end = flip_raf
        .find("node.style.transform = \"\";")
        .expect("FLIP transform clear missing");
    assert!(
        set_timeout_pos > first_loop_end,
        "FLIP setTimeout must sit outside the transform animation loop"
    );

    // 2. save_tabs deduplication + boot initialization + debounced activate tab switching
    let save_tabs_block = slice_between(
        &js,
        "let lastSavedTabsJson = \"\";",
        "function updateBookmarkStarState()",
    );
    assert!(
        save_tabs_block.contains("function buildSaveTabsPayload()")
            && save_tabs_block.contains("function flushOpenTabsNow(force)")
            && save_tabs_block.contains("if (!force && json === lastSavedTabsJson) return;")
            && save_tabs_block.contains("if (lastSavedTabsJson === json) lastSavedTabsJson = \"\";")
            && save_tabs_block.contains("window.addEventListener(\"beforeunload\""),
        "save_tabs persistence must deduplicate via lastSavedTabsJson, reset on error, and flush on beforeunload"
    );

    let boot_block = slice_between(
        &js,
        "const activeRestoredTab = restoredTabs[savedActiveIdx] || restoredTabs[0];",
        "if (!st.onboarding_completed || !st.tutorial_v1_completed)",
    );
    assert!(
        boot_block.contains("lastSavedTabsJson = JSON.stringify(buildSaveTabsPayload());"),
        "cold boot must seed lastSavedTabsJson right after restoring saved_tabs so boot never rewrites identical tabs"
    );

    let sync_vp = slice_between(
        &js,
        "function syncViewportToActiveTab(actionMode, opts) {",
        "function openBackgroundLazyTab(",
    );
    assert!(
        sync_vp.contains("persistOpenTabsIfEnabled(actionMode === \"activate\");"),
        "syncViewportToActiveTab must debounce save_tabs on activate tab switches"
    );

    // 3. AbortController cancellation across apiJson, querySettings (+32ms scroll coalescing),
    //    onSettingsGlobalSearch, queryPalette (+closeAllV3Popups), and attachAutocompleteInput
    let api_json_fn = slice_between(
        &js,
        "async function apiJson(url, method, payload, signal) {",
        "function syncChromeInsets()",
    );
    assert!(
        api_json_fn.contains("if (signal) {\n        opts.signal = signal;\n      }")
            && api_json_fn.contains("err.name === \"AbortError\""),
        "apiJson must forward signal to apiFetch and recognize AbortError cleanly"
    );

    let settings_scroll_block = slice_between(
        &js,
        "settingsRowsPane.addEventListener(\"scroll\", () => {",
        "// Delegated row interactions",
    );
    assert!(
        settings_scroll_block.contains("clearTimeout(settingsScrollTimer)")
            && settings_scroll_block.contains("}, 32);"),
        "#modal-rows-list scroll must coalesce rapid scrollbar drags with a 32ms trailing debounce"
    );

    let query_settings_fn = slice_between(
        &js,
        "async function querySettings(resetScroll, forceRefresh) {",
        "async function updateSetting(",
    );
    assert!(
        query_settings_fn.contains("settingsQueryAbort.abort()")
            && query_settings_fn.contains("new AbortController()")
            && query_settings_fn.contains("signal: ctrl.signal")
            && query_settings_fn.contains("err.name === \"AbortError\""),
        "querySettings must cancel prior in-flight requests via settingsQueryAbort"
    );

    let settings_search_fn = slice_between(
        &js,
        "async function onSettingsGlobalSearch(q) {",
        "async function switchSheetTab(",
    );
    assert!(
        settings_search_fn.contains("settingsSearchAbort.abort()")
            && settings_search_fn.contains("new AbortController()")
            && settings_search_fn.contains("signal: ctrl.signal")
            && settings_search_fn.contains("err.name === \"AbortError\""),
        "onSettingsGlobalSearch must cancel prior in-flight requests via settingsSearchAbort"
    );

    let palette_fn = slice_between(
        &js,
        "async function queryPalette(q) {",
        "function executePaletteCommand(",
    );
    assert!(
        palette_fn.contains("paletteAbort.abort()")
            && palette_fn.contains("new AbortController()")
            && palette_fn.contains("ctrl.signal"),
        "queryPalette must cancel prior in-flight requests via paletteAbort"
    );

    let close_popups_fn = slice_between(
        &js,
        "function closeAllV3Popups(silent) {",
        "const SVG_NS =",
    );
    assert!(
        close_popups_fn.contains("paletteAbort.abort()"),
        "closeAllV3Popups must abort any in-flight command palette query"
    );

    let auto_fn = slice_between(
        &js,
        "function attachAutocompleteInput({ inputEl, dropdownEl, isTopBar }) {",
        "\n    attachAutocompleteInput({",
    );
    assert!(
        auto_fn.contains("abort: null,")
            && auto_fn.contains("state.abort.abort()")
            && auto_fn.contains("new AbortController()")
            && auto_fn.contains("ctrl.signal"),
        "attachAutocompleteInput must cancel prior in-flight omnibox queries via state.abort"
    );

    // 4. Non-blocking rAF WebGL resize (no synchronous syncCanvasSize/revealCanvasAfterDraw inside resize)
    let webgl_resize = slice_between(
        &js,
        "function scheduleNextFrame() {",
        "document.addEventListener(\"visibilitychange\", () => {",
    );
    let resize_body = slice_between(
        webgl_resize,
        "window.addEventListener(\"resize\", () => {",
        "});",
    );
    assert!(
        resize_body.contains("bhCanvasSizeDirty = true;")
            && resize_body.contains("scheduleNextFrame();"),
        "WebGL resize handler must mark bhCanvasSizeDirty and schedule next rAF"
    );
    assert!(
        !resize_body.contains("syncCanvasSize(") && !resize_body.contains("revealCanvasAfterDraw("),
        "WebGL resize handler must NOT call synchronous syncCanvasSize() or revealCanvasAfterDraw()"
    );
}

#[test]
fn test_opt07_runtime_save_tabs_dedup_abort_and_render_tabs() {
    let js = app_js();

    let api_fetch_fn = slice_between(&js, "function apiFetch(url, opts) {", "function apiPost(");
    let save_tabs_fns = slice_between(
        &js,
        "let lastSavedTabsJson = \"\";",
        "if (!IS_POPOVER_MODE) {",
    );
    let api_json_fn = slice_between(
        &js,
        "async function apiJson(url, method, payload, signal) {",
        "function syncChromeInsets()",
    );
    let query_settings_fn = slice_between(
        &js,
        "async function querySettings(resetScroll, forceRefresh) {",
        "async function updateSetting(",
    );
    let attach_auto_fn = slice_between(
        &js,
        "function attachAutocompleteInput({ inputEl, dropdownEl, isTopBar }) {",
        "\n    attachAutocompleteInput({",
    );
    let pill_and_render_fns = slice_between(
        &js,
        "function syncTabPillElement(pill, t, grp) {",
        "function setBlackHoleSuspended(susp) {",
    );

    let probe = format!(
        r##"
// =========================================================================
// 1. save_tabs deduplication & retry behavior (real extracted JS functions)
// =========================================================================
let privateMode = false;
let bootInitialized = true;
let restoreSessionEnabled = true;
let persistTabsTimer = null;
let tabs = [
  {{ id: 1, title: "Docs", url: "https://rust-lang.org", mediaTimeSec: 0, scrollY: 120, groupId: "g1", faviconUrl: "https://rust-lang.org/fav.ico", isPrivate: false }},
  {{ id: 2, title: "Repo", url: "https://github.com/MyMasha/Singularity", mediaTimeSec: 45, scrollY: 0, groupId: null, faviconUrl: "", isPrivate: false }}
];
let tabGroups = [{{ id: "g1", title: "Work", color: "#3b82f6", collapsed: false }}];
let activeTabId = 1;
let saveCalls = [];
let failNextSave = false;
const apiPost = (url, payload) => {{
  saveCalls.push({{ url, payload }});
  if (failNextSave) {{
    failNextSave = false;
    return Promise.reject(new Error("network"));
  }}
  return Promise.resolve({{ ok: true }});
}};

{save_tabs_fns}

// Seed as cold boot does right after restoring saved_tabs
lastSavedTabsJson = JSON.stringify(buildSaveTabsPayload());

// Identical state -> 0 POST requests
flushOpenTabsNow();
persistOpenTabsIfEnabled(false);
if (saveCalls.length !== 0) throw new Error("Expected 0 save_tabs calls after identical boot, got " + saveCalls.length);

// Changing active tab -> 1 POST request on flush, 0 on repeat flush
activeTabId = 2;
flushOpenTabsNow();
flushOpenTabsNow();
if (saveCalls.length !== 1 || saveCalls[0].payload.active_index !== 1) {{
  throw new Error("Expected exactly 1 save_tabs call with active_index=1, got " + JSON.stringify(saveCalls));
}}

// Failed save resets lastSavedTabsJson so retry works
(async () => {{
  failNextSave = true;
  activeTabId = 1;
  flushOpenTabsNow();
  await new Promise(r => setTimeout(r, 10));
  if (lastSavedTabsJson !== "") throw new Error("Failed save must reset lastSavedTabsJson");
  flushOpenTabsNow();
  if (saveCalls.length !== 3) throw new Error("Retry after failed save must issue POST");

  // Force flag bypasses dedup
  flushOpenTabsNow(true);
  if (saveCalls.length !== 4) throw new Error("force=true must bypass dedup");

  // =========================================================================
  // 2. AbortController cancellation in querySettings & attachAutocompleteInput
  // =========================================================================
  const SINGULARITY_IPC_TOKEN = "test-tok";
  const WINDOW_SESSION_ID = "win-1";
  const fetchCalls = [];
  global.fetch = (url, opts) => {{
    const rec = {{ url, signal: opts && opts.signal, resolve: null }};
    fetchCalls.push(rec);
    return new Promise((resolve, reject) => {{
      rec.resolve = resolve;
      if (rec.signal) {{
        rec.signal.addEventListener("abort", () => {{
          const e = new Error("Aborted");
          e.name = "AbortError";
          reject(e);
        }});
      }}
    }});
  }};

  {api_fetch_fn}
  {api_json_fn}

  // Test querySettings aborts previous AbortSignal
  let settingsScrollTimer = 0;
  let settingsQuerySeq = 0;
  let settingsQueryAbort = null;
  let lastSettingsQueryKey = "";
  let activeSettingsCat = "privacy";
  const SETTINGS_ROW_H = 62;
  const L = (a) => a;
  let replacedCount = 0;
  const mockList = {{
    scrollTop: 0,
    clientHeight: 600,
    replaceChildren: () => {{ replacedCount++; }}
  }};
  const mockSearchInput = {{ value: "dns" }};
  global.document = {{
    activeElement: null,
    getElementById: (id) => {{
      if (id === "settings-search") return mockSearchInput;
      if (id === "modal-rows-list") return mockList;
      return null;
    }},
    createDocumentFragment: () => ({{ appendChild: () => {{}} }}),
    createElement: () => ({{ style: {{}}, dataset: {{}}, className: "", textContent: "", appendChild: () => {{}} }})
  }};

  {query_settings_fn}

  const p1 = querySettings(true);
  mockSearchInput.value = "proxy";
  const p2 = querySettings(true);
  if (fetchCalls.length !== 2) throw new Error("Expected 2 querySettings fetches, got " + fetchCalls.length);
  if (!fetchCalls[0].signal || !fetchCalls[0].signal.aborted) {{
    throw new Error("First querySettings AbortSignal must be aborted when second starts");
  }}
  if (!fetchCalls[1].signal || fetchCalls[1].signal.aborted) {{
    throw new Error("Second querySettings AbortSignal must remain active");
  }}
  fetchCalls[1].resolve({{
    ok: true,
    status: 200,
    json: async () => ({{ rows: [], top_spacer_px: 0, bottom_spacer_px: 0 }})
  }});
  await Promise.all([p1, p2]);
  if (replacedCount !== 1) throw new Error("Only second querySettings should render, got " + replacedCount);

  // Test attachAutocompleteInput aborts previous AbortSignal on rapid calls and Escape
  const listeners = {{}};
  const mockInput = {{
    value: "git",
    selectionStart: 3,
    selectionEnd: 3,
    setSelectionRange: () => {{}},
    addEventListener: (evt, fn) => {{ (listeners[evt] = listeners[evt] || []).push(fn); }}
  }};
  const dropdownClasses = new Set();
  const mockDropdown = {{
    classList: {{
      contains: (c) => dropdownClasses.has(c),
      add: (c) => dropdownClasses.add(c),
      remove: (c) => dropdownClasses.delete(c)
    }},
    replaceChildren: () => {{}},
    appendChild: () => {{}},
    querySelectorAll: () => []
  }};
  global.document.activeElement = mockInput;
  global.window = {{ __sgOmniPrefs: {{}} }};
  let omniIdx = -1;
  let omniItems = [];
  const syncOverlayState = () => {{}};
  const buildBookmarkKeySet = () => new Set();
  const normalizeCanonicalUrlKey = (u) => u;
  const createOmniLeadingIconNode = () => ({{}});
  const createInlineStarSvg = () => ({{}});
  const labelForOmniKind = (k) => k;
  const mk = () => ({{ setAttribute: () => {{}}, appendChild: () => {{}}, addEventListener: () => {{}}, dataset: {{}} }});
  const activateOmniboxSuggestion = () => {{}};
  const openInternalPage = () => {{}};

  {attach_auto_fn}

  const autoCtrl = attachAutocompleteInput({{ inputEl: mockInput, dropdownEl: mockDropdown, isTopBar: true }});
  const baseCount = fetchCalls.length;
  // Trigger first fetch via ArrowDown (immediate fetchSuggestions)
  listeners.keydown[0]({{ key: "ArrowDown", preventDefault: () => {{}} }});
  if (fetchCalls.length !== baseCount + 1) throw new Error("Expected omnibox fetch 1");
  const sig1 = fetchCalls[baseCount].signal;
  if (!sig1 || sig1.aborted) throw new Error("First omnibox signal should be active");

  // Trigger second fetch -> must abort sig1
  mockInput.value = "github";
  listeners.keydown[0]({{ key: "ArrowDown", preventDefault: () => {{}} }});
  if (fetchCalls.length !== baseCount + 2) throw new Error("Expected omnibox fetch 2");
  if (!sig1.aborted) throw new Error("Second omnibox fetch must abort first AbortSignal");
  const sig2 = fetchCalls[baseCount + 1].signal;
  if (!sig2 || sig2.aborted) throw new Error("Second omnibox signal should be active");

  // Escape must abort sig2
  listeners.keydown[0]({{ key: "Escape", preventDefault: () => {{}} }});
  if (!sig2.aborted) throw new Error("Escape must abort in-flight omnibox AbortSignal");
  autoCtrl.closeDropdown();

  // =========================================================================
  // 3. renderTabs: zero querySelector on cached pills, coalesced rAF scroll, single FLIP timer
  // =========================================================================
  let pillQuerySelectorCalls = 0;
  let stripRectReads = 0;
  let stripScrollWidthReads = 0;
  let rafQueue = new Map();
  let nextRafId = 1;
  let canceledRafs = 0;
  global.requestAnimationFrame = (cb) => {{
    const id = nextRafId++;
    rafQueue.set(id, cb);
    return id;
  }};
  global.cancelAnimationFrame = (id) => {{
    if (rafQueue.delete(id)) canceledRafs++;
  }};

  const makeEl = (tag) => {{
    const classes = new Set();
    const el = {{
      tagName: tag.toUpperCase(),
      dataset: {{}},
      style: {{
        setProperty: () => {{}},
        removeProperty: () => {{}},
        transition: "",
        transform: ""
      }},
      children: [],
      isConnected: true,
      title: "",
      textContent: "",
      className: "",
      classList: {{
        toggle: (c, on) => {{ if (on) classes.add(c); else classes.delete(c); }},
        add: (c) => classes.add(c),
        remove: (c) => classes.delete(c),
        contains: (c) => classes.has(c)
      }},
      appendChild: (ch) => {{ el.children.push(ch); return ch; }},
      prepend: (ch) => {{ el.children.unshift(ch); }},
      replaceChildren: (...nodes) => {{ el.children = nodes; }},
      replaceWith: () => {{}},
      remove: () => {{}},
      addEventListener: () => {{}},
      setAttribute: () => {{}},
      querySelector: () => {{ pillQuerySelectorCalls++; return null; }},
      getBoundingClientRect: () => ({{ left: 500, right: 620 }})
    }};
    return el;
  }};

  const stripEl = {{
    children: [],
    isConnected: true,
    scrollLeft: 0,
    clientWidth: 300,
    get scrollWidth() {{ stripScrollWidthReads++; return 800; }},
    getBoundingClientRect: () => {{ stripRectReads++; return {{ left: 0, right: 300 }}; }},
    scrollTo: () => {{}},
    insertBefore: (node, ref) => {{
      const curIdx = stripEl.children.indexOf(node);
      if (curIdx >= 0) stripEl.children.splice(curIdx, 1);
      if (!ref) stripEl.children.push(node);
      else {{
        const idx = stripEl.children.indexOf(ref);
        if (idx >= 0) stripEl.children.splice(idx, 0, node);
        else stripEl.children.push(node);
      }}
    }}
  }};

  global.document = {{
    body: {{ classList: {{ contains: () => false }} }},
    getElementById: (id) => (id === "tabs-strip" ? stripEl : null),
    createElement: (tag) => makeEl(tag)
  }};
  global.window = {{ __v3: null }};

  const TAB_CLOSE_SVG = "";
  const TAB_LOADING_SPINNER_SVG = "";
  const TAB_AUDIO_ON_SVG = "";
  const TAB_AUDIO_MUTED_SVG = "";
  const toggleTabAudioMuted = () => {{}};
  const normalizeTabGroupContiguity = () => {{}};
  const syncTabDensityClasses = () => {{}};
  const syncOmnibarLayout = () => {{}};
  const updateRamStatusUI = () => {{}};
  const buildTabPillTooltip = (t) => t.title || "";
  const faviconSignatureForTab = (t) => `${{t.url}}|${{t.faviconUrl}}|0`;
  const createTabFaviconNode = () => makeEl("span");
  const findTabGroup = () => {{ throw new Error("renderTabs must NOT call linear findTabGroup()"); }};

  {pill_and_render_fns}

  // Initial render creates pills with cached _sgLabelEl / _sgIconEl
  bootInitialized = false;
  renderTabs(true);
  if (stripEl.children.length < 2) throw new Error("Expected tab pills rendered");

  // Reset counters and run 3 consecutive renderTabs(true) calls (tab switching without structure change)
  pillQuerySelectorCalls = 0;
  stripRectReads = 0;
  stripScrollWidthReads = 0;
  canceledRafs = 0;
  rafQueue.clear();
  bootInitialized = true;

  activeTabId = 2; renderTabs(true);
  activeTabId = 1; renderTabs(true);
  activeTabId = 2; renderTabs(true);

  if (pillQuerySelectorCalls !== 0) {{
    throw new Error("Expected 0 pill.querySelector calls during renderTabs, got " + pillQuerySelectorCalls);
  }}
  if (stripRectReads !== 0 || stripScrollWidthReads !== 0) {{
    throw new Error("Expected 0 synchronous layout reads in renderTabs(true), got rect=" + stripRectReads + " scrollW=" + stripScrollWidthReads);
  }}
  if (canceledRafs !== 2 || rafQueue.size !== 1) {{
    throw new Error("Expected 2 canceled rAFs and 1 pending coalesced rAF, got canceled=" + canceledRafs + " pending=" + rafQueue.size);
  }}
  // Flush the single coalesced rAF -> performs 1 layout measurement
  for (const cb of [...rafQueue.values()]) cb();
  if (stripRectReads !== 1 || stripScrollWidthReads !== 1) {{
    throw new Error("Expected exactly 1 deferred layout measurement in rAF, got rect=" + stripRectReads + " scrollW=" + stripScrollWidthReads);
  }}
}})().catch(err => {{ console.error(err); process.exit(1); }});
"##
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run OPT-07 runtime verification");
    assert!(
        output.status.success(),
        "Node behavioral test for OPT-07 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_06_main_menu_favicons_use_host_query_param() {
    let js = app_js();

    // Global invariant: handle_favicon_request expects `?host=<hostname>` (and optional `&icon=`),
    // never `?url=`, which triggers 400 Bad Request.
    assert!(
        !js.contains("/api/favicon?url="),
        "app.js must never call `/api/favicon?url=` (backend requires `?host=`)"
    );

    let main_menu = slice_between(
        &js,
        "// --- POPOVER 9: MAIN MENU",
        "// Section 5 — Zoom",
    );
    assert!(
        main_menu.contains("new URL(pageUrl).hostname.toLowerCase()")
            && main_menu.contains("\"/api/favicon?host=\" + encodeURIComponent(host)"),
        "main_menu must extract lowercase hostname inside try/catch and query `/api/favicon?host=`"
    );
    assert!(
        main_menu.contains("faviconApiUrl(ct.url, ct.faviconUrl)")
            && main_menu.contains("faviconApiUrl(bm.url)"),
        "main_menu recently closed tabs and bookmarks must both resolve favicons via faviconApiUrl"
    );

    // Behavioral Node check on extracted `faviconApiUrl` helper
    let helper_src = slice_between(&js, "const faviconApiUrl = ", "addExpandRow(\"history\",");
    let probe = format!(
        r#"{helper_src}
const cases = [
  [faviconApiUrl("https://Example.COM/path?a=1"), "/api/favicon?host=example.com"],
  [faviconApiUrl("http://Sub.Domain.Org:8080/x"), "/api/favicon?host=sub.domain.org"],
  [faviconApiUrl("https://Example.COM/page", "https://cdn.example.com/i.png"), "/api/favicon?host=example.com&icon=" + encodeURIComponent("https://cdn.example.com/i.png")],
  [faviconApiUrl("browser://settings"), ""],
  [faviconApiUrl("not-a-valid-url"), ""],
  [faviconApiUrl(""), ""],
];
for (const [actual, expected] of cases) {{
  if (actual !== expected) {{
    throw new Error(`faviconApiUrl mismatch: got ${{JSON.stringify(actual)}}, expected ${{JSON.stringify(expected)}}`);
  }}
}}
"#
    );
    let output = run_node_script(&probe)
        .expect("node must be installed to run BUG-06 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-06 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_26_refresh_vault_entries_locks_ui_on_x_vault_locked_header() {
    let js = app_js();
    let refresh_fn = slice_between(
        &js,
        "async function refreshVaultEntries() {",
        "async function copyVaultPassword(",
    );

    assert!(
        refresh_fn.contains("res.headers.get(\"X-Vault-Locked\") === \"1\""),
        "refreshVaultEntries must inspect X-Vault-Locked response header from /api/vault/list"
    );
    let header_pos = refresh_fn
        .find("res.headers.get(\"X-Vault-Locked\") === \"1\"")
        .expect("X-Vault-Locked check missing");
    let lock_pos = refresh_fn
        .find("await lockVaultUI(true);")
        .expect("refreshVaultEntries must await lockVaultUI(true) when locked");
    let json_pos = refresh_fn
        .find("const items = await res.json();")
        .expect("res.json() missing in refreshVaultEntries");
    assert!(
        header_pos < lock_pos && lock_pos < json_pos,
        "refreshVaultEntries must lock UI and return before parsing/rendering empty credential list"
    );

    // Runtime Node behavioral probe verifying locked vs unlocked empty responses
    let probe = format!(
        r#"
let lockCalls = [];
let appendedNodes = [];
let replacedCalls = 0;
let nextHeader = "1";
let nextItems = [];

const L = (en, _fr) => en;
const apiFetch = async (_url) => ({{
  ok: true,
  headers: {{ get: (k) => (k.toLowerCase() === "x-vault-locked" ? nextHeader : null) }},
  json: async () => nextItems
}});
const lockVaultUI = async (fromAutoLock) => {{ lockCalls.push(fromAutoLock); }};
const box = {{
  replaceChildren: () => {{ replacedCalls++; appendedNodes = []; }},
  appendChild: (node) => {{ appendedNodes.push(node); }}
}};
const document = {{
  getElementById: (id) => (id === "vault-entries" ? box : null),
  createElement: (tag) => ({{ tag, style: {{}}, textContent: "" }})
}};

let vaultRefreshInFlight = false;
{refresh_fn}

(async () => {{
  // 1. Auto-locked response (200 OK [] with X-Vault-Locked: 1) must invoke lockVaultUI(true) and NOT render empty state
  nextHeader = "1";
  nextItems = [];
  await refreshVaultEntries();
  if (lockCalls.length !== 1 || lockCalls[0] !== true) {{
    throw new Error("Expected lockVaultUI(true) to be called once, got: " + JSON.stringify(lockCalls));
  }}
  if (replacedCalls !== 0 || appendedNodes.length !== 0) {{
    throw new Error("Locked response must not touch #vault-entries or render empty state");
  }}

  // 2. Unlocked empty vault (200 OK [] with X-Vault-Locked: 0) must NOT lock UI and MUST render empty state
  lockCalls = [];
  nextHeader = "0";
  nextItems = [];
  await refreshVaultEntries();
  if (lockCalls.length !== 0) {{
    throw new Error("Unlocked empty vault must not trigger lockVaultUI");
  }}
  if (replacedCalls !== 1 || appendedNodes.length !== 1 || appendedNodes[0].textContent !== "No credentials saved yet.") {{
    throw new Error("Unlocked empty vault should render empty message, got: " + JSON.stringify(appendedNodes));
  }}
}})().catch(err => {{ console.error(err); process.exit(1); }});
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be installed to run BUG-26 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-26 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_01_open_popover_downloads_delegates_before_overlay_scrim() {
    let js = app_js();
    let open_pop_fn = slice_between(
        &js,
        "async function openPopover(kind) {",
        "async function openReaderPreview() {",
    );

    let delegate_pos = open_pop_fn
        .find("if (kind === \"downloads\" && typeof window.__sgOpenFloatingPopover === \"function\")")
        .expect("downloads floating popover delegation check missing in openPopover");
    let open_add_pos = open_pop_fn
        .find("pop.classList.add(\"open\");")
        .expect("pop.classList.add(\"open\") missing in openPopover");
    let sync_overlay_pos = open_pop_fn
        .find("syncOverlayState(false);")
        .expect("syncOverlayState(false) missing in openPopover");
    assert!(
        delegate_pos < open_add_pos && delegate_pos < sync_overlay_pos,
        "downloads delegation in openPopover must run BEFORE pop.classList.add(\"open\") and syncOverlayState(false)"
    );
    assert!(
        !open_pop_fn[open_add_pos..].contains("return;"),
        "openPopover must not return early after adding .open to #v3-popover-panel"
    );

    // Runtime Node behavioral probe executing extracted openPopover
    let probe = format!(
        r#"
let delegatedCalls = [];
let syncOverlayCalls = [];
let closeAllCalls = [];
let apiCalls = [];
let openAddCount = 0;

const classSet = new Set();
const pop = {{
  dataset: {{}},
  textContent: "",
  children: [],
  classList: {{
    contains: (c) => classSet.has(c),
    add: (c) => {{ if (c === "open") openAddCount++; classSet.add(c); }},
    remove: (c) => classSet.delete(c),
  }},
  appendChild: (node) => {{ pop.children.push(node); return node; }},
}};
const downloadsBtn = {{ id: "btn-v3-downloads" }};
const byId = (id) => (id === "v3-popover-panel" ? pop : id === "btn-v3-downloads" ? downloadsBtn : null);
const mk = (tag, cls, text) => ({{
  tag,
  className: cls || "",
  textContent: text || "",
  style: {{}},
  children: [],
  addEventListener: () => {{}},
  appendChild(c) {{ this.children.push(c); return c; }},
}});
const closeAllV3Popups = (silent) => {{
  closeAllCalls.push(silent);
  classSet.delete("open");
  syncOverlayState(!!silent);
}};
const syncOverlayState = (silent) => {{ syncOverlayCalls.push(silent); }};
const apiJson = async (url) => {{
  apiCalls.push(url);
  return {{ active_count: 1, queued_count: 0, records: [{{ filename: "a.bin", state: "done" }}] }};
}};
const getActiveTab = () => ({{ url: "https://singularity.browser" }});
const showToast = () => {{}};

const window = {{
  __sgOpenFloatingPopover: (anchor, kind, w, h, payload) => {{
    delegatedCalls.push({{ anchor, kind, w, h, payload }});
  }},
}};

{open_pop_fn}

(async () => {{
  // 1. Native floating popover available: openPopover("downloads") delegates cleanly
  //    without ever adding .open to #v3-popover-panel or calling syncOverlayState.
  await openPopover("downloads");
  if (delegatedCalls.length !== 1) {{
    throw new Error("Expected 1 delegated call, got: " + delegatedCalls.length);
  }}
  if (delegatedCalls[0].anchor !== downloadsBtn || delegatedCalls[0].kind !== "downloads" || delegatedCalls[0].w !== 410 || delegatedCalls[0].h !== 490) {{
    throw new Error("Unexpected delegation args: " + JSON.stringify(delegatedCalls[0]));
  }}
  if (openAddCount !== 0 || pop.classList.contains("open")) {{
    throw new Error("openPopover('downloads') must never add .open to #v3-popover-panel when delegating");
  }}
  if (syncOverlayCalls.length !== 0) {{
    throw new Error("openPopover('downloads') must never call syncOverlayState when delegating: " + JSON.stringify(syncOverlayCalls));
  }}
  if (closeAllCalls.length !== 0) {{
    throw new Error("openPopover('downloads') must not call closeAllV3Popups when delegating");
  }}
  if (apiCalls.length !== 0) {{
    throw new Error("openPopover('downloads') must not fetch inline /api/downloads/list when delegating");
  }}

  // 2. Fallback when __sgOpenFloatingPopover is unavailable: opens inline panel and fetches downloads
  window.__sgOpenFloatingPopover = undefined;
  await openPopover("downloads");
  if (!pop.classList.contains("open") || pop.dataset.kind !== "downloads") {{
    throw new Error("Fallback downloads popover should open #v3-popover-panel");
  }}
  if (syncOverlayCalls[syncOverlayCalls.length - 1] !== false) {{
    throw new Error("Fallback downloads popover should call syncOverlayState(false)");
  }}
  if (apiCalls.length !== 1 || apiCalls[0] !== "/api/downloads/list") {{
    throw new Error("Fallback downloads popover should fetch /api/downloads/list");
  }}
}})().catch(err => {{ console.error(err); process.exit(1); }});
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be installed to run BUG-01 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-01 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_05_password_split_menu_left_aligned_and_closes_on_outside_click_or_escape() {
    // 1. CSS invariants on .sg-split-btn-menu
    let css = read_ui_asset("assets/ui/styles.css");
    let menu_rule = slice_between(&css, ".sg-split-btn-menu {", ".sg-split-btn-menu.open");
    assert!(
        menu_rule.contains("left: 0;"),
        ".sg-split-btn-menu must align to left: 0 so it does not clip off the left edge of the popover"
    );
    assert!(
        !menu_rule.contains("right: 0;"),
        ".sg-split-btn-menu must not use right: 0 (clips at x = -128px inside overflow:hidden popover)"
    );
    assert!(
        menu_rule.contains("max-width: calc(100vw - 24px);"),
        ".sg-split-btn-menu must constrain max-width: calc(100vw - 24px) within popover bounds"
    );

    // 2. JS invariants in password_save popover
    let js = app_js();
    let pw_pop = slice_between(
        &js,
        "else if (kind === \"password_save\") {",
        "// --- POPOVER 3: BOOKMARK EDITOR",
    );
    assert!(
        pw_pop.contains("shell.addEventListener(\"pointerdown\""),
        "password_save popover must listen for pointerdown on shell to dismiss dropMenu"
    );
    assert!(
        pw_pop.contains("!splitWrap.contains(ev.target)"),
        "password_save pointerdown handler must ignore clicks inside splitWrap"
    );
    assert!(
        pw_pop.contains("ev.key === \"Escape\"")
            && pw_pop.contains("ev.stopPropagation()")
            && pw_pop.contains("dropMenu.classList.contains(\"open\")"),
        "password_save popover must close open dropMenu on Escape with stopPropagation()"
    );

    // 3. Node behavioral probe executing the actual listener block from password_save
    let handler_block = slice_between(
        pw_pop,
        "const closeDropMenu =",
        "let decisionInFlight = false;",
    );
    let probe = format!(
        r#"
function makeClassList() {{
  const set = new Set();
  return {{
    add: (c) => set.add(c),
    remove: (c) => set.delete(c),
    contains: (c) => set.has(c),
    toggle: (c) => (set.has(c) ? (set.delete(c), false) : (set.add(c), true))
  }};
}}
function makeNode(name, children = []) {{
  const listeners = {{}};
  return {{
    name,
    isConnected: true,
    classList: makeClassList(),
    addEventListener(type, fn, capture = false) {{
      const k = type + ":" + !!capture;
      (listeners[k] ||= []).push(fn);
    }},
    removeEventListener(type, fn, capture = false) {{
      const k = type + ":" + !!capture;
      listeners[k] = (listeners[k] || []).filter(f => f !== fn);
    }},
    dispatch(type, ev, capture = false) {{
      const k = type + ":" + !!capture;
      for (const fn of [...(listeners[k] || [])]) fn(ev);
    }},
    listenerCount(type, capture = false) {{
      return (listeners[type + ":" + !!capture] || []).length;
    }},
    contains(target) {{
      return target === this || children.includes(target);
    }}
  }};
}}

const arrowBtn = makeNode("arrowBtn");
const neverBtn = makeNode("neverBtn");
const dropMenu = makeNode("dropMenu", [neverBtn]);
const splitWrap = makeNode("splitWrap", [arrowBtn, dropMenu, neverBtn]);
const bodyArea = makeNode("bodyArea");
const shell = makeNode("shell", [splitWrap, bodyArea]);
const document = makeNode("document");

{handler_block}

// Open menu via arrowBtn click
arrowBtn.dispatch("click", {{ stopPropagation() {{}} }});
if (!dropMenu.classList.contains("open")) throw new Error("Expected dropMenu to open on arrowBtn click");

// Pointerdown inside splitWrap (e.g. neverBtn) must NOT close dropMenu
shell.dispatch("pointerdown", {{ target: neverBtn }});
if (!dropMenu.classList.contains("open")) throw new Error("pointerdown inside splitWrap must keep dropMenu open");

// Pointerdown outside splitWrap must close dropMenu
shell.dispatch("pointerdown", {{ target: bodyArea }});
if (dropMenu.classList.contains("open")) throw new Error("pointerdown outside splitWrap must close dropMenu");

// Reopen and press Escape -> closes dropMenu and stops propagation
arrowBtn.dispatch("click", {{ stopPropagation() {{}} }});
let stopped = false;
let prevented = false;
document.dispatch("keydown", {{
  key: "Escape",
  stopPropagation() {{ stopped = true; }},
  preventDefault() {{ prevented = true; }}
}}, true);
if (dropMenu.classList.contains("open")) throw new Error("Escape must close open dropMenu");
if (!stopped || !prevented) throw new Error("Escape with open dropMenu must call stopPropagation() and preventDefault()");

// Second Escape when closed must NOT stop propagation (allows popover to close)
stopped = false;
document.dispatch("keydown", {{
  key: "Escape",
  stopPropagation() {{ stopped = true; }},
  preventDefault() {{}}
}}, true);
if (stopped) throw new Error("Escape when dropMenu is closed must not stopPropagation()");

// Disconnected shell self-cleans document listener
shell.isConnected = false;
document.dispatch("keydown", {{ key: "Escape", stopPropagation() {{}}, preventDefault() {{}} }}, true);
if (document.listenerCount("keydown", true) !== 0) throw new Error("Disconnected shell must remove keydown listener");
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be installed to run BUG-05 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-05 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_07_open_floating_popover_fallback_syncs_overlay_scrim() {
    let js = app_js();

    // 1. window.__v3 must expose syncOverlayState so cross-IIFE callers (openFloatingPopover) can invoke it
    let v3_exports = slice_between(&js, "window.__v3 = {", "toggleActiveMute:");
    assert!(
        v3_exports.contains("syncOverlayState,"),
        "window.__v3 must export syncOverlayState"
    );

    // 2. Non-native fallback path of openFloatingPopover must call syncOverlayState(false) AFTER pop.classList.add("open")
    let fallback_block = slice_between(
        &js,
        "// Non-native fallback: render same UI inline inside #v3-popover-panel positioned near anchor",
        "window.__sgOpenFloatingPopover = openFloatingPopover;",
    );
    let add_open_pos = fallback_block
        .find("pop.classList.add(\"open\");")
        .expect("pop.classList.add(\"open\") missing in openFloatingPopover fallback");
    let sync_pos = fallback_block
        .find("if (window.__v3 && window.__v3.syncOverlayState) window.__v3.syncOverlayState(false);")
        .expect("window.__v3.syncOverlayState(false) missing in openFloatingPopover fallback");
    assert!(
        add_open_pos < sync_pos,
        "openFloatingPopover fallback must call window.__v3.syncOverlayState(false) AFTER pop.classList.add(\"open\")"
    );

    // 3. Runtime Node behavioral probe: non-native fallback activates both #v3-popover-panel and #v3-overlay-scrim
    let sync_fn = slice_between(&js, "function syncOverlayState(silent) {", "function openInternalPage(");
    let close_fn = slice_between(&js, "function closeAllV3Popups(silent) {", "const SVG_NS =");
    let open_fn = slice_between(
        &js,
        "function openFloatingPopover(anchorEl, kind, width, height, payload, opts) {",
        "window.__sgOpenFloatingPopover = openFloatingPopover;",
    );

    let probe = format!(
        r#"
function makeClassList() {{
  const set = new Set();
  return {{
    add: (c) => set.add(c),
    remove: (c) => set.delete(c),
    contains: (c) => set.has(c),
    toggle: (c, force) => (force ? set.add(c) : set.delete(c)),
  }};
}}
function makeEl() {{
  return {{ classList: makeClassList(), dataset: {{}}, style: {{}} }};
}}
const els = {{
  "omnibox-dropdown": makeEl(),
  "ntp-omnibox-dropdown": makeEl(),
  "command-palette-modal": makeEl(),
  "tab-search-modal": makeEl(),
  "v3-popover-panel": makeEl(),
  "v3-overlay-scrim": makeEl(),
}};
const byId = (id) => els[id] || null;
const anyOverlayActive = () => els["v3-popover-panel"].classList.contains("open");
const ipcLog = [];
const sendNativeIpc = (msg) => ipcLog.push(msg);
const hasNativeIpc = () => false;
const document = {{ activeElement: null }};
const isOmnibarActivelyEditing = () => false;
let paletteDebounceTimer = 0;
let paletteAbort = null;
let omniIdx = -1;
let currentLang = "en";
let activeSurfaceMode = "dark";
let activeThemeId = "obsidian";
let currentPopoverKind = "";
let currentPopoverPayload = null;
const rendered = [];
const renderPopoverContent = (pop, kind, payload) => rendered.push({{ pop, kind, payload }});
const window = {{ innerWidth: 1280, innerHeight: 800, __v3: {{}} }};

{sync_fn}
{close_fn}
window.__v3.closeAllV3Popups = closeAllV3Popups;
window.__v3.syncOverlayState = syncOverlayState;
{open_fn}

openFloatingPopover(null, "downloads", 340, 360, {{}}, {{}});
if (!els["v3-popover-panel"].classList.contains("open")) {{
  throw new Error("Expected #v3-popover-panel to have .open");
}}
if (!els["v3-overlay-scrim"].classList.contains("open")) {{
  throw new Error("Expected #v3-overlay-scrim to have .open after fallback openFloatingPopover");
}}
if (rendered.length !== 1 || rendered[0].kind !== "downloads") {{
  throw new Error("Expected renderPopoverContent to be called for downloads");
}}

// Outside scrim click calls closeAllV3Popups(false) -> closes both popover and scrim
window.__v3.closeAllV3Popups(false);
if (els["v3-popover-panel"].classList.contains("open") || els["v3-overlay-scrim"].classList.contains("open")) {{
  throw new Error("Expected outside dismiss to close both #v3-popover-panel and #v3-overlay-scrim");
}}
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be installed to run BUG-07 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-07 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_11_update_prompt_anchors_bottom_right_in_js_and_fallback() {
    let js = app_js();

    let update_block = slice_between(
        &js,
        "window.__sgScheduleStartupUpdateCheck = () => {",
        "// 9. WIRE ALL NEW TOOLBAR",
    );
    assert!(
        update_block.contains("openFloatingPopover(null, \"update_prompt\"")
            && update_block.contains("anchorCorner: \"bottom_right\""),
        "startup auto-update popup must pass `anchorCorner: \"bottom_right\"` to openFloatingPopover"
    );

    let open_pop_fn = slice_between(
        &js,
        "function openFloatingPopover(",
        "window.__sgOpenFloatingPopover = openFloatingPopover;",
    );
    assert!(
        open_pop_fn.contains("anchor_corner: anchorCorner"),
        "openFloatingPopover must forward `anchor_corner` in native IPC payload"
    );

    let probe = format!(
        r#"
let nativeEnabled = true;
const sent = [];
const currentLang = "en";
const activeSurfaceMode = "dark";
const activeThemeId = "default";
let currentPopoverKind = null;
let currentPopoverPayload = null;
let rendered = null;

const window = {{
  innerWidth: 1280,
  innerHeight: 80,
  __v3: {{ closeAllV3Popups: () => {{}} }}
}};
const popEl = {{
  dataset: {{}},
  style: {{}},
  classList: {{
    _set: new Set(),
    contains(c) {{ return this._set.has(c); }},
    add(c) {{ this._set.add(c); }},
    remove(c) {{ this._set.delete(c); }}
  }}
}};
const byId = (id) => (id === "v3-popover-panel" ? popEl : null);
const hasNativeIpc = () => nativeEnabled;
const sendNativeIpc = (msg) => sent.push(msg);
const renderPopoverContent = (_el, kind, payload) => {{ rendered = {{ kind, payload }}; }};

{open_pop_fn}

// 1. Native bar-only mode (innerHeight = 80): must send anchor_corner: "bottom_right"
openFloatingPopover(null, "update_prompt", 360, 126, {{ latest_version: "2.0.0" }}, {{
  anchorCorner: "bottom_right",
  anchorX: 904,
  anchorY: 88,
  autoDismiss: false,
  forceReopen: true
}});
if (sent.length !== 1 || sent[0].cmd !== "open_floating_popover" || sent[0].anchor_corner !== "bottom_right" || sent[0].auto_dismiss !== false) {{
  throw new Error("Expected native IPC with anchor_corner=bottom_right, got: " + JSON.stringify(sent));
}}
// 2. Native mode without anchorCorner: must omit anchor_corner for backwards compatibility
openFloatingPopover(null, "adblock", 340, 360, {{}}, {{ anchorX: 100, anchorY: 82 }});
if ("anchor_corner" in sent[1]) {{
  throw new Error("Expected anchor_corner to be omitted when unset, got: " + JSON.stringify(sent[1]));
}}
// 3. Web fallback mode with tall viewport: pins to bottom-right
nativeEnabled = false;
window.innerHeight = 800;
openFloatingPopover(null, "update_prompt", 360, 126, {{ latest_version: "2.0.0" }}, {{
  anchorCorner: "bottom_right",
  autoDismiss: false,
  forceReopen: true
}});
if (popEl.style.right !== "16px" || popEl.style.bottom !== "16px" || popEl.style.left !== "auto" || popEl.style.top !== "auto") {{
  throw new Error("Expected web fallback bottom-right pinning, got: " + JSON.stringify(popEl.style));
}}

// 4. Web fallback mode with short viewport: falls back to top/left positioning
window.innerHeight = 180;
openFloatingPopover(null, "update_prompt", 360, 126, {{ latest_version: "2.0.0" }}, {{
  anchorCorner: "bottom_right",
  autoDismiss: false,
  forceReopen: true
}});
if (popEl.style.bottom !== "auto" || popEl.style.top !== "88px") {{
  throw new Error("Expected short viewport fallback to top/left, got: " + JSON.stringify(popEl.style));
}}
"#
    );
    let output = run_node_script(&probe)
        .expect("node must be installed to run BUG-11 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-11 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_16_group_editor_bar_closes_on_window_blur_and_viewport_sync() {
    let js = app_js();
    // 1. wireGroupEditor must register a window blur listener closing #group-editor-bar when open
    let wire_group_editor = slice_between(
        &js,
        "function closeGroupEditor() {",
        "// Clean monogram letter-badge fallbacks",
    );
    assert!(
        wire_group_editor.contains("window.addEventListener(\"blur\", () => {"),
        "wireGroupEditor must register a window blur listener to dismiss #group-editor-bar when clicking in a child CEF HWND"
    );
    let blur_block = slice_between(
        wire_group_editor,
        "window.addEventListener(\"blur\", () => {",
        "})();",
    );
    assert!(
        blur_block.contains("document.getElementById(\"group-editor-bar\")")
            && blur_block.contains("bar.classList.contains(\"open\")")
            && blur_block.contains("closeGroupEditor();"),
        "window blur listener must check #group-editor-bar.classList.contains(\"open\") and call closeGroupEditor()"
    );
    // 2. syncViewportToActiveTab must close #group-editor-bar when open
    let sync_vp = slice_between(
        &js,
        "function syncViewportToActiveTab(actionMode, opts) {",
        "function openBackgroundLazyTab(",
    );
    assert!(
        sync_vp.contains("document.getElementById(\"group-editor-bar\")")
            && sync_vp.contains("groupEditorBar.classList.contains(\"open\")")
            && sync_vp.contains("closeGroupEditor();"),
        "syncViewportToActiveTab must close #group-editor-bar when open"
    );
    // 3. Runtime Node behavioral probe on extracted closeGroupEditor + wireGroupEditor
    let probe = format!(
        r#"
const IS_POPOVER_MODE = false;
let editingGroupId = null;
let persistCalls = [];
let winListeners = {{}};
let docListeners = {{}};
let barOpen = false;
const insideChild = {{ id: "color-dot" }};
const outsideEl = {{ id: "outside" }};

const bar = {{
  classList: {{
    contains: (c) => c === "open" && barOpen,
    remove: (c) => {{ if (c === "open") barOpen = false; }},
    add: (c) => {{ if (c === "open") barOpen = true; }}
  }},
  contains: (node) => node === bar || node === insideChild
}};
const inp = {{
  value: "",
  addEventListener: () => {{}}
}};
const document = {{
  getElementById: (id) => (id === "group-editor-bar" ? bar : id === "group-editor-name" ? inp : null),
  addEventListener: (ev, fn) => {{ (docListeners[ev] ||= []).push(fn); }}
}};
const window = {{
  addEventListener: (ev, fn) => {{ (winListeners[ev] ||= []).push(fn); }}
}};
const findTabGroup = () => null;
const renderTabs = () => {{}};
const ungroupTabs = () => {{}};
const persistOpenTabsIfEnabled = (debounced) => {{ persistCalls.push(debounced); }};

{wire_group_editor}

if (!Array.isArray(winListeners.blur) || winListeners.blur.length !== 1) {{
  throw new Error("Expected exactly 1 window blur listener from wireGroupEditor");
}}

// a) Blur when closed is a no-op
barOpen = false;
editingGroupId = null;
winListeners.blur.forEach((fn) => fn());
if (persistCalls.length !== 0) {{
  throw new Error("Blur while closed must not persist");
}}

// b) Blur while open (e.g. click into child CEF HWND) closes #group-editor-bar and resets editingGroupId
barOpen = true;
editingGroupId = "grp-42";
winListeners.blur.forEach((fn) => fn());
if (barOpen !== false || editingGroupId !== null) {{
  throw new Error("window blur must close #group-editor-bar and clear editingGroupId");
}}
if (persistCalls.length !== 1 || persistCalls[0] !== false) {{
  throw new Error("window blur closing open bar must flush persistOpenTabsIfEnabled(false)");
}}

// c) Mousedown inside bar keeps it open; mousedown outside closes it
persistCalls = [];
barOpen = true;
editingGroupId = "grp-43";
docListeners.mousedown.forEach((fn) => fn({{ target: insideChild }}));
if (barOpen !== true || editingGroupId !== "grp-43") {{
  throw new Error("mousedown inside #group-editor-bar must not close it");
}}
docListeners.mousedown.forEach((fn) => fn({{ target: outsideEl }}));
if (barOpen !== false || editingGroupId !== null) {{
  throw new Error("mousedown outside #group-editor-bar must close it");
}}
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be installed to run BUG-16 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-16 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_02_custom_select_overlay_sync_tabindex_and_escape() {
    let js = app_js();

    // 1. anyOverlayActive() detects open custom select menus (.sg-select-menu.open)
    let overlay_fn = slice_between(
        &js,
        "function anyOverlayActive() {",
        "async function checkNavigationAllowed(",
    );
    assert!(
        overlay_fn.contains("!!document.querySelector(\".sg-select-menu.open\")"),
        "anyOverlayActive() must check !!document.querySelector(\".sg-select-menu.open\")"
    );

    // 2. closeAllCustomSelectMenus() syncs overlay state when closing in main window mode
    let close_fn = slice_between(
        &js,
        "function closeAllCustomSelectMenus() {",
        "function syncCustomSelectLabel(",
    );
    assert!(
        close_fn.contains(
            "if (!IS_POPOVER_MODE && window.__v3 && typeof window.__v3.syncOverlayState === \"function\")"
        ) && close_fn.contains("window.__v3.syncOverlayState(false);"),
        "closeAllCustomSelectMenus() must call window.__v3.syncOverlayState(false) when !IS_POPOVER_MODE"
    );

    // 3. upgradeSingleSelect() sets sel.tabIndex = -1, syncs overlay in openMenu(), and stops Escape propagation
    let upgrade_fn = slice_between(
        &js,
        "function upgradeSingleSelect(sel) {",
        "function upgradeAllNativeSelects(",
    );
    assert!(
        upgrade_fn.contains("sel.tabIndex = -1;"),
        "upgradeSingleSelect() must set sel.tabIndex = -1 to prevent double Tab-stop"
    );
    let open_menu_fn = slice_between(
        upgrade_fn,
        "const openMenu = () => {",
        "trigger.addEventListener(\"click\"",
    );
    assert!(
        open_menu_fn.contains(
            "if (!IS_POPOVER_MODE && window.__v3 && typeof window.__v3.syncOverlayState === \"function\")"
        ) && open_menu_fn.contains("window.__v3.syncOverlayState(false);"),
        "openMenu() must call window.__v3.syncOverlayState(false) when !IS_POPOVER_MODE"
    );
    assert!(
        upgrade_fn.contains("else if (e.key === \"Escape\" && activeOpenSelectMenu)")
            && upgrade_fn.contains("e.preventDefault();")
            && upgrade_fn.contains("e.stopPropagation();"),
        "trigger Escape handler must preventDefault() and stopPropagation() when activeOpenSelectMenu is open"
    );

    // 4. Runtime Node behavioral probe on extracted anyOverlayActive + custom select upgrader
    let select_section = slice_between(
        &js,
        "let activeOpenSelectMenu = null;",
        "// 8. STATE SYNC & STARTUP AUTO-UPDATE CHECK",
    );
    let probe = format!(
        r#"
const IS_POPOVER_MODE = false;
const syncCalls = [];
const docListeners = [];
const winListeners = [];
const makeClassList = () => {{
  const set = new Set();
  return {{
    add: (...cs) => cs.forEach((c) => c && set.add(c)),
    remove: (...cs) => cs.forEach((c) => set.delete(c)),
    contains: (c) => set.has(c)
  }};
}};
const makeEl = (tag, cls, txt) => {{
  const listeners = {{}};
  const node = {{
    tagName: tag.toUpperCase(),
    classList: makeClassList(),
    dataset: {{}},
    style: {{ setProperty: () => {{}} }},
    children: [],
    isConnected: false,
    parentNode: null,
    textContent: txt || "",
    setAttribute: () => {{}},
    appendChild(child) {{
      child.parentNode = this;
      child.isConnected = this.isConnected;
      this.children.push(child);
      return child;
    }},
    insertBefore(newNode, refNode) {{
      newNode.parentNode = this;
      newNode.isConnected = this.isConnected;
      this.children.push(newNode);
      return newNode;
    }},
    replaceChildren(frag) {{ this.children = frag.children ? frag.children.slice() : []; }},
    getBoundingClientRect: () => ({{ left: 40, top: 82, bottom: 108, width: 180 }}),
    addEventListener(ev, fn) {{ (listeners[ev] ||= []).push(fn); }},
    dispatch(ev, payload) {{ (listeners[ev] || []).forEach((fn) => fn(payload)); }},
    dispatchEvent: () => {{}},
    remove() {{ this.isConnected = false; }}
  }};
  if (cls) cls.split(/\s+/).forEach((c) => node.classList.add(c));
  return node;
}};
const el = (tag, cls, txt) => makeEl(tag, cls, txt);
const body = makeEl("body", "");
body.isConnected = true;
const anyModalOpen = () => false;
const document = {{
  body,
  getElementById: () => null,
  querySelector: (selector) => {{
    if (selector === ".sg-select-menu.open") {{
      return body.children.find((c) => c.classList.contains("sg-select-menu") && c.classList.contains("open")) || null;
    }}
    return null;
  }},
  querySelectorAll: () => [],
  createElementNS: (_ns, tag) => makeEl(tag, ""),
  createDocumentFragment: () => ({{ children: [], appendChild(c) {{ this.children.push(c); }} }}),
  addEventListener: (ev, fn, cap) => docListeners.push({{ ev, fn, cap: !!cap }})
}};
const window = {{
  innerWidth: 1280,
  innerHeight: 112,
  __v3: {{
    syncOverlayState: (silent) => syncCalls.push({{ silent, active: anyOverlayActive() }})
  }},
  addEventListener: (ev, fn) => winListeners.push({{ ev, fn }})
}};

{overlay_fn}
{select_section}

const host = makeEl("div", "split-view-bar");
body.appendChild(host);
const sel = makeEl("select", "split-tab-select");
sel.options = [
  {{ value: "1", textContent: "Tab 1", selected: true }},
  {{ value: "2", textContent: "Tab 2", selected: false }}
];
sel.selectedIndex = 0;
sel.value = "1";
host.appendChild(sel);

upgradeSingleSelect(sel);
if (sel.tabIndex !== -1) {{
  throw new Error("Expected sel.tabIndex === -1, got: " + sel.tabIndex);
}}
if (anyOverlayActive() !== false) {{
  throw new Error("Expected anyOverlayActive() === false before open");
}}

// Open menu -> .sg-select-menu.open is present, anyOverlayActive() === true, syncOverlayState(false) called
sel.__sgSelectUi.trigger.dispatch("click", {{ stopPropagation: () => {{}} }});
if (anyOverlayActive() !== true) {{
  throw new Error("Expected anyOverlayActive() === true when custom select menu is open");
}}
if (syncCalls.length !== 1 || syncCalls[0].silent !== false || syncCalls[0].active !== true) {{
  throw new Error("Expected syncOverlayState(false) with active=true on open, got: " + JSON.stringify(syncCalls));
}}

// Overlay HWND height expansion fires window resize with same innerWidth -> must NOT close menu
window.innerHeight = 900;
winListeners.filter((l) => l.ev === "resize").forEach((l) => l.fn());
if (anyOverlayActive() !== true) {{
  throw new Error("Height-only resize during bar-only overlay expansion must not close menu");
}}

// Escape while open -> closes menu, calls preventDefault + stopPropagation, syncOverlayState(false) with active=false
let prevented = false;
let stopped = false;
const escEvt = {{
  key: "Escape",
  preventDefault: () => {{ prevented = true; }},
  stopPropagation: () => {{ stopped = true; }}
}};
docListeners.filter((l) => l.ev === "keydown" && l.cap).forEach((l) => l.fn(escEvt));
if (!prevented || !stopped) {{
  throw new Error("Expected Escape to call preventDefault() and stopPropagation() while select menu is open");
}}
if (anyOverlayActive() !== false) {{
  throw new Error("Expected anyOverlayActive() === false after Escape closes select menu");
}}
if (syncCalls.length !== 2 || syncCalls[1].silent !== false || syncCalls[1].active !== false) {{
  throw new Error("Expected syncOverlayState(false) with active=false on close, got: " + JSON.stringify(syncCalls));
}}

// Escape while closed -> must NOT stopPropagation or re-call syncOverlayState
let prevented2 = false;
let stopped2 = false;
const escEvt2 = {{
  key: "Escape",
  preventDefault: () => {{ prevented2 = true; }},
  stopPropagation: () => {{ stopped2 = true; }}
}};
docListeners.filter((l) => l.ev === "keydown" && l.cap).forEach((l) => l.fn(escEvt2));
sel.__sgSelectUi.trigger.dispatch("keydown", escEvt2);
if (prevented2 || stopped2 || syncCalls.length !== 2) {{
  throw new Error("Escape while menu closed must not swallow event or call syncOverlayState");
}}
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be installed to run BUG-02 custom select behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-02 custom select failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_14_per_tab_zoom_syncs_current_zoom_and_main_menu_indicator() {
    let js = app_js();

    // 1. currentZoomPct must be declared once in outer scope (never shadowed inside Phase 3 IIFE)
    assert_eq!(
        js.matches("let currentZoomPct = 100;").count(),
        1,
        "currentZoomPct must have a single outer-scope declaration shared across __singularitySyncWeb, syncViewportToActiveTab, and main_menu"
    );
    let phase3_body = slice_between(
        &js,
        "(function initSingularityPhase3Controller() {",
        "function setBoundedMapEntry(",
    );
    assert!(
        !phase3_body.contains("let currentZoomPct"),
        "initSingularityPhase3Controller must not shadow outer currentZoomPct"
    );

    // 2. __singularitySyncWeb msg.zoom_pct branch must update targetTab.zoomPct, currentZoomPct,
    //    and invoke window.__sgPatchMainMenuZoom BEFORE `return;`
    let zoom_sync_block = slice_between(
        &js,
        "if (typeof msg.zoom_pct === \"number\") {",
        "if (msg.drm_fallback === true) {",
    );
    let return_pos = zoom_sync_block
        .find("return;")
        .expect("msg.zoom_pct branch must end with return;");
    let before_return = &zoom_sync_block[..return_pos];
    assert!(
        before_return.contains("if (targetTab) targetTab.zoomPct = msg.zoom_pct;"),
        "msg.zoom_pct handler must update targetTab.zoomPct before return"
    );
    assert!(
        before_return.contains("currentZoomPct = msg.zoom_pct;"),
        "msg.zoom_pct handler must update currentZoomPct before return"
    );
    assert!(
        before_return.contains("window.__sgPatchMainMenuZoom(msg.zoom_pct);"),
        "msg.zoom_pct handler must sync open main_menu zoom indicator before return"
    );

    // 3. syncViewportToActiveTab must restore currentZoomPct from active tab.zoomPct (default 100)
    let sync_vp = slice_between(
        &js,
        "function syncViewportToActiveTab(actionMode, opts) {",
        "function openBackgroundLazyTab(",
    );
    assert!(
        sync_vp.contains("currentZoomPct = (tab && typeof tab.zoomPct === \"number\") ? tab.zoomPct : 100;"),
        "syncViewportToActiveTab must sync currentZoomPct from active tab.zoomPct"
    );

    // 4. btn-main-menu must pass per-tab zoomPct/zoom_pct when opening main_menu popover
    let menu_btn = slice_between(
        &js,
        "byId(\"btn-main-menu\")?.addEventListener(\"click\",",
        "byId(\"btn-ntp-bm-overflow\")?.addEventListener(",
    );
    assert!(
        menu_btn.contains("(activeTab && typeof activeTab.zoomPct === \"number\") ? activeTab.zoomPct : currentZoomPct")
            && menu_btn.contains("zoomPct: activeZoomPct")
            && menu_btn.contains("zoom_pct: activeZoomPct"),
        "#btn-main-menu must pass active tab's zoomPct to main_menu popover"
    );

    // 5. main_menu zoom controls must assign #sg-menu-zoom-val and guard fake +/-10% fallback behind !hasNativeIpc()
    let menu_zoom = slice_between(
        &js,
        "// Section 5 — Zoom (- 100 % + | ⛶)",
        "// Section 6 — Print, Find, Reader, More tools",
    );
    assert!(
        menu_zoom.contains("zVal.id = \"sg-menu-zoom-val\";"),
        "main_menu zoom readout must have id=\"sg-menu-zoom-val\""
    );
    assert_eq!(
        menu_zoom.matches("if (!hasNativeIpc()) {").count(),
        2,
        "main_menu +/- click handlers must only apply local +/-10% fallback when !hasNativeIpc()"
    );

    // 6. Runtime Node behavioral probe verifying msg.zoom_pct + patchMainMenuZoomDom + updateFloatingPopoverPayload
    let helpers_slice = slice_between(
        &js,
        "function updateFloatingPopoverPayload(kind, patch) {",
        "async function renderPopoverContent(root, kind, payload) {",
    );
    let probe = format!(
        r#"
const IS_POPOVER_MODE = false;
let nativeMode = false;
let activeTabId = 1;
let currentZoomPct = 100;
let tabs = [
  {{ id: 1, url: "https://a.example" }},
  {{ id: 2, url: "https://b.example" }}
];
let currentPopoverKind = "main_menu";
let currentPopoverPayload = {{ zoom_pct: 100, zoomPct: 100 }};
let lastMainMenuPopoverPayload = null;
let mainMenuZoomSyncPendingAt = 0;
const reopened = [];
const toasts = [];
const zValEl = {{ id: "sg-menu-zoom-val", textContent: "100 %" }};
const popPanel = {{
  dataset: {{ kind: "main_menu" }},
  classList: {{ contains: (c) => c === "open" }}
}};
const byId = (id) => (id === "sg-menu-zoom-val" ? zValEl : id === "v3-popover-panel" ? popPanel : null);
const document = {{ querySelector: () => null }};
const window = {{}};
const hasNativeIpc = () => nativeMode;
const openFloatingPopover = (_a, kind, _w, _h, payload, opts) => reopened.push({{ kind, payload, opts }});
const L = (en) => en;
const showToast = (msg) => toasts.push(msg);

{helpers_slice}

function handleZoomSync(msg) {{
  {zoom_sync_block}
}}

// a) Active tab zoom update updates tab.zoomPct, currentZoomPct, and fallback DOM label
handleZoomSync({{ zoom_pct: 125 }});
if (tabs[0].zoomPct !== 125 || currentZoomPct !== 125) {{
  throw new Error("Expected active tab zoomPct=125 and currentZoomPct=125, got " + JSON.stringify({{ tab: tabs[0], currentZoomPct }}));
}}
if (zValEl.textContent !== "125 %" || currentPopoverPayload.zoomPct !== 125) {{
  throw new Error("Expected open main_menu fallback label patched to 125 %, got " + zValEl.textContent);
}}

// b) Background tab zoom update updates ONLY tab 2 without mutating active currentZoomPct
handleZoomSync({{ tab_id: 2, zoom_pct: 75 }});
if (tabs[1].zoomPct !== 75 || currentZoomPct !== 125) {{
  throw new Error("Background tab zoom must not overwrite active currentZoomPct");
}}

// c) Native mode with pending main_menu zoom action forwards __patch_zoom_only payload to floating popover
nativeMode = true;
lastMainMenuPopoverPayload = {{ zoom_pct: 125, zoomPct: 125, bookmarks: [] }};
mainMenuZoomSyncPendingAt = Date.now();
handleZoomSync({{ tab_id: 1, zoom_pct: 150 }});
if (tabs[0].zoomPct !== 150 || currentZoomPct !== 150) {{
  throw new Error("Expected tab 1 zoomPct=150");
}}
if (reopened.length !== 1 || !reopened[0].payload.__patch_zoom_only || reopened[0].payload.zoomPct !== 150) {{
  throw new Error("Expected native main_menu popover patch dispatch, got " + JSON.stringify(reopened));
}}
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be installed to run BUG-14 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-14 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_17_centralized_closed_tab_resource_and_split_view_cleanup() {
    let js = app_js();

    // 1. Verify cleanupClosedTabResources helper and local image release options
    let img_helpers = slice_between(
        &js,
        "function isInternalImageUrl(url) {",
        "function applyImageViewerTransform(noAnim) {",
    );
    let cleanup_fn = slice_between(
        &js,
        "function cleanupClosedTabResources(",
        "function applyImageViewerTransform(noAnim) {",
    );
    assert!(
        cleanup_fn.contains("keepLocalImage = false")
            && cleanup_fn.contains("releaseLocalImageForTab(tab")
            && cleanup_fn.contains("window.__sgCleanupTabTelemetry(tab.id)")
            && cleanup_fn.contains("window.__v3.onTabClosedInSplit(tab.id)"),
        "cleanupClosedTabResources must handle local image release, tab telemetry cleanup, and Split View cleanup"
    );

    // 2. Verify all 5 close/detach paths invoke cleanupClosedTabResources
    let close_group_fn = slice_between(
        &js,
        "function closeTabGroup(groupId) {",
        "function openGroupEditor(groupId) {",
    );
    assert!(
        close_group_fn.matches("cleanupClosedTabResources(m);").count() >= 2,
        "closeTabGroup must call cleanupClosedTabResources(m) in both empty-tabs and non-empty-tabs branches"
    );

    let detach_fn = slice_between(
        &js,
        "function removeDetachedTabFromList(tabId) {",
        "function openNewBrowserWindow() {",
    );
    assert!(
        detach_fn
            .matches("cleanupClosedTabResources(detachedTab, { keepServerMedia: true });")
            .count()
            == 2,
        "removeDetachedTabFromList must call cleanupClosedTabResources with keepServerMedia: true in both single-tab and multi-tab paths"
    );

    let close_other_case = slice_between(&js, "case \"close_other_tabs\": {", "case \"close_tabs_right\": {");
    assert!(
        close_other_case.contains("cleanupClosedTabResources(t);"),
        "close_other_tabs must call cleanupClosedTabResources for each closed tab"
    );

    let close_right_case = slice_between(&js, "case \"close_tabs_right\": {", "case \"open_settings\":");
    assert!(
        close_right_case.contains("cleanupClosedTabResources(removed[i]);"),
        "close_tabs_right must call cleanupClosedTabResources for each closed tab"
    );

    let close_tab_fn = slice_between(&js, "function closeTab(id) {", "function openHomeInActiveTab() {");
    assert!(
        close_tab_fn.contains("cleanupClosedTabResources(closedSnapshot);")
            && close_tab_fn.contains("cleanupClosedTabResources(closedTab);"),
        "closeTab must call cleanupClosedTabResources in both single-tab reset and multi-tab removal branches"
    );

    let on_tab_closed_split_fn = slice_between(
        &js,
        "function onTabClosedInSplit(closedId) {",
        "byId(\"split-left-ctrl\")?.addEventListener(",
    );

    // 3. Runtime Node behavioral probe exercising all 5 paths end-to-end
    let probe = format!(
        r#"
const localImageRegistry = new Map();
let revokedUrls = [];
let ipcCalls = [];
let telemetryCleaned = [];
let splitApplyCalls = 0;
let splitActive = true;
let splitLeftTabId = null;
let splitRightTabId = null;
let tabs = [];
let tabGroups = [];
let editingGroupId = null;
let activeTabId = 1;
let nextTabId = 100;
let privateMode = false;

const URL = {{
  revokeObjectURL: (u) => revokedUrls.push(u)
}};
const L = (en) => en;
const sendNativeIpc = (msg) => ipcCalls.push(msg);
const pushClosedTab = () => {{}};
const pruneEmptyGroups = () => {{}};
const findTabGroup = () => null;
const closeGroupEditor = () => {{ editingGroupId = null; }};
const syncViewportToActiveTab = () => {{}};
const focusSearchForNewTab = () => {{}};
const renderTabs = () => {{}};
const persistOpenTabsIfEnabled = () => {{}};
const applySplitLayoutNow = () => {{ splitApplyCalls++; }};

{on_tab_closed_split_fn}

const window = {{
  __sgCleanupTabTelemetry: (id) => telemetryCleaned.push(id),
  __v3: {{ onTabClosedInSplit }}
}};

{img_helpers}
{close_group_fn}
{detach_fn}
{close_tab_fn}

function runCtxAction(action, tabId) {{
  switch (action) {{
    {close_other_case}
    {close_right_case}
  }}
}}

function resetState() {{
  localImageRegistry.clear();
  revokedUrls = [];
  ipcCalls = [];
  telemetryCleaned = [];
  splitApplyCalls = 0;
  splitActive = true;
  splitLeftTabId = null;
  splitRightTabId = null;
  tabGroups = [];
}}

// A) closeTab (multi-tab + single-tab reset)
resetState();
localImageRegistry.set("img1", {{ id: "img1", src: "blob:img1", isObjectUrl: true, serverMediaId: "0123456789abcdef0123456789abcdef" }});
localImageRegistry.set("img2", {{ id: "img2", src: "blob:img2", isObjectUrl: true, serverMediaId: "fedcba9876543210fedcba9876543210" }});
tabs = [
  {{ id: 1, url: "singularity://image/img1", groupId: null }},
  {{ id: 2, url: "singularity://image/img2", groupId: null }}
];
activeTabId = 1;
splitLeftTabId = 1;
splitRightTabId = 2;
closeTab(2);
if (localImageRegistry.has("img2") || !revokedUrls.includes("blob:img2")) throw new Error("closeTab leaked img2");
if (!ipcCalls.some(c => c.cmd === "release_local_media" && c.id === "fedcba9876543210fedcba9876543210")) throw new Error("closeTab missed release_local_media for img2");
if (splitRightTabId !== null) throw new Error("closeTab did not clear splitRightTabId");
if (!telemetryCleaned.includes(2)) throw new Error("closeTab missed telemetry cleanup");
// Single-tab reset branch must also invoke onTabClosedInSplit and release img1
const prevSplitCalls = splitApplyCalls;
closeTab(1);
if (localImageRegistry.has("img1") || !revokedUrls.includes("blob:img1")) throw new Error("closeTab single-tab leaked img1");
if (splitApplyCalls <= prevSplitCalls) throw new Error("closeTab single-tab did not notify Split View");

// B) closeTabGroup (including two group members sharing the same local image)
resetState();
localImageRegistry.set("shared_grp", {{ id: "shared_grp", src: "blob:shared_grp", isObjectUrl: true, serverMediaId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }});
tabs = [
  {{ id: 10, url: "singularity://image/shared_grp", groupId: "g1" }},
  {{ id: 11, url: "singularity://image/shared_grp", groupId: "g1" }},
  {{ id: 12, url: "https://keep.example", groupId: null }}
];
tabGroups = [{{ id: "g1", title: "G1" }}];
activeTabId = 10;
splitLeftTabId = 10;
splitRightTabId = 11;
closeTabGroup("g1");
if (localImageRegistry.has("shared_grp") || !revokedUrls.includes("blob:shared_grp")) throw new Error("closeTabGroup leaked shared local image");
if (!ipcCalls.some(c => c.cmd === "release_local_media" && c.id === "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")) throw new Error("closeTabGroup missed release_local_media");
if (splitLeftTabId !== 12 || splitRightTabId !== null) throw new Error("closeTabGroup corrupted Split View: " + splitLeftTabId + "," + splitRightTabId);
if (!telemetryCleaned.includes(10) || !telemetryCleaned.includes(11)) throw new Error("closeTabGroup missed telemetry cleanup");

// C) close_other_tabs (must release closed images, keep image still used by kept tab, update Split View)
resetState();
localImageRegistry.set("img_drop", {{ id: "img_drop", src: "blob:drop", isObjectUrl: true, serverMediaId: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }});
localImageRegistry.set("img_keep", {{ id: "img_keep", src: "blob:keep", isObjectUrl: true, serverMediaId: "cccccccccccccccccccccccccccccccc" }});
tabs = [
  {{ id: 20, url: "singularity://image/img_drop", groupId: null }},
  {{ id: 21, url: "singularity://image/img_keep", groupId: null }},
  {{ id: 22, url: "singularity://image/img_keep", groupId: null }}
];
activeTabId = 20;
splitLeftTabId = 20;
splitRightTabId = 21;
runCtxAction("close_other_tabs", 22);
if (localImageRegistry.has("img_drop") || !revokedUrls.includes("blob:drop")) throw new Error("close_other_tabs leaked img_drop");
if (!localImageRegistry.has("img_keep")) throw new Error("close_other_tabs wrongly freed img_keep still used by kept tab 22");
if (splitLeftTabId !== 22 || splitRightTabId !== null) throw new Error("close_other_tabs corrupted Split View: " + splitLeftTabId + "," + splitRightTabId);

// D) close_tabs_right
resetState();
localImageRegistry.set("img_r", {{ id: "img_r", src: "blob:r", isObjectUrl: true, serverMediaId: "dddddddddddddddddddddddddddddddd" }});
tabs = [
  {{ id: 30, url: "https://left.example", groupId: null }},
  {{ id: 31, url: "singularity://image/img_r", groupId: null }}
];
activeTabId = 30;
splitLeftTabId = 30;
splitRightTabId = 31;
runCtxAction("close_tabs_right", 30);
if (localImageRegistry.has("img_r") || !revokedUrls.includes("blob:r")) throw new Error("close_tabs_right leaked img_r");
if (splitRightTabId !== null || splitLeftTabId !== 30) throw new Error("close_tabs_right corrupted Split View");
if (!telemetryCleaned.includes(31)) throw new Error("close_tabs_right missed telemetry cleanup");

// E) removeDetachedTabFromList (revokes local blob & cleans Split View, preserves server local_media)
resetState();
localImageRegistry.set("img_det", {{ id: "img_det", src: "blob:det", isObjectUrl: true, serverMediaId: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" }});
tabs = [
  {{ id: 40, url: "https://stay.example", groupId: null }},
  {{ id: 41, url: "singularity://image/img_det", groupId: null }}
];
activeTabId = 41;
splitLeftTabId = 40;
splitRightTabId = 41;
removeDetachedTabFromList(41);
if (localImageRegistry.has("img_det") || !revokedUrls.includes("blob:det")) throw new Error("removeDetachedTabFromList leaked local blob URL");
if (ipcCalls.some(c => c.cmd === "release_local_media")) throw new Error("removeDetachedTabFromList must NOT destroy shared server local_media");
if (splitRightTabId !== null || splitLeftTabId !== 40) throw new Error("removeDetachedTabFromList corrupted Split View");
if (!telemetryCleaned.includes(41)) throw new Error("removeDetachedTabFromList missed telemetry cleanup");
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be installed to run BUG-17 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-17 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_18_palette_tab_search_keyboard_nav_f2_closed_tabs_and_dispatch() {
    let js = app_js();
    let css = read_ui_asset("assets/ui/styles.css");

    // 1. Existing active highlight style + section header exist in styles.css
    assert!(
        css.contains(".omni-item:hover, .omni-item.active")
            && css.contains(".v3-modal-section-hdr"),
        "styles.css must provide .omni-item.active highlight and .v3-modal-section-hdr"
    );

    // 2. Keyboard navigation state & helpers in app.js
    let pal_and_search = slice_between(
        &js,
        "// --- 2. COMMAND PALETTE (Ctrl+K / F2) ---",
        "// --- 4. VERTICAL TABS & SPLIT VIEW ---",
    );
    assert!(
        js.contains("let palSelIdx = -1;") && js.contains("let tabSearchSelIdx = -1;"),
        "app.js must track palSelIdx and tabSearchSelIdx"
    );
    assert!(
        pal_and_search.contains("e.key === \"ArrowDown\"")
            && pal_and_search.contains("e.key === \"ArrowUp\"")
            && pal_and_search.contains("e.key === \"Enter\"")
            && pal_and_search.contains("e.preventDefault()")
            && pal_and_search.contains("scrollIntoView({ block: \"nearest\" })")
            && pal_and_search.contains("row.classList.toggle(\"active\", isAct)"),
        "palette/tab-search modal navigation must handle ArrowDown/ArrowUp/Enter with preventDefault, .active highlight, and scrollIntoView"
    );

    // 3. Input keydown wiring for both #command-palette-input and #tab-search-input
    let input_wiring = slice_between(
        &js,
        "byId(\"command-palette-input\")?.addEventListener(\"input\",",
        "byId(\"command-palette-modal\")?.addEventListener(\"click\",",
    );
    assert!(
        input_wiring.contains("byId(\"command-palette-input\")?.addEventListener(\"keydown\"")
            && input_wiring.contains("byId(\"tab-search-input\")?.addEventListener(\"keydown\""),
        "both #command-palette-input and #tab-search-input must wire keydown navigation"
    );

    // 4. F2 shortcut wired outside editable fields without modifiers
    let doc_keydown = slice_between(
        &js,
        "document.addEventListener(\"keydown\", (e) => {\n      if (tutorialMandatoryLock && anyModalOpen()) {",
        "window.__v3 = {",
    );
    assert!(
        doc_keydown.contains("e.key === \"F2\" && !e.ctrlKey && !e.altKey && !e.metaKey && !e.shiftKey")
            && doc_keydown.contains("tag === \"INPUT\"")
            && doc_keydown.contains("tag === \"TEXTAREA\"")
            && doc_keydown.contains("tgt.isContentEditable")
            && doc_keydown.contains("openPalette();"),
        "document keydown must bind F2 (without modifiers, outside input/textarea/contentEditable) to openPalette()"
    );

    // 5. Tab Search renders filtered closedTabsStack section and reopens via reopenLastClosedTab(recentIdx)
    let tab_search_fn = slice_between(
        &js,
        "function renderTabSearch(q) {",
        "function openTabSearch() {",
    );
    assert!(
        tab_search_fn.contains("closedTabsStack")
            && tab_search_fn.contains("Récemment fermés")
            && tab_search_fn.contains("reopenLastClosedTab(recentIdx)"),
        "renderTabSearch must filter closedTabsStack into a Recently closed section and reopen via reopenLastClosedTab(recentIdx)"
    );

    // 6. Full CommandRegistry dispatch coverage in executePaletteCommand
    let exec_fn = slice_between(
        &js,
        "function executePaletteCommand(cmdId) {",
        "function openPalette() {",
    );
    let registry = singularity_ui::CommandRegistry::new();
    for cmd in registry.all() {
        let needle = format!("case \"{}\":", cmd.id);
        assert!(
            exec_fn.contains(&needle),
            "executePaletteCommand is missing dispatch handler for CommandRegistry id `{}`",
            cmd.id
        );
    }

    // 7. Behavioral Node.js probe: ArrowDown/ArrowUp/Enter on Palette & Tab Search (open + closedTabsStack),
    //    F2 editable/modifier guards, and real command dispatch
    let probe = format!(
        r#"
let currentLang = "fr";
let paletteSeq = 0;
let paletteDebounceTimer = 0;
let paletteAbort = null;
let palSelIdx = -1;
let palEntries = [];
let tabSearchSelIdx = -1;
let tabSearchEntries = [];
let sbOpen = false;
let sbTab = "bookmarks";
let splitActive = false;
let splitLeftTabId = null;
let splitRightTabId = null;
let tutorialMandatoryLock = false;
let activeTabId = 1;
let activeThemeId = "singularity";
const COSMIC_THEMES = [{{ id: "singularity" }}, {{ id: "pulsar" }}];
let tabs = [
  {{ id: 1, title: "Docs Rust", url: "https://doc.rust-lang.org" }},
  {{ id: 2, title: "Singularity Repo", url: "https://github.com/MyMasha/Singularity" }}
];
let closedTabsStack = [
  {{ title: "Older Closed", url: "https://older.example" }},
  {{ title: "Rust Book Closed", url: "https://doc.rust-lang.org/book/" }}
];

const calls = [];
const scrollLog = [];
function makeEl(tag, cls, text) {{
  const attrs = {{}};
  const listeners = {{}};
  const classes = new Set(cls ? String(cls).split(/\s+/).filter(Boolean) : []);
  const el = {{
    tagName: String(tag || "div").toUpperCase(),
    className: cls || "",
    textContent: text !== undefined && text !== null ? String(text) : "",
    children: [],
    value: "",
    classList: {{
      add(c) {{ classes.add(c); }},
      remove(c) {{ classes.delete(c); }},
      contains(c) {{ return classes.has(c); }},
      toggle(c, force) {{
        if (force === undefined) {{ if (classes.has(c)) classes.delete(c); else classes.add(c); }}
        else if (force) classes.add(c);
        else classes.delete(c);
      }}
    }},
    setAttribute(k, v) {{ attrs[k] = String(v); }},
    getAttribute(k) {{ return attrs[k]; }},
    appendChild(child) {{
      if (child && child.__isFragment) {{ this.children.push(...child.children); }}
      else this.children.push(child);
      return child;
    }},
    replaceChildren(node) {{
      this.children = [];
      this.appendChild(node);
    }},
    addEventListener(ev, fn) {{ (listeners[ev] ||= []).push(fn); }},
    dispatch(ev, payload) {{ (listeners[ev] || []).forEach(fn => fn(payload)); }},
    focus() {{ calls.push(["focus", this.id || this.tagName]); }},
    click() {{ calls.push(["click", this.id || this.tagName]); }},
    scrollIntoView(opts) {{ scrollLog.push({{ text: this.textContent, opts }}); }}
  }};
  return el;
}}

const domEls = {{
  "command-palette-modal": makeEl("div"),
  "command-palette-input": makeEl("input"),
  "command-palette-list": makeEl("div"),
  "tab-search-modal": makeEl("div"),
  "tab-search-input": makeEl("input"),
  "tab-search-list": makeEl("div")
}};
Object.entries(domEls).forEach(([id, el]) => {{ el.id = id; }});
const byId = (id) => domEls[id] || null;
const mk = (tag, cls, text) => makeEl(tag, cls, text);
const L = (en, fr) => (currentLang === "fr" ? fr : en);

const docListeners = {{}};
const document = {{
  activeElement: null,
  createDocumentFragment() {{ return {{ __isFragment: true, children: [], appendChild(c) {{ this.children.push(c); return c; }} }}; }},
  addEventListener(ev, fn) {{ (docListeners[ev] ||= []).push(fn); }}
}};
const window = {{}};
const hasNativeIpc = () => false;
const sendNativeIpc = (m) => calls.push(["ipc", m.cmd, m.action || ""]);
const anyModalOpen = () => false;
const getActiveTab = () => tabs.find(t => t.id === activeTabId) || null;
const syncOverlayState = () => {{}};
const closeAllV3Popups = () => calls.push(["closeAllV3Popups"]);
const closeFindBar = () => {{}};
const closeInternalPage = () => {{}};
const handleBrowserShortcut = (a, idx) => calls.push(["shortcut", a, idx]);
const executeTabContextAction = (a, id) => calls.push(["tabCtx", a, id]);
const openHomeInActiveTab = () => calls.push(["home"]);
const openSheet = (sec) => calls.push(["sheet", sec]);
const openInternalPage = (slug) => calls.push(["internal", slug]);
const openPopover = (kind) => calls.push(["popover", kind]);
const openReaderPreview = () => calls.push(["reader"]);
const openFindBar = () => calls.push(["findBar"]);
const toggleSplitView = () => {{ splitActive = !splitActive; calls.push(["toggleSplitView", splitActive]); }};
const toggleSidebar = () => {{ sbOpen = !sbOpen; calls.push(["toggleSidebar", sbOpen]); }};
const toggleVerticalTabs = () => calls.push(["toggleVerticalTabs"]);
const togglePrivateMode = () => calls.push(["togglePrivateMode"]);
const renderSidebarPanel = (k) => calls.push(["sidebarPanel", k]);
const applySplitLayoutNow = () => calls.push(["applySplit"]);
const activateTab = (id) => calls.push(["activateTab", id]);
const reopenLastClosedTab = (recentIdx) => calls.push(["reopenClosed", recentIdx]);
const showToast = (msg) => calls.push(["toast", msg]);
const renderTabs = () => {{}};
const persistOpenTabsIfEnabled = () => {{}};
const clearBrowsingDataUI = () => calls.push(["clearData"]);
const lockVaultUI = () => calls.push(["lockVault"]);
const toggleKillSwitch = () => calls.push(["killSwitch"]);
const selectCosmicTheme = (id) => calls.push(["theme", id]);
const apiJson = async (url) => {{
  if (url.startsWith("/api/palette/query")) {{
    return {{
      commands: [
        {{ id: "tab.new", label_en: "New Tab", label_fr: "Nouvel onglet", shortcut: "Ctrl+T" }},
        {{ id: "internal.settings", label_en: "Open Settings", label_fr: "Ouvrir les paramètres", shortcut: "Ctrl+," }},
        {{ id: "split.vertical", label_en: "Split View", label_fr: "Vue scindée", shortcut: "Ctrl+Alt+V" }}
      ]
    }};
  }}
  return {{ ok: true }};
}};

{pal_and_search}
{input_wiring}
{doc_keydown}

(async () => {{
  // A. Palette keyboard navigation: queryPalette selects index 0, ArrowDown -> 1 (scrollIntoView), Enter -> executePaletteCommand("internal.settings")
  await queryPalette("");
  if (palSelIdx !== 0 || !palEntries[0].row.classList.contains("active")) {{
    throw new Error("Expected initial palette selection at index 0 with .active");
  }}
  let prevented = false;
  domEls["command-palette-input"].dispatch("keydown", {{ key: "ArrowDown", preventDefault() {{ prevented = true; }} }});
  if (!prevented || palSelIdx !== 1 || !palEntries[1].row.classList.contains("active") || palEntries[0].row.classList.contains("active")) {{
    throw new Error("ArrowDown failed to advance palette selection");
  }}
  if (scrollLog.length !== 1 || scrollLog[0].opts.block !== "nearest") {{
    throw new Error("ArrowDown must call scrollIntoView({{ block: 'nearest' }})");
  }}
  // ArrowUp back to 0, then ArrowUp wraps to 2
  domEls["command-palette-input"].dispatch("keydown", {{ key: "ArrowUp", preventDefault() {{}} }});
  domEls["command-palette-input"].dispatch("keydown", {{ key: "ArrowUp", preventDefault() {{}} }});
  if (palSelIdx !== 2 || !palEntries[2].row.classList.contains("active")) {{
    throw new Error("ArrowUp failed to wrap to last palette item");
  }}
  // Enter executes split.vertical -> toggleSplitView()
  prevented = false;
  domEls["command-palette-input"].dispatch("keydown", {{ key: "Enter", preventDefault() {{ prevented = true; }} }});
  if (!prevented || !calls.some(c => c[0] === "toggleSplitView" && c[1] === true)) {{
    throw new Error("Enter on palette item did not dispatch split.vertical: " + JSON.stringify(calls));
  }}

  // B. Verify key CommandRegistry commands dispatch to real actions (never toast)
  calls.length = 0;
  executePaletteCommand("internal.settings");
  executePaletteCommand("sidebar.toggle");
  executePaletteCommand("tabs.toggle_vertical");
  executePaletteCommand("toggle_power_saver");
  executePaletteCommand("window.new_private");
  executePaletteCommand("page.find_in_page");
  executePaletteCommand("theme.cycle");
  if (calls.some(c => c[0] === "toast")) {{
    throw new Error("Known commands must not fall back to toast: " + JSON.stringify(calls));
  }}
  if (!calls.some(c => c[0] === "sheet" && c[1] === "general")
      || !calls.some(c => c[0] === "toggleSidebar")
      || !calls.some(c => c[0] === "toggleVerticalTabs")
      || !calls.some(c => c[0] === "shortcut" && c[1] === "toggle_power_saver")
      || !calls.some(c => c[0] === "togglePrivateMode")
      || !calls.some(c => c[0] === "findBar")
      || !calls.some(c => c[0] === "theme" && c[1] === "pulsar")) {{
    throw new Error("Missing expected command dispatches: " + JSON.stringify(calls));
  }}

  // C. Tab Search renders open tabs + filtered closedTabsStack section and reopens via Enter
  calls.length = 0;
  renderTabSearch("rust");
  const hdr = domEls["tab-search-list"].children.find(ch => ch.classList.contains("v3-modal-section-hdr"));
  if (!hdr || hdr.textContent !== "Récemment fermés") {{
    throw new Error("Expected 'Récemment fermés' section header in Tab Search");
  }}
  // Matching items: [open: "Docs Rust", closed: "Rust Book Closed" (recentIdx = 0)]
  if (tabSearchEntries.length !== 2 || tabSearchEntries[0].kind !== "open" || tabSearchEntries[1].kind !== "closed") {{
    throw new Error("Unexpected filtered tabSearchEntries: " + JSON.stringify(tabSearchEntries.map(e => e.kind)));
  }}
  domEls["tab-search-input"].dispatch("keydown", {{ key: "ArrowDown", preventDefault() {{}} }});
  if (tabSearchSelIdx !== 1 || !tabSearchEntries[1].row.classList.contains("active")) {{
    throw new Error("ArrowDown in Tab Search must step onto closed tab entry");
  }}
  domEls["tab-search-input"].dispatch("keydown", {{ key: "Enter", preventDefault() {{}} }});
  if (!calls.some(c => c[0] === "reopenClosed" && c[1] === 0)) {{
    throw new Error("Enter on recently closed tab must call reopenLastClosedTab(0): " + JSON.stringify(calls));
  }}

  // D. F2 opens palette on non-editable target, ignored on INPUT/TEXTAREA/contentEditable/with modifiers
  domEls["command-palette-modal"].classList.remove("open");
  let f2Prev = false;
  docListeners.keydown.forEach(fn => fn({{ key: "F2", target: {{ tagName: "INPUT" }}, preventDefault() {{ f2Prev = true; }} }}));
  docListeners.keydown.forEach(fn => fn({{ key: "F2", target: {{ tagName: "TEXTAREA" }}, preventDefault() {{ f2Prev = true; }} }}));
  docListeners.keydown.forEach(fn => fn({{ key: "F2", target: {{ tagName: "DIV", isContentEditable: true }}, preventDefault() {{ f2Prev = true; }} }}));
  docListeners.keydown.forEach(fn => fn({{ key: "F2", ctrlKey: true, target: {{ tagName: "BODY" }}, preventDefault() {{ f2Prev = true; }} }}));
  if (f2Prev || domEls["command-palette-modal"].classList.contains("open")) {{
    throw new Error("F2 must NOT open palette inside editable fields or with modifiers");
  }}
  docListeners.keydown.forEach(fn => fn({{ key: "F2", target: {{ tagName: "BODY" }}, preventDefault() {{ f2Prev = true; }} }}));
  if (!f2Prev || !domEls["command-palette-modal"].classList.contains("open")) {{
    throw new Error("Plain F2 on BODY must preventDefault and open Command Palette");
  }}
}})().catch(err => {{ console.error(err); process.exit(1); }});
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be installed to run BUG-18 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-18 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_24_show_toast_relays_from_floating_popover_without_closing() {
    let js = app_js();

    // 1. Source-level invariants: showToast popover relay, window.__sgSendPopoverAction export, and main handler
    let show_toast_src = slice_between(
        &js,
        "let activeSurfaceMode = \"trou_noir\";",
        "/* ============================================================================\n   * LIVE INTERNATIONALIZATION ENGINE",
    );
    assert!(
        show_toast_src.contains("window.__sgSendPopoverAction")
            && show_toast_src.contains("popover-mode")
            && show_toast_src.contains("\"show_toast\""),
        "showToast must detect popover mode and relay via show_toast action"
    );

    let send_popover_src = slice_between(
        &js,
        "function sendPopoverAction(action, payload, close) {",
        "function openFloatingPopover(",
    );
    assert!(
        send_popover_src.contains("window.__sgSendPopoverAction = sendPopoverAction;"),
        "sendPopoverAction must be exposed on window.__sgSendPopoverAction for outer-scope showToast"
    );

    let show_toast_case = slice_between(&js, "case \"show_toast\":", "case \"open_qr_popover\":");
    assert!(
        show_toast_case.contains("showToast(String(p.message)"),
        "handlePopoverActionInMain must handle case \"show_toast\" by calling showToast"
    );

    // 2. Runtime Node behavioral probe on extracted showToast + sendPopoverAction
    let probe = format!(
        r#"
"use strict";
let IS_POPOVER_MODE = true;
let nativeEnabled = true;
const sentNative = [];
const bodyClasses = new Set(["popover-mode"]);
const toastClasses = new Set();
const toastEl = {{
  classList: {{
    add: (c) => toastClasses.add(c),
    remove: (...cs) => cs.forEach((c) => toastClasses.delete(c)),
    contains: (c) => toastClasses.has(c)
  }},
  textContent: "",
  onclick: null
}};
const toastMsgEl = {{ textContent: "" }};
const toastFillEl = {{ style: {{ transform: "" }} }};

const document = {{
  body: {{
    classList: {{
      contains: (c) => bodyClasses.has(c)
    }}
  }},
  getElementById: (id) => {{
    if (id === "toast") return toastEl;
    if (id === "toast-msg") return toastMsgEl;
    if (id === "toast-progress-fill") return toastFillEl;
    return null;
  }}
}};
const window = {{
  ipc: {{
    postMessage: (raw) => sentNative.push(JSON.parse(raw))
  }}
}};
const performance = {{ now: () => 0 }};
const requestAnimationFrame = () => 1;
const cancelAnimationFrame = () => {{}};

function hasNativeIpc() {{
  return nativeEnabled && !!(window.ipc && typeof window.ipc.postMessage === "function");
}}
function sendNativeIpc(payload) {{
  if (hasNativeIpc()) {{
    window.ipc.postMessage(JSON.stringify(payload));
    return true;
  }}
  return false;
}}

let mainHandled = [];
function handlePopoverActionInMain(action, payload) {{
  mainHandled.push({{ action, payload }});
  if (action === "show_toast" && payload && payload.message) {{
    showToast(String(payload.message), null, {{ durationMs: payload.duration_ms || 4000 }});
  }}
}}

{show_toast_src}

// Define sendPopoverAction inside an isolated scope, just like initSingularityPhase3Controller()
(function initPopoverScope() {{
{send_popover_src}
}})();

// a) Popover mode + native IPC: showToast("Copied!") relays popover_action(show_toast, close=false)
showToast("Copied!");
if (sentNative.length !== 1) {{
  throw new Error("Expected 1 native IPC message in popover mode, got: " + JSON.stringify(sentNative));
}}
const msg0 = sentNative[0];
if (msg0.cmd !== "popover_action" || msg0.action !== "show_toast" || msg0.close !== false || !msg0.payload || msg0.payload.message !== "Copied!") {{
  throw new Error("Unexpected popover toast relay payload: " + JSON.stringify(msg0));
}}
if (toastClasses.has("show") || toastMsgEl.textContent !== "") {{
  throw new Error("Hidden #toast DOM element must not be mutated when relayed from popover");
}}

// b) Custom duration is preserved on relay and popover remains open
showToast("Saved!", 4200);
if (sentNative.length !== 2 || sentNative[1].close !== false || sentNative[1].payload.duration_ms !== 4200) {{
  throw new Error("Expected duration_ms=4200 and close=false, got: " + JSON.stringify(sentNative[1]));
}}

// c) Fallback body.popover-mode detection even if IS_POPOVER_MODE is false
IS_POPOVER_MODE = false;
bodyClasses.add("popover-mode");
let customRelays = [];
const prevRelay = window.__sgSendPopoverAction;
window.__sgSendPopoverAction = (action, payload, close) => customRelays.push({{ action, payload, close }});
showToast("Via body class");
window.__sgSendPopoverAction = prevRelay;
if (customRelays.length !== 1 || customRelays[0].action !== "show_toast" || customRelays[0].payload.message !== "Via body class" || customRelays[0].close !== false) {{
  throw new Error("Expected body.popover-mode relay with close=false, got: " + JSON.stringify(customRelays));
}}

// d) Main window mode: sends direct native show_toast (not popover_action)
IS_POPOVER_MODE = false;
bodyClasses.delete("popover-mode");
showToast("Main toast", null, {{ durationMs: 3500 }});
const msgMain = sentNative[sentNative.length - 1];
if (msgMain.cmd !== "show_toast" || msgMain.msg !== "Main toast" || msgMain.duration_ms !== 3500) {{
  throw new Error("Expected direct native show_toast in main window, got: " + JSON.stringify(msgMain));
}}

// e) Non-native degenerate case (IS_POPOVER_MODE=true, hasNativeIpc=false): no infinite recursion
IS_POPOVER_MODE = true;
bodyClasses.add("popover-mode");
nativeEnabled = false;
showToast("No recursion");
if (mainHandled.length !== 1 || mainHandled[0].action !== "show_toast" || toastMsgEl.textContent !== "No recursion") {{
  throw new Error("Expected single non-recursive fallback handle, got: " + JSON.stringify(mainHandled));
}}
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run BUG-24 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-24 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_12_escape_consumes_single_overlay_layer_with_stop_immediate_propagation() {
    let js = app_js();

    // 1. Source-level invariants across all key Escape handlers and close helpers
    let close_helpers = slice_between(&js, "function closeInternalPage() {", "const SVG_NS =");
    assert!(
        close_helpers.contains("return wasOpen;")
            && close_helpers.contains("let closedAny = false;")
            && close_helpers.contains("return closedAny;"),
        "closeInternalPage, closeFindBar, and closeAllV3Popups must return booleans indicating whether an open overlay was closed"
    );

    let img_keydown = slice_between(
        &js,
        "window.addEventListener(\"keydown\", (e) => {\n      if (!stage.classList.contains(\"open\")) return;",
        "  })();\n\n  function sectionFromInternalUrl(",
    );
    assert!(
        img_keydown.contains("if (e.defaultPrevented) return;")
            && img_keydown.contains("e.stopImmediatePropagation();")
            && img_keydown.contains("e.stopPropagation();"),
        "Image Viewer Escape listener must guard on defaultPrevented and stop immediate propagation"
    );

    let win_keydown = slice_between(
        &js,
        "window.addEventListener(\"keydown\", (e) => {\n    if (tutorialMandatoryLock && anyModalOpen()) {",
        "  // Mouse side buttons (XButton1",
    );
    assert!(
        win_keydown.contains("window.__sgCloseCustomSelectMenus")
            && win_keydown.contains("if (closeSheet()) {")
            && win_keydown.matches("e.stopImmediatePropagation();").count() >= 10,
        "Main window capture Escape handler must enforce overlay priority and call e.stopImmediatePropagation()"
    );

    let doc_keydown = slice_between(
        &js,
        "document.addEventListener(\"keydown\", (e) => {\n      if (tutorialMandatoryLock && anyModalOpen()) {",
        "window.__v3 = {",
    );
    assert!(
        doc_keydown.contains("if (closeAllV3Popups(false) || closeFindBar(false) || closeInternalPage()) {")
            && doc_keydown.contains("e.preventDefault();")
            && doc_keydown.contains("e.stopImmediatePropagation();")
            && doc_keydown.contains("e.stopPropagation();"),
        "document keydown Escape handler must short-circuit one layer at a time and stop propagation"
    );

    let popover_keydown = slice_between(
        &js,
        "if (IS_POPOVER_MODE) {\n      window.addEventListener(\"keydown\",",
        "if (window.__sgPendingPopover)",
    );
    assert!(
        popover_keydown.contains("if (e.defaultPrevented) return;")
            && popover_keydown.contains("e.stopImmediatePropagation();")
            && popover_keydown.contains("e.stopPropagation();"),
        "Floating popover Escape listener must respect defaultPrevented and stop propagation"
    );

    // 2. Runtime Node behavioral probe with W3C capture/bubble dispatch executing the real extracted handlers
    let probe = format!(
        r#"
"use strict";
const IS_POPOVER_MODE = false;
const tutorialMandatoryLock = false;
let paletteDebounceTimer = 0;
let paletteAbort = null;
let findBarOpen = false;
let omniIdx = -1;
let settingsOpen = false;
let imageViewerClosedCount = 0;
let selectMenuOpen = false;
const log = [];

function makeEl(id, tag = "DIV") {{
  const set = new Set();
  const attrs = {{}};
  return {{
    id,
    tagName: tag,
    isContentEditable: false,
    classList: {{
      add: (...cs) => cs.forEach((c) => c && set.add(c)),
      remove: (...cs) => cs.forEach((c) => set.delete(c)),
      contains: (c) => set.has(c),
      toggle: (c, force) => (force === undefined ? (set.has(c) ? set.delete(c) : set.add(c)) : (force ? set.add(c) : set.delete(c)))
    }},
    setAttribute(k, v) {{ attrs[k] = String(v); }},
    removeAttribute(k) {{ delete attrs[k]; }},
    blur() {{
      log.push("blur:" + id);
      if (document.activeElement === this) document.activeElement = null;
    }}
  }};
}}

const dom = {{
  "image-viewer-stage": makeEl("image-viewer-stage"),
  "tab-context-menu": makeEl("tab-context-menu"),
  "group-editor-bar": makeEl("group-editor-bar"),
  "crash-report-modal": makeEl("crash-report-modal"),
  "onboarding-overlay": makeEl("onboarding-overlay"),
  "v3-internal-frame-modal": makeEl("v3-internal-frame-modal"),
  "v3-internal-iframe": makeEl("v3-internal-iframe", "IFRAME"),
  "omnibox-dropdown": makeEl("omnibox-dropdown"),
  "ntp-omnibox-dropdown": makeEl("ntp-omnibox-dropdown"),
  "command-palette-modal": makeEl("command-palette-modal"),
  "tab-search-modal": makeEl("tab-search-modal"),
  "v3-popover-panel": makeEl("v3-popover-panel"),
  "find-in-page-bar": makeEl("find-in-page-bar"),
  "v3-overlay-scrim": makeEl("v3-overlay-scrim"),
  "url-input": makeEl("url-input", "INPUT")
}};
const stage = dom["image-viewer-stage"];
const byId = (id) => dom[id] || null;

const winListeners = {{ capture: [], bubble: [] }};
const docListeners = {{ capture: [], bubble: [] }};

const document = {{
  activeElement: null,
  body: makeEl("body", "BODY"),
  getElementById: (id) => dom[id] || null,
  querySelector: (sel) => {{
    if (sel === ".sg-select-menu.open") return selectMenuOpen ? {{}} : null;
    return null;
  }},
  addEventListener: (ev, fn, cap) => {{
    if (ev === "keydown") (cap ? docListeners.capture : docListeners.bubble).push(fn);
  }}
}};

const window = {{
  __sgCloseCustomSelectMenus: () => {{
    if (!selectMenuOpen) return false;
    selectMenuOpen = false;
    log.push("closeCustomSelect");
    return true;
  }},
  addEventListener: (ev, fn, cap) => {{
    if (ev === "keydown") (cap ? winListeners.capture : winListeners.bubble).push(fn);
  }}
}};

const anyModalOpen = () => false;
const hasNativeIpc = () => false;
const sendNativeIpc = () => {{}};
const syncOverlayState = () => {{}};
const syncChromeInsets = () => {{}};
const handleBrowserShortcut = () => {{}};
const persistOpenTabsIfEnabled = () => {{}};
const openPalette = () => {{}};
const openTabSearch = () => {{}};
const toggleSidebar = () => {{}};
const openFindBar = () => {{}};
const openPopover = () => {{}};
const openReaderPreview = () => {{}};
const stepImageViewerZoom = () => {{}};
const applyImageViewerTransform = () => {{}};
const imageViewerState = {{ fitMode: true, scale: 1, tx: 0, ty: 0, rotation: 0 }};

function closeHtmlTabContextMenu() {{
  dom["tab-context-menu"].classList.remove("open");
  log.push("closeCtxMenu");
}}
function closeGroupEditor() {{
  dom["group-editor-bar"].classList.remove("open");
  log.push("closeGroupEditor");
}}
function closeCrashReportModal() {{
  dom["crash-report-modal"].classList.remove("open");
  log.push("closeCrashModal");
}}
function closeSheet() {{
  if (!settingsOpen) return false;
  settingsOpen = false;
  // Closing settings tab immediately reveals the underlying Image Viewer tab
  stage.classList.add("open");
  log.push("closeSheet");
  return true;
}}
function closeOrReturnFromImageViewer() {{
  stage.classList.remove("open");
  imageViewerClosedCount++;
  log.push("closeImageViewer");
}}

let activeInternalIframeSlug = "";
{close_helpers}
window.__v3 = {{ closeInternalPage, closeFindBar, closeAllV3Popups }};

// Register listeners in the exact same order as app.js:
// 1) Image Viewer window bubble
{img_keydown}
// 2) Main window capture
{win_keydown}
// 3) Document bubble
{doc_keydown}

function dispatchEscape({{ skipWindowCapture = false }} = {{}}) {{
  const evt = {{
    key: "Escape",
    code: "Escape",
    ctrlKey: false,
    metaKey: false,
    altKey: false,
    shiftKey: false,
    repeat: false,
    defaultPrevented: false,
    _stopped: false,
    _stoppedImmediate: false,
    preventDefault() {{ this.defaultPrevented = true; }},
    stopPropagation() {{ this._stopped = true; }},
    stopImmediatePropagation() {{ this._stoppedImmediate = true; this._stopped = true; }}
  }};

  const runTarget = (list) => {{
    evt._stoppedImmediate = false;
    for (const fn of list) {{
      fn(evt);
      if (evt._stoppedImmediate) break;
    }}
  }};

  if (!skipWindowCapture) {{
    runTarget(winListeners.capture);
    if (evt._stopped) return evt;
  }}
  runTarget(docListeners.capture);
  if (evt._stopped) return evt;
  runTarget(docListeners.bubble);
  if (evt._stopped) return evt;
  runTarget(winListeners.bubble);
  return evt;
}}

// Scenario A: Palette + FindBar + Image Viewer open -> 3 separate Escape presses required
stage.classList.add("open");
dom["command-palette-modal"].classList.add("open");
dom["find-in-page-bar"].classList.add("open");
findBarOpen = true;

dispatchEscape();
if (dom["command-palette-modal"].classList.contains("open")) throw new Error("1st Escape must close Palette");
if (!dom["find-in-page-bar"].classList.contains("open")) throw new Error("1st Escape must leave FindBar open");
if (!stage.classList.contains("open") || imageViewerClosedCount !== 0) throw new Error("1st Escape must leave Image Viewer open");

dispatchEscape();
if (dom["find-in-page-bar"].classList.contains("open") || findBarOpen) throw new Error("2nd Escape must close FindBar");
if (!stage.classList.contains("open") || imageViewerClosedCount !== 0) throw new Error("2nd Escape must leave Image Viewer open");

dispatchEscape();
if (stage.classList.contains("open") || imageViewerClosedCount !== 1) throw new Error("3rd Escape must close Image Viewer");

// Scenario B: Direct document bubble -> window bubble (without window capture) with Palette + Image Viewer, then FindBar + Image Viewer
stage.classList.add("open");
dom["command-palette-modal"].classList.add("open");
dispatchEscape({{ skipWindowCapture: true }});
if (dom["command-palette-modal"].classList.contains("open")) throw new Error("doc bubble Escape must close Palette");
if (!stage.classList.contains("open") || imageViewerClosedCount !== 1) throw new Error("doc bubble Escape with Palette must NOT cascade to Image Viewer");

dom["find-in-page-bar"].classList.add("open");
findBarOpen = true;
dispatchEscape({{ skipWindowCapture: true }});
if (dom["find-in-page-bar"].classList.contains("open") || findBarOpen) throw new Error("doc bubble Escape must close FindBar");
if (!stage.classList.contains("open") || imageViewerClosedCount !== 1) throw new Error("doc bubble Escape with FindBar must NOT cascade to Image Viewer");

dispatchEscape({{ skipWindowCapture: true }});
if (stage.classList.contains("open") || imageViewerClosedCount !== 2) throw new Error("Next doc->window Escape must close Image Viewer");

// Scenario C: Context menu + Group Editor + Image Viewer -> closes strictly one layer per press
stage.classList.add("open");
dom["tab-context-menu"].classList.add("open");
dom["group-editor-bar"].classList.add("open");
dispatchEscape();
if (dom["tab-context-menu"].classList.contains("open") || !dom["group-editor-bar"].classList.contains("open") || !stage.classList.contains("open")) {{
  throw new Error("Context menu Escape must close ONLY context menu");
}}
dispatchEscape();
if (dom["group-editor-bar"].classList.contains("open") || !stage.classList.contains("open")) {{
  throw new Error("Group editor Escape must close ONLY group editor");
}}
dispatchEscape();
if (stage.classList.contains("open") || imageViewerClosedCount !== 3) {{
  throw new Error("Following Escape must close Image Viewer");
}}

// Scenario D: Custom <select> dropdown over Settings sheet revealing Image Viewer -> 3 presses, no cascade
stage.classList.remove("open");
settingsOpen = true;
selectMenuOpen = true;
dispatchEscape();
if (selectMenuOpen || !settingsOpen || stage.classList.contains("open")) {{
  throw new Error("1st Escape must close ONLY custom <select> menu");
}}
dispatchEscape();
if (settingsOpen || !stage.classList.contains("open") || imageViewerClosedCount !== 3) {{
  throw new Error("2nd Escape must close Settings sheet without cascading into newly revealed Image Viewer");
}}
dispatchEscape();
if (stage.classList.contains("open") || imageViewerClosedCount !== 4) {{
  throw new Error("3rd Escape must close revealed Image Viewer");
}}

// Scenario E: Focused input over Image Viewer -> 1st Escape blurs input ONLY, 2nd closes Image Viewer
stage.classList.add("open");
document.activeElement = dom["url-input"];
dispatchEscape();
if (document.activeElement !== null || !stage.classList.contains("open") || imageViewerClosedCount !== 4) {{
  throw new Error("1st Escape with focused input must blur input without closing Image Viewer");
}}
dispatchEscape();
if (stage.classList.contains("open") || imageViewerClosedCount !== 5) {{
  throw new Error("2nd Escape after blur must close Image Viewer");
}}
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run BUG-12 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-12 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_13_keybind_capture_cleanup_and_full_command_dispatch() {
    let js = app_js();

    // 1. Static invariants: cancel hook wired in closeSheet, switchSheetTab, activateTab, and __v3.executePaletteCommand exposed
    let close_sheet_fn = slice_between(&js, "function closeSheet() {", "let currentSettingsSection =");
    assert!(
        close_sheet_fn.contains("window.__sgCancelKeybindCapture"),
        "closeSheet must cancel any active keybind capture"
    );

    let switch_sheet_fn = slice_between(&js, "async function switchSheetTab(tab, fromSync) {", "const resPane =");
    assert!(
        switch_sheet_fn.contains("window.__sgCancelKeybindCapture"),
        "switchSheetTab must cancel any active keybind capture on settings category switch"
    );

    let activate_tab_fn = slice_between(&js, "function activateTab(id, opts) {", "function pushClosedTab(");
    assert!(
        activate_tab_fn.contains("window.__sgCancelKeybindCapture"),
        "activateTab must cancel any active keybind capture when switching tabs"
    );

    let v3_exports = slice_between(&js, "window.__v3 = {", "toggleActiveMute:");
    assert!(
        v3_exports.contains("executePaletteCommand"),
        "window.__v3 must expose executePaletteCommand for full keybind command dispatch"
    );

    let keydown_dispatch = slice_between(
        &js,
        "// Load user keybinds at boot for live custom shortcut dispatch",
        "// Omnibar indicators are updated",
    );
    assert!(
        keydown_dispatch.contains("dispatchKeybindCommand(cmdId)"),
        "global userKeybindMap keydown handler must route through dispatchKeybindCommand(cmdId)"
    );
    assert!(
        !keydown_dispatch.contains("const directMap = {"),
        "legacy 6-command directMap must be replaced by full dispatchKeybindCommand"
    );

    // 2. Extract the actual keybind subsystem + closeSheet from app.js and verify runtime behavior in Node
    let kb_block = slice_between(
        &js,
        "// --- INTERACTIVE KEYBINDS EDITOR + LIVE DYNAMIC DISPATCH ---",
        "// ------------------------------------------------------------------------\n    // 7. CUSTOM ANIMATED <select> UPGRADER",
    );

    let registry = singularity_ui::CommandRegistry::new();
    let all_registry_ids: Vec<&str> = registry.all().iter().map(|c| c.id.as_str()).collect();
    assert!(
        all_registry_ids.len() >= 80,
        "CommandRegistry should contain 80+ commands, got {}",
        all_registry_ids.len()
    );
    let registry_ids_json = serde_json::to_string(&all_registry_ids).unwrap();

    let probe = format!(
        r#"
let currentLang = "en";
let activeKeybindCapture = null;
let activeOpenSelectMenu = null;
let userKeybindMap = new Map();
const L = (en) => en;
const toasts = [];
const showToast = (m) => toasts.push(m);
const anyModalOpen = () => false;
const apiPost = async () => ({{ json: async () => ({{ ok: true }}) }});

// Minimal DOM & event target harness
function makeEl(tag, cls, text) {{
  const listeners = new Map();
  const classes = new Set(cls ? String(cls).split(/\s+/).filter(Boolean) : []);
  const node = {{
    tagName: String(tag || "div").toUpperCase(),
    type: "",
    textContent: text !== undefined && text !== null ? String(text) : "",
    children: [],
    classList: {{
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      contains: (c) => classes.has(c)
    }},
    appendChild(child) {{ this.children.push(child); return child; }},
    replaceChildren(...items) {{ this.children = items; }},
    contains(other) {{ return other === this || this.children.some(c => c === other || (c.contains && c.contains(other))); }},
    addEventListener(type, fn) {{
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    }},
    removeEventListener(type, fn) {{
      const arr = listeners.get(type) || [];
      listeners.set(type, arr.filter(x => x !== fn));
    }},
    dispatch(type, ev = {{}}) {{
      for (const fn of [...(listeners.get(type) || [])]) fn(ev);
    }}
  }};
  return node;
}}

const editorBox = makeEl("div", "", "");
const outsideNode = makeEl("div", "", "");
const el = (tag, cls, text) => makeEl(tag, cls, text);
const byId = (id) => (id === "v3-keybinds-editor" ? editorBox : null);

const winListeners = new Map();
const docListeners = new Map();
const window = {{
  addEventListener(type, fn, capture) {{
    const key = type + ":" + (capture ? "cap" : "bub");
    if (!winListeners.has(key)) winListeners.set(key, []);
    winListeners.get(key).push(fn);
  }},
  removeEventListener(type, fn, capture) {{
    const key = type + ":" + (capture ? "cap" : "bub");
    const arr = winListeners.get(key) || [];
    winListeners.set(key, arr.filter(x => x !== fn));
  }},
  dispatch(type, capture, ev = {{}}) {{
    const key = type + ":" + (capture ? "cap" : "bub");
    for (const fn of [...(winListeners.get(key) || [])]) fn(ev);
  }},
  count(type, capture) {{
    const key = type + ":" + (capture ? "cap" : "bub");
    return (winListeners.get(key) || []).length;
  }},
  __v3: {{
    executePaletteCommand: (id) => paletteCalls.push(id),
    loadSettingsPane: () => {{}}
  }}
}};
const document = {{
  hidden: false,
  getElementById: (id) => byId(id),
  addEventListener(type, fn) {{
    if (!docListeners.has(type)) docListeners.set(type, []);
    docListeners.get(type).push(fn);
  }},
  removeEventListener(type, fn) {{
    const arr = docListeners.get(type) || [];
    docListeners.set(type, arr.filter(x => x !== fn));
  }},
  count(type) {{
    return (docListeners.get(type) || []).length;
  }}
}};

const shortcutCalls = [];
const paletteCalls = [];
const popoverCalls = [];
const handleBrowserShortcut = (act, idx) => shortcutCalls.push({{ act, idx }});
const handlePopoverActionInMain = (act, payload) => popoverCalls.push({{ act, payload }});
const getActiveTab = () => null;
const isInternalSettingsUrl = () => false;
const closeTab = () => {{}};

const stopVaultTotpTicker = () => {{}};
{close_sheet_fn}

{kb_block}

// --- A. Capture cleanup lifecycle tests ---
const sampleKb = {{
  commands: [
    {{ id: "tab.new", title_en: "New Tab", title_fr: "Nouvel onglet" }},
    {{ id: "nav.back", title_en: "Navigate Back", title_fr: "Page précédente" }}
  ],
  bindings: {{ "tab.new": "Ctrl+T", "nav.back": "Alt+ArrowLeft" }},
  user_overrides: {{}}
}};
renderKeybindsEditor(sampleKb);
const btn0 = editorBox.children[0].children[1].children[0];
const btn1 = editorBox.children[1].children[1].children[0];
if (btn0.textContent !== "Ctrl+T") throw new Error("Expected initial label Ctrl+T, got " + btn0.textContent);

// A1. Blur cancels active capture, removes all listeners, restores label
btn0.dispatch("click");
if (!activeKeybindCapture || !btn0.classList.contains("capturing") || btn0.textContent !== "Press shortcut...") {{
  throw new Error("Expected capture mode active after click");
}}
if (window.count("keydown", true) !== 1 || window.count("blur", false) !== 1 || window.count("pointerdown", true) !== 1) {{
  throw new Error("Expected keydown, blur, and pointerdown listeners attached during capture");
}}
window.dispatch("blur", false);
if (activeKeybindCapture !== null) throw new Error("Expected activeKeybindCapture cleared on window.blur");
if (btn0.classList.contains("capturing") || btn0.textContent !== "Ctrl+T") {{
  throw new Error("Expected button state & label restored on window.blur, got: " + btn0.textContent);
}}
if (window.count("keydown", true) !== 0 || window.count("blur", false) !== 0 || window.count("pointerdown", true) !== 0 || document.count("visibilitychange") !== 0) {{
  throw new Error("Capture listeners leaked after window.blur");
}}

// A2. Outside pointerdown cancels capture and restores label
btn0.dispatch("click");
window.dispatch("pointerdown", true, {{ target: outsideNode }});
if (activeKeybindCapture !== null || btn0.classList.contains("capturing") || btn0.textContent !== "Ctrl+T") {{
  throw new Error("Expected capture cancelled on outside pointerdown");
}}
if (window.count("keydown", true) !== 0 || window.count("pointerdown", true) !== 0) {{
  throw new Error("Capture listeners leaked after outside pointerdown");
}}

// A3. closeSheet() cancels capture and restores label
btn1.dispatch("click");
if (!activeKeybindCapture || btn1.textContent !== "Press shortcut...") {{
  throw new Error("Expected capture mode active on btn1");
}}
closeSheet();
if (activeKeybindCapture !== null || btn1.classList.contains("capturing") || btn1.textContent !== "Alt+ArrowLeft") {{
  throw new Error("Expected closeSheet() to cancel capture and restore Alt+ArrowLeft, got: " + btn1.textContent);
}}
if (window.count("keydown", true) !== 0 || window.count("blur", false) !== 0 || window.count("pointerdown", true) !== 0) {{
  throw new Error("Capture listeners leaked after closeSheet()");
}}

// A4. Re-rendering editor cancels active capture without leaking listeners
btn0.dispatch("click");
renderKeybindsEditor(sampleKb);
if (activeKeybindCapture !== null || window.count("keydown", true) !== 0 || window.count("blur", false) !== 0 || window.count("pointerdown", true) !== 0) {{
  throw new Error("Re-rendering keybinds editor leaked capture listeners");
}}

// --- B. Canonical combo normalization & override precedence ---
rebuildUserKeybindMap({{
  bindings: {{
    "nav.back": "Alt+ArrowLeft",
    "internal.settings": "Ctrl+,",
    "zoom.in": "Ctrl+=",
    "tab.new": "Ctrl+T",
    "ui.shortcuts_help": "Ctrl+K, Ctrl+S"
  }},
  user_overrides: {{
    "tab.new": null,
    "nav.reload": "Alt+Left"
  }}
}});
if (userKeybindMap.has("ctrl+t")) throw new Error("Null override must unbind Ctrl+T");
if (userKeybindMap.get("ctrl+,") !== "internal.settings") throw new Error("Ctrl+, must be preserved in userKeybindMap");
if (userKeybindMap.get("ctrl+=") !== "zoom.in") throw new Error("Ctrl+= must be preserved in userKeybindMap");
if (userKeybindMap.get(normalizeEventToCombo({{ altKey: true, key: "ArrowLeft" }}).toLowerCase()) !== "nav.reload") {{
  throw new Error("User override Alt+Left must canonicalize to alt+arrowleft and override default nav.back");
}}

// --- C. Full CommandRegistry + flat UI command dispatch coverage ---
const registryIds = {registry_ids_json};
for (const id of registryIds) {{
  const before = shortcutCalls.length + paletteCalls.length + popoverCalls.length;
  const ok = dispatchKeybindCommand(id);
  const after = shortcutCalls.length + paletteCalls.length + popoverCalls.length;
  if (!ok || after !== before + 1) {{
    throw new Error("dispatchKeybindCommand failed for CommandRegistry command: " + id);
  }}
}}

const flatAliases = [
  "new_tab", "close_tab", "reopen_tab", "next_tab", "prev_tab",
  "reload", "hard_reload", "go_back", "go_forward", "focus_omnibox",
  "find_in_page", "open_history", "open_bookmarks", "open_downloads", "open_settings",
  "toggle_sidebar", "toggle_vertical_tabs", "toggle_split_view",
  "zoom_in", "zoom_out", "zoom_reset", "toggle_fullscreen", "toggle_devtools",
  "print_page", "view_source", "save_page", "open_private_window", "new_window",
  "duplicate_tab", "move_tab_left", "move_tab_right", "toggle_power_saver",
  "toggle_mute", "toggle_bookmarks_bar", "open_palette", "open_tab_search"
];
for (const alias of flatAliases) {{
  const before = shortcutCalls.length + paletteCalls.length + popoverCalls.length;
  const ok = dispatchKeybindCommand(alias);
  const after = shortcutCalls.length + paletteCalls.length + popoverCalls.length;
  if (!ok || after !== before + 1) {{
    throw new Error("dispatchKeybindCommand failed for flat UI command alias: " + alias);
  }}
}}
if (dispatchKeybindCommand("nonexistent.command.id") !== false) {{
  throw new Error("Unknown command ID must return false");
}}
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run BUG-13 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-13 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_15_toggle_bookmarks_bar_preserves_always_and_new_tab_only_modes() {
    let js = app_js();

    let state_decl_src = slice_between(
        &js,
        "const visualRegistryState = {};",
        "let visualRegistryHydrated = false;",
    );
    assert!(
        state_decl_src.contains("let lastVisibleBookmarksBarMode"),
        "app.js must declare dedicated lastVisibleBookmarksBarMode variable"
    );

    let live_effect_src = slice_between(
        &js,
        "function applyLiveVisualSettingEffect(key, val) {",
        "let liveVisualRegistryHydrated = false;",
    );
    assert!(
        live_effect_src.contains("lastVisibleBookmarksBarMode")
            && live_effect_src.contains("window.__sgBookmarksBarMode"),
        "applyLiveVisualSettingEffect must update lastVisibleBookmarksBarMode and window.__sgBookmarksBarMode"
    );

    let pop_handler_src = slice_between(
        &js,
        "async function handlePopoverActionInMain(",
        "case \"open_reader_mode\":",
    );
    let toggle_case_src = &pop_handler_src[pop_handler_src
        .find("case \"toggle_bookmarks_bar\":")
        .expect("missing case \"toggle_bookmarks_bar\": in handlePopoverActionInMain")..];
    assert!(
        toggle_case_src.contains("lastVisibleBookmarksBarMode")
            && toggle_case_src.contains("window.__sgBookmarksBarMode"),
        "toggle_bookmarks_bar must use lastVisibleBookmarksBarMode and sync window.__sgBookmarksBarMode"
    );

    let probe = format!(
        r#"
"use strict";
const posts = [];
let refreshSelectCalls = 0;
let syncInsetsCalls = 0;

const bmBar = {{ style: {{ display: "" }} }};
const bmSelect = {{
  tagName: "SELECT",
  value: "new_tab_only",
  classList: {{ contains: () => false }}
}};

const window = {{
  __sgOmniPrefs: {{}},
  __sgRefreshSelect: () => {{ refreshSelectCalls++; }},
  __v3: {{ syncChromeInsets: () => {{ syncInsetsCalls++; }} }}
}};

const document = {{
  body: {{ classList: {{ toggle: () => {{}} }} }},
  getElementById: (id) => {{
    if (id === "ntp-bookmarks-bar") return bmBar;
    if (id === "sg-bm-bar-mode") return bmSelect;
    return null;
  }}
}};

function byId(id) {{ return document.getElementById(id); }}
function apiPost(url, body) {{
  posts.push({{ url, body }});
  return Promise.resolve({{ ok: true }});
}}

{state_decl_src}
{live_effect_src}

function runAction(action) {{
  switch (action) {{
{toggle_case_src}
  }}
}}

function assertEq(actual, expected, msg) {{
  if (actual !== expected) {{
    throw new Error(msg + " (expected=" + JSON.stringify(expected) + ", actual=" + JSON.stringify(actual) + ")");
  }}
}}

// 1. Round-trip from "always" -> "never" -> "always"
applyLiveVisualSettingEffect("bookmarks.bar.visibility_mode", "always");
assertEq(visualRegistryState["bookmarks.bar.visibility_mode"], "always", "initial always in state");
assertEq(window.__sgBookmarksBarMode, "always", "initial always on window");
assertEq(bmBar.style.display, "", "bar visible in always mode");

runAction("toggle_bookmarks_bar");
assertEq(visualRegistryState["bookmarks.bar.visibility_mode"], "never", "first toggle hides bar");
assertEq(window.__sgBookmarksBarMode, "never", "window mode synced to never");
assertEq(bmBar.style.display, "none", "bar hidden after first toggle");
assertEq(bmSelect.value, "never", "settings select synced to never");
assertEq(posts[posts.length - 1].body.val, "never", "persisted never");

runAction("toggle_bookmarks_bar");
assertEq(visualRegistryState["bookmarks.bar.visibility_mode"], "always", "second toggle restores always");
assertEq(window.__sgBookmarksBarMode, "always", "window mode restored to always");
assertEq(bmBar.style.display, "", "bar shown after restore");
assertEq(bmSelect.value, "always", "settings select restored to always");
assertEq(posts[posts.length - 1].body.val, "always", "persisted always");

// 2. Round-trip from "new_tab_only" -> "never" -> "new_tab_only"
applyLiveVisualSettingEffect("bookmarks.bar.visibility_mode", "new_tab_only");
assertEq(window.__sgBookmarksBarMode, "new_tab_only", "switched to new_tab_only");

runAction("toggle_bookmarks_bar");
assertEq(visualRegistryState["bookmarks.bar.visibility_mode"], "never", "hide from new_tab_only");
assertEq(window.__sgBookmarksBarMode, "never", "window mode never from new_tab_only");
assertEq(bmSelect.value, "never", "select synced to never from new_tab_only");

runAction("toggle_bookmarks_bar");
assertEq(visualRegistryState["bookmarks.bar.visibility_mode"], "new_tab_only", "restore new_tab_only");
assertEq(window.__sgBookmarksBarMode, "new_tab_only", "window mode restored to new_tab_only");
assertEq(bmSelect.value, "new_tab_only", "select restored to new_tab_only");
assertEq(posts[posts.length - 1].body.val, "new_tab_only", "persisted new_tab_only");

// 3. Settings changed to "always", then Settings changed to "never", then toggle restores "always"
applyLiveVisualSettingEffect("bookmarks.bar.visibility_mode", "always");
applyLiveVisualSettingEffect("bookmarks.bar.visibility_mode", "never");
runAction("toggle_bookmarks_bar");
assertEq(visualRegistryState["bookmarks.bar.visibility_mode"], "always", "toggle after settings=never restores previous always");
assertEq(window.__sgBookmarksBarMode, "always", "window mode restored to always after settings=never");

// 4. Direct state update to "always" (without prior applyLiveVisualSettingEffect) still preserved across toggle
applyLiveVisualSettingEffect("bookmarks.bar.visibility_mode", "new_tab_only");
visualRegistryState["bookmarks.bar.visibility_mode"] = "always";
runAction("toggle_bookmarks_bar");
assertEq(visualRegistryState["bookmarks.bar.visibility_mode"], "never", "toggle hides direct always state");
runAction("toggle_bookmarks_bar");
assertEq(visualRegistryState["bookmarks.bar.visibility_mode"], "always", "toggle restores direct always state");

if (refreshSelectCalls < 6 || syncInsetsCalls < 6) {{
  throw new Error("Expected settings select refresh and chrome insets sync on each toggle");
}}
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run BUG-15 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-15 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_19_sidebar_render_race_guard_and_interactive_items() {
    let js = app_js();
    let routes_tools = read_ui_asset("src/api_v3/routes_tools_privacy.rs");

    let sb_block = slice_between(&js, "let sbRenderSeq = 0;", "function toggleSidebar()");

    // 1. Source invariants for sequence guard & backend routes
    assert!(
        sb_block.contains("const mySeq = ++sbRenderSeq;")
            && sb_block.matches("if (mySeq !== sbRenderSeq) return;").count() >= 7,
        "renderSidebarPanel must guard every async continuation and catch block with mySeq !== sbRenderSeq"
    );
    assert!(
        sb_block.contains("body.replaceChildren()"),
        "renderSidebarPanel must clear #v3-sb-body via body.replaceChildren() only after passing the sequence guard"
    );
    for route in [
        "/api/reading_list/delete",
        "/api/notes/delete",
        "/api/notes/update",
        "/api/collections/delete",
        "/api/collections/remove_item",
    ] {
        assert!(
            sb_block.contains(route),
            "renderSidebarPanel must wire {route}"
        );
        assert!(
            routes_tools.contains(&format!("\"{route}\"")),
            "routes_tools_privacy.rs must implement backend route {route}"
        );
    }

    // 2. Behavioral Node test: concurrent tab-switch race + interactivity for all 4 sections
    let probe = format!(
        r#"
"use strict";

function makeEl(tag) {{
  const el = {{
    tagName: String(tag || "div").toUpperCase(),
    className: "",
    dataset: {{}},
    attrs: {{}},
    style: {{}},
    children: [],
    listeners: {{}},
    value: "",
    type: "",
    title: "",
    _text: "",
    get textContent() {{
      if (this.children.length > 0) return this.children.map((c) => c.textContent).join(" ");
      return this._text;
    }},
    set textContent(v) {{
      this.children = [];
      this._text = String(v == null ? "" : v);
    }},
    classList: {{
      _set: new Set(),
      toggle(c, force) {{
        if (force === undefined) {{
          if (this._set.has(c)) this._set.delete(c);
          else this._set.add(c);
        }} else if (force) {{
          this._set.add(c);
        }} else {{
          this._set.delete(c);
        }}
      }},
      contains(c) {{ return this._set.has(c); }}
    }},
    setAttribute(k, v) {{ this.attrs[k] = String(v); }},
    getAttribute(k) {{ return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }},
    appendChild(child) {{ this.children.push(child); return child; }},
    replaceChildren(...nodes) {{
      this._text = "";
      this.children = nodes.slice();
    }},
    addEventListener(ev, fn) {{
      if (!this.listeners[ev]) this.listeners[ev] = [];
      this.listeners[ev].push(fn);
    }},
    async click() {{
      const fns = this.listeners.click || [];
      let stopped = false;
      const ev = {{ stopPropagation() {{ stopped = true; }}, preventDefault() {{}} }};
      for (const fn of fns) {{
        await fn(ev);
      }}
      return stopped;
    }},
    findAll(pred, out = []) {{
      if (pred(this)) out.push(this);
      for (const c of this.children) c.findAll(pred, out);
      return out;
    }}
  }};
  return el;
}}

const bodyEl = makeEl("div");
const tabBtns = ["bookmarks", "history", "downloads", "reading", "notes", "collections"].map((name) => {{
  const b = makeEl("button");
  b.dataset.sb = name;
  return b;
}});
const document = {{
  createElement: (tag) => makeEl(tag),
  getElementById: (id) => (id === "v3-sb-body" ? bodyEl : null),
  querySelectorAll: (sel) => (sel === ".v3-sb-tab[data-sb]" ? tabBtns : [])
}};
const byId = (id) => document.getElementById(id);
const mk = (tag, cls, text) => {{
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}};
const L = (en) => en;

let sbTab = "bookmarks";
const navigated = [];
const openedTabs = [];
const toasts = [];
const copied = [];
const apiCalls = [];
const navigator = {{
  clipboard: {{
    writeText: async (txt) => {{ copied.push(txt); }}
  }}
}};
const getActiveTab = () => ({{ url: "https://active.example", title: "Active Page" }});
const navigateInput = (url) => navigated.push(url);
const createNewTab = (url, title) => openedTabs.push({{ url, title }});
const showToast = (msg) => toasts.push(msg);
const apiPost = async () => ({{ json: async () => ({{ ok: true }}) }});

function deferred() {{
  let resolve, reject;
  const promise = new Promise((res, rej) => {{ resolve = res; reject = rej; }});
  return {{ promise, resolve, reject }};
}}

let apiHandler = null;
async function apiJson(url, method, payload) {{
  apiCalls.push({{ url, method: method || "GET", payload }});
  if (apiHandler) return apiHandler(url, method || "GET", payload);
  return {{}};
}}

{sb_block}

(async () => {{
  // === 1. Race condition: call #1 (bookmarks) resolves AFTER call #2 (reading) ===
  const dSlowBm = deferred();
  const dFastRead = deferred();
  apiHandler = (url) => {{
    if (url === "/api/bookmarks/tree") return dSlowBm.promise;
    if (url === "/api/reading_list/list") return dFastRead.promise;
    return Promise.resolve({{}});
  }};

  const p1 = renderSidebarPanel("bookmarks");
  const p2 = renderSidebarPanel("reading");

  // Resolve second call first
  dFastRead.resolve({{
    items: [{{ id: "rl_1", title: "Fast Read Article", url: "https://read.example/fast" }}]
  }});
  await p2;
  if (!bodyEl.textContent.includes("Fast Read Article")) {{
    throw new Error("Expected Fast Read Article after p2, got: " + bodyEl.textContent);
  }}

  // Now resolve stale first call — MUST be discarded by sbRenderSeq guard
  dSlowBm.resolve({{
    children: [{{ id: "bm_stale", kind: "url", title: "Stale Bookmark", url: "https://stale.example" }}]
  }});
  await p1;
  if (bodyEl.textContent.includes("Stale Bookmark") || !bodyEl.textContent.includes("Fast Read Article")) {{
    throw new Error("Race condition leaked stale bookmarks into reading panel: " + bodyEl.textContent);
  }}

  // Also test stale rejection in catch block does not clobber newer tab
  const dSlowFail = deferred();
  const dFastOk = deferred();
  apiHandler = (url) => {{
    if (url === "/api/history/query?limit=40") return dSlowFail.promise;
    if (url === "/api/notes/list") return dFastOk.promise;
    return Promise.resolve({{}});
  }};
  const pFail = renderSidebarPanel("history");
  const pOk = renderSidebarPanel("notes");
  dFastOk.resolve({{ notes: [{{ id: "n_ok", title: "Safe Note", markdown: "body" }}] }});
  await pOk;
  dSlowFail.reject(new Error("Stale network failure"));
  await pFail;
  if (bodyEl.textContent.includes("Stale network failure") || !bodyEl.textContent.includes("Safe Note")) {{
    throw new Error("Stale error overwrote active tab: " + bodyEl.textContent);
  }}

  // === 2. Bookmarks: recursive expandable/collapsible folders ===
  apiHandler = (url) => {{
    if (url === "/api/bookmarks/tree") {{
      return Promise.resolve({{
        children: [
          {{ id: "f_work", kind: "folder", title: "Work" }},
          {{ id: "b_root", kind: "url", title: "Root Link", url: "https://root.example" }}
        ]
      }});
    }}
    if (url === "/api/bookmarks/tree?parent_id=f_work") {{
      return Promise.resolve({{
        children: [
          {{ id: "f_sub", kind: "folder", title: "Subfolder" }},
          {{ id: "b_doc", kind: "url", title: "Docs", url: "https://docs.example" }}
        ]
      }});
    }}
    if (url === "/api/bookmarks/tree?parent_id=f_sub") {{
      return Promise.resolve({{
        children: [{{ id: "b_deep", kind: "url", title: "Deep Page", url: "https://deep.example" }}]
      }});
    }}
    return Promise.resolve({{}});
  }};
  await renderSidebarPanel("bookmarks");
  const workFolderRow = bodyEl.findAll((el) => el.dataset.folderId === "f_work")[0];
  if (!workFolderRow || workFolderRow.getAttribute("aria-expanded") !== "false") {{
    throw new Error("Expected collapsed Work folder row");
  }}
  await workFolderRow.click();
  if (workFolderRow.getAttribute("aria-expanded") !== "true") {{
    throw new Error("Expected Work folder to expand on click");
  }}
  const subFolderRow = bodyEl.findAll((el) => el.dataset.folderId === "f_sub")[0];
  if (!subFolderRow) throw new Error("Expected nested Subfolder after expanding Work");
  await subFolderRow.click();
  const deepRow = bodyEl.findAll((el) => el.className === "omni-item" && el.textContent.includes("Deep Page"))[0];
  if (!deepRow) throw new Error("Expected Deep Page after expanding nested Subfolder");
  await deepRow.click();
  if (navigated[navigated.length - 1] !== "https://deep.example") {{
    throw new Error("Clicking nested bookmark did not navigate: " + JSON.stringify(navigated));
  }}
  // Collapse Work folder again
  await workFolderRow.click();
  if (workFolderRow.getAttribute("aria-expanded") !== "false") {{
    throw new Error("Expected Work folder to collapse on second click");
  }}

  // === 3. Reading list: click opens in new tab, × deletes & re-renders ===
  let rlItems = [{{ id: "rl_42", title: "Rust Async Guide", url: "https://rust.example/async" }}];
  apiHandler = (url, method, payload) => {{
    if (url === "/api/reading_list/list") return Promise.resolve({{ items: rlItems.slice() }});
    if (url === "/api/reading_list/delete" && method === "POST") {{
      rlItems = rlItems.filter((x) => x.id !== payload.id);
      return Promise.resolve({{ ok: true, deleted: true }});
    }}
    return Promise.resolve({{}});
  }};
  await renderSidebarPanel("reading");
  const rlRow = bodyEl.findAll((el) => el.className === "omni-item")[0];
  if (!rlRow) throw new Error("Expected reading list row");
  await rlRow.click();
  if (openedTabs.length !== 1 || openedTabs[0].url !== "https://rust.example/async") {{
    throw new Error("Clicking reading list item must open in new tab: " + JSON.stringify(openedTabs));
  }}
  const rlDelBtn = rlRow.findAll((el) => el.tagName === "BUTTON" && el.textContent === "×")[0];
  if (!rlDelBtn) throw new Error("Expected × delete button on reading list item");
  await rlDelBtn.click();
  await new Promise((r) => setTimeout(r, 0));
  if (rlItems.length !== 0 || bodyEl.textContent.includes("Rust Async Guide")) {{
    throw new Error("Reading list delete did not remove item and re-render");
  }}

  // === 4. Notes: expand/edit, copy, and delete ===
  let notesData = [{{ id: "note_7", title: "Meeting", markdown: "Line 1\nLine 2" }}];
  apiHandler = (url, method, payload) => {{
    if (url === "/api/notes/list") return Promise.resolve({{ notes: notesData.slice() }});
    if (url === "/api/notes/update" && method === "POST") {{
      notesData = notesData.map((n) => (n.id === payload.id ? {{ ...n, title: payload.title, markdown: payload.markdown }} : n));
      return Promise.resolve({{ ok: true }});
    }}
    if (url === "/api/notes/delete" && method === "POST") {{
      notesData = notesData.filter((n) => n.id !== payload.id);
      return Promise.resolve({{ ok: true, deleted: true }});
    }}
    return Promise.resolve({{}});
  }};
  await renderSidebarPanel("notes");
  const noteRow = bodyEl.findAll((el) => el.className === "omni-item")[0];
  if (!noteRow) throw new Error("Expected note row");
  const copyBtn = noteRow.findAll((el) => el.tagName === "BUTTON" && el.textContent === "Copy")[0];
  if (!copyBtn) throw new Error("Expected Copy button on note row");
  await copyBtn.click();
  if (copied[0] !== "Line 1\nLine 2") {{
    throw new Error("Copy button did not copy note markdown: " + JSON.stringify(copied));
  }}
  await noteRow.click();
  if (noteRow.getAttribute("aria-expanded") !== "true") {{
    throw new Error("Clicking note row must expand detail editor");
  }}
  const noteEditTa = bodyEl.findAll((el) => el.tagName === "TEXTAREA")[1];
  const noteSaveBtn = bodyEl.findAll((el) => el.tagName === "BUTTON" && el.textContent === "Save Changes")[0];
  if (!noteEditTa || !noteSaveBtn) throw new Error("Expected inline note editor and Save Changes button");
  noteEditTa.value = "Updated Title\nUpdated Body";
  await noteSaveBtn.click();
  await new Promise((r) => setTimeout(r, 0));
  if (!bodyEl.textContent.includes("Updated Title")) {{
    throw new Error("Updating note did not persist and re-render");
  }}
  const updatedNoteRow = bodyEl.findAll((el) => el.className === "omni-item")[0];
  const noteDelBtn = updatedNoteRow.findAll((el) => el.tagName === "BUTTON" && el.textContent === "×")[0];
  await noteDelBtn.click();
  await new Promise((r) => setTimeout(r, 0));
  if (notesData.length !== 0 || bodyEl.textContent.includes("Updated Title")) {{
    throw new Error("Deleting note did not remove it and re-render");
  }}

  // === 5. Collections: expand items, open item URL, remove item, delete collection ===
  let colsData = [{{
    id: "col_1",
    title: "AI Papers",
    items: [{{
      id: "ci_1",
      kind: {{ kind: "page_link", url: "https://arxiv.example/1234", title: "Attention Paper" }}
    }}]
  }}];
  apiHandler = (url, method, payload) => {{
    if (url === "/api/collections/list") return Promise.resolve({{ collections: JSON.parse(JSON.stringify(colsData)) }});
    if (url === "/api/collections/remove_item" && method === "POST") {{
      colsData = colsData.map((c) => c.id === payload.collection_id ? {{ ...c, items: c.items.filter((i) => i.id !== payload.item_id) }} : c);
      return Promise.resolve({{ ok: true, deleted: true }});
    }}
    if (url === "/api/collections/delete" && method === "POST") {{
      colsData = colsData.filter((c) => c.id !== payload.id);
      return Promise.resolve({{ ok: true, deleted: true }});
    }}
    return Promise.resolve({{}});
  }};
  await renderSidebarPanel("collections");
  const colRow = bodyEl.findAll((el) => el.className === "omni-item" && el.textContent.includes("AI Papers"))[0];
  if (!colRow || colRow.getAttribute("aria-expanded") !== "false") {{
    throw new Error("Expected collapsed AI Papers collection row");
  }}
  await colRow.click();
  if (colRow.getAttribute("aria-expanded") !== "true") {{
    throw new Error("Expected AI Papers collection to expand on click");
  }}
  const itemRow = bodyEl.findAll((el) => el.className === "omni-item" && el.textContent.includes("Attention Paper"))[0];
  if (!itemRow) throw new Error("Expected Attention Paper item row inside expanded collection");
  await itemRow.click();
  if (!openedTabs.some((t) => t.url === "https://arxiv.example/1234")) {{
    throw new Error("Clicking collection item did not open URL: " + JSON.stringify(openedTabs));
  }}
  const itemDelBtn = itemRow.findAll((el) => el.tagName === "BUTTON" && el.textContent === "×")[0];
  await itemDelBtn.click();
  await new Promise((r) => setTimeout(r, 0));
  if (colsData[0].items.length !== 0) {{
    throw new Error("Removing collection item did not call /api/collections/remove_item");
  }}
  const colRowAfter = bodyEl.findAll((el) => el.className === "omni-item" && el.textContent.includes("AI Papers (0)"))[0];
  if (!colRowAfter) throw new Error("Expected collection count updated to (0)");
  const colDelBtn = colRowAfter.findAll((el) => el.tagName === "BUTTON" && el.textContent === "×")[0];
  await colDelBtn.click();
  await new Promise((r) => setTimeout(r, 0));
  if (colsData.length !== 0 || bodyEl.textContent.includes("AI Papers")) {{
    throw new Error("Deleting collection did not remove it and re-render");
  }}
}})().catch((err) => {{ console.error(err); process.exit(1); }});
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run BUG-19 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-19 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_20_per_tab_audio_muted_sync_and_media_control_popover_action() {
    let js = app_js();

    // 1. activeMuted must be declared once in outer scope and never shadowed inside initSingularityV3Shell
    assert_eq!(
        js.matches("let activeMuted = false;").count(),
        1,
        "activeMuted must have a single outer-scope declaration shared across __singularitySyncWeb, syncViewportToActiveTab, toggleActiveMute, and handlePopoverActionInMain"
    );
    let v3_body = slice_between(
        &js,
        "(function initSingularityV3Shell() {",
        "window.__v3 = {",
    );
    assert!(
        !v3_body.contains("let activeMuted"),
        "initSingularityV3Shell must not shadow outer activeMuted"
    );

    // 2. __singularitySyncWeb must handle typeof msg.audio_muted === "boolean" per tab
    let audio_sync_block = slice_between(
        &js,
        "if (typeof msg.audio_muted === \"boolean\") {",
        "if (msg.drm_fallback === true) {",
    );
    assert!(
        audio_sync_block.contains("targetTab.audioMuted = msg.audio_muted;"),
        "msg.audio_muted handler must update targetTab.audioMuted"
    );
    assert!(
        audio_sync_block.contains("activeMuted = msg.audio_muted;")
            && audio_sync_block.contains("syncActiveMuteVisualState(targetTab);"),
        "msg.audio_muted handler must sync activeMuted and mute visual state when target tab is active"
    );

    // 3. syncViewportToActiveTab and toggleActiveMute must use per-tab audioMuted
    let sync_vp = slice_between(
        &js,
        "function syncViewportToActiveTab(actionMode, opts) {",
        "function openBackgroundLazyTab(",
    );
    assert!(
        sync_vp.contains("activeMuted = !!(tab && tab.audioMuted);")
            && sync_vp.contains("syncActiveMuteVisualState(tab);"),
        "syncViewportToActiveTab must sync activeMuted and visual mute state from active tab.audioMuted"
    );

    let toggle_mute_block = slice_between(
        &js,
        "toggleActiveMute: () => {",
        "/* ============================================================================\n   * SINGULARITY SATISFYING MOTION ENGINE",
    );
    assert!(
        toggle_mute_block.contains("activeTab.audioMuted = nextMuted;")
            && toggle_mute_block.contains("cmd: \"set_tab_audio_muted\""),
        "toggleActiveMute must toggle activeTab.audioMuted and send set_tab_audio_muted IPC"
    );

    // 4. handlePopoverActionInMain must define case "media_control":
    let media_case = slice_between(
        &js,
        "case \"media_control\": {",
        "case \"new_tab\":",
    );
    assert!(
        media_case.contains("set_tab_audio_muted")
            && media_case.contains("activateTab(tabId)")
            && media_case.contains("closeTab(tabId)")
            && media_case.contains("/api/media/control"),
        "handlePopoverActionInMain case \"media_control\" must execute mute, focus, close, and media control actions"
    );

    // 5. Runtime Node behavioral test exercising actual extracted snippets
    let sync_visual_fn = slice_between(
        &js,
        "function syncActiveMuteVisualState(tab) {",
        "// `actionMode`: \"navigate\"",
    );
    let toggle_fn_body = slice_between(&js, "toggleActiveMute: () => {", "    };\n  })();");

    let probe = format!(
        r#"
"use strict";
let tabs = [
  {{ id: 1, title: "YouTube", audioMuted: false }},
  {{ id: 2, title: "Twitch", audioMuted: false }}
];
let activeTabId = 1;
let activeMuted = false;
const pillUpdates = [];
const nativeCalls = [];
const apiPosts = [];
const activatedTabs = [];
const closedTabs = [];
const toasts = [];
const mediaBtnClasses = new Set();
const mediaBtnAttrs = {{}};
const mediaBtn = {{
  classList: {{
    toggle: (cls, force) => {{
      if (force) mediaBtnClasses.add(cls);
      else mediaBtnClasses.delete(cls);
    }}
  }},
  setAttribute: (k, v) => {{ mediaBtnAttrs[k] = v; }}
}};
const document = {{
  getElementById: (id) => (id === "btn-v3-media" ? mediaBtn : null)
}};
const L = (en) => en;
const getActiveTab = () => tabs.find(t => t.id === activeTabId) || tabs[0];
const updateSingleTabPill = (t) => pillUpdates.push({{ id: t.id, muted: !!t.audioMuted }});
const sendNativeIpc = (p) => {{ nativeCalls.push(p); return true; }};
const apiPost = (url, body) => {{ apiPosts.push({{ url, body }}); return Promise.resolve({{ ok: true }}); }};
const activateTab = (id) => {{
  activeTabId = id;
  const tab = getActiveTab();
  activeMuted = !!(tab && tab.audioMuted);
  syncActiveMuteVisualState(tab);
  activatedTabs.push(id);
}};
const closeTab = (id) => {{ closedTabs.push(id); }};
const showToast = (msg) => toasts.push(msg);

{sync_visual_fn}

function handleSyncWebAudio(msg) {{
{audio_sync_block}
}}

const v3 = {{
{toggle_fn_body}
}};

function dispatchMediaControl(p) {{
  switch ("media_control") {{
{media_case}
  }}
}}

// A) Background tab 2 muted via __singularitySyncWeb must NOT clobber active tab 1's activeMuted
handleSyncWebAudio({{ tab_id: 2, audio_muted: true }});
if (tabs[1].audioMuted !== true || tabs[0].audioMuted !== false) {{
  throw new Error("Expected tab 2 muted and tab 1 unmuted, got: " + JSON.stringify(tabs));
}}
if (activeMuted !== false || mediaBtnClasses.has("muted")) {{
  throw new Error("Background tab mute must not flip activeMuted or #btn-v3-media");
}}

// B) Switching active tab to tab 2 must sync activeMuted=true & #btn-v3-media.muted
activateTab(2);
if (activeMuted !== true || !mediaBtnClasses.has("muted") || mediaBtnAttrs["aria-pressed"] !== "true") {{
  throw new Error("Switching to muted tab 2 must sync activeMuted and #btn-v3-media");
}}

// C) toggleActiveMute on tab 2 must unmute tab 2 (not rely on stale global flag)
v3.toggleActiveMute();
if (tabs[1].audioMuted !== false || activeMuted !== false || mediaBtnClasses.has("muted")) {{
  throw new Error("toggleActiveMute on muted tab 2 must unmute it");
}}
const lastMuteIpc = nativeCalls[nativeCalls.length - 1];
if (!lastMuteIpc || lastMuteIpc.cmd !== "set_tab_audio_muted" || lastMuteIpc.tab_id !== 2 || lastMuteIpc.muted !== false) {{
  throw new Error("Unexpected IPC from toggleActiveMute: " + JSON.stringify(lastMuteIpc));
}}

// D) Active tab sync without explicit tab_id defaults to activeTabId
handleSyncWebAudio({{ audio_muted: true }});
if (tabs[1].audioMuted !== true || activeMuted !== true || !mediaBtnClasses.has("muted")) {{
  throw new Error("Omitted tab_id must apply msg.audio_muted to active tab");
}}

// E) handlePopoverActionInMain case "media_control": toggle_mute on background tab 1
dispatchMediaControl({{ tab_id: 1, action: "toggle_mute" }});
if (tabs[0].audioMuted !== true) throw new Error("media_control toggle_mute failed on tab 1");
if (!nativeCalls.some(c => c.cmd === "set_tab_audio_muted" && c.tab_id === 1 && c.muted === true)) {{
  throw new Error("media_control toggle_mute did not emit set_tab_audio_muted");
}}
if (!apiPosts.some(r => r.url === "/api/media/control" && r.body.tab_id === 1 && r.body.action && r.body.action.SetMuted === true)) {{
  throw new Error("media_control toggle_mute did not POST /api/media/control SetMuted");
}}

// F) handlePopoverActionInMain case "media_control": focus_tab, play_pause, seek_rel, volume, next, close
dispatchMediaControl({{ tab_id: 1, action: "focus_tab" }});
if (activeTabId !== 1 || activeMuted !== true) throw new Error("media_control focus_tab did not activate tab 1");

dispatchMediaControl({{ tab_id: 1, action: "play_pause" }});
if (!apiPosts.some(r => r.url === "/api/media/control" && r.body.tab_id === 1 && r.body.action === "TogglePlayPause")) {{
  throw new Error("media_control play_pause did not POST TogglePlayPause");
}}

dispatchMediaControl({{ tab_id: 1, action: "seek_rel", value: -10 }});
if (!apiPosts.some(r => r.url === "/api/media/control" && r.body.action && r.body.action.SeekDelta === -10)) {{
  throw new Error("media_control seek_rel did not POST SeekDelta");
}}

dispatchMediaControl({{ tab_id: 1, action: "volume", value: 0.45 }});
if (!apiPosts.some(r => r.url === "/api/media/control" && r.body.action && r.body.action.SetVolume === 0.45)) {{
  throw new Error("media_control volume did not POST SetVolume");
}}

dispatchMediaControl({{ tab_id: 1, action: "next" }});
if (!apiPosts.some(r => r.url === "/api/media/control" && r.body.action === "NextTrack")) {{
  throw new Error("media_control next did not POST NextTrack");
}}

dispatchMediaControl({{ tab_id: 2, action: "close" }});
if (!closedTabs.includes(2)) throw new Error("media_control close did not close tab 2");
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run BUG-20 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-20 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_bug_27_sidebar_mode_auto_collapse_persistence_and_main_menu_sync() {
    let js = app_js();

    // 1. Static invariants: V3 shell sidebar mode controller + auto-collapse listeners
    let sb_state_helpers = slice_between(
        &js,
        "const SIDEBAR_MODE_STORAGE_KEY = \"sg_sidebar_mode\";",
        "let sbTab = \"bookmarks\";",
    );
    let sb_controller = slice_between(
        &js,
        "function setSidebarOpen(nextOpen) {",
        "// --- 6. POPOVER HUB",
    );
    assert!(
        sb_controller.contains("localStorage.setItem(SIDEBAR_MODE_STORAGE_KEY, next)"),
        "setSidebarMode must persist sidebar mode to localStorage"
    );
    assert!(
        sb_controller.contains("key: \"ui.sidebar.enabled\"")
            && sb_controller.contains("key: \"ui.sidebar.auto_hide_enabled\""),
        "setSidebarMode must sync ui.sidebar.enabled and ui.sidebar.auto_hide_enabled with settings registry"
    );
    assert!(
        sb_controller.contains("else if (next === \"auto\" && sbOpen)")
            && sb_controller.contains("function maybeAutoCollapseSidebar(target)"),
        "auto mode must handle auto-collapse and expose maybeAutoCollapseSidebar"
    );

    let sb_wiring = slice_between(
        &js,
        "byId(\"btn-v3-sidebar\")?.addEventListener(\"click\", toggleSidebar);",
        "byId(\"btn-v3-vertical-tabs\")?.addEventListener(",
    );
    assert!(
        sb_wiring.contains("document.addEventListener(\"mousedown\"")
            && sb_wiring.contains("maybeAutoCollapseSidebar(ev && ev.target)")
            && sb_wiring.contains("window.addEventListener(\"blur\"")
            && sb_wiring.contains("if (sbMode === \"auto\" && sbOpen)"),
        "V3 shell must wire document mousedown and window blur auto-collapse listeners for auto sidebar mode"
    );

    // 2. main_menu Section 3 segmented control reflects active sidebar mode and persists selection
    let main_menu_sb = slice_between(
        &js,
        "// Section 3 — Sidebar segmented control (Brave style inline bar)",
        "// Section 4 — Passwords, History, Bookmarks, Downloads, Extensions, Clear data",
    );
    assert!(
        main_menu_sb.contains("p.sidebar_mode || p.sidebarMode || readSidebarModeValue()")
            && main_menu_sb.contains("sbBtn.setAttribute(\"aria-pressed\", isActive ? \"true\" : \"false\")")
            && main_menu_sb.contains("sendPopoverAction(\"set_sidebar_mode\", { mode: opt.id }, false)"),
        "main_menu sidebar control must reflect active mode from payload/storage and dispatch set_sidebar_mode"
    );

    // 3. handlePopoverActionInMain dispatches set_sidebar_mode through window.__v3.setSidebarMode
    let set_sb_case = slice_between(
        &js,
        "case \"set_sidebar_mode\": {",
        "case \"history_delete_range\": {",
    );
    assert!(
        set_sb_case.contains("window.__v3.setSidebarMode(nextMode")
            && set_sb_case.contains("lastMainMenuPopoverPayload.sidebar_mode = sidebarMode")
            && set_sb_case.contains("lastMainMenuPopoverPayload.sidebarMode = sidebarMode"),
        "handlePopoverActionInMain must apply set_sidebar_mode via window.__v3.setSidebarMode and keep menu payload synced"
    );

    // 4. #btn-main-menu passes refreshed sidebar_mode / sidebarMode
    let btn_menu = slice_between(
        &js,
        "byId(\"btn-main-menu\")?.addEventListener(\"click\",",
        "byId(\"btn-ntp-bm-overflow\")?.addEventListener(",
    );
    assert!(
        btn_menu.contains("sidebarMode = readSidebarModeValue();")
            && btn_menu.contains("sidebar_mode: sidebarMode,")
            && btn_menu.contains("sidebarMode: sidebarMode,"),
        "#btn-main-menu must refresh sidebarMode and pass both sidebar_mode and sidebarMode in payload"
    );

    // 5. Behavioral Node.js verification using real sliced JS from app.js
    let phase3_sb_helpers = slice_between(
        &js,
        "const SIDEBAR_MODE_STORAGE_KEY = \"sg_sidebar_mode\";\n    function normalizeSidebarModeValue(",
        "// Per-tab live telemetry",
    );
    let probe = format!(
        r##"
"use strict";
const storageMap = new Map();
const localStorage = {{
  getItem: (k) => (storageMap.has(k) ? storageMap.get(k) : null),
  setItem: (k, v) => storageMap.set(k, String(v)),
  removeItem: (k) => storageMap.delete(k)
}};

function mkEl(tag, id) {{
  const classes = new Set();
  const attrs = new Map();
  const listeners = {{}};
  const node = {{
    tagName: String(tag || "div").toUpperCase(),
    id: id || "",
    className: "",
    textContent: "",
    type: "",
    dataset: {{}},
    children: [],
    parentNode: null,
    classList: {{
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      toggle: (c, force) => {{
        if (force === undefined) {{
          if (classes.has(c)) {{ classes.delete(c); return false; }}
          classes.add(c); return true;
        }}
        if (force) classes.add(c); else classes.delete(c);
        return !!force;
      }},
      contains: (c) => classes.has(c)
    }},
    setAttribute: (k, v) => attrs.set(k, String(v)),
    getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
    addEventListener: (ev, fn) => {{ (listeners[ev] ||= []).push(fn); }},
    dispatch: (ev, payload) => {{ (listeners[ev] || []).forEach(fn => fn(payload || {{ target: node }})); }},
    appendChild: (ch) => {{ ch.parentNode = node; node.children.push(ch); return ch; }},
    contains: (target) => {{
      let cur = target;
      while (cur) {{
        if (cur === node) return true;
        cur = cur.parentNode || null;
      }}
      return false;
    }},
    closest: (sel) => {{
      const ids = sel.split(",").map(s => s.trim()).filter(s => s.startsWith("#")).map(s => s.slice(1));
      let cur = node;
      while (cur) {{
        if (cur.id && ids.includes(cur.id)) return cur;
        cur = cur.parentNode || null;
      }}
      return null;
    }},
    querySelectorAll: (sel) => {{
      const out = [];
      const walk = (n) => {{
        for (const ch of n.children || []) {{
          if (sel === "button" && ch.tagName === "BUTTON") out.push(ch);
          walk(ch);
        }}
      }};
      walk(node);
      return out;
    }}
  }};
  Object.defineProperty(node, "className", {{
    get: () => Array.from(classes).join(" "),
    set: (val) => {{
      classes.clear();
      String(val || "").split(/\s+/).filter(Boolean).forEach(c => classes.add(c));
    }}
  }});
  return node;
}}

const sbEl = mkEl("aside", "v3-sidebar");
const sbInnerEl = mkEl("div", "v3-sb-inner");
sbEl.appendChild(sbInnerEl);
const sbBtnEl = mkEl("button", "btn-v3-sidebar");
const sbCloseEl = mkEl("button", "btn-v3-sb-close");
sbEl.appendChild(sbCloseEl);
const outsideEl = mkEl("div", "omnibar-input");
const bodyEl = mkEl("body", "");

const docListeners = {{}};
const winListeners = {{}};
const document = {{
  body: bodyEl,
  getElementById: (id) => {{
    if (id === "v3-sidebar") return sbEl;
    if (id === "btn-v3-sidebar") return sbBtnEl;
    if (id === "btn-v3-sb-close") return sbCloseEl;
    return null;
  }},
  addEventListener: (ev, fn) => {{ (docListeners[ev] ||= []).push(fn); }}
}};
const window = {{
  addEventListener: (ev, fn) => {{ (winListeners[ev] ||= []).push(fn); }}
}};
const byId = (id) => document.getElementById(id);
const el = (tag, cls, text) => {{
  const n = mkEl(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}};
const L = (en, fr) => fr;
const ICONS = {{ sidebar: [] }};
const mkIcon = () => mkEl("svg");
const visualRegistryState = {{}};
const postedSettings = [];
let insetSyncCount = 0;
let panelRenderCount = 0;
const syncChromeInsets = () => {{ insetSyncCount++; }};
const renderSidebarPanel = () => {{ panelRenderCount++; }};
const apiPost = async (url, body) => {{
  postedSettings.push({{ url, body }});
  return {{ ok: true, json: async () => ({{ ok: true }}) }};
}};
const apiJson = async () => ({{ rows: [] }});

// Mount V3 sidebar controller + listeners from app.js in its own IIFE (mirroring initSingularityV3Shell)
(function initV3() {{
{sb_state_helpers}
let sbTab = "bookmarks";
{sb_controller}
{sb_wiring}

window.__v3 = {{
  toggleSidebar,
  setSidebarOpen,
  setSidebarMode,
  getSidebarMode: () => sbMode,
  isSidebarOpen: () => !!sbOpen,
  syncSidebarModeFromRegistry,
  maybeAutoCollapseSidebar
}};
}})();

// Mount Phase3 sidebar helpers + handlePopoverActionInMain set_sidebar_mode + main_menu renderer
{phase3_sb_helpers}
let lastMainMenuPopoverPayload = {{ sidebar_mode: sidebarMode, sidebarMode: sidebarMode }};
let currentPopoverKind = "main_menu";
let currentPopoverPayload = lastMainMenuPopoverPayload;
const sentPopoverActions = [];
function sendPopoverAction(action, payload, close) {{
  sentPopoverActions.push({{ action, payload, close }});
  if (action === "set_sidebar_mode") {{
    const p = payload || {{}};
    switch ("set_sidebar_mode") {{
      {set_sb_case}
    }}
  }}
}}

function renderMainMenuSidebarRow(p) {{
  const body = mkEl("div", "menu-body");
  {main_menu_sb}
  return body;
}}

// A) Default mode is "auto" and sidebar starts closed
if (window.__v3.getSidebarMode() !== "auto" || window.__v3.isSidebarOpen() !== false) {{
  throw new Error("Expected initial mode='auto' and sbOpen=false");
}}

// B) Render main_menu with sidebar_mode='auto' -> Auto button is active & aria-pressed='true'
const menuAuto = renderMainMenuSidebarRow({{ sidebar_mode: "auto" }});
const btnsAuto = menuAuto.querySelectorAll("button");
if (btnsAuto.length !== 3) throw new Error("Expected 3 sidebar mode buttons, got " + btnsAuto.length);
const btnOn = btnsAuto.find(b => b.dataset.sidebarMode === "on");
const btnAuto = btnsAuto.find(b => b.dataset.sidebarMode === "auto");
const btnOff = btnsAuto.find(b => b.dataset.sidebarMode === "off");
if (!btnAuto.classList.contains("active") || btnAuto.getAttribute("aria-pressed") !== "true") {{
  throw new Error("Expected Auto button active and aria-pressed=true when mode='auto'");
}}
if (btnOn.classList.contains("active") || btnOff.classList.contains("active")) {{
  throw new Error("Expected On and Off buttons inactive when mode='auto'");
}}

// C) Clicking "On" opens sidebar, persists "on", and outside click / blur do NOT collapse it
btnOn.dispatch("click");
if (window.__v3.getSidebarMode() !== "on" || !window.__v3.isSidebarOpen()) {{
  throw new Error("Expected mode='on' and sidebar open after clicking On");
}}
if (localStorage.getItem("sg_sidebar_mode") !== "on") {{
  throw new Error("Expected sg_sidebar_mode='on' persisted in localStorage");
}}
if (lastMainMenuPopoverPayload.sidebar_mode !== "on" || lastMainMenuPopoverPayload.sidebarMode !== "on") {{
  throw new Error("Expected lastMainMenuPopoverPayload synced to 'on'");
}}
(docListeners["mousedown"] || []).forEach(fn => fn({{ target: outsideEl }}));
(winListeners["blur"] || []).forEach(fn => fn());
if (!window.__v3.isSidebarOpen()) {{
  throw new Error("Sidebar must stay open on outside click / blur when mode='on'");
}}

// D) Clicking "Auto" switches to "auto", persists "auto", syncs registry keys, and collapses currently open sidebar
postedSettings.length = 0;
btnAuto.dispatch("click");
if (window.__v3.getSidebarMode() !== "auto" || window.__v3.isSidebarOpen()) {{
  throw new Error("Expected switching from 'on' to 'auto' to set mode='auto' and collapse open sidebar");
}}
if (localStorage.getItem("sg_sidebar_mode") !== "auto") {{
  throw new Error("Expected sg_sidebar_mode='auto' persisted in localStorage");
}}
const postedEnabled = postedSettings.find(x => x.body && x.body.key === "ui.sidebar.enabled");
const postedAutoHide = postedSettings.find(x => x.body && x.body.key === "ui.sidebar.auto_hide_enabled");
if (!postedEnabled || postedEnabled.body.val !== "true" || !postedAutoHide || postedAutoHide.body.val !== "true") {{
  throw new Error("Expected settings sync ui.sidebar.enabled=true & ui.sidebar.auto_hide_enabled=true, got: " + JSON.stringify(postedSettings));
}}

// E) In "auto" mode: opening via #btn-v3-sidebar opens it; click inside #v3-sidebar or on #btn-v3-sidebar does not auto-collapse; click outside DOES auto-collapse
sbBtnEl.dispatch("click");
if (!window.__v3.isSidebarOpen() || !sbEl.classList.contains("open") || !bodyEl.classList.contains("v3-sb-open")) {{
  throw new Error("Expected #btn-v3-sidebar click to open sidebar in auto mode");
}}
(docListeners["mousedown"] || []).forEach(fn => fn({{ target: sbInnerEl }}));
if (!window.__v3.isSidebarOpen()) {{
  throw new Error("Click inside #v3-sidebar must NOT auto-collapse sidebar in auto mode");
}}
(docListeners["mousedown"] || []).forEach(fn => fn({{ target: sbBtnEl }}));
if (!window.__v3.isSidebarOpen()) {{
  throw new Error("Mousedown on #btn-v3-sidebar must NOT pre-collapse sidebar before click toggle");
}}
const insetsBeforeOutside = insetSyncCount;
(docListeners["mousedown"] || []).forEach(fn => fn({{ target: outsideEl }}));
if (window.__v3.isSidebarOpen() || sbEl.classList.contains("open") || insetSyncCount <= insetsBeforeOutside) {{
  throw new Error("Click outside #v3-sidebar MUST auto-collapse sidebar and sync chrome insets in auto mode");
}}

// F) In "auto" mode: window.blur (focus moving to web page) MUST auto-collapse open sidebar
sbBtnEl.dispatch("click");
if (!window.__v3.isSidebarOpen()) throw new Error("Expected sidebar reopened before blur test");
(winListeners["blur"] || []).forEach(fn => fn());
if (window.__v3.isSidebarOpen() || sbEl.classList.contains("open")) {{
  throw new Error("window.blur MUST auto-collapse sidebar in auto mode");
}}

// G) Clicking "Off" persists "off", closes sidebar, and syncs ui.sidebar.enabled="false"
sbBtnEl.dispatch("click");
postedSettings.length = 0;
btnOff.dispatch("click");
if (window.__v3.getSidebarMode() !== "off" || window.__v3.isSidebarOpen()) {{
  throw new Error("Expected mode='off' to close sidebar");
}}
if (localStorage.getItem("sg_sidebar_mode") !== "off") {{
  throw new Error("Expected sg_sidebar_mode='off' persisted in localStorage");
}}
const offEnabled = postedSettings.find(x => x.body && x.body.key === "ui.sidebar.enabled");
if (!offEnabled || offEnabled.body.val !== "false") {{
  throw new Error("Expected ui.sidebar.enabled=false on mode='off'");
}}
"##
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run BUG-27 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-27 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_feat01_pinned_tabs_behavior_and_persistence() {
    let js = app_js();
    let css = read_ui_asset("assets/ui/styles.css");
    let win_state = read_ui_asset("src/server/windows_state.rs");
    let win_loop = read_ui_asset("src/server/windows_loop.rs");

    // 1. Structural & CSS invariants
    assert!(
        css.contains(".tab-strip-row .tab-pill.pinned {"),
        "styles.css must define .tab-strip-row .tab-pill.pinned"
    );
    let pinned_rule = slice_between(&css, ".tab-strip-row .tab-pill.pinned {", "}");
    for prop in [
        "flex: 0 0 38px;",
        "width: 38px;",
        "max-width: 38px;",
        "min-width: 38px;",
        "justify-content: center;",
        "padding: 0;",
    ] {
        assert!(
            pinned_rule.contains(prop),
            ".tab-strip-row .tab-pill.pinned missing `{prop}`"
        );
    }
    assert!(css.contains(".tab-pill.pinned .tab-label"));
    assert!(css.contains(".tab-pill.pinned .tab-close-btn"));
    assert!(css.contains(".tab-pill.pinned.active::before"));
    assert!(css.contains("var(--gold-core)"));

    // 2. Native context menu IPC propagation
    assert!(win_state.contains("is_pinned: bool"));
    assert!(win_loop.contains("\"is_pinned\": is_pinned"));
    assert!(js.contains("is_pinned: !!(tabObj && tabObj.pinned)"));
    assert!(js.contains("p.is_pinned ? L(\"Unpin tab\", \"Désépingler l'onglet\") : L(\"Pin tab\", \"Épingler l'onglet\")"));
    assert!(js.contains("sendTabAct(\"toggle_pin_tab\")"));
    assert!(js.contains("executeTabContextAction(\"toggle_pin_tab\""));

    // 3. Extract real app.js functions and verify behavior in Node.js
    let save_payload_fn = slice_between(&js, "function buildSaveTabsPayload() {", "function flushOpenTabsNow(");
    let pin_and_group_fns = slice_between(
        &js,
        "function normalizePinnedTabsOrder() {",
        "function nextGroupColor() {",
    );
    let ctx_action_fn = slice_between(
        &js,
        "function executeTabContextAction(",
        "let suppressTabClickUntil = 0;",
    );
    let ram_fns = slice_between(
        &js,
        "function maxActiveBackgroundTabsForMode() {",
        "function unloadInactiveTabsNow() {",
    );
    let drag_fns = slice_between(
        &js,
        "function captureDragGeometry(st) {",
        "strip.addEventListener(\"pointerdown\",",
    );

    let probe = format!(
        r##"
let tabs = [
  {{ id: 1, title: "Alpha", url: "https://alpha.example", groupId: "g1", pinned: false, lastActiveAt: 1000, unloaded: false, isPrivate: false }},
  {{ id: 2, title: "Beta",  url: "https://beta.example",  groupId: "g1", pinned: false, lastActiveAt: 1000, unloaded: false, isPrivate: false }},
  {{ id: 3, title: "Gamma", url: "https://gamma.example", groupId: null, pinned: false, lastActiveAt: 1000, unloaded: false, isPrivate: false }},
  {{ id: 4, title: "Delta", url: "https://delta.example", groupId: null, pinned: false, lastActiveAt: 1000, unloaded: false, isPrivate: false }},
];
let tabGroups = [{{ id: "g1", title: "Work", color: "#f0b254", collapsed: false }}];
let activeTabId = 4;
let tabUnloadMode = "medium";
let tabUnloadEffectiveSeconds = 60;
const visualRegistryState = {{}};
const closedTabs = [];
const ipcSent = [];
let renderCount = 0;
let persistCount = 0;
let updatedPills = [];
let toastLog = [];

const L = (en, _fr) => en;
const isInternalUiUrl = (u) => !u || u.startsWith("singularity://");
function findTabGroup(id) {{ return tabGroups.find(g => g.id === id) || null; }}
function pruneEmptyGroups() {{
  const used = new Set(tabs.map(t => t.groupId).filter(Boolean));
  tabGroups = tabGroups.filter(g => used.has(g.id));
}}
function renderTabs() {{ renderCount++; }}
function updateSingleTabPill(t) {{ updatedPills.push(t.id); }}
function persistOpenTabsIfEnabled() {{ persistCount++; }}
function showToast(msg) {{ toastLog.push(msg); }}
function sendNativeIpc(msg) {{ ipcSent.push(msg); }}
function pushClosedTab(t, idx) {{ closedTabs.push({{ id: t.id, idx }}); }}
function cleanupClosedTabResources() {{}}
function syncViewportToActiveTab() {{ renderCount++; }}
function closeGroupEditor() {{}}
let editingGroupId = null;
let suppressTabClickUntil = 0;
const performance = {{ now: () => 1000 }};

{save_payload_fn}
{pin_and_group_fns}
{ctx_action_fn}
{ram_fns}

// A) togglePinTab pins Beta (from group g1): detaches groupId, moves to index 0, persists, updates pill
executeTabContextAction("toggle_pin_tab", 2, null, null);
if (!tabs[0] || tabs[0].id !== 2 || !tabs[0].pinned || tabs[0].groupId !== null) {{
  throw new Error("Expected Beta (id=2) pinned at index 0 with groupId=null, got: " + JSON.stringify(tabs));
}}
if (renderCount === 0 || persistCount === 0 || !updatedPills.includes(2)) {{
  throw new Error("Expected renderTabs, persistOpenTabsIfEnabled, and updateSingleTabPill to run on pin");
}}

// B) Pin Delta (id=4): both pinned tabs stay grouped at head in relative order [2, 4, 1, 3]
togglePinTab(4);
const idsAfterSecondPin = tabs.map(t => t.id).join(",");
if (idsAfterSecondPin !== "2,4,1,3") {{
  throw new Error("Expected pinned tabs at head in relative order [2,4,1,3], got: " + idsAfterSecondPin);
}}

// C) buildSaveTabsPayload preserves pinned flags and omits group_id on pinned entries
const payload = buildSaveTabsPayload();
if (payload.tabs.length !== 4 || payload.tabs[0].pinned !== true || payload.tabs[1].pinned !== true || payload.tabs[2].pinned !== false) {{
  throw new Error("buildSaveTabsPayload pinned mismatch: " + JSON.stringify(payload.tabs));
}}
if (payload.tabs[0].group_id !== undefined) {{
  throw new Error("Pinned tab in buildSaveTabsPayload must not carry group_id");
}}

// D) sweepInactiveTabsForRam respects freeze_exceptions_pinned (default ON)
activeTabId = 1;
for (const t of tabs) {{ t.lastActiveAt = 1; t.unloaded = false; }}
sweepInactiveTabsForRam();
if (tabs.find(t => t.id === 2).unloaded || tabs.find(t => t.id === 4).unloaded) {{
  throw new Error("Pinned tabs must NOT be unloaded when freeze_exceptions_pinned defaults to true");
}}
if (!tabs.find(t => t.id === 3).unloaded) {{
  throw new Error("Unpinned inactive tab (id=3) MUST be unloaded by sweepInactiveTabsForRam");
}}

// E) Turning freeze_exceptions_pinned off allows sweeping pinned inactive tabs
visualRegistryState["performance.tabs.freeze_exceptions_pinned"] = "false";
sweepInactiveTabsForRam();
if (!tabs.find(t => t.id === 2).unloaded || !tabs.find(t => t.id === 4).unloaded) {{
  throw new Error("Pinned inactive tabs MUST be unloaded when freeze_exceptions_pinned is false");
}}

// F) Drag-and-drop boundary: unpinned tab cannot target pinned tabs, pinned tab cannot target unpinned tabs
let dragState = null;
let dragRafId = 0;
function clearDropMarkers() {{}}
function setDropMarker() {{}}
function detachTabToWindow() {{}}
const window = {{ innerWidth: 1200 }};
const barWrap = {{ getBoundingClientRect: () => ({{ top: 0, bottom: 40 }}) }};
function makePill(id, left, right) {{
  return {{
    dataset: {{ tabId: String(id) }},
    classList: {{ toggle() {{}}, remove() {{}}, add() {{}} }},
    getBoundingClientRect: () => ({{ left, right }})
  }};
}}
const strip = {{
  querySelectorAll: () => tabs.map((t, i) => makePill(t.id, i * 100, i * 100 + 80)),
  hasPointerCapture: () => false
}};
{drag_fns}

const stUnpinned = {{ tabId: 1, started: true, detaching: false, targetTabId: 2, insertAfter: false, pointerId: 1, pill: makePill(1, 200, 280) }};
captureDragGeometry(stUnpinned);
if (stUnpinned.cachedPills.some(c => c.tabId === 2 || c.tabId === 4)) {{
  throw new Error("Dragging unpinned tab must exclude pinned tabs from cachedPills");
}}
dragState = stUnpinned;
finishTabDrag(false);
if (tabs.map(t => t.id).join(",") !== "2,4,1,3") {{
  throw new Error("Dropping unpinned tab onto pinned target must be blocked, got: " + tabs.map(t => t.id).join(","));
}}

const stPinned = {{ tabId: 2, started: true, detaching: false, targetTabId: 3, insertAfter: true, pointerId: 2, pill: makePill(2, 0, 38) }};
captureDragGeometry(stPinned);
if (stPinned.cachedPills.some(c => c.tabId === 1 || c.tabId === 3)) {{
  throw new Error("Dragging pinned tab must exclude unpinned tabs from cachedPills");
}}
dragState = stPinned;
finishTabDrag(false);
if (tabs.map(t => t.id).join(",") !== "2,4,1,3") {{
  throw new Error("Dropping pinned tab onto unpinned target must be blocked, got: " + tabs.map(t => t.id).join(","));
}}

// Valid reorder within pinned partition: drag 2 after 4 -> [4, 2, 1, 3]
dragState = {{ tabId: 2, started: true, detaching: false, targetTabId: 4, insertAfter: true, pointerId: 3, pill: makePill(2, 0, 38) }};
finishTabDrag(false);
if (tabs.map(t => t.id).join(",") !== "4,2,1,3") {{
  throw new Error("Reordering within pinned partition should yield [4,2,1,3], got: " + tabs.map(t => t.id).join(","));
}}

// G) close_tabs_right from pinned tab 4 protects pinned tab 2 and closes unpinned 1 and 3
executeTabContextAction("close_tabs_right", 4, null, null);
if (tabs.map(t => t.id).join(",") !== "4,2") {{
  throw new Error("close_tabs_right must protect pinned tab 2 and close unpinned 1 & 3, got: " + tabs.map(t => t.id).join(","));
}}

// H) close_other_tabs keeps target unpinned tab AND all pinned tabs
tabs.push(
  {{ id: 5, title: "Eps",  url: "https://eps.example",  groupId: null, pinned: false, lastActiveAt: 1000, unloaded: false, isPrivate: false }},
  {{ id: 6, title: "Zeta", url: "https://zeta.example", groupId: null, pinned: false, lastActiveAt: 1000, unloaded: false, isPrivate: false }}
);
executeTabContextAction("close_other_tabs", 5, null, null);
if (tabs.map(t => t.id).join(",") !== "4,2,5") {{
  throw new Error("close_other_tabs must protect pinned tabs [4,2] while keeping 5, got: " + tabs.map(t => t.id).join(","));
}}

// I) Unpinning tab 4 places it right after remaining pinned tab 2 -> [2, 4, 5]
togglePinTab(4);
if (tabs.map(t => t.id).join(",") !== "2,4,5" || tabs[1].pinned !== false) {{
  throw new Error("Unpinning tab 4 should yield [2,4,5] with tab 4 unpinned, got: " + JSON.stringify(tabs));
}}
"##
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run FEAT-01 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for FEAT-01 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_feat_03_persistent_chrome_bookmarks_bar_and_ctrl_shift_b() {
    let body = read_ui_asset("assets/ui/body.html");
    let css = read_ui_asset("assets/ui/styles.css");
    let js = app_js();

    // 1. #chrome-bookmarks-bar exists directly after </header> inside #app-shell, while #ntp-bookmarks-bar remains in #ntp-view
    let after_header = slice_between(&body, "</header>", "<!-- SPLIT VIEW CONTROL BAR");
    assert!(
        after_header.contains("id=\"chrome-bookmarks-bar\"")
            && after_header.contains("id=\"chrome-bookmarks-strip\"")
            && after_header.contains("id=\"btn-chrome-bm-overflow\""),
        "#chrome-bookmarks-bar must be a direct child of #app-shell immediately after <header class=\"apple-bar\">"
    );
    assert!(
        body.contains("id=\"ntp-bookmarks-bar\""),
        "#ntp-bookmarks-bar must remain intact for New Tab Page"
    );

    // 2. CSS rules for #chrome-bookmarks-bar and vertical stacking via --v3-bm-bar-offset
    assert!(
        css.contains("#chrome-bookmarks-bar {")
            && css.contains("top: var(--bar-height);")
            && css.contains("height: 32px;")
            && css.contains("background: var(--bar-toolbar-bg, var(--glass-panel));")
            && css.contains("border-bottom: 1px solid var(--border-subtle, var(--border-hairline));")
            && css.contains("display: none;")
            && css.contains("body.bar-only.v3-bm-bar-always #chrome-bookmarks-bar {"),
        "styles.css must define #chrome-bookmarks-bar (32px, hidden by default, shown only in bar-only + v3-bm-bar-always)"
    );
    assert!(
        css.contains("body.bar-only #v3-split-bar {")
            && css.contains("top: calc(var(--bar-height) + var(--v3-bm-bar-offset, 0px));")
            && css.contains("top: calc(var(--bar-height) + var(--v3-bm-bar-offset, 0px) + var(--v3-split-top-offset, 0px));"),
        "styles.css must stack #v3-split-bar, #find-in-page-bar, #v3-sidebar, and #v3-vertical-rail using --v3-bm-bar-offset"
    );

    // 3. handleBrowserShortcut and keydown listener support toggle_bookmarks_bar & Ctrl+Shift+B
    let shortcut_fn = slice_between(
        &js,
        "function handleBrowserShortcut(action, index) {",
        "function closeTab(id) {",
    );
    assert!(
        shortcut_fn.contains("case \"toggle_bookmarks_bar\":")
            && shortcut_fn.contains("toggleBookmarksBarVisibility();"),
        "handleBrowserShortcut must handle case \"toggle_bookmarks_bar\" via toggleBookmarksBarVisibility()"
    );

    let keydown_block = slice_between(
        &js,
        "window.addEventListener(\"keydown\", (e) => {",
        "else if (ctrl && !e.shiftKey && (k === \"h\" || code === \"KeyH\"))",
    );
    assert!(
        keydown_block.contains("ctrl && e.shiftKey && (k === \"b\" || code === \"KeyB\")")
            && keydown_block.contains("handleBrowserShortcut(\"toggle_bookmarks_bar\", 0);"),
        "UI keydown listener must map Ctrl+Shift+B to handleBrowserShortcut(\"toggle_bookmarks_bar\", 0)"
    );

    // 4. Node behavioral probe: syncChromeInsets (32px extraTop), Ctrl+Shift+B toggle, and dual-bar rendering
    let state_decl_src = slice_between(
        &js,
        "const visualRegistryState = {};",
        "let visualRegistryHydrated = false;",
    );
    let live_and_toggle_src = slice_between(
        &js,
        "function applyLiveVisualSettingEffect(key, val) {",
        "let liveVisualRegistryHydrated = false;",
    );
    let sync_fn = slice_between(
        &js,
        "function syncChromeInsets() {",
        "function syncOverlayState(",
    );
    let render_bm_src = slice_between(
        &js,
        "function buildBookmarkBarButton(node) {",
        "let tabsScrollArrowsRafId = 0;",
    );

    let probe = format!(
        r##"
"use strict";
const IS_POPOVER_MODE = false;
let sbOpen = false, verticalMode = false, splitActive = false, findBarOpen = false;
let bookmarksBarTree = [
  {{ id: "f1", kind: "folder", title: "Dev", children: [{{ id: "c1", kind: "url", title: "Rust", url: "https://rust-lang.org" }}] }},
  {{ id: "b1", kind: "url", title: "Singularity", url: "https://example.com" }}
];
let currentBookmarks = [];
let bookmarksBarOverflowItems = [];
let chromeBookmarksBarOverflowItems = [];
let bookmarksBarResizeObs = null;

const cssProps = {{}};
const bodyClasses = new Set(["bar-only"]);
const ipcCalls = [];
const posts = [];
const openedUrls = [];
const openedPopovers = [];

function makeNode(tag) {{
  const listeners = {{}};
  return {{
    tagName: String(tag || "div").toUpperCase(),
    className: "",
    title: "",
    textContent: "",
    style: {{ display: "" }},
    children: [],
    listeners,
    appendChild(ch) {{ this.children.push(ch); return ch; }},
    replaceChildren(...args) {{
      this.children = [];
      for (const a of args) {{
        if (a && a.__isFrag) this.children.push(...a.children);
        else if (a) this.children.push(a);
      }}
    }},
    addEventListener(ev, fn) {{ (listeners[ev] ||= []).push(fn); }},
    click() {{
      (listeners["click"] || []).forEach(fn => fn({{ stopPropagation() {{}}, preventDefault() {{}}, ctrlKey: false, metaKey: false }}));
    }}
  }};
}}

const ntpBar = makeNode("nav");
const ntpStrip = makeNode("div");
const chromeStrip = makeNode("div");
const ntpOv = makeNode("button");
const chromeOv = makeNode("button");
const bmSelect = {{ tagName: "SELECT", value: "always", classList: {{ contains: () => false }} }};

const window = {{
  __sgBookmarksBarMode: "always",
  __sgOmniPrefs: {{}},
  __sgRefreshSelect: () => {{}},
  __sgOpenFloatingPopover: (anchor, kind, w, h, payload) => {{
    openedPopovers.push({{ anchor, kind, w, h, payload }});
  }},
  __v3: null
}};

const document = {{
  documentElement: {{ style: {{ setProperty: (k, v) => {{ cssProps[k] = v; }} }} }},
  body: {{
    classList: {{
      contains: (c) => bodyClasses.has(c),
      toggle: (c, f) => {{ if (f) bodyClasses.add(c); else bodyClasses.delete(c); }}
    }}
  }},
  getElementById(id) {{
    if (id === "ntp-bookmarks-bar") return ntpBar;
    if (id === "ntp-bookmarks-strip") return ntpStrip;
    if (id === "chrome-bookmarks-strip") return chromeStrip;
    if (id === "btn-ntp-bm-overflow") return ntpOv;
    if (id === "btn-chrome-bm-overflow") return chromeOv;
    if (id === "sg-bm-bar-mode") return bmSelect;
    return null;
  }},
  createElement(tag) {{ return makeNode(tag); }},
  createDocumentFragment() {{
    return {{ __isFrag: true, children: [], appendChild(ch) {{ this.children.push(ch); return ch; }} }};
  }}
}};

const L = (en) => en;
const createFolderSvgNode = () => makeNode("svg");
const createBookmarkIconNode = () => makeNode("img");
const scheduleBookmarksBarOverflow = () => {{}};
const updateBookmarkStarState = () => {{}};
const openUrlInActiveTab = (url, title) => openedUrls.push({{ url, title }});
const openBackgroundLazyTab = () => {{}};
const sendNativeIpc = (msg) => ipcCalls.push(msg);
const apiPost = (url, body) => {{ posts.push({{ url, body }}); return Promise.resolve({{ ok: true }}); }};

{state_decl_src}
{live_and_toggle_src}
{sync_fn}
{render_bm_src}

window.__v3 = {{ syncChromeInsets }};

function assertEq(actual, expected, msg) {{
  if (actual !== expected) {{
    throw new Error(msg + " (expected=" + JSON.stringify(expected) + ", actual=" + JSON.stringify(actual) + ")");
  }}
}}

// A) bar-only + always => 32px extraTop, --v3-bm-bar-offset=32px, body.v3-bm-bar-always=true
applyLiveVisualSettingEffect("bookmarks.bar.visibility_mode", "always");
assertEq(cssProps["--v3-bm-bar-offset"], "32px", "bar-only + always sets --v3-bm-bar-offset=32px");
assertEq(bodyClasses.has("v3-bm-bar-always"), true, "bar-only + always adds v3-bm-bar-always");
assertEq(ipcCalls[ipcCalls.length - 1].top_bar_extra_px, 32, "bar-only + always sends top_bar_extra_px=32");

// B) Stacking with splitActive (34) + findBarOpen (42) => 32 + 34 + 42 = 108px
splitActive = true;
findBarOpen = true;
syncChromeInsets();
assertEq(ipcCalls[ipcCalls.length - 1].top_bar_extra_px, 108, "always + split + find sends top_bar_extra_px=108");
assertEq(cssProps["--v3-bm-bar-offset"], "32px", "offset remains 32px with split+find");
assertEq(cssProps["--v3-split-top-offset"], "34px", "split offset is 34px");

// C) Leaving bar-only (New Tab Page) => 0px chrome bookmarks bar offset (NTP uses #ntp-bookmarks-bar)
splitActive = false;
findBarOpen = false;
bodyClasses.delete("bar-only");
syncChromeInsets();
assertEq(cssProps["--v3-bm-bar-offset"], "0px", "NTP sets --v3-bm-bar-offset=0px");
assertEq(bodyClasses.has("v3-bm-bar-always"), false, "NTP removes v3-bm-bar-always");
assertEq(ipcCalls[ipcCalls.length - 1].top_bar_extra_px, 0, "NTP sends top_bar_extra_px=0");

// D) Ctrl+Shift+B toggleBookmarksBarVisibility() in bar-only: always -> never (0px) -> always (32px)
bodyClasses.add("bar-only");
syncChromeInsets();
assertEq(ipcCalls[ipcCalls.length - 1].top_bar_extra_px, 32, "restored bar-only has 32px");
toggleBookmarksBarVisibility();
assertEq(window.__sgBookmarksBarMode, "never", "1st toggle hides bar to never");
assertEq(cssProps["--v3-bm-bar-offset"], "0px", "hidden bar sets offset to 0px");
assertEq(bodyClasses.has("v3-bm-bar-always"), false, "hidden bar clears v3-bm-bar-always");
assertEq(ipcCalls[ipcCalls.length - 1].top_bar_extra_px, 0, "hidden bar sends top_bar_extra_px=0");
toggleBookmarksBarVisibility();
assertEq(window.__sgBookmarksBarMode, "always", "2nd toggle restores always via lastVisibleBookmarksBarMode");
assertEq(cssProps["--v3-bm-bar-offset"], "32px", "restored always sets offset to 32px");
assertEq(bodyClasses.has("v3-bm-bar-always"), true, "restored always adds v3-bm-bar-always");
assertEq(ipcCalls[ipcCalls.length - 1].top_bar_extra_px, 32, "restored always sends top_bar_extra_px=32");

// E) new_tab_only mode toggles cleanly to never and back without activating chrome bar
applyLiveVisualSettingEffect("bookmarks.bar.visibility_mode", "new_tab_only");
assertEq(cssProps["--v3-bm-bar-offset"], "0px", "new_tab_only keeps chrome bar hidden on web pages");
toggleBookmarksBarVisibility();
assertEq(window.__sgBookmarksBarMode, "never", "new_tab_only toggles to never");
toggleBookmarksBarVisibility();
assertEq(window.__sgBookmarksBarMode, "new_tab_only", "toggles back to new_tab_only");

// F) renderBookmarksStrip populates both #ntp-bookmarks-strip and #chrome-bookmarks-strip
renderBookmarksStrip();
assertEq(ntpStrip.children.length, 2, "ntp strip renders folder + bookmark");
assertEq(chromeStrip.children.length, 2, "chrome strip renders same folder + bookmark");
chromeStrip.children[0].click();
assertEq(openedPopovers.length, 1, "clicking chrome folder opens floating popover");
assertEq(openedPopovers[0].kind, "bookmark_folder", "folder click opens bookmark_folder popover");
chromeStrip.children[1].click();
assertEq(openedUrls.length, 1, "clicking chrome bookmark opens URL in active tab");
assertEq(openedUrls[0].url, "https://example.com", "opened URL matches bookmark");
"##
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run FEAT-03 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for FEAT-03 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_feat05_omnibox_remote_suggest_parallel_abort_and_merge() {
    let js = app_js();
    let api_fetch_fn = slice_between(&js, "function apiFetch(url, opts) {", "function apiPost(");
    let api_json_fn = slice_between(
        &js,
        "async function apiJson(url, method, payload, signal) {",
        "function syncChromeInsets()",
    );
    let attach_auto_fn = slice_between(
        &js,
        "function attachAutocompleteInput({ inputEl, dropdownEl, isTopBar }) {",
        "\n    attachAutocompleteInput({",
    );

    assert!(
        attach_auto_fn.contains("/api/omnibox/remote_suggest?q=")
            && attach_auto_fn.contains("remoteAbort")
            && attach_auto_fn.contains("120")
            && attach_auto_fn.contains("search_autocomplete"),
        "attachAutocompleteInput must wire debounced 120ms /api/omnibox/remote_suggest with AbortController and search_autocomplete guard"
    );

    let probe = format!(
        r##"
const SINGULARITY_IPC_TOKEN = "tok-feat05";
const WINDOW_SESSION_ID = "win-feat05";
let privateMode = false;
let omniIdx = -1;
let omniItems = [];

const fetchCalls = [];
global.fetch = (url, opts) => {{
  const rec = {{ url, signal: opts && opts.signal, resolve: null }};
  fetchCalls.push(rec);
  return new Promise((resolve, reject) => {{
    rec.resolve = resolve;
    if (rec.signal) {{
      rec.signal.addEventListener("abort", () => {{
        const e = new Error("Aborted");
        e.name = "AbortError";
        reject(e);
      }});
    }}
  }});
}};

{api_fetch_fn}
{api_json_fn}

const listeners = {{}};
const mockInput = {{
  value: "",
  selectionStart: 0,
  selectionEnd: 0,
  setSelectionRange: () => {{}},
  addEventListener: (evt, fn) => {{ (listeners[evt] = listeners[evt] || []).push(fn); }}
}};

const makeRowEl = (tag, cls, text) => {{
  const classes = new Set((cls || "").split(/\s+/).filter(Boolean));
  return {{
    tagName: tag.toUpperCase(),
    className: cls || "",
    textContent: text || "",
    children: [],
    dataset: {{}},
    classList: {{
      contains: (c) => classes.has(c),
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      toggle: (c, force) => {{
        if (force === undefined) {{
          if (classes.has(c)) classes.delete(c); else classes.add(c);
        }} else if (force) {{
          classes.add(c);
        }} else {{
          classes.delete(c);
        }}
      }}
    }},
    setAttribute: () => {{}},
    appendChild(child) {{ this.children.push(child); return child; }},
    addEventListener: () => {{}},
    scrollIntoView: () => {{}}
  }};
}};

const dropdownClasses = new Set();
const dropdownRows = [];
const mockDropdown = {{
  classList: {{
    contains: (c) => dropdownClasses.has(c),
    add: (c) => dropdownClasses.add(c),
    remove: (c) => dropdownClasses.delete(c)
  }},
  replaceChildren: () => {{ dropdownRows.length = 0; }},
  appendChild: (r) => {{ dropdownRows.push(r); return r; }},
  querySelectorAll: (sel) => sel === ".omni-item" ? dropdownRows.slice() : []
}};

global.document = {{ activeElement: mockInput }};
global.window = {{ __sgOmniPrefs: {{ inline_enabled: true, search_autocomplete: false }} }};
const syncOverlayState = () => {{}};
const buildBookmarkKeySet = () => new Set();
const normalizeCanonicalUrlKey = (u) => String(u || "").toLowerCase();
const createOmniLeadingIconNode = () => makeRowEl("span", "omni-item-icon", "");
const createInlineStarSvg = () => makeRowEl("span", "omni-star-badge", "");
const labelForOmniKind = (k) => k;
const mk = (tag, cls, text) => makeRowEl(tag, cls, text);
const activateOmniboxSuggestion = () => {{}};
const openInternalPage = () => {{}};

{attach_auto_fn}

const ctrl = attachAutocompleteInput({{ inputEl: mockInput, dropdownEl: mockDropdown, isTopBar: true }});

const wait = (ms) => new Promise(r => setTimeout(r, ms));

(async () => {{
  // 1. Disabled by default -> zero remote_suggest requests
  mockInput.value = "rust";
  listeners.input[0]();
  await wait(170);
  if (fetchCalls.some(c => c.url.includes("/api/omnibox/remote_suggest"))) {{
    throw new Error("remote_suggest must NOT fire when search_autocomplete is false");
  }}

  // 2. Enabled, but privateMode = true -> zero remote_suggest requests
  fetchCalls.length = 0;
  window.__sgOmniPrefs.search_autocomplete = true;
  privateMode = true;
  mockInput.value = "rust book";
  listeners.input[0]();
  await wait(170);
  if (fetchCalls.some(c => c.url.includes("/api/omnibox/remote_suggest"))) {{
    throw new Error("remote_suggest must NOT fire in privateMode");
  }}

  // 3. Enabled & non-private, but URL or bang -> zero remote_suggest requests
  privateMode = false;
  for (const blocked of ["https://example.com", "localhost:8080", "browser://settings", "singularity://home", "!g rust"]) {{
    fetchCalls.length = 0;
    mockInput.value = blocked;
    listeners.input[0]();
    await wait(170);
    if (fetchCalls.some(c => c.url.includes("/api/omnibox/remote_suggest"))) {{
      throw new Error("remote_suggest must NOT fire for blocked query: " + blocked);
    }}
  }}

  // 4. Normal query fires local (/api/omnibox/suggest) & parallel remote (/api/omnibox/remote_suggest) after 120ms;
  //    subsequent typing aborts prior remote AbortSignal;
  //    merging up to 5 deduplicated remote suggestions preserves current keyboard selection (omniIdx === 0)!
  fetchCalls.length = 0;
  mockInput.value = "rust";
  listeners.input[0]();
  await wait(150);
  const firstRemote = fetchCalls.find(c => c.url.includes("/api/omnibox/remote_suggest?q=rust"));
  if (!firstRemote || !firstRemote.signal || firstRemote.signal.aborted) {{
    throw new Error("Expected active remote_suggest call for 'rust'");
  }}

  // Next keystroke MUST immediately abort firstRemote
  mockInput.value = "rust lang";
  listeners.input[0]();
  if (!firstRemote.signal.aborted) {{
    throw new Error("Typing next keystroke MUST abort previous remote_suggest AbortSignal");
  }}

  // Wait for local (55ms) to fire, resolve local BEFORE remote (120ms) finishes
  await wait(80);
  const localCall = fetchCalls.find(c => c.url.includes("/api/omnibox/suggest") && c.url.includes("rust%20lang"));
  if (!localCall) throw new Error("Expected local /api/omnibox/suggest call for 'rust lang'");
  const localPayload = {{
    items: [
      {{ kind: "search", title: "rust lang", subtitle: "Search with DuckDuckGo", url: "https://duckduckgo.com/?q=rust%20lang" }},
      {{ kind: "history", title: "Rust Programming", subtitle: "https://www.rust-lang.org", url: "https://www.rust-lang.org" }}
    ]
  }};
  localCall.resolve({{
    ok: true,
    status: 200,
    text: async () => JSON.stringify(localPayload),
    json: async () => localPayload
  }});
  await wait(10);

  // User presses ArrowDown -> selects index 0 (selectedIndex === 0)
  listeners.keydown[0]({{ key: "ArrowDown", preventDefault: () => {{}} }});
  if (omniIdx !== 0 || !dropdownRows[0].classList.contains("active")) {{
    throw new Error("Expected keyboard selection at index 0 before remote merge, got omniIdx=" + omniIdx);
  }}

  // Wait for remote (120ms) to fire, then resolve with 7 items (1 duplicate of local "rust lang" + 6 new -> capped to 5)
  await wait(90);
  const secondRemote = fetchCalls.find(c => c.url.includes("/api/omnibox/remote_suggest?q=rust%20lang"));
  if (!secondRemote) throw new Error("Expected remote_suggest call for 'rust lang'");
  secondRemote.resolve({{
    ok: true,
    status: 200,
    json: async () => ({{
      suggestions: ["rust lang", "rust lang book", "rust lang playground", "rust lang cargo", "rust lang async", "rust lang wasm", "rust lang extra6"],
      items: [
        {{ kind: "search_suggestion", title: "rust lang", subtitle: "Search with DuckDuckGo", url: "https://duckduckgo.com/?q=rust%20lang" }},
        {{ kind: "search_suggestion", title: "rust lang book", subtitle: "Search with DuckDuckGo", url: "https://duckduckgo.com/?q=rust%20lang%20book" }},
        {{ kind: "search_suggestion", title: "rust lang playground", subtitle: "Search with DuckDuckGo", url: "https://duckduckgo.com/?q=rust%20lang%20playground" }},
        {{ kind: "search_suggestion", title: "rust lang cargo", subtitle: "Search with DuckDuckGo", url: "https://duckduckgo.com/?q=rust%20lang%20cargo" }},
        {{ kind: "search_suggestion", title: "rust lang async", subtitle: "Search with DuckDuckGo", url: "https://duckduckgo.com/?q=rust%20lang%20async" }},
        {{ kind: "search_suggestion", title: "rust lang wasm", subtitle: "Search with DuckDuckGo", url: "https://duckduckgo.com/?q=rust%20lang%20wasm" }},
        {{ kind: "search_suggestion", title: "rust lang extra6", subtitle: "Search with DuckDuckGo", url: "https://duckduckgo.com/?q=rust%20lang%20extra6" }}
      ],
      engine_name: "DuckDuckGo"
    }})
  }});
  await wait(20);

  // Verify: 2 local + 5 deduplicated remote = 7 total rows, keyboard selection preserved at 0!
  if (omniItems.length !== 7 || dropdownRows.length !== 7) {{
    throw new Error("Expected 2 local + 5 deduped remote = 7 items, got items=" + omniItems.length + " rows=" + dropdownRows.length);
  }}
  if (omniIdx !== 0 || !dropdownRows[0].classList.contains("active")) {{
    throw new Error("Remote merge MUST NOT disturb active keyboard selection (expected omniIdx=0 & row 0 active), got omniIdx=" + omniIdx);
  }}
  if (omniItems[2].title !== "rust lang book" || omniItems[6].title !== "rust lang wasm") {{
    throw new Error("Unexpected merged remote suggestion titles: " + JSON.stringify(omniItems.map(x => x.title)));
  }}

  ctrl.closeDropdown();
}})().catch(err => {{
  console.error(err);
  process.exit(1);
}});
"##
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run FEAT-05 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for FEAT-05 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_feat08_full_2col_bookmark_manager_shortcuts_and_netscape_html() {
    let body = read_ui_asset("assets/ui/body.html");
    let css = read_ui_asset("assets/ui/styles.css");
    let js = app_js();

    // 1. 2-column OLED bookmark manager preserves all legacy IDs + adds hierarchical controls
    let pane = slice_between(&body, "id=\"pane-bookmarks\"", "id=\"pane-vault\"");
    for required_id in [
        "bm-file-input",
        "btn-bm-import-file",
        "btn-bm-export-html",
        "btn-bm-rescan-browsers",
        "bm-import-browsers-list",
        "bm-count-badge",
        "bm-manager-layout",
        "bm-folder-tree",
        "btn-bm-new-folder",
        "bm-new-folder-bar",
        "bm-new-folder-input",
        "bm-breadcrumb",
        "btn-bm-undo",
        "btn-bm-redo",
        "btn-bm-merge-dupes",
        "btn-bm-toggle-add",
        "bm-filter-input",
        "bm-new-title",
        "bm-new-url",
        "btn-bm-add-sheet",
        "bm-edit-panel",
        "bm-edit-title",
        "bm-edit-url",
        "bm-edit-parent",
        "btn-bm-edit-save",
        "bm-sheet-list",
        "btn-clear-history",
        "hist-sheet-list",
    ] {
        assert!(
            pane.contains(&format!("id=\"{required_id}\"")),
            "#pane-bookmarks must define id=\"{required_id}\""
        );
    }

    // 2. 2-column OLED CSS uses existing theme tokens
    assert!(
        css.contains("#pane-bookmarks .bm-manager-layout")
            && css.contains("grid-template-columns: 248px minmax(0, 1fr);")
            && css.contains("#pane-bookmarks .bm-tree-pane")
            && css.contains("#pane-bookmarks .bm-edit-panel"),
        "styles.css must define 2-column OLED layout classes for #pane-bookmarks"
    );

    // 3. Ctrl+Shift+O shortcut opens the bookmark manager
    assert!(
        js.contains("ctrl && e.shiftKey && (k === \"o\" || code === \"KeyO\")")
            && js.contains("handleBrowserShortcut(\"open_bookmarks_manager\", 0)"),
        "app.js keydown handler must wire Ctrl+Shift+O to open_bookmarks_manager"
    );

    // 4. Manager endpoints wired properly in app.js (tree, create, search, update, move, delete, undo, redo, merge_duplicates, Netscape HTML)
    let mgr_block = slice_between(
        &js,
        "/* --- TAB 3: BOOKMARKS & HISTORY (2-COLUMN HIERARCHICAL MANAGER) --- */",
        "async function clearHistoryOnly()",
    );
    for endpoint in [
        "/api/bookmarks/tree?parent_id=",
        "/api/bookmarks/create",
        "/api/bookmarks/search?q=",
        "/api/bookmarks/update",
        "/api/bookmarks/move",
        "/api/bookmarks/undo",
        "/api/bookmarks/redo",
        "/api/bookmarks/merge_duplicates",
        "/api/bookmarks/delete",
        "/api/bookmarks/export_netscape",
        "/api/bookmarks/import_netscape",
    ] {
        assert!(
            mgr_block.contains(endpoint),
            "bookmark manager in app.js must call {endpoint}"
        );
    }
    assert!(
        mgr_block.contains("is_folder: true")
            && mgr_block.contains("window.__sgRefreshSelect(parentSel)")
            && mgr_block.contains("await refreshHeaderState(true)")
            && mgr_block.contains("renderBookmarksStrip()"),
        "bookmark manager must support folder creation, refresh upgraded parent <select>, and sync bookmarks bar after mutations"
    );
}

#[test]
fn test_feat09_downloads_eta_and_rich_sidebar_history_downloads() {
    let js = app_js();

    let eta_helpers = slice_between(
        &js,
        "function formatBytesShort(bytes) {",
        "function isDomainInList(domain, list) {",
    );
    let patch_dl = slice_between(
        &js,
        "function patchDownloadCardInPlace(upd) {",
        "function flushDownloadsPopoverRender() {",
    );
    let dl_popover = slice_between(
        &js,
        "const totalBytes = Number(d.total_bytes || 0);",
        "if (isActive || isPaused) {\n              const bar = el(\"div\", \"sg-dl-progress\");",
    );
    let sb_block = slice_between(&js, "let sbRenderSeq = 0;", "function toggleSidebar()");

    assert!(
        dl_popover.contains("formatDownloadEta(totalBytes, recvBytes, speedBps)"),
        "downloads popover must compute ETA via formatDownloadEta"
    );
    assert!(
        js.contains("window.__v3.onDownloadUpdate(upd)"),
        "window.__sgOnDownloadUpdate must forward live download updates to sidebar"
    );

    let probe = format!(
        r##"
"use strict";

function makeEl(tag) {{
  const el = {{
    tagName: String(tag || "div").toUpperCase(),
    className: "",
    dataset: {{}},
    attrs: {{}},
    style: {{}},
    children: [],
    listeners: {{}},
    value: "",
    type: "",
    title: "",
    _text: "",
    get textContent() {{
      if (this.children.length > 0) return this.children.map((c) => c.textContent).join(" ");
      return this._text;
    }},
    set textContent(v) {{
      this.children = [];
      this._text = String(v == null ? "" : v);
    }},
    classList: {{
      _set: new Set(),
      toggle(c, force) {{
        if (force === undefined) {{
          if (this._set.has(c)) this._set.delete(c);
          else this._set.add(c);
        }} else if (force) {{
          this._set.add(c);
        }} else {{
          this._set.delete(c);
        }}
      }},
      contains(c) {{ return this._set.has(c); }}
    }},
    setAttribute(k, v) {{ this.attrs[k] = String(v); }},
    getAttribute(k) {{ return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }},
    appendChild(child) {{ this.children.push(child); return child; }},
    replaceChildren(...nodes) {{
      this._text = "";
      this.children = nodes.slice();
    }},
    addEventListener(ev, fn) {{
      if (!this.listeners[ev]) this.listeners[ev] = [];
      this.listeners[ev].push(fn);
    }},
    async dispatch(evName, extra) {{
      const fns = this.listeners[evName] || [];
      let stopped = false;
      const ev = Object.assign({{
        stopPropagation() {{ stopped = true; }},
        preventDefault() {{}}
      }}, extra || {{}});
      for (const fn of fns) {{
        await fn(ev);
      }}
      return stopped;
    }},
    findAll(pred, out = []) {{
      if (pred(this)) out.push(this);
      for (const c of this.children) c.findAll(pred, out);
      return out;
    }},
    querySelectorAll(sel) {{
      if (sel === ".sg-dl-card[data-dl-id]") {{
        return this.findAll((n) => n.className.split(/\s+/).includes("sg-dl-card") && n.dataset.dlId != null);
      }}
      if (sel === ".omni-item[data-sb-dl-id]") {{
        return this.findAll((n) => n.className.split(/\s+/).includes("omni-item") && n.dataset.sbDlId != null);
      }}
      if (sel.startsWith(".")) {{
        const cls = sel.slice(1);
        return this.findAll((n) => n.className.split(/\s+/).includes(cls));
      }}
      return [];
    }},
    querySelector(sel) {{
      return this.querySelectorAll(sel)[0] || null;
    }}
  }};
  return el;
}}

const L = (en, fr) => en;
const popRoot = makeEl("div");
const getOpenDownloadsPopoverRoot = () => popRoot;

{eta_helpers}
{patch_dl}

// === 1. Downloads ETA formatting (~12s, ~2m 10s, ~1h 05m, empty when invalid) ===
if (formatDownloadEta(22000, 10000, 1000) !== "~12s") {{
  throw new Error("Expected ~12s, got: " + formatDownloadEta(22000, 10000, 1000));
}}
if (formatDownloadEta(230000, 100000, 1000) !== "~2m 10s") {{
  throw new Error("Expected ~2m 10s, got: " + formatDownloadEta(230000, 100000, 1000));
}}
if (formatDownloadEta(4000000, 100000, 1000) !== "~1h 05m") {{
  throw new Error("Expected ~1h 05m, got: " + formatDownloadEta(4000000, 100000, 1000));
}}
if (formatDownloadEta(1000, 1000, 500) !== "" || formatDownloadEta(2000, 500, 0) !== "") {{
  throw new Error("Expected empty ETA when complete or zero speed");
}}

// === 2. patchDownloadCardInPlace updates progress + ETA in popover card ===
const card = makeEl("div");
card.className = "sg-dl-card";
card.dataset.dlId = "42";
card.dataset.dlPhase = "active";
const pctEl = makeEl("span"); pctEl.className = "sg-dl-pct";
const fillEl = makeEl("div"); fillEl.className = "sg-dl-progress-fill";
const subEl = makeEl("div"); subEl.className = "sg-dl-sub";
card.appendChild(pctEl);
card.appendChild(fillEl);
card.appendChild(subEl);
popRoot.appendChild(card);

const patched = patchDownloadCardInPlace({{
  id: 42,
  state: "InProgress",
  total_bytes: 230000,
  received_bytes: 100000,
  speed_bps: 1000,
  percent: 43
}});
if (!patched) throw new Error("Expected patchDownloadCardInPlace to return true");
if (pctEl.textContent !== "43%" || fillEl.style.width !== "43%") {{
  throw new Error("Expected 43% progress update, got " + pctEl.textContent + " / " + fillEl.style.width);
}}
if (!subEl.textContent.includes("~2m 10s") || !subEl.textContent.includes("Downloading")) {{
  throw new Error("Expected ETA ~2m 10s in popover subtitle, got: " + subEl.textContent);
}}

// Paused phase omits ETA
card.dataset.dlPhase = "paused";
const patchedPaused = patchDownloadCardInPlace({{
  id: 42,
  state: "Paused",
  total_bytes: 230000,
  received_bytes: 100000,
  speed_bps: 1000,
  percent: 43
}});
if (!patchedPaused || subEl.textContent.includes("~")) {{
  throw new Error("Paused card must omit ETA, got: " + subEl.textContent);
}}

// === 3. Sidebar History & Downloads behavioral tests ===
const bodyEl = makeEl("div");
const tabBtns = ["bookmarks", "history", "downloads", "reading", "notes", "collections"].map((name) => {{
  const b = makeEl("button");
  b.dataset.sb = name;
  return b;
}});
const document = {{
  body: makeEl("body"),
  createElement: (tag) => makeEl(tag),
  getElementById: (id) => (id === "v3-sb-body" ? bodyEl : null),
  querySelectorAll: (sel) => (sel === ".v3-sb-tab[data-sb]" ? tabBtns : [])
}};
const byId = (id) => document.getElementById(id);
const mk = (tag, cls, text) => {{
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}};

let sbOpen = true;
let sbTab = "history";
const openedTabs = [];
const navigated = [];
const toasts = [];
const apiJsonCalls = [];
const apiPostCalls = [];
const createNewTab = (url, title) => openedTabs.push({{ url, title }});
const navigateInput = (url) => navigated.push(url);
const showToast = (msg) => toasts.push(msg);
const syncChromeInsets = () => {{}};
const getActiveTab = () => ({{ url: "https://active.example", title: "Active" }});

let apiJsonHandler = async () => ({{}});
async function apiJson(url, method, payload) {{
  apiJsonCalls.push({{ url, method: method || "GET", payload }});
  return apiJsonHandler(url, method || "GET", payload);
}}
async function apiPost(url, payload) {{
  apiPostCalls.push({{ url, payload }});
  return {{ ok: true, json: async () => ({{ ok: true }}) }};
}}

{sb_block}

(async () => {{
  // 3a) Sidebar History: search filter, click opens new tab, × deletes entry without opening tab
  const histItems = [
    {{ visit_id: 101, title: "Rust Programming", url: "https://rust-lang.org", domain: "rust-lang.org" }},
    {{ visit_id: 102, title: "Brave History Docs", url: "https://brave.com/docs", domain: "brave.com" }}
  ];
  apiJsonHandler = async (url, method, payload) => {{
    if (url === "/api/history/query?limit=40") return {{ items: histItems }};
    if (url.startsWith("/api/history/query?q=")) {{
      return {{ items: [histItems[0]] }};
    }}
    if (url === "/api/history/delete" && method === "POST") {{
      return {{ ok: true, removed: 1 }};
    }}
    return {{}};
  }};

  await renderSidebarPanel("history");
  const searchInp = bodyEl.findAll((n) => n.dataset.sbHistorySearch === "1")[0];
  if (!searchInp) throw new Error("Expected history search input in sidebar");
  let rows = bodyEl.findAll((n) => n.className === "omni-item");
  if (rows.length !== 2) throw new Error("Expected 2 history rows, got " + rows.length);

  // Live filter narrows immediately to Rust Programming
  searchInp.value = "rust";
  await searchInp.dispatch("input");
  rows = bodyEl.findAll((n) => n.className === "omni-item");
  if (rows.length !== 1 || !rows[0].textContent.includes("Rust Programming")) {{
    throw new Error("Expected live search to filter to Rust Programming, got: " + rows.map(r => r.textContent));
  }}

  // Clicking row opens URL in NEW tab (not navigateInput)
  await rows[0].dispatch("click");
  if (openedTabs.length !== 1 || openedTabs[0].url !== "https://rust-lang.org" || navigated.length !== 0) {{
    throw new Error("Expected history row click to open in new tab, openedTabs=" + JSON.stringify(openedTabs));
  }}

  // Clear filter and click × delete button on item 102
  searchInp.value = "";
  await searchInp.dispatch("input");
  const del102 = bodyEl.findAll((n) => n.dataset.sbHistDel === "102")[0];
  if (!del102) throw new Error("Expected discreet delete button for visit 102");
  const stopped = await del102.dispatch("click");
  if (!stopped) throw new Error("Delete button must call stopPropagation()");
  const delCall = apiJsonCalls.find((c) => c.url === "/api/history/delete" && c.method === "POST");
  if (!delCall || delCall.payload.id !== 102 || !Array.isArray(delCall.payload.visit_ids) || delCall.payload.visit_ids[0] !== 102) {{
    throw new Error("Expected POST /api/history/delete with id & visit_ids 102, got: " + JSON.stringify(delCall));
  }}
  if (openedTabs.length !== 1) {{
    throw new Error("Clicking × must NOT open a tab");
  }}
  rows = bodyEl.findAll((n) => n.className === "omni-item");
  if (rows.length !== 1 || bodyEl.textContent.includes("Brave History Docs")) {{
    throw new Error("Deleted history row should be removed from sidebar DOM");
  }}

  // 3b) Sidebar Downloads: progress bar, speed/ETA, Pause/Resume/Cancel/Open buttons, and live patch
  const dlRecords = [
    {{ id: 1, filename: "ubuntu.iso", state: "InProgress", total_bytes: 230000, received_bytes: 100000, speed_bps: 1000, percent: 43, updated_at_unix: 300 }},
    {{ id: 2, filename: "archive.zip", state: "Paused", total_bytes: 500000, received_bytes: 250000, speed_bps: 0, percent: 50, updated_at_unix: 200 }},
    {{ id: 3, filename: "guide.pdf", state: "Completed", total_bytes: 102400, received_bytes: 102400, speed_bps: 0, percent: 100, file_exists: true, destination_path: "/tmp/guide.pdf", updated_at_unix: 100 }}
  ];
  apiJsonHandler = async (url) => {{
    if (url === "/api/downloads/list") return {{ active_count: 1, queued_count: 0, records: dlRecords }};
    return {{}};
  }};

  await renderSidebarPanel("downloads");
  const dlRow1 = bodyEl.findAll((n) => n.dataset.sbDlId === "1")[0];
  const dlRow2 = bodyEl.findAll((n) => n.dataset.sbDlId === "2")[0];
  const dlRow3 = bodyEl.findAll((n) => n.dataset.sbDlId === "3")[0];
  if (!dlRow1 || !dlRow2 || !dlRow3) throw new Error("Expected all 3 download rows in sidebar");

  const bar1 = dlRow1.querySelector(".sg-dl-progress-fill");
  const sub1 = dlRow1.querySelector(".sb-dl-sub");
  if (!bar1 || bar1.style.width !== "43%") throw new Error("Expected 43% progress bar on active download");
  if (!sub1 || !sub1.textContent.includes("~2m 10s")) {{
    throw new Error("Expected ETA ~2m 10s on active sidebar download, got: " + (sub1 && sub1.textContent));
  }}

  // Live in-place patch on sidebar active download updates progress & ETA (~12s)
  const sbPatched = patchSidebarDownloadInPlace({{
    id: 1,
    state: "InProgress",
    total_bytes: 230000,
    received_bytes: 218000,
    speed_bps: 1000,
    percent: 95
  }});
  if (!sbPatched || bar1.style.width !== "95%" || !sub1.textContent.includes("~12s")) {{
    throw new Error("Expected live sidebar patch to update to 95% and ~12s, got width=" + bar1.style.width + " sub=" + sub1.textContent);
  }}

  // Verify Pause / Resume / Cancel / Open buttons call /api/downloads/action with expected payloads
  const btnPause = dlRow1.findAll((n) => n.dataset.sbDlAction === "pause")[0];
  const btnCancel1 = dlRow1.findAll((n) => n.dataset.sbDlAction === "cancel")[0];
  const btnResume = dlRow2.findAll((n) => n.dataset.sbDlAction === "resume")[0];
  const btnOpen = dlRow3.findAll((n) => n.dataset.sbDlAction === "open")[0];
  if (!btnPause || !btnCancel1 || !btnResume || !btnOpen) {{
    throw new Error("Missing expected Pause/Cancel/Resume/Open buttons in sidebar downloads");
  }}
  apiPostCalls.length = 0;
  await btnPause.dispatch("click");
  await btnResume.dispatch("click");
  await btnCancel1.dispatch("click");
  await btnOpen.dispatch("click");
  const actionsSent = apiPostCalls.map((c) => c.url + ":" + c.payload.id + ":" + c.payload.action);
  for (const expected of [
    "/api/downloads/action:1:pause",
    "/api/downloads/action:2:resume",
    "/api/downloads/action:1:cancel",
    "/api/downloads/action:3:open"
  ]) {{
    if (!actionsSent.includes(expected)) {{
      throw new Error("Missing sidebar download action " + expected + ", got: " + JSON.stringify(actionsSent));
    }}
  }}
}})().catch((e) => {{
  console.error(e);
  process.exit(1);
}});
"##
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run FEAT-09 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for FEAT-09 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_feat_02_loading_spinner_reload_to_stop_audio_btn_and_mute_context_action() {
    let js = app_js();
    let css = read_ui_asset("assets/ui/styles.css");
    let cef_src = read_ui_asset("src/cef_runtime.rs");

    // 1. CSS invariants: OLED gold spinner + ergonomic .tab-audio-btn + reload/stop accent
    assert!(
        css.contains(".tab-pill.is-loading .tab-icon-wrap")
            && css.contains(".tab-pill.is-loading .tab-spinner-wrap")
            && css.contains(".tab-loading-spinner")
            && css.contains("color: var(--gold-core);"),
        "styles.css must toggle .tab-spinner-wrap with var(--gold-core) when .tab-pill.is-loading is active"
    );
    assert!(
        css.contains(".tab-audio-btn")
            && css.contains(".tab-audio-btn::after")
            && css.contains("#btn-reload-page[data-loading=\"1\"]"),
        "styles.css must style .tab-audio-btn with ergonomic hitbox and #btn-reload-page[data-loading=\"1\"]"
    );

    // 2. app.js invariants: is_loading -> stop_load, audible -> .tab-audio-btn, toggle_mute_tab
    let reload_binding = slice_between(
        &js,
        "onClick(\"btn-reload-page\", () => {",
        "document.querySelectorAll(\"[data-open-sheet]\")",
    );
    assert!(
        reload_binding.contains("activeTab.isLoading")
            && reload_binding.contains("sendNativeIpc({ cmd: \"stop_load\" })")
            && reload_binding.contains("reloadActivePage()"),
        "#btn-reload-page click handler must send stop_load when activeTab.isLoading is true, else reloadActivePage()"
    );

    let html_ctx = slice_between(
        &js,
        "if (opts.kind === \"tab\") {",
        "} else if (opts.kind === \"group\") {",
    );
    assert!(
        html_ctx.contains("toggle_mute_tab")
            && html_ctx.contains("Couper le son de l'onglet")
            && html_ctx.contains("Rétablir le son de l'onglet"),
        "openHtmlTabContextMenu must expose Mute/Unmute tab action (`toggle_mute_tab`)"
    );

    let pop_ctx = slice_between(
        &js,
        "else if (kind === \"tab_context_menu\") {",
        "// --- POPOVER 11C:",
    );
    assert!(
        pop_ctx.contains("p.is_muted")
            && pop_ctx.contains("toggle_mute_tab")
            && pop_ctx.contains("Couper le son de l'onglet")
            && pop_ctx.contains("Rétablir le son de l'onglet"),
        "floating tab_context_menu must render Mute/Unmute row driven by p.is_muted"
    );

    let exec_ctx = slice_between(
        &js,
        "function executeTabContextAction(",
        "case \"reload_tab\":",
    );
    assert!(
        exec_ctx.contains("case \"toggle_mute_tab\":")
            && exec_ctx.contains("toggleTabAudioMuted(tabId)"),
        "executeTabContextAction must handle toggle_mute_tab via toggleTabAudioMuted(tabId)"
    );

    let sync_web = slice_between(
        &js,
        "if (typeof msg.audio_muted === \"boolean\") {",
        "if (msg.nav_to_home) {",
    );
    assert!(
        sync_web.contains("typeof msg.audible === \"boolean\"")
            && sync_web.contains("targetTab.audible = !!msg.audible")
            && sync_web.contains("typeof msg.is_loading === \"boolean\"")
            && sync_web.contains("targetTab.isLoading = nextLoading")
            && sync_web.contains("syncReloadStopButton(targetTab)"),
        "__singularitySyncWeb must sync targetTab.audible, targetTab.isLoading, and syncReloadStopButton"
    );

    // 3. Extract actual FEAT-02 functions from app.js and PASSIVE_AUDIO_STATE_OBSERVER_JS from cef_runtime.rs
    let pill_block = slice_between(
        &js,
        "const TAB_CLOSE_SVG =",
        "let tabScrollIntoViewRafId = 0;",
    );
    let audio_observer_js = slice_between(
        &cef_src,
        "const PASSIVE_AUDIO_STATE_OBSERVER_JS: &str = r#\"",
        "\"#;\n\nwrap_render_process_handler!",
    )
    .trim_start_matches("const PASSIVE_AUDIO_STATE_OBSERVER_JS: &str = r#\"");

    let probe = format!(
        r##"
const assert = require("assert");

class FakeClassList {{
  constructor() {{ this.set = new Set(); }}
  add(...xs) {{ xs.forEach(x => this.set.add(x)); }}
  remove(...xs) {{ xs.forEach(x => this.set.delete(x)); }}
  contains(x) {{ return this.set.has(x); }}
  toggle(x, force) {{
    if (force === undefined) {{
      if (this.set.has(x)) {{ this.set.delete(x); return false; }}
      this.set.add(x); return true;
    }}
    if (force) this.set.add(x); else this.set.delete(x);
    return !!force;
  }}
}}

class FakeEl {{
  constructor(tag) {{
    this.tagName = String(tag || "div").toUpperCase();
    this.children = [];
    this.dataset = {{}};
    this.style = {{
      props: {{}},
      setProperty(k, v) {{ this.props[k] = v; }},
      removeProperty(k) {{ delete this.props[k]; }}
    }};
    this.attrs = {{}};
    this.classList = new FakeClassList();
    this.listeners = {{}};
    this.title = "";
    this.textContent = "";
    this.innerHTML = "";
    this._className = "";
  }}
  get className() {{ return this._className; }}
  set className(v) {{
    this._className = String(v || "");
    this.classList.set = new Set(this._className.split(/\s+/).filter(Boolean));
  }}
  setAttribute(k, v) {{ this.attrs[k] = String(v); }}
  getAttribute(k) {{ return this.attrs[k]; }}
  appendChild(c) {{ c.parentNode = this; this.children.push(c); return c; }}
  prepend(c) {{ c.parentNode = this; this.children.unshift(c); return c; }}
  replaceWith(c) {{
    if (!this.parentNode) return;
    const i = this.parentNode.children.indexOf(this);
    if (i >= 0) {{ c.parentNode = this.parentNode; this.parentNode.children[i] = c; }}
  }}
  addEventListener(type, fn) {{ (this.listeners[type] = this.listeners[type] || []).push(fn); }}
  dispatch(type) {{
    let stopped = false;
    let prevented = false;
    const ev = {{
      type,
      target: this,
      stopPropagation() {{ stopped = true; }},
      preventDefault() {{ prevented = true; }}
    }};
    for (const fn of (this.listeners[type] || [])) fn(ev);
    return {{ stopped, prevented }};
  }}
  querySelector(sel) {{
    const cls = sel.startsWith(".") ? sel.slice(1) : null;
    for (const ch of this.children) {{
      if (cls && ch.classList.contains(cls)) return ch;
      const found = ch.querySelector(sel);
      if (found) return found;
    }}
    return null;
  }}
}}

const reloadBtn = new FakeEl("button");
reloadBtn.id = "btn-reload-page";
const stripEl = new FakeEl("div");
stripEl.id = "tabs-strip";
const ipcSent = [];
const apiPosts = [];
let reloadCalls = 0;
let activeMuted = false;
let activeTabId = 1;
const tabs = [
  {{ id: 1, title: "YouTube", url: "https://youtube.com/watch?v=1", faviconUrl: "", groupId: null, pinned: false, unloaded: false, mediaTimeSec: 0, audioMuted: false, audible: false, isLoading: false }},
  {{ id: 2, title: "Background", url: "https://example.org", faviconUrl: "", groupId: null, pinned: false, unloaded: false, mediaTimeSec: 0, audioMuted: false, audible: false, isLoading: false }}
];

const document = {{
  body: new FakeEl("body"),
  createElement: (tag) => new FakeEl(tag),
  getElementById: (id) => id === "btn-reload-page" ? reloadBtn : (id === "tabs-strip" ? stripEl : null)
}};
const window = {{ __v3: null }};
const L = (en, fr) => fr;
const findTabGroup = () => null;
const formatMediaTimestamp = () => "0:00";
const getActiveTab = () => tabs.find(t => t.id === activeTabId);
const isInternalUiUrl = (u) => !u || u.startsWith("singularity://");
const createTabFaviconNode = () => {{ const s = new FakeEl("span"); s.className = "tab-icon-wrap"; return s; }};
const sendNativeIpc = (msg) => {{ ipcSent.push(msg); return true; }};
const apiPost = async (u, p) => {{ apiPosts.push({{ u, p }}); return {{}}; }};
const syncActiveMuteVisualState = (t) => {{ activeMuted = !!(t && t.audioMuted); }};
const reloadActivePage = () => {{ reloadCalls++; }};

{pill_block}

// Build pills into strip
const pill1 = createTabPillElement(tabs[0], null);
const pill2 = createTabPillElement(tabs[1], null);
stripEl.appendChild(pill1);
stripEl.appendChild(pill2);
stripEl.querySelector = (sel) => {{
  const m = sel.match(/data-tab-id="(\d+)"/);
  if (m) return stripEl.children.find(c => c.dataset.tabId === m[1]) || null;
  return FakeEl.prototype.querySelector.call(stripEl, sel);
}};

// 1) Loading spinner on background & active tab + Reload <-> Stop toggle
assert.strictEqual(pill1.classList.contains("is-loading"), false);
assert.strictEqual(pill2.classList.contains("is-loading"), false);
tabs[1].isLoading = true;
updateSingleTabPill(tabs[1]);
assert.strictEqual(pill2.classList.contains("is-loading"), true, "background tab must show .is-loading");

tabs[0].isLoading = true;
updateSingleTabPill(tabs[0]);
syncReloadStopButton(tabs[0]);
assert.strictEqual(pill1.classList.contains("is-loading"), true);
assert.strictEqual(reloadBtn.dataset.loading, "1");
assert.strictEqual(reloadBtn.innerHTML, NAV_STOP_SVG);

// Clicking #btn-reload-page while loading sends stop_load (not reloadActivePage)
const onReloadClick = () => {{
  const activeTab = getActiveTab();
  if (activeTab && activeTab.isLoading) {{
    activeTab.isLoading = false;
    updateSingleTabPill(activeTab);
    syncReloadStopButton(activeTab);
    sendNativeIpc({{ cmd: "stop_load" }});
    return;
  }}
  reloadActivePage();
}};
onReloadClick();
assert.strictEqual(ipcSent.length, 1);
assert.deepStrictEqual(ipcSent[0], {{ cmd: "stop_load" }});
assert.strictEqual(reloadCalls, 0);
assert.strictEqual(reloadBtn.dataset.loading, "0");
assert.strictEqual(reloadBtn.innerHTML, NAV_RELOAD_SVG);

// Clicking #btn-reload-page when NOT loading calls reloadActivePage()
onReloadClick();
assert.strictEqual(reloadCalls, 1);

// 2) .tab-audio-btn visibility, stopPropagation, and set_tab_audio_muted IPC
const audioBtn1 = pill1.querySelector(".tab-audio-btn");
assert.ok(audioBtn1, "pill must contain .tab-audio-btn");
assert.strictEqual(audioBtn1.style.display, "none", "hidden when neither audible nor muted");

tabs[0].audible = true;
updateSingleTabPill(tabs[0]);
assert.strictEqual(audioBtn1.style.display, "inline-flex", "visible when audible");
assert.strictEqual(audioBtn1.classList.contains("is-muted"), false);

const clickRes = audioBtn1.dispatch("click");
assert.strictEqual(clickRes.stopped, true, "clicking .tab-audio-btn must call stopPropagation()");
assert.strictEqual(tabs[0].audioMuted, true);
assert.strictEqual(audioBtn1.classList.contains("is-muted"), true);
assert.deepStrictEqual(ipcSent[1], {{ cmd: "set_tab_audio_muted", tab_id: 1, muted: true }});

// Stays visible when muted even after audible stops
tabs[0].audible = false;
updateSingleTabPill(tabs[0]);
assert.strictEqual(audioBtn1.style.display, "inline-flex", "muted tab keeps .tab-audio-btn visible");

// Unmute hides .tab-audio-btn when not audible
toggleTabAudioMuted(1);
assert.strictEqual(tabs[0].audioMuted, false);
assert.deepStrictEqual(ipcSent[2], {{ cmd: "set_tab_audio_muted", tab_id: 1, muted: false }});
assert.strictEqual(audioBtn1.style.display, "none", "unmuted + silent tab hides .tab-audio-btn");

// 3) Renderer PASSIVE_AUDIO_STATE_OBSERVER_JS behavioral verification
(async () => {{
  const reports = [];
  const docListeners = {{}};
  const fakeVideo = {{ tagName: "VIDEO", paused: true, ended: false, muted: false, volume: 1.0, isConnected: true }};
  class FakeAudioContext {{
    constructor() {{ this.state = "suspended"; this._ls = []; }}
    addEventListener(t, fn) {{ this._ls.push(fn); }}
    setState(s) {{ this.state = s; this._ls.forEach(fn => fn()); }}
  }}
  const sandbox = {{
    __sg_audio_report: (v) => reports.push(v),
    AudioContext: FakeAudioContext,
    document: {{
      addEventListener: (t, fn) => {{ (docListeners[t] = docListeners[t] || []).push(fn); }},
      querySelectorAll: () => [fakeVideo]
    }},
    addEventListener: () => {{}},
    setTimeout,
  }};
  const runner = new Function("globalThis", "document", "setTimeout", {audio_js_json});
  runner(sandbox, sandbox.document, setTimeout);
  assert.strictEqual(sandbox.__sg_audio_report, undefined, "bridge must delete __sg_audio_report from globalThis");

  // Play video -> reports '1'
  fakeVideo.paused = false;
  (docListeners.play || []).forEach(fn => fn({{ target: fakeVideo }}));
  await new Promise(r => setTimeout(r, 120));
  assert.deepStrictEqual(reports, ["1"]);

  // Mute video via volumechange -> reports '0'
  fakeVideo.muted = true;
  (docListeners.volumechange || []).forEach(fn => fn({{ target: fakeVideo }}));
  await new Promise(r => setTimeout(r, 120));
  assert.deepStrictEqual(reports, ["1", "0"]);

  // Start WebAudio AudioContext -> reports '1', then suspend -> reports '0'
  const ac = new sandbox.AudioContext();
  ac.setState("running");
  await new Promise(r => setTimeout(r, 120));
  assert.deepStrictEqual(reports, ["1", "0", "1"]);
  ac.setState("suspended");
  await new Promise(r => setTimeout(r, 120));
  assert.deepStrictEqual(reports, ["1", "0", "1", "0"]);
}})().catch((e) => {{
  console.error(e);
  process.exit(1);
}});
"##,
        pill_block = pill_block,
        audio_js_json = serde_json::to_string(audio_observer_js).unwrap()
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run FEAT-02 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for FEAT-02 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_feat_04_site_security_indicator_and_site_info_popover() {
    let body = read_ui_asset("assets/ui/body.html");
    let css = read_ui_asset("assets/ui/styles.css");
    let js = app_js();
    let cef_src = read_ui_asset("src/cef_runtime.rs");
    let state_src = read_ui_asset("src/server/windows_state.rs");
    let loop_src = read_ui_asset("src/server/windows_loop.rs");

    // 1. Structural assertions across HTML, CSS, CEF runtime, Windows state/loop, and Rust classifier
    assert!(
        body.contains("<button type=\"button\" class=\"omnibar-lead-icon")
            && body.contains("id=\"btn-site-info\""),
        "body.html must replace static omnibar-lead-icon span with clickable #btn-site-info button"
    );
    for cls in [
        ".omnibar-lead-icon.site-sec-secure",
        ".omnibar-lead-icon.site-sec-insecure",
        ".omnibar-lead-icon.site-sec-cert-error",
        ".omnibar-lead-icon.site-sec-internal",
        ".sg-site-cert-details",
        ".sg-site-perm-row",
    ] {
        assert!(css.contains(cls), "styles.css missing FEAT-04 selector: {cls}");
    }
    assert!(
        cef_src.contains("SecurityInfoChanged {")
            && cef_src.contains("visible_navigation_entry()")
            && cef_src.contains("sslstatus()")
            && cef_src.contains("x509_certificate()"),
        "cef_runtime.rs must emit SecurityInfoChanged via visible_navigation_entry -> sslstatus -> x509_certificate"
    );
    assert!(
        state_src.contains("tab_security_info: HashMap<u64, SiteSecurityInfo>")
            && loop_src.contains("CefCallbackEvent::SecurityInfoChanged {")
            && loop_src.contains("UiSecurityInfoSync"),
        "windows_state.rs / windows_loop.rs must store tab_security_info and relay via emit_ui_sync"
    );
    assert_eq!(singularity_ui::server::classify_url_security("https://example.com", 0), "secure");
    assert_eq!(singularity_ui::server::classify_url_security("http://example.com", 0), "insecure");
    assert_eq!(singularity_ui::server::classify_url_security("http://127.0.0.1:8080", 0), "secure");
    assert_eq!(singularity_ui::server::classify_url_security("browser://settings", 0), "internal");
    assert_eq!(singularity_ui::server::classify_url_security("https://example.com", 2), "cert_error");

    // 2. Runtime Node behavioral probe: indicator states + site_info popover cert & permissions flow
    let sec_helpers = slice_between(
        &js,
        "function classifyUrlSecurityClient(rawUrl, certStatusBits) {",
        "function formatBytesShort(bytes) {",
    );
    let site_info_branch = slice_between(
        &js,
        "// --- POPOVER 14: SITE INFO / HTTPS CERTIFICATE & PERMISSIONS ---",
        "if (mySeq !== popoverRenderSeq) return;\n      if (header.childNodes.length > 0)",
    );

    let probe = format!(
        r#"
function makeClassList() {{
  const set = new Set();
  return {{
    add: (...cs) => cs.forEach((c) => c && set.add(c)),
    remove: (...cs) => cs.forEach((c) => set.delete(c)),
    contains: (c) => set.has(c),
    toggle: (c, force) => (force === undefined ? (set.has(c) ? set.delete(c) : set.add(c)) : (force ? set.add(c) : set.delete(c))),
  }};
}}
function makeNode(tag, className) {{
  const listeners = {{}};
  const attrs = {{}};
  const node = {{
    tagName: String(tag || "div").toUpperCase(),
    className: className || "",
    classList: makeClassList(),
    dataset: {{}},
    style: {{}},
    attrs,
    childNodes: [],
    textContent: "",
    open: false,
    title: "",
    type: "",
    setAttribute(k, v) {{ attrs[k] = String(v); }},
    getAttribute(k) {{ return attrs[k]; }},
    appendChild(child) {{ this.childNodes.push(child); return child; }},
    append(...items) {{ items.forEach((it) => this.childNodes.push(it)); }},
    replaceChildren(...items) {{ this.childNodes = items.slice(); }},
    addEventListener(ev, fn) {{ (listeners[ev] = listeners[ev] || []).push(fn); }},
    async dispatch(ev) {{
      for (const fn of (listeners[ev] || [])) await fn({{ currentTarget: this }});
    }},
    findAll(pred, out = []) {{
      if (pred(this)) out.push(this);
      for (const c of this.childNodes) {{
        if (c && typeof c.findAll === "function") c.findAll(pred, out);
      }}
      return out;
    }},
    allText() {{
      let t = this.textContent || "";
      for (const c of this.childNodes) {{
        if (c && typeof c.allText === "function") t += " " + c.allText();
      }}
      return t;
    }}
  }};
  if (className) className.split(/\s+/).forEach((c) => node.classList.add(c));
  return node;
}}

const document = {{
  createElement: (tag) => makeNode(tag, ""),
  createElementNS: (_ns, tag) => makeNode(tag, ""),
}};
const el = (tag, cls, txt) => {{
  const n = makeNode(tag, cls || "");
  if (txt !== undefined) n.textContent = String(txt);
  return n;
}};
const L = (en, _fr) => en;
let currentLang = "en";
let popoverRenderSeq = 1;
const mySeq = 1;
const window = {{}};
const TAB_TELEMETRY_MAX = 256;
const securityInfoByTab = new Map();
function setBoundedMapEntry(map, k, v) {{ map.set(k, v); }}

const btnSiteInfo = makeNode("button", "omnibar-lead-icon site-sec-internal");
const icoWrap = makeNode("span", "site-info-ico");
const lblEl = makeNode("span", "site-info-label");
const byIdMap = {{ "btn-site-info": btnSiteInfo, "site-info-icon": icoWrap, "site-info-label": lblEl }};
const byId = (id) => byIdMap[id] || null;
let activeTab = {{ id: 1, url: "" }};
const getActiveTab = () => activeTab;

{sec_helpers}

// A. Verify client-side URL classification fallback + 4 visual indicator states
if (classifyUrlSecurityClient("https://example.com", 0) !== "secure") throw new Error("https should be secure");
if (classifyUrlSecurityClient("http://example.com", 0) !== "insecure") throw new Error("public http should be insecure");
if (classifyUrlSecurityClient("http://127.0.0.1:8080/app", 0) !== "secure") throw new Error("127.0.0.1 should be secure");
if (classifyUrlSecurityClient("http://[::1]:5173", 0) !== "secure") throw new Error("[::1] should be secure");
if (classifyUrlSecurityClient("browser://settings", 0) !== "internal") throw new Error("browser:// should be internal");
if (classifyUrlSecurityClient("https://example.com", 4) !== "cert_error") throw new Error("cert_status != 0 should be cert_error");

activeTab = {{ id: 1, url: "http://example.com/page" }};
updateSiteSecurityIndicator(activeTab);
if (btnSiteInfo.dataset.securityState !== "insecure" || !btnSiteInfo.classList.contains("site-sec-insecure") || lblEl.textContent !== "Not secure") {{
  throw new Error("Expected insecure state with 'Not secure' label");
}}

activeTab = {{ id: 2, url: "https://secure.example.org" }};
setTabSecurityInfo(2, {{
  status: "secure",
  scheme: "https",
  is_secure: true,
  cert_status_bits: 0,
  tls_version: "TLS 1.3",
  subject: "secure.example.org",
  issuer: "Let's Encrypt R11",
  valid_start_unix: 1735689600,
  valid_expiry_unix: 1767225600
}}, activeTab.url);
updateSiteSecurityIndicator(activeTab);
if (btnSiteInfo.dataset.securityState !== "secure" || !btnSiteInfo.classList.contains("site-sec-secure") || lblEl.textContent !== "") {{
  throw new Error("Expected secure state with empty label");
}}

activeTab = {{ id: 3, url: "https://expired.badssl.com" }};
setTabSecurityInfo(3, {{ status: "cert_error", cert_status_bits: 2, issuer: "BadSSL", subject: "expired.badssl.com", tls_version: "TLS 1.2" }}, activeTab.url);
updateSiteSecurityIndicator(activeTab);
if (btnSiteInfo.dataset.securityState !== "cert_error" || !btnSiteInfo.classList.contains("site-sec-cert-error") || lblEl.textContent !== "Cert error") {{
  throw new Error("Expected cert_error state with 'Cert error' label");
}}

activeTab = {{ id: 4, url: "singularity://settings/mullvad" }};
updateSiteSecurityIndicator(activeTab);
if (btnSiteInfo.dataset.securityState !== "internal" || !btnSiteInfo.classList.contains("site-sec-internal")) {{
  throw new Error("Expected internal state for singularity:// URL");
}}

// B. Verify site_info floating popover renders cert details, fetches permissions, updates & resets permissions, and exposes shortcuts
const fetchedUrls = [];
const postedCalls = [];
const popoverActions = [];
const apiFetch = async (url) => {{
  fetchedUrls.push(url);
  return {{
    json: async () => ({{
      origin: "https://secure.example.org",
      grants: {{
        camera: {{ decision: "deny" }},
        notifications: {{ decision: "allow" }}
      }}
    }})
  }};
}};
const apiPost = async (url, payload) => {{
  postedCalls.push({{ url, payload }});
  return {{ json: async () => ({{ ok: true }}) }};
}};
const sendPopoverAction = (action, payload, close) => popoverActions.push({{ action, payload, close }});

(async () => {{
  const kind = "site_info";
  const p = {{
    url: "https://secure.example.org/dashboard",
    origin: "https://secure.example.org",
    host: "secure.example.org",
    security_info: securityInfoByTab.get(2)
  }};
  const shell = el("div", "sg-pop-shell");
  const root = el("div", "");
  const header = el("div", "sg-pop-header");
  const body = el("div", "sg-pop-body");
  const footer = el("div", "sg-pop-footer");
  const closeBtn = el("button", "sg-dl-act", "✕");
  const closeAllCustomSelectMenus = () => {{}};
  let popoverPaintedCount = 0;
  const notifyPopoverPainted = () => {{ popoverPaintedCount++; }};
  const popoverRenderSeq = 1;
  const mySeq = 1;
  let hasFooter = false;

  if (false) {{
  }} {site_info_branch}

  if (popoverPaintedCount < 1) {{
    throw new Error("Expected site_info popover to call notifyPopoverPainted synchronously before async permission fetch");
  }}

  if (!fetchedUrls.includes("/api/permissions/list?origin=https%3A%2F%2Fsecure.example.org")) {{
    throw new Error("Expected GET /api/permissions/list for origin, got: " + JSON.stringify(fetchedUrls));
  }}
  const bodyTxt = body.allText();
  if (!bodyTxt.includes("Connection is secure") || !bodyTxt.includes("Let's Encrypt R11") || !bodyTxt.includes("TLS 1.3")) {{
    throw new Error("Missing expected certificate/status text in site_info popover: " + bodyTxt);
  }}
  const detailsNodes = body.findAll((n) => n.tagName === "DETAILS");
  if (detailsNodes.length !== 1) throw new Error("Expected collapsible <details> Certificate block");

  const permRows = body.findAll((n) => n.classList.contains("sg-site-perm-row"));
  if (permRows.length !== 6) throw new Error("Expected 6 permission rows, got " + permRows.length);

  const camRow = permRows.find((r) => r.dataset.permissionKind === "camera");
  const camAllowBtn = camRow.findAll((n) => n.dataset.decision === "allow")[0];
  await camAllowBtn.dispatch("click");
  if (!postedCalls.some((c) => c.url === "/api/permissions/set" && c.payload.origin === "https://secure.example.org" && c.payload.kind === "camera" && c.payload.decision === "allow")) {{
    throw new Error("Clicking Allow on camera must POST /api/permissions/set");
  }}

  const resetBtn = body.findAll((n) => n.classList.contains("sg-site-perm-reset"))[0];
  await resetBtn.dispatch("click");
  if (!postedCalls.some((c) => c.url === "/api/permissions/reset_site" && c.payload.origin === "https://secure.example.org")) {{
    throw new Error("Clicking Reset site must POST /api/permissions/reset_site");
  }}

  if (!hasFooter || footer.childNodes.length < 2) throw new Error("Expected Shields & Cookies shortcut buttons in footer");
  await footer.childNodes[0].dispatch("click");
  await footer.childNodes[1].dispatch("click");
  if (popoverActions.filter((a) => a.action === "open_settings" && a.payload.section === "mullvad").length < 2) {{
    throw new Error("Expected Shields & Cookies shortcuts to open mullvad settings");
  }}
}})().catch((err) => {{
  console.error(err);
  process.exit(1);
}});
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run FEAT-04 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for FEAT-04 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_feat06_shields_adblock_popover_and_filter_lists_ui() {
    let js = app_js();
    let body = read_ui_asset("assets/ui/body.html");

    // 1. #pane-mullvad contains Filter Lists & Custom Rules card using existing OLED classes
    let mullvad_pane = slice_between(&body, "id=\"pane-mullvad\"", "<!-- TAB 8:");
    for expected in [
        "id=\"shields-lists-section\"",
        "id=\"btn-sh-update-lists\"",
        "id=\"sh-filter-lists-container\"",
        "id=\"sh-custom-rules-input\"",
        "id=\"sh-custom-rules-status\"",
        "id=\"btn-sh-save-custom-rules\"",
    ] {
        assert!(
            mullvad_pane.contains(expected),
            "#pane-mullvad must contain {expected}"
        );
    }
    // 2. Adblock popover contains collapsible per-site advanced controls wired to /api/shields/site_policy
    let adblock_pop = slice_between(
        &js,
        "// --- POPOVER 1: ADBLOCK SHIELD PER-SITE ---",
        "// --- POPOVER 2: PASSWORD SAVE PROMPT",
    );
    for expected in [
        "sg-adblock-adv-toggle",
        "sg-adblock-adv-panel",
        "/api/shields/site_policy?site=",
        "apiPost(\"/api/shields/site_policy\"",
        "adblock_level",
        "fingerprint_level",
        "cookie_level",
        "block_all_scripts",
        "forgetful_browsing",
    ] {
        assert!(
            adblock_pop.contains(expected),
            "adblock popover must contain {expected}"
        );
    }

    // 3. app.js wires filter_lists GET/toggle/update and custom_rules GET/POST
    for expected in [
        "apiFetch(\"/api/shields/filter_lists\")",
        "apiPost(\"/api/shields/filter_lists/toggle\"",
        "apiPost(\"/api/shields/filter_lists/update\"",
        "apiFetch(\"/api/shields/custom_rules\")",
        "apiPost(\"/api/shields/custom_rules\"",
    ] {
        assert!(
            js.contains(expected),
            "app.js must wire {expected}"
        );
    }
}

#[test]
fn test_feat_11_find_handler_case_toggle_counter_and_omnibar_zoom_pill() {
    let js = app_js();
    let body = read_ui_asset("assets/ui/body.html");
    let css = read_ui_asset("assets/ui/styles.css");
    let cef_src = read_ui_asset("src/cef_runtime.rs");
    let state_src = read_ui_asset("src/server/windows_state.rs");
    let tabs_src = read_ui_asset("src/server/windows_tabs.rs");
    let loop_src = read_ui_asset("src/server/windows_loop.rs");

    // 1. CEF FindHandler + Windows IPC wiring
    assert!(
        cef_src.contains("wrap_find_handler!")
            && cef_src.contains("struct SingularityFindHandler")
            && cef_src.contains("fn find_handler(&self) -> Option<FindHandler>")
            && cef_src.contains("CefCallbackEvent::FindResult"),
        "cef_runtime.rs must implement SingularityFindHandler and wire SingularityCefClient::find_handler()"
    );
    assert!(
        state_src.contains("struct UiFindResultSync")
            && state_src.contains("pub(super) tab_id: u64")
            && state_src.contains("pub(super) find_result: UiFindResultPayload"),
        "windows_state.rs must define UiFindResultSync"
    );
    assert!(
        tabs_src.contains("set_site_zoom")
            && tabs_src.contains("schedule_save_customization")
            && tabs_src.contains("apply_site_zoom_for_url")
            && tabs_src.contains("pct_to_cef_zoom"),
        "windows_tabs.rs must persist per-site zoom and apply saved zoom on host change"
    );
    assert!(
        loop_src.contains("CefCallbackEvent::FindResult {")
            && loop_src.matches("apply_site_zoom_for_url(").count() >= 2,
        "windows_loop.rs must forward FindResult to UI and apply per-site zoom on PageStarted/AddressChanged"
    );

    // 2. HTML & CSS presence
    assert!(
        body.contains("<span id=\"find-in-page-count\" class=\"find-count-badge\"></span>")
            && body.contains("<button type=\"button\" id=\"btn-find-case\" class=\"v3-chip-btn\" aria-pressed=\"false\" title=\"Match case\">Aa</button>")
            && body.contains("<button type=\"button\" class=\"omnibar-act-btn omnibar-zoom-pill\" id=\"btn-addr-zoom\" style=\"display:none\" title=\"Page zoom\">100%</button>"),
        "body.html must define #find-in-page-count, #btn-find-case, and #btn-addr-zoom"
    );
    assert!(
        css.contains(".find-count-badge.no-match")
            && css.contains("#btn-find-case[aria-pressed=\"true\"]")
            && css.contains(".omnibar-zoom-pill"),
        "styles.css must style .find-count-badge.no-match, #btn-find-case[aria-pressed=\"true\"], and .omnibar-zoom-pill"
    );
    assert!(
        js.contains("else if (kind === \"zoom_control\")")
            && js.contains("byId(\"btn-addr-zoom\")?.addEventListener(\"click\""),
        "app.js must wire #btn-addr-zoom click to floating popover kind \"zoom_control\""
    );

    // 3. Node behavioral test executing extracted Find-in-Page + Omnibar Zoom Pill helpers
    let close_find_fn = slice_between(
        &js,
        "function closeFindBar(silent) {",
        "function closeAllV3Popups(silent) {",
    );
    let find_helpers = slice_between(
        &js,
        "function updateFindMatchCount(count, activeOrdinal) {",
        "// --- 8. NEW SETTINGS PANES LOADER ---",
    );
    let zoom_pill_fn = slice_between(
        &js,
        "function syncOmnibarZoomPill(zoomPctOverride) {",
        "window.__sgSyncOmnibarRightIndicators = syncOmnibarRightIndicators;",
    );

    let probe = format!(
        r#"
"use strict";
let findBarOpen = false;
let findMatchCase = false;
let currentZoomPct = 100;
let activeTab = {{ id: 1, url: "https://example.com", zoomPct: 100 }};
const ipcSent = [];
const window = {{}};

function makeEl(id) {{
  const cls = new Set();
  const attrs = {{}};
  return {{
    id,
    value: "",
    textContent: "",
    title: "",
    style: {{ display: "none" }},
    classList: {{
      add: (c) => cls.add(c),
      remove: (c) => cls.delete(c),
      contains: (c) => cls.has(c),
      toggle: (c, f) => (f === undefined ? (cls.has(c) ? cls.delete(c) : cls.add(c)) : (f ? cls.add(c) : cls.delete(c)))
    }},
    setAttribute: (k, v) => {{ attrs[k] = String(v); }},
    getAttribute: (k) => attrs[k] ?? null,
    focus: () => {{}},
    select: () => {{}}
  }};
}}

const els = {{
  "find-in-page-bar": makeEl("find-in-page-bar"),
  "find-in-page-input": makeEl("find-in-page-input"),
  "find-in-page-count": makeEl("find-in-page-count"),
  "btn-find-case": makeEl("btn-find-case"),
  "btn-addr-zoom": makeEl("btn-addr-zoom")
}};
els["btn-find-case"].setAttribute("aria-pressed", "false");

const byId = (id) => els[id] || null;
const sendNativeIpc = (msg) => ipcSent.push(msg);
const syncChromeInsets = () => {{}};
const getActiveTab = () => activeTab;
const isInternalUiUrl = (u) => String(u || "").startsWith("browser://");
const L = (en) => en;

{close_find_fn}
{find_helpers}
{zoom_pill_fn}

// A) Find-in-Page: match_case toggle + counter formatting + reset on closeFindBar
openFindBar();
els["find-in-page-input"].value = "Singularity";
stepFind(true, false);
if (ipcSent.length !== 1 || ipcSent[0].cmd !== "find_in_page" || ipcSent[0].match_case !== false || ipcSent[0].find_next !== false) {{
  throw new Error("Expected initial find_in_page with match_case=false, got: " + JSON.stringify(ipcSent));
}}

// Toggle Aa -> immediately re-runs search with match_case=true
toggleFindMatchCase();
if (els["btn-find-case"].getAttribute("aria-pressed") !== "true") {{
  throw new Error("Expected #btn-find-case aria-pressed='true'");
}}
if (ipcSent.length !== 2 || ipcSent[1].match_case !== true || ipcSent[1].find_next !== false || ipcSent[1].text !== "Singularity") {{
  throw new Error("Expected immediate re-search with match_case=true, got: " + JSON.stringify(ipcSent[1]));
}}

// Match result "3 / 12"
updateFindMatchCount(12, 3);
if (els["find-in-page-count"].textContent !== "3 / 12" || els["find-in-page-count"].classList.contains("no-match")) {{
  throw new Error("Expected '3 / 12' without .no-match, got: " + els["find-in-page-count"].textContent);
}}

// Zero matches "0 / 0" with .no-match
updateFindMatchCount(0, 0);
if (els["find-in-page-count"].textContent !== "0 / 0" || !els["find-in-page-count"].classList.contains("no-match")) {{
  throw new Error("Expected '0 / 0' with .no-match, got: " + els["find-in-page-count"].textContent);
}}

// closeFindBar resets badge and .no-match
closeFindBar(false);
if (els["find-in-page-count"].textContent !== "" || els["find-in-page-count"].classList.contains("no-match")) {{
  throw new Error("closeFindBar must clear #find-in-page-count and remove .no-match");
}}

// B) Omnibar Zoom Pill (#btn-addr-zoom)
syncOmnibarZoomPill(100);
if (els["btn-addr-zoom"].style.display !== "none") {{
  throw new Error("Expected #btn-addr-zoom hidden at 100%");
}}

activeTab.zoomPct = 125;
syncOmnibarZoomPill(125);
if (els["btn-addr-zoom"].style.display !== "inline-flex" || els["btn-addr-zoom"].textContent !== "125%") {{
  throw new Error("Expected #btn-addr-zoom visible with '125%', got display=" + els["btn-addr-zoom"].style.display + " text=" + els["btn-addr-zoom"].textContent);
}}

activeTab.zoomPct = 75;
syncOmnibarZoomPill();
if (els["btn-addr-zoom"].style.display !== "inline-flex" || els["btn-addr-zoom"].textContent !== "75%") {{
  throw new Error("Expected #btn-addr-zoom visible with '75%' from activeTab.zoomPct");
}}

// Switching to New Tab hides zoom pill
activeTab = {{ id: 2, url: "", zoomPct: 125 }};
syncOmnibarZoomPill();
if (els["btn-addr-zoom"].style.display !== "none") {{
  throw new Error("Expected #btn-addr-zoom hidden on New Tab page");
}}
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run FEAT-11 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for FEAT-11 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn feat14_custom_search_engines_specific_startup_urls_and_chrome_shortcuts() {
    let body = read_ui_asset("assets/ui/body.html");
    let js = app_js();
    let cef = read_ui_asset("src/cef_runtime.rs");

    // 1. HTML controls in #pane-general
    for id in [
        "id=\"sg-startup-specific\"",
        "id=\"sg-startup-urls-panel\"",
        "id=\"sg-startup-urls-list\"",
        "id=\"sg-startup-url-input\"",
        "id=\"btn-startup-url-add\"",
        "id=\"btn-startup-use-current\"",
        "id=\"gen-private-engine-select\"",
        "id=\"sg-custom-engines-list\"",
        "id=\"sg-se-name\"",
        "id=\"sg-se-keyword\"",
        "id=\"sg-se-url\"",
        "id=\"btn-se-add\"",
    ] {
        assert!(body.contains(id), "body.html must contain {id}");
    }

    // 2. CEF keyboard handler consults cross-platform keybind snapshot before hardcoded shortcuts
    let resolve_pos = cef
        .find("resolve_global_cef_keybind")
        .expect("cef_runtime.rs must call resolve_global_cef_keybind");
    let native_pos = cef
        .find("let native_action: Option<&'static str>")
        .expect("cef_runtime.rs must have native_action block");
    assert!(
        resolve_pos < native_pos,
        "CEF must consult global keybind snapshot BEFORE hardcoded shortcuts"
    );

    // 3. Boot logic handles startup_mode === "specific_urls"
    assert!(
        js.contains("startupMode === \"specific_urls\" && startupUrls.length > 0 && !privateMode && !isDetachedHandoff"),
        "app.js boot must open startup_urls when startup_mode === specific_urls outside private/handoff"
    );

    // 4. Node behavioral test: keyword prefix search, custom engine template, private search engine, and Chrome shortcuts
    let search_slice = slice_between(
        &js,
        "const SEARCH_ENGINES_CATALOG = [",
        "function updateNavArrowsState(",
    );
    let keydown_slice = slice_between(
        &js,
        "if (!IS_POPOVER_MODE) {\n  window.addEventListener(\"keydown\", (e) => {",
        "// Mouse side buttons (XButton1",
    );

    let probe = format!(
        r##"
const IS_POPOVER_MODE = false;
let privateMode = false;
let tutorialMandatoryLock = false;
const opened = [];
const shortcuts = [];
const nativeIpc = [];
const listeners = {{}};
const window = {{
  addEventListener: (ev, fn) => {{ listeners[ev] = fn; }}
}};
const document = {{
  body: {{ classList: {{ contains: () => false }} }},
  activeElement: null,
  getElementById: (id) => id === "search-engine" ? {{ value: "google" }} : null,
  querySelector: () => null
}};
const anyModalOpen = () => false;
const hasNativeIpc = () => true;
const sendNativeIpc = (m) => nativeIpc.push(m);
const handleBrowserShortcut = (a, n) => shortcuts.push([a, n]);
const isInternalImageUrl = () => false;
const openHomeInActiveTab = () => opened.push("home");
const openSheet = (s) => opened.push("sheet:" + s);
const sectionFromInternalUrl = (u) => u;
const openUrlInActiveTab = (u) => opened.push(u);
const L = (en) => en;
const showToast = () => {{}};

{search_slice}

// Hydrate custom engines (including MDN + custom %s engine)
customSearchEngines = [
  {{ id: "mdn", name: "MDN Web Docs", keyword: "mdn", search_url_template: "https://developer.mozilla.org/en-US/search?q={{searchTerms}}", enabled: true }},
  {{ id: "custom_ghr", name: "GitHub Repos", keyword: "ghr", search_url_template: "https://github.com/search?q=%s&type=repositories", enabled: true }},
  {{ id: "startpage", name: "Startpage", keyword: "sp", search_url_template: "https://www.startpage.com/sp/search?query={{searchTerms}}", enabled: true }}
];
defaultPrivateSearchEngine = "startpage";

// A) Keyword prefix searches in navigateInput()
navigateInput("mdn fetch");
navigateInput("ghr rust async");
if (opened[0] !== "https://developer.mozilla.org/en-US/search?q=fetch") {{
  throw new Error("Expected mdn prefix search, got: " + opened[0]);
}}
if (opened[1] !== "https://github.com/search?q=rust%20async&type=repositories") {{
  throw new Error("Expected custom %s prefix search, got: " + opened[1]);
}}

// B) Private browsing uses private search engine
privateMode = true;
navigateInput("zero knowledge");
if (opened[2] !== "https://www.startpage.com/sp/search?query=zero%20knowledge") {{
  throw new Error("Expected private search engine startpage, got: " + opened[2]);
}}

// C) Missing Chrome shortcuts in UI keydown listener
{keydown_slice}
}}

const fire = (ev) => {{
  let prevented = false;
  listeners.keydown(Object.assign({{
    ctrlKey: false, shiftKey: false, altKey: false, metaKey: false, key: "", code: "",
    preventDefault: () => {{ prevented = true; }},
    stopPropagation: () => {{}},
    stopImmediatePropagation: () => {{}}
  }}, ev));
  return prevented;
}};

const cases = [
  [{{ ctrlKey: true, shiftKey: true, key: "R", code: "KeyR" }}, "hard_reload_tab"],
  [{{ ctrlKey: true, key: "F5", code: "F5" }}, "hard_reload_tab"],
  [{{ ctrlKey: true, key: "p", code: "KeyP" }}, "print_page"],
  [{{ ctrlKey: true, key: "u", code: "KeyU" }}, "view_source"],
  [{{ key: "F12", code: "F12" }}, "devtools_toggle"],
  [{{ ctrlKey: true, shiftKey: true, key: "I", code: "KeyI" }}, "devtools_toggle"],
  [{{ ctrlKey: true, shiftKey: true, key: "C", code: "KeyC" }}, "devtools_inspect"],
  [{{ ctrlKey: true, key: "s", code: "KeyS" }}, "save_page"],
  [{{ ctrlKey: true, shiftKey: true, key: "Delete", code: "Delete" }}, "open_clear_data"]
];

for (const [ev, expected] of cases) {{
  shortcuts.length = 0;
  const ok = fire(ev);
  if (!ok || shortcuts.length !== 1 || shortcuts[0][0] !== expected) {{
    throw new Error("Shortcut " + JSON.stringify(ev) + " expected " + expected + ", got " + JSON.stringify(shortcuts));
  }}
}}
"##
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run FEAT-14 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for FEAT-14 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_feat07_clear_data_modal_cookies_manager_and_private_window_shortcut() {
    let js = app_js();
    let body = read_ui_asset("assets/ui/body.html");
    let css = read_ui_asset("assets/ui/styles.css");
    let cef_src = read_ui_asset("src/cef_runtime.rs");
    let state_src = read_ui_asset("src/server/windows_state.rs");
    let loop_src = read_ui_asset("src/server/windows_loop.rs");

    // 1. HTML + CSS + CEF structural verification
    for expected in [
        "id=\"clear-data-modal\"",
        "id=\"btn-clear-data-close\"",
        "id=\"clear-data-range\"",
        "value=\"1h\"",
        "value=\"24h\"",
        "value=\"7d\"",
        "value=\"4w\"",
        "value=\"all\"",
        "id=\"cd-chk-history\"",
        "id=\"cd-chk-downloads\"",
        "id=\"cd-chk-cookies\"",
        "id=\"cd-chk-cache\"",
        "id=\"cd-chk-site-permissions\"",
        "id=\"cd-chk-auth-tokens\"",
        "id=\"btn-clear-data-confirm\"",
        "id=\"privacy-cookies-section\"",
        "id=\"priv-cookies-search\"",
        "id=\"priv-cookies-count-badge\"",
        "id=\"priv-cookies-domains-list\"",
    ] {
        assert!(body.contains(expected), "body.html must contain {expected}");
    }
    for sel in [
        "#clear-data-modal",
        ".clear-data-card",
        ".sg-cookies-domains-list",
        ".sg-cookie-item-row",
    ] {
        assert!(css.contains(sel), "styles.css must contain {sel}");
    }
    assert!(
        cef_src.contains("struct SingularityCookieVisitor")
            && cef_src.contains("list_cookies_metadata_cef_sync")
            && cef_src.contains("delete_cookies_for_domain_cef_sync")
            && cef_src.contains("delete_single_cookie_cef_sync")
            && cef_src.contains("clear_all_cookies_and_cache_cef"),
        "cef_runtime.rs must implement SingularityCookieVisitor and cookie/cache helpers"
    );
    let visitor_block = slice_between(
        &cef_src,
        "struct SingularityCookieVisitor {",
        "wrap_delete_cookies_callback!",
    );
    assert!(
        !visitor_block.contains("c.value"),
        "SECURITY: SingularityCookieVisitor must NEVER access c.value"
    );
    assert!(
        state_src.contains("ClearCefBrowsingData {")
            && loop_src.contains("register_cef_cookie_control_hook")
            && loop_src.contains("WinEvent::ClearCefBrowsingData"),
        "windows_state.rs / windows_loop.rs must register CefCookieControlHook and handle ClearCefBrowsingData"
    );

    // 2. Main menu clear_browsing_data opens #clear-data-modal (never silent purge)
    let menu_case = slice_between(&js, "case \"clear_browsing_data\":", "case \"zoom_in\":");
    assert!(
        menu_case.contains("openClearDataModal()") && !menu_case.contains("clearBrowsingDataUI("),
        "main_menu clear_browsing_data must open #clear-data-modal instead of silent purge"
    );

    // 3. Extract real app.js slices and execute in Node
    let keydown_slice = slice_between(
        &js,
        "window.addEventListener(\"keydown\", (e) => {\n    if (tutorialMandatoryLock && anyModalOpen()) {",
        "const onboardOverlay = document.getElementById(\"onboarding-overlay\");",
    );
    let modal_fns = slice_between(
        &js,
        "function openClearDataModal() {",
        "/* --- TAB 2: ENCRYPTED ROAMING",
    );
    let cookies_fns = slice_between(
        &js,
        "let privacyCookiesLoading = false;",
        "window.__sgLoadPrivacyCookies = loadPrivacyCookiesPanel;",
    );

    let probe = format!(
        r#"
"use strict";
const assert = require("assert");

function makeClassList() {{
  const set = new Set();
  return {{
    add: (...cs) => cs.forEach((c) => c && set.add(c)),
    remove: (...cs) => cs.forEach((c) => set.delete(c)),
    contains: (c) => set.has(c),
    toggle: (c, f) => (f === undefined ? (set.has(c) ? set.delete(c) : set.add(c)) : (f ? set.add(c) : set.delete(c))),
  }};
}}
function makeEl(tag, cls) {{
  const listeners = {{}};
  const node = {{
    tagName: String(tag || "div").toUpperCase(),
    className: cls || "",
    classList: makeClassList(),
    dataset: {{}},
    style: {{}},
    childNodes: [],
    textContent: "",
    value: "",
    checked: false,
    disabled: false,
    title: "",
    type: "",
    focus() {{}},
    appendChild(c) {{ this.childNodes.push(c); return c; }},
    replaceChildren(...xs) {{ this.childNodes = xs.slice(); }},
    addEventListener(ev, fn) {{ (listeners[ev] = listeners[ev] || []).push(fn); }},
    async dispatch(ev, extra) {{
      let stopped = false, immediate = false, prevented = false;
      const e = Object.assign({{
        target: this,
        currentTarget: this,
        preventDefault() {{ prevented = true; }},
        stopPropagation() {{ stopped = true; }},
        stopImmediatePropagation() {{ immediate = true; }},
      }}, extra || {{}});
      for (const fn of (listeners[ev] || [])) await fn(e);
      return {{ stopped, immediate, prevented }};
    }},
    findAll(pred, out = []) {{
      if (pred(this)) out.push(this);
      for (const c of this.childNodes) if (c && c.findAll) c.findAll(pred, out);
      return out;
    }},
    allText() {{
      let s = this.textContent || "";
      for (const c of this.childNodes) if (c && c.allText) s += " " + c.allText();
      return s;
    }}
  }};
  if (cls) cls.split(/\s+/).forEach((c) => node.classList.add(c));
  return node;
}}

const els = {{
  "clear-data-modal": makeEl("div"),
  "clear-data-status": makeEl("div"),
  "clear-data-range": makeEl("select"),
  "btn-clear-data-confirm": makeEl("button"),
  "cd-chk-history": makeEl("input"),
  "cd-chk-downloads": makeEl("input"),
  "cd-chk-cookies": makeEl("input"),
  "cd-chk-cache": makeEl("input"),
  "cd-chk-site-permissions": makeEl("input"),
  "cd-chk-auth-tokens": makeEl("input"),
  "priv-cookies-domains-list": makeEl("div"),
  "priv-cookies-count-badge": makeEl("span"),
  "priv-cookies-summary": makeEl("div"),
  "priv-cookies-search": makeEl("input"),
  "settings-modal": makeEl("div"),
}};
els["clear-data-range"].value = "7d";
els["cd-chk-history"].checked = true;
els["cd-chk-downloads"].checked = false;
els["cd-chk-cookies"].checked = true;
els["cd-chk-cache"].checked = true;
els["cd-chk-site-permissions"].checked = true;
els["cd-chk-auth-tokens"].checked = false;

const listeners = {{}};
const shortcuts = [];
const posts = [];
const toasts = [];
const overlaySyncs = [];
const IS_POPOVER_MODE = false;
const tutorialMandatoryLock = false;
const window = {{
  addEventListener: (ev, fn) => {{ listeners[ev] = fn; }},
  __v3: {{
    closeAllV3Popups: () => {{}},
    syncOverlayState: (s) => overlaySyncs.push(s),
    refreshNtpRecentLinks: () => {{}},
  }}
}};
const document = {{
  body: makeEl("body"),
  activeElement: null,
  getElementById: (id) => els[id] || null,
  querySelector: () => null,
  createElement: (t) => makeEl(t),
}};
const byId = (id) => els[id] || null;
const el = (t, c, txt) => {{ const n = makeEl(t, c); if (txt !== undefined) n.textContent = String(txt); return n; }};
const L = (en) => en;
const anyModalOpen = () => false;
const anyOverlayActive = () => els["clear-data-modal"].classList.contains("open");
const hasNativeIpc = () => true;
const sendNativeIpc = () => true;
const syncViewportToActiveTab = () => {{}};
const refreshHeaderState = async () => {{}};
const showToast = (m) => toasts.push(m);
const handleBrowserShortcut = (a, n) => shortcuts.push([a, n]);
const closeHtmlTabContextMenu = () => {{}};
const closeGroupEditor = () => {{}};
const persistOpenTabsIfEnabled = () => {{}};
const closeCrashReportModal = () => {{}};
const mockCookieDomains = [
  {{
    domain: "github.com",
    count: 2,
    cookies: [
      {{ name: "user_session", domain: ".github.com", path: "/", secure: true, http_only: true, same_site: "lax", expires_unix: null }},
      {{ name: "tz", domain: "github.com", path: "/settings", secure: true, http_only: false, same_site: "strict", expires_unix: null }}
    ]
  }},
  {{
    domain: "tracker.example",
    count: 1,
    cookies: [
      {{ name: "_ga", domain: ".tracker.example", path: "/", secure: false, http_only: false, same_site: "none", expires_unix: null }}
    ]
  }}
];
const apiFetch = async () => ({{ json: async () => ({{ ok: true, domains: JSON.parse(JSON.stringify(mockCookieDomains)) }}) }});
const apiPost = async (url, payload) => {{
  posts.push({{ url, payload }});
  return {{ json: async () => ({{ ok: true, deleted: 1 }}) }};
}};

{modal_fns}
{cookies_fns}
window.__sgLoadPrivacyCookies = loadPrivacyCookiesPanel;

{keydown_slice}
    }}
  }}, true);

// A) Ctrl+Shift+N must call open_private_window (not toggle_private); Ctrl+Shift+Delete -> open_clear_data
const fireKey = (ev) => {{
  let prevented = false, stopped = false, immediate = false;
  listeners.keydown(Object.assign({{
    ctrlKey: false, shiftKey: false, altKey: false, metaKey: false, key: "", code: "",
    preventDefault() {{ prevented = true; }},
    stopPropagation() {{ stopped = true; }},
    stopImmediatePropagation() {{ immediate = true; }},
  }}, ev));
  return {{ prevented, stopped, immediate }};
}};

shortcuts.length = 0;
fireKey({{ ctrlKey: true, shiftKey: true, key: "N", code: "KeyN" }});
assert.deepStrictEqual(shortcuts, [["open_private_window", 0]], "Ctrl+Shift+N must invoke open_private_window");

shortcuts.length = 0;
fireKey({{ ctrlKey: true, shiftKey: true, key: "Delete", code: "Delete" }});
assert.deepStrictEqual(shortcuts, [["open_clear_data", 0]], "Ctrl+Shift+Delete must invoke open_clear_data");

// B) Open modal -> Escape closes with stopImmediatePropagation
openClearDataModal();
assert.strictEqual(els["clear-data-modal"].classList.contains("open"), true);
const escRes = fireKey({{ key: "Escape" }});
assert.strictEqual(escRes.immediate, true, "Escape on #clear-data-modal must call stopImmediatePropagation()");
assert.strictEqual(els["clear-data-modal"].classList.contains("open"), false, "Escape must close #clear-data-modal");

// C) Confirm clear browsing data posts exact range & 6 categories
(async () => {{
  openClearDataModal();
  await submitClearBrowsingDataModal();
  await new Promise((r) => setTimeout(r, 10));
  assert.strictEqual(posts.length, 1);
  assert.strictEqual(posts[0].url, "/api/privacy/clear_browsing_data");
  assert.deepStrictEqual(posts[0].payload, {{
    range: "7d",
    history: true,
    downloads: false,
    cookies: true,
    cache: true,
    site_permissions: true,
    auth_tokens: false
  }});
  assert.strictEqual(els["clear-data-modal"].classList.contains("open"), false);

  // D) Site Cookies Manager: load, search filter, metadata-only display, single delete, domain delete
  await loadPrivacyCookiesPanel();
  assert.strictEqual(els["priv-cookies-domains-list"].childNodes.length, 2);
  assert.ok(els["priv-cookies-count-badge"].textContent.includes("3 cookie(s)"));

  // Filter by domain
  els["priv-cookies-search"].value = "github";
  renderPrivacyCookiesPanel(privacyCookiesCache);
  assert.strictEqual(els["priv-cookies-domains-list"].childNodes.length, 1);

  // Delete single cookie "tz"
  const oneBtns = els["priv-cookies-domains-list"].findAll((n) => n.tagName === "BUTTON" && n.textContent === "×");
  assert.strictEqual(oneBtns.length, 2);
  await oneBtns[1].dispatch("click");
  assert.ok(posts.some((p) => p.url === "/api/privacy/cookies/delete_one" && p.payload.name === "tz" && p.payload.path === "/settings"));

  // Delete whole domain "github.com"
  const domBtns = els["priv-cookies-domains-list"].findAll((n) => n.tagName === "BUTTON" && n.textContent === "Delete site");
  assert.strictEqual(domBtns.length, 1);
  await domBtns[0].dispatch("click");
  assert.ok(posts.some((p) => p.url === "/api/privacy/cookies/delete_domain" && p.payload.domain === "github.com"));
}})().catch((err) => {{
  console.error(err);
  process.exit(1);
}});
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run FEAT-07 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for FEAT-07 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_feat10_vault_autofill_update_prompt_and_complete_vault_manager() {
    let js = app_js();
    let body = read_ui_asset("assets/ui/body.html");
    let cef_src = read_ui_asset("src/cef_runtime.rs");
    let state_src = read_ui_asset("src/server/windows_state.rs");
    let loop_src = read_ui_asset("src/server/windows_loop.rs");

    // 1. Rust CEF + IPC + update prompt wiring
    assert!(
        cef_src.contains("pub fn autofill_credentials_main_frame(")
            && cef_src.contains("crate::api_v3::is_safe_autofill_origin(&live_url, &live_url)")
            && cef_src.contains("crate::api_v3::build_vault_autofill_script("),
        "cef_runtime.rs must expose hardened autofill_credentials_main_frame with live origin re-verification"
    );
    assert!(
        state_src.contains("VaultAutofillFill {")
            && state_src.contains("entry_id: String"),
        "windows_state.rs must define UiIpcCmd::VaultAutofillFill"
    );
    assert!(
        loop_src.contains("classify_password_form_submission(")
            && loop_src.contains("\"is_update\": is_update")
            && loop_src.contains("\"existing_id\": existing_id")
            && loop_src.contains("UiIpcCmd::VaultAutofillFill { tab_id, entry_id }")
            && loop_src.contains(".match_for_uri(&tab_url)")
            && loop_src.contains("autofill_credentials_main_frame("),
        "windows_loop.rs must emit is_update/existing_id on password changes and handle VaultAutofillFill via Rust-only CEF injection"
    );

    // 2. HTML structure in #pane-vault (search, collapsible generator, import/export)
    let vault_pane = slice_between(&body, "id=\"pane-vault\"", "id=\"pane-mullvad\"");
    for id in [
        "id=\"vault-search-input\"",
        "id=\"vault-adv-gen-details\"",
        "id=\"vault-gen-mode\"",
        "id=\"vault-gen-length\"",
        "id=\"vault-gen-upper\"",
        "id=\"vault-gen-lower\"",
        "id=\"vault-gen-digits\"",
        "id=\"vault-gen-symbols\"",
        "id=\"vault-gen-output\"",
        "id=\"btn-vault-adv-generate\"",
        "id=\"btn-vault-adv-copy\"",
        "id=\"btn-vault-adv-insert\"",
        "id=\"vault-import-export-card\"",
        "id=\"vault-import-file\"",
        "id=\"btn-vault-import-pick\"",
        "id=\"btn-vault-import-commit\"",
        "id=\"btn-vault-export-encrypted\"",
        "id=\"vault-export-warning\"",
        "id=\"vault-export-plain-confirm\"",
        "id=\"btn-vault-export-plain\"",
    ] {
        assert!(
            vault_pane.contains(id),
            "#pane-vault in body.html must contain {id}"
        );
    }

    // 3. JS invariants: update prompt, vault_autofill popover, 20s auto-remask, no master key cache
    assert!(
        !js.contains("sessionMasterCache"),
        "app.js must NEVER cache the vault master key in JS"
    );
    assert!(
        js.contains("L(\"Update password?\", \"Mettre à jour le mot de passe ?\")")
            && js.contains("isUpdatePrompt ? L(\"Update\", \"Mettre à jour\") : L(\"Yes\", \"Oui\")")
            && js.contains("existing_id: p.existing_id || \"\""),
        "password_save popover must render Update title/button and send existing_id when p.is_update is true"
    );
    assert!(
        js.contains("else if (kind === \"vault_autofill\")")
            && js.contains("/api/vault/autofill/matches?url=")
            && js.contains("case \"vault_autofill_fill\":")
            && js.contains("cmd: \"vault_autofill_fill\""),
        "app.js must implement vault_autofill popover and vault_autofill_fill IPC dispatch"
    );
    assert!(
        js.contains("const VAULT_REVEAL_TIMEOUT_MS = 20000;")
            && js.contains("clearVaultRevealTimers()")
            && js.contains("/api/vault/items/upsert")
            && js.contains("/api/vault/generate")
            && js.contains("/api/vault/import_preview")
            && js.contains("/api/vault/import_commit")
            && js.contains("/api/vault/export_format"),
        "app.js must implement 20s eye auto-remask, inline edit upsert, advanced generator, and import/export"
    );

    // 4. Node behavioral probe: isSafeClientAutofillUrl + build_vault_autofill_script execution safety
    let safe_fn = slice_between(
        &js,
        "function isSafeClientAutofillUrl(rawUrl) {",
        "async function refreshActiveTabVaultAutofillState(",
    );
    let autofill_js = singularity_ui::api_v3::build_vault_autofill_script(
        "https://github.com",
        "alice@example.com",
        "S3cr3t\"Pass'!",
    );
    let probe = format!(
        r#"
{safe_fn}

// 1. Client-side safe origin filter matches Rust policy
if (!isSafeClientAutofillUrl("https://github.com/login")) throw new Error("HTTPS must be allowed");
if (!isSafeClientAutofillUrl("http://localhost:3000/login")) throw new Error("http://localhost must be allowed");
if (!isSafeClientAutofillUrl("http://127.0.0.1:8080/login")) throw new Error("http://127.0.0.1 must be allowed");
if (!isSafeClientAutofillUrl("http://[::1]:8080/login")) throw new Error("http://[::1] must be allowed");
if (isSafeClientAutofillUrl("http://github.com/login")) throw new Error("public HTTP must be rejected");
if (isSafeClientAutofillUrl("http://localhost.evil.com/login")) throw new Error("localhost lookalike must be rejected");
if (isSafeClientAutofillUrl("javascript:alert(1)")) throw new Error("javascript: must be rejected");
if (isSafeClientAutofillUrl("file:///tmp/login.html")) throw new Error("file: must be rejected");

// 2. Verify build_vault_autofill_script fills matching main frame and refuses cross-origin / iframe
function runAutofillInEnv(env) {{
  const fn = new Function("window", "document", "Event", {autofill_script_json});
  fn(env.window, env.document, env.Event);
}}

function makeMockEnv(origin, isTop) {{
  const events = [];
  const form = {{}};
  const makeInput = (type, name) => ({{
    tagName: "INPUT",
    type,
    name,
    id: name,
    placeholder: "",
    disabled: false,
    readOnly: false,
    value: "",
    form,
    getAttribute: () => "",
    focus: () => {{}},
    getBoundingClientRect: () => ({{ width: 200, height: 32 }}),
    dispatchEvent: (ev) => events.push({{ name, type: ev.type }})
  }});
  const userEl = makeInput("email", "email");
  const pwEl = makeInput("password", "password");
  form.querySelectorAll = (sel) => sel === "input" ? [userEl, pwEl] : [pwEl];
  const win = {{
    location: {{ origin }},
    HTMLInputElement: {{ prototype: {{}} }},
    getComputedStyle: () => ({{ display: "block", visibility: "visible", opacity: "1" }})
  }};
  win.top = isTop ? win : {{}};
  const doc = {{
    activeElement: null,
    querySelectorAll: (sel) => sel === 'input[type="password"]' ? [pwEl] : [userEl, pwEl]
  }};
  function MockEvent(type, opts) {{ this.type = type; this.opts = opts; }}
  return {{ window: win, document: doc, Event: MockEvent, userEl, pwEl, events }};
}}

// 2a. Valid top-level HTTPS origin -> fills both inputs and dispatches input + change
const okEnv = makeMockEnv("https://github.com", true);
runAutofillInEnv(okEnv);
if (okEnv.userEl.value !== "alice@example.com") throw new Error("Expected username filled, got: " + okEnv.userEl.value);
if (okEnv.pwEl.value !== "S3cr3t\"Pass'!") throw new Error("Expected password filled");
if (okEnv.events.length !== 4) throw new Error("Expected 4 input/change events, got: " + JSON.stringify(okEnv.events));

// 2b. Cross-origin mismatch -> MUST NOT fill
const wrongOriginEnv = makeMockEnv("https://evil.com", true);
runAutofillInEnv(wrongOriginEnv);
if (wrongOriginEnv.userEl.value !== "" || wrongOriginEnv.pwEl.value !== "") {{
  throw new Error("Cross-origin page must NEVER be filled");
}}

// 2c. Non-top iframe -> MUST NOT fill
const iframeEnv = makeMockEnv("https://github.com", false);
runAutofillInEnv(iframeEnv);
if (iframeEnv.userEl.value !== "" || iframeEnv.pwEl.value !== "") {{
  throw new Error("Cross-origin / embedded iframe must NEVER be filled");
}}
"#,
        autofill_script_json = serde_json::to_string(autofill_js.as_str()).unwrap()
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run FEAT-10 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for FEAT-10 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_feat_12_save_page_export_pdf_and_web_context_menu_actions() {
    let js = app_js();

    // 1. handleBrowserShortcut wires save_page -> save_page IPC and export_pdf -> export_page_pdf IPC
    let shortcut_fn = slice_between(
        &js,
        "function handleBrowserShortcut(action, index) {",
        "function closeTab(id) {",
    );
    assert!(
        shortcut_fn.contains("case \"save_page\":\n        sendNativeIpc({ cmd: \"save_page\" });"),
        "handleBrowserShortcut must dispatch save_page to native IPC cmd save_page"
    );
    assert!(
        shortcut_fn
            .contains("case \"export_pdf\":\n        sendNativeIpc({ cmd: \"export_page_pdf\" });"),
        "handleBrowserShortcut must dispatch export_pdf to native IPC cmd export_page_pdf"
    );

    // 2. Command palette wires nav.save_page -> save_page and page.export_pdf -> export_page_pdf
    let palette_slice = slice_between(&js, "case \"nav.save_page\":", "case \"page.find\":");
    assert!(
        palette_slice.contains("sendNativeIpc({ cmd: \"save_page\" });"),
        "palette nav.save_page must invoke save_page IPC"
    );
    assert!(
        palette_slice.contains("case \"page.export_pdf\":\n          sendNativeIpc({ cmd: \"export_page_pdf\" });"),
        "palette page.export_pdf must invoke export_page_pdf IPC"
    );

    // 3. main_menu includes Export as PDF... / Exporter en PDF...
    let main_menu = slice_between(&js, "else if (kind === \"main_menu\") {", "// --- POPOVER 10:");
    assert!(
        main_menu.contains("L(\"Export as PDF...\", \"Exporter en PDF...\")")
            && main_menu.contains("\"export_pdf\""),
        "main_menu must contain Export as PDF... / Exporter en PDF... entry"
    );

    // 4. page_context_menu includes all 3 new contextual actions + Export as PDF + Save as
    let page_ctx = slice_between(
        &js,
        "else if (kind === \"page_context_menu\") {",
        "// --- POPOVER 11B:",
    );
    assert!(
        page_ctx.contains("L(\"Open link in new window\", \"Ouvrir le lien dans une nouvelle fenêtre\")")
            && page_ctx.contains("sendPopoverAction(\"open_url_new_window\", { url: linkUrl }, true)"),
        "page_context_menu must offer Open link in new window on linkUrl"
    );
    assert!(
        page_ctx.contains("L(\"Open link in private window\", \"Ouvrir le lien dans une fenêtre privée\")")
            && page_ctx.contains("sendPopoverAction(\"open_url_private_window\", { url: linkUrl }, true)"),
        "page_context_menu must offer Open link in private window on linkUrl"
    );
    assert!(
        page_ctx.contains("L(\"Copy image\", \"Copier l'image\")")
            && page_ctx.contains("sendPopoverAction(\"page_ctx_action\", { action: \"copy_image\", url: srcUrl }, true)"),
        "page_context_menu must offer Copy image on srcUrl"
    );
    assert!(
        page_ctx.contains("L(\"Save as...\", \"Enregistrer sous...\")")
            && page_ctx.contains("sendPopoverAction(\"save_page\", {}, true)"),
        "page_context_menu Save as... must dispatch save_page"
    );
    assert!(
        page_ctx.contains("L(\"Export as PDF...\", \"Exporter en PDF...\")")
            && page_ctx.contains("sendPopoverAction(\"export_pdf\", {}, true)"),
        "page_context_menu must offer Export as PDF... / Exporter en PDF..."
    );

    // 5. Node behavioral probe for handlePopoverActionInMain on all FEAT-12 actions
    let pop_dispatch = slice_between(
        &js,
        "async function handlePopoverActionInMain(action, payload) {",
        "case \"search_text_new_tab\":",
    );
    let probe = format!(
        r##"
const sentIpc = [];
const createdTabs = [];
const hasNativeIpc = () => true;
const sendNativeIpc = (m) => sentIpc.push(m);
const createNewTab = (u, t) => createdTabs.push([u, t]);
const openBackgroundLazyTab = () => {{}};
const openUrlInActiveTab = () => {{}};
const activateTab = () => {{}};
const closeTab = () => {{}};
const openNewBrowserWindow = () => {{}};
const togglePrivateMode = () => {{}};
const openSheet = () => {{}};
const apiPost = () => Promise.resolve({{ json: async () => ({{}}) }});
const showToast = () => {{}};
const reopenLastClosedTab = () => {{}};
const clearBrowsingDataUI = () => {{}};
const toggleNativeFullscreen = () => {{}};
const openFloatingPopover = () => {{}};
const byId = () => null;
const getActiveTab = () => ({{ id: 1, url: "https://example.com" }});
const window = {{ __v3: null }};
const document = {{ body: {{ classList: {{ contains: () => false }}, dataset: {{}} }} }};
const tabs = [];
let activeTabId = 1;
let activeMuted = false;
let currentZoomPct = 100;
let sidebarMode = "auto";
let lastMainMenuPopoverPayload = null;
let currentPopoverKind = "";
let currentPopoverPayload = null;
let mainMenuZoomSyncPendingAt = 0;

{pop_dispatch}
        default: break;
      }}
    }}

(async () => {{
  await handlePopoverActionInMain("save_page", {{}});
  await handlePopoverActionInMain("export_pdf", {{}});
  await handlePopoverActionInMain("open_url_new_window", {{ url: "https://example.com/win" }});
  await handlePopoverActionInMain("open_url_private_window", {{ url: "https://example.com/priv" }});
  await handlePopoverActionInMain("page_ctx_action", {{ action: "copy_image", url: "https://example.com/pic.png" }});

  const expected = [
    {{ cmd: "save_page" }},
    {{ cmd: "export_page_pdf" }},
    {{ cmd: "open_new_window_with_url", url: "https://example.com/win" }},
    {{ cmd: "open_private_window_with_url", url: "https://example.com/priv" }},
    {{ cmd: "page_context_action", action: "copy_image", url: "https://example.com/pic.png", x: null, y: null }}
  ];
  if (JSON.stringify(sentIpc) !== JSON.stringify(expected)) {{
    throw new Error("Unexpected IPC dispatch: " + JSON.stringify(sentIpc));
  }}
}})().catch(err => {{ console.error(err); process.exit(1); }});
"##
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run FEAT-12 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for FEAT-12 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_feat13_permission_prompt_popover_and_settings_manager() {
    let body_html = read_ui_asset("assets/ui/body.html");
    let js = app_js();

    // 1. Verify #pane-mullvad contains the Site Permissions card with all filters + reset-all button
    let mullvad_pane = slice_between(&body_html, "id=\"pane-mullvad\"", "id=\"pane-settings\"");
    assert!(
        mullvad_pane.contains("id=\"shields-permissions-section\"")
            && mullvad_pane.contains("id=\"sh-perms-filter-bar\"")
            && mullvad_pane.contains("id=\"sh-perms-sites-list\"")
            && mullvad_pane.contains("id=\"btn-sh-perms-reset-all\""),
        "#pane-mullvad must include Site Permissions section, filter bar, sites list, and reset-all button"
    );
    for filter_key in [
        "data-perm-filter=\"all\"",
        "data-perm-filter=\"camera\"",
        "data-perm-filter=\"microphone\"",
        "data-perm-filter=\"notifications\"",
        "data-perm-filter=\"geolocation\"",
        "data-perm-filter=\"clipboard_read\"",
        "data-perm-filter=\"autoplay\"",
    ] {
        assert!(
            mullvad_pane.contains(filter_key),
            "#sh-perms-filter-bar missing filter button {filter_key}"
        );
    }

    // 2. Verify msg.permission_prompt dispatch and #btn-site-info anchoring in app.js
    assert!(
        js.contains("if (msg.permission_prompt)") && js.contains("window.__sgOnPermissionPrompt(msg.permission_prompt)"),
        "__sgSync must dispatch msg.permission_prompt to window.__sgOnPermissionPrompt"
    );
    let on_prompt_slice = slice_between(
        &js,
        "function formatPermissionKindLabel(kind)",
        "// 2. DOWNLOADS TOOLBAR RING",
    );
    assert!(
        on_prompt_slice.contains("byId(\"btn-site-info\")")
            && on_prompt_slice.contains("\"permission_prompt\""),
        "__sgOnPermissionPrompt must anchor permission_prompt floating popover under #btn-site-info"
    );

    // 3. Extract permission_prompt popover branch and settings permissions manager for behavioral execution in Node
    let perm_popover_branch = slice_between(
        &js,
        "else if (kind === \"permission_prompt\") {",
        "if (mySeq !== popoverRenderSeq) return;",
    );
    let settings_perms_slice = slice_between(
        &js,
        "let sitePermissionsAllCache = { sites: [], default_policies: {} };",
        "function renderVaultNeverSaveSettings()",
    );

    let probe = format!(
        r#"
class FakeNode {{
  constructor(tag, cls = "", txt = "") {{
    this.tagName = String(tag || "div").toUpperCase();
    this.className = cls || "";
    this.textContent = txt || "";
    this.childNodes = [];
    this.dataset = {{}};
    this.style = {{}};
    this.attrs = {{}};
    this.listeners = {{}};
    this.isConnected = true;
    const self = this;
    this.classList = {{
      add: (c) => {{ if (!self.classList.contains(c)) self.className = (self.className + " " + c).trim(); }},
      remove: (c) => {{ self.className = self.className.split(/\s+/).filter(x => x && x !== c).join(" "); }},
      contains: (c) => self.className.split(/\s+/).includes(c),
      toggle: (c, force) => {{
        const on = force !== undefined ? !!force : !self.classList.contains(c);
        if (on) self.classList.add(c); else self.classList.remove(c);
        return on;
      }}
    }};
  }}
  appendChild(c) {{ this.childNodes.push(c); return c; }}
  replaceChildren(...nodes) {{ this.childNodes = nodes.slice(); }}
  setAttribute(k, v) {{ this.attrs[k] = String(v); }}
  addEventListener(ev, fn) {{ (this.listeners[ev] = this.listeners[ev] || []).push(fn); }}
  async dispatch(ev, payload) {{
    for (const fn of (this.listeners[ev] || [])) {{
      await fn(payload || {{ preventDefault(){{}}, stopImmediatePropagation(){{}}, stopPropagation(){{}} }});
    }}
  }}
  findAll(pred, out = []) {{
    if (pred(this)) out.push(this);
    for (const c of this.childNodes) if (c && typeof c.findAll === "function") c.findAll(pred, out);
    return out;
  }}
  querySelectorAll(sel) {{
    if (sel === "button[data-perm-filter]") {{
      return this.findAll((n) => n.tagName === "BUTTON" && n.dataset.permFilter !== undefined);
    }}
    return [];
  }}
  allText() {{
    return [this.textContent, ...this.childNodes.map((c) => (c && c.allText ? c.allText() : ""))].join(" ");
  }}
}}

const el = (tag, cls, txt) => new FakeNode(tag, cls, txt);
const L = (en, fr) => fr;
const window = {{}};
const docListeners = {{}};
const document = {{
  addEventListener: (ev, fn) => {{ (docListeners[ev] = docListeners[ev] || []).push(fn); }},
  removeEventListener: (ev, fn) => {{
    if (!docListeners[ev]) return;
    docListeners[ev] = docListeners[ev].filter((f) => f !== fn);
  }}
}};

let IS_POPOVER_MODE = true;
let activeTabId = 42;
const nativeIpcCalls = [];
const popoverActionCalls = [];
const openedPopovers = [];
const hasNativeIpc = () => true;
const sendNativeIpc = (msg) => nativeIpcCalls.push(msg);
const sendPopoverAction = (action, payload, close) => popoverActionCalls.push({{ action, payload, close }});
const openFloatingPopover = (anchor, kind, w, h, payload, opts) => openedPopovers.push({{ anchor, kind, w, h, payload, opts }});

const btnSiteInfo = el("button");
const sitesListEl = el("div");
const summaryEl = el("div");
const filterBarEl = el("div");
for (const fk of ["all", "camera", "microphone", "notifications", "geolocation", "clipboard_read", "autoplay"]) {{
  const b = el("button", "v3-chip-btn", fk);
  b.dataset.permFilter = fk;
  filterBarEl.appendChild(b);
}}
const byIdMap = {{
  "btn-site-info": btnSiteInfo,
  "sh-perms-sites-list": sitesListEl,
  "sh-perms-summary": summaryEl,
  "sh-perms-filter-bar": filterBarEl
}};
const byId = (id) => byIdMap[id] || null;
const setBoundedMapEntry = () => {{}};
const passwordPromptByTab = new Map();
const syncOmnibarRightIndicators = () => {{}};

{on_prompt_slice}

// A. __sgOnPermissionPrompt anchors under #btn-site-info with autoDismiss: false
window.__sgOnPermissionPrompt({{
  tab_id: 7,
  prompt_id: 99,
  origin: "https://meet.example.com",
  kinds: ["camera", "microphone"]
}});
if (openedPopovers.length !== 1 || openedPopovers[0].kind !== "permission_prompt" || openedPopovers[0].anchor !== btnSiteInfo || openedPopovers[0].opts.autoDismiss !== false) {{
  throw new Error("Expected permission_prompt anchored under #btn-site-info: " + JSON.stringify(openedPopovers));
}}

// B. Render permission_prompt popover & test all 3 buttons + X close + Escape cancel
const runPromptCase = async (actionFn) => {{
  nativeIpcCalls.length = 0;
  const header = el("div", "sg-pop-header");
  const body = el("div", "sg-pop-body");
  const kind = "permission_prompt";
  const p = {{ prompt_id: 101, origin: "https://meet.example.com", kinds: ["camera", "microphone"] }};
  if (false) {{
  }} {perm_popover_branch}
  const txt = body.allText();
  if (!txt.includes("https://meet.example.com souhaite utiliser : Caméra, Micro")) {{
    throw new Error("Unexpected prompt message: " + txt);
  }}
  await actionFn({{ header, body }});
  return nativeIpcCalls.slice();
}};

(async () => {{
  // 1. Autoriser -> allow, remember: true
  const allowCalls = await runPromptCase(async ({{ body }}) => {{
    const btn = body.findAll((n) => n.dataset.permAction === "allow")[0];
    await btn.dispatch("click");
    await btn.dispatch("click"); // idempotent second click must not double-emit
  }});
  const allowDecision = allowCalls.filter((c) => c.cmd === "permission_prompt_decision");
  if (allowDecision.length !== 1 || allowDecision[0].decision !== "allow" || allowDecision[0].remember !== true || allowDecision[0].prompt_id !== 101) {{
    throw new Error("Expected single allow/remember:true IPC call, got: " + JSON.stringify(allowCalls));
  }}

  // 2. Autoriser cette fois -> allow, remember: false
  const onceCalls = await runPromptCase(async ({{ body }}) => {{
    const btn = body.findAll((n) => n.dataset.permAction === "allow_once")[0];
    await btn.dispatch("click");
  }});
  const onceDecision = onceCalls.filter((c) => c.cmd === "permission_prompt_decision");
  if (onceDecision.length !== 1 || onceDecision[0].decision !== "allow" || onceDecision[0].remember !== false) {{
    throw new Error("Expected allow/remember:false IPC call, got: " + JSON.stringify(onceCalls));
  }}

  // 3. Bloquer -> deny, remember: true
  const denyCalls = await runPromptCase(async ({{ body }}) => {{
    const btn = body.findAll((n) => n.dataset.permAction === "deny")[0];
    await btn.dispatch("click");
  }});
  const denyDecision = denyCalls.filter((c) => c.cmd === "permission_prompt_decision");
  if (denyDecision.length !== 1 || denyDecision[0].decision !== "deny" || denyDecision[0].remember !== true) {{
    throw new Error("Expected deny/remember:true IPC call, got: " + JSON.stringify(denyCalls));
  }}

  // 4. Close button X -> dismiss, remember: false
  const xCalls = await runPromptCase(async ({{ header }}) => {{
    const closeBtn = header.findAll((n) => n.tagName === "BUTTON")[0];
    await closeBtn.dispatch("click");
  }});
  const xDecision = xCalls.filter((c) => c.cmd === "permission_prompt_decision");
  if (xDecision.length !== 1 || xDecision[0].decision !== "dismiss" || xDecision[0].remember !== false) {{
    throw new Error("Expected dismiss/remember:false on X close, got: " + JSON.stringify(xCalls));
  }}

  // 5. Escape cancel hook -> dismiss, remember: false
  const escCalls = await runPromptCase(async () => {{
    if (typeof window.__sgCancelActivePermissionPrompt !== "function") {{
      throw new Error("Expected __sgCancelActivePermissionPrompt hook");
    }}
    window.__sgCancelActivePermissionPrompt();
  }});
  const escDecision = escCalls.filter((c) => c.cmd === "permission_prompt_decision");
  if (escDecision.length !== 1 || escDecision[0].decision !== "dismiss" || escDecision[0].remember !== false) {{
    throw new Error("Expected dismiss/remember:false on Escape, got: " + JSON.stringify(escCalls));
  }}

  // C. Settings Permissions manager: load /api/permissions/all, filter by type, modify decision, reset site
  IS_POPOVER_MODE = false;
  const fetched = [];
  const posted = [];
  const apiFetch = async (url) => {{
    fetched.push(url);
    return {{
      json: async () => ({{
        ok: true,
        sites: [
          {{ origin: "https://meet.example.com", grants: {{ camera: {{ decision: "allow" }}, microphone: {{ decision: "deny" }} }} }},
          {{ origin: "https://news.example.org", grants: {{ notifications: {{ decision: "ask" }} }} }}
        ],
        default_policies: {{ camera: "ask", autoplay: "deny" }}
      }})
    }};
  }};
  const apiPost = async (url, payload) => {{
    posted.push({{ url, payload }});
    return {{ json: async () => ({{ ok: true }}) }};
  }};

  {settings_perms_slice}

  await loadSitePermissionsSettings();
  if (!fetched.includes("/api/permissions/all")) {{
    throw new Error("Expected GET /api/permissions/all, got: " + JSON.stringify(fetched));
  }}
  if (sitesListEl.childNodes.length !== 3) {{
    throw new Error("Expected 3 permission rows for filter 'all', got " + sitesListEl.childNodes.length);
  }}

  activeSitePermFilter = "camera";
  renderSitePermissionsSettings();
  if (sitesListEl.childNodes.length !== 1 || sitesListEl.childNodes[0].dataset.permissionKind !== "camera") {{
    throw new Error("Expected 1 camera row after filtering");
  }}

  const blockBtn = sitesListEl.childNodes[0].findAll((n) => n.dataset.decision === "deny")[0];
  await blockBtn.dispatch("click");
  if (!posted.some((p) => p.url === "/api/permissions/set" && p.payload.origin === "https://meet.example.com" && p.payload.kind === "camera" && p.payload.decision === "deny")) {{
    throw new Error("Expected POST /api/permissions/set when modifying decision in settings: " + JSON.stringify(posted));
  }}
}})().catch((err) => {{
  console.error(err);
  process.exit(1);
}});
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run FEAT-13 behavioral test");
    assert!(
        output.status.success(),
        "Node behavioral test for FEAT-13 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_floating_popover_notify_painted_and_no_opacity_zero_flash() {
    let js = app_js();
    let css = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/ui/styles.css"),
    )
    .expect("read styles.css")
    .replace("\r\n", "\n");

    let notify_fn = slice_between(
        &js,
        "function notifyPopoverPainted(revealSeq, renderSeq) {",
        "async function renderPopoverContent(root, kind, payload) {",
    );
    assert!(
        js.contains("root.replaceChildren(card);\n        notifyPopoverPainted(p.__reveal_seq, mySeq);")
            && js.contains("upgradeAllNativeSelects(root);\n      notifyPopoverPainted(p.__reveal_seq, mySeq);"),
        "app.js must call notifyPopoverPainted after committing DOM for both update_prompt and standard popovers"
    );

    let reveal_anim = slice_between(&css, "@keyframes sgPopRevealNative {", ".sg-pop-shell {");
    assert!(
        reveal_anim.contains("opacity: 1;")
            && !reveal_anim.contains("opacity: 0")
            && css.contains("body.popover-mode .sg-pop-shell {\n  animation: sgPopRevealNative"),
        "native popover mode must animate with opacity: 1 so the popup never appears as an empty dark box before content fades in"
    );

    let probe = format!(
        r#"
const IS_POPOVER_MODE = true;
const hasNativeIpc = () => true;
let popoverRenderSeq = 1;
const sent = [];
const sendNativeIpc = (msg) => sent.push(msg);
const rafQueue = [];
global.requestAnimationFrame = (cb) => rafQueue.push(cb);

{notify_fn}

// 1. Fresh render sends popover_painted only after 2 rAF ticks
notifyPopoverPainted(42, 1);
if (sent.length !== 0) throw new Error("Must wait for 2 rAF frames before notifying");
rafQueue.shift()();
if (sent.length !== 0) throw new Error("Must wait for second rAF frame before notifying");
rafQueue.shift()();
if (sent.length !== 1 || sent[0].cmd !== "popover_painted" || sent[0].seq !== 42) {{
  throw new Error("Expected popover_painted seq=42, got " + JSON.stringify(sent));
}}

// 2. Stale render aborted if popoverRenderSeq advances before second rAF
notifyPopoverPainted(43, 1);
popoverRenderSeq = 2;
while (rafQueue.length) rafQueue.shift()();
if (sent.length !== 1) {{
  throw new Error("Stale render must not emit popover_painted, got " + JSON.stringify(sent));
}}
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run popover painted handshake test");
    assert!(
        output.status.success(),
        "Node behavioral test for notifyPopoverPainted failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_external_protocol_prompt_ui_and_ipc_decision() {
    let js = app_js();

    assert!(
        js.contains("if (msg.external_protocol_prompt)")
            && js.contains("window.__sgOnExternalProtocolPrompt = (prompt) =>")
            && js.contains("else if (kind === \"external_protocol_prompt\")")
            && js.contains("case \"external_protocol_decision\":")
            && js.contains("currentPopoverKind === \"external_protocol_prompt\""),
        "app.js must wire external_protocol_prompt IPC, popover rendering, Escape cancel, and external_protocol_decision"
    );

    let ext_branch = slice_between(
        &js,
        "else if (kind === \"external_protocol_prompt\") {",
        "// --- POPOVER: VAULT CLICK-TO-AUTOFILL ---",
    );

    let probe = format!(
        r#"
const IS_POPOVER_MODE = true;
const hasNativeIpc = () => true;
const L = (en) => en;
const sent = [];
const sendNativeIpc = (msg) => sent.push(msg);
const sendPopoverAction = () => {{}};
global.window = {{}};
global.document = {{ addEventListener() {{}}, removeEventListener() {{}} }};

function makeNode(tag, cls = "", txt = "") {{
  const listeners = {{}};
  const node = {{
    tag,
    className: cls,
    textContent: txt,
    style: {{ cssText: "" }},
    dataset: {{}},
    children: [],
    checked: false,
    isConnected: true,
    appendChild(c) {{ this.children.push(c); return c; }},
    addEventListener(ev, fn) {{ (listeners[ev] ||= []).push(fn); }},
    dispatch(ev) {{ for (const fn of listeners[ev] || []) fn({{ preventDefault() {{}}, stopImmediatePropagation() {{}} }}); }},
    findAll(pred, out = []) {{
      if (pred(this)) out.push(this);
      for (const c of this.children) c.findAll(pred, out);
      return out;
    }}
  }};
  return node;
}}
const el = (tag, cls, txt) => makeNode(tag, cls, txt);

function renderCase(p) {{
  const header = makeNode("div");
  const body = makeNode("div");
  const kind = "external_protocol_prompt";
  if (false) {{}}
  {ext_branch}
  return {{ header, body }};
}}

// 1. Open with Always Allow checked
const r1 = renderCase({{ prompt_id: 7, origin: "https://www.roblox.com", scheme: "roblox-player", app_name: "Roblox" }});
const cb1 = r1.body.findAll((n) => n.tag === "input" && n.type === "checkbox")[0];
if (!cb1) throw new Error("Expected Always allow checkbox when origin is present");
cb1.checked = true;
cb1.dispatch("change");
const openBtn = r1.body.findAll((n) => n.dataset.extProtoAction === "allow")[0];
openBtn.dispatch("click");
if (!sent.some((m) => m.cmd === "external_protocol_decision" && m.prompt_id === 7 && m.allow === true && m.remember === true)) {{
  throw new Error("Expected allow=true remember=true IPC, got " + JSON.stringify(sent));
}}

// 2. Cancel via Escape callback
sent.length = 0;
renderCase({{ prompt_id: 8, origin: "https://antigravity.dev", scheme: "antigravity", app_name: "Antigravity" }});
window.__sgCancelActiveExternalProtocolPrompt();
if (!sent.some((m) => m.cmd === "external_protocol_decision" && m.prompt_id === 8 && m.allow === false && m.remember === false)) {{
  throw new Error("Expected allow=false remember=false IPC on cancel, got " + JSON.stringify(sent));
}}
"#
    );

    let output = run_node_script(&probe)
        .expect("node must be available to run external_protocol_prompt test");
    assert!(
        output.status.success(),
        "Node behavioral test for external_protocol_prompt failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}





// ============================================================================
// CONSOLIDATED ZONE 11 UI/JS REGRESSIONS (FORMERLY zone11_regressions.rs)
// ============================================================================

#[test]
fn test_z11_01_zoom_control_popover_renders_without_setheader_and_patches_cleanly() {
    let js = app_js();
    let zoom_branch = slice_between(
        &js,
        "else if (kind === \"zoom_control\") {",
        "// --- POPOVER: SITE PERMISSION PROMPT",
    );
    assert!(
        !zoom_branch.contains("setHeader("),
        "zoom_control must not call undefined setHeader()"
    );
    assert!(
        zoom_branch.contains("header.appendChild(titleWrap)")
            && zoom_branch.contains("header.appendChild(closeBtn)"),
        "zoom_control must populate popover header via header.appendChild"
    );

    let patch_fn = slice_between(
        &js,
        "function patchMainMenuZoomDom(zoomPct) {",
        "window.__sgPatchMainMenuZoom =",
    );

    let probe = format!(
        r#"
const byIdMap = new Map();
function makeEl(tag, cls, text) {{
  const node = {{
    tagName: String(tag || "div").toUpperCase(),
    className: cls || "",
    textContent: text !== undefined ? String(text) : "",
    style: {{}},
    dataset: {{}},
    childNodes: [],
    _id: "",
    get id() {{ return this._id; }},
    set id(v) {{ this._id = String(v); byIdMap.set(this._id, this); }},
    classList: {{
      _set: new Set(String(cls || "").split(/\s+/).filter(Boolean)),
      add(c) {{ this._set.add(c); }},
      remove(c) {{ this._set.delete(c); }},
      contains(c) {{ return this._set.has(c); }},
    }},
    appendChild(ch) {{ this.childNodes.push(ch); return ch; }},
    addEventListener() {{}},
  }};
  return node;
}}
const el = (tag, cls, text) => makeEl(tag, cls, text);
const byId = (id) => byIdMap.get(id) || null;
const document = {{
  querySelector: (sel) => sel === ".sg-bm-zoom-val" ? byId("sg-zoom-pop-val") : null,
}};
const window = {{}};
const L = (en) => en;
const hasNativeIpc = () => false;
const getActiveTab = () => ({{ id: 1, zoomPct: 125 }});
const sendPopoverAction = () => {{}};
let currentZoomPct = 100;
let currentPopoverKind = "zoom_control";
let currentPopoverPayload = {{ zoom_pct: 125, zoomPct: 125, host: "example.com" }};
const p = currentPopoverPayload;
const shell = makeEl("div", "sg-pop-shell");
const header = makeEl("div", "sg-pop-header");
const body = makeEl("div", "sg-pop-body");
const closeBtn = makeEl("button", "sg-dl-act", "✕");
const kind = "zoom_control";

if (false) {{}}
{zoom_branch}

{patch_fn}

if (header.childNodes.length !== 2) {{
  throw new Error("Expected titleWrap + closeBtn in zoom_control header");
}}
if (byId("sg-zoom-pop-val").textContent !== "125%") {{
  throw new Error("Unexpected initial zoom val: " + byId("sg-zoom-pop-val").textContent);
}}
if (byId("sg-zoom-pop-sub").textContent !== "125% · example.com") {{
  throw new Error("Unexpected initial zoom sub: " + byId("sg-zoom-pop-sub").textContent);
}}
const ok = patchMainMenuZoomDom(150);
if (!ok) throw new Error("patchMainMenuZoomDom should return true");
if (byId("sg-zoom-pop-val").textContent !== "150%") {{
  throw new Error("patchMainMenuZoomDom overwrote zoom_control label: " + byId("sg-zoom-pop-val").textContent);
}}
if (byId("sg-zoom-pop-sub").textContent !== "150% · example.com") {{
  throw new Error("patchMainMenuZoomDom failed to update subtitle: " + byId("sg-zoom-pop-sub").textContent);
}}
"#
    );

    let output = run_node_script(&probe).expect("node must be available");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-Z11-01 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_z11_02_has_open_ui_dismissible_on_escape_uses_real_dom_ids() {
    let js = app_js();
    let fn_slice = slice_between(
        &js,
        "function hasOpenUiDismissibleOnEscape() {",
        "function dispatchKeybindCommand(",
    );
    for stale_id in [
        "\"find-bar\"",
        "\"omnibar-dropdown\"",
        "\"v3-popover\"",
        "\"internal-page-modal\"",
    ] {
        assert!(
            !fn_slice.contains(stale_id),
            "hasOpenUiDismissibleOnEscape must not check nonexistent ID {stale_id}"
        );
    }
    for real_id in [
        "\"tab-context-menu\"",
        "\"group-editor-bar\"",
        "\"find-in-page-bar\"",
        "\"command-palette-modal\"",
        "\"tab-search-modal\"",
        "\"omnibox-dropdown\"",
        "\"ntp-omnibox-dropdown\"",
        "\"v3-popover-panel\"",
        "\"v3-internal-frame-modal\"",
        "\"clear-data-modal\"",
    ] {
        assert!(
            fn_slice.contains(real_id),
            "hasOpenUiDismissibleOnEscape must check real DOM ID {real_id}"
        );
    }
}

#[test]
fn test_z11_03_webgl2_frame_and_resume_enforce_160px_bar_only_guard() {
    let js = app_js();
    let webgl_slice = slice_between(
        &js,
        "bhResumeFn = function() {",
        "function initCanvas2DFallback(canvas) {",
    );
    assert!(
        !webgl_slice.contains("120"),
        "WebGL2 bhResumeFn and frame() must never reduce height guard below 160px (Ctrl+F makes bar-only 122px)"
    );
    assert_eq!(
        webgl_slice.matches("bar-only").count(),
        2,
        "both bhResumeFn and frame() must guard on document.body.classList.contains(\"bar-only\")"
    );
    assert!(
        webgl_slice.contains("window.innerHeight >= 160")
            && webgl_slice.contains("window.innerHeight < 160"),
        "both bhResumeFn and frame() must enforce 160px height guard"
    );
}

#[test]
fn test_z11_04_close_all_v3_popups_cancels_inline_prompts_and_flushes_cleanups() {
    let js = app_js();
    let close_fn = slice_between(&js, "function closeAllV3Popups(silent) {", "const SVG_NS =");
    assert!(
        close_fn.contains("__sgFlushPopoverCleanups")
            && close_fn.contains("__sgCancelActivePermissionPrompt")
            && close_fn.contains("__sgCancelActiveExternalProtocolPrompt"),
        "closeAllV3Popups must flush popover cleanups and cancel active inline permission/external-protocol prompts"
    );

    let probe = format!(
        r#"
let paletteDebounceTimer = 0;
let paletteAbort = null;
let omniIdx = 0;
let cancelledPerm = 0;
let flushed = 0;
const syncCalls = [];
const openSet = new Set(["v3-popover-panel"]);
const popPanel = {{
  dataset: {{ kind: "permission_prompt" }},
  classList: {{
    contains: (c) => c === "open" && openSet.has("v3-popover-panel"),
    remove: (c) => {{ if (c === "open") openSet.delete("v3-popover-panel"); }}
  }}
}};
const byId = (id) => (id === "v3-popover-panel" ? popPanel : null);
const syncOverlayState = (s) => syncCalls.push(s);
const window = {{
  __sgFlushPopoverCleanups: () => {{ flushed++; }},
  __sgCancelActivePermissionPrompt: () => {{ cancelledPerm++; }},
}};

{close_fn}

const closed = closeAllV3Popups(false);
if (!closed) throw new Error("Expected closeAllV3Popups to return true");
if (flushed !== 1) throw new Error("Expected __sgFlushPopoverCleanups called once, got " + flushed);
if (cancelledPerm !== 1) throw new Error("Expected __sgCancelActivePermissionPrompt called once, got " + cancelledPerm);
if (window.__sgCancelActivePermissionPrompt !== null) throw new Error("Cancel hook must be cleared");
"#
    );

    let output = run_node_script(&probe).expect("node must be available");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-Z11-04 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_z11_05_vault_panel_prevents_totp_interval_leak_and_stale_reveal() {
    let js = app_js();
    let vault_load = slice_between(&js, "let vaultPanelLoadSeq = 0;", "function tickVaultTotpCountdowns()");
    assert!(
        vault_load.contains("const mySeq = ++vaultPanelLoadSeq;")
            && vault_load.contains("if (mySeq !== vaultPanelLoadSeq) return;")
            && vault_load.contains("if (mySeq !== vaultPanelLoadSeq || lastKnownVaultLocked) return;")
            && vault_load.contains("stopVaultTotpTicker();\n        vaultTotpTimer = setInterval("),
        "loadVaultPanel must guard awaits with vaultPanelLoadSeq and clear previous TOTP interval before creating a new one"
    );
    let lock_fn = slice_between(&js, "async function lockVaultUI(", "function generateStrongPassword()");
    assert!(
        lock_fn.contains("vaultPanelLoadSeq++;"),
        "lockVaultUI must invalidate any in-flight loadVaultPanel()"
    );
    let reveal_block = slice_between(
        &js,
        "const r = await apiPost(\"/api/vault/secret\", { id: it.id });",
        "vaultRevealTimers.set(it.id, tid);",
    );
    assert!(
        reveal_block.contains("if (lastKnownVaultLocked || !pwEl.isConnected) return;"),
        "vault password reveal must abort if vault locked or DOM node detached while awaiting secret"
    );
}

#[test]
fn test_z11_06_open_url_in_tab_guards_against_out_of_order_nav_checks() {
    let js = app_js();
    let nav_fn = slice_between(&js, "async function openUrlInTab(", "async function openUrlInActiveTab(");

    let probe = format!(
        r#"
let bootInitialized = true;
let userMutatedTabsBeforeBoot = false;
let privateMode = false;
let activeTabId = 1;
let tabs = [{{ id: 1, url: "https://start.example", title: "Start", mediaTimeSec: 0, scrollY: 0, faviconUrl: "", unloaded: false }}];
const resolvers = {{}};
const syncCalls = [];
const getActiveTab = () => tabs[0];
const checkNavigationAllowed = (rawUrl) => new Promise((resolve) => {{ resolvers[rawUrl] = resolve; }});
const showBlockedNavigationState = () => {{}};
const normalizeUrlNoTime = (u) => u;
const releaseLocalImageForTab = () => {{}};
const syncViewportToActiveTab = (mode) => syncCalls.push({{ mode, url: tabs[0].url }});
const updateSingleTabPill = () => {{}};
const persistOpenTabsIfEnabled = () => {{}};

{nav_fn}

(async () => {{
  const pSlow = openUrlInTab(1, "https://slow-old.example", "Old");
  const pFast = openUrlInTab(1, "https://fast-new.example", "New");
  // Resolve newer navigation FIRST, then stale older navigation SECOND
  resolvers["https://fast-new.example"]({{ allowed: true, url: "https://fast-new.example" }});
  await pFast;
  resolvers["https://slow-old.example"]({{ allowed: true, url: "https://slow-old.example" }});
  await pSlow;

  if (tabs[0].url !== "https://fast-new.example") {{
    throw new Error("Stale navigation clobbered newer URL: " + tabs[0].url);
  }}
  if (syncCalls.length !== 1 || syncCalls[0].url !== "https://fast-new.example") {{
    throw new Error("Unexpected sync calls: " + JSON.stringify(syncCalls));
  }}
}})().catch((err) => {{ console.error(err); process.exit(1); }});
"#
    );

    let output = run_node_script(&probe).expect("node must be available");
    assert!(
        output.status.success(),
        "Node behavioral test for BUG-Z11-06 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_z11_07_shields_toggle_failure_cookies_concurrent_delete_and_permissions_rollback() {
    let js = app_js();

    // 1. Shields filter list toggle must NOT flip ON/OFF on failure
    let shields_fn = slice_between(
        &js,
        "function renderShieldsFilterLists(lists) {",
        "async function loadShieldsFilterListsAndCustomRules()",
    );
    assert!(
        shields_fn.contains("else if (res && res.ok !== false)"),
        "renderShieldsFilterLists must only flip toggle UI when API succeeds"
    );

    // 2. Concurrent single-cookie deletes on the same domain must not resurrect earlier deleted cookie
    let cookies_fn = slice_between(
        &js,
        "function renderPrivacyCookiesPanel(domains) {",
        "let privacyCookiesPendingReload = false;",
    );
    assert!(
        cookies_fn.contains("const liveList = Array.isArray(entry.cookies) ? entry.cookies : [];")
            && cookies_fn.contains("entry.cookies = liveList.filter("),
        "single-cookie delete must filter live entry.cookies instead of stale render snapshot"
    );

    // 3. Site permissions settings rollback on failure
    let perms_fn = slice_between(
        &js,
        "function renderSitePermissionsSettings() {",
        "async function loadSitePermissionsSettings()",
    );
    assert!(
        perms_fn.contains("const prevDec = activeDec;")
            && perms_fn.contains("activeDec = prevDec;\n              paintSeg();"),
        "renderSitePermissionsSettings must roll back activeDec on API failure"
    );
}

#[test]
fn test_z11_08_to_12_overlay_consistency_select_refresh_and_no_stale_url_input() {
    let js = app_js();

    // BUG-Z11-08: adblock loadSitePolicy refreshes upgraded custom select triggers
    let site_pol = slice_between(&js, "const loadSitePolicy = async () => {", "let advOpen = false;");
    assert!(
        site_pol.contains("window.__sgRefreshSelect(adRow.select)")
            && site_pol.contains("window.__sgRefreshSelect(fpRow.select)")
            && site_pol.contains("window.__sgRefreshSelect(ckRow.select)")
            && site_pol.contains("if (mySeq !== popoverRenderSeq) return;"),
        "adblock loadSitePolicy must guard on popoverRenderSeq and refresh all 3 custom select triggers"
    );

    // BUG-Z11-09: finishOnboarding & closeCrashReportModal compute set_overlay via anyOverlayActive()
    let finish_ob = slice_between(&js, "async function finishOnboarding() {", "let lastCrashReportText =");
    assert!(
        finish_ob.contains("sendNativeIpc({ cmd: \"set_overlay\", open: anyOverlayActive() });")
            && finish_ob.contains("try {"),
        "finishOnboarding must guard complete_onboarding fetch and compute set_overlay via anyOverlayActive()"
    );
    let close_crash = slice_between(&js, "function closeCrashReportModal() {", "window.__singularitySyncWeb =");
    assert!(
        close_crash.contains("sendNativeIpc({ cmd: \"set_overlay\", open: anyOverlayActive() });"),
        "closeCrashReportModal must compute set_overlay via anyOverlayActive()"
    );

    // BUG-Z11-12: no nonexistent #url-input anchor fallback in prompt handlers
    let perm_anchor = slice_between(
        &js,
        "window.__sgOnPermissionPrompt = (prompt) => {",
        "// 2. DOWNLOADS TOOLBAR RING",
    );
    assert!(
        !perm_anchor.contains("\"url-input\"") && perm_anchor.contains("byId(\"omnibar-input\")"),
        "prompt handlers must fall back to #omnibar-input rather than nonexistent #url-input"
    );
}

#[test]
fn test_wave2_unified_modals_and_qr_popover_preserve_behavior() {
    let js = app_js();
    let frame_fns = slice_between(
        &js,
        "    function openInternalPage(slug) {",
        "    function closeFindBar(silent) {",
    );
    let search_fn = slice_between(
        &js,
        "    function openSearchableModal(modalId, inputId) {",
        "    // --- 4. VERTICAL TABS & SPLIT VIEW ---",
    );

    let script = format!(
        r#"
const assert = require("assert");
const makeEl = () => {{
  const attrs = new Map();
  const classes = new Set();
  const obj = {{
    attrs,
    src: "",
    srcdoc: "",
    value: "stale",
    textContent: "",
    focused: false,
    classList: {{
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      contains: (c) => classes.has(c),
    }},
    setAttribute: (k, v) => attrs.set(k, String(v)),
    removeAttribute(k) {{
      attrs.delete(k);
      if (k === "src") obj.src = "";
      if (k === "srcdoc") obj.srcdoc = "";
    }},
    focus() {{ obj.focused = true; }},
  }};
  return obj;
}};
const els = {{
  "v3-internal-frame-modal": makeEl(),
  "v3-internal-iframe": makeEl(),
  "v3-internal-frame-title": makeEl(),
  "command-palette-modal": makeEl(),
  "command-palette-input": makeEl(),
  "tab-search-modal": makeEl(),
  "tab-search-input": makeEl(),
}};
const byId = (id) => els[id] || null;
let closedPopups = 0;
let overlaySyncs = 0;
function closeAllV3Popups() {{ closedPopups += 1; }}
function syncOverlayState() {{ overlaySyncs += 1; }}

{frame_fns}
{search_fn}

openInternalPage("browser://settings");
assert.strictEqual(els["v3-internal-frame-title"].textContent, "browser://settings");
assert.strictEqual(els["v3-internal-iframe"].attrs.get("sandbox"), "allow-scripts");
assert.strictEqual(els["v3-internal-iframe"].src, "/browser/settings");
assert.strictEqual(els["v3-internal-frame-modal"].classList.contains("open"), true);
assert.strictEqual(closedPopups, 1);
assert.strictEqual(overlaySyncs, 1);

assert.strictEqual(
  openInternalFrameModal("Reader Mode · Demo", {{ sandbox: "", srcdoc: "<article>ok</article>" }}),
  true
);
assert.strictEqual(els["v3-internal-iframe"].attrs.get("sandbox"), "");
assert.strictEqual(els["v3-internal-iframe"].srcdoc, "<article>ok</article>");

assert.strictEqual(closeInternalPage(), true);
assert.strictEqual(els["v3-internal-frame-modal"].classList.contains("open"), false);
assert.strictEqual(els["v3-internal-iframe"].attrs.get("sandbox"), "");
assert.strictEqual(els["v3-internal-iframe"].src, "about:blank");

assert.strictEqual(openSearchableModal("command-palette-modal", "command-palette-input"), true);
assert.strictEqual(els["command-palette-modal"].classList.contains("open"), true);
assert.strictEqual(els["command-palette-input"].value, "");
assert.strictEqual(els["command-palette-input"].focused, true);

assert.strictEqual(openSearchableModal("tab-search-modal", "tab-search-input"), true);
assert.strictEqual(els["tab-search-modal"].classList.contains("open"), true);
assert.strictEqual(els["tab-search-input"].value, "");
assert.strictEqual(els["tab-search-input"].focused, true);

assert.strictEqual(openSearchableModal("nonexistent", "tab-search-input"), false);
console.log("UNIFIED_MODALS_OK");
"#
    );

    let out = run_node_script(&script).expect("node execution for unified modals");
    assert!(
        out.status.success(),
        "node script failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("UNIFIED_MODALS_OK"),
        "unified modal verification failed: {stdout}"
    );
    assert!(
        js.contains("openInternalFrameModal(\"Reader Mode · \" + title, { sandbox: \"\", srcdoc: r.html })"),
        "Reader Mode must route through unified openInternalFrameModal with strict sandbox=\"\""
    );
    assert!(
        js.contains("openSearchableModal(\"command-palette-modal\", \"command-palette-input\")")
            && js.contains("openSearchableModal(\"tab-search-modal\", \"tab-search-input\")"),
        "Command palette and tab search must share openSearchableModal"
    );
}

#[test]
fn test_enhanced_power_saver_frontend_behavior() {
    let js = app_js();
    let css = read_ui_asset("assets/ui/styles.css");
    let html = read_ui_asset("assets/ui/body.html");

    // 1. UI & CSS invariants for Power Saver mode
    assert!(
        html.contains("id=\"sel-perf-power-policy\"")
            && html.contains("id=\"v3-power-saver-summary\""),
        "body.html must expose #sel-perf-power-policy and #v3-power-saver-summary"
    );
    assert!(
        css.contains("body.power-saver-active")
            && css.contains("backdrop-filter: none !important")
            && css.contains("animation-duration: 0.01ms !important"),
        "styles.css must disable GPU backdrop blur and continuous animations under body.power-saver-active"
    );

    // 2. Behavioral Node test for power-saver tab sweep + audible protection + static shader pause
    let sweep_fn = slice_between(
        &js,
        "function maxActiveBackgroundTabsForMode()",
        "function unloadInactiveTabsNow()",
    );
    let shader_pause_fn = slice_between(
        &js,
        "function isShaderStaticEcoPaused()",
        "function scheduleNextFrame()",
    );

    let script = format!(
        r#"
"use strict";
const assert = require("assert");

let tabUnloadMode = "medium";
let tabUnloadEffectiveSeconds = 900; // 15 min normal
let powerSaverMode = false;
let activeTabId = 1;
let visualRegistryState = {{
  "performance.tabs.freeze_exceptions_pinned": true,
  "performance.tabs.freeze_exceptions_audible": true,
  "performance.energy.throttle_shaders_on_battery": true,
}};
const unloadedIpc = [];
const frozenIpc = [];
let renderCalls = 0;
function isInternalUiUrl(u) {{ return !u || u.startsWith("singularity://"); }}
function sendNativeIpc(msg) {{
  if (msg.cmd === "unload_tab") unloadedIpc.push(msg.tab_id);
  if (msg.cmd === "freeze_tab") frozenIpc.push(msg.tab_id);
}}
function renderTabs() {{ renderCalls++; }}

{sweep_fn}
{shader_pause_fn}

// Normal mode: medium allows 6 background tabs, shader NOT static-paused
assert.strictEqual(maxActiveBackgroundTabsForMode(), 6);
assert.strictEqual(isShaderStaticEcoPaused(), false);

// Power Saver mode: caps active background tabs to 2 and static-pauses WebGL2 shader
powerSaverMode = true;
assert.strictEqual(maxActiveBackgroundTabsForMode(), 2);
assert.strictEqual(isShaderStaticEcoPaused(), true);

// Respects user disabling shader throttling
visualRegistryState["performance.energy.throttle_shaders_on_battery"] = false;
assert.strictEqual(isShaderStaticEcoPaused(), false);
visualRegistryState["performance.energy.throttle_shaders_on_battery"] = true;

// Progressive Brave-style sweep in Power Saver mode:
// Sweep 1: 3m idle tab (> 2m eco threshold) and oldest excess active tab (> max-2 eco cap)
// progressively FREEZE first (Stage 2, zero reload!), while pinned & audible stay untouched.
const now = Date.now();
var tabs = [
  {{ id: 1, url: "https://active.example", lastActiveAt: now, unloaded: false, frozen: false }},
  {{ id: 2, url: "https://pinned.example", lastActiveAt: now - 600000, pinned: true, unloaded: false, frozen: false }},
  {{ id: 3, url: "https://music.example", lastActiveAt: now - 600000, audible: true, unloaded: false, frozen: false }},
  {{ id: 4, url: "https://old-idle.example", lastActiveAt: now - 180000, unloaded: false, frozen: false }},
  {{ id: 5, url: "https://recent-a.example", lastActiveAt: now - 50000, unloaded: false, frozen: false }},
  {{ id: 6, url: "https://recent-b.example", lastActiveAt: now - 15000, unloaded: false, frozen: false }},
  {{ id: 7, url: "https://recent-c.example", lastActiveAt: now - 10000, unloaded: false, frozen: false }},
];
sweepInactiveTabsForRam();

assert.strictEqual(tabs.find(t => t.id === 1).unloaded, false, "active tab must stay live");
assert.strictEqual(tabs.find(t => t.id === 2).unloaded, false, "pinned tab must be protected");
assert.strictEqual(tabs.find(t => t.id === 2).frozen, false, "pinned tab must not freeze");
assert.strictEqual(tabs.find(t => t.id === 3).unloaded, false, "audible tab must be protected");
assert.strictEqual(tabs.find(t => t.id === 3).frozen, false, "audible tab must not freeze");
assert.strictEqual(tabs.find(t => t.id === 4).frozen, true, "3m idle tab must progressively freeze first (Stage 2 zero-reload)");
assert.strictEqual(tabs.find(t => t.id === 4).unloaded, false, "3m idle tab must not jump straight to Stage 3 before freezing");
assert.strictEqual(tabs.find(t => t.id === 5).frozen, true, "oldest excess background tab must freeze under max-2 eco cap");
assert.strictEqual(tabs.find(t => t.id === 5).unloaded, false, "excess background tab freezes instead of immediate unload");
assert.strictEqual(tabs.find(t => t.id === 6).unloaded, false, "2nd newest recent tab stays live");
assert.strictEqual(tabs.find(t => t.id === 6).frozen, false, "15s recent tab stays Stage 1 active");
assert.strictEqual(tabs.find(t => t.id === 7).unloaded, false, "newest recent tab stays live");
assert.ok(frozenIpc.includes(4) && frozenIpc.includes(5));
assert.ok(renderCalls >= 1);

// Sweep 2: once frozen tab 4 ages past the 2m eco threshold, it smoothly advances Stage 2 -> Stage 3 (0 RAM, disk snapshot saved)
tabs.find(t => t.id === 4).frozenAt = now - 130000;
sweepInactiveTabsForRam();
assert.strictEqual(tabs.find(t => t.id === 4).unloaded, true, "already-frozen tab past eco grace must transition to Stage 3 unload");
assert.strictEqual(tabs.find(t => t.id === 5).unloaded, false, "freshly frozen tab 5 must stay zero-reload frozen");
assert.ok(unloadedIpc.includes(4));
console.log("POWER_SAVER_FRONTEND_OK");
"#
    );

    let out = run_node_script(&script).expect("node execution for enhanced power saver");
    assert!(
        out.status.success(),
        "node script failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("POWER_SAVER_FRONTEND_OK"),
        "power saver frontend behavioral verification failed"
    );
}

#[test]
fn test_power_saver_phase3_scope_and_boot_isolation() {
    let js = app_js();

    // 1. initSingularityPhase3Controller must NEVER call out-of-scope `mk(` or `apiJson(`
    //    (those only exist inside initSingularityV3Shell; Phase 3 defines `el(` and top-level `apiPostJson(`).
    let phase3_start = js
        .find("(function initSingularityPhase3Controller()")
        .expect("initSingularityPhase3Controller must exist");
    let phase3 = &js[phase3_start..];
    assert!(
        !phase3.contains("mk(\"") && !phase3.contains("mk('"),
        "initSingularityPhase3Controller must use el(), not out-of-scope mk()"
    );
    assert!(
        !phase3.contains("apiJson("),
        "initSingularityPhase3Controller must use apiPostJson()/apiJsonGet(), not out-of-scope apiJson()"
    );

    // 2. refreshHeaderState must isolate __sgSyncExtendedState(st) in try/catch so boot settings/tab restore cannot abort
    let refresh_fn = slice_between(
        &js,
        "async function refreshHeaderState(forceFull)",
        "if (!bootInitialized) {",
    );
    assert!(
        refresh_fn.contains("try {\n          window.__sgSyncExtendedState(st);\n        } catch"),
        "refreshHeaderState must isolate window.__sgSyncExtendedState(st) in try/catch before !bootInitialized"
    );

    // 3. Execute the real Power Saver Phase 3 functions in a strict Node sandbox WITHOUT `mk` or `apiJson`
    let ps_block = slice_between(
        phase3,
        "function formatPowerSourceLabel()",
        "window.__sgTogglePowerSaver = togglePowerSaverMode;",
    );
    let script = format!(
        r#"
"use strict";
const assert = require("assert");

// Intentionally DO NOT define `mk` or `apiJson` — must mirror initSingularityPhase3Controller scope!
const elements = new Map();
function makeNode(tag) {{
  return {{
    tagName: String(tag || "div").toUpperCase(),
    className: "",
    textContent: "",
    title: "",
    value: "",
    children: [],
    attrs: {{}},
    classList: {{
      _s: new Set(),
      toggle(c, force) {{
        if (force === undefined) {{ if (this._s.has(c)) this._s.delete(c); else this._s.add(c); }}
        else if (force) this._s.add(c); else this._s.delete(c);
      }},
      contains(c) {{ return this._s.has(c); }}
    }},
    setAttribute(k, v) {{ this.attrs[k] = String(v); }},
    appendChild(child) {{ this.children.push(child); return child; }}
  }};
}}
const document = {{
  body: makeNode("body"),
  createElement: (tag) => makeNode(tag),
  getElementById: (id) => elements.get(id) || null
}};
const window = {{}};
const byId = (id) => document.getElementById(id);
const el = (tag, cls, text) => {{
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}};
const L = (en, fr) => en;
let powerSaverMode = false;
let powerSaverPolicy = "below_20";
let livePowerTelemetry = {{ on_ac_power: false, battery_percent: 42, is_charging: false, os_battery_saver: false }};
let bhPowerSaverChangeFn = () => {{ bhChanged++; }};
let bhChanged = 0;
let sweeps = 0;
const ipcCalls = [];
const postCalls = [];
const toasts = [];
function sendNativeIpc(p) {{ ipcCalls.push(p); }}
function showToast(m) {{ toasts.push(m); }}
function sweepInactiveTabsForRam() {{ sweeps++; }}
async function apiPost(u, body) {{ postCalls.push({{ u, body }}); return {{ ok: true }}; }}
async function apiPostJson(u, body) {{
  postCalls.push({{ u, body }});
  return {{ ok: true, policy: body.policy, telemetry: livePowerTelemetry, decision: {{ energy_saver_engaged: body.policy === "always" }} }};
}}

elements.set("btn-v3-power-saver", makeNode("button"));
elements.set("btn-perf-power-saver", makeNode("button"));
elements.set("sel-perf-power-policy", makeNode("select"));
elements.set("v3-power-saver-summary", makeNode("div"));

{ps_block}
window.__sgTogglePowerSaver = togglePowerSaverMode;

(async () => {{
  syncPowerSaverUI();
  assert.strictEqual(document.body.classList.contains("power-saver-active"), false);
  assert.strictEqual(elements.get("v3-power-saver-summary").children.length, 2);
  assert.ok(elements.get("btn-v3-power-saver").title.includes("42%"));

  await togglePowerSaverMode();
  assert.strictEqual(powerSaverMode, true);
  assert.strictEqual(document.body.classList.contains("power-saver-active"), true);
  assert.strictEqual(elements.get("btn-perf-power-saver").textContent, "ON");
  assert.strictEqual(sweeps, 1);
  assert.ok(bhChanged >= 2);
  assert.ok(ipcCalls.some(c => c.cmd === "set_power_saver" && c.enabled === true));

  await applyPowerSaverPolicy("below_30");
  assert.strictEqual(powerSaverPolicy, "below_30");
  assert.ok(postCalls.some(p => p.u === "/api/performance/power_policy" && p.body.policy === "below_30"));
  console.log("PHASE3_POWER_SAVER_SCOPE_OK");
}})().catch((e) => {{ console.error(e); process.exit(1); }});
"#
    );

    let out = run_node_script(&script).expect("node execution for phase3 power saver scope");
    assert!(
        out.status.success(),
        "node script failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("PHASE3_POWER_SAVER_SCOPE_OK"),
        "Phase 3 power saver scope check failed"
    );
}

#[test]
fn test_popover_flex_overflow_sweep_and_extensions_svg_controls() {
    let js = app_js();
    let css = read_ui_asset("assets/ui/styles.css");

    // 1. Shared popover primitives in styles.css prevent horizontal flex overflow
    let pop_body = slice_between(&css, ".sg-pop-body {", ".sg-pop-footer {");
    assert!(
        pop_body.contains("overflow-x: hidden;"),
        ".sg-pop-body must set overflow-x: hidden"
    );
    let pop_item = slice_between(&css, ".sg-pop-item {", ".sg-pop-item:hover");
    assert!(
        pop_item.contains("min-width: 0;") && pop_item.contains("overflow: hidden;"),
        ".sg-pop-item must set min-width: 0 and overflow: hidden"
    );
    let pop_card = slice_between(&css, ".sg-pop-card {", ".sg-pop-seg {");
    assert!(
        pop_card.contains("min-width: 0;") && pop_card.contains("overflow: hidden;"),
        ".sg-pop-card must set min-width: 0 and overflow: hidden"
    );
    let pop_seg = slice_between(&css, ".sg-pop-seg {", ".sg-pop-seg button {");
    assert!(
        pop_seg.contains("flex-shrink: 0;"),
        ".sg-pop-seg must set flex-shrink: 0"
    );
    let pop_seg_btn = slice_between(&css, ".sg-pop-seg button {", ".sg-pop-seg button.active {");
    assert!(
        pop_seg_btn.contains("white-space: nowrap;"),
        ".sg-pop-seg button must set white-space: nowrap"
    );

    // 2. Extensions popover row & left button prevent horizontal overflow and use crisp SVGs
    let ext_pop = slice_between(&js, "else if (kind === \"extensions\") {", "// --- POPOVER 6:");
    let ext_row = slice_between(&css, ".sg-ext-row {", ".sg-ext-row:hover");
    let ext_open = slice_between(&css, ".sg-ext-open {", ".sg-ext-ctrls {");
    assert!(
        ext_pop.contains("\"sg-ext-row\"")
            && ext_pop.contains("\"sg-ext-open\"")
            && [ext_row, ext_open]
                .iter()
                .all(|r| r.contains("min-width: 0;") && r.contains("overflow: hidden;"))
            && ext_open.contains("flex: 1;"),
        "extensions popover row and left button must apply min-width: 0 and overflow: hidden (left one fills the row)"
    );
    assert!(
        !ext_pop.contains("\"📌\"") && !ext_pop.contains("\"⋮\"") && ext_pop.contains("mkSvgPaths("),
        "extensions popover must render crisp inline SVGs via mkSvgPaths instead of raw OS emojis"
    );
}

#[test]
fn test_power_saver_four_regressions_fixed() {
    let js = app_js();
    let css = read_ui_asset("assets/ui/styles.css");
    let html = read_ui_asset("assets/ui/body.html");

    // 1. Real blurred UI selectors under body.power-saver-active (no dead legacy selectors)
    let ps_blur_block = slice_between(
        &css,
        "body.power-saver-active .apple-bar,",
        ".eco-summary-row {",
    );
    for sel in [
        "body.power-saver-active #ntp-bookmarks-bar",
        "body.power-saver-active #chrome-bookmarks-bar",
        "body.power-saver-active #omnibox-dropdown",
        "body.power-saver-active #ntp-omnibox-dropdown",
        "body.power-saver-active #onboarding-overlay",
        "body.power-saver-active #command-palette-modal",
        "body.power-saver-active #tab-search-modal",
        "body.power-saver-active #clear-data-modal",
        "body.power-saver-active #crash-report-modal",
        "body.power-saver-active #v3-overlay-scrim",
        "body.power-saver-active #v3-internal-frame-modal",
        "body.power-saver-active #tab-context-menu",
        "body.power-saver-active #update-floating-bar",
        "body.power-saver-active .imgv-toolbar",
        "body.power-saver-active #v3-sidebar",
        "body.power-saver-active #settings-modal",
    ] {
        assert!(
            ps_blur_block.contains(sel),
            "body.power-saver-active blur kill-list missing real selector {sel}"
        );
    }
    for dead_sel in [
        ".sg-modal-backdrop",
        ".sg-popover",
        ".v3-popover",
        ".ntp-card",
        ".ntp-search-box",
        ".top-bar",
    ] {
        assert!(
            !ps_blur_block.contains(dead_sel),
            "body.power-saver-active must not contain dead selector {dead_sel}"
        );
    }

    // 2. #sel-perf-power-policy uses engine-pill-select instead of sg-select
    assert!(
        html.contains("id=\"sel-perf-power-policy\" class=\"engine-pill-select\""),
        "#sel-perf-power-policy must use class=\"engine-pill-select\""
    );

    // 3. applyLanguage() calls window.__sgSyncPowerSaverUI()
    let apply_lang = slice_between(
        &js,
        "function applyLanguage(lang) {",
        "async function selectLanguage(",
    );
    assert!(
        apply_lang.contains(
            "if (typeof window.__sgSyncPowerSaverUI === \"function\") window.__sgSyncPowerSaverUI();"
        ),
        "applyLanguage() must re-sync Power Saver summary and tooltips via window.__sgSyncPowerSaverUI()"
    );

    // 4. applyPowerSaverPolicy honors backend energy_saver_engaged decision for battery policies while preserving manual toggle on "off"
    let phase3_start = js
        .find("(function initSingularityPhase3Controller()")
        .expect("initSingularityPhase3Controller must exist");
    let ps_block = slice_between(
        &js[phase3_start..],
        "async function applyPowerSaverPolicy(policyKey) {",
        "async function togglePowerSaverMode() {",
    );
    let script = format!(
        r#"
"use strict";
const assert = require("assert");
let powerSaverMode = false;
let powerSaverPolicy = "below_20";
let livePowerTelemetry = {{}};
const ipc = [];
let sweeps = 0;
let syncs = 0;
const L = (en) => en;
const sendNativeIpc = (m) => ipc.push(m);
const sweepInactiveTabsForRam = () => {{ sweeps++; }};
const syncPowerSaverUI = () => {{ syncs++; }};
const showToast = () => {{}};
let nextDecision = true;
const apiPostJson = async (u, body) => ({{
  ok: true,
  policy: body.policy,
  telemetry: {{ on_ac_power: false, battery_percent: 15 }},
  decision: {{ energy_saver_engaged: nextDecision }}
}});
{ps_block}
(async () => {{
  nextDecision = true;
  await applyPowerSaverPolicy("below_20");
  assert.strictEqual(powerSaverMode, true, "below_20 must engage powerSaverMode when backend returns energy_saver_engaged=true");
  assert.ok(ipc.some(m => m.cmd === "set_power_saver" && m.enabled === true));
  assert.strictEqual(sweeps, 1);

  nextDecision = false;
  ipc.length = 0;
  await applyPowerSaverPolicy("off");
  assert.strictEqual(powerSaverMode, true, "switching to off must preserve manual toggle");
  assert.strictEqual(ipc.length, 0);

  nextDecision = false;
  await applyPowerSaverPolicy("on_battery");
  assert.strictEqual(powerSaverMode, false, "non-off policy returning engaged=false must update powerSaverMode");
  assert.ok(ipc.some(m => m.cmd === "set_power_saver" && m.enabled === false));
  console.log("POWER_SAVER_POLICY_DECISION_OK");
}})().catch(e => {{ console.error(e); process.exit(1); }});
"#
    );
    let out = run_node_script(&script).expect("node execution for applyPowerSaverPolicy");
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("POWER_SAVER_POLICY_DECISION_OK"),
        "applyPowerSaverPolicy behavioral check failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_split_bar_inset_zoom_popover_presets_and_qr_anchor_fix() {
    let js = app_js();
    let css = read_ui_asset("assets/ui/styles.css");

    // 1. body.bar-only #v3-split-bar respects --v3-left-inset
    let split_bar_css = slice_between(&css, "body.bar-only #v3-split-bar {", ".split-pane-ctrl {");
    assert!(
        split_bar_css.contains("left: var(--v3-left-inset, 0px);")
            && !split_bar_css.contains("left: 0;"),
        "body.bar-only #v3-split-bar must use left: var(--v3-left-inset, 0px)"
    );

    // 2. Zoom popover uses btn-subtle (not non-existent sg-pop-btn), height 156, and quick preset pills
    let zoom_pop = slice_between(
        &js,
        "else if (kind === \"zoom_control\") {",
        "// --- POPOVER: SITE PERMISSION PROMPT",
    );
    assert!(
        zoom_pop.contains("btn-subtle sg-zoom-reset-btn") && !zoom_pop.contains("sg-pop-btn"),
        "zoom_control reset button must use btn-subtle instead of non-existent sg-pop-btn"
    );
    assert!(
        zoom_pop.contains("[75, 100, 125, 150]") && zoom_pop.contains("sg-zoom-presets"),
        "zoom_control popover must render quick zoom preset pills (75%, 100%, 125%, 150%)"
    );
    assert!(
        js.contains("\"zoom_control\", 248, 156")
            && js.contains("\"zoom_control\",\n          248,\n          156,"),
        "zoom_control floating popover height must be bumped to 156"
    );

    // 3. Dead #btn-v3-qr reference removed in favor of #btn-qr-share
    let open_pop = slice_between(
        &js,
        "async function openPopover(kind) {",
        "const pop = byId(\"v3-popover-panel\");",
    );
    assert!(
        open_pop.contains("byId(\"btn-qr-share\")") && !open_pop.contains("btn-v3-qr"),
        "openPopover('qr') must anchor to #btn-qr-share without dead #btn-v3-qr reference"
    );
}

#[test]
fn test_local_file_url_tab_opening_and_title_derivation() {
    let js = app_js();

    assert!(
        js.contains("if (msg.new_tab_url && (/^https?:\\/\\//i.test(msg.new_tab_url) || /^file:\\/\\/\\//i.test(msg.new_tab_url)))"),
        "app.js must accept Rust-authorized file:/// URLs in msg.new_tab_url"
    );
    assert!(
        js.contains("if (!url || (!/^https?:\\/\\//i.test(url) && !/^file:\\/\\/\\//i.test(url))) return;"),
        "openBackgroundLazyTab must accept authorized file:/// URLs"
    );
    assert!(
        js.contains("if (msg.url && (/^https?:\\/\\//i.test(msg.url) || /^file:\\/\\/\\//i.test(msg.url)) && targetTab.url)"),
        "app.js tab URL sync must accept file:/// URL updates from CEF"
    );

    let derive_fn = slice_between(&js, "function deriveTitleFromUrl(url) {", "let bookmarksBarTree = [];");
    let probe = format!(
        r#"
function isInternalImageUrl() {{ return false; }}
function isInternalSettingsUrl() {{ return false; }}
function L(en) {{ return en; }}
{derive_fn}
const gotWin = deriveTitleFromUrl("file:///C:/Users/Alice/Desktop/My%20Report%20%28%C3%A9%29.html");
if (gotWin !== "My Report (é).html") {{
  throw new Error("Expected decoded filename, got: " + gotWin);
}}
const gotPdf = deriveTitleFromUrl("file:///D:/docs/spec.pdf#page=2");
if (gotPdf !== "spec.pdf") {{
  throw new Error("Expected spec.pdf without fragment, got: " + gotPdf);
}}
const gotWeb = deriveTitleFromUrl("https://www.canva.com/design");
if (gotWeb !== "canva.com") {{
  throw new Error("Expected canva.com, got: " + gotWeb);
}}
"#
    );
    let output = run_node_script(&probe).expect("node must be available");
    assert!(
        output.status.success(),
        "deriveTitleFromUrl behavioral test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_omnibar_url_sync_in_dual_hwnd_focus_and_navigate_blur() {
    let js = app_js();

    assert!(
        !js.contains("document.activeElement !== omni"),
        "app.js must use !isOmnibarActivelyEditing(omni) instead of bare document.activeElement !== omni so dual-HWND web clicks still update the URL bar"
    );
    let nav_fn = slice_between(&js, "function navigateInput(raw) {", "function executeNtpSearch(q) {");
    assert!(
        nav_fn.contains("omniEl.blur()"),
        "navigateInput must blur #omnibar-input on submit"
    );

    let edit_fn = slice_between(
        &js,
        "function isOmnibarActivelyEditing(omni) {",
        "function showBlockedNavigationState(",
    );
    let probe = format!(
        r#"
const omni = {{ id: "omnibar-input", value: "https://github.com/" }};
let hasFocusVal = false;
global.document = {{
  activeElement: omni,
  hasFocus: () => hasFocusVal,
}};
{edit_fn}
// Dual-HWND case: user typed in omnibar, then clicked into web tab_browser HWND
// -> activeElement stays omni, but document.hasFocus() is false => MUST allow URL bar update!
if (isOmnibarActivelyEditing(omni) !== false) {{
  throw new Error("Expected isOmnibarActivelyEditing=false when UI shell lacks OS focus");
}}
// Active typing in omnibar: UI shell holds focus AND activeElement === omni => MUST suppress overwrite
hasFocusVal = true;
if (isOmnibarActivelyEditing(omni) !== true) {{
  throw new Error("Expected isOmnibarActivelyEditing=true while user is actively typing in omnibar");
}}
// Focus moved to another UI element
global.document.activeElement = {{ id: "other" }};
if (isOmnibarActivelyEditing(omni) !== false) {{
  throw new Error("Expected isOmnibarActivelyEditing=false when another UI element is focused");
}}
"#
    );
    let output = run_node_script(&probe).expect("node must be available");
    assert!(
        output.status.success(),
        "isOmnibarActivelyEditing behavioral test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_youtube_title_preservation_and_invisible_video_resume_js_behavior() {
    let js = app_js();
    let cef_src = read_ui_asset("src/cef_runtime.rs");

    let helpers_block = slice_between(
        &js,
        "  function normalizeUrlNoTime(raw) {",
        "  function copySensitiveToClipboard(",
    );
    let derive_fn = slice_between(
        &js,
        "  function deriveTitleFromUrl(url) {",
        "  let bookmarksBarTree = [];",
    );
    let media_observer_js = slice_between(
        &cef_src,
        "const PASSIVE_MEDIA_PROGRESS_OBSERVER_JS: &str = r#\"",
        "\"#;\n\n/// Passive link-intent observer",
    )
    .trim_start_matches("const PASSIVE_MEDIA_PROGRESS_OBSERVER_JS: &str = r#\"");
    let link_observer_js = slice_between(
        &cef_src,
        "const PASSIVE_LINK_INTENT_OBSERVER_JS: &str = r#\"",
        "\"#;\n\n/// Lightweight passive renderer observer for active tab audio",
    )
    .trim_start_matches("const PASSIVE_LINK_INTENT_OBSERVER_JS: &str = r#\"");

    let probe = format!(
        r##"
const assert = require("assert");
const vm = require("vm");

function L(en, fr) {{ return en; }}
function isInternalImageUrl() {{ return false; }}
function isInternalSettingsUrl() {{ return false; }}

{helpers_block}
{derive_fn}

// 1. Canonical URL keys + placeholder title guard + tabTitleCache
const ytUrl = "https://www.youtube.com/watch?v=dQw4w9WgXcQ";
assert.strictEqual(
  canonicalTabUrlKey("https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=95s&pp=abc"),
  ytUrl
);
assert.strictEqual(
  canonicalTabUrlKey("https://youtu.be/dQw4w9WgXcQ?si=xyz"),
  ytUrl
);
assert.strictEqual(isPlaceholderTabTitle(ytUrl, "youtube.com"), true);
assert.strictEqual(isPlaceholderTabTitle(ytUrl, "www.youtube.com/watch?v=dQw4w9WgXcQ"), true);
assert.strictEqual(isPlaceholderTabTitle(ytUrl, "YouTube"), true);
assert.strictEqual(isPlaceholderTabTitle(ytUrl, "(5) YouTube"), true);
assert.strictEqual(isPlaceholderTabTitle(ytUrl, "YouTube · En attente"), true);
assert.strictEqual(isPlaceholderTabTitle("https://www.youtube.com/", "YouTube"), false);
assert.strictEqual(isPlaceholderTabTitle(ytUrl, "Never Gonna Give You Up - YouTube"), false);

rememberTabTitle(ytUrl, "youtube.com");
assert.strictEqual(lookupRememberedTabTitle(ytUrl), "", "placeholder must never enter tabTitleCache");
rememberTabTitle(ytUrl, "Never Gonna Give You Up - YouTube");
assert.strictEqual(
  deriveTitleFromUrl("https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=142s"),
  "Never Gonna Give You Up - YouTube",
  "deriveTitleFromUrl must resolve real title from tabTitleCache instead of youtube.com / Standby"
);

// 2. PASSIVE_MEDIA_PROGRESS_OBSERVER_JS behavioral test in sandboxed VM
{{
  const reports = [];
  const docListeners = new Map();
  const winListeners = new Map();
  let adActive = false;
  const fakeVideo = {{
    tagName: "VIDEO",
    duration: 300,
    currentTime: 142.75,
    paused: false,
    ended: false
  }};
  const fakePlayer = {{
    getDuration: () => fakeVideo.duration,
    getCurrentTime: () => fakeVideo.currentTime,
    getPlayerState: () => (fakeVideo.paused ? 2 : 1),
    getVideoData: () => ({{ isLive: false }}),
    querySelector: () => fakeVideo
  }};
  const sandbox = {{
    __sg_media_report: (raw) => reports.push(JSON.parse(raw)),
    __sgResumeSeeking: false,
    location: {{ href: ytUrl }},
    window: {{ scrollY: 180 }},
    document: {{
      visibilityState: "visible",
      getElementById: (id) => (id === "movie_player" ? fakePlayer : null),
      querySelector: (sel) => (sel.includes("ad-showing") ? (adActive ? fakePlayer : null) : null),
      querySelectorAll: () => [fakeVideo],
      addEventListener: (ev, fn) => {{
        if (!docListeners.has(ev)) docListeners.set(ev, []);
        docListeners.get(ev).push(fn);
      }}
    }},
    addEventListener: (ev, fn) => {{
      if (!winListeners.has(ev)) winListeners.set(ev, []);
      winListeners.get(ev).push(fn);
    }},
    setTimeout,
    clearTimeout,
    Number,
    Math,
    JSON,
    Object,
    String,
    Array,
    isFinite
  }};
  sandbox.globalThis = sandbox;
  vm.runInNewContext({media_obs_json}, sandbox);
  assert.strictEqual(sandbox.__sg_media_report, undefined, "bridge must delete __sg_media_report from globalThis");

  // Ad showing -> must NOT report ad timestamp
  adActive = true;
  (docListeners.get("pause") || []).forEach(fn => fn({{ target: fakeVideo }}));
  assert.strictEqual(reports.length, 0, "must ignore video time while ad is showing");

  // Resume seeking lock -> must NOT report 0 during wake-up seek
  adActive = false;
  sandbox.__sgResumeSeeking = true;
  (docListeners.get("pause") || []).forEach(fn => fn({{ target: fakeVideo }}));
  assert.strictEqual(reports.length, 0, "must not report progress while __sgResumeSeeking is active");

  // Normal tab switch (visibilitychange -> hidden) captures exact ms immediately!
  sandbox.__sgResumeSeeking = false;
  sandbox.document.visibilityState = "hidden";
  (docListeners.get("visibilitychange") || []).forEach(fn => fn({{}}));
  assert.strictEqual(reports.length, 1);
  assert.strictEqual(reports[0].ms, 142750);
  assert.strictEqual(reports[0].sy, 180);
  assert.strictEqual(reports[0].r, 0);

  // Ended event sends reset flag
  (docListeners.get("ended") || []).forEach(fn => fn({{ target: fakeVideo }}));
  assert.strictEqual(reports.length, 2);
  assert.strictEqual(reports[1].ms, 0);
  assert.strictEqual(reports[1].r, 1);
}}

// 3. PASSIVE_LINK_INTENT_OBSERVER_JS captures YouTube card #video-title on middle-click
{{
  const intents = [];
  const docListeners = new Map();
  const titleNode = {{
    getAttribute: (k) => (k === "title" ? "My Awesome Rust Video" : null),
    textContent: "My Awesome Rust Video"
  }};
  const fakeCard = {{
    querySelector: () => titleNode
  }};
  const fakeAnchor = {{
    href: ytUrl,
    getAttribute: () => null,
    innerText: "12:34",
    closest: (sel) => (sel.includes("ytd-rich-item-renderer") ? fakeCard : null)
  }};
  const fakeTarget = {{
    closest: (sel) => (sel === "a[href]" ? fakeAnchor : null)
  }};
  const sandbox = {{
    __sg_link_intent: (kind, href, title) => intents.push({{ kind, href, title }}),
    document: {{
      addEventListener: (ev, fn) => {{
        if (!docListeners.has(ev)) docListeners.set(ev, []);
        docListeners.get(ev).push(fn);
      }}
    }},
    Object,
    String
  }};
  sandbox.globalThis = sandbox;
  vm.runInNewContext({link_obs_json}, sandbox);
  assert.strictEqual(sandbox.__sg_link_intent, undefined, "bridge must delete __sg_link_intent from globalThis");
  (docListeners.get("mousedown") || []).forEach(fn => fn({{ button: 1, target: fakeTarget }}));
  assert.strictEqual(intents.length, 1);
  assert.strictEqual(intents[0].kind, "bg_click");
  assert.strictEqual(intents[0].href, ytUrl);
  assert.strictEqual(intents[0].title, "My Awesome Rust Video");
}}
"##,
        media_obs_json = serde_json::to_string(media_observer_js).unwrap(),
        link_obs_json = serde_json::to_string(link_observer_js).unwrap(),
    );

    let output = run_node_script(&probe).expect("node must be available");
    assert!(
        output.status.success(),
        "YouTube title & media observer behavioral test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_laptop_battery_low_power_gpu_and_youtube_power_saver_optimizer() {
    let js = app_js();
    let cef_src = read_ui_asset("src/cef_runtime.rs");

    // 1. WebGL2 Black Hole context MUST request "low-power" (never "high-performance")
    //    so hybrid-GPU laptops never wake or pin the discrete GPU.
    let bh_init = slice_between(
        &js,
        "function initBlackHoleRenderer() {",
        "const vsSource =",
    );
    assert!(
        bh_init.contains("powerPreference: \"low-power\"")
            && !bh_init.contains("powerPreference: \"high-performance\""),
        "initBlackHoleRenderer() must use powerPreference: \"low-power\" so laptops do not wake the discrete GPU"
    );

    // 2. Behavioral Node VM test for POWER_SAVER_MEDIA_OPTIMIZER_JS & 15s throttled PASSIVE_MEDIA_PROGRESS_OBSERVER_JS
    let optimizer_js = slice_between(
        &cef_src,
        "const POWER_SAVER_MEDIA_OPTIMIZER_JS: &str = r#\"",
        "\"#;\n\n/// Lightweight passive renderer observer for exact HTML5/YouTube",
    )
    .trim_start_matches("const POWER_SAVER_MEDIA_OPTIMIZER_JS: &str = r#\"");
    let media_observer_js = slice_between(
        &cef_src,
        "const PASSIVE_MEDIA_PROGRESS_OBSERVER_JS: &str = r#\"",
        "\"#;\n\n/// Passive link-intent observer",
    )
    .trim_start_matches("const PASSIVE_MEDIA_PROGRESS_OBSERVER_JS: &str = r#\"");

    let probe = format!(
        r##"
"use strict";
const assert = require("assert");
const vm = require("vm");

(async () => {{
  // A. POWER_SAVER_MEDIA_OPTIMIZER_JS: YouTube Ambient Mode CSS + SW AV1 -> HW VP9/H.264 steering
  const headChildren = [];
  const byIdMap = new Map();
  const fakeHead = {{
    appendChild(node) {{
      node.parentNode = fakeHead;
      headChildren.push(node);
      if (node.id) byIdMap.set(node.id, node);
      return node;
    }},
    removeChild(node) {{
      const idx = headChildren.indexOf(node);
      if (idx >= 0) headChildren.splice(idx, 1);
      if (node.id) byIdMap.delete(node.id);
    }}
  }};
  let av1HardwareCapable = false;
  const sandbox = {{
    __sgPowerSaverActive: false,
    location: {{ hostname: "www.youtube.com" }},
    document: {{
      head: fakeHead,
      documentElement: fakeHead,
      getElementById: (id) => byIdMap.get(id) || null,
      createElement: (tag) => ({{
        tagName: String(tag).toUpperCase(),
        id: "",
        textContent: "",
        parentNode: null,
        remove() {{ if (this.parentNode) this.parentNode.removeChild(this); }}
      }}),
      addEventListener: () => {{}}
    }},
    navigator: {{
      mediaCapabilities: {{
        decodingInfo: async (cfg) => {{
          const ct = (cfg && cfg.video && cfg.video.contentType) || "";
          if (ct.includes("av01")) {{
            return {{ supported: true, smooth: true, powerEfficient: av1HardwareCapable }};
          }}
          return {{ supported: true, smooth: true, powerEfficient: true }};
        }}
      }}
    }},
    Object,
    String,
    Promise
  }};
  sandbox.globalThis = sandbox;
  vm.runInNewContext({opt_json}, sandbox);

  // Power Saver OFF: no Ambient CSS injected, but v3.0.57 always steers SW AV1 (powerEfficient=false) to HW VP9/H.264
  assert.strictEqual(byIdMap.has("__sg_power_saver_media_css"), false, "no ambient CSS when Power Saver OFF");
  const swAv1Off = await sandbox.navigator.mediaCapabilities.decodingInfo({{
    type: "media-source",
    video: {{ contentType: 'video/mp4; codecs="av01.0.05M.08"' }}
  }});
  assert.strictEqual(swAv1Off.supported, false, "v3.0.57 Normal mode steers SW AV1 (powerEfficient=false) away");

  // Power Saver ON: Ambient Mode CSS injected + SW AV1 blocked so YouTube picks HW VP9/H.264
  sandbox.__sgSetPowerSaver(true);
  assert.strictEqual(byIdMap.has("__sg_power_saver_media_css"), true, "Power Saver ON must inject YouTube ambient kill CSS");
  assert.ok(byIdMap.get("__sg_power_saver_media_css").textContent.includes(".ytp-cinematics-canvas"));

  const swAv1On = await sandbox.navigator.mediaCapabilities.decodingInfo({{
    type: "media-source",
    video: {{ contentType: 'video/mp4; codecs="av01.0.05M.08"' }}
  }});
  assert.strictEqual(swAv1On.supported, false, "Power Saver ON must steer SW AV1 (powerEfficient=false) away");

  // Hardware AV1 (powerEfficient=true) must stay supported even in Power Saver ON
  av1HardwareCapable = true;
  const hwAv1On = await sandbox.navigator.mediaCapabilities.decodingInfo({{
    type: "media-source",
    video: {{ contentType: 'video/mp4; codecs="av01.0.05M.08"' }}
  }});
  assert.strictEqual(hwAv1On.supported, true, "Hardware AV1 (powerEfficient=true) must remain enabled");
  av1HardwareCapable = false;

  // VP9 remains supported in Power Saver ON
  const vp9On = await sandbox.navigator.mediaCapabilities.decodingInfo({{
    type: "media-source",
    video: {{ contentType: 'video/webm; codecs="vp09.00.51.08.01.01.01.01.00"' }}
  }});
  assert.strictEqual(vp9On.supported, true, "VP9 must remain supported");

  // Power Saver OFF again: Ambient CSS removed; v3.0.57 keeps SW AV1 steered away
  sandbox.__sgSetPowerSaver(false);
  assert.strictEqual(byIdMap.has("__sg_power_saver_media_css"), false, "Power Saver OFF must remove ambient CSS");
  const swAv1OffAgain = await sandbox.navigator.mediaCapabilities.decodingInfo({{
    type: "media-source",
    video: {{ contentType: 'video/mp4; codecs="av01.0.05M.08"' }}
  }});
  assert.strictEqual(swAv1OffAgain.supported, false);

  // B. PASSIVE_MEDIA_PROGRESS_OBSERVER_JS throttles continuous timeupdate to >= 15s checkpoints
  const reports = [];
  const docListeners = new Map();
  let fakeNow = 10000;
  const fakeVideo = {{ tagName: "VIDEO", duration: 600, currentTime: 10, paused: false, ended: false }};
  const mSandbox = {{
    __sg_media_report: (raw) => reports.push(JSON.parse(raw)),
    __sgResumeSeeking: false,
    location: {{ href: "https://www.youtube.com/watch?v=test1234567" }},
    window: {{ scrollY: 0 }},
    Date: {{ now: () => fakeNow }},
    document: {{
      visibilityState: "visible",
      getElementById: () => null,
      querySelector: () => null,
      querySelectorAll: () => [fakeVideo],
      addEventListener: (ev, fn) => {{
        if (!docListeners.has(ev)) docListeners.set(ev, []);
        docListeners.get(ev).push(fn);
      }}
    }},
    addEventListener: () => {{}},
    setTimeout,
    clearTimeout,
    Number,
    Math,
    JSON,
    Object,
    String,
    Array,
    isFinite
  }};
  mSandbox.globalThis = mSandbox;
  vm.runInNewContext({media_json}, mSandbox);

  // Initial timeupdate at 10s emits first checkpoint
  (docListeners.get("timeupdate") || []).forEach(fn => fn({{ target: fakeVideo }}));
  assert.strictEqual(reports.length, 1);
  assert.strictEqual(reports[0].ms, 10000);

  // 5 seconds later -> must NOT emit (under 15s periodic delta)
  fakeNow += 5000;
  fakeVideo.currentTime = 15;
  (docListeners.get("timeupdate") || []).forEach(fn => fn({{ target: fakeVideo }}));
  assert.strictEqual(reports.length, 1, "periodic timeupdate must not wake IPC every few seconds");

  // 16 seconds after initial -> emits next periodic checkpoint
  fakeNow += 11000;
  fakeVideo.currentTime = 26;
  (docListeners.get("timeupdate") || []).forEach(fn => fn({{ target: fakeVideo }}));
  assert.strictEqual(reports.length, 2, "periodic timeupdate emits at >= 15s delta");
  assert.strictEqual(reports[1].ms, 26000);

  // Pause at 27.5s -> MUST emit immediately regardless of 15s periodic throttle!
  fakeVideo.currentTime = 27.5;
  fakeVideo.paused = true;
  (docListeners.get("pause") || []).forEach(fn => fn({{ target: fakeVideo }}));
  assert.strictEqual(reports.length, 3, "pause must still report exact timestamp immediately");
  assert.strictEqual(reports[2].ms, 27500);

  console.log("BATTERY_OPTIMIZER_JS_OK");
}})().catch((e) => {{ console.error(e); process.exit(1); }});
"##,
        opt_json = serde_json::to_string(optimizer_js).unwrap(),
        media_json = serde_json::to_string(media_observer_js).unwrap(),
    );

    let output = run_node_script(&probe).expect("node must be available");
    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).contains("BATTERY_OPTIMIZER_JS_OK"),
        "Battery optimizer JS behavioral test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_mullvad_real_cli_toggle_and_site_exclusion_ui() {
    let js = app_js();
    let html = read_ui_asset("assets/ui/body.html");

    // 1. Settings #pane-mullvad includes real Mullvad desktop tunnel toggle & country selector
    assert!(
        html.contains("id=\"btn-mv-cli-toggle\"")
            && html.contains("id=\"sel-mv-cli-location\"")
            && html.contains("id=\"mv-cli-status-title\"")
            && html.contains("id=\"mv-bypass-runtime-desc\""),
        "body.html must expose Mullvad desktop CLI connect/disconnect toggle and location selector"
    );

    // 2. Popover & Settings wire real /api/mullvad/cli_connect, /api/mullvad/cli_disconnect,
    //    /api/mullvad/bypass, and live split-tunnel direct-proxy feedback.
    let mv_pop = slice_between(&js, "else if (kind === \"mullvad\") {", "// --- POPOVER 9:");
    assert!(
        mv_pop.contains("/api/mullvad/cli_connect")
            && mv_pop.contains("/api/mullvad/cli_disconnect")
            && mv_pop.contains("/api/mullvad/bypass")
            && mv_pop.contains("det.daemon_connected")
            && mv_pop.contains("det.direct_proxy_active")
            && mv_pop.contains("det.split_tunnel_registered"),
        "Mullvad popover must wire real CLI connect/disconnect, site bypass, and live split-tunnel status"
    );
    assert!(
        js.contains("toggleMullvadCliVpn")
            && js.contains("refreshMullvadCliSettingsStatus"),
        "Settings must wire toggleMullvadCliVpn and refreshMullvadCliSettingsStatus"
    );
}

#[test]
fn test_zero_reload_freeze_and_lazy_webgl_release_behavior() {
    let js = app_js();
    let css = read_ui_asset("assets/ui/styles.css");

    // 1. Frozen tab styling, WEBGL_lose_context release, and lazy startup init exist
    assert!(
        css.contains(".tab-pill.frozen")
            && js.contains("WEBGL_lose_context")
            && js.contains("cmd: \"purge_ui_memory\"")
            && js.contains("cmd: \"freeze_tab\""),
        "UI must wire .tab-pill.frozen CSS, WEBGL_lose_context release, purge_ui_memory, and freeze_tab IPC"
    );

    // 2. Behavioral Node test: zero-reload freeze (45s Normal / 20s Eco, 0% unload) + lazy WebGL2 teardown/re-init
    let sweep_fn = slice_between(
        &js,
        "function maxActiveBackgroundTabsForMode()",
        "function unloadInactiveTabsNow()",
    );
    let susp_fn = slice_between(
        &js,
        "function setBlackHoleSuspended(susp) {",
        "function anyModalOpen() {",
    );

    let script = format!(
        r#"
"use strict";
const assert = require("assert");

let tabUnloadMode = "medium";
let tabUnloadEffectiveSeconds = 900;
let powerSaverMode = false;
let activeTabId = 1;
let visualRegistryState = {{
  "performance.tabs.freeze_exceptions_pinned": true,
  "performance.tabs.freeze_exceptions_audible": true,
}};
const ipcLog = [];
let renderCalls = 0;
function isInternalUiUrl(u) {{ return !u || u.startsWith("singularity://"); }}
function sendNativeIpc(msg) {{ ipcLog.push(msg); }}
function renderTabs() {{ renderCalls++; }}

{sweep_fn}

const now = Date.now();
var tabs = [
  {{ id: 1, url: "https://youtube.com/watch?v=active", lastActiveAt: now, unloaded: false, frozen: false }},
  {{ id: 2, url: "https://github.com/idle-50s", lastActiveAt: now - 50000, unloaded: false, frozen: false }},
  {{ id: 3, url: "https://docs.rs/idle-25s", lastActiveAt: now - 25000, unloaded: false, frozen: false }},
  {{ id: 4, url: "https://music.example/playing", lastActiveAt: now - 90000, audible: true, unloaded: false, frozen: false }},
  {{ id: 5, url: "https://mail.example/pinned", lastActiveAt: now - 90000, pinned: true, unloaded: false, frozen: false }},
  {{ id: 6, url: "https://loading.example/page", lastActiveAt: now - 90000, isLoading: true, unloaded: false, frozen: false }},
];

// Normal mode (45s freeze): only tab 2 freezes with ZERO unloads!
const n1 = freezeInactiveTabsZeroReload(false);
assert.strictEqual(n1, 1, "Normal mode must freeze only >=45s idle unprotected tab");
assert.strictEqual(tabs.find(t => t.id === 2).frozen, true);
assert.strictEqual(tabs.find(t => t.id === 2).unloaded, false, "freezing must NOT unload/reload tab");
assert.strictEqual(tabs.find(t => t.id === 3).frozen, false, "25s tab must stay warm in Normal mode");
assert.strictEqual(tabs.find(t => t.id === 4).frozen, false, "audible tab must never freeze");
assert.strictEqual(tabs.find(t => t.id === 5).frozen, false, "pinned tab must never freeze when protected");
assert.strictEqual(tabs.find(t => t.id === 6).frozen, false, "loading tab must never freeze");
assert.deepStrictEqual(ipcLog, [{{ cmd: "freeze_tab", tab_id: 2 }}]);

// Power Saver mode (20s freeze): tab 3 (25s idle) now freezes with ZERO reload!
powerSaverMode = true;
const n2 = freezeInactiveTabsZeroReload(false);
assert.strictEqual(n2, 1, "Power Saver mode must freeze >=20s idle tab");
assert.strictEqual(tabs.find(t => t.id === 3).frozen, true);
assert.strictEqual(tabs.find(t => t.id === 3).unloaded, false);
assert.strictEqual(ipcLog.filter(m => m.cmd === "unload_tab").length, 0, "zero full unloads happened");

// Verify setBlackHoleSuspended idle WebGL2 release + purge_ui_memory + lazy re-init
let bhSuspended = false;
let bhCanvasSizeDirty = false;
let bhReleaseTimer = null;
let bhRendererActive = true;
let releaseCalls = 0;
let initCalls = 0;
let resumeCalls = 0;
let scheduledFn = null;
let scheduledDelay = -1;
const origSetTimeout = global.setTimeout;
const origClearTimeout = global.clearTimeout;
global.setTimeout = (fn, ms) => {{ scheduledFn = fn; scheduledDelay = ms; return 42; }};
global.clearTimeout = () => {{ scheduledFn = null; }};
const fakeCanvas = {{ style: {{}}, width: 1280, height: 720 }};
const fakeVig = {{ style: {{}} }};
global.document = {{
  getElementById: (id) => id === "singularity-canvas" ? fakeCanvas : (id === "cinema-vignette" ? fakeVig : null),
}};
function bhReleaseFn() {{ releaseCalls++; bhRendererActive = false; }}
function bhResumeFn() {{ resumeCalls++; }}
function initBlackHoleRenderer() {{ initCalls++; bhRendererActive = true; }}

{susp_fn}

setBlackHoleSuspended(true);
assert.strictEqual(fakeCanvas.width, 1);
assert.strictEqual(fakeCanvas.height, 1);
assert.strictEqual(scheduledDelay, 1000, "Power Saver must schedule 1s WebGL2 release");
assert.strictEqual(typeof scheduledFn, "function");
scheduledFn();
assert.strictEqual(releaseCalls, 1, "idle timer must release WebGL2 context");
assert.strictEqual(bhRendererActive, false);
assert.ok(ipcLog.some(m => m.cmd === "purge_ui_memory"), "idle suspend must trigger purge_ui_memory IPC");

setBlackHoleSuspended(false);
assert.strictEqual(initCalls, 1, "returning to New Tab must lazily re-init WebGL2 after release");
assert.strictEqual(bhRendererActive, true);
assert.strictEqual(resumeCalls, 0);

global.setTimeout = origSetTimeout;
global.clearTimeout = origClearTimeout;
console.log("ZERO_RELOAD_FREEZE_AND_WEBGL_OK");
"#
    );

    let out = run_node_script(&script).expect("node execution for zero-reload freeze");
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("ZERO_RELOAD_FREEZE_AND_WEBGL_OK"),
        "zero-reload freeze / lazy WebGL2 behavioral test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_v3036_popover_anchor_rect_and_clean_svg_icons() {
    let js = app_js();
    let body = read_ui_asset("assets/ui/body.html");

    // 1. Clean Lucide SVG icons in main_menu, media hub, and settings sidebar (no broken blobs/emojis)
    let main_menu = slice_between(&js, "else if (kind === \"main_menu\") {", "// --- POPOVER 10:");
    assert!(
        main_menu.contains("M12.22 2h-.44a2 2 0 0 0-2 2v.18")
            && !main_menu.contains("V13l-2-1 2-1v-2"),
        "main_menu settings icon must use official Lucide gear path instead of broken melted figure-8 path"
    );
    assert!(
        main_menu.contains("pdf: [\"M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z\"")
            && main_menu.contains("addRow(\"pdf\", L(\"Export as PDF...\", \"Exporter en PDF...\")")
            && main_menu.contains("fullscreen: [\"M15 3h6v6\"")
            && !main_menu.contains("\"⛶\""),
        "main_menu must use dedicated pdf icon for Export as PDF and crisp fullscreen SVG instead of unicode glyph"
    );
    assert!(
        main_menu.contains("devtools: [\"M18 16l4-4-4-4\"")
            && main_menu.contains("sync: [\"M3 12a9 9 0 0 1 9-9")
            && main_menu.contains("perf: [\"M12 14l4-4\""),
        "main_menu More tools submenu must have dedicated Lucide devtools/sync/perf icons"
    );

    let media_hub = slice_between(&js, "else if (kind === \"media\") {", "// --- POPOVER 8:");
    assert!(
        media_hub.contains("const MEDIA_ICONS = {")
            && !media_hub.contains("\"🔊\"")
            && !media_hub.contains("\"🔇\"")
            && !media_hub.contains("\"⏯\""),
        "Media Hub popover must use monochrome SVG icons instead of raw emoji buttons"
    );

    assert!(
        !body.contains("M19.439 7.85c-.049.322")
            && body.contains("id=\"stab-extensions\"")
            && body.contains("id=\"stab-settings\"")
            && body.contains("line x1=\"14\" x2=\"14\" y1=\"2\" y2=\"6\""),
        "Settings sidebar must use crisp Lucide blocks for Extensions and sliders-horizontal with knobs for Advanced"
    );

    // 2. Node behavioral verification of openFloatingPopover exact trigger-button rect & align modes
    let open_fn = slice_between(
        &js,
        "function openFloatingPopover(anchorEl, kind, width, height, payload, opts) {",
        "function updateFloatingPopoverPayload(",
    );
    let script = format!(
        r#"
const assert = require("assert");
const sent = [];
const currentLang = "fr";
const activeSurfaceMode = "oled";
const activeThemeId = "void";
function hasNativeIpc() {{ return true; }}
function sendNativeIpc(msg) {{ sent.push(msg); }}
global.window = {{ innerWidth: 1600, innerHeight: 80 }};

{open_fn}

// A) Right-aligned main menu button near right edge -> anchors right edge flush with trigger button
const menuBtn = {{ getBoundingClientRect: () => ({{ left: 1554, right: 1586, top: 44, bottom: 72, width: 32, height: 28 }}) }};
openFloatingPopover(menuBtn, "main_menu", 368, 620, {{}});
assert.strictEqual(sent.length, 1);
assert.strictEqual(sent[0].cmd, "open_floating_popover");
assert.strictEqual(sent[0].align, "right");
assert.strictEqual(sent[0].anchor_left, 1554);
assert.strictEqual(sent[0].anchor_right, 1586);
assert.strictEqual(sent[0].anchor_bottom, 72);
assert.strictEqual(sent[0].viewport_w, 1600);
assert.strictEqual(sent[0].anchor_x, 1586 - 368);

// B) Center-aligned omnibar shield button -> align = "center"
const shieldBtn = {{ getBoundingClientRect: () => ({{ left: 820, right: 850, top: 44, bottom: 72, width: 30, height: 28 }}) }};
openFloatingPopover(shieldBtn, "adblock", 336, 360, {{}}, {{ alignCenter: true }});
assert.strictEqual(sent[1].align, "center");
assert.strictEqual(sent[1].anchor_left, 820);
assert.strictEqual(sent[1].anchor_right, 850);
assert.strictEqual(sent[1].anchor_x, Math.round(820 + 15 - 168));

// C) Left-aligned site info button -> align = "left"
const siteBtn = {{ getBoundingClientRect: () => ({{ left: 260, right: 288, top: 44, bottom: 72, width: 28, height: 28 }}) }};
openFloatingPopover(siteBtn, "site_info", 344, 420, {{}}, {{ alignLeft: true }});
assert.strictEqual(sent[2].align, "left");
assert.strictEqual(sent[2].anchor_left, 260);
assert.strictEqual(sent[2].anchor_x, 260);

console.log("POPOVER_ANCHOR_AND_SVG_OK");
"#
    );

    let out = run_node_script(&script).expect("node execution for v3.0.36 popover anchor test");
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("POPOVER_ANCHOR_AND_SVG_OK"),
        "v3.0.36 popover anchor & SVG behavioral test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_v3037_omnibar_preserves_direct_file_urls() {
    let js = app_js();
    let nav_fn = slice_between(&js, "function navigateInput(raw) {", "  // ");
    assert!(
        nav_fn.contains("let isDirectUrl = /^(https?:\\/\\/|file:\\/\\/\\/)/i.test(url);"),
        "navigateInput must recognize file:/// as a direct URL instead of prepending https://"
    );
}

#[test]
fn test_v3038_popover_force_reopen_and_download_cancel_sync() {
    let js = app_js();
    assert!(
        js.contains("case \"download_action\":")
            && js.contains("activeDownloadsMap.delete(String(p.id))")
            && js.contains("sendPopoverAction(\"download_action\", { id: d.id, cef_download_id: d.cef_download_id, action: \"cancel\", keep_open: true }, false)"),
        "app.js must sync canceled downloads immediately back to activeDownloadsMap and toolbar ring"
    );

    let open_fn = slice_between(
        &js,
        "function openFloatingPopover(anchorEl, kind, width, height, payload, opts) {",
        "window.__sgOpenFloatingPopover = openFloatingPopover;",
    );
    let script = format!(
        r#"
const assert = require("assert");
const sent = [];
const currentLang = "fr";
const activeSurfaceMode = "oled";
const activeThemeId = "void";
function hasNativeIpc() {{ return true; }}
function sendNativeIpc(msg) {{ sent.push(msg); }}
global.window = {{ innerWidth: 1600, innerHeight: 80 }};

{open_fn}

const btn = {{ getBoundingClientRect: () => ({{ left: 1400, right: 1432, top: 44, bottom: 72, width: 32, height: 28 }}) }};
openFloatingPopover(btn, "downloads", 410, 490, {{}});
assert.strictEqual(sent.length, 1);
assert.strictEqual(sent[0].force_reopen, undefined);

openFloatingPopover(btn, "main_menu", 368, 744, {{}}, {{ forceReopen: true }});
assert.strictEqual(sent.length, 2);
assert.strictEqual(sent[1].force_reopen, true);

console.log("POPOVER_TOGGLE_IPC_OK");
"#
    );
    let out = run_node_script(&script).expect("node execution for v3.0.38 popover toggle IPC test");
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("POPOVER_TOGGLE_IPC_OK"),
        "v3.0.38 popover toggle IPC test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_v3039_suppresses_unclean_shutdown_crash_modal() {
    let js = app_js();
    assert!(
        js.contains("if (msg.crash_report && msg.crash_report.kind !== \"unclean_shutdown\")"),
        "app.js must not auto-open the crash report modal on startup for unclean_shutdown reports"
    );
}

#[test]
fn test_v3040_media_and_duplicate_active_url_tabs_never_freeze() {
    let js = app_js();
    let sweep_fn = slice_between(
        &js,
        "function maxActiveBackgroundTabsForMode()",
        "function unloadInactiveTabsNow()",
    );
    let script = format!(
        r#"
"use strict";
const assert = require("assert");

let tabUnloadMode = "medium";
let tabUnloadEffectiveSeconds = 900;
let powerSaverMode = true;
let activeTabId = 1;
let visualRegistryState = {{
  "performance.tabs.freeze_exceptions_pinned": true,
  "performance.tabs.freeze_exceptions_audible": true,
}};
const ipcLog = [];
function isInternalUiUrl(u) {{ return !u || u.startsWith("singularity://"); }}
function sendNativeIpc(msg) {{ ipcLog.push(msg); }}
function renderTabs() {{}}

{sweep_fn}

const now = Date.now();
var tabs = [
  {{ id: 1, url: "https://www.loaded.com/fr_fr/customer/account/login/", lastActiveAt: now, unloaded: false, frozen: false }},
  {{ id: 2, url: "https://www.youtube.com/watch?v=paused123", lastActiveAt: now - 120000, audible: false, unloaded: false, frozen: false }},
  {{ id: 3, url: "https://www.twitch.tv/stream", lastActiveAt: now - 120000, audible: false, unloaded: false, frozen: false }},
  {{ id: 4, url: "https://open.spotify.com/playlist/1", lastActiveAt: now - 120000, audible: false, unloaded: false, frozen: false }},
  {{ id: 5, url: "https://news.example.org/video-article", lastActiveAt: now - 120000, audible: false, mediaTimeSec: 42, unloaded: false, frozen: false }},
  {{ id: 6, url: "https://www.loaded.com/fr_fr/customer/account/login/", lastActiveAt: now - 120000, audible: false, unloaded: false, frozen: false }},
  {{ id: 7, url: "https://docs.rs/idle-article", lastActiveAt: now - 120000, audible: false, unloaded: false, frozen: false }},
];

const n = freezeInactiveTabsZeroReload(false);
assert.strictEqual(n, 1, "Only the non-media, non-duplicate idle tab (id 7) may freeze");
assert.strictEqual(tabs.find(t => t.id === 2).frozen, false, "Paused YouTube tab must NEVER freeze");
assert.strictEqual(tabs.find(t => t.id === 3).frozen, false, "Twitch tab must NEVER freeze");
assert.strictEqual(tabs.find(t => t.id === 4).frozen, false, "Spotify tab must NEVER freeze");
assert.strictEqual(tabs.find(t => t.id === 5).frozen, false, "Tab with paused mediaTimeSec > 0 must NEVER freeze");
assert.strictEqual(tabs.find(t => t.id === 6).frozen, false, "Background tab duplicating active URL must NEVER freeze");
assert.strictEqual(tabs.find(t => t.id === 7).frozen, true, "Regular idle tab must still freeze cleanly");
assert.deepStrictEqual(ipcLog, [
  {{ cmd: "soft_hibernate_tab", tab_id: 2 }},
  {{ cmd: "soft_hibernate_tab", tab_id: 3 }},
  {{ cmd: "soft_hibernate_tab", tab_id: 4 }},
  {{ cmd: "soft_hibernate_tab", tab_id: 5 }},
  {{ cmd: "freeze_tab", tab_id: 7 }},
]);
console.log("V3040_FREEZE_EXEMPTIONS_OK");
"#
    );
    let out = run_node_script(&script).expect("node execution for v3.0.40 freeze exemption test");
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("V3040_FREEZE_EXEMPTIONS_OK"),
        "v3.0.40 freeze exemption test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_v3042_extension_icon_data_url_onerror_fallback_and_cws_sync() {
    let js = app_js();
    let css = read_ui_asset("assets/ui/styles.css");

    // 1. Fullscreen CSS must collapse top chrome and resize handles cleanly
    assert!(
        css.contains("html.is-fullscreen {")
            && css.contains("html.is-fullscreen .apple-bar {")
            && css.contains("html.is-fullscreen .rz {"),
        "styles.css must define html.is-fullscreen rules collapsing .apple-bar, .rz, and --bar-height"
    );

    // 2. __singularitySyncWeb must handle live CWS install/uninstall/toggle events and toasts
    assert!(
        js.contains("if (msg.extensions_changed || msg.cws_extension_event)")
            && js.contains("msg.cws_toast"),
        "app.js __singularitySyncWeb must refresh extensions and display CWS toasts on live CWS changes"
    );

    // 3. All 3 extension surfaces must use buildExtensionIconNode
    let icon_helpers = slice_between(
        &js,
        "function getExtensionIconSrc(ext) {",
        "function openExtensionPopupUI(ext, anchorEl, openOptions) {",
    );
    assert!(
        js.matches("buildExtensionIconNode(").count() >= 4,
        "app.js must define and use buildExtensionIconNode across popover, pinned toolbar, and settings surfaces"
    );

    // 4. Node behavioral test of getExtensionIconSrc & buildExtensionIconNode (data URL, fallback URL, onerror replacement)
    let probe = format!(
        r#"
"use strict";
const assert = require("assert");

function makeNode(tag) {{
  const listeners = {{}};
  const node = {{
    tagName: tag.toUpperCase(),
    attrs: {{}},
    style: {{ cssText: "" }},
    className: "",
    textContent: "",
    children: [],
    parentNode: null,
    setAttribute(k, v) {{ this.attrs[k] = v; }},
    appendChild(ch) {{ ch.parentNode = this; this.children.push(ch); return ch; }},
    addEventListener(evt, fn) {{ (listeners[evt] = listeners[evt] || []).push(fn); }},
    dispatchEvent(evt) {{ for (const fn of (listeners[evt] || [])) fn(); }},
    replaceWith(rep) {{
      if (!this.parentNode) return;
      const idx = this.parentNode.children.indexOf(this);
      if (idx >= 0) {{
        rep.parentNode = this.parentNode;
        this.parentNode.children[idx] = rep;
        this.parentNode = null;
      }}
    }}
  }};
  return node;
}}

global.document = {{
  createElement: (tag) => makeNode(tag),
  createElementNS: (_ns, tag) => makeNode(tag),
  createTextNode: (txt) => ({{ nodeType: 3, textContent: txt, parentNode: null }}),
}};

{icon_helpers}

// A. Inline icon_data_url takes priority over /api/extensions/icon
const extInline = {{ id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", name: "Shazam", version: "2.4", has_icon: true, icon_data_url: "data:image/png;base64,iVBORw0KGgo=" }};
assert.strictEqual(getExtensionIconSrc(extInline), "data:image/png;base64,iVBORw0KGgo=");

// B. Fallback URL includes cache-busting version when icon_data_url is absent
const extUrl = {{ id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", name: "Dark Reader", version: "4.9.1", has_icon: true }};
assert.strictEqual(getExtensionIconSrc(extUrl), "/api/extensions/icon?id=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb&v=4.9.1");

// C. Missing icon returns clean puzzle fallback (never broken <img>)
const extNone = {{ id: "cccccccccccccccccccccccccccccccc", name: "NoIcon", has_icon: false }};
const noneNode = buildExtensionIconNode(extNone, 18, "puzzle");
assert.strictEqual(noneNode.tagName, "SPAN");

// D. Popover img error replaces broken <img> with puzzle SVG span
const popContainer = makeNode("div");
const popImg = buildExtensionIconNode(extUrl, 18, "puzzle");
popContainer.appendChild(popImg);
assert.strictEqual(popImg.tagName, "IMG");
popImg.dispatchEvent("error");
assert.strictEqual(popContainer.children.length, 1);
assert.strictEqual(popContainer.children[0].tagName, "SPAN");

// E. Toolbar img error replaces broken <img> with letter fallback span
const barContainer = makeNode("button");
const barImg = buildExtensionIconNode(extUrl, 16, "toolbar");
barContainer.appendChild(barImg);
barImg.dispatchEvent("error");
assert.strictEqual(barContainer.children[0].className, "ext-pin-fallback");
assert.strictEqual(barContainer.children[0].textContent, "D");

// F. Settings img error sets parent fallback initial text cleanly
const setContainer = makeNode("div");
const setImg = buildExtensionIconNode(extUrl, 24, "settings");
setContainer.appendChild(setImg);
setImg.dispatchEvent("error");
assert.strictEqual(setContainer.textContent, "D");

console.log("V3042_EXTENSION_ICONS_OK");
"#
    );

    let out = run_node_script(&probe).expect("node execution for v3.0.42 extension icon test");
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("V3042_EXTENSION_ICONS_OK"),
        "v3.0.42 extension icon Node test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_v3043_darkreader_lock_and_ui_extension_style_guard() {
    let head = read_ui_asset("assets/ui/head.html");
    let css = read_ui_asset("assets/ui/styles.css");
    let js = app_js();

    // 1. Official Dark Reader lock meta tag + Chromium Force Dark opt-out for dark surfaces
    assert!(
        head.contains("<meta name=\"darkreader-lock\">"),
        "head.html must declare <meta name=\"darkreader-lock\"> so Dark Reader never alters Singularity UI"
    );
    assert!(
        css.contains("html:not([data-surface=\"soleil_light\"]) {\n    color-scheme: dark only;\n  }"),
        "styles.css must set color-scheme: dark only on non-light UI surfaces"
    );

    // 2. Runtime Node behavioral test of UI shell extension style purge guard
    let guard_fns = slice_between(
        &js,
        "function isExtensionInjectedUiStyleNode(node) {",
        "(function installUiShellExtensionStyleGuard()",
    );
    let probe = format!(
        r#"
"use strict";
const assert = require("assert");

function makeNode(tag, opts) {{
  const o = opts || {{}};
  const attrs = Object.assign({{}}, o.attrs || {{}});
  const cls = String(o.className || "");
  const clsSet = new Set(cls.split(/\s+/).filter(Boolean));
  const node = {{
    nodeType: 1,
    tagName: tag.toUpperCase(),
    className: cls,
    classList: {{ contains: (c) => clsSet.has(c) }},
    removed: false,
    getAttribute: (k) => (Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null),
    getAttributeNames: () => Object.keys(attrs),
    removeAttribute: (k) => {{ delete attrs[k]; }},
    remove() {{ this.removed = true; }},
    children: o.children || [],
  }};
  return node;
}}

{guard_fns}

const ownStyle = makeNode("style");
const drLockMeta = makeNode("meta", {{ attrs: {{ name: "darkreader-lock" }} }});
const drStyle1 = makeNode("style", {{ className: "darkreader darkreader--fallback" }});
const drStyle2 = makeNode("style", {{ className: "darkreader darkreader--sync" }});
const drMeta = makeNode("meta", {{ attrs: {{ name: "darkreader", content: "abc" }} }});
const extLink = makeNode("link", {{ attrs: {{ rel: "stylesheet", href: "chrome-extension://eimadpbcbfnmbkopoojfekhnkhdbieeh/inject.css" }} }});
const ownLink = makeNode("link", {{ attrs: {{ rel: "icon", href: "/favicon.ico" }} }});
const rootDrStyle = makeNode("style", {{ className: "darkreader" }});

const fakeDoc = {{
  head: {{ children: [ownStyle, drLockMeta, drStyle1, drStyle2, drMeta, extLink, ownLink] }},
  documentElement: makeNode("html", {{
    attrs: {{ lang: "en", "data-theme": "singularity", "data-darkreader-mode": "dynamic", "data-darkreader-scheme": "dark" }},
    children: [rootDrStyle],
  }}),
}};

const count = purgeExtensionInjectedUiStyles(fakeDoc);
assert.strictEqual(count, 7, "Expected 5 injected extension nodes + 2 data-darkreader-* attrs removed, got " + count);
assert.strictEqual(ownStyle.removed, false, "Singularity own <style> must never be removed");
assert.strictEqual(drLockMeta.removed, false, "<meta name=\"darkreader-lock\"> must never be removed");
assert.strictEqual(ownLink.removed, false, "Local UI <link> must never be removed");
assert.strictEqual(drStyle1.removed, true);
assert.strictEqual(drStyle2.removed, true);
assert.strictEqual(drMeta.removed, true);
assert.strictEqual(extLink.removed, true);
assert.strictEqual(rootDrStyle.removed, true);
assert.strictEqual(fakeDoc.documentElement.getAttribute("data-darkreader-mode"), null);
assert.strictEqual(fakeDoc.documentElement.getAttribute("data-darkreader-scheme"), null);
assert.strictEqual(fakeDoc.documentElement.getAttribute("data-theme"), "singularity");

console.log("V3043_UI_EXTENSION_ISOLATION_OK");
"#
    );

    let out = run_node_script(&probe).expect("node execution for v3.0.43 UI style guard test");
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("V3043_UI_EXTENSION_ISOLATION_OK"),
        "v3.0.43 UI extension style guard Node test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_v3044_ext_popup_measure_and_prism_ui_behavior() {
    let body = read_ui_asset("assets/ui/body.html");
    let js = app_js();
    let cef_src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/cef_runtime.rs"),
    )
    .expect("read cef_runtime.rs")
    .replace("\r\n", "\n");

    // 1. Native Prism UI wiring in body.html & app.js
    for needle in [
        "id=\"btn-dl-prism-toggle\"",
        "id=\"btn-dl-prism-install\"",
        "id=\"btn-dl-prism-open\"",
        "id=\"gen-prism-status-val\"",
    ] {
        assert!(body.contains(needle), "body.html must contain {needle}");
    }
    for needle in [
        "/api/downloads/prism/status",
        "/api/downloads/prism/install",
        "/api/downloads/prism/toggle",
        "/api/downloads/prism/open",
        "/api/downloads/prism/send",
        "Download link with Prism",
        "Télécharger le lien avec Prism",
        "msg.prism_download_handoff",
    ] {
        assert!(js.contains(needle), "app.js must contain {needle}");
    }

    // 2. Runtime Node behavioral test of the REAL extracted `measureAndEmit` from cef_runtime.rs
    let raw_measure_block = slice_between(
        &cef_src,
        "let lastW = 0;\n  let lastH = 0;\n  let lastDpr = 0;",
        "const scheduleMeasure = () => {{",
    );
    let measure_js = raw_measure_block
        .replace("{{", "{")
        .replace("}}", "}");

    let probe = format!(
        r#"
"use strict";
const assert = require("assert");

function runScenario(cfg) {{
  const emitted = [];
  const sendOp = (op) => emitted.push(op);
  const styles = new Map();
  const makeEl = (spec) => {{
    const el = {{
      nodeType: 1,
      tagName: (spec.tag || "DIV").toUpperCase(),
      offsetWidth: spec.offW || 0,
      offsetHeight: spec.offH || 0,
      scrollWidth: spec.scrollW || spec.offW || 0,
      scrollHeight: spec.scrollH || spec.offH || 0,
      innerText: spec.text || "",
      textContent: spec.text || "",
      children: (spec.children || []).map(makeEl),
      getBoundingClientRect: () => ({{
        left: spec.left || 0,
        top: spec.top || 0,
        right: spec.right != null ? spec.right : ((spec.left || 0) + (spec.rectW != null ? spec.rectW : (spec.offW || 0))),
        bottom: spec.bottom != null ? spec.bottom : ((spec.top || 0) + (spec.rectH != null ? spec.rectH : (spec.offH || 0))),
        width: spec.rectW != null ? spec.rectW : (spec.offW || 0),
        height: spec.rectH != null ? spec.rectH : (spec.offH || 0),
      }}),
      querySelector: () => spec.media || null,
    }};
    styles.set(el, Object.assign({{
      display: "block",
      visibility: "visible",
      width: "auto",
      height: "auto",
      minWidth: "0px",
      minHeight: "0px",
      paddingLeft: "0px",
      paddingRight: "0px",
      paddingTop: "0px",
      paddingBottom: "0px",
      marginLeft: "0px",
      marginRight: "0px",
      marginTop: "0px",
      marginBottom: "0px",
    }}, spec.cs || {{}}));
    return el;
  }};

  const html = makeEl(cfg.html || {{ tag: "HTML", offW: cfg.vw, offH: cfg.vh }});
  const body = makeEl(cfg.body);
  const window = {{ innerWidth: cfg.vw, innerHeight: cfg.vh, devicePixelRatio: cfg.dpr || 1 }};
  const document = {{ documentElement: html, body }};
  const getComputedStyle = (el) => styles.get(el) || {{}};

  const runner = new Function("window", "document", "getComputedStyle", "sendOp", `
    ${{cfg.code}}
    measureAndEmit();
    if (typeof cfgOnSecond === "function") {{}}
    return {{ measureAndEmit }};
  `);
  const api = runner(window, document, getComputedStyle, sendOp);
  return {{ emitted, api, window, body, styles }};
}}

const code = {code_json};

// Scenario A: Empty Proton Pass React shell before mount -> MUST NOT emit 240x180!
const emptyProton = runScenario({{
  code,
  vw: 440,
  vh: 600,
  dpr: 1,
  body: {{ tag: "BODY", offW: 440, offH: 0, text: "", children: [{{ tag: "DIV", offW: 440, offH: 0 }}] }},
}});
assert.strictEqual(emptyProton.emitted.length, 0, "Empty SPA shell must NOT emit premature resize");

// Scenario B: Mounted Proton Pass fluid SPA (width: 100% inside 440x600) -> stays 440 wide (NEVER 240)!
const mountedProton = runScenario({{
  code,
  vw: 440,
  vh: 600,
  dpr: 1,
  body: {{
    tag: "BODY", offW: 440, offH: 600, text: "Proton Pass",
    children: [{{ tag: "DIV", offW: 440, offH: 600 }}]
  }},
}});
assert.strictEqual(mountedProton.emitted.length, 1);
assert.deepStrictEqual(mountedProton.emitted[0], {{ op: "sg_ext_resize", width: 440, height: 600, dpr: 1 }});

// Scenario C: uBlock Origin Lite fixed 273x374 inside 440x600 -> exact 273x374, dpr 1.0 (zero black strip!)
const ubol = runScenario({{
  code,
  vw: 440,
  vh: 600,
  dpr: 1,
  body: {{
    tag: "BODY", offW: 273, offH: 374, text: "uBlock Origin Lite",
    cs: {{ width: "273px", height: "374px" }},
    children: [{{ tag: "DIV", offW: 273, offH: 374 }}]
  }},
}});
assert.strictEqual(ubol.emitted.length, 1);
assert.deepStrictEqual(ubol.emitted[0], {{ op: "sg_ext_resize", width: 273, height: 374, dpr: 1 }});

// Scenario D: Shazam 420x251 with body padding 10px (stretching body) -> must NOT double-count left padding!
const shazam = runScenario({{
  code,
  vw: 440,
  vh: 600,
  dpr: 1.25,
  body: {{
    tag: "BODY", offW: 440, offH: 600, text: "Click to Shazam",
    cs: {{ paddingLeft: "10px", paddingRight: "10px", paddingTop: "10px", paddingBottom: "10px" }},
    children: [{{ tag: "DIV", left: 10, top: 10, offW: 400, offH: 231 }}]
  }},
}});
assert.strictEqual(shazam.emitted.length, 1);
assert.deepStrictEqual(shazam.emitted[0], {{ op: "sg_ext_resize", width: 420, height: 251, dpr: 1.25 }});

// Scenario E: Dark Reader fixed 276x580 -> exact 276x580
const dr = runScenario({{
  code,
  vw: 440,
  vh: 600,
  dpr: 1,
  html: {{ tag: "HTML", offW: 276, offH: 580, cs: {{ width: "276px", height: "580px" }} }},
  body: {{
    tag: "BODY", offW: 276, offH: 580, text: "Dark Reader gofile.io",
    cs: {{ width: "276px", height: "580px" }},
    children: [{{ tag: "DIV", offW: 276, offH: 580 }}]
  }},
}});
assert.strictEqual(dr.emitted.length, 1);
assert.deepStrictEqual(dr.emitted[0], {{ op: "sg_ext_resize", width: 276, height: 580, dpr: 1 }});

console.log("V3044_EXT_POPUP_AND_PRISM_OK");
"#,
        code_json = serde_json::to_string(&measure_js).unwrap()
    );

    let out = run_node_script(&probe).expect("node execution for v3.0.44 measureAndEmit test");
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("V3044_EXT_POPUP_AND_PRISM_OK"),
        "v3.0.44 measureAndEmit Node test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_v3045_dark_reader_popup_sizing_worker_shim_and_progressive_unload() {
    let js = app_js();
    let cef_src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/cef_runtime.rs"),
    )
    .expect("read cef_runtime.rs")
    .replace("\r\n", "\n");

    // 1. UI copy & controls for progressive 3-stage freezing/saved state
    for needle in [
        "Geler l'onglet (0 % CPU · instantané)",
        "Freeze tab (0% CPU · instant)",
        "case \"freeze_tab\":",
        "sauvegardé",
        "gelé",
    ] {
        assert!(js.contains(needle), "app.js must contain {needle}");
    }

    // 2. Extract real popup measure + 2-rAF settle logic from cef_runtime.rs
    let raw_popup_resize = slice_between(
        &cef_src,
        "let lastW = 0;\n  let lastH = 0;\n  let lastDpr = 0;",
        "const attachObservers = () => {{",
    );
    let popup_resize_js = raw_popup_resize.replace("{{", "{").replace("}}", "}");

    // 3. Extract real worker shim body strictly from build_extension_worker_shim_js
    let worker_fn_src = slice_between(
        &cef_src,
        "fn build_extension_worker_shim_js(",
        "fn ensure_ext_worker_sync_thread()",
    );
    let raw_worker_shim = slice_between(
        worker_fn_src,
        "r#\"(function(){{",
        "url_json = url_json,",
    );
    let raw_worker_shim = raw_worker_shim
        .strip_prefix("r#\"")
        .unwrap_or(raw_worker_shim);
    let raw_worker_shim = raw_worker_shim
        .rsplit_once("\"#")
        .map(|(head, _)| head)
        .unwrap_or(raw_worker_shim);
    let worker_shim_tpl = raw_worker_shim
        .replace("{{", "{")
        .replace("}}", "}");

    // 4. Extract real progressive sweep logic from app.js
    let sweep_fn = slice_between(
        &js,
        "function maxActiveBackgroundTabsForMode()",
        "function unloadInactiveTabsNow()",
    );

    let probe = format!(
        r#"
"use strict";
const assert = require("assert");

// A) Dark Reader 276x580 body with margin: 0 auto + overflow: hidden + offscreen slide-in panels
function makeStyleMock(spec, styles) {{
  const el = {{
    nodeType: 1,
    tagName: (spec.tag || "DIV").toUpperCase(),
    offsetWidth: spec.offW || 0,
    offsetHeight: spec.offH || 0,
    scrollWidth: spec.scrollW || spec.offW || 0,
    scrollHeight: spec.scrollH || spec.offH || 0,
    innerText: spec.text || "",
    textContent: spec.text || "",
    children: (spec.children || []).map((c) => makeStyleMock(c, styles)),
    getBoundingClientRect: () => ({{
      left: spec.left || 0,
      top: spec.top || 0,
      right: spec.right != null ? spec.right : ((spec.left || 0) + (spec.rectW != null ? spec.rectW : (spec.offW || 0))),
      bottom: spec.bottom != null ? spec.bottom : ((spec.top || 0) + (spec.rectH != null ? spec.rectH : (spec.offH || 0))),
      width: spec.rectW != null ? spec.rectW : (spec.offW || 0),
      height: spec.rectH != null ? spec.rectH : (spec.offH || 0),
    }}),
    querySelector: () => null,
  }};
  styles.set(el, Object.assign({{
    display: "block",
    visibility: "visible",
    opacity: "1",
    position: "static",
    overflow: "visible",
    overflowX: "visible",
    overflowY: "visible",
    width: "auto",
    height: "auto",
    minWidth: "0px",
    minHeight: "0px",
    paddingLeft: "0px",
    paddingRight: "0px",
    paddingTop: "0px",
    paddingBottom: "0px",
    marginLeft: "0px",
    marginRight: "0px",
    marginTop: "0px",
    marginBottom: "0px",
  }}, spec.cs || {{}}));
  return el;
}}

const popupResizeCode = {popup_code_json};
{{
  const emitted = [];
  const styles = new Map();
  const html = makeStyleMock({{ tag: "HTML", offW: 440, offH: 600, scrollH: 840, cs: {{ overflowX: "hidden", overflowY: "hidden" }} }}, styles);
  const body = makeStyleMock({{
    tag: "BODY",
    left: 82,
    right: 358,
    offW: 276,
    offH: 580,
    scrollH: 840,
    text: "Dark Reader gofile.io",
    cs: {{
      width: "276px",
      height: "580px",
      marginLeft: "82px",
      marginRight: "82px",
      overflow: "hidden",
      overflowX: "hidden",
      overflowY: "hidden",
    }},
    children: [
      {{ tag: "DIV", left: 82, top: 0, offW: 276, offH: 580, cs: {{ overflow: "hidden" }} }},
      // Offscreen slide-in News/Settings panel positioned below 580px (caused 680px inflation in v3.0.44!)
      {{ tag: "DIV", left: 82, top: 580, offW: 276, offH: 260, cs: {{ position: "absolute" }} }},
      // Fullscreen fixed backdrop and invisible opacity:0 overlay
      {{ tag: "DIV", left: 0, top: 0, offW: 440, offH: 600, cs: {{ position: "fixed" }} }},
      {{ tag: "DIV", left: 0, top: 0, offW: 440, offH: 650, cs: {{ opacity: "0" }} }},
    ],
  }}, styles);
  const rafQueue = [];
  const requestAnimationFrame = (cb) => {{ rafQueue.push(cb); return rafQueue.length; }};
  const window = {{ innerWidth: 440, innerHeight: 600, devicePixelRatio: 1 }};
  const document = {{ documentElement: html, body }};
  const getComputedStyle = (el) => styles.get(el) || {{}};
  const sendOp = (op) => emitted.push(op);

  const run = new Function("window", "document", "getComputedStyle", "requestAnimationFrame", "sendOp", `
    ${{popupResizeCode}}
    scheduleInitialSettle();
    return {{ computePopupSize, rafQueueLen: () => 0 }};
  `);
  run(window, document, getComputedStyle, requestAnimationFrame, sendOp);

  // Frame 1: first measurement (276x580), not yet settled -> MUST NOT emit yet!
  assert.strictEqual(emitted.length, 0, "must not emit before 2-rAF settle");
  assert.strictEqual(rafQueue.length, 1);
  rafQueue.shift()();
  assert.strictEqual(emitted.length, 0, "single frame must wait for confirmation frame");
  assert.strictEqual(rafQueue.length, 1);

  // Frame 2: second consecutive frame agrees at 276x580 -> emits ONCE with ready: true!
  rafQueue.shift()();
  assert.strictEqual(emitted.length, 1, "must emit exactly once when settled");
  assert.deepStrictEqual(emitted[0], {{ op: "sg_ext_resize", width: 276, height: 580, dpr: 1, ready: true }});

  // A2) 2nd open pre-sized from cache (vw=276, vh=580) with shorter inner child during mount must STILL hold 276x580!
  const styles2 = new Map();
  const html2 = makeStyleMock({{ tag: "HTML", offW: 276, offH: 580, cs: {{ overflow: "hidden" }} }}, styles2);
  const body2 = makeStyleMock({{
    tag: "BODY",
    offW: 276,
    offH: 580,
    text: "Dark Reader",
    cs: {{ width: "276px", height: "580px", overflow: "hidden", overflowX: "hidden", overflowY: "hidden" }},
    children: [{{ tag: "DIV", offW: 276, offH: 420 }}],
  }}, styles2);
  const res2 = new Function("window", "document", "getComputedStyle", "sendOp", `
    ${{popupResizeCode}}
    return computePopupSize();
  `)({{ innerWidth: 276, innerHeight: 580, devicePixelRatio: 1 }}, {{ documentElement: html2, body: body2 }}, (el) => styles2.get(el) || {{}}, () => {{}});
  assert.deepStrictEqual(res2, {{ width: 276, height: 580, dpr: 1 }});
}}

// B) Worker shim lazy chrome.tabs repatch (SW_SHIM_MARK) + filterTabs active fallback + sender.tab alignment
{{
  const workerTpl = {worker_tpl_json};
  const makeWorkerCode = (tabId, url, title, audible, allTabs) =>
    workerTpl
      .replace("{{url_json}}", JSON.stringify(url))
      .replace("{{title_json}}", JSON.stringify(title))
      .replace("{{tid}}", String(tabId))
      .replace("{{audible_json}}", audible ? "true" : "false")
      .replace("{{all_tabs_json}}", JSON.stringify(allTabs));

  const g = {{}};
  const chrome = {{}}; // Initially NO chrome.tabs (simulating waitingForDebugger pause!)
  // Pass 1: runs before chrome.tabs exists
  new Function("globalThis", "chrome", "browser", "self", makeWorkerCode(1, "", "", false, []))(g, chrome, undefined, g);

  // Now Chromium initializes chrome.tabs lazily (returning broken Alloy about:blank natively)
  let onMsgHandler = null;
  chrome.tabs = {{
    query: (_q, cb) => cb([{{ id: 999, url: "about:blank", active: true }}]),
    get: (_id, cb) => cb(null),
  }};
  chrome.windows = {{
    getAll: (_o, cb) => cb([]),
  }};
  chrome.runtime = {{
    onMessage: {{
      addListener: (fn) => {{ onMsgHandler = fn; }},
    }},
  }};

  // Pass 2: urgent sync before Dark Reader popup opens -> MUST lazily repatch chrome.tabs!
  const allTabs = [{{ tab_id: 7, url: "https://gofile.io/d/abc123", title: "Gofile", active: false, audible: false, pinned: false }}];
  new Function("globalThis", "chrome", "browser", "self", makeWorkerCode(7, "https://gofile.io/d/abc123", "Gofile", false, allTabs))(g, chrome, undefined, g);

  let queried = null;
  chrome.tabs.query({{ active: true, lastFocusedWindow: true }}, (res) => {{ queried = res; }});
  assert.ok(Array.isArray(queried) && queried.length === 1, "worker chrome.tabs.query must return active tab after lazy repatch");
  assert.strictEqual(queried[0].url, "https://gofile.io/d/abc123", "Dark Reader must receive real gofile.io URL, never about:blank");
  assert.strictEqual(queried[0].id, 7);

  // Content script sender with Chromium internal tab id 9999 must align to Singularity tab id 7
  let receivedSender = null;
  chrome.runtime.onMessage.addListener((_msg, sender) => {{ receivedSender = sender; }});
  onMsgHandler({{ type: "cs-frame-connect" }}, {{ url: "https://gofile.io/d/abc123", tab: {{ id: 9999 }} }}, () => {{}});
  assert.strictEqual(receivedSender.tab.id, 7, "content script sender.tab.id must align with Singularity tab id");
}}

// C) Progressive 3-stage sweep in Normal/Medium mode (maxBg = 6, maxTotalLiveBg = 12)
{{
  let tabUnloadMode = "medium";
  let tabUnloadEffectiveSeconds = 900;
  let powerSaverMode = false;
  let activeTabId = 1;
  let visualRegistryState = {{}};
  const frozenIpc = [];
  const unloadedIpc = [];
  function isInternalUiUrl(u) {{ return !u || u.startsWith("singularity://"); }}
  function sendNativeIpc(msg) {{
    if (msg.cmd === "freeze_tab") frozenIpc.push(msg.tab_id);
    if (msg.cmd === "unload_tab") unloadedIpc.push(msg.tab_id);
  }}
  function renderTabs() {{}}

  const now = Date.now();
  var tabs = [{{ id: 1, url: "https://active.example", lastActiveAt: now, unloaded: false, frozen: false }}];
  // 8 recent background tabs (all < 15m threshold, > maxBg=6): oldest 2 must FREEZE first (NOT unload!)
  for (let i = 2; i <= 9; i++) {{
    tabs.push({{ id: i, url: `https://site-${{i}}.example`, lastActiveAt: now - (10 - i) * 5000, unloaded: false, frozen: false }});
  }}

  const runSweep = new Function("tabs", "activeTabId", "tabUnloadMode", "tabUnloadEffectiveSeconds", "powerSaverMode", "visualRegistryState", "isInternalUiUrl", "sendNativeIpc", "renderTabs", `
    {sweep_fn}
    sweepInactiveTabsForRam();
  `);
  runSweep(tabs, activeTabId, tabUnloadMode, tabUnloadEffectiveSeconds, powerSaverMode, visualRegistryState, isInternalUiUrl, sendNativeIpc, renderTabs);

  assert.strictEqual(unloadedIpc.length, 0, "8 background tabs in Medium mode must freeze progressively without unloading any tab");
  assert.ok(frozenIpc.includes(2) && frozenIpc.includes(3), "oldest 2 excess background tabs must enter Stage-2 zero-reload freeze");
  assert.strictEqual(tabs.find(t => t.id === 2).frozen, true);
  assert.strictEqual(tabs.find(t => t.id === 2).unloaded, false);
}}

console.log("V3045_ALL_BEHAVIORAL_OK");
"#,
        popup_code_json = serde_json::to_string(&popup_resize_js).unwrap(),
        worker_tpl_json = serde_json::to_string(&worker_shim_tpl).unwrap(),
        sweep_fn = sweep_fn,
    );

    let out = run_node_script(&probe).expect("node execution for v3.0.45 behavioral test");
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("V3045_ALL_BEHAVIORAL_OK"),
        "v3.0.45 Node behavioral test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_v3049_proton_trap_proxy_and_shazam_tabcapture_burst_behavioral() {
    let cef_src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/cef_runtime.rs"),
    )
    .expect("read cef_runtime.rs")
    .replace("\r\n", "\n");

    let tab_cap_raw = slice_between(
        &cef_src,
        "const TAB_CAPTURE_MEDIA_SHIM_JS: &str = r#\"",
        "\"#;\n\n/// Native 1-Click Chrome Web Store bridge",
    );
    let tab_cap_raw = tab_cap_raw
        .strip_prefix("const TAB_CAPTURE_MEDIA_SHIM_JS: &str = r#\"")
        .unwrap_or(tab_cap_raw);

    let worker_fn_src = slice_between(
        &cef_src,
        "fn build_extension_worker_shim_js(",
        "fn ensure_ext_worker_sync_thread()",
    );
    let raw_worker_shim = slice_between(worker_fn_src, "r#\"(function(){{", "url_json = url_json,");
    let raw_worker_shim = raw_worker_shim
        .strip_prefix("r#\"")
        .unwrap_or(raw_worker_shim);
    let raw_worker_shim = raw_worker_shim
        .rsplit_once("\"#")
        .map(|(head, _)| head)
        .unwrap_or(raw_worker_shim);
    let worker_shim_tpl = raw_worker_shim.replace("{{", "{").replace("}}", "}");

    let popup_fn_src = slice_between(
        &cef_src,
        "fn build_extension_popup_shim_js(",
        "const PASSIVE_PASSWORD_FORM_OBSERVER_JS: &str =",
    );
    let raw_popup_shim = slice_between(
        popup_fn_src,
        "r#\"(function(){{",
        "format!(\"{}\\n{}\", popup_shim, TAB_CAPTURE_MEDIA_SHIM_JS)",
    );
    let raw_popup_shim = raw_popup_shim
        .strip_prefix("r#\"")
        .unwrap_or(raw_popup_shim);
    let raw_popup_shim = raw_popup_shim
        .rsplit_once("\"#")
        .map(|(head, _)| head)
        .unwrap_or(raw_popup_shim);
    let popup_shim_tpl = raw_popup_shim.replace("{{", "{").replace("}}", "}");

    let probe = format!(
        r#"
"use strict";
const assert = require("assert");

const tabCapJs = {tab_cap_json};
const workerTpl = {worker_tpl_json};
const popupTpl = {popup_tpl_json};

const workerJs = workerTpl
  .replace("{{url_json}}", JSON.stringify("https://www.youtube.com/watch?v=test"))
  .replace("{{title_json}}", JSON.stringify("YT"))
  .replace("{{tid}}", "42")
  .replace("{{audible_json}}", "true")
  .replace("{{all_tabs_json}}", "[]");

const popupJs = popupTpl
  .replace("{{enable_auto_resize_json}}", "false")
  .replace("{{tab_id_json}}", "42")
  .replace("{{tab_url_json}}", JSON.stringify("https://www.youtube.com/watch?v=test"))
  .replace("{{tab_title_json}}", JSON.stringify("YT"))
  .replace("{{tab_audible_json}}", "true")
  .replace("{{all_tabs_json}}", "[]");

// Verify all three real templates parse cleanly
new Function(tabCapJs);
new Function(workerJs);
new Function(popupJs);

const manifest = {{
  manifest_version: 3,
  permissions: ["activeTab", "alarms", "scripting", "storage"],
  host_permissions: ["https://*/*", "http://*/*"],
  optional_permissions: ["clipboardRead"]
}};

const makeNs = () => ({{
  runtime: {{
    id: "ghmbeldphafepmbegfdlkpapadhbakde",
    getManifest: () => manifest,
    onMessage: {{ addListener() {{}} }},
    onConnect: {{ addListener() {{}} }},
  }},
  storage: {{
    local: {{ get: (_k, cb) => cb && cb({{}}) }},
    onChanged: {{ addListener() {{}} }},
  }},
  tabs: {{ query: (_q, cb) => cb && cb([]) }},
  permissions: {{
    getAll: (cb) => {{ const r = {{ permissions: ["storage"], origins: [] }}; if (cb) cb(r); return Promise.resolve(r); }},
    contains: (_q, cb) => {{ if (cb) cb(false); return Promise.resolve(false); }},
    remove: (_q, cb) => {{ if (cb) cb(true); return Promise.resolve(true); }},
  }},
}});

const makeTrap = (t, counter) => new Proxy(t, {{
  get() {{ counter.hits++; return undefined; }},
  set() {{ return false; }}
}});
const ORIGINS = ["https://account.proton.me/*", "https://pass.proton.me/*"];

(async () => {{
  // 1) Proton Pass SW: full trap Proxy on globalThis.chrome & browser + __sgSwRepatch() tab-switch nudge
  //    CRITICAL: do NOT pass chrome/browser as local Function parameters, otherwise globalThis mutations
  //    would be shadowed and the trap Proxy would never be exercised!
  {{
    const realChrome = makeNs();
    const realBrowser = makeNs();
    const g = {{ chrome: realChrome, browser: realBrowser }};
    new Function("globalThis", "self", workerJs)(g, g);
    const rk = g.browser;
    assert.strictEqual(await rk.permissions.contains({{ origins: ORIGINS }}), true);
    const allShape = await rk.permissions.getAll();
    assert.strictEqual(Object.prototype.hasOwnProperty.call(allShape, "hasManifest"), false, "permissions.getAll() must not leak internal hasManifest");
    const fullCounter = {{ hits: 0 }};
    g.chrome = makeTrap(realChrome, fullCounter);
    g.browser = makeTrap(realBrowser, fullCounter);
    g.__sgSwRepatch();
    assert.ok(fullCounter.hits > 0, "SW full trap Proxy must actually be hit during __sgSwRepatch()");
    assert.strictEqual(await rk.permissions.contains({{ origins: ORIGINS }}), true, "SW rk.permissions.contains must stay true after full trap Proxy + nudge");

    // Partial trap Proxy hiding permissions while keeping runtime visible must also not punch through!
    const partialBrowser = makeNs();
    const g2 = {{ chrome: makeNs(), browser: partialBrowser }};
    new Function("globalThis", "self", workerJs)(g2, g2);
    const partialCounter = {{ hits: 0 }};
    g2.browser = new Proxy(partialBrowser, {{
      get(t, k) {{
        if (k === "permissions") {{ partialCounter.hits++; return undefined; }}
        return t[k];
      }}
    }});
    g2.__sgSwRepatch();
    assert.ok(partialCounter.hits > 0, "SW partial trap Proxy must actually be hit during __sgSwRepatch()");
    assert.strictEqual(await partialBrowser.permissions.contains({{ origins: ORIGINS }}), true, "SW partial trap Proxy must not punch through permissions");
  }}

  // 2) Proton Pass Popup: full + partial trap Proxy + __sgRepatchExtApi()
  {{
    const pChrome = makeNs();
    const pBrowser = makeNs();
    const pg = {{ chrome: pChrome, browser: pBrowser, window: {{ addEventListener() {{}} }}, document: {{ addEventListener() {{}} }} }};
    new Function("globalThis", "window", "document", popupJs)(pg, pg.window, pg.document);
    pg.__sgRepatchExtApi();
    const hf = pg.browser;
    assert.strictEqual(await hf.permissions.contains({{ origins: ORIGINS }}), true);
    const pAllShape = await hf.permissions.getAll();
    assert.strictEqual(Object.prototype.hasOwnProperty.call(pAllShape, "hasManifest"), false, "popup permissions.getAll() must not leak internal hasManifest");
    const popupFullCounter = {{ hits: 0 }};
    pg.chrome = makeTrap(pChrome, popupFullCounter);
    pg.browser = makeTrap(pBrowser, popupFullCounter);
    pg.__sgRepatchExtApi();
    assert.ok(popupFullCounter.hits > 0, "Popup full trap Proxy must actually be hit during __sgRepatchExtApi()");
    assert.strictEqual(await hf.permissions.contains({{ origins: ORIGINS }}), true, "Popup hf.permissions.contains must stay true after full trap Proxy + repatch");

    // Partial trap Proxy on Popup hiding permissions while exposing runtime
    const pPartialBrowser = makeNs();
    const pg2 = {{ chrome: makeNs(), browser: pPartialBrowser, window: {{ addEventListener() {{}} }}, document: {{ addEventListener() {{}} }} }};
    new Function("globalThis", "window", "document", popupJs)(pg2, pg2.window, pg2.document);
    pg2.__sgRepatchExtApi();
    const popupPartialCounter = {{ hits: 0 }};
    pg2.browser = new Proxy(pPartialBrowser, {{
      get(t, k) {{
        if (k === "permissions") {{ popupPartialCounter.hits++; return undefined; }}
        return t[k];
      }}
    }});
    pg2.__sgRepatchExtApi();
    assert.ok(popupPartialCounter.hits > 0, "Popup partial trap Proxy must actually be hit during __sgRepatchExtApi()");
    assert.strictEqual(await pPartialBrowser.permissions.contains({{ origins: ORIGINS }}), true, "Popup partial trap Proxy must not punch through permissions");
  }}

  // 3) Shazam tabCapture.capture: starts WASAPI immediately, delivers after ~220ms (surviving mount stopRecording burst),
  //    and delivers null cleanly if pagehide stops the capture before 220ms!
  {{
    const timers = [];
    const bridgeOps = [];
    const pagehideListeners = [];
    class FakeAudioContext {{
      constructor() {{ this.state = "running"; this.sampleRate = 48000; this.currentTime = 0; }}
      createMediaStreamDestination() {{
        return {{ stream: {{ getTracks: () => [{{ stop() {{}} }}], getAudioTracks: () => [{{ stop() {{}} }}] }} }};
      }}
      close() {{ this.state = "closed"; return Promise.resolve(); }}
    }}
    const g = {{
      location: {{ href: "chrome-extension://mmioliijnhnoblpgimnlajmefafdfilb/popup.html" }},
      AudioContext: FakeAudioContext,
      addEventListener: (ev, fn) => {{ if (ev === "pagehide") pagehideListeners.push(fn); }},
      setTimeout: (fn, ms) => {{ timers.push({{ fn, ms }}); return timers.length; }},
      queueMicrotask: (fn) => fn(),
    }};
    g[Symbol.for("singularity.ext_bridge_send")] = (raw) => bridgeOps.push(JSON.parse(raw));
    new Function("globalThis", "setTimeout", "queueMicrotask", tabCapJs)(g, g.setTimeout, g.queueMicrotask);
    const api = g[Symbol.for("singularity.tab_capture_api")];
    assert.ok(api && typeof api.capture === "function");

    // 3a. Normal capture: WASAPI starts synchronously, stream delivered via 220ms setTimeout
    let delivered = null;
    api.capture({{ audio: true }}, (s) => {{ delivered = s; }});
    assert.strictEqual(bridgeOps.length, 1);
    assert.strictEqual(bridgeOps[0].op, "tab_capture_start", "WASAPI must start immediately at t=0");
    assert.strictEqual(delivered, null, "stream must NOT be delivered synchronously before mount stopRecording burst");
    assert.strictEqual(timers.length, 1);
    assert.strictEqual(timers[0].ms, 220, "stream delivery timer must be 220ms");
    timers.shift().fn();
    assert.ok(delivered && typeof delivered.getAudioTracks === "function", "stream must be delivered when 220ms timer fires");

    // 3b. Early popup close (pagehide before 220ms) must deliver null, never a stopped stream!
    let earlyDelivered = "unset";
    api.capture({{ audio: true }}, (s) => {{ earlyDelivered = s; }});
    assert.strictEqual(timers.length, 1);
    pagehideListeners.forEach((fn) => fn());
    timers.shift().fn();
    assert.strictEqual(earlyDelivered, null, "early pagehide before 220ms must deliver null instead of a stopped stream");
  }}

  console.log("V3049_PROTON_SHAZAM_BEHAVIORAL_OK");
}})().catch((e) => {{ console.error(e); process.exit(1); }});
"#,
        tab_cap_json = serde_json::to_string(&tab_cap_raw).unwrap(),
        worker_tpl_json = serde_json::to_string(&worker_shim_tpl).unwrap(),
        popup_tpl_json = serde_json::to_string(&popup_shim_tpl).unwrap(),
    );

    let out = run_node_script(&probe).expect("node execution for v3.0.49 behavioral test");
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("V3049_PROTON_SHAZAM_BEHAVIORAL_OK"),
        "v3.0.49 Node behavioral test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_v3050_tab_cache_shields_webgl2_cf_and_popover_fallback_behavioral() {
    let cef_src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/cef_runtime.rs"),
    )
    .expect("read cef_runtime.rs")
    .replace("\r\n", "\n");
    let app_js = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/ui/app.js"),
    )
    .expect("read app.js")
    .replace("\r\n", "\n");

    let worker_fn_src = slice_between(
        &cef_src,
        "fn build_extension_worker_shim_js(",
        "fn ensure_ext_worker_sync_thread()",
    );
    let raw_worker_shim = slice_between(worker_fn_src, "r#\"(function(){{", "url_json = url_json,");
    let raw_worker_shim = raw_worker_shim
        .strip_prefix("r#\"")
        .unwrap_or(raw_worker_shim);
    let raw_worker_shim = raw_worker_shim
        .rsplit_once("\"#")
        .map(|(head, _)| head)
        .unwrap_or(raw_worker_shim);
    let worker_shim_tpl = raw_worker_shim.replace("{{", "{").replace("}}", "}");

    let state_fn_src = slice_between(
        &cef_src,
        "fn build_extension_worker_tab_state_update_js(",
        "fn build_extension_worker_shim_js(",
    );
    let raw_state_js = slice_between(state_fn_src, "r#\"(function(){{", "url_json = url_json,");
    let raw_state_js = raw_state_js.strip_prefix("r#\"").unwrap_or(raw_state_js);
    let raw_state_js = raw_state_js
        .rsplit_once("\"#")
        .map(|(head, _)| head)
        .unwrap_or(raw_state_js);
    let state_js_tpl = raw_state_js.replace("{{", "{").replace("}}", "}");

    let adblock_src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/adblock_cache.rs"),
    )
    .expect("read adblock_cache.rs")
    .replace("\r\n", "\n");
    let shields_fn_src = slice_between(
        &adblock_src,
        "pub(crate) fn build_shields_injection_script(",
        "/// Evaluates `UBlockNetworkEngine::evaluate_request`",
    );
    let raw_shields = slice_between(shields_fn_src, "r#\"(function(){{", "\n    ))\n}");
    let raw_shields = raw_shields.strip_prefix("r#\"").unwrap_or(raw_shields);
    let raw_shields = raw_shields
        .rsplit_once("\"#")
        .map(|(head, _)| head)
        .unwrap_or(raw_shields);
    let shields_strict_js = raw_shields
        .replace("{{", "{")
        .replace("}}", "}")
        .replace("{css_json}", "\"\"")
        .replace("{fp_mode}", "2")
        .replace("{seed}", "12345");

    let notify_fn = slice_between(
        &app_js,
        "function notifyPopoverPainted(revealSeq, renderSeq) {",
        "async function renderPopoverContent(root, kind, payload) {",
    );

    let probe = format!(
        r#"
"use strict";
const assert = require("assert");

const workerTpl = {worker_tpl_json};
const stateTpl = {state_tpl_json};
const shieldsStrictJs = {shields_json};

const renderStateJs = (url, title, tid, tabs) => stateTpl
  .replace("{{url_json}}", JSON.stringify(url))
  .replace("{{title_json}}", JSON.stringify(title))
  .replace("{{tid}}", String(tid))
  .replace("{{audible_json}}", "false")
  .replace("{{all_tabs_json}}", JSON.stringify(tabs));

const workerJs = workerTpl
  .replace("{{url_json}}", JSON.stringify("https://example.com/page1"))
  .replace("{{title_json}}", JSON.stringify("Page 1"))
  .replace("{{tid}}", "7")
  .replace("{{audible_json}}", "false")
  .replace("{{all_tabs_json}}", JSON.stringify([{{ tab_id: 7, url: "https://example.com/page1", title: "Page 1", active: true, audible: false, pinned: false }}]));

(async () => {{
  // 1) Worker resolveNativeTabIdAsync 2s TTL cache + in-flight deduplication
  {{
    let nativeQueryCalls = 0;
    let sentTabIds = [];
    let currentNativeUrl = "https://example.com/page1";
    const ns = {{
      runtime: {{ id: "ext1", getManifest: () => ({{ permissions: ["tabs"] }}), onMessage: {{ addListener() {{}} }} }},
      tabs: {{
        query(q, cb) {{
          nativeQueryCalls++;
          setTimeout(() => cb([{{ id: 707, url: currentNativeUrl, active: true }}]), 10);
        }},
        sendMessage(tabId, msg, opts, cb) {{
          sentTabIds.push(tabId);
          if (typeof opts === "function") opts({{ ok: true }});
          else if (typeof cb === "function") cb({{ ok: true }});
        }},
      }},
      storage: {{ local: {{ get(k, cb) {{ cb({{}}); }}, set(v, cb) {{ if (cb) cb(); }} }} }},
    }};
    const g = {{ chrome: ns, browser: ns }};
    new Function("globalThis", "self", workerJs)(g, g);
    // Reset counter after initial boot refresh settles
    await new Promise((r) => setTimeout(r, 25));
    const afterBootCalls = nativeQueryCalls;
    assert.ok(afterBootCalls <= 1, "boot should run at most 1 native tabs.query");

    // Burst 10 concurrent tabs.sendMessage calls to tab 7 -> must hit 2s TTL cache (0 new native queries!)
    for (let i = 0; i < 10; i++) {{
      g.chrome.tabs.sendMessage(7, {{ ping: i }});
    }}
    await new Promise((r) => setTimeout(r, 25));
    assert.strictEqual(nativeQueryCalls, afterBootCalls, "10 cached tabs.sendMessage calls must perform 0 extra native chrome.tabs.query calls");
    assert.strictEqual(sentTabIds.length, 10);
    assert.ok(sentTabIds.every((id) => id === 707), "all 10 messages must resolve to native tabId 707");

    // 2) Lightweight 700-byte state-update script updates __sgActiveTab / __sgAllTabs and returns true
    const okState = new Function("globalThis", "return " + renderStateJs(
      "https://example.com/page2",
      "Page 2",
      7,
      [{{ tab_id: 7, url: "https://example.com/page2", title: "Page 2", active: true, audible: false, pinned: false }}]
    ))(g);
    assert.strictEqual(okState, true, "state-update script must return true on installed session");
    assert.strictEqual(g.__sgActiveTab.url, "https://example.com/page2");

    // Uninstalled session must return false so sync thread falls back to full install
    const freshG = {{}};
    const okFresh = new Function("globalThis", "return " + renderStateJs("https://example.com/", "Home", 1, []))(freshG);
    assert.strictEqual(okFresh, false, "state-update script must return false on uninstalled context");

    // URL changed -> resolveNativeTabIdAsync detects URL change and refreshes once (deduplicated across 5 concurrent calls)
    currentNativeUrl = "https://example.com/page2";
    const beforeNavCalls = nativeQueryCalls;
    for (let i = 0; i < 5; i++) {{
      g.chrome.tabs.sendMessage(7, {{ afterNav: i }});
    }}
    await new Promise((r) => setTimeout(r, 30));
    assert.strictEqual(nativeQueryCalls, beforeNavCalls + 1, "5 concurrent post-navigation messages must deduplicate into 1 native query");

    // 2b) Sync throw on first query must NOT poison nativeTabRefreshPromise permanently
    let throwFirst = true;
    let syncThrowCalls = 0;
    let syncThrowSent = [];
    const nsThrow = {{
      runtime: {{ id: "ext2", getManifest: () => ({{ permissions: ["tabs"] }}), onMessage: {{ addListener() {{}} }} }},
      tabs: {{
        query(q, cb) {{
          syncThrowCalls++;
          if (throwFirst) {{ throwFirst = false; throw new Error("transient boot failure"); }}
          cb([{{ id: 999, url: "https://example.com/page1", active: true }}]);
        }},
        sendMessage(tabId) {{ syncThrowSent.push(tabId); }},
      }},
      storage: {{ local: {{ get(k, cb) {{ cb({{}}); }}, set(v, cb) {{ if (cb) cb(); }} }} }},
    }};
    const gThrow = {{ chrome: nsThrow, browser: nsThrow }};
    new Function("globalThis", "self", workerJs)(gThrow, gThrow);
    gThrow.chrome.tabs.sendMessage(7, {{ retry: true }});
    await new Promise((r) => setTimeout(r, 15));
    assert.ok(syncThrowCalls >= 2, "must re-query after synchronous throw instead of poisoning cache");
    assert.deepStrictEqual(syncThrowSent, [999]);

    // 2c) Sync callback + navigation + duplicate-URL tabs must route cleanly
    let dupUrl = "https://example.com/same";
    let dupSent = [];
    const nsDup = {{
      runtime: {{ id: "ext3", getManifest: () => ({{ permissions: ["tabs"] }}), onMessage: {{ addListener() {{}} }} }},
      tabs: {{
        query(q, cb) {{
          cb([
            {{ id: 1, url: dupUrl, active: false }},
            {{ id: 2, url: dupUrl, active: true }},
          ]);
        }},
        sendMessage(tabId) {{ dupSent.push(tabId); }},
      }},
      storage: {{ local: {{ get(k, cb) {{ cb({{}}); }}, set(v, cb) {{ if (cb) cb(); }} }} }},
    }};
    const dupWorkerJs = workerTpl
      .replace("{{url_json}}", JSON.stringify(dupUrl))
      .replace("{{title_json}}", JSON.stringify("Same"))
      .replace("{{tid}}", "2")
      .replace("{{audible_json}}", "false")
      .replace("{{all_tabs_json}}", JSON.stringify([
        {{ tab_id: 1, url: dupUrl, title: "Same", active: false, audible: false, pinned: false }},
        {{ tab_id: 2, url: dupUrl, title: "Same", active: true, audible: false, pinned: false }},
      ]));
    const gDup = {{ chrome: nsDup, browser: nsDup }};
    new Function("globalThis", "self", dupWorkerJs)(gDup, gDup);
    gDup.chrome.tabs.sendMessage(2, {{ which: 2 }});
    await new Promise((r) => setTimeout(r, 15));
    assert.deepStrictEqual(dupSent, [2], "duplicate-URL tab 2 must route to native tab 2, not tab 1");
  }}

  // 3) shields_guard.js WebGL2 GLSL ES 3.00 vs WebGL1 GLSL ES 1.0 + Cloudflare _cf_chl_opt bailout
  {{
    function WebGLRenderingContext() {{}}
    WebGLRenderingContext.prototype.getParameter = () => "raw";
    function WebGL2RenderingContext() {{}}
    WebGL2RenderingContext.prototype.getParameter = () => "raw2";
    const win = {{ WebGLRenderingContext, WebGL2RenderingContext, navigator: {{ hardwareConcurrency: 16, deviceMemory: 16 }} }};
    new Function("window", "WebGLRenderingContext", "WebGL2RenderingContext", "navigator", shieldsStrictJs)(
      win, WebGLRenderingContext, WebGL2RenderingContext, win.navigator
    );
    assert.strictEqual(WebGLRenderingContext.prototype.getParameter(35724), "WebGL GLSL ES 1.0");
    assert.strictEqual(WebGL2RenderingContext.prototype.getParameter(35724), "WebGL GLSL ES 3.00");

    // Cloudflare Managed Challenge runtime bailout (_cf_chl_opt present -> zero WebGL/Navigator tampering!)
    function CfWGL2() {{}}
    const origFn = () => "native-unmodified";
    CfWGL2.prototype.getParameter = origFn;
    const cfWin = {{ _cf_chl_opt: {{ cRay: "abc" }}, WebGL2RenderingContext: CfWGL2, navigator: {{ hardwareConcurrency: 16 }} }};
    new Function("window", "WebGL2RenderingContext", "navigator", shieldsStrictJs)(cfWin, CfWGL2, cfWin.navigator);
    assert.strictEqual(CfWGL2.prototype.getParameter, origFn, "shields_guard.js must bail out without patching WebGL2 when _cf_chl_opt is present");
  }}

  // 4) notifyPopoverPainted 90ms DWM-cloak fallback fires once if rAF is stalled
  {{
    const IS_POPOVER_MODE = true;
    const hasNativeIpc = () => true;
    let popoverRenderSeq = 1;
    const sent = [];
    const sendNativeIpc = (m) => sent.push(m);
    const stalledRafs = [];
    const fakeTimers = [];
    const requestAnimationFrame = (cb) => stalledRafs.push(cb);
    const setTimeout = (fn, ms) => {{ fakeTimers.push({{ fn, ms, cleared: false }}); return fakeTimers.length; }};
    const clearTimeout = (id) => {{ if (fakeTimers[id - 1]) fakeTimers[id - 1].cleared = true; }};
    const fnRunner = new Function(
      "IS_POPOVER_MODE", "hasNativeIpc", "sendNativeIpc", "requestAnimationFrame", "setTimeout", "clearTimeout",
      "let popoverRenderSeq = 1;\n" + {notify_fn_json} + "\nnotifyPopoverPainted(99, 1);"
    );
    fnRunner(IS_POPOVER_MODE, hasNativeIpc, sendNativeIpc, requestAnimationFrame, setTimeout, clearTimeout);
    assert.strictEqual(sent.length, 0);
    assert.strictEqual(fakeTimers.length, 1);
    assert.strictEqual(fakeTimers[0].ms, 90);
    // Simulate DWM-cloaked rAF stall -> 90ms fallback delivers popover_painted once
    fakeTimers[0].fn();
    assert.strictEqual(sent.length, 1);
    assert.strictEqual(sent[0].seq, 99);
    // Late rAF ticks after fallback must NOT send a duplicate IPC
    while (stalledRafs.length) stalledRafs.shift()();
    assert.strictEqual(sent.length, 1, "notifyPopoverPainted must send at most once even if both fallback and rAF fire");
  }}

  console.log("V3050_ALL_BEHAVIORAL_OK");
}})().catch((e) => {{ console.error(e); process.exit(1); }});
"#,
        worker_tpl_json = serde_json::to_string(&worker_shim_tpl).unwrap(),
        state_tpl_json = serde_json::to_string(&state_js_tpl).unwrap(),
        shields_json = serde_json::to_string(&shields_strict_js).unwrap(),
        notify_fn_json = serde_json::to_string(notify_fn).unwrap(),
    );

    let out = run_node_script(&probe).expect("node execution for v3.0.50 behavioral test");
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("V3050_ALL_BEHAVIORAL_OK"),
        "v3.0.50 Node behavioral test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_v3051_ext_tab_id_cache_and_non_poisoning_behavioral() {
    let cef_src = common::read_crate_file("src/cef_runtime.rs").replace("\r\n", "\n");
    let worker_fn_src = slice_between(
        &cef_src,
        "fn build_extension_worker_shim_js(",
        "fn ensure_ext_worker_sync_thread()",
    );
    let raw_worker_shim = slice_between(worker_fn_src, "r#\"(function(){{", "url_json = url_json,");
    let raw_worker_shim = raw_worker_shim
        .strip_prefix("r#\"")
        .unwrap_or(raw_worker_shim);
    let raw_worker_shim = raw_worker_shim
        .rsplit_once("\"#")
        .map(|(head, _)| head)
        .unwrap_or(raw_worker_shim);
    let worker_shim_tpl = raw_worker_shim.replace("{{", "{").replace("}}", "}");

    let probe = format!(
        r#"
const assert = require("assert");
const workerTpl = {worker_tpl_json};

const workerJs = workerTpl
  .replace("{{url_json}}", JSON.stringify("https://cfamobilite.ymag.cloud/planning"))
  .replace("{{title_json}}", JSON.stringify("NetYParéo"))
  .replace("{{tid}}", "2")
  .replace("{{audible_json}}", "false")
  .replace("{{all_tabs_json}}", JSON.stringify([
    {{ tab_id: 2, url: "https://cfamobilite.ymag.cloud/planning", title: "NetYParéo", active: true, audible: false, pinned: false }},
  ]));

(async () => {{
  let queryCalls = 0;
  let sentTabIds = [];
  let messageListener = null;
  const ns = {{
    runtime: {{
      id: "ext-v3051",
      getManifest: () => ({{ permissions: ["tabs"] }}),
      onMessage: {{
        addListener(fn) {{ messageListener = fn; }},
        removeListener() {{}},
        hasListener() {{ return false; }},
      }},
    }},
    tabs: {{
      query(q, cb) {{
        queryCalls++;
        // Simulate CEF Alloy returning a different native tab id 505 for tab 2
        cb([{{ id: 505, url: "https://cfamobilite.ymag.cloud/planning", active: true }}]);
      }},
      sendMessage(tabId, msg, opts, cb) {{
        sentTabIds.push(tabId);
        if (typeof opts === "function") opts({{ ok: true }});
        else if (typeof cb === "function") cb({{ ok: true }});
      }},
    }},
    storage: {{ local: {{ get(k, cb) {{ cb({{}}); }}, set(v, cb) {{ if (cb) cb(); }} }} }},
  }};
  const g = {{ chrome: ns, browser: ns }};
  new Function("globalThis", "self", workerJs)(g, g);

  // Register a listener and fire an incoming content-script message with native sender.tab.id = 888
  let seenAlignedId = null;
  g.chrome.runtime.onMessage.addListener((msg, sender) => {{
    seenAlignedId = sender && sender.tab && sender.tab.id;
  }});
  assert.strictEqual(typeof messageListener, "function");
  messageListener(
    {{ hello: 1 }},
    {{ url: "https://cfamobilite.ymag.cloud/planning", tab: {{ id: 888, url: "https://cfamobilite.ymag.cloud/planning" }} }},
    () => {{}}
  );
  assert.strictEqual(seenAlignedId, 2, "sender.tab.id should align to Singularity tab 2");

  // Because recordRealSenderTabId populated sgTabUrlAtCache & lastNativeTabRefreshAt,
  // tabs.sendMessage(2, ...) must hit cache immediately with 0 extra chrome.tabs.query calls!
  const beforeCalls = queryCalls;
  g.chrome.tabs.sendMessage(2, {{ reply: true }});
  await new Promise((r) => setTimeout(r, 15));
  assert.strictEqual(queryCalls, beforeCalls, "recordRealSenderTabId must warm sgTabUrlAtCache so tabs.sendMessage hits cache");
  assert.strictEqual(sentTabIds[0], 888, "must route to learned native tab 888");

  // Unknown native tabId (e.g. 9999 from unshimmed tabs.onUpdated) must NOT be poisoned with firstWeb (505)!
  g.chrome.tabs.sendMessage(9999, {{ directNative: true }});
  await new Promise((r) => setTimeout(r, 15));
  assert.strictEqual(sentTabIds[1], 9999, "unknown native tabId 9999 must pass through untouched without firstWeb poisoning");

  console.log("V3051_ALL_BEHAVIORAL_OK");
}})().catch((e) => {{ console.error(e); process.exit(1); }});
"#,
        worker_tpl_json = serde_json::to_string(&worker_shim_tpl).unwrap(),
    );

    let out = run_node_script(&probe).expect("node execution for v3.0.51 behavioral test");
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("V3051_ALL_BEHAVIORAL_OK"),
        "v3.0.51 Node behavioral test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_v3052_offscreen_tabcapture_and_permissions_behavioral() {
    let cef_src = common::read_crate_file("src/cef_runtime.rs").replace("\r\n", "\n");

    let raw_tabcap = slice_between(
        &cef_src,
        "const TAB_CAPTURE_MEDIA_SHIM_JS: &str = r#\"",
        "const CHROME_WEB_STORE_BRIDGE_JS:",
    );
    let raw_tabcap = raw_tabcap
        .strip_prefix("const TAB_CAPTURE_MEDIA_SHIM_JS: &str = r#\"")
        .unwrap_or(raw_tabcap);
    let tabcap_js = raw_tabcap
        .rsplit_once("\"#")
        .map(|(head, _)| head)
        .unwrap_or(raw_tabcap)
        .to_string();

    let popup_fn_src = slice_between(
        &cef_src,
        "fn build_extension_popup_shim_js(",
        "fn enable_cef_extension_developer_mode_pref(",
    );
    let raw_popup_shim = slice_between(
        popup_fn_src,
        "r#\"(function(){{",
        "format!(\"{}\\n{}\", popup_shim, TAB_CAPTURE_MEDIA_SHIM_JS)",
    );
    let raw_popup_shim = raw_popup_shim
        .strip_prefix("r#\"")
        .unwrap_or(raw_popup_shim);
    let raw_popup_shim = raw_popup_shim
        .rsplit_once("\"#")
        .map(|(head, _)| head)
        .unwrap_or(raw_popup_shim);
    let popup_shim_tpl = raw_popup_shim.replace("{{", "{").replace("}}", "}");

    let worker_fn_src = slice_between(
        &cef_src,
        "fn build_extension_worker_shim_js(",
        "fn ensure_ext_worker_sync_thread()",
    );
    let raw_worker_shim = slice_between(worker_fn_src, "r#\"(function(){{", "url_json = url_json,");
    let raw_worker_shim = raw_worker_shim
        .strip_prefix("r#\"")
        .unwrap_or(raw_worker_shim);
    let raw_worker_shim = raw_worker_shim
        .rsplit_once("\"#")
        .map(|(head, _)| head)
        .unwrap_or(raw_worker_shim);
    let worker_shim_tpl = raw_worker_shim.replace("{{", "{").replace("}}", "}");

    let probe = format!(
        r#"
const assert = require("assert");
const tabCapJs = {tabcap_json};
const popupTpl = {popup_tpl_json};
const workerTpl = {worker_tpl_json};

const fillPopup = (opts) => popupTpl
  .replace("{{enable_auto_resize_json}}", "false")
  .replace("{{tab_url_json}}", JSON.stringify(opts.url))
  .replace("{{tab_title_json}}", JSON.stringify(opts.title))
  .replace("{{tab_id_json}}", String(opts.tid))
  .replace("{{tab_audible_json}}", opts.audible ? "true" : "false")
  .replace("{{all_tabs_json}}", JSON.stringify(opts.allTabs));

const fillWorker = (opts) => workerTpl
  .replace("{{url_json}}", JSON.stringify(opts.url))
  .replace("{{title_json}}", JSON.stringify(opts.title))
  .replace("{{tid}}", String(opts.tid))
  .replace("{{audible_json}}", opts.audible ? "true" : "false")
  .replace("{{all_tabs_json}}", JSON.stringify(opts.allTabs));

// 1) Syntax check all 3 generated scripts
new Function(tabCapJs);
new Function(fillPopup({{ url: "https://example.com/", title: "Ex", tid: 1, audible: false, allTabs: [] }}));
new Function(fillWorker({{ url: "https://example.com/", title: "Ex", tid: 1, audible: false, allTabs: [] }}));

const makeTrack = (label) => {{
  const tr = {{
    label,
    stopped: false,
    stop() {{ this.stopped = true; }},
    clone() {{ return makeTrack(label + ":clone"); }},
  }};
  return tr;
}};
const makeStream = (tracks) => ({{
  getTracks: () => tracks,
  getAudioTracks: () => tracks,
  clone() {{ return makeStream(tracks.map((t) => t.clone())); }},
}});

(async () => {{
  // 2) TAB_CAPTURE_MEDIA_SHIM_JS behavioral checks
  {{
    const ops = [];
    let origGumCalls = 0;
    function MediaDevices() {{}}
    MediaDevices.prototype.getUserMedia = async function() {{
      origGumCalls++;
      return {{ passthrough: true }};
    }};
    const md = Object.create(MediaDevices.prototype);
    class FakeAudioContext {{
      constructor() {{ this.state = "running"; this.sampleRate = 48000; this.destination = {{}}; }}
      createMediaStreamDestination() {{
        return {{ stream: makeStream([makeTrack("primary")]) }};
      }}
      close() {{ this.state = "closed"; return Promise.resolve(); }}
    }}
    const readyMsgs = [];
    const tabBcBus = new Map();
    class TabFakeBC {{
      constructor(name) {{
        this.name = name;
        this.onmessage = null;
        if (!tabBcBus.has(name)) tabBcBus.set(name, new Set());
        tabBcBus.get(name).add(this);
      }}
      postMessage(data) {{
        const peers = tabBcBus.get(this.name);
        if (!peers) return;
        for (const ch of peers) {{
          if (ch !== this && typeof ch.onmessage === "function") ch.onmessage({{ data }});
        }}
      }}
      close() {{
        const peers = tabBcBus.get(this.name);
        if (peers) peers.delete(this);
      }}
    }}
    const readyProbe = new TabFakeBC("__sg_ext_offscreen_ready_v1");
    readyProbe.onmessage = (ev) => readyMsgs.push(ev.data);
    const g = {{
      location: {{ href: "chrome-extension://abcdefabcdefabcdefabcdefabcdefab/offscreen.html" }},
      MediaDevices,
      navigator: {{ mediaDevices: md }},
      AudioContext: FakeAudioContext,
      BroadcastChannel: TabFakeBC,
      __sgSwBridge: (raw) => ops.push(JSON.parse(raw)),
      setTimeout,
      clearTimeout,
      queueMicrotask,
    }};
    new Function("globalThis", "navigator", "AudioContext", "MediaDevices", "BroadcastChannel", tabCapJs)(
      g, g.navigator, FakeAudioContext, MediaDevices, TabFakeBC
    );
    assert.strictEqual(g.__sgTabCaptureMediaInstalled, true);
    assert.strictEqual(MediaDevices.prototype.__sgTabCaptureGumWrapped, true);
    assert.strictEqual(readyMsgs.length, 1, "tabCapture shim must announce ready on BroadcastChannel");
    assert.strictEqual(readyMsgs[0].type, "ready");
    assert.ok(readyMsgs[0].href.endsWith("/offscreen.html"));
    readyProbe.postMessage({{ type: "ping" }});
    assert.strictEqual(readyMsgs.length, 2, "tabCapture shim must re-announce ready on ping");
    readyProbe.close();

    // 2a) mandatory constraint
    const s1 = await MediaDevices.prototype.getUserMedia.call(md, {{
      audio: {{ mandatory: {{ chromeMediaSource: "tab", chromeMediaSourceId: "sg_tab_capture_mand1" }} }},
      video: false,
    }});
    assert.ok(s1.getAudioTracks().length === 1);
    assert.ok(ops.some((o) => o.op === "tab_capture_start" && o.sessionId === "sg_tab_capture_mand1"));

    // 2b) direct constraint
    ops.length = 0;
    await md.getUserMedia({{ audio: {{ chromeMediaSource: "tab", chromeMediaSourceId: "sg_tab_capture_dir1" }} }});
    assert.ok(ops.some((o) => o.op === "tab_capture_start" && o.sessionId === "sg_tab_capture_dir1"));

    // 2c) split optional constraint array preserving streamId
    ops.length = 0;
    await md.getUserMedia({{
      audio: {{ optional: [{{ chromeMediaSource: "tab" }}, {{ chromeMediaSourceId: "sg_tab_capture_opt1" }}] }},
    }});
    assert.ok(ops.some((o) => o.op === "tab_capture_start" && o.sessionId === "sg_tab_capture_opt1"));

    // 2d) video track spec
    ops.length = 0;
    await md.getUserMedia({{
      video: {{ mandatory: {{ chromeMediaSource: "tab", chromeMediaSourceId: "sg_tab_capture_vid1" }} }},
    }});
    assert.ok(ops.some((o) => o.op === "tab_capture_start" && o.sessionId === "sg_tab_capture_vid1"));

    // 2e) deviceId string & object.exact
    ops.length = 0;
    await md.getUserMedia({{ audio: {{ deviceId: "sg_tab_capture_devstr1" }} }});
    assert.ok(ops.some((o) => o.op === "tab_capture_start" && o.sessionId === "sg_tab_capture_devstr1"));
    ops.length = 0;
    await md.getUserMedia({{ audio: {{ deviceId: {{ exact: "sg_tab_capture_devobj1" }} }} }});
    assert.ok(ops.some((o) => o.op === "tab_capture_start" && o.sessionId === "sg_tab_capture_devobj1"));

    // 2f) non-tabCapture falls through to original getUserMedia
    const pt = await md.getUserMedia({{ audio: true }});
    assert.strictEqual(pt.passthrough, true);
    assert.strictEqual(origGumCalls, 1);

    // 2g) stream/track clone stopping rules
    ops.length = 0;
    const sCloneTest = await md.getUserMedia({{
      audio: {{ mandatory: {{ chromeMediaSource: "tab", chromeMediaSourceId: "sg_tab_capture_cloneA" }} }},
    }});
    const clonedStream = sCloneTest.clone();
    const clonedTrack = sCloneTest.getAudioTracks()[0].clone();
    clonedStream.getAudioTracks()[0].stop();
    clonedTrack.stop();
    assert.strictEqual(
      ops.some((o) => o.op === "tab_capture_stop" && o.sessionId === "sg_tab_capture_cloneA"),
      false,
      "stopping cloned stream/track must NOT stop session while primary track is live"
    );
    sCloneTest.getAudioTracks()[0].stop();
    assert.strictEqual(
      ops.some((o) => o.op === "tab_capture_stop" && o.sessionId === "sg_tab_capture_cloneA"),
      true,
      "stopping primary track must stop session and emit tab_capture_stop"
    );

    // 2h) stopping last remaining track stops session
    ops.length = 0;
    const sLastTest = await md.getUserMedia({{
      audio: {{ mandatory: {{ chromeMediaSource: "tab", chromeMediaSourceId: "sg_tab_capture_cloneB" }} }},
    }});
    sLastTest.getAudioTracks()[0].stop();
    assert.strictEqual(
      ops.filter((o) => o.op === "tab_capture_stop" && o.sessionId === "sg_tab_capture_cloneB").length,
      1
    );
  }}

  // 3) Shared permissions + tabs + offscreen tests across BOTH popup and worker shims
  for (const kind of ["popup", "worker"]) {{
    const bridgeOps = [];
    const storageData = {{}};
    const storageListeners = [];
    const execCalls = [];
    const addedEvents = [];
    const removedEvents = [];
    const makeEvt = (list) => ({{
      addListener: (fn) => list.push(fn),
      removeListener: (fn) => {{ const i = list.indexOf(fn); if (i >= 0) list.splice(i, 1); }},
      hasListener: (fn) => list.includes(fn),
    }});
    const nativeTabs = [
      {{ id: 101, url: "", active: false, audible: false, pinned: false }},
      {{ id: 202, url: "", active: false, audible: true, pinned: false }},
      {{ id: 303, url: "", active: true, audible: false, pinned: false }},
    ];
    const allTabs = [
      {{ tab_id: 10, url: "https://silent.example/a", title: "Silent", active: false, audible: false, pinned: false }},
      {{ tab_id: 20, url: "https://music.example/b", title: "Music", active: false, audible: true, pinned: false }},
      {{ tab_id: 30, url: "https://active.example/c", title: "Active", active: true, audible: false, pinned: false }},
    ];
    const manifest = {{
      permissions: ["tabs", "storage", "tabCapture", "offscreen"],
      host_permissions: ["http://*/*", "https://*/*"],
      optional_permissions: ["clipboardRead", "https://opt.example/"],
      content_scripts: [{{ matches: ["https://cs.example.com/*"], js: ["cs.js"] }}],
    }};
    let createDocPending = false;
    const ns = {{
      runtime: {{
        id: "ext-" + kind,
        lastError: null,
        getManifest: () => manifest,
        getURL: (p) => "chrome-extension://ext/" + p,
      }},
      storage: {{
        local: {{
          get: (k, cb) => cb(Object.assign({{}}, storageData)),
          set: (obj, cb) => {{
            const changes = {{}};
            for (const key of Object.keys(obj)) {{
              changes[key] = {{ oldValue: storageData[key], newValue: obj[key] }};
              storageData[key] = obj[key];
            }}
            if (cb) cb();
            storageListeners.forEach((fn) => fn(changes, "local"));
          }},
        }},
        onChanged: makeEvt(storageListeners),
      }},
      tabs: {{
        query: (_q, cb) => cb(nativeTabs.map((t) => Object.assign({{}}, t))),
        executeScript: (tabId, details, cb) => {{
          execCalls.push({{ tabId, details }});
          if (cb) cb([{{ ok: true }}]);
        }},
      }},
      permissions: {{
        contains: (_q, cb) => cb(false),
        getAll: (cb) => cb({{ permissions: [], origins: [] }}),
        request: (_q, cb) => cb(false),
        remove: (_q, cb) => cb(false),
        onAdded: makeEvt([]),
        onRemoved: makeEvt([]),
      }},
      offscreen: {{
        createDocument: (params, cb) => {{
          bridgeOps.push({{ op: "orig_create_doc", url: params && params.url }});
          if (createDocPending) return new Promise(() => {{}});
          if (cb) cb();
        }},
      }},
      tabCapture: {{
        getMediaStreamId: (_opts, cb) => cb("native_unused"),
        getCapturedTabs: (cb) => cb([]),
        onStatusChanged: makeEvt([]),
      }},
    }};

    const bcChannels = new Map();
    class FakeBroadcastChannel {{
      constructor(name) {{
        this.name = name;
        this.onmessage = null;
        if (!bcChannels.has(name)) bcChannels.set(name, new Set());
        bcChannels.get(name).add(this);
      }}
      postMessage(data) {{
        const peers = bcChannels.get(this.name);
        if (!peers) return;
        for (const ch of peers) {{
          if (ch !== this && typeof ch.onmessage === "function") {{
            ch.onmessage({{ data }});
          }}
        }}
      }}
      close() {{
        const peers = bcChannels.get(this.name);
        if (peers) peers.delete(this);
      }}
    }}
    const recordedTimers = [];
    let captureTimers = false;
    // Holds the 800ms readiness fallback so a stalled CI machine cannot fire it mid-test.
    let heldFallbacks = null;
    const wrappedSetTimeout = (fn, ms) => {{
      if (heldFallbacks && ms === 800) {{
        heldFallbacks.push(fn);
        return {{}};
      }}
      if (captureTimers) recordedTimers.push({{ fn, ms }});
      return setTimeout(fn, ms);
    }};

    const script = kind === "popup"
      ? fillPopup({{ url: "https://active.example/c", title: "Active", tid: 30, audible: false, allTabs }})
      : fillWorker({{ url: "https://active.example/c", title: "Active", tid: 30, audible: false, allTabs }});
    const g = {{
      chrome: ns,
      browser: ns,
      location: {{ href: "chrome-extension://ext/" + kind + ".html" }},
      BroadcastChannel: FakeBroadcastChannel,
      __sg_ext_bridge_post: (raw) => bridgeOps.push(JSON.parse(raw)),
      __sgSwBridge: (raw) => bridgeOps.push(JSON.parse(raw)),
      setTimeout: wrappedSetTimeout,
      clearTimeout,
      queueMicrotask,
    }};
    new Function("globalThis", "self", "location", "BroadcastChannel", "setTimeout", script)(
      g, g, g.location, FakeBroadcastChannel, wrappedSetTimeout
    );

    g.chrome.permissions.onAdded.addListener((p) => addedEvents.push(p));
    g.chrome.permissions.onRemoved.addListener((p) => removedEvents.push(p));

    // Port stripping (domain & IPv6), trailing '/' normalization, composite *://, content_scripts[].matches
    assert.strictEqual(await g.chrome.permissions.contains({{ origins: ["*://*/*"] }}), true, kind + ": *://*/* covered by http+https");
    assert.strictEqual(await g.chrome.permissions.contains({{ origins: ["https://cs.example.com:8443/watch"] }}), true, kind + ": content_scripts + port");
    assert.strictEqual(await g.chrome.permissions.contains({{ origins: ["https://[::1]:8080/api"] }}), true, kind + ": IPv6 port stripping");

    // Request optional origin with trailing slash -> store -> normalized remove
    const reqOk = await g.chrome.permissions.request({{ permissions: ["clipboardRead"], origins: ["https://opt.example/"] }});
    assert.strictEqual(reqOk, true, kind + ": optional request succeeds");
    assert.strictEqual(addedEvents.length, 1, kind + ": same-context request must emit onAdded ONCE (no storage.onChanged double-emit)");
    assert.deepStrictEqual(addedEvents[0].permissions, ["clipboardRead"]);
    assert.deepStrictEqual(addedEvents[0].origins, ["https://opt.example/"]);

    // Duplicate normalized request does not re-emit
    const reqDup = await g.chrome.permissions.request({{ origins: ["https://opt.example/*"] }});
    assert.strictEqual(reqDup, true, kind + ": normalized dup request returns true");
    assert.strictEqual(addedEvents.length, 1, kind + ": normalized dup request must not re-emit onAdded");

    // Cannot remove required content_scripts origin (with alternate trailing slash form)
    const remReq = await g.chrome.permissions.remove({{ origins: ["https://cs.example.com/"] }});
    assert.strictEqual(remReq, false, kind + ": required origin removal rejected");

    // Remove optional origin using normalized '/*' spelling
    const remOpt = await g.chrome.permissions.remove({{ origins: ["https://opt.example/*"] }});
    assert.strictEqual(remOpt, true, kind + ": normalized optional origin removal succeeds");
    assert.strictEqual(removedEvents.length, 1, kind + ": same-context remove emits onRemoved once");
    assert.deepStrictEqual(removedEvents[0].origins, ["https://opt.example/"]);

    // Cross-context BroadcastChannel + storage.onChanged diff emits onAdded ONCE (no duplicate!)
    const key = Object.keys(storageData)[0];
    assert.ok(key, kind + ": permission storage key written");
    const peerBc = new FakeBroadcastChannel("__sg_ext_perms_sync_v1");
    peerBc.postMessage({{ permissions: ["clipboardRead"], origins: ["https://opt.example/*"] }});
    storageListeners.forEach((fn) => fn({{ [key]: {{ newValue: {{ permissions: ["clipboardRead"], origins: ["https://opt.example/*"] }} }} }}, "local"));
    assert.strictEqual(addedEvents.length, 2, kind + ": BroadcastChannel + storage.onChanged must emit onAdded ONCE");
    assert.deepStrictEqual(addedEvents[1].origins, ["https://opt.example/*"]);
    storageListeners.forEach((fn) => fn({{ [key]: {{ newValue: {{ permissions: [], origins: [] }} }} }}, "local"));
    assert.strictEqual(removedEvents.length, 2, kind + ": cross-context storage.onChanged must emit onRemoved");
    peerBc.close();

    // q.muted filter + tabs.update({{ muted }})
    assert.deepStrictEqual((await g.chrome.tabs.query({{ muted: true }})).map((t) => t.id), []);
    await new Promise((r) => g.chrome.tabs.update(20, {{ muted: true }}, r));
    assert.deepStrictEqual((await g.chrome.tabs.query({{ muted: true }})).map((t) => t.id), [20], kind + ": q.muted=true");
    assert.deepStrictEqual((await g.chrome.tabs.query({{ muted: false }})).map((t) => t.id), [10, 30], kind + ": q.muted=false");

    // Audible + positional no-url resolveNativeTabIdAsync via MV2 tabs.executeScript
    await new Promise((r) => g.chrome.tabs.executeScript(20, {{ code: "1" }}, r));
    await new Promise((r) => g.chrome.tabs.executeScript(10, {{ code: "2" }}, r));
    assert.strictEqual(execCalls[0].tabId, 202, kind + ": audible tab 20 maps to audible native 202 without url");
    assert.strictEqual(execCalls[1].tabId, 101, kind + ": positional tab 10 maps to native 101 without url");

    // Pre-origCreateDoc ext_offscreen_created nudge order + pending 25/90/250ms pre-commit nudges
    bridgeOps.length = 0;
    recordedTimers.length = 0;
    captureTimers = true;
    createDocPending = true;
    g.chrome.offscreen.createDocument({{ url: "offscreen.html", reasons: ["USER_MEDIA"], justification: "DSP" }});
    createDocPending = false;
    captureTimers = false;
    const nudgeIdx = bridgeOps.findIndex((o) => o.op === "ext_offscreen_created");
    const origIdx = bridgeOps.findIndex((o) => o.op === "orig_create_doc");
    assert.ok(nudgeIdx >= 0 && origIdx > nudgeIdx, kind + ": ext_offscreen_created must fire BEFORE origCreateDoc");
    const delays = recordedTimers.map((t) => t.ms);
    assert.ok(delays.includes(25) && delays.includes(90) && delays.includes(250), kind + ": pre-commit 25/90/250ms nudges must be scheduled while pending, got " + JSON.stringify(delays));
    const preLen = bridgeOps.length;
    recordedTimers.filter((t) => t.ms === 25 || t.ms === 90 || t.ms === 250).forEach((t) => t.fn());
    assert.strictEqual(bridgeOps.length, preLen + 3, kind + ": delayed pre-commit timers must send ext_offscreen_created");

    // Readiness barrier: createDocument callback MUST wait for matching offscreen.html ready ACK (ignoring popup.html)
    {{
      let cbFired = false;
      heldFallbacks = [];
      const offReadySender = new FakeBroadcastChannel("__sg_ext_offscreen_ready_v1");
      g.chrome.offscreen.createDocument(
        {{ url: "offscreen.html", reasons: ["USER_MEDIA"], justification: "DSP" }},
        () => {{ cbFired = true; }}
      );
      await new Promise((r) => setTimeout(r, 15));
      assert.strictEqual(cbFired, false, kind + ": createDocument must wait for ready ACK");
      offReadySender.postMessage({{ type: "ready", href: "chrome-extension://ext/popup.html" }});
      await new Promise((r) => setTimeout(r, 15));
      assert.strictEqual(cbFired, false, kind + ": createDocument must ignore mismatched popup.html ready ACK");
      offReadySender.postMessage({{ type: "ready", href: "chrome-extension://ext/offscreen.html" }});
      await new Promise((r) => setTimeout(r, 15));
      assert.strictEqual(cbFired, true, kind + ": createDocument must resolve once matching offscreen.html ready ACK arrives");
      offReadySender.close();

      // Without any ready ACK, the 800ms fallback must still resolve createDocument
      let fallbackFired = false;
      heldFallbacks = [];
      g.chrome.offscreen.createDocument(
        {{ url: "offscreen.html", reasons: ["USER_MEDIA"], justification: "DSP" }},
        () => {{ fallbackFired = true; }}
      );
      await new Promise((r) => setTimeout(r, 15));
      assert.strictEqual(fallbackFired, false, kind + ": createDocument must wait for ACK or fallback");
      assert.strictEqual(heldFallbacks.length, 1, kind + ": one 800ms readiness fallback must be scheduled");
      heldFallbacks[0]();
      await new Promise((r) => setTimeout(r, 15));
      assert.strictEqual(fallbackFired, true, kind + ": 800ms fallback must resolve createDocument");
      heldFallbacks = null;
    }}

    // Worker async tabCapture.getMediaStreamId
    if (kind === "worker") {{
      let syncFired = false;
      let gotId = "";
      const p = new Promise((r) => {{
        g.chrome.tabCapture.getMediaStreamId({{ targetTabId: 20 }}, (id) => {{
          gotId = id;
          r();
        }});
        syncFired = gotId !== "";
      }});
      assert.strictEqual(syncFired, false, "worker tabCapture.getMediaStreamId callback must be async");
      await p;
      assert.ok(gotId.startsWith("sg_tab_capture_"), "worker tabCapture.getMediaStreamId must return sg_tab_capture_ id");
    }}
  }}

  console.log("V3052_ALL_BEHAVIORAL_OK");
}})().catch((e) => {{ console.error(e); process.exit(1); }});
"#,
        tabcap_json = serde_json::to_string(&tabcap_js).unwrap(),
        popup_tpl_json = serde_json::to_string(&popup_shim_tpl).unwrap(),
        worker_tpl_json = serde_json::to_string(&worker_shim_tpl).unwrap(),
    );

    let out = run_node_script(&probe).expect("node execution for v3.0.52 behavioral test");
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("V3052_ALL_BEHAVIORAL_OK"),
        "v3.0.52 Node behavioral test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_v3054_ui_js_popups_white_screen_shutdown_perf_invariants() {
    let js = app_js();
    let css = read_ui_asset("assets/ui/styles.css");

    // 1. IS_POPOVER_MODE guards cmd: "ui_ready" and global select upgrades/observers
    assert!(
        js.contains("if (!IS_POPOVER_MODE) {\n    sendNativeIpc({ cmd: \"ui_ready\" });\n  }")
            && js.contains("if (!IS_POPOVER_MODE) {\n      upgradeAllNativeSelects(document);\n    }")
            && js.contains("if (!IS_POPOVER_MODE && ENABLE_GLOBAL_SELECT_OBSERVER && typeof MutationObserver === \"function\")"),
        "app.js must guard ui_ready IPC and global MutationObserver behind !IS_POPOVER_MODE"
    );

    // 2. Async popovers mount synchronous loading shell before await apiFetch, and
    //    window.__sgOpenPopover catches errors and calls notifyPopoverPainted.
    for (needle, fetch_needle) in [
        ("if (kind === \"extensions\")", "await apiFetch(\"/api/extensions/list\")"),
        ("else if (kind === \"downloads\")", "await apiFetch(\"/api/downloads/list\")"),
        ("else if (kind === \"media\")", "await apiFetch(\"/api/media/sessions\")"),
        ("else if (kind === \"qr\")", "await apiFetch(\"/api/omnibox/qr?data=\""),
        ("else if (kind === \"cast_page\")", "await apiFetch(\"/api/cast/status\")"),
    ] {
        let ctx = slice_between(&js, needle, fetch_needle);
        assert!(
            ctx.contains("mountLoadingShell("),
            "async popover fetch `{fetch_needle}` must call mountLoadingShell(...) synchronously before awaiting"
        );
    }
    let open_pop_fn = slice_between(
        &js,
        "window.__sgOpenPopover = (kind, payload) => {",
        "window.__sgClosePopover = () => {",
    );
    assert!(
        open_pop_fn.contains(".catch((err) => {")
            && open_pop_fn.contains("notifyPopoverPainted(p.__reveal_seq, popoverRenderSeq);"),
        "window.__sgOpenPopover must catch render errors and call notifyPopoverPainted"
    );

    // 3. syncViewportToActiveTab has O(1) active-pill fast-path swap
    let sync_fn = slice_between(
        &js,
        "function syncViewportToActiveTab(actionMode, opts) {",
        "if (!didFastTabSwap) {",
    );
    assert!(
        sync_fn.contains("let didFastTabSwap = false;")
            && sync_fn.contains("strip.dataset.sgTabsSig === computeTabsStructureSig()")
            && sync_fn.contains("lastRenderedActiveTabId = tab.id;")
            && sync_fn.contains("didFastTabSwap = true;"),
        "syncViewportToActiveTab must preserve O(1) active-pill fast-path swap"
    );

    // 4. /api/favicon?host= uses bounded concurrency queue (FAVICON_MAX_CONCURRENT)
    assert!(
        js.contains("const FAVICON_MAX_CONCURRENT = 4;")
            && js.contains("const faviconPendingQueue = [];")
            && js.contains("while (faviconInFlightCount < FAVICON_MAX_CONCURRENT && faviconPendingQueue.length > 0)")
            && js.contains("faviconPendingQueue.push({ img, fb, src });")
            && js.contains("/api/favicon?host="),
        "app.js must throttle /api/favicon?host= requests via FAVICON_MAX_CONCURRENT queue"
    );

    // 5. activeDownloadsMap is capped via ACTIVE_DOWNLOADS_MAX + setActiveDownloadRecord
    let dl_map_block = slice_between(
        &js,
        "const ACTIVE_DOWNLOADS_MAX = 64;",
        "let currentPopoverKind = \"\";",
    );
    assert!(
        dl_map_block.contains("const activeDownloadsMap = new Map();")
            && dl_map_block.contains("activeDownloadsMap.size >= ACTIVE_DOWNLOADS_MAX")
            && dl_map_block.contains("function setActiveDownloadRecord("),
        "activeDownloadsMap must be bounded by ACTIVE_DOWNLOADS_MAX"
    );

    // 6. styles.css keeps will-change scoped to .tab-pill.is-loading .tab-loading-spinner
    let base_spinner = slice_between(
        &css,
        ".tab-loading-spinner {",
        ".tab-pill.is-loading .tab-loading-spinner {",
    );
    let active_spinner = slice_between(
        &css,
        ".tab-pill.is-loading .tab-loading-spinner {",
        "}",
    );
    assert!(
        !base_spinner.contains("will-change")
            && active_spinner.contains("will-change: transform;"),
        "styles.css must scope will-change: transform to .tab-pill.is-loading .tab-loading-spinner (not unconditionally on .tab-loading-spinner)"
    );
}

#[test]
fn test_v3056_ui_js_rapid_tab_switch_white_screen_and_perf_invariants() {
    let js = app_js();
    let css = read_ui_asset("assets/ui/styles.css");

    // 1. sweepInactiveTabsForRam protects tabs with < 20000ms since lastActiveAt from Stage-3 unload thrash
    let sweep_fn = slice_between(
        &js,
        "function sweepInactiveTabsForRam() {",
        "function isMediaFreezeExemptUrl(rawUrl) {",
    );
    assert!(
        sweep_fn.contains("const STAGE3_RECENT_PROTECT_MS = 20000;")
            && sweep_fn.contains("const isRecentlyActiveForUnload = (t) => (now - (t.lastActiveAt || 0)) < STAGE3_RECENT_PROTECT_MS;")
            && sweep_fn.contains("if (isRecentlyActiveForUnload(t)) return false;"),
        "sweepInactiveTabsForRam must protect tabs active within the last 20000ms from Stage-3 unload thrash"
    );

    // 2. frozen_tab_rejected handler clears frozen/freezing
    let rejected_block = slice_between(
        &js,
        "if (msg.frozen_tab_rejected) {",
        "if (typeof msg.frozen === \"boolean\") {",
    );
    assert!(
        rejected_block.contains("targetTab.frozen || targetTab.freezing")
            && rejected_block.contains("targetTab.frozen = false;")
            && rejected_block.contains("targetTab.freezing = false;")
            && rejected_block.contains("targetTab.frozenAt = 0;"),
        "frozen_tab_rejected handler must clear frozen, freezing, and frozenAt on the target tab"
    );

    // 3. styles.css contains zero .tab-pill:has(
    assert!(
        !css.contains(".tab-pill:has("),
        "styles.css must not contain expensive .tab-pill:has( selectors"
    );
}

#[test]
fn test_v3_0_57_wave3_ui_perf_invariants() {
    let js = app_js();
    let css = read_ui_asset("assets/ui/styles.css");
    let body = read_ui_asset("assets/ui/body.html");

    // 1. Lazy-mounted settings modal & onboarding overlay templates
    assert!(
        body.contains("<template id=\"tpl-onboarding-overlay\">")
            && body.contains("<template id=\"tpl-settings-modal\">")
            && js.contains("function ensureOnboardingMounted()")
            && js.contains("function ensureSettingsModalMounted()"),
        "onboarding overlay and settings modal must remain lazily mounted from <template>"
    );

    // 2. WebGL2 blur/idle pause & 128x128 tileable noise texture cache
    assert!(
        js.contains("let cachedNoiseRGBA128 = null;")
            && js.contains("let bhWindowBlurred =")
            && js.contains("const BH_IDLE_PAUSE_MS = 15000;")
            && js.contains("if (bhWindowBlurred || bhIdlePaused) return;"),
        "WebGL2 background must cache 128x128 noise and pause on blur or idle"
    );

    // 3. GPU-composited CSS toast progress bar animation
    assert!(
        css.contains("@keyframes sgToastProgress")
            && css.contains("#toast.show .toast-progress-fill")
            && css.contains("animation: sgToastProgress var(--toast-duration, 3000ms) linear forwards;")
            && css.contains("#toast:hover .toast-progress-fill")
            && css.contains("animation-play-state: paused;"),
        "toast progress fill must use CSS @keyframes sgToastProgress animation with hover pause"
    );
}



/// v3.0.57 served popups a reduced page without the shell elements `app.js` binds at load time: the
/// script threw on `#apple-titlebar`, `__sgOpenPopover` was never defined and every popup stayed black.
#[test]
fn test_popover_document_has_every_shell_element_app_js_binds_at_load() {
    let shell = singularity_ui::ui_app::load_ui_shell_html();
    let popover = singularity_ui::ui_app::load_ui_popover_html();
    let js = app_js();

    assert!(popover.contains("<body class=\"popover-mode\">"));
    assert_eq!(
        popover.replacen("<body class=\"popover-mode\">", "<body>", 1),
        shell,
        "the popover page must be the shell page: both run the same app.js"
    );
    // Generated for release builds by build.rs, separately from the debug loader above.
    let build = read_ui_asset("build.rs");
    assert!(
        build.contains(
            "let popover_html = shell_html.replacen(\"<body>\", \"<body class=\\\"popover-mode\\\">\", 1);"
        ),
        "build.rs must derive the release popover page from the shell page"
    );

    // Top-level `const x = document.getElementById("id")` followed by an unguarded `x.addEventListener`.
    let mut checked = 0;
    for line in js.lines() {
        let Some(rest) = line.strip_prefix("  const ") else {
            continue;
        };
        let Some((name, rest)) = rest.split_once(" = document.getElementById(\"") else {
            continue;
        };
        let Some((id, _)) = rest.split_once("\");") else {
            continue;
        };
        if js.contains(&format!("\n  {name}.addEventListener(")) {
            assert!(
                popover.contains(&format!("id=\"{id}\"")),
                "popover page lacks #{id}, app.js would throw while loading"
            );
            checked += 1;
        }
    }
    assert!(checked > 0, "no load-time binding found: update this test");
}

/// Closing the suggestion list sent `set_overlay(false)`, and Rust answered by focusing the web page:
/// after one typed letter, the rest went to the page instead of the address bar.
#[test]
fn test_typing_in_address_bar_keeps_keyboard_focus() {
    let js = app_js();
    let sync = slice_between(&js, "function syncOverlayState(silent) {", "let activeInternalIframeSlug");
    assert!(
        sync.contains("isOmnibarActivelyEditing(byId(\"omnibar-input\"))")
            && sync.contains("open: anyOverlayActive(), keep_focus: keepFocus"),
        "syncOverlayState must tell Rust when the user is typing in the bar"
    );
    let rust = read_ui_asset("src/server/windows_loop.rs").replace("\r\n", "\n");
    let handler = slice_between(&rust, "UiIpcCmd::SetOverlay {", "UiIpcCmd::SetPrivateMode");
    let keep = handler.find("if keep_focus {").expect("keep_focus branch");
    let web = handler.rfind("b.focus();").expect("web focus branch");
    assert!(keep < web, "keep_focus must take priority over focusing the web page");
}

/// CEF Alloy has no device chooser: `requestDevice()` always answered "no device" (hub.f.gg, VIA…).
#[test]
fn test_web_hid_request_goes_through_our_chooser() {
    let cef_src = common::read_crate_file("src/cef_runtime.rs").replace("\r\n", "\n");
    let shim = slice_between(&cef_src, "const WEB_HID_CHOOSER_JS: &str = r#\"", "\"#;");
    let shim = shim
        .strip_prefix("const WEB_HID_CHOOSER_JS: &str = r#\"")
        .expect("shim prefix");
    let probe = format!(
        r#"
const assert = require("assert"), vm = require("vm");
const shim = {shim};
const tick = () => new Promise((r) => setTimeout(r, 5));
async function open(secure) {{
  const posts = [], state = {{ gesture: true, granted: [] }};
  const g = {{ isSecureContext: secure, setTimeout, clearTimeout, JSON, Promise, Object, Array }};
  g.globalThis = g;
  g.__sg_hid_post = (raw) => posts.push(JSON.parse(raw));
  vm.createContext(g);
  vm.runInContext(shim, g);
  // Blink exposes HID only after the shim ran.
  g.HID = class {{
    async requestDevice() {{ if (!state.gesture) throw new Error("SecurityError"); return []; }}
    async getDevices() {{ return state.granted; }}
  }};
  await tick();
  return {{ g, posts, state, hid: new g.HID(), reply: (o) => g.__sgHidOnReply(JSON.stringify(o)) }};
}}
(async () => {{
  const p = await open(true);
  assert.strictEqual(p.g.__sg_hid_post, undefined, "the bridge must not stay reachable by the page");

  p.state.gesture = false;
  await assert.rejects(p.hid.requestDevice({{ filters: [] }}), /SecurityError/);
  assert.strictEqual(p.posts.length, 0, "no chooser without a user gesture");
  p.state.gesture = true;

  const mad = {{ vendorId: 14139, productId: 4180 }}, other = {{ vendorId: 1, productId: 2 }};
  let r = p.hid.requestDevice({{ filters: [{{ usagePage: 0xFF60, usage: 0x61 }}] }});
  await tick();
  assert.deepStrictEqual(p.posts[0].filters, [{{ usagePage: 0xFF60, usage: 0x61 }}]);
  p.reply({{ req_id: "hid_999", ...mad }}); // someone else's answer
  p.state.granted = [other, mad];
  p.reply({{ req_id: p.posts[0].req_id, ...mad }});
  assert.deepStrictEqual(Array.from(await r), [mad]);

  r = p.hid.requestDevice({{ filters: [] }});
  await tick();
  p.reply({{ req_id: p.posts[1].req_id }});
  assert.strictEqual((await r).length, 0, "cancelling gives an empty list");

  const insecure = await open(false);
  await insecure.hid.requestDevice({{ filters: [] }});
  assert.strictEqual(insecure.posts.length, 0);
}})().catch((e) => {{ console.error(e); process.exit(1); }});
"#,
        shim = serde_json::to_string(shim).expect("json")
    );
    let out = common::run_node_script(&probe).expect("node");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// v3.0.58 hid the colored dots on Windows for good: they must stay reachable from the settings.
#[test]
fn test_window_button_style_can_be_chosen() {
    let js = app_js();
    let block = slice_between(&js, "function applyWindowControlsStyle(style) {", "applyWindowControlsStyle(\"windows\");");
    let probe = format!(
        r#"
const assert = require("assert");
const on = new Set();
const document = {{ documentElement: {{ classList: {{ toggle: (c, v) => v ? on.add(c) : on.delete(c) }} }} }};
let __sgIsMacPlatform = false;
{block}
applyWindowControlsStyle("windows"); assert(!on.has("window-dots"));
applyWindowControlsStyle("dots"); assert(on.has("window-dots"));
applyWindowControlsStyle("windows"); assert(!on.has("window-dots"));
"#
    );
    let out = common::run_node_script(&probe).expect("node");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(js.contains("key === \"ui.window.controls_style\""));

    let css = read_ui_asset("assets/ui/styles.css").replace("\r\n", "\n");
    assert!(css.contains("html.window-dots .traffic-lights {\n    display: inline-flex;"));
    assert!(css.contains("html.window-dots .win-caption-controls {\n    display: none;"));
    let body = read_ui_asset("assets/ui/body.html");
    let select = slice_between(&body, "id=\"sg-win-controls-style\"", "</select>");
    assert!(select.contains("value=\"windows\"") && select.contains("value=\"dots\""));
}
