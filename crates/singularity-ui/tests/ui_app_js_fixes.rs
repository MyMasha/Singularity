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
