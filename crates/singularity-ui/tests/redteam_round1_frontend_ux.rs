//! Red-team Round 1 behavioral proof tests for frontend UX defects in
//! `assets/ui/{app.js,body.html,styles.css}`.
//!
//! Each test reads the real UI assets at runtime and executes the real extracted
//! production JavaScript handlers in Node.js (plus real DOM/CSS inspection) with
//! zero mocked-away logic under test.

mod common;

use common::{read_crate_file as read_ui_asset, run_node_script, slice_between};

fn app_js() -> String {
    read_ui_asset("assets/ui/app.js")
}

fn body_html() -> String {
    read_ui_asset("assets/ui/body.html")
}

fn styles_css() -> String {
    read_ui_asset("assets/ui/styles.css")
}

fn assert_node_passes(test_name: &str, script: &str) {
    let output = run_node_script(script)
        .unwrap_or_else(|err| panic!("{test_name}: failed to invoke node: {err}"));
    assert!(
        output.status.success(),
        "{test_name} failed in Node.js:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn extract_window_keydown_block(js: &str) -> &str {
    slice_between(
        js,
        "  window.addEventListener(\"keydown\", (e) => {\n    if (tutorialMandatoryLock && anyModalOpen()) {",
        "  // Mouse side buttons (XButton1 = Back / button 3, XButton2 = Forward / button 4)",
    )
}

fn extract_has_open_ui_dismissible(js: &str) -> &str {
    slice_between(
        js,
        "    function hasOpenUiDismissibleOnEscape() {",
        "    function dispatchKeybindCommand(cmdId) {",
    )
}

fn extract_overlay_helpers(js: &str) -> &str {
    slice_between(
        js,
        "  function anyModalOpen() {",
        "  async function checkNavigationAllowed(rawUrl) {",
    )
}

fn strip_css_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let bytes = css.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

/// Returns true if `css` contains any rule block whose selector list directly targets `target_id`
/// (e.g. `#crash-report-modal`) and whose declaration block sets `app-region: no-drag`.
fn css_id_has_no_drag_region(css: &str, target_id: &str) -> bool {
    let clean = strip_css_comments(css);
    let mut selector_buf = String::new();
    let mut decl_buf = String::new();
    let mut in_decl = false;
    let mut depth: usize = 0;

    for ch in clean.chars() {
        match ch {
            '{' => {
                if depth == 0 {
                    let trimmed = selector_buf.trim();
                    if trimmed.starts_with('@') {
                        // Enter @media / @supports wrapper; keep scanning inner rules.
                        selector_buf.clear();
                    } else {
                        in_decl = true;
                        decl_buf.clear();
                    }
                    depth += 1;
                } else {
                    if in_decl {
                        decl_buf.push(ch);
                    } else {
                        in_decl = true;
                        decl_buf.clear();
                    }
                    depth += 1;
                }
            }
            '}' => {
                if in_decl {
                    let has_no_drag = decl_buf.split(';').any(|decl| {
                        let mut parts = decl.splitn(2, ':');
                        let prop = parts.next().unwrap_or("").trim().to_ascii_lowercase();
                        let val = parts.next().unwrap_or("").trim().to_ascii_lowercase();
                        (prop == "app-region" || prop == "-webkit-app-region")
                            && val.starts_with("no-drag")
                    });
                    if has_no_drag
                        && selector_buf
                            .split(',')
                            .any(|sel| sel.trim() == target_id)
                    {
                        return true;
                    }
                    in_decl = false;
                    decl_buf.clear();
                    selector_buf.clear();
                } else {
                    selector_buf.clear();
                }
                depth = depth.saturating_sub(1);
            }
            _ => {
                if in_decl {
                    decl_buf.push(ch);
                } else {
                    selector_buf.push(ch);
                }
            }
        }
    }
    false
}

/// Defect 1:
/// `hasOpenUiDismissibleOnEscape()` must include `"v3-sidebar"` so `nav.stop` does not swallow
/// Escape, and the global `window` capture keydown handler must close `#v3-sidebar` on Escape
/// instead of falling through to `closeSheet()` or leaving the sidebar open.
#[test]
fn rt_b_r1_sidebar_closes_on_escape_and_in_dismissible_list() {
    let js = app_js();
    let dismissible_fn = extract_has_open_ui_dismissible(&js);
    let keydown_block = extract_window_keydown_block(&js);

    let script = format!(
        r#"
const assert = require("assert");

function makeClassList(initial = []) {{
  const set = new Set(initial);
  return {{
    add: (...cs) => cs.forEach((c) => set.add(c)),
    remove: (...cs) => cs.forEach((c) => set.delete(c)),
    toggle: (c, force) => {{
      const next = force === undefined ? !set.has(c) : !!force;
      if (next) set.add(c); else set.delete(c);
      return next;
    }},
    contains: (c) => set.has(c),
  }};
}}

function makeEl(id, classes = []) {{
  return {{ id, classList: makeClassList(classes), style: {{}} }};
}}

const els = {{
  "v3-sidebar": makeEl("v3-sidebar", ["open"]),
  "settings-modal": makeEl("settings-modal", ["open"]),
}};
const byId = (id) => els[id] || null;

let activeOpenSelectMenu = null;
const anyModalOpen = () => false;
const anyOverlayActive = () => false;
const hasNativeIpc = () => false;
const IS_POPOVER_MODE = false;
let tutorialMandatoryLock = false;

let sidebarCloseCalls = 0;
let closeSheetCalls = 0;
let shortcuts = [];

const handleBrowserShortcut = (name, arg) => shortcuts.push({{ name, arg }});
const closeSheet = () => {{
  closeSheetCalls++;
  els["settings-modal"].classList.remove("open");
  return true;
}};

const listeners = [];
const window = {{
  addEventListener: (type, fn, capture) => {{
    if (type === "keydown") listeners.push({{ fn, capture: !!capture }});
  }},
  __v3: {{
    isSidebarOpen: () => els["v3-sidebar"].classList.contains("open"),
    setSidebarOpen: (next) => {{
      if (!next) sidebarCloseCalls++;
      els["v3-sidebar"].classList.toggle("open", !!next);
      return !!next;
    }},
    toggleSidebar: () => {{
      const next = !els["v3-sidebar"].classList.contains("open");
      if (!next) sidebarCloseCalls++;
      els["v3-sidebar"].classList.toggle("open", next);
      return next;
    }},
    closeSidebar: () => {{
      sidebarCloseCalls++;
      els["v3-sidebar"].classList.remove("open");
      return true;
    }},
  }},
}};

const document = {{
  body: {{ classList: makeClassList(["v3-sb-open"]) }},
  activeElement: null,
  getElementById: byId,
  querySelector: () => null,
}};

{dismissible_fn}
{keydown_block}

// 1. hasOpenUiDismissibleOnEscape() must return true when ONLY #v3-sidebar is open.
assert.strictEqual(
  hasOpenUiDismissibleOnEscape(),
  true,
  "hasOpenUiDismissibleOnEscape() must return true when #v3-sidebar.open is visible (otherwise nav.stop steals Escape)"
);

// 2. Pressing Escape must close #v3-sidebar BEFORE falling through to closeSheet().
assert.strictEqual(listeners.length, 1, "expected global window capture keydown listener");
const ev = {{
  key: "Escape",
  code: "Escape",
  ctrlKey: false,
  metaKey: false,
  altKey: false,
  shiftKey: false,
  defaultPrevented: false,
  stopped: false,
  preventDefault() {{ this.defaultPrevented = true; }},
  stopPropagation() {{ this.stopped = true; }},
  stopImmediatePropagation() {{ this.stopped = true; }},
}};
listeners[0].fn(ev);

assert.strictEqual(
  els["v3-sidebar"].classList.contains("open"),
  false,
  "Escape must close #v3-sidebar (sidebar remained open)"
);
assert.strictEqual(
  ev.defaultPrevented,
  true,
  "Escape closing #v3-sidebar must call preventDefault()"
);
assert.strictEqual(
  closeSheetCalls,
  0,
  "Escape must close #v3-sidebar instead of falling through to closeSheet()"
);
assert.strictEqual(shortcuts.length, 0, "Escape closing sidebar must not invoke browser shortcuts");
console.log("RT_B_R1_SIDEBAR_ESC_OK");
"#
    );

    assert_node_passes("rt_b_r1_sidebar_closes_on_escape_and_in_dismissible_list", &script);
}

/// Defect 2:
/// The global `window` capture keydown handler must bail out when `.sg-kb-btn.capturing` is
/// present BEFORE processing global shortcuts (`Ctrl+W`, `Ctrl+T`, `F11`, `F12`), not only inside
/// the `Escape` branch.
#[test]
fn rt_b_r1_keybind_capture_blocks_global_shortcuts() {
    let js = app_js();
    let keydown_block = extract_window_keydown_block(&js);

    let script = format!(
        r#"
const assert = require("assert");

const IS_POPOVER_MODE = false;
let tutorialMandatoryLock = false;
const anyModalOpen = () => false;
const anyOverlayActive = () => false;
const hasNativeIpc = () => false;

const shortcutCalls = [];
const handleBrowserShortcut = (name, arg) => shortcutCalls.push({{ name, arg }});

let capturingBtn = {{ tagName: "BUTTON" }};
const listeners = [];
const window = {{
  addEventListener: (type, fn, capture) => {{
    if (type === "keydown") listeners.push({{ fn, capture: !!capture }});
  }},
}};
const document = {{
  body: {{ classList: {{ contains: () => false }} }},
  activeElement: null,
  getElementById: () => null,
  querySelector: (sel) => (sel === ".sg-kb-btn.capturing" ? capturingBtn : null),
}};

{keydown_block}

assert.strictEqual(listeners.length, 1, "expected global window capture keydown listener");

function fire(init) {{
  const ev = Object.assign({{
    key: "",
    code: "",
    ctrlKey: false,
    metaKey: false,
    altKey: false,
    shiftKey: false,
    repeat: false,
    defaultPrevented: false,
    preventDefault() {{ this.defaultPrevented = true; }},
    stopPropagation() {{}},
    stopImmediatePropagation() {{}},
  }}, init);
  listeners[0].fn(ev);
  return ev;
}}

const blockedCombos = [
  {{ label: "Ctrl+W", key: "w", code: "KeyW", ctrlKey: true }},
  {{ label: "Ctrl+T", key: "t", code: "KeyT", ctrlKey: true }},
  {{ label: "F11", key: "F11", code: "F11" }},
  {{ label: "F12", key: "F12", code: "F12" }},
];

for (const combo of blockedCombos) {{
  const ev = fire(combo);
  assert.strictEqual(
    shortcutCalls.length,
    0,
    `${{combo.label}} triggered global shortcut while .sg-kb-btn.capturing was active: ${{JSON.stringify(shortcutCalls)}}`
  );
  assert.strictEqual(
    ev.defaultPrevented,
    false,
    `${{combo.label}} must not be preventDefault()'d by global shortcut handler during keybind capture`
  );
}}

// Control check: once capture ends, Ctrl+T works normally.
capturingBtn = null;
const ctrlEv = fire({{ key: "t", code: "KeyT", ctrlKey: true }});
assert.strictEqual(ctrlEv.defaultPrevented, true, "Ctrl+T should work normally after capture ends");
assert.deepStrictEqual(shortcutCalls, [{{ name: "new_tab", arg: 0 }}]);
console.log("RT_B_R1_KEYBIND_CAPTURE_OK");
"#
    );

    assert_node_passes("rt_b_r1_keybind_capture_blocks_global_shortcuts", &script);
}

/// Defect 3:
/// Pressing Escape while `#omnibox-dropdown` is open must let autocomplete cancellation run
/// (restoring `state.lastTyped`, cancelling `remoteTimer`, aborting `remoteAbort`, and bumping
/// `remoteSeq`) rather than having the `window` capture listener swallow Escape before
/// `#omnibar-input` ever receives it.
#[test]
fn rt_b_r1_omnibox_escape_restores_typed_and_aborts_remote() {
    let js = app_js();
    let keydown_block = extract_window_keydown_block(&js);
    let close_all_v3 = slice_between(
        &js,
        "    function closeAllV3Popups(silent) {",
        "    const SVG_NS =",
    );
    let attach_autocomplete = slice_between(
        &js,
        "    function attachAutocompleteInput({ inputEl, dropdownEl, isTopBar }) {",
        "    attachAutocompleteInput({",
    );

    let script = format!(
        r#"
const assert = require("assert");

function makeClassList(initial = []) {{
  const set = new Set(initial);
  return {{
    add: (...cs) => cs.forEach((c) => set.add(c)),
    remove: (...cs) => cs.forEach((c) => set.delete(c)),
    toggle: (c, force) => {{
      const next = force === undefined ? !set.has(c) : !!force;
      if (next) set.add(c); else set.delete(c);
      return next;
    }},
    contains: (c) => set.has(c),
  }};
}}

function makeDomNode(tag, cls = "") {{
  const listeners = new Map();
  const node = {{
    tagName: tag.toUpperCase(),
    className: cls,
    classList: makeClassList(cls ? cls.split(/\s+/).filter(Boolean) : []),
    style: {{}},
    dataset: {{}},
    attrs: new Map(),
    children: [],
    value: "",
    textContent: "",
    selectionStart: 0,
    selectionEnd: 0,
    setAttribute(k, v) {{ this.attrs.set(k, String(v)); }},
    appendChild(child) {{ this.children.push(child); return child; }},
    replaceChildren(...items) {{ this.children = [...items]; }},
    scrollIntoView() {{}},
    setSelectionRange(s, e) {{ this.selectionStart = s; this.selectionEnd = e; }},
    blur() {{ if (document.activeElement === this) document.activeElement = null; }},
    querySelectorAll(sel) {{
      if (sel === ".omni-item") {{
        return this.children.filter((c) => c.classList.contains("omni-item"));
      }}
      return [];
    }},
    addEventListener(type, fn, capture) {{
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push({{ fn, capture: !!capture }});
    }},
    _listeners: listeners,
  }};
  return node;
}}

const inputEl = makeDomNode("input");
inputEl.id = "omnibar-input";
const dropdownEl = makeDomNode("div");
dropdownEl.id = "omnibox-dropdown";

const els = {{
  "omnibar-input": inputEl,
  "omnibox-dropdown": dropdownEl,
}};
const byId = (id) => els[id] || null;

const IS_POPOVER_MODE = false;
let tutorialMandatoryLock = false;
let privateMode = false;
let paletteDebounceTimer = 0;
let paletteAbort = null;
let omniIdx = -1;
let omniItems = [];

const anyModalOpen = () => false;
const anyOverlayActive = () => dropdownEl.classList.contains("open");
const hasNativeIpc = () => false;
const syncOverlayState = () => {{}};
const buildBookmarkKeySet = () => new Set();
const normalizeCanonicalUrlKey = (u) => String(u || "").toLowerCase();
const createOmniLeadingIconNode = () => makeDomNode("span");
const createInlineStarSvg = () => makeDomNode("span");
const labelForOmniKind = (k) => String(k || "");
const mk = (tag, cls, text) => {{
  const n = makeDomNode(tag, cls || "");
  if (text !== undefined) n.textContent = String(text);
  return n;
}};
const activateOmniboxSuggestion = () => {{}};
const openInternalPage = () => {{}};
const handleBrowserShortcut = () => {{}};
const closeSheet = () => false;

let remoteFetchSignal = null;
let resolveRemoteFetch = null;
let remoteFetchCount = 0;

const apiJson = async (url) => {{
  if (url.startsWith("/api/omnibox/suggest")) {{
    return {{
      items: [
        {{ kind: "history", title: "Rust Lang", url: "https://www.rust-lang.org/" }},
        {{ kind: "history", title: "Rust Docs", url: "https://doc.rust-lang.org/" }},
      ],
    }};
  }}
  return {{ items: [] }};
}};

const apiFetch = (url, opts) => {{
  if (url.startsWith("/api/omnibox/remote_suggest")) {{
    remoteFetchCount++;
    remoteFetchSignal = opts && opts.signal ? opts.signal : null;
    return new Promise((resolve) => {{
      resolveRemoteFetch = resolve;
    }});
  }}
  return Promise.resolve({{ ok: false, json: async () => ({{}}) }});
}};

const winListeners = [];
const window = {{
  __sgOmniPrefs: {{ inline_enabled: true, search_autocomplete: true }},
  addEventListener(type, fn, capture) {{
    if (type === "keydown") winListeners.push({{ fn, capture: !!capture }});
  }},
}};
const document = {{
  body: {{ classList: makeClassList() }},
  activeElement: inputEl,
  getElementById: byId,
  querySelector: () => null,
}};

{close_all_v3}
window.__v3 = {{ closeAllV3Popups }};
{keydown_block}
{attach_autocomplete}

const attached = attachAutocompleteInput({{ inputEl, dropdownEl, isTopBar: true }});
if (attached && attached.cancel) {{
  window.__v3.cancelOmniboxAutocomplete = attached.cancel;
}}

function dispatchKeydownCaptureChain(target, init) {{
  const ev = Object.assign({{
    key: "",
    code: "",
    ctrlKey: false,
    metaKey: false,
    altKey: false,
    shiftKey: false,
    defaultPrevented: false,
    _stopProp: false,
    _stopImm: false,
    preventDefault() {{ this.defaultPrevented = true; }},
    stopPropagation() {{ this._stopProp = true; }},
    stopImmediatePropagation() {{ this._stopImm = true; this._stopProp = true; }},
  }}, init);

  // Real DOM capture phase order: window capture -> target capture
  for (const l of winListeners.filter((x) => x.capture)) {{
    l.fn(ev);
    if (ev._stopImm) break;
  }}
  if (!ev._stopProp) {{
    const tList = target._listeners.get("keydown") || [];
    for (const l of tList.filter((x) => x.capture)) {{
      l.fn(ev);
      if (ev._stopImm) break;
    }}
  }}
  return ev;
}}

(async () => {{
  // 1. User types "rust" in #omnibar-input
  inputEl.value = "rust";
  inputEl.selectionStart = 4;
  inputEl.selectionEnd = 4;
  for (const l of (inputEl._listeners.get("input") || [])) l.fn({{}});

  // Wait for both local suggest (55ms) and remote suggest (120ms) timers to fire
  await new Promise((r) => setTimeout(r, 180));

  assert.strictEqual(dropdownEl.classList.contains("open"), true, "setup failed: dropdown must be open");
  assert.strictEqual(remoteFetchCount, 1, "setup failed: remote_suggest request should be in-flight");
  assert.ok(remoteFetchSignal, "setup failed: remote_suggest must use AbortSignal");
  assert.strictEqual(remoteFetchSignal.aborted, false, "setup failed: remote request should still be active before Escape");

  // 2. User presses ArrowDown to preview first suggestion ("https://www.rust-lang.org/")
  dispatchKeydownCaptureChain(inputEl, {{ key: "ArrowDown", code: "ArrowDown" }});
  assert.strictEqual(
    inputEl.value,
    "https://www.rust-lang.org/",
    "setup failed: ArrowDown should preview first suggestion in omnibar"
  );

  // 3. User presses Escape while #omnibox-dropdown is open
  const escEv = dispatchKeydownCaptureChain(inputEl, {{ key: "Escape", code: "Escape" }});
  assert.strictEqual(escEv.defaultPrevented, true, "Escape should be handled");
  assert.strictEqual(dropdownEl.classList.contains("open"), false, "Escape must close #omnibox-dropdown");
  assert.strictEqual(
    inputEl.value,
    "rust",
    `Escape must restore user's lastTyped ("rust"), got "${{inputEl.value}}" (window capture listener swallowed Escape before omnibox handler ran)`
  );
  assert.strictEqual(
    remoteFetchSignal.aborted,
    true,
    "Escape must abort in-flight remote_suggest AbortController"
  );

  // 4. Even if a stale remote_suggest response resolves after Escape, remoteSeq must reject it
  //    so the closed dropdown is NOT resurrected.
  resolveRemoteFetch({{
    ok: true,
    json: async () => ({{ engine_name: "DuckDuckGo", suggestions: ["rust stale ghost"] }}),
  }});
  await new Promise((r) => setTimeout(r, 20));
  assert.strictEqual(
    dropdownEl.classList.contains("open"),
    false,
    "Stale remote_suggest response must not reopen #omnibox-dropdown after Escape (remoteSeq not bumped)"
  );
  console.log("RT_B_R1_OMNIBOX_ESC_OK");
}})().catch((err) => {{
  console.error(err);
  process.exit(1);
}});
"#
    );

    assert_node_passes("rt_b_r1_omnibox_escape_restores_typed_and_aborts_remote", &script);
}

/// Defect 4:
/// `hasOpenUiDismissibleOnEscape()` must include `#image-viewer-stage` so the user keybind
/// dispatcher (`escape -> nav.stop`) does not swallow Escape when viewing a local image.
#[test]
fn rt_b_r1_image_viewer_in_escape_dismissible() {
    let js = app_js();
    let dismissible_fn = extract_has_open_ui_dismissible(&js);
    let keybind_listener = slice_between(
        &js,
        "      window.addEventListener(\"keydown\", (e) => {\n        if (e.defaultPrevented || activeKeybindCapture",
        "      // Omnibar indicators are updated event-driven",
    );

    let script = format!(
        r#"
const assert = require("assert");

const openIds = new Set(["image-viewer-stage"]);
const byId = (id) => ({{
  id,
  classList: {{ contains: (c) => c === "open" && openIds.has(id) }},
  style: {{}},
}});

let activeOpenSelectMenu = null;
let activeKeybindCapture = false;
let tutorialMandatoryLock = false;
const anyModalOpen = () => false;
const normalizeEventToCombo = (e) => String(e.key || "").toLowerCase();
const userKeybindMap = new Map([["escape", "nav.stop"]]);

const dispatched = [];
const dispatchKeybindCommand = (cmdId) => {{
  dispatched.push(cmdId);
  return true;
}};

const listeners = [];
const window = {{
  addEventListener: (type, fn, capture) => {{
    if (type === "keydown") listeners.push({{ fn, capture: !!capture }});
  }},
}};
const document = {{ activeElement: null }};

{dismissible_fn}
{keybind_listener}

assert.strictEqual(
  hasOpenUiDismissibleOnEscape(),
  true,
  "hasOpenUiDismissibleOnEscape() must return true when #image-viewer-stage.open is active"
);

assert.strictEqual(listeners.length, 1, "expected custom keybind window keydown listener");
const ev = {{
  key: "Escape",
  code: "Escape",
  ctrlKey: false,
  altKey: false,
  metaKey: false,
  defaultPrevented: false,
  preventDefault() {{ this.defaultPrevented = true; }},
  stopPropagation() {{}},
}};
listeners[0].fn(ev);

assert.deepStrictEqual(
  dispatched,
  [],
  `nav.stop must not swallow Escape while #image-viewer-stage is open (dispatched: ${{JSON.stringify(dispatched)}})`
);
assert.strictEqual(ev.defaultPrevented, false, "keybind dispatcher must yield Escape to image viewer");
console.log("RT_B_R1_IMAGE_VIEWER_ESC_OK");
"#
    );

    assert_node_passes("rt_b_r1_image_viewer_in_escape_dismissible", &script);
}

/// Defect 5:
/// `syncViewportToActiveTab` and `closeClearDataModal` must close any open `.sg-select-menu`
/// BEFORE evaluating `anyOverlayActive()`, otherwise native IPC gets stuck with
/// `overlay_open: true` / `set_overlay { open: true }`.
#[test]
fn rt_b_r1_custom_select_menus_closed_on_tab_switch_and_clear_data_close() {
    let js = app_js();
    let overlay_helpers = extract_overlay_helpers(&js);
    let close_all_v3 = slice_between(
        &js,
        "    function closeAllV3Popups(silent) {",
        "    const SVG_NS =",
    );
    let sync_viewport = slice_between(
        &js,
        "  function syncViewportToActiveTab(actionMode, opts) {",
        "  async function openBackgroundLazyTab(",
    );
    let close_clear_data = slice_between(
        &js,
        "  function closeClearDataModal() {",
        "  async function submitClearBrowsingDataModal() {",
    );

    let script = format!(
        r#"
const assert = require("assert");

function makeClassList(initial = []) {{
  const set = new Set(initial);
  return {{
    add: (...cs) => cs.forEach((c) => set.add(c)),
    remove: (...cs) => cs.forEach((c) => set.delete(c)),
    toggle: (c, force) => {{
      const next = force === undefined ? !set.has(c) : !!force;
      if (next) set.add(c); else set.delete(c);
      return next;
    }},
    contains: (c) => set.has(c),
  }};
}}

function makeEl(id, classes = []) {{
  return {{ id, classList: makeClassList(classes), style: {{}}, value: "", src: "", dataset: {{}} }};
}}

const els = {{
  "omnibar-input": makeEl("omnibar-input"),
  "settings-modal": makeEl("settings-modal"),
  "image-viewer-stage": makeEl("image-viewer-stage"),
  "ntp-view": makeEl("ntp-view"),
  "web-view": makeEl("web-view"),
  "web-frame": makeEl("web-frame"),
  "clear-data-modal": makeEl("clear-data-modal"),
  "group-editor-bar": makeEl("group-editor-bar"),
  "tab-context-menu": makeEl("tab-context-menu"),
  "onboarding-overlay": makeEl("onboarding-overlay"),
  "crash-report-modal": makeEl("crash-report-modal"),
  "v3-popover-panel": makeEl("v3-popover-panel"),
}};
const byId = (id) => els[id] || null;

let selectMenuOpen = true;
let closeSelectCalls = 0;
let ipcLog = [];
let viewportSyncSeq = 0;
let paletteDebounceTimer = 0;
let paletteAbort = null;
let omniIdx = -1;
let currentZoomPct = 100;
let activeMuted = false;
let syncViewportCalls = 0;

const activeTab = {{
  id: 42,
  url: "https://example.com/",
  title: "Example",
  zoomPct: 100,
  audioMuted: false,
  canGoBack: false,
  canGoForward: false,
  mediaTimeSec: 0,
  scrollY: 0,
  unloaded: false,
  startPaused: false,
}};

const getActiveTab = () => activeTab;
const findTabGroup = () => null;
const hasNativeIpc = () => true;
const sendNativeIpc = (msg) => ipcLog.push(msg);
const isInternalUiUrl = () => false;
const isInternalImageUrl = () => false;
const isInternalSettingsUrl = () => false;
const syncActiveMuteVisualState = () => {{}};
const renderTabs = () => {{}};
const updateBookmarkStarState = () => {{}};
const updateDrmBadge = () => {{}};
const updateNavArrowsState = () => {{}};
const syncReloadStopButton = () => {{}};
const persistOpenTabsIfEnabled = () => {{}};
const setBlackHoleSuspended = () => {{}};
const syncUpdateFloatingBarVisibility = () => {{}};
const stopVaultTotpTicker = () => {{}};
const closeGroupEditor = () => {{}};
const closeHtmlTabContextMenu = () => {{}};
const checkNavigationAllowed = async (u) => ({{ allowed: true, url: u }});
const showBlockedNavigationState = () => {{}};
const updateSingleTabPill = () => {{}};

const document = {{
  body: {{ classList: makeClassList(["bar-only"]) }},
  getElementById: byId,
  querySelector: (sel) => (sel === ".sg-select-menu.open" && selectMenuOpen ? {{ classList: makeClassList(["sg-select-menu", "open"]) }} : null),
}};

const window = {{
  __sgCloseCustomSelectMenus: () => {{
    closeSelectCalls++;
    selectMenuOpen = false;
  }},
}};

const syncOverlayState = (silent) => {{
  if (!silent) {{
    sendNativeIpc({{ cmd: "set_overlay", open: anyOverlayActive() }});
  }}
}};

{overlay_helpers}
{close_all_v3}
window.__v3 = {{ closeAllV3Popups, syncOverlayState, syncChromeInsets: () => {{}} }};
{sync_viewport}

// Part A: Tab switch (syncViewportToActiveTab) with an open .sg-select-menu
selectMenuOpen = true;
ipcLog = [];
syncViewportToActiveTab("activate");

assert.strictEqual(
  selectMenuOpen,
  false,
  "syncViewportToActiveTab must close open .sg-select-menu before evaluating anyOverlayActive()"
);
const activateMsg = ipcLog.find((m) => m.cmd === "activate_tab");
assert.ok(activateMsg, "expected activate_tab IPC during syncViewportToActiveTab");
assert.strictEqual(
  activateMsg.overlay_open,
  false,
  `activate_tab received overlay_open=${{activateMsg.overlay_open}} because open .sg-select-menu was not closed before anyOverlayActive()`
);

// Part B: closeClearDataModal() with an open .sg-select-menu inside the modal
const realSyncViewport = syncViewportToActiveTab;
syncViewportToActiveTab = function(mode, opts) {{
  syncViewportCalls++;
  return realSyncViewport(mode, opts);
}};
{close_clear_data}

els["clear-data-modal"].classList.add("open");
selectMenuOpen = true;
ipcLog = [];
syncViewportCalls = 0;

const closed = closeClearDataModal();
assert.strictEqual(closed, true, "closeClearDataModal should return true when modal was open");
assert.strictEqual(
  selectMenuOpen,
  false,
  "closeClearDataModal must close open .sg-select-menu before calling syncOverlayState / anyOverlayActive()"
);
const setOverlayMsg = ipcLog.find((m) => m.cmd === "set_overlay");
assert.ok(setOverlayMsg, "expected set_overlay IPC during closeClearDataModal");
assert.strictEqual(
  setOverlayMsg.open,
  false,
  `closeClearDataModal sent set_overlay open=${{setOverlayMsg.open}} because .sg-select-menu remained open`
);
assert.strictEqual(
  syncViewportCalls,
  1,
  "closeClearDataModal must call syncViewportToActiveTab('activate') once overlay is cleared"
);
console.log("RT_B_R1_SELECT_MENU_CLOSE_OK");
"#
    );

    assert_node_passes(
        "rt_b_r1_custom_select_menus_closed_on_tab_switch_and_clear_data_close",
        &script,
    );
}

/// Defect 6:
/// When both `#toast.show` and `#settings-modal` are open, pressing Escape must dismiss `#toast`
/// FIRST before closing `#settings-modal` via `closeSheet()`.
#[test]
fn rt_b_r1_toast_escape_priority_above_settings_sheet() {
    let js = app_js();
    let keydown_block = extract_window_keydown_block(&js);

    let script = format!(
        r##"
const assert = require("assert");

function makeClassList(initial = []) {{
  const set = new Set(initial);
  return {{
    add: (...cs) => cs.forEach((c) => set.add(c)),
    remove: (...cs) => cs.forEach((c) => set.delete(c)),
    contains: (c) => set.has(c),
  }};
}}

const toastEl = {{ id: "toast", classList: makeClassList(["show"]), style: {{}} }};
const settingsEl = {{ id: "settings-modal", classList: makeClassList(["open"]), style: {{}} }};
const els = {{ toast: toastEl, "settings-modal": settingsEl }};

const IS_POPOVER_MODE = false;
let tutorialMandatoryLock = false;
const anyModalOpen = () => false;
const anyOverlayActive = () => false;
const hasNativeIpc = () => false;

let toastDismissCalls = 0;
let closeSheetCalls = 0;
const dismissToast = () => {{
  toastDismissCalls++;
  toastEl.classList.remove("show", "clickable", "hiding");
}};
const closeSheet = () => {{
  if (!settingsEl.classList.contains("open")) return false;
  closeSheetCalls++;
  settingsEl.classList.remove("open");
  return true;
}};

const listeners = [];
const window = {{
  addEventListener: (type, fn, capture) => {{
    if (type === "keydown") listeners.push({{ fn, capture: !!capture }});
  }},
}};
const document = {{
  body: {{ classList: makeClassList() }},
  activeElement: null,
  getElementById: (id) => els[id] || null,
  querySelector: () => null,
}};

{keydown_block}

function fireEsc() {{
  const ev = {{
    key: "Escape",
    code: "Escape",
    ctrlKey: false,
    metaKey: false,
    altKey: false,
    shiftKey: false,
    defaultPrevented: false,
    preventDefault() {{ this.defaultPrevented = true; }},
    stopPropagation() {{}},
    stopImmediatePropagation() {{}},
  }};
  listeners[0].fn(ev);
  return ev;
}}

// 1st Escape: dismiss visible toast WITHOUT closing settings sheet
const ev1 = fireEsc();
assert.strictEqual(ev1.defaultPrevented, true);
assert.strictEqual(toastDismissCalls, 1, "1st Escape must dismiss #toast.show");
assert.strictEqual(toastEl.classList.contains("show"), false, "#toast must lose .show on 1st Escape");
assert.strictEqual(
  closeSheetCalls,
  0,
  "1st Escape must NOT close #settings-modal while #toast.show is visible"
);
assert.strictEqual(settingsEl.classList.contains("open"), true, "#settings-modal must stay open after 1st Escape");

// 2nd Escape: now that toast is dismissed, close settings sheet
const ev2 = fireEsc();
assert.strictEqual(ev2.defaultPrevented, true);
assert.strictEqual(closeSheetCalls, 1, "2nd Escape must close #settings-modal");
assert.strictEqual(settingsEl.classList.contains("open"), false);
console.log("RT_B_R1_TOAST_ESC_PRIORITY_OK");
"##
    );

    assert_node_passes("rt_b_r1_toast_escape_priority_above_settings_sheet", &script);
}

/// Defect 7:
/// `#crash-report-modal` must provide a header `×` close button AND backdrop click-outside
/// dismissal, and `styles.css` must include all `inset: 0` modals (`#command-palette-modal`,
/// `#tab-search-modal`, `#clear-data-modal`, `#v3-internal-frame-modal`, `#crash-report-modal`)
/// in `app-region: no-drag`.
#[test]
fn rt_b_r1_crash_modal_close_and_inset_modals_no_drag() {
    let html = body_html();
    let js = app_js();
    let css = styles_css();

    // 1. #crash-report-modal header must include an explicit × / &times; close button
    let crash_html = slice_between(
        &html,
        "<div id=\"crash-report-modal\"",
        "<div id=\"clear-data-modal\"",
    );
    let crash_header = slice_between(crash_html, "<div class=\"crash-header\">", "<textarea");
    assert!(
        crash_header.contains("<button")
            && (crash_header.contains("×") || crash_header.contains("&times;")),
        "#crash-report-modal .crash-header must contain a header × close button; found:\n{crash_header}"
    );

    // Extract the header close button's id attribute so we can verify its JS click handler too.
    let btn_tag = crash_header
        .split("<button")
        .nth(1)
        .expect("header close <button> missing");
    let header_btn_id = btn_tag
        .split("id=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("#crash-report-modal header close button must have an id attribute");

    // 2. Execute the real crash-modal click wiring block in Node.js to verify:
    //    - header × button click calls closeCrashReportModal()
    //    - backdrop click (target === currentTarget) calls closeCrashReportModal()
    //    - inner card click (target !== currentTarget) does NOT close the modal
    let wiring_slice = slice_between(
        &js,
        "    onClick(\"btn-crash-copy\", () => copyCrashReport());",
        "    onClick(\"btn-update-floating-close\",",
    );

    let script = format!(
        r#"
const assert = require("assert");

const els = new Map();
function makeBtn(id) {{
  const handlers = [];
  const obj = {{
    id,
    addEventListener(type, fn) {{ if (type === "click") handlers.push(fn); }},
    dispatchClick(ev) {{ handlers.forEach((fn) => fn(ev)); }},
  }};
  els.set(id, obj);
  return obj;
}}

const crashModal = makeBtn("crash-report-modal");
const crashCard = {{ id: "crash-card-inner" }};
const headerCloseBtn = makeBtn({header_btn_id:?});
const footerCloseBtn = makeBtn("btn-crash-close");
makeBtn("btn-crash-copy");
makeBtn("btn-clear-data-close");
makeBtn("btn-clear-data-cancel");
makeBtn("btn-clear-data-confirm");
makeBtn("clear-data-modal");

let closeCrashCalls = 0;
const copyCrashReport = () => {{}};
const closeCrashReportModal = () => {{ closeCrashCalls++; }};
const closeClearDataModal = () => {{}};
const submitClearBrowsingDataModal = () => {{}};
const onClick = (id, fn) => {{
  const el = els.get(id);
  if (el) el.addEventListener("click", fn);
}};
const document = {{
  getElementById: (id) => els.get(id) || null,
}};

{wiring_slice}

// Header × button click closes modal
headerCloseBtn.dispatchClick({{ target: headerCloseBtn, currentTarget: headerCloseBtn }});
assert.strictEqual(
  closeCrashCalls,
  1,
  `Header close button #{header_btn_id} must invoke closeCrashReportModal() on click`
);

// Inner card click must NOT close modal
crashModal.dispatchClick({{ target: crashCard, currentTarget: crashModal }});
assert.strictEqual(
  closeCrashCalls,
  1,
  "Clicking inside .crash-card must NOT dismiss #crash-report-modal"
);

// Backdrop click-outside MUST close modal
crashModal.dispatchClick({{ target: crashModal, currentTarget: crashModal }});
assert.strictEqual(
  closeCrashCalls,
  2,
  "Clicking #crash-report-modal backdrop (e.target === e.currentTarget) must invoke closeCrashReportModal()"
);

// Footer Close button still works
footerCloseBtn.dispatchClick({{ target: footerCloseBtn, currentTarget: footerCloseBtn }});
assert.strictEqual(closeCrashCalls, 3);
console.log("RT_B_R1_CRASH_MODAL_OK");
"#
    );

    assert_node_passes("rt_b_r1_crash_modal_close_and_inset_modals_no_drag", &script);

    // 3. All `inset: 0` modals must be covered by `app-region: no-drag` in styles.css
    for modal_id in [
        "#command-palette-modal",
        "#tab-search-modal",
        "#clear-data-modal",
        "#v3-internal-frame-modal",
        "#crash-report-modal",
    ] {
        assert!(
            css_id_has_no_drag_region(&css, modal_id),
            "styles.css must include `{modal_id}` in an `app-region: no-drag` rule so inset:0 modal backdrop/header cannot drag the frameless window"
        );
    }
}

/// Defect 8:
/// `anyOverlayActive()` must include `"group-editor-bar"` and `openGroupEditor` must call
/// `syncOverlayState` so the native shell expands the UI overlay and does not clip the group
/// editor bar in `bar-only` mode.
#[test]
fn rt_b_r1_group_editor_syncs_overlay_and_in_any_overlay_active() {
    let js = app_js();
    let overlay_helpers = extract_overlay_helpers(&js);
    let group_editor_fns = slice_between(
        &js,
        "  function openGroupEditor(groupId) {",
        "  function ungroupEditingGroup() {",
    );

    let script = format!(
        r##"
const assert = require("assert");

function makeClassList(initial = []) {{
  const set = new Set(initial);
  return {{
    add: (...cs) => cs.forEach((c) => set.add(c)),
    remove: (...cs) => cs.forEach((c) => set.delete(c)),
    contains: (c) => set.has(c),
  }};
}}

const bar = {{ id: "group-editor-bar", classList: makeClassList() }};
const inp = {{ id: "group-editor-name", value: "", focus() {{}}, select() {{}} }};
const pal = {{
  id: "group-editor-colors",
  children: [],
  replaceChildren() {{ this.children = []; }},
  appendChild(c) {{ this.children.push(c); }},
  querySelectorAll() {{ return this.children; }},
}};
const els = {{
  "group-editor-bar": bar,
  "group-editor-name": inp,
  "group-editor-colors": pal,
}};

let editingGroupId = null;
const TAB_GROUP_COLORS = [{{ hex: "#f59e0b", nameEn: "Amber", nameFr: "Ambre" }}];
const grp = {{ id: "g1", title: "Research", color: "#f59e0b" }};
const findTabGroup = (id) => (id === "g1" ? grp : null);
const L = (en) => en;
const renderTabs = () => {{}};
const persistOpenTabsIfEnabled = () => {{}};

const syncEvents = [];
const ipcEvents = [];
const sendNativeIpc = (msg) => ipcEvents.push(msg);

const document = {{
  getElementById: (id) => els[id] || null,
  querySelector: () => null,
  createElement: () => ({{
    type: "",
    className: "",
    style: {{}},
    title: "",
    classList: makeClassList(),
    addEventListener() {{}},
  }}),
}};

{overlay_helpers}

const window = {{
  __v3: {{
    syncOverlayState: (silent) => {{
      syncEvents.push({{ silent: !!silent, overlayActiveAtCall: anyOverlayActive() }});
    }},
  }},
}};

{group_editor_fns}

assert.strictEqual(anyOverlayActive(), false, "no overlay should be active initially");

openGroupEditor("g1");

assert.strictEqual(bar.classList.contains("open"), true, "openGroupEditor must open #group-editor-bar");
assert.strictEqual(
  anyOverlayActive(),
  true,
  "anyOverlayActive() must return true when #group-editor-bar is open"
);
assert.ok(
  syncEvents.length >= 1,
  "openGroupEditor must call window.__v3.syncOverlayState so bar-only webview mode does not clip #group-editor-bar"
);
assert.strictEqual(
  syncEvents[syncEvents.length - 1].overlayActiveAtCall,
  true,
  "anyOverlayActive() must already be true when openGroupEditor calls syncOverlayState"
);

// Closing must restore overlay state back to false
const wasOpen = closeGroupEditor();
assert.strictEqual(wasOpen, true);
assert.strictEqual(anyOverlayActive(), false, "anyOverlayActive() must be false after closeGroupEditor()");
assert.strictEqual(syncEvents[syncEvents.length - 1].overlayActiveAtCall, false);
console.log("RT_B_R1_GROUP_EDITOR_OVERLAY_OK");
"##
    );

    assert_node_passes("rt_b_r1_group_editor_syncs_overlay_and_in_any_overlay_active", &script);
}

/// Defect 9:
/// Pressing Escape when `#onboarding-overlay` is open and `!tutorialMandatoryLock` (reopened
/// tutorial) must close `#onboarding-overlay` and restore overlay state, while keeping the
/// mandatory first-run lock (`tutorialMandatoryLock === true`) un-dismissible by Escape.
#[test]
fn rt_b_r1_reopened_onboarding_closes_on_escape() {
    let js = app_js();
    let keydown_block = extract_window_keydown_block(&js);
    let overlay_helpers = extract_overlay_helpers(&js);

    let script = format!(
        r#"
const assert = require("assert");

function makeClassList(initial = []) {{
  const set = new Set(initial);
  return {{
    add: (...cs) => cs.forEach((c) => set.add(c)),
    remove: (...cs) => cs.forEach((c) => set.delete(c)),
    contains: (c) => set.has(c),
  }};
}}

const obEl = {{ id: "onboarding-overlay", classList: makeClassList(["open"]), style: {{}} }};
const els = {{ "onboarding-overlay": obEl }};

const IS_POPOVER_MODE = false;
let tutorialMandatoryLock = true;
const hasNativeIpc = () => true;

let overlaySyncCalls = 0;
let ipcCalls = [];
let viewportSyncCalls = 0;
const sendNativeIpc = (msg) => ipcCalls.push(msg);
const syncViewportToActiveTab = () => {{ viewportSyncCalls++; }};
const closeSheet = () => false;

const listeners = [];
const window = {{
  addEventListener: (type, fn, capture) => {{
    if (type === "keydown") listeners.push({{ fn, capture: !!capture }});
  }},
  __v3: {{
    syncOverlayState: () => {{ overlaySyncCalls++; }},
  }},
}};
const document = {{
  body: {{ classList: makeClassList() }},
  activeElement: null,
  getElementById: (id) => els[id] || null,
  querySelector: () => null,
}};

{overlay_helpers}
{keydown_block}

function fireEsc() {{
  const ev = {{
    key: "Escape",
    code: "Escape",
    ctrlKey: false,
    metaKey: false,
    altKey: false,
    shiftKey: false,
    defaultPrevented: false,
    preventDefault() {{ this.defaultPrevented = true; }},
    stopPropagation() {{}},
    stopImmediatePropagation() {{}},
  }};
  listeners[0].fn(ev);
  return ev;
}}

// 1. Mandatory first-run lock MUST still block Escape dismissal.
tutorialMandatoryLock = true;
obEl.classList.add("open");
const lockedEv = fireEsc();
assert.strictEqual(lockedEv.defaultPrevented, true, "mandatory onboarding must preventDefault Escape");
assert.strictEqual(
  obEl.classList.contains("open"),
  true,
  "mandatory onboarding (tutorialMandatoryLock=true) must NOT close on Escape"
);

// 2. Reopened onboarding (tutorialMandatoryLock=false) MUST close on Escape and sync overlay state.
tutorialMandatoryLock = false;
overlaySyncCalls = 0;
ipcCalls = [];
viewportSyncCalls = 0;
const reopenedEv = fireEsc();
assert.strictEqual(reopenedEv.defaultPrevented, true, "Escape must handle closing reopened onboarding");
assert.strictEqual(
  obEl.classList.contains("open"),
  false,
  "Reopened #onboarding-overlay (!tutorialMandatoryLock) must close on Escape"
);
const syncedOverlay =
  overlaySyncCalls > 0 ||
  viewportSyncCalls > 0 ||
  ipcCalls.some((m) => m.cmd === "set_overlay" && m.open === false);
assert.strictEqual(
  syncedOverlay,
  true,
  "Closing reopened #onboarding-overlay on Escape must sync overlay / viewport state"
);
console.log("RT_B_R1_REOPENED_ONBOARDING_ESC_OK");
"#
    );

    assert_node_passes("rt_b_r1_reopened_onboarding_closes_on_escape", &script);
}

/// Defect 10:
/// In `body.html`, `#privacy-cookies-section` lives inside `#pane-mullvad` (NOT `#pane-tokens`).
/// Clicking `"Cookies & Site Data"` in the `site_info` popover must dispatch
/// `sendPopoverAction("open_settings", { section: "mullvad" }, true)` instead of `section: "tokens"`.
#[test]
fn rt_b_r1_site_info_cookies_opens_mullvad_section() {
    let html = body_html();
    let js = app_js();

    // 1. Ground-truth DOM check: #privacy-cookies-section is inside #pane-mullvad, not #pane-tokens.
    let mullvad_pane = slice_between(
        &html,
        "<div class=\"panel-grid\" id=\"pane-mullvad\">",
        "<div class=\"sheet-body\" id=\"pane-settings\">",
    );
    let tokens_pane = slice_between(
        &html,
        "<div class=\"panel-grid\" id=\"pane-tokens\">",
        "<div class=\"panel-grid\" id=\"pane-bookmarks\">",
    );
    assert!(
        mullvad_pane.contains("id=\"privacy-cookies-section\""),
        "ground truth: #privacy-cookies-section must live in #pane-mullvad"
    );
    assert!(
        !tokens_pane.contains("id=\"privacy-cookies-section\""),
        "ground truth: #privacy-cookies-section does not live in #pane-tokens"
    );

    // 2. Execute the real `site_info` popover rendering branch in Node.js and click the button.
    let site_info_branch = slice_between(
        &js,
        "      else if (kind === \"site_info\") {",
        "      // --- POPOVER: OMNIBAR ZOOM CONTROL",
    );

    let script = format!(
        r#"
const assert = require("assert");

function makeEl(tag, cls, text) {{
  const handlers = [];
  const node = {{
    tagName: tag.toUpperCase(),
    className: cls || "",
    textContent: text !== undefined ? String(text) : "",
    style: {{}},
    dataset: {{}},
    children: [],
    classList: {{ toggle() {{}} }},
    setAttribute() {{}},
    appendChild(c) {{ this.children.push(c); return c; }},
    addEventListener(type, fn) {{ if (type === "click") handlers.push(fn); }},
    click() {{ handlers.forEach((fn) => fn()); }},
  }};
  return node;
}}

const el = (tag, cls, text) => makeEl(tag, cls, text);
const L = (en) => en;
const currentLang = "en";
const mySeq = 1;
const popoverRenderSeq = 1;
const buildSiteSecuritySvg = () => makeEl("svg");
const extractUrlOriginClient = (u) => u;
const classifyUrlSecurityClient = () => "secure";
const apiFetch = async () => ({{ json: async () => ({{ grants: {{}} }}) }});
const apiPost = async () => ({{ json: async () => ({{ ok: true }}) }});

const actions = [];
const sendPopoverAction = (action, payload, closeAfter) => {{
  actions.push({{ action, payload, closeAfter }});
}};

const header = makeEl("div");
const body = makeEl("div");
const footer = makeEl("div");
const closeBtn = makeEl("button", "", "×");
let hasFooter = false;
const kind = "site_info";
const p = {{
  url: "https://example.com/page",
  origin: "https://example.com",
  host: "example.com",
  security_info: {{ status: "secure", tls_version: "TLS 1.3" }},
}};

(async () => {{
  if (false) {{}}
  {site_info_branch}

  const cookiesBtn = footer.children.find(
    (btn) => btn.textContent === "Cookies & Site Data" || btn.textContent === "Cookies & Données"
  );
  assert.ok(cookiesBtn, "site_info popover footer must render a 'Cookies & Site Data' button");
  cookiesBtn.click();

  assert.strictEqual(actions.length, 1, "clicking Cookies & Site Data must emit one popover action");
  assert.strictEqual(actions[0].action, "open_settings");
  assert.strictEqual(
    actions[0].payload && actions[0].payload.section,
    "mullvad",
    `Cookies & Site Data must route to section "mullvad" (where #privacy-cookies-section lives), got ${{JSON.stringify(actions[0].payload)}}`
  );
  assert.strictEqual(actions[0].closeAfter, true);
  console.log("RT_B_R1_SITE_INFO_COOKIES_OK");
}})().catch((err) => {{
  console.error(err);
  process.exit(1);
}});
"#
    );

    assert_node_passes("rt_b_r1_site_info_cookies_opens_mullvad_section", &script);
}

/// Defect 11:
/// `app.js`'s `sg-open-internal` `postMessage` relay (and/or `openInternalPage`) must intercept
/// `"start"` and shell-handled slugs (`"settings"`, `"bookmarks"`, etc.) instead of loading
/// `/browser/start` / `/browser/settings` / `/browser/bookmarks` into `#v3-internal-iframe`
/// where the Rust backend returns `404 Not Found`.
#[test]
fn rt_b_r1_internal_pages_start_and_shell_slugs_handled() {
    let js = app_js();
    let frame_fns = slice_between(
        &js,
        "    function openInternalPage(slug) {",
        "    function closeFindBar(silent) {",
    );
    let msg_relay = slice_between(
        &js,
        "    // Authenticated postMessage relay for sandboxed browser:// pages inside #v3-internal-iframe",
        "    document.querySelectorAll(\".v3-sb-tab[data-sb]\")",
    );

    let script = format!(
        r#"
const assert = require("assert");

function makeClassList(initial = []) {{
  const set = new Set(initial);
  return {{
    add: (...cs) => cs.forEach((c) => set.add(c)),
    remove: (...cs) => cs.forEach((c) => set.delete(c)),
    contains: (c) => set.has(c),
  }};
}}

const iframeWin = {{ postMessage() {{}} }};
const iframeAttrs = new Map();
const iframe = {{
  src: "/browser/urls",
  srcdoc: "",
  contentWindow: iframeWin,
  setAttribute(k, v) {{ iframeAttrs.set(k, String(v)); }},
  hasAttribute(k) {{ return iframeAttrs.has(k); }},
  removeAttribute(k) {{
    iframeAttrs.delete(k);
    if (k === "src") this.src = "";
    if (k === "srcdoc") this.srcdoc = "";
  }},
}};
const modal = {{ id: "v3-internal-frame-modal", classList: makeClassList(["open"]) }};
const title = {{ id: "v3-internal-frame-title", textContent: "browser://urls" }};
const els = {{
  "v3-internal-frame-modal": modal,
  "v3-internal-iframe": iframe,
  "v3-internal-frame-title": title,
}};
const byId = (id) => els[id] || null;

const shellCalls = [];
const openSheet = (sec) => shellCalls.push({{ fn: "openSheet", sec }});
const handleBrowserShortcut = (cmd, arg) => shellCalls.push({{ fn: "shortcut", cmd, arg }});
const executePaletteCommand = (cmd) => shellCalls.push({{ fn: "palette", cmd }});
const openNewTab = () => shellCalls.push({{ fn: "openNewTab" }});
const createNewTab = () => shellCalls.push({{ fn: "createNewTab" }});
const openUrlInActiveTab = (u) => shellCalls.push({{ fn: "openUrlInActiveTab", u }});
const setSidebarOpen = (open) => shellCalls.push({{ fn: "setSidebarOpen", open }});
const renderSidebarPanel = (tab) => shellCalls.push({{ fn: "renderSidebarPanel", tab }});
const openReaderPreview = () => shellCalls.push({{ fn: "openReaderPreview" }});
const closeAllV3Popups = () => {{}};
const syncOverlayState = () => {{}};
const syncViewportToActiveTab = (mode) => shellCalls.push({{ fn: "syncViewport", mode }});
const INTERNAL_IFRAME_API_ALLOWLIST = new Map();
const apiFetch = async () => ({{ ok: true, status: 200, text: async () => "{{}}" }});
const apiPost = async () => ({{ ok: true, status: 200, text: async () => "{{}}" }});

const msgListeners = [];
const window = {{
  location: {{ origin: "http://127.0.0.1:41000" }},
  addEventListener(type, fn) {{
    if (type === "message") msgListeners.push(fn);
  }},
}};

{frame_fns}
{msg_relay}

assert.strictEqual(msgListeners.length, 1, "expected sg-open-internal message listener");

async function sendInternalSlug(slug) {{
  modal.classList.add("open");
  iframe.src = "/browser/urls";
  shellCalls.length = 0;
  await msgListeners[0]({{
    source: iframeWin,
    origin: "null",
    data: {{ type: "sg-open-internal", slug }},
  }});
}}

(async () => {{
  // 1. "start" (emitted by browser:// error/diagnostic pages' Go to Start Page button)
  //    MUST NOT load /browser/start (404).
  await sendInternalSlug("start");
  assert.notStrictEqual(
    iframe.src,
    "/browser/start",
    "sg-open-internal slug 'start' must NOT load /browser/start (returns 404)"
  );
  assert.strictEqual(
    modal.classList.contains("open"),
    false,
    "sg-open-internal slug 'start' must close #v3-internal-frame-modal and return to shell/start view"
  );

  // 2. Shell-handled slug "settings" MUST NOT load /browser/settings (404) and must route to shell UI.
  await sendInternalSlug("settings");
  assert.notStrictEqual(
    iframe.src,
    "/browser/settings",
    "sg-open-internal slug 'settings' must NOT load /browser/settings (returns 404)"
  );
  assert.strictEqual(
    modal.classList.contains("open"),
    false,
    "sg-open-internal slug 'settings' must close #v3-internal-frame-modal"
  );
  assert.ok(
    shellCalls.some(
      (c) =>
        (c.fn === "openSheet") ||
        (c.fn === "shortcut" && c.cmd === "open_settings") ||
        (c.fn === "palette" && (c.cmd === "internal.settings" || c.cmd === "app.settings"))
    ),
    `sg-open-internal slug 'settings' must open Settings sheet in shell, got calls: ${{JSON.stringify(shellCalls)}}`
  );

  // 3. Shell-handled slug "bookmarks" MUST NOT load /browser/bookmarks (404) and must route to shell UI.
  await sendInternalSlug("bookmarks");
  assert.notStrictEqual(
    iframe.src,
    "/browser/bookmarks",
    "sg-open-internal slug 'bookmarks' must NOT load /browser/bookmarks (returns 404)"
  );
  assert.strictEqual(
    modal.classList.contains("open"),
    false,
    "sg-open-internal slug 'bookmarks' must close #v3-internal-frame-modal"
  );
  assert.ok(
    shellCalls.some(
      (c) =>
        (c.fn === "openSheet" && c.sec === "bookmarks") ||
        (c.fn === "shortcut" && c.cmd === "open_bookmarks_manager") ||
        (c.fn === "palette" && c.cmd === "bookmarks.manager") ||
        (c.fn === "renderSidebarPanel" && c.tab === "bookmarks")
    ),
    `sg-open-internal slug 'bookmarks' must open Bookmarks in shell, got calls: ${{JSON.stringify(shellCalls)}}`
  );

  // 4. Control case: backend-rendered diagnostic slug "flags" MUST still load /browser/flags in iframe.
  await sendInternalSlug("flags");
  assert.strictEqual(modal.classList.contains("open"), true, "backend slug 'flags' should open internal frame modal");
  assert.strictEqual(iframe.src, "/browser/flags", "backend slug 'flags' must load /browser/flags");

  console.log("RT_B_R1_INTERNAL_SLUGS_OK");
}})().catch((err) => {{
  console.error(err);
  process.exit(1);
}});
"#
    );

    assert_node_passes("rt_b_r1_internal_pages_start_and_shell_slugs_handled", &script);
}
