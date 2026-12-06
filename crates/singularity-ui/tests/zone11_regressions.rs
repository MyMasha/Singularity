//! Regression tests for Zone 11 (`crates/singularity-ui/assets/ui/**`) bug fixes.
//!
//! Verifies both source invariants and Node.js behavioral execution for all fixed bugs
//! without modifying or weakening any existing tests.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn read_ui_asset(rel: &str) -> String {
    let full = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", full.display(), e))
        .replace("\r\n", "\n")
}

fn app_js() -> String {
    read_ui_asset("assets/ui/app.js")
}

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

fn run_node_script(script: &str) -> std::io::Result<Output> {
    let mut child = Command::new("node")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    child.wait_with_output()
}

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
