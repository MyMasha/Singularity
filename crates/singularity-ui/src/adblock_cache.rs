//! Concurrent `RwLock` read-mirror of [`UBlockNetworkEngine`] for zero-contention CEF IO-thread
//! subresource filtering, third-party cookie blocking, script blocking, and cosmetic/fingerprint guards.
//!
//! Chromium's IO thread invokes `on_before_resource_load` 150–300+ times per page load. Locking the
//! global `Arc<Mutex<SingularityBrowserShell>>` on every subresource previously serialized Chromium's
//! network stack behind UI IPC, tab persistence, history writes, and downloads. This mirror serves
//! rule evaluations under a shared `RwLock::read()` and refreshes only when adblock policies change.

use crate::shell::SingularityBrowserShell;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use singularity_core::{
    extract_etld_plus_one, same_site_hosts, AdblockLevel, CookieBlockingLevel, FilterDecision,
    FingerprintProtectionLevel, NetworkResourceType, SiteShieldsPolicy, UBlockNetworkEngine,
};
use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

struct AdblockMirror {
    shell_key: usize,
    generation: u64,
    engine: Arc<UBlockNetworkEngine>,
}

static ADBLOCK_GENERATION: AtomicU64 = AtomicU64::new(1);
static LOGGER_ACTIVE: AtomicBool = AtomicBool::new(false);
static MIRROR_BLOCKED_DELTA: AtomicU64 = AtomicU64::new(0);
static ADBLOCK_MIRROR: OnceLock<RwLock<Option<AdblockMirror>>> = OnceLock::new();
static FP_SESSION_NONCE: OnceLock<[u8; 16]> = OnceLock::new();

#[inline]
fn mirror_lock() -> &'static RwLock<Option<AdblockMirror>> {
    ADBLOCK_MIRROR.get_or_init(|| RwLock::new(None))
}

fn publish_mirror(shell_key: usize, generation: u64, engine: Arc<UBlockNetworkEngine>) {
    if let Ok(mut guard) = mirror_lock().write() {
        if guard.as_ref().is_none_or(|m| m.generation <= generation) {
            *guard = Some(AdblockMirror {
                shell_key,
                generation,
                engine,
            });
        }
    }
}

#[inline]
fn record_decision_delta(decision: &FilterDecision) {
    if !matches!(
        decision,
        FilterDecision::Allow | FilterDecision::AllowByExceptionRule(_)
    ) {
        MIRROR_BLOCKED_DELTA.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const COOKIE_CONSENT_COSMETIC_SELECTORS: &[&str] = &[
    "#onetrust-consent-sdk",
    "#CybotCookiebotDialog",
    "#CybotCookiebotDialogBodyUnderlay",
    "#didomi-host",
    ".qc-cmp2-container",
    ".fc-consent-root",
    "#usercentrics-root",
    ".osano-cm-window",
    "#cookie-law-info-bar",
    ".cc-window",
    "#truste-consent-track",
    "#sp_message_container",
    "[id^=\"sp_message_container_\"]",
    ".cmpbox",
    "#cookiebanner",
    "#gdpr-cookie-message",
    ".cookie-consent-banner",
    ".cookie-notice-container",
];

/// Bumps the mirror generation so the next evaluation refreshes the read-only snapshot cleanly.
pub(crate) fn invalidate() {
    ADBLOCK_GENERATION.fetch_add(1, Ordering::AcqRel);
}

/// Immediately publishes a fresh read-only [`UBlockNetworkEngine`] snapshot into the RwLock mirror
/// and advances the generation counter so lock-free readers see updated policies instantaneously.
pub(crate) fn sync_from_engine(engine: &UBlockNetworkEngine) {
    let gen = ADBLOCK_GENERATION
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1);
    publish_mirror(0, gen, Arc::new(engine.clone()));
}

/// Ensures the RwLock mirror reflects the latest generation for `shared_shell` using a fast
/// shared read lock on the steady-state path.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn ensure_synced(shared_shell: &Arc<Mutex<SingularityBrowserShell>>) {
    let shell_key = Arc::as_ptr(shared_shell) as usize;
    let gen = ADBLOCK_GENERATION.load(Ordering::Acquire);

    if let Ok(guard) = mirror_lock().read() {
        if let Some(ref m) = *guard {
            if m.generation == gen && (m.shell_key == shell_key || m.shell_key == 0) {
                return;
            }
        }
    }

    let fresh_engine = match shared_shell.lock() {
        Ok(shell) => Arc::new(shell.core.adblocker.clone()),
        Err(_) => return,
    };

    if ADBLOCK_GENERATION.load(Ordering::Acquire) == gen {
        publish_mirror(shell_key, gen, fresh_engine);
    }
}

/// Synchronizes whether the live Shield Logger debug stream is active.
/// When active, evaluations route directly through `shell.core.adblocker` so live log entries appear.
pub(crate) fn set_logger_active(active: bool) {
    LOGGER_ACTIVE.store(active, Ordering::Release);
    invalidate();
}

/// Returns total requests blocked via the lock-free read mirror since startup.
pub(crate) fn mirror_blocked_count() -> u64 {
    MIRROR_BLOCKED_DELTA.load(Ordering::Relaxed)
}

/// Increments the mirror blocked counter for non-`evaluate_request` cancellations (e.g. script block).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn record_blocked_delta() {
    MIRROR_BLOCKED_DELTA.fetch_add(1, Ordering::Relaxed);
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn with_mirrored_engine<R>(f: impl FnOnce(&UBlockNetworkEngine) -> R) -> Option<R> {
    mirror_lock()
        .read()
        .ok()
        .and_then(|guard| guard.as_ref().map(|m| f(&m.engine)))
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn normalize_domain_label(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim().trim_start_matches('.').trim_end_matches('.');
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn is_localhost_or_loopback(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    let hb = h.as_bytes();
    h.eq_ignore_ascii_case("localhost")
        || (hb.len() > 10 && hb[hb.len() - 10..].eq_ignore_ascii_case(b".localhost"))
        || h == "127.0.0.1"
        || h == "::1"
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn host_matches_domain_ci(host: &str, domain: &str) -> bool {
    let h = host.trim().trim_start_matches('.').trim_end_matches('.');
    if domain.is_empty() {
        return false;
    }
    let hb = h.as_bytes();
    let db = domain.as_bytes();
    if hb.len() == db.len() {
        hb.eq_ignore_ascii_case(db)
    } else if hb.len() > db.len() {
        let split = hb.len() - db.len();
        hb[split - 1] == b'.' && hb[split..].eq_ignore_ascii_case(db)
    } else {
        false
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn host_in_list(host: &str, domains: &[&str]) -> bool {
    let h = host.trim().trim_start_matches('.').trim_end_matches('.');
    domains.iter().any(|d| host_matches_domain_ci(h, d))
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn is_same_platform_ecosystem_normalized(doc: &str, req: &str) -> bool {
    if doc.is_empty() || req.is_empty() {
        return false;
    }
    if same_site_hosts(doc, req) {
        return true;
    }
    const ECOSYSTEMS: &[&[&str]] = &[
        &[
            "tiktok.com",
            "tiktokv.com",
            "tiktokv.eu",
            "tiktokv.us",
            "tiktokw.us",
            "tiktokw.eu",
            "tiktokcdn.com",
            "tiktokcdn-us.com",
            "tiktokcdn-eu.com",
            "tiktokcdn-in.com",
            "byteoversea.com",
            "bytedance.com",
            "byteimg.com",
            "bytescm.com",
            "ttwstatic.com",
            "ttlivecdn.com",
            "tiktokstaticb.com",
            "ibytedtos.com",
            "ibyteimg.com",
            "muscdn.com",
            "musical.ly",
            "sgsnssdk.com",
            "isnssdk.com",
            "tiktokglobalshop.com",
        ],
        &[
            "youtube.com",
            "youtu.be",
            "googlevideo.com",
            "ytimg.com",
            "ggpht.com",
            "google.com",
            "google.fr",
            "google.de",
            "google.co.uk",
            "google.es",
            "google.it",
            "google.ca",
            "google.co.jp",
            "google.jp",
            "google.be",
            "google.ch",
            "google.nl",
            "google.com.au",
            "google.co.in",
            "google.com.br",
            "google.pl",
            "google.se",
            "google.pt",
            "google.at",
            "google.ie",
            "google.co.kr",
            "google.com.mx",
            "gstatic.com",
            "googleusercontent.com",
            "googleapis.com",
            "withgoogle.com",
            "gvt1.com",
            "gvt2.com",
            "pki.goog",
        ],
        &["twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net"],
        &[
            "facebook.com",
            "fbcdn.net",
            "instagram.com",
            "cdninstagram.com",
            "threads.net",
            "messenger.com",
        ],
        &["x.com", "twitter.com", "twimg.com", "t.co"],
        &["discord.com", "discordapp.com", "discordapp.net", "discord.gg"],
        &[
            "proton.me",
            "protonmail.com",
            "protonmail.ch",
            "proton.ch",
            "protonvpn.com",
            "protonstatus.com",
        ],
    ];
    ECOSYSTEMS
        .iter()
        .any(|group| host_in_list(doc, group) && host_in_list(req, group))
}

/// Returns `true` when `doc_host` and `req_host` share either the same registrable site (eTLD+1)
/// or belong to the same well-known first-party platform ecosystem (e.g. YouTube/Google, Meta,
/// TikTok, Twitch, X, Discord, Proton) so SPA assets and logins remain functional.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn is_same_platform_ecosystem(doc_host: &str, req_host: &str) -> bool {
    let doc = normalize_domain_label(doc_host);
    let req = normalize_domain_label(req_host);
    is_same_platform_ecosystem_normalized(&doc, &req)
}

/// Lock-free/RwLock check for whether JavaScript execution should be blocked on `doc_host`
/// according to the active global or per-site [`SiteShieldsPolicy`].
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn should_block_scripts_for_host(doc_host: &str) -> bool {
    let host = normalize_domain_label(doc_host);
    if host.is_empty() || is_localhost_or_loopback(&host) {
        return false;
    }
    let policy = with_mirrored_engine(|eng| eng.get_site_policy(&host)).unwrap_or_default();
    policy.enabled && policy.block_all_scripts
}

/// Lock-free/RwLock check for whether a cookie belonging to `cookie_domain` should be blocked
/// when browsing `doc_host`.
///
/// Applies `AllowAll` / `BlockThirdParty` (via eTLD+1 & [`is_same_platform_ecosystem`]) / `BlockAll`
/// according to the effective per-site or global [`SiteShieldsPolicy`].
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn should_block_cookie(doc_host: &str, cookie_domain: &str) -> bool {
    let doc = normalize_domain_label(doc_host);
    let cookie_dom = normalize_domain_label(cookie_domain);
    if doc.is_empty() || cookie_dom.is_empty() || is_localhost_or_loopback(&doc) {
        return false;
    }
    let policy = with_mirrored_engine(|eng| eng.get_site_policy(&doc)).unwrap_or_default();
    if !policy.enabled {
        return false;
    }
    match policy.cookie_level {
        CookieBlockingLevel::AllowAll => false,
        CookieBlockingLevel::BlockAll => true,
        CookieBlockingLevel::BlockThirdParty => {
            !is_same_platform_ecosystem_normalized(&doc, &cookie_dom)
        }
    }
}

/// Computes the cosmetic hiding CSS stylesheet (including cookie consent banner rules when enabled),
/// the anti-fingerprinting protection level, and whether Singularity Shields are active for `doc_host`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn cosmetic_css_and_fp_level_for_host(
    doc_host: &str,
) -> (String, FingerprintProtectionLevel, bool) {
    let host = normalize_domain_label(doc_host);
    if host.is_empty() || is_localhost_or_loopback(&host) {
        return (String::new(), FingerprintProtectionLevel::Off, false);
    }
    let (policy, cosmetic_res) = with_mirrored_engine(|eng| {
        let policy = eng.get_site_policy(&host);
        let res = if policy.enabled && policy.adblock_level != AdblockLevel::Off {
            Some(eng.cosmetic_resources_for_host(&host))
        } else {
            None
        };
        (policy, res)
    })
    .unwrap_or_else(|| (SiteShieldsPolicy::default(), None));
    if !policy.enabled {
        return (String::new(), FingerprintProtectionLevel::Off, false);
    }

    fn push_selector<'a>(
        sel: &'a str,
        seen: &mut HashSet<&'a str>,
        css: &mut String,
        in_chunk: &mut usize,
    ) {
        if !seen.insert(sel) {
            return;
        }
        if *in_chunk > 0 {
            css.push_str(", ");
        }
        css.push_str(sel);
        *in_chunk += 1;
        if *in_chunk == 64 {
            css.push_str(" { display: none !important; visibility: hidden !important; }\n");
            *in_chunk = 0;
        }
    }

    let mut seen: HashSet<&str> = HashSet::new();
    let mut css = String::new();
    let mut in_chunk = 0usize;

    if let Some(ref res) = cosmetic_res {
        for sel in &res.css_selectors {
            if UBlockNetworkEngine::validate_custom_cosmetic_selector(sel).is_ok() {
                push_selector(sel.as_str(), &mut seen, &mut css, &mut in_chunk);
            }
        }
    }

    if policy.block_cookie_notices {
        for &sel in COOKIE_CONSENT_COSMETIC_SELECTORS {
            push_selector(sel, &mut seen, &mut css, &mut in_chunk);
        }
    }

    if in_chunk > 0 {
        css.push_str(" { display: none !important; visibility: hidden !important; }\n");
    }

    (css, policy.fingerprint_level, true)
}

fn deterministic_fp_seed_for_host(doc_host: &str) -> u32 {
    let nonce = FP_SESSION_NONCE.get_or_init(|| {
        let mut buf = [0u8; 16];
        OsRng.fill_bytes(&mut buf);
        buf
    });
    let etld = extract_etld_plus_one(doc_host);
    let mut hasher = Sha256::new();
    hasher.update(nonce);
    hasher.update(b":");
    hasher.update(etld.as_bytes());
    let digest = hasher.finalize();
    u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]) | 1
}

/// Builds the self-contained main-frame injection script for cosmetic CSS (`<style id="__sg_cosmetic">`)
/// and anti-fingerprinting (`Standard` vs `Strict`: Canvas 2D deterministic per-session/eTLD+1 noise,
/// normalized WebGL vendor/renderer, AudioBuffer micro-jitter, bounded hardwareConcurrency/deviceMemory).
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub(crate) fn build_shields_injection_script(
    doc_host: &str,
    cosmetic_css: &str,
    fp_level: FingerprintProtectionLevel,
) -> Option<String> {
    if cosmetic_css.is_empty() && fp_level == FingerprintProtectionLevel::Off {
        return None;
    }

    let css_json = serde_json::to_string(cosmetic_css).unwrap_or_else(|_| "\"\"".to_string());
    let (fp_mode, seed) = match fp_level {
        FingerprintProtectionLevel::Off => (0u8, 0u32),
        FingerprintProtectionLevel::Standard => (1u8, deterministic_fp_seed_for_host(doc_host)),
        FingerprintProtectionLevel::Strict => (2u8, deterministic_fp_seed_for_host(doc_host)),
    };

    Some(format!(
        r#"(function(){{
  if (window.__sgShieldsInjected) return;
  window.__sgShieldsInjected = true;
  var cssText = {css_json};
  if (cssText) {{
    var injectCss = function() {{
      try {{
        var root = document.head || document.documentElement;
        if (!root) return false;
        var st = document.getElementById("__sg_cosmetic");
        if (!st) {{
          st = document.createElement("style");
          st.id = "__sg_cosmetic";
          root.appendChild(st);
        }}
        st.textContent = cssText;
        return true;
      }} catch (_) {{ return false; }}
    }};
    if (!injectCss()) {{
      document.addEventListener("DOMContentLoaded", injectCss, {{ once: true }});
    }}
  }}
  var fpMode = {fp_mode};
  if (fpMode === 0) return;
  var strict = fpMode === 2;
  var seed = {seed} >>> 0;
  function nextRand() {{
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed / 4294967296;
  }}
  function noiseStep(idx) {{
    var h = (seed ^ Math.imul(idx + 1, 2654435761)) >>> 0;
    var mag = strict ? 2 : 1;
    return (h & 1) ? mag : -mag;
  }}
  try {{
    var origGetImageData = CanvasRenderingContext2D && CanvasRenderingContext2D.prototype.getImageData;
    if (typeof origGetImageData === "function") {{
      CanvasRenderingContext2D.prototype.getImageData = function() {{
        var img = origGetImageData.apply(this, arguments);
        try {{
          var d = img && img.data;
          if (d && d.length >= 4) {{
            var stride = Math.max(4, ((d.length / 4) > 32 ? Math.floor(d.length / 64) * 4 : 4));
            for (var i = 0; i < d.length; i += stride) {{
              var v = d[i] + noiseStep(i);
              d[i] = v < 0 ? 0 : (v > 255 ? 255 : v);
            }}
          }}
        }} catch (_) {{}}
        return img;
      }};
    }}
    var perturbCanvasClone = function(canvas) {{
      if (typeof origGetImageData !== "function") return null;
      if (!canvas || !canvas.width || !canvas.height || canvas.width > 2048 || canvas.height > 2048) return null;
      var clone = document.createElement("canvas");
      clone.width = canvas.width;
      clone.height = canvas.height;
      var c2 = clone.getContext("2d");
      if (!c2) return null;
      c2.drawImage(canvas, 0, 0);
      var img = origGetImageData.call(c2, 0, 0, Math.min(clone.width, 64), Math.min(clone.height, 64));
      var d = img.data;
      for (var i = 0; i < d.length; i += 16) {{
        var v = d[i] + noiseStep(i);
        d[i] = v < 0 ? 0 : (v > 255 ? 255 : v);
      }}
      c2.putImageData(img, 0, 0);
      return clone;
    }};
    var origToDataURL = HTMLCanvasElement && HTMLCanvasElement.prototype.toDataURL;
    if (typeof origToDataURL === "function") {{
      HTMLCanvasElement.prototype.toDataURL = function() {{
        try {{
          var c = perturbCanvasClone(this);
          if (c) return origToDataURL.apply(c, arguments);
        }} catch (_) {{}}
        return origToDataURL.apply(this, arguments);
      }};
    }}
    var origToBlob = HTMLCanvasElement && HTMLCanvasElement.prototype.toBlob;
    if (typeof origToBlob === "function") {{
      HTMLCanvasElement.prototype.toBlob = function() {{
        try {{
          var c = perturbCanvasClone(this);
          if (c) return origToBlob.apply(c, arguments);
        }} catch (_) {{}}
        return origToBlob.apply(this, arguments);
      }};
    }}
  }} catch (_) {{}}
  try {{
    var patchWebGL = function(proto) {{
      if (!proto || typeof proto.getParameter !== "function") return;
      var origGetParam = proto.getParameter;
      proto.getParameter = function(param) {{
        if (param === 37445) return strict ? "Google Inc. (Generic)" : "Google Inc.";
        if (param === 37446) return strict ? "ANGLE (Generic, OpenGL ES 3.0)" : "ANGLE (Generic GPU)";
        if (strict) {{
          if (param === 7936) return "WebKit";
          if (param === 7937) return "WebKit WebGL";
          if (param === 35724) return "WebGL GLSL ES 1.0";
        }}
        return origGetParam.apply(this, arguments);
      }};
    }};
    if (typeof WebGLRenderingContext !== "undefined") patchWebGL(WebGLRenderingContext.prototype);
    if (typeof WebGL2RenderingContext !== "undefined") patchWebGL(WebGL2RenderingContext.prototype);
  }} catch (_) {{}}
  try {{
    if (typeof AudioBuffer !== "undefined" && AudioBuffer.prototype && typeof AudioBuffer.prototype.getChannelData === "function") {{
      var origGetChannelData = AudioBuffer.prototype.getChannelData;
      var jittered = typeof WeakSet !== "undefined" ? new WeakSet() : null;
      var eps = strict ? 1e-6 : 1e-7;
      AudioBuffer.prototype.getChannelData = function() {{
        var arr = origGetChannelData.apply(this, arguments);
        try {{
          if (arr && arr.length > 0 && (!jittered || !jittered.has(arr))) {{
            if (jittered) jittered.add(arr);
            var step = Math.max(1, Math.floor(arr.length / 16));
            for (var i = 0; i < arr.length; i += step) {{
              arr[i] = arr[i] + ((nextRand() - 0.5) * eps);
            }}
          }}
        }} catch (_) {{}}
        return arr;
      }};
    }}
  }} catch (_) {{}}
  try {{
    if (typeof Navigator !== "undefined" && Navigator.prototype) {{
      var origCores = Number(navigator.hardwareConcurrency) || 4;
      var boundedCores = strict ? 4 : Math.min(origCores, 8);
      Object.defineProperty(Navigator.prototype, "hardwareConcurrency", {{
        get: function() {{ return boundedCores; }},
        configurable: true
      }});
      var origMem = Number(navigator.deviceMemory) || 4;
      var boundedMem = strict ? 4 : Math.min(origMem, 8);
      Object.defineProperty(Navigator.prototype, "deviceMemory", {{
        get: function() {{ return boundedMem; }},
        configurable: true
      }});
    }}
  }} catch (_) {{}}
}})();"#
    ))
}

/// Evaluates `UBlockNetworkEngine::evaluate_request` without contending on `shared_shell`'s Mutex
/// during normal browsing. Falls back to `shared_shell` only while the Shield Logger UI is enabled
/// or on initial/invalidated snapshot refresh.
pub(crate) fn evaluate_request(
    shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
    request_url: &str,
    request_host: &str,
    first_party_host: &str,
    resource_type: NetworkResourceType,
) -> FilterDecision {
    if LOGGER_ACTIVE.load(Ordering::Acquire) {
        return shared_shell
            .lock()
            .map(|shell| {
                shell.core.adblocker.evaluate_request(
                    request_url,
                    request_host,
                    first_party_host,
                    resource_type,
                )
            })
            .unwrap_or(FilterDecision::Allow);
    }

    let shell_key = Arc::as_ptr(shared_shell) as usize;
    let gen = ADBLOCK_GENERATION.load(Ordering::Acquire);

    if let Ok(guard) = mirror_lock().read() {
        if let Some(ref m) = *guard {
            if m.shell_key == shell_key && m.generation == gen {
                let decision = m.engine.evaluate_request(
                    request_url,
                    request_host,
                    first_party_host,
                    resource_type,
                );
                record_decision_delta(&decision);
                return decision;
            }
        }
    }

    // Slow path (once at startup or after a shield policy toggle): snapshot the engine once.
    let fresh_engine = match shared_shell.lock() {
        Ok(shell) => {
            if shell.core.adblocker.is_logger_enabled() {
                LOGGER_ACTIVE.store(true, Ordering::Release);
                return shell.core.adblocker.evaluate_request(
                    request_url,
                    request_host,
                    first_party_host,
                    resource_type,
                );
            }
            Arc::new(shell.core.adblocker.clone())
        }
        Err(_) => return FilterDecision::Allow,
    };

    let decision = fresh_engine.evaluate_request(
        request_url,
        request_host,
        first_party_host,
        resource_type,
    );
    record_decision_delta(&decision);

    if ADBLOCK_GENERATION.load(Ordering::Acquire) == gen {
        publish_mirror(shell_key, gen, fresh_engine);
    }
    decision
}

#[cfg(test)]
mod tests {
    use super::*;
    use singularity_settings_registry::schema::SettingValue;

    static TEST_MIRROR_GUARD: Mutex<()> = Mutex::new(());

    #[test]
    fn test_adblock_cache_evaluates_and_reflects_invalidation() {
        let _guard = TEST_MIRROR_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "singularity-adblock-cache-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));

        // Default rules block doubleclick.net on third-party script requests.
        let d1 = evaluate_request(
            &shell,
            "https://ads.doubleclick.net/tag.js",
            "ads.doubleclick.net",
            "example.com",
            NetworkResourceType::Script,
        );
        assert!(
            !matches!(d1, FilterDecision::Allow | FilterDecision::AllowByExceptionRule(_)),
            "default adblocker cache must block doubleclick.net"
        );

        // Toggle shields off for example.com and invalidate the mirror.
        {
            let mut s = shell.lock().unwrap();
            let mut pol = s.core.adblocker.get_site_policy("example.com");
            pol.enabled = false;
            s.core.adblocker.set_site_policy("example.com", pol);
        }
        invalidate();

        let d2 = evaluate_request(
            &shell,
            "https://ads.doubleclick.net/tag.js",
            "ads.doubleclick.net",
            "example.com",
            NetworkResourceType::Script,
        );
        assert!(
            matches!(d2, FilterDecision::Allow | FilterDecision::AllowByExceptionRule(_)),
            "invalidated adblocker cache must immediately respect updated site policy"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_feat06_sync_runtime_from_settings_and_adblock_cache_guards() {
        let _guard = TEST_MIRROR_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "singularity-feat06-shields-cache-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut shell =
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell");

        // Default settings: shields ON, block_third_party cookies, strict FP, cookie banners ON
        shell.sync_runtime_from_settings();

        // 1. Cookies: 1P allowed, ecosystem allowed, 3P blocked
        assert!(!should_block_cookie("news.example.co.uk", ".example.co.uk"));
        assert!(!should_block_cookie("www.youtube.com", ".google.com"));
        assert!(should_block_cookie("news.example.co.uk", ".doubleclick.net"));
        assert!(should_block_cookie("alice.github.io", "bob.github.io"));

        // Switch global cookie policy to block_all -> even 1P blocked
        let _ = shell.core.settings.set(
            "shields.global.cookie_blocking_policy",
            SettingValue::Text("block_all".into()),
        );
        shell.sync_runtime_from_settings();
        assert!(should_block_cookie("example.com", ".example.com"));

        // Switch global cookie policy to allow_all -> even 3P allowed
        let _ = shell.core.settings.set(
            "shields.global.cookie_blocking_policy",
            SettingValue::Text("allow_all".into()),
        );
        shell.sync_runtime_from_settings();
        assert!(!should_block_cookie("example.com", ".doubleclick.net"));

        // Restore block_third_party
        let _ = shell.core.settings.set(
            "shields.global.cookie_blocking_policy",
            SettingValue::Text("block_third_party".into()),
        );
        shell.sync_runtime_from_settings();

        // 2. Script blocking per-site
        assert!(!should_block_scripts_for_host("noscript.test"));
        let mut pol = shell.core.adblocker.get_site_policy("noscript.test");
        pol.block_all_scripts = true;
        shell.core.adblocker.set_site_policy("noscript.test", pol);
        sync_from_engine(&shell.core.adblocker);
        assert!(should_block_scripts_for_host("noscript.test"));
        assert!(!should_block_scripts_for_host("other.test"));

        // 3. Cosmetic CSS + Cookie banners + FP level
        shell
            .core
            .adblocker
            .add_custom_rule("news.example.com##.sponsored-slot");
        sync_from_engine(&shell.core.adblocker);
        let (css, fp_lvl, enabled) = cosmetic_css_and_fp_level_for_host("news.example.com");
        assert!(enabled);
        assert_eq!(fp_lvl, FingerprintProtectionLevel::Strict);
        assert!(css.contains(".sponsored-slot"));
        assert!(css.contains("#onetrust-consent-sdk"));

        // Disable cookie consent banners + set FP to standard
        let _ = shell.core.settings.set(
            "shields.cosmetic.block_cookie_consent_banners",
            SettingValue::Bool(false),
        );
        let _ = shell.core.settings.set(
            "shields.global.fingerprinting_protection_level",
            SettingValue::Text("standard".into()),
        );
        shell.sync_runtime_from_settings();
        let (css2, fp_lvl2, enabled2) = cosmetic_css_and_fp_level_for_host("news.example.com");
        assert!(enabled2);
        assert_eq!(fp_lvl2, FingerprintProtectionLevel::Standard);
        assert!(css2.contains(".sponsored-slot"));
        assert!(!css2.contains("#onetrust-consent-sdk"));

        // Verify generated injection script is non-empty and contains style id + FP guards
        let script = build_shields_injection_script("news.example.com", &css2, fp_lvl2)
            .expect("script generated");
        assert!(script.contains("__sg_cosmetic"));
        assert!(script.contains("getImageData"));
        assert!(script.contains("hardwareConcurrency"));

        // 4. Master global shields OFF disables all guards
        let _ = shell
            .core
            .settings
            .set("shields.global.enabled", SettingValue::Bool(false));
        shell.sync_runtime_from_settings();
        assert!(!should_block_scripts_for_host("noscript.test"));
        assert!(!should_block_cookie("example.com", ".doubleclick.net"));
        let (css3, fp_lvl3, enabled3) = cosmetic_css_and_fp_level_for_host("news.example.com");
        assert!(!enabled3);
        assert_eq!(fp_lvl3, FingerprintProtectionLevel::Off);
        assert!(css3.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
