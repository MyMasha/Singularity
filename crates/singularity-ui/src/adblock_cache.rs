//! Concurrent `RwLock` read-mirror of [`UBlockNetworkEngine`] for zero-contention CEF IO-thread
//! subresource filtering, third-party cookie blocking, script blocking, and cosmetic/fingerprint guards.
//!
//! Chromium's IO thread invokes `on_before_resource_load` 150–300+ times per page load. Locking the
//! global `Arc<Mutex<SingularityBrowserShell>>` on every subresource previously serialized Chromium's
//! network stack behind UI IPC, tab persistence, history writes, and downloads. This mirror serves
//! rule evaluations under a shared `RwLock::read()` and refreshes only when adblock policies change.

#[cfg(any(target_os = "windows", test))]
use crate::common::{
    host_matches_domain_ci, is_same_platform_ecosystem_normalized, normalize_domain_label,
};
use crate::shell::SingularityBrowserShell;
#[cfg(any(target_os = "windows", test))]
use rand_core::{OsRng, RngCore};
#[cfg(any(target_os = "windows", test))]
use sha2::{Digest, Sha256};
#[cfg(any(target_os = "windows", test))]
use singularity_core::{
    extract_etld_plus_one, AdblockLevel, CookieBlockingLevel, FingerprintProtectionLevel,
    SiteShieldsPolicy,
};
use singularity_core::{FilterDecision, NetworkResourceType, UBlockNetworkEngine};
#[cfg(any(target_os = "windows", test))]
use std::collections::HashMap;
use std::collections::HashSet;
#[cfg(any(target_os = "windows", test))]
use std::sync::atomic::AtomicU8;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};

struct AdblockMirror {
    shell_key: usize,
    generation: u64,
    engine: Arc<UBlockNetworkEngine>,
    #[cfg(any(target_os = "windows", test))]
    generic_cosmetic_css: Arc<str>,
}

struct ThreatGuardMirror {
    exceptions: HashSet<String>,
    host_exceptions: HashSet<String>,
    url_exceptions: Vec<ParsedExceptionUrl>,
}

struct ParsedExceptionUrl {
    is_https: bool,
    host: String,
    port: u16,
    path: String,
}

static THREAT_GUARD_MIRROR: OnceLock<RwLock<Option<Arc<ThreatGuardMirror>>>> = OnceLock::new();

#[inline]
fn threat_guard_lock() -> &'static RwLock<Option<Arc<ThreatGuardMirror>>> {
    THREAT_GUARD_MIRROR.get_or_init(|| RwLock::new(None))
}

fn is_exact_or_subdomain(host: &str, domain: &str) -> bool {
    if host == domain {
        return true;
    }
    domain.contains('.')
        && host.len() > domain.len()
        && host.ends_with(domain)
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

fn parse_exception_url(raw: &str) -> Option<ParsedExceptionUrl> {
    let parsed = crate::winhttp_client::parse_http_url_parts(raw).ok()?;
    let path_only = parsed
        .path_and_query
        .split('?')
        .next()
        .unwrap_or("/")
        .to_string();
    Some(ParsedExceptionUrl {
        is_https: parsed.is_https,
        host: parsed.host.trim_end_matches('.').to_ascii_lowercase(),
        port: parsed.port,
        path: if path_only.is_empty() {
            "/".to_string()
        } else {
            path_only
        },
    })
}

fn extract_exception_host_str(lower: &str) -> &str {
    let candidate = lower
        .split_once("://")
        .map_or(lower, |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    let authority = candidate
        .rsplit_once('@')
        .map_or(candidate, |(_, host)| host);
    if let Some(after_open) = authority.strip_prefix('[') {
        after_open
            .split(']')
            .next()
            .unwrap_or("")
            .trim()
            .trim_end_matches('.')
    } else if authority.bytes().filter(|&b| b == b':').count() == 1 {
        authority
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .trim_end_matches('.')
    } else {
        authority.trim_end_matches('.')
    }
}

/// Publishes a lock-free read-mirror snapshot of [`singularity_core::ThreatGuard`]'s
/// session exceptions so IO-thread checks never contend on `shell_mutex`.
pub fn sync_threat_guard_from_engine(guard: &singularity_core::ThreatGuard) {
    let mut exceptions = HashSet::new();
    let mut host_exceptions = HashSet::new();
    let mut url_exceptions = Vec::new();
    for raw in guard.session_exceptions() {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("://") {
            if let Some(parsed) = parse_exception_url(&trimmed) {
                if !parsed.host.is_empty() {
                    url_exceptions.push(parsed);
                }
            }
        } else {
            let host = extract_exception_host_str(&trimmed);
            if !host.is_empty() {
                host_exceptions.insert(host.to_string());
            }
        }
        exceptions.insert(trimmed);
    }
    let snapshot = Arc::new(ThreatGuardMirror {
        exceptions,
        host_exceptions,
        url_exceptions,
    });
    *write_rwlock_recover(threat_guard_lock()) = Some(snapshot);
}

fn exception_path_matches(req_path: &str, ex_path: &str) -> bool {
    if ex_path == "/" {
        return true;
    }
    if req_path == ex_path {
        return true;
    }
    if ex_path.ends_with('/') {
        return req_path.starts_with(ex_path);
    }
    req_path
        .strip_prefix(ex_path)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Zero-`shell_mutex` check returning `true` when `host_or_url` matches the mirrored
/// [`singularity_core::ThreatGuard`] session exception set (with parity with
/// `api_v3::threat_guard_has_exception`).
pub fn is_http_exception_cached(host_or_url: &str) -> bool {
    let trimmed = host_or_url.trim();
    if trimmed.is_empty() {
        return false;
    }
    let guard = read_rwlock_recover(threat_guard_lock());
    let Some(ref mirror) = *guard else {
        return false;
    };
    if mirror.exceptions.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if mirror.exceptions.contains(&lower) {
        return true;
    }
    if lower.contains("://") {
        let Some(req) = parse_exception_url(&lower) else {
            // Reject malformed URLs or embedded userinfo (`http://good.com@evil.test`).
            return false;
        };
        if mirror
            .url_exceptions
            .iter()
            .any(|ex| {
                ex.is_https == req.is_https
                    && ex.port == req.port
                    && ex.host == req.host
                    && exception_path_matches(&req.path, &ex.path)
            })
        {
            return true;
        }
        return mirror
            .host_exceptions
            .iter()
            .any(|ex_host| is_exact_or_subdomain(&req.host, ex_host));
    }
    let host_part = extract_exception_host_str(&lower);
    if host_part.is_empty() || lower.contains('@') {
        return false;
    }
    if mirror
        .host_exceptions
        .iter()
        .any(|ex_host| is_exact_or_subdomain(host_part, ex_host))
    {
        return true;
    }
    mirror
        .url_exceptions
        .iter()
        .any(|ex| ex.host == host_part)
}

static ADBLOCK_GENERATION: AtomicU64 = AtomicU64::new(1);
static LOGGER_ACTIVE: AtomicBool = AtomicBool::new(false);
static MIRROR_BLOCKED_DELTA: AtomicU64 = AtomicU64::new(0);
#[cfg(any(target_os = "windows", test))]
const COOKIE_LEVEL_UNKNOWN: u8 = 0;
#[cfg(any(target_os = "windows", test))]
const COOKIE_LEVEL_ALLOW_ALL: u8 = 1;
#[cfg(any(target_os = "windows", test))]
const COOKIE_LEVEL_BLOCK_THIRD_PARTY: u8 = 2;
#[cfg(any(target_os = "windows", test))]
const COOKIE_LEVEL_BLOCK_ALL: u8 = 3;
#[cfg(any(target_os = "windows", test))]
static COOKIE_BLOCKING_LEVEL_MIRROR: AtomicU8 = AtomicU8::new(COOKIE_LEVEL_UNKNOWN);
static ADBLOCK_MIRROR: OnceLock<RwLock<Option<AdblockMirror>>> = OnceLock::new();
static REFRESH_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();
#[cfg(any(target_os = "windows", test))]
static FP_SESSION_NONCE: OnceLock<[u8; 16]> = OnceLock::new();

#[cfg(any(target_os = "windows", test))]
const MAX_COSMETIC_LRU_ENTRIES: usize = 256;

#[cfg(any(target_os = "windows", test))]
type CosmeticCssEntry = (Arc<str>, FingerprintProtectionLevel, bool);

#[cfg(any(target_os = "windows", test))]
#[derive(Default)]
struct CosmeticCssLru {
    stamp: u64,
    map: HashMap<(u64, String), (u64, CosmeticCssEntry)>,
}

#[cfg(any(target_os = "windows", test))]
impl CosmeticCssLru {
    fn get(&mut self, key: &(u64, String)) -> Option<(Arc<str>, FingerprintProtectionLevel, bool)> {
        let next_stamp = self.stamp.wrapping_add(1);
        let entry = self.map.get_mut(key)?;
        self.stamp = next_stamp;
        entry.0 = next_stamp;
        Some(entry.1.clone())
    }

    fn insert(&mut self, key: (u64, String), val: (Arc<str>, FingerprintProtectionLevel, bool)) {
        if !self.map.contains_key(&key) && self.map.len() >= MAX_COSMETIC_LRU_ENTRIES {
            if let Some(oldest) = self
                .map
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(k, _)| k.clone())
            {
                self.map.remove(&oldest);
            }
        }
        self.stamp = self.stamp.wrapping_add(1);
        self.map.insert(key, (self.stamp, val));
    }

    fn clear(&mut self) {
        self.map.clear();
        self.stamp = 0;
    }
}

#[cfg(any(target_os = "windows", test))]
#[derive(Default)]
struct ShieldsScriptLru {
    stamp: u64,
    map: HashMap<(u64, String, u8), (u64, Arc<str>)>,
}

#[cfg(any(target_os = "windows", test))]
impl ShieldsScriptLru {
    fn get(&mut self, key: &(u64, String, u8)) -> Option<Arc<str>> {
        let next_stamp = self.stamp.wrapping_add(1);
        let entry = self.map.get_mut(key)?;
        self.stamp = next_stamp;
        entry.0 = next_stamp;
        Some(Arc::clone(&entry.1))
    }

    fn insert(&mut self, key: (u64, String, u8), val: Arc<str>) {
        if !self.map.contains_key(&key) && self.map.len() >= MAX_COSMETIC_LRU_ENTRIES {
            if let Some(oldest) = self
                .map
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(k, _)| k.clone())
            {
                self.map.remove(&oldest);
            }
        }
        self.stamp = self.stamp.wrapping_add(1);
        self.map.insert(key, (self.stamp, val));
    }

    fn clear(&mut self) {
        self.map.clear();
        self.stamp = 0;
    }
}

#[cfg(any(target_os = "windows", test))]
static COSMETIC_CSS_LRU: OnceLock<Mutex<CosmeticCssLru>> = OnceLock::new();
#[cfg(any(target_os = "windows", test))]
static SHIELDS_SCRIPT_LRU: OnceLock<Mutex<ShieldsScriptLru>> = OnceLock::new();

#[cfg(any(target_os = "windows", test))]
#[inline]
fn cosmetic_lru() -> &'static Mutex<CosmeticCssLru> {
    COSMETIC_CSS_LRU.get_or_init(|| Mutex::new(CosmeticCssLru::default()))
}

#[cfg(any(target_os = "windows", test))]
#[inline]
fn shields_script_lru() -> &'static Mutex<ShieldsScriptLru> {
    SHIELDS_SCRIPT_LRU.get_or_init(|| Mutex::new(ShieldsScriptLru::default()))
}

#[cfg(any(target_os = "windows", test))]
fn prebuilt_generic_cookie_css() -> Arc<str> {
    static CSS: OnceLock<Arc<str>> = OnceLock::new();
    Arc::clone(CSS.get_or_init(|| {
        let mut css = String::new();
        for (i, &sel) in COOKIE_CONSENT_COSMETIC_SELECTORS.iter().enumerate() {
            if i > 0 {
                css.push_str(", ");
            }
            css.push_str(sel);
        }
        if !css.is_empty() {
            css.push_str(" { display: none !important; visibility: hidden !important; }\n");
        }
        Arc::from(css)
    }))
}

#[inline]
fn refresh_lock() -> &'static Mutex<()> {
    REFRESH_MUTEX.get_or_init(|| Mutex::new(()))
}

#[inline]
fn mirror_lock() -> &'static RwLock<Option<AdblockMirror>> {
    ADBLOCK_MIRROR.get_or_init(|| RwLock::new(None))
}

#[inline]
fn read_rwlock_recover<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| {
        lock.clear_poison();
        e.into_inner()
    })
}

#[inline]
fn write_rwlock_recover<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| {
        lock.clear_poison();
        e.into_inner()
    })
}

#[inline]
fn read_mirror() -> RwLockReadGuard<'static, Option<AdblockMirror>> {
    read_rwlock_recover(mirror_lock())
}

#[inline]
fn write_mirror() -> RwLockWriteGuard<'static, Option<AdblockMirror>> {
    write_rwlock_recover(mirror_lock())
}

#[cfg(any(target_os = "windows", test))]
fn compute_cookie_level_mirror(engine: &UBlockNetworkEngine) -> u8 {
    let global = engine.global_policy();
    if !global.enabled {
        return COOKIE_LEVEL_ALLOW_ALL;
    }
    let has_blocking_override = engine
        .site_policies()
        .values()
        .any(|p| p.enabled && p.cookie_level != CookieBlockingLevel::AllowAll);
    match global.cookie_level {
        CookieBlockingLevel::AllowAll => {
            if has_blocking_override {
                COOKIE_LEVEL_BLOCK_THIRD_PARTY
            } else {
                COOKIE_LEVEL_ALLOW_ALL
            }
        }
        CookieBlockingLevel::BlockThirdParty => COOKIE_LEVEL_BLOCK_THIRD_PARTY,
        CookieBlockingLevel::BlockAll => COOKIE_LEVEL_BLOCK_ALL,
    }
}

/// Zero-alloc lock-free check returning `true` only when the published Shields mirror confirms
/// global cookie blocking is off or `AllowAll` with no stricter per-site override enabled.
#[cfg(target_os = "windows")]
#[inline]
pub(crate) fn is_cookie_blocking_allow_all() -> bool {
    COOKIE_BLOCKING_LEVEL_MIRROR.load(Ordering::Acquire) == COOKIE_LEVEL_ALLOW_ALL
}

fn publish_mirror(shell_key: usize, generation: u64, engine: Arc<UBlockNetworkEngine>) {
    let mut guard = write_mirror();
    if guard.as_ref().is_none_or(|m| m.generation <= generation) {
        #[cfg(any(target_os = "windows", test))]
        let generic_cosmetic_css = prebuilt_generic_cookie_css();
        #[cfg(any(target_os = "windows", test))]
        COOKIE_BLOCKING_LEVEL_MIRROR.store(compute_cookie_level_mirror(&engine), Ordering::Release);
        *guard = Some(AdblockMirror {
            shell_key,
            generation,
            engine,
            #[cfg(any(target_os = "windows", test))]
            generic_cosmetic_css,
        });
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

#[cfg(any(target_os = "windows", test))]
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
    #[cfg(any(target_os = "windows", test))]
    {
        COOKIE_BLOCKING_LEVEL_MIRROR.store(COOKIE_LEVEL_UNKNOWN, Ordering::Release);
        if let Some(lru) = COSMETIC_CSS_LRU.get() {
            lru.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
        if let Some(lru) = SHIELDS_SCRIPT_LRU.get() {
            lru.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
    }
}

/// Immediately publishes a fresh read-only [`UBlockNetworkEngine`] snapshot into the RwLock mirror
/// and advances the generation counter so lock-free readers see updated policies instantaneously.
pub fn sync_from_engine(engine: &UBlockNetworkEngine) {
    let gen = ADBLOCK_GENERATION
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1);
    publish_mirror(0, gen, Arc::new(engine.clone()));
    #[cfg(any(target_os = "windows", test))]
    {
        if let Some(lru) = COSMETIC_CSS_LRU.get() {
            lru.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
        if let Some(lru) = SHIELDS_SCRIPT_LRU.get() {
            lru.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
    }
}

/// Hydrates persisted per-site Shield policies and Translate preferences from `roaming.profile`
/// into the live runtime stores once per shell instance.
pub(crate) fn hydrate_persisted_profile_prefs(shell: &mut SingularityBrowserShell) {
    if shell.roaming.profile.runtime_prefs_hydrated {
        return;
    }
    shell.roaming.profile.runtime_prefs_hydrated = true;
    if !shell.roaming.profile.site_policies.is_empty() {
        let persisted = shell.roaming.profile.site_policies.clone();
        for (site, pol) in persisted {
            shell.core.adblocker.set_site_policy(&site, pol);
        }
        sync_from_engine(&shell.core.adblocker);
    }
    if let Some(ref prefs) = shell.roaming.profile.translate_prefs {
        *shell
            .translate_engine
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .prefs_mut() = prefs.clone();
    }
}

/// Ensures the RwLock mirror reflects the latest generation for `shared_shell` using a fast
/// shared read lock on the steady-state path.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn ensure_synced(shared_shell: &Arc<Mutex<SingularityBrowserShell>>) {
    let shell_key = Arc::as_ptr(shared_shell) as usize;
    let gen = ADBLOCK_GENERATION.load(Ordering::Acquire);

    {
        let guard = read_mirror();
        if let Some(ref m) = *guard {
            if m.generation == gen && (m.shell_key == shell_key || m.shell_key == 0) {
                return;
            }
        }
    }

    // Serialize slow-path refreshes so concurrent CEF IO threads never deep-clone the engine together.
    let _refresh_guard = refresh_lock().lock().unwrap_or_else(|e| e.into_inner());
    let gen = ADBLOCK_GENERATION.load(Ordering::Acquire);
    {
        let guard = read_mirror();
        if let Some(ref m) = *guard {
            if m.generation == gen && (m.shell_key == shell_key || m.shell_key == 0) {
                return;
            }
        }
    }

    let fresh_engine = {
        let mut shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
        hydrate_persisted_profile_prefs(&mut shell);
        Arc::new(shell.core.adblocker.clone())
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
#[cfg(any(target_os = "windows", test))]
pub(crate) fn record_blocked_delta() {
    MIRROR_BLOCKED_DELTA.fetch_add(1, Ordering::Relaxed);
}

#[cfg(any(target_os = "windows", test))]
fn with_mirrored_engine<R>(f: impl FnOnce(&UBlockNetworkEngine) -> R) -> Option<R> {
    let guard = read_mirror();
    guard.as_ref().map(|m| f(&m.engine))
}

#[cfg(any(target_os = "windows", test))]
fn is_localhost_or_loopback(host: &str) -> bool {
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_matches('.');
    if h.is_empty() {
        return false;
    }
    if host_matches_domain_ci(h, "localhost") {
        return true;
    }
    if h.as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_digit() || *b == b':')
        || h.contains(':')
    {
        return h.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    }
    false
}

/// Lock-free/RwLock check for whether JavaScript execution should be blocked on `doc_host`
/// according to the active global or per-site [`SiteShieldsPolicy`].
#[cfg(any(target_os = "windows", test))]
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
/// Applies `AllowAll` / `BlockThirdParty` (via eTLD+1 & [`crate::common::is_same_platform_ecosystem`]) / `BlockAll`
/// according to the effective per-site or global [`SiteShieldsPolicy`].
#[cfg(any(target_os = "windows", test))]
#[allow(dead_code)]
pub(crate) fn should_block_cookie(doc_host: &str, cookie_domain: &str) -> bool {
    should_block_cookie_for_request(doc_host, "", cookie_domain)
}

/// Request-aware variant of [`should_block_cookie`] that also considers the target request host
/// `req_host`. This allows embedded OAuth/SSO identity providers (e.g. `accounts.google.com`
/// sending/saving `.google.com` session cookies) and dedicated anti-bot verification hosts
/// (`challenges.cloudflare.com`, `hcaptcha.com`, `recaptcha.net`) to function under
/// `BlockThirdParty` without permitting third-party tracker/ad cookies.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn should_block_cookie_for_request(
    doc_host: &str,
    req_host: &str,
    cookie_domain: &str,
) -> bool {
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
            if is_same_platform_ecosystem_normalized(&doc, &cookie_dom)
                || crate::common::is_trusted_oauth_identity_host(&cookie_dom)
                || crate::common::is_trusted_antibot_challenge_host(&cookie_dom)
            {
                return false;
            }
            let req = normalize_domain_label(req_host);
            if !req.is_empty() {
                if crate::common::is_trusted_oauth_identity_host(&req)
                    && is_same_platform_ecosystem_normalized(&req, &cookie_dom)
                {
                    return false;
                }
                if crate::common::is_trusted_antibot_challenge_host(&req)
                    && is_same_platform_ecosystem_normalized(&req, &cookie_dom)
                {
                    return false;
                }
            }
            true
        }
    }
}

/// Computes the cosmetic hiding CSS stylesheet (including cookie consent banner rules when enabled),
/// the anti-fingerprinting protection level, and whether Singularity Shields are active for `doc_host`,
/// returning a zero-copy `Arc<str>` cached per `(mirror_gen, host)`.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn cosmetic_css_arc_and_fp_level_for_host(
    doc_host: &str,
) -> (Arc<str>, FingerprintProtectionLevel, bool) {
    let host = normalize_domain_label(doc_host);
    if host.is_empty() || is_localhost_or_loopback(&host) {
        return (Arc::from(""), FingerprintProtectionLevel::Off, false);
    }
    let mirror_gen = {
        let guard = read_mirror();
        guard.as_ref().map(|m| m.generation).unwrap_or(0)
    };
    let cache_key = (mirror_gen, host.as_ref().to_string());
    if mirror_gen != 0 {
        if let Some(hit) = cosmetic_lru()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&cache_key)
        {
            return hit;
        }
    }
    let (policy, cosmetic_res, generic_css, actual_gen) = {
        let guard = read_mirror();
        match guard.as_ref() {
            Some(m) => {
                let policy = m.engine.get_site_policy(&host);
                let res = if policy.enabled && policy.adblock_level != AdblockLevel::Off {
                    Some(m.engine.cosmetic_resources_for_host(&host))
                } else {
                    None
                };
                (
                    policy,
                    res,
                    Arc::clone(&m.generic_cosmetic_css),
                    m.generation,
                )
            }
            None => (
                SiteShieldsPolicy::default(),
                None,
                prebuilt_generic_cookie_css(),
                0,
            ),
        }
    };
    if !policy.enabled {
        let res = (Arc::from(""), FingerprintProtectionLevel::Off, false);
        if actual_gen != 0 {
            cosmetic_lru()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((actual_gen, cache_key.1), res.clone());
        }
        return res;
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

    let css_arc: Arc<str> = if cosmetic_res
        .as_ref()
        .is_none_or(|r| r.css_selectors.is_empty())
    {
        if policy.block_cookie_notices {
            generic_css
        } else {
            Arc::from("")
        }
    } else {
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
        Arc::from(css)
    };

    let out = (css_arc, policy.fingerprint_level, true);
    if actual_gen != 0 {
        cosmetic_lru()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((actual_gen, cache_key.1), out.clone());
    }
    out
}

/// Computes the cosmetic hiding CSS stylesheet (including cookie consent banner rules when enabled),
/// the anti-fingerprinting protection level, and whether Singularity Shields are active for `doc_host`.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn cosmetic_css_and_fp_level_for_host(
    doc_host: &str,
) -> (String, FingerprintProtectionLevel, bool) {
    let (css, fp, enabled) = cosmetic_css_arc_and_fp_level_for_host(doc_host);
    (css.to_string(), fp, enabled)
}

/// Returns a cached finalized `shields_guard.js` payload as `Arc<str>` keyed by
/// `(mirror_gen, host, effective_fp_level)` so `on_load_start` skips repeated JSON escaping,
/// Sha256 hashing, and formatting.
#[cfg(any(target_os = "windows", test))]
#[allow(dead_code)]
pub(crate) fn cached_shields_injection_script(
    doc_host: &str,
    cosmetic_css: &str,
    fp_level: FingerprintProtectionLevel,
) -> Option<Arc<str>> {
    if cosmetic_css.is_empty() && fp_level == FingerprintProtectionLevel::Off {
        return None;
    }
    let host = normalize_domain_label(doc_host);
    let fp_disc = match fp_level {
        FingerprintProtectionLevel::Off => 0u8,
        FingerprintProtectionLevel::Standard => 1u8,
        FingerprintProtectionLevel::Strict => 2u8,
    };
    let mirror_gen = {
        let guard = read_mirror();
        guard.as_ref().map(|m| m.generation).unwrap_or(0)
    };
    if mirror_gen != 0 && !host.is_empty() {
        let key = (mirror_gen, host.as_ref().to_string(), fp_disc);
        if let Some(hit) = shields_script_lru()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return Some(hit);
        }
        let built: Arc<str> = Arc::from(build_shields_injection_script(doc_host, cosmetic_css, fp_level)?);
        shields_script_lru()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, Arc::clone(&built));
        return Some(built);
    }
    build_shields_injection_script(doc_host, cosmetic_css, fp_level).map(Arc::from)
}

#[cfg(any(target_os = "windows", test))]
fn deterministic_fp_seed_for_host(doc_host: &str) -> u32 {
    let nonce = FP_SESSION_NONCE.get_or_init(|| {
        let mut buf = [0u8; 16];
        OsRng.fill_bytes(&mut buf);
        buf
    });
    let norm = normalize_domain_label(doc_host);
    let etld = extract_etld_plus_one(&norm);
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
#[cfg(any(target_os = "windows", test))]
pub(crate) fn build_shields_injection_script(
    doc_host: &str,
    cosmetic_css: &str,
    fp_level: FingerprintProtectionLevel,
) -> Option<String> {
    if cosmetic_css.is_empty() && fp_level == FingerprintProtectionLevel::Off {
        return None;
    }

    let css_json = serde_json::to_string(cosmetic_css)
        .unwrap_or_else(|_| "\"\"".to_string())
        .replace("</", "<\\/")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    let (fp_mode, seed) = match fp_level {
        FingerprintProtectionLevel::Off => (0u8, 0u32),
        FingerprintProtectionLevel::Standard => (1u8, deterministic_fp_seed_for_host(doc_host)),
        FingerprintProtectionLevel::Strict => (2u8, deterministic_fp_seed_for_host(doc_host)),
    };

    Some(format!(
        r#"(function(){{
  var _sgKey = typeof Symbol === "function" ? Symbol.for("__sgShieldsInjected") : "__sgShieldsInjected";
  if (window[_sgKey]) return;
  try {{
    Object.defineProperty(window, _sgKey, {{
      value: true,
      enumerable: false,
      writable: false,
      configurable: false
    }});
  }} catch (_) {{
    try {{ window[_sgKey] = true; }} catch (__) {{}}
  }}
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
  try {{ if (window._cf_chl_opt || window.__CF$cv$params) return; }} catch (_) {{}}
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
    var origGetImageData = typeof CanvasRenderingContext2D !== "undefined" && CanvasRenderingContext2D.prototype && CanvasRenderingContext2D.prototype.getImageData;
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
      try {{ if (!canvas.getContext || !canvas.getContext("2d")) return null; }} catch (_) {{ return null; }}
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
    var canvasProto = typeof HTMLCanvasElement !== "undefined" ? HTMLCanvasElement.prototype : null;
    var origToDataURL = canvasProto && canvasProto.toDataURL;
    if (typeof origToDataURL === "function") {{
      canvasProto.toDataURL = function() {{
        try {{
          var c = perturbCanvasClone(this);
          if (c) return origToDataURL.apply(c, arguments);
        }} catch (_) {{}}
        return origToDataURL.apply(this, arguments);
      }};
    }}
    var origToBlob = canvasProto && canvasProto.toBlob;
    if (typeof origToBlob === "function") {{
      canvasProto.toBlob = function() {{
        try {{
          var c = perturbCanvasClone(this);
          if (c) return origToBlob.apply(c, arguments);
        }} catch (_) {{}}
        return origToBlob.apply(this, arguments);
      }};
    }}
  }} catch (_) {{}}
  try {{
    var patchWebGL = function(proto, isWebGL2) {{
      if (!proto || typeof proto.getParameter !== "function") return;
      var origGetParam = proto.getParameter;
      proto.getParameter = function(param) {{
        if (param === 37445) return strict ? "Google Inc. (Generic)" : "Google Inc.";
        if (param === 37446) return strict ? "ANGLE (Generic, OpenGL ES 3.0)" : "ANGLE (Generic GPU)";
        if (strict) {{
          if (param === 7936) return "WebKit";
          if (param === 7937) return "WebKit WebGL";
          if (param === 35724) return isWebGL2 ? "WebGL GLSL ES 3.00" : "WebGL GLSL ES 1.0";
        }}
        return origGetParam.apply(this, arguments);
      }};
    }};
    if (typeof WebGLRenderingContext !== "undefined") patchWebGL(WebGLRenderingContext.prototype, false);
    if (typeof WebGL2RenderingContext !== "undefined") patchWebGL(WebGL2RenderingContext.prototype, true);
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
        let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
        if !shell.core.adblocker.is_logger_enabled() {
            LOGGER_ACTIVE.store(false, Ordering::Release);
        }
        return shell.core.adblocker.evaluate_request(
            request_url,
            request_host,
            first_party_host,
            resource_type,
        );
    }

    let shell_key = Arc::as_ptr(shared_shell) as usize;
    let gen = ADBLOCK_GENERATION.load(Ordering::Acquire);

    {
        let guard = read_mirror();
        if let Some(ref m) = *guard {
            if m.generation == gen && (m.shell_key == shell_key || m.shell_key == 0) {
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

    // Slow path (once at startup or after a shield policy toggle): serialize refresh so concurrent
    // CEF IO threads never deep-clone `UBlockNetworkEngine` simultaneously.
    let _refresh_guard = refresh_lock().lock().unwrap_or_else(|e| e.into_inner());
    let gen = ADBLOCK_GENERATION.load(Ordering::Acquire);
    {
        let guard = read_mirror();
        if let Some(ref m) = *guard {
            if m.generation == gen && (m.shell_key == shell_key || m.shell_key == 0) {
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

    let fresh_engine = {
        let mut shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
        hydrate_persisted_profile_prefs(&mut shell);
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

/// Detailed variant of [`evaluate_request`] returning decision, `$redirect=` surrogate resource,
/// `$csp=` headers, dynamic matrix outcome, and `$removeparam=` URL rewrite via the lock-free
/// read mirror.
#[cfg(any(target_os = "windows", test))]
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn evaluate_request_detailed(
    shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
    request_url: &str,
    request_host: &str,
    first_party_host: &str,
    resource_type: NetworkResourceType,
) -> singularity_core::FilterEvaluationResult {
    if LOGGER_ACTIVE.load(Ordering::Acquire) {
        let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
        if !shell.core.adblocker.is_logger_enabled() {
            LOGGER_ACTIVE.store(false, Ordering::Release);
        }
        return shell.core.adblocker.evaluate_request_detailed(
            request_url,
            request_host,
            first_party_host,
            resource_type,
        );
    }

    let shell_key = Arc::as_ptr(shared_shell) as usize;
    let gen = ADBLOCK_GENERATION.load(Ordering::Acquire);

    {
        let guard = read_mirror();
        if let Some(ref m) = *guard {
            if m.generation == gen && (m.shell_key == shell_key || m.shell_key == 0) {
                let result = m.engine.evaluate_request_detailed(
                    request_url,
                    request_host,
                    first_party_host,
                    resource_type,
                );
                record_decision_delta(&result.decision);
                return result;
            }
        }
    }

    let _refresh_guard = refresh_lock().lock().unwrap_or_else(|e| e.into_inner());
    let gen = ADBLOCK_GENERATION.load(Ordering::Acquire);
    {
        let guard = read_mirror();
        if let Some(ref m) = *guard {
            if m.generation == gen && (m.shell_key == shell_key || m.shell_key == 0) {
                let result = m.engine.evaluate_request_detailed(
                    request_url,
                    request_host,
                    first_party_host,
                    resource_type,
                );
                record_decision_delta(&result.decision);
                return result;
            }
        }
    }

    let fresh_engine = {
        let mut shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
        hydrate_persisted_profile_prefs(&mut shell);
        if shell.core.adblocker.is_logger_enabled() {
            LOGGER_ACTIVE.store(true, Ordering::Release);
            return shell.core.adblocker.evaluate_request_detailed(
                request_url,
                request_host,
                first_party_host,
                resource_type,
            );
        }
        Arc::new(shell.core.adblocker.clone())
    };

    let result = fresh_engine.evaluate_request_detailed(
        request_url,
        request_host,
        first_party_host,
        resource_type,
    );
    record_decision_delta(&result.decision);

    if ADBLOCK_GENERATION.load(Ordering::Acquire) == gen {
        publish_mirror(shell_key, gen, fresh_engine);
    }
    result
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

        // 1. Cookies: 1P allowed, ecosystem allowed, trusted OAuth login hosts allowed, 3P trackers blocked
        assert!(!should_block_cookie("news.example.co.uk", ".example.co.uk"));
        assert!(!should_block_cookie("www.youtube.com", ".google.com"));
        assert!(!should_block_cookie("thirdparty.example", "accounts.google.com"));
        assert!(should_block_cookie("news.example.co.uk", ".doubleclick.net"));
        assert!(should_block_cookie("alice.github.io", "bob.github.io"));

        // Switch global cookie policy to block_all -> even 1P and OAuth hosts blocked
        let _ = shell.core.settings.set(
            "shields.global.cookie_blocking_policy",
            SettingValue::Text("block_all".into()),
        );
        shell.sync_runtime_from_settings();
        assert!(should_block_cookie("example.com", ".example.com"));
        assert!(should_block_cookie("thirdparty.example", "accounts.google.com"));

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

    #[test]
    fn test_adblock_cache_ensure_synced_loopback_seed_and_delta_helpers() {
        let _guard = TEST_MIRROR_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        assert!(is_localhost_or_loopback("localhost"));
        assert!(is_localhost_or_loopback("LOCALHOST."));
        assert!(is_localhost_or_loopback("app.localhost."));
        assert!(is_localhost_or_loopback("127.0.0.1"));
        assert!(is_localhost_or_loopback("127.42.0.9"));
        assert!(is_localhost_or_loopback("[::1]"));
        assert!(is_localhost_or_loopback("[0:0:0:0:0:0:0:1]"));
        assert!(!is_localhost_or_loopback("notlocalhost.com"));
        assert!(!is_localhost_or_loopback(""));

        assert_eq!(
            deterministic_fp_seed_for_host("WWW.Example.COM."),
            deterministic_fp_seed_for_host("example.com")
        );

        let before = mirror_blocked_count();
        record_blocked_delta();
        assert_eq!(mirror_blocked_count(), before + 1);

        let script = build_shields_injection_script(
            "example.com",
            "div { content: '</script>'; }",
            FingerprintProtectionLevel::Off,
        )
        .expect("script with css");
        assert!(script.contains("<\\/script>"));
        assert!(!script.contains("</script>"));

        let dir = std::env::temp_dir().join(format!(
            "singularity-adblock-ensure-synced-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));
        invalidate();
        ensure_synced(&shell);
        assert!(with_mirrored_engine(|_| true).unwrap_or(false));

        // Deterministically verify read/write RwLock poison recovery via the shared helpers
        // (immune to unrelated parallel tests calling `sync_from_engine()` on the global mirror).
        let isolated_lock = Arc::new(RwLock::new(41u64));
        let lock_for_thread = Arc::clone(&isolated_lock);
        let isolated_poison = std::thread::spawn(move || {
            let mut w = lock_for_thread.write().unwrap();
            *w = 42;
            panic!("simulated isolated writer panic");
        })
        .join();
        assert!(isolated_poison.is_err());
        assert!(isolated_lock.is_poisoned());
        assert_eq!(*read_rwlock_recover(&isolated_lock), 42);
        assert!(!isolated_lock.is_poisoned());

        // Also poison the live mirror RwLock and verify `ensure_synced` recovers cleanly.
        let poison_res = std::thread::spawn(|| {
            let _w = mirror_lock().write().unwrap();
            panic!("simulated mirror writer panic");
        })
        .join();
        assert!(poison_res.is_err());
        invalidate();
        ensure_synced(&shell);
        assert!(!mirror_lock().is_poisoned());
        assert!(with_mirrored_engine(|_| true).unwrap_or(false));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_oauth_and_antibot_cookie_policy_allows_idp_and_turnstile_while_blocking_trackers() {
        let _guard = TEST_MIRROR_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "singularity-adblock-oauth-cookie-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut shell =
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell");
        let _ = shell.core.settings.set(
            "shields.global.cookie_blocking_policy",
            SettingValue::Text("block_third_party".into()),
        );
        shell.sync_runtime_from_settings();

        // Embedded Google Sign-In (`accounts.google.com`) sending `.google.com` session cookies on Canva
        assert!(!should_block_cookie_for_request(
            "www.canva.com",
            "accounts.google.com",
            ".google.com"
        ));
        // Cloudflare Turnstile & hCaptcha anti-bot verification cookies
        assert!(!should_block_cookie_for_request(
            "www.canva.com",
            "challenges.cloudflare.com",
            ".challenges.cloudflare.com"
        ));
        assert!(!should_block_cookie_for_request(
            "www.canva.com",
            "hcaptcha.com",
            ".hcaptcha.com"
        ));
        // Canva first-party & Canva CDN ecosystem cookies
        assert!(!should_block_cookie_for_request(
            "www.canva.com",
            "www.canva.com",
            ".canva.com"
        ));
        assert!(!should_block_cookie_for_request(
            "www.canva.com",
            "static.canva-static.com",
            ".canva-static.com"
        ));

        // Third-party ad/tracker cookies (including ads.google.com & doubleclick.net) remain blocked
        assert!(should_block_cookie_for_request(
            "www.canva.com",
            "ads.google.com",
            ".google.com"
        ));
        assert!(should_block_cookie_for_request(
            "www.canva.com",
            "doubleclick.net",
            ".doubleclick.net"
        ));

        // BlockAll still blocks everything when explicitly requested by the user
        let _ = shell.core.settings.set(
            "shields.global.cookie_blocking_policy",
            SettingValue::Text("block_all".into()),
        );
        shell.sync_runtime_from_settings();
        assert!(should_block_cookie_for_request(
            "www.canva.com",
            "accounts.google.com",
            ".google.com"
        ));
        assert!(should_block_cookie_for_request(
            "www.canva.com",
            "challenges.cloudflare.com",
            ".challenges.cloudflare.com"
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
