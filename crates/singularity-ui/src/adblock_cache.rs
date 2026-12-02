//! Concurrent `RwLock` read-mirror of [`UBlockNetworkEngine`] for zero-contention CEF IO-thread
//! subresource filtering.
//!
//! Chromium's IO thread invokes `on_before_resource_load` 150–300+ times per page load. Locking the
//! global `Arc<Mutex<SingularityBrowserShell>>` on every subresource previously serialized Chromium's
//! network stack behind UI IPC, tab persistence, history writes, and downloads. This mirror serves
//! rule evaluations under a shared `RwLock::read()` and refreshes only when adblock policies change.

use crate::shell::SingularityBrowserShell;
use singularity_core::{FilterDecision, NetworkResourceType, UBlockNetworkEngine};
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

/// Bumps the mirror generation so the next evaluation refreshes the read-only snapshot cleanly.
pub(crate) fn invalidate() {
    ADBLOCK_GENERATION.fetch_add(1, Ordering::AcqRel);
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
    let lock = ADBLOCK_MIRROR.get_or_init(|| RwLock::new(None));

    if let Ok(guard) = lock.read() {
        if let Some(ref m) = *guard {
            if m.shell_key == shell_key && m.generation == gen {
                let decision = m.engine.evaluate_request(
                    request_url,
                    request_host,
                    first_party_host,
                    resource_type,
                );
                if !matches!(
                    decision,
                    FilterDecision::Allow | FilterDecision::AllowByExceptionRule(_)
                ) {
                    MIRROR_BLOCKED_DELTA.fetch_add(1, Ordering::Relaxed);
                }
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
    if !matches!(
        decision,
        FilterDecision::Allow | FilterDecision::AllowByExceptionRule(_)
    ) {
        MIRROR_BLOCKED_DELTA.fetch_add(1, Ordering::Relaxed);
    }

    if let Ok(mut guard) = lock.write() {
        *guard = Some(AdblockMirror {
            shell_key,
            generation: gen,
            engine: fresh_engine,
        });
    }
    decision
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_adblock_cache_evaluates_and_reflects_invalidation() {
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
}
