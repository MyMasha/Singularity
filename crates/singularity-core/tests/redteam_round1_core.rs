//! Red-Team Round 1 Proof-of-Defect Integration Tests for `singularity-core`.
//!
//! Covers verified defects RT08-01..RT08-12 and REDTEAM-09-01..REDTEAM-09-11
//! strictly against real public APIs with zero mocks and zero production edits.

use singularity_core::blocker::{
    FilterDecision, NetworkResourceType, UBlockNetworkEngine,
};
use singularity_core::dns::{
    parse_dns_wire_response, parse_doh_json_response, parse_svcb_https_rdata,
    DnsResolutionOutcome, EncryptedDnsResolver, DNS_TYPE_A, DNS_TYPE_CNAME, DNS_TYPE_HTTPS,
};
use singularity_core::downloader::{
    classify_download_danger, classify_download_danger_for_paths, classify_filename_danger,
    is_blocked_open_download_path, is_safe_auto_open_filename, validate_download_url,
    DownloadDangerLevel,
};
use singularity_core::limiter::{BandwidthTokenBucket, PerformanceProfilePreset};
use singularity_core::net_util::normalize_host;
use singularity_core::power::{
    EnergySaverActivationPolicy, PowerPolicyOrchestrator, PowerTelemetry, ShaderBatteryMode,
};
use singularity_core::preconnect::{
    HoverIntentSignal, PreloadLevel, SpeculationDecision, SpeculationPolicyGate,
    SpeculationPurpose, SpeculativePreConnectPool,
};
use singularity_core::tab_organizer::{
    find_duplicate_tabs, normalize_url_for_dedup, AutoGroupRule, TabGroupColor,
};
use singularity_core::tabs::{
    BrowserTab, SplitLayoutTree, SplitOrientation, TabLifecycleState, TabSleepDomainPolicy,
    TabSuspensionManager,
};
use singularity_core::telemetry::TabTelemetrySample;
use singularity_core::threat_guard::{ThreatFeedKind, ThreatGuard, ThreatVerdict};
use singularity_core::SingularityCoreOrchestrator;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn encode_dns_wire_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        assert!(!label.is_empty() && label.len() <= 63);
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn append_dns_rr(pkt: &mut Vec<u8>, owner: &str, rtype: u16, ttl: u32, rdata: &[u8]) {
    pkt.extend_from_slice(&encode_dns_wire_name(owner));
    pkt.extend_from_slice(&rtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    pkt.extend_from_slice(&ttl.to_be_bytes());
    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(rdata);
}

fn build_out_of_order_cname_wire_response() -> Vec<u8> {
    let mut pkt = Vec::new();
    // DNS header: ID=0x1234, QR=1|RD=1|RA=1 (0x8180), QDCOUNT=1, ANCOUNT=3, NSCOUNT=0, ARCOUNT=0
    pkt.extend_from_slice(&0x1234u16.to_be_bytes());
    pkt.extend_from_slice(&0x8180u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&3u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    // Question: metrics.news-site.org IN A
    pkt.extend_from_slice(&encode_dns_wire_name("metrics.news-site.org"));
    pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());

    // Intentionally out-of-order Answer section (valid per RFC 1035):
    // 1) intermediate CNAME -> tracker.criteo.com
    let cname_tracker = encode_dns_wire_name("tracker.criteo.com");
    append_dns_rr(&mut pkt, "a.cdn.news-site.org", DNS_TYPE_CNAME, 120, &cname_tracker);
    // 2) A record for final CNAME target
    append_dns_rr(&mut pkt, "tracker.criteo.com", DNS_TYPE_A, 120, &[1, 2, 3, 4]);
    // 3) initial CNAME metrics.news-site.org -> a.cdn.news-site.org
    let cname_mid = encode_dns_wire_name("a.cdn.news-site.org");
    append_dns_rr(&mut pkt, "metrics.news-site.org", DNS_TYPE_CNAME, 120, &cname_mid);
    pkt
}

/// RT08-01: Fullwidth ASCII digits/letters (`U+FF01..=U+FF5E`) must normalize per UTS #46
/// so SSRF checks (DoH & Downloader) and ThreatGuard cannot be bypassed.
#[test]
fn rt_b_r1_fullwidth_ascii_ssrf_and_threat_guard_bypass() {
    // Fullwidth `127.0.0.1`, `localhost`, and `169.254.169.254`
    let fw_loopback = "https://\u{FF11}\u{FF12}\u{FF17}.\u{FF10}.\u{FF10}.\u{FF11}/dns-query";
    let fw_localhost =
        "https://\u{FF4C}\u{FF4F}\u{FF43}\u{FF41}\u{FF4C}\u{FF48}\u{FF4F}\u{FF53}\u{FF54}/dns-query";
    let fw_metadata =
        "https://\u{FF11}\u{FF16}\u{FF19}.\u{FF12}\u{FF15}\u{FF14}.\u{FF11}\u{FF16}\u{FF19}.\u{FF12}\u{FF15}\u{FF14}/latest/meta-data/";

    assert_eq!(
        normalize_host(fw_loopback),
        "127.0.0.1",
        "fullwidth ASCII IPv4 must normalize to canonical ASCII 127.0.0.1"
    );
    assert_eq!(
        normalize_host(fw_localhost),
        "localhost",
        "fullwidth ASCII localhost must normalize to ASCII localhost"
    );

    // DoH endpoint SSRF validation must reject fullwidth loopback/localhost/metadata
    assert!(
        EncryptedDnsResolver::new(fw_loopback).doh_endpoint_url().is_err(),
        "DoH endpoint must reject fullwidth loopback IP"
    );
    assert!(
        EncryptedDnsResolver::new(fw_localhost).doh_endpoint_url().is_err(),
        "DoH endpoint must reject fullwidth localhost"
    );
    assert!(
        EncryptedDnsResolver::new(fw_metadata).doh_endpoint_url().is_err(),
        "DoH endpoint must reject fullwidth cloud metadata IP"
    );

    // Downloader SSRF validation must reject fullwidth loopback/localhost/metadata
    assert!(
        validate_download_url(fw_loopback).is_err(),
        "validate_download_url must reject fullwidth loopback IP"
    );
    assert!(
        validate_download_url(fw_localhost).is_err(),
        "validate_download_url must reject fullwidth localhost"
    );
    assert!(
        matches!(
            classify_download_danger("readme.txt", fw_metadata, None, None),
            DownloadDangerLevel::Malicious { .. }
        ),
        "classify_download_danger must flag fullwidth metadata SSRF as Malicious"
    );

    // ThreatGuard must not be bypassed by fullwidth ASCII characters in known malware URLs
    let guard = ThreatGuard::default();
    assert!(
        matches!(
            guard.evaluate_url("https://\u{FF4D}alware.testing.google.test/drop.bin"),
            ThreatVerdict::Malware { .. }
        ),
        "ThreatGuard must detect malware domain with fullwidth ASCII letter"
    );
    assert!(
        matches!(
            guard.evaluate_url("https://\u{FF54}estsafebrowsing.appspot.com/s/malware.html"),
            ThreatVerdict::Malware { .. }
        ),
        "ThreatGuard must detect path-scoped malware URL with fullwidth ASCII host"
    );
}

/// RT08-02: `$badfilter` must not collide by rule body alone and wipe unrelated `$csp=` or `$removeparam=` rules.
#[test]
fn rt_b_r1_badfilter_key_collision_preserves_unrelated_csp_and_removeparam() {
    let mut engine = UBlockNetworkEngine::new();
    engine.load_filter_list_text(
        "\
||example.test^$csp=script-src 'none'
||example.test^$removeparam=track_id
||example.test^$script
||example.test^$script,badfilter
$csp=frame-ancestors 'none',domain=site-a.test
$removeparam=fb_track,domain=site-a.test
$removeparam=other_param,badfilter
",
    );

    // The targeted `$script` rule must be disabled by `$script,badfilter`
    let script_decision = engine.evaluate_request(
        "https://example.test/app.js",
        "example.test",
        "example.test",
        NetworkResourceType::Script,
    );
    assert_eq!(
        script_decision,
        FilterDecision::Allow,
        "targeted $script rule should be disabled by $script,badfilter"
    );

    // Unrelated `$csp=` and `$removeparam=` rules sharing `||example.test^` must stay intact
    let doc_eval = engine.evaluate_request_detailed(
        "https://example.test/page?track_id=99&keep=1",
        "example.test",
        "example.test",
        NetworkResourceType::MainFrameDocument,
    );
    assert!(
        doc_eval.csp_directives.iter().any(|d| d == "script-src 'none'"),
        "unrelated $csp rule was wiped by $script,badfilter key collision: {:?}",
        doc_eval.csp_directives
    );
    assert_eq!(
        doc_eval.rewritten_url.as_deref(),
        Some("https://example.test/page?keep=1"),
        "unrelated $removeparam rule was wiped by $script,badfilter key collision"
    );

    // Generic option-only `$removeparam=other_param,badfilter` must not wipe unrelated generic rules
    let site_a_eval = engine.evaluate_request_detailed(
        "https://site-a.test/home?fb_track=abc&ok=2",
        "site-a.test",
        "site-a.test",
        NetworkResourceType::MainFrameDocument,
    );
    assert!(
        site_a_eval
            .csp_directives
            .iter()
            .any(|d| d == "frame-ancestors 'none'"),
        "generic $badfilter collided on empty rule body and wiped unrelated $csp rule"
    );
    assert_eq!(
        site_a_eval.rewritten_url.as_deref(),
        Some("https://site-a.test/home?ok=2"),
        "generic $badfilter collided on empty rule body and wiped unrelated $removeparam rule"
    );
}

/// RT08-03: Unsupported regex escapes (`\b`, `\xHH`, etc.) in `$removeparam=/.../` must never
/// silently degrade into literal characters (`b`, `x`) and corrupt unrelated query parameters.
#[test]
fn rt_b_r1_unsupported_regex_escape_does_not_corrupt_removeparam() {
    let mut engine = UBlockNetworkEngine::new();
    engine.load_filter_list_text(
        "\
||alpha.test^$removeparam=/\\bref\\b/
||beta.test^$removeparam=/\\x61/
||gamma.test^$removeparam=~/\\bkeep\\b/
",
    );

    // `\bref\b` must NOT compile to literal `"brefb"` and strip `brefb=1`
    let alpha = engine.evaluate_request_detailed(
        "https://alpha.test/search?brefb=1&ok=2",
        "alpha.test",
        "alpha.test",
        NetworkResourceType::MainFrameDocument,
    );
    assert_eq!(
        alpha.rewritten_url, None,
        "unsupported \\b escape degraded to literal 'b' and corrupted query param brefb=1"
    );

    // `\x61` must NOT compile to literal `"x61"` and strip `x61=1`
    let beta = engine.evaluate_request_detailed(
        "https://beta.test/search?x61=1&ok=2",
        "beta.test",
        "beta.test",
        NetworkResourceType::MainFrameDocument,
    );
    assert_eq!(
        beta.rewritten_url, None,
        "unsupported \\x escape degraded to literal 'x' and corrupted query param x61=1"
    );

    // Negated `~/\bkeep\b/` must NEVER strip `keep=1` (whether \b is rejected or properly matched)
    let gamma = engine.evaluate_request_detailed(
        "https://gamma.test/view?keep=1&drop=2",
        "gamma.test",
        "gamma.test",
        NetworkResourceType::MainFrameDocument,
    );
    let resulting_url = gamma
        .rewritten_url
        .as_deref()
        .unwrap_or("https://gamma.test/view?keep=1&drop=2");
    assert!(
        resulting_url.contains("keep=1"),
        "negated removeparam with \\b corrupted legitimate parameter keep=1: got {resulting_url}"
    );
}

/// RT08-04: A `?` occurring inside a URL fragment (`#...`) is NOT a query string and must never
/// be rewritten by ClearURLs scrubbing or `$removeparam=` rules.
#[test]
fn rt_b_r1_fragment_question_mark_not_treated_as_query() {
    let spa_url = "https://example.com/app#/route?utm_source=twitter&fbclid=xyz&id=42";
    assert_eq!(
        UBlockNetworkEngine::scrub_tracking_query_params(spa_url),
        spa_url,
        "scrub_tracking_query_params must not rewrite '?' inside URL fragment"
    );

    let hash_only_q = "https://example.com/page#?utm_source=newsletter";
    assert_eq!(
        UBlockNetworkEngine::scrub_tracking_query_params(hash_only_q),
        hash_only_q,
        "scrub_tracking_query_params must preserve fragment-only '#?...' intact"
    );

    let mut engine = UBlockNetworkEngine::new();
    engine.load_filter_list_text("||example.com^$removeparam=track\n");
    let frag_url = "https://example.com/spa#/view?track=123&page=2";
    let eval = engine.evaluate_request_detailed(
        frag_url,
        "example.com",
        "example.com",
        NetworkResourceType::MainFrameDocument,
    );
    assert_eq!(
        eval.rewritten_url, None,
        "$removeparam must not treat '?' inside fragment as a query delimiter"
    );
}

/// RT08-05, RT08-06, RT08-11: Filenames containing NUL bytes (`\0`), NTFS ADS colons (`:`),
/// or dot-prefixed executable names (`.exe`, `.bat`, `.ps1`, `.lnk`, `..exe`) must be flagged
/// dangerous and blocked from opening/auto-opening.
#[test]
fn rt_b_r1_downloader_nul_ads_and_dot_prefixed_execs_blocked() {
    // RT08-05: NUL-byte truncation smuggling (`evil.exe\0.pdf`)
    let nul_name = "evil.exe\0.pdf";
    assert!(
        !classify_filename_danger(nul_name).is_safe(),
        "NUL-smuggled filename must not be classified Safe"
    );
    assert!(
        is_blocked_open_download_path(nul_name),
        "NUL-smuggled filename must be blocked from shell open"
    );
    assert!(
        !is_safe_auto_open_filename(nul_name),
        "NUL-smuggled filename must never be allowed for auto-open"
    );

    // RT08-06: NTFS Alternate Data Stream smuggling (`evil.exe:hidden.pdf`, `evil.exe:$DATA`)
    for ads_name in ["evil.exe:hidden.pdf", "evil.exe:$DATA", "report.pdf:payload.exe"] {
        assert!(
            !classify_filename_danger(ads_name).is_safe(),
            "NTFS ADS filename '{ads_name}' must not be classified Safe"
        );
        assert!(
            is_blocked_open_download_path(ads_name),
            "NTFS ADS filename '{ads_name}' must be blocked from shell open"
        );
        assert!(
            !is_safe_auto_open_filename(ads_name),
            "NTFS ADS filename '{ads_name}' must never be allowed for auto-open"
        );
    }
    assert!(
        !classify_download_danger_for_paths(
            "safe.pdf",
            "/tmp/evil.exe:hidden.pdf",
            "https://example.org/file.pdf",
            None,
            None,
        )
        .is_safe(),
        "classify_download_danger_for_paths must reject ADS destination basename"
    );

    // RT08-11: Dot-prefixed executables (`.exe`, `.bat`, `.cmd`, `.ps1`, `.lnk`, `..exe`)
    for dot_exec in [".exe", ".bat", ".cmd", ".ps1", ".lnk", ".sh", "..exe"] {
        assert!(
            !classify_filename_danger(dot_exec).is_safe(),
            "dot-prefixed executable '{dot_exec}' must not be classified Safe"
        );
        assert!(
            !classify_download_danger(dot_exec, "https://example.org/download", None, None)
                .is_safe(),
            "classify_download_danger must flag dot-prefixed executable '{dot_exec}'"
        );
        assert!(
            is_blocked_open_download_path(dot_exec),
            "dot-prefixed executable '{dot_exec}' must be blocked from shell open"
        );
    }
}

/// RT08-07, RT08-12: Out-of-order CNAME chains must be fully unmasked in both DNS wire and DoH JSON,
/// truncated DoH JSON (`"TC": true`) must be rejected, and RFC 9460 SVCB/HTTPS wire violations
/// (empty `alpn`, reserved key `65535`, malformed/unsatisfied `mandatory`) must be rejected.
#[test]
fn rt_b_r1_dns_out_of_order_cname_unmasking_and_doh_tc_and_svcb_rfc9460() {
    // 1. Out-of-order DNS wire CNAME chain must expose the full chain and trigger tracker blocking
    let wire = build_out_of_order_cname_wire_response();
    let parsed_wire = parse_dns_wire_response("metrics.news-site.org", &wire)
        .expect("valid out-of-order DNS wire response should parse");
    assert!(
        parsed_wire
            .canonical_cname_chain
            .iter()
            .any(|c| c == "tracker.criteo.com"),
        "out-of-order wire CNAME chain missed tracker.criteo.com: {:?}",
        parsed_wire.canonical_cname_chain
    );
    assert!(
        parsed_wire.ipv4_addresses.iter().any(|ip| ip == "1.2.3.4"),
        "out-of-order wire response missed resolved A record 1.2.3.4"
    );

    let wire_for_transport = wire.clone();
    let mut resolver = EncryptedDnsResolver::with_custom_transport(
        "https://dns.quad9.net/dns-query",
        Box::new(move |_url, _q| Ok(wire_for_transport.clone())),
    );
    let blocker = UBlockNetworkEngine::default();
    let outcome = resolver.resolve_with_cname_unmasking("metrics.news-site.org", &blocker);
    assert!(
        matches!(
            outcome,
            DnsResolutionOutcome::BlockedCnameCloakedTracker {
                ref unmasked_tracker_cname,
                ..
            } if unmasked_tracker_cname == "tracker.criteo.com"
        ),
        "out-of-order CNAME chain bypassed CNAME-cloaked tracker blocking: {:?}",
        outcome
    );

    // 2. Out-of-order DoH JSON CNAME chain must also be fully unmasked
    let ooo_json = br#"{
        "Status": 0,
        "Answer": [
            {"name": "a.cdn.news-site.org.", "type": 5, "TTL": 120, "data": "tracker.criteo.com."},
            {"name": "tracker.criteo.com.", "type": 1, "TTL": 120, "data": "1.2.3.4"},
            {"name": "metrics.news-site.org.", "type": 5, "TTL": 120, "data": "a.cdn.news-site.org."}
        ]
    }"#;
    let parsed_json = parse_doh_json_response("metrics.news-site.org", ooo_json)
        .expect("valid out-of-order DoH JSON response should parse");
    assert!(
        parsed_json
            .canonical_cname_chain
            .iter()
            .any(|c| c == "tracker.criteo.com"),
        "out-of-order DoH JSON CNAME chain missed tracker.criteo.com: {:?}",
        parsed_json.canonical_cname_chain
    );

    // 3. Truncated DoH JSON (`"TC": true`) must be rejected just like wire TC=1
    let tc_json = br#"{
        "Status": 0,
        "TC": true,
        "Answer": [
            {"name": "example.org.", "type": 1, "TTL": 60, "data": "93.184.216.34"}
        ]
    }"#;
    assert!(
        parse_doh_json_response("example.org", tc_json).is_err(),
        "truncated DoH JSON response (TC=true) must be rejected"
    );

    // 4. RFC 9460 SVCB/HTTPS wire-format invariants
    // 4a. Empty `alpn` (key=1, len=0) violates RFC 9460 §7.1.1
    let empty_alpn: [u8; 7] = [0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00];
    assert!(
        parse_svcb_https_rdata(&empty_alpn, DNS_TYPE_HTTPS, 60).is_err(),
        "RFC 9460 §7.1.1 forbids empty alpn SvcParam"
    );

    // 4b. Reserved invalid key 65535 violates RFC 9460 §14.3.2
    let reserved_key: [u8; 7] = [0x00, 0x01, 0x00, 0xFF, 0xFF, 0x00, 0x00];
    assert!(
        parse_svcb_https_rdata(&reserved_key, DNS_TYPE_HTTPS, 60).is_err(),
        "RFC 9460 §14.3.2 forbids reserved SvcParamKey 65535"
    );

    // 4c. Empty `mandatory` (key=0, len=0) and unsatisfied `mandatory` (requiring absent key=3) violate RFC 9460 §8
    let empty_mandatory: [u8; 7] = [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00];
    assert!(
        parse_svcb_https_rdata(&empty_mandatory, DNS_TYPE_HTTPS, 60).is_err(),
        "RFC 9460 §8 forbids empty mandatory SvcParam"
    );
    let missing_mandatory: [u8; 9] = [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x03];
    assert!(
        parse_svcb_https_rdata(&missing_mandatory, DNS_TYPE_HTTPS, 60).is_err(),
        "RFC 9460 §8 requires every key listed in mandatory to be present in the RR"
    );
}

/// RT08-08, RT08-09, RT08-10: ThreatGuard must canonicalize IPv6 literals consistently (compressed
/// vs expanded & host-only bracketed entries), detect NFD/zero-width/Armenian-Latin homographs,
/// and strip leading-zero default ports (`:0443`, `:0080`).
#[test]
fn rt_b_r1_threat_guard_ipv6_homograph_and_leading_zero_port() {
    let mut guard = ThreatGuard::default();
    guard.ingest_threat_feed(
        ThreatFeedKind::UrlHaus,
        "https://[2001:db8::1]/drop.bin\nhttps://[2001:db8::2]/\n",
    );

    // RT08-08: Expanded/zero-padded IPv6 and bracketed host-only IPv6 must match feed entries
    assert!(
        matches!(
            guard.evaluate_url("https://[2001:0db8:0000:0000:0000:0000:0000:0001]/drop.bin"),
            ThreatVerdict::Malware { .. }
        ),
        "expanded IPv6 literal bypassed ThreatGuard URL signature"
    );
    assert!(
        matches!(
            guard.evaluate_url("https://[2001:db8::2]/payload.exe"),
            ThreatVerdict::Malware { .. }
        ),
        "bracketed IPv6 host signature failed to match sub-path on same IPv6 host"
    );
    assert!(
        matches!(
            guard.evaluate_url("https://[2001:0db8::2]/payload.exe"),
            ThreatVerdict::Malware { .. }
        ),
        "expanded IPv6 host bypassed bracketed IPv6 host ThreatGuard signature"
    );

    // RT08-09: NFD combining diacritic, zero-width char, and Armenian+Latin mixed-script homographs
    assert!(
        guard.evaluate_url("https://a\u{0301}pple.com/").is_threat(),
        "NFD combining diacritic homograph a\\u{{0301}}pple.com bypassed ThreatGuard"
    );
    assert!(
        guard.evaluate_url("https://ap\u{200B}ple.com/").is_threat(),
        "zero-width space homograph ap\\u{{200B}}ple.com bypassed ThreatGuard"
    );
    assert!(
        matches!(
            guard.evaluate_url("https://\u{0570}ello.example/"),
            ThreatVerdict::IdnHomograph { .. }
        ),
        "mixed Armenian + Latin label must be detected as IdnHomograph"
    );

    // RT08-10: Leading-zero default ports (:0443, :0080) must not bypass path-scoped signatures
    assert!(
        matches!(
            guard.evaluate_url("https://testsafebrowsing.appspot.com:0443/s/malware.html"),
            ThreatVerdict::Malware { .. }
        ),
        "leading-zero default HTTPS port :0443 bypassed ThreatGuard malware signature"
    );
    assert!(
        matches!(
            guard.evaluate_url("http://testsafebrowsing.appspot.com:0080/s/phishing.html"),
            ThreatVerdict::Phishing { .. }
        ),
        "leading-zero default HTTP port :0080 bypassed ThreatGuard phishing signature"
    );
}

/// RT08-12: Scriptlet exception rules (`domain#@#+js(...)`) must suppress matching scriptlets.
#[test]
fn rt_b_r1_blocker_scriptlet_exception_suppresses_scriptlet() {
    let mut engine = UBlockNetworkEngine::new();
    engine.load_filter_list_text(
        "\
example.test##+js(set-constant, adFlag, false)
example.test##+js(abort-on-property-read, adBlockCheck)
example.test#@#+js(set-constant, adFlag, false)
sub.example.test#@#+js(abort-on-property-read, adBlockCheck)
",
    );

    let root_cosmetics = engine.cosmetic_resources_for_host("example.test");
    assert!(
        !root_cosmetics
            .scriptlets
            .iter()
            .any(|s| s.name == "set-constant"),
        "example.test#@#+js(set-constant, adFlag, false) failed to suppress set-constant scriptlet"
    );
    assert!(
        root_cosmetics
            .scriptlets
            .iter()
            .any(|s| s.name == "abort-on-property-read"),
        "unrelated scriptlet abort-on-property-read on example.test should remain active"
    );

    let sub_cosmetics = engine.cosmetic_resources_for_host("sub.example.test");
    assert!(
        sub_cosmetics.scriptlets.is_empty(),
        "sub.example.test scriptlet exceptions must suppress both inherited scriptlets: {:?}",
        sub_cosmetics.scriptlets
    );
}

/// REDTEAM-09-01, 07, 08:
/// - Empty wildcard `*.` in `TabSleepDomainPolicy` must not become a global `*` catch-all.
/// - `freeze_tab_soft` on an already `FrozenZeroCpu` tab must fail and preserve `frozen_since_unix`.
/// - `SplitLayoutTree` must reject duplicate tab IDs in `split_leaf` and keep pane rects finite.
#[test]
fn rt_b_r1_tabs_empty_wildcard_and_freeze_soft_and_split_tree_safety() {
    // REDTEAM-09-01: `*.` must NEVER normalize into `*` and match every domain
    let mut policy = TabSleepDomainPolicy::new();
    policy.add_never_sleep_rule("*.");
    assert!(
        !policy.should_never_sleep("example.com"),
        "empty wildcard '*.' must not match arbitrary domain example.com"
    );
    assert!(
        !policy.should_never_sleep("anything.test"),
        "empty wildcard '*.' must not become a global wildcard"
    );

    // REDTEAM-09-07: `freeze_tab_soft` must reject an already-soft-frozen tab and preserve its timestamp
    let core = SingularityCoreOrchestrator::boot().expect("boot core");
    let mut mgr = TabSuspensionManager::new(60);
    let bg = mgr.open_tab("Bg", "https://bg.example/", "bg.example", &core.chromium_bridge);
    let _fg = mgr.open_tab("Fg", "https://fg.example/", "fg.example", &core.chromium_bridge);

    assert!(mgr.freeze_tab_soft(bg, 1_000, 128 * 1024 * 1024, &core.chromium_bridge));
    assert!(
        !mgr.freeze_tab_soft(bg, 2_500, 64 * 1024 * 1024, &core.chromium_bridge),
        "re-calling freeze_tab_soft on an already FrozenZeroCpu tab must return false"
    );
    let bg_tab = mgr.tabs().iter().find(|t| t.tab_id == bg).unwrap();
    assert_eq!(
        bg_tab.lifecycle,
        TabLifecycleState::FrozenZeroCpu {
            frozen_since_unix: 1_000,
            rss_bytes: 128 * 1024 * 1024,
        },
        "re-calling freeze_tab_soft must not overwrite original frozen_since_unix or rss_bytes"
    );

    // REDTEAM-09-08: SplitLayoutTree must reject duplicate tab IDs and avoid non-finite rects
    let mut tree = SplitLayoutTree::leaf(1);
    assert!(
        !tree.split_leaf(1, 1, SplitOrientation::Horizontal, 0.5),
        "split_leaf must reject splitting a leaf with its own tab_id"
    );
    assert!(tree.split_leaf(1, 2, SplitOrientation::Horizontal, 0.5));
    assert!(
        !tree.split_leaf(1, 2, SplitOrientation::Vertical, 0.5),
        "split_leaf must reject inserting a tab_id that already exists in the tree"
    );
    assert_eq!(tree.leaf_tab_ids(), vec![1, 2]);

    let rects = tree.compute_pane_rects(f32::MAX, 0.0, f32::MAX, 800.0, 4.0);
    for (_, rx, ry, rw, rh) in rects {
        assert!(
            rx.is_finite() && ry.is_finite() && rw.is_finite() && rh.is_finite(),
            "compute_pane_rects emitted non-finite coordinate: ({rx}, {ry}, {rw}, {rh})"
        );
    }
}

/// REDTEAM-09-02, 09:
/// - Host-only wildcard `AutoGroupRule` (without `://` or `/`) must match ONLY the hostname,
///   never substrings in the URL path/query.
/// - Trailing FQDN dot must be handled consistently in `AutoGroupRule` and `normalize_url_for_dedup`
///   including URLs with non-default ports (`https://example.com.:8443/app`).
#[test]
fn rt_b_r1_tab_organizer_host_wildcard_and_trailing_dot() {
    // REDTEAM-09-02: Host-only wildcard must not match attacker URL path/query
    let host_wildcard = AutoGroupRule::new("gh", "*.github.*", "GitHub", TabGroupColor::Blue);
    assert!(host_wildcard.matches_url("https://docs.github.com/en"));
    assert!(
        !host_wildcard.matches_url("https://evil.test/redirect?next=docs.github.com"),
        "host-only wildcard '*.github.*' must not match query string on evil.test"
    );

    let suffix_wildcard = AutoGroupRule::new("bank", "*bank.com", "Bank", TabGroupColor::Green);
    assert!(
        !suffix_wildcard.matches_url("https://phish.test/fake-bank.com"),
        "host-only wildcard '*bank.com' must not match URL path on phish.test"
    );

    // REDTEAM-09-09: Trailing FQDN dot in rules and non-default port deduplication
    let trailing_rule = AutoGroupRule::new("ex", "*.example.com.", "Example", TabGroupColor::Cyan);
    assert!(
        trailing_rule.matches_url("https://sub.example.com/path"),
        "AutoGroupRule with trailing FQDN dot '*.example.com.' must match sub.example.com"
    );
    let exact_trailing = AutoGroupRule::new("ex2", "example.com.", "Example", TabGroupColor::Cyan);
    assert!(
        exact_trailing.matches_url("https://example.com/path"),
        "AutoGroupRule with trailing FQDN dot 'example.com.' must match example.com"
    );

    assert_eq!(
        normalize_url_for_dedup("https://example.com.:8443/app"),
        "https://example.com:8443/app",
        "normalize_url_for_dedup must strip trailing host dot before non-default port"
    );

    let tabs = vec![
        BrowserTab {
            tab_id: 1,
            title: "App A".into(),
            url: "https://example.com:8443/app".into(),
            first_party_etld: "example.com".into(),
            scroll_position_y_px: 0.0,
            playing_audio: false,
            pinned: false,
            mullvad_isolated_relay: None,
            lifecycle: TabLifecycleState::ActiveForeground,
            view_handle_id: 1,
        },
        BrowserTab {
            tab_id: 2,
            title: "App B".into(),
            url: "https://example.com.:8443/app".into(),
            first_party_etld: "example.com".into(),
            scroll_position_y_px: 0.0,
            playing_audio: false,
            pinned: false,
            mullvad_isolated_relay: None,
            lifecycle: TabLifecycleState::BackgroundWarm { idle_seconds: 5 },
            view_handle_id: 2,
        },
    ];
    let dups = find_duplicate_tabs(&tabs);
    assert_eq!(
        dups.len(),
        1,
        "tabs differing only by trailing FQDN dot before :8443 must deduplicate"
    );
}

/// REDTEAM-09-03, 04:
/// - `estimated_wait_ms` for `bytes > burst_capacity_bytes` must return `u64::MAX` (never a finite
///   wait time that causes an infinite retry livelock).
/// - Concurrent `refill` + `try_consume` at a single timestamp must neither over-allocate above
///   `burst_capacity_bytes` nor spuriously deny available refilled tokens.
#[test]
fn rt_b_r1_token_bucket_wait_livelock_and_concurrent_refill() {
    // REDTEAM-09-03: Impossible single consume (> burst capacity) must report u64::MAX
    let bucket = BandwidthTokenBucket::from_bytes_per_sec(1_000, 1_000, 1_000);
    assert!(!bucket.try_consume(2_000, 1_000));
    assert_eq!(
        bucket.estimated_wait_ms(2_000, 1_000),
        u64::MAX,
        "request exceeding burst_capacity_bytes can never succeed and must return u64::MAX, not livelock"
    );

    // REDTEAM-09-04a: Burst over-allocation race on full bucket advancing from t=0 to t=1000
    // Because the bucket starts full at burst=1000 and all threads consume at the single instant
    // t=1000, total granted bytes across all threads MUST NEVER exceed burst_capacity (1000).
    const TRIALS: usize = 1_500;
    const THREADS: usize = 4;

    let full_buckets: Arc<Vec<BandwidthTokenBucket>> = Arc::new(
        (0..TRIALS)
            .map(|_| BandwidthTokenBucket::from_bytes_per_sec(1_000, 1_000, 0))
            .collect(),
    );
    let granted_per_trial: Arc<Vec<AtomicU64>> =
        Arc::new((0..TRIALS).map(|_| AtomicU64::new(0)).collect());
    let start_barrier = Arc::new(Barrier::new(THREADS));
    let end_barrier = Arc::new(Barrier::new(THREADS));

    let mut handles = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
        let buckets = Arc::clone(&full_buckets);
        let totals = Arc::clone(&granted_per_trial);
        let sb = Arc::clone(&start_barrier);
        let eb = Arc::clone(&end_barrier);
        handles.push(std::thread::spawn(move || {
            for i in 0..TRIALS {
                sb.wait();
                let mut local = 0u64;
                for _ in 0..12 {
                    if buckets[i].try_consume(100, 1_000) {
                        local += 100;
                    }
                }
                totals[i].fetch_add(local, Ordering::Relaxed);
                eb.wait();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let max_granted = granted_per_trial
        .iter()
        .map(|a| a.load(Ordering::Relaxed))
        .max()
        .unwrap_or(0);
    assert!(
        max_granted <= 1_000,
        "concurrent refill race over-allocated {max_granted} bytes at single instant t=1000 (burst_capacity=1000)"
    );

    // REDTEAM-09-04b: Refill visibility race on empty bucket advancing from t=0 to t=1000
    // Every bucket is drained at t=0; at t=1000 a full 1000 bytes is owed, so 4 threads each
    // requesting 200 bytes (800 total <= 1000) must all succeed without spurious denial.
    let empty_buckets: Arc<Vec<BandwidthTokenBucket>> = Arc::new(
        (0..TRIALS)
            .map(|_| {
                let b = BandwidthTokenBucket::from_bytes_per_sec(1_000, 1_000, 0);
                assert!(b.try_consume(1_000, 0));
                b
            })
            .collect(),
    );
    let refill_totals: Arc<Vec<AtomicU64>> =
        Arc::new((0..TRIALS).map(|_| AtomicU64::new(0)).collect());
    let sb2 = Arc::new(Barrier::new(THREADS));
    let eb2 = Arc::new(Barrier::new(THREADS));

    let mut handles2 = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
        let buckets = Arc::clone(&empty_buckets);
        let totals = Arc::clone(&refill_totals);
        let sb = Arc::clone(&sb2);
        let eb = Arc::clone(&eb2);
        handles2.push(std::thread::spawn(move || {
            for i in 0..TRIALS {
                sb.wait();
                if buckets[i].try_consume(200, 1_000) {
                    totals[i].fetch_add(200, Ordering::Relaxed);
                }
                eb.wait();
            }
        }));
    }
    for h in handles2 {
        h.join().unwrap();
    }

    let min_granted = refill_totals
        .iter()
        .map(|a| a.load(Ordering::Relaxed))
        .min()
        .unwrap_or(0);
    assert_eq!(
        min_granted, 800,
        "concurrent refill visibility race spuriously denied tokens (got {min_granted}/800 bytes)"
    );
}

/// REDTEAM-09-05, 06:
/// - `SpeculationPolicyGate` must reject non-HTTP(S) schemes (`file://`, `javascript:`, `data:`)
///   and reject URL/host mismatches that could bypass shield domain checks.
/// - `PreloadLevel::Extended` must never raise the hover dwell threshold above `Standard`.
#[test]
fn rt_b_r1_speculation_gate_schemes_host_match_and_extended_dwell() {
    let blocker = UBlockNetworkEngine::default();
    let gate = SpeculationPolicyGate::new(PreloadLevel::Standard);

    // REDTEAM-09-05a: Dangerous non-HTTP(S) schemes must be denied
    for bad_url in [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "chrome://settings",
    ] {
        assert_eq!(
            gate.evaluate_speculation(
                SpeculationPurpose::Prefetch,
                bad_url,
                "example.org",
                "example.org",
                &blocker,
            ),
            SpeculationDecision::DeniedInvalidOrigin,
            "SpeculationPolicyGate must deny non-HTTP(S) URL '{bad_url}'"
        );
    }

    // REDTEAM-09-05b: Mismatched target_url host vs target_host must not bypass shield rules
    let mismatched = gate.evaluate_speculation(
        SpeculationPurpose::Prefetch,
        "https://doubleclick.net/pixel",
        "example.org",
        "example.org",
        &blocker,
    );
    assert!(
        !mismatched.is_allowed(),
        "mismatched target_url host (doubleclick.net) vs target_host (example.org) bypassed SpeculationPolicyGate: {:?}",
        mismatched
    );

    // REDTEAM-09-06: Extended preload level must never require a longer dwell than Standard
    let mut pool = SpeculativePreConnectPool::new(10);
    assert!(
        pool.evaluate_link_intent(
            "standard-ok.example",
            HoverIntentSignal::MouseOver {
                dwell_ms: 10,
                velocity_px_per_sec: 0.0,
            },
        )
        .is_some(),
        "Standard mode with threshold=10ms accepts dwell_ms=10"
    );

    pool.set_preload_level(PreloadLevel::Extended);
    assert!(
        pool.evaluate_link_intent(
            "extended-ok.example",
            HoverIntentSignal::MouseOver {
                dwell_ms: 10,
                velocity_px_per_sec: 0.0,
            },
        )
        .is_some(),
        "Extended mode must not raise effective dwell threshold above configured 10ms"
    );
}

/// REDTEAM-09-10: Linux sysfs `PowerTelemetry::from_sysfs_dir` must ignore peripheral/accessory
/// batteries with `scope = Device` (wireless mice, keyboards, controllers).
#[test]
fn rt_b_r1_power_sysfs_ignores_peripheral_device_battery() {
    let base = std::env::temp_dir().join(format!(
        "singularity_rt09_power_sysfs_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _guard = TempDirGuard(base.clone());

    // Case 1: Desktop PC with ONLY a low peripheral mouse battery (`scope = Device`)
    let desktop_dir = base.join("desktop_mouse_only");
    let mouse_dir = desktop_dir.join("hidpp_battery_0");
    std::fs::create_dir_all(&mouse_dir).unwrap();
    std::fs::write(mouse_dir.join("type"), "Battery\n").unwrap();
    std::fs::write(mouse_dir.join("scope"), "Device\n").unwrap();
    std::fs::write(mouse_dir.join("capacity"), "5\n").unwrap();
    std::fs::write(mouse_dir.join("status"), "Discharging\n").unwrap();

    let desktop_telemetry = PowerTelemetry::from_sysfs_dir(&desktop_dir);
    assert!(
        desktop_telemetry.on_ac_power,
        "desktop PC with only a Device-scoped mouse battery must stay on AC power"
    );
    assert_eq!(
        desktop_telemetry.battery_percent, None,
        "Device-scoped peripheral battery must not be reported as host system battery"
    );

    let mut orch = PowerPolicyOrchestrator::new(EnergySaverActivationPolicy::BelowBatteryPercent(20));
    let decision = orch.evaluate(desktop_telemetry);
    assert_eq!(
        decision.shader_mode,
        ShaderBatteryMode::Full,
        "low wireless mouse battery must not trigger critical battery StaticPaused shaders"
    );

    // Case 2: Laptop with System battery (90% Charging) + peripheral mouse battery (10% Discharging)
    let laptop_dir = base.join("laptop_with_mouse");
    let bat0 = laptop_dir.join("BAT0");
    let mouse = laptop_dir.join("hidpp_battery_0");
    std::fs::create_dir_all(&bat0).unwrap();
    std::fs::create_dir_all(&mouse).unwrap();
    std::fs::write(bat0.join("type"), "Battery\n").unwrap();
    std::fs::write(bat0.join("scope"), "System\n").unwrap();
    std::fs::write(bat0.join("capacity"), "90\n").unwrap();
    std::fs::write(bat0.join("status"), "Charging\n").unwrap();

    std::fs::write(mouse.join("type"), "Battery\n").unwrap();
    std::fs::write(mouse.join("scope"), "Device\n").unwrap();
    std::fs::write(mouse.join("capacity"), "10\n").unwrap();
    std::fs::write(mouse.join("status"), "Discharging\n").unwrap();

    let laptop_telemetry = PowerTelemetry::from_sysfs_dir(&laptop_dir);
    assert_eq!(
        laptop_telemetry.battery_percent,
        Some(90),
        "peripheral Device battery must not skew system battery percentage"
    );
    assert!(
        laptop_telemetry.is_charging,
        "discharging peripheral Device battery must not clear system charging state"
    );
}

/// REDTEAM-09-11: `SingularityCoreOrchestrator::sync_subsystem_histograms` must actually populate
/// core subsystem metrics into `core.histograms` instead of executing default no-op trait bodies.
#[test]
fn rt_b_r1_sync_subsystem_histograms_populates_core_metrics() {
    let mut core = SingularityCoreOrchestrator::boot().expect("boot Singularity core");

    // Populate real state across core subsystems
    core.asset_cache.put(
        "example.org",
        "https://example.org/app.wasm",
        "application/wasm",
        vec![0x00, 0x61, 0x73, 0x6d, 0x01],
        u64::MAX,
    );
    let tab_id = core.tab_manager.open_tab(
        "Docs",
        "https://example.org/docs",
        "example.org",
        &core.chromium_bridge,
    );
    core.tab_organizer.add_rule(AutoGroupRule::new(
        "docs",
        "*.example.org",
        "Docs",
        TabGroupColor::Cyan,
    ));
    core.resource_limiter
        .apply_preset(PerformanceProfilePreset::Balanced);
    core.apply_power_telemetry(PowerTelemetry {
        on_ac_power: true,
        battery_percent: Some(85),
        is_charging: false,
        os_battery_saver: false,
    });
    core.preconnect_pool
        .evaluate_link_intent("example.org", HoverIntentSignal::MouseDownImmediate);
    core.health_detector.record_tab_sample(TabTelemetrySample {
        tab_id,
        cpu_percent: 15.0,
        ram_mb: 180.0,
        is_active: true,
        timestamp_unix: 1_700_000_000,
    });

    assert!(core.histograms.is_empty());
    core.sync_subsystem_histograms(&[]);

    assert!(
        !core.histograms.is_empty(),
        "sync_subsystem_histograms(&[]) left core.histograms completely empty"
    );
    assert!(
        core.histograms.len() >= 5,
        "expected core subsystems to publish metrics into histograms, got only {} series: {:?}",
        core.histograms.len(),
        core.histograms.metric_names()
    );

    let first_summaries = core.histograms.summaries();
    assert!(
        first_summaries
            .iter()
            .all(|s| s.count >= 1 && s.p50.is_some()),
        "every published histogram series must have at least 1 recorded sample"
    );

    // Calling sync_subsystem_histograms a second time must record another round of samples
    core.sync_subsystem_histograms(&[]);
    let second_summaries = core.histograms.summaries();
    assert!(
        second_summaries.iter().all(|s| s.count >= 2),
        "second sync_subsystem_histograms call must increment sample counts across core metrics"
    );
}
