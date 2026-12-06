//! Zone 10 integration regression tests covering public APIs in `roaming_store` and `api_v3`.

use singularity_ui::api_v3::is_safe_autofill_origin;
use singularity_ui::roaming_store::{
    classify_auth_cookie, classify_tracker_or_malicious_cookie, is_google_accounts_domain,
    is_protected_session_or_functional_cookie, is_transient_google_login_cookie, CookieThreatKind,
};

#[test]
fn test_zone10_autofill_origin_ipv6_validation_and_canonicalization() {
    // Malformed IPv6 literals must be rejected
    assert_eq!(
        is_safe_autofill_origin("https://[::::]/login", "https://[::::]/login"),
        None
    );
    assert_eq!(
        is_safe_autofill_origin("https://[deadbeef]/", "https://[deadbeef]/"),
        None
    );

    // Non-compressed IPv6 loopback must canonicalize to http://[::1] and be allowed
    assert_eq!(
        is_safe_autofill_origin(
            "http://[0:0:0:0:0:0:0:1]:8080/login",
            "http://[::1]:8080/login"
        ),
        Some("http://[::1]:8080".to_string())
    );

    // Non-loopback HTTP IPv6 must remain rejected
    assert_eq!(
        is_safe_autofill_origin("http://[2001:db8::1]/", "http://[2001:db8::1]/"),
        None
    );

    // Valid HTTPS IPv6 canonicalizes cleanly
    assert_eq!(
        is_safe_autofill_origin("https://[2001:0db8::1]:443/", "https://[2001:db8::1]/"),
        Some("https://[2001:db8::1]".to_string())
    );
}

#[test]
fn test_zone10_cookie_classifiers_trim_whitespace_and_trailing_fqdn_dots() {
    assert_eq!(
        classify_auth_cookie("  .google.com. ", "  SID "),
        Some("Google")
    );
    assert!(is_google_accounts_domain(" accounts.google.com. "));
    assert!(!is_transient_google_login_cookie(
        " accounts.google.com. ",
        " LSID "
    ));
    assert!(is_protected_session_or_functional_cookie(
        " .github.com. ",
        " user_session "
    ));
    assert_eq!(
        classify_tracker_or_malicious_cookie(" .doubleclick.net. ", " IDE ", "abc"),
        Some(CookieThreatKind::Advertising)
    );
}
