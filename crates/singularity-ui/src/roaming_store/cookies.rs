#[allow(unused_imports)]
use super::*;

pub(super) fn to_ascii_lowercase_cow(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(s.to_ascii_lowercase())
    } else {
        Cow::Borrowed(s)
    }
}

pub(super) fn contains_ascii_ignore_case(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let nlen = needle_lower.len();
    if nlen == 0 {
        return true;
    }
    if haystack.len() < nlen {
        return false;
    }
    let first = needle_lower[0];
    let limit = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= limit {
        if haystack[i].to_ascii_lowercase() == first
            && haystack[i..i + nlen].eq_ignore_ascii_case(needle_lower)
        {
            return true;
        }
        i += 1;
    }
    false
}

pub(super) fn domain_in_set(domain_no_leading_dot: &str, set: &HashSet<&'static str>) -> bool {
    let mut cur = domain_no_leading_dot;
    loop {
        if set.contains(cur) {
            return true;
        }
        match cur.find('.') {
            Some(dot) => cur = &cur[dot + 1..],
            None => return false,
        }
    }
}

pub(super) fn matches_domain_or_sub(domain_no_leading_dot: &str, suffix: &str) -> bool {
    domain_no_leading_dot == suffix
        || (domain_no_leading_dot.len() > suffix.len()
            && domain_no_leading_dot.ends_with(suffix)
            && domain_no_leading_dot.as_bytes()[domain_no_leading_dot.len() - suffix.len() - 1]
                == b'.')
}

pub(super) fn is_google_or_youtube_domain(d: &str) -> bool {
    static GOOGLE_DOMAINS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let set = GOOGLE_DOMAINS.get_or_init(|| {
        [
            "google.com",
            "google.fr",
            "google.be",
            "google.ch",
            "google.ca",
            "google.co.uk",
            "google.de",
            "google.es",
            "google.it",
            "google.nl",
            "google.jp",
            "google.co.jp",
            "google.com.au",
            "google.co.in",
            "google.com.br",
            "youtube.com",
            "youtu.be",
        ]
        .into_iter()
        .collect()
    });
    domain_in_set(d, set)
}

#[inline]
pub(super) fn is_google_accounts_domain_norm(d: &str) -> bool {
    d == "accounts.google.com"
        || d.ends_with(".accounts.google.com")
        || d == "accounts.youtube.com"
        || d.ends_with(".accounts.youtube.com")
}

/// Returns `true` for Google / YouTube authentication hostnames whose cookies belong strictly to
/// Chromium's native SQLite cookie store and must never be scrubbed or overwritten externally.
pub fn is_google_accounts_domain(domain: &str) -> bool {
    let d = to_ascii_lowercase_cow(
        domain
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.'),
    );
    is_google_accounts_domain_norm(&d)
}

/// Returns `true` for transient, rotating, or login-challenge Google/YouTube cookies that MUST
/// NEVER be captured into `tokens.enc` or re-injected into Chromium on startup (doing so creates
/// mismatches against live `.google.com` cookies and triggers `accounts.google.com/CookieMismatch`).
///
/// Persistent host-only `accounts.google.com` session cookies (`LSID`, `__Host-1PLSID`,
/// `__Host-3PLSID`, `ACCOUNT_CHOOSER`) are explicitly allowed ONLY when the normalized domain is
/// the exact host `"accounts.google.com"` (never `.accounts.google.com` or any other domain) so
/// encrypted Google sessions survive browser updates cleanly.
pub fn is_transient_google_login_cookie(domain: &str, cookie_name: &str) -> bool {
    let raw_lower = to_ascii_lowercase_cow(domain.trim().trim_end_matches('.'));
    let d = raw_lower.trim_start_matches('.');
    let n = to_ascii_lowercase_cow(cookie_name.trim());
    if is_google_accounts_domain_norm(d) {
        if raw_lower.as_ref() == "accounts.google.com"
            && matches!(
                n.as_ref(),
                "lsid" | "__host-1plsid" | "__host-3plsid" | "account_chooser"
            )
        {
            return false;
        }
        return true;
    }
    if !is_google_or_youtube_domain(d) {
        return false;
    }
    matches!(
        n.as_ref(),
        "__host-gaps"
            | "gaps"
            | "galx"
            | "lsolh"
            | "checkcookie"
            | "osid"
            | "lsid"
            | "__host-1plsid"
            | "__host-3plsid"
            | "__secure-1psidts"
            | "__secure-3psidts"
            | "__secure-1psidcc"
            | "__secure-3psidcc"
            | "otz"
            | "account_chooser"
            | "smsv"
            | "nid"
            | "aec"
            | "socs"
    )
}

pub(super) fn classify_auth_cookie_norm(d: &str, n: &str) -> Option<&'static str> {
    if is_google_or_youtube_domain(d) {
        const GOOGLE_AUTH: &[&str] = &[
            "sid",
            "hsid",
            "ssid",
            "apisid",
            "sapisid",
            "lsid",
            "__secure-1psid",
            "__secure-3psid",
            "__secure-1papisid",
            "__secure-3papisid",
            "__secure-1psidts",
            "__secure-3psidts",
            "__secure-1psidcc",
            "__secure-3psidcc",
            "__host-gaps",
            "__host-1plsid",
            "__host-3plsid",
            "account_chooser",
            "login_info",
            "smsv",
        ];
        if GOOGLE_AUTH.contains(&n) || n.contains("psid") || n.contains("oauth") {
            return Some("Google");
        }
    }

    let is_microsoft = matches_domain_or_sub(d, "live.com")
        || matches_domain_or_sub(d, "microsoft.com")
        || matches_domain_or_sub(d, "microsoftonline.com")
        || matches_domain_or_sub(d, "office.com")
        || matches_domain_or_sub(d, "outlook.com");
    if is_microsoft {
        const MS_AUTH: &[&str] = &[
            "estsauth",
            "estsauthpersistent",
            "estsauthlight",
            "wlssc",
            "mspauth",
            "mspprof",
            "mspok",
            "pplstate",
            "signinstatecookie",
            "oparams",
            "rpssecauth",
            "anon",
            "nap",
        ];
        if MS_AUTH.contains(&n) || n.contains("auth") || n.contains("token") {
            return Some("Microsoft");
        }
    }

    if matches_domain_or_sub(d, "github.com")
        && matches!(
            n,
            "user_session" | "__host-user_session_same_site" | "logged_in" | "dotcom_user" | "_gh_sess"
        )
    {
        return Some("GitHub");
    }

    if matches_domain_or_sub(d, "discord.com")
        && (n.contains("token") || n == "__dcfduid" || n == "__sdcfduid")
    {
        return Some("Discord");
    }

    if matches_domain_or_sub(d, "twitch.tv")
        && matches!(n, "auth-token" | "persistent" | "login" | "twilight-user")
    {
        return Some("Twitch");
    }

    if (matches_domain_or_sub(d, "apple.com") || matches_domain_or_sub(d, "icloud.com"))
        && (n.contains("myacinfo") || n.contains("webauth") || n == "dsid")
    {
        return Some("Apple");
    }

    if (matches_domain_or_sub(d, "x.com") || matches_domain_or_sub(d, "twitter.com"))
        && matches!(n, "auth_token" | "ct0" | "twid")
    {
        return Some("X / Twitter");
    }

    if is_tiktok_domain(d) {
        const TIKTOK_AUTH: &[&str] = &[
            "sessionid",
            "sessionid_ss",
            "sid_tt",
            "uid_tt",
            "uid_tt_ss",
            "sid_guard",
            "sid_ucp_v1",
            "ssid_ucp_v1",
            "odin_tt",
            "cmpl_token",
            "tt_chain_token",
            "passport_auth_status",
            "passport_auth_status_ss",
        ];
        if TIKTOK_AUTH.contains(&n) {
            return Some("TikTok");
        }
    }

    // Generic OAuth / SSO / Session cookies on other sites
    if n.contains("access_token")
        || n.contains("refresh_token")
        || n.contains("id_token")
        || n.contains("auth_token")
        || n.contains("session_token")
        || n == "sessionid"
        || n == "connect.sid"
    {
        return Some("Session Web");
    }

    None
}

/// Classifies whether a browser cookie is an authentication/login session token (Google, Microsoft,
/// GitHub, Discord, Twitch, Apple, X, or OAuth/SSO session cookies) that should be encrypted in
/// `%APPDATA%\.singularity\tokens.enc`.
pub fn classify_auth_cookie(domain: &str, cookie_name: &str) -> Option<&'static str> {
    let d = to_ascii_lowercase_cow(
        domain
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.'),
    );
    let n = to_ascii_lowercase_cow(cookie_name.trim());
    classify_auth_cookie_norm(&d, &n)
}

pub(super) fn is_tiktok_domain(d: &str) -> bool {
    static TIKTOK_DOMAINS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let set = TIKTOK_DOMAINS.get_or_init(|| {
        [
            "tiktok.com",
            "tiktokv.com",
            "tiktokv.eu",
            "tiktokv.us",
            "tiktokw.us",
            "tiktokw.eu",
            "byteoversea.com",
            "bytedance.com",
            "byteimg.com",
            "bytescm.com",
            "tiktokcdn.com",
            "tiktokcdn-us.com",
            "tiktokcdn-eu.com",
            "tiktokcdn-in.com",
            "ttwstatic.com",
            "ttlivecdn.com",
            "tiktokstaticb.com",
            "ibytedtos.com",
            "ibyteimg.com",
            "muscdn.com",
            "musical.ly",
            "tiktokglobalshop.com",
        ]
        .into_iter()
        .collect()
    });
    domain_in_set(d, set)
}

/// Classification for selective cookie scrubbing: ONLY trackers, ad-network cookies, and
/// malicious/injected cookies are ever removed; 100% of login tokens, sessions, consent,
/// CSRF, anti-bot, and functional cookies are strictly preserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieThreatKind {
    Tracker,
    Advertising,
    Malicious,
}

pub(super) fn is_protected_session_or_functional_cookie_norm(d: &str, n: &str) -> bool {
    if classify_auth_cookie_norm(d, n).is_some() {
        return true;
    }
    if n.starts_with("__host-") || n.starts_with("__secure-") {
        return true;
    }
    // Preserve ALL first-party TikTok anti-bot, feed, device & pixel-compat cookies on TikTok's own
    // domains (while still blocking 3rd-party `_ttp` ad pixel cookies on external websites).
    if is_tiktok_domain(d) {
        return true;
    }
    // Preserve ALL cookies on `accounts.google.com` and `accounts.youtube.com` unconditionally
    // so Google login/OAuth flows never lose challenge or CSRF state.
    if is_google_accounts_domain_norm(d) {
        return true;
    }
    static ESSENTIAL_COOKIES: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let essential = ESSENTIAL_COOKIES.get_or_init(|| {
        [
            // Google / YouTube consent, login-flow, security & playback state
            "socs",
            "consent",
            "aec",
            "nid",
            "otz",
            "gaps",
            "galx",
            "lsolh",
            "checkcookie",
            "osid",
            "sidcc",
            "1p_jar",
            "search_samesite",
            "google_abuse_exemption",
            "pref",
            "gps",
            "ysc",
            "visitor_info1_live",
            "visitor_privacy_metadata",
            "login_info",
            "ogp",
            "ogpc",
            "dv",
            "cgic",
            "stx_gp",
            // TikTok / anti-bot / Cloudflare / Akamai / DataDome / WAF / CSRF / standard web sessions
            "ttwid",
            "mstoken",
            "s_v_web_id",
            "tt_csrf_token",
            "passport_csrf_token",
            "passport_csrf_token_default",
            "passport_fe_beating_status",
            "tt_webid",
            "tt_webid_v2",
            "store-idc",
            "store-country-code",
            "tt-target-idc",
            "webapp_launch_mode",
            "ak_bmsc",
            "bm_sz",
            "_abck",
            "datadome",
            "px3",
            "_px3",
            "_pxvid",
            "cf_clearance",
            "__cf_bm",
            "_cfuvid",
            "cf_chl_2",
            "cf_chl_prog",
            "csrftoken",
            "csrf_token",
            "xsrf-token",
            "__requestverificationtoken",
            "phpsessid",
            "jsessionid",
            "aspsessionid",
            "asp.net_sessionid",
            "laravel_session",
            "_session_id",
            "session_id",
            "session",
            "sid",
            "remember_me",
            "c_user",
            "xs",
            "datr",
            "sb",
            "wd",
        ]
        .into_iter()
        .collect()
    });
    if essential.contains(n) {
        return true;
    }
    // Never protect unambiguous ad/analytics cookie prefixes even if they contain words like "session".
    if n.starts_with("_hj")
        || n.starts_with("_ga")
        || n.starts_with("_gid")
        || n.starts_with("_gcl_")
        || n.starts_with("_gac_")
        || n.starts_with("_fb")
        || n.starts_with("cto_")
        || n.starts_with("pbjs_")
        || n.starts_with("_pbjs_")
        || n.starts_with("__utm")
        || n.starts_with("_vwo_")
        || n.starts_with("_vis_opt_")
        || n.starts_with("ajs_")
        || n.starts_with("amcv")
    {
        return false;
    }
    n.contains("csrf")
        || n.contains("xsrf")
        || n.contains("session")
        || n.contains("sess")
        || n.contains("auth")
        || n.contains("token")
        || n.contains("jwt")
        || n.contains("login")
        || n.contains("logged")
        || n.contains("refresh")
        || n.contains("remember")
        || n.contains("identity")
        || n.contains("oauth")
        || n.contains("sso")
        || n.contains("vault")
        || n.contains("bearer")
        || n.contains("account")
        || n.contains("cred")
        || n.contains("member")
}

/// Returns `true` for cookies that are strictly protected (auth tokens, `__Host-`/`__Secure-`
/// security cookies, Google/YouTube consent & anti-abuse cookies, TikTok first-party session &
/// anti-bot cookies, Cloudflare/CSRF/session cookies) and must NEVER be deleted by selective cleanup.
pub fn is_protected_session_or_functional_cookie(domain: &str, cookie_name: &str) -> bool {
    let d = to_ascii_lowercase_cow(
        domain
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.'),
    );
    let n = to_ascii_lowercase_cow(cookie_name.trim());
    is_protected_session_or_functional_cookie_norm(&d, &n)
}

/// Classifies whether a cookie is strictly a tracker, advertising cookie, or malicious cookie
/// eligible for surgical deletion. Returns `None` for all legitimate session, login, consent,
/// and functional cookies.
pub fn classify_tracker_or_malicious_cookie(
    domain: &str,
    cookie_name: &str,
    cookie_value: &str,
) -> Option<CookieThreatKind> {
    // 1. Malicious / XSS-injected / cookie-bombing payloads (checked even before name allowlist
    //    except for pure auth tokens — an oversized >8 KiB or `<script>` payload is never valid).
    let val_bytes = cookie_value.as_bytes();
    let has_injection_payload = val_bytes.len() > 8192
        || contains_ascii_ignore_case(val_bytes, b"<script")
        || contains_ascii_ignore_case(val_bytes, b"</script")
        || contains_ascii_ignore_case(val_bytes, b"javascript:")
        || contains_ascii_ignore_case(val_bytes, b"vbscript:")
        || contains_ascii_ignore_case(val_bytes, b"onerror=")
        || contains_ascii_ignore_case(val_bytes, b"onload=")
        || contains_ascii_ignore_case(val_bytes, b"document.cookie");
    if has_injection_payload {
        return Some(CookieThreatKind::Malicious);
    }

    let d = to_ascii_lowercase_cow(
        domain
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.'),
    );
    let n = to_ascii_lowercase_cow(cookie_name.trim());

    static MALICIOUS_DOMAINS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let mal_set = MALICIOUS_DOMAINS.get_or_init(|| {
        [
            "coinhive.com",
            "coin-hive.com",
            "cryptoloot.pro",
            "jsecoin.com",
            "minero.cc",
            "webminepool.com",
            "propellerads.com",
            "popads.net",
            "popcash.net",
            "exoclick.com",
            "juicyads.com",
            "trafficjunky.net",
            "clickadu.com",
            "hilltopads.net",
            "adsterra.com",
            "acscdn.com",
            "pushame.com",
            "monetag.com",
            "onclickalgo.com",
            "onclkds.com",
            "pushwelcome.com",
            "notifpush.com",
        ]
        .into_iter()
        .collect()
    });
    if domain_in_set(&d, mal_set) {
        return Some(CookieThreatKind::Malicious);
    }

    // 2. Dedicated advertising network domains (never host user login accounts; checked BEFORE
    //    cookie-name protection so ad-network cookies named `*sess*`, `*token*`, or `__Secure-*`
    //    are still scrubbed).
    static AD_DOMAINS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let ad_dom_set = AD_DOMAINS.get_or_init(|| {
        [
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "adservice.google.com",
            "adservice.google.fr",
            "ads.google.com",
            "adnxs.com",
            "criteo.com",
            "criteo.net",
            "taboola.com",
            "outbrain.com",
            "pubmatic.com",
            "rubiconproject.com",
            "openx.net",
            "casalemedia.com",
            "advertising.com",
            "adsrvr.org",
            "amazon-adsystem.com",
            "sharethrough.com",
            "smartadserver.com",
            "bidswitch.net",
            "moatads.com",
            "doubleverify.com",
            "adsafeprotected.com",
            "indexww.com",
            "lijit.com",
            "yieldmo.com",
            "teads.tv",
            "33across.com",
            "mathtag.com",
            "turn.com",
            "adform.net",
            "adroll.com",
            "rtbhouse.com",
            "zemanta.com",
            "revcontent.com",
            "mgid.com",
            "ads-twitter.com",
            "ads.linkedin.com",
            "px.ads.linkedin.com",
            "bat.bing.com",
            "media.net",
            "sovrn.com",
            "gumgum.com",
            "triplelift.com",
            "spotxchange.com",
            "springserve.com",
            "lkqd.net",
            "adcolony.com",
            "applovin.com",
            "unityads.unity3d.com",
            "vungle.com",
            "ironsrc.com",
            "flurry.com",
        ]
        .into_iter()
        .collect()
    });
    if domain_in_set(&d, ad_dom_set) {
        return Some(CookieThreatKind::Advertising);
    }

    // 3. Dedicated analytics, behavioral tracking & data-broker domains (checked BEFORE
    //    cookie-name protection so tracker domains cannot evade scrubbing with `*sess*`/`*token*`).
    static TRACKER_DOMAINS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let trk_dom_set = TRACKER_DOMAINS.get_or_init(|| {
        [
            "google-analytics.com",
            "googletagmanager.com",
            "analytics.google.com",
            "facebook.net",
            "connect.facebook.net",
            "scorecardresearch.com",
            "quantserve.com",
            "hotjar.com",
            "mouseflow.com",
            "fullstory.com",
            "mixpanel.com",
            "segment.io",
            "segment.com",
            "amplitude.com",
            "clarity.ms",
            "demdex.net",
            "krxd.net",
            "bluekai.com",
            "rlcdn.com",
            "tapad.com",
            "exelator.com",
            "eyeota.net",
            "agkn.com",
            "crwdcntrl.net",
            "lotame.com",
            "omtrdc.net",
            "2o7.net",
            "everesttech.net",
            "newrelic.com",
            "nr-data.net",
            "bugsnag.com",
            "sentry-cdn.com",
            "branch.io",
            "adjust.com",
            "appsflyer.com",
            "kochava.com",
            "singular.net",
            "chartbeat.net",
            "parsely.com",
            "kissmetrics.com",
            "crazyegg.com",
            "luckyorange.com",
            "inspectlet.com",
            "heap.io",
            "heapanalytics.com",
            "pendo.io",
        ]
        .into_iter()
        .collect()
    });
    if domain_in_set(&d, trk_dom_set) {
        return Some(CookieThreatKind::Tracker);
    }

    // 4. Hard protection for all first-party auth tokens, sessions, consent, security & functional cookies.
    if is_protected_session_or_functional_cookie_norm(&d, &n) {
        return None;
    }

    // 5. Unambiguous first-party-injected advertising cookies (Meta Pixel, Google Ads, Criteo, Prebid, etc.).
    static AD_COOKIE_NAMES: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let ad_names = AD_COOKIE_NAMES.get_or_init(|| {
        [
            "_gcl_au",
            "_gcl_aw",
            "_gcl_dc",
            "_gcl_gb",
            "_gcl_gf",
            "_gcl_ha",
            "_fbp",
            "_fbc",
            "_uetvid",
            "_uetsid",
            "_ttp",
            "_tt_enable_cookie",
            "_pin_unauth",
            "_scid",
            "_sctr",
            "_rdt_uuid",
            "li_fat_id",
            "li_sugr",
            "_li_dcdm_c",
            "cto_bundle",
            "cto_bidid",
            "cto_tld_test",
            "_sharedid",
            "sharedid",
            "_pubcid",
            "anj",
            "uuid2",
            "tuuid",
            "tuuid_lu",
            "everest_g_v2",
            "ad-id",
            "ad-privacy",
            "ads_prefs",
            "taboola_select",
            "trc_cookie_storage",
            "outbrain_cid_fetch",
        ]
        .into_iter()
        .collect()
    });
    if ad_names.contains(n.as_ref())
        || n.starts_with("_gcl_")
        || n.starts_with("_gac_")
        || n.starts_with("pbjs_")
        || n.starts_with("_pbjs_")
        || n.starts_with("panoramaid")
        || n.starts_with("cto_")
    {
        return Some(CookieThreatKind::Advertising);
    }

    // 6. Unambiguous analytics / session-replay / behavioral tracker cookies.
    static TRACKER_COOKIE_NAMES: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let trk_names = TRACKER_COOKIE_NAMES.get_or_init(|| {
        [
            "_ga",
            "_gid",
            "_gat",
            "__utma",
            "__utmb",
            "__utmc",
            "__utmt",
            "__utmz",
            "__utmv",
            "_clck",
            "_clsk",
            "_hjid",
            "_hjfirstseen",
            "_hjabsolutesessioninprogress",
            "_hjincludedinpageviewsample",
            "_hjtldtest",
            "ajs_anonymous_id",
            "ajs_group_id",
            "hubspotutk",
            "__hstc",
            "__hssc",
            "__hssrc",
            "_mkto_trk",
            "optimizelyenduserid",
            "demdex",
            "dpm",
            "s_vi",
            "s_fid",
            "s_cc",
            "s_sq",
            "_ym_uid",
            "_ym_d",
            "_ym_isad",
            "_ym_visorc",
            "_cc_id",
            "_cc_aud",
            "_cc_cc",
            "_cc_dc",
            "lotame_domain_check",
            "personalization_id",
        ]
        .into_iter()
        .collect()
    });
    if trk_names.contains(n.as_ref())
        || n.starts_with("_ga_")
        || n.starts_with("_gat_")
        || n.starts_with("_hjsession")
        || n.starts_with("_vwo_uuid")
        || n.starts_with("_vis_opt_")
        || (n.starts_with("mp_") && n.ends_with("_mixpanel"))
        || n.starts_with("amplitude_id_")
        || n.starts_with("_sp_id.")
        || n.starts_with("_sp_ses.")
        || n.starts_with("amcv_")
        || n.starts_with("amcvs_")
    {
        return Some(CookieThreatKind::Tracker);
    }

    None
}

