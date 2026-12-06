//! Multi-Threaded Rust Network-Layer Ad, Tracker & Script Blocker
//! (uBlock Origin / EasyList / EasyPrivacy compatible), Cosmetic & Procedural Filter Engine,
//! Surrogate Scriptlet Catalogue, Extended ClearURLs + Anti-Bounce Debouncer,
//! uBlock Dynamic Filtering Matrix, Per-Site Shields Policies, and Bounded Live Logger.

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard cap on buffered real-time shield log events to bound memory footprint.
pub const MAX_SHIELD_LOG_EVENTS: usize = 2_000;

/// Resource context type evaluated by the network-layer blocker before Chromium parses DOM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NetworkResourceType {
    MainFrameDocument,
    Script,
    Stylesheet,
    Image,
    XmlHttpRequestFetch,
    SubFrame,
    WebSocket,
    PingBeacon,
}

impl NetworkResourceType {
    #[inline]
    const fn bit(self) -> u8 {
        match self {
            Self::MainFrameDocument => 1 << 0,
            Self::Script => 1 << 1,
            Self::Stylesheet => 1 << 2,
            Self::Image => 1 << 3,
            Self::XmlHttpRequestFetch => 1 << 4,
            Self::SubFrame => 1 << 5,
            Self::WebSocket => 1 << 6,
            Self::PingBeacon => 1 << 7,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilterDecision {
    Allow,
    AllowByExceptionRule(String),
    BlockedByDomainRule(String),
    BlockedByPatternRule(String),
    BlockedBeaconOrPing,
}

/// Built-in and user-defined filter list categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FilterListKind {
    EasyList,
    EasyPrivacy,
    UBlockCore,
    UBlockPrivacy,
    UBlockBadware,
    UBlockUnbreak,
    UBlockAnnoyances,
    EasyListCookie,
    FanboyAnnoyances,
    ListeFr,
    Custom,
}

/// Metadata and HTTP caching validators for an installed filter list subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterListSubscription {
    pub id: String,
    pub name: String,
    pub kind: FilterListKind,
    pub source_url: String,
    pub enabled: bool,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub rule_count: usize,
    pub last_updated_unix: u64,
}

/// Summary counters returned by [`UBlockNetworkEngine::load_filter_list_text`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterListLoadStats {
    pub network_rules_added: usize,
    pub exception_rules_added: usize,
    pub badfilter_rules_added: usize,
    pub csp_rules_added: usize,
    pub removeparam_rules_added: usize,
    pub redirect_rules_added: usize,
    pub cosmetic_rules_added: usize,
    pub procedural_rules_added: usize,
    pub scriptlet_rules_added: usize,
    pub total_added: usize,
}

/// Procedural cosmetic filter operator parsed from `#?#` or extended `##` selectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProceduralOperator {
    HasText(String),
    Upward(String),
    Style(String),
    Remove,
}

/// Parsed procedural cosmetic rule targeted at DOM nodes on matching hosts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProceduralCosmeticRule {
    pub base_selector: String,
    pub operators: Vec<ProceduralOperator>,
    pub raw_selector: String,
}

/// Scriptlet injection instruction (`domain##+js(name, arg1, arg2)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptletInjection {
    pub name: String,
    pub args: Vec<String>,
    pub resolved_source: Option<String>,
}

/// Aggregated cosmetic hiding selectors, procedural filters, and scriptlets for a host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosmeticResources {
    pub css_selectors: Vec<String>,
    pub procedural_rules: Vec<ProceduralCosmeticRule>,
    pub scriptlets: Vec<ScriptletInjection>,
}

/// Embedded `$redirect=` surrogate resource returned instead of a blocked tracker asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurrogateResource {
    pub name: String,
    pub mime_type: String,
    pub body: String,
    pub is_base64: bool,
}

/// Three-state dynamic filtering action compatible with uBlock Origin Medium Mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DynamicRuleAction {
    Block,
    Noop,
    Allow,
}

/// Resource granularity column in the uBlock dynamic filtering matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DynamicResourceKind {
    All,
    InlineScript,
    FirstPartyScript,
    ThirdParty,
    ThirdPartyScript,
    ThirdPartyFrame,
}

/// uBlock Origin-compatible dynamic filtering matrix (`(source_site, dest_domain, kind) -> action`).
/// Internally indexed as nested `source -> dest -> kind` maps for zero-allocation `&str` lookups.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicRuleMatrix {
    rules: HashMap<String, HashMap<String, HashMap<DynamicResourceKind, DynamicRuleAction>>>,
}

impl DynamicRuleMatrix {
    pub fn new() -> Self {
        Self::default()
    }

    /// Enables uBlock Medium Mode defaults: globally blocks 3rd-party scripts and 3rd-party frames
    /// while allowing per-site `Noop` / `Allow` overrides.
    pub fn enable_medium_mode(&mut self) {
        self.set_rule("*", "*", DynamicResourceKind::ThirdPartyScript, DynamicRuleAction::Block);
        self.set_rule("*", "*", DynamicResourceKind::ThirdPartyFrame, DynamicRuleAction::Block);
    }

    pub fn set_rule(
        &mut self,
        source_site: &str,
        dest_domain: &str,
        kind: DynamicResourceKind,
        action: DynamicRuleAction,
    ) {
        let src = normalize_matrix_scope(source_site);
        let dst = normalize_matrix_scope(dest_domain);
        self.rules
            .entry(src)
            .or_default()
            .entry(dst)
            .or_default()
            .insert(kind, action);
    }

    pub fn remove_rule(
        &mut self,
        source_site: &str,
        dest_domain: &str,
        kind: DynamicResourceKind,
    ) -> bool {
        let src = normalize_matrix_scope_cow(source_site);
        let dst = normalize_matrix_scope_cow(dest_domain);
        let mut removed = false;
        let mut remove_src = false;
        if let Some(dst_map) = self.rules.get_mut(src.as_ref()) {
            let mut remove_dst = false;
            if let Some(kind_map) = dst_map.get_mut(dst.as_ref()) {
                removed = kind_map.remove(&kind).is_some();
                remove_dst = kind_map.is_empty();
            }
            if remove_dst {
                dst_map.remove(dst.as_ref());
            }
            remove_src = dst_map.is_empty();
        }
        if remove_src {
            self.rules.remove(src.as_ref());
        }
        removed
    }

    pub fn clear(&mut self) {
        self.rules.clear();
    }

    pub fn len(&self) -> usize {
        self.rules
            .values()
            .flat_map(|dst_map| dst_map.values())
            .map(HashMap::len)
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rules(&self) -> Vec<(String, String, DynamicResourceKind, DynamicRuleAction)> {
        let mut out = Vec::with_capacity(self.len());
        for (src, dst_map) in &self.rules {
            for (dst, kind_map) in dst_map {
                for (&kind, &action) in kind_map {
                    out.push((src.clone(), dst.clone(), kind, action));
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        out
    }

    /// Evaluates dynamic filtering precedence for a request:
    /// most specific `(source_hierarchy, dest_hierarchy, specific_kind)` wins over coarser/global rules.
    pub fn evaluate(
        &self,
        source_site: &str,
        dest_domain: &str,
        is_third_party: bool,
        resource_type: NetworkResourceType,
    ) -> Option<DynamicRuleAction> {
        if self.rules.is_empty() {
            return None;
        }
        let src_norm = normalize_host_cow(source_site);
        let dst_norm = normalize_host_cow(dest_domain);
        let src_hierarchy = DomainHierarchy::from_host(&src_norm);
        let dst_hierarchy = DomainHierarchy::from_host(&dst_norm);
        self.evaluate_hierarchies(
            src_hierarchy.as_slice(),
            dst_hierarchy.as_slice(),
            is_third_party,
            resource_type,
        )
    }

    fn evaluate_hierarchies(
        &self,
        src_hierarchy: &[&str],
        dst_hierarchy: &[&str],
        is_third_party: bool,
        resource_type: NetworkResourceType,
    ) -> Option<DynamicRuleAction> {
        if self.rules.is_empty() {
            return None;
        }
        let mut kinds = [DynamicResourceKind::All; 3];
        let mut kinds_len = 0usize;
        if is_third_party {
            match resource_type {
                NetworkResourceType::Script => {
                    kinds[kinds_len] = DynamicResourceKind::ThirdPartyScript;
                    kinds_len += 1;
                    kinds[kinds_len] = DynamicResourceKind::ThirdParty;
                    kinds_len += 1;
                }
                NetworkResourceType::SubFrame => {
                    kinds[kinds_len] = DynamicResourceKind::ThirdPartyFrame;
                    kinds_len += 1;
                    kinds[kinds_len] = DynamicResourceKind::ThirdParty;
                    kinds_len += 1;
                }
                _ => {
                    kinds[kinds_len] = DynamicResourceKind::ThirdParty;
                    kinds_len += 1;
                }
            }
        } else if resource_type == NetworkResourceType::Script {
            kinds[kinds_len] = DynamicResourceKind::FirstPartyScript;
            kinds_len += 1;
        }
        kinds[kinds_len] = DynamicResourceKind::All;
        kinds_len += 1;
        let kinds_slice = &kinds[..kinds_len];

        // Local site rules beat global (`*`) rules; more specific destination domains beat wildcard `*`.
        for src in src_hierarchy.iter().copied().chain(std::iter::once("*")) {
            let Some(dst_map) = self.rules.get(src) else {
                continue;
            };
            for dst in dst_hierarchy.iter().copied().chain(std::iter::once("*")) {
                let Some(kind_map) = dst_map.get(dst) else {
                    continue;
                };
                for kind in kinds_slice {
                    if let Some(&action) = kind_map.get(kind) {
                        return Some(action);
                    }
                }
            }
        }
        None
    }
}

fn normalize_matrix_scope_cow(scope: &str) -> Cow<'_, str> {
    let trimmed = scope.trim();
    if trimmed == "*" || trimmed.is_empty() {
        Cow::Borrowed("*")
    } else {
        let norm = normalize_host_cow(trimmed);
        if norm.is_empty() {
            Cow::Borrowed("")
        } else {
            norm
        }
    }
}

fn normalize_matrix_scope(scope: &str) -> String {
    normalize_matrix_scope_cow(scope).into_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdblockLevel {
    Off,
    Standard,
    Aggressive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FingerprintProtectionLevel {
    Off,
    Standard,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CookieBlockingLevel {
    AllowAll,
    BlockThirdParty,
    BlockAll,
}

/// Per-site Singularity Shields configuration overriding global defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteShieldsPolicy {
    pub enabled: bool,
    pub adblock_level: AdblockLevel,
    pub fingerprint_level: FingerprintProtectionLevel,
    pub cookie_level: CookieBlockingLevel,
    pub block_all_scripts: bool,
    pub allowed_script_domains: Vec<String>,
    pub forgetful_browsing: bool,
    pub block_cookie_notices: bool,
}

impl Default for SiteShieldsPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            adblock_level: AdblockLevel::Standard,
            fingerprint_level: FingerprintProtectionLevel::Standard,
            cookie_level: CookieBlockingLevel::BlockThirdParty,
            block_all_scripts: false,
            allowed_script_domains: Vec::new(),
            forgetful_browsing: false,
            block_cookie_notices: true,
        }
    }
}

/// Structured network-blocking event captured in the bounded real-time logger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldLogEvent {
    pub timestamp_unix_ms: u64,
    pub first_party_host: String,
    pub request_host: String,
    pub request_url: String,
    pub resource_type: NetworkResourceType,
    pub decision: FilterDecision,
    pub redirect_resource: Option<String>,
    pub dynamic_rule_matched: bool,
}

/// Detailed network evaluation outcome including `$redirect=`, `$csp=`, and dynamic rule metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterEvaluationResult {
    pub decision: FilterDecision,
    pub redirect_resource: Option<SurrogateResource>,
    pub csp_directives: Vec<String>,
    pub dynamic_action: Option<DynamicRuleAction>,
    pub rewritten_url: Option<String>,
}

/// Global ClearURLs tracking query parameters stripped across all domains (90+ parameters).
pub const GLOBAL_TRACKING_QUERY_PARAMS: &[&str] = &[
    // Meta / Facebook / Instagram
    "fbclid", "fb_action_ids", "fb_action_types", "fb_ref", "fb_source", "igshid", "igsh",
    // Google / DoubleClick / Ads / GA4
    "gclid", "dclid", "gbraid", "wbraid", "gclsrc", "srsltid", "_ga", "_gl", "_gac",
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id",
    "utm_source_platform", "utm_creative_format", "utm_marketing_tactic", "utm_reader",
    "utm_name", "utm_place", "utm_pubreferrer", "utm_swu", "utm_viz_id", "utm_cid",
    // Microsoft / Bing / LinkedIn
    "msclkid", "li_fat_id", "trk", "trkinfo",
    // X / Twitter / TikTok / Snapchat / Pinterest / Reddit
    "twclid", "ttclid", "sclid", "sccid", "epik", "rdt_cid",
    // Yandex / Baidu / Mail.ru
    "yclid", "ymclid", "_openstat", "frommarket", "ysclid", "bd_vid",
    // Email marketing & CRM (Mailchimp, HubSpot, Marketo, Klaviyo, Braze, Vero, Olytics, Drip, Sailthru, Iterable)
    "mc_eid", "mc_cid", "_hsenc", "_hsmi", "hsctatracking", "__hssc", "__hstc", "__hsfp",
    "mkt_tok", "_kx", "vero_id", "vero_conv", "oly_enc_id", "oly_anon_id",
    "__s", "ml_subscriber", "ml_subscriber_hash", "ck_subscriber_id",
    "oft_id", "oft_k", "oft_lk", "oft_d", "oft_c", "oft_ck", "oft_ids", "oft_sk",
    // Ad networks & Attribution (Adobe, WickedReports, Rakuten, Outbrain, Taboola, Criteo, Matomo, Parsely)
    "rb_clickid", "s_kwcid", "s_cid", "wickedid", "wickedsource", "ef_id", "icid", "irclickid",
    "mtm_source", "mtm_medium", "mtm_campaign", "mtm_keyword", "mtm_cid", "mtm_content",
    "pk_source", "pk_medium", "pk_campaign", "pk_kwd", "pk_content", "pk_cid",
    "oborigurl", "tblci", "dicbo", "at_medium", "at_campaign", "at_custom1", "at_custom2",
    "ns_mchannel", "ns_source", "ns_campaign", "ns_linkname", "ns_fee",
    "guce_referrer", "guce_referrer_sig", "guccounter", "cmpid", "ncid", "ocid", "cvid",
    "ref_src", "ref_url", "hsa_acc", "hsa_cam", "hsa_grp", "hsa_ad", "hsa_src", "hsa_net",
    "hsa_ver", "hsa_la", "hsa_ol", "hsa_kw", "hsa_mt", "hsa_tgt",
];

/// Domain-scoped ClearURLs tracking query parameters (60+ additional platform-specific parameters).
pub const DOMAIN_SCOPED_TRACKING_PARAMS: &[(&str, &[&str])] = &[
    ("youtube.com", &["si", "feature", "pp", "kw", "embeds_referring_euri"]),
    ("youtu.be", &["si", "feature", "pp"]),
    ("spotify.com", &["si", "context", "sp_cid", "nd", "dlsi"]),
    (
        "amazon.com",
        &[
            "tag", "ref_", "pf_rd_r", "pf_rd_p", "pf_rd_m", "pf_rd_s", "pf_rd_t", "pf_rd_i",
            "pd_rd_r", "pd_rd_w", "pd_rd_wg", "qid", "sr", "dib", "dib_tag", "sprefix", "crid",
            "psc", "smid", "linkcode", "camp", "creative", "creativeasin", "ascsubtag",
        ],
    ),
    (
        "amazon.fr",
        &[
            "tag", "ref_", "pf_rd_r", "pf_rd_p", "pd_rd_r", "pd_rd_w", "pd_rd_wg", "qid", "sr",
            "dib", "dib_tag", "sprefix", "crid",
        ],
    ),
    (
        "aliexpress.com",
        &[
            "spm", "algo_pvid", "algo_exp_id", "btsid", "ws_ab_test", "aff_fcid", "aff_fsk",
            "aff_platform", "aff_trace_key", "terminal_id", "pdp_npi",
        ],
    ),
    (
        "ebay.com",
        &[
            "_trkparms", "_trksid", "_from", "mkcid", "mkrid", "campid", "toolid", "customid",
            "mkevt", "amdata",
        ],
    ),
    ("twitter.com", &["s", "t", "cxt", "cn", "refsrc"]),
    ("x.com", &["s", "t", "cxt", "cn", "refsrc"]),
    ("reddit.com", &["share_id", "rdt", "correlation_id", "ref_campaign", "ref_source"]),
    ("instagram.com", &["img_index", "utm_medium"]),
    ("facebook.com", &["__cft__[0]", "__tn__", "mibextid", "refsrc", "hc_ref", "fref", "eav"]),
    ("linkedin.com", &["lipi", "licu", "midtoken", "midsig", "otptoken", "rcm", "trackingid"]),
    ("tiktok.com", &["_t", "_r", "is_from_webapp", "sender_device", "sender_web_id"]),
    ("substack.com", &["triedredirect", "publication_id", "post_id", "isFreemail"]),
    ("medium.com", &["source", "sk"]),
    ("github.com", &["ref_cta", "ref_loc", "ref_page"]),
    ("nytimes.com", &["smid", "smtyp", "unlocked_article_code"]),
    ("booking.com", &["aid", "label", "sid", "ucfs"]),
    ("netflix.com", &["trackid", "tctx", "jbv"]),
    ("steampowered.com", &["snr", "curator_clanid"]),
    ("bing.com", &["cvid", "form", "pq", "sc", "sp", "qs", "sk"]),
    ("google.com", &["ei", "ved", "uact", "oq", "gs_lcp", "sclient", "bih", "biw", "sca_esv"]),
];

/// Comprehensive table of multi-label ICANN & Private Public Suffix List (PSL) entries
/// used for accurate eTLD+1 / `same_site` computation.
const MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    // United Kingdom
    "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk", "me.uk", "ltd.uk", "plc.uk", "nhs.uk",
    "police.uk", "sch.uk", "blogspot.co.uk",
    // Australia
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    // Japan
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "gr.jp", "lg.jp",
    // Brazil
    "com.br", "net.br", "org.br", "gov.br", "edu.br", "mil.br", "art.br", "blog.br", "dev.br",
    // New Zealand
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "gen.nz", "geek.nz", "school.nz",
    // South Africa
    "co.za", "org.za", "net.za", "gov.za", "ac.za", "web.za", "nom.za",
    // China, Taiwan, Hong Kong, Singapore
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.tw", "org.tw", "net.tw", "edu.tw", "gov.tw", "idv.tw",
    "com.hk", "org.hk", "net.hk", "edu.hk", "gov.hk", "idv.hk",
    "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg", "per.sg",
    // Latin America
    "com.mx", "org.mx", "gob.mx", "edu.mx", "net.mx",
    "com.ar", "net.ar", "org.ar", "gob.ar", "edu.ar",
    "com.co", "org.co", "edu.co", "gov.co", "net.co",
    "com.pe", "org.pe", "gob.pe", "edu.pe",
    "com.ve", "com.ec", "com.uy", "com.py", "com.bo",
    // India & South Korea
    "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "ac.in", "edu.in", "res.in",
    "gov.in", "nic.in",
    "co.kr", "or.kr", "ne.kr", "go.kr", "re.kr", "pe.kr", "ac.kr",
    // Europe, Middle East, Africa, Southeast Asia
    "com.tr", "gen.tr", "org.tr", "gov.tr", "edu.tr", "net.tr",
    "com.ua", "org.ua", "net.ua", "gov.ua", "edu.ua",
    "com.pl", "net.pl", "org.pl", "edu.pl", "gov.pl",
    "co.il", "org.il", "net.il", "ac.il", "gov.il",
    "co.id", "or.id", "ac.id", "go.id", "web.id",
    "com.my", "net.my", "org.my", "gov.my", "edu.my",
    "com.ph", "org.ph", "net.ph", "gov.ph", "edu.ph",
    "co.th", "in.th", "ac.th", "go.th", "or.th",
    "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn",
    "com.sa", "com.eg", "com.ng", "co.ke", "co.tz", "com.pk", "com.bd",
    "com.ru", "org.ru", "net.ru", "pp.ru", "spb.ru", "msk.ru",
    "com.es", "nom.es", "org.es", "gob.es", "edu.es",
    "asso.fr", "tm.fr", "gouv.fr",
    "co.at", "or.at", "gv.at", "ac.at",
    "eu.org",
    // Private Hosting, Cloud, PaaS & Static Site Platforms (PSL Private Section)
    "github.io", "gitlab.io", "pages.dev", "vercel.app", "netlify.app", "netlify.com",
    "amazonaws.com", "s3.amazonaws.com", "compute.amazonaws.com",
    "cloudfront.net", "herokuapp.com", "herokudns.com",
    "appspot.com", "googleusercontent.com", "storage.googleapis.com",
    "azurewebsites.net", "azurestaticapps.net", "blob.core.windows.net",
    "firebaseapp.com", "web.app", "workers.dev", "r2.dev",
    "fly.dev", "onrender.com", "railway.app", "surge.sh", "glitch.me",
    "blogspot.com", "wordpress.com", "tumblr.com",
    "akamaized.net", "fastly.net", "b-cdn.net",
    "readthedocs.io", "gitbook.io", "itch.io", "neocities.org",
    "duckdns.org", "ddns.net", "ngrok.io", "myshopify.com",
];

#[derive(Debug, Clone, Default)]
struct RuleOptions {
    third_party_only: bool,
    first_party_only: bool,
    important: bool,
    badfilter: bool,
    has_unsupported_option: bool,
    resource_type_mask: u8,
    excluded_resource_type_mask: u8,
    include_domains: Vec<String>,
    exclude_domains: Vec<String>,
    csp: Option<String>,
    removeparam: Option<RemoveParamMatcher>,
    redirect: Option<String>,
    canonical_key: String,
}

impl RuleOptions {
    fn parse(raw: &str, canonical_key: String) -> Self {
        let mut opts = Self {
            canonical_key,
            ..Self::default()
        };
        for tok in split_options_preserving_values(raw) {
            let trimmed = tok.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(dom_list) = strip_ascii_prefix_ci(trimmed, "domain=") {
                let mut parsed_any = false;
                for dom in dom_list.split('|') {
                    let d = to_ascii_lowercase_cow(dom.trim());
                    if let Some(exc) = d.strip_prefix('~') {
                        let clean = exc.trim_end_matches('.');
                        if !clean.is_empty() {
                            opts.exclude_domains.push(clean.to_string());
                            parsed_any = true;
                        }
                    } else {
                        let clean = d.trim_end_matches('.');
                        if !clean.is_empty() {
                            opts.include_domains.push(clean.to_string());
                            parsed_any = true;
                        }
                    }
                }
                if !parsed_any {
                    opts.has_unsupported_option = true;
                }
                continue;
            }
            if let Some(csp_val) = strip_ascii_prefix_ci(trimmed, "csp=") {
                let v = csp_val.trim();
                if !v.is_empty() {
                    opts.csp = Some(v.to_string());
                } else {
                    opts.has_unsupported_option = true;
                }
                continue;
            }
            if let Some(rp_val) = strip_ascii_prefix_ci(trimmed, "removeparam=") {
                if let Some(matcher) = parse_removeparam_matcher(rp_val.trim()) {
                    opts.removeparam = Some(matcher);
                } else {
                    opts.has_unsupported_option = true;
                }
                continue;
            }
            if let Some(redir) = strip_ascii_prefix_ci(trimmed, "redirect=")
                .or_else(|| strip_ascii_prefix_ci(trimmed, "redirect-rule="))
            {
                let v = redir.trim();
                if !v.is_empty() {
                    opts.redirect = Some(v.to_string());
                } else {
                    opts.has_unsupported_option = true;
                }
                continue;
            }

            let lower = to_ascii_lowercase_cow(trimmed);
            match lower.as_ref() {
                "third-party" | "3p" => opts.third_party_only = true,
                "~third-party" | "first-party" | "1p" => opts.first_party_only = true,
                "important" => opts.important = true,
                "badfilter" => opts.badfilter = true,
                "csp" => opts.csp = Some("*".to_string()),
                "removeparam" => opts.removeparam = Some(RemoveParamMatcher::All),
                "script" => opts.resource_type_mask |= NetworkResourceType::Script.bit(),
                "~script" => opts.excluded_resource_type_mask |= NetworkResourceType::Script.bit(),
                "stylesheet" | "css" => {
                    opts.resource_type_mask |= NetworkResourceType::Stylesheet.bit()
                }
                "~stylesheet" | "~css" => {
                    opts.excluded_resource_type_mask |= NetworkResourceType::Stylesheet.bit()
                }
                "image" => opts.resource_type_mask |= NetworkResourceType::Image.bit(),
                "~image" => opts.excluded_resource_type_mask |= NetworkResourceType::Image.bit(),
                "xmlhttprequest" | "xhr" => {
                    opts.resource_type_mask |= NetworkResourceType::XmlHttpRequestFetch.bit()
                }
                "~xmlhttprequest" | "~xhr" => {
                    opts.excluded_resource_type_mask |=
                        NetworkResourceType::XmlHttpRequestFetch.bit()
                }
                "subdocument" | "frame" => {
                    opts.resource_type_mask |= NetworkResourceType::SubFrame.bit()
                }
                "~subdocument" | "~frame" => {
                    opts.excluded_resource_type_mask |= NetworkResourceType::SubFrame.bit()
                }
                "websocket" => opts.resource_type_mask |= NetworkResourceType::WebSocket.bit(),
                "~websocket" => {
                    opts.excluded_resource_type_mask |= NetworkResourceType::WebSocket.bit()
                }
                "ping" | "beacon" => {
                    opts.resource_type_mask |= NetworkResourceType::PingBeacon.bit()
                }
                "~ping" | "~beacon" => {
                    opts.excluded_resource_type_mask |= NetworkResourceType::PingBeacon.bit()
                }
                "document" | "doc" => {
                    opts.resource_type_mask |= NetworkResourceType::MainFrameDocument.bit()
                }
                "~document" | "~doc" => {
                    opts.excluded_resource_type_mask |= NetworkResourceType::MainFrameDocument.bit()
                }
                _ => {
                    opts.has_unsupported_option = true;
                }
            }
        }
        opts
    }

    #[inline]
    fn matches(
        &self,
        is_third_party: bool,
        resource_type: NetworkResourceType,
        fp_hierarchy: &[&str],
    ) -> bool {
        if self.third_party_only && !is_third_party {
            return false;
        }
        if self.first_party_only && is_third_party {
            return false;
        }
        let rt_bit = resource_type.bit();
        if self.resource_type_mask != 0 && (self.resource_type_mask & rt_bit) == 0 {
            return false;
        }
        if (self.excluded_resource_type_mask & rt_bit) != 0 {
            return false;
        }
        if !self.include_domains.is_empty() || !self.exclude_domains.is_empty() {
            if fp_hierarchy.is_empty() {
                return self.include_domains.is_empty();
            }
            if self
                .exclude_domains
                .iter()
                .any(|exc| fp_hierarchy.contains(&exc.as_str()))
            {
                return false;
            }
            if !self.include_domains.is_empty()
                && !self
                    .include_domains
                    .iter()
                    .any(|inc| fp_hierarchy.contains(&inc.as_str()))
            {
                return false;
            }
        }
        true
    }
}

fn strip_ascii_prefix_ci<'a>(s: &'a str, prefix_lower: &str) -> Option<&'a str> {
    if s.len() >= prefix_lower.len()
        && s.is_char_boundary(prefix_lower.len())
        && s[..prefix_lower.len()].eq_ignore_ascii_case(prefix_lower)
    {
        Some(&s[prefix_lower.len()..])
    } else {
        None
    }
}

/// Splits `$opt1,opt2,csp=script-src 'self',domain=a.com|b.com` on commas,
/// while preserving commas inside regex option values like `$removeparam=/.../`.
fn split_options_preserving_values(raw: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = raw.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'=' {
            let regex_start = if bytes.get(i + 1) == Some(&b'/') {
                Some(i + 1)
            } else if bytes.get(i + 1) == Some(&b'~') && bytes.get(i + 2) == Some(&b'/') {
                Some(i + 2)
            } else {
                None
            };
            if let Some(open_slash) = regex_start {
                if let Some(close_slash) = skip_regex_literal(bytes, open_slash) {
                    i = close_slash + 1;
                    continue;
                } else {
                    break;
                }
            }
        } else if b == b',' {
            parts.push(&raw[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    if start <= raw.len() {
        parts.push(&raw[start..]);
    }
    parts
}

#[derive(Debug, Clone)]
struct DomainPathRule {
    path_prefix: String,
    require_separator_end: bool,
    options: RuleOptions,
}

impl DomainPathRule {
    fn matches_path(&self, req_path_lower: &str) -> bool {
        if !req_path_lower.starts_with(&self.path_prefix) {
            return false;
        }
        if !self.require_separator_end {
            return true;
        }
        match req_path_lower.as_bytes().get(self.path_prefix.len()) {
            None => true,
            Some(&b) => is_abp_separator(b),
        }
    }
}

#[derive(Debug, Clone)]
struct CspRule {
    domain_anchor: Option<String>,
    path_prefix: Option<(String, bool)>,
    url_pattern: Option<String>,
    directive: String,
    options: RuleOptions,
    is_exception: bool,
}

#[derive(Debug, Clone)]
struct RemoveParamRule {
    domain_anchor: Option<String>,
    path_prefix: Option<(String, bool)>,
    url_pattern: Option<String>,
    matcher: RemoveParamMatcher,
    options: RuleOptions,
    is_exception: bool,
}

#[derive(Debug, Clone)]
enum RemoveParamMatcher {
    All,
    Exact(String),
    Prefix(String),
    Regex(SimpleRegex),
    Negated(Box<RemoveParamMatcher>),
}

impl RemoveParamMatcher {
    fn is_wildcard(&self) -> bool {
        matches!(self, Self::All)
    }

    fn matches(&self, key: &str, pair: &str) -> bool {
        match self {
            Self::All => true,
            Self::Exact(spec) => key.eq_ignore_ascii_case(spec),
            Self::Prefix(prefix) => strip_ascii_prefix_ci(key, prefix).is_some(),
            Self::Regex(re) => re.is_match(key) || re.is_match(pair),
            Self::Negated(inner) => !inner.matches(key, pair),
        }
    }
}

fn parse_removeparam_matcher(spec: &str) -> Option<RemoveParamMatcher> {
    if spec.is_empty() {
        return None;
    }
    if spec == "*" {
        return Some(RemoveParamMatcher::All);
    }
    if let Some(rest) = spec.strip_prefix('~') {
        if rest.is_empty() || rest.starts_with('~') {
            return None;
        }
        return parse_removeparam_positive_matcher(rest)
            .map(|inner| RemoveParamMatcher::Negated(Box::new(inner)));
    }
    parse_removeparam_positive_matcher(spec)
}

fn parse_removeparam_positive_matcher(spec: &str) -> Option<RemoveParamMatcher> {
    if spec.is_empty() {
        return None;
    }
    if spec.starts_with('/') {
        let (pattern, case_insensitive) = parse_removeparam_regex_literal(spec)?;
        let re = SimpleRegex::compile(pattern, case_insensitive)?;
        return Some(RemoveParamMatcher::Regex(re));
    }
    if let Some(prefix) = spec.strip_suffix('*') {
        if prefix.is_empty() {
            return Some(RemoveParamMatcher::All);
        }
        return Some(RemoveParamMatcher::Prefix(prefix.to_string()));
    }
    Some(RemoveParamMatcher::Exact(spec.to_string()))
}

fn parse_removeparam_regex_literal(spec: &str) -> Option<(&str, bool)> {
    let bytes = spec.as_bytes();
    let close_slash = skip_regex_literal(bytes, 0)?;
    let pattern = &spec[1..close_slash];
    if pattern.is_empty() {
        return None;
    }
    let flags = &spec[close_slash + 1..];
    let mut case_insensitive = false;
    for b in flags.bytes() {
        match b {
            b'i' => case_insensitive = true,
            b'g' | b'm' | b's' | b'u' => {}
            _ => return None,
        }
    }
    Some((pattern, case_insensitive))
}

const MAX_REGEX_PATTERN_LEN: usize = 256;
const MAX_REGEX_DEPTH: usize = 32;
const MAX_NFA_STATES: usize = 512;
const MAX_REPEAT_BOUND: usize = 32;

#[derive(Debug, Clone)]
enum CharClassItem {
    Single(char),
    Range(char, char),
    Digit,
    NonDigit,
    Word,
    NonWord,
    Space,
    NonSpace,
}

impl CharClassItem {
    fn matches(&self, ch: char, case_insensitive: bool) -> bool {
        match *self {
            Self::Single(c) => chars_match(ch, c, case_insensitive),
            Self::Range(lo, hi) => {
                (lo..=hi).contains(&ch)
                    || (case_insensitive
                        && ((lo..=hi).contains(&ch.to_ascii_lowercase())
                            || (lo..=hi).contains(&ch.to_ascii_uppercase())))
            }
            Self::Digit => ch.is_ascii_digit(),
            Self::NonDigit => !ch.is_ascii_digit(),
            Self::Word => ch.is_ascii_alphanumeric() || ch == '_',
            Self::NonWord => !(ch.is_ascii_alphanumeric() || ch == '_'),
            Self::Space => ch.is_ascii_whitespace(),
            Self::NonSpace => !ch.is_ascii_whitespace(),
        }
    }
}

#[derive(Debug, Clone)]
enum RegexAtom {
    Any,
    Literal(char),
    Digit,
    NonDigit,
    Word,
    NonWord,
    Space,
    NonSpace,
    CharClass {
        negated: bool,
        items: Vec<CharClassItem>,
    },
}

impl RegexAtom {
    fn matches(&self, ch: char, case_insensitive: bool) -> bool {
        match self {
            Self::Any => ch != '\n' && ch != '\r',
            Self::Literal(c) => chars_match(ch, *c, case_insensitive),
            Self::Digit => ch.is_ascii_digit(),
            Self::NonDigit => !ch.is_ascii_digit(),
            Self::Word => ch.is_ascii_alphanumeric() || ch == '_',
            Self::NonWord => !(ch.is_ascii_alphanumeric() || ch == '_'),
            Self::Space => ch.is_ascii_whitespace(),
            Self::NonSpace => !ch.is_ascii_whitespace(),
            Self::CharClass { negated, items } => {
                let matched = items.iter().any(|item| item.matches(ch, case_insensitive));
                if *negated { !matched } else { matched }
            }
        }
    }
}

#[inline]
fn chars_match(a: char, b: char, case_insensitive: bool) -> bool {
    a == b || (case_insensitive && a.eq_ignore_ascii_case(&b))
}

#[derive(Debug)]
enum RegexAst {
    Empty,
    StartAnchor,
    EndAnchor,
    Atom(RegexAtom),
    Seq(Vec<RegexAst>),
    Alt(Vec<RegexAst>),
    ZeroOrOne(Box<RegexAst>),
    ZeroOrMore(Box<RegexAst>),
    OneOrMore(Box<RegexAst>),
    Repeat {
        inner: Box<RegexAst>,
        min: usize,
        max: Option<usize>,
    },
}

#[derive(Debug, Clone)]
enum NfaState {
    Match,
    Nop(usize),
    Atom { atom: RegexAtom, next: usize },
    Split(usize, usize),
    StartAnchor(usize),
    EndAnchor(usize),
}

/// Linear-time Thompson NFA regex matcher for `$removeparam=/.../` rules (immune to ReDoS).
#[derive(Debug, Clone)]
struct SimpleRegex {
    states: Vec<NfaState>,
    start: usize,
    case_insensitive: bool,
}

struct RegexParser<'a> {
    chars: &'a [char],
    pos: usize,
    depth: usize,
}

impl<'a> RegexParser<'a> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += 1;
        Some(ch)
    }

    fn parse_expr(&mut self) -> Option<RegexAst> {
        let mut branches = vec![self.parse_branch()?];
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_branch()?);
        }
        if branches.len() == 1 {
            branches.pop()
        } else {
            Some(RegexAst::Alt(branches))
        }
    }

    fn parse_branch(&mut self) -> Option<RegexAst> {
        let mut items = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == '|' || ch == ')' {
                break;
            }
            let atom = self.parse_atom()?;
            let quantified = self.parse_quantifier(atom)?;
            items.push(quantified);
        }
        match items.len() {
            0 => Some(RegexAst::Empty),
            1 => items.pop(),
            _ => Some(RegexAst::Seq(items)),
        }
    }

    fn parse_atom(&mut self) -> Option<RegexAst> {
        let ch = self.next_char()?;
        match ch {
            '^' => Some(RegexAst::StartAnchor),
            '$' => Some(RegexAst::EndAnchor),
            '.' => Some(RegexAst::Atom(RegexAtom::Any)),
            '(' => {
                if self.depth >= MAX_REGEX_DEPTH {
                    return None;
                }
                self.depth += 1;
                if self.peek() == Some('?') {
                    self.pos += 1;
                    // Only non-capturing groups `(?:...)` are supported
                    if self.next_char() != Some(':') {
                        return None;
                    }
                }
                let inner = self.parse_expr()?;
                if self.next_char() != Some(')') {
                    return None;
                }
                self.depth -= 1;
                Some(inner)
            }
            '[' => self.parse_char_class(),
            '\\' => self.parse_escape_atom(),
            '*' | '+' | '?' | ')' => None,
            other => Some(RegexAst::Atom(RegexAtom::Literal(other))),
        }
    }

    fn parse_escape_atom(&mut self) -> Option<RegexAst> {
        let esc = self.next_char()?;
        let atom = match esc {
            'd' => RegexAtom::Digit,
            'D' => RegexAtom::NonDigit,
            'w' => RegexAtom::Word,
            'W' => RegexAtom::NonWord,
            's' => RegexAtom::Space,
            'S' => RegexAtom::NonSpace,
            't' => RegexAtom::Literal('\t'),
            'n' => RegexAtom::Literal('\n'),
            'r' => RegexAtom::Literal('\r'),
            other => RegexAtom::Literal(other),
        };
        Some(RegexAst::Atom(atom))
    }

    fn parse_char_class_item(&mut self) -> Option<CharClassItem> {
        let ch = self.next_char()?;
        if ch == '\\' {
            let esc = self.next_char()?;
            return Some(match esc {
                'd' => CharClassItem::Digit,
                'D' => CharClassItem::NonDigit,
                'w' => CharClassItem::Word,
                'W' => CharClassItem::NonWord,
                's' => CharClassItem::Space,
                'S' => CharClassItem::NonSpace,
                't' => CharClassItem::Single('\t'),
                'n' => CharClassItem::Single('\n'),
                'r' => CharClassItem::Single('\r'),
                other => CharClassItem::Single(other),
            });
        }
        Some(CharClassItem::Single(ch))
    }

    fn parse_char_class(&mut self) -> Option<RegexAst> {
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut items = Vec::new();
        loop {
            let next = self.peek()?;
            if next == ']' && !items.is_empty() {
                self.pos += 1;
                break;
            }
            let item = self.parse_char_class_item()?;
            if let CharClassItem::Single(start) = item {
                if self.peek() == Some('-') && self.chars.get(self.pos + 1) != Some(&']') {
                    self.pos += 1;
                    let end_item = self.parse_char_class_item()?;
                    if let CharClassItem::Single(end) = end_item {
                        if start > end {
                            return None;
                        }
                        items.push(CharClassItem::Range(start, end));
                        continue;
                    } else {
                        return None;
                    }
                }
            }
            items.push(item);
        }
        Some(RegexAst::Atom(RegexAtom::CharClass { negated, items }))
    }

    fn parse_quantifier(&mut self, atom: RegexAst) -> Option<RegexAst> {
        let is_anchor = matches!(atom, RegexAst::StartAnchor | RegexAst::EndAnchor);
        let result = match self.peek() {
            Some('*') => {
                if is_anchor {
                    return None;
                }
                self.pos += 1;
                if self.peek() == Some('?') {
                    self.pos += 1;
                }
                RegexAst::ZeroOrMore(Box::new(atom))
            }
            Some('+') => {
                if is_anchor {
                    return None;
                }
                self.pos += 1;
                if self.peek() == Some('?') {
                    self.pos += 1;
                }
                RegexAst::OneOrMore(Box::new(atom))
            }
            Some('?') => {
                if is_anchor {
                    return None;
                }
                self.pos += 1;
                if self.peek() == Some('?') {
                    self.pos += 1;
                }
                RegexAst::ZeroOrOne(Box::new(atom))
            }
            Some('{') => match self.try_parse_brace_quantifier() {
                Err(()) => return None,
                Ok(None) => atom,
                Ok(Some((min, max_opt))) => {
                    if is_anchor {
                        return None;
                    }
                    if self.peek() == Some('?') {
                        self.pos += 1;
                    }
                    if min == 0 && max_opt == Some(0) {
                        RegexAst::Empty
                    } else {
                        RegexAst::Repeat {
                            inner: Box::new(atom),
                            min,
                            max: max_opt,
                        }
                    }
                }
            },
            _ => atom,
        };
        Some(result)
    }

    fn try_parse_brace_quantifier(&mut self) -> Result<Option<(usize, Option<usize>)>, ()> {
        let saved = self.pos;
        if self.next_char() != Some('{') {
            return Ok(None);
        }
        let min = match self.parse_digits() {
            Some(v) => v,
            None => {
                self.pos = saved;
                return Ok(None);
            }
        };
        match self.peek() {
            Some('}') => {
                self.pos += 1;
                if min > MAX_REPEAT_BOUND {
                    return Err(());
                }
                Ok(Some((min, Some(min))))
            }
            Some(',') => {
                self.pos += 1;
                if self.peek() == Some('}') {
                    self.pos += 1;
                    if min > MAX_REPEAT_BOUND {
                        return Err(());
                    }
                    return Ok(Some((min, None)));
                }
                let max = match self.parse_digits() {
                    Some(v) => v,
                    None => {
                        self.pos = saved;
                        return Ok(None);
                    }
                };
                if self.peek() != Some('}') {
                    self.pos = saved;
                    return Ok(None);
                }
                self.pos += 1;
                if min > max || max > MAX_REPEAT_BOUND {
                    return Err(());
                }
                Ok(Some((min, Some(max))))
            }
            _ => {
                self.pos = saved;
                Ok(None)
            }
        }
    }

    fn parse_digits(&mut self) -> Option<usize> {
        let mut val = 0usize;
        let mut count = 0usize;
        while let Some(ch) = self.peek() {
            if let Some(d) = ch.to_digit(10) {
                self.pos += 1;
                val = val.saturating_mul(10).saturating_add(d as usize);
                count += 1;
            } else {
                break;
            }
        }
        if count > 0 { Some(val) } else { None }
    }
}

impl SimpleRegex {
    fn compile(pattern: &str, case_insensitive: bool) -> Option<Self> {
        if pattern.is_empty() || pattern.len() > MAX_REGEX_PATTERN_LEN {
            return None;
        }
        let chars: Vec<char> = pattern.chars().collect();
        let mut parser = RegexParser {
            chars: &chars,
            pos: 0,
            depth: 0,
        };
        let ast = parser.parse_expr()?;
        if parser.pos != chars.len() {
            return None;
        }
        let mut states = vec![NfaState::Match];
        let start = Self::compile_ast(&mut states, &ast, 0)?;
        Some(Self {
            states,
            start,
            case_insensitive,
        })
    }

    fn push_state(states: &mut Vec<NfaState>, state: NfaState) -> Option<usize> {
        if states.len() >= MAX_NFA_STATES {
            return None;
        }
        let idx = states.len();
        states.push(state);
        Some(idx)
    }

    fn compile_ast(states: &mut Vec<NfaState>, node: &RegexAst, next: usize) -> Option<usize> {
        match node {
            RegexAst::Empty => Some(next),
            RegexAst::StartAnchor => Self::push_state(states, NfaState::StartAnchor(next)),
            RegexAst::EndAnchor => Self::push_state(states, NfaState::EndAnchor(next)),
            RegexAst::Atom(atom) => Self::push_state(
                states,
                NfaState::Atom {
                    atom: atom.clone(),
                    next,
                },
            ),
            RegexAst::Seq(items) => {
                let mut cur = next;
                for item in items.iter().rev() {
                    cur = Self::compile_ast(states, item, cur)?;
                }
                Some(cur)
            }
            RegexAst::Alt(branches) => {
                let mut iter = branches.iter().rev();
                let last = iter.next()?;
                let mut cur = Self::compile_ast(states, last, next)?;
                for branch in iter {
                    let branch_start = Self::compile_ast(states, branch, next)?;
                    cur = Self::push_state(states, NfaState::Split(branch_start, cur))?;
                }
                Some(cur)
            }
            RegexAst::ZeroOrOne(inner) => {
                let inner_start = Self::compile_ast(states, inner, next)?;
                Self::push_state(states, NfaState::Split(inner_start, next))
            }
            RegexAst::ZeroOrMore(inner) => {
                let split_idx = Self::push_state(states, NfaState::Nop(0))?;
                let inner_start = Self::compile_ast(states, inner, split_idx)?;
                states[split_idx] = NfaState::Split(inner_start, next);
                Some(split_idx)
            }
            RegexAst::OneOrMore(inner) => {
                let split_idx = Self::push_state(states, NfaState::Nop(0))?;
                let inner_start = Self::compile_ast(states, inner, split_idx)?;
                states[split_idx] = NfaState::Split(inner_start, next);
                Some(inner_start)
            }
            RegexAst::Repeat { inner, min, max } => {
                let mut cur = next;
                match max {
                    None => {
                        let split_idx = Self::push_state(states, NfaState::Nop(0))?;
                        let inner_start = Self::compile_ast(states, inner, split_idx)?;
                        states[split_idx] = NfaState::Split(inner_start, cur);
                        cur = split_idx;
                    }
                    Some(max_v) => {
                        for _ in *min..*max_v {
                            let inner_start = Self::compile_ast(states, inner, cur)?;
                            cur = Self::push_state(states, NfaState::Split(inner_start, cur))?;
                        }
                    }
                }
                for _ in 0..*min {
                    let before_len = states.len();
                    let inner_start = Self::compile_ast(states, inner, cur)?;
                    if states.len() == before_len && inner_start == cur {
                        break;
                    }
                    cur = inner_start;
                }
                Some(cur)
            }
        }
    }

    fn is_match(&self, input: &str) -> bool {
        let chars: Vec<char> = input.chars().collect();
        let mut current = Vec::new();
        let mut expanded = Vec::new();
        let mut next = Vec::new();
        let mut visited = vec![false; self.states.len()];

        for pos in 0..=chars.len() {
            current.push(self.start);
            expanded.clear();
            for &st in &current {
                if !visited[st] {
                    visited[st] = true;
                    expanded.push(st);
                }
            }
            let mut idx = 0usize;
            while idx < expanded.len() {
                let st = expanded[idx];
                idx += 1;
                match &self.states[st] {
                    NfaState::Nop(target) if !visited[*target] => {
                        visited[*target] = true;
                        expanded.push(*target);
                    }
                    NfaState::Split(a, b) => {
                        if !visited[*a] {
                            visited[*a] = true;
                            expanded.push(*a);
                        }
                        if !visited[*b] {
                            visited[*b] = true;
                            expanded.push(*b);
                        }
                    }
                    NfaState::StartAnchor(target) if pos == 0 && !visited[*target] => {
                        visited[*target] = true;
                        expanded.push(*target);
                    }
                    NfaState::EndAnchor(target) if pos == chars.len() && !visited[*target] => {
                        visited[*target] = true;
                        expanded.push(*target);
                    }
                    _ => {}
                }
            }
            if visited[0] {
                return true;
            }
            for &st in &expanded {
                visited[st] = false;
            }
            if pos == chars.len() {
                break;
            }
            next.clear();
            let ch = chars[pos];
            for &st in &expanded {
                if let NfaState::Atom { atom, next: target } = &self.states[st] {
                    if atom.matches(ch, self.case_insensitive) {
                        next.push(*target);
                    }
                }
            }
            std::mem::swap(&mut current, &mut next);
            next.clear();
        }
        false
    }
}

#[derive(Debug, Clone)]
struct CosmeticEntry {
    include_domains: Vec<String>,
    exclude_domains: Vec<String>,
    selector: String,
}

#[derive(Debug, Clone)]
struct ProceduralCosmeticEntry {
    include_domains: Vec<String>,
    exclude_domains: Vec<String>,
    rule: ProceduralCosmeticRule,
}

#[derive(Debug, Clone)]
struct ScriptletEntry {
    include_domains: Vec<String>,
    exclude_domains: Vec<String>,
    name: String,
    args: Vec<String>,
}

fn is_abp_separator(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b'%')
}

/// Computes two independent 16-bit bit indices in `0..65_536` for a packed little-endian 4-gram.
#[inline]
fn hash4_pair(gram: u32) -> (usize, usize) {
    let mut h1 = gram.wrapping_mul(0x9E37_79B1);
    h1 ^= h1 >> 16;
    let mut h2 = gram.wrapping_mul(0x85EB_CA77);
    h2 ^= h2 >> 13;
    h2 = h2.wrapping_mul(0xC2B2_AE3D);
    h2 ^= h2 >> 16;
    ((h1 as usize) & 65_535, (h2 as usize) & 65_535)
}

/// Fast non-cryptographic hasher tuned for `u32` 4-gram keys in `SubstringRuleIndex`.
/// Produces full 64-bit avalanche so both low bucket bits and top 7 SwissTable H2 tag bits mix well.
#[derive(Debug, Default, Clone, Copy)]
struct GramHasher(u64);

impl std::hash::Hasher for GramHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h = (h ^ (b as u64)).wrapping_mul(0x517C_C1B7_2722_0A95);
        }
        self.0 = h;
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        let mut h = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        h ^= h >> 30;
        h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h ^= h >> 27;
        self.0 = h;
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct GramHashBuilder;

impl std::hash::BuildHasher for GramHashBuilder {
    type Hasher = GramHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        GramHasher(0)
    }
}

/// Compact 8-byte posting storing the rule index and byte offset of its indexed 4-gram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GramPosting {
    rule_idx: u32,
    gram_offset: u32,
}

#[inline]
fn matches_substring_candidate(url_lower: &str, pat: &str, exact_start: Option<usize>) -> bool {
    match exact_start {
        Some(start) => {
            let pat_bytes = pat.as_bytes();
            url_lower
                .as_bytes()
                .get(start..)
                .is_some_and(|rest| rest.starts_with(pat_bytes))
        }
        None => url_lower.contains(pat),
    }
}

/// Pure-Rust 64-Kbit dual-hash L1 bitset + rarest-4-gram inverted index with exact offset verification
/// for substring network rules.
/// Preserves exact linear-scan precedence (always returns the smallest matching `rule_idx`).
#[derive(Debug, Clone)]
struct SubstringRuleIndex {
    short_indices: Vec<usize>,
    by_gram: HashMap<u32, Vec<GramPosting>, GramHashBuilder>,
    gram_bitset: Box<[u64; 1024]>,
}

impl Default for SubstringRuleIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl SubstringRuleIndex {
    fn new() -> Self {
        Self {
            short_indices: Vec::new(),
            by_gram: HashMap::with_hasher(GramHashBuilder),
            gram_bitset: vec![0u64; 1024]
                .into_boxed_slice()
                .try_into()
                .expect("1024-word 64-Kbit bitset"),
        }
    }

    fn insert(&mut self, pattern: &str, rule_idx: usize) {
        let bytes = pattern.as_bytes();
        if bytes.len() < 4 || rule_idx > u32::MAX as usize || bytes.len() > u32::MAX as usize {
            self.short_indices.push(rule_idx);
            return;
        }
        let mut best_gram = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let mut best_offset = 0usize;
        let mut best_len = usize::MAX;
        for (offset, win) in bytes.windows(4).enumerate() {
            let gram = u32::from_le_bytes([win[0], win[1], win[2], win[3]]);
            let len = self.by_gram.get(&gram).map_or(0, Vec::len);
            if len < best_len {
                best_gram = gram;
                best_offset = offset;
                best_len = len;
                if len == 0 {
                    break;
                }
            }
        }
        self.by_gram.entry(best_gram).or_default().push(GramPosting {
            rule_idx: rule_idx as u32,
            gram_offset: best_offset as u32,
        });
        let (b1, b2) = hash4_pair(best_gram);
        self.gram_bitset[b1 >> 6] |= 1u64 << (b1 & 63);
        self.gram_bitset[b2 >> 6] |= 1u64 << (b2 & 63);
    }

    fn find_first_match<F>(&self, url_lower: &str, mut predicate: F) -> Option<usize>
    where
        F: FnMut(usize, Option<usize>) -> bool,
    {
        let mut best_idx = usize::MAX;

        // Short patterns (< 4 bytes) are in ascending rule_idx order; stop at first match.
        for &idx in &self.short_indices {
            if predicate(idx, None) {
                best_idx = idx;
                break;
            }
        }
        if best_idx == 0 {
            return Some(0);
        }

        let url_bytes = url_lower.as_bytes();
        if !self.by_gram.is_empty() && url_bytes.len() >= 4 {
            for (win_pos, win) in url_bytes.windows(4).enumerate() {
                let gram = u32::from_le_bytes([win[0], win[1], win[2], win[3]]);
                let (b1, b2) = hash4_pair(gram);
                if (self.gram_bitset[b1 >> 6] & (1u64 << (b1 & 63))) == 0
                    || (self.gram_bitset[b2 >> 6] & (1u64 << (b2 & 63))) == 0
                {
                    continue;
                }
                if let Some(bucket) = self.by_gram.get(&gram) {
                    for &posting in bucket {
                        let idx = posting.rule_idx as usize;
                        if idx >= best_idx {
                            break;
                        }
                        let Some(start) = win_pos.checked_sub(posting.gram_offset as usize) else {
                            continue;
                        };
                        if predicate(idx, Some(start)) {
                            best_idx = idx;
                            if best_idx == 0 {
                                return Some(0);
                            }
                            break;
                        }
                    }
                }
            }
        }

        if best_idx == usize::MAX {
            None
        } else {
            Some(best_idx)
        }
    }
}

fn push_unique_domain_index(by_domain: &mut HashMap<String, Vec<usize>>, dom: &str, idx: usize) {
    if let Some(bucket) = by_domain.get_mut(dom) {
        if bucket.last().copied() != Some(idx) {
            bucket.push(idx);
        }
    } else {
        by_domain.insert(dom.to_string(), vec![idx]);
    }
}

fn collect_domain_indexed_candidates(
    generic: &[usize],
    by_domain: &HashMap<String, Vec<usize>>,
    hierarchy: &[&str],
) -> Vec<usize> {
    let mut candidates = Vec::new();
    let mut buckets_hit = 0usize;
    if !generic.is_empty() {
        candidates.extend_from_slice(generic);
        buckets_hit += 1;
    }
    if !by_domain.is_empty() {
        for &dom in hierarchy {
            if let Some(indices) = by_domain.get(dom) {
                if !indices.is_empty() {
                    candidates.extend_from_slice(indices);
                    buckets_hit += 1;
                }
            }
        }
    }
    if buckets_hit > 1 {
        candidates.sort_unstable();
        candidates.dedup();
    }
    candidates
}

fn collect_csp_or_rp_candidates(
    generic: &[usize],
    by_domain: &HashMap<String, Vec<usize>>,
    by_fp_domain: &HashMap<String, Vec<usize>>,
    hierarchy: &[&str],
    fp_hierarchy: &[&str],
) -> Vec<usize> {
    let mut candidates = Vec::new();
    let mut buckets_hit = 0usize;
    if !generic.is_empty() {
        candidates.extend_from_slice(generic);
        buckets_hit += 1;
    }
    if !by_domain.is_empty() {
        for &dom in hierarchy {
            if let Some(indices) = by_domain.get(dom) {
                if !indices.is_empty() {
                    candidates.extend_from_slice(indices);
                    buckets_hit += 1;
                }
            }
        }
    }
    if !by_fp_domain.is_empty() {
        for &dom in fp_hierarchy {
            if let Some(indices) = by_fp_domain.get(dom) {
                if !indices.is_empty() {
                    candidates.extend_from_slice(indices);
                    buckets_hit += 1;
                }
            }
        }
    }
    if buckets_hit > 1 {
        candidates.sort_unstable();
        candidates.dedup();
    }
    candidates
}

/// Thread-safe Rust network + cosmetic filter engine evaluating uBlock Origin rules at wire speed.
pub struct UBlockNetworkEngine {
    blocked_domains: HashMap<String, Vec<RuleOptions>>,
    blocked_domain_paths: HashMap<String, Vec<DomainPathRule>>,
    exception_domains: HashMap<String, Vec<RuleOptions>>,
    exception_domain_paths: HashMap<String, Vec<DomainPathRule>>,
    url_substrings: Vec<(String, RuleOptions)>,
    url_substrings_index: SubstringRuleIndex,
    important_url_substring_indices: Vec<usize>,
    exception_substrings: Vec<(String, RuleOptions)>,
    exception_substrings_index: SubstringRuleIndex,
    badfilter_keys: HashSet<String>,
    has_important_rules: bool,
    csp_rules: Vec<CspRule>,
    csp_by_domain: HashMap<String, Vec<usize>>,
    csp_by_fp_domain: HashMap<String, Vec<usize>>,
    generic_csp_indices: Vec<usize>,
    has_csp_exceptions: bool,
    removeparam_rules: Vec<RemoveParamRule>,
    removeparam_by_domain: HashMap<String, Vec<usize>>,
    removeparam_by_fp_domain: HashMap<String, Vec<usize>>,
    generic_removeparam_indices: Vec<usize>,
    cosmetic_rules: Vec<CosmeticEntry>,
    cosmetic_by_domain: HashMap<String, Vec<usize>>,
    generic_cosmetic_indices: Vec<usize>,
    cosmetic_exceptions: Vec<CosmeticEntry>,
    cosmetic_exc_by_domain: HashMap<String, Vec<usize>>,
    generic_cosmetic_exc_indices: Vec<usize>,
    procedural_rules: Vec<ProceduralCosmeticEntry>,
    procedural_by_domain: HashMap<String, Vec<usize>>,
    generic_procedural_indices: Vec<usize>,
    scriptlet_rules: Vec<ScriptletEntry>,
    scriptlet_by_domain: HashMap<String, Vec<usize>>,
    generic_scriptlet_indices: Vec<usize>,
    subscriptions: Vec<FilterListSubscription>,
    dynamic_matrix: DynamicRuleMatrix,
    global_policy: SiteShieldsPolicy,
    https_upgrade_mode: String,
    bounce_tracking_auto_purge: bool,
    site_policies: HashMap<String, SiteShieldsPolicy>,
    logger_enabled: AtomicBool,
    log_buffer: Mutex<VecDeque<ShieldLogEvent>>,
    blocked_count: AtomicU64,
}

impl Clone for UBlockNetworkEngine {
    fn clone(&self) -> Self {
        Self {
            blocked_domains: self.blocked_domains.clone(),
            blocked_domain_paths: self.blocked_domain_paths.clone(),
            exception_domains: self.exception_domains.clone(),
            exception_domain_paths: self.exception_domain_paths.clone(),
            url_substrings: self.url_substrings.clone(),
            url_substrings_index: self.url_substrings_index.clone(),
            important_url_substring_indices: self.important_url_substring_indices.clone(),
            exception_substrings: self.exception_substrings.clone(),
            exception_substrings_index: self.exception_substrings_index.clone(),
            badfilter_keys: self.badfilter_keys.clone(),
            has_important_rules: self.has_important_rules,
            csp_rules: self.csp_rules.clone(),
            csp_by_domain: self.csp_by_domain.clone(),
            csp_by_fp_domain: self.csp_by_fp_domain.clone(),
            generic_csp_indices: self.generic_csp_indices.clone(),
            has_csp_exceptions: self.has_csp_exceptions,
            removeparam_rules: self.removeparam_rules.clone(),
            removeparam_by_domain: self.removeparam_by_domain.clone(),
            removeparam_by_fp_domain: self.removeparam_by_fp_domain.clone(),
            generic_removeparam_indices: self.generic_removeparam_indices.clone(),
            cosmetic_rules: self.cosmetic_rules.clone(),
            cosmetic_by_domain: self.cosmetic_by_domain.clone(),
            generic_cosmetic_indices: self.generic_cosmetic_indices.clone(),
            cosmetic_exceptions: self.cosmetic_exceptions.clone(),
            cosmetic_exc_by_domain: self.cosmetic_exc_by_domain.clone(),
            generic_cosmetic_exc_indices: self.generic_cosmetic_exc_indices.clone(),
            procedural_rules: self.procedural_rules.clone(),
            procedural_by_domain: self.procedural_by_domain.clone(),
            generic_procedural_indices: self.generic_procedural_indices.clone(),
            scriptlet_rules: self.scriptlet_rules.clone(),
            scriptlet_by_domain: self.scriptlet_by_domain.clone(),
            generic_scriptlet_indices: self.generic_scriptlet_indices.clone(),
            subscriptions: self.subscriptions.clone(),
            dynamic_matrix: self.dynamic_matrix.clone(),
            global_policy: self.global_policy.clone(),
            https_upgrade_mode: self.https_upgrade_mode.clone(),
            bounce_tracking_auto_purge: self.bounce_tracking_auto_purge,
            site_policies: self.site_policies.clone(),
            logger_enabled: AtomicBool::new(self.logger_enabled.load(Ordering::Relaxed)),
            log_buffer: Mutex::new(VecDeque::new()),
            blocked_count: AtomicU64::new(self.blocked_count.load(Ordering::Relaxed)),
        }
    }
}

impl Default for UBlockNetworkEngine {
    fn default() -> Self {
        let mut engine = Self::new();
        let stats = engine.load_filter_list_text(DEFAULT_UBLOCK_FILTER_RULES);
        if let Some(sub) = engine
            .subscriptions
            .iter_mut()
            .find(|s| s.kind == FilterListKind::UBlockCore)
        {
            sub.rule_count = stats.total_added;
        }
        engine
    }
}

pub const DEFAULT_UBLOCK_FILTER_RULES: &str = r#"
! Singularity Built-In uBlock Origin & EasyPrivacy Core Rules
||doubleclick.net^
||googlesyndication.com^
||google-analytics.com^
||googletagmanager.com^
||googleadservices.com^
||facebook.net^$third-party
||connect.facebook.net^$third-party
||analytics.tiktok.com^$third-party
||ads-twitter.com^
||amazon-adsystem.com^
||adnxs.com^
||criteo.com^
||taboola.com^
||outbrain.com^
||scorecardresearch.com^
||quantserve.com^
||hotjar.com^
||mouseflow.com^
||fullstory.com^
||mixpanel.com^
||segment.io^
||amplitude.com^
||sentry-cdn.com^
||bugsnag.com^
||newrelic.com^
||nr-data.net^
/pagead/js/adsbygoogle.js
/analytics.js
/gtag/js
/fbevents.js
/pixel.gif
@@||mullvad.net^
"#;

impl UBlockNetworkEngine {
    pub fn new() -> Self {
        Self {
            blocked_domains: HashMap::new(),
            blocked_domain_paths: HashMap::new(),
            exception_domains: HashMap::new(),
            exception_domain_paths: HashMap::new(),
            url_substrings: Vec::new(),
            url_substrings_index: SubstringRuleIndex::new(),
            important_url_substring_indices: Vec::new(),
            exception_substrings: Vec::new(),
            exception_substrings_index: SubstringRuleIndex::new(),
            badfilter_keys: HashSet::new(),
            has_important_rules: false,
            csp_rules: Vec::new(),
            csp_by_domain: HashMap::new(),
            csp_by_fp_domain: HashMap::new(),
            generic_csp_indices: Vec::new(),
            has_csp_exceptions: false,
            removeparam_rules: Vec::new(),
            removeparam_by_domain: HashMap::new(),
            removeparam_by_fp_domain: HashMap::new(),
            generic_removeparam_indices: Vec::new(),
            cosmetic_rules: Vec::new(),
            cosmetic_by_domain: HashMap::new(),
            generic_cosmetic_indices: Vec::new(),
            cosmetic_exceptions: Vec::new(),
            cosmetic_exc_by_domain: HashMap::new(),
            generic_cosmetic_exc_indices: Vec::new(),
            procedural_rules: Vec::new(),
            procedural_by_domain: HashMap::new(),
            generic_procedural_indices: Vec::new(),
            scriptlet_rules: Vec::new(),
            scriptlet_by_domain: HashMap::new(),
            generic_scriptlet_indices: Vec::new(),
            subscriptions: Self::default_subscriptions(),
            dynamic_matrix: DynamicRuleMatrix::new(),
            global_policy: SiteShieldsPolicy::default(),
            https_upgrade_mode: "strict".to_string(),
            bounce_tracking_auto_purge: true,
            site_policies: HashMap::new(),
            logger_enabled: AtomicBool::new(false),
            log_buffer: Mutex::new(VecDeque::new()),
            blocked_count: AtomicU64::new(0),
        }
    }

    fn push_procedural_rule(
        &mut self,
        include_domains: Vec<String>,
        exclude_domains: Vec<String>,
        rule: ProceduralCosmeticRule,
    ) {
        let idx = self.procedural_rules.len();
        if include_domains.is_empty() {
            self.generic_procedural_indices.push(idx);
        } else {
            for dom in &include_domains {
                push_unique_domain_index(&mut self.procedural_by_domain, dom, idx);
            }
        }
        self.procedural_rules.push(ProceduralCosmeticEntry {
            include_domains,
            exclude_domains,
            rule,
        });
    }

    /// Returns the built-in catalogue of standard uBlock / EasyList / Privacy / Annoyance lists.
    pub fn default_subscriptions() -> Vec<FilterListSubscription> {
        vec![
            FilterListSubscription {
                id: "easylist".into(),
                name: "EasyList".into(),
                kind: FilterListKind::EasyList,
                source_url: "https://easylist.to/easylist/easylist.txt".into(),
                enabled: true,
                etag: None,
                last_modified: None,
                rule_count: 0,
                last_updated_unix: 0,
            },
            FilterListSubscription {
                id: "easyprivacy".into(),
                name: "EasyPrivacy".into(),
                kind: FilterListKind::EasyPrivacy,
                source_url: "https://easylist.to/easylist/easyprivacy.txt".into(),
                enabled: true,
                etag: None,
                last_modified: None,
                rule_count: 0,
                last_updated_unix: 0,
            },
            FilterListSubscription {
                id: "ublock-filters".into(),
                name: "uBlock filters — Ads".into(),
                kind: FilterListKind::UBlockCore,
                source_url: "https://ublockorigin.github.io/uAssets/filters/filters.txt".into(),
                enabled: true,
                etag: None,
                last_modified: None,
                rule_count: 0,
                last_updated_unix: 0,
            },
            FilterListSubscription {
                id: "ublock-privacy".into(),
                name: "uBlock filters — Privacy".into(),
                kind: FilterListKind::UBlockPrivacy,
                source_url: "https://ublockorigin.github.io/uAssets/filters/privacy.txt".into(),
                enabled: true,
                etag: None,
                last_modified: None,
                rule_count: 0,
                last_updated_unix: 0,
            },
            FilterListSubscription {
                id: "ublock-badware".into(),
                name: "uBlock filters — Badware risks".into(),
                kind: FilterListKind::UBlockBadware,
                source_url: "https://ublockorigin.github.io/uAssets/filters/badware.txt".into(),
                enabled: true,
                etag: None,
                last_modified: None,
                rule_count: 0,
                last_updated_unix: 0,
            },
            FilterListSubscription {
                id: "ublock-unbreak".into(),
                name: "uBlock filters — Unbreak".into(),
                kind: FilterListKind::UBlockUnbreak,
                source_url: "https://ublockorigin.github.io/uAssets/filters/unbreak.txt".into(),
                enabled: true,
                etag: None,
                last_modified: None,
                rule_count: 0,
                last_updated_unix: 0,
            },
            FilterListSubscription {
                id: "ublock-annoyances".into(),
                name: "uBlock filters — Annoyances".into(),
                kind: FilterListKind::UBlockAnnoyances,
                source_url: "https://ublockorigin.github.io/uAssets/filters/annoyances.txt".into(),
                enabled: true,
                etag: None,
                last_modified: None,
                rule_count: 0,
                last_updated_unix: 0,
            },
            FilterListSubscription {
                id: "easylist-cookie".into(),
                name: "EasyList Cookie Notices".into(),
                kind: FilterListKind::EasyListCookie,
                source_url: "https://secure.fanboy.co.nz/fanboy-cookiemonster.txt".into(),
                enabled: true,
                etag: None,
                last_modified: None,
                rule_count: 0,
                last_updated_unix: 0,
            },
            FilterListSubscription {
                id: "fanboy-annoyances".into(),
                name: "Fanboy's Annoyance List".into(),
                kind: FilterListKind::FanboyAnnoyances,
                source_url: "https://easylist.to/easylist/fanboy-annoyance.txt".into(),
                enabled: false,
                etag: None,
                last_modified: None,
                rule_count: 0,
                last_updated_unix: 0,
            },
            FilterListSubscription {
                id: "liste-fr".into(),
                name: "FRA: Liste FR".into(),
                kind: FilterListKind::ListeFr,
                source_url: "https://easylist-downloads.adblockplus.org/liste_fr.txt".into(),
                enabled: true,
                etag: None,
                last_modified: None,
                rule_count: 0,
                last_updated_unix: 0,
            },
        ]
    }

    pub fn subscriptions(&self) -> &[FilterListSubscription] {
        &self.subscriptions
    }

    pub fn set_subscription_enabled(&mut self, id: &str, enabled: bool) -> bool {
        if let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == id) {
            sub.enabled = enabled;
            true
        } else {
            false
        }
    }

    pub fn add_custom_subscription(
        &mut self,
        id: &str,
        name: &str,
        source_url: &str,
    ) -> &FilterListSubscription {
        if let Some(idx) = self.subscriptions.iter().position(|s| s.id == id) {
            self.subscriptions[idx].name = name.to_string();
            self.subscriptions[idx].source_url = source_url.to_string();
            self.subscriptions[idx].enabled = true;
            return &self.subscriptions[idx];
        }
        self.subscriptions.push(FilterListSubscription {
            id: id.to_string(),
            name: name.to_string(),
            kind: FilterListKind::Custom,
            source_url: source_url.to_string(),
            enabled: true,
            etag: None,
            last_modified: None,
            rule_count: 0,
            last_updated_unix: 0,
        });
        self.subscriptions.last().expect("just pushed")
    }

    pub fn remove_subscription(&mut self, id: &str) -> bool {
        let before = self.subscriptions.len();
        self.subscriptions.retain(|s| s.id != id);
        self.subscriptions.len() != before
    }

    /// Loads freshly fetched text into a subscription, updating ETag, Last-Modified, and rule counts.
    pub fn update_subscription_content(
        &mut self,
        id: &str,
        raw_list: &str,
        etag: Option<String>,
        last_modified: Option<String>,
        now_unix: u64,
    ) -> Option<FilterListLoadStats> {
        let idx = self.subscriptions.iter().position(|s| s.id == id)?;
        let stats = self.load_filter_list_text(raw_list);
        let sub = &mut self.subscriptions[idx];
        sub.etag = etag;
        sub.last_modified = last_modified;
        sub.rule_count = stats.total_added;
        sub.last_updated_unix = now_unix;
        Some(stats)
    }

    /// Parses uBlock Origin / Adblock Plus filter list rules (backward-compatible entrypoint).
    pub fn load_filter_list(&mut self, raw_list: &str) -> usize {
        self.load_filter_list_text(raw_list).total_added
    }

    /// Ingests an EasyList / EasyPrivacy / uBlock filter list text and returns detailed load stats.
    pub fn ingest_filter_list(&mut self, raw_list: &str) -> FilterListLoadStats {
        self.load_filter_list_text(raw_list)
    }

    /// Ingests a single user-authored custom network or cosmetic filter rule.
    pub fn add_custom_rule(&mut self, rule: &str) -> FilterListLoadStats {
        let trimmed = rule.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') {
            return FilterListLoadStats::default();
        }
        self.load_filter_list_text(trimmed)
    }

    /// Complete uBlock Origin filter parser supporting network rules (`$domain=`, `$badfilter`,
    /// `$important`, `$csp=`, `$removeparam=`, `$redirect=`), CSS cosmetic rules (`##`, `#@#`),
    /// procedural cosmetic selectors (`#?#`, `:has-text()`, `:upward()`, `:style()`, `:remove()`),
    /// and scriptlets (`##+js(...)`).
    pub fn load_filter_list_text(&mut self, raw_list: &str) -> FilterListLoadStats {
        let mut stats = FilterListLoadStats::default();
        for line in raw_list.lines() {
            let rule = line.trim();
            if rule.is_empty() || rule.starts_with('!') || rule.starts_with('[') {
                continue;
            }

            // 1. Cosmetic exception rules: `[domains]#@#selector`
            if let Some((dom_part, selector)) = rule.split_once("#@#") {
                let sel = selector.trim();
                if !sel.is_empty() {
                    let (inc, exc) = parse_cosmetic_domains(dom_part);
                    let idx = self.cosmetic_exceptions.len();
                    if inc.is_empty() {
                        self.generic_cosmetic_exc_indices.push(idx);
                    } else {
                        for dom in &inc {
                            self.cosmetic_exc_by_domain
                                .entry(dom.clone())
                                .or_default()
                                .push(idx);
                        }
                    }
                    self.cosmetic_exceptions.push(CosmeticEntry {
                        include_domains: inc,
                        exclude_domains: exc,
                        selector: sel.to_string(),
                    });
                    stats.cosmetic_rules_added += 1;
                    stats.total_added += 1;
                }
                continue;
            }

            // 2. Explicit procedural cosmetic rules: `[domains]#?#selector`
            if let Some((dom_part, selector)) = rule.split_once("#?#") {
                let sel = selector.trim();
                if let Some(parsed) = parse_procedural_selector(sel) {
                    let base_ok = parsed.base_selector.is_empty()
                        || Self::validate_custom_cosmetic_selector(&parsed.base_selector).is_ok();
                    let styles_ok = parsed.operators.iter().all(|op| match op {
                        ProceduralOperator::Style(decl) => is_safe_style_declaration(decl),
                        _ => true,
                    });
                    if base_ok && styles_ok && is_safe_procedural_raw_selector(&parsed.raw_selector)
                    {
                        let (inc, exc) = parse_cosmetic_domains(dom_part);
                        self.push_procedural_rule(inc, exc, parsed);
                        stats.procedural_rules_added += 1;
                        stats.total_added += 1;
                    }
                }
                continue;
            }

            // 3. CSS cosmetic, scriptlet (`##+js(...)`), or inline procedural (`##...:has-text(...)`)
            if let Some((dom_part, selector)) = rule.split_once("##") {
                let sel = selector.trim();
                if sel.is_empty() {
                    continue;
                }
                let (inc, exc) = parse_cosmetic_domains(dom_part);
                if let Some(js_inner) = sel.strip_prefix("+js(").and_then(|s| s.strip_suffix(')')) {
                    let mut parts = split_scriptlet_args(js_inner);
                    if !parts.is_empty() {
                        let name = parts.remove(0);
                        let idx = self.scriptlet_rules.len();
                        if inc.is_empty() {
                            self.generic_scriptlet_indices.push(idx);
                        } else {
                            for dom in &inc {
                                push_unique_domain_index(&mut self.scriptlet_by_domain, dom, idx);
                            }
                        }
                        self.scriptlet_rules.push(ScriptletEntry {
                            include_domains: inc,
                            exclude_domains: exc,
                            name,
                            args: parts,
                        });
                        stats.scriptlet_rules_added += 1;
                        stats.total_added += 1;
                    }
                    continue;
                }
                if contains_procedural_operator(sel) {
                    if let Some(parsed) = parse_procedural_selector(sel) {
                        let base_ok = parsed.base_selector.is_empty()
                            || Self::validate_custom_cosmetic_selector(&parsed.base_selector)
                                .is_ok();
                        let styles_ok = parsed.operators.iter().all(|op| match op {
                            ProceduralOperator::Style(decl) => is_safe_style_declaration(decl),
                            _ => true,
                        });
                        if base_ok
                            && styles_ok
                            && is_safe_procedural_raw_selector(&parsed.raw_selector)
                        {
                            self.push_procedural_rule(inc, exc, parsed);
                            stats.procedural_rules_added += 1;
                            stats.total_added += 1;
                        }
                    }
                    continue;
                }
                if Self::validate_custom_cosmetic_selector(sel).is_ok() {
                    let idx = self.cosmetic_rules.len();
                    if inc.is_empty() {
                        self.generic_cosmetic_indices.push(idx);
                    } else {
                        for dom in &inc {
                            self.cosmetic_by_domain
                                .entry(dom.clone())
                                .or_default()
                                .push(idx);
                        }
                    }
                    self.cosmetic_rules.push(CosmeticEntry {
                        include_domains: inc,
                        exclude_domains: exc,
                        selector: sel.to_string(),
                    });
                    stats.cosmetic_rules_added += 1;
                    stats.total_added += 1;
                }
                continue;
            }

            // Skip unsupported legacy ABP snippet syntax `#$#`
            if rule.contains("#$#") {
                continue;
            }

            // 4. Network filter rules
            let (rule_body, mut options) = match split_network_rule_and_options(rule) {
                Some((body, opt_str)) => {
                    let key = canonical_network_rule_key(body);
                    (body, RuleOptions::parse(opt_str, key))
                }
                None => {
                    let key = canonical_network_rule_key(rule);
                    (
                        rule,
                        RuleOptions {
                            canonical_key: key,
                            ..RuleOptions::default()
                        },
                    )
                }
            };

            if options.has_unsupported_option {
                continue;
            }

            if options.badfilter {
                self.badfilter_keys.insert(options.canonical_key);
                stats.badfilter_rules_added += 1;
                stats.total_added += 1;
                continue;
            }

            // Handle `$csp=...` directives (document header injection, does not block request itself)
            if let Some(directive) = options.csp.take() {
                let is_exception = rule_body.starts_with("@@");
                if !is_exception && directive == "*" {
                    continue;
                }
                let cleaned_body = rule_body.strip_prefix("@@").unwrap_or(rule_body);
                let Some((domain_anchor, path_prefix, url_pattern)) =
                    parse_csp_or_rp_target(cleaned_body)
                else {
                    continue;
                };
                let idx = self.csp_rules.len();
                if is_exception {
                    self.has_csp_exceptions = true;
                }
                if let Some(ref anchor) = domain_anchor {
                    push_unique_domain_index(&mut self.csp_by_domain, anchor, idx);
                } else if !options.include_domains.is_empty() {
                    for dom in &options.include_domains {
                        push_unique_domain_index(&mut self.csp_by_fp_domain, dom, idx);
                    }
                } else {
                    self.generic_csp_indices.push(idx);
                }
                self.csp_rules.push(CspRule {
                    domain_anchor,
                    path_prefix,
                    url_pattern,
                    directive,
                    options,
                    is_exception,
                });
                stats.csp_rules_added += 1;
                stats.total_added += 1;
                continue;
            }

            // Handle `$removeparam=...` URL query parameter stripping rules
            if let Some(matcher) = options.removeparam.take() {
                let is_exception = rule_body.starts_with("@@");
                let cleaned_body = rule_body.strip_prefix("@@").unwrap_or(rule_body);
                let Some((domain_anchor, path_prefix, url_pattern)) =
                    parse_csp_or_rp_target(cleaned_body)
                else {
                    continue;
                };
                let idx = self.removeparam_rules.len();
                if let Some(ref anchor) = domain_anchor {
                    push_unique_domain_index(&mut self.removeparam_by_domain, anchor, idx);
                } else if !options.include_domains.is_empty() {
                    for dom in &options.include_domains {
                        push_unique_domain_index(&mut self.removeparam_by_fp_domain, dom, idx);
                    }
                } else {
                    self.generic_removeparam_indices.push(idx);
                }
                self.removeparam_rules.push(RemoveParamRule {
                    domain_anchor,
                    path_prefix,
                    url_pattern,
                    matcher,
                    options,
                    is_exception,
                });
                stats.removeparam_rules_added += 1;
                stats.total_added += 1;
                continue;
            }

            let has_redirect = options.redirect.is_some();
            let is_important = options.important;

            if let Some(exc) = rule_body.strip_prefix("@@||") {
                if let Some(parsed) = parse_domain_anchored_rule(exc, options) {
                    match parsed {
                        ParsedDomainRule::DomainPath(domain, path_rule) => {
                            self.exception_domain_paths
                                .entry(domain)
                                .or_default()
                                .push(path_rule);
                        }
                        ParsedDomainRule::DomainOnly(domain, opts) => {
                            self.exception_domains
                                .entry(domain)
                                .or_default()
                                .push(opts);
                        }
                    }
                    stats.exception_rules_added += 1;
                    stats.total_added += 1;
                }
            } else if let Some(exc_pat) = rule_body.strip_prefix("@@") {
                let pattern = exc_pat.to_ascii_lowercase();
                if !pattern.is_empty() {
                    let idx = self.exception_substrings.len();
                    self.exception_substrings_index.insert(&pattern, idx);
                    self.exception_substrings.push((pattern, options));
                    stats.exception_rules_added += 1;
                    stats.total_added += 1;
                }
            } else if let Some(dom_rule) = rule_body.strip_prefix("||") {
                if let Some(parsed) = parse_domain_anchored_rule(dom_rule, options) {
                    if is_important {
                        self.has_important_rules = true;
                    }
                    match parsed {
                        ParsedDomainRule::DomainPath(domain, path_rule) => {
                            self.blocked_domain_paths
                                .entry(domain)
                                .or_default()
                                .push(path_rule);
                        }
                        ParsedDomainRule::DomainOnly(domain, opts) => {
                            self.blocked_domains
                                .entry(domain)
                                .or_default()
                                .push(opts);
                        }
                    }
                    stats.network_rules_added += 1;
                    if has_redirect {
                        stats.redirect_rules_added += 1;
                    }
                    stats.total_added += 1;
                }
            } else {
                let pattern = rule_body.to_ascii_lowercase();
                if !pattern.is_empty() {
                    let idx = self.url_substrings.len();
                    if is_important {
                        self.has_important_rules = true;
                        self.important_url_substring_indices.push(idx);
                    }
                    self.url_substrings_index.insert(&pattern, idx);
                    self.url_substrings.push((pattern, options));
                    stats.network_rules_added += 1;
                    if has_redirect {
                        stats.redirect_rules_added += 1;
                    }
                    stats.total_added += 1;
                }
            }
        }
        stats
    }

    /// Evaluates a candidate network request before socket dispatch (100% backward compatible).
    pub fn evaluate_request(
        &self,
        request_url: &str,
        request_host: &str,
        first_party_host: &str,
        resource_type: NetworkResourceType,
    ) -> FilterDecision {
        self.evaluate_request_inner(
            request_url,
            request_host,
            first_party_host,
            resource_type,
            false,
        )
        .decision
    }

    /// Full evaluation returning decision, `$redirect=` surrogate resource, `$csp=` headers,
    /// dynamic matrix outcome, and `$removeparam=` URL rewrite.
    pub fn evaluate_request_detailed(
        &self,
        request_url: &str,
        request_host: &str,
        first_party_host: &str,
        resource_type: NetworkResourceType,
    ) -> FilterEvaluationResult {
        self.evaluate_request_inner(
            request_url,
            request_host,
            first_party_host,
            resource_type,
            true,
        )
    }

    fn evaluate_request_inner(
        &self,
        request_url: &str,
        request_host: &str,
        first_party_host: &str,
        resource_type: NetworkResourceType,
        include_details: bool,
    ) -> FilterEvaluationResult {
        let host_lower = normalize_host_cow(request_host);
        let fp_lower = normalize_host_cow(first_party_host);
        let is_third_party = !fp_lower.is_empty() && !same_site(&host_lower, &fp_lower);
        let host_hierarchy = DomainHierarchy::from_host(&host_lower);
        let fp_hierarchy = DomainHierarchy::from_host(&fp_lower);
        let hierarchy = host_hierarchy.as_slice();
        let fp_slice = fp_hierarchy.as_slice();

        // 1. Check Global & Per-Site Shields Policy before lowercasing URL or evaluating `$csp=` / `$removeparam=`
        let site_policy = self.lookup_site_policy(fp_slice);
        let effective_policy = site_policy.unwrap_or(&self.global_policy);
        if !self.global_policy.enabled
            || !effective_policy.enabled
            || effective_policy.adblock_level == AdblockLevel::Off
        {
            let decision = FilterDecision::Allow;
            self.record_log_if_enabled(
                &fp_lower,
                &host_lower,
                request_url,
                resource_type,
                &decision,
                None,
                false,
            );
            return FilterEvaluationResult {
                decision,
                redirect_resource: None,
                csp_directives: Vec::new(),
                dynamic_action: None,
                rewritten_url: None,
            };
        }

        let url_lower = to_ascii_lowercase_cow(request_url);
        let req_path_lower = extract_url_path_lower(&url_lower);

        let csp_directives = if include_details {
            self.csp_directives_for_request(
                &url_lower,
                req_path_lower.as_ref(),
                hierarchy,
                fp_slice,
                is_third_party,
                resource_type,
            )
        } else {
            Vec::new()
        };
        let rewritten_url = if include_details {
            self.apply_removeparam_rules(
                request_url,
                &url_lower,
                req_path_lower.as_ref(),
                hierarchy,
                fp_slice,
                is_third_party,
                resource_type,
            )
        } else {
            None
        };

        if effective_policy.block_all_scripts && resource_type == NetworkResourceType::Script {
            let script_allowed = effective_policy
                .allowed_script_domains
                .iter()
                .any(|allowed| host_matches_domain(&host_lower, allowed));
            if !script_allowed {
                self.blocked_count.fetch_add(1, Ordering::Relaxed);
                let decision = FilterDecision::BlockedByPatternRule(
                    "site-policy:block_all_scripts".to_string(),
                );
                self.record_log_if_enabled(
                    &fp_lower,
                    &host_lower,
                    request_url,
                    resource_type,
                    &decision,
                    None,
                    false,
                );
                return FilterEvaluationResult {
                    decision,
                    redirect_resource: None,
                    csp_directives,
                    dynamic_action: None,
                    rewritten_url,
                };
            }
        }

        // 2. `$important` blocking rules take precedence even over `@@` exceptions and dynamic rules
        if self.has_important_rules {
            if let Some((decision, redir)) = self.match_static_block_rules(
                hierarchy,
                &url_lower,
                req_path_lower.as_ref(),
                is_third_party,
                resource_type,
                fp_slice,
                true,
            ) {
                self.blocked_count.fetch_add(1, Ordering::Relaxed);
                let redirect_resource = if include_details {
                    redir.as_deref().and_then(lookup_surrogate_resource)
                } else {
                    None
                };
                if self.is_logger_enabled() {
                    let log_redir = if redirect_resource.is_none() {
                        redir.as_deref().and_then(lookup_surrogate_resource)
                    } else {
                        None
                    };
                    let log_redir_name = redirect_resource
                        .as_ref()
                        .or(log_redir.as_ref())
                        .map(|r| r.name.as_str());
                    self.record_log_if_enabled(
                        &fp_lower,
                        &host_lower,
                        request_url,
                        resource_type,
                        &decision,
                        log_redir_name,
                        false,
                    );
                }
                return FilterEvaluationResult {
                    decision,
                    redirect_resource,
                    csp_directives,
                    dynamic_action: None,
                    rewritten_url,
                };
            }
        }

        // 3. Dynamic Filtering Matrix (uBlock Medium Mode: Allow / Noop / Block)
        let dynamic_action = self.dynamic_matrix.evaluate_hierarchies(
            fp_slice,
            hierarchy,
            is_third_party,
            resource_type,
        );
        match dynamic_action {
            Some(DynamicRuleAction::Allow) => {
                let decision =
                    FilterDecision::AllowByExceptionRule(format!("dynamic-allow:{}", host_lower));
                self.record_log_if_enabled(
                    &fp_lower,
                    &host_lower,
                    request_url,
                    resource_type,
                    &decision,
                    None,
                    true,
                );
                return FilterEvaluationResult {
                    decision,
                    redirect_resource: None,
                    csp_directives,
                    dynamic_action,
                    rewritten_url,
                };
            }
            Some(DynamicRuleAction::Block) => {
                self.blocked_count.fetch_add(1, Ordering::Relaxed);
                let decision =
                    FilterDecision::BlockedByDomainRule(format!("dynamic-block:{}", host_lower));
                self.record_log_if_enabled(
                    &fp_lower,
                    &host_lower,
                    request_url,
                    resource_type,
                    &decision,
                    None,
                    true,
                );
                return FilterEvaluationResult {
                    decision,
                    redirect_resource: None,
                    csp_directives,
                    dynamic_action,
                    rewritten_url,
                };
            }
            Some(DynamicRuleAction::Noop) | None => {}
        }

        // 4. PingBeacon defense (3rd-party always blocked; 1st-party blocked under Aggressive policy)
        if resource_type == NetworkResourceType::PingBeacon {
            let aggressive = effective_policy.adblock_level == AdblockLevel::Aggressive;
            if is_third_party || aggressive {
                self.blocked_count.fetch_add(1, Ordering::Relaxed);
                let decision = FilterDecision::BlockedBeaconOrPing;
                self.record_log_if_enabled(
                    &fp_lower,
                    &host_lower,
                    request_url,
                    resource_type,
                    &decision,
                    None,
                    false,
                );
                return FilterEvaluationResult {
                    decision,
                    redirect_resource: None,
                    csp_directives,
                    dynamic_action,
                    rewritten_url,
                };
            }
        }

        let has_badfilter = !self.badfilter_keys.is_empty();

        // 5. Static exception rules (`@@||domain^`, `@@||domain/path`, `@@pattern`)
        if !self.exception_domains.is_empty() || !self.exception_domain_paths.is_empty() {
            for &candidate in hierarchy {
                if let Some(opts_list) = self.exception_domains.get(candidate) {
                    if opts_list.iter().any(|opts| {
                        (!has_badfilter || !self.badfilter_keys.contains(&opts.canonical_key))
                            && opts.matches(is_third_party, resource_type, fp_slice)
                    }) {
                        let decision = FilterDecision::AllowByExceptionRule(candidate.to_string());
                        self.record_log_if_enabled(
                            &fp_lower,
                            &host_lower,
                            request_url,
                            resource_type,
                            &decision,
                            None,
                            false,
                        );
                        return FilterEvaluationResult {
                            decision,
                            redirect_resource: None,
                            csp_directives,
                            dynamic_action,
                            rewritten_url,
                        };
                    }
                }
                if let Some(path_rules) = self.exception_domain_paths.get(candidate) {
                    for rule in path_rules {
                        if (!has_badfilter
                            || !self.badfilter_keys.contains(&rule.options.canonical_key))
                            && rule
                                .options
                                .matches(is_third_party, resource_type, fp_slice)
                            && rule.matches_path(req_path_lower.as_ref())
                        {
                            let decision = FilterDecision::AllowByExceptionRule(format!(
                                "{}{}",
                                candidate, rule.path_prefix
                            ));
                            self.record_log_if_enabled(
                                &fp_lower,
                                &host_lower,
                                request_url,
                                resource_type,
                                &decision,
                                None,
                                false,
                            );
                            return FilterEvaluationResult {
                                decision,
                                redirect_resource: None,
                                csp_directives,
                                dynamic_action,
                                rewritten_url,
                            };
                        }
                    }
                }
            }
        }
        if !self.exception_substrings.is_empty() {
            if let Some(idx) = self.exception_substrings_index.find_first_match(
                &url_lower,
                |idx, exact_start| {
                    let (pat, opts) = &self.exception_substrings[idx];
                    opts.matches(is_third_party, resource_type, fp_slice)
                        && matches_substring_candidate(&url_lower, pat, exact_start)
                        && (!has_badfilter || !self.badfilter_keys.contains(&opts.canonical_key))
                },
            ) {
                let (pat, _) = &self.exception_substrings[idx];
                let decision = FilterDecision::AllowByExceptionRule(pat.clone());
                self.record_log_if_enabled(
                    &fp_lower,
                    &host_lower,
                    request_url,
                    resource_type,
                    &decision,
                    None,
                    false,
                );
                return FilterEvaluationResult {
                    decision,
                    redirect_resource: None,
                    csp_directives,
                    dynamic_action,
                    rewritten_url,
                };
            }
        }

        // 6. Standard static blocking rules (skipping `$badfilter` disabled rules)
        if let Some((decision, redir)) = self.match_static_block_rules(
            hierarchy,
            &url_lower,
            req_path_lower.as_ref(),
            is_third_party,
            resource_type,
            fp_slice,
            false,
        ) {
            self.blocked_count.fetch_add(1, Ordering::Relaxed);
            let redirect_resource = if include_details {
                redir.as_deref().and_then(lookup_surrogate_resource)
            } else {
                None
            };
            if self.is_logger_enabled() {
                let log_redir = if redirect_resource.is_none() {
                    redir.as_deref().and_then(lookup_surrogate_resource)
                } else {
                    None
                };
                let log_redir_name = redirect_resource
                    .as_ref()
                    .or(log_redir.as_ref())
                    .map(|r| r.name.as_str());
                self.record_log_if_enabled(
                    &fp_lower,
                    &host_lower,
                    request_url,
                    resource_type,
                    &decision,
                    log_redir_name,
                    false,
                );
            }
            return FilterEvaluationResult {
                decision,
                redirect_resource,
                csp_directives,
                dynamic_action,
                rewritten_url,
            };
        }

        let decision = FilterDecision::Allow;
        self.record_log_if_enabled(
            &fp_lower,
            &host_lower,
            request_url,
            resource_type,
            &decision,
            None,
            dynamic_action.is_some(),
        );
        FilterEvaluationResult {
            decision,
            redirect_resource: None,
            csp_directives,
            dynamic_action,
            rewritten_url,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn match_static_block_rules(
        &self,
        hierarchy: &[&str],
        url_lower: &str,
        req_path_lower: &str,
        is_third_party: bool,
        resource_type: NetworkResourceType,
        fp_hierarchy: &[&str],
        only_important: bool,
    ) -> Option<(FilterDecision, Option<String>)> {
        let has_badfilter = !self.badfilter_keys.is_empty();

        if !self.blocked_domains.is_empty() {
            for &candidate in hierarchy {
                if let Some(opts_list) = self.blocked_domains.get(candidate) {
                    for opts in opts_list {
                        if only_important && !opts.important {
                            continue;
                        }
                        if has_badfilter && self.badfilter_keys.contains(&opts.canonical_key) {
                            continue;
                        }
                        if opts.matches(is_third_party, resource_type, fp_hierarchy) {
                            return Some((
                                FilterDecision::BlockedByDomainRule(candidate.to_string()),
                                opts.redirect.clone(),
                            ));
                        }
                    }
                }
            }
        }

        if !self.blocked_domain_paths.is_empty() {
            for &candidate in hierarchy {
                if let Some(path_rules) = self.blocked_domain_paths.get(candidate) {
                    for rule in path_rules {
                        if only_important && !rule.options.important {
                            continue;
                        }
                        if has_badfilter
                            && self.badfilter_keys.contains(&rule.options.canonical_key)
                        {
                            continue;
                        }
                        if rule
                            .options
                            .matches(is_third_party, resource_type, fp_hierarchy)
                            && rule.matches_path(req_path_lower)
                        {
                            return Some((
                                FilterDecision::BlockedByPatternRule(format!(
                                    "||{}{}",
                                    candidate, rule.path_prefix
                                )),
                                rule.options.redirect.clone(),
                            ));
                        }
                    }
                }
            }
        }

        if only_important {
            for &idx in &self.important_url_substring_indices {
                let (pat, opts) = &self.url_substrings[idx];
                if has_badfilter && self.badfilter_keys.contains(&opts.canonical_key) {
                    continue;
                }
                if opts.matches(is_third_party, resource_type, fp_hierarchy)
                    && url_lower.contains(pat.as_str())
                {
                    return Some((
                        FilterDecision::BlockedByPatternRule(pat.clone()),
                        opts.redirect.clone(),
                    ));
                }
            }
        } else if !self.url_substrings.is_empty() {
            if let Some(idx) =
                self.url_substrings_index
                    .find_first_match(url_lower, |idx, exact_start| {
                        let (pat, opts) = &self.url_substrings[idx];
                        opts.matches(is_third_party, resource_type, fp_hierarchy)
                            && matches_substring_candidate(url_lower, pat, exact_start)
                            && (!has_badfilter || !self.badfilter_keys.contains(&opts.canonical_key))
                    })
            {
                let (pat, opts) = &self.url_substrings[idx];
                return Some((
                    FilterDecision::BlockedByPatternRule(pat.clone()),
                    opts.redirect.clone(),
                ));
            }
        }

        None
    }

    #[allow(clippy::too_many_arguments)]
    fn csp_directives_for_request(
        &self,
        url_lower: &str,
        req_path_lower: &str,
        hierarchy: &[&str],
        fp_hierarchy: &[&str],
        is_third_party: bool,
        resource_type: NetworkResourceType,
    ) -> Vec<String> {
        if self.csp_rules.is_empty() {
            return Vec::new();
        }
        let candidates = collect_csp_or_rp_candidates(
            &self.generic_csp_indices,
            &self.csp_by_domain,
            &self.csp_by_fp_domain,
            hierarchy,
            fp_hierarchy,
        );
        if candidates.is_empty() {
            return Vec::new();
        }
        let has_badfilter = !self.badfilter_keys.is_empty();

        let mut excluded_directives: HashSet<&str> = HashSet::new();
        if self.has_csp_exceptions {
            for &idx in &candidates {
                let rule = &self.csp_rules[idx];
                if !rule.is_exception {
                    continue;
                }
                if has_badfilter && self.badfilter_keys.contains(&rule.options.canonical_key) {
                    continue;
                }
                if csp_or_rp_matches(
                    &rule.domain_anchor,
                    &rule.path_prefix,
                    &rule.url_pattern,
                    &rule.options,
                    hierarchy,
                    url_lower,
                    req_path_lower,
                    is_third_party,
                    resource_type,
                    fp_hierarchy,
                ) {
                    if rule.directive == "*" {
                        return Vec::new();
                    }
                    excluded_directives.insert(rule.directive.as_str());
                }
            }
        }

        let mut directives = Vec::new();
        for &idx in &candidates {
            let rule = &self.csp_rules[idx];
            if rule.is_exception {
                continue;
            }
            if has_badfilter && self.badfilter_keys.contains(&rule.options.canonical_key) {
                continue;
            }
            if !excluded_directives.is_empty()
                && excluded_directives.contains(rule.directive.as_str())
            {
                continue;
            }
            if csp_or_rp_matches(
                &rule.domain_anchor,
                &rule.path_prefix,
                &rule.url_pattern,
                &rule.options,
                hierarchy,
                url_lower,
                req_path_lower,
                is_third_party,
                resource_type,
                fp_hierarchy,
            ) && !directives.iter().any(|d| d == &rule.directive)
            {
                directives.push(rule.directive.clone());
            }
        }
        directives
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_removeparam_rules(
        &self,
        request_url: &str,
        url_lower: &str,
        req_path_lower: &str,
        hierarchy: &[&str],
        fp_hierarchy: &[&str],
        is_third_party: bool,
        resource_type: NetworkResourceType,
    ) -> Option<String> {
        if self.removeparam_rules.is_empty() || !request_url.contains('?') {
            return None;
        }
        let candidates = collect_csp_or_rp_candidates(
            &self.generic_removeparam_indices,
            &self.removeparam_by_domain,
            &self.removeparam_by_fp_domain,
            hierarchy,
            fp_hierarchy,
        );
        if candidates.is_empty() {
            return None;
        }
        let has_badfilter = !self.badfilter_keys.is_empty();
        let mut excluded_matchers: Vec<&RemoveParamMatcher> = Vec::new();
        let mut matchers_to_remove: Vec<&RemoveParamMatcher> = Vec::new();
        for &idx in &candidates {
            let rule = &self.removeparam_rules[idx];
            if has_badfilter && self.badfilter_keys.contains(&rule.options.canonical_key) {
                continue;
            }
            if csp_or_rp_matches(
                &rule.domain_anchor,
                &rule.path_prefix,
                &rule.url_pattern,
                &rule.options,
                hierarchy,
                url_lower,
                req_path_lower,
                is_third_party,
                resource_type,
                fp_hierarchy,
            ) {
                if rule.is_exception {
                    if rule.matcher.is_wildcard() {
                        return None;
                    }
                    excluded_matchers.push(&rule.matcher);
                } else {
                    matchers_to_remove.push(&rule.matcher);
                }
            }
        }
        if matchers_to_remove.is_empty() {
            return None;
        }
        let (base, query_and_frag) = request_url.split_once('?')?;
        let (query, frag_opt) = match query_and_frag.split_once('#') {
            Some((q, f)) => (q, Some(f)),
            None => (query_and_frag, None),
        };
        let mut changed = false;
        let mut kept: Vec<&str> = Vec::new();
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let key = pair.split('=').next().unwrap_or("");
            let is_exempted = excluded_matchers.iter().any(|m| m.matches(key, pair));
            let should_drop = !is_exempted
                && matchers_to_remove.iter().any(|m| m.matches(key, pair));
            if should_drop {
                changed = true;
            } else {
                kept.push(pair);
            }
        }
        if !changed {
            return None;
        }
        let mut out = String::with_capacity(request_url.len());
        out.push_str(base);
        if !kept.is_empty() {
            out.push('?');
            for (idx, pair) in kept.iter().enumerate() {
                if idx > 0 {
                    out.push('&');
                }
                out.push_str(pair);
            }
        }
        if let Some(frag) = frag_opt {
            out.push('#');
            out.push_str(frag);
        }
        Some(out)
    }

    /// Computes CSS hiding selectors, procedural cosmetic rules, and scriptlet injections for `host`.
    pub fn cosmetic_resources_for_host(&self, host: &str) -> CosmeticResources {
        let host_lower = normalize_host_cow(host);
        if host_lower.is_empty() {
            return CosmeticResources::default();
        }
        let host_hierarchy = DomainHierarchy::from_host(&host_lower);
        let hierarchy = host_hierarchy.as_slice();
        if !self.global_policy.enabled {
            return CosmeticResources::default();
        }
        let effective_policy = self
            .lookup_site_policy(hierarchy)
            .unwrap_or(&self.global_policy);
        if !effective_policy.enabled || effective_policy.adblock_level == AdblockLevel::Off {
            return CosmeticResources::default();
        }

        let mut excluded_selectors: HashSet<&str> = HashSet::new();
        for &idx in &self.generic_cosmetic_exc_indices {
            let exc = &self.cosmetic_exceptions[idx];
            if cosmetic_domains_match(&exc.include_domains, &exc.exclude_domains, hierarchy) {
                excluded_selectors.insert(exc.selector.as_str());
            }
        }
        for &candidate in hierarchy {
            if let Some(indices) = self.cosmetic_exc_by_domain.get(candidate) {
                for &idx in indices {
                    let exc = &self.cosmetic_exceptions[idx];
                    if cosmetic_domains_match(&exc.include_domains, &exc.exclude_domains, hierarchy)
                    {
                        excluded_selectors.insert(exc.selector.as_str());
                    }
                }
            }
        }

        let mut css_selectors = Vec::new();
        let mut seen_css = HashSet::new();
        for &idx in &self.generic_cosmetic_indices {
            let entry = &self.cosmetic_rules[idx];
            if cosmetic_domains_match(&entry.include_domains, &entry.exclude_domains, hierarchy)
                && !excluded_selectors.contains(entry.selector.as_str())
                && seen_css.insert(entry.selector.as_str())
            {
                css_selectors.push(entry.selector.clone());
            }
        }
        for &candidate in hierarchy {
            if let Some(indices) = self.cosmetic_by_domain.get(candidate) {
                for &idx in indices {
                    let entry = &self.cosmetic_rules[idx];
                    if cosmetic_domains_match(
                        &entry.include_domains,
                        &entry.exclude_domains,
                        hierarchy,
                    ) && !excluded_selectors.contains(entry.selector.as_str())
                        && seen_css.insert(entry.selector.as_str())
                    {
                        css_selectors.push(entry.selector.clone());
                    }
                }
            }
        }

        let mut procedural_rules = Vec::new();
        if !self.procedural_rules.is_empty() {
            let candidates = collect_domain_indexed_candidates(
                &self.generic_procedural_indices,
                &self.procedural_by_domain,
                hierarchy,
            );
            for idx in candidates {
                let entry = &self.procedural_rules[idx];
                if cosmetic_domains_match(&entry.include_domains, &entry.exclude_domains, hierarchy)
                    && !excluded_selectors.contains(entry.rule.raw_selector.as_str())
                {
                    procedural_rules.push(entry.rule.clone());
                }
            }
        }

        let mut scriptlets = Vec::new();
        if !self.scriptlet_rules.is_empty() {
            let candidates = collect_domain_indexed_candidates(
                &self.generic_scriptlet_indices,
                &self.scriptlet_by_domain,
                hierarchy,
            );
            for idx in candidates {
                let entry = &self.scriptlet_rules[idx];
                if cosmetic_domains_match(&entry.include_domains, &entry.exclude_domains, hierarchy)
                {
                    let resolved_source = render_scriptlet(&entry.name, &entry.args);
                    scriptlets.push(ScriptletInjection {
                        name: entry.name.clone(),
                        args: entry.args.clone(),
                        resolved_source,
                    });
                }
            }
        }

        CosmeticResources {
            css_selectors,
            procedural_rules,
            scriptlets,
        }
    }

    /// Validates a user-authored custom CSS or procedural cosmetic selector before injection.
    pub fn validate_custom_cosmetic_selector(selector: &str) -> Result<(), String> {
        let trimmed = selector.trim();
        if trimmed.is_empty() {
            return Err("Cosmetic selector cannot be empty".into());
        }
        if trimmed.len() > 2048 {
            return Err("Cosmetic selector exceeds maximum length (2048 chars)".into());
        }
        if trimmed.chars().any(|c| c.is_control()) {
            return Err("Cosmetic selector contains disallowed control characters".into());
        }
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.contains('\\') || trimmed.contains("/*") || lower.contains("image-set(") {
            return Err(
                "Cosmetic selector contains disallowed CSS escape, comment, or image-set()".into(),
            );
        }
        for forbidden in [
            "</style",
            "<script",
            "javascript:",
            "expression(",
            "@import",
            "behavior:",
            "-moz-binding",
            "url(",
        ] {
            if lower.contains(forbidden) {
                return Err(format!(
                    "Cosmetic selector contains forbidden token '{}'",
                    forbidden
                ));
            }
        }

        // Curly braces `{}` are forbidden in plain CSS selectors to prevent rule breakout.
        if trimmed.contains('{') || trimmed.contains('}') {
            return Err("Cosmetic selector must not contain raw '{' or '}' blocks".into());
        }

        // Verify balanced brackets, parentheses, and quotes.
        let mut paren_depth: i32 = 0;
        let mut bracket_depth: i32 = 0;
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;

        for ch in trimmed.chars() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if in_single {
                if ch == '\'' {
                    in_single = false;
                }
                continue;
            }
            if in_double {
                if ch == '"' {
                    in_double = false;
                }
                continue;
            }
            match ch {
                '\'' => in_single = true,
                '"' => in_double = true,
                '(' => paren_depth += 1,
                ')' => {
                    paren_depth -= 1;
                    if paren_depth < 0 {
                        return Err("Unmatched closing parenthesis ')' in selector".into());
                    }
                }
                '[' => bracket_depth += 1,
                ']' => {
                    bracket_depth -= 1;
                    if bracket_depth < 0 {
                        return Err("Unmatched closing bracket ']' in selector".into());
                    }
                }
                _ => {}
            }
        }

        if in_single || in_double {
            return Err("Unterminated string literal in cosmetic selector".into());
        }
        if paren_depth != 0 {
            return Err("Unbalanced parentheses in cosmetic selector".into());
        }
        if bracket_depth != 0 {
            return Err("Unbalanced attribute brackets in cosmetic selector".into());
        }
        Ok(())
    }

    pub fn dynamic_matrix(&self) -> &DynamicRuleMatrix {
        &self.dynamic_matrix
    }

    pub fn dynamic_matrix_mut(&mut self) -> &mut DynamicRuleMatrix {
        &mut self.dynamic_matrix
    }

    pub fn global_policy(&self) -> &SiteShieldsPolicy {
        &self.global_policy
    }

    pub fn set_global_policy(&mut self, policy: SiteShieldsPolicy) {
        self.global_policy = policy;
    }

    pub fn https_upgrade_mode(&self) -> &str {
        &self.https_upgrade_mode
    }

    pub fn set_https_upgrade_mode(&mut self, mode: impl Into<String>) {
        let m = mode.into();
        let norm = match m.trim().to_ascii_lowercase().as_str() {
            "disabled" | "off" => "disabled",
            "standard" => "standard",
            _ => "strict",
        };
        self.https_upgrade_mode = norm.to_string();
    }

    pub fn bounce_tracking_auto_purge(&self) -> bool {
        self.bounce_tracking_auto_purge
    }

    pub fn set_bounce_tracking_auto_purge(&mut self, enabled: bool) {
        self.bounce_tracking_auto_purge = enabled;
    }

    pub fn set_site_policy(&mut self, site: &str, policy: SiteShieldsPolicy) {
        let key = normalize_host(site);
        if !key.is_empty() {
            self.site_policies.insert(key, policy);
        }
    }

    pub fn get_site_policy(&self, site: &str) -> SiteShieldsPolicy {
        let key = normalize_host_cow(site);
        let hierarchy = DomainHierarchy::from_host(&key);
        let mut policy = self
            .lookup_site_policy(hierarchy.as_slice())
            .cloned()
            .unwrap_or_else(|| self.global_policy.clone());
        if !self.global_policy.enabled {
            policy.enabled = false;
        }
        policy
    }

    pub fn remove_site_policy(&mut self, site: &str) -> Option<SiteShieldsPolicy> {
        let key = normalize_host_cow(site);
        self.site_policies.remove(key.as_ref())
    }

    pub fn site_policies(&self) -> &HashMap<String, SiteShieldsPolicy> {
        &self.site_policies
    }

    fn lookup_site_policy(&self, host_hierarchy: &[&str]) -> Option<&SiteShieldsPolicy> {
        if host_hierarchy.is_empty() || self.site_policies.is_empty() {
            return None;
        }
        for &candidate in host_hierarchy {
            if let Some(p) = self.site_policies.get(candidate) {
                return Some(p);
            }
        }
        None
    }

    /// Enables or disables the bounded real-time network logger (cap: 2 000 events).
    pub fn set_logger_enabled(&self, enabled: bool) {
        self.logger_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn is_logger_enabled(&self) -> bool {
        self.logger_enabled.load(Ordering::Relaxed)
    }

    pub fn recent_log_events(&self) -> Vec<ShieldLogEvent> {
        match self.log_buffer.lock() {
            Ok(guard) => guard.iter().cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn clear_log(&self) {
        if let Ok(mut guard) = self.log_buffer.lock() {
            guard.clear();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_log_if_enabled(
        &self,
        fp_lower: &str,
        host_lower: &str,
        request_url: &str,
        resource_type: NetworkResourceType,
        decision: &FilterDecision,
        redirect_resource: Option<&str>,
        dynamic_rule_matched: bool,
    ) {
        if !self.logger_enabled.load(Ordering::Relaxed) {
            return;
        }
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if let Ok(mut buf) = self.log_buffer.lock() {
            while buf.len() >= MAX_SHIELD_LOG_EVENTS {
                buf.pop_front();
            }
            buf.push_back(ShieldLogEvent {
                timestamp_unix_ms: ts_ms,
                first_party_host: fp_lower.to_string(),
                request_host: host_lower.to_string(),
                request_url: request_url.to_string(),
                resource_type,
                decision: decision.clone(),
                redirect_resource: redirect_resource.map(str::to_string),
                dynamic_rule_matched,
            });
        }
    }

    /// Returns total count of distinct global + domain-scoped ClearURLs tracking parameters.
    pub fn tracking_param_count() -> usize {
        let mut unique: HashSet<String> = GLOBAL_TRACKING_QUERY_PARAMS
            .iter()
            .map(|p| p.to_ascii_lowercase())
            .collect();
        for (_, params) in DOMAIN_SCOPED_TRACKING_PARAMS {
            for p in *params {
                unique.insert(p.to_ascii_lowercase());
            }
        }
        unique.len()
    }

    /// Strips 120+ global and domain-scoped ClearURLs tracking query parameters from a URL.
    pub fn scrub_tracking_query_params(raw_url: &str) -> String {
        let Some((base, query_and_frag)) = raw_url.split_once('?') else {
            return raw_url.to_string();
        };

        let (query, fragment_opt) = match query_and_frag.split_once('#') {
            Some((q, f)) => (q, Some(f)),
            None => (query_and_frag, None),
        };

        let host_lower = normalize_host_cow(base);
        // Never alter or strip query parameters on Google/YouTube authentication endpoints
        // (`accounts.google.com`, `accounts.youtube.com`): OAuth/login flows integrity-check
        // query parameters and mutating them can trigger `CookieMismatch`.
        if host_is_or_subdomain(&host_lower, "accounts.google.com")
            || host_is_or_subdomain(&host_lower, "accounts.youtube.com")
        {
            return raw_url.to_string();
        }

        let host_hierarchy = DomainHierarchy::from_host(&host_lower);
        let domain_map = domain_scoped_tracking_map();
        let mut matched_domain_lists: [&'static [&'static str]; 4] = [&[]; 4];
        let mut matched_domain_len = 0usize;
        for &candidate in host_hierarchy.as_slice() {
            if let Some(&params) = domain_map.get(candidate) {
                if matched_domain_len < matched_domain_lists.len() {
                    matched_domain_lists[matched_domain_len] = params;
                    matched_domain_len += 1;
                }
            }
        }
        let active_domain_lists = &matched_domain_lists[..matched_domain_len];

        let should_drop_pair = |pair: &str| -> bool {
            let key = pair.split('=').next().unwrap_or("");
            if key.is_empty() {
                return pair.is_empty();
            }
            if is_global_tracking_param(key) {
                return true;
            }
            active_domain_lists
                .iter()
                .any(|list| list.iter().any(|&trk| trk.eq_ignore_ascii_case(key)))
        };

        // Fast path: if no query parameter is stripped, return original URL without rebuilding.
        if !query.split('&').any(should_drop_pair) {
            return raw_url.to_string();
        }

        let mut cleaned = String::with_capacity(raw_url.len());
        cleaned.push_str(base);
        let mut wrote_any = false;
        for pair in query.split('&') {
            if should_drop_pair(pair) {
                continue;
            }
            if !wrote_any {
                cleaned.push('?');
                wrote_any = true;
            } else {
                cleaned.push('&');
            }
            cleaned.push_str(pair);
        }
        if let Some(frag) = fragment_opt {
            cleaned.push('#');
            cleaned.push_str(frag);
        }
        cleaned
    }

    /// Unwraps known bounce-tracking redirectors (`l.facebook.com`, `out.reddit.com`,
    /// `google.com/url`, `t.co`, `click.*`, Outlook SafeLinks, YouTube/Steam/VK redirectors)
    /// and scrubs tracking query parameters from the destination URL.
    pub fn debounce_tracking_redirect(raw_url: &str) -> Option<String> {
        debounce_tracking_redirect(raw_url)
    }

    pub fn total_blocked_requests(&self) -> u64 {
        self.blocked_count.load(Ordering::Relaxed)
    }
}

/// Unwraps bounce-tracking redirector URLs safely (up to 4 hops, HTTP/HTTPS destinations only).
pub fn debounce_tracking_redirect(raw_url: &str) -> Option<String> {
    let mut current = raw_url.trim().to_string();
    let mut unwrapped_any = false;

    for _hop in 0..4 {
        let Some(next) = unwrap_single_bounce_hop(&current) else {
            break;
        };
        let cleaned = UBlockNetworkEngine::scrub_tracking_query_params(&next);
        if cleaned == current {
            break;
        }
        current = cleaned;
        unwrapped_any = true;
    }

    if unwrapped_any {
        Some(current)
    } else {
        None
    }
}

fn unwrap_single_bounce_hop(raw_url: &str) -> Option<String> {
    let (base, query_and_frag) = raw_url.split_once('?')?;
    let query = query_and_frag.split('#').next().unwrap_or("");
    if query.is_empty() {
        return None;
    }

    let host = extract_url_host_lower(base);
    let path = extract_url_path_lower(&base.to_ascii_lowercase()).to_string();

    let candidate_param_keys: &[&str] = if host == "l.facebook.com"
        || host == "lm.facebook.com"
        || host == "l.instagram.com"
        || host == "l.messenger.com"
    {
        &["u"]
    } else if host == "out.reddit.com" {
        &["url"]
    } else if (host == "google.com"
        || host == "www.google.com"
        || host.starts_with("www.google.")
        || host.starts_with("google."))
        && (path == "/url" || path.starts_with("/url/"))
    {
        &["q", "url"]
    } else if host == "t.co" || host.ends_with(".t.co") {
        &["url", "u", "redirect", "target"]
    } else if host.starts_with("click.") {
        &["url", "u", "murl", "dest", "destination", "redirect", "target", "r", "redir"]
    } else if host_is_or_subdomain(&host, "safelinks.protection.outlook.com") {
        &["url"]
    } else if (host == "youtube.com" || host == "www.youtube.com") && path.starts_with("/redirect") {
        &["q"]
    } else if host == "vk.com" && path.starts_with("/away.php") {
        &["to"]
    } else if host == "steamcommunity.com" && path.starts_with("/linkfilter") {
        &["u", "url"]
    } else if host == "t.umblr.com" && path.starts_with("/redirect") {
        &["z"]
    } else if host == "gate.sc" || host == "exit.sc" || host == "disq.us" {
        &["url"]
    } else {
        return None;
    };

    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if candidate_param_keys
            .iter()
            .any(|&want| k.eq_ignore_ascii_case(want))
        {
            let decoded = percent_decode_url_component(v);
            let trimmed = decoded.trim();
            if trimmed.chars().any(|c| c.is_control()) {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            if (lower.starts_with("https://") || lower.starts_with("http://"))
                && !normalize_host_cow(trimmed).is_empty()
            {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn percent_decode_url_component(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Looks up an embedded `$redirect=` surrogate resource by canonical name or uBlock alias.
pub fn lookup_surrogate_resource(name: &str) -> Option<SurrogateResource> {
    let key = name.trim().to_ascii_lowercase();
    match key.as_str() {
        "noopjs" | "noop.js" => Some(SurrogateResource {
            name: "noopjs".into(),
            mime_type: "application/javascript".into(),
            body: "(function(){})();".into(),
            is_base64: false,
        }),
        "noopcss" | "noop.css" => Some(SurrogateResource {
            name: "noopcss".into(),
            mime_type: "text/css".into(),
            body: String::new(),
            is_base64: false,
        }),
        "1x1.gif" | "1x1-transparent.gif" => Some(SurrogateResource {
            name: "1x1.gif".into(),
            mime_type: "image/gif".into(),
            body: "R0lGODlhAQABAAAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw==".into(),
            is_base64: true,
        }),
        "noopmp4-1s" | "noop-1s.mp4" => Some(SurrogateResource {
            name: "noopmp4-1s".into(),
            mime_type: "video/mp4".into(),
            body: "AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDEAAAAIZnJlZQAAAAhtZGF0".into(),
            is_base64: true,
        }),
        "googlesyndication_adsbygoogle.js" | "googlesyndication.com/adsbygoogle.js" => {
            Some(SurrogateResource {
                name: "googlesyndication_adsbygoogle.js".into(),
                mime_type: "application/javascript".into(),
                body: "(function(){window.adsbygoogle=window.adsbygoogle||{loaded:true,push:function(o){if(o&&typeof o.callback==='function'){try{o.callback();}catch(_){}}return 0;}};})();".into(),
                is_base64: false,
            })
        }
        "google-analytics_analytics.js" | "google-analytics.com/analytics.js" => {
            Some(SurrogateResource {
                name: "google-analytics_analytics.js".into(),
                mime_type: "application/javascript".into(),
                body: "(function(){var noop=function(){};var ga=function(){var a=arguments[arguments.length-1];if(a&&typeof a.hitCallback==='function'){try{a.hitCallback();}catch(_){}}};ga.create=function(){return {get:noop,set:noop,send:noop};};ga.getByName=ga.create;ga.getAll=function(){return[];};ga.remove=noop;ga.loaded=true;window.ga=ga;})();".into(),
                is_base64: false,
            })
        }
        "abort-on-property-read" | "aopr" => Some(SurrogateResource {
            name: "abort-on-property-read".into(),
            mime_type: "application/javascript".into(),
            body: render_scriptlet("abort-on-property-read", &[]).unwrap_or_default(),
            is_base64: false,
        }),
        "set-constant" | "set" => Some(SurrogateResource {
            name: "set-constant".into(),
            mime_type: "application/javascript".into(),
            body: render_scriptlet("set-constant", &[]).unwrap_or_default(),
            is_base64: false,
        }),
        "json-prune" => Some(SurrogateResource {
            name: "json-prune".into(),
            mime_type: "application/javascript".into(),
            body: render_scriptlet("json-prune", &[]).unwrap_or_default(),
            is_base64: false,
        }),
        "no-fetch-if" => Some(SurrogateResource {
            name: "no-fetch-if".into(),
            mime_type: "application/javascript".into(),
            body: render_scriptlet("no-fetch-if", &[]).unwrap_or_default(),
            is_base64: false,
        }),
        _ => None,
    }
}

fn is_safe_style_declaration(decl: &str) -> bool {
    let trimmed = decl.trim();
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.chars().any(|c| c.is_control()) {
        return false;
    }
    if trimmed.contains(['{', '}', '\\']) || trimmed.contains("/*") {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    ![
        "</style",
        "<script",
        "javascript:",
        "expression(",
        "@import",
        "behavior:",
        "-moz-binding",
        "url(",
        "image-set(",
    ]
    .iter()
    .any(|bad| lower.contains(bad))
}

fn is_safe_js_property_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 256
        && path.split('.').all(|seg| {
            !seg.is_empty()
                && !matches!(seg, "__proto__" | "prototype" | "constructor")
                && seg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        })
}

/// Renders an executable JS scriptlet body from the embedded Singularity scriptlet catalogue.
pub fn render_scriptlet(name: &str, args: &[String]) -> Option<String> {
    let norm = name
        .trim()
        .trim_end_matches(".js")
        .to_ascii_lowercase();
    match norm.as_str() {
        "abort-on-property-read" | "aopr" => {
            let raw_prop = args.first().map(String::as_str).unwrap_or("");
            if !raw_prop.is_empty() && !is_safe_js_property_path(raw_prop) {
                return None;
            }
            let prop = js_escape_string(raw_prop);
            Some(format!(
                "(function(){{var p='{prop}';if(!p)return;var m='SingularityAbort_'+Math.random().toString(36).slice(2);var parts=p.split('.');var cur=window;for(var i=0;i<parts.length-1;i++){{cur=cur[parts[i]];if(!cur)return;}}Object.defineProperty(cur,parts[parts.length-1],{{get:function(){{throw new ReferenceError(m);}},set:function(){{}}}});}})();"
            ))
        }
        "set-constant" | "set" => {
            let raw_prop = args.first().map(String::as_str).unwrap_or("");
            if !raw_prop.is_empty() && !is_safe_js_property_path(raw_prop) {
                return None;
            }
            let prop = js_escape_string(raw_prop);
            let raw_val = args.get(1).map(String::as_str).unwrap_or("undefined");
            let js_val = match raw_val {
                "true" => "true".to_string(),
                "false" => "false".to_string(),
                "null" => "null".to_string(),
                "undefined" => "undefined".to_string(),
                "noopFunc" => "function(){}".to_string(),
                "trueFunc" => "function(){return true;}".to_string(),
                "falseFunc" => "function(){return false;}".to_string(),
                "emptyArr" => "[]".to_string(),
                "emptyObj" => "{}".to_string(),
                "''" | "" => "''".to_string(),
                other if other.parse::<f64>().is_ok_and(|v| v.is_finite()) => other.to_string(),
                other => format!("'{}'", js_escape_string(other)),
            };
            Some(format!(
                "(function(){{var p='{prop}';if(!p)return;var parts=p.split('.');var cur=window;for(var i=0;i<parts.length-1;i++){{if(cur[parts[i]]==null)cur[parts[i]]={{}};cur=cur[parts[i]];}}Object.defineProperty(cur,parts[parts.length-1],{{value:{js_val},writable:false,configurable:true}});}})();"
            ))
        }
        "json-prune" => {
            let raw_props = args.first().map(String::as_str).unwrap_or("");
            if !raw_props.is_empty() && !raw_props.split_whitespace().all(is_safe_js_property_path) {
                return None;
            }
            let props = js_escape_string(raw_props);
            Some(format!(
                "(function(){{var keys='{props}'.split(/\\s+/).filter(Boolean);if(!keys.length)return;var orig=JSON.parse;JSON.parse=function(){{var obj=orig.apply(this,arguments);if(obj&&typeof obj==='object'){{for(var i=0;i<keys.length;i++){{var segs=keys[i].split('.');var c=obj;for(var j=0;j<segs.length-1&&c;j++)c=c[segs[j]];if(c&&segs.length)delete c[segs[segs.length-1]];}}}}return obj;}};}})();"
            ))
        }
        "no-fetch-if" => {
            let needle = js_escape_string(args.first().map(String::as_str).unwrap_or(""));
            Some(format!(
                "(function(){{var needle='{needle}';var orig=window.fetch;if(!orig)return;window.fetch=function(input,init){{var u=typeof input==='string'?input:(input&&input.url)||'';if(!needle||u.indexOf(needle)!==-1){{return Promise.resolve(new Response('',{{status:200}}));}}return orig.apply(this,arguments);}};}})();"
            ))
        }
        "noopjs" | "noop" => Some("(function(){})();".into()),
        _ => None,
    }
}

fn js_escape_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\0' => out.push_str("\\u0000"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '/' => out.push_str("\\/"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

fn canonical_network_rule_key(rule_body: &str) -> String {
    rule_body.trim().to_ascii_lowercase()
}

fn skip_regex_literal(bytes: &[u8], open_slash: usize) -> Option<usize> {
    if bytes.get(open_slash) != Some(&b'/') {
        return None;
    }
    let mut i = open_slash + 1;
    let mut escaped = false;
    let mut in_char_class = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        match b {
            b'\\' => escaped = true,
            b'[' if !in_char_class => in_char_class = true,
            b']' if in_char_class => in_char_class = false,
            b'/' if !in_char_class => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_network_rule_and_options(rule: &str) -> Option<(&str, &str)> {
    let bytes = rule.as_bytes();
    // Handle leading regex pattern rules `/.../` or `@@/.../` (with optional `$options`).
    let pat_start = if rule.starts_with("@@") { 2 } else { 0 };
    if bytes.get(pat_start) == Some(&b'/') {
        if let Some(close_slash) = skip_regex_literal(bytes, pat_start) {
            if close_slash + 1 == bytes.len() {
                return None;
            }
            if bytes[close_slash + 1] == b'$' {
                let body = &rule[..close_slash + 1];
                let opts = &rule[close_slash + 2..];
                return if opts.is_empty() {
                    None
                } else {
                    Some((body, opts))
                };
            }
        }
    }

    // Find the option separator `$`, skipping `$` inside regex option values (`=/.../` or `=~/.../`).
    let mut last_sep: Option<usize> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            last_sep = Some(i);
            i += 1;
            continue;
        }
        if last_sep.is_some() && bytes[i] == b'=' {
            let regex_start = if bytes.get(i + 1) == Some(&b'/') {
                Some(i + 1)
            } else if bytes.get(i + 1) == Some(&b'~') && bytes.get(i + 2) == Some(&b'/') {
                Some(i + 2)
            } else {
                None
            };
            if let Some(open_slash) = regex_start {
                if let Some(close_slash) = skip_regex_literal(bytes, open_slash) {
                    i = close_slash + 1;
                    continue;
                } else {
                    // Unclosed regex inside options: keep current `last_sep` so option parser
                    // rejects the malformed rule rather than splitting on a `$` inside it.
                    break;
                }
            }
        }
        i += 1;
    }

    let idx = last_sep?;
    let body = &rule[..idx];
    let opts = &rule[idx + 1..];
    if opts.is_empty() {
        return None;
    }
    Some((body, opts))
}

fn parse_cosmetic_domains(dom_part: &str) -> (Vec<String>, Vec<String>) {
    let mut inc = Vec::new();
    let mut exc = Vec::new();
    for raw in dom_part.split(',') {
        let d = raw.trim().to_ascii_lowercase();
        if d.is_empty() {
            continue;
        }
        if let Some(neg) = d.strip_prefix('~') {
            if !neg.is_empty() {
                exc.push(neg.trim_end_matches('.').to_string());
            }
        } else {
            inc.push(d.trim_end_matches('.').to_string());
        }
    }
    (inc, exc)
}

fn cosmetic_domains_match(
    include_domains: &[String],
    exclude_domains: &[String],
    host_hierarchy: &[&str],
) -> bool {
    if exclude_domains
        .iter()
        .any(|d| host_hierarchy.contains(&d.as_str()))
    {
        return false;
    }
    if include_domains.is_empty() {
        return true;
    }
    include_domains
        .iter()
        .any(|d| host_hierarchy.contains(&d.as_str()))
}

fn split_scriptlet_args(inner: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == ',' {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() || !out.is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn contains_procedural_operator(sel: &str) -> bool {
    sel.contains(":has-text(")
        || sel.contains(":upward(")
        || sel.contains(":style(")
        || sel.contains(":remove()")
}

fn parse_procedural_selector(raw: &str) -> Option<ProceduralCosmeticRule> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let op_markers = [":has-text(", ":upward(", ":style(", ":remove()"];
    let first_op_pos = op_markers
        .iter()
        .filter_map(|m| trimmed.find(m))
        .min()?;
    let base_selector = trimmed[..first_op_pos].trim().to_string();
    let mut rest = &trimmed[first_op_pos..];
    let mut operators = Vec::new();

    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix(":remove()") {
            operators.push(ProceduralOperator::Remove);
            rest = after.trim_start();
        } else if let Some(after) = rest.strip_prefix(":has-text(") {
            let (arg, tail) = take_balanced_paren_arg(after)?;
            operators.push(ProceduralOperator::HasText(arg));
            rest = tail.trim_start();
        } else if let Some(after) = rest.strip_prefix(":upward(") {
            let (arg, tail) = take_balanced_paren_arg(after)?;
            operators.push(ProceduralOperator::Upward(arg));
            rest = tail.trim_start();
        } else if let Some(after) = rest.strip_prefix(":style(") {
            let (arg, tail) = take_balanced_paren_arg(after)?;
            operators.push(ProceduralOperator::Style(arg));
            rest = tail.trim_start();
        } else {
            // Skip ahead to next procedural marker if chained combinators appear
            if let Some(next_pos) = op_markers.iter().filter_map(|m| rest.find(m)).min() {
                if next_pos == 0 {
                    break;
                }
                rest = &rest[next_pos..];
            } else {
                break;
            }
        }
    }

    if operators.is_empty() {
        return None;
    }

    Some(ProceduralCosmeticRule {
        base_selector,
        operators,
        raw_selector: trimmed.to_string(),
    })
}

fn take_balanced_paren_arg(s: &str) -> Option<(String, &str)> {
    let mut depth = 1i32;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((s[..idx].to_string(), &s[idx + 1..]));
                }
            }
            _ => {}
        }
    }
    None
}

fn is_safe_procedural_raw_selector(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(|c| c.is_control()) {
        return false;
    }
    if trimmed.contains(['{', '}', '\\']) || trimmed.contains("/*") {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    ![
        "</style",
        "<script",
        "javascript:",
        "expression(",
        "@import",
        "behavior:",
        "-moz-binding",
        "url(",
        "image-set(",
    ]
    .iter()
    .any(|bad| lower.contains(bad))
}

#[allow(clippy::type_complexity)]
fn parse_csp_or_rp_target(
    cleaned_body: &str,
) -> Option<(Option<String>, Option<(String, bool)>, Option<String>)> {
    if let Some(dom_part) = cleaned_body.strip_prefix("||") {
        let trimmed = dom_part.trim();
        if trimmed.is_empty() {
            return None;
        }
        let Some(idx) = trimmed.find(['/', '^']) else {
            let d = trimmed.trim_end_matches('.').to_ascii_lowercase();
            return (!d.is_empty()).then_some((Some(d), None, None));
        };
        let d = trimmed[..idx].trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() {
            return None;
        }
        let tail = &trimmed[idx..];
        let path_part = if let Some(after_caret) = tail.strip_prefix('^') {
            if after_caret.is_empty() || after_caret == "*" {
                return Some((Some(d), None, None));
            }
            after_caret
        } else {
            tail
        };
        if path_part.starts_with('/') || path_part.starts_with('?') {
            let require_sep = path_part.ends_with('^');
            let cleaned_path = path_part.trim_end_matches('^').to_ascii_lowercase();
            if cleaned_path == "/" && !require_sep {
                return Some((Some(d), None, None));
            }
            return Some((Some(d), Some((cleaned_path, require_sep)), None));
        }
        return None;
    }
    if !cleaned_body.is_empty() && cleaned_body != "*" {
        Some((None, None, Some(cleaned_body.to_ascii_lowercase())))
    } else {
        Some((None, None, None))
    }
}

#[allow(clippy::too_many_arguments)]
fn csp_or_rp_matches(
    domain_anchor: &Option<String>,
    path_prefix: &Option<(String, bool)>,
    url_pattern: &Option<String>,
    options: &RuleOptions,
    hierarchy: &[&str],
    url_lower: &str,
    req_path_lower: &str,
    is_third_party: bool,
    resource_type: NetworkResourceType,
    fp_hierarchy: &[&str],
) -> bool {
    if !options.matches(is_third_party, resource_type, fp_hierarchy) {
        return false;
    }
    if let Some(ref anchor) = domain_anchor {
        if !hierarchy.contains(&anchor.as_str()) {
            return false;
        }
    }
    if let Some((ref prefix, require_sep)) = path_prefix {
        if !req_path_lower.starts_with(prefix.as_str()) {
            return false;
        }
        if *require_sep {
            if let Some(&b) = req_path_lower.as_bytes().get(prefix.len()) {
                if !is_abp_separator(b) {
                    return false;
                }
            }
        }
    }
    if let Some(ref pat) = url_pattern {
        if !url_lower.contains(pat.as_str()) {
            return false;
        }
    }
    true
}

enum ParsedDomainRule {
    DomainOnly(String, RuleOptions),
    DomainPath(String, DomainPathRule),
}

/// Parses the body after `||` or `@@||` into a pure domain rule or a domain+path rule
/// without cloning `RuleOptions`.
fn parse_domain_anchored_rule(raw: &str, options: RuleOptions) -> Option<ParsedDomainRule> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let first_delim = trimmed.find(['/', '^']);
    match first_delim {
        None => {
            let domain = trimmed.trim_end_matches('.').to_ascii_lowercase();
            if domain.is_empty() {
                None
            } else {
                Some(ParsedDomainRule::DomainOnly(domain, options))
            }
        }
        Some(idx) => {
            let domain = trimmed[..idx].trim_end_matches('.').to_ascii_lowercase();
            if domain.is_empty() {
                return None;
            }
            let tail = &trimmed[idx..];
            let path_part = if let Some(after_caret) = tail.strip_prefix('^') {
                if after_caret.is_empty() || after_caret == "*" {
                    return Some(ParsedDomainRule::DomainOnly(domain, options));
                }
                after_caret
            } else {
                tail
            };

            if path_part.starts_with('/') || path_part.starts_with('?') {
                let require_separator_end = path_part.ends_with('^');
                let cleaned_path = path_part.trim_end_matches('^').to_ascii_lowercase();
                if cleaned_path == "/" && !require_separator_end {
                    return Some(ParsedDomainRule::DomainOnly(domain, options));
                }
                Some(ParsedDomainRule::DomainPath(
                    domain,
                    DomainPathRule {
                        path_prefix: cleaned_path,
                        require_separator_end,
                        options,
                    },
                ))
            } else {
                None
            }
        }
    }
}

#[inline]
pub(crate) fn to_ascii_lowercase_cow(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(s.to_ascii_lowercase())
    } else {
        Cow::Borrowed(s)
    }
}

#[inline]
pub(crate) fn host_is_or_subdomain(host_lower: &str, domain_lower: &str) -> bool {
    if host_lower.is_empty() || domain_lower.is_empty() {
        return false;
    }
    host_lower == domain_lower
        || (host_lower.len() > domain_lower.len()
            && host_lower.as_bytes()[host_lower.len() - domain_lower.len() - 1] == b'.'
            && host_lower.ends_with(domain_lower))
}

pub(crate) fn strip_url_scheme(input: &str) -> &str {
    if let Some((scheme, rest)) = input.split_once("://") {
        let valid_scheme = !scheme.is_empty()
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if valid_scheme {
            return rest;
        }
    }
    input.strip_prefix("//").unwrap_or(input)
}

pub(crate) fn normalize_host_cow(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Cow::Borrowed("");
    }
    let after_scheme = strip_url_scheme(trimmed);
    let authority = match after_scheme.find(['/', '\\', '?', '#']) {
        Some(idx) => &after_scheme[..idx],
        None => after_scheme,
    };
    // Strip RFC 3986 userinfo (`user:pass@host`) using the last `@`
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);

    let host_only = if let Some(rest) = host_port.strip_prefix('[') {
        match rest.split_once(']') {
            Some((ipv6, after)) if after.is_empty() || after.starts_with(':') => ipv6,
            _ => return Cow::Borrowed(""),
        }
    } else if let Some(first_colon) = host_port.find(':') {
        // Only strip `:port` when there is a single colon; preserve multi-colon unbracketed IPv6
        // or malformed hosts intact so IP/SSRF validation never truncates e.g. `fe80::1` to `fe80`.
        if host_port.rfind(':') == Some(first_colon) {
            &host_port[..first_colon]
        } else {
            host_port
        }
    } else {
        host_port
    };

    let cleaned = host_only.trim().trim_end_matches('.');
    if cleaned.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Cow::Borrowed("");
    }
    to_ascii_lowercase_cow(cleaned)
}

pub(crate) fn normalize_host(raw: &str) -> String {
    normalize_host_cow(raw).into_owned()
}

pub(crate) fn extract_url_host_lower(url: &str) -> String {
    normalize_host(url)
}

fn host_matches_domain(host_lower: &str, rule_domain: &str) -> bool {
    let norm = normalize_host_cow(rule_domain);
    if norm.is_empty() {
        return false;
    }
    host_is_or_subdomain(host_lower, &norm)
}

fn extract_url_path_lower(url_lower: &str) -> std::borrow::Cow<'_, str> {
    let after_scheme = strip_url_scheme(url_lower);
    match after_scheme.find(['/', '\\', '?', '#']) {
        Some(idx) => {
            let slice = &after_scheme[idx..];
            if slice.contains('\\') {
                std::borrow::Cow::Owned(slice.replace('\\', "/"))
            } else {
                std::borrow::Cow::Borrowed(slice)
            }
        }
        None => std::borrow::Cow::Borrowed("/"),
    }
}

fn public_suffix_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| MULTI_LABEL_PUBLIC_SUFFIXES.iter().copied().collect())
}

fn global_tracking_params_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| GLOBAL_TRACKING_QUERY_PARAMS.iter().copied().collect())
}

fn domain_scoped_tracking_map() -> &'static HashMap<&'static str, &'static [&'static str]> {
    static MAP: OnceLock<HashMap<&'static str, &'static [&'static str]>> = OnceLock::new();
    MAP.get_or_init(|| DOMAIN_SCOPED_TRACKING_PARAMS.iter().copied().collect())
}

#[inline]
fn is_global_tracking_param(key: &str) -> bool {
    if !key.is_ascii() || key.len() > 64 {
        return false;
    }
    let set = global_tracking_params_set();
    if !key.bytes().any(|b| b.is_ascii_uppercase()) {
        return set.contains(key);
    }
    let mut buf = [0u8; 64];
    for (dst, &b) in buf.iter_mut().zip(key.as_bytes()) {
        *dst = b.to_ascii_lowercase();
    }
    std::str::from_utf8(&buf[..key.len()])
        .ok()
        .is_some_and(|lower| set.contains(lower))
}

#[inline]
fn is_multi_label_public_suffix(candidate: &str) -> bool {
    candidate.as_bytes().contains(&b'.') && public_suffix_set().contains(candidate)
}

/// Public helper checking whether two hostnames share the same registrable site (eTLD+1).
pub fn same_site_hosts(a: &str, b: &str) -> bool {
    same_site(&normalize_host_cow(a), &normalize_host_cow(b))
}

fn same_site(a: &str, b: &str) -> bool {
    let norm_a = a.trim().trim_end_matches('.');
    let norm_b = b.trim().trim_end_matches('.');
    if norm_a.is_empty() || norm_b.is_empty() {
        return false;
    }
    if norm_a == norm_b {
        return true;
    }
    let reg_a = registrable_suffix(norm_a);
    let reg_b = registrable_suffix(norm_b);
    !reg_a.is_empty() && reg_a == reg_b
}

/// Extracts the normalized registrable domain (eTLD+1) from a hostname or URL.
pub fn extract_etld_plus_one(host_or_url: &str) -> String {
    let host = normalize_host_cow(host_or_url);
    registrable_suffix(&host).to_string()
}

/// Computes the registrable domain (eTLD+1) using a multi-label Public Suffix table
/// (covering ccSLDs like `.co.uk`, `.com.au`, `.co.jp` and private hosting suffixes like
/// `.github.io`, `.pages.dev`, `.vercel.app`, `.amazonaws.com`, `.cloudfront.net`, etc.).
pub(crate) fn registrable_suffix(host: &str) -> &str {
    let h = host.trim_end_matches('.');
    if h.is_empty() || h.parse::<IpAddr>().is_ok() {
        return h;
    }
    if is_multi_label_public_suffix(h) {
        return h;
    }

    let bytes = h.as_bytes();
    for (dot_idx, &b) in bytes.iter().enumerate() {
        if b == b'.' && dot_idx + 1 < bytes.len() {
            let suffix = &h[dot_idx + 1..];
            if is_multi_label_public_suffix(suffix) {
                let prefix = &h[..dot_idx];
                return match prefix.rfind('.') {
                    Some(prev_dot) => &h[prev_dot + 1..],
                    None => h,
                };
            }
        }
    }

    let mut dots = h.rmatch_indices('.');
    let _last = dots.next();
    match dots.next() {
        Some((idx, _)) => &h[idx + 1..],
        None => h,
    }
}

const INLINE_HIERARCHY_CAP: usize = 8;

/// Stack-backed domain suffix hierarchy (zero heap allocation for hostnames with <= 8 labels).
pub(crate) struct DomainHierarchy<'a> {
    inline: [&'a str; INLINE_HIERARCHY_CAP],
    len: usize,
    overflow: Option<Vec<&'a str>>,
}

impl<'a> DomainHierarchy<'a> {
    pub(crate) fn from_host(host: &'a str) -> Self {
        let mut h = Self {
            inline: [""; INLINE_HIERARCHY_CAP],
            len: 0,
            overflow: None,
        };
        if host.is_empty() {
            return h;
        }
        h.push(host);
        let bytes = host.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'.' && idx + 1 < bytes.len() {
                h.push(&host[idx + 1..]);
            }
        }
        h
    }

    #[inline]
    fn push(&mut self, slice: &'a str) {
        if let Some(ref mut vec) = self.overflow {
            vec.push(slice);
        } else if self.len < INLINE_HIERARCHY_CAP {
            self.inline[self.len] = slice;
            self.len += 1;
        } else {
            let mut vec = Vec::with_capacity(INLINE_HIERARCHY_CAP * 2);
            vec.extend_from_slice(&self.inline);
            vec.push(slice);
            self.overflow = Some(vec);
        }
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[&'a str] {
        match self.overflow {
            Some(ref vec) => vec.as_slice(),
            None => &self.inline[..self.len],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_public_suffix_same_site_distinguishes_independent_tenants() {
        assert!(!same_site("bank.co.uk", "tracker.co.uk"));
        assert!(same_site("cdn.bank.co.uk", "www.bank.co.uk"));
        assert!(!same_site("shop.com.au", "ads.com.au"));
        assert!(!same_site("site-a.co.jp", "site-b.co.jp"));
        assert!(!same_site("a.com.br", "b.com.br"));
        assert!(!same_site("a.co.nz", "b.co.nz"));
        assert!(!same_site("a.co.za", "b.co.za"));
        assert!(!same_site("a.com.cn", "b.com.cn"));
        assert!(!same_site("a.co.in", "b.co.in"));
        assert!(!same_site("a.co.kr", "b.co.kr"));

        assert!(!same_site("alice.github.io", "bob.github.io"));
        assert!(same_site("docs.alice.github.io", "alice.github.io"));
        assert!(!same_site("app1.vercel.app", "app2.vercel.app"));
        assert!(!same_site("site1.pages.dev", "site2.pages.dev"));
        assert!(!same_site("site1.netlify.app", "site2.netlify.app"));
        assert!(!same_site("d1.cloudfront.net", "d2.cloudfront.net"));
        assert!(!same_site("bucket1.s3.amazonaws.com", "bucket2.s3.amazonaws.com"));
        assert!(!same_site("blog1.blogspot.com", "blog2.blogspot.com"));
        assert!(!same_site("app1.workers.dev", "app2.workers.dev"));
        assert!(!same_site("app1.firebaseapp.com", "app2.firebaseapp.com"));
        assert!(!same_site("app1.web.app", "app2.web.app"));
        assert!(!same_site("app1.azurewebsites.net", "app2.azurewebsites.net"));
    }

    #[test]
    fn test_third_party_ping_blocked_across_multi_label_psl() {
        let engine = UBlockNetworkEngine::default();
        assert_eq!(
            engine.evaluate_request(
                "https://tracker.co.uk/beacon",
                "tracker.co.uk",
                "shop.co.uk",
                NetworkResourceType::PingBeacon,
            ),
            FilterDecision::BlockedBeaconOrPing
        );
        assert_eq!(
            engine.evaluate_request(
                "https://evil.github.io/collect",
                "evil.github.io",
                "victim.github.io",
                NetworkResourceType::PingBeacon,
            ),
            FilterDecision::BlockedBeaconOrPing
        );
        assert_eq!(
            engine.evaluate_request(
                "https://api.shop.co.uk/beacon",
                "api.shop.co.uk",
                "www.shop.co.uk",
                NetworkResourceType::PingBeacon,
            ),
            FilterDecision::Allow
        );
    }

    #[test]
    fn test_domain_path_rules_do_not_truncate_to_entire_domain() {
        let mut engine = UBlockNetworkEngine::new();
        engine.load_filter_list(
            r#"
            ||example.org/ads/banner.js
            ||cdn.example.net/track^$script
            @@||example.org/ads/banner.js?allow=1
            "#,
        );

        assert!(matches!(
            engine.evaluate_request(
                "https://example.org/ads/banner.js",
                "example.org",
                "news.test",
                NetworkResourceType::Script,
            ),
            FilterDecision::BlockedByPatternRule(_)
        ));
        assert!(matches!(
            engine.evaluate_request(
                "https://example.org/ads/banner.js?allow=1",
                "example.org",
                "news.test",
                NetworkResourceType::Script,
            ),
            FilterDecision::AllowByExceptionRule(_)
        ));
        assert_eq!(
            engine.evaluate_request(
                "https://example.org/app/main.js",
                "example.org",
                "news.test",
                NetworkResourceType::Script,
            ),
            FilterDecision::Allow
        );
        assert!(matches!(
            engine.evaluate_request(
                "https://sub.cdn.example.net/track?id=1",
                "sub.cdn.example.net",
                "news.test",
                NetworkResourceType::Script,
            ),
            FilterDecision::BlockedByPatternRule(_)
        ));
        assert_eq!(
            engine.evaluate_request(
                "https://sub.cdn.example.net/tracker_docs.js",
                "sub.cdn.example.net",
                "news.test",
                NetworkResourceType::Script,
            ),
            FilterDecision::Allow
        );
    }

    #[test]
    fn test_advanced_ublock_options_domain_badfilter_important_csp_removeparam_redirect() {
        let mut engine = UBlockNetworkEngine::new();
        let stats = engine.load_filter_list_text(
            r#"
            ||ads.scoped.test^$domain=news.test|~vip.news.test
            ||legacy-tracker.test^
            ||legacy-tracker.test^$badfilter
            @@||override.test^
            ||override.test^$important
            ||cdn.ads.test/adsbygoogle.js$script,redirect=googlesyndication_adsbygoogle.js
            ||strict-site.test^$csp=script-src 'self'
            ||shop.test^$removeparam=ref_code
            "#,
        );
        assert!(stats.total_added >= 8);
        assert_eq!(stats.badfilter_rules_added, 1);
        assert_eq!(stats.csp_rules_added, 1);
        assert_eq!(stats.removeparam_rules_added, 1);
        assert_eq!(stats.redirect_rules_added, 1);

        // $domain= scoping + exclusion
        assert!(matches!(
            engine.evaluate_request(
                "https://ads.scoped.test/a.js",
                "ads.scoped.test",
                "news.test",
                NetworkResourceType::Script
            ),
            FilterDecision::BlockedByDomainRule(_)
        ));
        assert_eq!(
            engine.evaluate_request(
                "https://ads.scoped.test/a.js",
                "ads.scoped.test",
                "vip.news.test",
                NetworkResourceType::Script
            ),
            FilterDecision::Allow
        );
        assert_eq!(
            engine.evaluate_request(
                "https://ads.scoped.test/a.js",
                "ads.scoped.test",
                "other.test",
                NetworkResourceType::Script
            ),
            FilterDecision::Allow
        );

        // $badfilter disables previous blocking rule
        assert_eq!(
            engine.evaluate_request(
                "https://legacy-tracker.test/p.js",
                "legacy-tracker.test",
                "site.test",
                NetworkResourceType::Script
            ),
            FilterDecision::Allow
        );

        // $important beats @@ exception
        assert!(matches!(
            engine.evaluate_request(
                "https://override.test/s.js",
                "override.test",
                "site.test",
                NetworkResourceType::Script
            ),
            FilterDecision::BlockedByDomainRule(_)
        ));

        // $redirect= returns surrogate resource
        let redir_eval = engine.evaluate_request_detailed(
            "https://cdn.ads.test/adsbygoogle.js",
            "cdn.ads.test",
            "blog.test",
            NetworkResourceType::Script,
        );
        assert!(matches!(
            redir_eval.decision,
            FilterDecision::BlockedByPatternRule(_)
        ));
        assert_eq!(
            redir_eval.redirect_resource.as_ref().map(|r| r.name.as_str()),
            Some("googlesyndication_adsbygoogle.js")
        );

        // $csp= injects header directives
        let csp_eval = engine.evaluate_request_detailed(
            "https://strict-site.test/",
            "strict-site.test",
            "strict-site.test",
            NetworkResourceType::MainFrameDocument,
        );
        assert_eq!(csp_eval.csp_directives, vec!["script-src 'self'"]);

        // $removeparam= strips configured parameter
        let rp_eval = engine.evaluate_request_detailed(
            "https://shop.test/item?id=7&ref_code=abc123",
            "shop.test",
            "shop.test",
            NetworkResourceType::MainFrameDocument,
        );
        assert_eq!(
            rp_eval.rewritten_url.as_deref(),
            Some("https://shop.test/item?id=7")
        );
    }

    #[test]
    fn test_cosmetic_procedural_scriptlets_and_validator() {
        let mut engine = UBlockNetworkEngine::new();
        engine.load_filter_list_text(
            r#"
            ##.global-ad-banner
            example.com##.site-popup
            example.com#@#.global-ad-banner
            example.com#?#article:has-text(Sponsored):upward(2):remove()
            example.com##.hero-ad:style(display: none !important)
            example.com##+js(abort-on-property-read, adBlockDetected)
            example.com##+js(set-constant, adsEnabled, false)
            "#,
        );

        let res = engine.cosmetic_resources_for_host("www.example.com");
        assert!(!res.css_selectors.contains(&".global-ad-banner".to_string()));
        assert!(res.css_selectors.contains(&".site-popup".to_string()));
        assert_eq!(res.procedural_rules.len(), 2);
        assert_eq!(res.procedural_rules[0].base_selector, "article");
        assert_eq!(res.procedural_rules[0].operators.len(), 3);
        assert_eq!(res.scriptlets.len(), 2);
        assert!(res.scriptlets[0]
            .resolved_source
            .as_deref()
            .unwrap()
            .contains("adBlockDetected"));
        assert!(res.scriptlets[1]
            .resolved_source
            .as_deref()
            .unwrap()
            .contains("false"));

        // Validator accepts safe selectors and rejects injection hazards
        assert!(UBlockNetworkEngine::validate_custom_cosmetic_selector("div.ad-slot > span[data-ad='1']").is_ok());
        assert!(UBlockNetworkEngine::validate_custom_cosmetic_selector("").is_err());
        assert!(UBlockNetworkEngine::validate_custom_cosmetic_selector("div { background: red }").is_err());
        assert!(UBlockNetworkEngine::validate_custom_cosmetic_selector("div</style><script>alert(1)</script>").is_err());
        assert!(UBlockNetworkEngine::validate_custom_cosmetic_selector("div[unclosed").is_err());
    }

    #[test]
    fn test_clearurls_120_plus_and_antibounce_debouncer() {
        assert!(UBlockNetworkEngine::tracking_param_count() >= 120);

        let amazon = "https://www.amazon.com/dp/B001?tag=aff-20&pf_rd_r=123&qid=999&color=black";
        assert_eq!(
            UBlockNetworkEngine::scrub_tracking_query_params(amazon),
            "https://www.amazon.com/dp/B001?color=black"
        );

        let yt = "https://www.youtube.com/watch?v=dQw4w9WgXcQ&si=abcdef123&pp=ygU";
        assert_eq!(
            UBlockNetworkEngine::scrub_tracking_query_params(yt),
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
        );

        let fb_bounce = "https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.org%2Fnews%3Fid%3D9%26fbclid%3D12345&h=AT0";
        assert_eq!(
            UBlockNetworkEngine::debounce_tracking_redirect(fb_bounce).as_deref(),
            Some("https://example.org/news?id=9")
        );

        let google_bounce = "https://www.google.com/url?q=https%3A%2F%2Fmullvad.net%2Fen%3Futm_source%3Dsearch&sa=U";
        assert_eq!(
            UBlockNetworkEngine::debounce_tracking_redirect(google_bounce).as_deref(),
            Some("https://mullvad.net/en")
        );

        let reddit_bounce = "https://out.reddit.com/t3_123?url=https%3A%2F%2Frust-lang.org%2F%3Futm_campaign%3Dshare";
        assert_eq!(
            UBlockNetworkEngine::debounce_tracking_redirect(reddit_bounce).as_deref(),
            Some("https://rust-lang.org/")
        );

        let click_bounce = "https://click.email.shop.test/track?dest=https%3A%2F%2Fshop.test%2Fdeal%3Fgclid%3Dxyz";
        assert_eq!(
            UBlockNetworkEngine::debounce_tracking_redirect(click_bounce).as_deref(),
            Some("https://shop.test/deal")
        );

        // Rejects javascript: bounce injection
        let xss_bounce = "https://l.facebook.com/l.php?u=javascript%3Aalert(1)";
        assert!(UBlockNetworkEngine::debounce_tracking_redirect(xss_bounce).is_none());
    }

    #[test]
    fn test_dynamic_matrix_site_policy_and_bounded_logger() {
        let mut engine = UBlockNetworkEngine::default();
        engine.dynamic_matrix_mut().enable_medium_mode();

        // Medium mode blocks arbitrary 3rd-party scripts
        assert!(matches!(
            engine.evaluate_request(
                "https://cdn.thirdparty.test/app.js",
                "cdn.thirdparty.test",
                "news.test",
                NetworkResourceType::Script
            ),
            FilterDecision::BlockedByDomainRule(_)
        ));

        // Per-site Noop relaxes dynamic block so non-tracker CDN is allowed
        engine.dynamic_matrix_mut().set_rule(
            "news.test",
            "cdn.thirdparty.test",
            DynamicResourceKind::All,
            DynamicRuleAction::Noop,
        );
        assert_eq!(
            engine.evaluate_request(
                "https://cdn.thirdparty.test/app.js",
                "cdn.thirdparty.test",
                "news.test",
                NetworkResourceType::Script
            ),
            FilterDecision::Allow
        );

        // Site Shields Policy: disabled shields allow trackers on that site
        engine.set_site_policy(
            "trusted.test",
            SiteShieldsPolicy {
                enabled: false,
                ..SiteShieldsPolicy::default()
            },
        );
        assert_eq!(
            engine.evaluate_request(
                "https://doubleclick.net/ad.js",
                "doubleclick.net",
                "trusted.test",
                NetworkResourceType::Script
            ),
            FilterDecision::Allow
        );

        // Bounded live logger cap 2000
        engine.set_logger_enabled(true);
        for i in 0..(MAX_SHIELD_LOG_EVENTS + 50) {
            let _ = engine.evaluate_request(
                &format!("https://example.org/res/{}", i),
                "example.org",
                "example.org",
                NetworkResourceType::Image,
            );
        }
        assert_eq!(engine.recent_log_events().len(), MAX_SHIELD_LOG_EVENTS);
        engine.clear_log();
        assert!(engine.recent_log_events().is_empty());
    }

    #[test]
    fn test_strip_ascii_prefix_ci_non_ascii_boundary_safe() {
        assert_eq!(
            strip_ascii_prefix_ci("DOMAIN=example.com", "domain="),
            Some("example.com")
        );
        // Multi-byte UTF-8 input where prefix_lower.len() lands mid-character must return None, not panic
        assert_eq!(strip_ascii_prefix_ci("\u{00E9}\u{00E9}\u{00E9}\u{00E9}", "domain="), None);
        let mut engine = UBlockNetworkEngine::new();
        let _ = engine.load_filter_list_text("example.com$\u{00E9}\u{00E9}\u{00E9}\u{00E9}");
    }

    #[test]
    fn test_scrub_tracking_query_params_preserves_google_accounts_oauth_flow() {
        let google_oauth = "https://accounts.google.com/o/oauth2/v2/auth?client_id=abc&ei=123&ved=456&sclient=oauth&utm_source=signin&continue=https%3A%2F%2Fmail.google.com";
        assert_eq!(
            UBlockNetworkEngine::scrub_tracking_query_params(google_oauth),
            google_oauth,
            "accounts.google.com OAuth/login query parameters must never be scrubbed"
        );

        let yt_accounts = "https://accounts.youtube.com/accounts/CheckConnection?ei=99&ved=88&gclid=77&pmpo=https%3A%2F%2Faccounts.google.com";
        assert_eq!(
            UBlockNetworkEngine::scrub_tracking_query_params(yt_accounts),
            yt_accounts,
            "accounts.youtube.com login check parameters must never be scrubbed"
        );

        // Regular Google Search URLs still strip tracking parameters as expected
        let google_search = "https://www.google.com/search?q=singularity&ei=abc&ved=def&sclient=gws-wiz";
        assert_eq!(
            UBlockNetworkEngine::scrub_tracking_query_params(google_search),
            "https://www.google.com/search?q=singularity"
        );
    }

    #[test]
    fn test_normalize_host_authority_confusion_and_cosmetic_scriptlet_hardening() {
        assert_eq!(
            normalize_host("https://google.com:x@malware.testing.google.test/drop.exe"),
            "malware.testing.google.test"
        );
        assert_eq!(
            normalize_host("https://sub.malware.testing.google.test?a=1"),
            "sub.malware.testing.google.test"
        );
        assert_eq!(
            normalize_host("https://malware.testing.google.test\\drop.exe"),
            "malware.testing.google.test"
        );
        assert_eq!(
            normalize_host("evil.test/go?next=https://safe.com"),
            "evil.test"
        );
        assert_eq!(normalize_host("https://user@[::1]:8443/path"), "::1");

        // Backslash path obfuscation must still match domain+path blocking rules
        let mut engine = UBlockNetworkEngine::new();
        engine.load_filter_list_text("||example.org/ads/banner.js");
        assert!(matches!(
            engine.evaluate_request(
                "https://example.org\\ads\\banner.js",
                "https://safe.com@example.org\\ads\\banner.js",
                "news.test",
                NetworkResourceType::Script,
            ),
            FilterDecision::BlockedByPatternRule(_)
        ));

        // Filter list parser rejects unsafe CSS selectors, CSS escapes, comments, and :style() injections
        let stats = engine.load_filter_list_text(
            r#"
            example.com##.legit-ad
            example.com##div { background: url(https://evil.test/x) }
            example.com##div\75rl(https://evil.test/x)
            example.com##div/*comment*/
            example.com##div:style(background: url(https://evil.test/exfil))
            example.com#?#div:style(background: image-set(https://evil.test/exfil))
            "#,
        );
        assert_eq!(stats.cosmetic_rules_added, 1);
        assert_eq!(stats.procedural_rules_added, 0);

        // render_scriptlet rejects prototype traversal, quotes non-finite floats, and escapes </script>
        assert!(render_scriptlet("set-constant", &["__proto__.polluted".into(), "true".into()]).is_none());
        assert!(render_scriptlet("abort-on-property-read", &["constructor.prototype".into()]).is_none());
        assert!(render_scriptlet("json-prune", &["a.__proto__.b".into()]).is_none());

        let inf_js = render_scriptlet("set-constant", &["adsFlag".into(), "inf".into()]).unwrap();
        assert!(inf_js.contains("value:'inf'"));
        let nan_js = render_scriptlet("set-constant", &["adsFlag".into(), "NaN".into()]).unwrap();
        assert!(nan_js.contains("value:'NaN'"));

        let xss_js = render_scriptlet("no-fetch-if", &["</script><img src=\"x\">\u{2028}".into()]).unwrap();
        assert!(!xss_js.contains("</script>"));
        assert!(xss_js.contains("\\u003c\\/script\\u003e"));
        assert!(xss_js.contains("\\u2028"));
    }

    #[test]
    fn test_removeparam_exceptions_wildcard_and_specific() {
        let mut engine = UBlockNetworkEngine::new();
        engine.load_filter_list_text(
            r#"
            ||shop.test^$removeparam=ref_code
            @@||shop.test^$removeparam=ref_code
            ||shop.test^$removeparam=utm_source
            ||oauth.bank.test^$removeparam=state
            @@||oauth.bank.test^$removeparam
            "#,
        );

        // Specific `@@||shop.test^$removeparam=ref_code` must exempt `ref_code` instead of removing it
        let shop_eval = engine.evaluate_request_detailed(
            "https://shop.test/item?id=7&ref_code=abc123",
            "shop.test",
            "shop.test",
            NetworkResourceType::MainFrameDocument,
        );
        assert_eq!(shop_eval.decision, FilterDecision::Allow);
        assert_eq!(shop_eval.rewritten_url, None);

        // Non-exempted `utm_source` is still stripped while exempted `ref_code` is preserved
        let shop_mixed = engine.evaluate_request_detailed(
            "https://shop.test/item?id=7&ref_code=abc123&utm_source=newsletter",
            "shop.test",
            "shop.test",
            NetworkResourceType::MainFrameDocument,
        );
        assert_eq!(
            shop_mixed.rewritten_url.as_deref(),
            Some("https://shop.test/item?id=7&ref_code=abc123")
        );

        // Wildcard `@@||oauth.bank.test^$removeparam` must disable all param removal on oauth.bank.test
        let oauth_eval = engine.evaluate_request_detailed(
            "https://oauth.bank.test/authorize?state=xyz&client_id=42&code=secret",
            "oauth.bank.test",
            "oauth.bank.test",
            NetworkResourceType::MainFrameDocument,
        );
        assert_eq!(oauth_eval.decision, FilterDecision::Allow);
        assert_eq!(oauth_eval.rewritten_url, None);
    }

    #[test]
    fn test_unsupported_modifiers_ignored_and_regex_option_splitting() {
        let mut engine = UBlockNetworkEngine::default();
        engine.load_filter_list_text(
            r#"
            @@||doubleclick.net^$elemhide
            @@||doubleclick.net^$generichide
            @@||doubleclick.net^$specifichide
            ||example.com^$popup
            ||example.com^$popunder
            ||example.com^$media
            ||example.com^$font
            ||example.com^$object
            ||example.com^$denyallow=safe.test
            ||example.com^$to=safe.test
            ||example.com^$header=x-ad:1
            ||example.org^$removeparam=/^utm_.*$/
            ||path.test/a/b/c$removeparam=/^track_[0-9]+$/i,domain=path.test
            ||malformed.test^$removeparam=/^unclosed$
            ||csp-exempt.test^$csp=script-src 'none'
            @@||csp-exempt.test^$csp
            ||csp-bare-block.test^$csp
            "#,
        );

        // Cosmetic exception modifiers (`$elemhide`, `$generichide`, `$specifichide`) must NOT become global network exceptions
        assert!(matches!(
            engine.evaluate_request(
                "https://doubleclick.net/ad.js",
                "doubleclick.net",
                "news.test",
                NetworkResourceType::Script,
            ),
            FilterDecision::BlockedByDomainRule(_)
        ));

        // Unsupported blocking modifiers (`$popup`, `$media`, etc.) must NOT widen into blocking MainFrameDocument
        assert_eq!(
            engine.evaluate_request(
                "https://example.com/",
                "example.com",
                "example.com",
                NetworkResourceType::MainFrameDocument,
            ),
            FilterDecision::Allow
        );

        // `$removeparam=/^utm_.*$/` must NOT split on the `$` inside the regex or block example.org
        let regex_rp = engine.evaluate_request_detailed(
            "https://example.org/article?utm_source=x&id=1",
            "example.org",
            "example.org",
            NetworkResourceType::MainFrameDocument,
        );
        assert_eq!(regex_rp.decision, FilterDecision::Allow);
        assert_eq!(
            regex_rp.rewritten_url.as_deref(),
            Some("https://example.org/article?id=1")
        );

        // Odd number of slashes in URL path + case-insensitive regex + trailing `,domain=` option
        let path_rp = engine.evaluate_request_detailed(
            "https://path.test/a/b/c?TRACK_42=1&keep=yes",
            "path.test",
            "path.test",
            NetworkResourceType::MainFrameDocument,
        );
        assert_eq!(path_rp.decision, FilterDecision::Allow);
        assert_eq!(
            path_rp.rewritten_url.as_deref(),
            Some("https://path.test/a/b/c?keep=yes")
        );

        // Unclosed regex inside `$removeparam` must be safely ignored, never blocking the whole domain
        assert_eq!(
            engine.evaluate_request(
                "https://malformed.test/",
                "malformed.test",
                "malformed.test",
                NetworkResourceType::MainFrameDocument,
            ),
            FilterDecision::Allow
        );

        // Bare `@@...$csp` exempts all CSP directives; bare blocking `$csp` is a safe no-op
        let csp_exempt = engine.evaluate_request_detailed(
            "https://csp-exempt.test/",
            "csp-exempt.test",
            "csp-exempt.test",
            NetworkResourceType::MainFrameDocument,
        );
        assert_eq!(csp_exempt.decision, FilterDecision::Allow);
        assert!(csp_exempt.csp_directives.is_empty());

        let csp_bare_block = engine.evaluate_request_detailed(
            "https://csp-bare-block.test/",
            "csp-bare-block.test",
            "csp-bare-block.test",
            NetworkResourceType::MainFrameDocument,
        );
        assert_eq!(csp_bare_block.decision, FilterDecision::Allow);
        assert!(csp_bare_block.csp_directives.is_empty());

        // Direct checks on `split_network_rule_and_options`
        assert_eq!(
            split_network_rule_and_options("||example.org^$removeparam=/^utm_.*$/"),
            Some(("||example.org^", "removeparam=/^utm_.*$/"))
        );
        assert_eq!(
            split_network_rule_and_options("||example.org^$removeparam=/^a\\/b$/,domain=x.test"),
            Some(("||example.org^", "removeparam=/^a\\/b$/,domain=x.test"))
        );
        assert_eq!(
            split_network_rule_and_options("/^https?:\\/\\/ads\\.test\\/.*$/"),
            None
        );
        assert_eq!(
            split_network_rule_and_options("@@/^https?:\\/\\/ads\\.test\\/.*$/$script"),
            Some(("@@/^https?:\\/\\/ads\\.test\\/.*$/", "script"))
        );
        assert_eq!(
            split_network_rule_and_options("/pagead/js/adsbygoogle.js$script"),
            Some(("/pagead/js/adsbygoogle.js", "script"))
        );
    }

    #[test]
    fn test_shields_off_disables_csp_and_removeparam() {
        let mut engine = UBlockNetworkEngine::new();
        engine.load_filter_list_text(
            r#"
            ||trusted.test^$csp=script-src 'none'
            ||trusted.test^$removeparam=ref
            ||offlevel.test^$csp=default-src 'self'
            ||offlevel.test^$removeparam=utm_source
            "#,
        );

        // Sanity check: active before disabling Shields
        let before = engine.evaluate_request_detailed(
            "https://trusted.test/page?id=1&ref=promo",
            "trusted.test",
            "trusted.test",
            NetworkResourceType::MainFrameDocument,
        );
        assert_eq!(before.csp_directives, vec!["script-src 'none'"]);
        assert_eq!(
            before.rewritten_url.as_deref(),
            Some("https://trusted.test/page?id=1")
        );

        // Disable Shields (`enabled: false`) on trusted.test
        engine.set_site_policy(
            "trusted.test",
            SiteShieldsPolicy {
                enabled: false,
                ..SiteShieldsPolicy::default()
            },
        );
        let disabled = engine.evaluate_request_detailed(
            "https://trusted.test/page?id=1&ref=promo",
            "trusted.test",
            "trusted.test",
            NetworkResourceType::MainFrameDocument,
        );
        assert_eq!(disabled.decision, FilterDecision::Allow);
        assert!(disabled.csp_directives.is_empty());
        assert!(disabled.rewritten_url.is_none());

        // Set `adblock_level: AdblockLevel::Off` on offlevel.test
        engine.set_site_policy(
            "offlevel.test",
            SiteShieldsPolicy {
                enabled: true,
                adblock_level: AdblockLevel::Off,
                ..SiteShieldsPolicy::default()
            },
        );
        let level_off = engine.evaluate_request_detailed(
            "https://offlevel.test/page?id=2&utm_source=mail",
            "offlevel.test",
            "offlevel.test",
            NetworkResourceType::MainFrameDocument,
        );
        assert_eq!(level_off.decision, FilterDecision::Allow);
        assert!(level_off.csp_directives.is_empty());
        assert!(level_off.rewritten_url.is_none());
    }

    #[test]
    fn test_opt01_substring_index_parity_with_linear_scan_3000_rules() {
        let mut engine = UBlockNetworkEngine::new();
        let mut rules = String::with_capacity(128 * 1024);

        // Mix of early short (<4 bytes), long, overlapping, duplicate $redirect=, $badfilter,
        // $important, exception, and UTF-8 rules interleaved among ~3,000 substring rules.
        rules.push_str("/early-long-overlap-alpha.js$script,redirect=noopjs\n");
        rules.push_str("/dup-track.js$image,redirect=1x1.gif\n");
        rules.push_str("/dup-track.js$script,redirect=noopjs\n");
        rules.push_str("/dup-track.js$script,redirect=google-analytics_analytics.js\n");
        rules.push_str("/badfiltered-hit.js$script,redirect=noopjs\n");
        rules.push_str("/badfiltered-hit.js$badfilter\n");
        rules.push_str("/badfiltered-hit.js$script,redirect=googlesyndication_adsbygoogle.js\n");
        rules.push_str("@@/exc-then-important.js$script\n");
        rules.push_str("/exc-then-important.js$script,important,redirect=noopjs\n");
        rules.push_str("@@/short-exc\n");
        rules.push_str("@@/z$\n"); // 3 bytes (<4) exception
        rules.push_str("@@/qx$script\n"); // 3 bytes (<4) exception
        rules.push_str("@@café-allow\n"); // UTF-8 exception (>=4 bytes)
        rules.push_str("@@éx\n"); // UTF-8 3-byte (<4 bytes) exception
        rules.push_str("/ab$image,domain=short-first.test\n"); // 3 bytes (<4)
        rules.push_str("café-track$script\n"); // UTF-8 >= 4 bytes
        rules.push_str("реклама-баннер$image\n"); // Cyrillic UTF-8
        rules.push_str("広告トラッカー$script\n"); // CJK UTF-8
        rules.push_str("広$image,domain=cjk-short.test\n"); // 3-byte UTF-8 (<4 bytes)
        rules.push_str("é$script,domain=latin-short.test\n"); // 2-byte UTF-8 (<4 bytes)

        // Generate 3,000 realistic substring rules sharing common prefixes to stress rarest-gram selection.
        for i in 0..3_000usize {
            match i % 6 {
                0 => rules.push_str(&format!("/ads/slot_{:04}/banner.js$script\n", i)),
                1 => rules.push_str(&format!(
                    "/track/pixel_{:04}.gif$image,redirect=1x1.gif\n",
                    i
                )),
                2 => rules.push_str(&format!("/analytics/v2/evt_{:04}.json$xhr\n", i)),
                3 => rules.push_str(&format!("/promo/frame_{:04}.html$subdocument\n", i)),
                4 => rules.push_str(&format!(
                    "/shared/beacon_{:04}.js$third-party,redirect=noopjs\n",
                    i
                )),
                _ => rules.push_str(&format!("/telemetry/chunk_{:04}/collect\n", i)),
            }
            if i % 10 == 0 {
                rules.push_str(&format!("@@/allow/safe_asset_{:04}.js$script\n", i));
            }
        }

        // Late short pattern (<4 bytes) that also overlaps `/early-long-overlap-alpha.js`:
        // the earlier long rule (idx 0) MUST beat this later short rule.
        rules.push_str("alp$script\n");
        // Late long rule that overlaps the earlier short rule `/ab` on short-first.test:
        // the earlier short rule MUST beat this later long rule.
        rules.push_str("/ab/longer-path.png$image,domain=short-first.test\n");
        // Late short pattern matching only when earlier long rules don't match.
        rules.push_str("/k9$script\n");
        // Late rule matching a disabled rule's substring via shorter pattern.
        rules.push_str("/badfiltered-$script,redirect=google-analytics_analytics.js\n");

        let stats = engine.load_filter_list_text(&rules);
        assert!(engine.url_substrings.len() >= 3_015);
        assert!(engine.exception_substrings.len() >= 304);
        assert!(stats.network_rules_added >= 3_015);

        // Structural invariants on SubstringRuleIndex
        assert!(engine.url_substrings_index.short_indices.len() >= 4);
        for &idx in &engine.url_substrings_index.short_indices {
            assert!(
                engine.url_substrings[idx].0.len() < 4,
                "short_indices must only hold patterns < 4 bytes"
            );
        }
        // Rarest-4-gram selection must distribute the 3,000 rules across many buckets
        assert!(
            engine.url_substrings_index.by_gram.len() >= 500,
            "rarest-gram index should fan out across many distinct 4-gram buckets"
        );
        for &gram in engine.url_substrings_index.by_gram.keys() {
            let (b1, b2) = hash4_pair(gram);
            assert_ne!(
                engine.url_substrings_index.gram_bitset[b1 >> 6] & (1u64 << (b1 & 63)),
                0,
                "L1 gram_bitset must have first dual-hash bit set for every indexed 4-gram"
            );
            assert_ne!(
                engine.url_substrings_index.gram_bitset[b2 >> 6] & (1u64 << (b2 & 63)),
                0,
                "L1 gram_bitset must have second dual-hash bit set for every indexed 4-gram"
            );
        }

        // Reference linear-scan evaluator directly on the raw Vecs
        let linear_eval = |url: &str,
                           req_host: &str,
                           fp_host: &str,
                           rt: NetworkResourceType|
         -> (FilterDecision, Option<SurrogateResource>) {
            let host_lower = normalize_host_cow(req_host);
            let fp_lower = normalize_host_cow(fp_host);
            let is_third_party = !fp_lower.is_empty() && !same_site(&host_lower, &fp_lower);
            let fp_h = DomainHierarchy::from_host(&fp_lower);
            let fp_slice = fp_h.as_slice();
            let url_lower = to_ascii_lowercase_cow(url);
            let has_bf = !engine.badfilter_keys.is_empty();

            // 1. $important substrings
            for &idx in &engine.important_url_substring_indices {
                let (pat, opts) = &engine.url_substrings[idx];
                if has_bf && engine.badfilter_keys.contains(&opts.canonical_key) {
                    continue;
                }
                if opts.matches(is_third_party, rt, fp_slice) && url_lower.contains(pat.as_str()) {
                    return (
                        FilterDecision::BlockedByPatternRule(pat.clone()),
                        opts.redirect.as_deref().and_then(lookup_surrogate_resource),
                    );
                }
            }
            // 2. Exception substrings
            for (pat, opts) in &engine.exception_substrings {
                if has_bf && engine.badfilter_keys.contains(&opts.canonical_key) {
                    continue;
                }
                if opts.matches(is_third_party, rt, fp_slice) && url_lower.contains(pat.as_str()) {
                    return (FilterDecision::AllowByExceptionRule(pat.clone()), None);
                }
            }
            // 3. Standard substring blocking rules
            for (pat, opts) in &engine.url_substrings {
                if has_bf && engine.badfilter_keys.contains(&opts.canonical_key) {
                    continue;
                }
                if opts.matches(is_third_party, rt, fp_slice) && url_lower.contains(pat.as_str()) {
                    return (
                        FilterDecision::BlockedByPatternRule(pat.clone()),
                        opts.redirect.as_deref().and_then(lookup_surrogate_resource),
                    );
                }
            }
            (FilterDecision::Allow, None)
        };

        let cases: &[(&str, &str, &str, NetworkResourceType)] = &[
            // Earlier long rule vs later short rule ("alp")
            (
                "https://cdn.example.test/early-long-overlap-alpha.js",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Script,
            ),
            // Duplicate pattern: image vs script must each pick the first matching rule & surrogate
            (
                "https://cdn.example.test/dup-track.js",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Image,
            ),
            (
                "https://cdn.example.test/dup-track.js",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Script,
            ),
            // $badfilter disables the exact canonical_key `/badfiltered-hit.js`, so late `/badfiltered-` wins
            (
                "https://cdn.example.test/badfiltered-hit.js",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Script,
            ),
            // $important overrides @@ exception
            (
                "https://cdn.example.test/exc-then-important.js",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Script,
            ),
            // Short exception (<4 bytes) prevents late block rule `/k9`
            (
                "https://cdn.example.test/qx/k9",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Script,
            ),
            // Earlier short rule `/ab` beats later long rule `/ab/longer-path.png`
            (
                "https://cdn.example.test/ab/longer-path.png",
                "cdn.example.test",
                "short-first.test",
                NetworkResourceType::Image,
            ),
            // Late short rule `/k9` matches when no earlier rule applies
            (
                "https://cdn.example.test/assets/k9",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Script,
            ),
            // Very short URL (< 4 bytes) exercising short-only path without panic
            ("/k9", "site.test", "site.test", NetworkResourceType::Script),
            ("a", "site.test", "site.test", NetworkResourceType::Image),
            // Multi-byte UTF-8 blocking and exceptions (short and >= 4 bytes)
            (
                "https://cdn.example.test/CAFÉ-TRACK/v1.js",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Script,
            ),
            (
                "https://cdn.example.test/café-track/café-allow.js",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Script,
            ),
            (
                "https://cdn.example.test/éx/café-track.js",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Script,
            ),
            (
                "https://cdn.example.test/реклама-баннер.png",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Image,
            ),
            (
                "https://cdn.example.test/広告トラッカー.js",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Script,
            ),
            (
                "https://cdn.example.test/img/広.png",
                "cdn.example.test",
                "cjk-short.test",
                NetworkResourceType::Image,
            ),
            (
                "https://cdn.example.test/s/é.js",
                "cdn.example.test",
                "latin-short.test",
                NetworkResourceType::Script,
            ),
            // Early, middle, and late generated rules across all 6 rule families
            (
                "https://cdn.example.test/ads/slot_0000/banner.js",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Script,
            ),
            (
                "https://cdn.example.test/track/pixel_1501.gif",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Image,
            ),
            (
                "https://cdn.example.test/analytics/v2/evt_2996.json",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::XmlHttpRequestFetch,
            ),
            (
                "https://cdn.example.test/promo/frame_2997.html",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::SubFrame,
            ),
            (
                "https://cdn.example.test/shared/beacon_2998.js",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Script,
            ),
            (
                "https://cdn.example.test/shared/beacon_2998.js",
                "site.test",
                "site.test",
                NetworkResourceType::Script,
            ),
            (
                "https://cdn.example.test/telemetry/chunk_2999/collect",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::XmlHttpRequestFetch,
            ),
            (
                "https://cdn.example.test/allow/safe_asset_2990.js",
                "cdn.example.test",
                "site.test",
                NetworkResourceType::Script,
            ),
            // Non-matching clean URLs (majority traffic fast path)
            (
                "https://example.org/app/bundle.min.js",
                "example.org",
                "example.org",
                NetworkResourceType::Script,
            ),
            (
                "https://cdn.example.org/images/hero-photo-2026.webp",
                "cdn.example.org",
                "example.org",
                NetworkResourceType::Image,
            ),
            (
                "https://api.example.org/v3/users/profile?lang=fr",
                "api.example.org",
                "example.org",
                NetworkResourceType::XmlHttpRequestFetch,
            ),
        ];

        for &(url, req_host, fp_host, rt) in cases {
            let (expected_decision, expected_redirect) = linear_eval(url, req_host, fp_host, rt);
            let detailed = engine.evaluate_request_detailed(url, req_host, fp_host, rt);
            let fast = engine.evaluate_request(url, req_host, fp_host, rt);
            assert_eq!(
                detailed.decision, expected_decision,
                "detailed decision mismatch for url={url}"
            );
            assert_eq!(
                detailed.redirect_resource, expected_redirect,
                "redirect_resource mismatch for url={url}"
            );
            assert_eq!(
                fast, expected_decision,
                "evaluate_request decision mismatch for url={url}"
            );
        }
    }

    #[test]
    fn test_opt01_csp_removeparam_procedural_scriptlet_domain_index_parity() {
        // Phase 1: CSP without any @@$csp exceptions (`has_csp_exceptions == false`)
        let mut csp_no_exc = UBlockNetworkEngine::new();
        csp_no_exc.load_filter_list_text(
            r#"
            ||app.example.test^$csp=script-src 'self'
            $csp=frame-ancestors 'none',domain=sub.parent.test|parent.test
            $csp=object-src 'none',domain=parent.test|~safe.parent.test
            /embed/$csp=sandbox allow-scripts
            ||disabled.example.test^$csp=default-src 'none'
            ||disabled.example.test^$badfilter
            "#,
        );
        assert!(!csp_no_exc.has_csp_exceptions);

        let r1 = csp_no_exc.evaluate_request_detailed(
            "https://sub.app.example.test/embed/player",
            "sub.app.example.test",
            "sub.parent.test",
            NetworkResourceType::SubFrame,
        );
        // Preserves exact rule insertion order and deduplicates multi-domain FP hierarchy matches
        assert_eq!(
            r1.csp_directives,
            vec![
                "script-src 'self'",
                "frame-ancestors 'none'",
                "object-src 'none'",
                "sandbox allow-scripts",
            ]
        );
        let r1_safe = csp_no_exc.evaluate_request_detailed(
            "https://other.test/page",
            "other.test",
            "safe.parent.test",
            NetworkResourceType::MainFrameDocument,
        );
        assert_eq!(r1_safe.csp_directives, vec!["frame-ancestors 'none'"]);
        let r1_bad = csp_no_exc.evaluate_request_detailed(
            "https://disabled.example.test/",
            "disabled.example.test",
            "disabled.example.test",
            NetworkResourceType::MainFrameDocument,
        );
        assert!(r1_bad.csp_directives.is_empty());

        // Phase 2: Full engine with CSP exceptions, removeparam, procedural, and scriptlets
        let mut engine = UBlockNetworkEngine::new();
        engine.load_filter_list_text(
            r#"
            ||app.example.test^$csp=script-src 'self'
            $csp=frame-ancestors 'none',domain=sub.parent.test|parent.test
            $csp=object-src 'none',domain=parent.test|~safe.parent.test
            /embed/$csp=sandbox allow-scripts
            @@||sub.app.example.test^$csp=script-src 'self'
            @@||exempt.app.example.test^$csp
            @@$csp=object-src 'none',domain=sub.parent.test

            ||shop.test^$removeparam=ref_code
            ||shop.test^$removeparam=utm_source
            @@||shop.test^$removeparam=ref_code
            @@||keep.shop.test^$removeparam
            *$removeparam=fp_track,domain=sub.news.test|news.test|~clean.news.test
            *$removeparam=global_trk
            ||regex.test^$removeparam=/^ad_[0-9]+$/i

            news.test,sub.news.test#?#article:has-text(Sponsored):remove()
            #?#div.global-promo:has-text(Buy Now)
            news.test,news.test##.inline-ad:style(display: none !important)
            news.test,~clean.news.test#?#section:has-text(Partner)
            sub.news.test#@#article:has-text(Sponsored):remove()

            video.test,sub.video.test##+js(set-constant, adsEnabled, false)
            ##+js(noopjs)
            video.test,video.test##+js(no-fetch-if, /ads/)
            video.test,~vip.video.test##+js(abort-on-property-read, adBlockDetected)
            "#,
        );
        assert!(engine.has_csp_exceptions);

        // Linear-scan reference for CSP rules
        let linear_csp = |url: &str, req_host: &str, fp_host: &str, rt: NetworkResourceType| {
            let host_lower = normalize_host_cow(req_host);
            let fp_lower = normalize_host_cow(fp_host);
            let is_tp = !fp_lower.is_empty() && !same_site(&host_lower, &fp_lower);
            let h = DomainHierarchy::from_host(&host_lower);
            let fp_h = DomainHierarchy::from_host(&fp_lower);
            let url_lower = to_ascii_lowercase_cow(url);
            let req_path_lower = extract_url_path_lower(&url_lower);
            let has_bf = !engine.badfilter_keys.is_empty();
            let mut exc = HashSet::new();
            for rule in &engine.csp_rules {
                if !rule.is_exception {
                    continue;
                }
                if has_bf && engine.badfilter_keys.contains(&rule.options.canonical_key) {
                    continue;
                }
                if csp_or_rp_matches(
                    &rule.domain_anchor,
                    &rule.path_prefix,
                    &rule.url_pattern,
                    &rule.options,
                    h.as_slice(),
                    &url_lower,
                    req_path_lower.as_ref(),
                    is_tp,
                    rt,
                    fp_h.as_slice(),
                ) {
                    if rule.directive == "*" {
                        return Vec::new();
                    }
                    exc.insert(rule.directive.as_str());
                }
            }
            let mut out = Vec::new();
            for rule in &engine.csp_rules {
                if rule.is_exception || exc.contains(rule.directive.as_str()) {
                    continue;
                }
                if has_bf && engine.badfilter_keys.contains(&rule.options.canonical_key) {
                    continue;
                }
                if csp_or_rp_matches(
                    &rule.domain_anchor,
                    &rule.path_prefix,
                    &rule.url_pattern,
                    &rule.options,
                    h.as_slice(),
                    &url_lower,
                    req_path_lower.as_ref(),
                    is_tp,
                    rt,
                    fp_h.as_slice(),
                ) && !out.iter().any(|d| d == &rule.directive)
                {
                    out.push(rule.directive.clone());
                }
            }
            out
        };

        let csp_cases = [
            (
                "https://app.example.test/embed/v1",
                "app.example.test",
                "parent.test",
                NetworkResourceType::SubFrame,
            ),
            (
                "https://sub.app.example.test/embed/v1",
                "sub.app.example.test",
                "sub.parent.test",
                NetworkResourceType::SubFrame,
            ),
            (
                "https://exempt.app.example.test/embed/v1",
                "exempt.app.example.test",
                "parent.test",
                NetworkResourceType::MainFrameDocument,
            ),
            (
                "https://unrelated.test/home",
                "unrelated.test",
                "safe.parent.test",
                NetworkResourceType::MainFrameDocument,
            ),
            (
                "https://unrelated.test/home",
                "unrelated.test",
                "other.test",
                NetworkResourceType::MainFrameDocument,
            ),
        ];
        for (url, req_host, fp_host, rt) in csp_cases {
            let expected = linear_csp(url, req_host, fp_host, rt);
            let actual = engine
                .evaluate_request_detailed(url, req_host, fp_host, rt)
                .csp_directives;
            assert_eq!(actual, expected, "CSP parity mismatch for {url} on {fp_host}");
        }

        // RemoveParam verification across domain-anchored, multi-domain FP, generic, regex, and exceptions
        assert_eq!(
            engine
                .evaluate_request_detailed(
                    "https://shop.test/p?id=1&ref_code=ok&utm_source=ads&global_trk=9",
                    "shop.test",
                    "shop.test",
                    NetworkResourceType::MainFrameDocument,
                )
                .rewritten_url
                .as_deref(),
            Some("https://shop.test/p?id=1&ref_code=ok")
        );
        assert_eq!(
            engine
                .evaluate_request_detailed(
                    "https://keep.shop.test/p?id=1&utm_source=ads&global_trk=9",
                    "keep.shop.test",
                    "keep.shop.test",
                    NetworkResourceType::MainFrameDocument,
                )
                .rewritten_url,
            None
        );
        assert_eq!(
            engine
                .evaluate_request_detailed(
                    "https://cdn.other.test/a?keep=1&fp_track=abc&global_trk=xyz",
                    "cdn.other.test",
                    "sub.news.test",
                    NetworkResourceType::XmlHttpRequestFetch,
                )
                .rewritten_url
                .as_deref(),
            Some("https://cdn.other.test/a?keep=1")
        );
        assert_eq!(
            engine
                .evaluate_request_detailed(
                    "https://cdn.other.test/a?keep=1&fp_track=abc",
                    "cdn.other.test",
                    "clean.news.test",
                    NetworkResourceType::XmlHttpRequestFetch,
                )
                .rewritten_url,
            None
        );
        assert_eq!(
            engine
                .evaluate_request_detailed(
                    "https://regex.test/item?AD_99=1&keep=yes",
                    "regex.test",
                    "regex.test",
                    NetworkResourceType::MainFrameDocument,
                )
                .rewritten_url
                .as_deref(),
            Some("https://regex.test/item?keep=yes")
        );

        // Procedural & scriptlet linear-scan parity across multi-domain hierarchies and exclusions
        for host in [
            "news.test",
            "sub.news.test",
            "clean.news.test",
            "video.test",
            "sub.video.test",
            "vip.video.test",
            "unrelated.test",
        ] {
            let host_lower = normalize_host_cow(host);
            let h = DomainHierarchy::from_host(&host_lower);
            let hierarchy = h.as_slice();

            let mut excluded = HashSet::new();
            for exc in &engine.cosmetic_exceptions {
                if cosmetic_domains_match(&exc.include_domains, &exc.exclude_domains, hierarchy) {
                    excluded.insert(exc.selector.as_str());
                }
            }
            let expected_proc: Vec<ProceduralCosmeticRule> = engine
                .procedural_rules
                .iter()
                .filter(|e| {
                    cosmetic_domains_match(&e.include_domains, &e.exclude_domains, hierarchy)
                        && !excluded.contains(e.rule.raw_selector.as_str())
                })
                .map(|e| e.rule.clone())
                .collect();
            let expected_scriptlets: Vec<ScriptletInjection> = engine
                .scriptlet_rules
                .iter()
                .filter(|e| {
                    cosmetic_domains_match(&e.include_domains, &e.exclude_domains, hierarchy)
                })
                .map(|e| ScriptletInjection {
                    name: e.name.clone(),
                    args: e.args.clone(),
                    resolved_source: render_scriptlet(&e.name, &e.args),
                })
                .collect();

            let actual = engine.cosmetic_resources_for_host(host);
            assert_eq!(
                actual.procedural_rules, expected_proc,
                "procedural_rules parity/order/dedup mismatch for host={host}"
            );
            assert_eq!(
                actual.scriptlets, expected_scriptlets,
                "scriptlets parity/order/dedup mismatch for host={host}"
            );
        }

        // Verify multi-domain rules were deduplicated (never emitted twice on sub.news.test / sub.video.test)
        let sub_news = engine.cosmetic_resources_for_host("sub.news.test");
        assert_eq!(sub_news.procedural_rules.len(), 3);
        let sub_video = engine.cosmetic_resources_for_host("sub.video.test");
        assert_eq!(sub_video.scriptlets.len(), 4);
    }

    #[test]
    fn test_opt01_evaluate_request_skips_details_and_preserves_decision_and_logging() {
        let mut engine = UBlockNetworkEngine::new();
        engine.load_filter_list_text(
            r#"
            ||ads.example.test/tag.js$script,redirect=noopjs
            ||ads.example.test^$csp=script-src 'self'
            ||ads.example.test^$removeparam=trk
            "#,
        );

        let url = "https://ads.example.test/tag.js?id=1&trk=999";

        // Fast path (`include_details = false`) skips CSP, removeparam, and surrogate lookup
        let fast_inner = engine.evaluate_request_inner(
            url,
            "ads.example.test",
            "site.test",
            NetworkResourceType::Script,
            false,
        );
        assert!(matches!(
            fast_inner.decision,
            FilterDecision::BlockedByPatternRule(_)
        ));
        assert!(fast_inner.csp_directives.is_empty());
        assert!(fast_inner.rewritten_url.is_none());
        assert!(fast_inner.redirect_resource.is_none());

        // Detailed path (`include_details = true`) computes all metadata
        let detailed = engine.evaluate_request_detailed(
            url,
            "ads.example.test",
            "site.test",
            NetworkResourceType::Script,
        );
        assert_eq!(detailed.decision, fast_inner.decision);
        assert_eq!(detailed.csp_directives, vec!["script-src 'self'"]);
        assert_eq!(
            detailed.rewritten_url.as_deref(),
            Some("https://ads.example.test/tag.js?id=1")
        );
        assert_eq!(
            detailed.redirect_resource.as_ref().map(|r| r.name.as_str()),
            Some("noopjs")
        );

        // Public `evaluate_request` preserves exact decision AND log event redirect name when logger is on
        engine.set_logger_enabled(true);
        let fast_decision = engine.evaluate_request(
            url,
            "ads.example.test",
            "site.test",
            NetworkResourceType::Script,
        );
        assert_eq!(fast_decision, detailed.decision);
        let events = engine.recent_log_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decision, detailed.decision);
        assert_eq!(events[0].redirect_resource.as_deref(), Some("noopjs"));
    }

    #[test]
    fn test_nested_brace_quantifiers_do_not_oom_and_fail_fast() {
        // Previously expanded 32^6 = 1.07 billion RegexAst nodes during parsing -> OOM abort
        assert!(
            SimpleRegex::compile("((((((a){32}){32}){32}){32}){32}){32}", false).is_none()
        );
        // 32 * 32 = 1024 states exceeds MAX_NFA_STATES (512) -> fails fast
        assert!(SimpleRegex::compile("((a){32}){32}", false).is_none());
        // Nested empty repetitions must also terminate in O(depth), not O(32^depth)
        let empty_nested =
            SimpleRegex::compile("^((((((a{0}){32}){32}){32}){32}){32}){32}$", false)
                .expect("nested zero-width repetition should compile without hanging");
        assert!(empty_nested.is_match(""));
        assert!(!empty_nested.is_match("a"));

        let mut engine = UBlockNetworkEngine::new();
        let stats = engine.load_filter_list_text(
            "||x.test^$removeparam=/((((((a){32}){32}){32}){32}){32}){32}/\n",
        );
        assert_eq!(stats.removeparam_rules_added, 0);
    }

    #[test]
    fn test_brace_quantifiers_semantics() {
        // {0} and {0,0}
        let zero = SimpleRegex::compile("^a{0}$", false).unwrap();
        assert!(zero.is_match(""));
        assert!(!zero.is_match("a"));

        let zero_zero = SimpleRegex::compile("^a{0,0}$", false).unwrap();
        assert!(zero_zero.is_match(""));
        assert!(!zero_zero.is_match("a"));

        // {0,2}
        let zero_to_two = SimpleRegex::compile("^a{0,2}$", false).unwrap();
        assert!(zero_to_two.is_match(""));
        assert!(zero_to_two.is_match("a"));
        assert!(zero_to_two.is_match("aa"));
        assert!(!zero_to_two.is_match("aaa"));

        // {1}
        let one = SimpleRegex::compile("^(ab){1}$", false).unwrap();
        assert!(!one.is_match(""));
        assert!(one.is_match("ab"));
        assert!(!one.is_match("abab"));

        // {2}
        let exact_two = SimpleRegex::compile("^(ab){2}$", false).unwrap();
        assert!(!exact_two.is_match("ab"));
        assert!(exact_two.is_match("abab"));
        assert!(!exact_two.is_match("ababab"));

        // {2,3} unanchored and anchored + lazy {2,3}?
        let two_to_three_unanchored = SimpleRegex::compile("(ab){2,3}", false).unwrap();
        assert!(!two_to_three_unanchored.is_match("ab"));
        assert!(two_to_three_unanchored.is_match("abab"));
        assert!(two_to_three_unanchored.is_match("ababab"));

        let two_to_three = SimpleRegex::compile("^(ab){2,3}$", false).unwrap();
        assert!(!two_to_three.is_match("ab"));
        assert!(two_to_three.is_match("abab"));
        assert!(two_to_three.is_match("ababab"));
        assert!(!two_to_three.is_match("abababab"));

        let two_to_three_lazy = SimpleRegex::compile("^(ab){2,3}?$", false).unwrap();
        assert!(!two_to_three_lazy.is_match("ab"));
        assert!(two_to_three_lazy.is_match("abab"));
        assert!(two_to_three_lazy.is_match("ababab"));
        assert!(!two_to_three_lazy.is_match("abababab"));

        // {2,}
        let two_or_more = SimpleRegex::compile("^(ab){2,}$", false).unwrap();
        assert!(!two_or_more.is_match(""));
        assert!(!two_or_more.is_match("ab"));
        assert!(two_or_more.is_match("abab"));
        assert!(two_or_more.is_match("ababab"));
        assert!(two_or_more.is_match("ababababab"));
        assert!(!two_or_more.is_match("ababa"));

        // Nested within MAX_NFA_STATES: 4 * 4 = 16 states
        let nested_ok = SimpleRegex::compile("^((a){4}){4}$", false).unwrap();
        assert!(!nested_ok.is_match(&"a".repeat(15)));
        assert!(nested_ok.is_match(&"a".repeat(16)));
        assert!(!nested_ok.is_match(&"a".repeat(17)));
    }

    #[test]
    fn test_substring_index_5000_rules_exhaustive_parity() {
        let mut patterns: Vec<String> = Vec::with_capacity(5_000);
        let mut index = SubstringRuleIndex::new();

        // Seed curated edge-case patterns across early indices:
        // - <4-byte short patterns
        // - exact 4-byte patterns
        // - repeated 4-grams
        // - patterns sharing common prefixes/4-grams for multi-match & false-occurrence tests
        let curated = [
            "/early-shared/target-alpha-01.js",
            "q7x", // 3-byte short pattern
            "/shared-prefix/aaaa_aaaa_end",
            "abababab_marker",
            "w9z4", // exact 4-byte pattern
            "/false-trap-prefix/unique_tail_9988.js",
            "/false-trap-prefix/unique_tail_9988.js?v=2",
            "zz", // 2-byte short pattern
            "/mid-gram/k3m9/suffix-one",
            "/mid-gram/k3m9/suffix-two",
            "/start-anchor-match",
            "end-anchor-match.png",
            "caf\u{00e9}-tracker-utf8",
            "!", // 1-byte short pattern
        ];
        for pat in curated {
            let idx = patterns.len();
            index.insert(pat, idx);
            patterns.push(pat.to_string());
        }

        // Fill up to 5,000 rules deterministically using an LCG over URL-safe characters.
        let alphabet: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789/_-.?=&";
        let mut state: u64 = 0x51A9_01D7_C3B5_4E21;
        let next_u64 = |s: &mut u64| -> u64 {
            *s = s
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *s
        };

        while patterns.len() < 5_000 {
            let idx = patterns.len();
            let pat = match idx % 40 {
                // Inject additional <4-byte patterns at varied positions in rule order
                0 if idx < 600 => {
                    let c1 = alphabet[(next_u64(&mut state) >> 32) as usize % 26] as char;
                    let c2 = alphabet[26 + ((next_u64(&mut state) >> 32) as usize % 10)] as char;
                    format!("~{c1}{c2}")
                }
                // Patterns with repeated 4-gram cores
                1 => {
                    let g = format!("r{:03}", idx % 17);
                    format!("/{g}{g}/rep_{idx}")
                }
                // Patterns sharing a common 4-gram bucket with distinct surrounding bytes
                2 => format!("/bkt{}/core_shared/item_{idx}.js", idx % 5),
                // Exact 4-byte patterns
                3 => {
                    let mut s = String::with_capacity(4);
                    for _ in 0..4 {
                        let ch = alphabet[(next_u64(&mut state) >> 33) as usize % 36] as char;
                        s.push(ch);
                    }
                    s
                }
                // Varied 5..26 byte realistic URL substring patterns
                _ => {
                    let len = 5 + ((next_u64(&mut state) >> 32) as usize % 22);
                    let mut s = String::with_capacity(len);
                    s.push('/');
                    for _ in 1..len {
                        let ch =
                            alphabet[(next_u64(&mut state) >> 33) as usize % alphabet.len()]
                                as char;
                        s.push(ch);
                    }
                    s
                }
            };
            index.insert(&pat, idx);
            patterns.push(pat);
        }
        assert_eq!(patterns.len(), 5_000);

        // Structural & optimization invariants
        assert_eq!(std::mem::size_of::<GramPosting>(), 8);
        assert_eq!(index.gram_bitset.len(), 1024);
        assert!(index.by_gram.len() >= 1_000);
        for (&gram, bucket) in &index.by_gram {
            let (b1, b2) = hash4_pair(gram);
            assert_ne!(index.gram_bitset[b1 >> 6] & (1u64 << (b1 & 63)), 0);
            assert_ne!(index.gram_bitset[b2 >> 6] & (1u64 << (b2 & 63)), 0);

            let gram_bytes = gram.to_le_bytes();
            let mut prev_idx: Option<u32> = None;
            for &posting in bucket {
                if let Some(prev) = prev_idx {
                    assert!(
                        posting.rule_idx > prev,
                        "bucket postings must be strictly ascending by rule_idx"
                    );
                }
                prev_idx = Some(posting.rule_idx);
                let pat_bytes = patterns[posting.rule_idx as usize].as_bytes();
                let off = posting.gram_offset as usize;
                assert_eq!(
                    &pat_bytes[off..off + 4],
                    &gram_bytes,
                    "posting gram_offset must point to the exact indexed 4-gram"
                );
            }
        }

        // Verify 64-Kbit dual-hash bitset rejects >95% of non-indexed random 4-grams
        let mut rejected = 0usize;
        let mut tested = 0usize;
        for probe in 0u32..2_500 {
            let gram = probe
                .wrapping_mul(0x27D4_EB2D)
                .wrapping_add(0x1656_67B1);
            if index.by_gram.contains_key(&gram) {
                continue;
            }
            tested += 1;
            let (b1, b2) = hash4_pair(gram);
            if (index.gram_bitset[b1 >> 6] & (1u64 << (b1 & 63))) == 0
                || (index.gram_bitset[b2 >> 6] & (1u64 << (b2 & 63))) == 0
            {
                rejected += 1;
            }
        }
        assert!(tested >= 2_000);
        assert!(
            rejected * 100 / tested >= 95,
            "64-Kbit dual-hash bitset should reject >=95% of absent 4-grams (rejected {rejected}/{tested})"
        );

        // Build 500 diverse test URLs covering start/middle/end, <4-byte, multi-match,
        // false-gram-before-real-match, underflow offset traps, UTF-8, and non-matching URLs.
        let mut urls: Vec<String> = Vec::with_capacity(500);
        let hand_crafted_urls = [
            "".to_string(),
            "a".to_string(),
            "zz".to_string(),
            "q7x".to_string(),
            "abc".to_string(),
            "w9z4".to_string(),
            // Pattern at exact start of URL
            "/start-anchor-match/extra/path".to_string(),
            // Pattern at exact end of URL
            "https://cdn.example.test/assets/end-anchor-match.png".to_string(),
            // False 4-gram occurrence at offset 0 (< gram_offset) and middle before real match
            "9988/nope/unique_tail_9988/almost/false-trap-prefix/unique_tail_9988.js".to_string(),
            // Multiple rules matching same URL: early long (idx 0) must beat later short (idx 1, 7)
            "https://example.test/zz/q7x/early-shared/target-alpha-01.js".to_string(),
            // Repeated 4-grams + false prefix before true match
            "https://example.test/aaaa/aaaa_nope/shared-prefix/aaaa_aaaa_end?ok=1".to_string(),
            "https://example.test/abab/abababab_no/abababab_marker".to_string(),
            // Same bucket collision: earlier rule (idx 8) appears AFTER later rule (idx 9) in URL
            "https://example.test/mid-gram/k3m9/suffix-two/and/mid-gram/k3m9/suffix-one".to_string(),
            // UTF-8 substring match
            "https://example.test/path/caf\u{00e9}-tracker-utf8/pixel.gif".to_string(),
            // Completely clean non-matching URL
            "https://clean.example.org/docs/getting-started/index.html".to_string(),
        ];
        urls.extend(hand_crafted_urls);

        while urls.len() < 500 {
            let u_idx = urls.len();
            let url = match u_idx % 5 {
                // Embed a single rule pattern at start, middle, or end
                0 => {
                    let rule_idx = (next_u64(&mut state) >> 32) as usize % patterns.len();
                    let pat = &patterns[rule_idx];
                    match u_idx % 3 {
                        0 => format!("{pat}/tail/{u_idx}"),
                        1 => format!("https://cdn{u_idx}.example.test/a/{pat}/b"),
                        _ => format!("https://cdn{u_idx}.example.test/prefix/{pat}"),
                    }
                }
                // Embed 2..4 patterns in reverse rule order to stress strict min-rule_idx precedence
                1 => {
                    let r1 = 100 + ((next_u64(&mut state) >> 32) as usize % 2_000);
                    let r2 = 2_500 + ((next_u64(&mut state) >> 32) as usize % 2_400);
                    let r3 = (next_u64(&mut state) >> 32) as usize % patterns.len();
                    format!(
                        "https://multi.test/{}/sep/{}/sep/{}",
                        patterns[r2], patterns[r3], patterns[r1]
                    )
                }
                // False-match 4-gram trap earlier in URL (both at byte 0 and mid-URL) before real match
                2 => {
                    let rule_idx = 20 + ((next_u64(&mut state) >> 32) as usize % (patterns.len() - 20));
                    let pat = &patterns[rule_idx];
                    if pat.len() >= 4 {
                        let tail_gram = &pat[pat.len() - 4..];
                        format!(
                            "{tail_gram}__false__{tail_gram}/x/{pat}/end"
                        )
                    } else {
                        format!("https://short.test/{pat}/x")
                    }
                }
                // Clean / mostly non-matching URLs
                3 => format!(
                    "https://static.example.org/assets/bundle_{u_idx}/chunk_{}.css",
                    (next_u64(&mut state) >> 40) % 999_999
                ),
                // Random URL strings that may accidentally hit short/4-byte rules
                _ => {
                    let len = 12 + ((next_u64(&mut state) >> 32) as usize % 80);
                    let mut s = String::with_capacity(len + 16);
                    s.push_str("https://rnd.test/");
                    for _ in 0..len {
                        let ch = alphabet[(next_u64(&mut state) >> 33) as usize % 36] as char;
                        s.push(ch);
                    }
                    s
                }
            };
            urls.push(url);
        }
        assert_eq!(urls.len(), 500);

        for (case_idx, url) in urls.iter().enumerate() {
            // 1. Unfiltered parity check
            let expected = patterns.iter().position(|pat| url.contains(pat.as_str()));
            let actual = index.find_first_match(url, |idx, exact_start| {
                matches_substring_candidate(url, &patterns[idx], exact_start)
            });
            assert_eq!(
                actual, expected,
                "unfiltered parity mismatch on URL #{case_idx}: {url:?}"
            );

            // 2. Filtered parity check (only odd rule indices allowed, simulating options/badfilter)
            let expected_odd = patterns
                .iter()
                .enumerate()
                .position(|(idx, pat)| idx % 2 == 1 && url.contains(pat.as_str()));
            let actual_odd = index.find_first_match(url, |idx, exact_start| {
                idx % 2 == 1 && matches_substring_candidate(url, &patterns[idx], exact_start)
            });
            assert_eq!(
                actual_odd, expected_odd,
                "filtered parity mismatch on URL #{case_idx}: {url:?}"
            );
        }
    }

    #[test]
    fn test_substring_index_exact_offset_skip_and_false_gram_recovery() {
        // Populate all 8 preceding 4-grams of "/prefix/_xyz" so rarest-4-gram selection
        // picks "_xyz" at exact byte offset 8.
        let seeded_patterns = [
            "/prefix/aaaa", // indexes "/pre" (offset 0)
            "/prefix/bbbb", // indexes "pref" (offset 1)
            "/prefix/cccc", // indexes "refi" (offset 2)
            "/prefix/dddd", // indexes "efix" (offset 3)
            "/prefix/eeee", // indexes "fix/" (offset 4)
            "/prefix/_xaa", // indexes "ix/_" (offset 5)
            "/prefix/_xbb", // indexes "x/_x" (offset 6)
            "/prefix/_xyc", // indexes "/_xy" (offset 7)
            "/prefix/_xyz", // indexes "_xyz" (offset 8)
            "ab",           // short (<4 bytes) pattern at idx 9
        ];
        let mut idx_only = SubstringRuleIndex::new();
        for (i, pat) in seeded_patterns.iter().enumerate() {
            idx_only.insert(pat, i);
        }

        let target_rule = 8usize;
        let target_gram = u32::from_le_bytes(*b"_xyz");
        let bucket = idx_only
            .by_gram
            .get(&target_gram)
            .expect("rarest gram `_xyz` must be indexed");
        assert_eq!(bucket.len(), 1);
        assert_eq!(bucket[0].rule_idx, target_rule as u32);
        assert_eq!(bucket[0].gram_offset, 8);

        // When `_xyz` occurs at win_pos = 2 (< gram_offset = 8), checked_sub returns None
        // and the predicate must NOT be invoked at all for rule 8.
        let mut predicate_calls_for_target = 0usize;
        let underflow_url = "aa_xyz/no_match";
        let res = idx_only.find_first_match(underflow_url, |idx, exact_start| {
            if idx == target_rule {
                predicate_calls_for_target += 1;
            }
            matches_substring_candidate(underflow_url, seeded_patterns[idx], exact_start)
        });
        assert_eq!(res, None);
        assert_eq!(
            predicate_calls_for_target, 0,
            "win_pos < gram_offset must skip predicate via checked_sub"
        );

        // When `_xyz` appears once at offset 0 (underflow), once at offset 11 (false surrounding bytes),
        // and once at offset 28 (real match starting at byte 20), exact_start must recover the real match.
        let recovery_url = "_xyz/wrong/_xyz/pad//prefix/_xyz/tail";
        let mut observed_starts = Vec::new();
        let res = idx_only.find_first_match(recovery_url, |idx, exact_start| {
            if idx == target_rule {
                observed_starts.push(exact_start);
            }
            matches_substring_candidate(recovery_url, seeded_patterns[idx], exact_start)
        });
        assert_eq!(res, Some(target_rule));
        assert_eq!(
            observed_starts,
            vec![Some(3), Some(20)],
            "first `_xyz` skipped by checked_sub, second tested at start=3 (false), third matched at start=20"
        );

        // Short pattern (<4 bytes) at idx 9 must invoke predicate with exact_start == None.
        let mut short_exact_start = Some(999);
        let short_res = idx_only.find_first_match("xxabyy", |idx, exact_start| {
            if idx == 9 {
                short_exact_start = exact_start;
            }
            matches_substring_candidate("xxabyy", seeded_patterns[idx], exact_start)
        });
        assert_eq!(short_res, Some(9));
        assert_eq!(short_exact_start, None);
    }

    #[test]
    fn test_site_policy_off_fast_path_uppercase_urls() {
        let mut engine = UBlockNetworkEngine::new();
        engine.set_logger_enabled(true);
        engine.load_filter_list_text(
            "||tracker.example.test^$script\n\
             /ad-banner.js$script,important\n\
             ||active.test^$csp=script-src 'self'\n\
             ||offsite.test^$csp=script-src 'self'\n\
             ||disabledsite.test^$csp=script-src 'self'\n\
             $removeparam=utm_source\n",
        );

        engine.set_site_policy(
            "offsite.test",
            SiteShieldsPolicy {
                enabled: true,
                adblock_level: AdblockLevel::Off,
                ..SiteShieldsPolicy::default()
            },
        );
        engine.set_site_policy(
            "disabledsite.test",
            SiteShieldsPolicy {
                enabled: false,
                adblock_level: AdblockLevel::Aggressive,
                ..SiteShieldsPolicy::default()
            },
        );

        let upper_url = "HTTPS://TRACKER.EXAMPLE.TEST/PATH/AD-BANNER.JS?UTM_SOURCE=NEWS&ID=42";

        // 1. AdblockLevel::Off allows uppercase URL without rewriting or CSP and logs original URL
        assert_eq!(
            engine.evaluate_request(
                upper_url,
                "TRACKER.EXAMPLE.TEST",
                "OFFSITE.TEST",
                NetworkResourceType::Script,
            ),
            FilterDecision::Allow
        );
        let off_detailed = engine.evaluate_request_detailed(
            upper_url,
            "TRACKER.EXAMPLE.TEST",
            "OFFSITE.TEST",
            NetworkResourceType::Script,
        );
        assert_eq!(off_detailed.decision, FilterDecision::Allow);
        assert!(off_detailed.csp_directives.is_empty());
        assert!(off_detailed.rewritten_url.is_none());
        assert!(off_detailed.redirect_resource.is_none());

        // 2. enabled == false also bypasses all rules cleanly for uppercase URL
        let disabled_detailed = engine.evaluate_request_detailed(
            upper_url,
            "TRACKER.EXAMPLE.TEST",
            "DISABLEDSITE.TEST",
            NetworkResourceType::Script,
        );
        assert_eq!(disabled_detailed.decision, FilterDecision::Allow);
        assert!(disabled_detailed.csp_directives.is_empty());
        assert!(disabled_detailed.rewritten_url.is_none());

        // Verify live logger preserved the original un-lowercased request URL
        let logs = engine.recent_log_events();
        assert!(
            logs.iter()
                .any(|e| e.first_party_host == "offsite.test" && e.request_url == upper_url),
            "logger must record original uppercase request_url on Off fast-path"
        );

        // 3. Active site without Off policy still lowercases and blocks/rewrites the same uppercase URL
        let active_detailed = engine.evaluate_request_detailed(
            upper_url,
            "TRACKER.EXAMPLE.TEST",
            "ACTIVE.TEST",
            NetworkResourceType::Script,
        );
        assert_eq!(
            active_detailed.decision,
            FilterDecision::BlockedByPatternRule("/ad-banner.js".to_string())
        );
        assert_eq!(
            active_detailed.rewritten_url.as_deref(),
            Some("HTTPS://TRACKER.EXAMPLE.TEST/PATH/AD-BANNER.JS?ID=42")
        );
    }

    #[test]
    fn test_zone01_blocker_ipv6_host_path_scoped_csp_rp_procedural_and_debounce_hardening() {
        // 1. normalize_host preserves unbracketed IPv6 instead of truncating at first ':'
        assert_eq!(normalize_host("https://fe80::1/secret"), "fe80::1");
        assert_eq!(normalize_host("http://fc00::1/admin"), "fc00::1");
        assert_eq!(normalize_host("::1"), "::1");
        assert_eq!(normalize_host("2606:4700::1"), "2606:4700::1");
        assert!(!same_site_hosts("2606:4700::1", "2606:4700::2"));
        assert_eq!(normalize_host("https://[1.1.1.1]garbage/path"), "");

        // 2. host_is_or_subdomain rejects empty host or empty domain
        assert!(!host_is_or_subdomain("", ""));
        assert!(!host_is_or_subdomain("example.com.", ""));
        assert!(!host_is_or_subdomain("", "example.com"));

        // 3. Domain-anchored $csp= and $removeparam= preserve path prefix instead of widening to whole domain
        let mut engine = UBlockNetworkEngine::new();
        let stats = engine.load_filter_list_text(
            r#"
            ||scoped.test/embed/$csp=script-src 'none'
            ||scoped.test/search$removeparam=trk
            ||widened.test^unsupported_tail
            scoped.test#?#div:remove() { background: url(https://evil.test/exfil) }
            scoped.test##div:has-text(Ad) </style><script>alert(1)</script>
            "#,
        );
        assert_eq!(stats.csp_rules_added, 1);
        assert_eq!(stats.removeparam_rules_added, 1);
        assert_eq!(stats.network_rules_added, 0);
        assert_eq!(stats.procedural_rules_added, 0);

        let embed_eval = engine.evaluate_request_detailed(
            "https://scoped.test/embed/player",
            "scoped.test",
            "scoped.test",
            NetworkResourceType::SubFrame,
        );
        assert_eq!(embed_eval.csp_directives, vec!["script-src 'none'"]);

        let home_eval = engine.evaluate_request_detailed(
            "https://scoped.test/home?trk=1&next=/search",
            "scoped.test",
            "scoped.test",
            NetworkResourceType::MainFrameDocument,
        );
        assert!(home_eval.csp_directives.is_empty());
        assert_eq!(home_eval.rewritten_url, None);

        let search_eval = engine.evaluate_request_detailed(
            "https://scoped.test/search?q=rust&trk=1",
            "scoped.test",
            "scoped.test",
            NetworkResourceType::MainFrameDocument,
        );
        assert_eq!(
            search_eval.rewritten_url.as_deref(),
            Some("https://scoped.test/search?q=rust")
        );

        // Unsupported `||widened.test^unsupported_tail` must not widen into blocking all of widened.test
        assert_eq!(
            engine.evaluate_request(
                "https://widened.test/app.js",
                "widened.test",
                "site.test",
                NetworkResourceType::Script,
            ),
            FilterDecision::Allow
        );

        // 4. Bounce debouncer rejects spoofed safelinks suffix, control chars, and empty hosts
        assert!(debounce_tracking_redirect(
            "https://evil-safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.org%2F"
        )
        .is_none());
        assert_eq!(
            debounce_tracking_redirect(
                "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.org%2F"
            )
            .as_deref(),
            Some("https://example.org/")
        );
        assert!(debounce_tracking_redirect(
            "https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.org%0D%0AX-Injected%3A%201"
        )
        .is_none());
        assert!(debounce_tracking_redirect("https://l.facebook.com/l.php?u=https%3A%2F%2F").is_none());
    }
}
