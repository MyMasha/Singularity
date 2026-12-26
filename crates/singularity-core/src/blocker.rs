//! Multi-Threaded Rust Network-Layer Ad, Tracker & Script Blocker
//! (uBlock Origin / EasyList / EasyPrivacy compatible), Cosmetic & Procedural Filter Engine,
//! Surrogate Scriptlet Catalogue, Extended ClearURLs + Anti-Bounce Debouncer,
//! uBlock Dynamic Filtering Matrix, Per-Site Shields Policies, and Bounded Live Logger.

use crate::net_util::{
    host_is_or_subdomain, normalize_host, normalize_host_cow, strip_ascii_prefix_ci,
    strip_url_scheme, to_ascii_lowercase_cow,
};
use aho_corasick::{AhoCorasick, MatchKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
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
        if src.is_empty() || dst.is_empty() {
            return;
        }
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
        const TP_SCRIPT: &[DynamicResourceKind] = &[
            DynamicResourceKind::ThirdPartyScript,
            DynamicResourceKind::ThirdParty,
            DynamicResourceKind::All,
        ];
        const TP_FRAME: &[DynamicResourceKind] = &[
            DynamicResourceKind::ThirdPartyFrame,
            DynamicResourceKind::ThirdParty,
            DynamicResourceKind::All,
        ];
        const TP_OTHER: &[DynamicResourceKind] =
            &[DynamicResourceKind::ThirdParty, DynamicResourceKind::All];
        const FP_SCRIPT: &[DynamicResourceKind] = &[
            DynamicResourceKind::FirstPartyScript,
            DynamicResourceKind::All,
        ];
        const FP_OTHER: &[DynamicResourceKind] = &[DynamicResourceKind::All];

        let kinds_slice = match (is_third_party, resource_type) {
            (true, NetworkResourceType::Script) => TP_SCRIPT,
            (true, NetworkResourceType::SubFrame) => TP_FRAME,
            (true, _) => TP_OTHER,
            (false, NetworkResourceType::Script) => FP_SCRIPT,
            (false, _) => FP_OTHER,
        };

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
struct ExtraRuleOptions {
    include_domains: Vec<String>,
    exclude_domains: Vec<String>,
    csp: Option<String>,
    removeparam: Option<RemoveParamMatcher>,
    redirect: Option<String>,
    canonical_key: String,
}

#[derive(Debug, Clone, Default)]
struct RuleOptions {
    third_party_only: bool,
    first_party_only: bool,
    important: bool,
    badfilter: bool,
    has_unsupported_option: bool,
    resource_type_mask: u8,
    excluded_resource_type_mask: u8,
    extra: Option<Box<ExtraRuleOptions>>,
}

impl RuleOptions {
    #[inline]
    fn extra_mut(&mut self) -> &mut ExtraRuleOptions {
        self.extra
            .get_or_insert_with(|| Box::new(ExtraRuleOptions::default()))
    }

    #[inline]
    fn canonical_key(&self) -> &str {
        self.extra
            .as_deref()
            .map_or("", |e| e.canonical_key.as_str())
    }

    #[inline]
    fn include_domains(&self) -> &[String] {
        self.extra
            .as_deref()
            .map_or(&[], |e| e.include_domains.as_slice())
    }

    #[inline]
    fn redirect(&self) -> Option<&str> {
        self.extra.as_deref().and_then(|e| e.redirect.as_deref())
    }

    #[inline]
    fn is_pure_optionless(&self) -> bool {
        !self.third_party_only
            && !self.first_party_only
            && !self.important
            && !self.badfilter
            && !self.has_unsupported_option
            && self.resource_type_mask == 0
            && self.excluded_resource_type_mask == 0
            && self.extra.as_deref().is_none_or(|e| {
                e.include_domains.is_empty()
                    && e.exclude_domains.is_empty()
                    && e.csp.is_none()
                    && e.removeparam.is_none()
                    && e.redirect.is_none()
            })
    }

    fn parse(raw: &str, canonical_key: String) -> Self {
        let mut opts = Self::default();
        if !canonical_key.is_empty() {
            opts.extra_mut().canonical_key = canonical_key;
        }
        for tok in split_options_preserving_values(raw) {
            let trimmed = tok.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(dom_list) = strip_ascii_prefix_ci(trimmed, "domain=") {
                let mut parsed_any = false;
                for dom in dom_list.split('|') {
                    let raw_dom = dom.trim();
                    let (is_exc, clean) = match raw_dom.strip_prefix('~') {
                        Some(exc) => (true, exc.trim_end_matches('.')),
                        None => (false, raw_dom.trim_end_matches('.')),
                    };
                    if !clean.is_empty() {
                        let extra = opts.extra_mut();
                        if is_exc {
                            extra.exclude_domains.push(clean.to_ascii_lowercase());
                        } else {
                            extra.include_domains.push(clean.to_ascii_lowercase());
                        }
                        parsed_any = true;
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
                    opts.extra_mut().csp = Some(v.to_string());
                } else {
                    opts.has_unsupported_option = true;
                }
                continue;
            }
            if let Some(rp_val) = strip_ascii_prefix_ci(trimmed, "removeparam=") {
                if let Some(matcher) = parse_removeparam_matcher(rp_val.trim()) {
                    opts.extra_mut().removeparam = Some(matcher);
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
                    opts.extra_mut().redirect = Some(v.to_string());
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
                "csp" => opts.extra_mut().csp = Some("*".to_string()),
                "removeparam" => opts.extra_mut().removeparam = Some(RemoveParamMatcher::All),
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
        if let Some(extra) = self.extra.as_deref() {
            if !extra.include_domains.is_empty() || !extra.exclude_domains.is_empty() {
                if fp_hierarchy.is_empty() {
                    return extra.include_domains.is_empty();
                }
                if extra
                    .exclude_domains
                    .iter()
                    .any(|exc| fp_hierarchy.contains(&exc.as_str()))
                {
                    return false;
                }
                if !extra.include_domains.is_empty()
                    && !extra
                        .include_domains
                        .iter()
                        .any(|inc| fp_hierarchy.contains(&inc.as_str()))
                {
                    return false;
                }
            }
        }
        true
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
struct RuleTarget {
    domain_anchor: Option<String>,
    path_prefix: Option<(String, bool)>,
    url_pattern: Option<String>,
}

impl RuleTarget {
    fn parse(cleaned_body: &str) -> Option<Self> {
        if let Some(dom_part) = cleaned_body.strip_prefix("||") {
            let (domain, path_prefix) = parse_domain_and_path(dom_part)?;
            return Some(Self {
                domain_anchor: Some(domain),
                path_prefix,
                url_pattern: None,
            });
        }
        let url_pattern = (!cleaned_body.is_empty() && cleaned_body != "*")
            .then(|| cleaned_body.to_ascii_lowercase());
        Some(Self {
            domain_anchor: None,
            path_prefix: None,
            url_pattern,
        })
    }

    fn matches(&self, options: &RuleOptions, ctx: &RequestContext<'_>) -> bool {
        if !options.matches(ctx.is_third_party, ctx.resource_type, ctx.fp_hierarchy) {
            return false;
        }
        if let Some(ref anchor) = self.domain_anchor {
            if !ctx.hierarchy.contains(&anchor.as_str()) {
                return false;
            }
        }
        if let Some((ref prefix, require_sep)) = self.path_prefix {
            if !ctx.req_path_lower.starts_with(prefix.as_str()) {
                return false;
            }
            if require_sep {
                if let Some(&b) = ctx.req_path_lower.as_bytes().get(prefix.len()) {
                    if !is_abp_separator(b) {
                        return false;
                    }
                }
            }
        }
        if let Some(ref pat) = self.url_pattern {
            if !ctx.url_lower.contains(pat.as_str()) {
                return false;
            }
        }
        true
    }
}

struct RequestContext<'a> {
    request_url: &'a str,
    url_lower: &'a str,
    req_path_lower: &'a str,
    host_lower: &'a str,
    fp_lower: &'a str,
    hierarchy: &'a [&'a str],
    fp_hierarchy: &'a [&'a str],
    is_third_party: bool,
    resource_type: NetworkResourceType,
}

#[derive(Debug, Clone)]
struct CspRule {
    target: RuleTarget,
    directive: String,
    options: RuleOptions,
    is_exception: bool,
}

#[derive(Debug, Clone)]
struct RemoveParamRule {
    target: RuleTarget,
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
            other if !other.is_ascii_alphanumeric() => RegexAtom::Literal(other),
            _ => return None,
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
                other if !other.is_ascii_alphanumeric() => CharClassItem::Single(other),
                _ => return None,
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
            Some(q @ ('*' | '+' | '?')) => {
                if is_anchor {
                    return None;
                }
                self.pos += 1;
                if self.peek() == Some('?') {
                    self.pos += 1;
                }
                let boxed = Box::new(atom);
                match q {
                    '*' => RegexAst::ZeroOrMore(boxed),
                    '+' => RegexAst::OneOrMore(boxed),
                    _ => RegexAst::ZeroOrOne(boxed),
                }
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
        if self.states.is_empty() || self.start >= self.states.len() {
            return false;
        }
        let anchored_start = matches!(self.states[self.start], NfaState::StartAnchor(_));
        let mut chars = input.chars();
        let mut current = [0u16; MAX_NFA_STATES];
        let mut current_len = 0usize;
        let mut expanded = [0u16; MAX_NFA_STATES];
        let mut next = [0u16; MAX_NFA_STATES];
        let mut visited = [false; MAX_NFA_STATES];
        let mut is_start = true;

        #[inline(always)]
        fn push_unvisited(
            st: usize,
            visited: &mut [bool; MAX_NFA_STATES],
            expanded: &mut [u16; MAX_NFA_STATES],
            expanded_len: &mut usize,
        ) {
            if st < MAX_NFA_STATES && !visited[st] && *expanded_len < MAX_NFA_STATES {
                visited[st] = true;
                expanded[*expanded_len] = st as u16;
                *expanded_len += 1;
            }
        }

        loop {
            if !is_start && current_len == 0 && anchored_start {
                return false;
            }
            let ch_opt = chars.next();
            let is_end = ch_opt.is_none();

            let mut expanded_len = 0usize;
            push_unvisited(self.start, &mut visited, &mut expanded, &mut expanded_len);
            for &st in &current[..current_len] {
                push_unvisited(st as usize, &mut visited, &mut expanded, &mut expanded_len);
            }
            let mut idx = 0usize;
            while idx < expanded_len {
                let st = expanded[idx] as usize;
                idx += 1;
                match &self.states[st] {
                    NfaState::Nop(target) => {
                        push_unvisited(*target, &mut visited, &mut expanded, &mut expanded_len);
                    }
                    NfaState::Split(a, b) => {
                        push_unvisited(*a, &mut visited, &mut expanded, &mut expanded_len);
                        push_unvisited(*b, &mut visited, &mut expanded, &mut expanded_len);
                    }
                    NfaState::StartAnchor(target) if is_start => {
                        push_unvisited(*target, &mut visited, &mut expanded, &mut expanded_len);
                    }
                    NfaState::EndAnchor(target) if is_end => {
                        push_unvisited(*target, &mut visited, &mut expanded, &mut expanded_len);
                    }
                    _ => {}
                }
            }
            if visited[0] {
                return true;
            }
            for &st in &expanded[..expanded_len] {
                visited[st as usize] = false;
            }
            let Some(ch) = ch_opt else {
                break;
            };
            let mut next_len = 0usize;
            for &st in &expanded[..expanded_len] {
                if let NfaState::Atom { atom, next: target } = &self.states[st as usize] {
                    if atom.matches(ch, self.case_insensitive) && next_len < MAX_NFA_STATES {
                        next[next_len] = *target as u16;
                        next_len += 1;
                    }
                }
            }
            current[..next_len].copy_from_slice(&next[..next_len]);
            current_len = next_len;
            is_start = false;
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

/// Substring rule index powered by `aho_corasick::AhoCorasick` (ASCII case-insensitive,
/// overlapping standard match) while retaining the compact 4-gram structural fields for
/// diagnostic invariants. Always preserves exact linear-scan precedence (smallest `rule_idx`).
#[derive(Debug)]
struct SubstringRuleIndex {
    short_indices: Vec<usize>,
    by_gram: HashMap<u32, Vec<GramPosting>, GramHashBuilder>,
    gram_bitset: Box<[u64; 1024]>,
    patterns: Vec<String>,
    pattern_to_bucket: HashMap<String, usize>,
    bucket_rules: Vec<Vec<usize>>,
    ac: OnceLock<Option<Arc<AhoCorasick>>>,
}

impl Clone for SubstringRuleIndex {
    fn clone(&self) -> Self {
        let cloned_ac = OnceLock::new();
        if let Some(opt) = self.ac.get() {
            let _ = cloned_ac.set(opt.clone());
        }
        Self {
            short_indices: self.short_indices.clone(),
            by_gram: self.by_gram.clone(),
            gram_bitset: self.gram_bitset.clone(),
            patterns: self.patterns.clone(),
            pattern_to_bucket: self.pattern_to_bucket.clone(),
            bucket_rules: self.bucket_rules.clone(),
            ac: cloned_ac,
        }
    }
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
            gram_bitset: Box::new([0u64; 1024]),
            patterns: Vec::new(),
            pattern_to_bucket: HashMap::new(),
            bucket_rules: Vec::new(),
            ac: OnceLock::new(),
        }
    }

    fn insert(&mut self, pattern: &str, rule_idx: usize) {
        if let Some(&bucket_idx) = self.pattern_to_bucket.get(pattern) {
            let bucket = &mut self.bucket_rules[bucket_idx];
            if bucket.last().copied() != Some(rule_idx) {
                bucket.push(rule_idx);
            }
        } else {
            let bucket_idx = self.patterns.len();
            self.patterns.push(pattern.to_string());
            self.pattern_to_bucket.insert(pattern.to_string(), bucket_idx);
            self.bucket_rules.push(vec![rule_idx]);
            self.ac = OnceLock::new();
        }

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

    fn ensure_ac(&self) -> Option<&Arc<AhoCorasick>> {
        self.ac
            .get_or_init(|| {
                if self.patterns.is_empty() {
                    return None;
                }
                AhoCorasick::builder()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::Standard)
                    .build(&self.patterns)
                    .ok()
                    .map(Arc::new)
            })
            .as_ref()
    }

    fn find_first_match<F>(&self, url: &str, mut predicate: F) -> Option<usize>
    where
        F: FnMut(usize, Option<usize>) -> bool,
    {
        if self.patterns.is_empty() {
            return None;
        }
        let mut best_idx = usize::MAX;
        if let Some(ac) = self.ensure_ac() {
            for mat in ac.find_overlapping_iter(url) {
                let bucket = &self.bucket_rules[mat.pattern().as_usize()];
                for &idx in bucket {
                    if idx >= best_idx {
                        break;
                    }
                    if predicate(idx, Some(mat.start())) {
                        best_idx = idx;
                        if best_idx == 0 {
                            return Some(0);
                        }
                        break;
                    }
                }
            }
            return (best_idx != usize::MAX).then_some(best_idx);
        }

        // Fallback if automaton construction ever failed on pathological input.
        for bucket in &self.bucket_rules {
            for &idx in bucket {
                if idx >= best_idx {
                    break;
                }
                if predicate(idx, None) {
                    best_idx = idx;
                    if best_idx == 0 {
                        return Some(0);
                    }
                    break;
                }
            }
        }
        (best_idx != usize::MAX).then_some(best_idx)
    }

    #[cfg(test)]
    fn find_first_match_4gram<F>(&self, url_lower: &str, mut predicate: F) -> Option<usize>
    where
        F: FnMut(usize, Option<usize>) -> bool,
    {
        let mut best_idx = usize::MAX;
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
        (best_idx != usize::MAX).then_some(best_idx)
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

fn index_rule_target(
    target: &RuleTarget,
    include_domains: &[String],
    by_domain: &mut HashMap<String, Vec<usize>>,
    by_fp_domain: &mut HashMap<String, Vec<usize>>,
    generic: &mut Vec<usize>,
    idx: usize,
) {
    if let Some(ref anchor) = target.domain_anchor {
        push_unique_domain_index(by_domain, anchor, idx);
    } else if !include_domains.is_empty() {
        for dom in include_domains {
            push_unique_domain_index(by_fp_domain, dom, idx);
        }
    } else {
        generic.push(idx);
    }
}

type DomainBucketLookup<'m, 'h> = (&'m HashMap<String, Vec<usize>>, &'h [&'h str]);

fn collect_indexed_candidates<'m, 'h>(
    generic: &'m [usize],
    lookups: &[DomainBucketLookup<'m, 'h>],
) -> Cow<'m, [usize]> {
    let mut first_hit: Option<&'m [usize]> = if generic.is_empty() {
        None
    } else {
        Some(generic)
    };
    let mut owned: Option<Vec<usize>> = None;

    for &(by_domain, hierarchy) in lookups {
        if by_domain.is_empty() {
            continue;
        }
        for &dom in hierarchy {
            if let Some(indices) = by_domain.get(dom) {
                if indices.is_empty() {
                    continue;
                }
                if let Some(ref mut vec) = owned {
                    vec.extend_from_slice(indices);
                } else if let Some(first) = first_hit {
                    let mut vec = Vec::with_capacity(first.len() + indices.len());
                    vec.extend_from_slice(first);
                    vec.extend_from_slice(indices);
                    owned = Some(vec);
                } else {
                    first_hit = Some(indices.as_slice());
                }
            }
        }
    }

    if let Some(mut vec) = owned {
        vec.sort_unstable();
        vec.dedup();
        Cow::Owned(vec)
    } else if let Some(slice) = first_hit {
        Cow::Borrowed(slice)
    } else {
        Cow::Borrowed(&[])
    }
}

/// Immutable compiled network and cosmetic filter tables shared behind `Arc` so cloning
/// [`UBlockNetworkEngine`] is O(1) with copy-on-write mutation via `Arc::make_mut`.
#[derive(Debug, Clone, Default)]
pub struct CompiledFilterTables {
    blocked_pure_domains: HashSet<Box<str>>,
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
}

/// Thread-safe Rust network + cosmetic filter engine evaluating uBlock Origin rules at wire speed.
pub struct UBlockNetworkEngine {
    tables: Arc<CompiledFilterTables>,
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
            tables: Arc::clone(&self.tables),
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
@@||accounts.google.com/gsi/
@@||accounts.google.com/o/oauth2/
"#;

impl UBlockNetworkEngine {
    pub fn new() -> Self {
        Self::from_compiled_tables(CompiledFilterTables::default())
    }

    /// Constructs an engine from pre-compiled or deserialized [`CompiledFilterTables`].
    pub fn from_compiled_tables(tables: CompiledFilterTables) -> Self {
        Self {
            tables: Arc::new(tables),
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

    /// Returns a shared handle to the immutable compiled filter tables.
    pub fn compiled_tables(&self) -> Arc<CompiledFilterTables> {
        Arc::clone(&self.tables)
    }

    fn try_add_procedural_rule(
        &mut self,
        sel: &str,
        include_domains: Vec<String>,
        exclude_domains: Vec<String>,
    ) -> bool {
        let Some(parsed) = parse_procedural_selector(sel) else {
            return false;
        };
        let base_ok = parsed.base_selector.is_empty()
            || Self::validate_custom_cosmetic_selector(&parsed.base_selector).is_ok();
        let styles_ok = parsed.operators.iter().all(|op| match op {
            ProceduralOperator::Style(decl) => is_safe_style_declaration(decl),
            _ => true,
        });
        if !(base_ok && styles_ok && is_safe_procedural_raw_selector(&parsed.raw_selector)) {
            return false;
        }
        let tables = Arc::make_mut(&mut self.tables);
        let idx = tables.procedural_rules.len();
        if include_domains.is_empty() {
            tables.generic_procedural_indices.push(idx);
        } else {
            for dom in &include_domains {
                push_unique_domain_index(&mut tables.procedural_by_domain, dom, idx);
            }
        }
        tables.procedural_rules.push(ProceduralCosmeticEntry {
            include_domains,
            exclude_domains,
            rule: parsed,
        });
        true
    }

    /// Returns the built-in catalogue of standard uBlock / EasyList / Privacy / Annoyance lists.
    pub fn default_subscriptions() -> Vec<FilterListSubscription> {
        const DEFAULTS: &[(&str, &str, FilterListKind, &str, bool)] = &[
            ("easylist", "EasyList", FilterListKind::EasyList, "https://easylist.to/easylist/easylist.txt", true),
            ("easyprivacy", "EasyPrivacy", FilterListKind::EasyPrivacy, "https://easylist.to/easylist/easyprivacy.txt", true),
            ("ublock-filters", "uBlock filters — Ads", FilterListKind::UBlockCore, "https://ublockorigin.github.io/uAssets/filters/filters.txt", true),
            ("ublock-privacy", "uBlock filters — Privacy", FilterListKind::UBlockPrivacy, "https://ublockorigin.github.io/uAssets/filters/privacy.txt", true),
            ("ublock-badware", "uBlock filters — Badware risks", FilterListKind::UBlockBadware, "https://ublockorigin.github.io/uAssets/filters/badware.txt", true),
            ("ublock-unbreak", "uBlock filters — Unbreak", FilterListKind::UBlockUnbreak, "https://ublockorigin.github.io/uAssets/filters/unbreak.txt", true),
            ("ublock-annoyances", "uBlock filters — Annoyances", FilterListKind::UBlockAnnoyances, "https://ublockorigin.github.io/uAssets/filters/annoyances.txt", true),
            ("easylist-cookie", "EasyList Cookie Notices", FilterListKind::EasyListCookie, "https://secure.fanboy.co.nz/fanboy-cookiemonster.txt", true),
            ("fanboy-annoyances", "Fanboy's Annoyance List", FilterListKind::FanboyAnnoyances, "https://easylist.to/easylist/fanboy-annoyance.txt", false),
            ("liste-fr", "FRA: Liste FR", FilterListKind::ListeFr, "https://easylist-downloads.adblockplus.org/liste_fr.txt", true),
        ];
        DEFAULTS
            .iter()
            .map(|&(id, name, kind, source_url, enabled)| FilterListSubscription {
                id: id.into(),
                name: name.into(),
                kind,
                source_url: source_url.into(),
                enabled,
                etag: None,
                last_modified: None,
                rule_count: 0,
                last_updated_unix: 0,
            })
            .collect()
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
        let idx = self.subscriptions.len();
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
        &self.subscriptions[idx]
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
                    let tables = Arc::make_mut(&mut self.tables);
                    let idx = tables.cosmetic_exceptions.len();
                    if inc.is_empty() {
                        tables.generic_cosmetic_exc_indices.push(idx);
                    } else {
                        for dom in &inc {
                            push_unique_domain_index(&mut tables.cosmetic_exc_by_domain, dom, idx);
                        }
                    }
                    tables.cosmetic_exceptions.push(CosmeticEntry {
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
                let (inc, exc) = parse_cosmetic_domains(dom_part);
                if self.try_add_procedural_rule(selector.trim(), inc, exc) {
                    stats.procedural_rules_added += 1;
                    stats.total_added += 1;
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
                        let tables = Arc::make_mut(&mut self.tables);
                        let idx = tables.scriptlet_rules.len();
                        if inc.is_empty() {
                            tables.generic_scriptlet_indices.push(idx);
                        } else {
                            for dom in &inc {
                                push_unique_domain_index(&mut tables.scriptlet_by_domain, dom, idx);
                            }
                        }
                        tables.scriptlet_rules.push(ScriptletEntry {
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
                    if self.try_add_procedural_rule(sel, inc, exc) {
                        stats.procedural_rules_added += 1;
                        stats.total_added += 1;
                    }
                    continue;
                }
                if Self::validate_custom_cosmetic_selector(sel).is_ok() {
                    let tables = Arc::make_mut(&mut self.tables);
                    let idx = tables.cosmetic_rules.len();
                    if inc.is_empty() {
                        tables.generic_cosmetic_indices.push(idx);
                    } else {
                        for dom in &inc {
                            push_unique_domain_index(&mut tables.cosmetic_by_domain, dom, idx);
                        }
                    }
                    tables.cosmetic_rules.push(CosmeticEntry {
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
                    let key = canonical_network_rule_key_with_options(body, Some(opt_str));
                    (body, RuleOptions::parse(opt_str, key))
                }
                None => {
                    let key = canonical_network_rule_key_with_options(rule, None);
                    let mut opts = RuleOptions::default();
                    if !key.is_empty() {
                        opts.extra_mut().canonical_key = key;
                    }
                    (rule, opts)
                }
            };

            if options.has_unsupported_option {
                continue;
            }

            if options.badfilter {
                let key = options.canonical_key().to_string();
                Arc::make_mut(&mut self.tables).badfilter_keys.insert(key);
                stats.badfilter_rules_added += 1;
                stats.total_added += 1;
                continue;
            }

            // Handle `$csp=...` directives (document header injection, does not block request itself)
            let csp_opt = options.extra.as_deref_mut().and_then(|e| e.csp.take());
            if let Some(directive) = csp_opt {
                let is_exception = rule_body.starts_with("@@");
                if !is_exception && directive == "*" {
                    continue;
                }
                let cleaned_body = rule_body.strip_prefix("@@").unwrap_or(rule_body);
                let Some(target) = RuleTarget::parse(cleaned_body) else {
                    continue;
                };
                let tables = Arc::make_mut(&mut self.tables);
                let idx = tables.csp_rules.len();
                if is_exception {
                    tables.has_csp_exceptions = true;
                }
                index_rule_target(
                    &target,
                    options.include_domains(),
                    &mut tables.csp_by_domain,
                    &mut tables.csp_by_fp_domain,
                    &mut tables.generic_csp_indices,
                    idx,
                );
                tables.csp_rules.push(CspRule {
                    target,
                    directive,
                    options,
                    is_exception,
                });
                stats.csp_rules_added += 1;
                stats.total_added += 1;
                continue;
            }

            // Handle `$removeparam=...` URL query parameter stripping rules
            let rp_opt = options
                .extra
                .as_deref_mut()
                .and_then(|e| e.removeparam.take());
            if let Some(matcher) = rp_opt {
                let is_exception = rule_body.starts_with("@@");
                let cleaned_body = rule_body.strip_prefix("@@").unwrap_or(rule_body);
                let Some(target) = RuleTarget::parse(cleaned_body) else {
                    continue;
                };
                let tables = Arc::make_mut(&mut self.tables);
                let idx = tables.removeparam_rules.len();
                index_rule_target(
                    &target,
                    options.include_domains(),
                    &mut tables.removeparam_by_domain,
                    &mut tables.removeparam_by_fp_domain,
                    &mut tables.generic_removeparam_indices,
                    idx,
                );
                tables.removeparam_rules.push(RemoveParamRule {
                    target,
                    matcher,
                    options,
                    is_exception,
                });
                stats.removeparam_rules_added += 1;
                stats.total_added += 1;
                continue;
            }

            let has_redirect = options.redirect().is_some();
            let is_important = options.important;
            let tables = Arc::make_mut(&mut self.tables);

            if let Some(exc) = rule_body.strip_prefix("@@||") {
                if let Some(parsed) = parse_domain_anchored_rule(exc, options) {
                    match parsed {
                        ParsedDomainRule::DomainPath(domain, path_rule) => {
                            tables
                                .exception_domain_paths
                                .entry(domain)
                                .or_default()
                                .push(path_rule);
                        }
                        ParsedDomainRule::DomainOnly(domain, opts) => {
                            tables
                                .exception_domains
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
                    let idx = tables.exception_substrings.len();
                    tables.exception_substrings_index.insert(&pattern, idx);
                    tables.exception_substrings.push((pattern, options));
                    stats.exception_rules_added += 1;
                    stats.total_added += 1;
                }
            } else if let Some(dom_rule) = rule_body.strip_prefix("||") {
                if let Some(parsed) = parse_domain_anchored_rule(dom_rule, options) {
                    if is_important {
                        tables.has_important_rules = true;
                    }
                    match parsed {
                        ParsedDomainRule::DomainPath(domain, path_rule) => {
                            tables
                                .blocked_domain_paths
                                .entry(domain)
                                .or_default()
                                .push(path_rule);
                        }
                        ParsedDomainRule::DomainOnly(domain, opts) => {
                            if opts.is_pure_optionless() {
                                tables
                                    .blocked_pure_domains
                                    .insert(domain.into_boxed_str());
                            } else {
                                tables
                                    .blocked_domains
                                    .entry(domain)
                                    .or_default()
                                    .push(opts);
                            }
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
                    let idx = tables.url_substrings.len();
                    if is_important {
                        tables.has_important_rules = true;
                        tables.important_url_substring_indices.push(idx);
                    }
                    tables.url_substrings_index.insert(&pattern, idx);
                    tables.url_substrings.push((pattern, options));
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
        let effective_policy = self
            .lookup_site_policy(fp_slice)
            .unwrap_or(&self.global_policy);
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

        // Fast path for pure optionless `||domain^` rules checked BEFORE lowercasing `request_url`.
        if !include_details
            && !self.tables.blocked_pure_domains.is_empty()
            && !self.tables.has_important_rules
            && !effective_policy.block_all_scripts
            && self.tables.exception_domain_paths.is_empty()
            && self.tables.exception_substrings.is_empty()
        {
            let dynamic_action = self.dynamic_matrix.evaluate_hierarchies(
                fp_slice,
                hierarchy,
                is_third_party,
                resource_type,
            );
            if !matches!(dynamic_action, Some(DynamicRuleAction::Allow | DynamicRuleAction::Block))
                && !self.tables.exception_domains.is_empty()
            {
                let has_badfilter = !self.tables.badfilter_keys.is_empty();
                let mut exempted = false;
                for &candidate in hierarchy {
                    if let Some(opts_list) = self.tables.exception_domains.get(candidate) {
                        if opts_list.iter().any(|opts| {
                            (!has_badfilter || !self.is_badfiltered(opts.canonical_key()))
                                && opts.matches(is_third_party, resource_type, fp_slice)
                        }) {
                            exempted = true;
                            break;
                        }
                    }
                }
                if !exempted {
                    if let Some(blocked_dom) = self.match_pure_blocked_domain(hierarchy, has_badfilter) {
                        let decision = FilterDecision::BlockedByDomainRule(blocked_dom.to_string());
                        self.blocked_count.fetch_add(1, Ordering::Relaxed);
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
                            dynamic_action,
                            rewritten_url: None,
                        };
                    }
                }
            } else if !matches!(dynamic_action, Some(DynamicRuleAction::Allow | DynamicRuleAction::Block))
                && self.tables.exception_domains.is_empty()
            {
                let has_badfilter = !self.tables.badfilter_keys.is_empty();
                if let Some(blocked_dom) = self.match_pure_blocked_domain(hierarchy, has_badfilter) {
                    let decision = FilterDecision::BlockedByDomainRule(blocked_dom.to_string());
                    self.blocked_count.fetch_add(1, Ordering::Relaxed);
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
                        dynamic_action,
                        rewritten_url: None,
                    };
                }
            }
        }

        let url_lower = to_ascii_lowercase_cow(request_url);
        let req_path_lower = extract_url_path_lower(&url_lower);
        let ctx = RequestContext {
            request_url,
            url_lower: &url_lower,
            req_path_lower: req_path_lower.as_ref(),
            host_lower: &host_lower,
            fp_lower: &fp_lower,
            hierarchy,
            fp_hierarchy: fp_slice,
            is_third_party,
            resource_type,
        };

        let csp_directives = if include_details {
            self.csp_directives_for_request(&ctx)
        } else {
            Vec::new()
        };
        let rewritten_url = if include_details {
            self.apply_removeparam_rules(&ctx)
        } else {
            None
        };

        let finish = |decision: FilterDecision,
                      redir: Option<&str>,
                      dynamic_action: Option<DynamicRuleAction>,
                      dynamic_rule_matched: bool| {
            let redirect_resource = if include_details {
                redir.and_then(lookup_surrogate_resource)
            } else {
                None
            };
            let log_redir = if self.is_logger_enabled() && redirect_resource.is_none() {
                redir.and_then(lookup_surrogate_resource)
            } else {
                None
            };
            let log_redir_name = redirect_resource
                .as_ref()
                .or(log_redir.as_ref())
                .map(|r| r.name.as_str());
            self.record_log_if_enabled(
                ctx.fp_lower,
                ctx.host_lower,
                ctx.request_url,
                ctx.resource_type,
                &decision,
                log_redir_name,
                dynamic_rule_matched,
            );
            FilterEvaluationResult {
                decision,
                redirect_resource,
                csp_directives,
                dynamic_action,
                rewritten_url,
            }
        };

        if effective_policy.block_all_scripts && resource_type == NetworkResourceType::Script {
            let script_allowed = effective_policy
                .allowed_script_domains
                .iter()
                .any(|allowed| host_matches_domain(ctx.host_lower, allowed));
            if !script_allowed {
                self.blocked_count.fetch_add(1, Ordering::Relaxed);
                return finish(
                    FilterDecision::BlockedByPatternRule("site-policy:block_all_scripts".to_string()),
                    None,
                    None,
                    false,
                );
            }
        }

        // 2. `$important` blocking rules take precedence even over `@@` exceptions and dynamic rules
        if self.tables.has_important_rules {
            if let Some((decision, redir)) = self.match_static_block_rules(&ctx, true) {
                self.blocked_count.fetch_add(1, Ordering::Relaxed);
                return finish(decision, redir, None, false);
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
                return finish(
                    FilterDecision::AllowByExceptionRule(format!("dynamic-allow:{}", ctx.host_lower)),
                    None,
                    dynamic_action,
                    true,
                );
            }
            Some(DynamicRuleAction::Block) => {
                self.blocked_count.fetch_add(1, Ordering::Relaxed);
                return finish(
                    FilterDecision::BlockedByDomainRule(format!("dynamic-block:{}", ctx.host_lower)),
                    None,
                    dynamic_action,
                    true,
                );
            }
            Some(DynamicRuleAction::Noop) | None => {}
        }

        // 4. PingBeacon defense (3rd-party always blocked; 1st-party blocked under Aggressive policy)
        if resource_type == NetworkResourceType::PingBeacon
            && (is_third_party || effective_policy.adblock_level == AdblockLevel::Aggressive)
        {
            self.blocked_count.fetch_add(1, Ordering::Relaxed);
            return finish(
                FilterDecision::BlockedBeaconOrPing,
                None,
                dynamic_action,
                false,
            );
        }

        let has_badfilter = !self.tables.badfilter_keys.is_empty();

        // 5. Static exception rules (`@@||domain^`, `@@||domain/path`, `@@pattern`)
        if !self.tables.exception_domains.is_empty() || !self.tables.exception_domain_paths.is_empty() {
            for &candidate in hierarchy {
                if let Some(opts_list) = self.tables.exception_domains.get(candidate) {
                    if opts_list.iter().any(|opts| {
                        (!has_badfilter || !self.is_badfiltered(opts.canonical_key()))
                            && opts.matches(is_third_party, resource_type, fp_slice)
                    }) {
                        return finish(
                            FilterDecision::AllowByExceptionRule(candidate.to_string()),
                            None,
                            dynamic_action,
                            false,
                        );
                    }
                }
                if let Some(path_rules) = self.tables.exception_domain_paths.get(candidate) {
                    for rule in path_rules {
                        if (!has_badfilter || !self.is_badfiltered(rule.options.canonical_key()))
                            && rule
                                .options
                                .matches(is_third_party, resource_type, fp_slice)
                            && rule.matches_path(ctx.req_path_lower)
                        {
                            return finish(
                                FilterDecision::AllowByExceptionRule(format!(
                                    "{}{}",
                                    candidate, rule.path_prefix
                                )),
                                None,
                                dynamic_action,
                                false,
                            );
                        }
                    }
                }
            }
        }
        if !self.tables.exception_substrings.is_empty() {
            if let Some(idx) = self.tables.exception_substrings_index.find_first_match(
                ctx.request_url,
                |idx, exact_start| {
                    let (pat, opts) = &self.tables.exception_substrings[idx];
                    opts.matches(is_third_party, resource_type, fp_slice)
                        && matches_substring_candidate(ctx.url_lower, pat, exact_start)
                        && (!has_badfilter || !self.is_badfiltered(opts.canonical_key()))
                },
            ) {
                return finish(
                    FilterDecision::AllowByExceptionRule(
                        self.tables.exception_substrings[idx].0.clone(),
                    ),
                    None,
                    dynamic_action,
                    false,
                );
            }
        }

        // 6. Standard static blocking rules (skipping `$badfilter` disabled rules)
        if let Some((decision, redir)) = self.match_static_block_rules(&ctx, false) {
            self.blocked_count.fetch_add(1, Ordering::Relaxed);
            return finish(decision, redir, dynamic_action, false);
        }

        finish(
            FilterDecision::Allow,
            None,
            dynamic_action,
            dynamic_action.is_some(),
        )
    }

    #[inline]
    fn is_badfiltered_pure_domain(&self, domain: &str) -> bool {
        if self.tables.badfilter_keys.is_empty() {
            return false;
        }
        let key_caret = format!("||{domain}^");
        if self.tables.badfilter_keys.contains(&key_caret) {
            return true;
        }
        let key_bare = format!("||{domain}");
        self.tables.badfilter_keys.contains(&key_bare)
    }

    #[inline]
    fn match_pure_blocked_domain<'a>(
        &self,
        hierarchy: &[&'a str],
        has_badfilter: bool,
    ) -> Option<&'a str> {
        hierarchy.iter().copied().find(|&candidate| {
            self.tables.blocked_pure_domains.contains(candidate)
                && (!has_badfilter || !self.is_badfiltered_pure_domain(candidate))
        })
    }

    #[inline]
    fn is_badfiltered(&self, canonical_key: &str) -> bool {
        if self.tables.badfilter_keys.contains(canonical_key) {
            return true;
        }
        if let Some((body, _opts)) = canonical_key.split_once('$') {
            if !body.is_empty() && self.tables.badfilter_keys.contains(body) {
                return true;
            }
        }
        false
    }

    fn match_static_block_rules<'a>(
        &'a self,
        ctx: &RequestContext<'_>,
        only_important: bool,
    ) -> Option<(FilterDecision, Option<&'a str>)> {
        let has_badfilter = !self.tables.badfilter_keys.is_empty();

        if !only_important && !self.tables.blocked_pure_domains.is_empty() {
            if let Some(candidate) = self.match_pure_blocked_domain(ctx.hierarchy, has_badfilter) {
                return Some((
                    FilterDecision::BlockedByDomainRule(candidate.to_string()),
                    None,
                ));
            }
        }

        if !self.tables.blocked_domains.is_empty() {
            for &candidate in ctx.hierarchy {
                if let Some(opts_list) = self.tables.blocked_domains.get(candidate) {
                    for opts in opts_list {
                        if only_important && !opts.important {
                            continue;
                        }
                        if has_badfilter && self.is_badfiltered(opts.canonical_key()) {
                            continue;
                        }
                        if opts.matches(ctx.is_third_party, ctx.resource_type, ctx.fp_hierarchy) {
                            return Some((
                                FilterDecision::BlockedByDomainRule(candidate.to_string()),
                                opts.redirect(),
                            ));
                        }
                    }
                }
            }
        }

        if !self.tables.blocked_domain_paths.is_empty() {
            for &candidate in ctx.hierarchy {
                if let Some(path_rules) = self.tables.blocked_domain_paths.get(candidate) {
                    for rule in path_rules {
                        if only_important && !rule.options.important {
                            continue;
                        }
                        if has_badfilter && self.is_badfiltered(rule.options.canonical_key()) {
                            continue;
                        }
                        if rule.options.matches(
                            ctx.is_third_party,
                            ctx.resource_type,
                            ctx.fp_hierarchy,
                        ) && rule.matches_path(ctx.req_path_lower)
                        {
                            return Some((
                                FilterDecision::BlockedByPatternRule(format!(
                                    "||{}{}",
                                    candidate, rule.path_prefix
                                )),
                                rule.options.redirect(),
                            ));
                        }
                    }
                }
            }
        }

        if only_important {
            for &idx in &self.tables.important_url_substring_indices {
                let (pat, opts) = &self.tables.url_substrings[idx];
                if has_badfilter && self.is_badfiltered(opts.canonical_key()) {
                    continue;
                }
                if opts.matches(ctx.is_third_party, ctx.resource_type, ctx.fp_hierarchy)
                    && ctx.url_lower.contains(pat.as_str())
                {
                    return Some((
                        FilterDecision::BlockedByPatternRule(pat.clone()),
                        opts.redirect(),
                    ));
                }
            }
        } else if !self.tables.url_substrings.is_empty() {
            if let Some(idx) =
                self.tables
                    .url_substrings_index
                    .find_first_match(ctx.request_url, |idx, exact_start| {
                        let (pat, opts) = &self.tables.url_substrings[idx];
                        opts.matches(ctx.is_third_party, ctx.resource_type, ctx.fp_hierarchy)
                            && matches_substring_candidate(ctx.url_lower, pat, exact_start)
                            && (!has_badfilter || !self.is_badfiltered(opts.canonical_key()))
                    })
            {
                let (pat, opts) = &self.tables.url_substrings[idx];
                return Some((
                    FilterDecision::BlockedByPatternRule(pat.clone()),
                    opts.redirect(),
                ));
            }
        }

        None
    }

    fn csp_directives_for_request(&self, ctx: &RequestContext<'_>) -> Vec<String> {
        if self.tables.csp_rules.is_empty() {
            return Vec::new();
        }
        let candidates = collect_indexed_candidates(
            &self.tables.generic_csp_indices,
            &[
                (&self.tables.csp_by_domain, ctx.hierarchy),
                (&self.tables.csp_by_fp_domain, ctx.fp_hierarchy),
            ],
        );
        if candidates.is_empty() {
            return Vec::new();
        }
        let has_badfilter = !self.tables.badfilter_keys.is_empty();

        let mut excluded_directives: HashSet<&str> = HashSet::new();
        if self.tables.has_csp_exceptions {
            for &idx in candidates.iter() {
                let rule = &self.tables.csp_rules[idx];
                if !rule.is_exception
                    || (has_badfilter && self.is_badfiltered(rule.options.canonical_key()))
                {
                    continue;
                }
                if rule.target.matches(&rule.options, ctx) {
                    if rule.directive == "*" {
                        return Vec::new();
                    }
                    excluded_directives.insert(rule.directive.as_str());
                }
            }
        }

        let mut directives = Vec::new();
        for &idx in candidates.iter() {
            let rule = &self.tables.csp_rules[idx];
            if rule.is_exception
                || (has_badfilter && self.is_badfiltered(rule.options.canonical_key()))
                || (!excluded_directives.is_empty()
                    && excluded_directives.contains(rule.directive.as_str()))
            {
                continue;
            }
            if rule.target.matches(&rule.options, ctx)
                && !directives.iter().any(|d| d == &rule.directive)
            {
                directives.push(rule.directive.clone());
            }
        }
        directives
    }

    fn apply_removeparam_rules(&self, ctx: &RequestContext<'_>) -> Option<String> {
        if self.tables.removeparam_rules.is_empty() {
            return None;
        }
        // RFC 3986: split fragment (`#...`) BEFORE query (`?...`) so `?` inside a SPA hash
        // route (`#/view?track=1`) is never mistaken for a URL query string.
        let (before_frag, frag_opt) = match ctx.request_url.split_once('#') {
            Some((b, f)) => (b, Some(f)),
            None => (ctx.request_url, None),
        };
        let (base, query) = before_frag.split_once('?')?;
        let candidates = collect_indexed_candidates(
            &self.tables.generic_removeparam_indices,
            &[
                (&self.tables.removeparam_by_domain, ctx.hierarchy),
                (&self.tables.removeparam_by_fp_domain, ctx.fp_hierarchy),
            ],
        );
        if candidates.is_empty() {
            return None;
        }
        let has_badfilter = !self.tables.badfilter_keys.is_empty();
        let mut excluded_matchers: Vec<&RemoveParamMatcher> = Vec::new();
        let mut matchers_to_remove: Vec<&RemoveParamMatcher> = Vec::new();
        for &idx in candidates.iter() {
            let rule = &self.tables.removeparam_rules[idx];
            if has_badfilter && self.is_badfiltered(rule.options.canonical_key()) {
                continue;
            }
            if rule.target.matches(&rule.options, ctx) {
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
        let should_drop_pair = |pair: &str| -> bool {
            if pair.is_empty() {
                return false;
            }
            let key = pair.split_once('=').map_or(pair, |(k, _)| k);
            let is_exempted = excluded_matchers.iter().any(|m| m.matches(key, pair));
            !is_exempted && matchers_to_remove.iter().any(|m| m.matches(key, pair))
        };
        // Fast path: zero-allocation scan when no parameter needs stripping.
        if !query.split('&').any(should_drop_pair) {
            return None;
        }
        let mut out = String::with_capacity(ctx.request_url.len());
        out.push_str(base);
        let mut wrote_any = false;
        for pair in query.split('&') {
            if pair.is_empty() || should_drop_pair(pair) {
                continue;
            }
            out.push(if wrote_any { '&' } else { '?' });
            wrote_any = true;
            out.push_str(pair);
        }
        if let Some(frag) = frag_opt {
            out.push('#');
            out.push_str(frag);
        }
        Some(out)
    }

    /// Renders all unconditional (generic) CSS cosmetic hiding selectors as a single stylesheet
    /// suitable for 1x-per-generation `Arc<str>` caching.
    pub fn generic_cosmetic_css(&self) -> String {
        if self.tables.generic_cosmetic_indices.is_empty() {
            return String::new();
        }
        let mut out = String::new();
        let mut seen = HashSet::new();
        for &idx in &self.tables.generic_cosmetic_indices {
            let entry = &self.tables.cosmetic_rules[idx];
            if !entry.exclude_domains.is_empty() {
                continue;
            }
            if seen.insert(entry.selector.as_str()) {
                if !out.is_empty() {
                    out.push(',');
                }
                out.push_str(&entry.selector);
            }
        }
        if !out.is_empty() {
            out.push_str("{display:none!important}");
        }
        out
    }

    /// Returns only CSS hiding selectors matching `host` without building procedural rules or scriptlets.
    pub fn cosmetic_css_selectors_for_host(&self, host: &str) -> Vec<String> {
        let host_lower = normalize_host_cow(host);
        if host_lower.is_empty() || !self.global_policy.enabled {
            return Vec::new();
        }
        let host_hierarchy = DomainHierarchy::from_host(&host_lower);
        let hierarchy = host_hierarchy.as_slice();
        let effective_policy = self
            .lookup_site_policy(hierarchy)
            .unwrap_or(&self.global_policy);
        if !effective_policy.enabled || effective_policy.adblock_level == AdblockLevel::Off {
            return Vec::new();
        }

        let mut excluded_selectors: HashSet<&str> = HashSet::new();
        let exc_buckets = std::iter::once(self.tables.generic_cosmetic_exc_indices.as_slice()).chain(
            hierarchy
                .iter()
                .filter_map(|&c| self.tables.cosmetic_exc_by_domain.get(c).map(Vec::as_slice)),
        );
        for indices in exc_buckets {
            for &idx in indices {
                let exc = &self.tables.cosmetic_exceptions[idx];
                if cosmetic_domains_match(&exc.include_domains, &exc.exclude_domains, hierarchy) {
                    excluded_selectors.insert(exc.selector.as_str());
                }
            }
        }

        let has_excluded = !excluded_selectors.is_empty();
        let mut css_selectors = Vec::new();
        let mut seen_css = HashSet::new();
        let css_buckets = std::iter::once(self.tables.generic_cosmetic_indices.as_slice()).chain(
            hierarchy
                .iter()
                .filter_map(|&c| self.tables.cosmetic_by_domain.get(c).map(Vec::as_slice)),
        );
        for indices in css_buckets {
            for &idx in indices {
                let entry = &self.tables.cosmetic_rules[idx];
                if cosmetic_domains_match(&entry.include_domains, &entry.exclude_domains, hierarchy)
                    && (!has_excluded || !excluded_selectors.contains(entry.selector.as_str()))
                    && seen_css.insert(entry.selector.as_str())
                {
                    css_selectors.push(entry.selector.clone());
                }
            }
        }
        css_selectors
    }

    /// Computes CSS hiding selectors, procedural cosmetic rules, and scriptlet injections for `host`.
    pub fn cosmetic_resources_for_host(&self, host: &str) -> CosmeticResources {
        let host_lower = normalize_host_cow(host);
        if host_lower.is_empty() || !self.global_policy.enabled {
            return CosmeticResources::default();
        }
        let host_hierarchy = DomainHierarchy::from_host(&host_lower);
        let hierarchy = host_hierarchy.as_slice();
        let effective_policy = self
            .lookup_site_policy(hierarchy)
            .unwrap_or(&self.global_policy);
        if !effective_policy.enabled || effective_policy.adblock_level == AdblockLevel::Off {
            return CosmeticResources::default();
        }

        let mut excluded_selectors: HashSet<&str> = HashSet::new();
        let exc_buckets = std::iter::once(self.tables.generic_cosmetic_exc_indices.as_slice()).chain(
            hierarchy
                .iter()
                .filter_map(|&c| self.tables.cosmetic_exc_by_domain.get(c).map(Vec::as_slice)),
        );
        for indices in exc_buckets {
            for &idx in indices {
                let exc = &self.tables.cosmetic_exceptions[idx];
                if cosmetic_domains_match(&exc.include_domains, &exc.exclude_domains, hierarchy) {
                    excluded_selectors.insert(exc.selector.as_str());
                }
            }
        }

        let has_excluded = !excluded_selectors.is_empty();
        let mut css_selectors = Vec::new();
        let mut seen_css = HashSet::new();
        let css_buckets = std::iter::once(self.tables.generic_cosmetic_indices.as_slice()).chain(
            hierarchy
                .iter()
                .filter_map(|&c| self.tables.cosmetic_by_domain.get(c).map(Vec::as_slice)),
        );
        for indices in css_buckets {
            for &idx in indices {
                let entry = &self.tables.cosmetic_rules[idx];
                if cosmetic_domains_match(&entry.include_domains, &entry.exclude_domains, hierarchy)
                    && (!has_excluded || !excluded_selectors.contains(entry.selector.as_str()))
                    && seen_css.insert(entry.selector.as_str())
                {
                    css_selectors.push(entry.selector.clone());
                }
            }
        }

        let mut procedural_rules = Vec::new();
        if !self.tables.procedural_rules.is_empty() {
            let candidates = collect_indexed_candidates(
                &self.tables.generic_procedural_indices,
                &[(&self.tables.procedural_by_domain, hierarchy)],
            );
            for &idx in candidates.iter() {
                let entry = &self.tables.procedural_rules[idx];
                if cosmetic_domains_match(&entry.include_domains, &entry.exclude_domains, hierarchy)
                    && (!has_excluded
                        || !excluded_selectors.contains(entry.rule.raw_selector.as_str()))
                {
                    procedural_rules.push(entry.rule.clone());
                }
            }
        }

        let mut scriptlets = Vec::new();
        if !self.tables.scriptlet_rules.is_empty() {
            let mut exclude_all_scriptlets = false;
            let mut excluded_scriptlets: Vec<(String, Vec<String>)> = Vec::new();
            if has_excluded {
                for &exc_sel in &excluded_selectors {
                    if let Some(js_inner) = exc_sel
                        .strip_prefix("+js(")
                        .and_then(|s| s.strip_suffix(')'))
                    {
                        let mut parts = split_scriptlet_args(js_inner);
                        if parts.is_empty() {
                            exclude_all_scriptlets = true;
                            break;
                        }
                        let exc_name = parts.remove(0);
                        excluded_scriptlets.push((exc_name, parts));
                    }
                }
            }
            if !exclude_all_scriptlets {
                let candidates = collect_indexed_candidates(
                    &self.tables.generic_scriptlet_indices,
                    &[(&self.tables.scriptlet_by_domain, hierarchy)],
                );
                for &idx in candidates.iter() {
                    let entry = &self.tables.scriptlet_rules[idx];
                    if cosmetic_domains_match(
                        &entry.include_domains,
                        &entry.exclude_domains,
                        hierarchy,
                    ) {
                        let is_suppressed = excluded_scriptlets.iter().any(|(exc_name, exc_args)| {
                            exc_name == &entry.name
                                && (exc_args.is_empty() || exc_args == &entry.args)
                        });
                        if is_suppressed {
                            continue;
                        }
                        let resolved_source = render_scriptlet(&entry.name, &entry.args);
                        scriptlets.push(ScriptletInjection {
                            name: entry.name.clone(),
                            args: entry.args.clone(),
                            resolved_source,
                        });
                    }
                }
            }
        }

        CosmeticResources {
            css_selectors,
            procedural_rules,
            scriptlets,
        }
    }

    /// Serializes the compiled filter tables into a versioned, SHA-256-verified binary snapshot
    /// bound to `fingerprint`.
    pub fn serialize_compiled_snapshot(&self, fingerprint: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        encode_compiled_tables(&self.tables, &mut payload);

        let fp_digest = Sha256::digest(fingerprint);
        let mut out = Vec::with_capacity(8 + 4 + 32 + 8 + payload.len() + 32);
        out.extend_from_slice(COMPILED_SNAPSHOT_MAGIC);
        out.extend_from_slice(&COMPILED_SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(&fp_digest);
        out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        out.extend_from_slice(&payload);
        let body_digest = Sha256::digest(&out);
        out.extend_from_slice(&body_digest);
        out
    }

    /// Deserializes and verifies a versioned binary snapshot created by
    /// [`Self::serialize_compiled_snapshot`], returning `None` on magic, version,
    /// fingerprint, or SHA-256 mismatch.
    pub fn deserialize_compiled_snapshot(
        bytes: &[u8],
        expected_fingerprint: &[u8],
    ) -> Option<CompiledFilterTables> {
        const HEADER_LEN: usize = 8 + 4 + 32 + 8;
        const DIGEST_LEN: usize = 32;
        if bytes.len() < HEADER_LEN + DIGEST_LEN {
            return None;
        }
        let content_end = bytes.len() - DIGEST_LEN;
        let actual_digest = Sha256::digest(&bytes[..content_end]);
        if actual_digest.as_slice() != &bytes[content_end..] {
            return None;
        }
        if &bytes[..8] != COMPILED_SNAPSHOT_MAGIC {
            return None;
        }
        let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != COMPILED_SNAPSHOT_VERSION {
            return None;
        }
        let expected_fp_digest = Sha256::digest(expected_fingerprint);
        if expected_fp_digest.as_slice() != &bytes[12..44] {
            return None;
        }
        let payload_len = u64::from_le_bytes([
            bytes[44], bytes[45], bytes[46], bytes[47], bytes[48], bytes[49], bytes[50], bytes[51],
        ]) as usize;
        let payload = &bytes[HEADER_LEN..content_end];
        if payload.len() != payload_len {
            return None;
        }
        let mut r = BinReader {
            bytes: payload,
            pos: 0,
        };
        let tables = decode_compiled_tables(&mut r)?;
        if r.pos != payload.len() {
            return None;
        }
        Some(tables)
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
        let lower = to_ascii_lowercase_cow(trimmed);
        if trimmed.contains('\\') || trimmed.contains("/*") || lower.contains("image-set(") {
            return Err(
                "Cosmetic selector contains disallowed CSS escape, comment, or image-set()".into(),
            );
        }
        for forbidden in FORBIDDEN_CSS_TOKENS {
            if lower.contains(forbidden) {
                return Err(format!(
                    "Cosmetic selector contains forbidden token '{}'",
                    forbidden
                ));
            }
        }

        // Curly braces `{}` are forbidden in plain CSS selectors to prevent rule breakout.
        if trimmed.contains(['{', '}']) {
            return Err("Cosmetic selector must not contain raw '{' or '}' blocks".into());
        }

        // Verify balanced brackets, parentheses, and quotes (`\` already rejected above).
        let mut paren_depth: i32 = 0;
        let mut bracket_depth: i32 = 0;
        let mut in_single = false;
        let mut in_double = false;

        for ch in trimmed.chars() {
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
        let t = m.trim();
        let norm = if t.eq_ignore_ascii_case("disabled") || t.eq_ignore_ascii_case("off") {
            "disabled"
        } else if t.eq_ignore_ascii_case("standard") {
            "standard"
        } else {
            "strict"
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
        static COUNT: OnceLock<usize> = OnceLock::new();
        *COUNT.get_or_init(|| {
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
        })
    }

    /// Strips 120+ global and domain-scoped ClearURLs tracking query parameters from a URL.
    pub fn scrub_tracking_query_params(raw_url: &str) -> String {
        let (before_frag, fragment_opt) = match raw_url.split_once('#') {
            Some((b, f)) => (b, Some(f)),
            None => (raw_url, None),
        };
        let Some((base, query)) = before_frag.split_once('?') else {
            return raw_url.to_string();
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
            let key = pair.split_once('=').map_or(pair, |(k, _)| k);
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
    let trimmed = raw_url.trim();
    let first_hop = unwrap_single_bounce_hop(trimmed)?;
    let first_cleaned = UBlockNetworkEngine::scrub_tracking_query_params(&first_hop);
    if first_cleaned == trimmed {
        return None;
    }

    let mut current = first_cleaned;
    for _hop in 1..4 {
        let Some(next) = unwrap_single_bounce_hop(&current) else {
            break;
        };
        let cleaned = UBlockNetworkEngine::scrub_tracking_query_params(&next);
        if cleaned == current {
            break;
        }
        current = cleaned;
    }

    Some(current)
}

fn unwrap_single_bounce_hop(raw_url: &str) -> Option<String> {
    let (base, query_and_frag) = raw_url.split_once('?')?;
    let query = query_and_frag.split_once('#').map_or(query_and_frag, |(q, _)| q);
    if query.is_empty() {
        return None;
    }

    let host = normalize_host_cow(base);
    let path_matches = |prefix: &str, exact_or_slash: bool| -> bool {
        let base_lower = to_ascii_lowercase_cow(base);
        let path = extract_url_path_lower(&base_lower);
        if exact_or_slash {
            path == prefix
                || (path.len() > prefix.len()
                    && path.starts_with(prefix)
                    && path.as_bytes()[prefix.len()] == b'/')
        } else {
            path.starts_with(prefix)
        }
    };

    let candidate_param_keys: &[&str] = if matches!(
        host.as_ref(),
        "l.facebook.com" | "lm.facebook.com" | "l.instagram.com" | "l.messenger.com"
    ) {
        &["u"]
    } else if matches!(host.as_ref(), "out.reddit.com" | "gate.sc" | "exit.sc" | "disq.us")
        || host_is_or_subdomain(&host, "safelinks.protection.outlook.com")
    {
        &["url"]
    } else if (host == "google.com"
        || host == "www.google.com"
        || host.starts_with("www.google.")
        || host.starts_with("google."))
        && path_matches("/url", true)
    {
        &["q", "url"]
    } else if host == "t.co" || host.ends_with(".t.co") {
        &["url", "u", "redirect", "target"]
    } else if host.starts_with("click.") {
        &["url", "u", "murl", "dest", "destination", "redirect", "target", "r", "redir"]
    } else if (host == "youtube.com" || host == "www.youtube.com") && path_matches("/redirect", false)
    {
        &["q"]
    } else if host == "vk.com" && path_matches("/away.php", false) {
        &["to"]
    } else if host == "steamcommunity.com" && path_matches("/linkfilter", false) {
        &["u", "url"]
    } else if host == "t.umblr.com" && path_matches("/redirect", false) {
        &["z"]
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
            if (strip_ascii_prefix_ci(trimmed, "https://").is_some()
                || strip_ascii_prefix_ci(trimmed, "http://").is_some())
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
    let make = |canonical: &str, mime: &str, body: String, is_base64: bool| SurrogateResource {
        name: canonical.into(),
        mime_type: mime.into(),
        body,
        is_base64,
    };
    let key = to_ascii_lowercase_cow(name.trim());
    match key.as_ref() {
        "noopjs" | "noop.js" => Some(make("noopjs", "application/javascript", "(function(){})();".into(), false)),
        "noopcss" | "noop.css" => Some(make("noopcss", "text/css", String::new(), false)),
        "1x1.gif" | "1x1-transparent.gif" => Some(make(
            "1x1.gif",
            "image/gif",
            "R0lGODlhAQABAAAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw==".into(),
            true,
        )),
        "noopmp4-1s" | "noop-1s.mp4" => Some(make(
            "noopmp4-1s",
            "video/mp4",
            "AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDEAAAAIZnJlZQAAAAhtZGF0".into(),
            true,
        )),
        "googlesyndication_adsbygoogle.js" | "googlesyndication.com/adsbygoogle.js" => Some(make(
            "googlesyndication_adsbygoogle.js",
            "application/javascript",
            "(function(){window.adsbygoogle=window.adsbygoogle||{loaded:true,push:function(o){if(o&&typeof o.callback==='function'){try{o.callback();}catch(_){}}return 0;}};})();".into(),
            false,
        )),
        "google-analytics_analytics.js" | "google-analytics.com/analytics.js" => Some(make(
            "google-analytics_analytics.js",
            "application/javascript",
            "(function(){var noop=function(){};var ga=function(){var a=arguments[arguments.length-1];if(a&&typeof a.hitCallback==='function'){try{a.hitCallback();}catch(_){}}};ga.create=function(){return {get:noop,set:noop,send:noop};};ga.getByName=ga.create;ga.getAll=function(){return[];};ga.remove=noop;ga.loaded=true;window.ga=ga;})();".into(),
            false,
        )),
        "abort-on-property-read" | "aopr" => Some(make(
            "abort-on-property-read",
            "application/javascript",
            render_scriptlet("abort-on-property-read", &[]).unwrap_or_default(),
            false,
        )),
        "set-constant" | "set" => Some(make(
            "set-constant",
            "application/javascript",
            render_scriptlet("set-constant", &[]).unwrap_or_default(),
            false,
        )),
        "json-prune" => Some(make(
            "json-prune",
            "application/javascript",
            render_scriptlet("json-prune", &[]).unwrap_or_default(),
            false,
        )),
        "no-fetch-if" => Some(make(
            "no-fetch-if",
            "application/javascript",
            render_scriptlet("no-fetch-if", &[]).unwrap_or_default(),
            false,
        )),
        _ => None,
    }
}

const FORBIDDEN_CSS_TOKENS: &[&str] = &[
    "</style",
    "<script",
    "javascript:",
    "expression(",
    "@import",
    "behavior:",
    "-moz-binding",
    "url(",
];

fn is_safe_css_fragment(raw: &str, max_len: usize) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len || trimmed.chars().any(|c| c.is_control()) {
        return false;
    }
    if trimmed.contains(['{', '}', '\\']) || trimmed.contains("/*") {
        return false;
    }
    let lower = to_ascii_lowercase_cow(trimmed);
    !lower.contains("image-set(") && !FORBIDDEN_CSS_TOKENS.iter().any(|bad| lower.contains(bad))
}

fn is_safe_style_declaration(decl: &str) -> bool {
    is_safe_css_fragment(decl, 512)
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
    let norm = to_ascii_lowercase_cow(name.trim().trim_end_matches(".js"));
    match norm.as_ref() {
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
            let js_val: Cow<'_, str> = match raw_val {
                "true" | "false" | "null" | "undefined" => Cow::Borrowed(raw_val),
                "noopFunc" => Cow::Borrowed("function(){}"),
                "trueFunc" => Cow::Borrowed("function(){return true;}"),
                "falseFunc" => Cow::Borrowed("function(){return false;}"),
                "emptyArr" => Cow::Borrowed("[]"),
                "emptyObj" => Cow::Borrowed("{}"),
                "''" | "" => Cow::Borrowed("''"),
                other if other.parse::<f64>().is_ok_and(|v| v.is_finite()) => Cow::Borrowed(other),
                other => Cow::Owned(format!("'{}'", js_escape_string(other))),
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

fn canonical_network_rule_key_with_options(rule_body: &str, raw_options: Option<&str>) -> String {
    let body = rule_body.trim().to_ascii_lowercase();
    let Some(opt_str) = raw_options else {
        return body;
    };
    let mut norm_opts: Vec<String> = split_options_preserving_values(opt_str)
        .into_iter()
        .map(str::trim)
        .filter(|tok| !tok.is_empty() && !tok.eq_ignore_ascii_case("badfilter"))
        .map(|tok| tok.to_ascii_lowercase())
        .collect();
    if norm_opts.is_empty() {
        return body;
    }
    norm_opts.sort_unstable();
    norm_opts.dedup();
    format!("{body}${}", norm_opts.join(","))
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
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (target, clean) = match trimmed.strip_prefix('~') {
            Some(neg) => (&mut exc, neg.trim_end_matches('.')),
            None => (&mut inc, trimmed.trim_end_matches('.')),
        };
        if !clean.is_empty() {
            target.push(clean.to_ascii_lowercase());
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
    const MAX_PAREN_NESTING: i32 = 64;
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
            '(' => {
                depth += 1;
                if depth > MAX_PAREN_NESTING {
                    return None;
                }
            }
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
    is_safe_css_fragment(raw, 2048)
}

fn parse_domain_and_path(raw: &str) -> Option<(String, Option<(String, bool)>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let Some(idx) = trimmed.find(['/', '^']) else {
        let domain = trimmed.trim_end_matches('.').to_ascii_lowercase();
        return (!domain.is_empty()).then_some((domain, None));
    };
    let domain = trimmed[..idx].trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return None;
    }
    let tail = &trimmed[idx..];
    let path_part = if let Some(after_caret) = tail.strip_prefix('^') {
        if after_caret.is_empty() || after_caret == "*" {
            return Some((domain, None));
        }
        after_caret
    } else {
        tail
    };
    if path_part.starts_with('/') || path_part.starts_with('?') {
        let require_sep = path_part.ends_with('^');
        let cleaned_path = path_part.trim_end_matches('^').to_ascii_lowercase();
        if cleaned_path == "/" && !require_sep {
            return Some((domain, None));
        }
        return Some((domain, Some((cleaned_path, require_sep))));
    }
    None
}

enum ParsedDomainRule {
    DomainOnly(String, RuleOptions),
    DomainPath(String, DomainPathRule),
}

/// Parses the body after `||` or `@@||` into a pure domain rule or a domain+path rule
/// without cloning `RuleOptions`.
fn parse_domain_anchored_rule(raw: &str, options: RuleOptions) -> Option<ParsedDomainRule> {
    let (domain, path_opt) = parse_domain_and_path(raw)?;
    Some(match path_opt {
        None => ParsedDomainRule::DomainOnly(domain, options),
        Some((path_prefix, require_separator_end)) => ParsedDomainRule::DomainPath(
            domain,
            DomainPathRule {
                path_prefix,
                require_separator_end,
                options,
            },
        ),
    })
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
    let bytes = h.as_bytes();
    if bytes.is_empty() {
        return h;
    }
    // Fast-path guard: skip `IpAddr::parse` on normal DNS hostnames (cannot be IPv4 or IPv6).
    if (bytes[0].is_ascii_digit() || bytes.contains(&b':')) && h.parse::<IpAddr>().is_ok() {
        return h;
    }
    if is_multi_label_public_suffix(h) {
        return h;
    }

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
/// Maximum DNS label hierarchy depth retained (RFC 1035 hostnames have at most 127 labels).
/// Prevents O(N^2) CPU DoS on adversarial dot-flooded inputs while preserving parent-domain suffixes.
const MAX_HIERARCHY_DEPTH: usize = 128;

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
        let mut exceeded = false;
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'.' && idx + 1 < bytes.len() && bytes[idx + 1] != b'.' {
                if h.count() >= MAX_HIERARCHY_DEPTH {
                    exceeded = true;
                    break;
                }
                h.push(&host[idx + 1..]);
            }
        }
        if exceeded {
            // Subdomain-flood input (> 128 labels): keep the full host plus the rightmost
            // parent-domain suffixes so eTLD+1 / domain-anchored rules can never be bypassed.
            let mut vec = Vec::with_capacity(MAX_HIERARCHY_DEPTH);
            vec.push(host);
            let mut tail_suffixes = Vec::with_capacity(MAX_HIERARCHY_DEPTH - 1);
            for (idx, _) in host.rmatch_indices('.') {
                if idx + 1 < bytes.len() && bytes[idx + 1] != b'.' {
                    tail_suffixes.push(&host[idx + 1..]);
                    if tail_suffixes.len() >= MAX_HIERARCHY_DEPTH - 1 {
                        break;
                    }
                }
            }
            for suffix in tail_suffixes.into_iter().rev() {
                vec.push(suffix);
            }
            h.overflow = Some(vec);
        }
        h
    }

    #[inline]
    fn count(&self) -> usize {
        match self.overflow {
            Some(ref vec) => vec.len(),
            None => self.len,
        }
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

const COMPILED_SNAPSHOT_MAGIC: &[u8; 8] = b"SGLBFLT1";
const COMPILED_SNAPSHOT_VERSION: u32 = 1;

struct BinReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_bool(&mut self) -> Option<bool> {
        match self.read_u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn read_u16(&mut self) -> Option<u16> {
        let end = self.pos.checked_add(2)?;
        let s = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Option<u32> {
        let end = self.pos.checked_add(4)?;
        let s = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_usize(&mut self) -> Option<usize> {
        let n = self.read_u32()? as usize;
        // Sanity bound to reject corrupted lengths
        (n <= 10_000_000).then_some(n)
    }

    fn read_str(&mut self) -> Option<String> {
        let len = self.read_usize()?;
        let end = self.pos.checked_add(len)?;
        let s = self.bytes.get(self.pos..end)?;
        self.pos = end;
        std::str::from_utf8(s).ok().map(str::to_string)
    }

    fn read_char(&mut self) -> Option<char> {
        char::from_u32(self.read_u32()?)
    }

    fn read_opt<T>(&mut self, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<Option<T>> {
        match self.read_u8()? {
            0 => Some(None),
            1 => Some(Some(f(self)?)),
            _ => None,
        }
    }

    fn read_vec<T>(&mut self, mut f: impl FnMut(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let n = self.read_usize()?;
        let mut out = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            out.push(f(self)?);
        }
        Some(out)
    }
}

#[inline]
fn wr_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

#[inline]
fn wr_bool(out: &mut Vec<u8>, v: bool) {
    out.push(u8::from(v));
}

#[inline]
fn wr_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn wr_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn wr_str(out: &mut Vec<u8>, s: &str) {
    wr_u32(out, u32::try_from(s.len()).unwrap_or(u32::MAX));
    out.extend_from_slice(s.as_bytes());
}

fn wr_opt<T>(out: &mut Vec<u8>, v: &Option<T>, f: impl FnOnce(&mut Vec<u8>, &T)) {
    match v {
        None => wr_u8(out, 0),
        Some(inner) => {
            wr_u8(out, 1);
            f(out, inner);
        }
    }
}

fn wr_vec<T>(out: &mut Vec<u8>, slice: &[T], mut f: impl FnMut(&mut Vec<u8>, &T)) {
    wr_u32(out, u32::try_from(slice.len()).unwrap_or(u32::MAX));
    for item in slice {
        f(out, item);
    }
}

fn wr_map<V>(out: &mut Vec<u8>, map: &HashMap<String, V>, mut f: impl FnMut(&mut Vec<u8>, &V)) {
    wr_u32(out, u32::try_from(map.len()).unwrap_or(u32::MAX));
    for (k, v) in map {
        wr_str(out, k);
        f(out, v);
    }
}

fn rd_map<V>(r: &mut BinReader<'_>, mut f: impl FnMut(&mut BinReader<'_>) -> Option<V>) -> Option<HashMap<String, V>> {
    let n = r.read_usize()?;
    let mut map = HashMap::with_capacity(n.min(4096));
    for _ in 0..n {
        let k = r.read_str()?;
        let v = f(r)?;
        map.insert(k, v);
    }
    Some(map)
}

fn wr_char_class_item(out: &mut Vec<u8>, item: &CharClassItem) {
    match *item {
        CharClassItem::Single(c) => {
            wr_u8(out, 0);
            wr_u32(out, c as u32);
        }
        CharClassItem::Range(a, b) => {
            wr_u8(out, 1);
            wr_u32(out, a as u32);
            wr_u32(out, b as u32);
        }
        CharClassItem::Digit => wr_u8(out, 2),
        CharClassItem::NonDigit => wr_u8(out, 3),
        CharClassItem::Word => wr_u8(out, 4),
        CharClassItem::NonWord => wr_u8(out, 5),
        CharClassItem::Space => wr_u8(out, 6),
        CharClassItem::NonSpace => wr_u8(out, 7),
    }
}

fn rd_char_class_item(r: &mut BinReader<'_>) -> Option<CharClassItem> {
    Some(match r.read_u8()? {
        0 => CharClassItem::Single(r.read_char()?),
        1 => CharClassItem::Range(r.read_char()?, r.read_char()?),
        2 => CharClassItem::Digit,
        3 => CharClassItem::NonDigit,
        4 => CharClassItem::Word,
        5 => CharClassItem::NonWord,
        6 => CharClassItem::Space,
        7 => CharClassItem::NonSpace,
        _ => return None,
    })
}

fn wr_regex_atom(out: &mut Vec<u8>, atom: &RegexAtom) {
    match atom {
        RegexAtom::Any => wr_u8(out, 0),
        RegexAtom::Literal(c) => {
            wr_u8(out, 1);
            wr_u32(out, *c as u32);
        }
        RegexAtom::Digit => wr_u8(out, 2),
        RegexAtom::NonDigit => wr_u8(out, 3),
        RegexAtom::Word => wr_u8(out, 4),
        RegexAtom::NonWord => wr_u8(out, 5),
        RegexAtom::Space => wr_u8(out, 6),
        RegexAtom::NonSpace => wr_u8(out, 7),
        RegexAtom::CharClass { negated, items } => {
            wr_u8(out, 8);
            wr_bool(out, *negated);
            wr_vec(out, items, wr_char_class_item);
        }
    }
}

fn rd_regex_atom(r: &mut BinReader<'_>) -> Option<RegexAtom> {
    Some(match r.read_u8()? {
        0 => RegexAtom::Any,
        1 => RegexAtom::Literal(r.read_char()?),
        2 => RegexAtom::Digit,
        3 => RegexAtom::NonDigit,
        4 => RegexAtom::Word,
        5 => RegexAtom::NonWord,
        6 => RegexAtom::Space,
        7 => RegexAtom::NonSpace,
        8 => RegexAtom::CharClass {
            negated: r.read_bool()?,
            items: r.read_vec(rd_char_class_item)?,
        },
        _ => return None,
    })
}

fn wr_simple_regex(out: &mut Vec<u8>, re: &SimpleRegex) {
    wr_u32(out, re.start as u32);
    wr_bool(out, re.case_insensitive);
    wr_vec(out, &re.states, |o, st| match st {
        NfaState::Match => wr_u8(o, 0),
        NfaState::Nop(n) => {
            wr_u8(o, 1);
            wr_u32(o, *n as u32);
        }
        NfaState::Atom { atom, next } => {
            wr_u8(o, 2);
            wr_regex_atom(o, atom);
            wr_u32(o, *next as u32);
        }
        NfaState::Split(a, b) => {
            wr_u8(o, 3);
            wr_u32(o, *a as u32);
            wr_u32(o, *b as u32);
        }
        NfaState::StartAnchor(n) => {
            wr_u8(o, 4);
            wr_u32(o, *n as u32);
        }
        NfaState::EndAnchor(n) => {
            wr_u8(o, 5);
            wr_u32(o, *n as u32);
        }
    });
}

fn rd_simple_regex(r: &mut BinReader<'_>) -> Option<SimpleRegex> {
    let start = r.read_usize()?;
    let case_insensitive = r.read_bool()?;
    let states = r.read_vec(|rr| {
        Some(match rr.read_u8()? {
            0 => NfaState::Match,
            1 => NfaState::Nop(rr.read_usize()?),
            2 => NfaState::Atom {
                atom: rd_regex_atom(rr)?,
                next: rr.read_usize()?,
            },
            3 => NfaState::Split(rr.read_usize()?, rr.read_usize()?),
            4 => NfaState::StartAnchor(rr.read_usize()?),
            5 => NfaState::EndAnchor(rr.read_usize()?),
            _ => return None,
        })
    })?;
    Some(SimpleRegex {
        states,
        start,
        case_insensitive,
    })
}

fn wr_removeparam_matcher(out: &mut Vec<u8>, m: &RemoveParamMatcher) {
    match m {
        RemoveParamMatcher::All => wr_u8(out, 0),
        RemoveParamMatcher::Exact(s) => {
            wr_u8(out, 1);
            wr_str(out, s);
        }
        RemoveParamMatcher::Prefix(s) => {
            wr_u8(out, 2);
            wr_str(out, s);
        }
        RemoveParamMatcher::Regex(re) => {
            wr_u8(out, 3);
            wr_simple_regex(out, re);
        }
        RemoveParamMatcher::Negated(inner) => {
            wr_u8(out, 4);
            wr_removeparam_matcher(out, inner);
        }
    }
}

fn rd_removeparam_matcher(r: &mut BinReader<'_>) -> Option<RemoveParamMatcher> {
    Some(match r.read_u8()? {
        0 => RemoveParamMatcher::All,
        1 => RemoveParamMatcher::Exact(r.read_str()?),
        2 => RemoveParamMatcher::Prefix(r.read_str()?),
        3 => RemoveParamMatcher::Regex(rd_simple_regex(r)?),
        4 => RemoveParamMatcher::Negated(Box::new(rd_removeparam_matcher(r)?)),
        _ => return None,
    })
}

fn wr_rule_options(out: &mut Vec<u8>, o: &RuleOptions) {
    let flags = (u8::from(o.third_party_only))
        | (u8::from(o.first_party_only) << 1)
        | (u8::from(o.important) << 2)
        | (u8::from(o.badfilter) << 3)
        | (u8::from(o.has_unsupported_option) << 4)
        | (u8::from(o.extra.is_some()) << 5);
    wr_u8(out, flags);
    wr_u8(out, o.resource_type_mask);
    wr_u8(out, o.excluded_resource_type_mask);
    if let Some(extra) = o.extra.as_deref() {
        wr_vec(out, &extra.include_domains, |b, s| wr_str(b, s));
        wr_vec(out, &extra.exclude_domains, |b, s| wr_str(b, s));
        wr_opt(out, &extra.csp, |b, s| wr_str(b, s));
        wr_opt(out, &extra.removeparam, wr_removeparam_matcher);
        wr_opt(out, &extra.redirect, |b, s| wr_str(b, s));
        wr_str(out, &extra.canonical_key);
    }
}

fn rd_rule_options(r: &mut BinReader<'_>) -> Option<RuleOptions> {
    let flags = r.read_u8()?;
    let resource_type_mask = r.read_u8()?;
    let excluded_resource_type_mask = r.read_u8()?;
    let extra = if (flags & (1 << 5)) != 0 {
        Some(Box::new(ExtraRuleOptions {
            include_domains: r.read_vec(BinReader::read_str)?,
            exclude_domains: r.read_vec(BinReader::read_str)?,
            csp: r.read_opt(BinReader::read_str)?,
            removeparam: r.read_opt(rd_removeparam_matcher)?,
            redirect: r.read_opt(BinReader::read_str)?,
            canonical_key: r.read_str()?,
        }))
    } else {
        None
    };
    Some(RuleOptions {
        third_party_only: (flags & 1) != 0,
        first_party_only: (flags & (1 << 1)) != 0,
        important: (flags & (1 << 2)) != 0,
        badfilter: (flags & (1 << 3)) != 0,
        has_unsupported_option: (flags & (1 << 4)) != 0,
        resource_type_mask,
        excluded_resource_type_mask,
        extra,
    })
}

fn wr_domain_path_rule(out: &mut Vec<u8>, rule: &DomainPathRule) {
    wr_str(out, &rule.path_prefix);
    wr_bool(out, rule.require_separator_end);
    wr_rule_options(out, &rule.options);
}

fn rd_domain_path_rule(r: &mut BinReader<'_>) -> Option<DomainPathRule> {
    Some(DomainPathRule {
        path_prefix: r.read_str()?,
        require_separator_end: r.read_bool()?,
        options: rd_rule_options(r)?,
    })
}

fn wr_rule_target(out: &mut Vec<u8>, t: &RuleTarget) {
    wr_opt(out, &t.domain_anchor, |b, s| wr_str(b, s));
    wr_opt(out, &t.path_prefix, |b, (p, sep)| {
        wr_str(b, p);
        wr_bool(b, *sep);
    });
    wr_opt(out, &t.url_pattern, |b, s| wr_str(b, s));
}

fn rd_rule_target(r: &mut BinReader<'_>) -> Option<RuleTarget> {
    Some(RuleTarget {
        domain_anchor: r.read_opt(BinReader::read_str)?,
        path_prefix: r.read_opt(|rr| Some((rr.read_str()?, rr.read_bool()?)))?,
        url_pattern: r.read_opt(BinReader::read_str)?,
    })
}

fn wr_cosmetic(out: &mut Vec<u8>, c: &CosmeticEntry) {
    wr_vec(out, &c.include_domains, |b, s| wr_str(b, s));
    wr_vec(out, &c.exclude_domains, |b, s| wr_str(b, s));
    wr_str(out, &c.selector);
}

fn rd_cosmetic(r: &mut BinReader<'_>) -> Option<CosmeticEntry> {
    Some(CosmeticEntry {
        include_domains: r.read_vec(BinReader::read_str)?,
        exclude_domains: r.read_vec(BinReader::read_str)?,
        selector: r.read_str()?,
    })
}

fn wr_usize_vec(out: &mut Vec<u8>, v: &[usize]) {
    wr_vec(out, v, |b, &x| wr_u32(b, x as u32));
}

fn rd_usize_vec(r: &mut BinReader<'_>) -> Option<Vec<usize>> {
    r.read_vec(BinReader::read_usize)
}

fn encode_compiled_tables(t: &CompiledFilterTables, out: &mut Vec<u8>) {
    wr_u32(out, t.blocked_pure_domains.len() as u32);
    for d in &t.blocked_pure_domains {
        wr_str(out, d);
    }
    wr_map(out, &t.blocked_domains, |b, v| wr_vec(b, v, wr_rule_options));
    wr_map(out, &t.blocked_domain_paths, |b, v| wr_vec(b, v, wr_domain_path_rule));
    wr_map(out, &t.exception_domains, |b, v| wr_vec(b, v, wr_rule_options));
    wr_map(out, &t.exception_domain_paths, |b, v| wr_vec(b, v, wr_domain_path_rule));
    wr_vec(out, &t.url_substrings, |b, (p, o)| {
        wr_str(b, p);
        wr_rule_options(b, o);
    });
    wr_usize_vec(out, &t.important_url_substring_indices);
    wr_vec(out, &t.exception_substrings, |b, (p, o)| {
        wr_str(b, p);
        wr_rule_options(b, o);
    });
    wr_u32(out, t.badfilter_keys.len() as u32);
    for k in &t.badfilter_keys {
        wr_str(out, k);
    }
    wr_bool(out, t.has_important_rules);
    wr_vec(out, &t.csp_rules, |b, c| {
        wr_rule_target(b, &c.target);
        wr_str(b, &c.directive);
        wr_rule_options(b, &c.options);
        wr_bool(b, c.is_exception);
    });
    wr_map(out, &t.csp_by_domain, |b, v| wr_usize_vec(b, v));
    wr_map(out, &t.csp_by_fp_domain, |b, v| wr_usize_vec(b, v));
    wr_usize_vec(out, &t.generic_csp_indices);
    wr_bool(out, t.has_csp_exceptions);
    wr_vec(out, &t.removeparam_rules, |b, rp| {
        wr_rule_target(b, &rp.target);
        wr_removeparam_matcher(b, &rp.matcher);
        wr_rule_options(b, &rp.options);
        wr_bool(b, rp.is_exception);
    });
    wr_map(out, &t.removeparam_by_domain, |b, v| wr_usize_vec(b, v));
    wr_map(out, &t.removeparam_by_fp_domain, |b, v| wr_usize_vec(b, v));
    wr_usize_vec(out, &t.generic_removeparam_indices);
    wr_vec(out, &t.cosmetic_rules, wr_cosmetic);
    wr_map(out, &t.cosmetic_by_domain, |b, v| wr_usize_vec(b, v));
    wr_usize_vec(out, &t.generic_cosmetic_indices);
    wr_vec(out, &t.cosmetic_exceptions, wr_cosmetic);
    wr_map(out, &t.cosmetic_exc_by_domain, |b, v| wr_usize_vec(b, v));
    wr_usize_vec(out, &t.generic_cosmetic_exc_indices);
    wr_vec(out, &t.procedural_rules, |b, p| {
        wr_vec(b, &p.include_domains, |bb, s| wr_str(bb, s));
        wr_vec(b, &p.exclude_domains, |bb, s| wr_str(bb, s));
        wr_str(b, &p.rule.base_selector);
        wr_vec(b, &p.rule.operators, |bb, op| match op {
            ProceduralOperator::HasText(s) => {
                wr_u8(bb, 0);
                wr_str(bb, s);
            }
            ProceduralOperator::Upward(s) => {
                wr_u8(bb, 1);
                wr_str(bb, s);
            }
            ProceduralOperator::Style(s) => {
                wr_u8(bb, 2);
                wr_str(bb, s);
            }
            ProceduralOperator::Remove => wr_u8(bb, 3),
        });
        wr_str(b, &p.rule.raw_selector);
    });
    wr_map(out, &t.procedural_by_domain, |b, v| wr_usize_vec(b, v));
    wr_usize_vec(out, &t.generic_procedural_indices);
    wr_vec(out, &t.scriptlet_rules, |b, sc| {
        wr_vec(b, &sc.include_domains, |bb, s| wr_str(bb, s));
        wr_vec(b, &sc.exclude_domains, |bb, s| wr_str(bb, s));
        wr_str(b, &sc.name);
        wr_vec(b, &sc.args, |bb, s| wr_str(bb, s));
    });
    wr_map(out, &t.scriptlet_by_domain, |b, v| wr_usize_vec(b, v));
    wr_usize_vec(out, &t.generic_scriptlet_indices);
    wr_u16(out, 0xA55A);
}

fn decode_compiled_tables(r: &mut BinReader<'_>) -> Option<CompiledFilterTables> {
    let pure_len = r.read_usize()?;
    let mut blocked_pure_domains = HashSet::with_capacity(pure_len.min(4096));
    for _ in 0..pure_len {
        blocked_pure_domains.insert(r.read_str()?.into_boxed_str());
    }
    let blocked_domains = rd_map(r, |rr| rr.read_vec(rd_rule_options))?;
    let blocked_domain_paths = rd_map(r, |rr| rr.read_vec(rd_domain_path_rule))?;
    let exception_domains = rd_map(r, |rr| rr.read_vec(rd_rule_options))?;
    let exception_domain_paths = rd_map(r, |rr| rr.read_vec(rd_domain_path_rule))?;
    let url_substrings = r.read_vec(|rr| Some((rr.read_str()?, rd_rule_options(rr)?)))?;
    let mut url_substrings_index = SubstringRuleIndex::new();
    for (idx, (pat, _)) in url_substrings.iter().enumerate() {
        url_substrings_index.insert(pat, idx);
    }
    let important_url_substring_indices = rd_usize_vec(r)?;
    let exception_substrings = r.read_vec(|rr| Some((rr.read_str()?, rd_rule_options(rr)?)))?;
    let mut exception_substrings_index = SubstringRuleIndex::new();
    for (idx, (pat, _)) in exception_substrings.iter().enumerate() {
        exception_substrings_index.insert(pat, idx);
    }
    let bf_len = r.read_usize()?;
    let mut badfilter_keys = HashSet::with_capacity(bf_len.min(4096));
    for _ in 0..bf_len {
        badfilter_keys.insert(r.read_str()?);
    }
    let has_important_rules = r.read_bool()?;
    let csp_rules = r.read_vec(|rr| {
        Some(CspRule {
            target: rd_rule_target(rr)?,
            directive: rr.read_str()?,
            options: rd_rule_options(rr)?,
            is_exception: rr.read_bool()?,
        })
    })?;
    let csp_by_domain = rd_map(r, rd_usize_vec)?;
    let csp_by_fp_domain = rd_map(r, rd_usize_vec)?;
    let generic_csp_indices = rd_usize_vec(r)?;
    let has_csp_exceptions = r.read_bool()?;
    let removeparam_rules = r.read_vec(|rr| {
        Some(RemoveParamRule {
            target: rd_rule_target(rr)?,
            matcher: rd_removeparam_matcher(rr)?,
            options: rd_rule_options(rr)?,
            is_exception: rr.read_bool()?,
        })
    })?;
    let removeparam_by_domain = rd_map(r, rd_usize_vec)?;
    let removeparam_by_fp_domain = rd_map(r, rd_usize_vec)?;
    let generic_removeparam_indices = rd_usize_vec(r)?;
    let cosmetic_rules = r.read_vec(rd_cosmetic)?;
    let cosmetic_by_domain = rd_map(r, rd_usize_vec)?;
    let generic_cosmetic_indices = rd_usize_vec(r)?;
    let cosmetic_exceptions = r.read_vec(rd_cosmetic)?;
    let cosmetic_exc_by_domain = rd_map(r, rd_usize_vec)?;
    let generic_cosmetic_exc_indices = rd_usize_vec(r)?;
    let procedural_rules = r.read_vec(|rr| {
        Some(ProceduralCosmeticEntry {
            include_domains: rr.read_vec(BinReader::read_str)?,
            exclude_domains: rr.read_vec(BinReader::read_str)?,
            rule: ProceduralCosmeticRule {
                base_selector: rr.read_str()?,
                operators: rr.read_vec(|rrr| {
                    Some(match rrr.read_u8()? {
                        0 => ProceduralOperator::HasText(rrr.read_str()?),
                        1 => ProceduralOperator::Upward(rrr.read_str()?),
                        2 => ProceduralOperator::Style(rrr.read_str()?),
                        3 => ProceduralOperator::Remove,
                        _ => return None,
                    })
                })?,
                raw_selector: rr.read_str()?,
            },
        })
    })?;
    let procedural_by_domain = rd_map(r, rd_usize_vec)?;
    let generic_procedural_indices = rd_usize_vec(r)?;
    let scriptlet_rules = r.read_vec(|rr| {
        Some(ScriptletEntry {
            include_domains: rr.read_vec(BinReader::read_str)?,
            exclude_domains: rr.read_vec(BinReader::read_str)?,
            name: rr.read_str()?,
            args: rr.read_vec(BinReader::read_str)?,
        })
    })?;
    let scriptlet_by_domain = rd_map(r, rd_usize_vec)?;
    let generic_scriptlet_indices = rd_usize_vec(r)?;
    if r.read_u16()? != 0xA55A {
        return None;
    }

    Some(CompiledFilterTables {
        blocked_pure_domains,
        blocked_domains,
        blocked_domain_paths,
        exception_domains,
        exception_domain_paths,
        url_substrings,
        url_substrings_index,
        important_url_substring_indices,
        exception_substrings,
        exception_substrings_index,
        badfilter_keys,
        has_important_rules,
        csp_rules,
        csp_by_domain,
        csp_by_fp_domain,
        generic_csp_indices,
        has_csp_exceptions,
        removeparam_rules,
        removeparam_by_domain,
        removeparam_by_fp_domain,
        generic_removeparam_indices,
        cosmetic_rules,
        cosmetic_by_domain,
        generic_cosmetic_indices,
        cosmetic_exceptions,
        cosmetic_exc_by_domain,
        generic_cosmetic_exc_indices,
        procedural_rules,
        procedural_by_domain,
        generic_procedural_indices,
        scriptlet_rules,
        scriptlet_by_domain,
        generic_scriptlet_indices,
    })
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
        assert!(engine.tables.url_substrings.len() >= 3_015);
        assert!(engine.tables.exception_substrings.len() >= 304);
        assert!(stats.network_rules_added >= 3_015);

        // Structural invariants on SubstringRuleIndex
        assert!(engine.tables.url_substrings_index.short_indices.len() >= 4);
        for &idx in &engine.tables.url_substrings_index.short_indices {
            assert!(
                engine.tables.url_substrings[idx].0.len() < 4,
                "short_indices must only hold patterns < 4 bytes"
            );
        }
        // Rarest-4-gram selection must distribute the 3,000 rules across many buckets
        assert!(
            engine.tables.url_substrings_index.by_gram.len() >= 500,
            "rarest-gram index should fan out across many distinct 4-gram buckets"
        );
        for &gram in engine.tables.url_substrings_index.by_gram.keys() {
            let (b1, b2) = hash4_pair(gram);
            assert_ne!(
                engine.tables.url_substrings_index.gram_bitset[b1 >> 6] & (1u64 << (b1 & 63)),
                0,
                "L1 gram_bitset must have first dual-hash bit set for every indexed 4-gram"
            );
            assert_ne!(
                engine.tables.url_substrings_index.gram_bitset[b2 >> 6] & (1u64 << (b2 & 63)),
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
            let has_bf = !engine.tables.badfilter_keys.is_empty();

            // 1. $important substrings
            for &idx in &engine.tables.important_url_substring_indices {
                let (pat, opts) = &engine.tables.url_substrings[idx];
                if has_bf && engine.is_badfiltered(opts.canonical_key()) {
                    continue;
                }
                if opts.matches(is_third_party, rt, fp_slice) && url_lower.contains(pat.as_str()) {
                    return (
                        FilterDecision::BlockedByPatternRule(pat.clone()),
                        opts.redirect().and_then(lookup_surrogate_resource),
                    );
                }
            }
            // 2. Exception substrings
            for (pat, opts) in &engine.tables.exception_substrings {
                if has_bf && engine.is_badfiltered(opts.canonical_key()) {
                    continue;
                }
                if opts.matches(is_third_party, rt, fp_slice) && url_lower.contains(pat.as_str()) {
                    return (FilterDecision::AllowByExceptionRule(pat.clone()), None);
                }
            }
            // 3. Standard substring blocking rules
            for (pat, opts) in &engine.tables.url_substrings {
                if has_bf && engine.is_badfiltered(opts.canonical_key()) {
                    continue;
                }
                if opts.matches(is_third_party, rt, fp_slice) && url_lower.contains(pat.as_str()) {
                    return (
                        FilterDecision::BlockedByPatternRule(pat.clone()),
                        opts.redirect().and_then(lookup_surrogate_resource),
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
        assert!(!csp_no_exc.tables.has_csp_exceptions);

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
        assert!(engine.tables.has_csp_exceptions);

        // Linear-scan reference for CSP rules
        let linear_csp = |url: &str, req_host: &str, fp_host: &str, rt: NetworkResourceType| {
            let host_lower = normalize_host_cow(req_host);
            let fp_lower = normalize_host_cow(fp_host);
            let is_tp = !fp_lower.is_empty() && !same_site(&host_lower, &fp_lower);
            let h = DomainHierarchy::from_host(&host_lower);
            let fp_h = DomainHierarchy::from_host(&fp_lower);
            let url_lower = to_ascii_lowercase_cow(url);
            let req_path_lower = extract_url_path_lower(&url_lower);
            let ctx = RequestContext {
                request_url: url,
                url_lower: &url_lower,
                req_path_lower: req_path_lower.as_ref(),
                host_lower: &host_lower,
                fp_lower: &fp_lower,
                hierarchy: h.as_slice(),
                fp_hierarchy: fp_h.as_slice(),
                is_third_party: is_tp,
                resource_type: rt,
            };
            let has_bf = !engine.tables.badfilter_keys.is_empty();
            let mut exc = HashSet::new();
            for rule in &engine.tables.csp_rules {
                if !rule.is_exception {
                    continue;
                }
                if has_bf && engine.is_badfiltered(rule.options.canonical_key()) {
                    continue;
                }
                if rule.target.matches(&rule.options, &ctx) {
                    if rule.directive == "*" {
                        return Vec::new();
                    }
                    exc.insert(rule.directive.as_str());
                }
            }
            let mut out = Vec::new();
            for rule in &engine.tables.csp_rules {
                if rule.is_exception || exc.contains(rule.directive.as_str()) {
                    continue;
                }
                if has_bf && engine.is_badfiltered(rule.options.canonical_key()) {
                    continue;
                }
                if rule.target.matches(&rule.options, &ctx)
                    && !out.iter().any(|d| d == &rule.directive)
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
            for exc in &engine.tables.cosmetic_exceptions {
                if cosmetic_domains_match(&exc.include_domains, &exc.exclude_domains, hierarchy) {
                    excluded.insert(exc.selector.as_str());
                }
            }
            let expected_proc: Vec<ProceduralCosmeticRule> = engine
                .tables
                .procedural_rules
                .iter()
                .filter(|e| {
                    cosmetic_domains_match(&e.include_domains, &e.exclude_domains, hierarchy)
                        && !excluded.contains(e.rule.raw_selector.as_str())
                })
                .map(|e| e.rule.clone())
                .collect();
            let expected_scriptlets: Vec<ScriptletInjection> = engine
                .tables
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
        let res = idx_only.find_first_match_4gram(underflow_url, |idx, exact_start| {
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
        let res = idx_only.find_first_match_4gram(recovery_url, |idx, exact_start| {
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
        let short_res = idx_only.find_first_match_4gram("xxabyy", |idx, exact_start| {
            if idx == 9 {
                short_exact_start = exact_start;
            }
            matches_substring_candidate("xxabyy", seeded_patterns[idx], exact_start)
        });
        assert_eq!(short_res, Some(9));
        assert_eq!(short_exact_start, None);
        // Also verify Aho-Corasick production path yields identical exact matches.
        assert_eq!(
            idx_only.find_first_match(underflow_url, |idx, s| matches_substring_candidate(underflow_url, seeded_patterns[idx], s)),
            None
        );
        assert_eq!(
            idx_only.find_first_match(recovery_url, |idx, s| matches_substring_candidate(recovery_url, seeded_patterns[idx], s)),
            Some(target_rule)
        );
        assert_eq!(
            idx_only.find_first_match("xxabyy", |idx, s| matches_substring_candidate("xxabyy", seeded_patterns[idx], s)),
            Some(9)
        );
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

    #[test]
    fn test_subdomain_flood_hierarchy_bounded_without_bypass_and_zero_alloc_regex_nfa() {
        // 1. Subdomain-flood input (500 labels) is capped at MAX_HIERARCHY_DEPTH while still
        // retaining parent-domain suffixes so `||doubleclick.net^` cannot be bypassed.
        let flooded_host = format!("{}doubleclick.net", "a.".repeat(500));
        let hierarchy = DomainHierarchy::from_host(&flooded_host);
        assert_eq!(hierarchy.as_slice().len(), MAX_HIERARCHY_DEPTH);
        assert_eq!(hierarchy.as_slice()[0], flooded_host.as_str());
        assert!(hierarchy.as_slice().contains(&"doubleclick.net"));
        assert!(hierarchy.as_slice().contains(&"net"));

        let engine = UBlockNetworkEngine::default();
        let flooded_url = format!("https://{flooded_host}/ad.js");
        assert!(matches!(
            engine.evaluate_request(
                &flooded_url,
                &flooded_host,
                "news.test",
                NetworkResourceType::Script,
            ),
            FilterDecision::BlockedByDomainRule(ref d) if d == "doubleclick.net"
        ));

        // 2. Zero-alloc stack NFA `SimpleRegex` parity for anchored, unanchored, and long non-matching inputs
        let anchored = SimpleRegex::compile("^utm_[a-z0-9]+$", true).unwrap();
        assert!(anchored.is_match("utm_source"));
        assert!(anchored.is_match("UTM_CAMPAIGN1"));
        assert!(!anchored.is_match("xutm_source"));
        assert!(!anchored.is_match(&format!("client_id={}", "z".repeat(4096))));

        let unanchored = SimpleRegex::compile("(?:fb|g)clid=[0-9]{2,4}", false).unwrap();
        assert!(unanchored.is_match("prefix_gclid=1234_suffix"));
        assert!(!unanchored.is_match("prefix_gclid=1"));

        // 3. Pathological nested parentheses in procedural selector rejected cleanly
        let deeply_nested = format!("div:has-text({}x{})", "(".repeat(100), ")".repeat(100));
        assert!(parse_procedural_selector(&deeply_nested).is_none());
    }

    #[test]
    fn test_google_gsi_and_oauth2_allowed_despite_privacy_lists() {
        let mut engine = UBlockNetworkEngine::default();
        // Simulate EasyPrivacy + uBlock Privacy + uBlock Annoyances rules blocking Google GSI log/XHR
        let _ = engine.ingest_filter_list(
            "||accounts.google.com/gsi/log^\n||accounts.google.com/gsi/log?\n||accounts.google.com/gsi/*$xhr,script,3p\n",
        );
        assert!(matches!(
            engine.evaluate_request(
                "https://accounts.google.com/gsi/log?client_id=489628039580-a72bn1podoeqchh9esb1pin",
                "accounts.google.com",
                "thirdparty.example",
                NetworkResourceType::XmlHttpRequestFetch,
            ),
            FilterDecision::AllowByExceptionRule(_)
        ));
        assert!(matches!(
            engine.evaluate_request(
                "https://accounts.google.com/o/oauth2/v2/auth?client_id=489628039580",
                "accounts.google.com",
                "thirdparty.example",
                NetworkResourceType::SubFrame,
            ),
            FilterDecision::AllowByExceptionRule(_)
        ));
    }

    #[test]
    fn test_arc_clone_o1_compact_rule_options_cosmetic_helpers_and_snapshot() {
        assert!(
            std::mem::size_of::<RuleOptions>() <= 24,
            "RuleOptions inline size should be compact, got {}",
            std::mem::size_of::<RuleOptions>()
        );
        let mut engine = UBlockNetworkEngine::default();
        engine.load_filter_list_text(
            "##.global-ad-banner\n\
             example.org##.site-specific-ad\n\
             example.org#?#article:has-text(Sponsored):remove()\n\
             example.org##+js(noopjs)\n\
             ||pure-blocked.invalid^\n\
             /track-aho-case-test/$script\n",
        );

        // O(1) Arc clone shares compiled tables
        let cloned = engine.clone();
        assert!(Arc::ptr_eq(&engine.compiled_tables(), &cloned.compiled_tables()));

        // Pure optionless ||domain^ rule fast path & Aho-Corasick ASCII CI matching
        assert!(matches!(
            engine.evaluate_request(
                "https://sub.pure-blocked.invalid/ANY/CASE",
                "sub.pure-blocked.invalid",
                "example.org",
                NetworkResourceType::Script,
            ),
            FilterDecision::BlockedByDomainRule(ref d) if d == "pure-blocked.invalid"
        ));
        assert!(matches!(
            engine.evaluate_request(
                "https://cdn.example.net/TRACK-AHO-CASE-TEST/x.js",
                "cdn.example.net",
                "example.org",
                NetworkResourceType::Script,
            ),
            FilterDecision::BlockedByPatternRule(ref p) if p == "/track-aho-case-test/"
        ));

        // Cosmetic CSS-only helpers
        let generic_css = engine.generic_cosmetic_css();
        assert!(generic_css.contains(".global-ad-banner"));
        assert!(generic_css.ends_with("{display:none!important}"));
        let host_css = engine.cosmetic_css_selectors_for_host("example.org");
        assert!(host_css.iter().any(|s| s == ".global-ad-banner"));
        assert!(host_css.iter().any(|s| s == ".site-specific-ad"));

        // Compiled binary snapshot roundtrip + tamper & fingerprint rejection
        let fp = b"list-gen-42";
        let snap = engine.serialize_compiled_snapshot(fp);
        assert!(UBlockNetworkEngine::deserialize_compiled_snapshot(&snap, b"wrong-fp").is_none());
        let mut tampered = snap.clone();
        tampered[snap.len() / 2] ^= 0x5A;
        assert!(UBlockNetworkEngine::deserialize_compiled_snapshot(&tampered, fp).is_none());

        let tables = UBlockNetworkEngine::deserialize_compiled_snapshot(&snap, fp)
            .expect("valid snapshot should deserialize");
        let restored = UBlockNetworkEngine::from_compiled_tables(tables);
        assert!(matches!(
            restored.evaluate_request(
                "https://doubleclick.net/ad.js",
                "doubleclick.net",
                "news.test",
                NetworkResourceType::Script,
            ),
            FilterDecision::BlockedByDomainRule(ref d) if d == "doubleclick.net"
        ));
        assert!(matches!(
            restored.evaluate_request(
                "https://cdn.example.net/TRACK-AHO-CASE-TEST/x.js",
                "cdn.example.net",
                "example.org",
                NetworkResourceType::Script,
            ),
            FilterDecision::BlockedByPatternRule(_)
        ));
        assert_eq!(restored.generic_cosmetic_css(), generic_css);
    }
}
