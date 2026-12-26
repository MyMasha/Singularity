//! 100% Local Zero-Telemetry Phishing, Malware, IDN Homograph & Typosquatting Guard.
//! Uses a local SHA-256 hash-prefix lookup table + pure-Rust Bloom filter, RFC 3492 Punycode
//! decoding, multi-script Cyrillic/Greek/Latin confusable detection, and Levenshtein distance.

use crate::blocker::{extract_etld_plus_one, registrable_suffix, DomainHierarchy};
use crate::net_util::{
    is_idna_label_separator, normalize_host, normalize_host_cow, strip_url_scheme,
    to_ascii_lowercase_cow,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{hash_map::Entry, HashMap, HashSet};

/// Source feed classification for local threat ingestion (zero remote lookups at browse time).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ThreatFeedKind {
    UrlHaus,
    PhishTank,
    OpenPhish,
    Badware,
    Custom(String),
}

impl ThreatFeedKind {
    pub fn label(&self) -> &str {
        match self {
            ThreatFeedKind::UrlHaus => "URLHaus",
            ThreatFeedKind::PhishTank => "PhishTank",
            ThreatFeedKind::OpenPhish => "OpenPhish",
            ThreatFeedKind::Badware => "Badware",
            ThreatFeedKind::Custom(name) => name.as_str(),
        }
    }

    fn is_malware(&self) -> bool {
        matches!(self, ThreatFeedKind::UrlHaus | ThreatFeedKind::Badware)
    }
}

/// Evaluation verdict returned by [`ThreatGuard::evaluate_url`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatVerdict {
    Safe,
    Phishing {
        matched_rule: String,
        source: String,
    },
    Malware {
        matched_rule: String,
        source: String,
    },
    IdnHomograph {
        suspicious_host: String,
        skeleton: String,
        scripts: Vec<String>,
    },
    Typosquat {
        suspicious_host: String,
        impersonated_domain: String,
        edit_distance: usize,
    },
}

impl ThreatVerdict {
    pub fn is_safe(&self) -> bool {
        matches!(self, ThreatVerdict::Safe)
    }

    pub fn is_threat(&self) -> bool {
        !self.is_safe()
    }
}

/// Upper bound on Bloom filter size (256 Mbits = 32 MiB) to prevent OOM on adversarial inputs.
const MAX_BLOOM_BITS: usize = 1usize << 28;

/// Pure-Rust Bloom filter using 5 independent bit positions derived from a SHA-256 digest.
#[derive(Debug, Clone)]
pub struct LocalBloomFilter {
    bits: Vec<u64>,
    bit_count: usize,
    item_count: usize,
}

impl LocalBloomFilter {
    pub fn with_bit_count(bit_count: usize) -> Self {
        let clamped_bits = bit_count
            .clamp(1024, MAX_BLOOM_BITS)
            .checked_next_power_of_two()
            .unwrap_or(MAX_BLOOM_BITS)
            .min(MAX_BLOOM_BITS);
        let words = clamped_bits / 64;
        Self {
            bits: vec![0u64; words],
            bit_count: clamped_bits,
            item_count: 0,
        }
    }

    pub fn insert_hash(&mut self, digest: &[u8; 32]) {
        for pos in self.positions(digest) {
            self.bits[pos / 64] |= 1u64 << (pos % 64);
        }
        self.item_count = self.item_count.saturating_add(1);
    }

    pub fn might_contain_hash(&self, digest: &[u8; 32]) -> bool {
        self.positions(digest)
            .into_iter()
            .all(|pos| (self.bits[pos / 64] & (1u64 << (pos % 64))) != 0)
    }

    pub fn item_count(&self) -> usize {
        self.item_count
    }

    #[inline]
    fn positions(&self, digest: &[u8; 32]) -> [usize; 5] {
        let h1 = u64::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]);
        let h2 = u64::from_le_bytes([
            digest[8], digest[9], digest[10], digest[11], digest[12], digest[13], digest[14],
            digest[15],
        ]);
        let h3 = u64::from_le_bytes([
            digest[16], digest[17], digest[18], digest[19], digest[20], digest[21], digest[22],
            digest[23],
        ]);
        let h4 = u64::from_le_bytes([
            digest[24], digest[25], digest[26], digest[27], digest[28], digest[29], digest[30],
            digest[31],
        ]);
        let h5 = h1.wrapping_add(h2.rotate_left(17)) ^ h3.rotate_right(11);
        let mask = (self.bit_count - 1) as u64;
        [
            (h1 & mask) as usize,
            (h2 & mask) as usize,
            (h3 & mask) as usize,
            (h4 & mask) as usize,
            (h5 & mask) as usize,
        ]
    }
}

#[derive(Debug, Clone)]
struct ThreatIndicatorRecord {
    full_sha256: [u8; 32],
    canonical_indicator: String,
    source: ThreatFeedKind,
}

#[derive(Debug, Clone)]
enum PrefixSlot {
    One(ThreatIndicatorRecord),
    Many(Vec<ThreatIndicatorRecord>),
}

impl PrefixSlot {
    fn insert_unique(&mut self, record: ThreatIndicatorRecord) -> bool {
        match self {
            PrefixSlot::One(existing) => {
                if existing.full_sha256 == record.full_sha256 {
                    return false;
                }
                let prev = std::mem::replace(
                    existing,
                    ThreatIndicatorRecord {
                        full_sha256: [0u8; 32],
                        canonical_indicator: String::new(),
                        source: ThreatFeedKind::Badware,
                    },
                );
                *self = PrefixSlot::Many(vec![prev, record]);
                true
            }
            PrefixSlot::Many(vec) => {
                if vec.iter().any(|r| r.full_sha256 == record.full_sha256) {
                    return false;
                }
                vec.push(record);
                true
            }
        }
    }

    fn find(&self, digest: &[u8; 32]) -> Option<&ThreatIndicatorRecord> {
        match self {
            PrefixSlot::One(rec) => (rec.full_sha256 == *digest).then_some(rec),
            PrefixSlot::Many(vec) => vec.iter().find(|r| r.full_sha256 == *digest),
        }
    }

    fn for_each_hash<F: FnMut(&[u8; 32])>(&self, mut f: F) {
        match self {
            PrefixSlot::One(rec) => f(&rec.full_sha256),
            PrefixSlot::Many(vec) => {
                for rec in vec {
                    f(&rec.full_sha256);
                }
            }
        }
    }
}

const DEFAULT_PROTECTED_DOMAINS: &[&str] = &[
    "google.com",
    "apple.com",
    "microsoft.com",
    "paypal.com",
    "github.com",
    "amazon.com",
    "facebook.com",
    "instagram.com",
    "netflix.com",
    "cloudflare.com",
    "mullvad.net",
    "proton.me",
    "binance.com",
    "coinbase.com",
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "stripe.com",
    "discord.com",
    "reddit.com",
    "linkedin.com",
    "dropbox.com",
    "mozilla.org",
    "wikipedia.org",
    "openai.com",
    "steampowered.com",
];

const BUILTIN_URLHAUS_MALWARE_SIGNATURES: &str = r#"
malware.testing.google.test
testsafebrowsing.appspot.com/s/malware.html
eicar-malware-drop.invalid
payload-loader.badware.test
"#;

const BUILTIN_PHISHTANK_SIGNATURES: &str = r#"
testsafebrowsing.appspot.com/s/phishing.html
secure-login-verify-paypal.invalid
account-recovery-microsoft.invalid
"#;

const BUILTIN_OPENPHISH_SIGNATURES: &str = r#"
signin-apple-id-alert.invalid
wallet-connect-airdrop.invalid
"#;

const BUILTIN_BADWARE_SIGNATURES: &str = r#"
fake-browser-update.invalid
trojan-installer.badware.test
"#;

#[derive(Debug, Clone)]
struct ProtectedDomainEntry {
    domain: String,
    len: usize,
    max_allowed_dist: usize,
    letter_mask: u32,
}

#[inline]
fn ascii_letter_mask(s: &str) -> u32 {
    let mut mask = 0u32;
    for b in s.bytes() {
        if b.is_ascii_lowercase() {
            mask |= 1u32 << (b - b'a');
        }
    }
    mask
}

#[inline]
fn domain_tld(domain: &str) -> &str {
    domain.rsplit_once('.').map_or("", |(_, tld)| tld)
}

/// Local zero-telemetry security engine evaluating URLs against embedded SHA-256 hash-prefix
/// databases, Bloom filter, RFC 3492 IDN homograph checks, and Levenshtein typosquatting.
pub struct ThreatGuard {
    bloom: LocalBloomFilter,
    prefix_table: HashMap<[u8; 8], PrefixSlot>,
    has_path_indicators: bool,
    protected_domains: Vec<String>,
    protected_domains_set: HashSet<String>,
    protected_by_tld_len: HashMap<(String, usize), Vec<ProtectedDomainEntry>>,
    session_exceptions: HashSet<String>,
}

impl Default for ThreatGuard {
    fn default() -> Self {
        let mut guard = Self::empty();
        guard.ingest_threat_feed(ThreatFeedKind::UrlHaus, BUILTIN_URLHAUS_MALWARE_SIGNATURES);
        guard.ingest_threat_feed(ThreatFeedKind::PhishTank, BUILTIN_PHISHTANK_SIGNATURES);
        guard.ingest_threat_feed(ThreatFeedKind::OpenPhish, BUILTIN_OPENPHISH_SIGNATURES);
        guard.ingest_threat_feed(ThreatFeedKind::Badware, BUILTIN_BADWARE_SIGNATURES);
        guard
    }
}

impl ThreatGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty guard with default protected brand domains but no preloaded threat feeds.
    pub fn empty() -> Self {
        let protected_domains: Vec<String> = DEFAULT_PROTECTED_DOMAINS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let protected_domains_set: HashSet<String> = protected_domains.iter().cloned().collect();
        let mut protected_by_tld_len: HashMap<(String, usize), Vec<ProtectedDomainEntry>> =
            HashMap::new();
        for dom in &protected_domains {
            Self::index_protected_domain(&mut protected_by_tld_len, dom);
        }
        Self {
            bloom: LocalBloomFilter::with_bit_count(65_536),
            prefix_table: HashMap::new(),
            has_path_indicators: false,
            protected_domains,
            protected_domains_set,
            protected_by_tld_len,
            session_exceptions: HashSet::new(),
        }
    }

    fn index_protected_domain(
        index: &mut HashMap<(String, usize), Vec<ProtectedDomainEntry>>,
        dom: &str,
    ) {
        let prot_stem = dom.split('.').next().unwrap_or(dom);
        if prot_stem.len() < 4 {
            return;
        }
        let max_allowed_dist = if dom.len() >= 11 { 2 } else { 1 };
        let entry = ProtectedDomainEntry {
            domain: dom.to_string(),
            len: dom.len(),
            max_allowed_dist,
            letter_mask: ascii_letter_mask(dom),
        };
        index
            .entry((domain_tld(dom).to_string(), dom.len()))
            .or_default()
            .push(entry);
    }

    /// Ingests newline-separated domains or URLs from an offline/cached threat feed
    /// (URLHaus, PhishTank, OpenPhish, Badware) into the local Bloom filter and SHA-256 prefix table.
    pub fn ingest_threat_feed(&mut self, kind: ThreatFeedKind, raw_entries: &str) -> usize {
        let mut added = 0usize;
        let base_count = self.bloom.item_count();
        let mut needs_rebuild = false;

        for line in raw_entries.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
                continue;
            }
            let canonical = canonicalize_threat_indicator(trimmed);
            if canonical.is_empty() {
                continue;
            }
            if canonical.contains('/') {
                self.has_path_indicators = true;
            }
            let digest = sha256_bytes(canonical.as_bytes());
            let mut prefix = [0u8; 8];
            prefix.copy_from_slice(&digest[..8]);

            let record = ThreatIndicatorRecord {
                full_sha256: digest,
                canonical_indicator: canonical.into_owned(),
                source: kind.clone(),
            };
            let inserted = match self.prefix_table.entry(prefix) {
                Entry::Vacant(vacant) => {
                    vacant.insert(PrefixSlot::One(record));
                    true
                }
                Entry::Occupied(mut occupied) => occupied.get_mut().insert_unique(record),
            };

            if inserted {
                added += 1;
                let new_total = base_count.saturating_add(added);
                if needs_rebuild || new_total.saturating_mul(10) > self.bloom.bit_count {
                    needs_rebuild = true;
                } else {
                    self.bloom.insert_hash(&digest);
                }
            }
        }

        if needs_rebuild {
            let new_total = base_count.saturating_add(added);
            let target_bits = new_total
                .saturating_mul(10)
                .min(MAX_BLOOM_BITS)
                .checked_next_power_of_two()
                .unwrap_or(MAX_BLOOM_BITS)
                .min(MAX_BLOOM_BITS);
            let mut rebuilt = LocalBloomFilter::with_bit_count(target_bits);
            for slot in self.prefix_table.values() {
                slot.for_each_hash(|hash| rebuilt.insert_hash(hash));
            }
            self.bloom = rebuilt;
        }

        added
    }

    pub fn add_protected_domain(&mut self, domain: &str) {
        let norm = extract_etld_plus_one(domain);
        if !norm.is_empty() && self.protected_domains_set.insert(norm.clone()) {
            Self::index_protected_domain(&mut self.protected_by_tld_len, &norm);
            self.protected_domains.push(norm);
        }
    }

    pub fn protected_domains(&self) -> &[String] {
        &self.protected_domains
    }

    /// Adds a temporary session-only bypass for a user-acknowledged host or exact URL indicator.
    /// When `host_or_url` includes a specific path, only that exact URL indicator is whitelisted
    /// so other paths on shared hosting domains (e.g. `appspot.com`, `github.io`) remain protected.
    pub fn add_session_exception(&mut self, host_or_url: &str) {
        let canon = canonicalize_threat_indicator(host_or_url);
        if !canon.is_empty() {
            self.session_exceptions.insert(canon.into_owned());
        } else {
            let host = normalize_host(host_or_url);
            if !host.is_empty() {
                self.session_exceptions.insert(host);
            }
        }
    }

    pub fn remove_session_exception(&mut self, host_or_url: &str) -> bool {
        let canon = canonicalize_threat_indicator(host_or_url);
        if !canon.is_empty() {
            if canon.contains('/') {
                return self.session_exceptions.remove(canon.as_ref());
            }
            let host = normalize_host(host_or_url);
            let a = self.session_exceptions.remove(canon.as_ref());
            let b = !host.is_empty() && self.session_exceptions.remove(&host);
            a || b
        } else {
            let host = normalize_host(host_or_url);
            !host.is_empty() && self.session_exceptions.remove(&host)
        }
    }

    pub fn clear_session_exceptions(&mut self) {
        self.session_exceptions.clear();
    }

    pub fn session_exceptions(&self) -> Vec<String> {
        let mut out: Vec<String> = self.session_exceptions.iter().cloned().collect();
        out.sort();
        out
    }

    /// Returns `true` in O(1) if `host_or_url` (or its normalized host) has a session exception.
    pub fn has_session_exception(&self, host_or_url: &str) -> bool {
        if self.session_exceptions.is_empty() {
            return false;
        }
        let canonical = canonicalize_threat_indicator(host_or_url);
        if !canonical.is_empty() && self.session_exceptions.contains(canonical.as_ref()) {
            return true;
        }
        let host = normalize_host_cow(host_or_url);
        if !host.is_empty() {
            if self.session_exceptions.contains(host.as_ref()) {
                return true;
            }
            if host.contains(':') {
                if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
                    let bracketed = format!("[{}]", v6);
                    if self.session_exceptions.contains(&bracketed) {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub fn signature_count(&self) -> usize {
        self.bloom.item_count()
    }

    /// Evaluates a candidate URL locally (zero network calls) against:
    /// 1. Session exceptions
    /// 2. Local Bloom filter + SHA-256 prefix table (full URL + host hierarchy)
    /// 3. RFC 3492 IDN / Punycode multi-script homograph detector
    /// 4. Levenshtein & ASCII lookalike typosquatting detector against protected domains
    pub fn evaluate_url(&self, raw_url: &str) -> ThreatVerdict {
        let canonical_url = canonicalize_threat_indicator(raw_url);
        let host = normalize_host_cow(raw_url);
        if host.is_empty() && canonical_url.is_empty() {
            return ThreatVerdict::Safe;
        }

        // 1. Session exception check (guard IPv6 parsing behind ':' check)
        let bracketed_ipv6_host = if host.contains(':') {
            host.parse::<std::net::Ipv6Addr>()
                .ok()
                .map(|v6| format!("[{}]", v6))
        } else {
            None
        };
        if !self.session_exceptions.is_empty()
            && (self.session_exceptions.contains(canonical_url.as_ref())
                || self.session_exceptions.contains(host.as_ref())
                || bracketed_ipv6_host
                    .as_deref()
                    .is_some_and(|b| self.session_exceptions.contains(b)))
        {
            return ThreatVerdict::Safe;
        }

        // 2. Bloom filter + SHA-256 prefix verification (full canonical URL only when feed has path rules)
        if self.bloom.item_count() > 0 {
            if self.has_path_indicators || !canonical_url.contains('/') {
                if let Some(rec) = self.lookup_indicator(canonical_url.as_ref()) {
                    return record_to_verdict(rec);
                }
            }
            if let Some(ref bracketed_v6) = bracketed_ipv6_host {
                if bracketed_v6.as_str() != canonical_url.as_ref() {
                    if let Some(rec) = self.lookup_indicator(bracketed_v6.as_str()) {
                        return record_to_verdict(rec);
                    }
                }
            }
            let host_hierarchy = DomainHierarchy::from_host(&host);
            for &candidate_host in host_hierarchy.as_slice() {
                if candidate_host == canonical_url.as_ref() {
                    continue;
                }
                if let Some(rec) = self.lookup_indicator(candidate_host) {
                    return record_to_verdict(rec);
                }
            }
        }

        // 3. IDN / Punycode / fullwidth multi-script homograph check (inspect raw un-folded host
        //    so fullwidth ASCII lookalikes like `ａｐｐｌｅ.com` are not silently erased before IDN check)
        let raw_idn_host = extract_raw_host_for_idn(raw_url);
        let idn_target = if !raw_idn_host.is_empty() {
            raw_idn_host.as_ref()
        } else {
            host.as_ref()
        };
        if let Some(verdict) = self.check_idn_homograph(idn_target) {
            return verdict;
        }

        // 4. Typosquatting check against protected domains
        if let Some(verdict) = self.check_typosquat(&host) {
            return verdict;
        }

        ThreatVerdict::Safe
    }

    fn lookup_indicator(&self, canonical: &str) -> Option<&ThreatIndicatorRecord> {
        if canonical.is_empty() {
            return None;
        }
        let digest = sha256_bytes(canonical.as_bytes());
        if !self.bloom.might_contain_hash(&digest) {
            return None;
        }
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&digest[..8]);
        let slot = self.prefix_table.get(&prefix)?;
        slot.find(&digest)
    }

    fn check_idn_homograph(&self, raw_host: &str) -> Option<ThreatVerdict> {
        // Fast path: pure ASCII hostnames with no `xn--` Punycode label cannot contain
        // non-ASCII characters or mixed scripts; return immediately with zero allocations.
        if raw_host.is_ascii() && !contains_punycode_label(raw_host) {
            return None;
        }
        let decoded_host = decode_idn_hostname(raw_host);
        let mut has_non_ascii = false;
        let mut mixed_scripts = false;
        let mut all_scripts: Vec<String> = Vec::with_capacity(4);

        for label in decoded_host.split('.') {
            let mut has_latin = false;
            let mut has_cyrillic = false;
            let mut has_greek = false;
            let mut has_armenian = false;

            for ch in label.chars() {
                if !ch.is_ascii() {
                    has_non_ascii = true;
                }
                match classify_script(ch) {
                    CharScript::Latin => has_latin = true,
                    CharScript::Cyrillic => has_cyrillic = true,
                    CharScript::Greek => has_greek = true,
                    CharScript::Armenian => has_armenian = true,
                    CharScript::Neutral => {}
                }
            }

            if has_latin && !all_scripts.iter().any(|s| s == "Latin") {
                all_scripts.push("Latin".into());
            }
            if has_cyrillic && !all_scripts.iter().any(|s| s == "Cyrillic") {
                all_scripts.push("Cyrillic".into());
            }
            if has_greek && !all_scripts.iter().any(|s| s == "Greek") {
                all_scripts.push("Greek".into());
            }
            if has_armenian && !all_scripts.iter().any(|s| s == "Armenian") {
                all_scripts.push("Armenian".into());
            }

            let script_count = (has_latin as u8)
                + (has_cyrillic as u8)
                + (has_greek as u8)
                + (has_armenian as u8);
            if script_count >= 2 {
                mixed_scripts = true;
            }
        }

        if !has_non_ascii {
            return None;
        }

        let skeleton = confusable_ascii_skeleton(&decoded_host);
        let skeleton_etld = registrable_suffix(&skeleton);
        let impersonates_protected = self.protected_domains_set.contains(skeleton_etld)
            || self.protected_domains_set.contains(&skeleton);

        if mixed_scripts || impersonates_protected {
            return Some(ThreatVerdict::IdnHomograph {
                suspicious_host: raw_host.to_string(),
                skeleton,
                scripts: all_scripts,
            });
        }
        None
    }

    fn check_typosquat(&self, host: &str) -> Option<ThreatVerdict> {
        if host.len() > MAX_DNS_HOSTNAME_BYTES {
            return None;
        }
        let etld = registrable_suffix(host);
        if etld.is_empty() || etld.len() > MAX_DNS_HOSTNAME_BYTES {
            return None;
        }
        // Legitimate exact domain or subdomain of a protected domain is safe (O(1) fast-path).
        if self.protected_domains_set.contains(etld) {
            return None;
        }

        // Visual ASCII lookalike match (e.g. `paypa1.com`, `g00gle.com`, `arnazon.com`).
        // Zero heap allocation when `etld` contains no ASCII lookalike patterns.
        let ascii_lookalike = ascii_homoglyph_skeleton(etld);
        if let Cow::Owned(ref skel) = ascii_lookalike {
            if let Some(protected) = self.protected_domains_set.get(skel.as_str()) {
                let dist = levenshtein_distance(etld, protected).max(1);
                return Some(ThreatVerdict::Typosquat {
                    suspicious_host: host.to_string(),
                    impersonated_domain: protected.clone(),
                    edit_distance: dist,
                });
            }
        }

        let cand_stem = etld.split('.').next().unwrap_or(etld);
        if cand_stem.len() < 4 {
            return None;
        }

        let cand_len = etld.len();
        let cand_tld = domain_tld(etld);
        let cand_mask = ascii_letter_mask(etld);
        let min_len = cand_len.saturating_sub(2);
        let max_len = cand_len.saturating_add(2);

        // Pre-indexed O(1) lookup by (tld, len) + 26-bit letter mask rejects >90% of candidates
        // before running banded Levenshtein DP.
        let tld_key = (cand_tld.to_string(), 0usize);
        for target_len in min_len..=max_len {
            let key = (tld_key.0.clone(), target_len);
            let Some(bucket) = self.protected_by_tld_len.get(&key) else {
                continue;
            };
            for entry in bucket {
                if cand_len.abs_diff(entry.len) > entry.max_allowed_dist {
                    continue;
                }
                let k = entry.max_allowed_dist as u32;
                if (cand_mask & !entry.letter_mask).count_ones() > k
                    || (entry.letter_mask & !cand_mask).count_ones() > k
                {
                    continue;
                }
                if let Some(dist) =
                    levenshtein_bounded_ascii(etld, &entry.domain, entry.max_allowed_dist)
                {
                    if dist > 0 {
                        return Some(ThreatVerdict::Typosquat {
                            suspicious_host: host.to_string(),
                            impersonated_domain: entry.domain.clone(),
                            edit_distance: dist,
                        });
                    }
                }
            }
        }
        None
    }
}

fn record_to_verdict(rec: &ThreatIndicatorRecord) -> ThreatVerdict {
    if rec.source.is_malware() {
        ThreatVerdict::Malware {
            matched_rule: rec.canonical_indicator.clone(),
            source: rec.source.label().to_string(),
        }
    } else {
        ThreatVerdict::Phishing {
            matched_rule: rec.canonical_indicator.clone(),
            source: rec.source.label().to_string(),
        }
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

const MAX_DNS_HOSTNAME_BYTES: usize = 253;
const MAX_DNS_LABEL_BYTES: usize = 63;

fn canonicalize_lowered(lower: &str) -> Cow<'_, str> {
    let without_scheme = strip_url_scheme(lower);
    let without_frag = without_scheme.split('#').next().unwrap_or(without_scheme);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let normalized_slashes: Cow<'_, str> = if without_query.contains('\\') {
        Cow::Owned(without_query.replace('\\', "/"))
    } else {
        Cow::Borrowed(without_query)
    };

    let (authority, path) = match normalized_slashes.find('/') {
        Some(idx) => (&normalized_slashes[..idx], &normalized_slashes[idx..]),
        None => (normalized_slashes.as_ref(), ""),
    };

    // Strip RFC 3986 userinfo (`user:pass@host`) using the last `@`
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);

    // Strip trailing dot on host, normalize IDNA dots, and fold fullwidth ASCII (UTS #46).
    fn normalize_idna_and_fullwidth(h: &str) -> Cow<'_, str> {
        let trimmed = h.trim().trim_end_matches('.');
        if !trimmed.is_ascii()
            && trimmed
                .chars()
                .any(|ch| is_idna_label_separator(ch) || ('\u{FF01}'..='\u{FF5E}').contains(&ch))
        {
            let mut s = String::with_capacity(trimmed.len());
            for ch in trimmed.chars() {
                if is_idna_label_separator(ch) {
                    s.push('.');
                } else if ('\u{FF01}'..='\u{FF5E}').contains(&ch) {
                    let ascii = ((ch as u32) - 0xFEE0) as u8 as char;
                    s.push(ascii.to_ascii_lowercase());
                } else {
                    s.push(ch);
                }
            }
            let len = s.trim_end_matches('.').len();
            s.truncate(len);
            Cow::Owned(s)
        } else {
            Cow::Borrowed(trimmed)
        }
    }

    // Strips empty or default HTTP/HTTPS ports (:80 / :443, including leading-zero forms like :0443/:0080).
    fn canonicalize_port(port: &str) -> Option<String> {
        if port.is_empty() {
            return None;
        }
        if port.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(num) = port.parse::<u16>() {
                if num == 80 || num == 443 {
                    return None;
                }
                return Some(num.to_string());
            }
        }
        Some(port.to_string())
    }

    let clean_authority: Cow<'_, str> = if let Some(rest) = host_port.strip_prefix('[') {
        match rest.split_once(']') {
            Some((ipv6_raw, after_bracket)) => {
                if ipv6_raw.is_empty() {
                    return Cow::Borrowed("");
                }
                let canon_v6 = ipv6_raw
                    .parse::<std::net::Ipv6Addr>()
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|_| ipv6_raw.to_string());
                if after_bracket.is_empty() {
                    Cow::Owned(format!("[{}]", canon_v6))
                } else if let Some(port) = after_bracket.strip_prefix(':') {
                    match canonicalize_port(port) {
                        None => Cow::Owned(format!("[{}]", canon_v6)),
                        Some(p) => Cow::Owned(format!("[{}]:{}", canon_v6, p)),
                    }
                } else {
                    return Cow::Borrowed("");
                }
            }
            None => return Cow::Borrowed(""),
        }
    } else if host_port.contains(['[', ']']) {
        return Cow::Borrowed("");
    } else if let Some(first_colon) = host_port.find(':') {
        if host_port.rfind(':') == Some(first_colon) {
            let clean_h = normalize_idna_and_fullwidth(&host_port[..first_colon]);
            if clean_h.is_empty() {
                return Cow::Borrowed("");
            }
            let port = &host_port[first_colon + 1..];
            match canonicalize_port(port) {
                None => clean_h,
                Some(p) => Cow::Owned(format!("{}:{}", clean_h, p)),
            }
        } else {
            // Preserve unbracketed multi-colon IPv6 intact rather than truncating at the last colon
            normalize_idna_and_fullwidth(host_port)
        }
    } else {
        normalize_idna_and_fullwidth(host_port)
    };

    if clean_authority.is_empty() {
        return Cow::Borrowed("");
    }

    let trimmed_path = path.trim_end_matches('/');
    if matches!(normalized_slashes, Cow::Borrowed(_))
        && matches!(clean_authority, Cow::Borrowed(_))
        && clean_authority.as_ref() == authority
    {
        return Cow::Borrowed(&without_query[..authority.len() + trimmed_path.len()]);
    }

    if trimmed_path.is_empty() {
        Cow::Owned(clean_authority.into_owned())
    } else {
        let mut out = String::with_capacity(clean_authority.len() + trimmed_path.len());
        out.push_str(&clean_authority);
        out.push_str(trimmed_path);
        Cow::Owned(out)
    }
}

fn canonicalize_threat_indicator(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Cow::Borrowed("");
    }
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        return Cow::Owned(canonicalize_lowered(&trimmed.to_ascii_lowercase()).into_owned());
    }
    canonicalize_lowered(trimmed)
}

/// Extracts the raw host slice from a URL without folding fullwidth ASCII characters,
/// preserving non-ASCII homoglyph codepoints for [`ThreatGuard::check_idn_homograph`].
fn extract_raw_host_for_idn(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Cow::Borrowed("");
    }
    let after_scheme = strip_url_scheme(trimmed);
    let authority = match after_scheme.find(['/', '\\', '?', '#']) {
        Some(idx) => &after_scheme[..idx],
        None => after_scheme,
    };
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host_only = if let Some(rest) = host_port.strip_prefix('[') {
        match rest.split_once(']') {
            Some((ipv6, after)) if after.is_empty() || after.starts_with(':') => ipv6,
            _ => return Cow::Borrowed(""),
        }
    } else if host_port.contains(['[', ']']) {
        return Cow::Borrowed("");
    } else if let Some(first_colon) = host_port.find(':') {
        if host_port.rfind(':') == Some(first_colon) {
            &host_port[..first_colon]
        } else {
            host_port
        }
    } else {
        host_port
    };
    let cleaned = host_only
        .trim()
        .trim_end_matches(|c| c == '.' || is_idna_label_separator(c));
    if cleaned.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Cow::Borrowed("");
    }
    if cleaned.chars().any(is_idna_label_separator) {
        let mut normalized = String::with_capacity(cleaned.len());
        for ch in cleaned.chars() {
            if is_idna_label_separator(ch) {
                normalized.push('.');
            } else {
                normalized.push(ch);
            }
        }
        let trimmed_len = normalized.trim_end_matches('.').len();
        normalized.truncate(trimmed_len);
        Cow::Owned(normalized)
    } else {
        Cow::Borrowed(cleaned)
    }
}

#[inline]
fn contains_punycode_label(host: &str) -> bool {
    host.split('.').any(|label| {
        label.len() >= 4
            && label.len() <= MAX_DNS_LABEL_BYTES
            && label.as_bytes()[..4].eq_ignore_ascii_case(b"xn--")
    })
}

fn levenshtein_stack_dp<T: PartialEq>(mut a: &[T], mut b: &[T]) -> usize {
    // Trim common prefix & suffix to shrink the DP table.
    while !a.is_empty() && !b.is_empty() && a[0] == b[0] {
        a = &a[1..];
        b = &b[1..];
    }
    while !a.is_empty() && !b.is_empty() && a[a.len() - 1] == b[b.len() - 1] {
        a = &a[..a.len() - 1];
        b = &b[..b.len() - 1];
    }
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let blen = b.len();
    let mut prev = [0usize; MAX_DNS_HOSTNAME_BYTES + 1];
    let mut curr = [0usize; MAX_DNS_HOSTNAME_BYTES + 1];
    for (j, slot) in prev[..=blen].iter_mut().enumerate() {
        *slot = j;
    }
    for (i, ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        prev[..=blen].copy_from_slice(&curr[..=blen]);
    }
    prev[blen]
}

/// Computes exact Unicode character Levenshtein edit distance between `a` and `b`
/// (bounded to `MAX_DNS_HOSTNAME_BYTES` to prevent $O(N^2)$ CPU DoS on adversarial inputs).
/// Uses stack-allocated DP rows (zero heap allocations).
pub fn levenshtein_distance(a: &str, b: &str) -> usize {
    if a == b {
        return 0;
    }
    if a.len() > MAX_DNS_HOSTNAME_BYTES || b.len() > MAX_DNS_HOSTNAME_BYTES {
        return a.len().abs_diff(b.len()).max(MAX_DNS_HOSTNAME_BYTES);
    }

    if a.is_ascii() && b.is_ascii() {
        return levenshtein_stack_dp(a.as_bytes(), b.as_bytes());
    }

    let mut a_buf = ['\0'; MAX_DNS_HOSTNAME_BYTES];
    let mut a_len = 0usize;
    for ch in a.chars() {
        a_buf[a_len] = ch;
        a_len += 1;
    }
    let mut b_buf = ['\0'; MAX_DNS_HOSTNAME_BYTES];
    let mut b_len = 0usize;
    for ch in b.chars() {
        b_buf[b_len] = ch;
        b_len += 1;
    }
    levenshtein_stack_dp(&a_buf[..a_len], &b_buf[..b_len])
}

/// Computes exact Levenshtein distance up to `max_dist` (returns `None` when distance > `max_dist`)
/// using Ukkonen's banded DP algorithm with band width `2 * max_dist + 1 <= 5` (zero heap allocs,
/// zero 4 KiB stack memset) and immediate row-minimum cutoff.
fn levenshtein_bounded_ascii(a: &str, b: &str, max_dist: usize) -> Option<usize> {
    if a == b {
        return Some(0);
    }
    if !a.is_ascii() || !b.is_ascii() || max_dist > 2 {
        let d = levenshtein_distance(a, b);
        return (d <= max_dist).then_some(d);
    }
    if a.len() > MAX_DNS_HOSTNAME_BYTES || b.len() > MAX_DNS_HOSTNAME_BYTES {
        return None;
    }

    let mut ab = a.as_bytes();
    let mut bb = b.as_bytes();
    while !ab.is_empty() && !bb.is_empty() && ab[0] == bb[0] {
        ab = &ab[1..];
        bb = &bb[1..];
    }
    while !ab.is_empty() && !bb.is_empty() && ab[ab.len() - 1] == bb[bb.len() - 1] {
        ab = &ab[..ab.len() - 1];
        bb = &bb[..bb.len() - 1];
    }

    let m = ab.len();
    let n = bb.len();
    if m.abs_diff(n) > max_dist {
        return None;
    }
    if m == 0 {
        return (n <= max_dist).then_some(n);
    }
    if n == 0 {
        return (m <= max_dist).then_some(m);
    }
    if max_dist == 0 {
        return None;
    }

    let k = max_dist;
    let band_width = 2 * k + 1;
    let inf = max_dist + 1;
    let mut prev = [inf; 5];
    let mut curr = [inf; 5];

    // Base row i = 0: column j = d - k for d in k..band_width
    for (d, slot) in prev.iter_mut().enumerate().take(band_width).skip(k) {
        let j = d - k;
        if j <= n {
            *slot = j;
        }
    }

    for i in 1..=m {
        let d_start = k.saturating_sub(i);
        let d_end = (n + k - i).min(2 * k);
        for slot in curr.iter_mut().take(band_width) {
            *slot = inf;
        }

        let mut row_min = inf;
        let ca = ab[i - 1];
        for d in d_start..=d_end {
            let j = i + d - k;
            let val = if j == 0 {
                i
            } else {
                let cost = usize::from(ca != bb[j - 1]);
                let sub = prev[d] + cost;
                let del = if d + 1 < band_width {
                    prev[d + 1] + 1
                } else {
                    inf
                };
                let ins = if d > 0 { curr[d - 1] + 1 } else { inf };
                sub.min(del).min(ins)
            };
            curr[d] = val;
            if val < row_min {
                row_min = val;
            }
        }

        if row_min > max_dist {
            return None;
        }
        prev = curr;
    }

    let final_d = n + k - m;
    let dist = prev[final_d];
    (dist <= max_dist).then_some(dist)
}

/// Decodes any `xn--` Punycode labels in `hostname` into Unicode per RFC 3492.
pub fn decode_idn_hostname(hostname: &str) -> String {
    let mut out = String::with_capacity(hostname.len());
    for (idx, label) in hostname.split('.').enumerate() {
        if idx > 0 {
            out.push('.');
        }
        if label.len() >= 4
            && label.len() <= MAX_DNS_LABEL_BYTES
            && label.as_bytes()[..4].eq_ignore_ascii_case(b"xn--")
        {
            let lower_encoded = to_ascii_lowercase_cow(&label[4..]);
            if let Some(decoded) = decode_punycode_label(&lower_encoded) {
                out.push_str(&decoded);
                continue;
            }
        }
        if label.bytes().any(|b| b.is_ascii_uppercase()) {
            for ch in label.chars() {
                out.push(ch.to_ascii_lowercase());
            }
        } else {
            out.push_str(label);
        }
    }
    out
}

/// Pure-Rust RFC 3492 Bootstring/Punycode decoder for a single label (without `xn--` prefix).
pub fn decode_punycode_label(input: &str) -> Option<String> {
    if input.is_empty() || input.len() > MAX_DNS_LABEL_BYTES {
        return None;
    }

    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 128;

    fn adapt(mut delta: u32, numpoints: u32, firsttime: bool) -> u32 {
        delta = if firsttime { delta / DAMP } else { delta / 2 };
        delta += delta / numpoints;
        let mut k = 0u32;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
    }

    let bytes = input.as_bytes();
    let (mut output, mut idx): (Vec<char>, usize) = match input.rfind('-') {
        Some(delim) => {
            if !input[..delim].is_ascii() {
                return None;
            }
            (input[..delim].chars().collect(), delim + 1)
        }
        None => (Vec::new(), 0),
    };

    let mut n = INITIAL_N;
    let mut i = 0u32;
    let mut bias = INITIAL_BIAS;

    while idx < bytes.len() {
        let oldi = i;
        let mut w = 1u32;
        let mut k = BASE;
        loop {
            if idx >= bytes.len() {
                return None;
            }
            let b = bytes[idx];
            idx += 1;
            let digit = match b {
                b'a'..=b'z' => (b - b'a') as u32,
                b'A'..=b'Z' => (b - b'A') as u32,
                b'0'..=b'9' => (b - b'0') as u32 + 26,
                _ => return None,
            };
            i = i.checked_add(digit.checked_mul(w)?)?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k += BASE;
        }
        if output.len() >= MAX_DNS_LABEL_BYTES {
            return None;
        }
        let out_len = (output.len() + 1) as u32;
        bias = adapt(i - oldi, out_len, oldi == 0);
        n = n.checked_add(i / out_len)?;
        i %= out_len;
        let ch = char::from_u32(n)?;
        output.insert(i as usize, ch);
        i += 1;
    }

    Some(output.into_iter().collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CharScript {
    Latin,
    Cyrillic,
    Greek,
    Armenian,
    Neutral,
}

fn classify_script(ch: char) -> CharScript {
    let cp = ch as u32;
    match cp {
        0x0041..=0x005A
        | 0x0061..=0x007A
        | 0x00C0..=0x024F
        | 0xFF21..=0xFF3A
        | 0xFF41..=0xFF5A => CharScript::Latin,
        0x0400..=0x052F => CharScript::Cyrillic,
        0x0370..=0x03FF | 0x1F00..=0x1FFF => CharScript::Greek,
        0x0530..=0x058F => CharScript::Armenian,
        _ => CharScript::Neutral,
    }
}

/// Maps Cyrillic, Greek, fullwidth Latin, Armenian, and common diacritic confusables
/// to an ASCII Latin skeleton, stripping NFD combining diacritics and zero-width format chars.
pub fn confusable_ascii_skeleton(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        // Strip Unicode combining diacritical marks (NFD) and zero-width / format ignorable chars
        if matches!(
            ch,
            '\u{0300}'..='\u{036F}'
                | '\u{1AB0}'..='\u{1AFF}'
                | '\u{1DC0}'..='\u{1DFF}'
                | '\u{20D0}'..='\u{20FF}'
                | '\u{FE20}'..='\u{FE2F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{00AD}'
        ) {
            continue;
        }
        let mapped = match ch {
            // Fullwidth ASCII letters & digits (U+FF10..=U+FF19, U+FF21..=U+FF3A, U+FF41..=U+FF5A)
            '\u{FF10}'..='\u{FF19}' => ((ch as u32 - 0xFEE0) as u8) as char,
            '\u{FF21}'..='\u{FF3A}' => (((ch as u32 - 0xFEE0) as u8) as char).to_ascii_lowercase(),
            '\u{FF41}'..='\u{FF5A}' => ((ch as u32 - 0xFEE0) as u8) as char,
            // Cyrillic lookalikes
            'а' | 'А' => 'a',
            'в' | 'В' => 'b',
            'с' | 'С' => 'c',
            'ԁ' | 'Ԁ' => 'd',
            'е' | 'Е' => 'e',
            'ɡ' => 'g',
            'һ' | 'Һ' | 'н' | 'Н' | 'հ' => 'h',
            'і' | 'І' | 'ї' | 'Ї' | 'ɩ' => 'i',
            'ј' | 'Ј' => 'j',
            'к' | 'К' | 'қ' => 'k',
            'ӏ' | 'Ӏ' => 'l',
            'м' | 'М' => 'm',
            'о' | 'О' | 'օ' => 'o',
            'р' | 'Р' => 'p',
            'ԛ' | 'Ԛ' => 'q',
            'ѕ' | 'Ѕ' => 's',
            'т' | 'Т' => 't',
            'у' | 'У' => 'y',
            'ѵ' | 'Ѵ' => 'v',
            'ԝ' | 'Ԝ' => 'w',
            'х' | 'Х' => 'x',
            // Armenian lookalikes
            'ո' => 'n',
            'ս' => 'u',
            // Greek lookalikes
            'α' | 'Α' => 'a',
            'β' | 'Β' => 'b',
            'ε' | 'Ε' => 'e',
            'ζ' | 'Ζ' => 'z',
            'η' | 'Η' => 'n',
            'ι' | 'Ι' => 'i',
            'κ' | 'Κ' => 'k',
            'μ' | 'Μ' => 'm',
            'ν' | 'Ν' => 'v',
            'ο' | 'Ο' => 'o',
            'ρ' | 'Ρ' => 'p',
            'τ' | 'Τ' => 't',
            'υ' | 'Υ' => 'u',
            'χ' | 'Χ' => 'x',
            // Latin diacritics (Latin-1 Supplement + Latin Extended-A)
            'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' | 'ā' | 'ă' | 'ą' | 'Á' | 'À' | 'Â' | 'Ä' | 'Ã'
            | 'Å' | 'Ā' | 'Ă' | 'Ą' => 'a',
            'ć' | 'č' | 'ç' | 'Ć' | 'Č' | 'Ç' => 'c',
            'ď' | 'đ' | 'Ď' | 'Đ' => 'd',
            'é' | 'è' | 'ê' | 'ë' | 'ē' | 'ę' | 'ě' | 'É' | 'È' | 'Ê' | 'Ë' | 'Ē' | 'Ę' | 'Ě' => {
                'e'
            }
            'ğ' | 'Ğ' => 'g',
            'í' | 'ì' | 'î' | 'ï' | 'ı' | 'ī' | 'Í' | 'Ì' | 'Î' | 'Ï' | 'Ī' => 'i',
            'ł' | 'Ł' => 'l',
            'ñ' | 'ń' | 'ň' | 'Ñ' | 'Ń' | 'Ň' => 'n',
            'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'ø' | 'ō' | 'ő' | 'Ó' | 'Ò' | 'Ô' | 'Ö' | 'Õ' | 'Ø'
            | 'Ō' | 'Ő' => 'o',
            'ŕ' | 'ř' | 'Ŕ' | 'Ř' => 'r',
            'ś' | 'š' | 'ş' | 'Ś' | 'Š' | 'Ş' => 's',
            'ť' | 'Ť' => 't',
            'ú' | 'ù' | 'û' | 'ü' | 'ū' | 'ů' | 'ű' | 'Ú' | 'Ù' | 'Û' | 'Ü' | 'Ū' | 'Ů' | 'Ű' => {
                'u'
            }
            'ý' | 'Ý' => 'y',
            'ź' | 'ż' | 'ž' | 'Ź' | 'Ż' | 'Ž' => 'z',
            c if is_idna_label_separator(c) => '.',
            other => other.to_ascii_lowercase(),
        };
        out.push(mapped);
    }
    out
}

fn ascii_homoglyph_skeleton(domain: &str) -> Cow<'_, str> {
    let bytes = domain.as_bytes();
    let has_lookalike = bytes.iter().enumerate().any(|(i, &b)| {
        matches!(b, b'0' | b'1' | b'3' | b'5')
            || (b == b'r' && bytes.get(i + 1) == Some(&b'n'))
            || (b == b'v' && bytes.get(i + 1) == Some(&b'v'))
    });
    if !has_lookalike {
        return Cow::Borrowed(domain);
    }

    let mut out = String::with_capacity(domain.len());
    let mut chars = domain.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '0' => out.push('o'),
            '1' => out.push('l'),
            '3' => out.push('e'),
            '5' => out.push('s'),
            'r' if chars.peek() == Some(&'n') => {
                chars.next();
                out.push('m');
            }
            'v' if chars.peek() == Some(&'v') => {
                chars.next();
                out.push('w');
            }
            _ => out.push(c),
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bloom_and_sha256_prefix_feed_ingestion_and_session_exceptions() {
        let mut guard = ThreatGuard::default();

        // Built-in URLHaus & PhishTank entries trigger immediately
        assert!(matches!(
            guard.evaluate_url("https://malware.testing.google.test/drop.bin"),
            ThreatVerdict::Malware { .. }
        ));
        assert!(matches!(
            guard.evaluate_url("https://secure-login-verify-paypal.invalid/auth"),
            ThreatVerdict::Phishing { .. }
        ));

        // Custom feed ingestion
        let added = guard.ingest_threat_feed(
            ThreatFeedKind::OpenPhish,
            "https://evil-phish-bank.test/login\n# comment\nstealer.bad.test\n",
        );
        assert_eq!(added, 2);
        assert!(matches!(
            guard.evaluate_url("https://evil-phish-bank.test/login?ref=1"),
            ThreatVerdict::Phishing { .. }
        ));
        assert!(matches!(
            guard.evaluate_url("https://sub.stealer.bad.test/x"),
            ThreatVerdict::Phishing { .. }
        ));

        // Session exception temporarily bypasses warning
        guard.add_session_exception("evil-phish-bank.test");
        assert_eq!(
            guard.evaluate_url("https://evil-phish-bank.test/login"),
            ThreatVerdict::Safe
        );
        guard.clear_session_exceptions();
        assert!(matches!(
            guard.evaluate_url("https://evil-phish-bank.test/login"),
            ThreatVerdict::Phishing { .. }
        ));
    }

    #[test]
    fn test_punycode_idn_homograph_and_levenshtein_typosquat() {
        let guard = ThreatGuard::default();

        // Classic whole-Cyrillic apple.com homograph (`xn--80ak6aa92e.com`)
        let decoded = decode_idn_hostname("xn--80ak6aa92e.com");
        assert_eq!(confusable_ascii_skeleton(&decoded), "apple.com");
        assert!(matches!(
            guard.evaluate_url("https://xn--80ak6aa92e.com/"),
            ThreatVerdict::IdnHomograph { .. }
        ));

        // Mixed Latin + Cyrillic label (`аpple.com` with Cyrillic а U+0430)
        assert!(matches!(
            guard.evaluate_url("https://\u{0430}pple.com/"),
            ThreatVerdict::IdnHomograph { .. }
        ));

        // Levenshtein distance & typosquat detection
        assert_eq!(levenshtein_distance("kitten", "sitting"), 3);
        assert_eq!(levenshtein_distance("goggle.com", "google.com"), 1);

        assert!(matches!(
            guard.evaluate_url("https://paypa1.com/signin"),
            ThreatVerdict::Typosquat {
                impersonated_domain,
                ..
            } if impersonated_domain == "paypal.com"
        ));
        assert!(matches!(
            guard.evaluate_url("https://githob.com/repo"),
            ThreatVerdict::Typosquat {
                impersonated_domain,
                edit_distance: 1,
                ..
            } if impersonated_domain == "github.com"
        ));

        // Legitimate domains & subdomains stay Safe
        assert_eq!(guard.evaluate_url("https://docs.github.com/en"), ThreatVerdict::Safe);
        assert_eq!(guard.evaluate_url("https://am.i.mullvad.net/"), ThreatVerdict::Safe);
    }

    #[test]
    fn test_uppercase_scheme_port_narrow_session_exception_and_bounded_dos() {
        let mut guard = ThreatGuard::default();

        // Uppercase scheme, default port :443/:80, userinfo@, and trailing dot must not bypass signatures
        assert!(matches!(
            guard.evaluate_url("HTTPS://testsafebrowsing.appspot.com/s/malware.html"),
            ThreatVerdict::Malware { .. }
        ));
        assert!(matches!(
            guard.evaluate_url("HTTPS://user:pass@testsafebrowsing.appspot.com.:443/s/malware.html"),
            ThreatVerdict::Malware { .. }
        ));
        assert!(matches!(
            guard.evaluate_url("HTTP://testsafebrowsing.appspot.com:80/s/phishing.html"),
            ThreatVerdict::Phishing { .. }
        ));

        // URL-scoped session exception must NOT whitelist other paths on the same shared host
        guard.add_session_exception("https://testsafebrowsing.appspot.com/s/phishing.html");
        assert_eq!(
            guard.evaluate_url("https://testsafebrowsing.appspot.com/s/phishing.html"),
            ThreatVerdict::Safe
        );
        assert!(matches!(
            guard.evaluate_url("https://testsafebrowsing.appspot.com/s/malware.html"),
            ThreatVerdict::Malware { .. }
        ));

        // Oversized Punycode labels (>63 bytes) and oversized Levenshtein inputs (>253 bytes) are bounded
        let huge_puny = "a".repeat(64);
        assert!(decode_punycode_label(&huge_puny).is_none());
        let huge_a = "a".repeat(300);
        let huge_b = "b".repeat(300);
        assert!(levenshtein_distance(&huge_a, &huge_b) >= 253);
    }

    #[test]
    fn test_bloom_auto_resize_20k_signatures_low_fpr_and_prefix_slot() {
        let mut guard = ThreatGuard::empty();
        assert_eq!(guard.signature_count(), 0);
        assert!(guard.bloom.bit_count.is_power_of_two());

        // Short-circuit when empty still detects typosquat & IDN homograph without panicking
        assert_eq!(guard.evaluate_url("https://example.com/"), ThreatVerdict::Safe);
        assert!(matches!(
            guard.evaluate_url("https://g00gle.com/"),
            ThreatVerdict::Typosquat {
                impersonated_domain,
                ..
            } if impersonated_domain == "google.com"
        ));

        // Build a 20,000-entry threat feed
        let mut feed = String::with_capacity(20_000 * 32);
        for i in 0..20_000usize {
            use std::fmt::Write;
            let _ = writeln!(feed, "malicious-host-{i}.threat-feed.test");
        }
        let added = guard.ingest_threat_feed(ThreatFeedKind::UrlHaus, &feed);
        assert_eq!(added, 20_000);
        assert_eq!(guard.signature_count(), 20_000);
        assert!(guard.bloom.bit_count.is_power_of_two());
        assert!(
            guard.bloom.bit_count >= 20_000 * 10,
            "bloom bit_count {} must be >= 10x items",
            guard.bloom.bit_count
        );

        // Zero false negatives on ingested entries (including bare host where candidate_host == canonical_url)
        for i in [0usize, 1, 42, 6_553, 13_107, 19_999] {
            let url = format!("https://malicious-host-{i}.threat-feed.test/");
            assert!(
                matches!(guard.evaluate_url(&url), ThreatVerdict::Malware { .. }),
                "missing ingested signature {i}"
            );
            let sub_url = format!("https://sub.malicious-host-{i}.threat-feed.test/payload.exe");
            assert!(
                matches!(guard.evaluate_url(&sub_url), ThreatVerdict::Malware { .. }),
                "missing subdomain match for signature {i}"
            );
        }

        // Measure Bloom filter false positive rate across 10,000 non-member domains (< 2%)
        let probe_count = 10_000usize;
        let mut false_positives = 0usize;
        for i in 0..probe_count {
            let probe = format!("benign-probe-{i}.clean-domain.test");
            let digest = sha256_bytes(probe.as_bytes());
            if guard.bloom.might_contain_hash(&digest) {
                false_positives += 1;
            }
        }
        let fpr = (false_positives as f64) / (probe_count as f64);
        assert!(
            fpr < 0.02,
            "Bloom FPR {:.4} ({}/{}) exceeded 2% threshold",
            fpr,
            false_positives,
            probe_count
        );

        // Verify PrefixSlot::One -> PrefixSlot::Many upgrade works on forced 8-byte prefix collision
        let mut slot = PrefixSlot::One(ThreatIndicatorRecord {
            full_sha256: [1u8; 32],
            canonical_indicator: "a.test".into(),
            source: ThreatFeedKind::PhishTank,
        });
        assert!(!slot.insert_unique(ThreatIndicatorRecord {
            full_sha256: [1u8; 32],
            canonical_indicator: "a.test".into(),
            source: ThreatFeedKind::PhishTank,
        }));
        let mut second_hash = [1u8; 32];
        second_hash[31] = 2;
        assert!(slot.insert_unique(ThreatIndicatorRecord {
            full_sha256: second_hash,
            canonical_indicator: "b.test".into(),
            source: ThreatFeedKind::UrlHaus,
        }));
        assert!(matches!(slot, PrefixSlot::Many(ref v) if v.len() == 2));
        assert_eq!(slot.find(&[1u8; 32]).unwrap().canonical_indicator, "a.test");
        assert_eq!(slot.find(&second_hash).unwrap().canonical_indicator, "b.test");
    }

    #[test]
    fn test_levenshtein_bounded_ascii_parity_and_cow_homoglyph_skeleton() {
        // Zero-allocation Cow::Borrowed when no ASCII lookalike patterns exist
        assert!(matches!(
            ascii_homoglyph_skeleton("example.com"),
            Cow::Borrowed("example.com")
        ));
        assert!(matches!(
            ascii_homoglyph_skeleton("google.com"),
            Cow::Borrowed("google.com")
        ));
        assert!(matches!(
            ascii_homoglyph_skeleton("arnazon.com"),
            Cow::Owned(ref s) if s == "amazon.com"
        ));
        assert!(matches!(
            ascii_homoglyph_skeleton("vvikipedia.org"),
            Cow::Owned(ref s) if s == "wikipedia.org"
        ));
        assert!(matches!(
            ascii_homoglyph_skeleton("paypa1.com"),
            Cow::Owned(ref s) if s == "paypal.com"
        ));

        // Exhaustive parity between levenshtein_bounded_ascii and levenshtein_distance for k in {1, 2}
        let corpus = [
            "",
            "a",
            "ab",
            "ba",
            "abc",
            "acb",
            "abcd",
            "google.com",
            "goggle.com",
            "googel.com",
            "gooogle.com",
            "gogle.com",
            "ggoogle.com",
            "googl.com",
            "g00gle.com",
            "facebook.com",
            "facebok.com",
            "faceboook.com",
            "faecbook.com",
            "faceb00k.com",
            "microsoft.com",
            "microsft.com",
            "rnicrosoft.com",
            "micr0s0ft.com",
            "bankofamerica.com",
            "bankofmerica.com",
            "bnkofamerica.com",
            "completely-unrelated.org",
            "abcdef",
            "bcdefg",
            "xabcdef",
            "abcdefy",
            "abxdef",
            "axbxcx",
        ];

        for &a in &corpus {
            for &b in &corpus {
                let exact = levenshtein_distance(a, b);
                for k in [1usize, 2usize] {
                    let expected = (exact <= k).then_some(exact);
                    let got = levenshtein_bounded_ascii(a, b, k);
                    assert_eq!(
                        got, expected,
                        "parity mismatch for ({:?}, {:?}, k={}): exact={}",
                        a, b, k, exact
                    );
                }
            }
        }

        // Verify typosquat/homograph/malware verdicts remain intact
        let guard = ThreatGuard::default();
        assert!(matches!(
            guard.evaluate_url("https://arnazon.com/login"),
            ThreatVerdict::Typosquat {
                impersonated_domain,
                ..
            } if impersonated_domain == "amazon.com"
        ));
        assert!(matches!(
            guard.evaluate_url("https://bankofmerica.com/"),
            ThreatVerdict::Typosquat {
                impersonated_domain,
                edit_distance: 1,
                ..
            } if impersonated_domain == "bankofamerica.com"
        ));
        assert!(matches!(
            guard.evaluate_url("https://bnkofmerica.com/"),
            ThreatVerdict::Typosquat {
                impersonated_domain,
                edit_distance: 2,
                ..
            } if impersonated_domain == "bankofamerica.com"
        ));
        assert_eq!(guard.evaluate_url("https://amazon.com/"), ThreatVerdict::Safe);
        assert_eq!(guard.evaluate_url("https://aws.amazon.com/"), ThreatVerdict::Safe);
    }

    #[test]
    fn test_zone01_non_http_schemes_and_uppercase_diacritics_homograph() {
        let guard = ThreatGuard::default();
        // ws://, wss://, ftp:// must strip scheme cleanly and match path-level threat indicators
        assert!(matches!(
            guard.evaluate_url("wss://testsafebrowsing.appspot.com/s/malware.html"),
            ThreatVerdict::Malware { .. }
        ));
        assert!(matches!(
            guard.evaluate_url("ftp://testsafebrowsing.appspot.com/s/phishing.html"),
            ThreatVerdict::Phishing { .. }
        ));
        // Uppercase Latin diacritics fold to ASCII skeleton
        assert_eq!(confusable_ascii_skeleton("Ápple.com"), "apple.com");
        assert!(matches!(
            guard.evaluate_url("https://Ápple.com/"),
            ThreatVerdict::IdnHomograph { .. }
        ));
    }

    #[test]
    fn test_bloom_oom_cap_fullwidth_homograph_idna_dots_and_ipv6_canonicalization() {
        // LocalBloomFilter caps huge bit_count requests safely without OOM
        let huge_bloom = LocalBloomFilter::with_bit_count(usize::MAX);
        assert_eq!(huge_bloom.bit_count, MAX_BLOOM_BITS);

        let guard = ThreatGuard::default();

        // Fullwidth Latin homograph (`ａｐｐｌｅ.com`) must be detected as IdnHomograph
        assert_eq!(
            confusable_ascii_skeleton("\u{FF41}\u{FF50}\u{FF50}\u{FF4C}\u{FF45}.com"),
            "apple.com"
        );
        assert!(matches!(
            guard.evaluate_url("https://\u{FF41}\u{FF50}\u{FF50}\u{FF4C}\u{FF45}.com/signin"),
            ThreatVerdict::IdnHomograph { .. }
        ));

        // IDNA fullwidth dot (`。`) must not bypass malware/phishing path signatures
        assert!(matches!(
            guard.evaluate_url(
                "https://testsafebrowsing\u{3002}appspot\u{3002}com/s/malware.html"
            ),
            ThreatVerdict::Malware { .. }
        ));

        // Malformed bracketed IPv6 authority with trailing garbage rejects cleanly
        assert_eq!(canonicalize_threat_indicator("https://[::1]evil/path"), "");
        // Unbracketed IPv6 is preserved intact instead of stripping `:80`
        assert_eq!(canonicalize_threat_indicator("fe80::80"), "fe80::80");
    }

    #[test]
    fn test_has_session_exception_and_host_only_path_skip() {
        let mut guard = ThreatGuard::empty();
        assert!(!guard.has_path_indicators);
        guard.ingest_threat_feed(ThreatFeedKind::UrlHaus, "bad-host.invalid\n");
        assert!(!guard.has_path_indicators);
        assert!(matches!(
            guard.evaluate_url("https://bad-host.invalid/some/very/long/path"),
            ThreatVerdict::Malware { .. }
        ));

        guard.ingest_threat_feed(ThreatFeedKind::PhishTank, "shared.test/phish\n");
        assert!(guard.has_path_indicators);
        assert!(matches!(
            guard.evaluate_url("https://shared.test/phish"),
            ThreatVerdict::Phishing { .. }
        ));

        assert!(!guard.has_session_exception("bad-host.invalid"));
        guard.add_session_exception("bad-host.invalid");
        assert!(guard.has_session_exception("bad-host.invalid"));
        assert!(guard.has_session_exception("https://BAD-HOST.INVALID/login"));
        guard.clear_session_exceptions();
        assert!(!guard.has_session_exception("bad-host.invalid"));
    }
}
