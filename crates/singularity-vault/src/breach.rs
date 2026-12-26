//! Offline Zero-Knowledge k-Anonymity Bloom Filter, HIBP Range Response Parser,
//! Shannon Entropy & Weak Pattern Analyzer (AZERTY/QWERTY, Dates, Leetspeak),
//! Ephemeral-Key HMAC-SHA256 Reuse Detector, Embedded 2FA/Passkey Directory,
//! and Complete `VaultHealthReport`.

use crate::format::{VaultItem, VaultItemKind};
use crate::matcher::parse_uri_ref;
use crate::passkey::StoredPasskeyCredential;
use hmac::Mac;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

/// Threshold in seconds (180 days) after which a login password is flagged as stale/old.
pub const PASSWORD_MAX_AGE_SECONDS: u64 = 180 * 24 * 60 * 60;

/// Offline k-anonymity Bloom Filter storing breached password SHA-256 digests
/// so password audits never transmit a single byte over the network.
pub struct OfflineBreachBloomFilter {
    bits: Vec<u64>,
    bit_count: usize,
    k_hashes: u32,
}

const COMMON_BREACHED_PASSWORDS: &[&str] = &[
    "password", "password1", "password123", "password1234", "password!", "p@ssword", "p@ssw0rd",
    "passw0rd", "123456", "1234567", "12345678", "123456789", "1234567890", "12345", "1234",
    "123123", "111111", "000000", "654321", "987654321", "qwerty", "qwerty123", "qwertyuiop",
    "azerty", "azerty123", "azertyuiop", "zxcvbnm", "asdfghjkl", "1q2w3e4r", "1qaz2wsx",
    "qazwsx", "admin", "admin123", "administrator", "root", "toor", "letmein", "welcome",
    "welcome1", "welcome123", "iloveyou", "monkey", "dragon", "sunshine", "princess", "football",
    "charlie", "aa123456", "donald", "trustno1", "master", "shadow", "superman", "batman",
    "michael", "jennifer", "jessica", "ashley", "bailey", "baseball", "basketball", "soccer",
    "hockey", "freedom", "whatever", "mustang", "access", "secret", "pass", "test", "test123",
    "guest", "changeme", "default", "login", "starwars", "pokemon", "naruto", "matrix",
    "minecraft", "fortnite", "roblox", "discord", "google", "facebook", "instagram", "twitter",
    "apple", "microsoft", "windows", "ubuntu", "linux", "paris", "france", "marseille", "lyon",
    "bonjour", "bonjour123", "soleil", "amour", "chocolat", "motdepasse", "motdepasse123",
    "doudou", "loulou", "maison", "voiture", "famille", "papa", "maman", "toto", "tata",
    "azerty1", "abc123", "abcdef", "abcdefg", "abcd1234", "a1b2c3d4", "qwerty1", "00000000",
    "11111111", "22222222", "88888888", "99999999", "666666", "7777777", "121212", "131313",
    "2020", "2021", "2022", "2023", "2024", "2025", "2026", "summer", "winter", "spring",
    "autumn", "january", "december", "flower", "killer", "hacker", "lovely", "angel", "cookie",
    "coffee", "pepper", "ginger", "hunter", "ranger", "buster", "thomas", "robert", "daniel",
    "matthew", "andrew", "jordan", "george", "anthony", "nicole", "hannah", "amanda", "rachel",
    "taylor", "morgan", "alex", "alex123", "kevin", "david", "sarah", "laura", "sophie",
    "camille", "lucas", "thomas123", "nicolas", "julien", "antoine", "maxime", "claire",
    "marie", "paul", "pierre", "jean", "marc", "eric", "bruno", "laurent", "olivier",
    "singularity", "mullvad", "bitcoin", "crypto", "wallet", "qwerty12345", "123456789a",
    "password2024", "password2025", "password2026", "admin2024", "admin2025", "admin2026",
];

impl Default for OfflineBreachBloomFilter {
    fn default() -> Self {
        let mut filter = Self::new(131072, 5);
        for &common_breached in COMMON_BREACHED_PASSWORDS {
            filter.insert_breached_password(common_breached);
        }
        filter
    }
}

impl OfflineBreachBloomFilter {
    /// Returns a process-wide lazily initialized shared [`OfflineBreachBloomFilter`].
    pub fn shared() -> Arc<Self> {
        static SHARED: OnceLock<Arc<OfflineBreachBloomFilter>> = OnceLock::new();
        Arc::clone(SHARED.get_or_init(|| Arc::new(Self::default())))
    }

    pub fn new(bit_count: usize, k_hashes: u32) -> Self {
        let clamped_bits = bit_count.clamp(64, usize::MAX - 63);
        let words = clamped_bits.div_ceil(64);
        Self {
            bits: vec![0u64; words],
            bit_count: words * 64,
            k_hashes: k_hashes.max(1),
        }
    }

    pub fn insert_breached_password(&mut self, password: &str) {
        let trimmed = password.trim();
        let (h1, h2) = Self::compute_hash_pair(trimmed);
        for i in 0..self.k_hashes {
            let combined = h1.wrapping_add((i as u64).wrapping_mul(h2));
            let idx = (combined as usize) % self.bit_count;
            let word = idx / 64;
            let bit = idx % 64;
            self.bits[word] |= 1u64 << bit;
        }
    }

    /// Checks in O(k) time whether `password` (exact or case-normalized) appears in the
    /// offline breached bloom filter or matches trivial repeated/sequential patterns.
    pub fn is_likely_breached(&self, password: &str) -> bool {
        let trimmed = password.trim();
        if trimmed.is_empty() {
            return true;
        }
        // Trivial single-character repetition (e.g. "aaaaaaaa")
        let mut chars = trimmed.chars();
        if let Some(first) = chars.next() {
            if chars.all(|c| c == first) {
                return true;
            }
        }
        let (h1, h2) = Self::compute_hash_pair(trimmed);
        for i in 0..self.k_hashes {
            let combined = h1.wrapping_add((i as u64).wrapping_mul(h2));
            let idx = (combined as usize) % self.bit_count;
            let word = idx / 64;
            let bit = idx % 64;
            if (self.bits[word] & (1u64 << bit)) == 0 {
                return false;
            }
        }
        true
    }

    /// Computes the 5-character uppercase SHA-1 k-anonymity prefix for offline HIBP range matching.
    pub fn k_anonymity_sha1_prefix(password: &str) -> (String, String) {
        let mut digest = Sha1::digest(password.as_bytes());
        let full_hex = Zeroizing::new(hex::encode_upper(digest));
        digest.as_mut_slice().zeroize();
        (full_hex[0..5].to_string(), full_hex[5..].to_string())
    }

    /// Streams ASCII-lowercased bytes into SHA-256 using a zeroized stack buffer (0 heap allocs).
    fn compute_hash_pair(password_trimmed: &str) -> (u64, u64) {
        let mut hasher = Sha256::new();
        let mut buf = Zeroizing::new([0u8; 64]);
        for chunk in password_trimmed.as_bytes().chunks(64) {
            for (dst, &src) in buf.iter_mut().zip(chunk) {
                *dst = src.to_ascii_lowercase();
            }
            hasher.update(&buf[..chunk.len()]);
        }
        let digest: Zeroizing<[u8; 32]> = Zeroizing::new(hasher.finalize().into());
        let h1 = u64::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]);
        let h2 = u64::from_le_bytes([
            digest[8], digest[9], digest[10], digest[11], digest[12], digest[13], digest[14],
            digest[15],
        ])
        .max(1);
        (h1, h2)
    }
}

/// Parses an HIBP Pwned Passwords k-anonymity range response body (`SUFFIX:COUNT` lines)
/// against `full_sha1_hex` (40-char full SHA-1 hex or 35-char suffix) in constant time.
/// Returns the reported breach occurrence count (`0` if not found).
pub fn parse_hibp_range_response(full_sha1_hex: &str, range_body: &str) -> u64 {
    let trimmed_input = full_sha1_hex.trim();
    if !trimmed_input.bytes().all(|b| b.is_ascii_hexdigit()) {
        return 0;
    }
    let target_slice = if trimmed_input.len() == 40 {
        &trimmed_input.as_bytes()[5..]
    } else if trimmed_input.len() == 35 {
        trimmed_input.as_bytes()
    } else {
        return 0;
    };

    let mut target_upper = Zeroizing::new([0u8; 35]);
    for (dst, &src) in target_upper.iter_mut().zip(target_slice) {
        *dst = src.to_ascii_uppercase();
    }

    let mut cand_upper = Zeroizing::new([0u8; 35]);
    let mut found_count: u64 = 0;
    for line in range_body.lines() {
        let trimmed = line.trim();
        if let Some((suffix, count_str)) = trimmed.split_once(':') {
            let suffix_bytes = suffix.trim().as_bytes();
            if suffix_bytes.len() == 35 {
                for (dst, &src) in cand_upper.iter_mut().zip(suffix_bytes) {
                    *dst = src.to_ascii_uppercase();
                }
                let is_match = cand_upper.as_slice().ct_eq(target_upper.as_slice());
                if let Ok(c) = count_str.trim().parse::<u64>() {
                    found_count = u64::conditional_select(&found_count, &c, is_match);
                }
            }
        }
    }
    found_count
}

/// Estimates effective password entropy in bits using actual Shannon symbol distribution
/// combined with character pool cardinality and penalties for adjacent repetitions/sequences.
pub fn estimate_password_entropy_bits(password: &str) -> f64 {
    if password.is_empty() {
        return 0.0;
    }

    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    let mut sequential_or_repeat = 0usize;
    let n: usize;
    

    let shannon_per_char: f64 = if password.is_ascii() {
        let bytes = password.as_bytes();
        n = bytes.len();
        let mut freq = Zeroizing::new([0u32; 128]);
        let mut prev_byte: Option<u8> = None;
        for &b in bytes {
            freq[b as usize] = freq[b as usize].saturating_add(1);
            if b.is_ascii_lowercase() {
                has_lower = true;
            } else if b.is_ascii_uppercase() {
                has_upper = true;
            } else if b.is_ascii_digit() {
                has_digit = true;
            } else {
                has_symbol = true;
            }
            if let Some(prev) = prev_byte {
                if prev == b || prev.abs_diff(b) == 1 {
                    sequential_or_repeat += 1;
                }
            }
            prev_byte = Some(b);
        }
        let nf = n as f64;
        let mut h = 0.0_f64;
        for &count in freq.iter() {
            if count > 0 {
                let p = (count as f64) / nf;
                h -= p * p.log2();
            }
        }
        h
    } else {
        let mut scalars = Zeroizing::new(Vec::with_capacity(password.len()));
        let mut prev_code: Option<u32> = None;
        for ch in password.chars() {
            let code = ch as u32;
            scalars.push(code);
            if ch.is_ascii_lowercase() {
                has_lower = true;
            } else if ch.is_ascii_uppercase() {
                has_upper = true;
            } else if ch.is_ascii_digit() {
                has_digit = true;
            } else {
                has_symbol = true;
            }
            if let Some(prev) = prev_code {
                if prev == code || prev.abs_diff(code) == 1 {
                    sequential_or_repeat += 1;
                }
            }
            prev_code = Some(code);
        }
        n = scalars.len();
        scalars.sort_unstable();
        let nf = n as f64;
        let mut h = 0.0_f64;
        let mut idx = 0usize;
        while idx < scalars.len() {
            let cur = scalars[idx];
            let start = idx;
            while idx < scalars.len() && scalars[idx] == cur {
                idx += 1;
            }
            let count = idx - start;
            let p = (count as f64) / nf;
            h -= p * p.log2();
        }
        h
    };

    let nf = n as f64;
    if shannon_per_char <= 0.0 {
        // All characters identical (e.g. "aaaaaaaaaaaa")
        return (nf.log2()).min(4.0);
    }

    let mut pool_size: f64 = 0.0;
    if has_lower {
        pool_size += 26.0;
    }
    if has_upper {
        pool_size += 26.0;
    }
    if has_digit {
        pool_size += 10.0;
    }
    if has_symbol {
        pool_size += 32.0;
    }

    let effective_len = (n.saturating_sub(sequential_or_repeat / 2)).max(1) as f64;
    let diversity_ratio = (shannon_per_char / nf.log2().max(1.0)).clamp(0.0, 1.0);
    let pool_bits = effective_len * pool_size.max(2.0).log2() * diversity_ratio;
    let shannon_bits = effective_len * shannon_per_char;

    // Conservative estimate bounded by pool cardinality scaled by Shannon diversity
    pool_bits.max(shannon_bits)
}

// ============================================================================
// EMBEDDED OFFLINE 2FA.DIRECTORY & PASSKEYS.DIRECTORY TABLE
// ============================================================================

/// Offline site authentication capability entry (sourced from 2fa.directory / passkeys.directory).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteSecuritySupport {
    pub domain: &'static str,
    pub supports_totp: bool,
    pub supports_passkey: bool,
    pub supports_hardware_key: bool,
    pub documentation_url: &'static str,
}

/// Strictly sorted by `domain` for O(log N) binary search.
const OFFLINE_SITE_SECURITY_DIRECTORY: &[SiteSecuritySupport] = &[
    SiteSecuritySupport { domain: "1password.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://support.1password.com/two-factor-authentication/" },
    SiteSecuritySupport { domain: "adobe.com", supports_totp: true, supports_passkey: true, supports_hardware_key: false, documentation_url: "https://helpx.adobe.com/manage-account/using/two-step-verification.html" },
    SiteSecuritySupport { domain: "amazon.com", supports_totp: true, supports_passkey: true, supports_hardware_key: false, documentation_url: "https://www.amazon.com/a/settings/approval" },
    SiteSecuritySupport { domain: "amazon.fr", supports_totp: true, supports_passkey: true, supports_hardware_key: false, documentation_url: "https://www.amazon.fr/a/settings/approval" },
    SiteSecuritySupport { domain: "anthropic.com", supports_totp: true, supports_passkey: false, supports_hardware_key: false, documentation_url: "https://support.anthropic.com/" },
    SiteSecuritySupport { domain: "apple.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://support.apple.com/en-us/102660" },
    SiteSecuritySupport { domain: "binance.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://www.binance.com/en/support/faq/two-factor-authentication" },
    SiteSecuritySupport { domain: "bitbucket.org", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://support.atlassian.com/bitbucket-cloud/docs/enable-two-step-verification/" },
    SiteSecuritySupport { domain: "bitwarden.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://bitwarden.com/help/setup-two-step-login/" },
    SiteSecuritySupport { domain: "booking.com", supports_totp: false, supports_passkey: true, supports_hardware_key: false, documentation_url: "https://www.booking.com/security" },
    SiteSecuritySupport { domain: "cloudflare.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://developers.cloudflare.com/fundamentals/setup/account/account-security/2fa/" },
    SiteSecuritySupport { domain: "coinbase.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://help.coinbase.com/en/coinbase/getting-started/getting-started-with-coinbase/2-step-verification" },
    SiteSecuritySupport { domain: "digitalocean.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://docs.digitalocean.com/products/accounts/security/2fa/" },
    SiteSecuritySupport { domain: "discord.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://support.discord.com/hc/en-us/articles/219576828" },
    SiteSecuritySupport { domain: "docker.com", supports_totp: true, supports_passkey: false, supports_hardware_key: false, documentation_url: "https://docs.docker.com/security/for-admins/2fa/" },
    SiteSecuritySupport { domain: "dropbox.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://help.dropbox.com/account-access/enable-two-step-verification" },
    SiteSecuritySupport { domain: "ebay.com", supports_totp: true, supports_passkey: true, supports_hardware_key: false, documentation_url: "https://www.ebay.com/help/account/protecting-account/2-step-verification" },
    SiteSecuritySupport { domain: "epicgames.com", supports_totp: true, supports_passkey: false, supports_hardware_key: false, documentation_url: "https://www.epicgames.com/help/en-US/c-Category_EpicAccount/c-AccountSecurity/two-factor-authentication-2fa" },
    SiteSecuritySupport { domain: "facebook.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://www.facebook.com/help/148233965247823" },
    SiteSecuritySupport { domain: "fastmail.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://www.fastmail.help/hc/en-us/articles/360060591073" },
    SiteSecuritySupport { domain: "figma.com", supports_totp: true, supports_passkey: false, supports_hardware_key: false, documentation_url: "https://help.figma.com/hc/en-us/articles/360039822974" },
    SiteSecuritySupport { domain: "github.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://docs.github.com/en/authentication" },
    SiteSecuritySupport { domain: "gitlab.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://docs.gitlab.com/ee/user/profile/account/two_factor_authentication.html" },
    SiteSecuritySupport { domain: "google.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://myaccount.google.com/security" },
    SiteSecuritySupport { domain: "hetzner.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://docs.hetzner.com/accounts/accounts/two-factor-authentication/" },
    SiteSecuritySupport { domain: "huggingface.co", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://huggingface.co/docs/hub/security-mfa" },
    SiteSecuritySupport { domain: "impots.gouv.fr", supports_totp: false, supports_passkey: false, supports_hardware_key: false, documentation_url: "https://www.impots.gouv.fr/" },
    SiteSecuritySupport { domain: "instagram.com", supports_totp: true, supports_passkey: false, supports_hardware_key: false, documentation_url: "https://help.instagram.com/566810106808145" },
    SiteSecuritySupport { domain: "kraken.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://support.kraken.com/hc/en-us/articles/360000426923" },
    SiteSecuritySupport { domain: "linear.app", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://linear.app/docs" },
    SiteSecuritySupport { domain: "linkedin.com", supports_totp: true, supports_passkey: true, supports_hardware_key: false, documentation_url: "https://www.linkedin.com/help/linkedin/answer/a1381088" },
    SiteSecuritySupport { domain: "microsoft.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://account.microsoft.com/security" },
    SiteSecuritySupport { domain: "mullvad.net", supports_totp: false, supports_passkey: false, supports_hardware_key: false, documentation_url: "https://mullvad.net/en/help" },
    SiteSecuritySupport { domain: "nintendo.com", supports_totp: true, supports_passkey: true, supports_hardware_key: false, documentation_url: "https://en-americas-support.nintendo.com/app/answers/detail/a_id/27496" },
    SiteSecuritySupport { domain: "notion.so", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://www.notion.so/help/two-step-verification" },
    SiteSecuritySupport { domain: "npmjs.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://docs.npmjs.com/configuring-two-factor-authentication" },
    SiteSecuritySupport { domain: "openai.com", supports_totp: true, supports_passkey: true, supports_hardware_key: false, documentation_url: "https://help.openai.com/" },
    SiteSecuritySupport { domain: "ovhcloud.com", supports_totp: true, supports_passkey: false, supports_hardware_key: true, documentation_url: "https://help.ovhcloud.com/csm/en-account-secure-account-2fa" },
    SiteSecuritySupport { domain: "paypal.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://www.paypal.com/myaccount/security/" },
    SiteSecuritySupport { domain: "playstation.com", supports_totp: true, supports_passkey: true, supports_hardware_key: false, documentation_url: "https://www.playstation.com/en-us/passkey/" },
    SiteSecuritySupport { domain: "proton.me", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://proton.me/support/two-factor-authentication-2fa" },
    SiteSecuritySupport { domain: "protonmail.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://proton.me/support/two-factor-authentication-2fa" },
    SiteSecuritySupport { domain: "pypi.org", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://pypi.org/help/#twofa" },
    SiteSecuritySupport { domain: "reddit.com", supports_totp: true, supports_passkey: false, supports_hardware_key: false, documentation_url: "https://support.reddithelp.com/hc/en-us/articles/360043470031" },
    SiteSecuritySupport { domain: "revolut.com", supports_totp: false, supports_passkey: true, supports_hardware_key: false, documentation_url: "https://help.revolut.com/" },
    SiteSecuritySupport { domain: "shopify.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://help.shopify.com/en/manual/your-account/logging-in/two-step-authentication" },
    SiteSecuritySupport { domain: "slack.com", supports_totp: true, supports_passkey: false, supports_hardware_key: false, documentation_url: "https://slack.com/help/articles/204509068" },
    SiteSecuritySupport { domain: "sncf-connect.com", supports_totp: false, supports_passkey: true, supports_hardware_key: false, documentation_url: "https://www.sncf-connect.com/" },
    SiteSecuritySupport { domain: "steampowered.com", supports_totp: true, supports_passkey: false, supports_hardware_key: false, documentation_url: "https://help.steampowered.com/en/faqs/view/7EFD-3CAE-64D3-1C31" },
    SiteSecuritySupport { domain: "stripe.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://stripe.com/docs/dashboard/two-step-authentication" },
    SiteSecuritySupport { domain: "supabase.com", supports_totp: true, supports_passkey: false, supports_hardware_key: false, documentation_url: "https://supabase.com/docs/guides/auth/auth-mfa" },
    SiteSecuritySupport { domain: "tailscale.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://tailscale.com/kb/1013/sso-providers" },
    SiteSecuritySupport { domain: "tiktok.com", supports_totp: true, supports_passkey: true, supports_hardware_key: false, documentation_url: "https://support.tiktok.com/" },
    SiteSecuritySupport { domain: "twitch.tv", supports_totp: true, supports_passkey: false, supports_hardware_key: false, documentation_url: "https://help.twitch.tv/s/article/two-factor-authentication" },
    SiteSecuritySupport { domain: "twitter.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://help.x.com/en/managing-your-account/two-factor-authentication" },
    SiteSecuritySupport { domain: "uber.com", supports_totp: true, supports_passkey: true, supports_hardware_key: false, documentation_url: "https://help.uber.com/" },
    SiteSecuritySupport { domain: "vercel.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://vercel.com/docs/accounts/account-security" },
    SiteSecuritySupport { domain: "whatsapp.com", supports_totp: false, supports_passkey: true, supports_hardware_key: false, documentation_url: "https://faq.whatsapp.com/" },
    SiteSecuritySupport { domain: "wise.com", supports_totp: true, supports_passkey: true, supports_hardware_key: false, documentation_url: "https://wise.com/help/articles/2977959" },
    SiteSecuritySupport { domain: "x.com", supports_totp: true, supports_passkey: true, supports_hardware_key: true, documentation_url: "https://help.x.com/en/managing-your-account/two-factor-authentication" },
];

#[inline]
fn lookup_site_security_support_normalized(domain: &str) -> Option<SiteSecuritySupport> {
    OFFLINE_SITE_SECURITY_DIRECTORY
        .binary_search_by_key(&domain, |entry| entry.domain)
        .ok()
        .map(|idx| OFFLINE_SITE_SECURITY_DIRECTORY[idx])
}

/// Looks up offline 2FA / Passkey support for a domain (accepts `eTLD+1`, subdomain, or full URL).
pub fn lookup_site_security_support(etld_plus_1_or_uri: &str) -> Option<SiteSecuritySupport> {
    if let Some(parsed) = parse_uri_ref(etld_plus_1_or_uri) {
        let normalized = parsed.etld_plus_one();
        return lookup_site_security_support_normalized(normalized.as_ref());
    }
    let normalized = etld_plus_1_or_uri.trim().to_ascii_lowercase();
    lookup_site_security_support_normalized(&normalized)
}

// ============================================================================
// WEAK PASSWORD PATTERN ANALYZER (AZERTY/QWERTY, DATES, LEETSPEAK, DICTIONARY)
// ============================================================================

/// Specific structural weakness detected in a password (never stores raw password substrings).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum WeakPasswordReason {
    TooShort { length: usize },
    LowEntropy { entropy_bits: u32 },
    CommonBreached,
    KeyboardPattern,
    DatePattern,
    LeetspeakDictionaryWord,
    RepeatedPattern,
}

impl WeakPasswordReason {
    /// Returns a generic human-readable category label without exposing any password substring.
    pub fn category_label(&self) -> String {
        match self {
            Self::TooShort { length } => format!("too short ({} chars)", length),
            Self::LowEntropy { entropy_bits } => format!("low entropy ({} bits)", entropy_bits),
            Self::CommonBreached => "common breached password".to_string(),
            Self::KeyboardPattern => "keyboard pattern".to_string(),
            Self::DatePattern => "date pattern".to_string(),
            Self::LeetspeakDictionaryWord => "dictionary word".to_string(),
            Self::RepeatedPattern => "repeated pattern".to_string(),
        }
    }
}

const KEYBOARD_SEQUENCES: &[&str] = &[
    // AZERTY rows & diagonals
    "azertyuiop",
    "qsdfghjklm",
    "wxcvbn",
    "1a2z3e4r5t6y",
    "a1z2e3r4",
    // QWERTY rows & diagonals
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1qaz2wsx3edc4rfv",
    "qazwsxedcrfvtgb",
    "1q2w3e4r5t6y",
    // Sequential digits and alphabet
    "01234567890",
    "abcdefghijklmnopqrstuvwxyz",
];

fn keyboard_4grams() -> &'static [u32] {
    static KEYBOARD_4GRAMS: OnceLock<Vec<u32>> = OnceLock::new();
    KEYBOARD_4GRAMS.get_or_init(|| {
        let mut grams = Vec::new();
        for &seq in KEYBOARD_SEQUENCES {
            for w in seq.as_bytes().windows(4) {
                let b0 = w[0].to_ascii_lowercase();
                let b1 = w[1].to_ascii_lowercase();
                let b2 = w[2].to_ascii_lowercase();
                let b3 = w[3].to_ascii_lowercase();
                grams.push(u32::from_ne_bytes([b0, b1, b2, b3]));
                grams.push(u32::from_ne_bytes([b3, b2, b1, b0]));
            }
        }
        grams.sort_unstable();
        grams.dedup();
        grams
    })
}

fn detect_keyboard_pattern(password: &str) -> bool {
    let bytes = password.as_bytes();
    if bytes.len() < 4 {
        return false;
    }
    let grams = keyboard_4grams();
    let mut fwd = Zeroizing::new([0u8; 4]);
    for w in bytes.windows(4) {
        if ((w[0] | w[1] | w[2] | w[3]) & 0x80) != 0 {
            continue;
        }
        fwd[0] = w[0].to_ascii_lowercase();
        fwd[1] = w[1].to_ascii_lowercase();
        fwd[2] = w[2].to_ascii_lowercase();
        fwd[3] = w[3].to_ascii_lowercase();
        let key = u32::from_ne_bytes(*fwd);
        if grams.binary_search(&key).is_ok() {
            return true;
        }
    }
    false
}

#[inline]
fn parse_ascii_2_digits(b0: u8, b1: u8) -> u32 {
    u32::from(b0 - b'0') * 10 + u32::from(b1 - b'0')
}

#[inline]
fn parse_ascii_4_digits(b: &[u8]) -> u32 {
    parse_ascii_2_digits(b[0], b[1]) * 100 + parse_ascii_2_digits(b[2], b[3])
}

fn detect_date_pattern(password: &str) -> bool {
    // Check explicit separators like YYYY-MM-DD or DD/MM/YYYY
    let bytes = password.as_bytes();
    for i in 0..bytes.len() {
        // 4-digit year in 1900..=2099
        if i + 4 <= bytes.len() && bytes[i..i + 4].iter().all(|b| b.is_ascii_digit()) {
            let year = parse_ascii_4_digits(&bytes[i..i + 4]);
            if (1900..=2099).contains(&year) {
                // Check if preceded/followed by separators or part of YYYYMMDD / DDMMYYYY
                let before_is_digit = i > 0 && bytes[i - 1].is_ascii_digit();
                let after_is_digit = i + 4 < bytes.len() && bytes[i + 4].is_ascii_digit();
                if !before_is_digit && !after_is_digit {
                    return true;
                }
                // YYYYMMDD (8 digits)
                if !before_is_digit
                    && i + 8 <= bytes.len()
                    && bytes[i + 4..i + 8].iter().all(|b| b.is_ascii_digit())
                {
                    let mm = parse_ascii_2_digits(bytes[i + 4], bytes[i + 5]);
                    let dd = parse_ascii_2_digits(bytes[i + 6], bytes[i + 7]);
                    if (1..=12).contains(&mm) && (1..=31).contains(&dd) {
                        return true;
                    }
                }
                // DDMMYYYY (8 digits ending at i+4)
                if !after_is_digit
                    && i >= 4
                    && bytes[i - 4..i].iter().all(|b| b.is_ascii_digit())
                {
                    let dd = parse_ascii_2_digits(bytes[i - 4], bytes[i - 3]);
                    let mm = parse_ascii_2_digits(bytes[i - 2], bytes[i - 1]);
                    if (1..=31).contains(&dd) && (1..=12).contains(&mm) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn decode_leetspeak(input: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(input.len()));
    for c in input.chars() {
        let mapped = match c.to_ascii_lowercase() {
            '@' | '4' => 'a',
            '8' => 'b',
            '3' => 'e',
            '1' | '!' | '|' => 'i',
            '0' => 'o',
            '5' | '$' => 's',
            '7' => 't',
            '2' => 'z',
            '9' => 'g',
            other => other,
        };
        out.push(mapped);
    }
    out
}

struct LeetDictIndex {
    prefix_bitset: [u64; 16],
    by_prefix: HashMap<[u8; 5], Vec<&'static str>>,
}

#[inline]
fn leet_prefix_bit(prefix: [u8; 5]) -> usize {
    let mut h: u32 = 2_166_136_261;
    for b in prefix {
        h ^= u32::from(b);
        h = h.wrapping_mul(16_777_619);
    }
    ((h ^ (h >> 16)) as usize) & 1023
}

fn leet_dict_index() -> &'static LeetDictIndex {
    static LEET_DICT_INDEX: OnceLock<LeetDictIndex> = OnceLock::new();
    LEET_DICT_INDEX.get_or_init(|| {
        let mut prefix_bitset = [0u64; 16];
        let mut by_prefix: HashMap<[u8; 5], Vec<&'static str>> = HashMap::new();
        for &word in COMMON_BREACHED_PASSWORDS {
            if word.len() >= 5 && word.bytes().all(|b| b.is_ascii_alphabetic()) {
                let wb = word.as_bytes();
                let prefix = [wb[0], wb[1], wb[2], wb[3], wb[4]];
                let bit = leet_prefix_bit(prefix);
                prefix_bitset[bit >> 6] |= 1u64 << (bit & 63);
                by_prefix.entry(prefix).or_default().push(word);
            }
        }
        LeetDictIndex {
            prefix_bitset,
            by_prefix,
        }
    })
}

fn detect_leetspeak_dictionary_word(password: &str) -> bool {
    let deleeted = decode_leetspeak(password);
    let index = leet_dict_index();
    // Extract contiguous alphabetic tokens (len >= 5) from de-leeted string
    for token in deleeted.split(|c: char| !c.is_ascii_alphabetic()) {
        let tb = token.as_bytes();
        if tb.len() < 5 {
            continue;
        }
        for (offset, w) in tb.windows(5).enumerate() {
            let prefix = [w[0], w[1], w[2], w[3], w[4]];
            let bit = leet_prefix_bit(prefix);
            if (index.prefix_bitset[bit >> 6] & (1u64 << (bit & 63))) == 0 {
                continue;
            }
            if let Some(candidates) = index.by_prefix.get(&prefix) {
                let tail = &tb[offset..];
                if candidates.iter().any(|&word| tail.starts_with(word.as_bytes())) {
                    return true;
                }
            }
        }
    }
    false
}

fn detect_repeated_pattern(password: &str) -> bool {
    let mut prev: Option<char> = None;
    let mut run = 0usize;
    let mut char_count = 0usize;
    for ch in password.chars() {
        char_count += 1;
        if prev == Some(ch) {
            run += 1;
            if run >= 4 {
                return true;
            }
        } else {
            prev = Some(ch);
            run = 1;
        }
    }
    // Exact half repetition (e.g. "abc123abc123")
    if char_count >= 6 && char_count.is_multiple_of(2) && password.len().is_multiple_of(2) {
        let half_bytes = password.len() / 2;
        if password.is_char_boundary(half_bytes)
            && password[..half_bytes] == password[half_bytes..]
        {
            return true;
        }
    }
    false
}

/// Analyzes `password` for structural weaknesses: short length, low entropy, Bloom breach hits,
/// AZERTY/QWERTY keyboard walks, date patterns, leetspeak dictionary words, and repeats.
pub fn analyze_password_weaknesses(
    password: &str,
    bloom: &OfflineBreachBloomFilter,
) -> Vec<WeakPasswordReason> {
    let mut reasons = Vec::new();
    let len = password.chars().count();
    if len < 12 {
        reasons.push(WeakPasswordReason::TooShort { length: len });
    }
    let entropy = estimate_password_entropy_bits(password);
    if entropy < 50.0 {
        reasons.push(WeakPasswordReason::LowEntropy {
            entropy_bits: entropy.max(0.0).round() as u32,
        });
    }
    if bloom.is_likely_breached(password) {
        reasons.push(WeakPasswordReason::CommonBreached);
    }
    if detect_keyboard_pattern(password) {
        reasons.push(WeakPasswordReason::KeyboardPattern);
    }
    if detect_date_pattern(password) {
        reasons.push(WeakPasswordReason::DatePattern);
    }
    if detect_leetspeak_dictionary_word(password) {
        reasons.push(WeakPasswordReason::LeetspeakDictionaryWord);
    }
    if detect_repeated_pattern(password) {
        reasons.push(WeakPasswordReason::RepeatedPattern);
    }
    reasons
}

// ============================================================================
// FULL VAULT HEALTH REPORT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthSeverity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthIssueCategory {
    Breached,
    WeakPassword,
    ReusedPassword,
    OldPassword,
    InsecureHttp,
    Missing2fa,
    MissingPasskey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHealthIssue {
    pub item_id: String,
    pub item_name: String,
    pub severity: HealthSeverity,
    pub category: HealthIssueCategory,
    pub detail: String,
}

/// Complete offline vault security health audit report with 0-100 global score.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultHealthReport {
    pub global_score: u8,
    pub total_logins_audited: usize,
    pub breached_count: usize,
    pub weak_count: usize,
    pub reused_groups: Vec<Vec<String>>,
    pub old_password_count: usize,
    pub insecure_http_count: usize,
    pub missing_2fa_count: usize,
    pub missing_passkey_count: usize,
    pub issues: Vec<VaultHealthIssue>,
}

/// Runs a comprehensive offline zero-knowledge security health audit over unlocked vault items
/// and passkeys using an ephemeral per-audit HMAC-SHA256 key for password reuse detection.
pub fn generate_vault_health_report(
    items: &[VaultItem],
    passkeys: &[StoredPasskeyCredential],
    bloom: &OfflineBreachBloomFilter,
    now_unix: u64,
) -> VaultHealthReport {
    let mut ephemeral_hmac_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(ephemeral_hmac_key.as_mut());
    let base_mac = crate::util::hmac_sha256_infallible(ephemeral_hmac_key.as_ref());
    drop(ephemeral_hmac_key);

    let mut total_logins = 0usize;
    let mut breached_count = 0usize;
    let mut weak_count = 0usize;
    let mut old_password_count = 0usize;
    let mut insecure_http_count = 0usize;
    let mut missing_2fa_count = 0usize;
    let mut missing_passkey_count = 0usize;
    let mut issues: Vec<VaultHealthIssue> = Vec::new();

    // Map ephemeral HMAC-SHA256(password) -> Vec<(item_id, item_name)>
    let mut reuse_buckets: HashMap<[u8; 32], Vec<(&str, &str)>> = HashMap::new();

    // Pre-index active passkey RP IDs keyed by eTLD+1 (never inserting bare public suffixes or parent domains)
    let mut active_passkey_rps_by_etld: HashMap<String, Vec<String>> = HashMap::new();
    let mut active_passkey_ids: HashSet<String> = HashSet::new();
    for pk in passkeys {
        if pk.is_trashed() {
            continue;
        }
        active_passkey_ids.insert(pk.credential_id_hex.to_ascii_lowercase());
        let rp_lower = pk.rp_id.trim().to_ascii_lowercase();
        if rp_lower.is_empty() || crate::matcher::is_public_suffix(&rp_lower) {
            continue;
        }
        if let Some(etld) = crate::matcher::extract_etld_plus_one(&rp_lower) {
            if !crate::matcher::is_public_suffix(&etld) {
                active_passkey_rps_by_etld
                    .entry(etld)
                    .or_default()
                    .push(rp_lower);
            }
        }
    }

    for item in items {
        if item.is_trashed() {
            continue;
        }
        let VaultItemKind::Login(ref login) = item.kind else {
            continue;
        };
        total_logins += 1;

        // 1. Breach + weak password pattern analysis
        let weaknesses = analyze_password_weaknesses(&login.password, bloom);
        let is_breached = weaknesses
            .iter()
            .any(|w| matches!(w, WeakPasswordReason::CommonBreached));
        if is_breached {
            breached_count += 1;
            issues.push(VaultHealthIssue {
                item_id: item.id.clone(),
                item_name: item.name.clone(),
                severity: HealthSeverity::Critical,
                category: HealthIssueCategory::Breached,
                detail: "Password matches offline breached credential database".into(),
            });
        }
        let non_breach_labels: Vec<String> = weaknesses
            .iter()
            .filter(|w| !matches!(w, WeakPasswordReason::CommonBreached))
            .map(WeakPasswordReason::category_label)
            .collect();
        if !non_breach_labels.is_empty() {
            weak_count += 1;
            issues.push(VaultHealthIssue {
                item_id: item.id.clone(),
                item_name: item.name.clone(),
                severity: HealthSeverity::High,
                category: HealthIssueCategory::WeakPassword,
                detail: format!("Weak password indicators: {}", non_breach_labels.join(", ")),
            });
        }

        // 2. Ephemeral HMAC-SHA256 reuse fingerprinting (never stores raw password as key)
        if !login.password.is_empty() {
            let mut mac = base_mac.clone();
            mac.update(login.password.as_bytes());
            let mut tag = [0u8; 32];
            tag.copy_from_slice(&mac.finalize().into_bytes());
            reuse_buckets
                .entry(tag)
                .or_default()
                .push((item.id.as_str(), item.name.as_str()));
        }

        // 3. Old password (> 180 days)
        let pwd_ts = item.password_updated_at_unix.unwrap_or(item.updated_at_unix);
        if now_unix > 0
            && pwd_ts > 0
            && now_unix.saturating_sub(pwd_ts) > PASSWORD_MAX_AGE_SECONDS
        {
            old_password_count += 1;
            let days = now_unix.saturating_sub(pwd_ts) / 86_400;
            issues.push(VaultHealthIssue {
                item_id: item.id.clone(),
                item_name: item.name.clone(),
                severity: HealthSeverity::Low,
                category: HealthIssueCategory::OldPassword,
                detail: format!("Password has not been rotated for {} days (>180d)", days),
            });
        }

        // 4. Insecure HTTP URLs + capture first parseable URI (0 alloc on normalized ASCII URLs)
        let mut has_insecure_http = false;
        let mut primary_parsed = None;
        for u in &login.uris {
            if primary_parsed.is_some() && has_insecure_http {
                break;
            }
            if let Some(p) = parse_uri_ref(&u.uri) {
                if p.scheme.as_deref() == Some("http") && !p.is_secure {
                    has_insecure_http = true;
                }
                if primary_parsed.is_none() {
                    primary_parsed = Some(p);
                }
            }
        }
        if has_insecure_http {
            insecure_http_count += 1;
            issues.push(VaultHealthIssue {
                item_id: item.id.clone(),
                item_name: item.name.clone(),
                severity: HealthSeverity::Medium,
                category: HealthIssueCategory::InsecureHttp,
                detail: "Login URI uses unencrypted http:// transport".into(),
            });
        }

        // 5. Offline 2fa.directory & passkeys.directory checks (reusing parsed primary URI)
        if let Some(ref parsed_primary) = primary_parsed {
            let domain = parsed_primary.etld_plus_one();
            let domain_str = domain.as_ref();
            if let Some(support) = lookup_site_security_support_normalized(domain_str) {
                let has_totp = login
                    .totp_secret_base32
                    .as_deref()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                if support.supports_totp && !has_totp {
                    missing_2fa_count += 1;
                    issues.push(VaultHealthIssue {
                        item_id: item.id.clone(),
                        item_name: item.name.clone(),
                        severity: HealthSeverity::Medium,
                        category: HealthIssueCategory::Missing2fa,
                        detail: format!(
                            "{} supports TOTP 2FA (docs: {})",
                            support.domain, support.documentation_url
                        ),
                    });
                }

                let has_passkey = login
                    .passkey_ids
                    .iter()
                    .any(|id| active_passkey_ids.contains(&id.to_ascii_lowercase()))
                    || active_passkey_rps_by_etld
                        .get(domain_str)
                        .is_some_and(|rps| {
                            rps.iter().any(|rp| {
                                crate::util::host_is_or_subdomain_lower(
                                    parsed_primary.host.as_ref(),
                                    rp,
                                )
                            })
                        });
                if support.supports_passkey && !has_passkey {
                    missing_passkey_count += 1;
                    issues.push(VaultHealthIssue {
                        item_id: item.id.clone(),
                        item_name: item.name.clone(),
                        severity: HealthSeverity::Low,
                        category: HealthIssueCategory::MissingPasskey,
                        detail: format!(
                            "{} supports Passkeys (WebAuthn FIDO2)",
                            support.domain
                        ),
                    });
                }
            }
        }
    }

    // Collect reused password groups
    let mut reused_groups: Vec<Vec<String>> = Vec::new();
    let mut reused_item_count = 0usize;
    for group in reuse_buckets.values() {
        if group.len() > 1 {
            reused_item_count += group.len();
            let ids: Vec<String> = group.iter().map(|&(id, _)| id.to_string()).collect();
            for &(id, name) in group {
                issues.push(VaultHealthIssue {
                    item_id: id.to_string(),
                    item_name: name.to_string(),
                    severity: HealthSeverity::High,
                    category: HealthIssueCategory::ReusedPassword,
                    detail: format!(
                        "Password is reused across {} accounts in the vault",
                        group.len()
                    ),
                });
            }
            reused_groups.push(ids);
        }
    }
    reused_groups.sort();

    // Compute normalized 0..=100 health score
    let global_score: u8 = if total_logins == 0 {
        100
    } else {
        let denom = total_logins as f64;
        let penalty = (breached_count as f64 / denom) * 45.0
            + (weak_count as f64 / denom) * 25.0
            + (reused_item_count as f64 / denom) * 25.0
            + (insecure_http_count as f64 / denom) * 10.0
            + (old_password_count as f64 / denom) * 8.0
            + (missing_2fa_count as f64 / denom) * 10.0
            + (missing_passkey_count as f64 / denom) * 4.0;
        (100.0 - penalty).clamp(0.0, 100.0).round() as u8
    };

    VaultHealthReport {
        global_score,
        total_logins_audited: total_logins,
        breached_count,
        weak_count,
        reused_groups,
        old_password_count,
        insecure_http_count,
        missing_2fa_count,
        missing_passkey_count,
        issues,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::LoginPayload;
    use crate::matcher::VaultUriEntry;

    #[test]
    fn test_hibp_range_response_parser() {
        let (prefix, suffix) = OfflineBreachBloomFilter::k_anonymity_sha1_prefix("password123");
        let full_sha1 = format!("{}{}", prefix, suffix);
        let mock_body = format!(
            "00000000000000000000000000000000001:4\r\n{}:123456\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:1\r\n",
            suffix
        );
        assert_eq!(parse_hibp_range_response(&full_sha1, &mock_body), 123_456);
        assert_eq!(parse_hibp_range_response(&suffix, &mock_body), 123_456);
        assert_eq!(
            parse_hibp_range_response("00000AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", &mock_body),
            0
        );
        // 40-byte multi-byte UTF-8 input (20 x 'é') MUST NOT panic on byte index 5
        let utf8_40_bytes = "é".repeat(20);
        assert_eq!(utf8_40_bytes.len(), 40);
        assert_eq!(parse_hibp_range_response(&utf8_40_bytes, &mock_body), 0);
    }

    #[test]
    fn test_weak_password_patterns_azerty_qwerty_dates_leetspeak() {
        let bloom = OfflineBreachBloomFilter::default();

        let r_azerty = analyze_password_weaknesses("MyAzerty!#99", &bloom);
        assert!(r_azerty
            .iter()
            .any(|r| matches!(r, WeakPasswordReason::KeyboardPattern)));

        let r_qwerty = analyze_password_weaknesses("XxQwerty!99Zz", &bloom);
        assert!(r_qwerty
            .iter()
            .any(|r| matches!(r, WeakPasswordReason::KeyboardPattern)));

        let r_date = analyze_password_weaknesses("VeloParis1998!#", &bloom);
        assert!(r_date
            .iter()
            .any(|r| matches!(r, WeakPasswordReason::DatePattern)));

        let r_leet = analyze_password_weaknesses("M3g@P@ssw0rd!#", &bloom);
        assert!(r_leet
            .iter()
            .any(|r| matches!(r, WeakPasswordReason::LeetspeakDictionaryWord)));

        let r_strong = analyze_password_weaknesses("k9#Vx!mP4$qL8&nR2*wZ7^cB", &bloom);
        assert!(r_strong.is_empty(), "Strong random password should have no weaknesses: {:?}", r_strong);
    }

    #[test]
    fn test_vault_health_report_and_offline_directory() {
        let bloom = OfflineBreachBloomFilter::default();
        let gh_support = lookup_site_security_support("https://gist.github.com/alice").unwrap();
        assert!(gh_support.supports_totp);
        assert!(gh_support.supports_passkey);

        let now = 2_000_000_000u64;
        let old_ts = now - (200 * 86_400);

        let mut l1 = LoginPayload::default();
        l1.username = "alice".into();
        l1.password = "SharedStrong#Password!X9".into();
        l1.uris = vec![VaultUriEntry::base_domain("https://github.com")];
        let item1 = VaultItem::new("id-1", "GitHub", VaultItemKind::Login(l1), old_ts);

        let mut l2 = LoginPayload::default();
        l2.username = "alice".into();
        l2.password = "SharedStrong#Password!X9".into(); // reused!
        l2.uris = vec![VaultUriEntry::base_domain("http://legacy.corp.example")];
        let item2 = VaultItem::new("id-2", "Insecure Corp", VaultItemKind::Login(l2), now);

        let mut l3 = LoginPayload::default();
        l3.username = "alice".into();
        l3.password = "password123".into(); // breached + weak!
        l3.uris = vec![VaultUriEntry::base_domain("https://example.org")];
        let item3 = VaultItem::new("id-3", "Breached Site", VaultItemKind::Login(l3), now);

        let mut l4 = LoginPayload::default();
        l4.username = "bob".into();
        l4.password = "MyAzerty1998M3g@Ch0c0l@t!".into();
        l4.uris = vec![VaultUriEntry::base_domain("https://example.net")];
        let item4 = VaultItem::new("id-4", "Pattern Site", VaultItemKind::Login(l4), now);

        let report = generate_vault_health_report(&[item1, item2, item3, item4], &[], &bloom, now);
        assert_eq!(report.total_logins_audited, 4);
        assert_eq!(report.breached_count, 1);
        assert_eq!(report.reused_groups.len(), 1);
        assert_eq!(report.reused_groups[0].len(), 2);
        assert_eq!(report.old_password_count, 1);
        assert_eq!(report.insecure_http_count, 1);
        assert_eq!(report.missing_2fa_count, 1);
        assert_eq!(report.missing_passkey_count, 1);
        assert!(report.global_score < 75);

        // Health issue details must NEVER leak extracted password substrings
        let pattern_issue = report
            .issues
            .iter()
            .find(|i| i.item_id == "id-4" && i.category == HealthIssueCategory::WeakPassword)
            .expect("WeakPassword issue for id-4");
        assert!(pattern_issue.detail.contains("keyboard pattern"));
        assert!(pattern_issue.detail.contains("date pattern"));
        assert!(pattern_issue.detail.contains("dictionary word"));
        for leaked in ["azer", "azerty", "1998", "chocolat", "ch0c0l@t"] {
            assert!(
                !pattern_issue
                    .detail
                    .to_ascii_lowercase()
                    .contains(&leaked.to_ascii_lowercase()),
                "VaultHealthIssue.detail leaked password substring '{}': {}",
                leaked,
                pattern_issue.detail
            );
        }
    }

    #[test]
    fn test_missing_passkey_reported_when_linked_passkey_is_trashed_or_purged() {
        use crate::passkey::PasskeyAlgorithm;

        let bloom = OfflineBreachBloomFilter::default();
        let now = 2_000_000_000u64;

        let mut login = LoginPayload::default();
        login.username = "alice".into();
        login.password = "k9#Vx!mP4$qL8&nR2*wZ7^cB".into();
        login.uris = vec![VaultUriEntry::base_domain("https://github.com")];
        login.passkey_ids = vec!["deadbeef01".into()];
        let item = VaultItem::new("gh-1", "GitHub", VaultItemKind::Login(login), now);

        let trashed_pk = StoredPasskeyCredential {
            credential_id_hex: "deadbeef01".into(),
            rp_id: "github.com".into(),
            user_handle_hex: "0102".into(),
            user_display_name: "Alice".into(),
            public_key_hex: "aa".into(),
            secret_seed_hex: "bb".into(),
            sign_count: 1,
            algorithm: PasskeyAlgorithm::Ed25519,
            rp_name: "GitHub".into(),
            user_name: "alice".into(),
            created_at_unix: now - 100,
            last_used_at_unix: None,
            linked_item_id: Some("gh-1".into()),
            trashed_at: Some(now - 10),
            audit_log: Vec::new(),
        };

        // Trashed linked passkey must NOT mask MissingPasskey
        let report_trashed =
            generate_vault_health_report(std::slice::from_ref(&item), std::slice::from_ref(&trashed_pk), &bloom, now);
        assert_eq!(report_trashed.missing_passkey_count, 1);
        assert!(report_trashed
            .issues
            .iter()
            .any(|i| i.item_id == "gh-1" && i.category == HealthIssueCategory::MissingPasskey));

        // Purged (absent) linked passkey must NOT mask MissingPasskey
        let report_purged = generate_vault_health_report(std::slice::from_ref(&item), &[], &bloom, now);
        assert_eq!(report_purged.missing_passkey_count, 1);

        // Restoring the linked passkey clears MissingPasskey
        let mut active_pk = trashed_pk;
        active_pk.trashed_at = None;
        let report_active = generate_vault_health_report(&[item], &[active_pk], &bloom, now);
        assert_eq!(report_active.missing_passkey_count, 0);
    }

    #[test]
    fn test_keyboard_4gram_index_parity_azerty_qwerty_forward_reverse_and_diceware() {
        fn naive_detect_keyboard(password: &str) -> bool {
            let bytes = password.as_bytes();
            if bytes.len() < 4 {
                return false;
            }
            for w in bytes.windows(4) {
                if !w.iter().all(|b| b.is_ascii()) {
                    continue;
                }
                let fwd = [
                    w[0].to_ascii_lowercase(),
                    w[1].to_ascii_lowercase(),
                    w[2].to_ascii_lowercase(),
                    w[3].to_ascii_lowercase(),
                ];
                let rev = [fwd[3], fwd[2], fwd[1], fwd[0]];
                for &seq in KEYBOARD_SEQUENCES {
                    if seq.as_bytes().windows(4).any(|sw| sw == fwd || sw == rev) {
                        return true;
                    }
                }
            }
            false
        }

        // Every direct and reversed 4-gram from every AZERTY/QWERTY/digit/alpha sequence must match
        for &seq in KEYBOARD_SEQUENCES {
            for w in seq.as_bytes().windows(4) {
                let fwd_str = std::str::from_utf8(w).unwrap();
                let rev_str: String = fwd_str.chars().rev().collect();
                let fwd_wrapped = format!("X#{}#Y", fwd_str.to_ascii_uppercase());
                let rev_wrapped = format!("X#{}#Y", rev_str);
                assert!(
                    detect_keyboard_pattern(&fwd_wrapped),
                    "missed forward 4-gram {:?}",
                    fwd_str
                );
                assert!(
                    detect_keyboard_pattern(&rev_wrapped),
                    "missed reverse 4-gram {:?}",
                    rev_str
                );
            }
        }

        let corpus = [
            "",
            "abc",
            "éàùî",
            "AzErTy99",
            "ytreza99",
            "PoIuYtRe",
            "mlkjhgf",
            "NBVCXZ",
            "1Q2W3E4R",
            "4r3e2w1q",
            "09876",
            "zyxw",
            "correct-horse-battery-staple",
            "velvet-falcon-harbor-prism-92",
            "k9#Vx!mP4$qL8&nR2*wZ7^cB",
            "M0nt@gne-Lumi3re-V0y@ge-48!",
        ];
        for &pwd in &corpus {
            assert_eq!(
                detect_keyboard_pattern(pwd),
                naive_detect_keyboard(pwd),
                "keyboard pattern parity mismatch for {:?}",
                pwd
            );
        }

        // Diceware passphrases should have no keyboard patterns
        assert!(!detect_keyboard_pattern("correct-horse-battery-staple"));
        assert!(!detect_keyboard_pattern("velvet-falcon-harbor-prism-92"));
    }

    #[test]
    fn test_leetspeak_bitset_index_parity_and_diceware() {
        fn naive_detect_leetspeak(password: &str) -> bool {
            let deleeted = decode_leetspeak(password);
            for token in deleeted.split(|c: char| !c.is_ascii_alphabetic()) {
                if token.len() < 5 {
                    continue;
                }
                for &word in COMMON_BREACHED_PASSWORDS {
                    if word.len() >= 5
                        && word.bytes().all(|b| b.is_ascii_alphabetic())
                        && token.contains(word)
                    {
                        return true;
                    }
                }
            }
            false
        }

        // Every alphabetic breached word (len >= 5) must match directly and when embedded
        for &word in COMMON_BREACHED_PASSWORDS {
            let embedded = format!("zz{}qq", word);
            assert_eq!(
                detect_leetspeak_dictionary_word(word),
                naive_detect_leetspeak(word),
                "leetspeak parity mismatch for breached word {:?}",
                word
            );
            assert_eq!(
                detect_leetspeak_dictionary_word(&embedded),
                naive_detect_leetspeak(&embedded),
                "leetspeak parity mismatch for embedded word {:?}",
                embedded
            );
        }

        let samples = [
            "",
            "root",
            "pass",
            "P@55w0rd",
            "M3g@Ch0c0l@t!",
            "$un5h1n3",
            "1l0v3y0u",
            "4dm1n15tr@t0r",
            "B0nj0ur99",
            "M0td3p@553!",
            "correct-horse-battery-staple",
            "velvet-falcon-harbor-prism-92",
            "k9#Vx!mP4$qL8&nR2*wZ7^cB",
        ];
        for &pwd in &samples {
            assert_eq!(
                detect_leetspeak_dictionary_word(pwd),
                naive_detect_leetspeak(pwd),
                "leetspeak parity mismatch for {:?}",
                pwd
            );
        }

        // Full weakness analysis on a Diceware passphrase should be clean
        let bloom = OfflineBreachBloomFilter::default();
        let diceware_weaknesses =
            analyze_password_weaknesses("velvet-falcon-harbor-prism-92", &bloom);
        assert!(
            diceware_weaknesses.is_empty(),
            "Strong Diceware passphrase should not trigger weaknesses: {:?}",
            diceware_weaknesses
        );
    }

    #[test]
    fn test_vault_health_report_passkey_subdomain_rp_and_multi_uri_http() {
        use crate::passkey::PasskeyAlgorithm;

        let bloom = OfflineBreachBloomFilter::default();
        let now = 2_000_000_000u64;

        let make_pk = |id: &str, rp: &str, trashed: bool| StoredPasskeyCredential {
            credential_id_hex: id.into(),
            rp_id: rp.into(),
            user_handle_hex: "0102".into(),
            user_display_name: "Alice".into(),
            public_key_hex: "aa".into(),
            secret_seed_hex: "bb".into(),
            sign_count: 1,
            algorithm: PasskeyAlgorithm::Ed25519,
            rp_name: rp.into(),
            user_name: "alice".into(),
            created_at_unix: now - 100,
            last_used_at_unix: None,
            linked_item_id: None,
            trashed_at: if trashed { Some(now - 5) } else { None },
            audit_log: Vec::new(),
        };

        let mut gh = LoginPayload::default();
        gh.username = "alice".into();
        gh.password = "k9#Vx!mP4$qL8&nR2*wZ7^cB".into();
        gh.totp_secret_base32 = Some("JBSWY3DPEHPK3PXP".into());
        gh.uris = vec![
            VaultUriEntry::base_domain("https://gist.github.com/alice"),
            VaultUriEntry::base_domain("http://legacy.github.com/old"),
        ];
        let gh_item = VaultItem::new("gh", "GitHub", VaultItemKind::Login(gh), now);

        // Sibling subdomain RP ("AUTH.Sub.GitHub.COM") must NOT satisfy "gist.github.com"
        // (WebAuthn RP ID must be the origin host or a registrable parent domain suffix),
        // while secondary HTTP URI still triggers InsecureHttp.
        let sub_pk = make_pk("pk-sub", "AUTH.Sub.GitHub.COM", false);
        let report_sub = generate_vault_health_report(std::slice::from_ref(&gh_item), std::slice::from_ref(&sub_pk), &bloom, now);
        assert_eq!(report_sub.missing_passkey_count, 1);
        assert_eq!(report_sub.missing_2fa_count, 0);
        assert_eq!(report_sub.insecure_http_count, 1);

        // Exact/parent RP ("github.com") satisfies "gist.github.com", and "AUTH.Sub.GitHub.COM"
        // satisfies a nested login host ("login.auth.sub.github.com").
        let root_pk = make_pk("pk-root", "GitHub.COM", false);
        let report_root = generate_vault_health_report(std::slice::from_ref(&gh_item), &[root_pk], &bloom, now);
        assert_eq!(report_root.missing_passkey_count, 0);
        assert_eq!(report_root.missing_2fa_count, 0);
        assert_eq!(report_root.insecure_http_count, 1);

        let mut nested_login = LoginPayload::default();
        nested_login.username = "alice".into();
        nested_login.password = "k9#Vx!mP4$qL8&nR2*wZ7^cB".into();
        nested_login.totp_secret_base32 = Some("JBSWY3DPEHPK3PXP".into());
        nested_login.uris = vec![VaultUriEntry::base_domain("https://login.auth.sub.github.com/")];
        let nested_item = VaultItem::new("gh-nested", "GitHub Nested", VaultItemKind::Login(nested_login), now);
        let report_nested = generate_vault_health_report(&[nested_item], &[sub_pk], &bloom, now);
        assert_eq!(report_nested.missing_passkey_count, 0);

        // Lookalike RP without dot boundary ("evilgithub.com") and trashed subdomain RP must NOT match
        let evil_pk = make_pk("pk-evil", "evilgithub.com", false);
        let trashed_sub_pk = make_pk("pk-trashed", "auth.github.com", true);
        let report_miss = generate_vault_health_report(
            &[gh_item],
            &[evil_pk, trashed_sub_pk],
            &bloom,
            now,
        );
        assert_eq!(report_miss.missing_passkey_count, 1);
    }
}
