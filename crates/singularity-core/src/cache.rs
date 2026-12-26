//! Zero-Copy In-Memory RAM Disk Cache & Partitioned B-Tree Indexed Asset Storage
//! with Pure-Rust Lossless RLE/LZ-Compact Compression, Quota Configuration, and Age-Based Purging.

use crate::memory_pressure::{
    AdaptiveMemoryMode, MemoryPressureLevel, MemoryPressureReaction, MemoryPressureReactor,
};
use crate::net_util::{now_unix_sec, validate_url_authority};
use crate::telemetry::{HealthStatus, SubsystemDiagnostics, SubsystemHealthSnapshot};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Fixed per-entry metadata overhead (B-Tree node, sequence counter, SHA-256 digest, Arc header)
/// so even 0-byte payload entries are strictly bounded and evicted under LRU pressure.
pub const ENTRY_METADATA_OVERHEAD_BYTES: usize = 64;

const COMPRESSED_MAGIC: [u8; 4] = *b"SLZ1";
const MIN_COMPRESS_PAYLOAD_BYTES: usize = 64;
const MAX_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;

fn accounted_entry_bytes(first_party_etld: &str, url: &str, stored_payload_len: usize) -> usize {
    first_party_etld
        .len()
        .saturating_add(url.len())
        .saturating_add(ENTRY_METADATA_OVERHEAD_BYTES)
        .saturating_add(stored_payload_len)
}

/// Classifies whether a MIME type represents compressible text/structured web content
/// (HTML, CSS, JavaScript, JSON, SVG, XML, plain text) vs already-compressed binary media.
pub fn is_compressible_mime(mime_type: &str) -> bool {
    let base = mime_type.split(';').next().unwrap_or("").trim();
    if base.is_empty() {
        return false;
    }
    if base.len() >= 5 && base.as_bytes()[..5].eq_ignore_ascii_case(b"text/") {
        return true;
    }
    if base.len() >= 5 && base.as_bytes()[base.len() - 5..].eq_ignore_ascii_case(b"+json") {
        return true;
    }
    if base.len() >= 4 && base.as_bytes()[base.len() - 4..].eq_ignore_ascii_case(b"+xml") {
        return true;
    }
    const COMPRESSIBLE_EXACT: &[&str] = &[
        "application/javascript",
        "application/x-javascript",
        "application/ecmascript",
        "application/json",
        "application/xml",
    ];
    COMPRESSIBLE_EXACT
        .iter()
        .any(|&m| base.eq_ignore_ascii_case(m))
}

/// Pure-Rust lossless RLE + LZ77-compact compressor tuned for HTML/CSS/JS/JSON/SVG cache assets.
/// Returns an error if `input.len()` exceeds the 32-bit SLZ1 header limit (`u32::MAX`).
pub fn compress_lossless(input: &[u8]) -> Result<Vec<u8>, String> {
    let header_len = u32::try_from(input.len()).map_err(|_| {
        format!(
            "Input length {} exceeds maximum SLZ1 compressible length ({})",
            input.len(),
            u32::MAX
        )
    })?;
    let mut out = Vec::with_capacity(8usize.saturating_add(input.len() / 2));
    out.extend_from_slice(&COMPRESSED_MAGIC);
    out.extend_from_slice(&header_len.to_le_bytes());

    if input.is_empty() {
        return Ok(out);
    }

    const HASH_BITS: usize = 12;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    let mut hash_table = [u32::MAX; HASH_SIZE];

    let mut pos = 0usize;
    let mut literals = [0u8; 128];
    let mut lit_len = 0usize;

    let flush_literals = |lits: &[u8; 128], len: &mut usize, dst: &mut Vec<u8>| {
        if *len > 0 {
            dst.push((*len - 1) as u8); // 0x00..=0x7F => 1..=128 literal bytes
            dst.extend_from_slice(&lits[..*len]);
            *len = 0;
        }
    };

    while pos < input.len() {
        // 1. Check RLE run (3..=66 identical consecutive bytes)
        let b = input[pos];
        let mut rle_len = 1usize;
        while pos + rle_len < input.len() && rle_len < 66 && input[pos + rle_len] == b {
            rle_len += 1;
        }

        // 2. Check LZ77 3-byte hash match (4..=67 bytes within 65535-byte window)
        let mut best_lz_len = 0usize;
        let mut best_lz_dist = 0usize;
        if input.len().saturating_sub(pos) >= 4 {
            let h = hash3(input[pos], input[pos + 1], input[pos + 2], HASH_BITS);
            let prev = hash_table[h];
            if pos < u32::MAX as usize {
                hash_table[h] = pos as u32;
            }

            if prev != u32::MAX {
                let prev_pos = prev as usize;
                if prev_pos < pos {
                    let dist = pos - prev_pos;
                    if (1..=u16::MAX as usize).contains(&dist) {
                        let max_match = (input.len() - pos).min(67);
                        let mut mlen = 0usize;
                        while mlen < max_match && input[prev_pos + mlen] == input[pos + mlen] {
                            mlen += 1;
                        }
                        if mlen >= 4 {
                            best_lz_len = mlen;
                            best_lz_dist = dist;
                        }
                    }
                }
            }
        }

        if rle_len >= 3 && rle_len >= best_lz_len {
            flush_literals(&literals, &mut lit_len, &mut out);
            out.push(0x80 | ((rle_len - 3) as u8));
            out.push(b);
            pos += rle_len;
        } else if best_lz_len >= 4 {
            flush_literals(&literals, &mut lit_len, &mut out);
            out.push(0xC0 | ((best_lz_len - 4) as u8));
            out.extend_from_slice(&(best_lz_dist as u16).to_le_bytes());
            // Index intermediate positions for better compression density
            let end_idx = (pos + best_lz_len)
                .min(input.len().saturating_sub(3))
                .min(u32::MAX as usize);
            for p in (pos + 1)..end_idx {
                let h = hash3(input[p], input[p + 1], input[p + 2], HASH_BITS);
                hash_table[h] = p as u32;
            }
            pos += best_lz_len;
        } else {
            literals[lit_len] = b;
            lit_len += 1;
            if lit_len == 128 {
                flush_literals(&literals, &mut lit_len, &mut out);
            }
            pos += 1;
        }
    }

    flush_literals(&literals, &mut lit_len, &mut out);
    Ok(out)
}

/// Decompresses a payload produced by [`compress_lossless`], verifying length and bounds.
pub fn decompress_lossless(encoded: &[u8]) -> Result<Vec<u8>, String> {
    if encoded.len() < 8 {
        return Err("Truncated SLZ1 header".into());
    }
    if encoded[0..4] != COMPRESSED_MAGIC {
        return Err("Invalid SLZ1 compression magic".into());
    }
    let expected_len = u32::from_le_bytes([encoded[4], encoded[5], encoded[6], encoded[7]]) as usize;
    if expected_len > MAX_DECOMPRESSED_BYTES {
        return Err("SLZ1 payload exceeds maximum allowed decompressed size".into());
    }

    let initial_cap = expected_len
        .min(64 * 1024)
        .min(encoded.len().saturating_mul(16).max(64));
    let mut out = Vec::with_capacity(initial_cap);
    let mut pos = 8usize;

    while pos < encoded.len() {
        let tag = encoded[pos];
        pos += 1;
        if tag < 0x80 {
            let lit_len = (tag as usize) + 1;
            if !matches!(pos.checked_add(lit_len), Some(end) if end <= encoded.len()) {
                return Err("Truncated SLZ1 literal run".into());
            }
            if !matches!(out.len().checked_add(lit_len), Some(new_len) if new_len <= expected_len) {
                return Err("SLZ1 literal run exceeds declared output size".into());
            }
            out.extend_from_slice(&encoded[pos..pos + lit_len]);
            pos += lit_len;
        } else if tag < 0xC0 {
            let rle_len = (tag - 0x80) as usize + 3;
            if pos >= encoded.len() {
                return Err("Truncated SLZ1 RLE byte".into());
            }
            let val = encoded[pos];
            pos += 1;
            if out.len().saturating_add(rle_len) > expected_len {
                return Err("SLZ1 RLE expansion exceeds declared output size".into());
            }
            out.resize(out.len() + rle_len, val);
        } else {
            let lz_len = (tag - 0xC0) as usize + 4;
            if encoded.len().saturating_sub(pos) < 2 {
                return Err("Truncated SLZ1 back-reference offset".into());
            }
            let dist = u16::from_le_bytes([encoded[pos], encoded[pos + 1]]) as usize;
            pos += 2;
            if dist == 0 || dist > out.len() {
                return Err("Invalid SLZ1 back-reference distance".into());
            }
            if out.len().saturating_add(lz_len) > expected_len {
                return Err("SLZ1 back-reference exceeds declared output size".into());
            }
            let start = out.len() - dist;
            if dist >= lz_len {
                out.extend_from_within(start..start + lz_len);
            } else if dist == 1 {
                let fill = out[start];
                out.resize(out.len() + lz_len, fill);
            } else {
                out.reserve(lz_len);
                let mut copied = 0usize;
                while copied < lz_len {
                    let chunk = (dist + copied).min(lz_len - copied);
                    out.extend_from_within(start..start + chunk);
                    copied += chunk;
                }
            }
        }
    }

    if out.len() != expected_len {
        return Err(format!(
            "SLZ1 decoded size mismatch: expected {}, got {}",
            expected_len,
            out.len()
        ));
    }
    Ok(out)
}

#[inline]
fn hash3(b0: u8, b1: u8, b2: u8, bits: usize) -> usize {
    let v = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
    ((v.wrapping_mul(2654435761u32)) >> (32 - bits)) as usize
}

#[inline]
fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = vec![0u8; bytes.len() * 2];
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0F) as usize];
    }
    // SAFETY: `HEX` contains exclusively ASCII hex digits.
    unsafe { String::from_utf8_unchecked(out) }
}

#[inline]
fn quota_bytes_from_config(config: &CacheQuotaConfig) -> usize {
    (config.ram_max_mb as usize)
        .saturating_mul(1024 * 1024)
        .max(1024)
}

/// Configurable multi-tier cache quotas for RAM, Disk, Media, V8 Code Cache, and GPU Shaders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheQuotaConfig {
    pub ram_max_mb: u32,
    pub disk_max_mb: u32,
    pub media_max_mb: u32,
    pub ram_only_mode: bool,
    pub custom_cache_dir: Option<String>,
    pub v8_code_cache_enabled: bool,
    pub gpu_shader_cache_max_mb: u32,
}

impl Default for CacheQuotaConfig {
    fn default() -> Self {
        Self {
            ram_max_mb: 512,
            disk_max_mb: 2048,
            media_max_mb: 512,
            ram_only_mode: false,
            custom_cache_dir: None,
            v8_code_cache_enabled: true,
            gpu_shader_cache_max_mb: 256,
        }
    }
}

/// Cached web asset stored in the first-party partitioned B-Tree RAM index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedAsset {
    pub partition_etld_plus_one: String,
    pub url: String,
    pub mime_type: String,
    pub payload: Arc<Vec<u8>>,
    pub sha256_integrity_hex: String,
    pub expires_at_unix_sec: u64,
}

#[derive(Debug, Clone)]
struct StoredCacheEntry {
    asset: CachedAsset,
    compressed: bool,
    uncompressed_len: usize,
    stored_at_unix_sec: u64,
    access_seq: u64,
}

impl StoredCacheEntry {
    fn accounted_bytes(&self) -> usize {
        accounted_entry_bytes(
            &self.asset.partition_etld_plus_one,
            &self.asset.url,
            self.asset.payload.len(),
        )
    }

    fn materialize(&self) -> Option<CachedAsset> {
        if !self.compressed {
            return Some(self.asset.clone());
        }
        let raw = decompress_lossless(&self.asset.payload).ok()?;
        Some(CachedAsset {
            partition_etld_plus_one: self.asset.partition_etld_plus_one.clone(),
            url: self.asset.url.clone(),
            mime_type: self.asset.mime_type.clone(),
            payload: Arc::new(raw),
            sha256_integrity_hex: self.asset.sha256_integrity_hex.clone(),
            expires_at_unix_sec: self.asset.expires_at_unix_sec,
        })
    }
}

/// Partitioned B-Tree + RAM Disk Asset Cache delivering sub-millisecond asset retrieval
/// while strictly isolating cache state per top-level first-party domain, using LRU eviction
/// and automatic pure-Rust lossless compression for text web assets.
pub struct BTreeRamAssetCache {
    max_capacity_bytes: usize,
    current_size_bytes: usize,
    access_seq: u64,
    index: BTreeMap<Arc<str>, BTreeMap<Arc<str>, StoredCacheEntry>>,
    lru_order: BTreeMap<u64, (Arc<str>, Arc<str>)>,
    hits: u64,
    misses: u64,
    quota_config: CacheQuotaConfig,
}

impl Default for BTreeRamAssetCache {
    fn default() -> Self {
        Self::new(512 * 1024 * 1024)
    }
}

impl BTreeRamAssetCache {
    pub fn new(max_capacity_bytes: usize) -> Self {
        let quota_config = CacheQuotaConfig {
            ram_max_mb: u32::try_from(max_capacity_bytes / (1024 * 1024)).unwrap_or(u32::MAX),
            ..Default::default()
        };
        Self {
            max_capacity_bytes,
            current_size_bytes: 0,
            access_seq: 0,
            index: BTreeMap::new(),
            lru_order: BTreeMap::new(),
            hits: 0,
            misses: 0,
            quota_config,
        }
    }

    pub fn with_quota_config(config: CacheQuotaConfig) -> Self {
        let max_bytes = quota_bytes_from_config(&config);
        Self {
            max_capacity_bytes: max_bytes,
            current_size_bytes: 0,
            access_seq: 0,
            index: BTreeMap::new(),
            lru_order: BTreeMap::new(),
            hits: 0,
            misses: 0,
            quota_config: config,
        }
    }

    pub fn max_capacity_bytes(&self) -> usize {
        self.max_capacity_bytes
    }

    pub fn quota_config(&self) -> &CacheQuotaConfig {
        &self.quota_config
    }

    pub fn set_quota_config(&mut self, config: CacheQuotaConfig) {
        self.max_capacity_bytes = quota_bytes_from_config(&config);
        self.quota_config = config;
        self.evict_until_within_capacity(0);
    }

    #[inline]
    fn next_access_seq(&mut self) -> u64 {
        loop {
            self.access_seq = self.access_seq.wrapping_add(1);
            if !self.lru_order.contains_key(&self.access_seq) {
                return self.access_seq;
            }
        }
    }

    /// Inserts an asset into the B-Tree index keyed by `(first_party_etld, url)`,
    /// automatically compressing compressible MIME payloads >= 64 bytes when smaller.
    pub fn put(
        &mut self,
        first_party_etld: &str,
        url: &str,
        mime_type: &str,
        payload: Vec<u8>,
        expires_at_unix_sec: u64,
    ) -> bool {
        self.put_with_timestamp(
            first_party_etld,
            url,
            mime_type,
            payload,
            now_unix_sec(),
            expires_at_unix_sec,
        )
    }

    /// Inserts an asset with an explicit creation timestamp (`stored_at_unix_sec`).
    pub fn put_with_timestamp(
        &mut self,
        first_party_etld: &str,
        url: &str,
        mime_type: &str,
        payload: Vec<u8>,
        stored_at_unix_sec: u64,
        expires_at_unix_sec: u64,
    ) -> bool {
        let uncompressed_len = payload.len();
        let will_attempt_compress = is_compressible_mime(mime_type)
            && (MIN_COMPRESS_PAYLOAD_BYTES..=MAX_DECOMPRESSED_BYTES).contains(&uncompressed_len);

        // Fast reject oversized non-compressible entries before hashing or compression work.
        if !will_attempt_compress
            && accounted_entry_bytes(first_party_etld, url, uncompressed_len)
                > self.max_capacity_bytes
        {
            return false;
        }

        let (compressed_candidate, compressed) = if will_attempt_compress {
            match compress_lossless(&payload) {
                Ok(candidate) if candidate.len() < uncompressed_len => (Some(candidate), true),
                _ => (None, false),
            }
        } else {
            (None, false)
        };

        let stored_len = compressed_candidate
            .as_ref()
            .map_or(uncompressed_len, Vec::len);
        let entry_size = accounted_entry_bytes(first_party_etld, url, stored_len);
        if entry_size > self.max_capacity_bytes {
            return false;
        }

        let digest = Sha256::digest(&payload);
        let sha256_hex = encode_hex_lower(&digest);
        let stored_bytes = compressed_candidate.unwrap_or(payload);

        let mut remove_empty_partition = false;
        if let Some(partition) = self.index.get_mut(first_party_etld) {
            if let Some(old) = partition.remove(url) {
                self.lru_order.remove(&old.access_seq);
                self.current_size_bytes = self
                    .current_size_bytes
                    .saturating_sub(old.accounted_bytes());
            }
            remove_empty_partition = partition.is_empty();
        }
        if remove_empty_partition {
            self.index.remove(first_party_etld);
        }

        self.evict_until_within_capacity(entry_size);

        let asset = CachedAsset {
            partition_etld_plus_one: first_party_etld.to_string(),
            url: url.to_string(),
            mime_type: mime_type.to_string(),
            payload: Arc::new(stored_bytes),
            sha256_integrity_hex: sha256_hex,
            expires_at_unix_sec,
        };

        let seq = self.next_access_seq();
        let stored = StoredCacheEntry {
            asset,
            compressed,
            uncompressed_len,
            stored_at_unix_sec,
            access_seq: seq,
        };
        let url_arc: Arc<str> = Arc::from(url);
        let etld_arc = if let Some((existing_etld, _)) = self.index.get_key_value(first_party_etld)
        {
            Arc::clone(existing_etld)
        } else {
            Arc::from(first_party_etld)
        };
        if let Some(partition) = self.index.get_mut(etld_arc.as_ref()) {
            partition.insert(Arc::clone(&url_arc), stored);
        } else {
            let mut partition = BTreeMap::new();
            partition.insert(Arc::clone(&url_arc), stored);
            self.index.insert(Arc::clone(&etld_arc), partition);
        }
        self.lru_order.insert(seq, (etld_arc, url_arc));
        self.current_size_bytes = self.current_size_bytes.saturating_add(entry_size);
        true
    }

    fn evict_lru_one(&mut self) -> Option<usize> {
        let (_, (etld, url)) = self.lru_order.pop_first()?;
        let mut reclaimed = 0usize;
        let mut remove_partition = false;
        if let Some(partition) = self.index.get_mut(etld.as_ref()) {
            if let Some(removed) = partition.remove(url.as_ref()) {
                reclaimed = removed.accounted_bytes();
                self.current_size_bytes = self.current_size_bytes.saturating_sub(reclaimed);
            }
            remove_partition = partition.is_empty();
        }
        if remove_partition {
            self.index.remove(etld.as_ref());
        }
        Some(reclaimed)
    }

    fn evict_until_within_capacity(&mut self, incoming_bytes: usize) {
        while self.current_size_bytes.saturating_add(incoming_bytes) > self.max_capacity_bytes {
            if self.evict_lru_one().is_none() {
                break;
            }
        }
    }

    /// Evicts least-recently-used entries until at least `target_bytes` have been reclaimed
    /// (or the cache is empty). Returns `(reclaimed_bytes, evicted_entries)`.
    pub fn reclaim_bytes(&mut self, target_bytes: usize) -> (usize, usize) {
        if target_bytes == 0 || self.is_empty() {
            return (0, 0);
        }
        let mut reclaimed = 0usize;
        let mut evicted = 0usize;
        while reclaimed < target_bytes {
            let Some(bytes) = self.evict_lru_one() else {
                break;
            };
            reclaimed = reclaimed.saturating_add(bytes);
            evicted = evicted.saturating_add(1);
        }
        (reclaimed, evicted)
    }

    /// Evicts all entries whose `expires_at_unix_sec < now_unix_sec`.
    pub fn purge_expired(&mut self, now_unix_sec: u64) -> usize {
        let mut removed_count = 0usize;
        let lru_order = &mut self.lru_order;
        let current_size_bytes = &mut self.current_size_bytes;
        self.index.retain(|_, partition| {
            partition.retain(|_, entry| {
                if entry.asset.expires_at_unix_sec < now_unix_sec {
                    lru_order.remove(&entry.access_seq);
                    *current_size_bytes =
                        current_size_bytes.saturating_sub(entry.accounted_bytes());
                    removed_count += 1;
                    false
                } else {
                    true
                }
            });
            !partition.is_empty()
        });
        removed_count
    }

    /// Removes all entries from the cache and returns the number of cleared entries.
    pub fn clear(&mut self) -> usize {
        let count = self.lru_order.len();
        self.index.clear();
        self.lru_order.clear();
        self.current_size_bytes = 0;
        count
    }

    /// Retrieves a cached asset in O(log N) B-Tree time (transparently decompressing if stored
    /// compressed), evicting expired entries immediately.
    pub fn get(
        &mut self,
        first_party_etld: &str,
        url: &str,
        now_unix_sec: u64,
    ) -> Option<CachedAsset> {
        let mut should_remove = false;
        let mut materialized: Option<CachedAsset> = None;

        let partition_empty = if let Some(partition) = self.index.get_mut(first_party_etld) {
            if let Some(entry) = partition.get_mut(url) {
                if entry.asset.expires_at_unix_sec < now_unix_sec {
                    should_remove = true;
                } else if let Some(asset) = entry.materialize() {
                    let old_seq = entry.access_seq;
                    let mut next_seq = self.access_seq;
                    loop {
                        next_seq = next_seq.wrapping_add(1);
                        if !self.lru_order.contains_key(&next_seq) {
                            break;
                        }
                    }
                    self.access_seq = next_seq;
                    entry.access_seq = next_seq;
                    let lru_key = self.lru_order.remove(&old_seq).unwrap_or_else(|| {
                        (
                            Arc::from(entry.asset.partition_etld_plus_one.as_str()),
                            Arc::from(entry.asset.url.as_str()),
                        )
                    });
                    self.lru_order.insert(next_seq, lru_key);
                    materialized = Some(asset);
                } else {
                    should_remove = true;
                }
            } else {
                self.misses = self.misses.saturating_add(1);
                return None;
            }

            if should_remove {
                if let Some(removed) = partition.remove(url) {
                    self.lru_order.remove(&removed.access_seq);
                    self.current_size_bytes = self
                        .current_size_bytes
                        .saturating_sub(removed.accounted_bytes());
                }
                partition.is_empty()
            } else {
                false
            }
        } else {
            self.misses = self.misses.saturating_add(1);
            return None;
        };

        if should_remove {
            if partition_empty {
                self.index.remove(first_party_etld);
            }
            self.misses = self.misses.saturating_add(1);
            return None;
        }

        if let Some(asset) = materialized {
            self.hits = self.hits.saturating_add(1);
            Some(asset)
        } else {
            self.misses = self.misses.saturating_add(1);
            None
        }
    }

    /// Wipes all cached assets belonging to `first_party_etld` when the domain's last tab closes.
    pub fn purge_first_party_partition(&mut self, first_party_etld: &str) -> usize {
        let Some(partition) = self.index.remove(first_party_etld) else {
            return 0;
        };
        let count = partition.len();
        for entry in partition.into_values() {
            self.lru_order.remove(&entry.access_seq);
            self.current_size_bytes = self
                .current_size_bytes
                .saturating_sub(entry.accounted_bytes());
        }
        count
    }

    /// Purges all entries stored strictly before `cutoff_unix` (seconds since Unix epoch).
    pub fn purge_older_than(&mut self, cutoff_unix: u64) -> usize {
        let mut removed_count = 0usize;
        let lru_order = &mut self.lru_order;
        let current_size_bytes = &mut self.current_size_bytes;
        self.index.retain(|_, partition| {
            partition.retain(|_, entry| {
                if entry.stored_at_unix_sec < cutoff_unix {
                    lru_order.remove(&entry.access_seq);
                    *current_size_bytes =
                        current_size_bytes.saturating_sub(entry.accounted_bytes());
                    removed_count += 1;
                    false
                } else {
                    true
                }
            });
            !partition.is_empty()
        });
        removed_count
    }

    /// Returns `(total_bytes_saved_by_compression, compressed_entry_count)`.
    pub fn compression_stats(&self) -> (usize, usize) {
        let mut saved = 0usize;
        let mut count = 0usize;
        for partition in self.index.values() {
            for entry in partition.values() {
                if entry.compressed {
                    count += 1;
                    saved = saved.saturating_add(
                        entry
                            .uncompressed_len
                            .saturating_sub(entry.asset.payload.len()),
                    );
                }
            }
        }
        (saved, count)
    }

    pub fn stats(&self) -> (u64, u64, usize) {
        (self.hits, self.misses, self.current_size_bytes)
    }

    pub fn len(&self) -> usize {
        self.lru_order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lru_order.is_empty()
    }
}

impl MemoryPressureReactor for BTreeRamAssetCache {
    fn on_memory_pressure(
        &mut self,
        level: MemoryPressureLevel,
        mode: AdaptiveMemoryMode,
    ) -> MemoryPressureReaction {
        if !mode.should_evict(level) || self.current_size_bytes == 0 {
            return MemoryPressureReaction::default();
        }
        let target = match (level, mode) {
            (MemoryPressureLevel::Critical, AdaptiveMemoryMode::Maximum) => self.current_size_bytes,
            (MemoryPressureLevel::Critical, _) => (self.current_size_bytes / 4).saturating_mul(3),
            (MemoryPressureLevel::Moderate, _) => self.current_size_bytes / 4,
            (MemoryPressureLevel::Normal, _) => self.current_size_bytes / 10,
        };
        let (reclaimed, evicted) = self.reclaim_bytes(target.max(1));
        MemoryPressureReaction {
            reclaimed_bytes: reclaimed as u64,
            evicted_items: evicted,
        }
    }
}

impl SubsystemDiagnostics for BTreeRamAssetCache {
    fn subsystem_name(&self) -> &'static str {
        "btree_ram_asset_cache"
    }

    fn health_snapshot(&self) -> SubsystemHealthSnapshot {
        let total_lookups = self.hits.saturating_add(self.misses);
        let hit_ratio = if total_lookups == 0 {
            0.0
        } else {
            self.hits as f64 / total_lookups as f64
        };
        let fill_ratio = if self.max_capacity_bytes == 0 {
            0.0
        } else {
            (self.current_size_bytes as f64 / self.max_capacity_bytes as f64).clamp(0.0, 1.0)
        };
        let status = if fill_ratio >= 0.95 {
            HealthStatus::Warning
        } else {
            HealthStatus::Healthy
        };
        let mut metrics = BTreeMap::new();
        metrics.insert("hits".into(), self.hits as f64);
        metrics.insert("misses".into(), self.misses as f64);
        metrics.insert("hit_ratio".into(), hit_ratio);
        metrics.insert("fill_ratio".into(), fill_ratio);
        metrics.insert("partition_count".into(), self.index.len() as f64);
        SubsystemHealthSnapshot {
            subsystem: self.subsystem_name().into(),
            status,
            item_count: self.len(),
            memory_bytes: Some(self.current_size_bytes),
            metrics,
        }
    }
}

/// Number of independent shards inside [`ShardedStaticAssetCache`].
pub const STATIC_CACHE_SHARDS: usize = 64;

/// Default total byte cap for [`ShardedStaticAssetCache`] (256 MiB).
pub const DEFAULT_STATIC_CACHE_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Immutable HTTP response metadata stored alongside a zero-copy static asset body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticAssetMetadata {
    pub content_type: Arc<str>,
    pub etag: Option<Arc<str>>,
    pub cache_control: Option<Arc<str>>,
    pub acao: Option<Arc<str>>,
    pub corp: Option<Arc<str>>,
    pub status_code: u16,
    pub created_unix: u64,
    pub ttl_secs: u64,
}

impl StaticAssetMetadata {
    #[inline]
    pub fn is_expired(&self, now_unix: u64) -> bool {
        self.created_unix.saturating_add(self.ttl_secs) <= now_unix
    }
}

/// Cached immutable static asset returned by [`ShardedStaticAssetCache::get`].
#[derive(Debug, Clone)]
pub struct StaticAssetEntry {
    pub body: Arc<[u8]>,
    pub meta: StaticAssetMetadata,
    pub compressed: bool,
}

struct SieveStaticSlot {
    body: Arc<[u8]>,
    meta: StaticAssetMetadata,
    compressed: bool,
    accounted_bytes: usize,
    visited: bool,
    gen_id: u64,
}

trait StaticKeyParts {
    fn parts(&self) -> (&str, &str);
}

#[derive(Clone)]
struct StaticCacheKey(Arc<str>, Arc<str>);

impl StaticKeyParts for StaticCacheKey {
    #[inline]
    fn parts(&self) -> (&str, &str) {
        (&self.0, &self.1)
    }
}

impl StaticKeyParts for (&str, &str) {
    #[inline]
    fn parts(&self) -> (&str, &str) {
        (self.0, self.1)
    }
}

impl PartialEq for dyn StaticKeyParts + '_ {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for dyn StaticKeyParts + '_ {}

impl Hash for dyn StaticKeyParts + '_ {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.parts().hash(state);
    }
}

impl PartialEq for StaticCacheKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for StaticCacheKey {}

impl Hash for StaticCacheKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.parts().hash(state);
    }
}

impl<'a> std::borrow::Borrow<dyn StaticKeyParts + 'a> for StaticCacheKey {
    #[inline]
    fn borrow(&self) -> &(dyn StaticKeyParts + 'a) {
        self
    }
}

type StaticCacheQueue = VecDeque<(StaticCacheKey, u64)>;

struct StaticCacheShard {
    max_bytes: usize,
    current_bytes: usize,
    next_gen: u64,
    hand: usize,
    map: HashMap<StaticCacheKey, SieveStaticSlot>,
    queue: StaticCacheQueue,
}

impl StaticCacheShard {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            current_bytes: 0,
            next_gen: 1,
            hand: 0,
            map: HashMap::new(),
            queue: VecDeque::new(),
        }
    }

    fn evict_one_sieve(&mut self) -> Option<usize> {
        if self.map.is_empty() || self.queue.is_empty() {
            self.queue.clear();
            self.hand = 0;
            return None;
        }
        let mut steps = 0usize;
        let max_steps = self.queue.len().saturating_mul(2).saturating_add(1);
        while steps < max_steps && !self.queue.is_empty() {
            steps += 1;
            if self.hand >= self.queue.len() {
                self.hand = 0;
            }
            let (key, gen_id) = match self.queue.get(self.hand) {
                Some(entry) => (entry.0.clone(), entry.1),
                None => {
                    self.hand = 0;
                    continue;
                }
            };
            let Some(slot) = self.map.get_mut(&key) else {
                self.queue.remove(self.hand);
                continue;
            };
            if slot.gen_id != gen_id {
                self.queue.remove(self.hand);
                continue;
            }
            if slot.visited {
                slot.visited = false;
                self.hand += 1;
                continue;
            }
            self.queue.remove(self.hand);
            if let Some(removed) = self.map.remove(&key) {
                let freed = removed.accounted_bytes;
                self.current_bytes = self.current_bytes.saturating_sub(freed);
                return Some(freed);
            }
        }
        None
    }

    fn compact_queue_if_needed(&mut self) {
        if self.queue.len() > self.map.len().saturating_mul(2).saturating_add(64) {
            self.queue.retain(|(k, g)| {
                self.map.get(k).is_some_and(|slot| slot.gen_id == *g)
            });
            if self.hand >= self.queue.len() {
                self.hand = 0;
            }
        }
    }
}

#[inline]
fn static_shard_index(first_party_etld: &str, canonical_url: &str) -> usize {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    first_party_etld.hash(&mut h);
    0xFFu8.hash(&mut h);
    canonical_url.hash(&mut h);
    (h.finish() as usize) & (STATIC_CACHE_SHARDS - 1)
}

/// 64-shard concurrent, partitioned static CDN asset cache using SIEVE eviction,
/// zero-copy `Arc<[u8]>` bodies for already-compressed formats, and optional SLZ1
/// compression for compressible text/CSS/SVG/JSON payloads.
pub struct ShardedStaticAssetCache {
    shards: Box<[Mutex<StaticCacheShard>]>,
    max_total_bytes: usize,
    total_bytes: AtomicUsize,
    entry_count: AtomicUsize,
}

impl Default for ShardedStaticAssetCache {
    fn default() -> Self {
        Self::new(DEFAULT_STATIC_CACHE_MAX_BYTES)
    }
}

impl ShardedStaticAssetCache {
    pub fn new(max_total_bytes: usize) -> Self {
        let base = max_total_bytes / STATIC_CACHE_SHARDS;
        let rem = max_total_bytes % STATIC_CACHE_SHARDS;
        let mut shards = Vec::with_capacity(STATIC_CACHE_SHARDS);
        for i in 0..STATIC_CACHE_SHARDS {
            let cap = base.saturating_add(usize::from(i < rem));
            shards.push(Mutex::new(StaticCacheShard::new(cap)));
        }
        Self {
            shards: shards.into_boxed_slice(),
            max_total_bytes,
            total_bytes: AtomicUsize::new(0),
            entry_count: AtomicUsize::new(0),
        }
    }

    pub fn max_total_bytes(&self) -> usize {
        self.max_total_bytes
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes.load(Ordering::Relaxed)
    }

    pub fn entry_count(&self) -> usize {
        self.entry_count.load(Ordering::Relaxed)
    }

    pub fn get(
        &self,
        first_party_etld: &str,
        canonical_url: &str,
        now_unix: u64,
    ) -> Option<StaticAssetEntry> {
        let idx = static_shard_index(first_party_etld, canonical_url);
        let mut shard = self.shards[idx].lock().ok()?;
        let lookup = (first_party_etld, canonical_url);
        let key_ref: &dyn StaticKeyParts = &lookup;
        let (should_evict, entry_opt) = match shard.map.get_mut(key_ref) {
            Some(slot) if slot.meta.is_expired(now_unix) => (true, None),
            Some(slot) => {
                let body_opt = if slot.compressed {
                    decompress_lossless(&slot.body).ok().map(Arc::from)
                } else {
                    Some(Arc::clone(&slot.body))
                };
                match body_opt {
                    Some(body) => {
                        slot.visited = true;
                        (
                            false,
                            Some(StaticAssetEntry {
                                body,
                                meta: slot.meta.clone(),
                                compressed: slot.compressed,
                            }),
                        )
                    }
                    None => (true, None),
                }
            }
            None => (false, None),
        };
        if should_evict {
            if let Some(removed) = shard.map.remove(key_ref) {
                shard.current_bytes = shard.current_bytes.saturating_sub(removed.accounted_bytes);
                self.total_bytes
                    .fetch_sub(removed.accounted_bytes, Ordering::Relaxed);
                self.entry_count.fetch_sub(1, Ordering::Relaxed);
                shard.compact_queue_if_needed();
            }
            return None;
        }
        entry_opt
    }

    pub fn put(
        &self,
        first_party_etld: &str,
        canonical_url: &str,
        body: Arc<[u8]>,
        meta: StaticAssetMetadata,
    ) -> bool {
        if self.max_total_bytes == 0 {
            return false;
        }
        let raw_len = body.len();
        // Skip compression for already-compressed formats (images, video, woff2, wasm, etc.)
        // and store the caller's Arc<[u8]> zero-copy.
        let (stored_body, compressed) = if is_compressible_mime(&meta.content_type)
            && (MIN_COMPRESS_PAYLOAD_BYTES..=MAX_DECOMPRESSED_BYTES).contains(&raw_len)
        {
            match compress_lossless(&body) {
                Ok(c) if c.len() < raw_len => (Arc::from(c), true),
                _ => (body, false),
            }
        } else {
            (body, false)
        };

        let accounted = accounted_entry_bytes(first_party_etld, canonical_url, stored_body.len());
        let idx = static_shard_index(first_party_etld, canonical_url);
        let Ok(mut shard) = self.shards[idx].lock() else {
            return false;
        };
        if accounted > shard.max_bytes {
            return false;
        }

        let lookup = (first_party_etld, canonical_url);
        let key_ref: &dyn StaticKeyParts = &lookup;
        if let Some(old) = shard.map.remove(key_ref) {
            shard.current_bytes = shard.current_bytes.saturating_sub(old.accounted_bytes);
            self.total_bytes
                .fetch_sub(old.accounted_bytes, Ordering::Relaxed);
            self.entry_count.fetch_sub(1, Ordering::Relaxed);
        }

        while shard.current_bytes.saturating_add(accounted) > shard.max_bytes {
            let Some(freed) = shard.evict_one_sieve() else {
                break;
            };
            self.total_bytes.fetch_sub(freed, Ordering::Relaxed);
            self.entry_count.fetch_sub(1, Ordering::Relaxed);
        }
        if shard.current_bytes.saturating_add(accounted) > shard.max_bytes {
            return false;
        }

        let key = StaticCacheKey(
            Arc::<str>::from(first_party_etld),
            Arc::<str>::from(canonical_url),
        );
        let gen_id = shard.next_gen;
        shard.next_gen = shard.next_gen.wrapping_add(1).max(1);
        shard.queue.push_back((key.clone(), gen_id));
        shard.map.insert(
            key,
            SieveStaticSlot {
                body: stored_body,
                meta,
                compressed,
                accounted_bytes: accounted,
                visited: false,
                gen_id,
            },
        );
        shard.current_bytes = shard.current_bytes.saturating_add(accounted);
        self.total_bytes.fetch_add(accounted, Ordering::Relaxed);
        self.entry_count.fetch_add(1, Ordering::Relaxed);
        shard.compact_queue_if_needed();
        true
    }

    pub fn evict_etld(&self, first_party_etld: &str) -> usize {
        let mut evicted = 0usize;
        for shard_lock in self.shards.iter() {
            let Ok(mut shard) = shard_lock.lock() else {
                continue;
            };
            let mut freed_bytes = 0usize;
            let mut removed_count = 0usize;
            shard.map.retain(|StaticCacheKey(etld, _), slot| {
                if etld.as_ref() == first_party_etld {
                    freed_bytes = freed_bytes.saturating_add(slot.accounted_bytes);
                    removed_count += 1;
                    false
                } else {
                    true
                }
            });
            if removed_count > 0 {
                shard.current_bytes = shard.current_bytes.saturating_sub(freed_bytes);
                self.total_bytes.fetch_sub(freed_bytes, Ordering::Relaxed);
                self.entry_count.fetch_sub(removed_count, Ordering::Relaxed);
                shard.compact_queue_if_needed();
                evicted += removed_count;
            }
        }
        evicted
    }

    pub fn clear_all(&self) -> usize {
        let mut cleared = 0usize;
        for shard_lock in self.shards.iter() {
            let Ok(mut shard) = shard_lock.lock() else {
                continue;
            };
            let n = shard.map.len();
            if n > 0 {
                let freed = shard.current_bytes;
                shard.map.clear();
                shard.queue.clear();
                shard.current_bytes = 0;
                shard.hand = 0;
                self.total_bytes.fetch_sub(freed, Ordering::Relaxed);
                self.entry_count.fetch_sub(n, Ordering::Relaxed);
                cleared += n;
            }
        }
        cleared
    }
}

#[inline]
fn is_dynamic_cdn_path(path_lower: &str) -> bool {
    path_lower.contains("/api/")
        || path_lower.contains("/auth/")
        || path_lower.contains("/oauth")
        || path_lower.contains("/login")
        || path_lower.contains("/graphql")
        || path_lower.contains("/token")
        || path_lower.contains("/session")
        || path_lower.contains("..")
        || path_lower.contains('\\')
        || path_lower.contains("%2e%2e")
        || path_lower.contains("%2e.")
        || path_lower.contains(".%2e")
        || path_lower.contains("%2f")
        || path_lower.contains("%5c")
        || path_lower.contains("%252e")
        || path_lower.contains("%252f")
        || path_lower.contains("%255c")
        || path_lower.ends_with(".php")
        || path_lower.ends_with(".asp")
        || path_lower.ends_with(".aspx")
        || path_lower.ends_with(".jsp")
}

#[inline]
fn is_tiktok_cdn_host(host_lower: &str) -> bool {
    if !host_lower.ends_with(".com") {
        return false;
    }
    let mut labels = host_lower.split('.').rev();
    let _tld = labels.next();
    let Some(sld) = labels.next() else {
        return false;
    };
    sld.starts_with("tiktokcdn") && labels.next().is_some()
}

fn filter_query_params(query: &str, strip_keys_lower: &[&str]) -> String {
    let mut kept: Vec<&str> = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let key = pair.split_once('=').map_or(pair, |(k, _)| k);
        if strip_keys_lower
            .iter()
            .any(|strip| key.eq_ignore_ascii_case(strip))
        {
            continue;
        }
        kept.push(pair);
    }
    kept.join("&")
}

/// Canonicalizes verified immutable static-media/font/CSS CDN URLs for cross-navigation caching.
/// Returns `None` for non-matching hosts, non-HTTPS schemes, or dynamic API/script/auth paths.
pub fn canonicalize_static_cdn_url(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let rest = if trimmed.len() >= 8 && trimmed.as_bytes()[..8].eq_ignore_ascii_case(b"https://") {
        &trimmed[8..]
    } else {
        return None;
    };
    let without_frag = rest.split('#').next().unwrap_or(rest);
    let (authority_path, query_opt) = match without_frag.split_once('?') {
        Some((ap, q)) => (ap, Some(q)),
        None => (without_frag, None),
    };
    let (authority, path) = authority_path.split_once('/')?;
    if path.is_empty()
        || authority.contains('\\')
        || authority.starts_with('[')
        || validate_url_authority(authority).is_err()
    {
        return None;
    }
    let (host_raw, port_opt) = if let Some((h, p)) = authority.split_once(':') {
        let port = if p.is_empty() {
            None
        } else {
            let parsed = p.parse::<u16>().ok().filter(|&v| v > 0)?;
            if parsed == 443 {
                None
            } else {
                Some(parsed)
            }
        };
        (h, port)
    } else {
        (authority, None)
    };
    let host_lower = host_raw.to_ascii_lowercase();
    let canonical_authority = match port_opt {
        Some(port) => format!("{host_lower}:{port}"),
        None => host_lower.clone(),
    };
    let full_path = format!("/{path}");
    let path_lower = full_path.to_ascii_lowercase();
    if is_dynamic_cdn_path(&path_lower) {
        return None;
    }

    let kept_query = if host_lower == "i.ytimg.com" {
        // Strictly match /vi/<id>/<variant>
        let after_vi = full_path.strip_prefix("/vi/")?;
        let mut segs = after_vi.split('/');
        let vid = segs.next()?;
        let variant = segs.next()?;
        if vid.is_empty() || variant.is_empty() || segs.next().is_some() {
            return None;
        }
        query_opt
            .map(|q| filter_query_params(q, &["sqp", "rs"]))
            .unwrap_or_default()
    } else if host_lower == "yt3.ggpht.com" {
        query_opt
            .map(|q| {
                filter_query_params(
                    q,
                    &[
                        "sqp",
                        "rs",
                        "x-expires",
                        "x-signature",
                        "sig",
                        "signature",
                        "expires",
                        "cache",
                        "cb",
                    ],
                )
            })
            .unwrap_or_default()
    } else if is_tiktok_cdn_host(&host_lower) {
        query_opt
            .map(|q| filter_query_params(q, &["x-expires", "x-signature"]))
            .unwrap_or_default()
    } else if host_lower == "fonts.gstatic.com"
        || host_lower == "static-cdn.jtvnw.net"
        || host_lower == "abs.twimg.com"
        || host_lower == "redditstatic.com"
        || host_lower.ends_with(".redditstatic.com")
    {
        query_opt.unwrap_or("").to_string()
    } else {
        return None;
    };

    if kept_query.is_empty() {
        Some(format!("https://{canonical_authority}{full_path}"))
    } else {
        Some(format!("https://{canonical_authority}{full_path}?{kept_query}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zero_byte_entries_account_key_and_metadata_and_evict_lru() {
        let mut cache = BTreeRamAssetCache::new(200);
        assert!(cache.put("a.test", "https://a.test/1", "text/plain", vec![], 9999));
        assert!(cache.put("a.test", "https://a.test/2", "text/plain", vec![], 9999));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.stats().2, 86 * 2);

        assert!(cache.put("a.test", "https://a.test/3", "text/plain", vec![], 9999));
        assert_eq!(cache.len(), 2);
        assert!(cache.stats().2 <= 200);
        assert!(cache.get("a.test", "https://a.test/1", 100).is_none());
        assert!(cache.get("a.test", "https://a.test/2", 100).is_some());
        assert!(cache.get("a.test", "https://a.test/3", 100).is_some());

        let huge_url = format!("https://a.test/{}", "x".repeat(300));
        assert!(!cache.put("a.test", &huge_url, "text/plain", vec![], 9999));

        assert_eq!(cache.purge_first_party_partition("a.test"), 2);
        assert_eq!(cache.stats().2, 0);
        assert!(cache.is_empty());
    }

    #[test]
    fn test_lossless_compression_mime_classifier_quota_and_purge_older_than() {
        assert!(is_compressible_mime("text/html; charset=utf-8"));
        assert!(is_compressible_mime("text/css"));
        assert!(is_compressible_mime("application/javascript"));
        assert!(is_compressible_mime("application/json"));
        assert!(is_compressible_mime("image/svg+xml"));
        assert!(!is_compressible_mime("image/png"));
        assert!(!is_compressible_mime("video/mp4"));
        assert!(!is_compressible_mime("application/wasm"));

        let html = "<html><body><div class=\"card\">Singularity Browser Fast Engine</div>"
            .repeat(40)
            .into_bytes();
        let compressed = compress_lossless(&html).expect("compress");
        assert!(compressed.len() < html.len() / 2);
        let roundtrip = decompress_lossless(&compressed).expect("decompress");
        assert_eq!(roundtrip, html);

        let mut cache = BTreeRamAssetCache::with_quota_config(CacheQuotaConfig {
            ram_max_mb: 16,
            ram_only_mode: true,
            ..CacheQuotaConfig::default()
        });
        assert!(cache.quota_config().ram_only_mode);

        assert!(cache.put_with_timestamp(
            "example.com",
            "https://example.com/index.html",
            "text/html; charset=utf-8",
            html.clone(),
            1000,
            5000,
        ));
        assert!(cache.put_with_timestamp(
            "example.com",
            "https://example.com/fresh.json",
            "application/json",
            br#"{"items":["a","b","c"],"status":"ok","items_dup":["a","b","c","d","e","f","g"]}"#
                .repeat(8),
            2000,
            5000,
        ));

        let (saved_bytes, compressed_count) = cache.compression_stats();
        assert!(saved_bytes > 500);
        assert_eq!(compressed_count, 2);

        // Transparent decompression returns exact original HTML bytes
        let got = cache
            .get("example.com", "https://example.com/index.html", 1500)
            .expect("cache hit");
        assert_eq!(*got.payload, html);

        // Purge older than 1500 removes index.html (ts=1000) and keeps fresh.json (ts=2000)
        assert_eq!(cache.purge_older_than(1500), 1);
        assert_eq!(cache.len(), 1);
        assert!(cache
            .get("example.com", "https://example.com/index.html", 1500)
            .is_none());
        assert!(cache
            .get("example.com", "https://example.com/fresh.json", 2500)
            .is_some());
    }

    #[test]
    fn test_slz1_rejects_oom_header_and_literal_overflow() {
        // 8-byte header claiming 256 MiB output must fail cleanly without pre-allocating 256 MiB
        let mut bomb = Vec::from(*b"SLZ1");
        bomb.extend_from_slice(&(MAX_DECOMPRESSED_BYTES as u32).to_le_bytes());
        assert!(decompress_lossless(&bomb).is_err());

        // Literal run exceeding declared expected_len must fail immediately
        let mut lit_overflow = Vec::from(*b"SLZ1");
        lit_overflow.extend_from_slice(&2u32.to_le_bytes());
        lit_overflow.push(0x04); // 5 literal bytes
        lit_overflow.extend_from_slice(b"abcde");
        let err = decompress_lossless(&lit_overflow).unwrap_err();
        assert!(err.contains("exceeds declared output size"));
    }

    #[test]
    fn test_compressible_payload_above_max_decompressed_bytes_is_stored_uncompressed_and_retrievable()
    {
        let mut cache = BTreeRamAssetCache::new(300 * 1024 * 1024);
        let payload_len = MAX_DECOMPRESSED_BYTES + 1;
        let payload = vec![b'a'; payload_len];

        assert!(cache.put(
            "example.com",
            "https://example.com/huge.txt",
            "text/plain",
            payload,
            9999,
        ));
        assert_eq!(cache.compression_stats(), (0, 0));

        let asset = cache
            .get("example.com", "https://example.com/huge.txt", 100)
            .expect("payload > MAX_DECOMPRESSED_BYTES must be retrievable");
        assert_eq!(asset.payload.len(), payload_len);
        assert_eq!(asset.payload[0], b'a');
        assert_eq!(asset.payload[payload_len - 1], b'a');
        assert_eq!(cache.stats().0, 1);
        assert_eq!(cache.len(), 1);

        drop(asset);
        drop(cache);
    }

    #[test]
    fn test_corrupted_compressed_entry_is_evicted_on_get_without_mru_promotion() {
        let mut cache = BTreeRamAssetCache::new(1024 * 1024);
        let html = "<html><body>Singularity Cache Entry</body></html>"
            .repeat(10)
            .into_bytes();
        assert!(cache.put(
            "example.com",
            "https://example.com/corrupt.html",
            "text/html",
            html,
            9999,
        ));
        assert_eq!(cache.len(), 1);
        assert!(cache.stats().2 > 0);

        // Corrupt the stored SLZ1 header in place (preserving payload byte length so accounting stays exact)
        let entry = cache
            .index
            .get_mut("example.com")
            .and_then(|p| p.get_mut("https://example.com/corrupt.html"))
            .expect("entry present");
        assert!(entry.compressed);
        let mut bad_bytes = (*entry.asset.payload).clone();
        bad_bytes[0..4].copy_from_slice(b"XXXX");
        entry.asset.payload = Arc::new(bad_bytes);

        let seq_before = cache.access_seq;
        assert!(cache
            .get("example.com", "https://example.com/corrupt.html", 100)
            .is_none());
        assert_eq!(cache.stats().0, 0);
        assert_eq!(cache.stats().1, 1);
        assert_eq!(cache.stats().2, 0);
        assert!(cache.is_empty());
        assert!(cache.lru_order.is_empty());
        assert!(cache.index.is_empty());
        assert_eq!(cache.access_seq, seq_before);
    }

    #[test]
    fn test_lru_eviction_5000_insertions_quota_shrink_and_exact_order() {
        // 1. Exact LRU ordering with promotion via get()
        let entry_size = accounted_entry_bytes("p.test", "https://p.test/k0", 100);
        let mut lru = BTreeRamAssetCache::new(entry_size * 3);
        assert!(lru.put("p.test", "https://p.test/k0", "application/octet-stream", vec![0; 100], 9999));
        assert!(lru.put("p.test", "https://p.test/k1", "application/octet-stream", vec![1; 100], 9999));
        assert!(lru.put("p.test", "https://p.test/k2", "application/octet-stream", vec![2; 100], 9999));
        // Promote k0 to MRU; now LRU order is k1, k2, k0
        assert!(lru.get("p.test", "https://p.test/k0", 100).is_some());
        assert!(lru.put("p.test", "https://p.test/k3", "application/octet-stream", vec![3; 100], 9999));
        assert_eq!(lru.len(), 3);
        assert_eq!(lru.lru_order.len(), 3);
        assert!(lru.get("p.test", "https://p.test/k1", 100).is_none());
        assert!(lru.get("p.test", "https://p.test/k0", 100).is_some());
        assert!(lru.get("p.test", "https://p.test/k2", 100).is_some());
        assert!(lru.get("p.test", "https://p.test/k3", 100).is_some());

        // 2. 5,000+ continuous insertions under tight capacity with LRU evictions
        let cap = 256 * 1024;
        let mut cache = BTreeRamAssetCache::new(cap);
        for i in 0..5_500usize {
            let etld = format!("site-{}.test", i % 16);
            let url = format!("https://site-{}.test/asset/{}", i % 16, i);
            let payload = vec![(i & 0xFF) as u8; 512];
            assert!(cache.put(&etld, &url, "application/octet-stream", payload, 999_999));
            assert!(cache.stats().2 <= cap);
        }
        assert!(!cache.is_empty());
        let index_total: usize = cache.index.values().map(BTreeMap::len).sum();
        assert_eq!(cache.len(), index_total);
        assert_eq!(cache.len(), cache.lru_order.len());
        // Oldest entry must be evicted, newest must be present
        assert!(cache.get("site-0.test", "https://site-0.test/asset/0", 100).is_none());
        let last_i = 5_499usize;
        let last_etld = format!("site-{}.test", last_i % 16);
        let last_url = format!("https://site-{}.test/asset/{}", last_i % 16, last_i);
        assert!(cache.get(&last_etld, &last_url, 100).is_some());

        // 3. set_quota_config dividing capacity by 4 (4 MiB -> 1 MiB)
        let mut qcache = BTreeRamAssetCache::with_quota_config(CacheQuotaConfig {
            ram_max_mb: 4,
            ..CacheQuotaConfig::default()
        });
        for i in 0..600usize {
            let etld = format!("q-{}.test", i % 8);
            let url = format!("https://q-{}.test/blob/{}", i % 8, i);
            assert!(qcache.put(&etld, &url, "application/octet-stream", vec![0xAB; 4096], 999_999));
        }
        assert!(qcache.stats().2 > 2 * 1024 * 1024);
        qcache.set_quota_config(CacheQuotaConfig {
            ram_max_mb: 1,
            ..CacheQuotaConfig::default()
        });
        assert!(qcache.stats().2 <= 1024 * 1024);
        let qindex_total: usize = qcache.index.values().map(BTreeMap::len).sum();
        assert_eq!(qcache.len(), qindex_total);
        assert_eq!(qcache.len(), qcache.lru_order.len());
        // Most recent entry survived shrink, earliest evicted
        assert!(qcache.get("q-0.test", "https://q-0.test/blob/0", 100).is_none());
        assert!(qcache.get("q-7.test", "https://q-7.test/blob/599", 100).is_some());

        // Fast-reject oversized non-compressible payload without touching existing entries
        let len_before = qcache.len();
        let bytes_before = qcache.stats().2;
        assert!(!qcache.put(
            "huge.test",
            "https://huge.test/video.mp4",
            "video/mp4",
            vec![0xCD; 2 * 1024 * 1024],
            999_999,
        ));
        assert_eq!(qcache.len(), len_before);
        assert_eq!(qcache.stats().2, bytes_before);
    }

    #[test]
    fn test_slz1_decompress_overlapping_and_non_overlapping_backrefs() {
        // Manually construct SLZ1 streams testing dist == 1, dist == 2, dist == 3 (overlapping),
        // and dist >= lz_len (non-overlapping).
        let build_stream = |expected_len: u32, ops: &[u8]| -> Vec<u8> {
            let mut v = Vec::from(*b"SLZ1");
            v.extend_from_slice(&expected_len.to_le_bytes());
            v.extend_from_slice(ops);
            v
        };

        // dist = 1, lz_len = 20 (tag = 0xC0 | (20 - 4) = 0xD0)
        let s1 = build_stream(21, &[0x00, b'Z', 0xD0, 0x01, 0x00]);
        assert_eq!(decompress_lossless(&s1).unwrap(), vec![b'Z'; 21]);

        // dist = 2, lz_len = 15 (tag = 0xC0 | (15 - 4) = 0xCB) -> "AB" + 15 bytes = "ABABABABABABABABA"
        let s2 = build_stream(17, &[0x01, b'A', b'B', 0xCB, 0x02, 0x00]);
        assert_eq!(decompress_lossless(&s2).unwrap(), b"ABABABABABABABABA");

        // dist = 3, lz_len = 10 (tag = 0xC0 | (10 - 4) = 0xC6) -> "XYZ" + "XYZXYZXYZX"
        let s3 = build_stream(13, &[0x02, b'X', b'Y', b'Z', 0xC6, 0x03, 0x00]);
        assert_eq!(decompress_lossless(&s3).unwrap(), b"XYZXYZXYZXYZX");

        // non-overlapping: dist = 8, lz_len = 6 (tag = 0xC0 | (6 - 4) = 0xC2)
        let s4 = build_stream(
            14,
            &[0x07, b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7', 0xC2, 0x08, 0x00],
        );
        assert_eq!(decompress_lossless(&s4).unwrap(), b"01234567012345");

        // Round-trip through compress_lossless with repeating 2-byte, 3-byte, and >128-byte literal runs
        let mut mixed = Vec::new();
        for i in 0..300u16 {
            mixed.push(((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8);
        }
        mixed.extend_from_slice(&b"ab".repeat(40));
        mixed.extend_from_slice(&b"123".repeat(30));
        mixed.extend_from_slice(b"Singularity-LZ77-Test-Pattern-");
        mixed.extend_from_slice(b"Singularity-LZ77-Test-Pattern-");
        let encoded = compress_lossless(&mixed).expect("compress");
        assert_eq!(decompress_lossless(&encoded).unwrap(), mixed);
    }

    #[test]
    fn test_zero_capacity_reclaim_purge_expired_and_pressure_reactor() {
        let mut zero = BTreeRamAssetCache::new(0);
        assert!(!zero.put("a.test", "https://a.test/x", "text/plain", vec![1], 9999));
        assert!(zero.is_empty());
        assert_eq!(zero.reclaim_bytes(1024), (0, 0));

        let mut cache = BTreeRamAssetCache::new(64 * 1024);
        for i in 0..8u64 {
            assert!(cache.put(
                "site.test",
                &format!("https://site.test/item/{}", i),
                "application/octet-stream",
                vec![i as u8; 1024],
                100 + i * 10,
            ));
        }
        assert_eq!(cache.purge_expired(125), 3); // expires 100, 110, 120
        assert_eq!(cache.len(), 5);

        let reaction =
            cache.on_memory_pressure(MemoryPressureLevel::Critical, AdaptiveMemoryMode::Balanced);
        assert!(reaction.reclaimed_bytes > 0);
        assert!(reaction.evicted_items >= 3);
        assert!(cache.len() <= 2);

        let snap = cache.health_snapshot();
        assert_eq!(snap.subsystem, "btree_ram_asset_cache");
        assert_eq!(snap.item_count, cache.len());
        let remaining = cache.len();
        assert_eq!(cache.clear(), remaining);
        assert!(cache.is_empty());
    }

    #[test]
    fn test_canonicalize_static_cdn_url() {
        // i.ytimg.com/vi/<id>/<variant> strips sqp and rs
        assert_eq!(
            canonicalize_static_cdn_url(
                "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg?sqp=-oaymwEc&rs=AOn4CL&keep=1#frag"
            )
            .as_deref(),
            Some("https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg?keep=1")
        );
        assert_eq!(
            canonicalize_static_cdn_url(
                "https://i.ytimg.com/vi/dQw4w9WgXcQ/maxresdefault.jpg?sqp=abc&rs=xyz"
            )
            .as_deref(),
            Some("https://i.ytimg.com/vi/dQw4w9WgXcQ/maxresdefault.jpg")
        );
        // yt3.ggpht.com preserves size tokens, strips volatile signature/cache params
        assert_eq!(
            canonicalize_static_cdn_url(
                "https://yt3.ggpht.com/abc=s88-c-k-c0x00ffffff-no-rj?sig=123&sqp=zzz"
            )
            .as_deref(),
            Some("https://yt3.ggpht.com/abc=s88-c-k-c0x00ffffff-no-rj")
        );
        // *.tiktokcdn*.com strips x-expires / x-signature
        assert_eq!(
            canonicalize_static_cdn_url(
                "https://p16-sign-sg.tiktokcdn.com/tos-alisg/img~tplv-crop.webp?x-expires=999&x-signature=abc&lk3s=1"
            )
            .as_deref(),
            Some("https://p16-sign-sg.tiktokcdn.com/tos-alisg/img~tplv-crop.webp?lk3s=1")
        );
        assert_eq!(
            canonicalize_static_cdn_url(
                "https://p16-sign-va.tiktokcdn-us.com/img.avif?X-Expires=10&X-Signature=zz"
            )
            .as_deref(),
            Some("https://p16-sign-va.tiktokcdn-us.com/img.avif")
        );
        // Other immutable CDNs
        assert_eq!(
            canonicalize_static_cdn_url("https://fonts.gstatic.com/s/inter/v18/font.woff2").as_deref(),
            Some("https://fonts.gstatic.com/s/inter/v18/font.woff2")
        );
        assert_eq!(
            canonicalize_static_cdn_url("https://static-cdn.jtvnw.net/emoticons/v2/123/default/dark/2.0").as_deref(),
            Some("https://static-cdn.jtvnw.net/emoticons/v2/123/default/dark/2.0")
        );
        assert_eq!(
            canonicalize_static_cdn_url("https://abs.twimg.com/sticky/default_profile_images/default.png").as_deref(),
            Some("https://abs.twimg.com/sticky/default_profile_images/default.png")
        );
        assert_eq!(
            canonicalize_static_cdn_url("https://www.redditstatic.com/desktop2x/img/logo.png").as_deref(),
            Some("https://www.redditstatic.com/desktop2x/img/logo.png")
        );
        assert_eq!(
            canonicalize_static_cdn_url("https://redditstatic.com/avatars/avatar.png").as_deref(),
            Some("https://redditstatic.com/avatars/avatar.png")
        );
        // Dynamic / non-matching URLs return None
        assert!(canonicalize_static_cdn_url("https://example.com/static/a.png").is_none());
        assert!(canonicalize_static_cdn_url("https://fonts.gstatic.com/api/auth/token").is_none());
        assert!(canonicalize_static_cdn_url("https://i.ytimg.com/other/path.jpg").is_none());
        assert!(canonicalize_static_cdn_url("http://fonts.gstatic.com/s/a.woff2").is_none());
    }

    #[test]
    fn test_sharded_static_asset_cache_partitioning_eviction_and_clear() {
        let cache = ShardedStaticAssetCache::new(64 * 1024);
        let mk_meta = |ct: &str, created: u64, ttl: u64| StaticAssetMetadata {
            content_type: Arc::from(ct),
            etag: Some(Arc::from("\"v1\"")),
            cache_control: Some(Arc::from("public, max-age=3600, immutable")),
            acao: Some(Arc::from("*")),
            corp: Some(Arc::from("cross-origin")),
            status_code: 200,
            created_unix: created,
            ttl_secs: ttl,
        };

        let body: Arc<[u8]> = Arc::from(vec![0xABu8; 512]);
        let url = "https://fonts.gstatic.com/s/inter/v18/a.woff2";
        assert!(cache.put("a.test", url, Arc::clone(&body), mk_meta("font/woff2", 100, 600)));
        assert_eq!(cache.entry_count(), 1);
        assert!(cache.total_bytes() >= 512);

        // Partition isolation: b.test must NOT read a.test's entry
        assert!(cache.get("b.test", url, 150).is_none());
        let hit = cache.get("a.test", url, 150).expect("hit for a.test");
        assert_eq!(hit.body.as_ref(), body.as_ref());
        assert!(Arc::ptr_eq(&hit.body, &body)); // zero-copy for already-compressed woff2
        assert_eq!(hit.meta.status_code, 200);
        // Expired entry is evicted on get
        assert!(cache.get("a.test", url, 800).is_none());
        assert_eq!(cache.entry_count(), 0);

        // evict_etld only drops matching partition
        assert!(cache.put("a.test", "https://fonts.gstatic.com/1.woff2", Arc::clone(&body), mk_meta("font/woff2", 100, 600)));
        assert!(cache.put("b.test", "https://fonts.gstatic.com/1.woff2", Arc::clone(&body), mk_meta("font/woff2", 100, 600)));
        assert_eq!(cache.evict_etld("a.test"), 1);
        assert_eq!(cache.entry_count(), 1);
        assert!(cache.get("b.test", "https://fonts.gstatic.com/1.woff2", 150).is_some());

        // SIEVE capacity eviction under tight shard budget (256B/shard fits 1 entry, forces eviction)
        let small = ShardedStaticAssetCache::new(64 * 256);
        let mut accepted = 0usize;
        for i in 0..200usize {
            let u = format!("https://fonts.gstatic.com/s/f{i}.woff2");
            let b: Arc<[u8]> = Arc::from(vec![i as u8; 64]);
            if small.put("s.test", &u, b, mk_meta("font/woff2", 100, 600)) {
                accepted += 1;
            }
        }
        assert_eq!(accepted, 200);
        assert!(small.total_bytes() <= 64 * 256);
        assert!(small.entry_count() < 200);

        // clear_all wipes everything
        assert!(small.clear_all() > 0);
        assert_eq!(small.entry_count(), 0);
        assert_eq!(small.total_bytes(), 0);
    }
}
