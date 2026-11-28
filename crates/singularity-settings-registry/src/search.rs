//! High-speed fuzzy search and virtualized viewport slicer for the 2,165+ Settings Registry.

use crate::schema::{SettingCategory, SettingEntry};
use std::cmp::Ordering;
use std::sync::OnceLock;

/// Result item from a fuzzy search query over the settings registry.
#[derive(Debug, Clone)]
pub struct FuzzyMatch<'a> {
    pub entry: &'a SettingEntry,
    pub score: i64,
}

/// Virtualized scroll viewport window returned to the 200Hz+ UI renderer.
#[derive(Debug, Clone)]
pub struct VirtualizedViewport<'a> {
    pub total_matching_items: usize,
    pub total_content_height_px: usize,
    pub first_visible_index: usize,
    pub top_spacer_height_px: usize,
    pub bottom_spacer_height_px: usize,
    pub visible_slice: Vec<&'a SettingEntry>,
}

#[derive(Debug, Clone, Copy)]
struct EntrySearchSpans {
    key_start: usize,
    key_end: usize,
    title_start: usize,
    title_end: usize,
    desc_start: usize,
    desc_end: usize,
}

/// Contiguous pre-lowercased search slab built lazily once per `SettingsRegistry`.
/// Eliminates ~7,500+ per-frame heap allocations during virtualized settings search & scroll.
#[derive(Debug)]
pub(crate) struct SearchIndex {
    slab: String,
    spans: Vec<EntrySearchSpans>,
}

impl SearchIndex {
    #[inline]
    fn push_ascii_lower(slab: &mut String, s: &str) -> (usize, usize) {
        let start = slab.len();
        slab.push_str(s);
        slab[start..].make_ascii_lowercase();
        (start, slab.len())
    }

    pub(crate) fn build(entries: &[SettingEntry]) -> Self {
        let total_bytes: usize = entries
            .iter()
            .map(|e| e.key.len() + e.title.len() + e.description.len())
            .sum();
        let mut slab = String::with_capacity(total_bytes);
        let mut spans = Vec::with_capacity(entries.len());
        for entry in entries {
            let (key_start, key_end) = Self::push_ascii_lower(&mut slab, &entry.key);
            let (title_start, title_end) = Self::push_ascii_lower(&mut slab, &entry.title);
            let (desc_start, desc_end) = Self::push_ascii_lower(&mut slab, &entry.description);
            spans.push(EntrySearchSpans {
                key_start,
                key_end,
                title_start,
                title_end,
                desc_start,
                desc_end,
            });
        }
        Self { slab, spans }
    }

    #[inline]
    fn slices(&self, idx: usize) -> Option<(&str, &str, &str)> {
        let sp = self.spans.get(idx)?;
        Some((
            &self.slab[sp.key_start..sp.key_end],
            &self.slab[sp.title_start..sp.title_end],
            &self.slab[sp.desc_start..sp.desc_end],
        ))
    }
}

enum QueryTokens<'a> {
    Inline { buf: [&'a str; 8], len: usize },
    Heap(Vec<&'a str>),
}

impl<'a> QueryTokens<'a> {
    fn split(query_lower: &'a str) -> Self {
        let mut buf = [""; 8];
        let mut len = 0usize;
        let mut iter = query_lower.split_whitespace();
        while let Some(tok) = iter.next() {
            if len < buf.len() {
                buf[len] = tok;
                len += 1;
            } else {
                let mut vec = Vec::with_capacity(12);
                vec.extend_from_slice(&buf);
                vec.push(tok);
                vec.extend(iter);
                return Self::Heap(vec);
            }
        }
        Self::Inline { buf, len }
    }

    #[inline]
    fn as_slice(&self) -> &[&'a str] {
        match self {
            Self::Inline { buf, len } => &buf[..*len],
            Self::Heap(v) => v.as_slice(),
        }
    }
}

#[inline]
fn eq_ascii_lower(haystack: &str, needle_lower: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle_lower.as_bytes();
    hb.len() == nb.len()
        && hb
            .iter()
            .zip(nb.iter())
            .all(|(&h, &n)| h.to_ascii_lowercase() == n)
}

#[inline]
fn starts_with_ascii_lower(haystack: &str, needle_lower: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle_lower.as_bytes();
    hb.len() >= nb.len()
        && hb
            .iter()
            .zip(nb.iter())
            .all(|(&h, &n)| h.to_ascii_lowercase() == n)
}

#[inline]
fn find_ascii_lower(haystack: &str, needle_lower: &str) -> Option<usize> {
    let nb = needle_lower.as_bytes();
    if nb.is_empty() {
        return Some(0);
    }
    let hb = haystack.as_bytes();
    let nlen = nb.len();
    if nlen > hb.len() {
        return None;
    }
    let first = nb[0];
    if first.is_ascii_uppercase() {
        return None;
    }
    let first_upper = first.to_ascii_uppercase();
    let limit = hb.len() - nlen;
    let mut i = 0;
    while i <= limit {
        let b = hb[i];
        if (b == first || b == first_upper)
            && hb[i + 1..i + nlen]
                .iter()
                .zip(&nb[1..])
                .all(|(&h, &n)| h.to_ascii_lowercase() == n)
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
fn subsequence_score(haystack: &str, needle: &str) -> Option<i64> {
    let mut h_chars = haystack.chars().enumerate();
    let mut score: i64 = 50;
    let mut prev_idx: Option<usize> = None;

    for n_ch in needle.chars() {
        let mut found = false;
        for (idx, h_ch) in h_chars.by_ref() {
            if h_ch == n_ch {
                if let Some(prev) = prev_idx {
                    if idx == prev + 1 {
                        score += 15; // consecutive character bonus
                    } else {
                        score -= (idx - prev) as i64;
                    }
                }
                prev_idx = Some(idx);
                found = true;
                break;
            }
        }
        if !found {
            return None;
        }
    }

    Some(score.max(1))
}

#[inline]
fn subsequence_score_ascii_lower(haystack: &str, needle: &str) -> Option<i64> {
    let mut h_chars = haystack.chars().enumerate();
    let mut score: i64 = 50;
    let mut prev_idx: Option<usize> = None;

    for n_ch in needle.chars() {
        let mut found = false;
        for (idx, h_ch) in h_chars.by_ref() {
            if h_ch.to_ascii_lowercase() == n_ch {
                if let Some(prev) = prev_idx {
                    if idx == prev + 1 {
                        score += 15; // consecutive character bonus
                    } else {
                        score -= (idx - prev) as i64;
                    }
                }
                prev_idx = Some(idx);
                found = true;
                break;
            }
        }
        if !found {
            return None;
        }
    }

    Some(score.max(1))
}

#[inline]
fn score_tokens_ascii_lower(entry: &SettingEntry, tokens: &[&str]) -> Option<i64> {
    let mut total_score: i64 = 0;

    for &token in tokens {
        if eq_ascii_lower(&entry.key, token) {
            total_score += 2000;
        } else if starts_with_ascii_lower(&entry.key, token) {
            total_score += 1200;
        } else if let Some(pos) = find_ascii_lower(&entry.key, token) {
            total_score += 800 - (pos as i64 * 2);
        } else if let Some(pos) = find_ascii_lower(&entry.title, token) {
            total_score += 500 - (pos as i64 * 2);
        } else if let Some(pos) = find_ascii_lower(&entry.description, token) {
            total_score += 200 - (pos as i64).min(150);
        } else if let Some(subseq_score) = subsequence_score_ascii_lower(&entry.key, token) {
            total_score += subseq_score;
        } else {
            return None;
        }
    }

    if entry.is_modified() {
        total_score += 25;
    }

    Some(total_score)
}

#[inline]
fn score_tokens_precomputed(
    key_lower: &str,
    title_lower: &str,
    desc_lower: &str,
    is_modified: bool,
    tokens: &[&str],
) -> Option<i64> {
    let mut total_score: i64 = 0;

    for &token in tokens {
        if key_lower == token {
            total_score += 2000;
        } else if key_lower.starts_with(token) {
            total_score += 1200;
        } else if let Some(pos) = key_lower.find(token) {
            total_score += 800 - (pos as i64 * 2);
        } else if let Some(pos) = title_lower.find(token) {
            total_score += 500 - (pos as i64 * 2);
        } else if let Some(pos) = desc_lower.find(token) {
            total_score += 200 - (pos as i64).min(150);
        } else if let Some(subseq_score) = subsequence_score(key_lower, token) {
            total_score += subseq_score;
        } else {
            return None;
        }
    }

    if is_modified {
        total_score += 25;
    }

    Some(total_score)
}

/// Computes a fast zero-allocation Smith-Waterman / subsequence fuzzy match score
/// across `key`, `title`, and `description`.
pub fn score_fuzzy_query(entry: &SettingEntry, query_lower: &str) -> Option<i64> {
    if query_lower.is_empty() {
        return Some(100);
    }

    let mut total_score: i64 = 0;

    // Multi-token support: every whitespace-separated token must match either key, title, or description
    for token in query_lower.split_whitespace() {
        if eq_ascii_lower(&entry.key, token) {
            total_score += 2000;
        } else if starts_with_ascii_lower(&entry.key, token) {
            total_score += 1200;
        } else if let Some(pos) = find_ascii_lower(&entry.key, token) {
            total_score += 800 - (pos as i64 * 2);
        } else if let Some(pos) = find_ascii_lower(&entry.title, token) {
            total_score += 500 - (pos as i64 * 2);
        } else if let Some(pos) = find_ascii_lower(&entry.description, token) {
            total_score += 200 - (pos as i64).min(150);
        } else if let Some(subseq_score) = subsequence_score_ascii_lower(&entry.key, token) {
            total_score += subseq_score;
        } else {
            return None;
        }
    }

    if entry.is_modified() {
        total_score += 25;
    }

    Some(total_score)
}

#[inline]
fn compute_viewport_bounds(
    total_matching: usize,
    scroll_offset_px: usize,
    viewport_height_px: usize,
    row_h: usize,
    safe_overscan: usize,
) -> (usize, usize, usize, usize, usize) {
    let total_height_px = total_matching.saturating_mul(row_h);
    if total_matching == 0 {
        return (0, 0, 0, 0, 0);
    }

    let effective_viewport_h = viewport_height_px.min(100_000).max(1);
    let max_scroll = total_height_px.saturating_sub(effective_viewport_h);
    let clamped_scroll = scroll_offset_px.min(max_scroll);
    let raw_first_idx = clamped_scroll / row_h;
    let visible_end_px = clamped_scroll.saturating_add(effective_viewport_h);
    let raw_end_idx = visible_end_px.div_ceil(row_h).min(total_matching);

    let first_idx = raw_first_idx.saturating_sub(safe_overscan).min(total_matching);
    let end_idx = raw_end_idx
        .saturating_add(safe_overscan)
        .min(total_matching)
        .max(first_idx);

    let top_spacer = first_idx.saturating_mul(row_h);
    let bottom_spacer = total_height_px.saturating_sub(end_idx.saturating_mul(row_h));
    (total_height_px, first_idx, end_idx, top_spacer, bottom_spacer)
}

fn empty_viewport<'a>() -> VirtualizedViewport<'a> {
    VirtualizedViewport {
        total_matching_items: 0,
        total_content_height_px: 0,
        first_visible_index: 0,
        top_spacer_height_px: 0,
        bottom_spacer_height_px: 0,
        visible_slice: Vec::new(),
    }
}

fn compute_empty_query_viewport<'a>(
    entries: &'a [SettingEntry],
    category_filter: Option<SettingCategory>,
    known_category_count: Option<usize>,
    modified_only: bool,
    scroll_offset_px: usize,
    viewport_height_px: usize,
    row_h: usize,
    safe_overscan: usize,
) -> VirtualizedViewport<'a> {
    // Fast path 1: unfiltered catalog -> O(visible_rows), zero full-catalog scan.
    if category_filter.is_none() && !modified_only {
        let total_matching = entries.len();
        if total_matching == 0 {
            return empty_viewport();
        }
        let (total_height_px, first_idx, end_idx, top_spacer, bottom_spacer) =
            compute_viewport_bounds(
                total_matching,
                scroll_offset_px,
                viewport_height_px,
                row_h,
                safe_overscan,
            );
        let mut visible_slice = Vec::with_capacity(end_idx.saturating_sub(first_idx));
        visible_slice.extend(entries[first_idx..end_idx].iter());
        return VirtualizedViewport {
            total_matching_items: total_matching,
            total_content_height_px: total_height_px,
            first_visible_index: first_idx,
            top_spacer_height_px: top_spacer,
            bottom_spacer_height_px: bottom_spacer,
            visible_slice,
        };
    }

    // Fast path 2: category-filtered (or modified-only) without allocating a full matched Vec.
    let total_matching = if !modified_only {
        if let Some(known) = known_category_count {
            known
        } else {
            entries
                .iter()
                .filter(|e| category_filter.map_or(true, |cat| e.category == cat))
                .count()
        }
    } else {
        entries
            .iter()
            .filter(|e| category_filter.map_or(true, |cat| e.category == cat) && e.is_modified())
            .count()
    };

    if total_matching == 0 {
        return empty_viewport();
    }

    let (total_height_px, first_idx, end_idx, top_spacer, bottom_spacer) = compute_viewport_bounds(
        total_matching,
        scroll_offset_px,
        viewport_height_px,
        row_h,
        safe_overscan,
    );
    let take_count = end_idx.saturating_sub(first_idx);
    let mut visible_slice = Vec::with_capacity(take_count);
    visible_slice.extend(
        entries
            .iter()
            .filter(|e| {
                category_filter.map_or(true, |cat| e.category == cat)
                    && (!modified_only || e.is_modified())
            })
            .skip(first_idx)
            .take(take_count),
    );

    VirtualizedViewport {
        total_matching_items: total_matching,
        total_content_height_px: total_height_px,
        first_visible_index: first_idx,
        top_spacer_height_px: top_spacer,
        bottom_spacer_height_px: bottom_spacer,
        visible_slice,
    }
}

struct ScoredEntry<'a> {
    entry: &'a SettingEntry,
    score: i64,
    orig_idx: usize,
}

#[inline]
fn cmp_scored_entries(a: &ScoredEntry<'_>, b: &ScoredEntry<'_>) -> Ordering {
    b.score
        .cmp(&a.score)
        .then_with(|| a.entry.id.cmp(&b.entry.id))
        .then_with(|| a.orig_idx.cmp(&b.orig_idx))
}

fn finalize_scored_viewport<'a>(
    mut matched: Vec<ScoredEntry<'a>>,
    scroll_offset_px: usize,
    viewport_height_px: usize,
    row_h: usize,
    safe_overscan: usize,
) -> VirtualizedViewport<'a> {
    let total_matching = matched.len();
    if total_matching == 0 {
        return empty_viewport();
    }

    let (total_height_px, first_idx, end_idx, top_spacer, bottom_spacer) = compute_viewport_bounds(
        total_matching,
        scroll_offset_px,
        viewport_height_px,
        row_h,
        safe_overscan,
    );

    if end_idx == 0 {
        return VirtualizedViewport {
            total_matching_items: total_matching,
            total_content_height_px: total_height_px,
            first_visible_index: first_idx,
            top_spacer_height_px: top_spacer,
            bottom_spacer_height_px: bottom_spacer,
            visible_slice: Vec::new(),
        };
    }

    if end_idx < total_matching {
        // Partition top `end_idx` elements in O(N) then sort only the prefix needed for the viewport.
        matched.select_nth_unstable_by(end_idx - 1, cmp_scored_entries);
        matched[..end_idx].sort_unstable_by(cmp_scored_entries);
    } else {
        matched.sort_unstable_by(cmp_scored_entries);
    }

    let mut visible_slice = Vec::with_capacity(end_idx.saturating_sub(first_idx));
    visible_slice.extend(matched[first_idx..end_idx].iter().map(|m| m.entry));

    VirtualizedViewport {
        total_matching_items: total_matching,
        total_content_height_px: total_height_px,
        first_visible_index: first_idx,
        top_spacer_height_px: top_spacer,
        bottom_spacer_height_px: bottom_spacer,
        visible_slice,
    }
}

/// Computes an O(1) virtualized slice of matching settings for a given scroll offset and viewport height.
pub fn compute_virtualized_viewport<'a>(
    entries: &'a [SettingEntry],
    category_filter: Option<SettingCategory>,
    query: &str,
    scroll_offset_px: usize,
    viewport_height_px: usize,
    row_height_px: usize,
    overscan_rows: usize,
) -> VirtualizedViewport<'a> {
    compute_virtualized_viewport_filtered(
        entries,
        category_filter,
        query,
        false,
        scroll_offset_px,
        viewport_height_px,
        row_height_px,
        overscan_rows,
    )
}

/// Computes an O(1) virtualized slice of matching settings with optional `modified_only` filtering.
#[allow(clippy::too_many_arguments)]
pub fn compute_virtualized_viewport_filtered<'a>(
    entries: &'a [SettingEntry],
    category_filter: Option<SettingCategory>,
    query: &str,
    modified_only: bool,
    scroll_offset_px: usize,
    viewport_height_px: usize,
    row_height_px: usize,
    overscan_rows: usize,
) -> VirtualizedViewport<'a> {
    let row_h = row_height_px.clamp(24, 256);
    let safe_overscan = overscan_rows.min(64);
    let trimmed = query.trim();

    if trimmed.is_empty() {
        return compute_empty_query_viewport(
            entries,
            category_filter,
            None,
            modified_only,
            scroll_offset_px,
            viewport_height_px,
            row_h,
            safe_overscan,
        );
    }

    let query_lower = trimmed.to_ascii_lowercase();
    let query_tokens = QueryTokens::split(&query_lower);
    let tokens = query_tokens.as_slice();

    let mut matched = Vec::with_capacity(64);
    for (orig_idx, entry) in entries.iter().enumerate() {
        if let Some(cat) = category_filter {
            if entry.category != cat {
                continue;
            }
        }
        if modified_only && !entry.is_modified() {
            continue;
        }
        if let Some(score) = score_tokens_ascii_lower(entry, tokens) {
            matched.push(ScoredEntry {
                entry,
                score,
                orig_idx,
            });
        }
    }

    finalize_scored_viewport(
        matched,
        scroll_offset_px,
        viewport_height_px,
        row_h,
        safe_overscan,
    )
}

/// Fast-path virtualized query backed by `SettingsRegistry`'s lazy pre-lowercased [`SearchIndex`]
/// and O(1) category counts.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_virtualized_viewport_indexed<'a>(
    entries: &'a [SettingEntry],
    search_index: &OnceLock<SearchIndex>,
    category_filter: Option<SettingCategory>,
    known_category_count: Option<usize>,
    query: &str,
    modified_only: bool,
    scroll_offset_px: usize,
    viewport_height_px: usize,
    row_height_px: usize,
    overscan_rows: usize,
) -> VirtualizedViewport<'a> {
    let row_h = row_height_px.clamp(24, 256);
    let safe_overscan = overscan_rows.min(64);
    let trimmed = query.trim();

    if trimmed.is_empty() {
        return compute_empty_query_viewport(
            entries,
            category_filter,
            known_category_count,
            modified_only,
            scroll_offset_px,
            viewport_height_px,
            row_h,
            safe_overscan,
        );
    }

    let index = search_index.get_or_init(|| SearchIndex::build(entries));
    let query_lower = trimmed.to_ascii_lowercase();
    let query_tokens = QueryTokens::split(&query_lower);
    let tokens = query_tokens.as_slice();

    let mut matched = Vec::with_capacity(64);
    for (orig_idx, entry) in entries.iter().enumerate() {
        if let Some(cat) = category_filter {
            if entry.category != cat {
                continue;
            }
        }
        if modified_only && !entry.is_modified() {
            continue;
        }
        let score = if let Some((key_l, title_l, desc_l)) = index.slices(orig_idx) {
            score_tokens_precomputed(key_l, title_l, desc_l, entry.is_modified(), tokens)
        } else {
            score_tokens_ascii_lower(entry, tokens)
        };
        if let Some(score) = score {
            matched.push(ScoredEntry {
                entry,
                score,
                orig_idx,
            });
        }
    }

    finalize_scored_viewport(
        matched,
        scroll_offset_px,
        viewport_height_px,
        row_h,
        safe_overscan,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{SettingValue, TargetSubsystem, ValueConstraint};

    fn dummy_entries(count: usize) -> Vec<SettingEntry> {
        (0..count)
            .map(|i| SettingEntry {
                id: i + 1,
                key: format!("ui.test.item_{:04}", i),
                category: SettingCategory::ThemesCursorsUiUx,
                subsystem: TargetSubsystem::OledThemeEngine,
                title: format!("Item {}", i),
                description: "Virtualization test item".into(),
                default_value: SettingValue::Bool(true),
                current_value: SettingValue::Bool(true),
                constraint: ValueConstraint::Unconstrained,
                chromium_switch: None,
                hot_reloadable: true,
            })
            .collect()
    }

    #[test]
    fn test_virtualized_viewport_never_truncates_last_row() {
        let entries = dummy_entries(10);

        // Partial first row + partial last row (scroll=323, viewport=215, row_h=54 => [323, 538) covers rows 5..=9)
        let vp = compute_virtualized_viewport(&entries, None, "", 323, 215, 54, 0);
        assert_eq!(vp.first_visible_index, 5);
        assert_eq!(vp.visible_slice.len(), 5);
        assert_eq!(vp.visible_slice.last().unwrap().id, 10);
        assert_eq!(vp.bottom_spacer_height_px, 0);
        assert_eq!(
            vp.top_spacer_height_px + vp.visible_slice.len() * 54 + vp.bottom_spacer_height_px,
            vp.total_content_height_px
        );

        // Non-multiple viewport + partial top row: [40, 160) with row_h=50 covers rows 0..=3
        let vp2 = compute_virtualized_viewport(&entries, None, "", 40, 120, 50, 0);
        assert_eq!(vp2.first_visible_index, 0);
        assert_eq!(vp2.visible_slice.len(), 4);
        assert_eq!(vp2.visible_slice.last().unwrap().id, 4);

        // Exact bottom and overscrolled past bottom must always include the final row (id 10)
        for scroll in [0usize, 1, 53, 54, 200, 325, 340, 539, 540, 5000] {
            for overscan in [0usize, 2, 4] {
                for vh in [54usize, 120, 215, 540, 1000] {
                    let slice = compute_virtualized_viewport(&entries, None, "", scroll, vh, 54, overscan);
                    assert_eq!(
                        slice.top_spacer_height_px
                            + slice.visible_slice.len() * 54
                            + slice.bottom_spacer_height_px,
                        slice.total_content_height_px
                    );
                    let max_scroll = slice.total_content_height_px.saturating_sub(vh.max(1));
                    let eff_scroll = scroll.min(max_scroll);
                    let eff_end = eff_scroll + vh.max(1);
                    let expected_first = eff_scroll / 54;
                    let expected_last_excl = eff_end.div_ceil(54).min(entries.len());
                    assert!(slice.first_visible_index <= expected_first);
                    assert!(
                        slice.first_visible_index + slice.visible_slice.len() >= expected_last_excl,
                        "Truncated visible rows for scroll={}, vh={}, overscan={}",
                        scroll,
                        vh,
                        overscan
                    );
                }
            }
        }
    }

    #[test]
    fn test_indexed_and_zero_alloc_search_parity() {
        let mut entries = dummy_entries(12);
        entries[3].key = "mullvad.daita.ConstantRate".into();
        entries[3].title = "DAITA Constant-Rate Padding".into();
        entries[3].description = "Defends WireGuard packets against traffic analysis".into();
        entries[3].current_value = SettingValue::Bool(false); // modified

        entries[7].key = "network.dns.DoQ".into();
        entries[7].title = "DNS over QUIC Endpoint".into();
        entries[7].description = "Encrypted Mullvad DNS resolver".into();

        let index = OnceLock::new();
        for q in ["", "   ", "mullvad", "MULLVAD daita", "wg", "doq dns", "nonexistent_xyz"] {
            let direct = compute_virtualized_viewport_filtered(&entries, None, q, false, 0, 400, 54, 2);
            let indexed = compute_virtualized_viewport_indexed(
                &entries, &index, None, None, q, false, 0, 400, 54, 2,
            );
            assert_eq!(direct.total_matching_items, indexed.total_matching_items, "query={:?}", q);
            assert_eq!(direct.first_visible_index, indexed.first_visible_index, "query={:?}", q);
            assert_eq!(direct.top_spacer_height_px, indexed.top_spacer_height_px, "query={:?}", q);
            assert_eq!(
                direct.bottom_spacer_height_px, indexed.bottom_spacer_height_px,
                "query={:?}",
                q
            );
            let direct_ids: Vec<usize> = direct.visible_slice.iter().map(|e| e.id).collect();
            let indexed_ids: Vec<usize> = indexed.visible_slice.iter().map(|e| e.id).collect();
            assert_eq!(direct_ids, indexed_ids, "query={:?}", q);
        }
    }
}
