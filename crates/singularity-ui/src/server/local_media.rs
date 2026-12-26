use super::*;

const LOCAL_MEDIA_TTL: Duration = Duration::from_secs(8 * 60);

pub(super) struct LocalMediaEntry {
    pub(super) bytes: Arc<[u8]>,
    pub(super) mime: &'static str,
    pub(super) created_at: Instant,
}

/// Bounded in-memory LRU store for OS-verified local/data images served over `GET /api/local_media`.
/// Never touches disk and never exposes `file://` URLs to Chromium renderers.
#[derive(Default)]
pub(super) struct LocalMediaStore {
    pub(super) entries: VecDeque<(String, LocalMediaEntry)>,
    #[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
    pub(super) total_bytes: usize,
}

impl LocalMediaStore {
    pub(super) fn prune_expired(&mut self) {
        let now = Instant::now();
        let mut evicted_bytes = 0usize;
        self.entries.retain(|(_, entry)| {
            let expired = now.saturating_duration_since(entry.created_at) >= LOCAL_MEDIA_TTL;
            if expired {
                evicted_bytes = evicted_bytes.saturating_add(entry.bytes.len());
                false
            } else {
                true
            }
        });
        if evicted_bytes > 0 {
            self.total_bytes = self.total_bytes.saturating_sub(evicted_bytes);
        }
    }

    #[allow(dead_code)]
    pub(super) fn total_bytes(&mut self) -> usize {
        self.prune_expired();
        self.total_bytes
    }

    #[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
    pub(super) fn insert(&mut self, bytes: Vec<u8>, mime: &'static str, _name: String) -> Option<String> {
        self.prune_expired();
        let len = bytes.len();
        if len == 0 || len > MAX_LOCAL_IMAGE_BYTES {
            return None;
        }
        while self.entries.len() >= MAX_LOCAL_MEDIA_ENTRIES
            || self.total_bytes.saturating_add(len) > MAX_LOCAL_MEDIA_TOTAL_BYTES
        {
            let Some((_, evicted)) = self.entries.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(evicted.bytes.len());
        }
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let id = hex::encode(raw);
        let shared: Arc<[u8]> = Arc::from(bytes);
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.entries.push_back((
            id.clone(),
            LocalMediaEntry {
                bytes: shared,
                mime,
                created_at: Instant::now(),
            },
        ));
        Some(id)
    }

    pub(super) fn get(&mut self, id: &str) -> Option<(Arc<[u8]>, &'static str)> {
        self.prune_expired();
        let pos = self.entries.iter().position(|(k, _)| k == id)?;
        let (k, entry) = self.entries.remove(pos)?;
        let out = (Arc::clone(&entry.bytes), entry.mime);
        self.entries.push_back((k, entry));
        Some(out)
    }

    #[cfg(any(target_os = "windows", test))]
    pub(super) fn remove(&mut self, id: &str) -> bool {
        let Some(pos) = self.entries.iter().position(|(k, _)| k == id) else {
            return false;
        };
        if let Some((_, removed)) = self.entries.remove(pos) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
            true
        } else {
            false
        }
    }
}

pub(super) fn is_valid_local_media_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}


pub(super) fn is_valid_hex_color(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 7 && b[0] == b'#' && b[1..].iter().all(|c| c.is_ascii_hexdigit())
}

pub(super) fn detect_image_magic_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 4 {
        return None;
    }
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some("image/png");
    }
    if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) || bytes.starts_with(&[0x00, 0x00, 0x02, 0x00])
    {
        return Some("image/x-icon");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.len() >= 14 && bytes.starts_with(b"BM") {
        return Some("image/bmp");
    }
    if bytes.len() >= 12
        && &bytes[4..8] == b"ftyp"
        && matches!(&bytes[8..12], b"avif" | b"avis")
    {
        return Some("image/avif");
    }
    None
}

/// Validates dropped local image bytes via magic bytes (PNG/JPEG/WEBP/GIF/ICO/BMP/AVIF)
/// or active-content-free SVG inspection (`is_safe_svg`). Rejects spoofed HTML/PE/ZIP files.
#[cfg(any(target_os = "windows", test))]
pub(super) fn validate_local_image_bytes(bytes: &[u8]) -> Option<&'static str> {
    if bytes.is_empty() || bytes.len() > MAX_LOCAL_IMAGE_BYTES {
        return None;
    }
    if let Some(mime) = detect_image_magic_mime(bytes) {
        return Some(mime);
    }
    if bytes.len() <= MAX_LOCAL_SVG_BYTES {
        if let Ok(txt) = std::str::from_utf8(bytes) {
            if is_safe_svg(txt) {
                return Some("image/svg+xml");
            }
        }
    }
    None
}

#[cfg(any(target_os = "windows", test))]
pub(super) fn is_allowed_local_image_extension(path: &Path) -> bool {
    const ALLOWED_EXTS: &[&str] = &[
        "png", "jpg", "jpeg", "webp", "gif", "bmp", "ico", "avif", "svg",
    ];
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ALLOWED_EXTS.iter().any(|a| ext.eq_ignore_ascii_case(a)))
}

#[cfg(any(target_os = "windows", test))]
fn insert_local_media_bytes(
    store: &Arc<Mutex<LocalMediaStore>>,
    bytes: Vec<u8>,
    mime: &'static str,
) -> Result<(String, usize), String> {
    let size = bytes.len();
    let id = store
        .lock()
        .map_err(|_| "Media store unavailable".to_string())?
        .insert(bytes, mime, String::new())
        .ok_or_else(|| "Unable to store image in viewer cache".to_string())?;
    Ok((id, size))
}

/// Safely reads and validates an OS-dropped local image file into the bounded in-memory
/// `LocalMediaStore`. Rejects UNC shares, relative/`..` traversal, Alternate Data Streams (`:`),
/// Windows reserved device names, symlink/reparse-point ancestors and targets, oversized files,
/// and non-image or unsafe SVG payloads.
#[cfg(any(target_os = "windows", test))]
pub(super) fn ingest_dropped_local_image(
    path: &Path,
    store: &Arc<Mutex<LocalMediaStore>>,
) -> Result<(String, String, &'static str, usize), String> {
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|n| !n.is_empty() && n.len() <= 255 && !n.bytes().any(|b| b < 0x20 || b == 0x7f))
        .ok_or_else(|| "Missing or invalid image filename".to_string())?
        .to_string();
    if is_windows_reserved_device_name(&filename) || !is_allowed_local_image_extension(path) {
        return Err("Unsupported image file type".to_string());
    }
    let raw = path.to_string_lossy();
    let canon = validate_safe_local_path(
        &raw,
        LocalPathPolicy {
            trim_whitespace: false,
            strip_quotes: false,
            reject_win_wildcards: false,
            check_file_uri_host: false,
            target: LocalPathTarget::ExistingAny,
        },
    )
    .map_err(str::to_string)?;
    let file =
        std::fs::File::open(&canon).map_err(|_| "Unable to open dropped image file".to_string())?;
    let meta = file
        .metadata()
        .map_err(|_| "Unable to inspect dropped image file".to_string())?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_LOCAL_IMAGE_BYTES as u64 {
        return Err("Image file is invalid or exceeds the 50 MB limit".to_string());
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take((MAX_LOCAL_IMAGE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "Failed to read dropped image file".to_string())?;
    if bytes.is_empty() || bytes.len() > MAX_LOCAL_IMAGE_BYTES {
        return Err("Image file exceeds the 50 MB limit".to_string());
    }
    let mime = validate_local_image_bytes(&bytes)
        .ok_or_else(|| "File content is not a valid or safe image".to_string())?;
    let (id, size) = insert_local_media_bytes(store, bytes, mime)?;
    Ok((id, filename, mime, size))
}

/// Decodes and validates a raster `data:image/...;base64,...` payload dropped onto a web tab
/// (strictly rejects SVG data URLs and spoofed non-image bytes).
#[cfg(any(target_os = "windows", test))]
pub(super) fn ingest_dropped_data_image(
    data_url: &str,
    store: &Arc<Mutex<LocalMediaStore>>,
) -> Result<(String, String, &'static str, usize), String> {
    let trimmed = data_url.trim();
    if trimmed.len() < 22 || !trimmed.as_bytes()[..11].eq_ignore_ascii_case(b"data:image/") {
        return Err("Unsupported data URL".to_string());
    }
    let Some((header, b64_raw)) = trimmed.split_once(',') else {
        return Err("Malformed data URL".to_string());
    };
    let hb = header.as_bytes();
    if hb.len() < 7
        || !hb[hb.len() - 7..].eq_ignore_ascii_case(b";base64")
        || find_ascii_case_insensitive(header, "svg").is_some()
    {
        return Err("Only base64 raster images are allowed".to_string());
    }
    // Upper bound on base64 length for 50 MB raw image.
    // Stream-decode in 4 KiB stack chunks so whitespace-containing payloads never allocate a
    // second ~66.7 MiB intermediate buffer, and reject invalid base64 / non-image headers early.
    const MAX_B64_LEN: usize = (MAX_LOCAL_IMAGE_BYTES / 3 + 2) * 4;
    use base64::Engine as _;
    let mut bytes = Vec::with_capacity((b64_raw.len().min(MAX_B64_LEN) / 4).saturating_mul(3).min(64 * 1024));
    let mut in_buf = [0u8; 4096];
    let mut dec_buf = [0u8; 3072];
    let mut in_len = 0usize;
    let mut total_b64 = 0usize;
    let mut saw_pad = false;
    let mut checked_magic = false;

    for b in b64_raw.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            saw_pad = true;
        } else if saw_pad || !(b.is_ascii_alphanumeric() || b == b'+' || b == b'/') {
            return Err("Invalid base64 image payload".to_string());
        }
        total_b64 += 1;
        if total_b64 > MAX_B64_LEN {
            return Err("Image data exceeds the 50 MB limit".to_string());
        }
        in_buf[in_len] = b;
        in_len += 1;
        if in_len == in_buf.len() {
            let written = base64::engine::general_purpose::STANDARD
                .decode_slice(&in_buf[..in_len], &mut dec_buf)
                .map_err(|_| "Invalid base64 image payload".to_string())?;
            if bytes.len().saturating_add(written) > MAX_LOCAL_IMAGE_BYTES {
                return Err("Image data exceeds the 50 MB limit".to_string());
            }
            bytes.extend_from_slice(&dec_buf[..written]);
            if !checked_magic && bytes.len() >= 128 {
                if detect_image_magic_mime(&bytes).is_none() {
                    return Err("Dropped data URL is not a valid raster image".to_string());
                }
                checked_magic = true;
            }
            in_len = 0;
        }
    }
    if total_b64 == 0 {
        return Err("Image data exceeds the 50 MB limit".to_string());
    }
    if in_len > 0 {
        if !in_len.is_multiple_of(4) {
            return Err("Invalid base64 image payload".to_string());
        }
        let written = base64::engine::general_purpose::STANDARD
            .decode_slice(&in_buf[..in_len], &mut dec_buf)
            .map_err(|_| "Invalid base64 image payload".to_string())?;
        if bytes.len().saturating_add(written) > MAX_LOCAL_IMAGE_BYTES {
            return Err("Image data exceeds the 50 MB limit".to_string());
        }
        bytes.extend_from_slice(&dec_buf[..written]);
    }
    if bytes.is_empty() || bytes.len() > MAX_LOCAL_IMAGE_BYTES {
        return Err("Image data exceeds the 50 MB limit".to_string());
    }
    // Raster magic-bytes ONLY for web data URLs (never SVG)
    let mime = detect_image_magic_mime(&bytes)
        .ok_or_else(|| "Dropped data URL is not a valid raster image".to_string())?;
    let ext = match mime {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        "image/gif" => "gif",
        "image/bmp" => "bmp",
        "image/avif" => "avif",
        "image/x-icon" => "ico",
        _ => "img",
    };
    let name = format!("image.{ext}");
    let (id, size) = insert_local_media_bytes(store, bytes, mime)?;
    Ok((id, name, mime, size))
}

pub(super) fn decode_html_entities_for_scan(input: &str) -> std::borrow::Cow<'_, str> {
    const NAMED_ENTITIES: &[(&str, char)] = &[
        ("colon", ':'),
        ("tab", '\t'),
        ("newline", '\n'),
        ("lt", '<'),
        ("gt", '>'),
        ("quot", '"'),
        ("apos", '\''),
        ("amp", '&'),
        ("sol", '/'),
        ("bsol", '\\'),
        ("lpar", '('),
        ("rpar", ')'),
        ("commat", '@'),
        ("semi", ';'),
    ];
    let bytes = input.as_bytes();
    let Some(first_amp) = bytes.iter().position(|&b| b == b'&') else {
        return std::borrow::Cow::Borrowed(input);
    };
    let mut out = String::with_capacity(input.len());
    out.push_str(&input[..first_amp]);
    let mut i = first_amp;
    while i < bytes.len() {
        if bytes[i] != b'&' {
            let next_amp = bytes[i..]
                .iter()
                .position(|&b| b == b'&')
                .map_or(bytes.len(), |rel| i + rel);
            out.push_str(&input[i..next_amp]);
            i = next_amp;
            continue;
        }
        if i + 2 < bytes.len() && bytes[i + 1] == b'#' {
            let is_hex = matches!(bytes[i + 2], b'x' | b'X');
            let mut p = if is_hex { i + 3 } else { i + 2 };
            let mut had_zero = false;
            while p < bytes.len() && bytes[p] == b'0' {
                had_zero = true;
                p += 1;
            }
            let radix: u32 = if is_hex { 16 } else { 10 };
            let mut code: u32 = 0;
            let mut had_nonzero = false;
            let mut overflow = false;
            while p < bytes.len() {
                let digit = match bytes[p] {
                    b'0'..=b'9' => Some((bytes[p] - b'0') as u32),
                    b'a'..=b'f' if is_hex => Some((bytes[p] - b'a' + 10) as u32),
                    b'A'..=b'F' if is_hex => Some((bytes[p] - b'A' + 10) as u32),
                    _ => None,
                };
                let Some(d) = digit else {
                    break;
                };
                had_nonzero = true;
                if !overflow {
                    code = code.saturating_mul(radix).saturating_add(d);
                    if code > 0x10FFFF {
                        overflow = true;
                    }
                }
                p += 1;
            }
            if had_zero || had_nonzero {
                let next_i = if p < bytes.len() && bytes[p] == b';' {
                    p + 1
                } else {
                    p
                };
                if !overflow && code != 0 {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                        i = next_i;
                        continue;
                    }
                }
                // Fail-closed: consume the entire entity so leading zeros or overflowed
                // codepoints can never leak trailing digits or split dangerous tokens.
                if overflow || code != 0 {
                    out.push('\u{FFFD}');
                }
                i = next_i;
                continue;
            }
        } else {
            let max_end = (i + 12).min(bytes.len());
            if let Some(semi_rel) = bytes[i + 1..max_end].iter().position(|&b| b == b';') {
                let name = &input[i + 1..i + 1 + semi_rel];
                if let Some(&(_, ch)) = NAMED_ENTITIES
                    .iter()
                    .find(|&&(k, _)| name.eq_ignore_ascii_case(k))
                {
                    out.push(ch);
                    i = i + 1 + semi_rel + 1;
                    continue;
                }
            }
        }
        out.push('&');
        i += 1;
    }
    std::borrow::Cow::Owned(out)
}

fn decode_html_entities_twice(input: &str) -> std::borrow::Cow<'_, str> {
    let mut cur = decode_html_entities_for_scan(input);
    if matches!(cur, std::borrow::Cow::Borrowed(_)) {
        return cur;
    }
    for _ in 0..3 {
        if !cur.as_bytes().contains(&b'&') {
            break;
        }
        let next = decode_html_entities_for_scan(&cur);
        if next.as_ref() == cur.as_ref() {
            break;
        }
        cur = std::borrow::Cow::Owned(next.into_owned());
    }
    cur
}

pub(super) use crate::common::compact_ascii_lower;

pub(super) fn contains_forbidden_svg_uri(raw_val: &str, is_xmlns_attr: bool) -> bool {
    let bytes = raw_val.as_bytes();
    if bytes.contains(&b'<') {
        return true;
    }
    if !is_xmlns_attr
        && !bytes
            .iter()
            .any(|&b| matches!(b, b':' | b'/' | b'<' | b'\\' | b'&'))
    {
        return false;
    }
    let decoded = decode_html_entities_twice(raw_val);
    let compact = compact_ascii_lower(&decoded);

    const FORBIDDEN_URI_TOKENS: &[&str] = &[
        "javascript:",
        "vbscript:",
        "livescript:",
        "data:",
        "file:",
        "blob:",
        "<",
        "\\",
    ];
    if FORBIDDEN_URI_TOKENS.iter().any(|tok| compact.contains(tok)) {
        return true;
    }

    if is_xmlns_attr {
        let allowed_ns = matches!(
            compact.as_str(),
            "http://www.w3.org/2000/svg"
                | "http://www.w3.org/1999/xlink"
                | "http://www.w3.org/xml/1998/namespace"
                | "http://www.w3.org/2000/xmlns/"
                | "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
                | "http://purl.org/dc/elements/1.1/"
                | "http://creativecommons.org/ns#"
                | "http://www.inkscape.org/namespaces/inkscape"
                | "http://sodipodi.sourceforge.net/dtd/sodipodi-0.dtd"
                | "http://www.bohemiancoding.com/sketch/ns"
                | "https://vecta.io/nano"
        ) || compact.starts_with("http://ns.adobe.com/")
            || compact.starts_with("http://www.serif.com/");
        return !allowed_ns;
    }

    compact.contains("http:") || compact.contains("https:") || compact.contains("//")
}

pub(super) fn is_safe_svg_css(raw_css: &str) -> bool {
    let decoded = decode_html_entities_twice(raw_css);
    // Reject CSS backslash escapes used to obfuscate `@import`, `expression(`, or `javascript:`
    if decoded.contains('\\') || decoded.contains('<') {
        return false;
    }
    // Strip CSS `/* ... */` comments; reject unclosed comments
    let no_comments: std::borrow::Cow<'_, str> = if let Some(first_comment) = decoded.find("/*") {
        let mut buf = String::with_capacity(decoded.len());
        buf.push_str(&decoded[..first_comment]);
        let mut rest = &decoded[first_comment..];
        while let Some(start) = rest.find("/*") {
            buf.push_str(&rest[..start]);
            let after_open = &rest[start + 2..];
            let Some(end) = after_open.find("*/") else {
                return false;
            };
            rest = &after_open[end + 2..];
        }
        buf.push_str(rest);
        std::borrow::Cow::Owned(buf)
    } else {
        std::borrow::Cow::Borrowed(decoded.as_ref())
    };

    let compact = compact_ascii_lower(&no_comments);
    const FORBIDDEN_CSS_TOKENS: &[&str] = &[
        "@import",
        "@font-face",
        "@namespace",
        "expression(",
        "image-set(",
        "-webkit-image-set(",
        "src(",
        "javascript:",
        "vbscript:",
        "data:",
        "file:",
        "blob:",
        "ftp:",
        "behavior:",
        "-moz-binding",
        "http:",
        "https:",
        "//",
    ];
    if FORBIDDEN_CSS_TOKENS.iter().any(|tok| compact.contains(tok)) {
        return false;
    }

    // Only permit internal `#fragment` references inside `url(...)`
    let mut rest = compact.as_str();
    while let Some(pos) = rest.find("url(") {
        let after = &rest[pos + 4..];
        let Some(close_idx) = after.find(')') else {
            return false;
        };
        let inner = after[..close_idx].trim_matches(&['"', '\''][..]);
        if inner.is_empty() || !inner.starts_with('#') || !is_fragment_only_svg_ref(inner) {
            return false;
        }
        rest = &after[close_idx + 1..];
    }
    true
}

#[inline]
fn starts_with_icase(s: &str, prefix: &[u8]) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix)
}

#[inline]
fn xml_local_name(raw: &str) -> &str {
    raw.rsplit_once(':').map_or(raw, |(_, l)| l)
}

#[inline]
fn is_valid_xml_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b':' | b'_' | b'-' | b'.'))
}

#[inline]
fn is_fragment_only_svg_ref(raw_val: &str) -> bool {
    let decoded = decode_html_entities_twice(raw_val);
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        return true;
    }
    trimmed.starts_with('#')
        && !trimmed.bytes().any(|b| {
            b < 0x20 || b == 0x7f || matches!(b, b'<' | b'>' | b'\\' | b':')
        })
}

/// Strict SVG active-content validator rejecting DTD/ENTITY/CDATA/XSLT, `<script>` / `<*:script>`,
/// `<foreignObject>`, SMIL animation elements (`<set>`, `<animate*>`, `<discard>`, `<mpath>`),
/// embedded active elements, all `on*` event handler attributes (including namespaced `ev:onload`),
/// dangerous URIs (`javascript:`, `vbscript:`, `data:`, external/relative URLs), and unsafe CSS.
pub(super) fn is_safe_svg(svg: &str) -> bool {
    if svg.is_empty()
        || svg.len() > MAX_PROXY_BODY_BYTES
        || svg
            .bytes()
            .any(|b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7f)
    {
        return false;
    }
    let trimmed = svg.trim_start_matches('\u{feff}').trim_start();
    if !starts_with_icase(trimmed, b"<svg") && !starts_with_icase(trimmed, b"<?xml") {
        return false;
    }

    // Reject DTD, entity expansion, CDATA script smuggling, and XSLT processing instructions
    if ["<!doctype", "<!entity", "<![cdata[", "<?xml-stylesheet"]
        .iter()
        .any(|tok| find_ascii_case_insensitive(trimmed, tok).is_some())
    {
        return false;
    }

    let is_forbidden_tag = |local: &str| -> bool {
        let b = local.as_bytes();
        if b.is_empty() || b.len() > 24 || !local.is_ascii() {
            return false;
        }
        let mut lower_buf = [0u8; 24];
        for (dst, &src) in lower_buf.iter_mut().zip(b.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        let lowered = std::str::from_utf8(&lower_buf[..b.len()]).unwrap_or("");
        matches!(
            lowered,
            "script"
                | "foreignobject"
                | "iframe"
                | "object"
                | "embed"
                | "applet"
                | "frame"
                | "frameset"
                | "meta"
                | "base"
                | "link"
                | "handler"
                | "listener"
                | "set"
                | "animate"
                | "animatemotion"
                | "animatetransform"
                | "animatecolor"
                | "discard"
                | "mpath"
                | "feimage"
                | "a"
                | "audio"
                | "video"
                | "canvas"
                | "form"
                | "input"
                | "button"
                | "textarea"
                | "select"
                | "template"
                | "noscript"
                | "noembed"
                | "xmp"
                | "plaintext"
                | "annotation-xml"
                | "portal"
                | "marquee"
        )
    };

    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut saw_first_tag = false;
    let mut saw_svg_root = false;

    while i < bytes.len() {
        let Some(lt_rel) = bytes[i..].iter().position(|&b| b == b'<') else {
            break;
        };
        i += lt_rel;
        if i + 1 >= bytes.len() {
            return false;
        }

        // XML comment `<!-- ... -->`
        if bytes[i..].starts_with(b"<!--") {
            let Some(end_rel) = bytes[i + 4..].windows(3).position(|w| w == b"-->") else {
                return false;
            };
            i = i + 4 + end_rel + 3;
            continue;
        }

        // Processing instruction `<?xml ... ?>` only
        if bytes[i + 1] == b'?' {
            let Some(end_rel) = bytes[i + 2..].windows(2).position(|w| w == b"?>") else {
                return false;
            };
            let pi_body = &trimmed[i + 2..i + 2 + end_rel];
            let pi_name = pi_body
                .split(|c: char| c.is_ascii_whitespace())
                .next()
                .unwrap_or("");
            if !pi_name.eq_ignore_ascii_case("xml") {
                return false;
            }
            i = i + 2 + end_rel + 2;
            continue;
        }

        // Any other `<!...>` declaration (DOCTYPE, ENTITY, CDATA, etc.) is rejected
        if bytes[i + 1] == b'!' {
            return false;
        }

        // Closing tag `</...>`
        if bytes[i + 1] == b'/' {
            let Some(gt_rel) = bytes[i + 2..].iter().position(|&b| b == b'>') else {
                return false;
            };
            let close_name = trimmed[i + 2..i + 2 + gt_rel].trim();
            if !is_valid_xml_name(close_name) || is_forbidden_tag(xml_local_name(close_name)) {
                return false;
            }
            i = i + 2 + gt_rel + 1;
            continue;
        }

        // Opening tag `<tag ...>`
        let tag_start = i + 1;
        let mut p = tag_start;
        while p < bytes.len()
            && !bytes[p].is_ascii_whitespace()
            && bytes[p] != b'>'
            && bytes[p] != b'/'
        {
            p += 1;
        }
        if p == tag_start || p >= bytes.len() {
            return false;
        }
        let tag_raw = &trimmed[tag_start..p];
        if !is_valid_xml_name(tag_raw) {
            return false;
        }
        let local_tag = xml_local_name(tag_raw);
        if is_forbidden_tag(local_tag) {
            return false;
        }
        if !saw_first_tag {
            saw_first_tag = true;
            if !local_tag.eq_ignore_ascii_case("svg") {
                return false;
            }
            saw_svg_root = true;
        }

        let mut self_closing = false;
        loop {
            while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            if p >= bytes.len() {
                return false;
            }
            if bytes[p] == b'>' {
                p += 1;
                break;
            }
            if bytes[p] == b'/' {
                if p + 1 < bytes.len() && bytes[p + 1] == b'>' {
                    self_closing = true;
                    p += 2;
                    break;
                }
                return false;
            }

            let attr_start = p;
            while p < bytes.len()
                && !bytes[p].is_ascii_whitespace()
                && !matches!(bytes[p], b'=' | b'>' | b'/')
            {
                p += 1;
            }
            if p == attr_start {
                return false;
            }
            let attr_raw = &trimmed[attr_start..p];
            if !is_valid_xml_name(attr_raw) {
                return false;
            }
            let local_attr = xml_local_name(attr_raw);

            // Reject all `on*` event handlers (including namespaced `ev:onload`) and active attrs
            if starts_with_icase(local_attr, b"on")
                || starts_with_icase(attr_raw, b"on")
                || local_attr.eq_ignore_ascii_case("srcdoc")
                || local_attr.eq_ignore_ascii_case("formaction")
            {
                return false;
            }

            while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            let attr_val = if p < bytes.len() && bytes[p] == b'=' {
                p += 1;
                while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if p >= bytes.len() {
                    return false;
                }
                if bytes[p] == b'"' || bytes[p] == b'\'' {
                    let quote = bytes[p];
                    p += 1;
                    let val_start = p;
                    while p < bytes.len() && bytes[p] != quote {
                        p += 1;
                    }
                    if p >= bytes.len() {
                        return false;
                    }
                    let v = &trimmed[val_start..p];
                    p += 1;
                    v
                } else {
                    let val_start = p;
                    while p < bytes.len()
                        && !bytes[p].is_ascii_whitespace()
                        && !matches!(bytes[p], b'>' | b'/')
                    {
                        p += 1;
                    }
                    &trimmed[val_start..p]
                }
            } else {
                ""
            };

            let is_xmlns =
                attr_raw.eq_ignore_ascii_case("xmlns") || starts_with_icase(attr_raw, b"xmlns:");
            if contains_forbidden_svg_uri(attr_val, is_xmlns) {
                return false;
            }
            if (local_attr.eq_ignore_ascii_case("href")
                || local_attr.eq_ignore_ascii_case("src")
                || local_attr.eq_ignore_ascii_case("action")
                || local_attr.eq_ignore_ascii_case("poster")
                || local_attr.eq_ignore_ascii_case("codebase")
                || local_attr.eq_ignore_ascii_case("ping"))
                && !is_fragment_only_svg_ref(attr_val)
            {
                return false;
            }
            let is_css_url_attr = local_attr.eq_ignore_ascii_case("style")
                || local_attr.eq_ignore_ascii_case("fill")
                || local_attr.eq_ignore_ascii_case("stroke")
                || local_attr.eq_ignore_ascii_case("filter")
                || local_attr.eq_ignore_ascii_case("mask")
                || local_attr.eq_ignore_ascii_case("clip-path")
                || local_attr.eq_ignore_ascii_case("marker")
                || starts_with_icase(local_attr, b"marker-")
                || local_attr.eq_ignore_ascii_case("cursor")
                || local_attr.eq_ignore_ascii_case("mask-image")
                || local_attr.eq_ignore_ascii_case("background")
                || local_attr.eq_ignore_ascii_case("background-image")
                || local_attr.eq_ignore_ascii_case("border-image")
                || local_attr.eq_ignore_ascii_case("shape-outside")
                || local_attr.eq_ignore_ascii_case("color-profile");
            if is_css_url_attr
                && attr_val.as_bytes().iter().any(|&b| {
                    matches!(
                        b,
                        b'(' | b'&' | b'\\' | b'<' | b'/' | b':' | b'@' | b'*' | b'-'
                    )
                })
                && !is_safe_svg_css(attr_val)
            {
                return false;
            }
        }

        i = p;

        if local_tag.eq_ignore_ascii_case("style") && !self_closing {
            let Some(close_rel) = find_ascii_case_insensitive(&trimmed[i..], "</") else {
                return false;
            };
            let css_body = &trimmed[i..i + close_rel];
            if !is_safe_svg_css(css_body) {
                return false;
            }
            let close_start = i + close_rel;
            let Some(gt_rel) = bytes[close_start + 2..].iter().position(|&b| b == b'>') else {
                return false;
            };
            let close_tag = trimmed[close_start + 2..close_start + 2 + gt_rel].trim();
            if !xml_local_name(close_tag).eq_ignore_ascii_case("style") {
                return false;
            }
            i = close_start + 2 + gt_rel + 1;
        }
    }

    saw_svg_root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_html_entities_leading_zeros_and_overflow() {
        assert_eq!(
            decode_html_entities_for_scan("&#0000000106;avascript:alert(1)").as_ref(),
            "javascript:alert(1)"
        );
        assert_eq!(
            decode_html_entities_for_scan("&#000000106;avascript:alert(1)").as_ref(),
            "javascript:alert(1)"
        );
        assert_eq!(
            decode_html_entities_for_scan(
                "&#x000000068;ttp&#x00000003a;&#x00000002f;&#x00000002f;evil.test/x.png"
            )
            .as_ref(),
            "http://evil.test/x.png"
        );
        // Overflowed numeric entity must be consumed completely without leaking low digits
        assert_eq!(
            decode_html_entities_for_scan("&#99999999999999999999;ok").as_ref(),
            "\u{FFFD}ok"
        );
        // NUL entity must not split tokens like `javascript:`
        assert_eq!(
            decode_html_entities_for_scan("j&#00000000;avascript:alert(1)").as_ref(),
            "javascript:alert(1)"
        );
    }

    #[test]
    fn test_is_safe_svg_blocks_zero_padded_numeric_entity_bypasses() {
        for bad_svg in [
            r#"<svg xmlns="http://www.w3.org/2000/svg"><use href="&#0000000106;avascript:alert(1)"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><use href="&#000000106;avascript:alert(1)"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><image href="&#x000000068;ttp&#x00000003a;&#x00000002f;&#x00000002f;evil.test/x.png"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><style>&#0000000064;import &#0000000117;rl("https://evil.test/x.css");</style></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><use href="j&#00000000;avascript:alert(1)"/></svg>"#,
        ] {
            assert!(
                !is_safe_svg(bad_svg),
                "is_safe_svg must reject zero-padded entity bypass: {bad_svg}"
            );
        }

        // Benign SVG remains accepted
        assert!(is_safe_svg(
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><style>circle { fill: #f0b254; }</style><circle cx="8" cy="8" r="6"/></svg>"##
        ));
    }

    #[test]
    fn test_opt09_is_safe_svg_2mib_fast_path_and_security_parity() {
        let chunk = r##"<path d="M10 10 L20 20 L30 10 Z" fill="#112233" stroke="#445566" stroke-width="2"/>"##;
        let repeats = (2 * 1024 * 1024) / chunk.len() + 1;
        let mut big_svg = String::with_capacity(2 * 1024 * 1024 + 512);
        big_svg.push_str(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 1000">"#);
        for _ in 0..repeats {
            big_svg.push_str(chunk);
        }
        big_svg.push_str("</svg>");
        assert!(big_svg.len() >= 2 * 1024 * 1024);

        assert!(
            is_safe_svg(&big_svg),
            "benign 2 MiB SVG must pass validation via zero-alloc fast-path"
        );

        // Injecting a forbidden URI or entity-obfuscated URI at the tail of a 2 MiB SVG must still fail
        for bad_tail in [
            r#"<use href="&#106;avascript:alert(1)"/></svg>"#,
            r#"<image href="//evil.example/track.png"/></svg>"#,
            r#"<use href="data:text/html,evil"/></svg>"#,
        ] {
            let mut poisoned = big_svg[..big_svg.len() - 6].to_string();
            poisoned.push_str(bad_tail);
            assert!(
                !is_safe_svg(&poisoned),
                "2 MiB SVG with forbidden tail `{bad_tail}` must be rejected"
            );
        }
    }

    #[test]
    fn test_is_safe_svg_blocks_non_svg_root_relative_href_and_css_image_set() {
        for bad_svg in [
            // Non-<svg> root after <?xml ...?>
            r#"<?xml version="1.0"?><html><svg xmlns="http://www.w3.org/2000/svg"/></html>"#,
            // Relative same-origin URI in href/xlink:href
            r#"<svg xmlns="http://www.w3.org/2000/svg"><use href="/api/local_media?id=abc"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><image xlink:href="other.svg#x"/></svg>"#,
            // Triple-encoded javascript: URI
            r#"<svg xmlns="http://www.w3.org/2000/svg"><use href="&#38;#38;#106;avascript:alert(1)"/></svg>"#,
            // CSS image-set relative URL and @font-face
            r#"<svg xmlns="http://www.w3.org/2000/svg"><style>rect { background: image-set("/api/state" 1x); }</style></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><style>@font-face { font-family: x; }</style></svg>"#,
            // XML 1.0 forbidden control characters (form feed)
            "<svg xmlns=\"http://www.w3.org/2000/svg\"\x0c><rect/></svg>",
            // mXSS container tags
            r#"<svg xmlns="http://www.w3.org/2000/svg"><template><rect/></template></svg>"#,
        ] {
            assert!(
                !is_safe_svg(bad_svg),
                "is_safe_svg must reject bypass vector: {bad_svg:?}"
            );
        }

        // Benign SVG with internal #fragment href remains accepted
        assert!(is_safe_svg(
            r##"<svg xmlns="http://www.w3.org/2000/svg"><defs><g id="icon"><circle r="4"/></g></defs><use href="#icon"/></svg>"##
        ));
    }
}

