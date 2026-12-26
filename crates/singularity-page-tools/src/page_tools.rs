//! Singularity Page Productivity, Reader Mode, Annotations & Pure-Rust Dev Viewers.
//!
//! Features:
//! - **Collections (`CollectionsStore`)**: `Collection` + `CollectionItemKind::{PageLink, TextExcerpt, ImageAsset, Note}`,
//!   CRUD, atomic persistence, Markdown & XSS-safe HTML export
//! - **Markdown Notes (`NotesStore`)**: folders, trash, `NoteEntry` tied to `source_url`, attachments,
//!   and XSS-safe pure-Rust GFM Markdown → HTML engine (`render_safe_markdown_html`)
//! - **Offline Reading List (`ReadingListStore`)**: `ReadingListEntry` with auto-read at >=90% scroll,
//!   word count, and sanitized offline HTML archiver (`sanitize_html_for_offline_archive`)
//! - **Reader Mode (`ReaderModeExtractor`)**: `is_probably_readerable`, pure-Rust Readability
//!   extractor (`extract_article` with `Vec<HeadingAnchor>` TOC), and full `singularity://reader`
//!   HTML generator with OLED/Slate/Sepia/Light/WCAG AAA themes, `OpenDyslexic`, and Line Focus 1/3/5
//! - **PDF & Capture Models**: `PdfAnnotationStore` (`Highlight`, `InkStroke`, `FreeText`,
//!   `StickyNote`, `Signature`), `PdfFormState`, `CaptureAnnotationDocument` (`Crop`, `Arrow`,
//!   `Rect`, `Pen`, `Blur`, `Pixelate`, `Text`, `StepBadge`) + SVG overlay generator
//! - **Text Fragments (`#:~:text=`)**: `build_text_fragment_url` with anti-ambiguity prefix/suffix
//! - **Pure-Rust Dev Viewers**:
//!   - `format_view_source_html` (syntax highlighting, `#L..` anchors, collapsible blocks, safe links)
//!   - `evaluate_jsonpath` (`$.a.b[0]`, `$..key`, `[*]`) + `render_json_viewer_html`
//!   - `parse_xml_tree` + `evaluate_xpath_simple` + `render_xml_viewer_html`
//!   - `compute_line_diff` (LCS/Myers) + `render_diff_viewer_html`
//!   - `extract_rss_feeds_from_html` & `format_smart_copy` (`Plain`, `Clean`, `Markdown`, `HtmlRich`).

use crate::{
    html_escape, html_escape_into, starts_with_ascii_ci as starts_with_ignore_ascii_case,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as FmtWrite;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

// ============================================================================
// Errors
// ============================================================================

#[derive(Debug, Error)]
pub enum PageToolsError {
    #[error("item '{0}' not found")]
    NotFound(String),
    #[error("invalid XML input: {0}")]
    InvalidXml(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

// ============================================================================
// 1. Collections (`CollectionsStore`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CollectionItemKind {
    PageLink {
        url: String,
        title: String,
        #[serde(default)]
        favicon_url: Option<String>,
    },
    TextExcerpt {
        text: String,
        #[serde(default)]
        source_url: Option<String>,
        #[serde(default)]
        source_title: Option<String>,
    },
    ImageAsset {
        image_url: String,
        #[serde(default)]
        alt: String,
        #[serde(default)]
        source_url: Option<String>,
    },
    Note {
        markdown: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionItem {
    pub id: String,
    pub kind: CollectionItemKind,
    pub created_unix: u64,
    pub updated_unix: u64,
    #[serde(default)]
    pub color_tag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Collection {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_collection_color")]
    pub color: String,
    #[serde(default)]
    pub items: Vec<CollectionItem>,
    pub created_unix: u64,
    pub updated_unix: u64,
}

fn default_collection_color() -> String {
    "#38D9F5".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CollectionsStore {
    pub collections: Vec<Collection>,
    next_id: u64,
}

impl CollectionsStore {
    pub fn new() -> Self {
        Self {
            collections: Vec::new(),
            next_id: 1,
        }
    }

    pub fn load_from_path(path: &Path) -> Result<Self, PageToolsError> {
        load_json_with_backup(path, Self::new)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), PageToolsError> {
        let bytes = serde_json::to_vec_pretty(self)?;
        if bytes.len() as u64 > MAX_PAGE_TOOLS_JSON_BYTES {
            return Err(PageToolsError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "collections store exceeds maximum persisted JSON size",
            )));
        }
        atomic_write_with_backup(path, &bytes)?;
        Ok(())
    }

    fn alloc_id(&mut self, prefix: &str) -> String {
        let cur = self.next_id.max(1);
        let id = format!("{}_{}", prefix, cur);
        self.next_id = cur.saturating_add(1);
        id
    }

    pub fn create_collection(
        &mut self,
        title: &str,
        description: &str,
        color: Option<&str>,
        now_unix: u64,
    ) -> String {
        let id = self.alloc_id("col");
        self.collections.push(Collection {
            id: id.clone(),
            title: title.trim().to_string(),
            description: description.trim().to_string(),
            color: color.unwrap_or("#38D9F5").to_string(),
            items: Vec::new(),
            created_unix: now_unix,
            updated_unix: now_unix,
        });
        id
    }

    pub fn get_collection(&self, id: &str) -> Option<&Collection> {
        self.collections.iter().find(|c| c.id == id)
    }

    pub fn rename_collection(
        &mut self,
        id: &str,
        new_title: &str,
        new_description: Option<&str>,
        now_unix: u64,
    ) -> Result<(), PageToolsError> {
        let col = self
            .collections
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| PageToolsError::NotFound(id.to_string()))?;
        col.title = new_title.trim().to_string();
        if let Some(desc) = new_description {
            col.description = desc.trim().to_string();
        }
        col.updated_unix = now_unix;
        Ok(())
    }

    pub fn delete_collection(&mut self, id: &str) -> bool {
        let before = self.collections.len();
        self.collections.retain(|c| c.id != id);
        self.collections.len() != before
    }

    pub fn add_item(
        &mut self,
        collection_id: &str,
        kind: CollectionItemKind,
        color_tag: Option<String>,
        now_unix: u64,
    ) -> Result<String, PageToolsError> {
        let item_bytes = match &kind {
            CollectionItemKind::PageLink {
                url,
                title,
                favicon_url,
            } => url.len() + title.len() + favicon_url.as_ref().map_or(0, String::len),
            CollectionItemKind::TextExcerpt {
                text,
                source_url,
                source_title,
            } => {
                text.len()
                    + source_url.as_ref().map_or(0, String::len)
                    + source_title.as_ref().map_or(0, String::len)
            }
            CollectionItemKind::ImageAsset {
                image_url,
                alt,
                source_url,
            } => {
                image_url.len() + alt.len() + source_url.as_ref().map_or(0, String::len)
            }
            CollectionItemKind::Note { markdown } => markdown.len(),
        };
        let item_bytes = item_bytes.saturating_add(color_tag.as_ref().map_or(0, String::len));
        if item_bytes > MAX_COLLECTION_ITEM_TEXT_BYTES {
            return Err(PageToolsError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "collection item exceeds maximum allowed size",
            )));
        }
        let item_id = self.alloc_id("ci");
        let col = self
            .collections
            .iter_mut()
            .find(|c| c.id == collection_id)
            .ok_or_else(|| PageToolsError::NotFound(collection_id.to_string()))?;
        if col.items.len() >= MAX_ITEMS_PER_COLLECTION {
            return Err(PageToolsError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "collection exceeds maximum item count",
            )));
        }
        col.items.push(CollectionItem {
            id: item_id.clone(),
            kind,
            created_unix: now_unix,
            updated_unix: now_unix,
            color_tag,
        });
        col.updated_unix = now_unix;
        Ok(item_id)
    }

    pub fn remove_item(
        &mut self,
        collection_id: &str,
        item_id: &str,
        now_unix: u64,
    ) -> Result<bool, PageToolsError> {
        let col = self
            .collections
            .iter_mut()
            .find(|c| c.id == collection_id)
            .ok_or_else(|| PageToolsError::NotFound(collection_id.to_string()))?;
        let before = col.items.len();
        col.items.retain(|i| i.id != item_id);
        let removed = col.items.len() != before;
        if removed {
            col.updated_unix = now_unix;
        }
        Ok(removed)
    }

    pub fn export_collection_markdown(&self, collection_id: &str) -> Result<String, PageToolsError> {
        use std::fmt::Write as _;
        let col = self
            .get_collection(collection_id)
            .ok_or_else(|| PageToolsError::NotFound(collection_id.to_string()))?;
        let mut out = String::with_capacity(col.items.len() * 96 + col.title.len() + col.description.len() + 32);
        let safe_title = escape_md_label(&col.title);
        let _ = write!(out, "# {}\n\n", safe_title);
        if !col.description.is_empty() {
            let safe_desc = col.description.replace('<', "\\<").replace('>', "\\>");
            let _ = write!(out, "{}\n\n", safe_desc);
        }
        for item in &col.items {
            match &item.kind {
                CollectionItemKind::PageLink { url, title, .. } => {
                    if let Some(safe_url) = is_safe_link_url(url).then(|| sanitize_md_url(url)).flatten() {
                        let _ = writeln!(out, "- [{}]({})", escape_md_label(title), safe_url);
                    } else {
                        let _ = writeln!(out, "- {}", escape_md_label(title));
                    }
                }
                CollectionItemKind::TextExcerpt {
                    text,
                    source_url,
                    source_title,
                } => {
                    for line in text.lines() {
                        let _ = writeln!(out, "> {}", line);
                    }
                    if let Some(u) = source_url {
                        let lbl = source_title.as_deref().unwrap_or(u);
                        if let Some(safe_url) = is_safe_link_url(u).then(|| sanitize_md_url(u)).flatten() {
                            let _ = writeln!(out, "> — [{}]({})", escape_md_label(lbl), safe_url);
                        } else if source_title.is_some() {
                            let _ = writeln!(out, "> — {}", escape_md_label(lbl));
                        }
                    }
                    out.push('\n');
                }
                CollectionItemKind::ImageAsset { image_url, alt, .. } => {
                    if let Some(safe_url) = is_safe_http_url(image_url).then(|| sanitize_md_url(image_url)).flatten() {
                        let _ = write!(out, "![{}]({})\n\n", escape_md_label(alt), safe_url);
                    } else if !alt.is_empty() {
                        let _ = write!(out, "{}\n\n", escape_md_label(alt));
                    }
                }
                CollectionItemKind::Note { markdown } => {
                    out.push_str(markdown);
                    out.push_str("\n\n");
                }
            }
        }
        Ok(out)
    }

    pub fn export_collection_html(&self, collection_id: &str) -> Result<String, PageToolsError> {
        use std::fmt::Write as _;
        let col = self
            .get_collection(collection_id)
            .ok_or_else(|| PageToolsError::NotFound(collection_id.to_string()))?;
        let escaped_title = html_escape(&col.title);
        let mut body = String::with_capacity(col.items.len() * 144 + escaped_title.len() + 64);
        let _ = writeln!(body, "<h1>{}</h1>", escaped_title);
        if !col.description.is_empty() {
            let _ = writeln!(body, "<p class=\"desc\">{}</p>", html_escape(&col.description));
        }
        for item in &col.items {
            body.push_str("<article class=\"card\">");
            match &item.kind {
                CollectionItemKind::PageLink { url, title, .. } => {
                    if is_safe_link_url(url) {
                        let _ = write!(
                            body,
                            "<a href=\"{}\" rel=\"noopener noreferrer\">{}</a>",
                            html_escape(url),
                            html_escape(title)
                        );
                    } else {
                        body.push_str(&html_escape(title));
                    }
                }
                CollectionItemKind::TextExcerpt {
                    text,
                    source_url,
                    source_title,
                } => {
                    let _ = write!(body, "<blockquote>{}</blockquote>", html_escape(text));
                    if let Some(u) = source_url {
                        if is_safe_link_url(u) {
                            let lbl = source_title.as_deref().unwrap_or(u);
                            let _ = write!(
                                body,
                                "<cite><a href=\"{}\" rel=\"noopener noreferrer\">{}</a></cite>",
                                html_escape(u),
                                html_escape(lbl)
                            );
                        }
                    }
                }
                CollectionItemKind::ImageAsset { image_url, alt, .. } => {
                    if starts_with_ignore_ascii_case(image_url.trim(), "https://")
                        && is_safe_http_url(image_url)
                    {
                        let _ = write!(
                            body,
                            "<img src=\"{}\" alt=\"{}\" loading=\"lazy\"/>",
                            html_escape(image_url),
                            html_escape(alt)
                        );
                    }
                }
                CollectionItemKind::Note { markdown } => {
                    body.push_str(&render_safe_markdown_html(markdown));
                }
            }
            body.push_str("</article>\n");
        }

        Ok(format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">\
             <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src https: data:;\">\
             <title>{}</title>\
             <style>body{{background:#000;color:#F5F3EE;font-family:system-ui,sans-serif;max-width:780px;margin:2rem auto;padding:0 1rem;}}\
             .card{{background:#0C0D12;border:1px solid #1A1B20;border-radius:10px;padding:1rem;margin:1rem 0;}}\
             a{{color:#38D9F5;}}blockquote{{border-left:3px solid #B975FF;margin:0;padding-left:1rem;}}</style>\
             </head><body>{}</body></html>",
            escaped_title,
            body
        ))
    }
}

// ============================================================================
// 2. Markdown Notes (`NotesStore`) & Safe Pure-Rust GFM Markdown -> HTML
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteFolder {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub parent_id: Option<String>,
    pub created_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteAttachment {
    pub id: String,
    pub filename: String,
    pub mime_type: String,
    #[serde(default)]
    pub data_base64: Option<String>,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteEntry {
    pub id: String,
    #[serde(default)]
    pub folder_id: Option<String>,
    pub title: String,
    pub markdown: String,
    #[serde(default)]
    pub source_url: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub attachments: Vec<NoteAttachment>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub trashed_unix: Option<u64>,
    pub created_unix: u64,
    pub updated_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NotesStore {
    pub folders: Vec<NoteFolder>,
    pub notes: Vec<NoteEntry>,
    next_id: u64,
}

impl NotesStore {
    pub fn new() -> Self {
        Self {
            folders: Vec::new(),
            notes: Vec::new(),
            next_id: 1,
        }
    }

    pub fn load_from_path(path: &Path) -> Result<Self, PageToolsError> {
        load_json_with_backup(path, Self::new)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), PageToolsError> {
        let bytes = serde_json::to_vec_pretty(self)?;
        if bytes.len() as u64 > MAX_PAGE_TOOLS_JSON_BYTES {
            return Err(PageToolsError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "notes store exceeds maximum persisted JSON size",
            )));
        }
        atomic_write_with_backup(path, &bytes)?;
        Ok(())
    }

    fn alloc_id(&mut self, prefix: &str) -> String {
        let cur = self.next_id.max(1);
        let id = format!("{}_{}", prefix, cur);
        self.next_id = cur.saturating_add(1);
        id
    }

    pub fn create_folder(
        &mut self,
        name: &str,
        parent_id: Option<String>,
        now_unix: u64,
    ) -> String {
        let id = self.alloc_id("nf");
        self.folders.push(NoteFolder {
            id: id.clone(),
            name: name.trim().to_string(),
            parent_id,
            created_unix: now_unix,
        });
        id
    }

    pub fn create_note(
        &mut self,
        title: &str,
        markdown: &str,
        folder_id: Option<String>,
        source_url: Option<String>,
        tags: Vec<String>,
        now_unix: u64,
    ) -> String {
        let id = self.alloc_id("note");
        self.notes.push(NoteEntry {
            id: id.clone(),
            folder_id,
            title: title.trim().to_string(),
            markdown: markdown.to_string(),
            source_url,
            tags,
            attachments: Vec::new(),
            pinned: false,
            trashed_unix: None,
            created_unix: now_unix,
            updated_unix: now_unix,
        });
        id
    }

    pub fn get_note(&self, id: &str) -> Option<&NoteEntry> {
        self.notes.iter().find(|n| n.id == id)
    }

    pub fn update_note(
        &mut self,
        id: &str,
        title: Option<&str>,
        markdown: Option<&str>,
        tags: Option<Vec<String>>,
        now_unix: u64,
    ) -> Result<(), PageToolsError> {
        let note = self
            .notes
            .iter_mut()
            .find(|n| n.id == id)
            .ok_or_else(|| PageToolsError::NotFound(id.to_string()))?;
        if let Some(t) = title {
            note.title = t.trim().to_string();
        }
        if let Some(md) = markdown {
            note.markdown = md.to_string();
        }
        if let Some(tg) = tags {
            note.tags = tg;
        }
        note.updated_unix = now_unix;
        Ok(())
    }

    pub fn attach_file(
        &mut self,
        note_id: &str,
        filename: &str,
        mime_type: &str,
        data_base64: Option<String>,
        size_bytes: usize,
        now_unix: u64,
    ) -> Result<String, PageToolsError> {
        if size_bytes > MAX_NOTE_ATTACHMENT_BYTES {
            return Err(PageToolsError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "note attachment exceeds maximum allowed size",
            )));
        }
        if let Some(ref b64) = data_base64 {
            if b64.len() > MAX_NOTE_ATTACHMENT_B64_BYTES {
                return Err(PageToolsError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "note attachment base64 exceeds maximum allowed length",
                )));
            }
            let Some(decoded_len) = validate_and_estimate_base64_len(b64) else {
                return Err(PageToolsError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "note attachment contains invalid base64 data",
                )));
            };
            if decoded_len > MAX_NOTE_ATTACHMENT_BYTES || decoded_len != size_bytes {
                return Err(PageToolsError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "note attachment size_bytes does not match base64 payload",
                )));
            }
        }
        let att_id = self.alloc_id("att");
        let note = self
            .notes
            .iter_mut()
            .find(|n| n.id == note_id)
            .ok_or_else(|| PageToolsError::NotFound(note_id.to_string()))?;
        if note.attachments.len() >= MAX_NOTE_ATTACHMENTS {
            return Err(PageToolsError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "note exceeds maximum attachment count",
            )));
        }
        note.attachments.push(NoteAttachment {
            id: att_id.clone(),
            filename: filename.to_string(),
            mime_type: mime_type.to_string(),
            data_base64,
            size_bytes,
        });
        note.updated_unix = now_unix;
        Ok(att_id)
    }

    pub fn trash_note(&mut self, id: &str, now_unix: u64) -> Result<(), PageToolsError> {
        let note = self
            .notes
            .iter_mut()
            .find(|n| n.id == id)
            .ok_or_else(|| PageToolsError::NotFound(id.to_string()))?;
        note.trashed_unix = Some(now_unix);
        note.updated_unix = now_unix;
        Ok(())
    }

    pub fn restore_note(&mut self, id: &str, now_unix: u64) -> Result<(), PageToolsError> {
        let note = self
            .notes
            .iter_mut()
            .find(|n| n.id == id)
            .ok_or_else(|| PageToolsError::NotFound(id.to_string()))?;
        note.trashed_unix = None;
        note.updated_unix = now_unix;
        Ok(())
    }

    pub fn empty_trash(&mut self) -> usize {
        let before = self.notes.len();
        self.notes.retain(|n| n.trashed_unix.is_none());
        before - self.notes.len()
    }

    pub fn notes_for_url(&self, url: &str) -> Vec<&NoteEntry> {
        let target = url.trim();
        self.notes
            .iter()
            .filter(|n| {
                n.trashed_unix.is_none()
                    && n.source_url
                        .as_deref()
                        .is_some_and(|u| u.trim().eq_ignore_ascii_case(target))
            })
            .collect()
    }

    pub fn search_notes(&self, query: &str, include_trash: bool) -> Vec<&NoteEntry> {
        let q = query.trim().to_lowercase();
        let q_ascii = q.is_ascii();
        let matches_field = |haystack: &str| -> bool {
            if q_ascii && haystack.is_ascii() {
                contains_ascii_ci_lower(haystack, &q)
            } else {
                haystack.to_lowercase().contains(&q)
            }
        };
        self.notes
            .iter()
            .filter(|n| {
                if !include_trash && n.trashed_unix.is_some() {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                matches_field(&n.title)
                    || matches_field(&n.markdown)
                    || n.tags.iter().any(|t| matches_field(t))
                    || n.source_url
                        .as_deref()
                        .is_some_and(matches_field)
            })
            .collect()
    }
}

#[inline]
fn contains_ascii_ci_lower(haystack: &str, needle_lower: &str) -> bool {
    let nb = needle_lower.as_bytes();
    if nb.is_empty() {
        return true;
    }
    let hb = haystack.as_bytes();
    if nb.len() > hb.len() {
        return false;
    }
    let first = nb[0];
    let limit = hb.len() - nb.len();
    for i in 0..=limit {
        if hb[i].to_ascii_lowercase() == first {
            let mut ok = true;
            for j in 1..nb.len() {
                if hb[i + j].to_ascii_lowercase() != nb[j] {
                    ok = false;
                    break;
                }
            }
            if ok {
                return true;
            }
        }
    }
    false
}

const MAX_MARKDOWN_BLOCKQUOTE_DEPTH: usize = 32;
const MAX_MARKDOWN_INLINE_DEPTH: usize = 32;

/// Renders GFM Markdown into strictly XSS-safe HTML in 100% pure Rust.
///
/// Supports ATX headings, bold/italic/strikethrough/inline code, fenced code blocks,
/// ordered/unordered lists, GFM task lists (`[x]`/`[ ]`), blockquotes, GFM tables,
/// horizontal rules, and safe `http(s)`/`mailto:`/`#` links. All raw HTML is escaped.
pub fn render_safe_markdown_html(markdown: &str) -> String {
    render_safe_markdown_html_depth(markdown, 0)
}

fn render_safe_markdown_html_depth(markdown: &str, depth: usize) -> String {
    let lines: Vec<&str> = markdown.lines().collect();
    let mut out = String::with_capacity(markdown.len() + 128);
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Fenced code block ```lang
        if let Some(rest) = trimmed.strip_prefix("```") {
            let lang = rest.trim();
            let safe_lang: String = lang
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .take(32)
                .collect();
            i += 1;
            if safe_lang.is_empty() {
                out.push_str("<pre><code>");
            } else {
                out.push_str("<pre><code class=\"language-");
                out.push_str(&safe_lang);
                out.push_str("\">");
            }
            while i < lines.len() && !lines[i].trim().starts_with("```") {
                html_escape_into(&mut out, lines[i]);
                out.push('\n');
                i += 1;
            }
            if i < lines.len() {
                i += 1; // consume closing ```
            }
            out.push_str("</code></pre>\n");
            continue;
        }

        // Horizontal rule
        if is_horizontal_rule(trimmed) {
            out.push_str("<hr/>\n");
            i += 1;
            continue;
        }

        // ATX heading (# .. ######)
        if let Some((level, text)) = parse_atx_heading(trimmed) {
            let slug = slugify_heading(text);
            let _ = write!(out, "<h{} id=\"", level);
            html_escape_into(&mut out, &slug);
            out.push_str("\">");
            render_inline_md_into(text, 0, &mut out);
            let _ = writeln!(out, "</h{}>", level);
            i += 1;
            continue;
        }

        // Blockquote (> ...)
        if trimmed.starts_with('>') {
            let mut q_lines = Vec::new();
            while i < lines.len() && lines[i].trim().starts_with('>') {
                let inner = lines[i]
                    .trim()
                    .strip_prefix('>')
                    .unwrap_or("")
                    .trim_start();
                q_lines.push(inner);
                i += 1;
            }
            if depth >= MAX_MARKDOWN_BLOCKQUOTE_DEPTH {
                let joined = q_lines.join(" ");
                let trimmed_joined = joined.trim();
                if !trimmed_joined.is_empty() {
                    out.push_str("<p>");
                    html_escape_into(&mut out, trimmed_joined);
                    out.push_str("</p>\n");
                }
            } else {
                let inner_html = render_safe_markdown_html_depth(&q_lines.join("\n"), depth + 1);
                out.push_str("<blockquote>");
                out.push_str(inner_html.trim());
                out.push_str("</blockquote>\n");
            }
            continue;
        }

        // GFM Table (header row + separator row `|---|---|`)
        if i + 1 < lines.len() && line.contains('|') && is_gfm_table_separator(lines[i + 1]) {
            let aligns = parse_table_alignments(lines[i + 1]);
            let write_cell =
                |out: &mut String, tag: &str, cell: &str, align: Option<&'static str>| {
                    out.push('<');
                    out.push_str(tag);
                    if let Some(a) = align {
                        out.push_str(" style=\"text-align:");
                        out.push_str(a);
                        out.push('"');
                    }
                    out.push('>');
                    render_inline_md_into(cell, 0, out);
                    out.push_str("</");
                    out.push_str(tag);
                    out.push('>');
                };
            out.push_str("<table><thead><tr>");
            for (ci, h) in iter_table_cells(line).enumerate() {
                write_cell(&mut out, "th", h, aligns.get(ci).copied().flatten());
            }
            out.push_str("</tr></thead><tbody>");
            i += 2;
            while i < lines.len() && lines[i].contains('|') && !lines[i].trim().is_empty() {
                out.push_str("<tr>");
                for (ci, cell) in iter_table_cells(lines[i]).enumerate() {
                    write_cell(&mut out, "td", cell, aligns.get(ci).copied().flatten());
                }
                out.push_str("</tr>");
                i += 1;
            }
            out.push_str("</tbody></table>\n");
            continue;
        }

        // Unordered list / Task list
        if is_ul_item(trimmed) {
            out.push_str("<ul>\n");
            while i < lines.len() && is_ul_item(lines[i].trim()) {
                let item_text = lines[i].trim()[2..].trim_start();
                if let Some(rest) = item_text
                    .strip_prefix("[x] ")
                    .or_else(|| item_text.strip_prefix("[X] "))
                {
                    out.push_str("<li class=\"task-item\"><input type=\"checkbox\" checked disabled/> ");
                    render_inline_md_into(rest, 0, &mut out);
                    out.push_str("</li>\n");
                } else if let Some(rest) = item_text.strip_prefix("[ ] ") {
                    out.push_str("<li class=\"task-item\"><input type=\"checkbox\" disabled/> ");
                    render_inline_md_into(rest, 0, &mut out);
                    out.push_str("</li>\n");
                } else {
                    out.push_str("<li>");
                    render_inline_md_into(item_text, 0, &mut out);
                    out.push_str("</li>\n");
                }
                i += 1;
            }
            out.push_str("</ul>\n");
            continue;
        }

        // Ordered list (`1. ...`)
        if parse_ol_item(trimmed).is_some() {
            out.push_str("<ol>\n");
            while i < lines.len() {
                if let Some(item_text) = parse_ol_item(lines[i].trim()) {
                    out.push_str("<li>");
                    render_inline_md_into(item_text, 0, &mut out);
                    out.push_str("</li>\n");
                    i += 1;
                } else {
                    break;
                }
            }
            out.push_str("</ol>\n");
            continue;
        }

        // Paragraph (collect contiguous plain lines)
        let mut para = Vec::new();
        while i < lines.len() {
            let t = lines[i].trim();
            if t.is_empty()
                || t.starts_with("```")
                || t.starts_with('>')
                || is_horizontal_rule(t)
                || parse_atx_heading(t).is_some()
                || is_ul_item(t)
                || parse_ol_item(t).is_some()
                || (i + 1 < lines.len()
                    && lines[i].contains('|')
                    && is_gfm_table_separator(lines[i + 1]))
            {
                break;
            }
            para.push(t);
            i += 1;
        }
        if !para.is_empty() {
            out.push_str("<p>");
            if para.len() == 1 {
                render_inline_md_into(para[0], 0, &mut out);
            } else {
                let joined = para.join(" ");
                render_inline_md_into(&joined, 0, &mut out);
            }
            out.push_str("</p>\n");
        }
    }

    out
}

fn parse_atx_heading(trimmed: &str) -> Option<(usize, &str)> {
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if (1..=6).contains(&hashes) {
        let rest = &trimmed[hashes..];
        if rest.starts_with(' ') || rest.starts_with('\t') {
            return Some((hashes, rest.trim().trim_end_matches('#').trim()));
        }
    }
    None
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    let mut marker: Option<char> = None;
    let mut count = 0usize;
    for ch in trimmed.chars() {
        if ch.is_whitespace() {
            continue;
        }
        if !matches!(ch, '-' | '*' | '_') {
            return false;
        }
        match marker {
            None => marker = Some(ch),
            Some(m) if m != ch => return false,
            _ => {}
        }
        count += 1;
    }
    count >= 3
}

fn is_ul_item(trimmed: &str) -> bool {
    trimmed.starts_with("- ") || trimmed.starts_with("* ") || trimmed.starts_with("+ ")
}

fn parse_ol_item(trimmed: &str) -> Option<&str> {
    let digits = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits > 0 && digits <= 6 {
        let rest = &trimmed[digits..];
        if let Some(after) = rest.strip_prefix(". ").or_else(|| rest.strip_prefix(") ")) {
            return Some(after.trim_start());
        }
    }
    None
}

fn iter_table_cells(line: &str) -> impl Iterator<Item = &str> {
    let t = line.trim().trim_start_matches('|').trim_end_matches('|');
    t.split('|').map(str::trim)
}

fn is_gfm_table_separator(line: &str) -> bool {
    let mut any = false;
    for c in iter_table_cells(line) {
        any = true;
        if c.len() < 2 || !c.bytes().all(|b| b == b'-' || b == b':') || !c.contains('-') {
            return false;
        }
    }
    any
}

fn parse_table_alignments(sep_line: &str) -> Vec<Option<&'static str>> {
    iter_table_cells(sep_line)
        .map(|t| match (t.starts_with(':'), t.ends_with(':')) {
            (true, true) => Some("center"),
            (false, true) => Some("right"),
            (true, false) => Some("left"),
            (false, false) => None,
        })
        .collect()
}

fn render_inline_md_into(input: &str, depth: usize, out: &mut String) {
    if depth >= MAX_MARKDOWN_INLINE_DEPTH {
        html_escape_into(out, input);
        return;
    }

    const EXH_BACKTICK: u8 = 1 << 0;
    const EXH_LINK: u8 = 1 << 1;
    const EXH_BOLD_STAR: u8 = 1 << 2;
    const EXH_BOLD_UNDER: u8 = 1 << 3;
    const EXH_STRIKE: u8 = 1 << 4;
    const EXH_ITALIC_STAR: u8 = 1 << 5;
    const EXH_ITALIC_UNDER: u8 = 1 << 6;

    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut exhausted: u8 = 0;
    let mut skip_bracket_until: usize = 0;

    while i < n {
        let b = bytes[i];

        // Inline code `...`
        if b == b'`' {
            if (exhausted & EXH_BACKTICK) == 0 {
                if let Some(rel) = input[i + 1..].find('`') {
                    let end = i + 1 + rel;
                    out.push_str("<code>");
                    html_escape_into(out, &input[i + 1..end]);
                    out.push_str("</code>");
                    i = end + 1;
                    continue;
                }
                exhausted |= EXH_BACKTICK;
            }
            out.push('`');
            i += 1;
            continue;
        }

        // Image ![alt](url)
        if b == b'!' && i + 1 < n && bytes[i + 1] == b'[' {
            if (exhausted & EXH_LINK) == 0 && i + 1 >= skip_bracket_until {
                if let Some((alt, url, next_i)) =
                    parse_md_bracket_link_str(input, i + 1, &mut exhausted, &mut skip_bracket_until)
                {
                    if is_safe_http_url(url) {
                        out.push_str("<img src=\"");
                        html_escape_into(out, url);
                        out.push_str("\" alt=\"");
                        html_escape_into(out, alt);
                        out.push_str("\" loading=\"lazy\"/>");
                    } else {
                        html_escape_into(out, alt);
                    }
                    i = next_i;
                    continue;
                }
            }
            out.push('!');
            i += 1;
            continue;
        }

        // Link [label](url)
        if b == b'[' {
            if (exhausted & EXH_LINK) == 0 && i >= skip_bracket_until {
                if let Some((label, url, next_i)) =
                    parse_md_bracket_link_str(input, i, &mut exhausted, &mut skip_bracket_until)
                {
                    if is_safe_link_url(url) {
                        out.push_str("<a href=\"");
                        html_escape_into(out, url);
                        out.push_str("\" rel=\"noopener noreferrer\">");
                        render_inline_md_into(label, depth + 1, out);
                        out.push_str("</a>");
                    } else {
                        // Neutralize unsafe schemes like javascript: or data:
                        render_inline_md_into(label, depth + 1, out);
                    }
                    i = next_i;
                    continue;
                }
            }
            out.push('[');
            i += 1;
            continue;
        }

        // Bold **...** or __...__
        if (b == b'*' || b == b'_') && i + 1 < n && bytes[i + 1] == b {
            let (flag, needle) = if b == b'*' {
                (EXH_BOLD_STAR, "**")
            } else {
                (EXH_BOLD_UNDER, "__")
            };
            if (exhausted & flag) == 0 {
                if let Some(rel) = input[i + 2..].find(needle) {
                    let end = i + 2 + rel;
                    out.push_str("<strong>");
                    render_inline_md_into(&input[i + 2..end], depth + 1, out);
                    out.push_str("</strong>");
                    i = end + 2;
                    continue;
                }
                exhausted |= flag;
            }
        }

        // Strikethrough ~~...~~
        if b == b'~' && i + 1 < n && bytes[i + 1] == b'~' {
            if (exhausted & EXH_STRIKE) == 0 {
                if let Some(rel) = input[i + 2..].find("~~") {
                    let end = i + 2 + rel;
                    out.push_str("<del>");
                    render_inline_md_into(&input[i + 2..end], depth + 1, out);
                    out.push_str("</del>");
                    i = end + 2;
                    continue;
                }
                exhausted |= EXH_STRIKE;
            }
            out.push('~');
            i += 1;
            continue;
        }

        // Italic *...* or _..._
        if b == b'*' || b == b'_' {
            let (flag, ch) = if b == b'*' {
                (EXH_ITALIC_STAR, '*')
            } else {
                (EXH_ITALIC_UNDER, '_')
            };
            if (exhausted & flag) == 0 {
                match input[i + 1..].find(ch) {
                    Some(rel) => {
                        let end = i + 1 + rel;
                        if end > i + 1 {
                            out.push_str("<em>");
                            render_inline_md_into(&input[i + 1..end], depth + 1, out);
                            out.push_str("</em>");
                            i = end + 1;
                            continue;
                        }
                    }
                    None => {
                        exhausted |= flag;
                    }
                }
            }
            out.push(ch);
            i += 1;
            continue;
        }

        // Plain text run up to the next potential inline delimiter (HTML escaped in bulk)
        let start = i;
        i += 1;
        while i < n
            && !matches!(
                bytes[i],
                b'`' | b'!' | b'[' | b'*' | b'_' | b'~'
            )
        {
            i += 1;
        }
        html_escape_into(out, &input[start..i]);
    }
}

fn parse_md_bracket_link_str<'a>(
    input: &'a str,
    open_bracket: usize,
    exhausted: &mut u8,
    skip_bracket_until: &mut usize,
) -> Option<(&'a str, &'a str, usize)> {
    const EXH_LINK: u8 = 1 << 1;
    let bytes = input.as_bytes();
    let Some(close_rel) = input[open_bracket + 1..].find(']') else {
        *exhausted |= EXH_LINK;
        return None;
    };
    let close_bracket = open_bracket + 1 + close_rel;
    if close_bracket + 1 >= bytes.len() || bytes[close_bracket + 1] != b'(' {
        *skip_bracket_until = close_bracket + 1;
        return None;
    }
    let Some(paren_rel) = input[close_bracket + 2..].find(')') else {
        *exhausted |= EXH_LINK;
        return None;
    };
    let close_paren = close_bracket + 2 + paren_rel;
    let label = &input[open_bracket + 1..close_bracket];
    let url = input[close_bracket + 2..close_paren].trim();
    Some((label, url, close_paren + 1))
}

fn is_safe_http_url(url: &str) -> bool {
    is_safe_public_http_url(url)
}

fn is_valid_url_port_pt(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p >= 1)
}

fn parse_ipv4_number_pt(part: &str) -> Option<u32> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() {
            return Some(0);
        }
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()
    } else if part.starts_with('0') && part.len() > 1 {
        if !part.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        u32::from_str_radix(&part[1..], 8).ok()
    } else {
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse::<u32>().ok()
    }
}

fn parse_flexible_ipv4_pt(host: &str) -> Option<(std::net::Ipv4Addr, bool)> {
    if host.is_empty() {
        return None;
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        return Some((v4, true));
    }
    let mut vals = [0u32; 4];
    let mut len = 0usize;
    for p in host.split('.') {
        if p.is_empty() || len == 4 {
            return None;
        }
        vals[len] = parse_ipv4_number_pt(p)?;
        len += 1;
    }
    let addr = match &vals[..len] {
        [a] => *a,
        [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => (a << 24) | b,
        [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => (a << 24) | (b << 16) | c,
        [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
            (a << 24) | (b << 16) | (c << 8) | d
        }
        _ => return None,
    };
    Some((std::net::Ipv4Addr::from(addr), false))
}

fn is_valid_public_dns_host_pt(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn host_ends_in_number_pt(host: &str) -> bool {
    let Some(last) = host.rsplit('.').next() else {
        return false;
    };
    if last.is_empty() {
        return false;
    }
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X")) {
        return hex.is_empty() || hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

fn ends_with_ascii_ci(haystack: &str, suffix: &str) -> bool {
    let hb = haystack.as_bytes();
    let sb = suffix.as_bytes();
    hb.len() >= sb.len() && hb[hb.len() - sb.len()..].eq_ignore_ascii_case(sb)
}

fn is_non_public_ipv4_pt(v4: std::net::Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    let is_link_local = a == 169 && b == 254;
    let is_private =
        a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168);
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    a == 0
        || v4.is_loopback()
        || v4.is_unspecified()
        || is_link_local
        || is_private
        || is_cgnat
        || v4.is_multicast()
        || v4.is_broadcast()
        || a >= 240
}

fn is_non_public_ipv6_pt(v6: std::net::Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_non_public_ipv4_pt(v4);
    }
    let segs = v6.segments();
    let is_ipv4_compat = segs[0..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && segs[7] <= 1);
    let is_siit = segs[0..6] == [0, 0, 0, 0, 0xFFFF, 0];
    let embedded_v4 = std::net::Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (segs[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
        || (is_ipv4_compat && is_non_public_ipv4_pt(embedded_v4))
        || is_siit
        || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0]) // NAT64 /96
        || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001) // NAT64 /48
        || segs[0] == 0x2002 // 6to4
        || (segs[0] == 0x2001 && segs[1] == 0x0000) // Teredo
}

fn is_loopback_or_local_url_host(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return true;
    }
    let after_scheme = if starts_with_ignore_ascii_case(trimmed, "http://") {
        &trimmed[7..]
    } else if starts_with_ignore_ascii_case(trimmed, "https://") {
        &trimmed[8..]
    } else {
        return true;
    };
    let authority_end = after_scheme
        .find(['/', '?', '#', '\\'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return true;
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ip_str, after)) = bracketed.split_once(']') else {
            return true;
        };
        if !after.is_empty() && !after.strip_prefix(':').is_some_and(is_valid_url_port_pt) {
            return true;
        }
        if ip_str.contains('%') {
            return true;
        }
        return match ip_str.parse::<std::net::Ipv6Addr>() {
            Ok(v6) => is_non_public_ipv6_pt(v6),
            Err(_) => true,
        };
    }
    if authority.contains('[') || authority.contains(']') {
        return true;
    }
    let host = if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.contains(':') || !is_valid_url_port_pt(port_str) {
            return true;
        }
        h
    } else {
        authority
    };
    if !host.is_ascii() || host.contains('%') || host.starts_with('.') || host.contains("..") {
        return true;
    }
    let bare = host.trim_end_matches('.');
    if bare.is_empty()
        || !bare.contains('.')
        || bare.eq_ignore_ascii_case("localhost")
        || ends_with_ascii_ci(bare, ".localhost")
        || bare.eq_ignore_ascii_case("local")
        || ends_with_ascii_ci(bare, ".local")
        || bare.eq_ignore_ascii_case("metadata.goog")
        || ends_with_ascii_ci(bare, ".metadata.goog")
        || bare.eq_ignore_ascii_case("metadata.google.internal")
        || ends_with_ascii_ci(bare, ".metadata.google.internal")
        || ends_with_ascii_ci(bare, ".internal")
        || ends_with_ascii_ci(bare, ".home.arpa")
        || ends_with_ascii_ci(bare, ".lan")
    {
        return true;
    }
    if let Some((v4, is_canonical)) = parse_flexible_ipv4_pt(bare) {
        return !is_canonical || is_non_public_ipv4_pt(v4);
    }
    if host_ends_in_number_pt(bare) || !is_valid_public_dns_host_pt(bare) {
        return true;
    }
    false
}

fn is_safe_public_http_url(url: &str) -> bool {
    let t = url.trim();
    if t.is_empty()
        || t.len() > 8192
        || t.chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return false;
    }
    (starts_with_ignore_ascii_case(t, "https://") || starts_with_ignore_ascii_case(t, "http://"))
        && !is_loopback_or_local_url_host(t)
}

fn is_safe_link_url(url: &str) -> bool {
    let t = url.trim();
    if t.is_empty() || t.len() > 8192 || t.chars().any(char::is_control) {
        return false;
    }
    starts_with_ignore_ascii_case(t, "https://")
        || starts_with_ignore_ascii_case(t, "http://")
        || starts_with_ignore_ascii_case(t, "mailto:")
        || t.starts_with('#')
}

// ============================================================================
// 3. Offline Reading List (`ReadingListStore`) & HTML Archiver Sanitizer
// ============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReadingListEntry {
    pub id: String,
    pub url: String,
    pub title: String,
    #[serde(default)]
    pub excerpt: String,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub site_name: Option<String>,
    pub read: bool,
    pub scroll_percent: f32,
    pub word_count: usize,
    pub reading_time_minutes: u32,
    #[serde(default)]
    pub offline_html_sanitized: Option<String>,
    pub added_unix: u64,
    pub updated_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReadingListStore {
    pub entries: Vec<ReadingListEntry>,
    next_id: u64,
}

impl ReadingListStore {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_id: 1,
        }
    }

    pub fn load_from_path(path: &Path) -> Result<Self, PageToolsError> {
        load_json_with_backup(path, Self::new)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), PageToolsError> {
        let bytes = serde_json::to_vec_pretty(self)?;
        if bytes.len() as u64 > MAX_PAGE_TOOLS_JSON_BYTES {
            return Err(PageToolsError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "reading list store exceeds maximum persisted JSON size",
            )));
        }
        atomic_write_with_backup(path, &bytes)?;
        Ok(())
    }

    /// Saves a page into the offline reading list, automatically sanitizing raw HTML
    /// (stripping `<script>`, `<iframe>`, `on*` handlers, and dangerous schemes).
    pub fn add_or_update(
        &mut self,
        url: &str,
        title: &str,
        raw_html: Option<&str>,
        now_unix: u64,
    ) -> String {
        let sanitized = raw_html
            .filter(|h| h.len() <= MAX_OFFLINE_HTML_BYTES)
            .map(sanitize_html_for_offline_archive);
        let plain_text = sanitized
            .as_deref()
            .map(strip_all_html_tags)
            .unwrap_or_default();
        let word_count = count_words(&plain_text);
        let reading_time_minutes = ((word_count as f32) / 220.0).ceil().max(1.0) as u32;
        let excerpt: String = plain_text.chars().take(240).collect();

        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.url.eq_ignore_ascii_case(url.trim()))
        {
            if !title.trim().is_empty() {
                existing.title = title.trim().to_string();
            }
            if sanitized.is_some() {
                existing.offline_html_sanitized = sanitized;
                existing.word_count = word_count;
                existing.reading_time_minutes = reading_time_minutes;
                existing.excerpt = excerpt;
            }
            existing.updated_unix = now_unix;
            return existing.id.clone();
        }

        if self.entries.len() >= MAX_READING_LIST_ENTRIES {
            let evict_idx = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| e.read)
                .min_by_key(|(_, e)| e.updated_unix)
                .map(|(i, _)| i)
                .or_else(|| {
                    self.entries
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, e)| e.updated_unix)
                        .map(|(i, _)| i)
                });
            if let Some(idx) = evict_idx {
                self.entries.remove(idx);
            }
        }

        let cur_id = self.next_id.max(1);
        let id = format!("rl_{}", cur_id);
        self.next_id = cur_id.saturating_add(1);
        self.entries.push(ReadingListEntry {
            id: id.clone(),
            url: url.trim().to_string(),
            title: if title.trim().is_empty() {
                url.trim().to_string()
            } else {
                title.trim().to_string()
            },
            excerpt,
            author: None,
            site_name: None,
            read: false,
            scroll_percent: 0.0,
            word_count,
            reading_time_minutes,
            offline_html_sanitized: sanitized,
            added_unix: now_unix,
            updated_unix: now_unix,
        });
        id
    }

    pub fn get(&self, id: &str) -> Option<&ReadingListEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    /// Updates scroll progress (0.0..=100.0) and automatically marks the article as read at >= 90%.
    pub fn update_scroll_progress(
        &mut self,
        id: &str,
        scroll_percent: f32,
        now_unix: u64,
    ) -> Result<bool, PageToolsError> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| PageToolsError::NotFound(id.to_string()))?;
        let clamped = if scroll_percent.is_nan() {
            0.0
        } else {
            scroll_percent.clamp(0.0, 100.0)
        };
        entry.scroll_percent = clamped;
        if clamped >= 90.0 {
            entry.read = true;
        }
        entry.updated_unix = now_unix;
        Ok(entry.read)
    }

    pub fn mark_read(&mut self, id: &str, read: bool, now_unix: u64) -> Result<(), PageToolsError> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| PageToolsError::NotFound(id.to_string()))?;
        entry.read = read;
        entry.updated_unix = now_unix;
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.id != id);
        self.entries.len() != before
    }

    pub fn list(&self, only_unread: bool) -> Vec<&ReadingListEntry> {
        self.entries
            .iter()
            .filter(|e| !only_unread || !e.read)
            .collect()
    }
}

/// Sanitizes HTML for safe offline archiving and Reader Mode rendering.
/// Removes dangerous elements (`<script>`, `<iframe>`, `<object>`, `<embed>`, `<applet>`,
/// `<form>`, `<base>`, `<style>`, `<noscript>`), strips all `on*` event handler attributes,
/// and neutralizes `javascript:` / `vbscript:` / `data:text/html` URLs.
pub fn sanitize_html_for_offline_archive(html: &str) -> String {
    const STRIP_TAGS: &[&str] = &[
        "script", "iframe", "object", "embed", "applet", "style", "noscript", "form", "template",
    ];

    let mut out = String::with_capacity(html.len());
    let bytes = html.as_bytes();
    let mut i = 0usize;
    let mut unclosed_mask: u32 = 0;

    while i < bytes.len() {
        let Some(rel_lt) = html[i..].find('<') else {
            out.push_str(&html[i..]);
            break;
        };
        if rel_lt > 0 {
            out.push_str(&html[i..i + rel_lt]);
        }
        let lt = i + rel_lt;

        // Strip HTML5 comments (handles abrupt `<!-->`, `<!--->`, and `--!>` closers)
        if html[lt..].starts_with("<!--") {
            if let Some(end_idx) = skip_html5_comment(html, lt) {
                i = end_idx;
                continue;
            }
            break;
        }

        // Check if opening tag is one of the dangerous elements to strip with body
        if let Some(tag_idx) = match_opening_tag_index(bytes, lt, STRIP_TAGS) {
            let Some(open_end_rel) = find_tag_end(&html[lt..]) else {
                break;
            };
            let open_tag = &html[lt..=lt + open_end_rel];
            let after_open = lt + open_end_rel + 1;
            let tag_name = STRIP_TAGS[tag_idx];
            // In HTML5, only void elements (`<embed>`) are self-closing; `<script/>` opens a
            // raw-text script block whose body runs until `</script>` or EOF.
            let is_void_tag = tag_name == "embed";
            if is_void_tag
                && (open_tag.ends_with("/>") || (unclosed_mask & (1u32 << tag_idx)) != 0)
            {
                i = after_open;
            } else if let Some(close_rel) = find_close_tag_ci(&html[after_open..], tag_name) {
                let close_start = after_open + close_rel;
                if let Some(close_end_rel) = html[close_start..].find('>') {
                    i = close_start + close_end_rel + 1;
                } else {
                    break;
                }
            } else if is_void_tag {
                unclosed_mask |= 1u32 << tag_idx;
                i = after_open;
            } else {
                // Unclosed non-void dangerous element (e.g. `<script>...` without `</script>`):
                // consume to EOF so its script/style/iframe payload is never emitted as text.
                break;
            }
            continue;
        }

        let Some(end_rel) = find_tag_end(&html[lt..]) else {
            html_escape_into(&mut out, &html[lt..]);
            break;
        };
        let raw_tag = &html[lt..=lt + end_rel];
        sanitize_single_tag_into(raw_tag, &mut out);
        i = lt + end_rel + 1;
    }
    out
}

fn sanitize_single_tag_into(raw_tag: &str, out: &mut String) {
    let inner = raw_tag[1..raw_tag.len() - 1].trim();
    if inner.is_empty() || inner.starts_with('!') || inner.starts_with('?') {
        return;
    }
    let is_close = inner.starts_with('/');
    let is_self_close = inner.ends_with('/');
    let core = inner.trim_start_matches('/').trim_end_matches('/').trim();
    let mut parts = core.splitn(2, char::is_whitespace);
    let raw_name = parts.next().unwrap_or("");
    let attrs_raw = parts.next().unwrap_or("");

    // Longest allowed tag ("figcaption") is 10 bytes — lowercase on the stack with zero alloc.
    if raw_name.is_empty() || raw_name.len() > 16 || !raw_name.is_ascii() {
        return;
    }
    let mut name_buf = [0u8; 16];
    for (dst, &src) in name_buf.iter_mut().zip(raw_name.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    let tag_name = std::str::from_utf8(&name_buf[..raw_name.len()]).unwrap_or("");

    const ALLOWED_TAGS: &[&str] = &[
        "article", "section", "main", "div", "p", "br", "hr", "h1", "h2", "h3", "h4", "h5", "h6",
        "ul", "ol", "li", "dl", "dt", "dd", "blockquote", "pre", "code", "strong", "b", "em", "i",
        "u", "s", "del", "ins", "mark", "small", "sub", "sup", "a", "img", "figure", "figcaption",
        "table", "thead", "tbody", "tfoot", "tr", "th", "td", "caption", "span", "time", "cite",
        "abbr", "details", "summary",
    ];

    if !ALLOWED_TAGS.contains(&tag_name) {
        return;
    }
    if is_close {
        out.push_str("</");
        out.push_str(tag_name);
        out.push('>');
        return;
    }

    out.push('<');
    out.push_str(tag_name);

    if !attrs_raw.is_empty() {
        let attrs = parse_tag_attributes(attrs_raw);
        for (k, v) in attrs {
            // Never allow inline event handlers (`on*`) or style/srcdoc injection
            if starts_with_ignore_ascii_case(&k, "on")
                || k.eq_ignore_ascii_case("srcdoc")
                || k.eq_ignore_ascii_case("style")
            {
                continue;
            }
            if k.eq_ignore_ascii_case("href") {
                if is_safe_link_url(&v) {
                    out.push_str(" href=\"");
                    html_escape_into(out, &v);
                    out.push_str("\" rel=\"noopener noreferrer\"");
                }
            } else if k.eq_ignore_ascii_case("src") {
                if is_safe_http_url(&v) {
                    out.push_str(" src=\"");
                    html_escape_into(out, &v);
                    out.push('"');
                }
            } else {
                let canon = if k.eq_ignore_ascii_case("alt") {
                    Some("alt")
                } else if k.eq_ignore_ascii_case("title") {
                    Some("title")
                } else if k.eq_ignore_ascii_case("id") {
                    Some("id")
                } else if k.eq_ignore_ascii_case("colspan") {
                    Some("colspan")
                } else if k.eq_ignore_ascii_case("rowspan") {
                    Some("rowspan")
                } else if k.eq_ignore_ascii_case("datetime") {
                    Some("datetime")
                } else if k.eq_ignore_ascii_case("lang") {
                    Some("lang")
                } else {
                    None
                };
                if let Some(attr_name) = canon {
                    out.push(' ');
                    out.push_str(attr_name);
                    out.push_str("=\"");
                    html_escape_into(out, &v);
                    out.push('"');
                }
            }
        }
    }

    if is_self_close || matches!(tag_name, "br" | "hr" | "img") {
        out.push_str("/>");
    } else {
        out.push('>');
    }
}

// ============================================================================
// 4. Reader Mode (`ReaderModeExtractor` & `singularity://reader` Generator)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadingAnchor {
    pub level: u8,
    pub id: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedArticle {
    pub url: String,
    pub title: String,
    #[serde(default)]
    pub byline: Option<String>,
    #[serde(default)]
    pub site_name: Option<String>,
    pub excerpt: String,
    pub content_html: String,
    pub text_content: String,
    pub word_count: usize,
    pub reading_time_minutes: u32,
    pub toc: Vec<HeadingAnchor>,
    #[serde(skip)]
    pub(crate) pre_sanitized: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum ReaderTheme {
    #[default]
    OledBlack,
    Slate,
    Sepia,
    Light,
    WcagAaa,
}


#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReaderRenderOptions {
    pub theme: ReaderTheme,
    pub font_family: String,
    pub use_open_dyslexic: bool,
    pub font_size_px: u8,
    pub line_height: f32,
    pub max_width_ch: u8,
    /// Optional Line Focus mode highlighting 1, 3, or 5 lines while dimming peripheral text.
    pub line_focus_lines: Option<u8>,
}

impl Default for ReaderRenderOptions {
    fn default() -> Self {
        Self {
            theme: ReaderTheme::OledBlack,
            font_family: "Georgia, 'Iowan Old Style', serif".into(),
            use_open_dyslexic: false,
            font_size_px: 19,
            line_height: 1.7,
            max_width_ch: 68,
            line_focus_lines: None,
        }
    }
}

pub struct ReaderModeExtractor;

impl ReaderModeExtractor {
    /// Heuristically determines whether `html` looks like a readable article rather than a web app
    /// or navigation portal.
    pub fn is_probably_readerable(html: &str) -> bool {
        if html.len() < 200 {
            return false;
        }
        let cleaned = strip_elements_with_body(
            html,
            &["script", "style", "nav", "header", "footer", "aside", "noscript", "svg"],
        );
        let has_article_tag = find_substr_ci(&cleaned, "<article").is_some()
            || find_substr_ci(&cleaned, "<main").is_some();

        // Count substantial <p> blocks (>= 60 chars) in O(N) without re-scanning unclosed </p>
        let mut substantial_p_chars = 0usize;
        let mut p_count = 0usize;
        let mut cursor = 0usize;
        let mut has_close_p = true;
        while let Some(rel) = find_tag_ci(&cleaned[cursor..], "p") {
            let start = cursor + rel;
            let Some(open_end) = cleaned[start..].find('>') else {
                break;
            };
            let body_start = start + open_end + 1;
            let body_end = if has_close_p {
                match find_close_tag_ci(&cleaned[body_start..], "p") {
                    Some(close_rel) => body_start + close_rel,
                    None => {
                        has_close_p = false;
                        let mut end = body_start.saturating_add(4000).min(cleaned.len());
                        while end > body_start && !cleaned.is_char_boundary(end) {
                            end -= 1;
                        }
                        end
                    }
                }
            } else {
                let mut end = body_start.saturating_add(4000).min(cleaned.len());
                while end > body_start && !cleaned.is_char_boundary(end) {
                    end -= 1;
                }
                end
            };
            let text = strip_all_html_tags(&cleaned[body_start..body_end]);
            let char_len = text.trim().chars().count();
            if char_len >= 60 {
                substantial_p_chars += char_len;
                p_count += 1;
                if substantial_p_chars >= 280
                    || (has_article_tag && substantial_p_chars >= 160 && p_count >= 2)
                {
                    return true;
                }
            }
            cursor = body_end;
            if cursor >= cleaned.len() {
                break;
            }
        }

        substantial_p_chars >= 280 || (has_article_tag && substantial_p_chars >= 160 && p_count >= 2)
    }

    /// Pure-Rust Readability article extractor returning cleaned content HTML, metadata,
    /// reading time estimate, and an extracted Table of Contents (`Vec<HeadingAnchor>`).
    pub fn extract_article(url: &str, html: &str) -> ExtractedArticle {
        let meta_clean = strip_elements_with_body(
            html,
            &["script", "style", "noscript", "iframe", "template", "svg"],
        );
        let title = extract_meta_content(&meta_clean, "property", "og:title")
            .or_else(|| extract_tag_inner_text(&meta_clean, "h1"))
            .or_else(|| extract_tag_inner_text(&meta_clean, "title"))
            .unwrap_or_else(|| url.to_string())
            .trim()
            .to_string();

        let byline = extract_meta_content(&meta_clean, "name", "author")
            .or_else(|| extract_meta_content(&meta_clean, "property", "article:author"));
        let site_name = extract_meta_content(&meta_clean, "property", "og:site_name");

        let stripped = strip_elements_with_body(
            &meta_clean,
            &["nav", "header", "footer", "aside", "form", "button"],
        );

        // Prefer <article>, then <main>, then best-scoring <body>/<section>
        let raw_content = extract_best_container(&stripped).unwrap_or(stripped);
        let sanitized = sanitize_html_for_offline_archive(&raw_content);
        let (content_with_anchors, toc) = inject_heading_anchors(&sanitized);
        let text_content = strip_all_html_tags(&content_with_anchors);
        let word_count = count_words(&text_content);
        let reading_time_minutes = ((word_count as f32) / 220.0).ceil().max(1.0) as u32;
        let excerpt: String = text_content.chars().take(240).collect();

        ExtractedArticle {
            url: url.to_string(),
            title,
            byline,
            site_name,
            excerpt,
            content_html: content_with_anchors,
            text_content,
            word_count,
            reading_time_minutes,
            toc,
            pre_sanitized: true,
        }
    }

    /// Generates a complete, self-contained `singularity://reader` HTML page supporting
    /// OLED / Slate / Sepia / Light / WCAG AAA themes, `OpenDyslexic`, and Line Focus (1/3/5 lines).
    pub fn render_reader_page_html(
        article: &ExtractedArticle,
        opts: &ReaderRenderOptions,
    ) -> String {
        let (bg, surface, fg, muted, accent, border) = match opts.theme {
            ReaderTheme::OledBlack => ("#000000", "#0C0D12", "#F5F3EE", "#8A8D96", "#38D9F5", "#1A1B20"),
            ReaderTheme::Slate => ("#141821", "#1B212E", "#E6ECF5", "#93A0B8", "#B975FF", "#2A3244"),
            ReaderTheme::Sepia => ("#F4ECD8", "#EBE0C5", "#3B2F21", "#705D46", "#8B4513", "#D8C9A8"),
            ReaderTheme::Light => ("#FFFFFF", "#F6F7F9", "#17181C", "#5B606B", "#005FCC", "#E1E4EA"),
            ReaderTheme::WcagAaa => ("#000000", "#0A0A0A", "#FFFFFF", "#FFEE00", "#00FFFF", "#FFFFFF"),
        };

        let font_stack = if opts.use_open_dyslexic {
            "'OpenDyslexic', 'OpenDyslexic3', 'Comic Sans MS', sans-serif".to_string()
        } else {
            sanitize_css_font_family(&opts.font_family)
        };

        let safe_lh = if opts.line_height.is_finite() {
            opts.line_height.clamp(1.2, 2.6)
        } else {
            1.7
        };
        let focus_lines = opts
            .line_focus_lines
            .map(|n| match n {
                1 | 3 | 5 => n,
                n if n <= 2 => 1,
                n if n <= 4 => 3,
                _ => 5,
            });
        let focus_css = if let Some(lines) = focus_lines {
            let band_em = (lines as f32) * safe_lh;
            format!(
                ".line-focus-mask{{position:fixed;inset:0;pointer-events:none;z-index:20;\
                 background:linear-gradient(to bottom,rgba(0,0,0,.78) calc(50vh - {half:.2}em),\
                 transparent calc(50vh - {half:.2}em),transparent calc(50vh + {half:.2}em),\
                 rgba(0,0,0,.78) calc(50vh + {half:.2}em));}}",
                half = band_em / 2.0
            )
        } else {
            String::new()
        };

        let mut toc_html = String::new();
        if !article.toc.is_empty() {
            toc_html.push_str("<nav class=\"toc\" aria-label=\"Table of Contents\"><strong>Contents</strong><ul>");
            for h in &article.toc {
                let indent = (h.level.saturating_sub(1) as usize) * 12;
                let _ = write!(
                    toc_html,
                    "<li style=\"margin-left:{}px\"><a href=\"#{}\">{}</a></li>",
                    indent,
                    html_escape(&h.id),
                    html_escape(&h.text)
                );
            }
            toc_html.push_str("</ul></nav>");
        }

        let byline_html = article
            .byline
            .as_deref()
            .map(|b| format!("<span>{}</span> · ", html_escape(b)))
            .unwrap_or_default();
        let focus_div = if let Some(lines) = focus_lines {
            format!(
                "<div class=\"line-focus-mask\" data-line-focus=\"{}\"></div>",
                lines
            )
        } else {
            String::new()
        };

        let sanitized_owned;
        let content_html: &str = if article.pre_sanitized {
            &article.content_html
        } else {
            sanitized_owned = sanitize_html_for_offline_archive(&article.content_html);
            &sanitized_owned
        };

        format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">\
             <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src https: data:;\">\
             <title>{title} — Singularity Reader</title>\
             <style>\
             :root{{--bg:{bg};--surface:{surface};--fg:{fg};--muted:{muted};--accent:{accent};--border:{border};}}\
             body{{margin:0;background:var(--bg);color:var(--fg);font-family:{font};font-size:{fs}px;line-height:{lh};}}\
             .reader-shell{{max-width:{mw}ch;margin:3rem auto;padding:0 1.5rem 6rem;}}\
             header{{border-bottom:1px solid var(--border);padding-bottom:1.25rem;margin-bottom:2rem;}}\
             h1{{line-height:1.2;margin:0 0 .75rem;}}\
             .meta{{color:var(--muted);font-size:.85em;}}\
             a{{color:var(--accent);}}\
             .toc{{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:1rem 1.25rem;margin-bottom:2rem;font-size:.85em;}}\
             .toc ul{{list-style:none;padding:0;margin:.5rem 0 0;}}\
             .toc li{{margin:.25rem 0;}}\
             blockquote{{border-left:3px solid var(--accent);margin:1.25rem 0;padding:.25rem 1rem;color:var(--muted);}}\
             pre,code{{background:var(--surface);border-radius:6px;}}\
             pre{{padding:1rem;overflow-x:auto;border:1px solid var(--border);}}\
             img{{max-width:100%;height:auto;border-radius:8px;}}\
             {focus_css}\
             </style></head><body data-theme=\"{theme_name:?}\">{focus_div}\
             <main class=\"reader-shell\">\
             <header><h1>{title}</h1><div class=\"meta\">{byline}<span>{words} words · {mins} min read</span></div></header>\
             {toc}\
             <article>{content}</article>\
             </main></body></html>",
            title = html_escape(&article.title),
            bg = bg,
            surface = surface,
            fg = fg,
            muted = muted,
            accent = accent,
            border = border,
            font = font_stack,
            fs = opts.font_size_px.clamp(12, 36),
            lh = safe_lh,
            mw = opts.max_width_ch.clamp(40, 100),
            focus_css = focus_css,
            theme_name = opts.theme,
            focus_div = focus_div,
            byline = byline_html,
            words = article.word_count,
            mins = article.reading_time_minutes,
            toc = toc_html,
            content = content_html,
        )
    }
}

fn sanitize_css_font_family(raw: &str) -> String {
    const SAFE_FALLBACK: &str = "Georgia, 'Iowan Old Style', serif";
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 200 {
        return SAFE_FALLBACK.to_string();
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | ',' | '-' | '\''))
    {
        return SAFE_FALLBACK.to_string();
    }
    if trimmed.bytes().filter(|&b| b == b'\'').count() % 2 != 0 {
        return SAFE_FALLBACK.to_string();
    }
    trimmed.to_string()
}

fn extract_best_container(html: &str) -> Option<String> {
    for tag in ["article", "main"] {
        if let Some(body) = extract_tag_inner_html(html, tag) {
            if strip_all_html_tags(&body).trim().chars().count() >= 120 {
                return Some(body);
            }
        }
    }
    extract_tag_inner_html(html, "body")
}

fn inject_heading_anchors(sanitized_html: &str) -> (String, Vec<HeadingAnchor>) {
    let mut out = String::with_capacity(sanitized_html.len() + 128);
    let mut toc = Vec::new();
    let mut used_ids: HashSet<String> = HashSet::new();
    let mut i = 0usize;
    let bytes = sanitized_html.as_bytes();
    let mut unclosed_h_mask: u8 = 0;

    while i < bytes.len() {
        let Some(rel_lt) = sanitized_html[i..].find('<') else {
            out.push_str(&sanitized_html[i..]);
            break;
        };
        if rel_lt > 0 {
            out.push_str(&sanitized_html[i..i + rel_lt]);
        }
        let lt = i + rel_lt;

        if lt + 2 < bytes.len()
            && (bytes[lt + 1] == b'h' || bytes[lt + 1] == b'H')
            && (b'1'..=b'6').contains(&bytes[lt + 2])
            && matches!(bytes.get(lt + 3).copied(), Some(b'>' | b' ' | b'\t'))
        {
            let level = bytes[lt + 2] - b'0';
            let bit = 1u8 << level;
            if (unclosed_h_mask & bit) == 0 {
                if let Some(open_end) = sanitized_html[lt..].find('>') {
                    let close_tag = match level {
                        1 => "</h1>",
                        2 => "</h2>",
                        3 => "</h3>",
                        4 => "</h4>",
                        5 => "</h5>",
                        _ => "</h6>",
                    };
                    let after_open = lt + open_end + 1;
                    if let Some(close_rel) = find_substr_ci(&sanitized_html[after_open..], close_tag) {
                        let inner = &sanitized_html[after_open..after_open + close_rel];
                        let plain = strip_all_html_tags(inner).trim().to_string();
                        let mut id = slugify_heading(&plain);
                        if id.is_empty() {
                            id = format!("section-{}", toc.len() + 1);
                        }
                        let base = id.clone();
                        let mut suffix = 2usize;
                        while !used_ids.insert(id.clone()) {
                            id = format!("{}-{}", base, suffix);
                            suffix += 1;
                        }
                        if !plain.is_empty() {
                            toc.push(HeadingAnchor {
                                level,
                                id: id.clone(),
                                text: plain,
                            });
                        }
                        let _ = write!(out, "<h{} id=\"", level);
                        html_escape_into(&mut out, &id);
                        out.push_str("\">");
                        out.push_str(inner);
                        let _ = write!(out, "</h{}>", level);
                        i = after_open + close_rel + close_tag.len();
                        continue;
                    } else {
                        unclosed_h_mask |= bit;
                    }
                }
            }
        }
        out.push('<');
        i = lt + 1;
    }

    (out, toc)
}

// ============================================================================
// 5. PDF Annotations (`PdfAnnotationStore`, `PdfFormState`) & Capture Annotations
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PdfRect {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PdfAnnotationKind {
    Highlight {
        rects: Vec<PdfRect>,
        color_hex: String,
        opacity: f32,
        #[serde(default)]
        quoted_text: Option<String>,
    },
    InkStroke {
        points: Vec<(f32, f32)>,
        stroke_width: f32,
        color_hex: String,
        opacity: f32,
    },
    FreeText {
        rect: PdfRect,
        text: String,
        font_size: f32,
        color_hex: String,
    },
    StickyNote {
        x: f32,
        y: f32,
        text: String,
        color_hex: String,
        #[serde(default)]
        resolved: bool,
    },
    Signature {
        rect: PdfRect,
        strokes: Vec<Vec<(f32, f32)>>,
        #[serde(default)]
        signer_name: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfAnnotation {
    pub id: String,
    pub page_index: u32,
    pub kind: PdfAnnotationKind,
    #[serde(default)]
    pub author: Option<String>,
    pub created_unix: u64,
    pub updated_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum PdfFormFieldValue {
    Text(String),
    Checkbox(bool),
    Radio(String),
    Choice(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfFormField {
    pub name: String,
    pub page_index: u32,
    pub value: PdfFormFieldValue,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfFormState {
    pub document_id: String,
    pub fields: HashMap<String, PdfFormField>,
    pub updated_unix: u64,
}

impl PdfFormState {
    pub fn set_field(&mut self, field: PdfFormField, now_unix: u64) {
        self.fields.insert(field.name.clone(), field);
        self.updated_unix = now_unix;
    }

    pub fn missing_required_fields(&self) -> Vec<&str> {
        self.fields
            .values()
            .filter(|f| {
                f.required
                    && match &f.value {
                        PdfFormFieldValue::Text(s) | PdfFormFieldValue::Radio(s) => {
                            s.trim().is_empty()
                        }
                        PdfFormFieldValue::Checkbox(b) => !b,
                        PdfFormFieldValue::Choice(v) => v.is_empty(),
                    }
            })
            .map(|f| f.name.as_str())
            .collect()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PdfDocumentAnnotations {
    pub document_id: String,
    pub annotations: Vec<PdfAnnotation>,
    pub form_state: PdfFormState,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PdfAnnotationStore {
    pub documents: HashMap<String, PdfDocumentAnnotations>,
    next_id: u64,
}

impl PdfAnnotationStore {
    pub fn new() -> Self {
        Self {
            documents: HashMap::new(),
            next_id: 1,
        }
    }

    pub fn add_annotation(
        &mut self,
        document_id: &str,
        page_index: u32,
        kind: PdfAnnotationKind,
        author: Option<String>,
        now_unix: u64,
    ) -> String {
        let cur_id = self.next_id.max(1);
        let id = format!("pdfa_{}", cur_id);
        self.next_id = cur_id.saturating_add(1);
        let doc = self
            .documents
            .entry(document_id.to_string())
            .or_insert_with(|| PdfDocumentAnnotations {
                document_id: document_id.to_string(),
                annotations: Vec::new(),
                form_state: PdfFormState {
                    document_id: document_id.to_string(),
                    fields: HashMap::new(),
                    updated_unix: now_unix,
                },
            });
        doc.annotations.push(PdfAnnotation {
            id: id.clone(),
            page_index,
            kind,
            author,
            created_unix: now_unix,
            updated_unix: now_unix,
        });
        id
    }

    pub fn remove_annotation(&mut self, document_id: &str, annotation_id: &str) -> bool {
        if let Some(doc) = self.documents.get_mut(document_id) {
            let before = doc.annotations.len();
            doc.annotations.retain(|a| a.id != annotation_id);
            return doc.annotations.len() != before;
        }
        false
    }

    pub fn annotations_on_page(&self, document_id: &str, page_index: u32) -> Vec<&PdfAnnotation> {
        self.documents
            .get(document_id)
            .map(|d| {
                d.annotations
                    .iter()
                    .filter(|a| a.page_index == page_index)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn form_state_mut(&mut self, document_id: &str) -> &mut PdfFormState {
        &mut self
            .documents
            .entry(document_id.to_string())
            .or_insert_with(|| PdfDocumentAnnotations {
                document_id: document_id.to_string(),
                annotations: Vec::new(),
                form_state: PdfFormState {
                    document_id: document_id.to_string(),
                    fields: HashMap::new(),
                    updated_unix: 0,
                },
            })
            .form_state
    }
}

// --- Capture Annotation Document ---

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "tool", rename_all = "snake_case")]
pub enum CaptureToolKind {
    Crop {
        x: f32,
        y: f32,
        width: f32,
        height: f32,
    },
    Arrow {
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
        color_hex: String,
        stroke_width: f32,
    },
    Rect {
        x: f32,
        y: f32,
        width: f32,
        height: f32,
        color_hex: String,
        stroke_width: f32,
        #[serde(default)]
        fill_hex: Option<String>,
    },
    Pen {
        points: Vec<(f32, f32)>,
        color_hex: String,
        stroke_width: f32,
    },
    Blur {
        x: f32,
        y: f32,
        width: f32,
        height: f32,
        radius: f32,
    },
    Pixelate {
        x: f32,
        y: f32,
        width: f32,
        height: f32,
        block_size: u32,
    },
    Text {
        x: f32,
        y: f32,
        content: String,
        font_size: f32,
        color_hex: String,
        #[serde(default)]
        background_hex: Option<String>,
    },
    StepBadge {
        x: f32,
        y: f32,
        step_number: u32,
        radius: f32,
        color_hex: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaptureAnnotationItem {
    pub id: String,
    pub tool: CaptureToolKind,
    pub z_index: i32,
    pub visible: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureAnnotationDocument {
    pub id: String,
    #[serde(default)]
    pub source_url: Option<String>,
    pub image_width: u32,
    pub image_height: u32,
    pub items: Vec<CaptureAnnotationItem>,
    next_id: u64,
    #[serde(skip)]
    undo_stack: VecDeque<CaptureUndoOp>,
    #[serde(skip)]
    redo_stack: VecDeque<CaptureUndoOp>,
}

const MAX_CAPTURE_UNDO_HISTORY: usize = 200;

#[derive(Debug, Clone, PartialEq)]
enum CaptureUndoOp {
    Add {
        index: usize,
        item: CaptureAnnotationItem,
    },
    Remove {
        index: usize,
        item: CaptureAnnotationItem,
    },
}

impl CaptureAnnotationDocument {
    pub fn new(id: &str, source_url: Option<String>, width: u32, height: u32) -> Self {
        Self {
            id: id.to_string(),
            source_url,
            image_width: width,
            image_height: height,
            items: Vec::new(),
            next_id: 1,
            undo_stack: VecDeque::new(),
            redo_stack: VecDeque::new(),
        }
    }

    fn push_undo(&mut self, op: CaptureUndoOp) {
        if self.undo_stack.len() >= MAX_CAPTURE_UNDO_HISTORY {
            self.undo_stack.pop_front();
        }
        self.undo_stack.push_back(op);
    }

    fn push_redo(&mut self, op: CaptureUndoOp) {
        if self.redo_stack.len() >= MAX_CAPTURE_UNDO_HISTORY {
            self.redo_stack.pop_front();
        }
        self.redo_stack.push_back(op);
    }

    pub fn next_step_number(&self) -> u32 {
        self.items
            .iter()
            .filter_map(|i| match i.tool {
                CaptureToolKind::StepBadge { step_number, .. } => Some(step_number),
                _ => None,
            })
            .max()
            .unwrap_or(0)
            .saturating_add(1)
    }

    pub fn add_item(&mut self, tool: CaptureToolKind) -> String {
        self.redo_stack.clear();
        let cur_id = self.next_id.max(1);
        let id = format!("cap_{}", cur_id);
        self.next_id = cur_id.saturating_add(1);
        let z = self.items.len() as i32;
        let item = CaptureAnnotationItem {
            id: id.clone(),
            tool,
            z_index: z,
            visible: true,
        };
        let index = self.items.len();
        self.items.push(item.clone());
        self.push_undo(CaptureUndoOp::Add { index, item });
        id
    }

    pub fn remove_item(&mut self, id: &str) -> bool {
        let Some(index) = self.items.iter().position(|i| i.id == id) else {
            return false;
        };
        self.redo_stack.clear();
        let item = self.items.remove(index);
        self.push_undo(CaptureUndoOp::Remove { index, item });
        true
    }

    pub fn undo(&mut self) -> bool {
        let Some(op) = self.undo_stack.pop_back() else {
            return false;
        };
        match op {
            CaptureUndoOp::Add { index, item } => {
                let removed = if index < self.items.len() && self.items[index].id == item.id {
                    self.items.remove(index)
                } else if let Some(pos) = self.items.iter().rposition(|i| i.id == item.id) {
                    self.items.remove(pos)
                } else {
                    item
                };
                self.push_redo(CaptureUndoOp::Add {
                    index,
                    item: removed,
                });
            }
            CaptureUndoOp::Remove { index, item } => {
                let insert_at = index.min(self.items.len());
                self.items.insert(insert_at, item.clone());
                self.push_redo(CaptureUndoOp::Remove {
                    index: insert_at,
                    item,
                });
            }
        }
        true
    }

    pub fn redo(&mut self) -> bool {
        let Some(op) = self.redo_stack.pop_back() else {
            return false;
        };
        match op {
            CaptureUndoOp::Add { index, item } => {
                let insert_at = index.min(self.items.len());
                self.items.insert(insert_at, item.clone());
                self.push_undo(CaptureUndoOp::Add {
                    index: insert_at,
                    item,
                });
            }
            CaptureUndoOp::Remove { index, item } => {
                let removed = if index < self.items.len() && self.items[index].id == item.id {
                    self.items.remove(index)
                } else if let Some(pos) = self.items.iter().position(|i| i.id == item.id) {
                    self.items.remove(pos)
                } else {
                    item
                };
                self.push_undo(CaptureUndoOp::Remove {
                    index,
                    item: removed,
                });
            }
        }
        true
    }

    /// Renders all visible capture annotations to a standalone vector SVG overlay.
    pub fn render_overlay_svg(&self) -> String {
        let fin = |v: f32| if v.is_finite() { v } else { 0.0 };
        let fin_non_neg = |v: f32| if v.is_finite() && v >= 0.0 { v } else { 0.0 };
        let mut body = String::new();
        for item in &self.items {
            if !item.visible {
                continue;
            }
            match &item.tool {
                CaptureToolKind::Crop { x, y, width, height } => {
                    let _ = write!(
                        body,
                        "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"none\" stroke=\"#38D9F5\" stroke-dasharray=\"6 4\" stroke-width=\"2\"/>",
                        fin(*x), fin(*y), fin_non_neg(*width), fin_non_neg(*height)
                    );
                }
                CaptureToolKind::Arrow { x1, y1, x2, y2, color_hex, stroke_width } => {
                    let _ = write!(
                        body,
                        "<line x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"{}\" stroke-width=\"{}\" stroke-linecap=\"round\"/>",
                        fin(*x1), fin(*y1), fin(*x2), fin(*y2), html_escape(color_hex), fin_non_neg(*stroke_width)
                    );
                }
                CaptureToolKind::Rect { x, y, width, height, color_hex, stroke_width, fill_hex } => {
                    let fill = fill_hex.as_deref().unwrap_or("none");
                    let _ = write!(
                        body,
                        "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{}\" stroke=\"{}\" stroke-width=\"{}\"/>",
                        fin(*x), fin(*y), fin_non_neg(*width), fin_non_neg(*height), html_escape(fill), html_escape(color_hex), fin_non_neg(*stroke_width)
                    );
                }
                CaptureToolKind::Pen { points, color_hex, stroke_width } => {
                    if !points.is_empty() {
                        let pts: String = points
                            .iter()
                            .map(|(px, py)| format!("{},{}", fin(*px), fin(*py)))
                            .collect::<Vec<_>>()
                            .join(" ");
                        let _ = write!(
                            body,
                            "<polyline points=\"{}\" fill=\"none\" stroke=\"{}\" stroke-width=\"{}\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>",
                            pts, html_escape(color_hex), fin_non_neg(*stroke_width)
                        );
                    }
                }
                CaptureToolKind::Blur { x, y, width, height, radius } => {
                    let _ = write!(
                        body,
                        "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"rgba(0,0,0,0.45)\" data-blur-radius=\"{}\"/>",
                        fin(*x), fin(*y), fin_non_neg(*width), fin_non_neg(*height), fin_non_neg(*radius)
                    );
                }
                CaptureToolKind::Pixelate { x, y, width, height, block_size } => {
                    let _ = write!(
                        body,
                        "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"rgba(0,0,0,0.65)\" data-pixel-block=\"{}\"/>",
                        fin(*x), fin(*y), fin_non_neg(*width), fin_non_neg(*height), block_size
                    );
                }
                CaptureToolKind::Text { x, y, content, font_size, color_hex, .. } => {
                    let _ = write!(
                        body,
                        "<text x=\"{}\" y=\"{}\" font-size=\"{}\" fill=\"{}\" font-family=\"system-ui,sans-serif\">{}</text>",
                        fin(*x), fin(*y), fin_non_neg(*font_size), html_escape(color_hex), html_escape(content)
                    );
                }
                CaptureToolKind::StepBadge { x, y, step_number, radius, color_hex } => {
                    let safe_r = fin_non_neg(*radius);
                    let _ = write!(
                        body,
                        "<g><circle cx=\"{x}\" cy=\"{y}\" r=\"{r}\" fill=\"{c}\"/><text x=\"{x}\" y=\"{y}\" text-anchor=\"middle\" dominant-baseline=\"central\" fill=\"#000000\" font-weight=\"700\" font-size=\"{fs}\">{n}</text></g>",
                        x = fin(*x),
                        y = fin(*y),
                        r = safe_r,
                        c = html_escape(color_hex),
                        fs = (safe_r * 1.1).max(10.0),
                        n = step_number
                    );
                }
            }
        }
        format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {} {}\">{}</svg>",
            self.image_width, self.image_height, body
        )
    }
}

// ============================================================================
// 6. Text Fragments (`#:~:text=`) Builder (WICG Scroll-to-Text-Fragment)
// ============================================================================

/// Builds a WICG Scroll-to-Text-Fragment URL (`#:~:text=...`) with automatic anti-ambiguity
/// prefix/suffix context when `selected_text` appears multiple times in `page_text`,
/// and strict RFC 3986 + `-` (`%2D`) + `,` (`%2C`) encoding.
pub fn build_text_fragment_url(
    page_url: &str,
    page_text: &str,
    selected_text: &str,
) -> Option<String> {
    let base_url = page_url.trim().split('#').next()?.trim();
    let sel = selected_text.trim();
    if base_url.is_empty() || sel.is_empty() {
        return None;
    }

    // Locate occurrences of `sel` in `page_text`
    let occurrences: Vec<usize> = page_text.match_indices(sel).map(|(idx, _)| idx).collect();

    let (prefix_ctx, suffix_ctx) = if occurrences.len() > 1 {
        let first_pos = occurrences[0];
        let before = &page_text[..first_pos];
        let after = &page_text[first_pos + sel.len()..];

        let prev_words: Vec<&str> = before.split_whitespace().collect();
        let next_words: Vec<&str> = after.split_whitespace().collect();

        // Find minimal prefix/suffix context that uniquely disambiguates occurrence 0
        let mut chosen_prefix: Option<String> = None;
        let mut chosen_suffix: Option<String> = None;
        for w_count in 1..=4 {
            let p = if prev_words.len() >= w_count {
                Some(prev_words[prev_words.len() - w_count..].join(" "))
            } else if !prev_words.is_empty() {
                Some(prev_words.join(" "))
            } else {
                None
            };
            let s = if next_words.len() >= w_count {
                Some(next_words[..w_count].join(" "))
            } else if !next_words.is_empty() {
                Some(next_words.join(" "))
            } else {
                None
            };

            let unique = occurrences[1..].iter().all(|&other_pos| {
                let ob = page_text[..other_pos].trim_end();
                let oa = page_text[other_pos + sel.len()..].trim_start();
                let p_match = p.as_deref().is_none_or(|pw| ob.ends_with(pw));
                let s_match = s.as_deref().is_none_or(|sw| oa.starts_with(sw));
                !(p_match && s_match)
            });

            chosen_prefix = p;
            chosen_suffix = s;
            if unique {
                break;
            }
        }
        (chosen_prefix, chosen_suffix)
    } else {
        (None, None)
    };

    // Range encoding for very long selections (> 240 chars)
    let words: Vec<&str> = sel.split_whitespace().collect();
    let core_fragment = if sel.len() > 240 && words.len() >= 10 {
        let start_phrase = words[..4].join(" ");
        let end_phrase = words[words.len() - 4..].join(" ");
        format!(
            "{},{}",
            encode_text_fragment_term(&start_phrase),
            encode_text_fragment_term(&end_phrase)
        )
    } else {
        encode_text_fragment_term(sel)
    };

    let mut directive = String::new();
    if let Some(p) = prefix_ctx {
        directive.push_str(&encode_text_fragment_term(&p));
        directive.push_str("-,");
    }
    directive.push_str(&core_fragment);
    if let Some(s) = suffix_ctx {
        directive.push_str(",-");
        directive.push_str(&encode_text_fragment_term(&s));
    }

    Some(format!("{}#:~:text={}", base_url, directive))
}

fn encode_text_fragment_term(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for b in input.bytes() {
        match b {
            // WICG requires '-' and ',' to be percent-encoded even though unreserved in RFC 3986
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0F) as usize] as char);
            }
        }
    }
    out
}

// ============================================================================
// 7. Pure-Rust Developer Viewers (View Source, JSONPath, XML/XPath, Diff, RSS, Smart Copy)
// ============================================================================

/// Formats raw HTML source into an OLED-themed syntax-highlighted viewer with clickable `#L<n>`
/// line anchors, collapsible `<details open>` regions for large blocks, and safe clickable links.
pub fn format_view_source_html(url: &str, raw_html: &str) -> String {
    let mut out = String::with_capacity(raw_html.len() * 2 + 1280);
    out.push_str(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">\
         <title>view-source:",
    );
    html_escape_into(&mut out, url);
    out.push_str(
        "</title>\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline';\">\
         <style>\
         body{margin:0;background:#000000;color:#F5F3EE;font:13px/1.55 'SF Mono','Cascadia Code',ui-monospace,monospace;}\
         .bar{position:sticky;top:0;background:#0C0D12;border-bottom:1px solid #1A1B20;padding:8px 14px;color:#38D9F5;}\
         .src-line{display:flex;padding:0 12px;}\
         .src-line:target{background:#1B1F30;}\
         .ln{min-width:4ch;text-align:right;padding-right:14px;color:#5C5E65;text-decoration:none;user-select:none;}\
         .code{white-space:pre-wrap;word-break:break-all;}\
         .hl-tag{color:#38D9F5;}.hl-attr{color:#B975FF;}.hl-str{color:#F0B254;}.hl-cmt{color:#6A737D;font-style:italic;}\
         .hl-link{color:#FFDF9E;text-decoration:underline;}\
         details.fold>summary{list-style:disclosure-closed inside;cursor:pointer;}\
         details.fold[open]>summary{list-style:disclosure-open inside;}\
         </style></head><body>\
         <div class=\"bar\">view-source:",
    );
    html_escape_into(&mut out, url);
    out.push_str("</div><div class=\"src-wrap\">");

    let mut lex_state = ViewSourceLexState::default();
    let mut open_folds: Vec<&'static str> = Vec::new();
    const FOLD_TAGS: &[&str] = &["head", "style", "script"];

    let detect_open_fold_tag = |trimmed: &str| -> Option<&'static str> {
        for &tag in FOLD_TAGS {
            if trimmed.len() > tag.len()
                && trimmed.as_bytes()[0] == b'<'
                && trimmed[1..1 + tag.len()].eq_ignore_ascii_case(tag)
            {
                let next = trimmed.as_bytes().get(1 + tag.len()).copied();
                if matches!(next, None | Some(b'>') | Some(b'/') | Some(b' ') | Some(b'\t')) {
                    return Some(tag);
                }
            }
        }
        None
    };

    let detect_close_fold_tag = |trimmed: &str| -> Option<&'static str> {
        for &tag in FOLD_TAGS {
            if trimmed.len() >= 2 + tag.len()
                && trimmed.starts_with("</")
                && trimmed[2..2 + tag.len()].eq_ignore_ascii_case(tag)
            {
                let next = trimmed.as_bytes().get(2 + tag.len()).copied();
                if matches!(next, Some(b'>') | Some(b' ') | Some(b'\t')) {
                    return Some(tag);
                }
            }
        }
        None
    };

    let line_closes_tag = |trimmed: &str, tag: &str| -> bool {
        find_close_tag_ci(trimmed, tag).is_some()
    };

    for (idx, line) in raw_html.lines().enumerate() {
        let ln = idx + 1;
        let trimmed = line.trim();
        let open_tag = detect_open_fold_tag(trimmed).filter(|&tag| !line_closes_tag(trimmed, tag));
        let close_tag = if open_tag.is_none() {
            detect_close_fold_tag(trimmed)
        } else {
            None
        };

        if let Some(tag) = open_tag {
            open_folds.push(tag);
            out.push_str("<details open class=\"fold\"><summary>");
        }
        let _ = write!(
            out,
            "<div class=\"src-line\" id=\"L{ln}\"><a class=\"ln\" href=\"#L{ln}\">{ln}</a><span class=\"code\">",
        );
        highlight_html_source_line_into(line, &mut lex_state, &mut out);
        out.push_str("</span></div>\n");
        if open_tag.is_some() {
            out.push_str("</summary>");
        }
        if let Some(tag) = close_tag {
            if let Some(pos) = open_folds.iter().rposition(|&t| t == tag) {
                while open_folds.len() > pos {
                    open_folds.pop();
                    out.push_str("</details>");
                }
            }
        }
    }

    while open_folds.pop().is_some() {
        out.push_str("</details>");
    }

    out.push_str("</div></body></html>");
    out
}

#[derive(Default)]
struct ViewSourceLexState {
    in_comment: bool,
    comment_just_opened: bool,
    in_tag: bool,
    in_quote: Option<u8>,
    last_attr_is_url: bool,
    expect_attr_value: bool,
}

fn find_html5_comment_close_in_slice(s: &str, allow_abrupt: bool) -> Option<usize> {
    let bytes = s.as_bytes();
    if allow_abrupt {
        if bytes.first() == Some(&b'>') {
            return Some(1);
        }
        if bytes.starts_with(b"->") {
            return Some(2);
        }
    }
    let mut j = 0usize;
    while j + 2 < bytes.len() {
        if bytes[j] == b'-' && bytes[j + 1] == b'-' {
            if bytes[j + 2] == b'>' {
                return Some(j + 3);
            }
            if bytes[j + 2] == b'!' && j + 3 < bytes.len() && bytes[j + 3] == b'>' {
                return Some(j + 4);
            }
        }
        j += 1;
    }
    None
}

fn highlight_html_source_line_into(line: &str, state: &mut ViewSourceLexState, out: &mut String) {
    let mut i = 0usize;
    let bytes = line.as_bytes();

    while i < bytes.len() {
        if state.in_comment {
            let allow_abrupt = state.comment_just_opened && i == 0;
            state.comment_just_opened = false;
            if let Some(end_len) = find_html5_comment_close_in_slice(&line[i..], allow_abrupt) {
                let chunk = &line[i..i + end_len];
                out.push_str("<span class=\"hl-cmt\">");
                html_escape_into(out, chunk);
                out.push_str("</span>");
                i += end_len;
                state.in_comment = false;
            } else {
                out.push_str("<span class=\"hl-cmt\">");
                html_escape_into(out, &line[i..]);
                out.push_str("</span>");
                break;
            }
            continue;
        }

        if state.in_tag {
            highlight_tag_continuation_into(line, &mut i, state, out);
            continue;
        }

        if line[i..].starts_with("<!--") {
            state.in_comment = true;
            if let Some(end_len) = find_html5_comment_close_in_slice(&line[i + 4..], true) {
                let chunk = &line[i..i + 4 + end_len];
                out.push_str("<span class=\"hl-cmt\">");
                html_escape_into(out, chunk);
                out.push_str("</span>");
                i += 4 + end_len;
                state.in_comment = false;
                state.comment_just_opened = false;
            } else {
                out.push_str("<span class=\"hl-cmt\">");
                html_escape_into(out, &line[i..]);
                out.push_str("</span>");
                state.comment_just_opened = i + 4 == bytes.len();
                break;
            }
            continue;
        }

        if bytes[i] == b'<' {
            let start = i;
            i += 1;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && bytes[i] != b'>'
                && !(bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'>')
            {
                i += 1;
            }
            out.push_str("<span class=\"hl-tag\">");
            html_escape_into(out, &line[start..i]);
            out.push_str("</span>");
            state.in_tag = true;
            state.in_quote = None;
            state.last_attr_is_url = false;
            state.expect_attr_value = false;
            continue;
        }

        let next_lt = line[i..].find('<').unwrap_or(line.len() - i);
        html_escape_into(out, &line[i..i + next_lt]);
        i += next_lt;
    }
}

fn highlight_tag_continuation_into(
    line: &str,
    i: &mut usize,
    state: &mut ViewSourceLexState,
    out: &mut String,
) {
    let bytes = line.as_bytes();
    let n = bytes.len();

    if let Some(q) = state.in_quote {
        let start = *i;
        while *i < n && bytes[*i] != q {
            *i += 1;
        }
        out.push_str("<span class=\"hl-str\">");
        html_escape_into(out, &line[start..(*i).min(n)]);
        if *i < n {
            out.push_str(if q == b'"' { "&quot;" } else { "&#39;" });
            *i += 1;
            state.in_quote = None;
            state.last_attr_is_url = false;
            state.expect_attr_value = false;
        }
        out.push_str("</span>");
        return;
    }

    while *i < n {
        if bytes[*i] == b'>' || (bytes[*i] == b'/' && *i + 1 < n && bytes[*i + 1] == b'>') {
            let close_len = if bytes[*i] == b'>' { 1 } else { 2 };
            out.push_str("<span class=\"hl-tag\">");
            html_escape_into(out, &line[*i..*i + close_len]);
            out.push_str("</span>");
            *i += close_len;
            state.in_tag = false;
            state.last_attr_is_url = false;
            state.expect_attr_value = false;
            return;
        }
        if bytes[*i] == b'/' && !state.expect_attr_value {
            out.push('/');
            *i += 1;
            state.last_attr_is_url = false;
            continue;
        }
        if bytes[*i].is_ascii_whitespace() {
            out.push(bytes[*i] as char);
            *i += 1;
            continue;
        }
        if bytes[*i] == b'"' || bytes[*i] == b'\'' {
            let q = bytes[*i];
            let q_esc = if q == b'"' { "&quot;" } else { "&#39;" };
            let start = *i + 1;
            *i += 1;
            while *i < n && bytes[*i] != q {
                *i += 1;
            }
            let val = &line[start..(*i).min(n)];
            let closed = *i < n;
            if closed {
                *i += 1;
            } else {
                state.in_quote = Some(q);
            }
            out.push_str("<span class=\"hl-str\">");
            out.push_str(q_esc);
            if closed && state.last_attr_is_url && is_safe_http_url(val) {
                out.push_str("<a class=\"hl-link\" href=\"");
                html_escape_into(out, val);
                out.push_str("\" rel=\"noopener noreferrer\">");
                html_escape_into(out, val);
                out.push_str("</a>");
            } else {
                html_escape_into(out, val);
            }
            if closed {
                out.push_str(q_esc);
                state.last_attr_is_url = false;
                state.expect_attr_value = false;
            }
            out.push_str("</span>");
            if !closed {
                return;
            }
            continue;
        }
        if bytes[*i] == b'=' {
            out.push('=');
            *i += 1;
            state.expect_attr_value = true;
            continue;
        }
        if state.expect_attr_value {
            let start = *i;
            while *i < n
                && !bytes[*i].is_ascii_whitespace()
                && bytes[*i] != b'>'
                && !(bytes[*i] == b'/' && *i + 1 < n && bytes[*i + 1] == b'>')
            {
                *i += 1;
            }
            let val = &line[start..*i];
            out.push_str("<span class=\"hl-str\">");
            if state.last_attr_is_url && is_safe_http_url(val) {
                out.push_str("<a class=\"hl-link\" href=\"");
                html_escape_into(out, val);
                out.push_str("\" rel=\"noopener noreferrer\">");
                html_escape_into(out, val);
                out.push_str("</a>");
            } else {
                html_escape_into(out, val);
            }
            out.push_str("</span>");
            state.last_attr_is_url = false;
            state.expect_attr_value = false;
            continue;
        }
        let start = *i;
        while *i < n
            && !bytes[*i].is_ascii_whitespace()
            && !matches!(bytes[*i], b'=' | b'>' | b'/')
        {
            *i += 1;
        }
        if *i == start {
            if let Some(ch) = line[*i..].chars().next() {
                let next_i = *i + ch.len_utf8();
                html_escape_into(out, &line[*i..next_i]);
                *i = next_i;
                state.last_attr_is_url = false;
                continue;
            }
            break;
        }
        let attr = &line[start..*i];
        state.last_attr_is_url = attr.eq_ignore_ascii_case("href") || attr.eq_ignore_ascii_case("src");
        out.push_str("<span class=\"hl-attr\">");
        html_escape_into(out, attr);
        out.push_str("</span>");
    }
}

// --- JSONPath Evaluator & Collapsible JSON Viewer ---

#[derive(Debug, Clone)]
enum JsonPathStep {
    Key(String),
    Index(isize),
    Slice(Option<isize>, Option<isize>),
    Wildcard,
    RecursiveKey(String),
    RecursiveIndex(isize),
    RecursiveSlice(Option<isize>, Option<isize>),
    RecursiveWildcard,
}

const MAX_QUERY_STEPS: usize = 32;
const MAX_QUERY_MATCHES: usize = 10_000;
const MAX_XML_QUERY_DEPTH: usize = 96;
const MAX_QUERY_VISITS: usize = 200_000;

/// Evaluates JSONPath expressions (`$.a.b[0]`, `$..key`, `$..[0]`, `[*]`, `['key']`, `[-1]`, `[0:2]`)
/// over a `serde_json::Value` in pure Rust with strict step, cardinality, and visit bounds.
pub fn evaluate_jsonpath(value: &serde_json::Value, expr: &str) -> Vec<serde_json::Value> {
    let steps = match parse_jsonpath(expr) {
        Some(s) if s.len() <= MAX_QUERY_STEPS => s,
        _ => return Vec::new(),
    };
    let mut current: Vec<&serde_json::Value> = vec![value];
    let mut visit_budget = MAX_QUERY_VISITS;

    for step in steps {
        let mut next: Vec<&serde_json::Value> = Vec::new();
        for node in current {
            if next.len() >= MAX_QUERY_MATCHES || visit_budget == 0 {
                break;
            }
            visit_budget = visit_budget.saturating_sub(1);
            match &step {
                JsonPathStep::Key(k) => {
                    if let Some(v) = node.as_object().and_then(|o| o.get(k)) {
                        next.push(v);
                    }
                }
                JsonPathStep::Index(idx) => {
                    if let Some(arr) = node.as_array() {
                        let resolved = if *idx < 0 {
                            (arr.len() as isize).saturating_add(*idx)
                        } else {
                            *idx
                        };
                        if resolved >= 0 && (resolved as usize) < arr.len() {
                            next.push(&arr[resolved as usize]);
                        }
                    }
                }
                JsonPathStep::Slice(start_opt, end_opt) => {
                    if let Some(arr) = node.as_array() {
                        let len = arr.len() as isize;
                        let s = start_opt
                            .map(|v| {
                                if v < 0 {
                                    len.saturating_add(v).max(0)
                                } else {
                                    v.min(len)
                                }
                            })
                            .unwrap_or(0) as usize;
                        let e = end_opt
                            .map(|v| {
                                if v < 0 {
                                    len.saturating_add(v).max(0)
                                } else {
                                    v.min(len)
                                }
                            })
                            .unwrap_or(len) as usize;
                        if s < e {
                            let remaining = MAX_QUERY_MATCHES.saturating_sub(next.len());
                            next.extend(arr[s..e].iter().take(remaining));
                        }
                    }
                }
                JsonPathStep::Wildcard => {
                    let remaining = MAX_QUERY_MATCHES.saturating_sub(next.len());
                    match node {
                        serde_json::Value::Array(arr) => next.extend(arr.iter().take(remaining)),
                        serde_json::Value::Object(obj) => next.extend(obj.values().take(remaining)),
                        _ => {}
                    }
                }
                JsonPathStep::RecursiveKey(k) => {
                    collect_recursive_key_bounded(
                        node,
                        k,
                        &mut next,
                        0,
                        MAX_QUERY_MATCHES,
                        &mut visit_budget,
                    );
                }
                JsonPathStep::RecursiveIndex(idx) => {
                    collect_recursive_index_bounded(
                        node,
                        *idx,
                        &mut next,
                        0,
                        MAX_QUERY_MATCHES,
                        &mut visit_budget,
                    );
                }
                JsonPathStep::RecursiveSlice(start_opt, end_opt) => {
                    collect_recursive_slice_bounded(
                        node,
                        *start_opt,
                        *end_opt,
                        &mut next,
                        0,
                        MAX_QUERY_MATCHES,
                        &mut visit_budget,
                    );
                }
                JsonPathStep::RecursiveWildcard => {
                    collect_recursive_all_bounded(
                        node,
                        &mut next,
                        0,
                        MAX_QUERY_MATCHES,
                        &mut visit_budget,
                    );
                }
            }
        }
        next.truncate(MAX_QUERY_MATCHES);
        current = next;
    }

    current.into_iter().cloned().collect()
}

fn collect_recursive_index_bounded<'a>(
    node: &'a serde_json::Value,
    idx: isize,
    out: &mut Vec<&'a serde_json::Value>,
    depth: usize,
    limit: usize,
    budget: &mut usize,
) {
    if depth > 64 || out.len() >= limit || *budget == 0 {
        return;
    }
    *budget = budget.saturating_sub(1);
    match node {
        serde_json::Value::Array(arr) => {
            let resolved = if idx < 0 {
                (arr.len() as isize).saturating_add(idx)
            } else {
                idx
            };
            if resolved >= 0 && (resolved as usize) < arr.len() && out.len() < limit {
                out.push(&arr[resolved as usize]);
            }
            for item in arr {
                if out.len() >= limit || *budget == 0 {
                    break;
                }
                collect_recursive_index_bounded(item, idx, out, depth + 1, limit, budget);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                if out.len() >= limit || *budget == 0 {
                    break;
                }
                collect_recursive_index_bounded(v, idx, out, depth + 1, limit, budget);
            }
        }
        _ => {}
    }
}

fn collect_recursive_slice_bounded<'a>(
    node: &'a serde_json::Value,
    start_opt: Option<isize>,
    end_opt: Option<isize>,
    out: &mut Vec<&'a serde_json::Value>,
    depth: usize,
    limit: usize,
    budget: &mut usize,
) {
    if depth > 64 || out.len() >= limit || *budget == 0 {
        return;
    }
    *budget = budget.saturating_sub(1);
    match node {
        serde_json::Value::Array(arr) => {
            let len = arr.len() as isize;
            let s = start_opt
                .map(|v| {
                    if v < 0 {
                        len.saturating_add(v).max(0)
                    } else {
                        v.min(len)
                    }
                })
                .unwrap_or(0) as usize;
            let e = end_opt
                .map(|v| {
                    if v < 0 {
                        len.saturating_add(v).max(0)
                    } else {
                        v.min(len)
                    }
                })
                .unwrap_or(len) as usize;
            if s < e {
                let remaining = limit.saturating_sub(out.len());
                out.extend(arr[s..e].iter().take(remaining));
            }
            for item in arr {
                if out.len() >= limit || *budget == 0 {
                    break;
                }
                collect_recursive_slice_bounded(
                    item,
                    start_opt,
                    end_opt,
                    out,
                    depth + 1,
                    limit,
                    budget,
                );
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                if out.len() >= limit || *budget == 0 {
                    break;
                }
                collect_recursive_slice_bounded(
                    v,
                    start_opt,
                    end_opt,
                    out,
                    depth + 1,
                    limit,
                    budget,
                );
            }
        }
        _ => {}
    }
}

fn collect_recursive_key_bounded<'a>(
    node: &'a serde_json::Value,
    key: &str,
    out: &mut Vec<&'a serde_json::Value>,
    depth: usize,
    limit: usize,
    budget: &mut usize,
) {
    if depth > 64 || out.len() >= limit || *budget == 0 {
        return;
    }
    *budget = budget.saturating_sub(1);
    match node {
        serde_json::Value::Object(map) => {
            if let Some(v) = map.get(key) {
                if out.len() < limit {
                    out.push(v);
                }
            }
            for v in map.values() {
                if out.len() >= limit || *budget == 0 {
                    break;
                }
                collect_recursive_key_bounded(v, key, out, depth + 1, limit, budget);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                if out.len() >= limit || *budget == 0 {
                    break;
                }
                collect_recursive_key_bounded(item, key, out, depth + 1, limit, budget);
            }
        }
        _ => {}
    }
}

fn collect_recursive_all_bounded<'a>(
    node: &'a serde_json::Value,
    out: &mut Vec<&'a serde_json::Value>,
    depth: usize,
    limit: usize,
    budget: &mut usize,
) {
    if depth > 64 || out.len() >= limit || *budget == 0 {
        return;
    }
    *budget = budget.saturating_sub(1);
    match node {
        serde_json::Value::Object(map) => {
            for v in map.values() {
                if out.len() >= limit || *budget == 0 {
                    break;
                }
                out.push(v);
                collect_recursive_all_bounded(v, out, depth + 1, limit, budget);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                if out.len() >= limit || *budget == 0 {
                    break;
                }
                out.push(item);
                collect_recursive_all_bounded(item, out, depth + 1, limit, budget);
            }
        }
        _ => {}
    }
}

/// Finds the byte index of the closing `]` matching an opening `[` at index 0,
/// respecting single- and double-quoted strings (including backslash escapes).
fn find_matching_bracket(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'[') {
        return None;
    }
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate().skip(1) {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
        } else if b == b'\'' || b == b'"' {
            quote = Some(b);
        } else if b == b']' {
            return Some(idx);
        }
    }
    None
}

fn parse_jsonpath(expr: &str) -> Option<Vec<JsonPathStep>> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut i = if bytes[0] == b'$' { 1 } else { 0 };
    let mut steps = Vec::new();

    while i < bytes.len() {
        if steps.len() >= MAX_QUERY_STEPS {
            return None;
        }
        if trimmed[i..].starts_with("..") {
            i += 2;
            if i < bytes.len() && bytes[i] == b'*' {
                steps.push(JsonPathStep::RecursiveWildcard);
                i += 1;
            } else if i < bytes.len() && bytes[i] == b'[' {
                // `$..[0]`, `$..[0:2]`, `$..[*]` or `$..['k']`
                let end = i + find_matching_bracket(&trimmed[i..])?;
                let inner = trimmed[i + 1..end].trim();
                if inner == "*" {
                    steps.push(JsonPathStep::RecursiveWildcard);
                } else if (inner.starts_with('\'') && inner.ends_with('\'') && inner.len() >= 2)
                    || (inner.starts_with('"') && inner.ends_with('"') && inner.len() >= 2)
                {
                    steps.push(JsonPathStep::RecursiveKey(
                        inner[1..inner.len() - 1].to_string(),
                    ));
                } else if let Some((s_str, e_str)) = inner.split_once(':') {
                    let s = if s_str.trim().is_empty() {
                        None
                    } else {
                        Some(s_str.trim().parse::<isize>().ok()?)
                    };
                    let e = if e_str.trim().is_empty() {
                        None
                    } else {
                        Some(e_str.trim().parse::<isize>().ok()?)
                    };
                    steps.push(JsonPathStep::RecursiveSlice(s, e));
                } else if let Ok(idx) = inner.parse::<isize>() {
                    steps.push(JsonPathStep::RecursiveIndex(idx));
                } else {
                    return None;
                }
                i = end + 1;
            } else {
                let start = i;
                while i < bytes.len() && !matches!(bytes[i], b'.' | b'[') {
                    i += 1;
                }
                if i == start {
                    return None;
                }
                steps.push(JsonPathStep::RecursiveKey(trimmed[start..i].to_string()));
            }
        } else if bytes[i] == b'.' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            if bytes[i] == b'*' {
                steps.push(JsonPathStep::Wildcard);
                i += 1;
            } else {
                let start = i;
                while i < bytes.len() && !matches!(bytes[i], b'.' | b'[') {
                    i += 1;
                }
                if i == start {
                    return None;
                }
                steps.push(JsonPathStep::Key(trimmed[start..i].to_string()));
            }
        } else if bytes[i] == b'[' {
            let end = i + find_matching_bracket(&trimmed[i..])?;
            let inner = trimmed[i + 1..end].trim();
            if inner == "*" {
                steps.push(JsonPathStep::Wildcard);
            } else if (inner.starts_with('\'') && inner.ends_with('\'') && inner.len() >= 2)
                || (inner.starts_with('"') && inner.ends_with('"') && inner.len() >= 2)
            {
                steps.push(JsonPathStep::Key(inner[1..inner.len() - 1].to_string()));
            } else if let Some((s_str, e_str)) = inner.split_once(':') {
                let s = if s_str.trim().is_empty() {
                    None
                } else {
                    Some(s_str.trim().parse::<isize>().ok()?)
                };
                let e = if e_str.trim().is_empty() {
                    None
                } else {
                    Some(e_str.trim().parse::<isize>().ok()?)
                };
                steps.push(JsonPathStep::Slice(s, e));
            } else {
                let idx = inner.parse::<isize>().ok()?;
                steps.push(JsonPathStep::Index(idx));
            }
            i = end + 1;
        } else {
            // Bare leading key without `$` or `.`
            let start = i;
            while i < bytes.len() && !matches!(bytes[i], b'.' | b'[') {
                i += 1;
            }
            steps.push(JsonPathStep::Key(trimmed[start..i].to_string()));
        }
    }
    Some(steps)
}

const MAX_VIEWER_NODES: usize = 50_000;
const MAX_VIEWER_HTML_BYTES: usize = 8 * 1024 * 1024;
const MAX_XML_NODES: usize = 50_000;

struct ViewerRenderBudget {
    remaining_nodes: usize,
    max_bytes: usize,
    truncated: bool,
}

impl ViewerRenderBudget {
    fn new() -> Self {
        Self {
            remaining_nodes: MAX_VIEWER_NODES,
            max_bytes: MAX_VIEWER_HTML_BYTES,
            truncated: false,
        }
    }

    fn consume(&mut self, current_len: usize) -> bool {
        if self.truncated || self.remaining_nodes == 0 || current_len >= self.max_bytes {
            self.truncated = true;
            return false;
        }
        self.remaining_nodes -= 1;
        true
    }
}

fn html_escape_into_bounded(out: &mut String, s: &str, budget: &mut ViewerRenderBudget) {
    for ch in s.chars() {
        if out.len() >= budget.max_bytes {
            budget.truncated = true;
            return;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
}

/// Renders a `serde_json::Value` into an interactive collapsible OLED HTML JSON Viewer.
pub fn render_json_viewer_html(title: &str, value: &serde_json::Value) -> String {
    let mut tree = String::with_capacity(1024);
    let mut path_buf = String::with_capacity(64);
    path_buf.push('$');
    let mut budget = ViewerRenderBudget::new();
    render_json_node(value, &mut path_buf, 0, &mut budget, &mut tree);
    if budget.truncated {
        tree.push_str("<div class=\"jnull\">[truncated]</div>");
    }
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline';\">\
         <title>{title}</title>\
         <style>body{{background:#000;color:#F5F3EE;font:13px/1.6 ui-monospace,monospace;padding:16px;}}\
         details{{margin-left:16px;}}summary{{cursor:pointer;color:#8A8D96;}}\
         .jk{{color:#B975FF;}}.js{{color:#F0B254;}}.jn{{color:#38D9F5;}}.jb{{color:#7EE787;}}.jnull{{color:#FF7B72;}}\
         </style></head><body><h1>{title}</h1><div class=\"json-root\">{tree}</div></body></html>",
        title = html_escape(title),
        tree = tree
    )
}

fn render_json_node(
    val: &serde_json::Value,
    path_buf: &mut String,
    depth: usize,
    budget: &mut ViewerRenderBudget,
    out: &mut String,
) {
    use std::fmt::Write as _;
    if !budget.consume(out.len()) {
        return;
    }
    if depth > 48 {
        out.push_str("<span class=\"jnull\">[max depth]</span>");
        return;
    }
    match val {
        serde_json::Value::Null => out.push_str("<span class=\"jnull\">null</span>"),
        serde_json::Value::Bool(b) => {
            let _ = write!(out, "<span class=\"jb\">{}</span>", b);
        }
        serde_json::Value::Number(n) => {
            let _ = write!(out, "<span class=\"jn\">{}</span>", n);
        }
        serde_json::Value::String(s) => {
            out.push_str("<span class=\"js\">\"");
            html_escape_into_bounded(out, s, budget);
            out.push_str("\"</span>");
        }
        serde_json::Value::Array(arr) => {
            out.push_str("<details open data-path=\"");
            html_escape_into_bounded(out, path_buf, budget);
            let _ = write!(out, "\"><summary>[ {} items ]</summary>", arr.len());
            let base_len = path_buf.len();
            for (idx, item) in arr.iter().enumerate() {
                if budget.truncated {
                    break;
                }
                path_buf.truncate(base_len);
                let _ = write!(path_buf, "[{}]", idx);
                let _ = write!(out, "<div><span class=\"jk\">[{}]</span>: ", idx);
                render_json_node(item, path_buf, depth + 1, budget, out);
                out.push_str("</div>");
            }
            path_buf.truncate(base_len);
            out.push_str("</details>");
        }
        serde_json::Value::Object(map) => {
            out.push_str("<details open data-path=\"");
            html_escape_into_bounded(out, path_buf, budget);
            let _ = write!(out, "\"><summary>{{ {} keys }}</summary>", map.len());
            let base_len = path_buf.len();
            for (k, v) in map {
                if budget.truncated {
                    break;
                }
                path_buf.truncate(base_len);
                path_buf.push('.');
                path_buf.push_str(k);
                out.push_str("<div><span class=\"jk\">\"");
                html_escape_into_bounded(out, k, budget);
                out.push_str("\"</span>: ");
                render_json_node(v, path_buf, depth + 1, budget, out);
                out.push_str("</div>");
            }
            path_buf.truncate(base_len);
            out.push_str("</details>");
        }
    }
}

// --- Pure-Rust XML Tree Parser, Simple XPath & XML Viewer ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmlElement {
    pub name: String,
    pub attributes: Vec<(String, String)>,
    pub children: Vec<XmlNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum XmlNode {
    Element(XmlElement),
    Text(String),
    Comment(String),
    CData(String),
}

impl XmlElement {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn text_content(&self) -> String {
        let mut out = String::new();
        self.append_text_content(&mut out);
        out
    }

    pub fn append_text_content(&self, out: &mut String) {
        self.append_text_content_bounded(out, 0);
    }

    fn append_text_content_bounded(&self, out: &mut String, depth: usize) {
        if depth > MAX_XML_QUERY_DEPTH {
            return;
        }
        for ch in &self.children {
            match ch {
                XmlNode::Text(t) | XmlNode::CData(t) => out.push_str(t),
                XmlNode::Element(el) => el.append_text_content_bounded(out, depth + 1),
                XmlNode::Comment(_) => {}
            }
        }
    }
}

/// Parses an XML document into an `XmlElement` tree safely (rejects `<!ENTITY`, caps depth & nodes,
/// rejects trailing garbage after the root element).
pub fn parse_xml_tree(xml: &str) -> Result<XmlElement, PageToolsError> {
    let xml = xml.strip_prefix('\u{FEFF}').unwrap_or(xml);
    if xml.len() > 16 * 1024 * 1024 {
        return Err(PageToolsError::InvalidXml("XML exceeds 16 MiB".into()));
    }
    let mut parser = XmlTreeParser {
        src: xml,
        pos: 0,
        depth: 0,
        node_count: 0,
    };
    parser.skip_prolog()?;
    let root = parser.parse_element()?;
    parser.skip_epilog()?;
    Ok(root)
}

fn find_doctype_end(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    let mut bracket_depth: usize = 0;
    let mut in_quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => in_quote = Some(b),
            b'[' => bracket_depth = bracket_depth.saturating_add(1),
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'>' if bracket_depth == 0 => return Some(i),
            _ => {}
        }
    }
    None
}

struct XmlTreeParser<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
    node_count: usize,
}

impl<'a> XmlTreeParser<'a> {
    fn bump_node(&mut self) -> Result<(), PageToolsError> {
        self.node_count = self.node_count.saturating_add(1);
        if self.node_count > MAX_XML_NODES {
            return Err(PageToolsError::InvalidXml("max node count exceeded".into()));
        }
        Ok(())
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && self.src.as_bytes()[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn skip_prolog(&mut self) -> Result<(), PageToolsError> {
        loop {
            self.skip_ws();
            let rest = &self.src[self.pos..];
            if rest.starts_with("<?") {
                let end = rest
                    .find("?>")
                    .ok_or_else(|| PageToolsError::InvalidXml("unterminated PI".into()))?;
                self.pos += end + 2;
            } else if let Some(comment_rest) = rest.strip_prefix("<!--") {
                let end = comment_rest
                    .find("-->")
                    .ok_or_else(|| PageToolsError::InvalidXml("unterminated comment".into()))?;
                self.pos += 4 + end + 3;
            } else if starts_with_ignore_ascii_case(rest, "<!DOCTYPE") {
                let end = find_doctype_end(rest)
                    .ok_or_else(|| PageToolsError::InvalidXml("unterminated DOCTYPE".into()))?;
                if find_substr_ci(&rest[..=end], "<!ENTITY").is_some() {
                    return Err(PageToolsError::InvalidXml(
                        "ENTITY declarations rejected".into(),
                    ));
                }
                self.pos += end + 1;
            } else if starts_with_ignore_ascii_case(rest, "<!ENTITY") {
                return Err(PageToolsError::InvalidXml(
                    "ENTITY declarations rejected".into(),
                ));
            } else {
                break;
            }
        }
        Ok(())
    }

    fn skip_epilog(&mut self) -> Result<(), PageToolsError> {
        loop {
            self.skip_ws();
            if self.pos >= self.src.len() {
                return Ok(());
            }
            let rest = &self.src[self.pos..];
            if rest.starts_with("<?") {
                let end = rest
                    .find("?>")
                    .ok_or_else(|| PageToolsError::InvalidXml("unterminated PI".into()))?;
                self.pos += end + 2;
            } else if let Some(comment_rest) = rest.strip_prefix("<!--") {
                let end = comment_rest
                    .find("-->")
                    .ok_or_else(|| PageToolsError::InvalidXml("unterminated comment".into()))?;
                self.pos += 4 + end + 3;
            } else {
                return Err(PageToolsError::InvalidXml(format!(
                    "unexpected trailing content after root element at byte {}",
                    self.pos
                )));
            }
        }
    }

    fn parse_element(&mut self) -> Result<XmlElement, PageToolsError> {
        self.bump_node()?;
        self.depth += 1;
        if self.depth > 96 {
            return Err(PageToolsError::InvalidXml("max nesting depth exceeded".into()));
        }
        self.skip_ws();
        if !self.src[self.pos..].starts_with('<') {
            return Err(PageToolsError::InvalidXml(format!(
                "expected '<' at byte {}",
                self.pos
            )));
        }
        let end_rel = find_tag_end(&self.src[self.pos..])
            .ok_or_else(|| PageToolsError::InvalidXml("unterminated opening tag".into()))?;
        let raw_tag = &self.src[self.pos + 1..self.pos + end_rel];
        self.pos += end_rel + 1;

        let self_closing = raw_tag.trim_end().ends_with('/');
        let core = raw_tag.trim().trim_end_matches('/').trim();
        let mut parts = core.splitn(2, char::is_whitespace);
        let name = parts.next().unwrap_or("").to_string();
        if name.is_empty() || name.starts_with(['/', '!', '?']) {
            return Err(PageToolsError::InvalidXml(format!("invalid tag name '{}'", name)));
        }
        let attributes = parse_tag_attributes(parts.next().unwrap_or(""));
        let mut children = Vec::new();

        if !self_closing {
            loop {
                if self.pos >= self.src.len() {
                    return Err(PageToolsError::InvalidXml(format!(
                        "unclosed element <{}>",
                        name
                    )));
                }
                let rest = &self.src[self.pos..];
                if rest.starts_with("</") {
                    let close_end = rest
                        .find('>')
                        .ok_or_else(|| PageToolsError::InvalidXml("unterminated close tag".into()))?;
                    let close_name = rest[2..close_end].trim();
                    self.pos += close_end + 1;
                    if close_name != name {
                        return Err(PageToolsError::InvalidXml(format!(
                            "mismatched closing tag </{}> for <{}>",
                            close_name, name
                        )));
                    }
                    break;
                } else if let Some(pi_rest) = rest.strip_prefix("<?") {
                    let end = pi_rest
                        .find("?>")
                        .ok_or_else(|| PageToolsError::InvalidXml("unterminated PI".into()))?;
                    self.pos += 2 + end + 2;
                } else if let Some(comment_rest) = rest.strip_prefix("<!--") {
                    let end = comment_rest
                        .find("-->")
                        .ok_or_else(|| PageToolsError::InvalidXml("unterminated comment".into()))?;
                    self.bump_node()?;
                    children.push(XmlNode::Comment(comment_rest[..end].to_string()));
                    self.pos += 4 + end + 3;
                } else if let Some(cdata_rest) = rest.strip_prefix("<![CDATA[") {
                    let end = cdata_rest
                        .find("]]>")
                        .ok_or_else(|| PageToolsError::InvalidXml("unterminated CDATA".into()))?;
                    self.bump_node()?;
                    children.push(XmlNode::CData(cdata_rest[..end].to_string()));
                    self.pos += 9 + end + 3;
                } else if rest.starts_with('<') {
                    children.push(XmlNode::Element(self.parse_element()?));
                } else {
                    let next_lt = rest.find('<').unwrap_or(rest.len());
                    let text = html_unescape(&rest[..next_lt]);
                    if !text.trim().is_empty() {
                        self.bump_node()?;
                        children.push(XmlNode::Text(text));
                    }
                    self.pos += next_lt;
                }
            }
        }

        self.depth -= 1;
        Ok(XmlElement {
            name,
            attributes,
            children,
        })
    }
}

fn find_next_xpath_slash(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut bracket_depth: usize = 0;
    let mut in_quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => in_quote = Some(b),
            b'[' => bracket_depth = bracket_depth.saturating_add(1),
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'/' if bracket_depth == 0 => return Some(i),
            _ => {}
        }
    }
    None
}

/// Evaluates simple XPath expressions (`/root/item`, `//item`, `//item[1]`, `//item[@id='2']`,
/// `//item/@href`, `//title/text()`) against a parsed `XmlElement` with strict step/match bounds.
pub fn evaluate_xpath_simple(root: &XmlElement, expr: &str) -> Vec<String> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    // Tokenize into `(recursive: bool, segment: &str)`
    let mut steps: Vec<(bool, &str)> = Vec::new();
    let mut rest = trimmed;
    while !rest.is_empty() {
        let recursive = if let Some(r) = rest.strip_prefix("//") {
            rest = r;
            true
        } else if let Some(r) = rest.strip_prefix('/') {
            rest = r;
            false
        } else {
            false
        };
        if rest.is_empty() {
            break;
        }
        if steps.len() >= MAX_QUERY_STEPS {
            return Vec::new();
        }
        let next_slash = find_next_xpath_slash(rest).unwrap_or(rest.len());
        steps.push((recursive, &rest[..next_slash]));
        rest = &rest[next_slash..];
    }

    if steps.is_empty() {
        return Vec::new();
    }

    let mut current: Vec<&XmlElement> = Vec::new();
    let mut start_step = 0usize;
    let mut visit_budget = MAX_QUERY_VISITS;

    // Handle root step
    let is_absolute = trimmed.starts_with('/');
    let (first_rec, first_seg) = steps[0];
    if first_rec {
        let mut all = Vec::new();
        collect_xml_descendants_bounded(root, &mut all, 0, MAX_QUERY_MATCHES, &mut visit_budget);
        current = filter_xml_step(&all, first_seg);
        current.truncate(MAX_QUERY_MATCHES);
        start_step = 1;
    } else if xml_matches_segment(root, first_seg) {
        current.push(root);
        start_step = 1;
    } else if !is_absolute {
        // Relative to root children
        current.push(root);
    } else {
        return Vec::new();
    }

    for &(recursive, seg) in &steps[start_step..] {
        if let Some(attr_name) = seg.strip_prefix('@') {
            return current
                .into_iter()
                .filter_map(|el| el.attr(attr_name).map(|s| s.to_string()))
                .take(MAX_QUERY_MATCHES)
                .collect();
        }
        if seg == "text()" {
            return current
                .into_iter()
                .map(|el| el.text_content().trim().to_string())
                .filter(|s| !s.is_empty())
                .take(MAX_QUERY_MATCHES)
                .collect();
        }

        let mut next: Vec<&XmlElement> = Vec::new();
        for el in current {
            if next.len() >= MAX_QUERY_MATCHES || visit_budget == 0 {
                break;
            }
            visit_budget = visit_budget.saturating_sub(1);
            let candidates: Vec<&XmlElement> = if recursive {
                let mut desc = Vec::new();
                for ch in &el.children {
                    if desc.len() >= MAX_QUERY_MATCHES || visit_budget == 0 {
                        break;
                    }
                    if let XmlNode::Element(cel) = ch {
                        collect_xml_descendants_bounded(
                            cel,
                            &mut desc,
                            0,
                            MAX_QUERY_MATCHES,
                            &mut visit_budget,
                        );
                    }
                }
                desc
            } else {
                el.children
                    .iter()
                    .filter_map(|ch| match ch {
                        XmlNode::Element(cel) => Some(cel),
                        _ => None,
                    })
                    .take(MAX_QUERY_MATCHES)
                    .collect()
            };
            let remaining = MAX_QUERY_MATCHES.saturating_sub(next.len());
            next.extend(filter_xml_step(&candidates, seg).into_iter().take(remaining));
        }
        next.truncate(MAX_QUERY_MATCHES);
        current = next;
    }

    current
        .into_iter()
        .take(MAX_QUERY_MATCHES)
        .map(|el| el.text_content().trim().to_string())
        .collect()
}

fn collect_xml_descendants_bounded<'a>(
    el: &'a XmlElement,
    out: &mut Vec<&'a XmlElement>,
    depth: usize,
    limit: usize,
    budget: &mut usize,
) {
    if depth > MAX_XML_QUERY_DEPTH || out.len() >= limit || *budget == 0 {
        return;
    }
    *budget = budget.saturating_sub(1);
    out.push(el);
    for ch in &el.children {
        if out.len() >= limit || *budget == 0 {
            break;
        }
        if let XmlNode::Element(cel) = ch {
            collect_xml_descendants_bounded(cel, out, depth + 1, limit, budget);
        }
    }
}

fn parse_xpath_segment(seg: &str) -> (&str, Option<&str>) {
    if let Some(bracket) = seg.find('[') {
        if seg.ends_with(']') {
            return (&seg[..bracket], Some(&seg[bracket + 1..seg.len() - 1]));
        }
    }
    (seg, None)
}

fn xml_matches_segment(el: &XmlElement, seg: &str) -> bool {
    let (tag, pred) = parse_xpath_segment(seg);
    if tag != "*" && el.name != tag {
        return false;
    }
    if let Some(p) = pred {
        let pt = p.trim();
        if let Ok(one_based) = pt.parse::<usize>() {
            return one_based == 1;
        }
        if let Some(attr_expr) = pt.strip_prefix('@') {
            if let Some((ak, av)) = attr_expr.split_once('=') {
                let clean_v = av.trim().trim_matches('\'').trim_matches('"');
                return el.attr(ak.trim()) == Some(clean_v);
            }
            return el.attr(attr_expr.trim()).is_some();
        }
    }
    true
}

fn filter_xml_step<'a>(candidates: &[&'a XmlElement], seg: &str) -> Vec<&'a XmlElement> {
    let (tag, pred) = parse_xpath_segment(seg);
    let mut matched: Vec<&'a XmlElement> = candidates
        .iter()
        .copied()
        .filter(|el| tag == "*" || el.name == tag)
        .collect();

    if let Some(p) = pred {
        let pt = p.trim();
        if let Ok(one_based) = pt.parse::<usize>() {
            return if one_based >= 1 && one_based <= matched.len() {
                vec![matched[one_based - 1]]
            } else {
                Vec::new()
            };
        }
        if let Some(attr_expr) = pt.strip_prefix('@') {
            matched.retain(|el| {
                if let Some((ak, av)) = attr_expr.split_once('=') {
                    let clean_v = av.trim().trim_matches('\'').trim_matches('"');
                    el.attr(ak.trim()) == Some(clean_v)
                } else {
                    el.attr(attr_expr.trim()).is_some()
                }
            });
        }
    }
    matched
}

/// Renders a parsed `XmlElement` tree into a collapsible OLED HTML XML Viewer.
pub fn render_xml_viewer_html(title: &str, root: &XmlElement) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline';\">\
         <title>",
    );
    html_escape_into(&mut out, title);
    out.push_str(
        "</title>\
         <style>body{background:#000;color:#F5F3EE;font:13px/1.6 ui-monospace,monospace;padding:16px;}\
         details{margin-left:16px;}summary{cursor:pointer;}\
         .xt{color:#38D9F5;}.xa{color:#B975FF;}.xv{color:#F0B254;}.xc{color:#6A737D;}\
         </style></head><body><h1>",
    );
    html_escape_into(&mut out, title);
    out.push_str("</h1>");
    let mut budget = ViewerRenderBudget::new();
    render_xml_el_html(root, 0, &mut budget, &mut out);
    if budget.truncated {
        out.push_str("<div class=\"xc\">[truncated]</div>");
    }
    out.push_str("</body></html>");
    out
}

fn render_xml_el_html(
    el: &XmlElement,
    depth: usize,
    budget: &mut ViewerRenderBudget,
    out: &mut String,
) {
    if !budget.consume(out.len()) || depth > 48 {
        return;
    }
    if el.children.is_empty() {
        out.push_str("<div>&lt;<span class=\"xt\">");
        html_escape_into_bounded(out, &el.name, budget);
        out.push_str("</span>");
        for (k, v) in &el.attributes {
            if budget.truncated {
                break;
            }
            out.push_str(" <span class=\"xa\">");
            html_escape_into_bounded(out, k, budget);
            out.push_str("</span>=<span class=\"xv\">\"");
            html_escape_into_bounded(out, v, budget);
            out.push_str("\"</span>");
        }
        out.push_str("/&gt;</div>");
    } else {
        out.push_str("<details open><summary>&lt;<span class=\"xt\">");
        html_escape_into_bounded(out, &el.name, budget);
        out.push_str("</span>");
        for (k, v) in &el.attributes {
            if budget.truncated {
                break;
            }
            out.push_str(" <span class=\"xa\">");
            html_escape_into_bounded(out, k, budget);
            out.push_str("</span>=<span class=\"xv\">\"");
            html_escape_into_bounded(out, v, budget);
            out.push_str("\"</span>");
        }
        out.push_str("&gt;</summary>");
        for ch in &el.children {
            if budget.truncated {
                break;
            }
            match ch {
                XmlNode::Element(cel) => render_xml_el_html(cel, depth + 1, budget, out),
                XmlNode::Text(t) | XmlNode::CData(t) => {
                    if !budget.consume(out.len()) {
                        break;
                    }
                    out.push_str("<div style=\"margin-left:16px\">");
                    html_escape_into_bounded(out, t, budget);
                    out.push_str("</div>");
                }
                XmlNode::Comment(c) => {
                    if !budget.consume(out.len()) {
                        break;
                    }
                    out.push_str("<div class=\"xc\" style=\"margin-left:16px\">&lt;!--");
                    html_escape_into_bounded(out, c, budget);
                    out.push_str("--&gt;</div>");
                }
            }
        }
        out.push_str("<div>&lt;/<span class=\"xt\">");
        html_escape_into_bounded(out, &el.name, budget);
        out.push_str("</span>&gt;</div></details>");
    }
}

// --- Line Diff Engine (LCS / Myers) & Diff Viewer ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffLineKind {
    Equal,
    Added,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    pub left_line: Option<usize>,
    pub right_line: Option<usize>,
    pub text: String,
}

/// Computes a minimal line-by-line diff between `left` and `right` using Myers' O(ND) algorithm
/// (with common prefix/suffix trimming and graceful fallback for huge files).
pub fn compute_line_diff(left: &str, right: &str) -> Vec<DiffLine> {
    let a: Vec<&str> = left.lines().collect();
    let b: Vec<&str> = right.lines().collect();

    // Trim common prefix and suffix for speed
    let mut prefix = 0usize;
    while prefix < a.len() && prefix < b.len() && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix + prefix < a.len()
        && suffix + prefix < b.len()
        && a[a.len() - 1 - suffix] == b[b.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mut out = Vec::with_capacity(a.len().max(b.len()));
    for (i, line) in a.iter().enumerate().take(prefix) {
        out.push(DiffLine {
            kind: DiffLineKind::Equal,
            left_line: Some(i + 1),
            right_line: Some(i + 1),
            text: line.to_string(),
        });
    }

    let a_mid = &a[prefix..a.len() - suffix];
    let b_mid = &b[prefix..b.len() - suffix];
    let n = a_mid.len();
    let m = b_mid.len();

    const MAX_MYERS_LINES_SUM: usize = 4_000;
    const MAX_MYERS_TRACE_CELLS: usize = 4_000_000; // <= 16 MiB flat triangular i32 trace (d <= 2827)

    let mut fallback_needed = false;
    if n == 0 {
        for (j, &line) in b_mid.iter().enumerate() {
            out.push(DiffLine {
                kind: DiffLineKind::Added,
                left_line: None,
                right_line: Some(prefix + j + 1),
                text: line.to_string(),
            });
        }
    } else if m == 0 {
        for (i, &line) in a_mid.iter().enumerate() {
            out.push(DiffLine {
                kind: DiffLineKind::Removed,
                left_line: Some(prefix + i + 1),
                right_line: None,
                text: line.to_string(),
            });
        }
    } else if n.saturating_add(m) <= MAX_MYERS_LINES_SUM && n.saturating_mul(m) <= 4_000_000 {
        // Exact Myers O(ND) shortest edit script with flat triangular Vec<i32> trace
        let max_d = n + m;
        let offset = max_d as isize;
        let v_len = 2 * max_d + 1;
        let mut v = vec![0i32; v_len];
        let mut trace: Vec<i32> = Vec::new();
        let mut reached_d: Option<usize> = None;

        'outer: for d in 0..=max_d {
            let d_i = d as isize;
            let mut k = -d_i;
            while k <= d_i {
                let mut x = if k == -d_i
                    || (k != d_i && v[(k - 1 + offset) as usize] < v[(k + 1 + offset) as usize])
                {
                    v[(k + 1 + offset) as usize]
                } else {
                    v[(k - 1 + offset) as usize] + 1
                };
                let mut y = x as isize - k;
                while y >= 0
                    && (x as usize) < n
                    && (y as usize) < m
                    && a_mid[x as usize] == b_mid[y as usize]
                {
                    x += 1;
                    y += 1;
                }
                v[(k + offset) as usize] = x;
                if y >= 0 && (x as usize) == n && (y as usize) == m {
                    reached_d = Some(d);
                    break 'outer;
                }
                k += 2;
            }
            if trace.len().saturating_add(d + 1) > MAX_MYERS_TRACE_CELLS {
                break 'outer;
            }
            let mut save_k = -d_i;
            while save_k <= d_i {
                trace.push(v[(save_k + offset) as usize]);
                save_k += 2;
            }
        }

        if let Some(final_d) = reached_d {
            // Backtrack flat triangular trace
            let mut mid_ops: Vec<DiffLine> = Vec::with_capacity(n + m);
            let mut x = n as isize;
            let mut y = m as isize;
            for d in (1..=final_d).rev() {
                let prev_d = d - 1;
                let prev_base = prev_d * (prev_d + 1) / 2;
                let prev_d_i = prev_d as isize;
                let d_i = d as isize;
                let k = x - y;
                let prev_v_at = |diag: isize| -> isize {
                    let idx = ((diag + prev_d_i) / 2) as usize;
                    trace[prev_base + idx] as isize
                };
                let prev_k = if k == -d_i || (k != d_i && prev_v_at(k - 1) < prev_v_at(k + 1)) {
                    k + 1
                } else {
                    k - 1
                };
                let prev_x = prev_v_at(prev_k);
                let prev_y = prev_x - prev_k;

                while x > prev_x && y > prev_y {
                    x -= 1;
                    y -= 1;
                    mid_ops.push(DiffLine {
                        kind: DiffLineKind::Equal,
                        left_line: Some(prefix + x as usize + 1),
                        right_line: Some(prefix + y as usize + 1),
                        text: a_mid[x as usize].to_string(),
                    });
                }
                if x == prev_x {
                    y -= 1;
                    mid_ops.push(DiffLine {
                        kind: DiffLineKind::Added,
                        left_line: None,
                        right_line: Some(prefix + y as usize + 1),
                        text: b_mid[y as usize].to_string(),
                    });
                } else {
                    x -= 1;
                    mid_ops.push(DiffLine {
                        kind: DiffLineKind::Removed,
                        left_line: Some(prefix + x as usize + 1),
                        right_line: None,
                        text: a_mid[x as usize].to_string(),
                    });
                }
            }
            while x > 0 && y > 0 {
                x -= 1;
                y -= 1;
                mid_ops.push(DiffLine {
                    kind: DiffLineKind::Equal,
                    left_line: Some(prefix + x as usize + 1),
                    right_line: Some(prefix + y as usize + 1),
                    text: a_mid[x as usize].to_string(),
                });
            }
            mid_ops.reverse();
            out.extend(mid_ops);
        } else {
            fallback_needed = true;
        }
    } else {
        fallback_needed = true;
    }

    if fallback_needed {
        // Bounded fallback for gigantic or memory-capped inputs
        for (i, &line) in a_mid.iter().enumerate() {
            out.push(DiffLine {
                kind: DiffLineKind::Removed,
                left_line: Some(prefix + i + 1),
                right_line: None,
                text: line.to_string(),
            });
        }
        for (j, &line) in b_mid.iter().enumerate() {
            out.push(DiffLine {
                kind: DiffLineKind::Added,
                left_line: None,
                right_line: Some(prefix + j + 1),
                text: line.to_string(),
            });
        }
    }

    for k in 0..suffix {
        let li = a.len() - suffix + k;
        let ri = b.len() - suffix + k;
        out.push(DiffLine {
            kind: DiffLineKind::Equal,
            left_line: Some(li + 1),
            right_line: Some(ri + 1),
            text: a[li].to_string(),
        });
    }

    out
}

/// Renders a `compute_line_diff` result as a styled OLED HTML Diff Viewer.
pub fn render_diff_viewer_html(left_title: &str, right_title: &str, diff: &[DiffLine]) -> String {
    let mut added = 0usize;
    let mut removed = 0usize;
    for d in diff {
        match d.kind {
            DiffLineKind::Added => added += 1,
            DiffLineKind::Removed => removed += 1,
            DiffLineKind::Equal => {}
        }
    }

    let mut out = String::with_capacity(diff.len() * 96 + 1024);
    out.push_str(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline';\">\
         <title>Diff: ",
    );
    html_escape_into(&mut out, left_title);
    out.push_str(" vs ");
    html_escape_into(&mut out, right_title);
    out.push_str(
        "</title>\
         <style>body{margin:0;background:#000;color:#F5F3EE;font:13px/1.5 ui-monospace,monospace;}\
         .hdr{background:#0C0D12;border-bottom:1px solid #1A1B20;padding:10px 16px;display:flex;gap:16px;}\
         .stat-a{color:#7EE787;}.stat-r{color:#FF7B72;}\
         table{width:100%;border-collapse:collapse;}\
         td{padding:1px 8px;vertical-align:top;}\
         .ln{color:#5C5E65;text-align:right;width:4ch;user-select:none;}\
         .sg{width:2ch;user-select:none;}.tx{white-space:pre-wrap;}\
         tr.add{background:rgba(46,160,67,0.18);}tr.rem{background:rgba(248,81,73,0.18);}\
         </style></head><body>\
         <div class=\"hdr\"><strong>",
    );
    html_escape_into(&mut out, left_title);
    out.push_str(" → ");
    html_escape_into(&mut out, right_title);
    let _ = write!(
        out,
        "</strong><span class=\"stat-a\">+{added}</span><span class=\"stat-r\">-{removed}</span></div>\
         <table><tbody>",
    );

    for d in diff {
        let (cls, sigil) = match d.kind {
            DiffLineKind::Equal => ("eq", " "),
            DiffLineKind::Added => ("add", "+"),
            DiffLineKind::Removed => ("rem", "-"),
        };
        out.push_str("<tr class=\"");
        out.push_str(cls);
        out.push_str("\"><td class=\"ln\">");
        if let Some(n) = d.left_line {
            let _ = write!(out, "{n}");
        }
        out.push_str("</td><td class=\"ln\">");
        if let Some(n) = d.right_line {
            let _ = write!(out, "{n}");
        }
        out.push_str("</td><td class=\"sg\">");
        out.push_str(sigil);
        out.push_str("</td><td class=\"tx\">");
        html_escape_into(&mut out, &d.text);
        out.push_str("</td></tr>\n");
    }

    out.push_str("</tbody></table></body></html>");
    out
}

// --- RSS / Atom Feed Discovery & Smart Copy ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredFeed {
    pub title: String,
    pub url: String,
    pub feed_type: String,
}

/// Discovers `<link rel="alternate" type="application/rss+xml|application/atom+xml|application/feed+json">`
/// feeds declared inside an HTML document.
pub fn extract_rss_feeds_from_html(html: &str) -> Vec<DiscoveredFeed> {
    extract_rss_feeds_from_html_with_base(html, None)
}

pub fn extract_rss_feeds_from_html_with_base(
    html: &str,
    base_url: Option<&str>,
) -> Vec<DiscoveredFeed> {
    let mut feeds = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut cursor = 0usize;

    while let Some(rel) = find_tag_ci(&html[cursor..], "link") {
        let start = cursor + rel;
        let Some(end_rel) = find_tag_end(&html[start..]) else {
            break;
        };
        let tag = &html[start..=start + end_rel];
        let inner = tag[1..tag.len() - 1].trim().trim_end_matches('/');
        let attrs_raw = inner
            .split_once(char::is_whitespace)
            .map(|(_, a)| a)
            .unwrap_or("");
        let attrs = parse_tag_attributes(attrs_raw);

        let mut rel_val = String::new();
        let mut type_val = String::new();
        let mut href_val = String::new();
        let mut title_val = String::new();

        for (k, v) in attrs {
            if k.eq_ignore_ascii_case("rel") {
                rel_val = v;
            } else if k.eq_ignore_ascii_case("type") {
                type_val = v.to_ascii_lowercase();
            } else if k.eq_ignore_ascii_case("href") {
                href_val = v;
            } else if k.eq_ignore_ascii_case("title") {
                title_val = v;
            }
        }

        let is_alt = rel_val
            .split_whitespace()
            .any(|w| w.eq_ignore_ascii_case("alternate"));
        let is_feed = matches!(
            type_val.as_str(),
            "application/rss+xml" | "application/atom+xml" | "application/feed+json"
        );

        if is_alt && is_feed && !href_val.trim().is_empty() {
            let resolved = resolve_relative_url(base_url, href_val.trim());
            if is_safe_public_http_url(&resolved) && seen.insert(resolved.to_ascii_lowercase()) {
                feeds.push(DiscoveredFeed {
                    title: if title_val.trim().is_empty() {
                        resolved.clone()
                    } else {
                        title_val.trim().to_string()
                    },
                    url: resolved,
                    feed_type: type_val,
                });
            }
        }

        cursor = start + end_rel + 1;
    }

    feeds
}

fn has_explicit_url_scheme(href: &str) -> bool {
    let bytes = href.as_bytes();
    let Some(colon) = bytes.iter().position(|&b| b == b':') else {
        return false;
    };
    if colon == 0 || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes[1..colon]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn resolve_relative_url(base_url: Option<&str>, href: &str) -> String {
    let trimmed = href.trim();
    if has_explicit_url_scheme(trimmed) {
        return trimmed.to_string();
    }
    if let Some(base) = base_url.map(str::trim) {
        let base_no_qf = base.split(['?', '#']).next().unwrap_or(base);
        if trimmed.starts_with("//") {
            let scheme = base_no_qf.split("://").next().unwrap_or("https");
            return format!("{}:{}", scheme, trimmed);
        }
        if let Some((scheme, rest)) = base_no_qf.split_once("://") {
            let origin = rest.split('/').next().unwrap_or(rest);
            if trimmed.starts_with('/') {
                return format!("{}://{}{}", scheme, origin, trimmed);
            }
            let dir = if rest.contains('/') {
                base_no_qf
                    .rsplit_once('/')
                    .map(|(d, _)| d)
                    .unwrap_or(base_no_qf)
            } else {
                base_no_qf
            };
            return format!("{}/{}", dir.trim_end_matches('/'), trimmed);
        }
    }
    trimmed.to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmartCopyFormat {
    Plain,
    Clean,
    Markdown,
    HtmlRich,
}

/// Formats a page's title and URL for clipboard copying (`Plain`, `Clean` tracking-stripped,
/// `Markdown` `[title](url)`, or `HtmlRich` `<a href="...">title</a>`).
pub fn format_smart_copy(title: &str, url: &str, format: SmartCopyFormat) -> String {
    let raw_url = url.trim();
    let clean_url = strip_tracking_params(raw_url);
    let clean_title = if title.trim().is_empty() {
        clean_url.as_str()
    } else {
        title.trim()
    };

    match format {
        SmartCopyFormat::Plain => raw_url.to_string(),
        SmartCopyFormat::Clean => clean_url,
        SmartCopyFormat::Markdown => {
            if let Some(safe_url) = is_safe_link_url(&clean_url)
                .then(|| sanitize_md_url(&clean_url))
                .flatten()
            {
                format!("[{}]({})", escape_md_label(clean_title), safe_url)
            } else {
                escape_md_label(clean_title)
            }
        }
        SmartCopyFormat::HtmlRich => {
            let safe_href = if is_safe_link_url(&clean_url) {
                html_escape(&clean_url)
            } else {
                String::new()
            };
            format!(
                "<a href=\"{}\">{}</a>",
                safe_href,
                html_escape(clean_title)
            )
        }
    }
}

fn strip_tracking_params(url: &str) -> String {
    let (before_hash, hash_part) = match url.split_once('#') {
        Some((b, h)) => (b, Some(h)),
        None => (url, None),
    };
    let (base, query) = match before_hash.split_once('?') {
        Some((b, q)) => (b, q),
        None => return url.to_string(),
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            let key = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
            !is_tracking_param(key)
        })
        .collect();
    let mut out = base.to_string();
    if !kept.is_empty() {
        out.push('?');
        out.push_str(&kept.join("&"));
    }
    if let Some(h) = hash_part {
        out.push('#');
        out.push_str(h);
    }
    out
}

fn is_tracking_param(key: &str) -> bool {
    const PARAMS: &[&str] = &[
        "fbclid", "gclid", "dclid", "gbraid", "wbraid", "msclkid", "mc_cid", "mc_eid", "igshid",
        "igsh", "si", "yclid", "_hsenc", "_hsmi", "ref_src", "ref_url", "mkt_tok",
    ];
    starts_with_ignore_ascii_case(key, "utm_")
        || PARAMS.iter().any(|p| key.eq_ignore_ascii_case(p))
}

// ============================================================================
// Shared Internal HTML / String / Atomic Persistence Helpers
// ============================================================================

fn escape_md_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\r' | '\n' => out.push(' '),
            c if c.is_control() => {}
            '\\' | '[' | ']' | '<' | '>' | '`' | '(' | ')' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out
}

fn sanitize_md_url(url: &str) -> Option<String> {
    let t = url.trim();
    if t.is_empty()
        || t.chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>'))
    {
        return None;
    }
    if !t.bytes().any(|b| matches!(b, b'(' | b')')) {
        return Some(t.to_string());
    }
    let mut out = String::with_capacity(t.len() + 8);
    for ch in t.chars() {
        match ch {
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            c => out.push(c),
        }
    }
    Some(out)
}

fn skip_html5_comment(html: &str, lt: usize) -> Option<usize> {
    let body = lt.checked_add(4)?;
    if body > html.len() {
        return None;
    }
    find_html5_comment_close_in_slice(&html[body..], true).map(|rel| body + rel)
}

fn is_void_html_tag(tag_name: &str) -> bool {
    matches!(
        tag_name.to_ascii_lowercase().as_str(),
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn validate_and_estimate_base64_len(b64: &str) -> Option<usize> {
    let mut chars = 0usize;
    let mut pad = 0usize;
    for &b in b64.as_bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            pad += 1;
            if pad > 2 {
                return None;
            }
            chars += 1;
        } else if pad > 0 {
            return None;
        } else if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' {
            chars += 1;
        } else {
            return None;
        }
    }
    if chars == 0 {
        return Some(0);
    }
    if !chars.is_multiple_of(4) {
        return None;
    }
    Some((chars / 4) * 3 - pad)
}

fn slugify_heading(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_dash = false;
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn count_words(text: &str) -> usize {
    text.split_whitespace().count()
}

fn html_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi_opt = after
            .as_bytes()
            .iter()
            .take(17)
            .position(|&b| b == b';');
        if let Some(semi) = semi_opt {
            let ent = &after[..semi];
            if !ent.is_empty()
                && !ent.contains('&')
                && !ent.bytes().any(|b| b.is_ascii_whitespace())
            {
                match ent {
                    "amp" => out.push('&'),
                    "lt" => out.push('<'),
                    "gt" => out.push('>'),
                    "quot" => out.push('"'),
                    "apos" | "#39" | "#x27" => out.push('\''),
                    "nbsp" => out.push(' '),
                    _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                        if let Some(ch) = u32::from_str_radix(&ent[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                        {
                            out.push(ch);
                        }
                    }
                    _ if ent.starts_with('#') => {
                        if let Some(ch) = ent[1..].parse::<u32>().ok().and_then(char::from_u32) {
                            out.push(ch);
                        }
                    }
                    _ => {
                        out.push('&');
                        out.push_str(ent);
                        out.push(';');
                    }
                }
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn find_tag_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            in_quote = Some(b);
        } else if b == b'>' {
            return Some(i);
        }
    }
    None
}

fn find_substr_ci(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    let limit = h.len() - n.len();
    if !n[0].is_ascii_alphabetic() {
        let first_char = needle.chars().next()?;
        let mut offset = 0usize;
        while offset <= limit {
            let rel = haystack[offset..].find(first_char)?;
            let pos = offset + rel;
            if pos > limit {
                return None;
            }
            if h[pos..pos + n.len()].eq_ignore_ascii_case(n) {
                return Some(pos);
            }
            offset = pos + first_char.len_utf8();
        }
        return None;
    }
    let first_lo = n[0].to_ascii_lowercase();
    let first_hi = n[0].to_ascii_uppercase();
    for i in 0..=limit {
        let b = h[i];
        if (b == first_lo || b == first_hi) && h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return Some(i);
        }
    }
    None
}

fn find_tag_ci(haystack: &str, tag_name: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = tag_name.as_bytes();
    if n.is_empty() || h.len() < n.len() + 2 {
        return None;
    }
    let mut offset = 0usize;
    while offset + n.len() + 1 < h.len() {
        let rel = haystack[offset..].find('<')?;
        let i = offset + rel;
        if i + n.len() + 1 >= h.len() {
            return None;
        }
        if h[i + 1..i + 1 + n.len()].eq_ignore_ascii_case(n)
            && matches!(
                h.get(i + 1 + n.len()).copied().unwrap_or(b' '),
                b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'
            )
        {
            return Some(i);
        }
        offset = i + 1;
    }
    None
}

fn find_close_tag_ci(haystack: &str, tag_name: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = tag_name.as_bytes();
    let total = 2 + n.len();
    if n.is_empty() || h.len() <= total {
        return None;
    }
    let mut offset = 0usize;
    while offset + total < h.len() {
        let rel = haystack[offset..].find("</")?;
        let i = offset + rel;
        if i + total >= h.len() {
            return None;
        }
        if h[i + 2..i + total].eq_ignore_ascii_case(n)
            && matches!(
                h.get(i + total).copied().unwrap_or(b' '),
                b' ' | b'\t' | b'\r' | b'\n' | b'>'
            )
        {
            return Some(i);
        }
        offset = i + 2;
    }
    None
}

fn match_opening_tag_index(bytes: &[u8], lt: usize, tags: &[&str]) -> Option<usize> {
    let start = lt + 1;
    if start >= bytes.len() {
        return None;
    }
    let mut end = start;
    while end < bytes.len()
        && !matches!(
            bytes[end],
            b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'
        )
    {
        end += 1;
    }
    if end == start || end >= bytes.len() {
        return None;
    }
    let name = &bytes[start..end];
    for (idx, &tag) in tags.iter().enumerate() {
        if name.eq_ignore_ascii_case(tag.as_bytes()) {
            return Some(idx);
        }
    }
    None
}

fn strip_elements_with_body(html: &str, tags: &[&str]) -> String {
    if tags.is_empty() || html.is_empty() {
        return html.to_string();
    }
    let mut out = String::with_capacity(html.len());
    let bytes = html.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let Some(rel_lt) = html[i..].find('<') else {
            out.push_str(&html[i..]);
            break;
        };
        if rel_lt > 0 {
            out.push_str(&html[i..i + rel_lt]);
        }
        let lt = i + rel_lt;

        // Strip HTML5 comments so fake tags inside comments cannot poison metadata or headings
        if html[lt..].starts_with("<!--") {
            if let Some(end_idx) = skip_html5_comment(html, lt) {
                i = end_idx;
                continue;
            }
            break;
        }

        if let Some(tag_idx) = match_opening_tag_index(bytes, lt, tags) {
            let Some(open_end_rel) = find_tag_end(&html[lt..]) else {
                break;
            };
            let after_open = lt + open_end_rel + 1;
            let tag_name = tags[tag_idx];
            // In HTML5 only void elements self-close; raw-text tags like <script/> / <style/>
            // run until their closing tag or EOF.
            if is_void_html_tag(tag_name) {
                i = after_open;
            } else if let Some(close_rel) = find_close_tag_ci(&html[after_open..], tag_name) {
                let close_start = after_open + close_rel;
                if let Some(close_end_rel) = html[close_start..].find('>') {
                    i = close_start + close_end_rel + 1;
                } else {
                    break;
                }
            } else {
                // Unclosed non-void element: consume to EOF so raw-text bodies never leak as text.
                break;
            }
            continue;
        }

        out.push('<');
        i = lt + 1;
    }

    out
}

fn strip_all_html_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                if !out.ends_with(' ') && !out.is_empty() {
                    out.push(' ');
                }
            }
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    let unescaped = html_unescape(&out);
    unescaped.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_tag_attributes(raw: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = raw[name_start..i].to_string();
        if name.is_empty() {
            i += 1;
            continue;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let value = if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let vs = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                let val = html_unescape(&raw[vs..i]);
                if i < bytes.len() {
                    i += 1;
                }
                val
            } else {
                let vs = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                html_unescape(&raw[vs..i])
            }
        } else {
            String::new()
        };
        attrs.push((name, value));
    }
    attrs
}

fn extract_tag_inner_html(html: &str, tag: &str) -> Option<String> {
    let open_start = find_tag_ci(html, tag)?;
    let open_end = open_start + find_tag_end(&html[open_start..])?;
    let body_start = open_end + 1;
    let close_rel = find_close_tag_ci(&html[body_start..], tag)?;
    Some(html[body_start..body_start + close_rel].to_string())
}

fn extract_tag_inner_text(html: &str, tag: &str) -> Option<String> {
    let inner = extract_tag_inner_html(html, tag)?;
    let txt = strip_all_html_tags(&inner);
    if txt.trim().is_empty() {
        None
    } else {
        Some(txt)
    }
}

fn extract_meta_content(html: &str, key_attr: &str, key_val: &str) -> Option<String> {
    let mut cursor = 0usize;
    while let Some(rel) = find_tag_ci(&html[cursor..], "meta") {
        let start = cursor + rel;
        let end_rel = find_tag_end(&html[start..])?;
        let tag = &html[start..=start + end_rel];
        let inner = tag[1..tag.len() - 1].trim().trim_end_matches('/');
        let attrs_raw = inner
            .split_once(char::is_whitespace)
            .map(|(_, a)| a)
            .unwrap_or("");
        let attrs = parse_tag_attributes(attrs_raw);
        let mut matched_key = false;
        let mut content = None;
        for (k, v) in attrs {
            if k.eq_ignore_ascii_case(key_attr) && v.eq_ignore_ascii_case(key_val) {
                matched_key = true;
            } else if k.eq_ignore_ascii_case("content") && !v.trim().is_empty() {
                content = Some(v.trim().to_string());
            }
        }
        if matched_key && content.is_some() {
            return content;
        }
        cursor = start + end_rel + 1;
    }
    None
}

fn backup_path_for(path: &Path) -> Option<PathBuf> {
    let base_name = path.file_name()?;
    let mut bak_name = base_name.to_os_string();
    bak_name.push(".bak");
    Some(path.with_file_name(bak_name))
}

const MAX_PAGE_TOOLS_JSON_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ITEMS_PER_COLLECTION: usize = 2_000;
const MAX_COLLECTION_ITEM_TEXT_BYTES: usize = 128 * 1024;
const MAX_NOTE_ATTACHMENTS: usize = 64;
const MAX_NOTE_ATTACHMENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_NOTE_ATTACHMENT_B64_BYTES: usize = 6 * 1024 * 1024;
const MAX_READING_LIST_ENTRIES: usize = 500;
const MAX_OFFLINE_HTML_BYTES: usize = 2 * 1024 * 1024;

fn read_json_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, std::io::Error> {
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("JSON file exceeds maximum allowed size ({max_bytes} bytes)"),
        ));
    }
    Ok(buf)
}

/// Loads JSON from `path` failing closed when an existing primary file is corrupt or oversized
/// (never silently rolling back to a stale `.bak`). Only recovers from `.bak` when `path` is absent.
fn load_json_with_backup<T, F>(path: &Path, default_fn: F) -> Result<T, PageToolsError>
where
    T: serde::de::DeserializeOwned,
    F: FnOnce() -> T,
{
    let bak_path = backup_path_for(path);
    if path.exists() {
        let raw = read_json_bounded(path, MAX_PAGE_TOOLS_JSON_BYTES)?;
        return Ok(serde_json::from_slice(&raw)?);
    }
    if let Some(ref bak) = bak_path {
        if bak.exists() {
            let raw = read_json_bounded(bak, MAX_PAGE_TOOLS_JSON_BYTES)?;
            return Ok(serde_json::from_slice(&raw)?);
        }
    }
    Ok(default_fn())
}

fn atomic_write_with_backup(path: &Path, data: &[u8]) -> Result<(), std::io::Error> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let base_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target path has no file name",
        )
    })?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let make_tmp_path = |suffix: &str| -> PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(base_name);
        tmp_name.push(format!(".{suffix}.{}.{}", std::process::id(), seq));
        path.with_file_name(tmp_name)
    };

    let mut allocated: Option<(PathBuf, std::fs::File)> = None;
    for _ in 0..32 {
        let candidate = make_tmp_path("tmp");
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => {
                allocated = Some((candidate, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (tmp_path, mut tmp_file) = allocated.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file",
        )
    })?;

    let write_res = tmp_file.write_all(data).and_then(|()| tmp_file.sync_all());
    drop(tmp_file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if path.exists() {
        let mut bak_name = base_name.to_os_string();
        bak_name.push(".bak");
        let bak_path: PathBuf = path.with_file_name(bak_name);
        let bak_tmp_path = make_tmp_path("bak.tmp");
        let stage_res = std::fs::hard_link(path, &bak_tmp_path)
            .or_else(|_| std::fs::copy(path, &bak_tmp_path).map(|_| ()));
        if let Err(err) = stage_res {
            let _ = std::fs::remove_file(&bak_tmp_path);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
        if let Err(err) = std::fs::rename(&bak_tmp_path, &bak_path) {
            let _ = std::fs::remove_file(&bak_tmp_path);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collections_and_markdown_notes_anti_xss() {
        let mut cols = CollectionsStore::new();
        let cid = cols.create_collection("Black Hole Research", "Papers & notes", None, 100);
        cols.add_item(
            &cid,
            CollectionItemKind::PageLink {
                url: "https://arxiv.org/abs/2601.00001".into(),
                title: "Event Horizon Optics".into(),
                favicon_url: None,
            },
            None,
            101,
        )
        .unwrap();
        cols.add_item(
            &cid,
            CollectionItemKind::TextExcerpt {
                text: "Kerr metric photon ring".into(),
                source_url: Some("https://arxiv.org/abs/2601.00001".into()),
                source_title: Some("arXiv".into()),
            },
            None,
            102,
        )
        .unwrap();
        let md = cols.export_collection_markdown(&cid).unwrap();
        assert!(md.contains("# Black Hole Research"));
        assert!(md.contains("> Kerr metric photon ring"));

        // Safe GFM Markdown renderer & XSS neutralization
        let unsafe_md = "# Hello <script>alert(1)</script>\n\n\
            - [x] Done task\n\
            - [ ] Pending **bold** and `code`\n\n\
            [Good](https://rust-lang.org) [Bad](javascript:alert(1))\n\n\
            | Name | Score |\n|---|---:|\n| Rust | 100 |\n";
        let html = render_safe_markdown_html(unsafe_md);
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("javascript:alert"));
        assert!(html.contains("href=\"https://rust-lang.org\""));
        assert!(html.contains("type=\"checkbox\" checked disabled"));
        assert!(html.contains("<table><thead>"));
        assert!(html.contains("<strong>bold</strong>"));

        // NotesStore CRUD + Trash
        let mut notes = NotesStore::new();
        let fid = notes.create_folder("Work", None, 100);
        let nid = notes.create_note(
            "Meeting",
            "Notes here",
            Some(fid),
            Some("https://example.org/spec".into()),
            vec!["spec".into()],
            100,
        );
        assert_eq!(notes.notes_for_url("https://example.org/spec").len(), 1);
        notes.trash_note(&nid, 110).unwrap();
        assert!(notes.notes_for_url("https://example.org/spec").is_empty());
        assert_eq!(notes.empty_trash(), 1);
    }

    #[test]
    fn test_reading_list_auto_read_and_reader_mode() {
        let article_html = r#"<!DOCTYPE html><html><head>
            <title>Singularity Architecture</title>
            <meta name="author" content="Ada Lovelace"/>
            <script>alert('xss')</script>
            </head><body>
            <nav>Home | About</nav>
            <article>
                <h1>Singularity Architecture</h1>
                <p onclick="evil()">This is a deep dive into building a pure-Rust zero-telemetry browser shell with OLED rendering, cryptographic vaults, and sandboxed page tools.</p>
                <h2>Performance Engine</h2>
                <p>By eliminating runtime overhead and leveraging deterministic memory management, every frame hits 200Hz cleanly across high-refresh displays without dropped frames or jitter.</p>
                <a href="javascript:alert(1)">Bad link</a>
                <iframe src="https://evil.test"></iframe>
            </article>
            <footer>Copyright</footer></body></html>"#;

        assert!(ReaderModeExtractor::is_probably_readerable(article_html));
        let extracted = ReaderModeExtractor::extract_article("https://singularity.dev/arch", article_html);
        assert_eq!(extracted.title, "Singularity Architecture");
        assert_eq!(extracted.byline.as_deref(), Some("Ada Lovelace"));
        assert!(!extracted.content_html.contains("<script"));
        assert!(!extracted.content_html.contains("<iframe"));
        assert!(!extracted.content_html.contains("onclick"));
        assert!(!extracted.content_html.contains("javascript:"));
        assert!(extracted.toc.iter().any(|h| h.text == "Performance Engine"));

        let reader_page = ReaderModeExtractor::render_reader_page_html(
            &extracted,
            &ReaderRenderOptions {
                theme: ReaderTheme::WcagAaa,
                use_open_dyslexic: true,
                line_focus_lines: Some(3),
                ..Default::default()
            },
        );
        assert!(reader_page.contains("OpenDyslexic"));
        assert!(reader_page.contains("data-line-focus=\"3\""));
        assert!(reader_page.contains(
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src https: data:;\">"
        ));

        // Font family CSS injection is rejected and replaced with safe fallback
        let injected_page = ReaderModeExtractor::render_reader_page_html(
            &extracted,
            &ReaderRenderOptions {
                font_family: "Georgia; background:url(https://evil.test)</style><script>alert(1)</script>".into(),
                use_open_dyslexic: false,
                ..Default::default()
            },
        );
        assert!(!injected_page.contains("evil.test"));
        assert!(!injected_page.contains("<script>"));
        assert!(injected_page.contains("font-family:Georgia, 'Iowan Old Style', serif;"));

        // Unclosed <p> with >4000 bytes of multi-byte UTF-8 where body_start + 4000 is mid-char
        let utf8_unclosed = format!("<article><p>a{}", "é".repeat(2500));
        assert!(ReaderModeExtractor::is_probably_readerable(&utf8_unclosed));

        // Reading list auto-read at >= 90%
        let mut rl = ReadingListStore::new();
        let rid = rl.add_or_update("https://singularity.dev/arch", "Arch", Some(article_html), 100);
        assert!(!rl.get(&rid).unwrap().read);
        assert!(!rl.update_scroll_progress(&rid, 55.0, 105).unwrap());
        assert!(rl.update_scroll_progress(&rid, 92.5, 110).unwrap());
        assert!(rl.get(&rid).unwrap().read);
    }

    #[test]
    fn test_pdf_and_capture_annotations() {
        let mut pdf_store = PdfAnnotationStore::new();
        let aid = pdf_store.add_annotation(
            "doc-sha256-abc",
            0,
            PdfAnnotationKind::Highlight {
                rects: vec![PdfRect { x: 10.0, y: 20.0, width: 120.0, height: 14.0 }],
                color_hex: "#F0B254".into(),
                opacity: 0.45,
                quoted_text: Some("Important theorem".into()),
            },
            Some("Alice".into()),
            100,
        );
        assert_eq!(pdf_store.annotations_on_page("doc-sha256-abc", 0).len(), 1);
        pdf_store.form_state_mut("doc-sha256-abc").set_field(
            PdfFormField {
                name: "full_name".into(),
                page_index: 0,
                value: PdfFormFieldValue::Text(String::new()),
                required: true,
                read_only: false,
            },
            101,
        );
        assert_eq!(
            pdf_store.form_state_mut("doc-sha256-abc").missing_required_fields(),
            vec!["full_name"]
        );
        assert!(pdf_store.remove_annotation("doc-sha256-abc", &aid));

        let mut cap = CaptureAnnotationDocument::new("cap1", None, 1920, 1080);
        cap.add_item(CaptureToolKind::StepBadge {
            x: 100.0,
            y: 200.0,
            step_number: cap.next_step_number(),
            radius: 16.0,
            color_hex: "#38D9F5".into(),
        });
        assert_eq!(cap.next_step_number(), 2);
        cap.add_item(CaptureToolKind::Arrow {
            x1: 10.0,
            y1: 10.0,
            x2: 90.0,
            y2: 90.0,
            color_hex: "#FF5555".into(),
            stroke_width: 3.0,
        });
        let svg = cap.render_overlay_svg();
        assert!(svg.contains("<circle") && svg.contains("<line"));
        assert!(cap.undo());
        assert_eq!(cap.items.len(), 1);
        assert!(cap.redo());
        assert_eq!(cap.items.len(), 2);
    }

    #[test]
    fn test_text_fragments_view_source_jsonpath_xml_diff_rss_smart_copy() {
        // Text Fragment with disambiguation
        let page = "Alpha beta target gamma delta. Alpha epsilon target zeta eta.";
        let tf = build_text_fragment_url("https://example.org/p#old", page, "target").unwrap();
        assert!(tf.starts_with("https://example.org/p#:~:text="));
        assert!(tf.contains("-,target,-"));

        // View Source HTML
        let vs = format_view_source_html(
            "https://example.org",
            "<!-- hi -->\n<a href=\"https://rust-lang.org\">Rust</a>",
        );
        assert!(vs.contains("id=\"L1\"") && vs.contains("id=\"L2\""));
        assert!(vs.contains("hl-cmt") && vs.contains("hl-link"));

        // JSONPath
        let doc: serde_json::Value = serde_json::json!({
            "store": {
                "books": [
                    {"title": "Rust", "price": 30},
                    {"title": "WebGPU", "price": 45}
                ]
            }
        });
        assert_eq!(
            evaluate_jsonpath(&doc, "$.store.books[0].title"),
            vec![serde_json::json!("Rust")]
        );
        assert_eq!(
            evaluate_jsonpath(&doc, "$..price"),
            vec![serde_json::json!(30), serde_json::json!(45)]
        );
        assert_eq!(evaluate_jsonpath(&doc, "$.store.books[*].title").len(), 2);
        let jv = render_json_viewer_html("Books", &doc);
        assert!(jv.contains("json-root"));

        // XML tree & simple XPath
        let xml = r#"<catalog><book id="1"><title>Singularity</title></book><book id="2"><title>Event Horizon</title></book></catalog>"#;
        let tree = parse_xml_tree(xml).unwrap();
        assert_eq!(
            evaluate_xpath_simple(&tree, "//book[@id='2']/title"),
            vec!["Event Horizon"]
        );
        assert_eq!(evaluate_xpath_simple(&tree, "//book/@id"), vec!["1", "2"]);
        assert!(render_xml_viewer_html("Catalog", &tree).contains("Singularity"));

        // Line Diff (Myers)
        let diff = compute_line_diff("a\nb\nc\nd\n", "a\nx\nc\nd\ne\n");
        assert!(diff.iter().any(|d| d.kind == DiffLineKind::Removed && d.text == "b"));
        assert!(diff.iter().any(|d| d.kind == DiffLineKind::Added && d.text == "x"));
        assert!(diff.iter().any(|d| d.kind == DiffLineKind::Added && d.text == "e"));
        assert!(render_diff_viewer_html("old.rs", "new.rs", &diff).contains("+2"));

        // RSS discovery
        let rss_html = r#"<head>
            <link rel="alternate" type="application/rss+xml" title="Blog RSS" href="/feed.xml"/>
            <link rel="alternate" type="application/atom+xml" title="Releases" href="https://example.org/atom.xml"/>
        </head>"#;
        let feeds = extract_rss_feeds_from_html_with_base(rss_html, Some("https://example.org/post"));
        assert_eq!(feeds.len(), 2);
        assert_eq!(feeds[0].url, "https://example.org/feed.xml");
        // Without a base URL, only absolute public http(s):// feeds are returned
        assert_eq!(extract_rss_feeds_from_html(rss_html).len(), 1);

        // Smart Copy
        let tracked = "https://example.org/a?utm_source=x&id=42&fbclid=zzz#top";
        assert_eq!(
            format_smart_copy("Title", tracked, SmartCopyFormat::Clean),
            "https://example.org/a?id=42#top"
        );
        assert_eq!(
            format_smart_copy("Title", tracked, SmartCopyFormat::Markdown),
            "[Title](https://example.org/a?id=42#top)"
        );
        assert_eq!(
            format_smart_copy("A & B", tracked, SmartCopyFormat::HtmlRich),
            "<a href=\"https://example.org/a?id=42#top\">A &amp; B</a>"
        );
    }

    #[test]
    fn test_xml_xxe_jsonpath_slices_and_text_fragment_encoding() {
        // XXE must be rejected
        let xxe = r#"<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>"#;
        assert!(parse_xml_tree(xxe).is_err());

        // JSONPath negative index and slice
        let v = serde_json::json!({"nums": [10, 20, 30, 40]});
        assert_eq!(evaluate_jsonpath(&v, "$.nums[-1]"), vec![serde_json::json!(40)]);
        assert_eq!(
            evaluate_jsonpath(&v, "$.nums[1:3]"),
            vec![serde_json::json!(20), serde_json::json!(30)]
        );

        // Text Fragment escapes '-' (%2D) and ',' (%2C) per WICG spec
        let tf = build_text_fragment_url(
            "https://example.org/doc",
            "Intro zero-knowledge, fast browser.",
            "zero-knowledge, fast",
        )
        .unwrap();
        assert_eq!(
            tf,
            "https://example.org/doc#:~:text=zero%2Dknowledge%2C%20fast"
        );
    }

    #[test]
    fn test_page_tools_security_bounds_jsonpath_diff_and_markdown_blockquotes() {
        // F-04: malformed single-quote recursive bracket JSONPath must not panic
        let doc = serde_json::json!({"a": {"price": 10}});
        assert!(evaluate_jsonpath(&doc, "$..[']").is_empty());
        assert!(evaluate_jsonpath(&doc, "$..[\"]").is_empty());
        assert_eq!(
            evaluate_jsonpath(&doc, "$..['price']"),
            vec![serde_json::json!(10)]
        );

        // F-03: asymmetric huge diff falls back linearly without O((N+M)^2) OOM
        let huge_left = "a\n".repeat(10_000);
        let diff = compute_line_diff(&huge_left, "b\n");
        assert_eq!(diff.len(), 10_001);
        assert_eq!(diff[0].kind, DiffLineKind::Removed);
        assert_eq!(diff.last().unwrap().kind, DiffLineKind::Added);

        // F-06: deeply nested Markdown blockquotes cap recursion at 32 levels
        let deep_quotes = format!("{}hello", ">".repeat(5_000));
        let rendered = render_safe_markdown_html(&deep_quotes);
        assert!(rendered.matches("<blockquote>").count() <= MAX_MARKDOWN_BLOCKQUOTE_DEPTH);
        assert!(rendered.contains("hello"));
        assert!(!rendered.contains("<script>"));
    }

    #[test]
    fn test_jsonpath_xpath_amplification_bounds_and_rss_scheme_filtering() {
        // Exponential recursive JSONPath chains must stay strictly bounded
        let nested = serde_json::json!({
            "a": {"b": {"c": [1, 2, 3, {"d": [4, 5, 6]}]}},
            "e": {"f": {"g": [7, 8, 9]}}
        });
        let jp_res = evaluate_jsonpath(&nested, "$..*..*..*..*..*..*..*");
        assert!(jp_res.len() <= MAX_QUERY_MATCHES);
        // Exceeding MAX_QUERY_STEPS returns empty cleanly
        let too_many_steps = format!("${}", "..*".repeat(MAX_QUERY_STEPS + 5));
        assert!(evaluate_jsonpath(&nested, &too_many_steps).is_empty());

        // Exponential recursive XPath chains must stay strictly bounded
        let xml = "<a><b><c><d>1</d><d>2</d></c><c><d>3</d></c></b><b><c><d>4</d></c></b></a>";
        let root = parse_xml_tree(xml).unwrap();
        let xp_res = evaluate_xpath_simple(&root, "//*//*//*//*//*//*//*");
        assert!(xp_res.len() <= MAX_QUERY_MATCHES);
        let too_many_xpath = "//*".repeat(MAX_QUERY_STEPS + 5);
        assert!(evaluate_xpath_simple(&root, &too_many_xpath).is_empty());

        // RSS discovery blocks dangerous schemes, control chars, and loopback hosts
        let hostile_rss = r#"<head>
            <link rel="alternate" type="application/rss+xml" title="JS" href="javascript:alert(1)"/>
            <link rel="alternate" type="application/rss+xml" title="File" href="file:///etc/passwd"/>
            <link rel="alternate" type="application/rss+xml" title="Loopback" href="http://127.0.0.1:8080/feed.xml"/>
            <link rel="alternate" type="application/rss+xml" title="Localhost" href="https://sub.localhost/feed.xml"/>
            <link rel="alternate" type="application/rss+xml" title="IPv6Loopback" href="http://[::1]:8080/feed.xml"/>
            <link rel="alternate" type="application/rss+xml" title="UserinfoLoopback" href="http://user@127.0.0.2/feed.xml"/>
            <link rel="alternate" type="application/rss+xml" title="Control" href="https://example.org/feed.xml&#10;evil"/>
            <link rel="alternate" type="application/atom+xml" title="Legit" href="https://news.example.org/atom.xml"/>
        </head>"#;
        let feeds = extract_rss_feeds_from_html_with_base(hostile_rss, Some("https://news.example.org/"));
        assert_eq!(feeds.len(), 1);
        assert_eq!(feeds[0].url, "https://news.example.org/atom.xml");
    }

    #[test]
    fn test_view_source_html_slash_in_tag_terminates_without_oom() {
        let samples = [
            "<a href=https://example.com>link</a>",
            "<img src=/logo.png>",
            "<br / >",
            "<a href=/",
            "<div data-path=/a/b/c/>ok</div>",
        ];
        for sample in samples {
            let rendered = format_view_source_html("https://example.com", sample);
            assert!(
                rendered.contains("view-source:https://example.com"),
                "expected view-source title/header for sample: {sample}"
            );
            assert!(
                !rendered.contains("<span class=\"hl-attr\"></span>"),
                "unexpected empty attribute span for sample: {sample}"
            );
            assert!(
                rendered.contains('/'),
                "expected slash to be preserved for sample: {sample}"
            );
        }
    }

    #[test]
    fn test_opt12_html_single_pass_2000_unclosed_tags_and_reader_mode() {
        // 2,000 unclosed <p> tags + unclosed <script>/<style> + comments must complete in O(N)
        let mut unclosed_p_html = String::with_capacity(200_000);
        unclosed_p_html.push_str("<!DOCTYPE html><html><body><article>");
        for idx in 0..2_000 {
            unclosed_p_html.push_str("<p>Paragraph ");
            let _ = write!(unclosed_p_html, "{idx} ");
            unclosed_p_html.push_str("content without closing tag ");
        }
        unclosed_p_html.push_str("</article></body></html>");

        assert!(ReaderModeExtractor::is_probably_readerable(&unclosed_p_html));

        // 2,000 short unclosed <p> tags that never reach the early-exit threshold
        let short_unclosed = "<p>x".repeat(2_000);
        let _ = ReaderModeExtractor::is_probably_readerable(&short_unclosed);

        // 2,000 unclosed <script> tags + comments + dangerous attributes in sanitizer
        let hostile = format!(
            "<!-- hidden comment --><div onclick=\"evil()\" data-x=\"1\"><a href=\"javascript:alert(1)\">bad</a><a href=\"https://example.org\">good</a></div>{}",
            "<script>ignored ".repeat(2_000)
        );
        let sanitized = sanitize_html_for_offline_archive(&hostile);
        assert!(!sanitized.contains("<script"));
        assert!(!sanitized.contains("ignored"));
        assert!(!sanitized.contains("hidden comment"));
        assert!(!sanitized.contains("onclick"));
        assert!(!sanitized.contains("javascript:"));
        assert!(sanitized.contains("href=\"https://example.org\""));
        assert!(sanitized.contains("good"));

        // 2,000 unclosed <h1> headings in extract_article
        let unclosed_h1 = format!(
            "<html><body><article>{}<p>{}</p></article></body></html>",
            "<h1>Heading ".repeat(2_000),
            "Substantial article body sentence for reader extraction. ".repeat(10)
        );
        let extracted = ReaderModeExtractor::extract_article("https://example.org/h1", &unclosed_h1);
        assert!(extracted.word_count > 50);
    }

    #[test]
    fn test_opt12_markdown_inline_linear_and_recursion_bound() {
        // Zero-alloc horizontal rule detection
        assert!(is_horizontal_rule("---"));
        assert!(is_horizontal_rule("* * *"));
        assert!(is_horizontal_rule("___"));
        assert!(!is_horizontal_rule("--"));
        assert!(!is_horizontal_rule("-*-"));
        assert!(!is_horizontal_rule("---a"));

        // 20,000 underscores inside a paragraph (not a horizontal rule) must run linearly
        let twenty_k_under = format!("prefix {} suffix", "_".repeat(20_000));
        let rendered_u = render_safe_markdown_html(&twenty_k_under);
        assert!(rendered_u.contains("prefix"));
        assert!(rendered_u.contains("suffix"));

        // Unmatched delimiters (20,000 '[', '![', '*', '_', '`', '~~') must stay O(N) via bitmask
        for payload in [
            "[".repeat(20_000),
            format!("{}]", "[".repeat(10_000)),
            "![".repeat(10_000),
            format!("a {}", "`".repeat(19_999)),
            format!("a ~~{}", "~ ".repeat(10_000)),
        ] {
            let html = render_safe_markdown_html(&payload);
            assert!(html.starts_with("<p>"));
            assert!(!html.contains("<script>"));
        }

        // Deeply nested inline links/emphasis must stop at MAX_MARKDOWN_INLINE_DEPTH (32)
        let deep_links = format!(
            "{}leaf{}",
            "[".repeat(120),
            "](https://example.org)".repeat(120)
        );
        let deep_html = render_safe_markdown_html(&deep_links);
        assert!(deep_html.contains("leaf"));
        assert!(
            deep_html.matches("<a href=").count() <= MAX_MARKDOWN_INLINE_DEPTH,
            "inline link nesting must be bounded by MAX_MARKDOWN_INLINE_DEPTH"
        );
    }

    #[test]
    fn test_opt12_myers_flat_triangular_diff_1500_lines_600_modified() {
        let total = 1_500usize;
        let mut left_lines = Vec::with_capacity(total);
        let mut right_lines = Vec::with_capacity(total);
        let mut expected_modified = 0usize;

        for i in 0..total {
            left_lines.push(format!("line_{i:04}_original"));
            // Modify 600 lines spread across the entire file (every 5th block of 2 lines)
            if i % 5 < 2 {
                right_lines.push(format!("line_{i:04}_modified"));
                expected_modified += 1;
            } else {
                right_lines.push(format!("line_{i:04}_original"));
            }
        }
        assert_eq!(expected_modified, 600);

        let left = left_lines.join("\n");
        let right = right_lines.join("\n");
        let diff = compute_line_diff(&left, &right);

        // Verify exact reconstruction of both left and right documents & line numbering
        let mut recon_left = Vec::with_capacity(total);
        let mut recon_right = Vec::with_capacity(total);
        let mut equal_count = 0usize;
        let mut removed_count = 0usize;
        let mut added_count = 0usize;

        for d in &diff {
            match d.kind {
                DiffLineKind::Equal => {
                    equal_count += 1;
                    assert_eq!(d.left_line, Some(recon_left.len() + 1));
                    assert_eq!(d.right_line, Some(recon_right.len() + 1));
                    recon_left.push(d.text.clone());
                    recon_right.push(d.text.clone());
                }
                DiffLineKind::Removed => {
                    removed_count += 1;
                    assert_eq!(d.left_line, Some(recon_left.len() + 1));
                    assert_eq!(d.right_line, None);
                    recon_left.push(d.text.clone());
                }
                DiffLineKind::Added => {
                    added_count += 1;
                    assert_eq!(d.left_line, None);
                    assert_eq!(d.right_line, Some(recon_right.len() + 1));
                    recon_right.push(d.text.clone());
                }
            }
        }

        assert_eq!(recon_left, left_lines);
        assert_eq!(recon_right, right_lines);
        // No premature fallback: exact minimal edit script keeps all 900 unchanged lines as Equal
        assert_eq!(equal_count, 900);
        assert_eq!(removed_count, 600);
        assert_eq!(added_count, 600);

        let html = render_diff_viewer_html("a.txt", "b.txt", &diff);
        assert!(html.contains("+600"));
        assert!(html.contains("-600"));
    }

    #[test]
    fn test_opt12_capture_annotation_250_bounded_delta_undo_redo() {
        let mut doc = CaptureAnnotationDocument::new("stress", None, 1920, 1080);
        let mut ids = Vec::with_capacity(250);
        for i in 0..250u32 {
            let id = doc.add_item(CaptureToolKind::Rect {
                x: i as f32,
                y: i as f32,
                width: 20.0,
                height: 10.0,
                color_hex: "#38D9F5".into(),
                stroke_width: 2.0,
                fill_hex: None,
            });
            ids.push(id);
        }
        assert_eq!(doc.items.len(), 250);
        assert_eq!(doc.undo_stack.len(), MAX_CAPTURE_UNDO_HISTORY);

        // Undo 250 times: only the bounded 200 most recent ops can be undone
        let mut undone = 0usize;
        for _ in 0..250 {
            if doc.undo() {
                undone += 1;
            }
        }
        assert_eq!(undone, MAX_CAPTURE_UNDO_HISTORY);
        assert_eq!(doc.items.len(), 50);
        assert_eq!(doc.items[0].id, ids[0]);
        assert_eq!(doc.items[49].id, ids[49]);

        // Redo 250 times: all 200 undone ops are restored cleanly in exact order
        let mut redone = 0usize;
        for _ in 0..250 {
            if doc.redo() {
                redone += 1;
            }
        }
        assert_eq!(redone, MAX_CAPTURE_UNDO_HISTORY);
        assert_eq!(doc.items.len(), 250);
        assert_eq!(doc.items[249].id, ids[249]);

        // Remove an item in the middle, undo restores exact index & item, redo removes again
        assert!(doc.remove_item(&ids[10]));
        assert_eq!(doc.items.len(), 249);
        assert_eq!(doc.items[10].id, ids[11]);
        assert!(doc.undo());
        assert_eq!(doc.items.len(), 250);
        assert_eq!(doc.items[10].id, ids[10]);
        assert!(doc.redo());
        assert_eq!(doc.items.len(), 249);
        assert_eq!(doc.items[10].id, ids[11]);
    }

    #[test]
    fn test_opt12_xml_xxe_case_insensitive_zero_copy_and_linear_text_content() {
        for xxe in [
            r#"<!DOCTYPE a [<!entity x SYSTEM "file:///etc/passwd">]><a>&x;</a>"#,
            r#"<!DOCTYPE a [<!EnTiTy x "boom">]><a>&x;</a>"#,
            r#"<!DOCTYPE a [<!ENTITY x "boom">]><a>&x;</a>"#,
        ] {
            assert!(
                parse_xml_tree(xxe).is_err(),
                "XXE payload must be rejected case-insensitively: {xxe}"
            );
        }

        // Deep XML tree text_content via append_text_content (60 levels deep)
        let mut xml = String::new();
        for i in 0..60 {
            let _ = write!(xml, "<n{i}>");
        }
        xml.push_str("core-payload");
        for i in (0..60).rev() {
            let _ = write!(xml, "</n{i}>");
        }
        let tree = parse_xml_tree(&xml).unwrap();
        assert_eq!(tree.text_content(), "core-payload");

        // Streaming XML viewer renders attributes, comments, text, and escapes HTML cleanly
        let viewer_xml = r#"<root attr="a&amp;b"><!-- cmt --><child k="v">hello &lt;world&gt;</child><empty/></root>"#;
        let viewer_tree = parse_xml_tree(viewer_xml).unwrap();
        let rendered = render_xml_viewer_html("Deep <XML>", &viewer_tree);
        assert!(rendered.contains("Deep &lt;XML&gt;"));
        assert!(rendered.contains("a&amp;b"));
        assert!(rendered.contains("hello &lt;world&gt;"));
        assert!(rendered.contains("&lt;!-- cmt --&gt;"));
        assert!(rendered.contains("empty</span>/&gt;"));
    }

    #[test]
    fn test_zone04_nan_scroll_reader_line_height_and_id_overflow() {
        // NaN scroll progress must not corrupt persisted ReadingListStore JSON
        let mut rl = ReadingListStore::new();
        let rid = rl.add_or_update("https://example.org/a", "Article", None, 100);
        assert!(!rl.update_scroll_progress(&rid, f32::NAN, 101).unwrap());
        assert_eq!(rl.get(&rid).unwrap().scroll_percent, 0.0);
        let serialized = serde_json::to_string(&rl).unwrap();
        let roundtrip: ReadingListStore = serde_json::from_str(&serialized).unwrap();
        assert_eq!(roundtrip.get(&rid).unwrap().scroll_percent, 0.0);
        assert!(rl.update_scroll_progress(&rid, f32::INFINITY, 102).unwrap());
        assert_eq!(rl.get(&rid).unwrap().scroll_percent, 100.0);

        // Non-finite or out-of-range ReaderRenderOptions::line_height must not emit NaN/inf CSS
        let article = ReaderModeExtractor::extract_article("https://example.org/a", "<article><p>Hello world</p></article>");
        let html_nan = ReaderModeExtractor::render_reader_page_html(
            &article,
            &ReaderRenderOptions {
                line_height: f32::NAN,
                line_focus_lines: Some(3),
                ..Default::default()
            },
        );
        assert!(!html_nan.contains("NaN"));
        assert!(html_nan.contains("line-height:1.7;"));

        // Saturated step_number and next_id must not panic on + 1
        let mut cap = CaptureAnnotationDocument::new("cap_max", None, 100, 100);
        cap.next_id = u64::MAX;
        cap.add_item(CaptureToolKind::StepBadge {
            x: 10.0,
            y: 10.0,
            step_number: u32::MAX,
            radius: 10.0,
            color_hex: "#FFFFFF".into(),
        });
        assert_eq!(cap.next_step_number(), u32::MAX);
    }

    #[test]
    fn test_zone04_html_unescape_link_control_ssrf_relative_url_and_gfm_table() {
        // Bare '&' must not swallow subsequent HTML entities
        assert_eq!(html_unescape("R&D &amp; Q&A: 1 &lt; 2"), "R&D & Q&A: 1 < 2");
        assert_eq!(html_unescape("&&#106;avascript:alert(1)"), "&javascript:alert(1)");
        // Thousands of bare '&' without ';' must remain linear
        let many_amps = "&".repeat(20_000);
        assert_eq!(html_unescape(&many_amps).len(), 20_000);

        // Control chars rejected in is_safe_link_url
        assert!(!is_safe_link_url("mailto:a@example.org\r\nBcc:evil@example.org"));
        assert!(!is_safe_link_url("https://example.org/ok\0evil"));
        assert!(is_safe_link_url("https://example.org/ok"));

        // RSS discovery rejects cloud metadata, RFC1918, CGNAT, and NAT64/ULA IPv6
        let hostile_rss = r#"<head>
            <link rel="alternate" type="application/rss+xml" title="Meta" href="http://169.254.169.254/latest/meta-data"/>
            <link rel="alternate" type="application/rss+xml" title="Gcp" href="https://metadata.google.internal/feed"/>
            <link rel="alternate" type="application/rss+xml" title="Lan" href="https://10.0.0.1/feed.xml"/>
            <link rel="alternate" type="application/rss+xml" title="Lan2" href="https://192.168.1.1/feed.xml"/>
            <link rel="alternate" type="application/rss+xml" title="Nat64" href="https://[64:ff9b::169.254.169.254]/feed.xml"/>
            <link rel="alternate" type="application/rss+xml" title="Rel" href="/rss.xml"/>
        </head>"#;
        let feeds = extract_rss_feeds_from_html_with_base(
            hostile_rss,
            Some("https://blog.example.org/post?next=/other/path#sec"),
        );
        assert_eq!(feeds.len(), 1);
        assert_eq!(feeds[0].url, "https://blog.example.org/rss.xml");

        // Relative URL without leading slash against base containing ?query with '/'
        assert_eq!(
            resolve_relative_url(Some("https://example.org/blog/post?ref=a/b"), "feed.xml"),
            "https://example.org/blog/feed.xml"
        );
        assert_eq!(
            resolve_relative_url(Some("https://example.org?next=/x"), "/feed.xml"),
            "https://example.org/feed.xml"
        );

        // GFM table immediately following a paragraph without a blank line
        let md = "Summary:\n| Key | Val |\n|---|---|\n| A | 1 |\n";
        let rendered = render_safe_markdown_html(md);
        assert!(rendered.contains("<p>Summary:</p>"));
        assert!(rendered.contains("<table><thead><tr><th>Key</th><th>Val</th></tr></thead>"));
    }

    #[test]
    fn test_zone04_xml_bom_doctype_pi_xpath_predicates_and_atomic_write() {
        // UTF-8 BOM + DOCTYPE internal subset (no ENTITY) + PI inside element
        let xml = "\u{FEFF}<?xml version=\"1.0\"?><!DOCTYPE catalog [<!ELEMENT catalog (book*)>]><catalog><?pi test?><book href=\"https://example.org/a/b\">Alpha</book><wrongroot>Trap</wrongroot></catalog>";
        let tree = parse_xml_tree(xml).expect("valid XML with BOM, DOCTYPE subset, and inner PI");
        assert_eq!(tree.name, "catalog");

        // Slash inside XPath attribute predicate must not split the path
        assert_eq!(
            evaluate_xpath_simple(&tree, "//book[@href='https://example.org/a/b']"),
            vec!["Alpha"]
        );
        // Absolute path with wrong root must return empty instead of matching child <wrongroot>
        assert!(evaluate_xpath_simple(&tree, "/wrongroot").is_empty());
        // Numeric root predicate [2] must not match single root
        assert!(evaluate_xpath_simple(&tree, "/catalog[2]/book").is_empty());
        assert_eq!(
            evaluate_xpath_simple(&tree, "/catalog[1]/book"),
            vec!["Alpha"]
        );
        // Relative path without leading '/' still resolves root children
        assert_eq!(evaluate_xpath_simple(&tree, "book"), vec!["Alpha"]);

        // Malformed tag names starting with '!' or '?' rejected
        assert!(parse_xml_tree("<!bogus/>").is_err());

        // atomic_write_with_backup rejects empty path without filename
        assert!(atomic_write_with_backup(Path::new(""), b"hi").is_err());
    }

    #[test]
    fn test_part15_reader_xss_svg_nan_jsonpath_overflow_and_bak_recovery() {
        // 1. Reader page re-sanitizes externally constructed/deserialized ExtractedArticle.content_html
        let malicious_article = ExtractedArticle {
            url: "https://example.org/post".into(),
            title: "Test <script>alert(1)</script>".into(),
            byline: None,
            site_name: None,
            excerpt: String::new(),
            content_html: "<p>Safe</p><script>alert('xss')</script><img src=\"javascript:alert(1)\" onerror=\"alert(2)\"/>".into(),
            text_content: "Safe".into(),
            word_count: 1,
            reading_time_minutes: 1,
            toc: Vec::new(),
            pre_sanitized: false,
        };
        let reader_html = ReaderModeExtractor::render_reader_page_html(
            &malicious_article,
            &ReaderRenderOptions::default(),
        );
        assert!(!reader_html.contains("<script>"));
        assert!(!reader_html.contains("onerror="));
        assert!(!reader_html.contains("javascript:"));
        assert!(reader_html.contains("<p>Safe</p>"));

        // 2. Capture SVG sanitizes NaN/Inf coordinates cleanly
        let mut cap = CaptureAnnotationDocument::new("c1", None, 800, 600);
        cap.add_item(CaptureToolKind::Rect {
            x: f32::NAN,
            y: f32::INFINITY,
            width: -5.0,
            height: f32::NEG_INFINITY,
            color_hex: "#FF0000".into(),
            stroke_width: f32::NAN,
            fill_hex: None,
        });
        let svg = cap.render_overlay_svg();
        assert!(!svg.contains("NaN"));
        assert!(!svg.contains("inf"));

        // 3. JSONPath handles extreme negative indices/slices without overflow
        let v = serde_json::json!([10, 20, 30]);
        assert!(evaluate_jsonpath(&v, "$[-9223372036854775808]").is_empty());
        assert_eq!(
            evaluate_jsonpath(&v, "$[-9223372036854775808:2]"),
            vec![serde_json::json!(10), serde_json::json!(20)]
        );

        // 4. CollectionsStore fails closed on corrupt primary JSON (no silent stale .bak rollback)
        //    and recovers from .bak only when the primary file is absent.
        let tmp_dir = std::env::temp_dir().join(format!(
            "singularity_pt_bak_test_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let col_path = tmp_dir.join("collections.json");
        let mut cols = CollectionsStore::new();
        cols.create_collection("Research", "Notes", None, 1000);
        cols.save_to_path(&col_path).unwrap();
        cols.create_collection("Second", "More", None, 1001);
        cols.save_to_path(&col_path).unwrap(); // creates .bak containing "Research"
        std::fs::write(&col_path, "{corrupt json").unwrap();
        assert!(CollectionsStore::load_from_path(&col_path).is_err());
        std::fs::remove_file(&col_path).unwrap();
        let recovered = CollectionsStore::load_from_path(&col_path).unwrap();
        assert_eq!(recovered.collections.len(), 1);
        assert_eq!(recovered.collections[0].title, "Research");
        let _ = std::fs::remove_file(tmp_dir.join("collections.json.bak"));
        let _ = std::fs::remove_dir(&tmp_dir);
    }

    #[test]
    fn test_wave1_page_tools_security_and_bounds() {
        // 1. SSRF checks in is_safe_http_url & is_loopback_or_local_url_host
        for bad in [
            "http://127.0.0.1/img.png",
            "http://169.254.169.254/latest/meta-data/",
            "http://\u{FF11}\u{FF12}\u{FF17}\u{FF0E}\u{FF10}\u{FF0E}\u{FF10}\u{FF0E}\u{FF11}/a.png",
            "http://loc\u{200B}alhost/a.png",
            "http://nas.local/a.png",
            "http://metadata.goog/computeMetadata/v1/",
            "http://240.0.0.1/a.png",
            "http://[2002:7f00:0001::]/a.png",
            "http://[fec0::1]/a.png",
            "http://[2001:0000::1]/a.png",
            "http://bad_host.example.org/a.png",
        ] {
            assert!(!is_safe_http_url(bad), "expected {bad:?} rejected");
            assert!(is_loopback_or_local_url_host(bad), "expected {bad:?} local/non-public");
        }
        assert!(is_safe_http_url("https://example.org/pic.png"));

        // 2. HTML5 abrupt comment closers in sanitizer
        let cleaned = sanitize_html_for_offline_archive("a<!-->b<!--->c<!--x--!>d");
        assert_eq!(cleaned, "abcd");

        // 3. Markdown export escapes labels/newlines and filters unsafe URLs
        let mut cols = CollectionsStore::new();
        let cid = cols.create_collection("T\n# Injected", "desc", None, 1);
        cols.add_item(
            &cid,
            CollectionItemKind::PageLink {
                url: "javascript:alert(1)".into(),
                title: "Click]\n<script>".into(),
                favicon_url: None,
            },
            None,
            2,
        )
        .unwrap();
        let md = cols.export_collection_markdown(&cid).unwrap();
        assert!(!md.contains("javascript:"));
        assert!(md.contains("\\<script\\>"));
        assert!(!md.contains("\n# Injected"));
        let html_exp = cols.export_collection_html(&cid).unwrap();
        assert!(html_exp.contains("http-equiv=\"Content-Security-Policy\""));
        assert!(html_exp.contains("img-src https: data:;"));

        // 4. CSP headers on viewers & bounded node/byte rendering
        assert!(format_view_source_html("https://example.org", "<a\n href=\"https://example.org\">x</a>")
            .contains("http-equiv=\"Content-Security-Policy\""));
        assert!(render_diff_viewer_html("a", "b", &[]).contains("http-equiv=\"Content-Security-Policy\""));
        let big_arr = serde_json::Value::Array(vec![serde_json::Value::Null; 60_000]);
        let jv = render_json_viewer_html("Big", &big_arr);
        assert!(jv.contains("http-equiv=\"Content-Security-Policy\""));
        assert!(jv.contains("[truncated]"));

        // 5. XML trailing garbage rejection, case-insensitive DOCTYPE + ENTITY inside CDATA allowed
        assert!(parse_xml_tree("<root/><evil/>").is_err());
        assert!(parse_xml_tree("<!doctype a [<!entity x \"boom\">]><a/>").is_err());
        let cdata_ok = parse_xml_tree("<root><![CDATA[<!ENTITY safe>]]></root>").unwrap();
        assert!(render_xml_viewer_html("C", &cdata_ok).contains("http-equiv=\"Content-Security-Policy\""));

        // 6. strip_elements_with_body raw-text HTML5 handling & extract_article pre-stripping
        let poisoned = "<html><head><script><meta property=\"og:title\" content=\"EVIL\">alert(1)</script></head><body><article><script/>leak()</script><p>Real body content for reader mode.</p></article></body></html>";
        let extracted = ReaderModeExtractor::extract_article("https://example.org/post", poisoned);
        assert_ne!(extracted.title, "EVIL");
        assert!(!extracted.text_content.contains("leak()"));

        // 7. Multi-line HTML tag & quoted '<' in view-source
        let vs = format_view_source_html("https://example.org", "<div data-a=\"x\n<notatag\n\">ok</div>");
        assert!(!vs.contains("hl-tag\">&lt;notatag"));
        assert!(vs.contains("hl-str\">&lt;notatag</span>"));
    }
}
