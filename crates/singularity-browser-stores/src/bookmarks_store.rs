//! Singularity Unlimited Hierarchical Bookmarks Store — 100% Pure Rust.
//!
//! Features:
//! - Unlimited tree model (`BookmarkNode` with `Folder | Url | Separator`) and 4 protected system
//!   roots (`bookmark_bar`, `other_bookmarks`, `mobile_bookmarks`, `trash`)
//! - Atomic persistent storage (`bookmarks_store.json` + `.bak` fallback)
//! - Full tree operations (`add_node`, `update_node`, `move_node` with strict cycle detection,
//!   `soft_delete`, `restore_from_trash`, `empty_trash`, `purge_expired_trash`,
//!   `sort_folder_by_name`, `bookmark_all_tabs`)
//! - 100-operation Undo / Redo history stack (`undo()`, `redo()`)
//! - Instant multi-criteria search (`tag:`, `folder:`, `domain:`, `has:note`), dynamic
//!   `SmartFolderRule` evaluation, and nickname resolution (`resolve_nickname` with `%s`)
//! - URL canonicalization (`http`/`https`, `www.`, slash, tracking params) + duplicate detection
//!   (`find_duplicate_groups`) and merging (`merge_duplicates`)
//! - High-fidelity Import / Export:
//!   - Netscape HTML state machine (`parse_netscape_html_tree` + `export_netscape_html_tree`)
//!     preserving nested folders, timestamps, tags, nicknames, `<DD>` descriptions, `<HR>` separators
//!   - Structured JSON tree (`export_json_tree` + `import_json_tree`)
//!   - Safari XML Plist (`parse_safari_bookmarks_plist_xml`) supporting `WebBookmarkTypeList`
//!     and `WebBookmarkTypeLeaf`.

use crate::common::{
    atomic_write_json_purge_backup as common_atomic_write_json_purge_backup,
    atomic_write_with_backup as common_atomic_write_with_backup, backup_path_for,
    domain_matches_ascii_ci, html_escape, html_unescape, is_tracking_param, read_file_bounded,
    starts_with_ascii_ci, unix_now as now_unix_secs, AtomicJsonWriteError, SyncFlag,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const BOOKMARKS_STORE_FILENAME: &str = "bookmarks_store.json";
pub const ROOT_BOOKMARK_BAR: &str = "bookmark_bar";
pub const ROOT_OTHER_BOOKMARKS: &str = "other_bookmarks";
pub const ROOT_MOBILE_BOOKMARKS: &str = "mobile_bookmarks";
pub const ROOT_TRASH: &str = "trash";
pub const MAX_UNDO_HISTORY: usize = 100;
pub const MAX_UNDO_BYTES: usize = 2 * 1024 * 1024;
const BOOKMARKS_SCHEMA_VERSION: u32 = 1;
const MAX_BOOKMARK_TREE_DEPTH: usize = 64;
const MAX_BOOKMARKS_STORE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_BOOKMARK_NODES: usize = 200_000;

#[inline]
fn eq_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    if haystack.is_ascii() && needle_lower.is_ascii() {
        haystack.eq_ignore_ascii_case(needle_lower)
    } else {
        haystack.to_lowercase() == needle_lower
    }
}

#[inline]
fn contains_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let h = haystack.as_bytes();
        let n = needle_lower.as_bytes();
        if n.len() > h.len() {
            return false;
        }
        let first = n[0];
        let limit = h.len() - n.len();
        let mut i = 0usize;
        while i <= limit {
            if h[i].to_ascii_lowercase() == first && h[i..i + n.len()].eq_ignore_ascii_case(n) {
                return true;
            }
            i += 1;
        }
        return false;
    }
    haystack.to_lowercase().contains(needle_lower)
}

fn is_safe_bookmark_url(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || t.len() > 8192 || t.chars().any(|c| c.is_control()) {
        return false;
    }
    starts_with_ascii_ci(t, "https://") || starts_with_ascii_ci(t, "http://")
}

fn is_safe_bookmark_icon(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || t.len() > 65536 || t.chars().any(|c| c.is_control()) {
        return false;
    }
    starts_with_ascii_ci(t, "https://")
        || starts_with_ascii_ci(t, "http://")
        || starts_with_ascii_ci(t, "data:image/png;base64,")
        || starts_with_ascii_ci(t, "data:image/webp;base64,")
        || starts_with_ascii_ci(t, "data:image/x-icon;base64,")
        || starts_with_ascii_ci(t, "data:image/jpeg;base64,")
}

fn validate_bookmark_node_fields(
    kind: BookmarkNodeKind,
    url: Option<&str>,
    custom_icon: Option<&str>,
) -> Result<(), BookmarkError> {
    if let Some(icon) = custom_icon {
        if !is_safe_bookmark_icon(icon) {
            return Err(BookmarkError::InvalidImport(
                "unsafe or invalid bookmark custom_icon".into(),
            ));
        }
    }
    match kind {
        BookmarkNodeKind::Url => {
            if !url.is_some_and(is_safe_bookmark_url) {
                return Err(BookmarkError::InvalidImport(
                    "URL bookmark requires a valid http/https URL".into(),
                ));
            }
        }
        BookmarkNodeKind::Folder | BookmarkNodeKind::Separator => {
            if url.is_some() {
                return Err(BookmarkError::InvalidImport(
                    "folder or separator bookmark cannot have a URL".into(),
                ));
            }
        }
    }
    Ok(())
}

// ============================================================================
// Errors
// ============================================================================

#[derive(Debug, Error)]
pub enum BookmarkError {
    #[error("bookmark node '{0}' not found")]
    NotFound(String),
    #[error("parent node '{0}' is not a folder")]
    ParentNotFolder(String),
    #[error("cannot modify or move protected system root '{0}'")]
    ProtectedSystemRoot(String),
    #[error("cycle detected: cannot move folder '{0}' into its descendant '{1}'")]
    CycleDetected(String, String),
    #[error("node '{0}' is not in the trash")]
    NotInTrash(String),
    #[error("invalid bookmark import data: {0}")]
    InvalidImport(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

// ============================================================================
// Core Tree Model
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BookmarkNodeKind {
    Folder,
    Url,
    Separator,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookmarkNode {
    pub id: String,
    pub parent_id: Option<String>,
    pub position: usize,
    pub kind: BookmarkNodeKind,
    pub title: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub nickname: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub icon_only: bool,
    #[serde(default)]
    pub custom_icon: Option<String>,
    pub created_unix: u64,
    pub updated_unix: u64,
    #[serde(default)]
    pub last_visited_unix: Option<u64>,
    #[serde(default)]
    pub visit_count: u32,
    #[serde(default)]
    pub trashed_from: Option<String>,
    #[serde(default)]
    pub trashed_unix: Option<u64>,
}

/// Input payload for creating a new node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewBookmarkNode {
    pub parent_id: String,
    pub position: Option<usize>,
    pub kind: BookmarkNodeKind,
    pub title: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub nickname: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub icon_only: bool,
    #[serde(default)]
    pub custom_icon: Option<String>,
}

/// Partial update patch for an existing node.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BookmarkNodeUpdate {
    pub title: Option<String>,
    pub url: Option<Option<String>>,
    pub nickname: Option<Option<String>>,
    pub description: Option<Option<String>>,
    pub tags: Option<Vec<String>>,
    pub icon_only: Option<bool>,
    pub custom_icon: Option<Option<String>>,
}

/// Dynamic saved query rule for virtual Smart Folders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartFolderRule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub domain_contains: Option<String>,
    #[serde(default)]
    pub min_visits: Option<u32>,
    #[serde(default)]
    pub created_after_unix: Option<u64>,
    #[serde(default)]
    pub has_note: bool,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub canonical_url: String,
    pub node_ids: Vec<String>,
}

/// Recursive portable representation used for JSON/Netscape/Safari tree import & export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookmarkTreeNode {
    pub kind: BookmarkNodeKind,
    pub title: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub nickname: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub icon_only: bool,
    #[serde(default)]
    pub custom_icon: Option<String>,
    #[serde(default)]
    pub created_unix: Option<u64>,
    #[serde(default)]
    pub updated_unix: Option<u64>,
    #[serde(default)]
    pub is_bookmark_bar: bool,
    #[serde(default)]
    pub children: Vec<BookmarkTreeNode>,
}

// ============================================================================
// BookmarksStore
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BookmarksDiskFormat {
    schema_version: u32,
    next_id: u64,
    nodes: Vec<BookmarkNode>,
    #[serde(default)]
    smart_folders: Vec<SmartFolderRule>,
}

#[derive(Serialize)]
struct BookmarksDiskFormatRef<'a> {
    schema_version: u32,
    next_id: u64,
    nodes: Vec<&'a BookmarkNode>,
    smart_folders: &'a [SmartFolderRule],
}

#[derive(Debug, Clone, Default)]
struct UndoTransaction {
    /// Differential entries `(node_id, before_state, after_state)` for nodes created,
    /// modified, or deleted within a single undoable operation.
    entries: Vec<(String, Option<BookmarkNode>, Option<BookmarkNode>)>,
}

fn index_nick_only(
    nickname_index: &mut HashMap<String, Vec<String>>,
    node_id: &str,
    nickname: Option<&str>,
) {
    if let Some(nick) = nickname {
        if !nick.is_empty() {
            let key = nick.to_lowercase();
            let entry = nickname_index.entry(key).or_default();
            if !entry.iter().any(|x| x == node_id) {
                entry.push(node_id.to_string());
            }
        }
    }
}

fn unindex_nick_only(
    nickname_index: &mut HashMap<String, Vec<String>>,
    node_id: &str,
    nickname: Option<&str>,
) {
    if let Some(nick) = nickname {
        if !nick.is_empty() {
            let key: Cow<'_, str> = if nick.is_ascii() && !nick.bytes().any(|b| b.is_ascii_uppercase())
            {
                Cow::Borrowed(nick)
            } else {
                Cow::Owned(nick.to_lowercase())
            };
            if let Some(vec) = nickname_index.get_mut(key.as_ref()) {
                if let Some(pos) = vec.iter().position(|x| x == node_id) {
                    vec.swap_remove(pos);
                }
                if vec.is_empty() {
                    nickname_index.remove(key.as_ref());
                }
            }
        }
    }
}

fn index_url_and_nick(
    canon_url_index: &mut HashMap<String, Vec<String>>,
    nickname_index: &mut HashMap<String, Vec<String>>,
    node: &BookmarkNode,
) {
    if node.kind == BookmarkNodeKind::Url {
        if let Some(ref url) = node.url {
            let canon = canonicalize_bookmark_url_cow(url);
            if !canon.is_empty() {
                if let Some(entry) = canon_url_index.get_mut(canon.as_ref()) {
                    if !entry.iter().any(|x| x == &node.id) {
                        entry.push(node.id.clone());
                    }
                } else {
                    canon_url_index.insert(canon.into_owned(), vec![node.id.clone()]);
                }
            }
        }
        index_nick_only(nickname_index, &node.id, node.nickname.as_deref());
    }
}

fn unindex_url_and_nick(
    canon_url_index: &mut HashMap<String, Vec<String>>,
    nickname_index: &mut HashMap<String, Vec<String>>,
    node: &BookmarkNode,
) {
    if node.kind == BookmarkNodeKind::Url {
        if let Some(ref url) = node.url {
            let canon = canonicalize_bookmark_url_cow(url);
            if !canon.is_empty() {
                if let Some(vec) = canon_url_index.get_mut(canon.as_ref()) {
                    if let Some(pos) = vec.iter().position(|x| x == &node.id) {
                        vec.swap_remove(pos);
                    }
                    if vec.is_empty() {
                        canon_url_index.remove(canon.as_ref());
                    }
                }
            }
        }
        unindex_nick_only(nickname_index, &node.id, node.nickname.as_deref());
    }
}

#[derive(Debug, Clone)]
pub struct BookmarksStore {
    nodes: HashMap<String, BookmarkNode>,
    next_id: u64,
    pub smart_folders: Vec<SmartFolderRule>,
    children_by_parent: HashMap<String, Vec<String>>,
    canon_url_index: HashMap<String, Vec<String>>,
    nickname_index: HashMap<String, Vec<String>>,
    undo_stack: VecDeque<UndoTransaction>,
    undo_bytes: usize,
    redo_stack: Vec<UndoTransaction>,
    needs_bak_purge: SyncFlag,
}

fn estimate_opt_string_bytes(s: &Option<String>) -> usize {
    s.as_ref().map_or(0, |v| v.len())
}

fn estimate_node_bytes(node: &BookmarkNode) -> usize {
    std::mem::size_of::<BookmarkNode>()
        .saturating_add(node.id.len())
        .saturating_add(estimate_opt_string_bytes(&node.parent_id))
        .saturating_add(node.title.len())
        .saturating_add(estimate_opt_string_bytes(&node.url))
        .saturating_add(estimate_opt_string_bytes(&node.nickname))
        .saturating_add(estimate_opt_string_bytes(&node.description))
        .saturating_add(
            node.tags
                .iter()
                .map(|t| std::mem::size_of::<String>().saturating_add(t.len()))
                .fold(0usize, usize::saturating_add),
        )
        .saturating_add(estimate_opt_string_bytes(&node.custom_icon))
        .saturating_add(estimate_opt_string_bytes(&node.trashed_from))
}

fn estimate_tx_bytes(tx: &UndoTransaction) -> usize {
    tx.entries
        .iter()
        .map(|(id, before, after)| {
            std::mem::size_of::<(String, Option<BookmarkNode>, Option<BookmarkNode>)>()
                .saturating_add(id.len())
                .saturating_add(before.as_ref().map_or(0, estimate_node_bytes))
                .saturating_add(after.as_ref().map_or(0, estimate_node_bytes))
        })
        .fold(0usize, usize::saturating_add)
}

impl Default for BookmarksStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BookmarksStore {
    pub fn new() -> Self {
        let mut store = Self {
            nodes: HashMap::new(),
            next_id: 1,
            smart_folders: Vec::new(),
            children_by_parent: HashMap::new(),
            canon_url_index: HashMap::new(),
            nickname_index: HashMap::new(),
            undo_stack: VecDeque::new(),
            undo_bytes: 0,
            redo_stack: Vec::new(),
            needs_bak_purge: SyncFlag::default(),
        };
        store.ensure_system_roots(now_unix_secs());
        store
    }

    pub fn is_system_root(id: &str) -> bool {
        matches!(
            id,
            ROOT_BOOKMARK_BAR | ROOT_OTHER_BOOKMARKS | ROOT_MOBILE_BOOKMARKS | ROOT_TRASH
        )
    }

    pub fn ensure_system_roots(&mut self, ts: u64) {
        let roots = [
            (ROOT_BOOKMARK_BAR, "Bookmarks Bar", 0usize),
            (ROOT_OTHER_BOOKMARKS, "Other Bookmarks", 1usize),
            (ROOT_MOBILE_BOOKMARKS, "Mobile Bookmarks", 2usize),
            (ROOT_TRASH, "Trash", 3usize),
        ];
        for (id, title, pos) in roots {
            self.nodes.entry(id.to_string()).or_insert_with(|| BookmarkNode {
                id: id.to_string(),
                parent_id: None,
                position: pos,
                kind: BookmarkNodeKind::Folder,
                title: title.to_string(),
                url: None,
                nickname: None,
                description: None,
                tags: Vec::new(),
                icon_only: false,
                custom_icon: None,
                created_unix: ts,
                updated_unix: ts,
                last_visited_unix: None,
                visit_count: 0,
                trashed_from: None,
                trashed_unix: None,
            });
        }
    }

    fn rebuild_indexes(&mut self) {
        self.children_by_parent.clear();
        self.canon_url_index.clear();
        self.nickname_index.clear();

        for node in self.nodes.values() {
            if let Some(ref pid) = node.parent_id {
                self.children_by_parent
                    .entry(pid.clone())
                    .or_default()
                    .push(node.id.clone());
            }
            index_url_and_nick(&mut self.canon_url_index, &mut self.nickname_index, node);
        }

        for children in self.children_by_parent.values_mut() {
            children.sort_by(|a, b| {
                let pa = self.nodes.get(a).map_or(usize::MAX, |n| n.position);
                let pb = self.nodes.get(b).map_or(usize::MAX, |n| n.position);
                pa.cmp(&pb).then_with(|| a.cmp(b))
            });
        }
    }

    #[inline]
    fn trash_has_items(&self) -> bool {
        self.children_by_parent
            .get(ROOT_TRASH)
            .is_some_and(|v| !v.is_empty())
    }

    fn remove_child_from_parent_index(&mut self, parent_id: &str, child_id: &str) {
        if let Some(children) = self.children_by_parent.get_mut(parent_id) {
            if children.last().map(String::as_str) == Some(child_id) {
                children.pop();
            } else if let Some(pos) = children.iter().position(|id| id == child_id) {
                children.remove(pos);
            }
            if children.is_empty() {
                self.children_by_parent.remove(parent_id);
            }
        }
    }

    // ------------------------------------------------------------------------
    // Persistence (Atomic streaming write + hardlink .bak fallback)
    // ------------------------------------------------------------------------

    pub fn load_from_dir(dir: &Path) -> Result<Self, BookmarkError> {
        Self::load_from_path(&dir.join(BOOKMARKS_STORE_FILENAME))
    }

    pub fn load_from_path(path: &Path) -> Result<Self, BookmarkError> {
        let backup = backup_path_for(path);
        if path.exists() {
            match Self::read_file(path) {
                Ok(s) => return Ok(s),
                Err(_) if backup.exists() => return Self::read_file(&backup),
                Err(e) => return Err(e),
            }
        }
        if backup.exists() {
            return Self::read_file(&backup);
        }
        Ok(Self::new())
    }

    fn read_file(path: &Path) -> Result<Self, BookmarkError> {
        let raw = read_file_bounded(path, MAX_BOOKMARKS_STORE_BYTES)?;
        let disk: BookmarksDiskFormat = serde_json::from_slice(&raw)?;
        if disk.next_id == u64::MAX {
            return Err(BookmarkError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bookmark next_id overflow",
            )));
        }
        if disk.nodes.len() > MAX_BOOKMARK_NODES {
            return Err(BookmarkError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bookmark node count exceeds safety limit",
            )));
        }
        let mut nodes = HashMap::with_capacity(disk.nodes.len());
        let mut max_next_id = disk.next_id.max(1);
        for mut node in disk.nodes {
            if let Some(num) = node
                .id
                .strip_prefix("bm_")
                .and_then(|s| s.parse::<u64>().ok())
            {
                let next_after = num.checked_add(1).ok_or_else(|| {
                    BookmarkError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "bookmark node ID overflow",
                    ))
                })?;
                max_next_id = max_next_id.max(next_after);
            }
            if !Self::is_system_root(&node.id) {
                match node.kind {
                    BookmarkNodeKind::Url => {
                        if !node.url.as_deref().is_some_and(is_safe_bookmark_url) {
                            continue;
                        }
                        if let Some(ref mut u) = node.url {
                            let trimmed = u.trim();
                            if trimmed.len() != u.len() {
                                *u = trimmed.to_string();
                            }
                        }
                    }
                    BookmarkNodeKind::Folder | BookmarkNodeKind::Separator => {
                        node.url = None;
                    }
                }
                if node
                    .custom_icon
                    .as_deref()
                    .is_some_and(|i| !is_safe_bookmark_icon(i))
                {
                    node.custom_icon = None;
                }
            }
            nodes.insert(node.id.clone(), node);
        }
        let mut store = Self {
            nodes,
            next_id: max_next_id,
            smart_folders: disk.smart_folders,
            children_by_parent: HashMap::new(),
            canon_url_index: HashMap::new(),
            nickname_index: HashMap::new(),
            undo_stack: VecDeque::new(),
            undo_bytes: 0,
            redo_stack: Vec::new(),
            needs_bak_purge: SyncFlag::default(),
        };
        store.ensure_system_roots(now_unix_secs());
        store.sanitize_loaded_tree();
        store.rebuild_indexes();
        Ok(store)
    }

    /// Repairs corrupted on-disk tree invariants: enforces system root properties and breaks
    /// any parent-pointer cycles or dangling/non-folder parents by reparenting to `other_bookmarks`.
    fn sanitize_loaded_tree(&mut self) {
        for &root_id in &[
            ROOT_BOOKMARK_BAR,
            ROOT_OTHER_BOOKMARKS,
            ROOT_MOBILE_BOOKMARKS,
            ROOT_TRASH,
        ] {
            if let Some(root) = self.nodes.get_mut(root_id) {
                root.parent_id = None;
                root.kind = BookmarkNodeKind::Folder;
            }
        }

        let ids: Vec<String> = self.nodes.keys().cloned().collect();
        let mut to_reparent: Vec<String> = Vec::new();
        for id in &ids {
            if Self::is_system_root(id) {
                continue;
            }
            let mut visited: HashSet<&str> = HashSet::new();
            visited.insert(id.as_str());
            let mut cursor = self.nodes.get(id).and_then(|n| n.parent_id.as_deref());
            let mut broken = cursor.is_none();
            while let Some(pid) = cursor {
                if !visited.insert(pid) {
                    broken = true;
                    break;
                }
                match self.nodes.get(pid) {
                    Some(parent) if parent.kind == BookmarkNodeKind::Folder => {
                        if Self::is_system_root(pid) {
                            break;
                        }
                        cursor = parent.parent_id.as_deref();
                    }
                    _ => {
                        broken = true;
                        break;
                    }
                }
            }
            if broken {
                to_reparent.push(id.clone());
            }
        }

        for id in to_reparent {
            if let Some(node) = self.nodes.get_mut(&id) {
                node.parent_id = Some(ROOT_OTHER_BOOKMARKS.to_string());
                node.trashed_from = None;
                node.trashed_unix = None;
            }
        }
    }

    pub fn save_to_dir(&self, dir: &Path) -> Result<PathBuf, BookmarkError> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(BOOKMARKS_STORE_FILENAME);
        self.save_to_path(&path)?;
        Ok(path)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), BookmarkError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut nodes_sorted: Vec<&BookmarkNode> = self.nodes.values().collect();
        nodes_sorted.sort_by(|a, b| a.id.cmp(&b.id));
        let disk = BookmarksDiskFormatRef {
            schema_version: BOOKMARKS_SCHEMA_VERSION,
            next_id: self.next_id,
            nodes: nodes_sorted,
            smart_folders: &self.smart_folders,
        };
        if self.needs_bak_purge.is_set() {
            atomic_write_json_purge_backup(path, &disk)?;
            self.needs_bak_purge.clear();
        } else {
            atomic_write_json_with_backup(path, &disk)?;
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Accessors & Differential Undo / Redo (100 operations)
    // ------------------------------------------------------------------------

    pub fn get_node(&self, id: &str) -> Option<&BookmarkNode> {
        self.nodes.get(id)
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn children_of(&self, parent_id: &str) -> Vec<&BookmarkNode> {
        match self.children_by_parent.get(parent_id) {
            Some(ids) => ids.iter().filter_map(|id| self.nodes.get(id)).collect(),
            None => Vec::new(),
        }
    }

    fn node_depth(&self, node_id: &str) -> usize {
        let mut depth = 0usize;
        let mut cursor = self.nodes.get(node_id).and_then(|n| n.parent_id.as_deref());
        let limit = self.nodes.len().saturating_add(2);
        while let Some(pid) = cursor {
            depth += 1;
            if Self::is_system_root(pid) || depth > limit {
                break;
            }
            cursor = self.nodes.get(pid).and_then(|n| n.parent_id.as_deref());
        }
        depth
    }

    fn subtree_height(&self, node_id: &str) -> usize {
        let mut max_height = 0usize;
        let mut stack: Vec<(&str, usize)> = vec![(node_id, 0)];
        let mut visited: HashSet<&str> = HashSet::new();
        while let Some((curr, h)) = stack.pop() {
            if !visited.insert(curr) {
                continue;
            }
            if h > max_height {
                max_height = h;
            }
            if let Some(children) = self.children_by_parent.get(curr) {
                for cid in children {
                    stack.push((cid.as_str(), h.saturating_add(1)));
                }
            }
        }
        max_height
    }

    fn is_in_trash_fast(&self, node: &BookmarkNode) -> bool {
        let mut cursor = node.parent_id.as_deref();
        let mut depth = 0usize;
        let limit = self.nodes.len().saturating_add(2);
        while let Some(pid) = cursor {
            if pid == ROOT_TRASH {
                return true;
            }
            if Self::is_system_root(pid) || depth > limit {
                return false;
            }
            cursor = self.nodes.get(pid).and_then(|n| n.parent_id.as_deref());
            depth += 1;
        }
        false
    }

    /// Iterates over all active (non-trashed) URL bookmark nodes without allocating or sorting.
    pub fn iter_active_urls(&self) -> impl Iterator<Item = &BookmarkNode> {
        let has_trash = self.trash_has_items();
        self.nodes.values().filter(move |node| {
            node.kind == BookmarkNodeKind::Url && (!has_trash || !self.is_in_trash_fast(node))
        })
    }

    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    pub fn undo_len(&self) -> usize {
        self.undo_stack.len()
    }

    pub fn redo_len(&self) -> usize {
        self.redo_stack.len()
    }

    fn push_undo_tx_capped(&mut self, tx: UndoTransaction) {
        let tx_bytes = estimate_tx_bytes(&tx);
        while !self.undo_stack.is_empty()
            && (self.undo_stack.len() >= MAX_UNDO_HISTORY
                || self.undo_bytes.saturating_add(tx_bytes) > MAX_UNDO_BYTES)
        {
            if let Some(evicted) = self.undo_stack.pop_front() {
                self.undo_bytes = self.undo_bytes.saturating_sub(estimate_tx_bytes(&evicted));
            }
        }
        self.undo_bytes = self.undo_bytes.saturating_add(tx_bytes);
        self.undo_stack.push_back(tx);
    }

    fn push_undo_transaction(&mut self, tx: UndoTransaction) {
        self.push_undo_tx_capped(tx);
        self.redo_stack.clear();
    }

    fn apply_transaction(&mut self, tx: &mut UndoTransaction, is_undo: bool) {
        let mut removed_from_parents: HashMap<String, Vec<String>> = HashMap::new();
        let mut added_to_parents: HashMap<String, Vec<String>> = HashMap::new();
        let mut dirty_sort_parents: HashSet<String> = HashSet::new();

        let apply_entry = |store: &mut Self,
                           id: &str,
                           target: Option<BookmarkNode>,
                           removed_from_parents: &mut HashMap<String, Vec<String>>,
                           added_to_parents: &mut HashMap<String, Vec<String>>,
                           dirty_sort_parents: &mut HashSet<String>|
         -> Option<BookmarkNode> {
            let prev = match target {
                Some(node) => store.nodes.insert(id.to_string(), node),
                None => {
                    store.needs_bak_purge.set();
                    store.nodes.remove(id)
                }
            };

            let idx_changed = match (&prev, store.nodes.get(id)) {
                (Some(old), Some(new)) => {
                    old.kind != new.kind || old.url != new.url || old.nickname != new.nickname
                }
                (None, None) => false,
                _ => true,
            };
            if idx_changed {
                if let Some(ref old) = prev {
                    unindex_url_and_nick(
                        &mut store.canon_url_index,
                        &mut store.nickname_index,
                        old,
                    );
                }
                if let Some(new) = store.nodes.get(id) {
                    index_url_and_nick(
                        &mut store.canon_url_index,
                        &mut store.nickname_index,
                        new,
                    );
                }
            }

            let old_parent = prev.as_ref().and_then(|n| n.parent_id.as_deref());
            let new_parent = store.nodes.get(id).and_then(|n| n.parent_id.as_deref());
            if old_parent == new_parent {
                if let Some(pid) = new_parent {
                    let old_pos = prev.as_ref().map(|n| n.position);
                    let new_pos = store.nodes.get(id).map(|n| n.position);
                    if old_pos != new_pos {
                        dirty_sort_parents.insert(pid.to_string());
                    }
                }
            } else {
                if let Some(old_p) = old_parent {
                    removed_from_parents
                        .entry(old_p.to_string())
                        .or_default()
                        .push(id.to_string());
                }
                if let Some(new_p) = new_parent {
                    added_to_parents
                        .entry(new_p.to_string())
                        .or_default()
                        .push(id.to_string());
                }
            }

            prev
        };

        if is_undo {
            for (id, before, after) in tx.entries.iter_mut().rev() {
                let target = before.take();
                let prev = apply_entry(
                    self,
                    id,
                    target,
                    &mut removed_from_parents,
                    &mut added_to_parents,
                    &mut dirty_sort_parents,
                );
                *after = prev;
            }
        } else {
            for (id, before, after) in tx.entries.iter_mut() {
                let target = after.take();
                let prev = apply_entry(
                    self,
                    id,
                    target,
                    &mut removed_from_parents,
                    &mut added_to_parents,
                    &mut dirty_sort_parents,
                );
                *before = prev;
            }
        }

        let parents_with_removals: HashSet<String> = removed_from_parents.keys().cloned().collect();
        for (pid, removed_ids) in removed_from_parents {
            if let Some(children) = self.children_by_parent.get_mut(&pid) {
                if removed_ids.len() == 1
                    && children.last().map(String::as_str) == Some(removed_ids[0].as_str())
                    && self
                        .nodes
                        .get(&removed_ids[0])
                        .and_then(|n| n.parent_id.as_deref())
                        != Some(pid.as_str())
                {
                    children.pop();
                } else {
                    children.retain(|cid| {
                        self.nodes
                            .get(cid)
                            .and_then(|n| n.parent_id.as_deref())
                            == Some(pid.as_str())
                    });
                }
                if children.is_empty() {
                    self.children_by_parent.remove(&pid);
                }
            }
        }

        for (pid, added_ids) in added_to_parents {
            let valid_ids: Vec<String> = added_ids
                .into_iter()
                .filter(|cid| {
                    self.nodes
                        .get(cid)
                        .and_then(|n| n.parent_id.as_deref())
                        == Some(pid.as_str())
                })
                .collect();
            if !valid_ids.is_empty() {
                let children = self.children_by_parent.entry(pid.clone()).or_default();
                if valid_ids.len() == 1
                    && !parents_with_removals.contains(&pid)
                    && !dirty_sort_parents.contains(&pid)
                {
                    let cid = &valid_ids[0];
                    let new_pos = self.nodes.get(cid).map_or(usize::MAX, |n| n.position);
                    let last_ok = children.last().is_none_or(|last_id| {
                        let lp = self.nodes.get(last_id).map_or(usize::MAX, |n| n.position);
                        lp < new_pos || (lp == new_pos && last_id.as_str() < cid.as_str())
                    });
                    if last_ok {
                        if let Some(cid) = valid_ids.into_iter().next() {
                            children.push(cid);
                        }
                        continue;
                    }
                }
                children.extend(valid_ids);
                dirty_sort_parents.insert(pid);
            }
        }

        for pid in dirty_sort_parents {
            if let Some(children) = self.children_by_parent.get_mut(&pid) {
                children.sort_by(|a, b| {
                    let pa = self.nodes.get(a).map_or(usize::MAX, |n| n.position);
                    let pb = self.nodes.get(b).map_or(usize::MAX, |n| n.position);
                    pa.cmp(&pb).then_with(|| a.cmp(b))
                });
                children.dedup();
            }
        }
    }

    pub fn undo(&mut self) -> bool {
        let Some(mut tx) = self.undo_stack.pop_back() else {
            return false;
        };
        let tx_bytes = estimate_tx_bytes(&tx);
        self.undo_bytes = self.undo_bytes.saturating_sub(tx_bytes);
        self.apply_transaction(&mut tx, true);
        self.redo_stack.push(tx);
        true
    }

    pub fn redo(&mut self) -> bool {
        let Some(mut tx) = self.redo_stack.pop() else {
            return false;
        };
        self.apply_transaction(&mut tx, false);
        self.push_undo_tx_capped(tx);
        true
    }

    fn alloc_id(&mut self) -> String {
        loop {
            let candidate = format!("bm_{}", self.next_id);
            self.next_id = self.next_id.wrapping_add(1).max(1);
            if !self.nodes.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    fn normalize_sibling_positions_tx(&mut self, parent_id: &str, tx: &mut UndoTransaction) {
        let Some(children) = self.children_by_parent.get_mut(parent_id) else {
            return;
        };
        children.sort_by(|a, b| {
            let pa = self.nodes.get(a).map_or(usize::MAX, |n| n.position);
            let pb = self.nodes.get(b).map_or(usize::MAX, |n| n.position);
            pa.cmp(&pb).then_with(|| a.cmp(b))
        });
        for (idx, cid) in children.iter().enumerate() {
            if let Some(node) = self.nodes.get_mut(cid) {
                if node.position != idx {
                    tx.entries.push((cid.clone(), Some(node.clone()), None));
                    node.position = idx;
                }
            }
        }
    }

    /// Checks whether `candidate_descendant` is `ancestor` or a descendant of `ancestor`.
    fn is_descendant_or_self(&self, ancestor: &str, candidate_descendant: &str) -> bool {
        let mut cursor = Some(candidate_descendant);
        let mut guard = 0usize;
        while let Some(curr) = cursor {
            if curr == ancestor {
                return true;
            }
            guard += 1;
            if guard > self.nodes.len() + 2 {
                return true; // defensive cycle guard
            }
            cursor = self.nodes.get(curr).and_then(|n| n.parent_id.as_deref());
        }
        false
    }

    pub fn is_in_trash(&self, node_id: &str) -> bool {
        node_id != ROOT_TRASH
            && self.trash_has_items()
            && self.is_descendant_or_self(ROOT_TRASH, node_id)
    }

    // ------------------------------------------------------------------------
    // CRUD, Move (Anti-Cycle), Trash, Sort, Bookmark All Tabs
    // ------------------------------------------------------------------------

    pub fn add_node(&mut self, mut input: NewBookmarkNode, now_unix: u64) -> Result<String, BookmarkError> {
        input.url = input
            .url
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty());
        input.custom_icon = input
            .custom_icon
            .map(|i| i.trim().to_string())
            .filter(|i| !i.is_empty());
        validate_bookmark_node_fields(
            input.kind,
            input.url.as_deref(),
            input.custom_icon.as_deref(),
        )?;

        let parent = self
            .nodes
            .get(&input.parent_id)
            .ok_or_else(|| BookmarkError::NotFound(input.parent_id.clone()))?;
        if parent.kind != BookmarkNodeKind::Folder {
            return Err(BookmarkError::ParentNotFolder(input.parent_id));
        }
        if self.node_depth(&input.parent_id) >= MAX_BOOKMARK_TREE_DEPTH {
            return Err(BookmarkError::InvalidImport(
                "bookmark tree depth exceeds maximum limit".into(),
            ));
        }

        let mut tx = UndoTransaction::default();
        let id = self.insert_node_unchecked(input, now_unix, None, &mut tx);
        self.push_undo_transaction(tx);
        Ok(id)
    }

    fn insert_node_unchecked(
        &mut self,
        input: NewBookmarkNode,
        now_unix: u64,
        updated_override: Option<u64>,
        tx: &mut UndoTransaction,
    ) -> String {
        let existing_count = self
            .children_by_parent
            .get(&input.parent_id)
            .map_or(0, Vec::len);
        let target_pos = input.position.unwrap_or(existing_count).min(existing_count);

        let is_clean_append = target_pos == existing_count
            && self
                .children_by_parent
                .get(&input.parent_id)
                .and_then(|v| v.last())
                .and_then(|last_id| self.nodes.get(last_id))
                .is_none_or(|last| last.position.checked_add(1) == Some(existing_count));

        if !is_clean_append {
            if let Some(sibling_ids) = self.children_by_parent.get(&input.parent_id).cloned() {
                for cid in sibling_ids {
                    if let Some(node) = self.nodes.get_mut(&cid) {
                        if node.position >= target_pos {
                            tx.entries.push((cid.clone(), Some(node.clone()), None));
                            node.position = node.position.saturating_add(1);
                        }
                    }
                }
            }
        }

        let id = self.alloc_id();
        let clean_tags = normalize_tags(&input.tags);
        let clean_nick = input
            .nickname
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let node = BookmarkNode {
            id: id.clone(),
            parent_id: Some(input.parent_id.clone()),
            position: target_pos,
            kind: input.kind,
            title: input.title,
            url: input.url,
            nickname: clean_nick,
            description: input.description.filter(|d| !d.trim().is_empty()),
            tags: clean_tags,
            icon_only: input.icon_only,
            custom_icon: input.custom_icon,
            created_unix: now_unix,
            updated_unix: updated_override.unwrap_or(now_unix),
            last_visited_unix: None,
            visit_count: 0,
            trashed_from: None,
            trashed_unix: None,
        };

        index_url_and_nick(&mut self.canon_url_index, &mut self.nickname_index, &node);
        self.nodes.insert(id.clone(), node);
        tx.entries.push((id.clone(), None, None));

        if is_clean_append {
            self.children_by_parent
                .entry(input.parent_id)
                .or_default()
                .push(id.clone());
        } else {
            self.children_by_parent
                .entry(input.parent_id.clone())
                .or_default()
                .push(id.clone());
            self.normalize_sibling_positions_tx(&input.parent_id, tx);
        }
        id
    }

    pub fn update_node(
        &mut self,
        node_id: &str,
        patch: BookmarkNodeUpdate,
        now_unix: u64,
    ) -> Result<(), BookmarkError> {
        if Self::is_system_root(node_id) {
            return Err(BookmarkError::ProtectedSystemRoot(node_id.to_string()));
        }
        let before = self
            .nodes
            .get(node_id)
            .ok_or_else(|| BookmarkError::NotFound(node_id.to_string()))?
            .clone();

        let normalized_url_patch = patch.url.map(|opt| {
            opt.map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty())
        });
        let normalized_icon_patch = patch.custom_icon.map(|opt| {
            opt.map(|i| i.trim().to_string())
                .filter(|i| !i.is_empty())
        });
        let effective_url = match &normalized_url_patch {
            Some(opt) => opt.as_deref(),
            None => before.url.as_deref(),
        };
        let effective_icon = match &normalized_icon_patch {
            Some(opt) => opt.as_deref(),
            None => before.custom_icon.as_deref(),
        };
        validate_bookmark_node_fields(before.kind, effective_url, effective_icon)?;

        let reindex_url_nick = before.kind == BookmarkNodeKind::Url
            && (normalized_url_patch.is_some() || patch.nickname.is_some());
        if reindex_url_nick {
            unindex_url_and_nick(&mut self.canon_url_index, &mut self.nickname_index, &before);
        }

        let node = self
            .nodes
            .get_mut(node_id)
            .ok_or_else(|| BookmarkError::NotFound(node_id.to_string()))?;
        if let Some(title) = patch.title {
            node.title = title;
        }
        if let Some(url) = normalized_url_patch {
            node.url = url;
        }
        if let Some(nick) = patch.nickname {
            node.nickname = nick.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        }
        if let Some(desc) = patch.description {
            node.description = desc.filter(|d| !d.trim().is_empty());
        }
        if let Some(tags) = patch.tags {
            node.tags = normalize_tags(&tags);
        }
        if let Some(icon_only) = patch.icon_only {
            node.icon_only = icon_only;
        }
        if let Some(custom_icon) = normalized_icon_patch {
            node.custom_icon = custom_icon;
        }
        node.updated_unix = now_unix;

        if reindex_url_nick {
            if let Some(updated) = self.nodes.get(node_id) {
                index_url_and_nick(&mut self.canon_url_index, &mut self.nickname_index, updated);
            }
        }

        self.push_undo_transaction(UndoTransaction {
            entries: vec![(node_id.to_string(), Some(before), None)],
        });
        Ok(())
    }

    /// Moves `node_id` into `new_parent_id` at `new_position`, strictly rejecting cycles
    /// (moving a folder into itself or any of its descendants) and moves of system roots.
    pub fn move_node(
        &mut self,
        node_id: &str,
        new_parent_id: &str,
        new_position: usize,
        now_unix: u64,
    ) -> Result<(), BookmarkError> {
        if Self::is_system_root(node_id) {
            return Err(BookmarkError::ProtectedSystemRoot(node_id.to_string()));
        }
        let node = self
            .nodes
            .get(node_id)
            .ok_or_else(|| BookmarkError::NotFound(node_id.to_string()))?;
        let old_parent_id = node.parent_id.clone();

        let target_parent = self
            .nodes
            .get(new_parent_id)
            .ok_or_else(|| BookmarkError::NotFound(new_parent_id.to_string()))?;
        if target_parent.kind != BookmarkNodeKind::Folder {
            return Err(BookmarkError::ParentNotFolder(new_parent_id.to_string()));
        }

        // Strict anti-cycle check: reject moving any node into itself or a folder into its descendant
        if node_id == new_parent_id
            || (node.kind == BookmarkNodeKind::Folder
                && self.is_descendant_or_self(node_id, new_parent_id))
        {
            return Err(BookmarkError::CycleDetected(
                node_id.to_string(),
                new_parent_id.to_string(),
            ));
        }

        let new_depth = self
            .node_depth(new_parent_id)
            .saturating_add(1)
            .saturating_add(self.subtree_height(node_id));
        if new_depth > MAX_BOOKMARK_TREE_DEPTH {
            return Err(BookmarkError::InvalidImport(
                "bookmark tree depth exceeds maximum limit".into(),
            ));
        }

        let mut tx = UndoTransaction::default();

        // Reorder target siblings excluding `node_id` using `children_by_parent`
        let mut ordered_ids: Vec<String> = self
            .children_by_parent
            .get(new_parent_id)
            .map(|v| {
                v.iter()
                    .filter(|id| id.as_str() != node_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let insert_idx = new_position.min(ordered_ids.len());
        ordered_ids.insert(insert_idx, node_id.to_string());

        let was_in_trash = self.is_in_trash(node_id);
        let target_in_trash =
            new_parent_id == ROOT_TRASH || self.is_in_trash(new_parent_id);
        if let Some(n) = self.nodes.get_mut(node_id) {
            tx.entries.push((node_id.to_string(), Some(n.clone()), None));
            n.parent_id = Some(new_parent_id.to_string());
            n.position = insert_idx;
            n.updated_unix = now_unix;
            if target_in_trash {
                if !was_in_trash {
                    n.trashed_from = old_parent_id.clone();
                    n.trashed_unix = Some(now_unix);
                }
            } else {
                n.trashed_from = None;
                n.trashed_unix = None;
            }
        }

        for (pos, cid) in ordered_ids.iter().enumerate() {
            if cid == node_id {
                continue;
            }
            if let Some(c) = self.nodes.get_mut(cid) {
                if c.position != pos {
                    tx.entries.push((cid.clone(), Some(c.clone()), None));
                    c.position = pos;
                }
            }
        }
        self.children_by_parent
            .insert(new_parent_id.to_string(), ordered_ids);

        if let Some(old_p) = old_parent_id {
            if old_p != new_parent_id {
                self.remove_child_from_parent_index(&old_p, node_id);
                self.normalize_sibling_positions_tx(&old_p, &mut tx);
            }
        }

        self.push_undo_transaction(tx);
        Ok(())
    }

    /// Moves a bookmark or folder into the `trash` root without destroying its subtree.
    pub fn soft_delete(&mut self, node_id: &str, now_unix: u64) -> Result<(), BookmarkError> {
        if Self::is_system_root(node_id) {
            return Err(BookmarkError::ProtectedSystemRoot(node_id.to_string()));
        }
        let old_parent = self
            .nodes
            .get(node_id)
            .ok_or_else(|| BookmarkError::NotFound(node_id.to_string()))?
            .parent_id
            .clone();

        if old_parent.as_deref() == Some(ROOT_TRASH) {
            return Ok(());
        }

        let mut tx = UndoTransaction::default();
        let trash_len = self
            .children_by_parent
            .get(ROOT_TRASH)
            .map_or(0, Vec::len);
        let trash_clean_append = self
            .children_by_parent
            .get(ROOT_TRASH)
            .and_then(|v| v.last())
            .and_then(|last_id| self.nodes.get(last_id))
            .is_none_or(|last| last.position.checked_add(1) == Some(trash_len));

        if let Some(n) = self.nodes.get_mut(node_id) {
            tx.entries.push((node_id.to_string(), Some(n.clone()), None));
            n.trashed_from = old_parent.clone();
            n.trashed_unix = Some(now_unix);
            n.parent_id = Some(ROOT_TRASH.to_string());
            n.position = trash_len;
            n.updated_unix = now_unix;
        }
        if let Some(old_p) = old_parent {
            self.remove_child_from_parent_index(&old_p, node_id);
            self.normalize_sibling_positions_tx(&old_p, &mut tx);
        }
        self.children_by_parent
            .entry(ROOT_TRASH.to_string())
            .or_default()
            .push(node_id.to_string());
        if !trash_clean_append {
            self.normalize_sibling_positions_tx(ROOT_TRASH, &mut tx);
        }
        self.push_undo_transaction(tx);
        Ok(())
    }

    /// Restores a trashed node back to its `trashed_from` parent (or `other_bookmarks` if unavailable).
    pub fn restore_from_trash(
        &mut self,
        node_id: &str,
        now_unix: u64,
    ) -> Result<String, BookmarkError> {
        let node = self
            .nodes
            .get(node_id)
            .ok_or_else(|| BookmarkError::NotFound(node_id.to_string()))?;
        if !self.is_in_trash(node_id) {
            return Err(BookmarkError::NotInTrash(node_id.to_string()));
        }

        let node_height = self.subtree_height(node_id);
        let target_parent = node
            .trashed_from
            .as_deref()
            .filter(|pid| {
                self.nodes
                    .get(*pid)
                    .is_some_and(|p| p.kind == BookmarkNodeKind::Folder)
                    && !self.is_in_trash(pid)
                    && *pid != ROOT_TRASH
                    && self
                        .node_depth(pid)
                        .saturating_add(1)
                        .saturating_add(node_height)
                        <= MAX_BOOKMARK_TREE_DEPTH
                    && (node.kind != BookmarkNodeKind::Folder
                        || !self.is_descendant_or_self(node_id, pid))
            })
            .unwrap_or(ROOT_OTHER_BOOKMARKS)
            .to_string();

        let old_parent = node.parent_id.clone();
        // Guarantee the fallback system root always exists so restored nodes can never be orphaned.
        if !self.nodes.contains_key(&target_parent) {
            self.ensure_system_roots(now_unix);
        }
        let mut tx = UndoTransaction::default();

        let pos = self
            .children_by_parent
            .get(&target_parent)
            .map_or(0, Vec::len);
        let target_clean_append = self
            .children_by_parent
            .get(&target_parent)
            .and_then(|v| v.last())
            .and_then(|last_id| self.nodes.get(last_id))
            .is_none_or(|last| last.position.checked_add(1) == Some(pos));

        if let Some(n) = self.nodes.get_mut(node_id) {
            tx.entries.push((node_id.to_string(), Some(n.clone()), None));
            n.parent_id = Some(target_parent.clone());
            n.position = pos;
            n.trashed_from = None;
            n.trashed_unix = None;
            n.updated_unix = now_unix;
        }
        if let Some(old_p) = old_parent {
            self.remove_child_from_parent_index(&old_p, node_id);
            self.normalize_sibling_positions_tx(&old_p, &mut tx);
        }
        self.children_by_parent
            .entry(target_parent.clone())
            .or_default()
            .push(node_id.to_string());
        if !target_clean_append {
            self.normalize_sibling_positions_tx(&target_parent, &mut tx);
        }
        self.push_undo_transaction(tx);
        Ok(target_parent)
    }

    /// Permanently removes all nodes currently inside `trash` (including nested subtrees).
    pub fn empty_trash(&mut self) -> usize {
        let doomed = self.collect_subtree_ids_under(ROOT_TRASH);
        if doomed.is_empty() {
            return 0;
        }
        let mut tx = UndoTransaction {
            entries: Vec::with_capacity(doomed.len()),
        };
        self.children_by_parent.remove(ROOT_TRASH);
        for id in &doomed {
            self.children_by_parent.remove(id);
            if let Some(node) = self.nodes.remove(id) {
                unindex_url_and_nick(&mut self.canon_url_index, &mut self.nickname_index, &node);
                tx.entries.push((id.clone(), Some(node), None));
            }
        }
        let count = doomed.len();
        self.needs_bak_purge.set();
        self.push_undo_transaction(tx);
        count
    }

    /// Permanently removes top-level trashed nodes (and their subtrees) older than `max_age_days`.
    pub fn purge_expired_trash(&mut self, max_age_days: u32, now_unix: u64) -> usize {
        let cutoff = now_unix.saturating_sub((max_age_days as u64) * 86_400);
        let expired_roots: Vec<String> = self
            .children_by_parent
            .get(ROOT_TRASH)
            .map(|ids| {
                ids.iter()
                    .filter(|id| {
                        self.nodes
                            .get(id.as_str())
                            .is_some_and(|n| n.trashed_unix.unwrap_or(n.updated_unix) < cutoff)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        if expired_roots.is_empty() {
            return 0;
        }

        let mut doomed_list = Vec::new();
        let mut doomed_set = HashSet::new();
        for root_id in expired_roots {
            if doomed_set.insert(root_id.clone()) {
                doomed_list.push(root_id.clone());
            }
            for sub in self.collect_subtree_ids_under(&root_id) {
                if doomed_set.insert(sub.clone()) {
                    doomed_list.push(sub);
                }
            }
        }

        let mut tx = UndoTransaction {
            entries: Vec::with_capacity(doomed_list.len()),
        };
        for id in &doomed_list {
            self.children_by_parent.remove(id);
            if let Some(node) = self.nodes.remove(id) {
                unindex_url_and_nick(&mut self.canon_url_index, &mut self.nickname_index, &node);
                tx.entries.push((id.clone(), Some(node), None));
            }
        }
        if let Some(trash_children) = self.children_by_parent.get_mut(ROOT_TRASH) {
            trash_children.retain(|cid| !doomed_set.contains(cid));
            if trash_children.is_empty() {
                self.children_by_parent.remove(ROOT_TRASH);
            }
        }
        self.normalize_sibling_positions_tx(ROOT_TRASH, &mut tx);
        let count = doomed_list.len();
        self.needs_bak_purge.set();
        self.push_undo_transaction(tx);
        count
    }

    fn collect_subtree_ids_under(&self, folder_id: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![folder_id.to_string()];
        let mut visited = HashSet::new();
        while let Some(curr) = stack.pop() {
            if !visited.insert(curr.clone()) {
                continue;
            }
            if let Some(children) = self.children_by_parent.get(&curr) {
                for cid in children {
                    out.push(cid.clone());
                    if self
                        .nodes
                        .get(cid)
                        .is_some_and(|n| n.kind == BookmarkNodeKind::Folder)
                    {
                        stack.push(cid.clone());
                    }
                }
            }
        }
        out
    }

    /// Sorts children of `folder_id` alphabetically by title (optionally placing folders first).
    pub fn sort_folder_by_name(
        &mut self,
        folder_id: &str,
        folders_first: bool,
    ) -> Result<(), BookmarkError> {
        let folder = self
            .nodes
            .get(folder_id)
            .ok_or_else(|| BookmarkError::NotFound(folder_id.to_string()))?;
        if folder.kind != BookmarkNodeKind::Folder {
            return Err(BookmarkError::ParentNotFolder(folder_id.to_string()));
        }

        let mut tx = UndoTransaction::default();
        let mut children: Vec<(BookmarkNodeKind, String, String)> = self
            .children_by_parent
            .get(folder_id)
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| {
                        self.nodes
                            .get(id)
                            .map(|n| (n.kind, n.title.to_lowercase(), n.id.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default();

        children.sort_by(|a, b| {
            if folders_first {
                let rank = |k: BookmarkNodeKind| match k {
                    BookmarkNodeKind::Folder => 0u8,
                    BookmarkNodeKind::Url => 1u8,
                    BookmarkNodeKind::Separator => 2u8,
                };
                rank(a.0)
                    .cmp(&rank(b.0))
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
            } else {
                a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2))
            }
        });

        let mut ordered_ids = Vec::with_capacity(children.len());
        for (pos, (_, _, cid)) in children.into_iter().enumerate() {
            if let Some(n) = self.nodes.get_mut(&cid) {
                if n.position != pos {
                    tx.entries.push((cid.clone(), Some(n.clone()), None));
                    n.position = pos;
                }
            }
            ordered_ids.push(cid);
        }
        if !ordered_ids.is_empty() {
            self.children_by_parent
                .insert(folder_id.to_string(), ordered_ids);
        }
        if !tx.entries.is_empty() {
            self.push_undo_transaction(tx);
        }
        Ok(())
    }

    /// Creates a new folder under `parent_id` and bookmarks every `(title, url)` tab inside it
    /// in a single undoable transaction.
    pub fn bookmark_all_tabs(
        &mut self,
        folder_title: &str,
        parent_id: &str,
        tabs: &[(String, String)],
        now_unix: u64,
    ) -> Result<String, BookmarkError> {
        let parent = self
            .nodes
            .get(parent_id)
            .ok_or_else(|| BookmarkError::NotFound(parent_id.to_string()))?;
        if parent.kind != BookmarkNodeKind::Folder {
            return Err(BookmarkError::ParentNotFolder(parent_id.to_string()));
        }
        let has_safe_tab = tabs.iter().any(|(_, url)| is_safe_bookmark_url(url));
        let extra_depth = if has_safe_tab { 2 } else { 1 };
        if self.node_depth(parent_id).saturating_add(extra_depth) > MAX_BOOKMARK_TREE_DEPTH {
            return Err(BookmarkError::InvalidImport(
                "bookmark tree depth exceeds maximum limit".into(),
            ));
        }

        let mut tx = UndoTransaction {
            entries: Vec::with_capacity(tabs.len() + 1),
        };
        let folder_id = self.insert_node_unchecked(
            NewBookmarkNode {
                parent_id: parent_id.to_string(),
                position: None,
                kind: BookmarkNodeKind::Folder,
                title: folder_title.to_string(),
                url: None,
                nickname: None,
                description: None,
                tags: Vec::new(),
                icon_only: false,
                custom_icon: None,
            },
            now_unix,
            None,
            &mut tx,
        );

        for (title, url) in tabs {
            if !is_safe_bookmark_url(url) {
                continue;
            }
            let clean_url = url.trim().to_string();
            self.insert_node_unchecked(
                NewBookmarkNode {
                    parent_id: folder_id.clone(),
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: if title.trim().is_empty() {
                        clean_url.clone()
                    } else {
                        title.clone()
                    },
                    url: Some(clean_url),
                    nickname: None,
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                now_unix,
                None,
                &mut tx,
            );
        }
        self.push_undo_transaction(tx);
        Ok(folder_id)
    }

    pub fn record_visit(&mut self, node_id: &str, now_unix: u64) -> bool {
        if let Some(n) = self.nodes.get_mut(node_id) {
            if n.kind == BookmarkNodeKind::Url {
                n.visit_count = n.visit_count.saturating_add(1);
                n.last_visited_unix = Some(now_unix);
                return true;
            }
        }
        false
    }

    /// Records a visit for every non-trashed URL bookmark matching `raw_url` canonically
    /// (`http`/`https`, `www.`, trailing `/`, tracking params normalized).
    pub fn record_visit_by_url(&mut self, raw_url: &str, now_unix: u64) -> bool {
        let target_canon = canonicalize_bookmark_url(raw_url);
        if target_canon.is_empty() {
            return false;
        }
        let matching_ids: Vec<String> = match self.canon_url_index.get(&target_canon) {
            Some(ids) => ids
                .iter()
                .filter(|id| {
                    self.nodes
                        .get(id.as_str())
                        .is_some_and(|n| n.kind == BookmarkNodeKind::Url)
                        && !self.is_in_trash(id)
                })
                .cloned()
                .collect(),
            None => return false,
        };
        if matching_ids.is_empty() {
            return false;
        }
        for id in matching_ids {
            if let Some(n) = self.nodes.get_mut(&id) {
                n.visit_count = n.visit_count.saturating_add(1);
                n.last_visited_unix = Some(
                    n.last_visited_unix
                        .map_or(now_unix, |prev| prev.max(now_unix)),
                );
            }
        }
        true
    }

    /// Returns `true` if any non-trashed URL bookmark matches `raw_url` canonically.
    pub fn has_canonical_url(&self, raw_url: &str) -> bool {
        let target_canon = canonicalize_bookmark_url(raw_url);
        if target_canon.is_empty() {
            return false;
        }
        match self.canon_url_index.get(&target_canon) {
            Some(ids) => ids.iter().any(|id| {
                self.nodes
                    .get(id.as_str())
                    .is_some_and(|n| n.kind == BookmarkNodeKind::Url)
                    && !self.is_in_trash(id)
            }),
            None => false,
        }
    }

    // ------------------------------------------------------------------------
    // Instant Multi-Criteria Search, Smart Folders & Nicknames
    // ------------------------------------------------------------------------

    /// Searches bookmarks using operators `tag:`, `folder:`, `domain:`, `has:note`, `in:trash`
    /// plus free-text matching across title, URL, nickname, description, and tags.
    pub fn search(&self, query: &str) -> Vec<&BookmarkNode> {
        let mut req_tags: Vec<String> = Vec::new();
        let mut req_folder: Option<String> = None;
        let mut req_domain: Option<String> = None;
        let mut req_has_note = false;
        let mut include_trash = false;
        let mut terms: Vec<String> = Vec::new();

        for tok in query.split_whitespace() {
            let lower = if tok.is_ascii() {
                tok.to_ascii_lowercase()
            } else {
                tok.to_lowercase()
            };
            if let Some(t) = lower.strip_prefix("tag:") {
                if !t.is_empty() {
                    req_tags.push(t.to_string());
                }
            } else if let Some(f) = lower.strip_prefix("folder:") {
                if !f.is_empty() {
                    req_folder = Some(f.to_string());
                }
            } else if let Some(d) = lower.strip_prefix("domain:") {
                if !d.is_empty() {
                    req_domain = Some(d.trim_start_matches('.').to_string());
                }
            } else if lower == "has:note" || lower == "has:description" {
                req_has_note = true;
            } else if lower == "in:trash" {
                include_trash = true;
            } else {
                terms.push(lower);
            }
        }

        let mut results: Vec<(i64, &BookmarkNode)> =
            Vec::with_capacity(if terms.is_empty() { self.nodes.len() } else { 32 });
        let trash_has_items = self.trash_has_items();

        for node in self.nodes.values() {
            if Self::is_system_root(&node.id) || node.kind == BookmarkNodeKind::Separator {
                continue;
            }
            let in_trash = if trash_has_items {
                self.is_descendant_or_self(ROOT_TRASH, &node.id)
            } else {
                false
            };
            if in_trash && !include_trash {
                continue;
            }
            if !in_trash && include_trash {
                continue;
            }

            if req_has_note
                && node
                    .description
                    .as_deref()
                    .is_none_or(|d| d.trim().is_empty())
            {
                continue;
            }

            if !req_tags.is_empty() {
                let ok = req_tags.iter().all(|rt| {
                    node.tags.iter().any(|nt| eq_case_insensitive(nt, rt))
                });
                if !ok {
                    continue;
                }
            }

            if let Some(ref f_filter) = req_folder {
                if !self.has_ancestor_matching_folder(&node.id, f_filter) {
                    continue;
                }
            }

            if let Some(ref d_filter) = req_domain {
                let dom = node
                    .url
                    .as_deref()
                    .map(extract_url_host_slice)
                    .unwrap_or("");
                if !domain_matches_ascii_ci(dom, d_filter) {
                    continue;
                }
            }

            let mut score = (node.visit_count as i64) * 5;
            if !terms.is_empty() {
                let nick = node.nickname.as_deref().unwrap_or("");

                let mut matched_all = true;
                for term in &terms {
                    if !nick.is_empty() && eq_case_insensitive(nick, term) {
                        score += 200;
                        continue;
                    }
                    if contains_case_insensitive(&node.title, term) {
                        score += 100;
                        continue;
                    }
                    if let Some(u) = node.url.as_deref() {
                        if contains_case_insensitive(u, term) {
                            score += 65;
                            continue;
                        }
                    }
                    if !node.tags.is_empty()
                        && node.tags.iter().any(|t| contains_case_insensitive(t, term))
                    {
                        score += 55;
                        continue;
                    }
                    if let Some(d) = node.description.as_deref() {
                        if contains_case_insensitive(d, term) {
                            score += 40;
                            continue;
                        }
                    }
                    matched_all = false;
                    break;
                }
                if !matched_all {
                    continue;
                }
            }

            results.push((score, node));
        }

        results.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.visit_count.cmp(&a.1.visit_count))
                .then_with(|| a.1.title.cmp(&b.1.title))
        });
        results.into_iter().map(|(_, n)| n).collect()
    }

    fn has_ancestor_matching_folder(&self, node_id: &str, filter_lower: &str) -> bool {
        let mut cursor = self.nodes.get(node_id).and_then(|n| n.parent_id.as_deref());
        let mut guard = 0usize;
        let limit = self.nodes.len().saturating_add(2);
        while let Some(pid) = cursor {
            if let Some(folder) = self.nodes.get(pid) {
                if folder.id.eq_ignore_ascii_case(filter_lower)
                    || contains_case_insensitive(&folder.title, filter_lower)
                {
                    return true;
                }
                cursor = folder.parent_id.as_deref();
            } else {
                break;
            }
            guard += 1;
            if guard > limit {
                break;
            }
        }
        false
    }

    /// Evaluates a dynamic `SmartFolderRule` over non-trashed URL bookmarks.
    pub fn evaluate_smart_folder(&self, rule: &SmartFolderRule) -> Vec<&BookmarkNode> {
        let dom_sub_lower = rule.domain_contains.as_deref().map(|s| {
            if s.is_ascii() {
                s.to_ascii_lowercase()
            } else {
                s.to_lowercase()
            }
        });
        let rule_tags_lower: Vec<String> = rule
            .tags
            .iter()
            .map(|rt| {
                if rt.is_ascii() {
                    rt.to_ascii_lowercase()
                } else {
                    rt.to_lowercase()
                }
            })
            .collect();
        let trash_has_items = self.trash_has_items();

        let matches_rule = |n: &BookmarkNode| -> bool {
            if n.kind != BookmarkNodeKind::Url {
                return false;
            }
            if trash_has_items && self.is_in_trash(&n.id) {
                return false;
            }
            if rule.has_note
                && n.description
                    .as_deref()
                    .is_none_or(|d| d.trim().is_empty())
            {
                return false;
            }
            if rule.min_visits.is_some_and(|min_v| n.visit_count < min_v) {
                return false;
            }
            if rule
                .created_after_unix
                .is_some_and(|after| n.created_unix < after)
            {
                return false;
            }
            if let Some(ref dom_sub) = dom_sub_lower {
                let dom = n.url.as_deref().map(extract_url_host_slice).unwrap_or("");
                if !contains_case_insensitive(dom, dom_sub.as_str()) {
                    return false;
                }
            }
            rule_tags_lower
                .iter()
                .all(|rtl| n.tags.iter().any(|t| eq_case_insensitive(t, rtl)))
        };

        let mut filtered: Vec<&BookmarkNode> = if rule.query.trim().is_empty() {
            self.nodes
                .values()
                .filter(|n| matches_rule(n))
                .collect()
        } else {
            let mut results = self.search(&rule.query);
            results.retain(|n| matches_rule(n));
            results
        };

        filtered.sort_by(|a, b| {
            b.visit_count
                .cmp(&a.visit_count)
                .then_with(|| b.updated_unix.cmp(&a.updated_unix))
        });
        if let Some(limit) = rule.limit {
            filtered.truncate(limit);
        }
        filtered
    }

    /// Resolves a bookmark nickname query such as `"gh"` or `"rs HashMap"` (substituting
    /// `%s` or `{searchTerms}` with percent-encoded query arguments).
    pub fn resolve_nickname(&self, query: &str) -> Option<String> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return None;
        }
        let (nick_token, arg) = match trimmed.split_once(char::is_whitespace) {
            Some((k, rest)) => (k.trim(), Some(rest.trim())),
            None => (trimmed, None),
        };
        let key = nick_token.to_lowercase();
        let ids = self.nickname_index.get(&key)?;

        for id in ids {
            let Some(node) = self.nodes.get(id) else {
                continue;
            };
            if node.kind != BookmarkNodeKind::Url || self.is_in_trash(&node.id) {
                continue;
            }
            let Some(url) = node.url.as_deref() else {
                continue;
            };
            if !is_safe_bookmark_url(url) {
                continue;
            }
            let clean_url = url.trim();
            if let Some(arg_str) = arg {
                let encoded = percent_encode_arg(arg_str);
                if clean_url.contains("%s") {
                    return Some(clean_url.replace("%s", &encoded));
                } else if clean_url.contains("{searchTerms}") {
                    return Some(clean_url.replace("{searchTerms}", &encoded));
                }
                // Bookmark has no placeholder; try other candidates sharing this nickname
                continue;
            } else {
                return Some(clean_url.to_string());
            }
        }
        None
    }

    // ------------------------------------------------------------------------
    // Duplicate Detection & Merging (with URL Canonicalization)
    // ------------------------------------------------------------------------

    /// Finds groups of 2+ non-trashed URL bookmarks sharing the same canonical URL.
    pub fn find_duplicate_groups(&self) -> Vec<DuplicateGroup> {
        let trash_has = self.trash_has_items();
        let mut groups = Vec::new();
        for (canonical_url, ids) in &self.canon_url_index {
            if ids.len() < 2 {
                continue;
            }
            let mut active_ids: Vec<String> = if trash_has {
                ids.iter()
                    .filter(|id| !self.is_in_trash(id))
                    .cloned()
                    .collect()
            } else {
                ids.clone()
            };
            if active_ids.len() >= 2 {
                active_ids.sort();
                groups.push(DuplicateGroup {
                    canonical_url: canonical_url.clone(),
                    node_ids: active_ids,
                });
            }
        }
        groups.sort_by(|a, b| a.canonical_url.cmp(&b.canonical_url));
        groups
    }

    /// Merges all duplicate bookmark groups in a single undoable transaction, preserving tags,
    /// nickname, description, and combined visit counts on the highest-priority survivor.
    /// Returns the number of duplicate nodes removed.
    pub fn merge_duplicates(&mut self, now_unix: u64) -> usize {
        let groups = self.find_duplicate_groups();
        if groups.is_empty() {
            return 0;
        }

        let mut tx = UndoTransaction::default();
        let mut affected_parents: HashSet<String> = HashSet::new();
        let mut removed_count = 0usize;

        for group in groups {
            // Choose survivor: prefer bookmark_bar, then highest visit_count, then earliest created.
            // Precompute `is_bar` once per candidate in O(K) rather than per comparison in O(K log K).
            let mut candidates: Vec<(u8, &BookmarkNode)> = group
                .node_ids
                .iter()
                .filter_map(|id| {
                    let node = self.nodes.get(id)?;
                    let in_bar = u8::from(self.is_descendant_or_self(ROOT_BOOKMARK_BAR, &node.id));
                    Some((in_bar, node))
                })
                .collect();
            if candidates.len() < 2 {
                continue;
            }
            candidates.sort_by(|(a_bar, a), (b_bar, b)| {
                b_bar
                    .cmp(a_bar)
                    .then_with(|| b.visit_count.cmp(&a.visit_count))
                    .then_with(|| a.created_unix.cmp(&b.created_unix))
                    .then_with(|| a.id.cmp(&b.id))
            });

            let keeper_node = candidates[0].1;
            let keeper_id = keeper_node.id.clone();
            let dup_ids: Vec<String> = candidates[1..].iter().map(|(_, n)| n.id.clone()).collect();

            let mut merged_tags: Vec<String> = keeper_node.tags.clone();
            let mut merged_nick = keeper_node.nickname.clone();
            let mut merged_desc = keeper_node.description.clone();
            let mut merged_visits = keeper_node.visit_count;
            let mut merged_last_visit = keeper_node.last_visited_unix;

            for dup_id in dup_ids {
                if let Some(dup) = self.nodes.remove(&dup_id) {
                    unindex_url_and_nick(&mut self.canon_url_index, &mut self.nickname_index, &dup);
                    if let Some(ref pid) = dup.parent_id {
                        affected_parents.insert(pid.clone());
                    }
                    merged_tags.extend(dup.tags.iter().cloned());
                    if merged_nick.is_none() && dup.nickname.is_some() {
                        merged_nick = dup.nickname.clone();
                    }
                    if merged_desc.is_none() && dup.description.is_some() {
                        merged_desc = dup.description.clone();
                    }
                    merged_visits = merged_visits.saturating_add(dup.visit_count);
                    merged_last_visit = match (merged_last_visit, dup.last_visited_unix) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (a, b) => a.or(b),
                    };
                    tx.entries.push((dup_id, Some(dup), None));
                    removed_count += 1;
                }
            }

            if let Some(keeper) = self.nodes.get_mut(&keeper_id) {
                let nick_changed = keeper.nickname != merged_nick;
                tx.entries
                    .push((keeper_id.clone(), Some(keeper.clone()), None));
                if nick_changed {
                    unindex_nick_only(
                        &mut self.nickname_index,
                        &keeper_id,
                        keeper.nickname.as_deref(),
                    );
                }
                keeper.tags = normalize_tags(&merged_tags);
                keeper.nickname = merged_nick;
                keeper.description = merged_desc;
                keeper.visit_count = merged_visits;
                keeper.last_visited_unix = merged_last_visit;
                keeper.updated_unix = now_unix;
                if nick_changed {
                    index_nick_only(
                        &mut self.nickname_index,
                        &keeper_id,
                        keeper.nickname.as_deref(),
                    );
                }
            }
        }

        for pid in affected_parents {
            if let Some(children) = self.children_by_parent.get_mut(&pid) {
                children.retain(|cid| self.nodes.contains_key(cid));
                if children.is_empty() {
                    self.children_by_parent.remove(&pid);
                }
            }
            self.normalize_sibling_positions_tx(&pid, &mut tx);
        }
        if removed_count > 0 {
            self.needs_bak_purge.set();
        }
        self.push_undo_transaction(tx);
        removed_count
    }

    // ------------------------------------------------------------------------
    // High-Fidelity Export & Import (Netscape HTML, JSON Tree, Safari Plist XML)
    // ------------------------------------------------------------------------

    /// Recursively exports the bookmark tree (excluding `trash`) to Netscape Bookmark File 1 HTML,
    /// preserving folders, `PERSONAL_TOOLBAR_FOLDER`, `ADD_DATE`, `LAST_MODIFIED`, `TAGS`,
    /// `SHORTCUTURL` (nickname), `ICON`, `<DD>` descriptions, and `<HR>` separators.
    pub fn export_netscape_html_tree(&self) -> String {
        let mut out = String::with_capacity(
            self.nodes.len().saturating_mul(128).saturating_add(256),
        );
        out.push_str(
            "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n\
             <!-- This is an automatically generated file. -->\n\
             <META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n\
             <TITLE>Bookmarks</TITLE>\n\
             <H1>Bookmarks</H1>\n\
             <DL><p>\n",
        );

        // Export Bookmark Bar as PERSONAL_TOOLBAR_FOLDER="true"
        if let Some(bar) = self.nodes.get(ROOT_BOOKMARK_BAR) {
            let _ = writeln!(
                out,
                "    <DT><H3 ADD_DATE=\"{}\" LAST_MODIFIED=\"{}\" PERSONAL_TOOLBAR_FOLDER=\"true\">{}</H3>",
                bar.created_unix,
                bar.updated_unix,
                html_escape(&bar.title)
            );
            out.push_str("    <DL><p>\n");
            self.write_netscape_children(ROOT_BOOKMARK_BAR, 2, &mut out);
            out.push_str("    </DL><p>\n");
        }

        // Export Other Bookmarks directly inside root DL
        self.write_netscape_children(ROOT_OTHER_BOOKMARKS, 1, &mut out);

        // Export Mobile Bookmarks folder if non-empty
        if self
            .children_by_parent
            .get(ROOT_MOBILE_BOOKMARKS)
            .is_some_and(|v| !v.is_empty())
        {
            if let Some(mob) = self.nodes.get(ROOT_MOBILE_BOOKMARKS) {
                let _ = writeln!(
                    out,
                    "    <DT><H3 ADD_DATE=\"{}\" LAST_MODIFIED=\"{}\">{}</H3>",
                    mob.created_unix,
                    mob.updated_unix,
                    html_escape(&mob.title)
                );
                out.push_str("    <DL><p>\n");
                self.write_netscape_children(ROOT_MOBILE_BOOKMARKS, 2, &mut out);
                out.push_str("    </DL><p>\n");
            }
        }

        out.push_str("</DL><p>\n");
        out
    }

    fn write_netscape_children(&self, parent_id: &str, depth: usize, out: &mut String) {
        if depth > MAX_BOOKMARK_TREE_DEPTH {
            return;
        }
        let Some(child_ids) = self.children_by_parent.get(parent_id) else {
            return;
        };
        let indent = "    ".repeat(depth);
        for cid in child_ids {
            let Some(child) = self.nodes.get(cid) else {
                continue;
            };
            match child.kind {
                BookmarkNodeKind::Separator => {
                    let _ = writeln!(out, "{}<HR>", indent);
                }
                BookmarkNodeKind::Folder => {
                    let _ = writeln!(
                        out,
                        "{}<DT><H3 ADD_DATE=\"{}\" LAST_MODIFIED=\"{}\">{}</H3>",
                        indent,
                        child.created_unix,
                        child.updated_unix,
                        html_escape(&child.title)
                    );
                    if let Some(ref desc) = child.description {
                        let _ = writeln!(out, "{}<DD>{}", indent, html_escape(desc));
                    }
                    let _ = writeln!(out, "{}<DL><p>", indent);
                    self.write_netscape_children(&child.id, depth + 1, out);
                    let _ = writeln!(out, "{}</DL><p>", indent);
                }
                BookmarkNodeKind::Url => {
                    let Some(href) = child
                        .url
                        .as_deref()
                        .map(str::trim)
                        .filter(|u| is_safe_bookmark_url(u))
                    else {
                        continue;
                    };
                    let _ = write!(
                        out,
                        "{}<DT><A HREF=\"{}\" ADD_DATE=\"{}\" LAST_MODIFIED=\"{}\"",
                        indent,
                        html_escape(href),
                        child.created_unix,
                        child.updated_unix
                    );
                    if !child.tags.is_empty() {
                        out.push_str(" TAGS=\"");
                        for (i, t) in child.tags.iter().enumerate() {
                            if i > 0 {
                                out.push(',');
                            }
                            out.push_str(&html_escape(t));
                        }
                        out.push('"');
                    }
                    if let Some(ref nick) = child.nickname {
                        let _ = write!(out, " SHORTCUTURL=\"{}\"", html_escape(nick));
                    }
                    if let Some(icon) = child
                        .custom_icon
                        .as_deref()
                        .filter(|i| is_safe_bookmark_icon(i))
                    {
                        let _ = write!(out, " ICON=\"{}\"", html_escape(icon));
                    }
                    let _ = writeln!(out, ">{}</A>", html_escape(&child.title));
                    if let Some(ref desc) = child.description {
                        let _ = writeln!(out, "{}<DD>{}", indent, html_escape(desc));
                    }
                }
            }
        }
    }

    /// Exports the non-trashed bookmark hierarchy as a compact portable JSON tree.
    pub fn export_json_tree(&self) -> Result<String, BookmarkError> {
        let mut roots = Vec::new();
        for &(rid, is_bar) in &[
            (ROOT_BOOKMARK_BAR, true),
            (ROOT_OTHER_BOOKMARKS, false),
            (ROOT_MOBILE_BOOKMARKS, false),
        ] {
            if let Some(r) = self.nodes.get(rid) {
                roots.push(self.build_tree_node(r, is_bar));
            }
        }
        Ok(serde_json::to_string(&roots)?)
    }

    fn build_tree_node(&self, node: &BookmarkNode, is_bookmark_bar: bool) -> BookmarkTreeNode {
        self.build_tree_node_bounded(node, is_bookmark_bar, 0)
    }

    fn build_tree_node_bounded(
        &self,
        node: &BookmarkNode,
        is_bookmark_bar: bool,
        depth: usize,
    ) -> BookmarkTreeNode {
        let children = if node.kind == BookmarkNodeKind::Folder && depth < MAX_BOOKMARK_TREE_DEPTH {
            self.children_by_parent
                .get(&node.id)
                .map(|ids| {
                    ids.iter()
                        .filter_map(|cid| self.nodes.get(cid))
                        .map(|c| self.build_tree_node_bounded(c, false, depth + 1))
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        BookmarkTreeNode {
            kind: node.kind,
            title: node.title.clone(),
            url: node.url.clone(),
            nickname: node.nickname.clone(),
            description: node.description.clone(),
            tags: node.tags.clone(),
            icon_only: node.icon_only,
            custom_icon: node.custom_icon.clone(),
            created_unix: Some(node.created_unix),
            updated_unix: Some(node.updated_unix),
            is_bookmark_bar,
            children,
        }
    }

    /// Imports a JSON tree (produced by `export_json_tree`) under `target_parent_id`.
    pub fn import_json_tree(
        &mut self,
        json: &str,
        target_parent_id: &str,
        now_unix: u64,
    ) -> Result<usize, BookmarkError> {
        if (json.len() as u64) > MAX_BOOKMARKS_STORE_BYTES {
            return Err(BookmarkError::InvalidImport(
                "JSON bookmark import exceeds 32 MiB limit".into(),
            ));
        }
        let trees: Vec<BookmarkTreeNode> = serde_json::from_str(json)?;
        self.import_tree_nodes(&trees, target_parent_id, now_unix)
    }

    /// Imports parsed Netscape HTML bookmarks into `target_parent_id` (routing
    /// `PERSONAL_TOOLBAR_FOLDER="true"` folders to `bookmark_bar` when `route_toolbar` is true).
    pub fn import_netscape_html(
        &mut self,
        html: &str,
        target_parent_id: &str,
        route_toolbar: bool,
        now_unix: u64,
    ) -> Result<usize, BookmarkError> {
        let trees = parse_netscape_html_tree(html)?;
        let parent = self
            .nodes
            .get(target_parent_id)
            .ok_or_else(|| BookmarkError::NotFound(target_parent_id.to_string()))?;
        if parent.kind != BookmarkNodeKind::Folder {
            return Err(BookmarkError::ParentNotFolder(target_parent_id.to_string()));
        }
        let mut tx = UndoTransaction::default();
        let mut count = 0usize;
        for node in &trees {
            if route_toolbar && node.is_bookmark_bar && node.kind == BookmarkNodeKind::Folder {
                for child in &node.children {
                    count +=
                        self.insert_tree_recursive(child, ROOT_BOOKMARK_BAR, now_unix, 0, &mut tx);
                }
            } else {
                count +=
                    self.insert_tree_recursive(node, target_parent_id, now_unix, 0, &mut tx);
            }
        }
        self.push_undo_transaction(tx);
        Ok(count)
    }

    /// Imports Safari XML Plist bookmarks under `target_parent_id`.
    pub fn import_safari_plist_xml(
        &mut self,
        xml: &str,
        target_parent_id: &str,
        now_unix: u64,
    ) -> Result<usize, BookmarkError> {
        let trees = parse_safari_bookmarks_plist_xml(xml)?;
        self.import_tree_nodes(&trees, target_parent_id, now_unix)
    }

    pub fn import_tree_nodes(
        &mut self,
        trees: &[BookmarkTreeNode],
        target_parent_id: &str,
        now_unix: u64,
    ) -> Result<usize, BookmarkError> {
        let parent = self
            .nodes
            .get(target_parent_id)
            .ok_or_else(|| BookmarkError::NotFound(target_parent_id.to_string()))?;
        if parent.kind != BookmarkNodeKind::Folder {
            return Err(BookmarkError::ParentNotFolder(target_parent_id.to_string()));
        }

        let mut tx = UndoTransaction::default();
        let mut count = 0usize;
        for tree in trees {
            count += self.insert_tree_recursive(tree, target_parent_id, now_unix, 0, &mut tx);
        }
        self.push_undo_transaction(tx);
        Ok(count)
    }

    fn insert_tree_recursive(
        &mut self,
        tree: &BookmarkTreeNode,
        parent_id: &str,
        now_unix: u64,
        depth: usize,
        tx: &mut UndoTransaction,
    ) -> usize {
        if depth > MAX_BOOKMARK_TREE_DEPTH || self.nodes.len() >= MAX_BOOKMARK_NODES {
            return 0;
        }
        if self.node_depth(parent_id) >= MAX_BOOKMARK_TREE_DEPTH {
            return 0;
        }
        let safe_url = match tree.kind {
            BookmarkNodeKind::Url => match tree.url.as_deref() {
                Some(u) if is_safe_bookmark_url(u) => Some(u.trim().to_string()),
                _ => return 0,
            },
            BookmarkNodeKind::Folder | BookmarkNodeKind::Separator => None,
        };
        let safe_icon = tree
            .custom_icon
            .as_deref()
            .filter(|i| is_safe_bookmark_icon(i))
            .map(|i| i.trim().to_string());
        let created = tree.created_unix.unwrap_or(now_unix);
        let updated = tree.updated_unix.unwrap_or(created);
        let id = self.insert_node_unchecked(
            NewBookmarkNode {
                parent_id: parent_id.to_string(),
                position: None,
                kind: tree.kind,
                title: tree.title.clone(),
                url: safe_url,
                nickname: tree.nickname.clone(),
                description: tree.description.clone(),
                tags: tree.tags.clone(),
                icon_only: tree.icon_only,
                custom_icon: safe_icon,
            },
            created,
            Some(updated),
            tx,
        );
        let mut total = 1usize;
        if tree.kind == BookmarkNodeKind::Folder {
            for child in &tree.children {
                total += self.insert_tree_recursive(child, &id, now_unix, depth + 1, tx);
            }
        }
        total
    }
}

// ============================================================================
// URL Canonicalization (for Duplicate Detection)
// ============================================================================

/// Canonicalizes a URL for duplicate detection, returning `Cow::Borrowed` with
/// zero heap allocation when the trimmed input is already in canonical form:
/// - Normalizes `http://` -> `https://`
/// - Lowercases scheme & host, strips leading `www.`
/// - Strips default ports `:80` / `:443`
/// - Removes trailing `/` on non-root paths
/// - Removes common tracking query parameters (`utm_*`, `fbclid`, `gclid`, etc.) and sorts remaining params.
pub fn canonicalize_bookmark_url_cow(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Cow::Borrowed("");
    }

    let (raw_scheme, rest) = match trimmed.split_once("://") {
        Some((s, r)) => (Some(s), r),
        None => (None, trimmed),
    };

    // Strip fragment
    let before_hash = rest.split('#').next().unwrap_or(rest);
    let (before_query, query_opt) = match before_hash.split_once('?') {
        Some((bq, q)) => (bq, Some(q)),
        None => (before_hash, None),
    };

    let (authority, path_raw, has_explicit_slash) = match before_query.find('/') {
        Some(idx) => (&before_query[..idx], &before_query[idx..], true),
        None => (before_query, "/", false),
    };

    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let (host_raw, port_opt) = if host_port.starts_with('[') {
        match host_port.find(']') {
            Some(end) => (
                &host_port[..=end],
                host_port[end + 1..].strip_prefix(':'),
            ),
            None => (host_port, None),
        }
    } else {
        match host_port.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() => (h, Some(p)),
            _ => (host_port, None),
        }
    };

    // Strip leading `www.` case-insensitively without allocating
    let mut clean_host = host_raw;
    while starts_with_ascii_ci(clean_host, "www.") {
        clean_host = &clean_host[4..];
    }

    let mut clean_path = path_raw;
    while clean_path.len() > 1 && clean_path.ends_with('/') {
        clean_path = &clean_path[..clean_path.len() - 1];
    }
    if clean_path.is_empty() {
        clean_path = "/";
    }

    // Zero-allocation fast path: verify byte-for-byte identity with the allocated path below.
    let scheme_unchanged = match raw_scheme {
        Some(s) if s.eq_ignore_ascii_case("http") => false,
        Some(s) if s.eq_ignore_ascii_case("https") => s == "https",
        Some(s) => !s.bytes().any(|b| b.is_ascii_uppercase()),
        None => false,
    };
    let port_unchanged = match port_opt {
        None => host_raw.len() == host_port.len(),
        Some(p) => p != "80" && p != "443",
    };
    if scheme_unchanged
        && before_hash.len() == rest.len()
        && query_opt.is_none()
        && has_explicit_slash
        && clean_path.len() == path_raw.len()
        && host_port.len() == authority.len()
        && port_unchanged
        && clean_host.len() == host_raw.len()
        && !clean_host.bytes().any(|b| b.is_ascii_uppercase())
    {
        return Cow::Borrowed(trimmed);
    }

    let mut out = String::with_capacity(trimmed.len() + 8);
    match raw_scheme {
        None => out.push_str("https"),
        Some(s) if s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https") => {
            out.push_str("https");
        }
        Some(s) => {
            for c in s.chars() {
                out.push(c.to_ascii_lowercase());
            }
        }
    }
    out.push_str("://");
    for c in clean_host.chars() {
        out.push(c.to_ascii_lowercase());
    }
    if let Some(p) = port_opt {
        if p != "80" && p != "443" {
            out.push(':');
            out.push_str(p);
        }
    }
    out.push_str(clean_path);

    if let Some(q) = query_opt {
        let mut pairs: Vec<(&str, &str)> = q
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| p.split_once('=').unwrap_or((p, "")))
            .filter(|(k, _)| !is_tracking_param(k))
            .collect();
        if !pairs.is_empty() {
            pairs.sort();
            for (idx, (k, v)) in pairs.into_iter().enumerate() {
                out.push(if idx == 0 { '?' } else { '&' });
                out.push_str(k);
                if !v.is_empty() {
                    out.push('=');
                    out.push_str(v);
                }
            }
        }
    }

    Cow::Owned(out)
}

/// Canonicalizes a URL for duplicate detection:
/// - Normalizes `http://` -> `https://`
/// - Lowercases scheme & host, strips leading `www.`
/// - Strips default ports `:80` / `:443`
/// - Removes trailing `/` on non-root paths
/// - Removes common tracking query parameters (`utm_*`, `fbclid`, `gclid`, etc.) and sorts remaining params.
pub fn canonicalize_bookmark_url(raw: &str) -> String {
    canonicalize_bookmark_url_cow(raw).into_owned()
}

// ============================================================================
// Netscape HTML Bookmarks State-Machine Parser
// ============================================================================

#[derive(Debug)]
enum HtmlToken<'a> {
    OpenTag { name: &'a str, raw: &'a str },
    CloseTag { name: &'a str },
    Text(&'a str),
}

fn tokenize_html_loose(html: &str) -> Vec<HtmlToken<'_>> {
    let mut tokens = Vec::new();
    let bytes = html.as_bytes();
    let mut i = 0;
    let mut text_start = 0;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            if i > text_start {
                tokens.push(HtmlToken::Text(&html[text_start..i]));
            }
            // Comment <!-- ... -->
            if html[i..].starts_with("<!--") {
                if let Some(end_rel) = html[i + 4..].find("-->") {
                    i = i + 4 + end_rel + 3;
                    text_start = i;
                    continue;
                } else {
                    text_start = bytes.len();
                    break;
                }
            }
            // Find closing '>' respecting quotes
            let tag_start = i;
            let mut j = i + 1;
            let mut in_quote: Option<u8> = None;
            while j < bytes.len() {
                let b = bytes[j];
                if let Some(q) = in_quote {
                    if b == q {
                        in_quote = None;
                    }
                } else if b == b'"' || b == b'\'' {
                    in_quote = Some(b);
                } else if b == b'>' {
                    break;
                }
                j += 1;
            }
            if j >= bytes.len() {
                text_start = bytes.len();
                break;
            }
            let raw_tag = &html[tag_start..=j];
            let inner = raw_tag[1..raw_tag.len() - 1].trim();
            if let Some(close_rest) = inner.strip_prefix('/') {
                let name = close_rest
                    .split(|c: char| c.is_whitespace() || c == '/')
                    .next()
                    .unwrap_or("");
                if !name.is_empty() {
                    tokens.push(HtmlToken::CloseTag { name });
                }
            } else if !inner.starts_with('!') && !inner.starts_with('?') {
                let name = inner
                    .split(|c: char| c.is_whitespace() || c == '/')
                    .next()
                    .unwrap_or("");
                if !name.is_empty() {
                    tokens.push(HtmlToken::OpenTag { name, raw: raw_tag });
                }
            }
            i = j + 1;
            text_start = i;
        } else {
            i += 1;
        }
    }
    if text_start < bytes.len() {
        tokens.push(HtmlToken::Text(&html[text_start..]));
    }
    tokens
}

impl BookmarkTreeNode {
    fn empty(kind: BookmarkNodeKind) -> Self {
        Self {
            kind,
            title: String::new(),
            url: None,
            nickname: None,
            description: None,
            tags: Vec::new(),
            icon_only: false,
            custom_icon: None,
            created_unix: None,
            updated_unix: None,
            is_bookmark_bar: false,
            children: Vec::new(),
        }
    }
}

/// Parses a Netscape Bookmark File 1 HTML document into a full recursive `BookmarkTreeNode` forest.
/// Preserves 100% of folders, dates (`ADD_DATE`, `LAST_MODIFIED`), `TAGS`, `SHORTCUTURL` nicknames,
/// `ICON`, `<DD>` descriptions, and `<HR>` separators.
pub fn parse_netscape_html_tree(html: &str) -> Result<Vec<BookmarkTreeNode>, BookmarkError> {
    parse_netscape_html_tree_with_stats(html).map(|(trees, _)| trees)
}

/// Parses a Netscape Bookmark File 1 HTML document into a `BookmarkTreeNode` forest while also
/// reporting how many bookmark anchor URLs were dropped due to disallowed or malformed schemes.
pub fn parse_netscape_html_tree_with_stats(
    html: &str,
) -> Result<(Vec<BookmarkTreeNode>, usize), BookmarkError> {
    if html.len() > 32 * 1024 * 1024 {
        return Err(BookmarkError::InvalidImport(
            "Netscape HTML file exceeds 32 MiB limit".into(),
        ));
    }

    let tokens = tokenize_html_loose(html);
    let mut stack: Vec<Vec<BookmarkTreeNode>> = vec![Vec::new()];
    let mut pending_folder: Option<BookmarkTreeNode> = None;
    let mut in_h3 = false;
    let mut h3_buf = String::new();
    let mut in_a = false;
    let mut a_buf = String::new();
    let mut current_a_node: Option<BookmarkTreeNode> = None;
    let mut in_dd = false;
    let mut dd_buf = String::new();
    let mut rejected_urls = 0usize;

    let flush_dd = |in_dd: &mut bool,
                    dd_buf: &mut String,
                    pending_folder: &mut Option<BookmarkTreeNode>,
                    stack: &mut [Vec<BookmarkTreeNode>]| {
        if *in_dd {
            let desc = html_unescape(dd_buf.trim());
            if !desc.is_empty() {
                if let Some(ref mut pf) = pending_folder {
                    pf.description = Some(desc);
                } else if let Some(last_node) = stack.last_mut().and_then(|t| t.last_mut()) {
                    last_node.description = Some(desc);
                }
            }
            dd_buf.clear();
            *in_dd = false;
        }
    };
    let flush_orphan = |pending_folder: &mut Option<BookmarkTreeNode>,
                        stack: &mut [Vec<BookmarkTreeNode>]| {
        if let Some(orphan) = pending_folder.take() {
            if let Some(top) = stack.last_mut() {
                top.push(orphan);
            }
        }
    };

    for tok in tokens {
        match tok {
            HtmlToken::OpenTag { name, raw } => {
                if name.eq_ignore_ascii_case("dl") {
                    flush_dd(&mut in_dd, &mut dd_buf, &mut pending_folder, &mut stack);
                    if let Some(folder) = pending_folder.take() {
                        if stack.len() >= MAX_BOOKMARK_TREE_DEPTH {
                            return Err(BookmarkError::InvalidImport(
                                "bookmark folder nesting depth exceeds maximum limit".into(),
                            ));
                        }
                        if let Some(top) = stack.last_mut() {
                            top.push(folder);
                        }
                        stack.push(Vec::new());
                    }
                } else if name.eq_ignore_ascii_case("dt") {
                    flush_dd(&mut in_dd, &mut dd_buf, &mut pending_folder, &mut stack);
                    // Flush orphan empty folder if another <DT> appeared before <DL>
                    flush_orphan(&mut pending_folder, &mut stack);
                } else if name.eq_ignore_ascii_case("hr") {
                    flush_dd(&mut in_dd, &mut dd_buf, &mut pending_folder, &mut stack);
                    flush_orphan(&mut pending_folder, &mut stack);
                    if let Some(top) = stack.last_mut() {
                        top.push(BookmarkTreeNode::empty(BookmarkNodeKind::Separator));
                    }
                } else if name.eq_ignore_ascii_case("h3") {
                    flush_dd(&mut in_dd, &mut dd_buf, &mut pending_folder, &mut stack);
                    let mut folder = BookmarkTreeNode::empty(BookmarkNodeKind::Folder);
                    folder.created_unix =
                        extract_html_attr(raw, "add_date").and_then(|v| v.parse::<u64>().ok());
                    folder.updated_unix =
                        extract_html_attr(raw, "last_modified").and_then(|v| v.parse::<u64>().ok());
                    folder.is_bookmark_bar = extract_html_attr(raw, "personal_toolbar_folder")
                        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                    pending_folder = Some(folder);
                    in_h3 = true;
                    h3_buf.clear();
                } else if name.eq_ignore_ascii_case("a") {
                    flush_dd(&mut in_dd, &mut dd_buf, &mut pending_folder, &mut stack);
                    let raw_href = extract_html_attr(raw, "href").map(html_unescape);
                    let href = match raw_href {
                        Some(ref u) if is_safe_bookmark_url(u) => raw_href,
                        Some(_) => {
                            rejected_urls += 1;
                            None
                        }
                        None => None,
                    };
                    if href.is_none() {
                        current_a_node = None;
                        in_a = false;
                        a_buf.clear();
                        continue;
                    }
                    let tags: Vec<String> = extract_html_attr(raw, "tags")
                        .map(|t| {
                            html_unescape(t)
                                .split(',')
                                .map(|x| x.trim().to_string())
                                .filter(|x| !x.is_empty())
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut node = BookmarkTreeNode::empty(BookmarkNodeKind::Url);
                    node.url = href;
                    node.nickname = extract_html_attr(raw, "shortcuturl")
                        .map(html_unescape)
                        .filter(|s| !s.trim().is_empty());
                    node.tags = normalize_tags(&tags);
                    node.custom_icon = extract_html_attr(raw, "icon")
                        .or_else(|| extract_html_attr(raw, "icon_uri"))
                        .map(html_unescape)
                        .filter(|s| is_safe_bookmark_icon(s));
                    node.created_unix =
                        extract_html_attr(raw, "add_date").and_then(|v| v.parse::<u64>().ok());
                    node.updated_unix =
                        extract_html_attr(raw, "last_modified").and_then(|v| v.parse::<u64>().ok());
                    current_a_node = Some(node);
                    in_a = true;
                    a_buf.clear();
                } else if name.eq_ignore_ascii_case("dd") {
                    flush_dd(&mut in_dd, &mut dd_buf, &mut pending_folder, &mut stack);
                    in_dd = true;
                    dd_buf.clear();
                } else if name.eq_ignore_ascii_case("p") {
                    // <p> terminates any open <DD>
                    flush_dd(&mut in_dd, &mut dd_buf, &mut pending_folder, &mut stack);
                }
            }
            HtmlToken::CloseTag { name } => {
                if name.eq_ignore_ascii_case("h3") {
                    if in_h3 {
                        if let Some(ref mut pf) = pending_folder {
                            pf.title = html_unescape(h3_buf.trim());
                        }
                        in_h3 = false;
                        h3_buf.clear();
                    }
                } else if name.eq_ignore_ascii_case("a") {
                    if in_a {
                        if let Some(mut node) = current_a_node.take() {
                            node.title = html_unescape(a_buf.trim());
                            if node.title.is_empty() {
                                node.title = node.url.clone().unwrap_or_default();
                            }
                            if let Some(top) = stack.last_mut() {
                                top.push(node);
                            }
                        }
                        in_a = false;
                        a_buf.clear();
                    }
                } else if name.eq_ignore_ascii_case("dd") {
                    flush_dd(&mut in_dd, &mut dd_buf, &mut pending_folder, &mut stack);
                } else if name.eq_ignore_ascii_case("dl") {
                    flush_dd(&mut in_dd, &mut dd_buf, &mut pending_folder, &mut stack);
                    flush_orphan(&mut pending_folder, &mut stack);
                    if stack.len() > 1 {
                        let children = stack.pop().unwrap_or_default();
                        if let Some(parent_list) = stack.last_mut() {
                            if let Some(parent_folder) = parent_list.last_mut() {
                                if parent_folder.kind == BookmarkNodeKind::Folder {
                                    parent_folder.children = children;
                                } else {
                                    parent_list.extend(children);
                                }
                            }
                        }
                    }
                }
            }
            HtmlToken::Text(txt) => {
                if in_h3 {
                    h3_buf.push_str(txt);
                } else if in_a {
                    a_buf.push_str(txt);
                } else if in_dd {
                    dd_buf.push_str(txt);
                }
            }
        }
    }

    flush_dd(&mut in_dd, &mut dd_buf, &mut pending_folder, &mut stack);
    flush_orphan(&mut pending_folder, &mut stack);
    while stack.len() > 1 {
        let children = stack.pop().unwrap_or_default();
        if let Some(parent_list) = stack.last_mut() {
            if let Some(pf) = parent_list.last_mut() {
                pf.children = children;
            }
        }
    }

    Ok((stack.pop().unwrap_or_default(), rejected_urls))
}

// ============================================================================
// Safari Bookmarks XML Plist Parser
// ============================================================================

#[derive(Debug, Clone)]
enum PlistValue {
    Dict(HashMap<String, PlistValue>),
    Array(Vec<PlistValue>),
    String(String),
    Other,
}

impl PlistValue {
    fn as_dict(&self) -> Option<&HashMap<String, PlistValue>> {
        match self {
            Self::Dict(d) => Some(d),
            _ => None,
        }
    }
    fn as_array(&self) -> Option<&[PlistValue]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Parses a Safari `Bookmarks.plist` XML file (`WebBookmarkTypeList` & `WebBookmarkTypeLeaf`)
/// into a recursive `BookmarkTreeNode` forest.
pub fn parse_safari_bookmarks_plist_xml(xml: &str) -> Result<Vec<BookmarkTreeNode>, BookmarkError> {
    if xml.len() > 32 * 1024 * 1024 {
        return Err(BookmarkError::InvalidImport(
            "Safari plist XML exceeds 32 MiB limit".into(),
        ));
    }
    if xml
        .as_bytes()
        .windows(8)
        .any(|w| w.eq_ignore_ascii_case(b"<!ENTITY"))
    {
        return Err(BookmarkError::InvalidImport(
            "XML ENTITY declarations are rejected for security".into(),
        ));
    }

    let plist_start = xml
        .find("<plist")
        .ok_or_else(|| BookmarkError::InvalidImport("missing <plist> root element".into()))?;
    let body_start = plist_start
        + xml[plist_start..]
            .find('>')
            .ok_or_else(|| BookmarkError::InvalidImport("malformed <plist> tag".into()))?
        + 1;
    let body = &xml[body_start..];

    let mut parser = PlistXmlParser {
        src: body,
        pos: 0,
        depth: 0,
    };
    let root_val = parser.parse_next_value()?;
    let root_dict = root_val
        .as_dict()
        .ok_or_else(|| BookmarkError::InvalidImport("plist root is not a <dict>".into()))?;

    let mut out = Vec::new();
    if let Some(children) = root_dict.get("Children").and_then(PlistValue::as_array) {
        for item in children {
            if let Some(node) = convert_safari_plist_node(item, 0) {
                out.push(node);
            }
        }
    } else if let Some(node) = convert_safari_plist_node(&root_val, 0) {
        out.push(node);
    }
    Ok(out)
}

fn convert_safari_plist_node(val: &PlistValue, depth: usize) -> Option<BookmarkTreeNode> {
    if depth > MAX_BOOKMARK_TREE_DEPTH {
        return None;
    }
    let dict = val.as_dict()?;
    let bm_type = dict.get("WebBookmarkType").and_then(PlistValue::as_str)?;
    match bm_type {
        "WebBookmarkTypeList" => {
            let title = dict
                .get("Title")
                .and_then(PlistValue::as_str)
                .unwrap_or("Folder")
                .to_string();
            let is_bar = title == "BookmarksBar"
                || dict
                    .get("WebBookmarkIdentifier")
                    .and_then(PlistValue::as_str)
                    == Some("BookmarksBar");
            let mut children = Vec::new();
            if let Some(arr) = dict.get("Children").and_then(PlistValue::as_array) {
                for ch in arr {
                    if let Some(node) = convert_safari_plist_node(ch, depth + 1) {
                        children.push(node);
                    }
                }
            }
            Some(BookmarkTreeNode {
                kind: BookmarkNodeKind::Folder,
                title,
                url: None,
                nickname: None,
                description: None,
                tags: Vec::new(),
                icon_only: false,
                custom_icon: None,
                created_unix: None,
                updated_unix: None,
                is_bookmark_bar: is_bar,
                children,
            })
        }
        "WebBookmarkTypeLeaf" => {
            let url = dict.get("URLString").and_then(PlistValue::as_str)?.to_string();
            if !is_safe_bookmark_url(&url) {
                return None;
            }
            let title = dict
                .get("URIDictionary")
                .and_then(PlistValue::as_dict)
                .and_then(|d| d.get("title"))
                .and_then(PlistValue::as_str)
                .unwrap_or(&url)
                .to_string();
            let description = dict
                .get("ReadingList")
                .and_then(PlistValue::as_dict)
                .and_then(|d| d.get("PreviewText"))
                .and_then(PlistValue::as_str)
                .map(|s| s.to_string());
            Some(BookmarkTreeNode {
                kind: BookmarkNodeKind::Url,
                title,
                url: Some(url),
                nickname: None,
                description,
                tags: Vec::new(),
                icon_only: false,
                custom_icon: None,
                created_unix: None,
                updated_unix: None,
                is_bookmark_bar: false,
                children: Vec::new(),
            })
        }
        _ => None, // Skip WebBookmarkTypeProxy (History, ReadingList proxy etc.)
    }
}

struct PlistXmlParser<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> PlistXmlParser<'a> {
    fn skip_ws_and_comments(&mut self) {
        loop {
            while self.pos < self.src.len()
                && self.src.as_bytes()[self.pos].is_ascii_whitespace()
            {
                self.pos += 1;
            }
            if self.src[self.pos..].starts_with("<!--") {
                if let Some(end) = self.src[self.pos + 4..].find("-->") {
                    self.pos += 4 + end + 3;
                    continue;
                }
            }
            break;
        }
    }

    fn read_tag(&mut self) -> Result<(String, bool, bool), BookmarkError> {
        self.skip_ws_and_comments();
        if !self.src[self.pos..].starts_with('<') {
            return Err(BookmarkError::InvalidImport(format!(
                "expected '<' at byte {}",
                self.pos
            )));
        }
        let end_rel = self.src[self.pos..]
            .find('>')
            .ok_or_else(|| BookmarkError::InvalidImport("unterminated XML tag".into()))?;
        let raw = &self.src[self.pos + 1..self.pos + end_rel];
        self.pos += end_rel + 1;

        let trimmed = raw.trim();
        let is_close = trimmed.starts_with('/');
        let is_self_close = trimmed.ends_with('/');
        let core = trimmed.trim_start_matches('/').trim_end_matches('/').trim();
        let name = core
            .split(char::is_whitespace)
            .next()
            .unwrap_or("")
            .to_string();
        Ok((name, is_close, is_self_close))
    }

    fn peek_close_tag(&mut self, expected: &str) -> bool {
        self.skip_ws_and_comments();
        let rest = &self.src[self.pos..];
        if let Some(after) = rest.strip_prefix("</") {
            let name = after
                .split(|c: char| c.is_whitespace() || c == '>')
                .next()
                .unwrap_or("");
            return name == expected;
        }
        false
    }

    fn read_text_until_close(&mut self, tag: &str) -> Result<String, BookmarkError> {
        let close_pat = format!("</{}>", tag);
        let rel = self.src[self.pos..]
            .find(&close_pat)
            .ok_or_else(|| BookmarkError::InvalidImport(format!("missing </{}>", tag)))?;
        let text = &self.src[self.pos..self.pos + rel];
        self.pos += rel + close_pat.len();
        Ok(html_unescape(text))
    }

    fn parse_next_value(&mut self) -> Result<PlistValue, BookmarkError> {
        self.depth += 1;
        if self.depth > 64 {
            return Err(BookmarkError::InvalidImport(
                "plist nesting depth exceeded".into(),
            ));
        }

        let (tag, is_close, is_self_close) = self.read_tag()?;
        if is_close {
            return Err(BookmarkError::InvalidImport(format!(
                "unexpected closing tag </{}>",
                tag
            )));
        }

        let val = match tag.as_str() {
            "dict" => {
                let mut map = HashMap::new();
                if !is_self_close {
                    while !self.peek_close_tag("dict") {
                        let (ktag, kclose, kself) = self.read_tag()?;
                        if ktag != "key" || kclose || kself {
                            return Err(BookmarkError::InvalidImport(format!(
                                "expected <key> inside <dict>, found <{}>",
                                ktag
                            )));
                        }
                        let key = self.read_text_until_close("key")?;
                        let v = self.parse_next_value()?;
                        map.insert(key, v);
                    }
                    let _ = self.read_tag()?; // consume </dict>
                }
                PlistValue::Dict(map)
            }
            "array" => {
                let mut arr = Vec::new();
                if !is_self_close {
                    while !self.peek_close_tag("array") {
                        arr.push(self.parse_next_value()?);
                    }
                    let _ = self.read_tag()?; // consume </array>
                }
                PlistValue::Array(arr)
            }
            "string" => {
                if is_self_close {
                    PlistValue::String(String::new())
                } else {
                    PlistValue::String(self.read_text_until_close("string")?)
                }
            }
            "true" | "false" => {
                if !is_self_close {
                    let _ = self.read_text_until_close(&tag)?;
                }
                PlistValue::Other
            }
            "integer" | "real" | "date" | "data" => {
                if !is_self_close {
                    let _ = self.read_text_until_close(&tag)?;
                }
                PlistValue::Other
            }
            other => {
                return Err(BookmarkError::InvalidImport(format!(
                    "unsupported plist tag <{}>",
                    other
                )));
            }
        };

        self.depth -= 1;
        Ok(val)
    }
}

// ============================================================================
// Internal Helpers
// ============================================================================

fn normalize_tags(tags: &[String]) -> Vec<String> {
    if tags.is_empty() {
        return Vec::new();
    }
    let mut seen = HashSet::with_capacity(tags.len());
    let mut out = Vec::with_capacity(tags.len());
    for t in tags {
        let clean = t.trim();
        if clean.is_empty() {
            continue;
        }
        let key = clean.to_lowercase();
        if seen.insert(key) {
            out.push(clean.to_string());
        }
    }
    out
}

fn extract_url_host_slice(url: &str) -> &str {
    let after = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let auth = after.split(['/', '?', '#']).next().unwrap_or("");
    let hp = auth.rsplit_once('@').map(|(_, x)| x).unwrap_or(auth);
    let mut host = if hp.starts_with('[') {
        hp.find(']').map(|e| &hp[..=e]).unwrap_or(hp)
    } else {
        hp.split(':').next().unwrap_or(hp)
    };
    while starts_with_ascii_ci(host, "www.") {
        host = &host[4..];
    }
    host
}

fn percent_encode_arg(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push_str("%20"),
            _ => {
                let hi = (b >> 4) as usize;
                let lo = (b & 0x0F) as usize;
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push('%');
                out.push(HEX[hi] as char);
                out.push(HEX[lo] as char);
            }
        }
    }
    out
}

fn extract_html_attr<'a>(tag: &'a str, attr_name: &str) -> Option<&'a str> {
    let bytes = tag.as_bytes();
    let attr_bytes = attr_name.as_bytes();
    if attr_bytes.is_empty() || bytes.is_empty() {
        return None;
    }
    // Skip leading '<' and tag name
    let mut i = 0usize;
    if bytes[i] == b'<' {
        i += 1;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
    }
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' {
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
        let name_end = i;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            if i == name_start {
                i += 1;
            }
            continue;
        }
        i += 1; // skip '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let (val_start, val_end, next_i) = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            let vs = i + 1;
            let mut j = vs;
            while j < bytes.len() && bytes[j] != quote {
                j += 1;
            }
            (vs, j, (j + 1).min(bytes.len()))
        } else {
            let vs = i;
            let mut j = vs;
            while j < bytes.len() && !bytes[j].is_ascii_whitespace() && bytes[j] != b'>' {
                j += 1;
            }
            (vs, j, j)
        };
        if bytes[name_start..name_end].eq_ignore_ascii_case(attr_bytes)
            && val_start <= val_end
            && tag.is_char_boundary(val_start)
            && tag.is_char_boundary(val_end)
        {
            return Some(&tag[val_start..val_end]);
        }
        i = next_i.max(name_start + 1);
    }
    None
}

fn atomic_write_json_with_backup<T: Serialize>(
    path: &Path,
    value: &T,
) -> Result<(), BookmarkError> {
    common_atomic_write_with_backup(path, value, false).map_err(|e| match e {
        AtomicJsonWriteError::Io(err) => BookmarkError::Io(err),
        AtomicJsonWriteError::Json(err) => BookmarkError::Json(err),
    })
}

fn atomic_write_json_purge_backup<T: Serialize>(
    path: &Path,
    value: &T,
) -> Result<(), BookmarkError> {
    common_atomic_write_json_purge_backup(path, value, false).map_err(|e| match e {
        AtomicJsonWriteError::Io(err) => BookmarkError::Io(err),
        AtomicJsonWriteError::Json(err) => BookmarkError::Json(err),
    })
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tree_operations_cycle_detection_trash_and_undo_redo() {
        let mut store = BookmarksStore::new();
        let now = 1_760_000_000;

        let f_dev = store
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.into(),
                    position: None,
                    kind: BookmarkNodeKind::Folder,
                    title: "Dev".into(),
                    url: None,
                    nickname: None,
                    description: None,
                    tags: vec![],
                    icon_only: false,
                    custom_icon: None,
                },
                now,
            )
            .unwrap();
        let f_rust = store
            .add_node(
                NewBookmarkNode {
                    parent_id: f_dev.clone(),
                    position: None,
                    kind: BookmarkNodeKind::Folder,
                    title: "Rust".into(),
                    url: None,
                    nickname: None,
                    description: None,
                    tags: vec![],
                    icon_only: false,
                    custom_icon: None,
                },
                now,
            )
            .unwrap();

        // Cycle detection: moving Dev into its child Rust MUST fail
        let cycle_err = store.move_node(&f_dev, &f_rust, 0, now);
        assert!(matches!(cycle_err, Err(BookmarkError::CycleDetected(_, _))));
        // Moving system root MUST fail
        assert!(matches!(
            store.move_node(ROOT_BOOKMARK_BAR, ROOT_OTHER_BOOKMARKS, 0, now),
            Err(BookmarkError::ProtectedSystemRoot(_))
        ));

        // Soft delete & restore
        store.soft_delete(&f_rust, now).unwrap();
        assert!(store.is_in_trash(&f_rust));
        let restored_to = store.restore_from_trash(&f_rust, now + 10).unwrap();
        assert_eq!(restored_to, f_dev);
        assert!(!store.is_in_trash(&f_rust));

        // Undo restores back to trash, Redo restores out of trash
        assert!(store.undo());
        assert!(store.is_in_trash(&f_rust));
        assert!(store.redo());
        assert!(!store.is_in_trash(&f_rust));

        // Test 100-operation cap on Undo stack
        for i in 0..120 {
            store
                .add_node(
                    NewBookmarkNode {
                        parent_id: ROOT_OTHER_BOOKMARKS.into(),
                        position: None,
                        kind: BookmarkNodeKind::Url,
                        title: format!("Item {}", i),
                        url: Some(format!("https://example.org/{}", i)),
                        nickname: None,
                        description: None,
                        tags: vec![],
                        icon_only: false,
                        custom_icon: None,
                    },
                    now + i,
                )
                .unwrap();
        }
        assert_eq!(store.undo_len(), MAX_UNDO_HISTORY);

        // Trash expiration purge
        store.soft_delete(&f_dev, now).unwrap();
        assert_eq!(store.purge_expired_trash(30, now + 10 * 86_400), 0);
        assert!(store.purge_expired_trash(30, now + 45 * 86_400) >= 2);
        assert!(store.get_node(&f_dev).is_none());
    }

    #[test]
    fn test_search_smart_folders_nicknames_and_duplicates() {
        let mut store = BookmarksStore::new();
        let now = 1_760_000_000;

        let b1 = store
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.into(),
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: "Rust Docs".into(),
                    url: Some("https://doc.rust-lang.org/std/?search=%s".into()),
                    nickname: Some("rs".into()),
                    description: Some("Official standard library documentation".into()),
                    tags: vec!["rust".into(), "docs".into()],
                    icon_only: false,
                    custom_icon: None,
                },
                now,
            )
            .unwrap();
        store.record_visit(&b1, now + 5);

        // Add duplicate with http://, www., trailing slash, and utm_source
        store
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_OTHER_BOOKMARKS.into(),
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: "Rust Docs Mirror".into(),
                    url: Some("http://www.doc.rust-lang.org/std/?utm_source=twitter&search=%s".into()),
                    nickname: None,
                    description: None,
                    tags: vec!["programming".into()],
                    icon_only: false,
                    custom_icon: None,
                },
                now + 10,
            )
            .unwrap();

        // Nickname substitution
        assert_eq!(
            store.resolve_nickname("rs HashMap new").as_deref(),
            Some("https://doc.rust-lang.org/std/?search=HashMap%20new")
        );

        // Multi-criteria search
        let found = store.search("tag:rust domain:rust-lang.org has:note");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, b1);

        // SmartFolderRule
        let rule = SmartFolderRule {
            id: "sf-1".into(),
            name: "Top Rust".into(),
            query: String::new(),
            tags: vec!["rust".into()],
            domain_contains: Some("rust-lang".into()),
            min_visits: Some(1),
            created_after_unix: None,
            has_note: true,
            limit: Some(10),
        };
        assert_eq!(store.evaluate_smart_folder(&rule).len(), 1);

        // Duplicate detection & merging
        let groups = store.find_duplicate_groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].node_ids.len(), 2);
        let merged = store.merge_duplicates(now + 20);
        assert_eq!(merged, 1);
        assert!(store.find_duplicate_groups().is_empty());
        let survivor = store.get_node(&b1).unwrap();
        assert!(survivor.tags.contains(&"programming".to_string()));
    }

    #[test]
    fn test_netscape_html_roundtrip_json_and_safari_plist() {
        let html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">
<TITLE>Bookmarks</TITLE>
<H1>Bookmarks</H1>
<DL><p>
    <DT><H3 ADD_DATE="1700000000" LAST_MODIFIED="1700000100" PERSONAL_TOOLBAR_FOLDER="true">Bookmarks Bar</H3>
    <DD>Main toolbar
    <DL><p>
        <DT><A HREF="https://rust-lang.org/" ADD_DATE="1700000010" TAGS="rust,lang" SHORTCUTURL="rl">Rust &amp; Cargo</A>
        <DD>Fast &amp; reliable systems language
        <HR>
        <DT><H3 ADD_DATE="1700000020">Nested Folder</H3>
        <DL><p>
            <DT><A HREF="https://crates.io/" ADD_DATE="1700000030">crates.io</A>
        </DL><p>
    </DL><p>
</DL><p>"#;

        let parsed = parse_netscape_html_tree(html).expect("parse Netscape HTML");
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].is_bookmark_bar);
        assert_eq!(parsed[0].description.as_deref(), Some("Main toolbar"));
        assert_eq!(parsed[0].children.len(), 3); // Url, Separator, Nested Folder
        assert_eq!(parsed[0].children[0].title, "Rust & Cargo");
        assert_eq!(parsed[0].children[0].nickname.as_deref(), Some("rl"));
        assert_eq!(parsed[0].children[0].tags, vec!["rust", "lang"]);
        assert_eq!(
            parsed[0].children[0].description.as_deref(),
            Some("Fast & reliable systems language")
        );
        assert_eq!(parsed[0].children[1].kind, BookmarkNodeKind::Separator);
        assert_eq!(parsed[0].children[2].children[0].title, "crates.io");

        let mut store = BookmarksStore::new();
        let imported = store
            .import_netscape_html(html, ROOT_OTHER_BOOKMARKS, true, 1_760_000_000)
            .unwrap();
        assert_eq!(imported, 4);

        let exported_html = store.export_netscape_html_tree();
        assert!(exported_html.contains("SHORTCUTURL=\"rl\""));
        assert!(exported_html.contains("TAGS=\"rust,lang\""));
        assert!(exported_html.contains("<HR>"));
        assert!(exported_html.contains("<DD>Fast &amp; reliable systems language"));

        // JSON tree round-trip
        let json_tree = store.export_json_tree().unwrap();
        let mut store2 = BookmarksStore::new();
        let imported_json = store2
            .import_json_tree(&json_tree, ROOT_OTHER_BOOKMARKS, 1_760_000_000)
            .unwrap();
        assert!(imported_json >= 4);

        // Safari Bookmarks.plist XML import
        let safari_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Children</key>
    <array>
        <dict>
            <key>Title</key>
            <string>BookmarksBar</string>
            <key>WebBookmarkType</key>
            <string>WebBookmarkTypeList</string>
            <key>Children</key>
            <array>
                <dict>
                    <key>URLString</key>
                    <string>https://webkit.org/</string>
                    <key>URIDictionary</key>
                    <dict>
                        <key>title</key>
                        <string>WebKit</string>
                    </dict>
                    <key>WebBookmarkType</key>
                    <string>WebBookmarkTypeLeaf</string>
                </dict>
            </array>
        </dict>
    </array>
</dict>
</plist>"#;

        let safari_nodes = parse_safari_bookmarks_plist_xml(safari_plist).expect("parse Safari plist");
        assert_eq!(safari_nodes.len(), 1);
        assert!(safari_nodes[0].is_bookmark_bar);
        assert_eq!(safari_nodes[0].children[0].title, "WebKit");
        assert_eq!(
            safari_nodes[0].children[0].url.as_deref(),
            Some("https://webkit.org/")
        );
    }

    #[test]
    fn test_sort_and_bookmark_all_tabs() {
        let mut store = BookmarksStore::new();
        let now = 1_760_000_000;
        let folder_id = store
            .bookmark_all_tabs(
                "Research Session",
                ROOT_BOOKMARK_BAR,
                &[
                    ("Zeta".into(), "https://z.test".into()),
                    ("Alpha".into(), "https://a.test".into()),
                    ("Middle".into(), "https://m.test".into()),
                ],
                now,
            )
            .unwrap();
        store.sort_folder_by_name(&folder_id, true).unwrap();
        let titles: Vec<&str> = store
            .children_of(&folder_id)
            .into_iter()
            .map(|n| n.title.as_str())
            .collect();
        assert_eq!(titles, vec!["Alpha", "Middle", "Zeta"]);
    }

    #[test]
    fn test_atomic_persistence_folder_search_and_empty_trash() {
        let mut store = BookmarksStore::new();
        let now = 1_760_000_000;
        let f_id = store
            .bookmark_all_tabs(
                "Physics",
                ROOT_BOOKMARK_BAR,
                &[("Kerr Metric".into(), "https://physics.test/kerr".into())],
                now,
            )
            .unwrap();

        let found = store.search("folder:physics kerr");
        assert_eq!(found.len(), 1);

        let dir = std::env::temp_dir().join(format!(
            "singularity_bm_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = store.save_to_dir(&dir).unwrap();
        store.save_to_dir(&dir).unwrap();
        std::fs::write(&path, b"{broken").unwrap();

        let mut recovered = BookmarksStore::load_from_dir(&dir).unwrap();
        assert_eq!(recovered.search("folder:physics").len(), 1);

        recovered.soft_delete(&f_id, now + 5).unwrap();
        assert!(recovered.empty_trash() >= 2);
        assert!(recovered.children_of(ROOT_TRASH).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_record_visit_by_url_and_has_canonical_url() {
        let mut store = BookmarksStore::new();
        let now = 1_760_000_000;
        let id = store
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.into(),
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: "Hugging Face".into(),
                    url: Some("https://huggingface.co/".into()),
                    nickname: None,
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                now,
            )
            .unwrap();

        assert!(store.has_canonical_url("https://huggingface.co"));
        assert!(store.has_canonical_url("http://www.huggingface.co/"));
        assert!(!store.has_canonical_url("https://huggingface.co/models"));

        assert!(store.record_visit_by_url("http://www.huggingface.co", now + 10));
        assert!(store.record_visit_by_url("https://huggingface.co/", now + 20));
        let node = store.get_node(&id).unwrap();
        assert_eq!(node.visit_count, 2);
        assert_eq!(node.last_visited_unix, Some(now + 20));

        // Trashed bookmarks must not be matched or updated
        store.soft_delete(&id, now + 30).unwrap();
        assert!(!store.has_canonical_url("https://huggingface.co/"));
        assert!(!store.record_visit_by_url("https://huggingface.co/", now + 40));
    }

    #[test]
    fn test_bookmark_import_blocks_dangerous_schemes_icons_and_deep_nesting() {
        let html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<DL><p>
    <DT><A HREF="https://safe.example/page" ICON="data:image/png;base64,AAAA">Safe</A>
    <DT><A HREF="https://safe.example/svgicon" ICON="data:image/svg+xml;base64,PHN2Zz4=">Safe Bad Icon</A>
    <DT><A HREF="javascript:alert(1)">XSS</A>
    <DT><A HREF="data:text/html,<script>alert(1)</script>">Data XSS</A>
    <DT><A HREF="file:///etc/passwd">Local File</A>
</DL><p>"#;
        let nodes = parse_netscape_html_tree(html).expect("parse filtered netscape html");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].url.as_deref(), Some("https://safe.example/page"));
        assert_eq!(nodes[0].custom_icon.as_deref(), Some("data:image/png;base64,AAAA"));
        assert_eq!(nodes[1].url.as_deref(), Some("https://safe.example/svgicon"));
        assert!(nodes[1].custom_icon.is_none());

        // Deeply nested folders exceeding MAX_BOOKMARK_TREE_DEPTH must return an error cleanly
        let deep_html = "<DT><H3>a</H3><DL>".repeat(MAX_BOOKMARK_TREE_DEPTH + 20);
        assert!(matches!(
            parse_netscape_html_tree(&deep_html),
            Err(BookmarkError::InvalidImport(_))
        ));

        // Safari plist rejects javascript:/file:/data: URLs
        let bad_safari = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Children</key>
    <array>
        <dict>
            <key>URLString</key>
            <string>javascript:alert(1)</string>
            <key>WebBookmarkType</key>
            <string>WebBookmarkTypeLeaf</string>
        </dict>
        <dict>
            <key>URLString</key>
            <string>https://valid.example/</string>
            <key>WebBookmarkType</key>
            <string>WebBookmarkTypeLeaf</string>
        </dict>
    </array>
</dict>
</plist>"#;
        let safari = parse_safari_bookmarks_plist_xml(bad_safari).expect("parse safari");
        assert_eq!(safari.len(), 1);
        assert_eq!(safari[0].url.as_deref(), Some("https://valid.example/"));
    }

    #[test]
    fn test_import_netscape_html_rejects_non_folder_parent() {
        let mut store = BookmarksStore::new();
        let now = 1_760_000_000;
        let url_id = store
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.into(),
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: "Leaf Bookmark".into(),
                    url: Some("https://example.com/".into()),
                    nickname: None,
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                now,
            )
            .unwrap();
        let sep_id = store
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.into(),
                    position: None,
                    kind: BookmarkNodeKind::Separator,
                    title: String::new(),
                    url: None,
                    nickname: None,
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                now,
            )
            .unwrap();

        let html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<DL><p>
    <DT><A HREF="https://imported.example/">Imported</A>
</DL><p>"#;

        let err_url = store.import_netscape_html(html, &url_id, false, now + 1);
        assert!(
            matches!(err_url, Err(BookmarkError::ParentNotFolder(ref id)) if id == &url_id),
            "expected ParentNotFolder for Url parent, got: {:?}",
            err_url
        );

        let err_sep = store.import_netscape_html(html, &sep_id, false, now + 2);
        assert!(
            matches!(err_sep, Err(BookmarkError::ParentNotFolder(ref id)) if id == &sep_id),
            "expected ParentNotFolder for Separator parent, got: {:?}",
            err_sep
        );
    }

    fn assert_indexes_consistent(store: &BookmarksStore) {
        let mut rebuilt = store.clone();
        rebuilt.rebuild_indexes();

        assert_eq!(
            store.children_by_parent, rebuilt.children_by_parent,
            "children_by_parent drifted out of sync"
        );

        let normalize_map = |m: &HashMap<String, Vec<String>>| -> HashMap<String, Vec<String>> {
            m.iter()
                .map(|(k, v)| {
                    let mut sorted = v.clone();
                    sorted.sort();
                    (k.clone(), sorted)
                })
                .collect()
        };
        assert_eq!(
            normalize_map(&store.canon_url_index),
            normalize_map(&rebuilt.canon_url_index),
            "canon_url_index drifted out of sync"
        );
        assert_eq!(
            normalize_map(&store.nickname_index),
            normalize_map(&rebuilt.nickname_index),
            "nickname_index drifted out of sync"
        );
    }

    #[test]
    fn test_differential_undo_redo_full_roundtrip_1000_plus_nodes() {
        let mut store = BookmarksStore::new();
        let now = 1_760_000_000u64;
        let mut snapshots: Vec<HashMap<String, BookmarkNode>> = Vec::new();
        snapshots.push(store.nodes.clone());
        assert_indexes_consistent(&store);

        // 1. import_tree_nodes: 20 folders x 50 URLs = 1,020 nodes (+ 1 extra dup folder)
        let mut trees = Vec::with_capacity(20);
        for f in 0..20usize {
            let mut children = Vec::with_capacity(50);
            for i in 0..50usize {
                children.push(BookmarkTreeNode {
                    kind: BookmarkNodeKind::Url,
                    title: format!("Item {:02}-{:02}", f, i),
                    url: Some(format!("https://site{}.example.org/page/{}", f, i)),
                    nickname: if i == 0 {
                        Some(format!("nk{}", f))
                    } else {
                        None
                    },
                    description: if i % 10 == 0 {
                        Some(format!("Note for {}-{}", f, i))
                    } else {
                        None
                    },
                    tags: vec![format!("grp{}", f % 5)],
                    icon_only: false,
                    custom_icon: None,
                    created_unix: Some(now + (f * 50 + i) as u64),
                    updated_unix: Some(now + (f * 50 + i) as u64),
                    is_bookmark_bar: false,
                    children: Vec::new(),
                });
            }
            trees.push(BookmarkTreeNode {
                kind: BookmarkNodeKind::Folder,
                title: format!("Folder {:02}", f),
                url: None,
                nickname: None,
                description: None,
                tags: Vec::new(),
                icon_only: false,
                custom_icon: None,
                created_unix: Some(now + f as u64),
                updated_unix: Some(now + f as u64),
                is_bookmark_bar: false,
                children,
            });
        }
        let imported = store
            .import_tree_nodes(&trees, ROOT_OTHER_BOOKMARKS, now)
            .unwrap();
        assert_eq!(imported, 1020);
        assert!(store.node_count() >= 1024);
        assert_indexes_consistent(&store);
        snapshots.push(store.nodes.clone());

        let folders: Vec<String> = store
            .children_of(ROOT_OTHER_BOOKMARKS)
            .into_iter()
            .map(|n| n.id.clone())
            .collect();
        let f0 = folders[0].clone();
        let f1 = folders[1].clone();
        let f2 = folders[2].clone();

        // 2. add_node (append) — also create a duplicate of site0/page/1 with a nickname
        let dup_id = store
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.into(),
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: "Dup Survivor Target".into(),
                    url: Some("http://www.site0.example.org/page/1/?utm_source=test".into()),
                    nickname: None,
                    description: None,
                    tags: vec!["extra_tag".into()],
                    icon_only: false,
                    custom_icon: None,
                },
                now + 2000,
            )
            .unwrap();
        // Verify differential transaction only recorded the 1 newly inserted node
        assert_eq!(store.undo_stack.back().unwrap().entries.len(), 1);
        assert_indexes_consistent(&store);
        snapshots.push(store.nodes.clone());

        // 3. add_node (insert at position 0 in f0, shifting 50 siblings)
        let inserted_front = store
            .add_node(
                NewBookmarkNode {
                    parent_id: f0.clone(),
                    position: Some(0),
                    kind: BookmarkNodeKind::Url,
                    title: "Zebra Front Item".into(),
                    url: Some("https://front.example.org/".into()),
                    nickname: Some("front".into()),
                    description: None,
                    tags: vec!["pinned".into()],
                    icon_only: false,
                    custom_icon: None,
                },
                now + 2001,
            )
            .unwrap();
        assert_eq!(store.children_of(&f0)[0].id, inserted_front);
        assert_indexes_consistent(&store);
        snapshots.push(store.nodes.clone());

        // 4. update_node (title, url, nickname, tags) on an item in f0
        let f0_second = store.children_of(&f0)[2].id.clone(); // site0/page/1
        store
            .update_node(
                &f0_second,
                BookmarkNodeUpdate {
                    title: Some("Updated Item".into()),
                    url: None,
                    nickname: Some(Some("mergednick".into())),
                    description: Some(Some("Merged note".into())),
                    tags: Some(vec!["updated".into()]),
                    icon_only: None,
                    custom_icon: None,
                },
                now + 2002,
            )
            .unwrap();
        assert_eq!(store.undo_stack.back().unwrap().entries.len(), 1);
        assert_indexes_consistent(&store);
        snapshots.push(store.nodes.clone());

        // 5. move_node across folders (front item from f0 -> f1 at position 5)
        store.move_node(&inserted_front, &f1, 5, now + 2003).unwrap();
        assert_eq!(store.children_of(&f1)[5].id, inserted_front);
        assert_indexes_consistent(&store);
        snapshots.push(store.nodes.clone());

        // 6. move_node within same folder (f1 position 5 -> position 0)
        store.move_node(&inserted_front, &f1, 0, now + 2004).unwrap();
        assert_eq!(store.children_of(&f1)[0].id, inserted_front);
        assert_indexes_consistent(&store);
        snapshots.push(store.nodes.clone());

        // 7. sort_folder_by_name
        store.sort_folder_by_name(&f1, true).unwrap();
        assert_indexes_consistent(&store);
        snapshots.push(store.nodes.clone());

        // 8. soft_delete folder f2 (with 50 nested URLs) + single URL
        store.soft_delete(&f2, now + 2005).unwrap();
        assert!(store.is_in_trash(&f2));
        assert!(!store.has_canonical_url("https://site2.example.org/page/0"));
        assert!(store.resolve_nickname("nk2").is_none());
        assert_indexes_consistent(&store);
        snapshots.push(store.nodes.clone());

        store.soft_delete(&inserted_front, now + 2006).unwrap();
        assert!(store.is_in_trash(&inserted_front));
        assert_indexes_consistent(&store);
        snapshots.push(store.nodes.clone());

        // 9. restore_from_trash (restore inserted_front, leave f2 in trash)
        let restored_parent = store
            .restore_from_trash(&inserted_front, now + 2007)
            .unwrap();
        assert_eq!(restored_parent, f1);
        assert!(!store.is_in_trash(&inserted_front));
        assert_indexes_consistent(&store);
        snapshots.push(store.nodes.clone());

        // 10. empty_trash (permanently deletes f2 and its 50 children)
        let emptied = store.empty_trash();
        assert_eq!(emptied, 51);
        assert!(store.get_node(&f2).is_none());
        assert_indexes_consistent(&store);
        snapshots.push(store.nodes.clone());

        // 11. merge_duplicates (merges f0_second into dup_id on bookmark_bar, transferring nickname)
        let merged = store.merge_duplicates(now + 2008);
        assert_eq!(merged, 1);
        assert!(store.get_node(&dup_id).is_some());
        assert!(store.get_node(&f0_second).is_none());
        assert_eq!(
            store.resolve_nickname("mergednick").as_deref(),
            Some("http://www.site0.example.org/page/1/?utm_source=test")
        );
        assert_indexes_consistent(&store);
        snapshots.push(store.nodes.clone());

        // Full undo round-trip (twice to verify exact involution of zero-clone swap)
        let steps = snapshots.len() - 1;
        assert_eq!(store.undo_len(), steps);
        for _cycle in 0..2 {
            for step in (0..steps).rev() {
                assert!(store.undo(), "undo failed at step {}", step);
                assert_eq!(
                    store.nodes, snapshots[step],
                    "node state mismatch after undo to step {}",
                    step
                );
                assert_indexes_consistent(&store);
            }
            assert!(!store.can_undo());
            assert_eq!(store.redo_len(), steps);

            for (step, expected_nodes) in snapshots.iter().enumerate().skip(1).take(steps) {
                assert!(store.redo(), "redo failed at step {}", step);
                assert_eq!(
                    store.nodes, *expected_nodes,
                    "node state mismatch after redo to step {}",
                    step
                );
                assert_indexes_consistent(&store);
            }
            assert!(!store.can_redo());
            assert_eq!(store.undo_len(), steps);
        }
    }

    #[test]
    fn test_netscape_html_import_export_3000_bookmarks() {
        let mut html = String::with_capacity(512 * 1024);
        html.push_str(
            "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n\
             <META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n\
             <TITLE>Bookmarks</TITLE>\n<H1>Bookmarks</H1>\n<DL><p>\n",
        );
        html.push_str(
            "    <DT><H3 ADD_DATE=\"1700000000\" PERSONAL_TOOLBAR_FOLDER=\"true\">Bookmarks Bar</H3>\n\
             \x20   <DL><p>\n",
        );
        for f in 0..30usize {
            let _ = writeln!(
                html,
                "        <DT><H3 ADD_DATE=\"{}\">Category {:02}</H3>\n        <DL><p>",
                1_700_000_000 + f,
                f
            );
            for i in 0..100usize {
                let idx = f * 100 + i;
                let nick_attr = if i == 0 {
                    format!(" SHORTCUTURL=\"cat{}\"", f)
                } else {
                    String::new()
                };
                let _ = writeln!(
                    html,
                    "            <DT><A HREF=\"https://bulk{}.example.net/item/{}\" ADD_DATE=\"{}\" TAGS=\"bulk,cat{}\"{}>Bookmark #{:04}</A>",
                    f,
                    i,
                    1_700_001_000 + idx,
                    f,
                    nick_attr,
                    idx
                );
            }
            html.push_str("            <HR>\n        </DL><p>\n");
        }
        html.push_str("    </DL><p>\n</DL><p>\n");

        let mut store = BookmarksStore::new();
        let now = 1_760_000_000u64;
        let imported = store
            .import_netscape_html(&html, ROOT_OTHER_BOOKMARKS, true, now)
            .expect("import 3000 netscape bookmarks");
        // 30 folders + 3000 URLs + 30 separators = 3060 nodes
        assert_eq!(imported, 3060);
        assert_eq!(store.node_count(), 3064); // + 4 system roots
        assert_eq!(store.children_of(ROOT_BOOKMARK_BAR).len(), 30);
        assert_indexes_consistent(&store);

        assert!(store.has_canonical_url("http://www.bulk17.example.net/item/42/"));
        assert_eq!(
            store.resolve_nickname("cat29").as_deref(),
            Some("https://bulk29.example.net/item/0")
        );

        // Export Netscape HTML & re-import into a fresh store
        let exported = store.export_netscape_html_tree();
        let mut store2 = BookmarksStore::new();
        let reimported = store2
            .import_netscape_html(&exported, ROOT_OTHER_BOOKMARKS, true, now + 10)
            .expect("re-import exported 3000 netscape bookmarks");
        assert_eq!(reimported, 3060);
        assert_eq!(store2.node_count(), 3064);
        assert!(store2.has_canonical_url("https://bulk0.example.net/item/99"));
        assert_eq!(
            store2.resolve_nickname("cat15").as_deref(),
            Some("https://bulk15.example.net/item/0")
        );
        assert_indexes_consistent(&store2);

        // Export JSON tree & verify structure
        let json_tree = store.export_json_tree().expect("export json tree");
        let parsed_tree: Vec<BookmarkTreeNode> = serde_json::from_str(&json_tree).unwrap();
        assert_eq!(parsed_tree[0].children.len(), 30);
        assert_eq!(parsed_tree[0].children[0].children.len(), 101); // 100 URLs + 1 HR

        // Streaming persistence + hardlink .bak rotation & fallback recovery
        let dir = std::env::temp_dir().join(format!(
            "singularity_bm_bulk_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = store.save_to_dir(&dir).expect("first save");
        store.save_to_dir(&dir).expect("second save rotating .bak");
        assert!(backup_path_for(&path).exists());
        // Corrupt primary file and ensure .bak (distinct inode via hardlink rotation) recovers
        std::fs::write(&path, b"{corrupted").unwrap();
        let recovered = BookmarksStore::load_from_dir(&dir).expect("recover from .bak");
        assert_eq!(recovered.node_count(), 3064);
        assert!(recovered.has_canonical_url("https://bulk29.example.net/item/99"));
        assert_eq!(
            recovered.resolve_nickname("cat0").as_deref(),
            Some("https://bulk0.example.net/item/0")
        );
        assert_indexes_consistent(&recovered);
        let _ = std::fs::remove_dir_all(&dir);

        // Undo & Redo the entire 3,060-node import cleanly
        assert!(store.undo());
        assert_eq!(store.node_count(), 4);
        assert!(!store.has_canonical_url("https://bulk0.example.net/item/0"));
        assert!(store.resolve_nickname("cat0").is_none());
        assert_indexes_consistent(&store);

        assert!(store.redo());
        assert_eq!(store.node_count(), 3064);
        assert!(store.has_canonical_url("https://bulk0.example.net/item/0"));
        assert_eq!(
            store.resolve_nickname("cat0").as_deref(),
            Some("https://bulk0.example.net/item/0")
        );
        assert_indexes_consistent(&store);
    }

    #[test]
    fn test_secondary_indexes_coherence_across_mutations_trash_and_undo_redo() {
        let mut store = BookmarksStore::new();
        let now = 1_760_000_000u64;

        let folder = store
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.into(),
                    position: None,
                    kind: BookmarkNodeKind::Folder,
                    title: "Work".into(),
                    url: None,
                    nickname: None,
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                now,
            )
            .unwrap();

        let a = store
            .add_node(
                NewBookmarkNode {
                    parent_id: folder.clone(),
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: "Docs A".into(),
                    url: Some("https://docs.example.com/guide/?search=%s".into()),
                    nickname: Some("dg".into()),
                    description: None,
                    tags: vec!["docs".into()],
                    icon_only: false,
                    custom_icon: None,
                },
                now + 1,
            )
            .unwrap();

        let b = store
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_OTHER_BOOKMARKS.into(),
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: "Docs B".into(),
                    url: Some("http://www.docs.example.com/guide/?utm_medium=email&search=%s".into()),
                    nickname: Some("alt".into()),
                    description: None,
                    tags: vec!["mirror".into()],
                    icon_only: false,
                    custom_icon: None,
                },
                now + 2,
            )
            .unwrap();

        assert!(store.has_canonical_url("https://docs.example.com/guide?search=%s"));
        assert_eq!(
            store.resolve_nickname("DG rust").as_deref(),
            Some("https://docs.example.com/guide/?search=rust")
        );
        assert_eq!(store.find_duplicate_groups().len(), 1);
        assert_indexes_consistent(&store);

        // Trash parent folder containing `a`: `b` still matches canonical URL, duplicates drop to 0, `dg` hidden
        store.soft_delete(&folder, now + 3).unwrap();
        assert!(store.has_canonical_url("https://docs.example.com/guide?search=%s"));
        assert!(store.resolve_nickname("dg").is_none());
        assert_eq!(store.find_duplicate_groups().len(), 0);
        assert!(store.record_visit_by_url("https://docs.example.com/guide?search=%s", now + 4));
        assert_eq!(store.get_node(&a).unwrap().visit_count, 0);
        assert_eq!(store.get_node(&b).unwrap().visit_count, 1);
        assert_indexes_consistent(&store);

        // Trash `b` as well: neither URL nor nicknames active
        store.soft_delete(&b, now + 5).unwrap();
        assert!(!store.has_canonical_url("https://docs.example.com/guide?search=%s"));
        assert!(store.resolve_nickname("alt").is_none());
        assert!(!store.record_visit_by_url("https://docs.example.com/guide?search=%s", now + 6));
        assert_indexes_consistent(&store);

        // Undo trashing `b`, then undo trashing `folder`: duplicates & nicknames come back
        assert!(store.undo());
        assert!(store.has_canonical_url("https://docs.example.com/guide?search=%s"));
        assert!(store.resolve_nickname("alt").is_some());
        assert_eq!(store.find_duplicate_groups().len(), 0);
        assert_indexes_consistent(&store);

        assert!(store.undo());
        assert_eq!(store.find_duplicate_groups().len(), 1);
        assert!(store.resolve_nickname("dg").is_some());
        assert_indexes_consistent(&store);

        // Update URL & nickname of `b` so it is no longer a duplicate
        store
            .update_node(
                &b,
                BookmarkNodeUpdate {
                    title: None,
                    url: Some(Some("https://other.example.com/page".into())),
                    nickname: Some(Some("other".into())),
                    description: None,
                    tags: None,
                    icon_only: None,
                    custom_icon: None,
                },
                now + 7,
            )
            .unwrap();
        assert_eq!(store.find_duplicate_groups().len(), 0);
        assert!(store.has_canonical_url("https://other.example.com/page"));
        assert!(store.resolve_nickname("alt").is_none());
        assert_eq!(
            store.resolve_nickname("other").as_deref(),
            Some("https://other.example.com/page")
        );
        assert_indexes_consistent(&store);

        // Undo update: old URL & nickname restored, duplicate group reappears
        assert!(store.undo());
        assert_eq!(store.find_duplicate_groups().len(), 1);
        assert!(!store.has_canonical_url("https://other.example.com/page"));
        assert!(store.resolve_nickname("other").is_none());
        assert!(store.resolve_nickname("alt").is_some());
        assert_indexes_consistent(&store);

        // Redo update
        assert!(store.redo());
        assert_eq!(store.find_duplicate_groups().len(), 0);
        assert!(store.has_canonical_url("https://other.example.com/page"));
        assert_eq!(
            store.resolve_nickname("other").as_deref(),
            Some("https://other.example.com/page")
        );
        assert_indexes_consistent(&store);

        // Purge expired trash & undo/redo
        store.soft_delete(&b, now + 8).unwrap();
        assert_eq!(store.purge_expired_trash(1, now + 8 + 3 * 86_400), 1);
        assert!(!store.has_canonical_url("https://other.example.com/page"));
        assert!(store.resolve_nickname("other").is_none());
        assert_indexes_consistent(&store);

        assert!(store.undo()); // restores `b` into trash
        assert!(store.is_in_trash(&b));
        assert_indexes_consistent(&store);
        assert!(store.undo()); // restores `b` out of trash
        assert!(store.has_canonical_url("https://other.example.com/page"));
        assert_eq!(
            store.resolve_nickname("other").as_deref(),
            Some("https://other.example.com/page")
        );
        assert_indexes_consistent(&store);
    }

    #[test]
    fn test_unicode_accented_search_and_safari_plist_xxe_rejection() {
        let mut store = BookmarksStore::new();
        let now = 1_760_000_000u64;

        let folder_id = store
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.into(),
                    position: None,
                    kind: BookmarkNodeKind::Folder,
                    title: "Astronomie Étoilée".into(),
                    url: None,
                    nickname: None,
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                now,
            )
            .unwrap();

        let bm_id = store
            .add_node(
                NewBookmarkNode {
                    parent_id: folder_id,
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: "Étoile du Nord".into(),
                    url: Some("https://Astronomie.Example.FR/catalogue".into()),
                    nickname: Some("Éto".into()),
                    description: Some("Observation d'une étoile brillante".into()),
                    tags: vec!["Étoile".into(), "Ciel".into()],
                    icon_only: false,
                    custom_icon: None,
                },
                now + 1,
            )
            .unwrap();

        // Unicode accented case-insensitive search (title, folder:, tag:)
        for q in ["Étoile", "étoile", "ÉTOILE", "tag:Étoile", "tag:étoile"] {
            let res = store.search(q);
            assert!(
                res.iter().any(|n| n.id == bm_id),
                "expected query {:?} to match Unicode bookmark",
                q
            );
        }
        let folder_res = store.search("folder:Étoilée nord");
        assert_eq!(folder_res.len(), 1);
        assert_eq!(folder_res[0].id, bm_id);

        let folder_res_lower = store.search("folder:étoilée brill");
        assert_eq!(folder_res_lower.len(), 1);
        assert_eq!(folder_res_lower[0].id, bm_id);

        // SmartFolderRule with mixed-case domain_contains (ASCII zero-alloc slice) & Unicode tag
        let rule = SmartFolderRule {
            id: "sf-astro".into(),
            name: "Astro".into(),
            query: String::new(),
            tags: vec!["étoile".into()],
            domain_contains: Some("EXAMPLE.FR".into()),
            min_visits: None,
            created_after_unix: None,
            has_note: true,
            limit: None,
        };
        let sf_res = store.evaluate_smart_folder(&rule);
        assert_eq!(sf_res.len(), 1);
        assert_eq!(sf_res[0].id, bm_id);

        // Safari plist XXE rejection across lowercase, uppercase, and mixed-case <!entity>
        for decl in ["<!ENTITY", "<!entity", "<!EnTiTy"] {
            let xxe_xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist [
  {} xxe SYSTEM "file:///etc/passwd">
]>
<plist version="1.0"><dict></dict></plist>"#,
                decl
            );
            let res = parse_safari_bookmarks_plist_xml(&xxe_xml);
            assert!(
                matches!(res, Err(BookmarkError::InvalidImport(_))),
                "expected InvalidImport for Safari plist containing {}",
                decl
            );
        }
    }

    #[test]
    fn test_concurrent_bookmarks_save_no_corruption_or_leftover_tmp() {
        let dir = std::env::temp_dir().join(format!(
            "singularity_bm_concurrent_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(BOOKMARKS_STORE_FILENAME);

        let mut handles = Vec::new();
        for t in 0..8usize {
            let p = path.clone();
            handles.push(std::thread::spawn(move || {
                let mut store = BookmarksStore::new();
                let now = 1_760_000_000 + (t as u64) * 100;
                for i in 0..25usize {
                    store
                        .add_node(
                            NewBookmarkNode {
                                parent_id: ROOT_BOOKMARK_BAR.into(),
                                position: None,
                                kind: BookmarkNodeKind::Url,
                                title: format!("BM {}-{}", t, i),
                                url: Some(format!("https://bm-{}.example.test/{}", t, i)),
                                nickname: None,
                                description: None,
                                tags: vec!["concurrent".into()],
                                icon_only: false,
                                custom_icon: None,
                            },
                            now + i as u64,
                        )
                        .unwrap();
                    store
                        .save_to_path(&p)
                        .expect("concurrent bookmark save must not fail");
                }
            }));
        }

        for h in handles {
            h.join().expect("bookmark writer thread must not panic");
        }

        let reloaded = BookmarksStore::load_from_path(&path).expect("valid reload");
        assert_eq!(reloaded.children_of(ROOT_BOOKMARK_BAR).len(), 25);

        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "expected zero leftover .tmp files, found: {:?}",
            leftovers
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_u64_max_bookmark_id_recovery_and_safe_alloc_id() {
        let dir = std::env::temp_dir().join(format!(
            "singularity_bm_u64_max_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(BOOKMARKS_STORE_FILENAME);
        let bak_path = backup_path_for(&path);

        let mut valid = BookmarksStore::new();
        valid
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.into(),
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: "Safe Bookmark".into(),
                    url: Some("https://safe.example.test/".into()),
                    nickname: None,
                    description: None,
                    tags: vec![],
                    icon_only: false,
                    custom_icon: None,
                },
                1_760_000_000,
            )
            .unwrap();
        valid.save_to_path(&path).unwrap();
        valid.save_to_path(&path).unwrap();
        assert!(bak_path.exists());

        // Overwrite primary with forged u64::MAX next_id -> must fall back cleanly to .bak
        let forged_next_id = r#"{
            "schema_version": 1,
            "next_id": 18446744073709551615,
            "nodes": [],
            "smart_folders": []
        }"#;
        std::fs::write(&path, forged_next_id).unwrap();

        let recovered = BookmarksStore::load_from_path(&path).expect("recover from .bak");
        assert_eq!(recovered.children_of(ROOT_BOOKMARK_BAR).len(), 1);
        assert_eq!(
            recovered.children_of(ROOT_BOOKMARK_BAR)[0].title,
            "Safe Bookmark"
        );

        // Overwrite primary with forged bm_{u64::MAX} node id -> must fall back cleanly to .bak
        let forged_node_id = r#"{
            "schema_version": 1,
            "next_id": 1,
            "nodes": [{
                "id": "bm_18446744073709551615",
                "parent_id": "bookmark_bar",
                "position": 0,
                "kind": "url",
                "title": "Forged",
                "url": "https://forged.test/",
                "nickname": null,
                "description": null,
                "tags": [],
                "icon_only": false,
                "custom_icon": null,
                "created_unix": 1760000000,
                "updated_unix": 1760000000,
                "last_visited_unix": null,
                "visit_count": 0,
                "trashed_from": null,
                "trashed_unix": null
            }],
            "smart_folders": []
        }"#;
        std::fs::write(&path, forged_node_id).unwrap();

        let recovered_node =
            BookmarksStore::load_from_path(&path).expect("recover from .bak on node ID overflow");
        assert_eq!(recovered_node.children_of(ROOT_BOOKMARK_BAR).len(), 1);
        assert_eq!(
            recovered_node.children_of(ROOT_BOOKMARK_BAR)[0].title,
            "Safe Bookmark"
        );

        // In-memory alloc_id starting at u64::MAX must wrap safely without panicking
        let mut store = BookmarksStore::new();
        store.next_id = u64::MAX;
        let first_id = store.alloc_id();
        let second_id = store.alloc_id();
        assert_eq!(first_id, format!("bm_{}", u64::MAX));
        assert_eq!(second_id, "bm_1");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt02_canonicalize_bookmark_url_cow_parity_and_zero_alloc() {
        // Explicit zero-alloc assertion on canonical HTTPS URL
        assert!(matches!(
            canonicalize_bookmark_url_cow("https://github.com/rust-lang/rust"),
            Cow::Borrowed("https://github.com/rust-lang/rust")
        ));

        // Cases: (input, expected_canonical, expect_borrowed)
        let cases: &[(&str, &str, bool)] = &[
            // Empty & whitespace
            ("", "", true),
            ("   \t\n  ", "", true),
            // Already-canonical HTTPS URLs -> Cow::Borrowed
            ("https://example.com/", "https://example.com/", true),
            ("  https://example.com/  ", "https://example.com/", true),
            ("https://github.com/rust-lang/rust", "https://github.com/rust-lang/rust", true),
            ("https://github.com/Rust-Lang/Rust", "https://github.com/Rust-Lang/Rust", true),
            ("https://example.com:8080/api/v1", "https://example.com:8080/api/v1", true),
            ("https://[::1]/health", "https://[::1]/health", true),
            ("https://[::1]:8080/health", "https://[::1]:8080/health", true),
            ("https://[::1]/", "https://[::1]/", true),
            ("https://example.com./path", "https://example.com./path", true),
            ("ftp://files.example.org/pub/readme.txt", "ftp://files.example.org/pub/readme.txt", true),
            ("https://münchen.de/info", "https://münchen.de/info", true),
            // Non-canonical inputs requiring transformation -> Cow::Owned
            ("http://example.com/", "https://example.com/", false),
            ("HTTPS://example.com/", "https://example.com/", false),
            ("HTTP://EXAMPLE.COM/path", "https://example.com/path", false),
            ("https://Example.COM/Path", "https://example.com/Path", false),
            ("https://www.example.com/", "https://example.com/", false),
            ("https://WWW.www.example.com/a", "https://example.com/a", false),
            ("https://example.com", "https://example.com/", false),
            ("https://example.com/path/", "https://example.com/path", false),
            ("https://example.com/path///", "https://example.com/path", false),
            ("https://example.com///", "https://example.com/", false),
            ("https://example.com:80/a", "https://example.com/a", false),
            ("https://example.com:443/a", "https://example.com/a", false),
            ("http://www.example.com:80/", "https://example.com/", false),
            ("https://[::1]:443/health", "https://[::1]/health", false),
            ("https://[::1]:80/health", "https://[::1]/health", false),
            ("https://[::1]garbage/path", "https://[::1]/path", false),
            ("https://user@example.com/a", "https://example.com/a", false),
            ("https://user:pass@example.com:8443/a/", "https://example.com:8443/a", false),
            ("https://example.com/a#frag", "https://example.com/a", false),
            ("https://example.com/a#", "https://example.com/a", false),
            ("https://example.com/a?", "https://example.com/a", false),
            ("https://example.com/a?utm_source=1&b=2&a=1", "https://example.com/a?a=1&b=2", false),
            ("https://example.com/a?utm_source=x&fbclid=y", "https://example.com/a", false),
            ("https://example.com/a?b=2&a=1#top", "https://example.com/a?a=1&b=2", false),
            ("FTP://FILES.EXAMPLE.ORG/Pub", "ftp://files.example.org/Pub", false),
            ("about:blank", "https://about:blank/", false),
            ("example.com/docs", "https://example.com/docs", false),
            ("https://MÜnchen.de/info", "https://mÜnchen.de/info", false),
        ];

        for &(raw, expected, expect_borrowed) in cases {
            let cow = canonicalize_bookmark_url_cow(raw);
            let owned = canonicalize_bookmark_url(raw);
            assert_eq!(
                cow.as_ref(),
                expected,
                "canonicalize_bookmark_url_cow({raw:?}) mismatch"
            );
            assert_eq!(
                owned,
                cow.as_ref(),
                "canonicalize_bookmark_url({raw:?}) must match _cow"
            );
            assert_eq!(
                matches!(cow, Cow::Borrowed(_)),
                expect_borrowed,
                "unexpected Cow variant for {raw:?}: got {cow:?}"
            );

            // Idempotence: feeding a query-free canonical result back MUST be Cow::Borrowed
            if !expected.contains('?') {
                let re_cow = canonicalize_bookmark_url_cow(expected);
                assert!(
                    matches!(re_cow, Cow::Borrowed(_)),
                    "canonical output {expected:?} must take zero-alloc Cow::Borrowed path"
                );
                assert_eq!(re_cow.as_ref(), expected);
            }
        }
    }

    #[test]
    fn test_zone03_nicknames_html_parser_entities_and_trash_cycle_guard() {
        // 1. Shared nickname: first bookmark has no %s, second has %s -> must resolve second
        let mut store = BookmarksStore::new();
        store
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.into(),
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: "Docs Home".into(),
                    url: Some("https://docs.rs/".into()),
                    nickname: Some("rs".into()),
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                1000,
            )
            .unwrap();
        store
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.into(),
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: "Docs Search".into(),
                    url: Some("https://docs.rs/releases/search?query=%s".into()),
                    nickname: Some("rs".into()),
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                1001,
            )
            .unwrap();
        assert_eq!(
            store.resolve_nickname("rs serde").as_deref(),
            Some("https://docs.rs/releases/search?query=serde")
        );

        // 2. restore_from_trash rejects cycle if trashed_from points to a descendant
        let f_outer = store
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.into(),
                    position: None,
                    kind: BookmarkNodeKind::Folder,
                    title: "Outer".into(),
                    url: None,
                    nickname: None,
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                1002,
            )
            .unwrap();
        let f_inner = store
            .add_node(
                NewBookmarkNode {
                    parent_id: f_outer.clone(),
                    position: None,
                    kind: BookmarkNodeKind::Folder,
                    title: "Inner".into(),
                    url: None,
                    nickname: None,
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                1003,
            )
            .unwrap();
        store.soft_delete(&f_outer, 1004).unwrap();
        // Simulate corrupted trashed_from pointing to its own child
        store.nodes.get_mut(&f_outer).unwrap().trashed_from = Some(f_inner.clone());
        let restored_parent = store.restore_from_trash(&f_outer, 1005).unwrap();
        assert_eq!(restored_parent, ROOT_OTHER_BOOKMARKS);

        // 3. html_unescape handles bare '&' before entity and preserves malformed numeric entities
        assert_eq!(html_unescape("a=1&b=2&amp;c=3"), "a=1&b=2&c=3");
        assert_eq!(html_unescape("keep &#invalid; &amp; ok"), "keep &#invalid; & ok");

        // 4. extract_html_attr does not match attribute names inside quoted values
        let tag = r#"<A HREF="https://example.com/?x=1 tags=fake" TAGS="rust,browser">"#;
        assert_eq!(extract_html_attr(tag, "tags"), Some("rust,browser"));

        // 5. tokenize_html_loose does not duplicate text before unterminated comment/tag
        let toks = tokenize_html_loose("hello <!-- unclosed");
        let text_parts: Vec<&str> = toks
            .iter()
            .filter_map(|t| match t {
                HtmlToken::Text(s) => Some(*s),
                _ => None,
            })
            .collect();
        assert_eq!(text_parts, vec!["hello "]);
    }

    #[test]
    fn test_part15_cycle_protection_disk_sanitization_and_trash_restore_fallback() {
        let mut store = BookmarksStore::new();
        let now = 1_760_000_000;
        let root_f = store
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.into(),
                    position: None,
                    kind: BookmarkNodeKind::Folder,
                    title: "RootF".into(),
                    url: None,
                    nickname: None,
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                now,
            )
            .unwrap();
        let child_f = store
            .add_node(
                NewBookmarkNode {
                    parent_id: root_f.clone(),
                    position: None,
                    kind: BookmarkNodeKind::Folder,
                    title: "ChildF".into(),
                    url: None,
                    nickname: None,
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                now + 1,
            )
            .unwrap();
        let leaf = store
            .add_node(
                NewBookmarkNode {
                    parent_id: child_f.clone(),
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: "Leaf".into(),
                    url: Some("https://example.org/leaf".into()),
                    nickname: None,
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                now + 2,
            )
            .unwrap();

        // Moving folder into itself or descendant is strictly rejected
        assert!(matches!(
            store.move_node(&root_f, &root_f, 0, now + 3),
            Err(BookmarkError::CycleDetected(_, _))
        ));
        assert!(matches!(
            store.move_node(&root_f, &child_f, 0, now + 3),
            Err(BookmarkError::CycleDetected(_, _))
        ));

        // Moving into Trash via move_node records trashed_from, and restoring after original parent is deleted falls back to other_bookmarks
        store.move_node(&leaf, ROOT_TRASH, 0, now + 4).unwrap();
        assert!(store.is_in_trash(&leaf));
        assert_eq!(
            store.get_node(&leaf).and_then(|n| n.trashed_from.as_deref()),
            Some(child_f.as_str())
        );
        store.soft_delete(&root_f, now + 5).unwrap();
        let restored_parent = store.restore_from_trash(&leaf, now + 6).unwrap();
        assert_eq!(restored_parent, ROOT_OTHER_BOOKMARKS);
        assert!(!store.is_in_trash(&leaf));

        // Corrupted on-disk cycle is broken cleanly on load without infinite loops
        let tmp_dir = std::env::temp_dir().join(format!(
            "singularity_bm_cycle_test_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let corrupt_path = tmp_dir.join("corrupt_cycle.json");
        let corrupt_json = r#"{
            "schema_version": 1,
            "next_id": 10,
            "nodes": [
                {"id":"bm_1","parent_id":"bm_2","position":0,"kind":"folder","title":"A","created_unix":1,"updated_unix":1},
                {"id":"bm_2","parent_id":"bm_1","position":0,"kind":"folder","title":"B","created_unix":1,"updated_unix":1}
            ],
            "smart_folders": []
        }"#;
        std::fs::write(&corrupt_path, corrupt_json).unwrap();
        let loaded = BookmarksStore::load_from_path(&corrupt_path).unwrap();
        assert_eq!(
            loaded.get_node("bm_1").and_then(|n| n.parent_id.as_deref()),
            Some(ROOT_OTHER_BOOKMARKS)
        );
        assert_eq!(
            loaded.get_node("bm_2").and_then(|n| n.parent_id.as_deref()),
            Some(ROOT_OTHER_BOOKMARKS)
        );
        let _ = std::fs::remove_file(&corrupt_path);
        let _ = std::fs::remove_dir(&tmp_dir);
    }

    #[test]
    fn test_iter_active_urls_and_undo_byte_budget_cap() {
        let mut store = BookmarksStore::new();
        let now = 1_760_000_100;
        let folder = store
            .add_node(
                NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.into(),
                    position: None,
                    kind: BookmarkNodeKind::Folder,
                    title: "Work".into(),
                    url: None,
                    nickname: None,
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                now,
            )
            .unwrap();
        let keep_url = store
            .add_node(
                NewBookmarkNode {
                    parent_id: folder.clone(),
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: "Active".into(),
                    url: Some("https://active.example/".into()),
                    nickname: None,
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                now + 1,
            )
            .unwrap();
        let trash_url = store
            .add_node(
                NewBookmarkNode {
                    parent_id: folder,
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: "Trashed".into(),
                    url: Some("https://trashed.example/".into()),
                    nickname: None,
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                },
                now + 2,
            )
            .unwrap();
        store.soft_delete(&trash_url, now + 3).unwrap();

        let active_ids: Vec<&str> = store.iter_active_urls().map(|n| n.id.as_str()).collect();
        assert_eq!(active_ids, vec![keep_url.as_str()]);

        // Push large descriptions to exceed MAX_UNDO_BYTES (2 MiB) well before 100 entries.
        let big_note = "x".repeat(512 * 1024);
        for i in 0..8u64 {
            store
                .update_node(
                    &keep_url,
                    BookmarkNodeUpdate {
                        description: Some(Some(format!("{i}:{big_note}"))),
                        ..Default::default()
                    },
                    now + 10 + i,
                )
                .unwrap();
        }
        assert!(
            store.undo_bytes <= MAX_UNDO_BYTES,
            "undo_bytes {} exceeded MAX_UNDO_BYTES {}",
            store.undo_bytes,
            MAX_UNDO_BYTES
        );
        assert!(store.undo_len() < 8);
        assert!(store.undo_len() >= 1);
        assert!(store.undo());
        assert!(store.undo_bytes <= MAX_UNDO_BYTES);
    }
}
