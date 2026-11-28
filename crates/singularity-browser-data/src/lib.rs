//! `singularity-browser-data` — Pure, platform-agnostic browser data stores and engines:
//! bookmarks, browsing history, profiles/workspaces, omnibox, page tools, keybinds,
//! userscripts, PWA registry, browser importer, internal pages, Vim modal engine,
//! custom cursor engine, theme manifest, and WGSL shaders.

pub mod bookmarks_store;
pub mod browser_import;
pub mod cursor;
pub mod history_store;
pub mod internal_pages;
pub mod keybinds;
pub mod omnibox;
pub mod page_tools;
pub mod profiles;
pub mod pwa;
pub mod shaders;
pub mod theme;
pub mod userscripts;
pub mod vim;

pub use bookmarks_store::{BookmarkNode, BookmarkNodeKind, BookmarksStore, SmartFolderRule};
pub use browser_import::{
    parse_chromium_bookmarks, parse_chromium_snss_session, parse_firefox_bookmarks_lz4,
    parse_firefox_session, scan_installed_browsers, DetectedBrowserInfo, ImportedBookmark,
    ImportedTab,
};
pub use cursor::{CursorAssetFormat, CursorFormatError, CursorTrailSample, CustomCursorEngine};
pub use history_store::{HistoryJourney, HistoryRetentionPolicy, HistoryStore, VisitTransitionType};
pub use internal_pages::{
    normalize_internal_url, render_internal_page_html, InternalPageContext, InternalPageSpec,
    INTERNAL_PAGE_REGISTRY,
};
pub use keybinds::{
    CommandChainStore, CommandRegistry, KeymapPreset, KeymapTable, MouseGestureRecognizer,
    MruTabCycler,
};
pub use omnibox::{
    evaluate_instant_answer, generate_qr_svg, FxRatesCache, OmniboxEngine, OmniboxScope,
    SearchEngineEntry, SearchEngineRegistry,
};
pub use page_tools::{
    build_text_fragment_url, compute_line_diff, format_smart_copy, render_safe_markdown_html,
    CollectionsStore, NotesStore, PdfAnnotationStore, ReaderModeExtractor, ReadingListStore,
};
pub use profiles::{
    ContainerRegistry, ContainerTabProfile, CustomizationStore, PermissionDecision, PermissionKind,
    ProfileRegistry, SitePermissionsStore, WorkspaceSessionStore,
};
pub use pwa::{InstalledPwa, PwaRegistry, WebAppManifest};
pub use shaders::{BLACK_HOLE_LENSING_WGSL_SHADER, CURSOR_ACCRETION_TRAIL_WGSL_SHADER};
pub use theme::{
    ReaderThemePreset, SingularityThemeManifest, TabBarPlacement, ThemeColorScheme, UiDensity,
    WindowBackdropMaterial, ACCRETION_CYAN, ACCRETION_VIOLET, OBSIDIAN_BORDER, OLED_PURE_BLACK,
};
pub use userscripts::{UserScriptMeta, UserScriptRecord, UserscriptManager};
pub use vim::{LinkHintBadge, VimAction, VimModalEngine, VimMode};
