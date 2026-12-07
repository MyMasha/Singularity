//! `singularity-browser-data` — Umbrella re-export crate for Singularity Browser's
//! pure, platform-agnostic data stores and engines, decomposed into 4 parallelizable
//! workspace crates (`singularity-browser-stores`, `singularity-omnibox`,
//! `singularity-page-tools`, `singularity-browser-extras`) for maximum compilation
//! parallelism while preserving 100% API backwards compatibility.
//!
//! # Re-exported Subsystems
//! - **Stores** (`singularity-browser-stores`): [`bookmarks_store`], [`browser_import`],
//!   [`history_store`], [`profiles`].
//! - **Omnibox** (`singularity-omnibox`): [`omnibox`].
//! - **Page Tools** (`singularity-page-tools`): [`internal_pages`], [`page_tools`], [`html_escape`].
//! - **Browser Extras** (`singularity-browser-extras`): [`appearance`], [`cursor`],
//!   [`keybinds`], [`pwa`], [`shaders`], [`theme`], [`userscripts`], [`vim`].

pub use singularity_browser_extras::{
    appearance, cursor, keybinds, pwa, shaders, theme, userscripts, vim,
};
pub use singularity_browser_stores::{bookmarks_store, browser_import, history_store, profiles};
pub use singularity_omnibox::omnibox;
pub use singularity_page_tools::{html_escape, internal_pages, page_tools};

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facade_reexports_are_accessible() {
        assert_eq!(OLED_PURE_BLACK, "#000000");
        assert!(!INTERNAL_PAGE_REGISTRY.is_empty());
        assert!(!BLACK_HOLE_LENSING_WGSL_SHADER.is_empty());
        assert_eq!(html_escape("<script>&\"'"), "&lt;script&gt;&amp;&quot;&#39;");
        assert_eq!(VimModalEngine::default().mode, VimMode::Normal);
    }
}
