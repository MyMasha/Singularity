//! Singularity v1.0 — Production End-User Frontend.
//! - Real-time WebGL2 3D Schwarzschild Gargantua raymarcher (512x512 tileable FBM/ridge noise + RK2 geodesic integrator)
//! - Frameless macOS Safari-inspired unified bar with three-color Apple traffic-light controls & studio Singularity logo
//! - Encrypted `%APPDATA%\.singularity` session/token manager (Google, Microsoft, GitHub, Discord, etc.)
//! - Zero-knowledge Argon2id Vault, Local WireGuard/Kill-Switch module, Bookmarks/History, Mandatory Onboarding & 2,165+ Settings
//!
//! Frontend assets are split under `crates/singularity-ui/assets/ui/` for native CSS/HTML/JS editing
//! (`node --check crates/singularity-ui/assets/ui/app.js`).
//! - In **release builds** (`#[cfg(not(debug_assertions))]`), assets are embedded byte-for-byte via
//!   `concat!(include_str!(...))` so the binary is 100% standalone.
//! - In **debug builds** (`#[cfg(debug_assertions)]`), the `load_ui_*()` functions reload assets
//!   dynamically from disk (`SINGULARITY_UI_DEV_DIR` or `CARGO_MANIFEST_DIR/assets/ui`, with clean
//!   fallbacks) so editing HTML/CSS/JS never invalidates Rust compilation of `singularity-ui`.
//!   The static compatibility handles (`SINGULARITY_UI_HTML`, `UI_STYLES_BYTES`, `UI_APP_JS_BYTES`,
//!   `UI_SHELL_HTML_TEMPLATE`, `UI_POPOVER_HTML_TEMPLATE`) cache their first read via `OnceLock`
//!   so callers requiring `&'static` references continue to compile unchanged.

#[cfg(not(debug_assertions))]
use std::borrow::Cow;

#[cfg(not(debug_assertions))]
pub const SINGULARITY_UI_HTML: &str = concat!(
    include_str!("../assets/ui/head.html"),
    include_str!("../assets/ui/styles.css"),
    include_str!("../assets/ui/body.html"),
    include_str!("../assets/ui/app.js"),
    include_str!("../assets/ui/tail.html"),
);

/// Returns the assembled Singularity UI HTML document.
///
/// In release builds this returns a zero-copy `Cow::Borrowed` slice embedded at compile time.
#[cfg(not(debug_assertions))]
#[inline]
pub fn load_ui_html() -> Cow<'static, str> {
    Cow::Borrowed(SINGULARITY_UI_HTML)
}

#[cfg(not(debug_assertions))]
pub const UI_STYLES_BYTES: &[u8] = include_bytes!("../assets/ui/styles.css");

#[cfg(not(debug_assertions))]
pub const UI_APP_JS_BYTES: &[u8] = include_bytes!("../assets/ui/app.js");

#[cfg(not(debug_assertions))]
pub const UI_SHELL_HTML_TEMPLATE: &str =
    include_str!(concat!(env!("OUT_DIR"), "/ui_shell_template.html"));

#[cfg(not(debug_assertions))]
pub const UI_POPOVER_HTML_TEMPLATE: &str =
    include_str!(concat!(env!("OUT_DIR"), "/ui_popover_template.html"));

/// Returns the stylesheet bytes for `/assets/styles.css`.
#[cfg(not(debug_assertions))]
#[inline]
pub fn load_ui_styles_bytes() -> Cow<'static, [u8]> {
    Cow::Borrowed(UI_STYLES_BYTES)
}

/// Returns the application script bytes for `/assets/app.js`.
#[cfg(not(debug_assertions))]
#[inline]
pub fn load_ui_app_js_bytes() -> Cow<'static, [u8]> {
    Cow::Borrowed(UI_APP_JS_BYTES)
}

/// Returns the externalized shell HTML template linking `/assets/styles.css` and `/assets/app.js`.
#[cfg(not(debug_assertions))]
#[inline]
pub fn load_ui_shell_html() -> Cow<'static, str> {
    Cow::Borrowed(UI_SHELL_HTML_TEMPLATE)
}

/// Returns the externalized popover HTML template linking `/assets/styles.css` and `/assets/app.js`.
#[cfg(not(debug_assertions))]
#[inline]
pub fn load_ui_popover_html() -> Cow<'static, str> {
    Cow::Borrowed(UI_POPOVER_HTML_TEMPLATE)
}

/// Fallible counterpart to [`load_ui_html`]. Always succeeds in release builds.
#[cfg(not(debug_assertions))]
#[inline]
pub fn try_load_ui_html() -> Result<Cow<'static, str>, String> {
    Ok(Cow::Borrowed(SINGULARITY_UI_HTML))
}

#[cfg(debug_assertions)]
mod dev_hot_reload {
    use std::borrow::Cow;
    use std::fmt;
    use std::ops::Deref;
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;

    const UI_ASSET_FILES: [&str; 5] = [
        "head.html",
        "styles.css",
        "body.html",
        "app.js",
        "tail.html",
    ];

    const DEV_FALLBACK_HTML: &str =
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">\
         <title>Singularity UI Dev Fallback</title></head>\
         <body style=\"background:#000;color:#fff;font-family:sans-serif;padding:24px\">\
         <h1>Singularity UI assets not found</h1>\
         <p>Set <code>SINGULARITY_UI_DEV_DIR</code> to <code>crates/singularity-ui/assets/ui</code> \
         or run from the repository checkout.</p></body></html>";

    fn has_all_ui_assets(dir: &Path) -> bool {
        UI_ASSET_FILES.iter().all(|name| dir.join(name).is_file())
    }

    fn resolve_candidate_dir(base: &Path) -> Option<PathBuf> {
        if has_all_ui_assets(base) {
            return Some(base.to_path_buf());
        }
        let nested = base.join("assets").join("ui");
        if has_all_ui_assets(&nested) {
            return Some(nested);
        }
        None
    }

    pub(super) fn read_ui_html_from_dir(dir: &Path) -> std::io::Result<String> {
        use std::io::Read;
        const MAX_PREALLOC_BYTES: usize = 16 * 1024 * 1024;
        let paths = UI_ASSET_FILES.map(|name| dir.join(name));
        let mut total_bytes = 0usize;
        for path in &paths {
            if let Ok(meta) = std::fs::metadata(path) {
                let len = usize::try_from(meta.len()).unwrap_or(MAX_PREALLOC_BYTES);
                total_bytes = total_bytes.saturating_add(len).min(MAX_PREALLOC_BYTES);
            }
        }
        let mut assembled = String::with_capacity(total_bytes);
        for path in &paths {
            let mut file = std::fs::File::open(path).map_err(|e| {
                std::io::Error::new(e.kind(), format!("failed to open {}: {}", path.display(), e))
            })?;
            file.read_to_string(&mut assembled).map_err(|e| {
                std::io::Error::new(e.kind(), format!("failed to read {}: {}", path.display(), e))
            })?;
        }
        Ok(assembled)
    }

    fn collect_candidate_dirs() -> (Vec<PathBuf>, Vec<String>) {
        let mut candidates: Vec<PathBuf> = Vec::with_capacity(5);
        let mut errors: Vec<String> = Vec::new();

        if let Ok(raw) = std::env::var("SINGULARITY_UI_DEV_DIR") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                if let Some(dir) = resolve_candidate_dir(Path::new(trimmed)) {
                    candidates.push(dir);
                } else {
                    errors.push(format!(
                        "SINGULARITY_UI_DEV_DIR={} missing required UI assets",
                        trimmed
                    ));
                }
            }
        }

        let manifest_assets = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("assets")
            .join("ui");
        if !candidates.contains(&manifest_assets) {
            candidates.push(manifest_assets);
        }

        if let Ok(cwd) = std::env::current_dir() {
            for rel in [
                cwd.join("crates")
                    .join("singularity-ui")
                    .join("assets")
                    .join("ui"),
                cwd.join("assets").join("ui"),
            ] {
                if !candidates.contains(&rel) {
                    candidates.push(rel);
                }
            }
        }

        if let Ok(exe) = std::env::current_exe() {
            if let Some(exe_dir) = exe.parent() {
                let rel = exe_dir.join("assets").join("ui");
                if !candidates.contains(&rel) {
                    candidates.push(rel);
                }
            }
        }
        (candidates, errors)
    }

    fn read_asset_bytes(name: &str) -> Result<Vec<u8>, String> {
        let (candidates, mut errors) = collect_candidate_dirs();
        for dir in &candidates {
            if !has_all_ui_assets(dir) {
                errors.push(format!("{} missing one or more required UI assets", dir.display()));
                continue;
            }
            let path = dir.join(name);
            match std::fs::read(&path) {
                Ok(bytes) => return Ok(bytes),
                Err(e) => errors.push(format!("{} ({})", path.display(), e)),
            }
        }
        Err(errors.join("; "))
    }

    fn read_asset_string(name: &str) -> Result<String, String> {
        let bytes = read_asset_bytes(name)?;
        String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in {}: {}", name, e))
    }

    fn build_head_prefix(head: &str) -> Result<String, String> {
        let base = head
            .trim_end()
            .strip_suffix("<style>")
            .ok_or_else(|| "assets/ui/head.html must end with <style>".to_string())?
            .trim_end();
        Ok(format!(
            "{base}\n<link rel=\"stylesheet\" href=\"/assets/styles.css\">"
        ))
    }

    pub fn load_ui_styles_bytes() -> Cow<'static, [u8]> {
        match read_asset_bytes("styles.css") {
            Ok(bytes) => Cow::Owned(bytes),
            Err(err) => {
                eprintln!("[singularity-ui] dev styles fallback: {}", err);
                Cow::Borrowed(b"")
            }
        }
    }

    pub fn load_ui_app_js_bytes() -> Cow<'static, [u8]> {
        match read_asset_bytes("app.js") {
            Ok(bytes) => Cow::Owned(bytes),
            Err(err) => {
                eprintln!("[singularity-ui] dev app.js fallback: {}", err);
                Cow::Borrowed(b"")
            }
        }
    }

    pub fn load_ui_shell_html() -> Cow<'static, str> {
        let built = (|| -> Result<String, String> {
            let head = read_asset_string("head.html")?;
            let body = read_asset_string("body.html")?;
            let head_prefix = build_head_prefix(&head)?;
            let body_inner = body
                .trim_start()
                .strip_prefix("</style>")
                .ok_or_else(|| "assets/ui/body.html must start with </style>".to_string())?
                .trim_end()
                .strip_suffix("<script>")
                .ok_or_else(|| "assets/ui/body.html must end with <script>".to_string())?
                .trim_end();
            Ok(format!(
                "{head_prefix}\n{body_inner}\n<script nonce=\"__CSP_NONCE__\">window.__SINGULARITY_IPC_TOKEN__=\"__SINGULARITY_IPC_TOKEN__\";</script><script nonce=\"__CSP_NONCE__\" src=\"/assets/app.js\"></script>\n</body>\n</html>\n"
            ))
        })();
        match built {
            Ok(html) => Cow::Owned(html),
            Err(err) => {
                eprintln!("[singularity-ui] dev shell template fallback: {}", err);
                Cow::Borrowed(DEV_FALLBACK_HTML)
            }
        }
    }

    pub fn load_ui_popover_html() -> Cow<'static, str> {
        let built = (|| -> Result<String, String> {
            let head = read_asset_string("head.html")?;
            let head_prefix = build_head_prefix(&head)?;
            Ok(format!(
                "{head_prefix}\n</head>\n<body class=\"popover-mode\">\n  <div id=\"floating-popover-root\" role=\"dialog\" aria-label=\"Singularity Floating Popover\"></div>\n  <div id=\"toast\" role=\"status\" aria-live=\"polite\" aria-atomic=\"true\"><span class=\"toast-msg\" id=\"toast-msg\"></span><button type=\"button\" id=\"toast-close\" class=\"toast-close-btn\" aria-label=\"Dismiss notification\" data-i18n-aria=\"btn_close\" title=\"Dismiss (Esc)\">&times;</button><span class=\"toast-progress-track\"><span class=\"toast-progress-fill\" id=\"toast-progress-fill\"></span></span></div>\n  <script nonce=\"__CSP_NONCE__\">window.__SINGULARITY_IPC_TOKEN__=\"__SINGULARITY_IPC_TOKEN__\";</script><script nonce=\"__CSP_NONCE__\" src=\"/assets/app.js\"></script>\n</body>\n</html>\n"
            ))
        })();
        match built {
            Ok(html) => Cow::Owned(html),
            Err(err) => {
                eprintln!("[singularity-ui] dev popover template fallback: {}", err);
                Cow::Borrowed(DEV_FALLBACK_HTML)
            }
        }
    }

    /// Fallible dev hot-reload loader returning an actionable error summary when no asset directory
    /// is readable.
    pub fn try_load_ui_html() -> Result<Cow<'static, str>, String> {
        let (candidates, mut errors) = collect_candidate_dirs();

        for dir in &candidates {
            match read_ui_html_from_dir(dir) {
                Ok(html) => return Ok(Cow::Owned(html)),
                Err(e) => errors.push(format!("{} ({})", dir.display(), e)),
            }
        }

        Err(errors.join("; "))
    }

    /// Loads the assembled Singularity UI HTML directly from disk on every call (dev hot-reload).
    ///
    /// Lookup order:
    /// 1. `SINGULARITY_UI_DEV_DIR` (accepts `<dir>` containing all UI assets or `<dir>/assets/ui`)
    /// 2. `CARGO_MANIFEST_DIR/assets/ui`
    /// 3. Relative fallbacks (`<cwd>/crates/singularity-ui/assets/ui`, `<cwd>/assets/ui`, `<exe_dir>/assets/ui`)
    /// 4. Safe diagnostic fallback HTML if no asset directory is readable.
    pub fn load_ui_html() -> Cow<'static, str> {
        match try_load_ui_html() {
            Ok(html) => html,
            Err(err) => {
                eprintln!("[singularity-ui] dev hot-reload fallback: {}", err);
                Cow::Borrowed(DEV_FALLBACK_HTML)
            }
        }
    }

    /// Zero-sized debug handle that dereferences to `&'static str`, keeping `SINGULARITY_UI_HTML`
    /// source-compatible with all `&str` callers and tests without embedding `assets/ui/*` via
    /// `include_str!` in debug builds. NOTE: cached on first access via `OnceLock`; use
    /// `load_ui_html()` when live per-call disk reload is needed.
    #[derive(Clone, Copy, Debug)]
    pub struct DevUiHtml;

    impl DevUiHtml {
        #[inline]
        pub fn as_str(&self) -> &'static str {
            static CACHED: OnceLock<String> = OnceLock::new();
            CACHED.get_or_init(|| load_ui_html().into_owned()).as_str()
        }
    }

    impl Deref for DevUiHtml {
        type Target = str;

        #[inline]
        fn deref(&self) -> &Self::Target {
            self.as_str()
        }
    }

    impl AsRef<str> for DevUiHtml {
        #[inline]
        fn as_ref(&self) -> &str {
            self.as_str()
        }
    }

    impl AsRef<[u8]> for DevUiHtml {
        #[inline]
        fn as_ref(&self) -> &[u8] {
            self.as_str().as_bytes()
        }
    }

    impl fmt::Display for DevUiHtml {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.as_str())
        }
    }

    impl PartialEq<str> for DevUiHtml {
        #[inline]
        fn eq(&self, other: &str) -> bool {
            self.as_str() == other
        }
    }

    impl PartialEq<&str> for DevUiHtml {
        #[inline]
        fn eq(&self, other: &&str) -> bool {
            self.as_str() == *other
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub struct DevUiStylesBytes;

    impl DevUiStylesBytes {
        #[inline]
        pub fn as_bytes(&self) -> &'static [u8] {
            static CACHED: OnceLock<Vec<u8>> = OnceLock::new();
            CACHED
                .get_or_init(|| load_ui_styles_bytes().into_owned())
                .as_slice()
        }
    }

    impl Deref for DevUiStylesBytes {
        type Target = [u8];

        #[inline]
        fn deref(&self) -> &Self::Target {
            self.as_bytes()
        }
    }

    impl AsRef<[u8]> for DevUiStylesBytes {
        #[inline]
        fn as_ref(&self) -> &[u8] {
            self.as_bytes()
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub struct DevUiAppJsBytes;

    impl DevUiAppJsBytes {
        #[inline]
        pub fn as_bytes(&self) -> &'static [u8] {
            static CACHED: OnceLock<Vec<u8>> = OnceLock::new();
            CACHED
                .get_or_init(|| load_ui_app_js_bytes().into_owned())
                .as_slice()
        }
    }

    impl Deref for DevUiAppJsBytes {
        type Target = [u8];

        #[inline]
        fn deref(&self) -> &Self::Target {
            self.as_bytes()
        }
    }

    impl AsRef<[u8]> for DevUiAppJsBytes {
        #[inline]
        fn as_ref(&self) -> &[u8] {
            self.as_bytes()
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub struct DevUiShellHtmlTemplate;

    impl DevUiShellHtmlTemplate {
        #[inline]
        pub fn as_str(&self) -> &'static str {
            static CACHED: OnceLock<String> = OnceLock::new();
            CACHED
                .get_or_init(|| load_ui_shell_html().into_owned())
                .as_str()
        }
    }

    impl Deref for DevUiShellHtmlTemplate {
        type Target = str;

        #[inline]
        fn deref(&self) -> &Self::Target {
            self.as_str()
        }
    }

    impl AsRef<str> for DevUiShellHtmlTemplate {
        #[inline]
        fn as_ref(&self) -> &str {
            self.as_str()
        }
    }

    impl AsRef<[u8]> for DevUiShellHtmlTemplate {
        #[inline]
        fn as_ref(&self) -> &[u8] {
            self.as_str().as_bytes()
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub struct DevUiPopoverHtmlTemplate;

    impl DevUiPopoverHtmlTemplate {
        #[inline]
        pub fn as_str(&self) -> &'static str {
            static CACHED: OnceLock<String> = OnceLock::new();
            CACHED
                .get_or_init(|| load_ui_popover_html().into_owned())
                .as_str()
        }
    }

    impl Deref for DevUiPopoverHtmlTemplate {
        type Target = str;

        #[inline]
        fn deref(&self) -> &Self::Target {
            self.as_str()
        }
    }

    impl AsRef<str> for DevUiPopoverHtmlTemplate {
        #[inline]
        fn as_ref(&self) -> &str {
            self.as_str()
        }
    }

    impl AsRef<[u8]> for DevUiPopoverHtmlTemplate {
        #[inline]
        fn as_ref(&self) -> &[u8] {
            self.as_str().as_bytes()
        }
    }
}

#[cfg(debug_assertions)]
pub use dev_hot_reload::{
    load_ui_app_js_bytes, load_ui_html, load_ui_popover_html, load_ui_shell_html,
    load_ui_styles_bytes, try_load_ui_html, DevUiAppJsBytes, DevUiHtml, DevUiPopoverHtmlTemplate,
    DevUiShellHtmlTemplate, DevUiStylesBytes,
};

#[cfg(debug_assertions)]
pub const SINGULARITY_UI_HTML: &DevUiHtml = &DevUiHtml;

#[cfg(debug_assertions)]
pub const UI_STYLES_BYTES: &DevUiStylesBytes = &DevUiStylesBytes;

#[cfg(debug_assertions)]
pub const UI_APP_JS_BYTES: &DevUiAppJsBytes = &DevUiAppJsBytes;

#[cfg(debug_assertions)]
pub const UI_SHELL_HTML_TEMPLATE: &DevUiShellHtmlTemplate = &DevUiShellHtmlTemplate;

#[cfg(debug_assertions)]
pub const UI_POPOVER_HTML_TEMPLATE: &DevUiPopoverHtmlTemplate = &DevUiPopoverHtmlTemplate;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_html_loads_and_preserves_str_compat() {
        let html_ref: &str = SINGULARITY_UI_HTML;
        let loaded = load_ui_html();
        assert!(html_ref.starts_with("<!DOCTYPE html>"));
        assert!(html_ref.contains("__SINGULARITY_IPC_TOKEN__"));
        assert_eq!(html_ref, loaded.as_ref());
    }

    #[cfg(debug_assertions)]
    #[test]
    fn dev_hot_reload_reads_updated_files_from_disk() {
        let tmp = std::env::temp_dir().join(format!(
            "singularity_ui_hot_reload_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("create temp ui dir");
        std::fs::write(tmp.join("head.html"), "<h1>").unwrap();
        std::fs::write(tmp.join("styles.css"), "a").unwrap();
        std::fs::write(tmp.join("body.html"), "v1").unwrap();
        std::fs::write(tmp.join("app.js"), "b").unwrap();
        std::fs::write(tmp.join("tail.html"), "</h1>").unwrap();

        let first = dev_hot_reload::read_ui_html_from_dir(&tmp).expect("read v1");
        assert_eq!(first, "<h1>av1b</h1>");

        std::fs::write(tmp.join("body.html"), "v2-hot").unwrap();
        let second = dev_hot_reload::read_ui_html_from_dir(&tmp).expect("read v2");
        assert_eq!(second, "<h1>av2-hotb</h1>");

        // Missing asset reports exact filename in error
        std::fs::remove_file(tmp.join("app.js")).unwrap();
        let missing_err = dev_hot_reload::read_ui_html_from_dir(&tmp)
            .expect_err("missing app.js must error");
        assert!(missing_err.to_string().contains("app.js"));

        // Invalid UTF-8 asset reports exact filename in error
        std::fs::write(tmp.join("app.js"), [0xffu8, 0xfe]).unwrap();
        let utf8_err = dev_hot_reload::read_ui_html_from_dir(&tmp)
            .expect_err("invalid utf8 must error");
        assert!(utf8_err.to_string().contains("app.js"));

        assert!(try_load_ui_html().is_ok());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
