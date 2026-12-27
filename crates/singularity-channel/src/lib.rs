//! Release channel of this build, and every machine-wide name the channel owns.
//!
//! The workspace version decides: a pre-release version (`3.1.0-beta.1`) is a BETA build. The two
//! channels are installed side by side, so they never share a profile, an install folder, a
//! registry entry or an update. A Chromium profile opened by a newer engine cannot be opened again
//! by an older one, which is why the profiles in particular must stay apart.

use std::borrow::Cow;

pub const IS_BETA: bool = !env!("CARGO_PKG_VERSION_PRE").is_empty();

const fn pick(stable: &'static str, beta: &'static str) -> &'static str {
    if IS_BETA {
        beta
    } else {
        stable
    }
}

pub const CHANNEL: &str = pick("stable", "beta");
pub const PRODUCT_NAME: &str = pick("Singularity", "Singularity BETA");
pub const BROWSER_NAME: &str = pick(STABLE_BROWSER_NAME, BETA_BROWSER_NAME);
/// Folder below `%APPDATA%` (or `~`) holding the user profile.
pub const PROFILE_DIR_NAME: &str = pick(".singularity", ".singularity-beta");
/// Folder below `%LOCALAPPDATA%\Programs`, and below `%LOCALAPPDATA%` for helper programs.
pub const INSTALL_DIR_NAME: &str = pick(STABLE_INSTALL_DIR_NAME, "Singularity-BETA");
pub const SHORTCUT_FILE_NAME: &str = pick("Singularity.lnk", "Singularity BETA.lnk");
pub const UNINSTALL_SUBKEY: &str = pick(
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Singularity",
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Singularity-BETA",
);

pub const APP_REG_NAME: &str = pick("SingularityBrowser", "SingularityBrowserBeta");
pub const PROG_ID_URL: &str = pick("SingularityURL", "SingularityBetaURL");
pub const PROG_ID_HTML: &str = pick("SingularityHTML", "SingularityBetaHTML");
pub const PROG_ID_PDF: &str = pick("SingularityPDF", "SingularityBetaPDF");
pub const CAPABILITIES_SUBKEY: &str = pick(
    r"Software\Clients\StartMenuInternet\SingularityBrowser\Capabilities",
    r"Software\Clients\StartMenuInternet\SingularityBrowserBeta\Capabilities",
);

/// GitHub endpoint listing what this channel may update to. `latest` never returns a pre-release,
/// so the BETA reads the list and keeps its own versions.
pub const RELEASES_API_URL: &str = pick(
    "https://api.github.com/repos/MyMasha/Singularity/releases/latest",
    "https://api.github.com/repos/MyMasha/Singularity/releases?per_page=30",
);
pub const RELEASES_API_MAX_BYTES: usize = if IS_BETA { 2 * 1024 * 1024 } else { 512 * 1024 };

const STABLE_BROWSER_NAME: &str = "Singularity Browser";
const BETA_BROWSER_NAME: &str = "Singularity BETA";
pub const STABLE_INSTALL_DIR_NAME: &str = "Singularity";

/// Names shared by both columns: what stable writes, and what the BETA writes instead.
const RENAMED: &[(&str, &str)] = &[
    ("SingularityBrowser", "SingularityBrowserBeta"),
    ("SingularityURL", "SingularityBetaURL"),
    ("SingularityHTML", "SingularityBetaHTML"),
    ("SingularityPDF", "SingularityBetaPDF"),
    ("Singularity.Browser", "Singularity.Browser.Beta"),
    (STABLE_BROWSER_NAME, BETA_BROWSER_NAME),
];

/// Keys named after the executable or the `singularity:` scheme. Only one program can own them, so
/// they stay with stable: the BETA neither writes nor deletes them.
const STABLE_ONLY_KEYS: &[&str] = &[
    r"Software\Classes\singularity",
    r"Software\Classes\Applications\singularity.exe",
    r"Software\Microsoft\Windows\CurrentVersion\App Paths\singularity.exe",
];

fn renamed(name: &str) -> Option<&'static str> {
    RENAMED.iter().find(|(stable, _)| *stable == name).map(|(_, beta)| *beta)
}

fn key_for(beta: bool, key: &str) -> Option<Cow<'_, str>> {
    if !beta {
        return Some(Cow::Borrowed(key));
    }
    let owned_by_stable = STABLE_ONLY_KEYS.iter().any(|owned| {
        key.get(..owned.len()).is_some_and(|head| head.eq_ignore_ascii_case(owned))
            && matches!(key.as_bytes().get(owned.len()), None | Some(b'\\'))
    });
    if owned_by_stable {
        return None;
    }
    if !key.split('\\').any(|part| renamed(part).is_some()) {
        return Some(Cow::Borrowed(key));
    }
    let parts: Vec<&str> = key.split('\\').map(|part| renamed(part).unwrap_or(part)).collect();
    Some(Cow::Owned(parts.join("\\")))
}

fn text_for(beta: bool, text: &str) -> Cow<'_, str> {
    if !beta {
        return Cow::Borrowed(text);
    }
    if let Some(name) = renamed(text) {
        return Cow::Borrowed(name);
    }
    if text.starts_with(r"Software\Clients\StartMenuInternet\") {
        return key_for(beta, text).unwrap_or(Cow::Borrowed(text));
    }
    Cow::Borrowed(text)
}

/// Registry key this channel must use where stable uses `key`, or `None` when it must not touch it.
pub fn registry_key(key: &str) -> Option<Cow<'_, str>> {
    key_for(IS_BETA, key)
}

/// Registry value name or data this channel must use where stable uses `text`.
pub fn registry_text(text: &str) -> Cow<'_, str> {
    text_for(IS_BETA, text)
}

/// True for a pre-release tag such as `v3.1.0-beta.1`.
pub fn is_beta_tag(tag: &str) -> bool {
    let version = tag.trim().trim_start_matches('v');
    let version = version.split('+').next().unwrap_or(version);
    version.split_once('-').is_some_and(|(_, pre)| !pre.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_keeps_every_name_it_already_uses() {
        for key in STABLE_ONLY_KEYS.iter().copied().chain([
            r"Software\Classes\SingularityHTML\shell\open\command",
            r"Software\RegisteredApplications",
        ]) {
            assert_eq!(key_for(false, key).as_deref(), Some(key));
        }
        assert_eq!(text_for(false, "SingularityHTML"), "SingularityHTML");
    }

    #[test]
    fn beta_never_touches_a_key_owned_by_stable() {
        for key in STABLE_ONLY_KEYS {
            assert_eq!(key_for(true, key), None);
            assert_eq!(key_for(true, &format!(r"{key}\shell\open\command")), None);
            assert_eq!(key_for(true, &key.to_uppercase()), None);
        }
        for (stable, beta) in RENAMED {
            assert_ne!(stable, beta);
            let key = format!(r"Software\Classes\{stable}\DefaultIcon");
            let mapped = key_for(true, &key).expect("renamed, not refused").into_owned();
            assert_eq!(mapped, format!(r"Software\Classes\{beta}\DefaultIcon"));
            // Already renamed names must stay as they are.
            assert_eq!(key_for(true, &mapped).as_deref(), Some(mapped.as_str()));
            assert_eq!(text_for(true, stable), *beta);
            assert_eq!(text_for(true, beta), *beta);
        }
    }

    #[test]
    fn beta_leaves_unrelated_keys_and_program_paths_alone() {
        let ext = r"Software\Classes\.html\OpenWithProgids";
        assert_eq!(key_for(true, ext).as_deref(), Some(ext));
        let command = r#""C:\Apps\SingularityHTML\singularity.exe" -- "%1""#;
        assert_eq!(text_for(true, command), command);
        assert_eq!(
            text_for(true, r"Software\Clients\StartMenuInternet\SingularityBrowser\Capabilities"),
            r"Software\Clients\StartMenuInternet\SingularityBrowserBeta\Capabilities"
        );
    }

    #[test]
    fn constants_follow_the_workspace_version() {
        assert_eq!(IS_BETA, is_beta_tag(env!("CARGO_PKG_VERSION")));
        assert_eq!(CHANNEL == "beta", IS_BETA);
        for (used, stable) in [
            (PROFILE_DIR_NAME, ".singularity"),
            (INSTALL_DIR_NAME, STABLE_INSTALL_DIR_NAME),
            (SHORTCUT_FILE_NAME, "Singularity.lnk"),
            (APP_REG_NAME, "SingularityBrowser"),
            (PROG_ID_HTML, "SingularityHTML"),
            (PROG_ID_PDF, "SingularityPDF"),
            (PROG_ID_URL, "SingularityURL"),
        ] {
            assert_eq!(used != stable, IS_BETA, "{used}");
        }
        assert_eq!(registry_key(r"Software\Classes\singularity").is_none(), IS_BETA);
        assert_eq!(registry_text("SingularityBrowser"), APP_REG_NAME);
    }

    #[test]
    fn beta_tags_are_recognised() {
        assert!(is_beta_tag("v3.1.0-beta.1"));
        assert!(!is_beta_tag("v3.1.0"));
        assert!(!is_beta_tag("v3.1.0+build-7"));
        assert!(!is_beta_tag("v3.1.0-"));
    }
}
