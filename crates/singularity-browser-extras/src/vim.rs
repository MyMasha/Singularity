//! Native Rust Vimium-Style Modal Keyboard Navigation Engine.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VimMode {
    Normal,
    InsertPassThrough,
    LinkHintOverlay { open_in_new_tab: bool, typed_prefix: String },
    CommandPrompt { buffer: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkHintBadge {
    pub label: String,
    pub target_url: String,
    pub x_px: u32,
    pub y_px: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VimAction {
    NoOp,
    ScrollVerticalPx(i32),
    ScrollToTop,
    ScrollToBottom,
    EnterLinkHintMode { new_tab: bool },
    EnterYankLinkHintMode,
    ActivateLinkUrl { url: String, new_tab: bool },
    YankLinkUrl { url: String },
    NextTab,
    PreviousTab,
    CloseCurrentTab,
    ReopenClosedTab,
    DuplicateCurrentTab,
    OpenNewTab,
    FocusOmnibox,
    FocusFirstInput,
    HistoryBack,
    HistoryForward,
    YankCurrentUrl,
    OpenClipboardUrl { new_tab: bool },
    EnterFindMode,
    FindNext,
    FindPrev,
    EnterInsertMode,
    EnterCommandPrompt,
    ExecuteCommand(String),
    FreezeActiveTab,
    ToggleMullvadQuickHop,
}

/// Processes modal Vim key chords and generates home-row GPU link hint overlays.
pub struct VimModalEngine {
    pub mode: VimMode,
    pub pending_g_chord: bool,
    pub pending_y_chord: bool,
    pub pending_z_chord: bool,
    pub active_hints: Vec<LinkHintBadge>,
    pub hint_yank_only: bool,
    pub excluded_domains: Vec<String>,
}

impl Default for VimModalEngine {
    fn default() -> Self {
        Self {
            mode: VimMode::Normal,
            pending_g_chord: false,
            pending_y_chord: false,
            pending_z_chord: false,
            active_hints: Vec::new(),
            hint_yank_only: false,
            excluded_domains: vec![
                "mail.google.com".into(),
                "docs.google.com".into(),
                "figma.com".into(),
                "notion.so".into(),
            ],
        }
    }
}

impl VimModalEngine {
    /// Returns true if Vim modal shortcuts should pass through to the web app on `host`.
    pub fn is_domain_excluded(&self, host: &str) -> bool {
        let host = host.trim().trim_end_matches('.');
        if host.is_empty() {
            return false;
        }
        self.excluded_domains.iter().any(|rule| {
            let r = rule.trim().trim_end_matches('.');
            if r.is_empty() {
                return false;
            }
            host.eq_ignore_ascii_case(r)
                || host
                    .len()
                    .checked_sub(r.len().saturating_add(1))
                    .is_some_and(|dot_idx| {
                        host.as_bytes()[dot_idx] == b'.'
                            && host.as_bytes()[dot_idx + 1..].eq_ignore_ascii_case(r.as_bytes())
                    })
        })
    }

    pub fn set_excluded_domains_csv(&mut self, csv: &str) {
        let mut out: Vec<String> = Vec::new();
        for part in csv.split([',', ';', '\n']) {
            let norm = part.trim().trim_end_matches('.').to_ascii_lowercase();
            if !norm.is_empty() && !out.contains(&norm) {
                out.push(norm);
            }
        }
        self.excluded_domains = out;
    }

    /// Generates unique prefix-free home-row link hint labels (`s`, `a`, ..., `sa`, `sd`, ..., `ssa`..., `sssa`...)
    /// scaling cleanly up to `14^4 = 38,416` links with zero overflow or truncation on dense pages.
    pub fn generate_home_row_hints(&mut self, links: &[(String, u32, u32)]) -> &[LinkHintBadge] {
        const ALPHABET: &[u8] = b"sadfjklewcmpgh";
        const BASE: usize = ALPHABET.len();
        const MAX_WIDTH: usize = 4;
        const MAX_HINTS: usize = BASE * BASE * BASE * BASE;

        self.active_hints.clear();
        if links.is_empty() {
            return &self.active_hints;
        }
        let count = links.len().min(MAX_HINTS);
        self.active_hints.reserve(count);

        let width = if count <= BASE {
            1
        } else if count <= BASE * BASE {
            2
        } else if count <= BASE * BASE * BASE {
            3
        } else {
            MAX_WIDTH
        };

        for (idx, (url, x, y)) in links.iter().take(count).enumerate() {
            let mut rem = idx;
            let mut buf = [b's'; MAX_WIDTH];
            for pos in (0..width).rev() {
                buf[pos] = ALPHABET[rem % BASE];
                rem /= BASE;
            }
            // ALPHABET is pure ASCII, so `buf[..width]` is always valid UTF-8.
            let label = std::str::from_utf8(&buf[..width])
                .unwrap_or_default()
                .to_owned();
            self.active_hints.push(LinkHintBadge {
                label,
                target_url: url.clone(),
                x_px: *x,
                y_px: *y,
            });
        }

        &self.active_hints
    }

    pub fn handle_key_press(&mut self, key: &str) -> VimAction {
        match &mut self.mode {
            VimMode::Normal => {
                if self.pending_g_chord {
                    self.pending_g_chord = false;
                    return match key {
                        "g" => VimAction::ScrollToTop,
                        "i" => VimAction::FocusFirstInput,
                        _ => VimAction::NoOp,
                    };
                }
                if self.pending_y_chord {
                    self.pending_y_chord = false;
                    return match key {
                        "y" => VimAction::YankCurrentUrl,
                        "t" => VimAction::DuplicateCurrentTab,
                        "f" => {
                            self.hint_yank_only = true;
                            self.mode = VimMode::LinkHintOverlay {
                                open_in_new_tab: false,
                                typed_prefix: String::new(),
                            };
                            VimAction::EnterYankLinkHintMode
                        }
                        _ => VimAction::NoOp,
                    };
                }
                if self.pending_z_chord {
                    self.pending_z_chord = false;
                    return match key {
                        "f" => VimAction::FreezeActiveTab,
                        _ => VimAction::NoOp,
                    };
                }
                match key {
                    "j" => VimAction::ScrollVerticalPx(90),
                    "k" => VimAction::ScrollVerticalPx(-90),
                    "d" => VimAction::ScrollVerticalPx(450),
                    "u" => VimAction::ScrollVerticalPx(-450),
                    "g" => {
                        self.pending_g_chord = true;
                        VimAction::NoOp
                    }
                    "y" => {
                        self.pending_y_chord = true;
                        VimAction::NoOp
                    }
                    "z" => {
                        self.pending_z_chord = true;
                        VimAction::NoOp
                    }
                    "G" => VimAction::ScrollToBottom,
                    "f" => {
                        self.hint_yank_only = false;
                        self.mode = VimMode::LinkHintOverlay {
                            open_in_new_tab: false,
                            typed_prefix: String::new(),
                        };
                        VimAction::EnterLinkHintMode { new_tab: false }
                    }
                    "F" => {
                        self.hint_yank_only = false;
                        self.mode = VimMode::LinkHintOverlay {
                            open_in_new_tab: true,
                            typed_prefix: String::new(),
                        };
                        VimAction::EnterLinkHintMode { new_tab: true }
                    }
                    "H" => VimAction::HistoryBack,
                    "L" => VimAction::HistoryForward,
                    "J" => VimAction::PreviousTab,
                    "K" => VimAction::NextTab,
                    "x" => VimAction::CloseCurrentTab,
                    "X" => VimAction::ReopenClosedTab,
                    "t" => VimAction::OpenNewTab,
                    "o" => VimAction::FocusOmnibox,
                    "p" => VimAction::OpenClipboardUrl { new_tab: false },
                    "P" => VimAction::OpenClipboardUrl { new_tab: true },
                    "/" => VimAction::EnterFindMode,
                    "n" => VimAction::FindNext,
                    "N" => VimAction::FindPrev,
                    "i" => {
                        self.mode = VimMode::InsertPassThrough;
                        VimAction::EnterInsertMode
                    }
                    ":" => {
                        self.mode = VimMode::CommandPrompt {
                            buffer: String::new(),
                        };
                        VimAction::EnterCommandPrompt
                    }
                    "M" => VimAction::ToggleMullvadQuickHop,
                    _ => VimAction::NoOp,
                }
            }
            VimMode::LinkHintOverlay {
                open_in_new_tab,
                typed_prefix,
            } => {
                if key == "Escape" {
                    self.mode = VimMode::Normal;
                    self.hint_yank_only = false;
                    return VimAction::NoOp;
                }
                if key == "Backspace" {
                    typed_prefix.pop();
                    return VimAction::NoOp;
                }
                let mut chars = key.chars();
                let (Some(ch), None) = (chars.next(), chars.next()) else {
                    return VimAction::NoOp;
                };
                if ch.is_control() {
                    return VimAction::NoOp;
                }
                typed_prefix.push(ch.to_ascii_lowercase());
                let new_tab = *open_in_new_tab;

                if let Some(target_url) = self
                    .active_hints
                    .iter()
                    .find(|h| h.label == *typed_prefix)
                    .map(|h| h.target_url.clone())
                {
                    let yank_only = self.hint_yank_only;
                    self.hint_yank_only = false;
                    self.mode = VimMode::Normal;
                    return if yank_only {
                        VimAction::YankLinkUrl { url: target_url }
                    } else {
                        VimAction::ActivateLinkUrl {
                            url: target_url,
                            new_tab,
                        }
                    };
                }
                // Cancel overlay cleanly if no remaining hint starts with typed_prefix
                if !self
                    .active_hints
                    .iter()
                    .any(|h| h.label.starts_with(typed_prefix.as_str()))
                {
                    self.mode = VimMode::Normal;
                    self.hint_yank_only = false;
                }
                VimAction::NoOp
            }
            VimMode::InsertPassThrough => {
                if key == "Escape" {
                    self.mode = VimMode::Normal;
                }
                VimAction::NoOp
            }
            VimMode::CommandPrompt { buffer } => {
                if key == "Escape" {
                    self.mode = VimMode::Normal;
                    return VimAction::NoOp;
                }
                if key == "Backspace" {
                    buffer.pop();
                    return VimAction::NoOp;
                }
                if key == "Enter" {
                    let cmd = buffer.trim().to_string();
                    self.mode = VimMode::Normal;
                    return if cmd.is_empty() {
                        VimAction::NoOp
                    } else {
                        VimAction::ExecuteCommand(cmd)
                    };
                }
                let mut chars = key.chars();
                if let (Some(ch), None) = (chars.next(), chars.next()) {
                    if !ch.is_control() && buffer.len() < 512 {
                        buffer.push(ch);
                    }
                }
                VimAction::NoOp
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_domain_excluded_handles_trailing_fqdn_dots() {
        let engine = VimModalEngine::default();
        assert!(engine.is_domain_excluded("mail.google.com"));
        assert!(engine.is_domain_excluded("mail.google.com."));
        assert!(engine.is_domain_excluded("sub.figma.com."));
        assert!(!engine.is_domain_excluded("notfigma.com."));
        assert!(!engine.is_domain_excluded("..."));
    }

    #[test]
    fn test_vim_hints_scale_past_702_and_2744_links_without_overflow() {
        let mut engine = VimModalEngine::default();
        // >702 links (width=3)
        let links_800: Vec<(String, u32, u32)> = (0..800u32)
            .map(|i| (format!("https://example.org/{}", i), i, i))
            .collect();
        let hints_800 = engine.generate_home_row_hints(&links_800);
        assert_eq!(hints_800.len(), 800);
        let uniq_800: std::collections::HashSet<&str> =
            hints_800.iter().map(|h| h.label.as_str()).collect();
        assert_eq!(uniq_800.len(), 800);
        assert!(hints_800.iter().all(|h| h.label.len() == 3));

        // >2744 links (width=4, up to 38,416)
        let links_3000: Vec<(String, u32, u32)> = (0..3000u32)
            .map(|i| (format!("https://dense.example.org/{}", i), i, i))
            .collect();
        let hints_3000 = engine.generate_home_row_hints(&links_3000);
        assert_eq!(hints_3000.len(), 3000);
        let uniq_3000: std::collections::HashSet<&str> =
            hints_3000.iter().map(|h| h.label.as_str()).collect();
        assert_eq!(uniq_3000.len(), 3000);
        assert!(hints_3000.iter().all(|h| h.label.len() == 4));

        // Uppercase key right after Shift+F still activates lowercase hint
        engine.generate_home_row_hints(&[("https://target.example".into(), 10, 20)]);
        assert_eq!(
            engine.handle_key_press("F"),
            VimAction::EnterLinkHintMode { new_tab: true }
        );
        assert_eq!(
            engine.handle_key_press("S"),
            VimAction::ActivateLinkUrl {
                url: "https://target.example".into(),
                new_tab: true
            }
        );

        // CommandPrompt ignores control chars and caps buffer at 512 chars
        assert_eq!(engine.handle_key_press(":"), VimAction::EnterCommandPrompt);
        for _ in 0..600 {
            engine.handle_key_press("a");
        }
        engine.handle_key_press("\0");
        match engine.handle_key_press("Enter") {
            VimAction::ExecuteCommand(cmd) => assert_eq!(cmd.len(), 512),
            other => panic!("expected ExecuteCommand, got {:?}", other),
        }
    }
}
