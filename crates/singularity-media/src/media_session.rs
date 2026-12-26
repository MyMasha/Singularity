//! Global Media Controls (GMC) Registry & OS Transport Integration (Windows SMTC / Linux MPRIS2).
//!
//! Tracks active audio/video sessions across all open browser tabs, automatically selects the
//! priority session for hardware OS media keys, dispatches playback/seek/volume/PiP/device
//! routing actions, and scrubs private or MPRIS-protected metadata before OS exposure.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::equalizer::MAX_VOLUME_BOOST_PERCENT;

/// Maximum number of concurrent tab media sessions tracked by [`MediaSessionRegistry`].
pub const MAX_MEDIA_SESSIONS: usize = 256;

const MAX_ARTWORK_URL_LEN: usize = 2048;
const MAX_METADATA_FIELD_LEN: usize = 512;

fn sanitize_metadata_text(raw: &str, max_len: usize) -> String {
    if raw.len() <= max_len && raw.is_ascii() && !raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > max_len {
            break;
        }
        out.push(ch);
    }
    out
}

fn sanitize_metadata_in_place(s: &mut String, max_len: usize) {
    if s.len() <= max_len && !s.chars().any(|c| c.is_control()) {
        return;
    }
    *s = sanitize_metadata_text(s, max_len);
}

fn is_ambiguous_numeric_artwork_host(host: &str) -> bool {
    if host.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if host.starts_with("0x") || host.starts_with("0X") {
        return true;
    }
    let mut label_count = 0usize;
    let mut all_non_empty_digits = true;
    let mut all_non_empty_hex_or_x = true;
    let mut any_octal_or_hex_prefix = false;

    for label in host.split('.') {
        label_count += 1;
        if label.is_empty() {
            all_non_empty_digits = false;
            all_non_empty_hex_or_x = false;
            continue;
        }
        if all_non_empty_digits && !label.bytes().all(|b| b.is_ascii_digit()) {
            all_non_empty_digits = false;
        }
        if all_non_empty_hex_or_x
            && !label
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'x' || b == b'X')
        {
            all_non_empty_hex_or_x = false;
        }
        if !any_octal_or_hex_prefix
            && ((label.len() > 1 && label.starts_with('0'))
                || label.starts_with("0x")
                || label.starts_with("0X"))
        {
            any_octal_or_hex_prefix = true;
        }
    }

    if label_count <= 3 && all_non_empty_digits {
        return true;
    }
    if label_count <= 4 && all_non_empty_hex_or_x && any_octal_or_hex_prefix {
        return true;
    }
    false
}

#[inline]
fn is_valid_port(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

#[inline]
fn ends_with_ascii_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

fn sanitize_os_artwork_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ARTWORK_URL_LEN
        || trimmed.bytes().any(|b| b == 0)
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    if trimmed.len() <= 8 || !trimmed.as_bytes()[..8].eq_ignore_ascii_case(b"https://") {
        return None;
    }
    let rest = &trimmed[8..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = if let Some(after_lb) = authority.strip_prefix('[') {
        let (v6_str, after_rb) = after_lb.split_once(']')?;
        if !after_rb.is_empty() && !after_rb.strip_prefix(':').is_some_and(is_valid_port) {
            return None;
        }
        let v6: std::net::Ipv6Addr = v6_str.parse().ok()?;
        let seg = v6.segments();
        let is_ula = (seg[0] & 0xfe00) == 0xfc00;
        let is_ll = (seg[0] & 0xffc0) == 0xfe80;
        let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
        let is_siit = seg[0..6] == [0, 0, 0, 0, 0xffff, 0];
        let is_nat64 = (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0])
            || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001);
        let is_6to4 = seg[0] == 0x2002;
        let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
        if v6.is_loopback()
            || v6.is_unspecified()
            || v6.is_multicast()
            || is_ula
            || is_ll
            || is_site_local
            || is_siit
            || is_nat64
            || is_6to4
            || is_teredo
            || (seg[0..5] == [0, 0, 0, 0, 0] && (seg[5] == 0xffff || seg[5] == 0))
        {
            return None;
        }
        v6_str
    } else {
        let (h, port_opt) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if port_opt.is_some_and(|p| !is_valid_port(p)) {
            return None;
        }
        if h.is_empty()
            || h.starts_with('.')
            || h.ends_with('.')
            || h.starts_with('-')
            || h.ends_with('-')
            || h.contains("..")
            || !h
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return None;
        }
        h
    };
    if host.is_empty()
        || host.eq_ignore_ascii_case("localhost")
        || ends_with_ascii_ci(host, ".localhost")
        || ends_with_ascii_ci(host, ".local")
        || host.eq_ignore_ascii_case("metadata.google.internal")
    {
        return None;
    }
    if !authority.starts_with('[') && is_ambiguous_numeric_artwork_host(host) {
        return None;
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        let [a, b, _, _] = v4.octets();
        let is_priv = a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168);
        let is_ll = a == 169 && b == 254;
        let is_cgnat = a == 100 && (64..=127).contains(&b);
        if a == 0
            || a >= 240
            || v4.is_loopback()
            || v4.is_unspecified()
            || v4.is_multicast()
            || v4.is_broadcast()
            || is_priv
            || is_ll
            || is_cgnat
        {
            return None;
        }
    }
    Some(format!("https://{rest}"))
}

/// Live media session metadata and playback state for a single browser tab.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TabMediaSession {
    pub tab_id: u64,
    pub title: String,
    pub artist: String,
    pub album: String,
    pub artwork_url: Option<String>,
    pub origin: String,
    pub is_playing: bool,
    pub is_muted: bool,
    pub duration_sec: f64,
    pub position_sec: f64,
    pub playback_rate: f64,
    pub volume_pct: f64,
    pub has_video: bool,
    pub pip_active: bool,
    pub output_device_id: Option<String>,
    pub is_private: bool,
    pub is_drm: bool,
}

impl Default for TabMediaSession {
    fn default() -> Self {
        Self {
            tab_id: 0,
            title: String::new(),
            artist: String::new(),
            album: String::new(),
            artwork_url: None,
            origin: String::new(),
            is_playing: false,
            is_muted: false,
            duration_sec: 0.0,
            position_sec: 0.0,
            playback_rate: 1.0,
            volume_pct: 100.0,
            has_video: false,
            pip_active: false,
            output_device_id: None,
            is_private: false,
            is_drm: false,
        }
    }
}

impl TabMediaSession {
    pub fn new(tab_id: u64, title: impl Into<String>, origin: impl Into<String>) -> Self {
        Self {
            tab_id,
            title: title.into(),
            origin: origin.into(),
            ..Default::default()
        }
    }

    #[inline]
    fn sanitized_timing(&self) -> (f64, f64, f64) {
        let duration_sec = if self.duration_sec.is_finite() {
            self.duration_sec.max(0.0)
        } else {
            0.0
        };
        let position_sec = if self.position_sec.is_finite() {
            if duration_sec > 0.0 {
                self.position_sec.clamp(0.0, duration_sec)
            } else {
                self.position_sec.max(0.0)
            }
        } else {
            0.0
        };
        let playback_rate = if self.playback_rate.is_finite() {
            self.playback_rate.clamp(0.1, 16.0)
        } else {
            1.0
        };
        (duration_sec, position_sec, playback_rate)
    }

    /// Produces sanitized OS transport metadata (SMTC / MPRIS2), masking title, artist, album,
    /// artwork URL, and origin when privacy scrubbing applies.
    pub fn to_os_transport_metadata(
        &self,
        scrub_private: bool,
        force_scrub_all: bool,
    ) -> OsTransportMetadata {
        let (duration_sec, position_sec, playback_rate) = self.sanitized_timing();

        let should_scrub = force_scrub_all || (scrub_private && self.is_private);
        if should_scrub {
            OsTransportMetadata {
                tab_id: self.tab_id,
                title: if force_scrub_all {
                    // Use a uniform placeholder so global scrubbing never leaks private-tab status.
                    "Singularity Media".into()
                } else {
                    "Private Media".into()
                },
                artist: String::new(),
                album: String::new(),
                artwork_url: None,
                origin: None,
                is_playing: self.is_playing,
                duration_sec,
                position_sec,
                playback_rate,
                metadata_scrubbed: true,
            }
        } else {
            OsTransportMetadata {
                tab_id: self.tab_id,
                title: sanitize_metadata_text(&self.title, MAX_METADATA_FIELD_LEN),
                artist: sanitize_metadata_text(&self.artist, MAX_METADATA_FIELD_LEN),
                album: sanitize_metadata_text(&self.album, MAX_METADATA_FIELD_LEN),
                artwork_url: self
                    .artwork_url
                    .as_deref()
                    .and_then(sanitize_os_artwork_url),
                origin: Some(sanitize_metadata_text(&self.origin, MAX_METADATA_FIELD_LEN)),
                is_playing: self.is_playing,
                duration_sec,
                position_sec,
                playback_rate,
                metadata_scrubbed: false,
            }
        }
    }

    fn sanitize(&mut self) {
        sanitize_metadata_in_place(&mut self.title, MAX_METADATA_FIELD_LEN);
        sanitize_metadata_in_place(&mut self.artist, MAX_METADATA_FIELD_LEN);
        sanitize_metadata_in_place(&mut self.album, MAX_METADATA_FIELD_LEN);
        sanitize_metadata_in_place(&mut self.origin, MAX_METADATA_FIELD_LEN);
        self.artwork_url = self.artwork_url.take().and_then(|url| {
            let sanitized = sanitize_os_artwork_url(&url)?;
            Some(if sanitized == url { url } else { sanitized })
        });
        if let Some(ref mut id) = self.output_device_id {
            sanitize_metadata_in_place(id, MAX_METADATA_FIELD_LEN);
            if id.trim().is_empty() {
                self.output_device_id = None;
            }
        }
        let (duration_sec, position_sec, playback_rate) = self.sanitized_timing();
        self.duration_sec = duration_sec;
        self.position_sec = position_sec;
        self.playback_rate = playback_rate;
        self.volume_pct = if self.volume_pct.is_finite() {
            self.volume_pct.clamp(0.0, MAX_VOLUME_BOOST_PERCENT)
        } else {
            100.0
        };
        if !self.has_video {
            self.pip_active = false;
        }
    }
}

/// Control commands dispatched from Global Media Controls UI or OS hardware media keys (SMTC/MPRIS).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum MediaControlAction {
    Play,
    Pause,
    TogglePlayPause,
    SeekTo(f64),
    SeekDelta(f64),
    NextTrack,
    PrevTrack,
    SetVolume(f64),
    SetMuted(bool),
    TogglePip,
    SetOutputDevice(String),
}

/// Metadata payload exposed to OS media transport surfaces (Windows SMTC / Linux MPRIS2 D-Bus).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OsTransportMetadata {
    pub tab_id: u64,
    pub title: String,
    pub artist: String,
    pub album: String,
    pub artwork_url: Option<String>,
    pub origin: Option<String>,
    pub is_playing: bool,
    pub duration_sec: f64,
    pub position_sec: f64,
    pub playback_rate: f64,
    /// `true` if identifying title/artwork/origin metadata was masked for privacy.
    pub metadata_scrubbed: bool,
}

#[derive(Debug, Clone)]
struct TrackedSession {
    session: TabMediaSession,
    last_active_seq: u64,
}

/// Multi-tab Global Media Controls registry & OS media key dispatcher.
#[derive(Debug, Clone, Default)]
pub struct MediaSessionRegistry {
    sessions: HashMap<u64, TrackedSession>,
    seq_counter: u64,
    pinned_tab_id: Option<u64>,
    /// Global setting (`media_session_mpris_scrub_metadata`) masking OS/MPRIS metadata for all tabs.
    pub media_session_mpris_scrub_metadata: bool,
}

impl MediaSessionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn next_seq(&mut self) -> u64 {
        self.seq_counter = self.seq_counter.saturating_add(1);
        self.seq_counter
    }

    /// Registers a new tab media session or updates an existing one.
    /// Evicts the lowest-priority non-pinned session if [`MAX_MEDIA_SESSIONS`] would be exceeded.
    pub fn register_or_update(&mut self, mut session: TabMediaSession) {
        session.sanitize();
        let tab_id = session.tab_id;

        if let Some(existing) = self.sessions.get_mut(&tab_id) {
            // Bump focus recency only on paused -> playing transitions so routine metadata
            // refreshes from a background playing tab do not hijack active OS media keys.
            let bump_seq = !existing.session.is_playing && session.is_playing;
            existing.session = session;
            if bump_seq {
                self.seq_counter = self.seq_counter.saturating_add(1);
                existing.last_active_seq = self.seq_counter;
            }
            return;
        }

        if self.sessions.len() >= MAX_MEDIA_SESSIONS {
            if let Some(evict_id) = self
                .sessions
                .values()
                .filter(|t| self.pinned_tab_id != Some(t.session.tab_id))
                .min_by(|a, b| {
                    a.session
                        .is_playing
                        .cmp(&b.session.is_playing)
                        .then_with(|| a.last_active_seq.cmp(&b.last_active_seq))
                        .then_with(|| a.session.tab_id.cmp(&b.session.tab_id))
                })
                .map(|t| t.session.tab_id)
            {
                self.sessions.remove(&evict_id);
            }
        }

        let seq = self.next_seq();
        self.sessions.insert(
            tab_id,
            TrackedSession {
                session,
                last_active_seq: seq,
            },
        );
    }

    /// Removes a closed or idle tab's media session from the registry.
    pub fn remove_tab(&mut self, tab_id: u64) -> Option<TabMediaSession> {
        if self.pinned_tab_id == Some(tab_id) {
            self.pinned_tab_id = None;
        }
        self.sessions.remove(&tab_id).map(|t| t.session)
    }

    pub fn get(&self, tab_id: u64) -> Option<&TabMediaSession> {
        self.sessions.get(&tab_id).map(|t| &t.session)
    }

    /// Applies a mutation to an existing tab session while enforcing `sanitize()` invariants
    /// and updating focus recency only on paused -> playing transitions.
    pub fn update_tab<F: FnOnce(&mut TabMediaSession)>(
        &mut self,
        tab_id: u64,
        f: F,
    ) -> Option<&TabMediaSession> {
        let mut bump_seq = false;
        {
            let tracked = self.sessions.get_mut(&tab_id)?;
            let was_playing = tracked.session.is_playing;
            f(&mut tracked.session);
            tracked.session.tab_id = tab_id;
            tracked.session.sanitize();
            if !was_playing && tracked.session.is_playing {
                bump_seq = true;
            }
        }
        if bump_seq {
            let seq = self.next_seq();
            if let Some(tracked) = self.sessions.get_mut(&tab_id) {
                tracked.last_active_seq = seq;
            }
        }
        self.sessions.get(&tab_id).map(|t| &t.session)
    }

    /// Pins a specific tab as preferred target for Global Media Controls & OS media keys.
    pub fn set_pinned_tab(&mut self, tab_id: Option<u64>) {
        self.pinned_tab_id = tab_id.filter(|id| self.sessions.contains_key(id));
    }

    pub fn pinned_tab(&self) -> Option<u64> {
        self.pinned_tab_id
    }

    /// Enables or disables global OS/MPRIS metadata scrubbing (`media_session_mpris_scrub_metadata`).
    pub fn set_mpris_scrub_metadata(&mut self, scrub: bool) {
        self.media_session_mpris_scrub_metadata = scrub;
    }

    pub fn mpris_scrub_metadata(&self) -> bool {
        self.media_session_mpris_scrub_metadata
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn playing_count(&self) -> usize {
        self.sessions.values().filter(|t| t.session.is_playing).count()
    }

    /// Returns all active sessions ordered by playback priority (playing first, most recent first).
    pub fn sessions(&self) -> Vec<&TabMediaSession> {
        let mut tracked: Vec<&TrackedSession> = self.sessions.values().collect();
        tracked.sort_unstable_by(|a, b| {
            b.session
                .is_playing
                .cmp(&a.session.is_playing)
                .then_with(|| a.session.is_muted.cmp(&b.session.is_muted))
                .then_with(|| b.last_active_seq.cmp(&a.last_active_seq))
                .then_with(|| a.session.tab_id.cmp(&b.session.tab_id))
        });
        tracked.into_iter().map(|t| &t.session).collect()
    }

    /// Automatically selects the highest-priority tab for OS media keys (SMTC / MPRIS2):
    /// 1. Pinned tab if currently playing
    /// 2. Currently playing unmuted tab with highest recency (falling back to playing muted)
    /// 3. Pinned tab if paused
    /// 4. Most recently active paused tab
    pub fn active_tab_id(&self) -> Option<u64> {
        if let Some(pinned) = self.pinned_tab_id {
            if self.sessions.get(&pinned).is_some_and(|t| t.session.is_playing) {
                return Some(pinned);
            }
        }

        let best_playing = self
            .sessions
            .values()
            .filter(|t| t.session.is_playing)
            .max_by(|a, b| {
                (!a.session.is_muted)
                    .cmp(&(!b.session.is_muted))
                    .then_with(|| a.last_active_seq.cmp(&b.last_active_seq))
                    .then_with(|| b.session.tab_id.cmp(&a.session.tab_id))
            })
            .map(|t| t.session.tab_id);

        if best_playing.is_some() {
            return best_playing;
        }

        if let Some(pinned) = self.pinned_tab_id {
            if self.sessions.contains_key(&pinned) {
                return Some(pinned);
            }
        }

        self.sessions
            .values()
            .max_by(|a, b| {
                a.last_active_seq
                    .cmp(&b.last_active_seq)
                    .then_with(|| b.session.tab_id.cmp(&a.session.tab_id))
            })
            .map(|t| t.session.tab_id)
    }

    /// Returns the automatically selected priority [`TabMediaSession`].
    pub fn active_session(&self) -> Option<&TabMediaSession> {
        let id = self.active_tab_id()?;
        self.sessions.get(&id).map(|t| &t.session)
    }

    /// Dispatches a [`MediaControlAction`] to `target_tab_id` (or the priority session when `None`),
    /// returning the updated [`TabMediaSession`] snapshot.
    pub fn dispatch_action(
        &mut self,
        target_tab_id: Option<u64>,
        action: MediaControlAction,
    ) -> Option<TabMediaSession> {
        let tab_id = target_tab_id.or_else(|| self.active_tab_id())?;
        let mut bump_seq = false;

        let updated = {
            let tracked = self.sessions.get_mut(&tab_id)?;
            let session = &mut tracked.session;
            match action {
                MediaControlAction::Play => {
                    session.is_playing = true;
                    bump_seq = true;
                }
                MediaControlAction::Pause => {
                    session.is_playing = false;
                }
                MediaControlAction::TogglePlayPause => {
                    session.is_playing = !session.is_playing;
                    if session.is_playing {
                        bump_seq = true;
                    }
                }
                MediaControlAction::SeekTo(pos) => {
                    if pos.is_finite() {
                        let dur = if session.duration_sec.is_finite() {
                            session.duration_sec.max(0.0)
                        } else {
                            0.0
                        };
                        session.position_sec = if dur > 0.0 {
                            pos.clamp(0.0, dur)
                        } else {
                            pos.max(0.0)
                        };
                    }
                }
                MediaControlAction::SeekDelta(delta) => {
                    if delta.is_finite() {
                        let dur = if session.duration_sec.is_finite() {
                            session.duration_sec.max(0.0)
                        } else {
                            0.0
                        };
                        let cur_pos = if session.position_sec.is_finite() {
                            session.position_sec.max(0.0)
                        } else {
                            0.0
                        };
                        let next = cur_pos + delta;
                        if next.is_finite() {
                            session.position_sec = if dur > 0.0 {
                                next.clamp(0.0, dur)
                            } else {
                                next.max(0.0)
                            };
                        } else if next.is_sign_positive() {
                            session.position_sec = if dur > 0.0 { dur } else { f64::MAX };
                        } else {
                            session.position_sec = 0.0;
                        }
                    }
                }
                MediaControlAction::NextTrack | MediaControlAction::PrevTrack => {
                    session.position_sec = 0.0;
                    bump_seq = true;
                }
                MediaControlAction::SetVolume(pct) => {
                    if pct.is_finite() {
                        session.volume_pct = pct.clamp(0.0, MAX_VOLUME_BOOST_PERCENT);
                    }
                }
                MediaControlAction::SetMuted(muted) => {
                    session.is_muted = muted;
                }
                MediaControlAction::TogglePip => {
                    if session.has_video {
                        session.pip_active = !session.pip_active;
                    }
                }
                MediaControlAction::SetOutputDevice(mut device_id) => {
                    sanitize_metadata_in_place(&mut device_id, MAX_METADATA_FIELD_LEN);
                    session.output_device_id = if device_id.trim().is_empty() {
                        None
                    } else {
                        Some(device_id)
                    };
                }
            }
            session.clone()
        };

        if bump_seq {
            let seq = self.next_seq();
            if let Some(tracked) = self.sessions.get_mut(&tab_id) {
                tracked.last_active_seq = seq;
            }
        }

        Some(updated)
    }

    /// Builds the OS transport metadata (SMTC / MPRIS2) for the priority session, masking title,
    /// artist, album, artwork URL, and origin if the tab is private (when `scrub_private` is `true`)
    /// or if `media_session_mpris_scrub_metadata` is enabled globally.
    pub fn os_transport_metadata(&self, scrub_private: bool) -> Option<OsTransportMetadata> {
        let session = self.active_session()?;
        Some(session.to_os_transport_metadata(
            scrub_private,
            self.media_session_mpris_scrub_metadata,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_priority_selection_and_media_actions() {
        let mut reg = MediaSessionRegistry::new();

        let mut tab1 = TabMediaSession::new(1, "Podcast Episode 1", "https://podcasts.example");
        tab1.is_playing = false;
        tab1.duration_sec = 1800.0;
        reg.register_or_update(tab1);

        let mut tab2 = TabMediaSession::new(2, "4K Concert", "https://video.example");
        tab2.artist = "Horizon Orchestra".into();
        tab2.artwork_url = Some("https://video.example/cover.jpg".into());
        tab2.is_playing = true;
        tab2.has_video = true;
        tab2.duration_sec = 3600.0;
        reg.register_or_update(tab2);

        // Playing tab 2 automatically wins over paused tab 1
        assert_eq!(reg.active_tab_id(), Some(2));
        assert_eq!(reg.playing_count(), 1);

        // Dispatch hardware media actions to priority tab
        let updated = reg
            .dispatch_action(None, MediaControlAction::SeekTo(120.0))
            .unwrap();
        assert_eq!(updated.position_sec, 120.0);

        let updated = reg
            .dispatch_action(None, MediaControlAction::SeekDelta(-30.0))
            .unwrap();
        assert_eq!(updated.position_sec, 90.0);

        let updated = reg
            .dispatch_action(None, MediaControlAction::SetVolume(450.0))
            .unwrap();
        assert_eq!(updated.volume_pct, 450.0);

        let updated = reg
            .dispatch_action(None, MediaControlAction::TogglePip)
            .unwrap();
        assert!(updated.pip_active);

        let updated = reg
            .dispatch_action(
                None,
                MediaControlAction::SetOutputDevice("hdmi-oled-tv".into()),
            )
            .unwrap();
        assert_eq!(updated.output_device_id.as_deref(), Some("hdmi-oled-tv"));

        // Pause tab 2 and start tab 1 -> priority flips to tab 1
        reg.dispatch_action(Some(2), MediaControlAction::Pause);
        reg.dispatch_action(Some(1), MediaControlAction::Play);
        assert_eq!(reg.active_tab_id(), Some(1));
    }

    #[test]
    fn test_os_transport_metadata_scrubbing_private_and_global_mpris() {
        let mut reg = MediaSessionRegistry::new();

        let mut priv_tab = TabMediaSession::new(10, "Secret Stream Title", "https://private.example");
        priv_tab.artist = "Secret Artist".into();
        priv_tab.album = "Secret Album".into();
        priv_tab.artwork_url = Some("https://private.example/art.png".into());
        priv_tab.is_playing = true;
        priv_tab.is_private = true;
        reg.register_or_update(priv_tab);

        // Scrubbing enabled for private tabs masks all identifying metadata
        let scrubbed = reg.os_transport_metadata(true).unwrap();
        assert!(scrubbed.metadata_scrubbed);
        assert_ne!(scrubbed.title, "Secret Stream Title");
        assert!(scrubbed.artist.is_empty());
        assert!(scrubbed.album.is_empty());
        assert!(scrubbed.artwork_url.is_none());
        assert!(scrubbed.origin.is_none());

        // Normal tab without global scrub exposes full metadata
        reg.remove_tab(10);
        let mut pub_tab = TabMediaSession::new(11, "Public Symphony", "https://music.example");
        pub_tab.artist = "Composer".into();
        pub_tab.artwork_url = Some("https://music.example/art.png".into());
        pub_tab.is_playing = true;
        reg.register_or_update(pub_tab);

        let clear = reg.os_transport_metadata(true).unwrap();
        assert!(!clear.metadata_scrubbed);
        assert_eq!(clear.title, "Public Symphony");
        assert_eq!(clear.artwork_url.as_deref(), Some("https://music.example/art.png"));

        // Activating media_session_mpris_scrub_metadata masks even public tabs
        reg.set_mpris_scrub_metadata(true);
        let mpris_scrubbed = reg.os_transport_metadata(false).unwrap();
        assert!(mpris_scrubbed.metadata_scrubbed);
        assert_ne!(mpris_scrubbed.title, "Public Symphony");
        assert!(mpris_scrubbed.artwork_url.is_none());
    }

    #[test]
    fn test_artwork_url_ssrf_and_session_cap_hardening() {
        for unsafe_url in [
            "file:///etc/passwd",
            "\\\\attacker\\share\\cover.png",
            "https://attacker.example\\share\\cover.png",
            "http://music.example/cover.png",
            "https://127.0.0.1/cover.png",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/internal.png",
            "https://192.168.1.1/router.png",
            "https://[::1]/cover.png",
            "https://[::ffff:127.0.0.1]/cover.png",
            "https://localhost/cover.png",
            "https://printer.local/cover.png",
            "https://metadata.google.internal/cover.png",
            "https://2130706433/cover.png",
            "https://0177.0.0.1/cover.png",
            "https://127.1/cover.png",
            "https://user@music.example/cover.png",
            "https://music.example/cover.png\nInjected",
        ] {
            let mut s = TabMediaSession::new(1, "Track\x00\nName", "https://music.example");
            s.artwork_url = Some(unsafe_url.to_string());
            // Direct to_os_transport_metadata must also strip unsafe artwork_url & control chars
            let direct = s.to_os_transport_metadata(false, false);
            assert!(
                direct.artwork_url.is_none(),
                "Expected unsafe artwork_url to be stripped: {}",
                unsafe_url
            );
            assert_eq!(direct.title, "TrackName");
        }

        // Valid HTTPS public artwork URL is preserved
        let mut ok_session = TabMediaSession::new(9, "Track", "https://cdn.example.org");
        ok_session.artwork_url = Some("HTTPS://cdn.example.org:443/art.webp".into());
        let ok_meta = ok_session.to_os_transport_metadata(false, false);
        assert_eq!(
            ok_meta.artwork_url.as_deref(),
            Some("https://cdn.example.org:443/art.webp")
        );

        // MediaSessionRegistry enforces MAX_MEDIA_SESSIONS bound
        let mut reg = MediaSessionRegistry::new();
        for id in 1..=(MAX_MEDIA_SESSIONS as u64 + 32) {
            reg.register_or_update(TabMediaSession::new(id, "Song", "https://music.example"));
        }
        assert_eq!(reg.session_count(), MAX_MEDIA_SESSIONS);
    }

    #[test]
    fn test_artwork_url_multibyte_utf8_no_panic() {
        for utf8_input in [
            "€€€",
            "aéééé",
            "日本語テスト",
            "🚀https://example.org/a.png",
        ] {
            let mut s = TabMediaSession::new(42, "Track", "https://music.example");
            s.artwork_url = Some(utf8_input.to_string());
            let meta = s.to_os_transport_metadata(false, false);
            assert!(
                meta.artwork_url.is_none(),
                "Expected non-HTTPS multibyte UTF-8 artwork_url to return None without panicking: {}",
                utf8_input
            );
        }
    }

    #[test]
    fn regression_artwork_ssrf_ipv6_transition_seek_overflow_and_direct_float_sanitization() {
        for bad_url in [
            "https://[::ffff:0:127.0.0.1]/cover.png",
            "https://[fec0::1]/cover.png",
            "https://[64:ff9b::127.0.0.1]/cover.png",
            "https://[64:ff9b:1::10.0.0.1]/cover.png",
            "https://[2002:7f00:0001::1]/cover.png",
            "https://[2001:0::1]/cover.png",
            "https://240.0.0.1/cover.png",
        ] {
            let mut s = TabMediaSession::new(7, "Track", "https://music.example");
            s.artwork_url = Some(bad_url.to_string());
            assert!(
                s.to_os_transport_metadata(false, false).artwork_url.is_none(),
                "Expected SSRF artwork URL to be stripped: {bad_url}"
            );
        }

        // Direct to_os_transport_metadata must sanitize NaN/Inf numeric fields
        let mut bad_floats = TabMediaSession::new(8, "Track", "https://music.example");
        bad_floats.duration_sec = f64::NAN;
        bad_floats.position_sec = f64::INFINITY;
        bad_floats.playback_rate = f64::NAN;
        let meta = bad_floats.to_os_transport_metadata(false, false);
        assert_eq!(meta.duration_sec, 0.0);
        assert_eq!(meta.position_sec, 0.0);
        assert_eq!(meta.playback_rate, 1.0);

        // SeekDelta overflow must stay finite
        let mut reg = MediaSessionRegistry::new();
        let mut live = TabMediaSession::new(9, "Live", "https://live.example");
        live.position_sec = f64::MAX;
        live.duration_sec = 0.0;
        reg.register_or_update(live);
        let updated = reg
            .dispatch_action(Some(9), MediaControlAction::SeekDelta(f64::MAX))
            .unwrap();
        assert!(updated.position_sec.is_finite());

        // Mutation via update_tab sanitizes NaN immediately, and SeekDelta recovers cleanly from 0.0
        reg.update_tab(9, |s| s.position_sec = f64::NAN).unwrap();
        assert_eq!(reg.get(9).unwrap().position_sec, 0.0);
        let recovered = reg
            .dispatch_action(Some(9), MediaControlAction::SeekDelta(15.0))
            .unwrap();
        assert!((recovered.position_sec - 15.0).abs() < 1e-9);
    }
}
