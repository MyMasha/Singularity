//! `singularity-cast` — Privacy-First Opt-In Local Media Casting Controller.
//!
//! Zero passive LAN reconnaissance:
//! - Guarantees **zero active multicast/UDP discovery sockets at rest** (`is_discovery_active() == false`
//!   and `active_socket_count() == 0` by default).
//! - SSDP/UPnP (`239.255.255.250:1900`) and mDNS (`224.0.0.251:5353`) probing activates
//!   exclusively inside an explicit user-triggered `begin_user_discovery_session()` window and
//!   closes all sockets immediately at `end_discovery_session()` (or on `Drop`).
//! - Provides targeted single-host (`/32` or `/128`) Mullvad Kill-Switch LAN exception helpers
//!   authorizing ONLY the unicast IP/port of the user-selected receiver.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use thiserror::Error;

/// Standard SSDP multicast address (`239.255.255.250:1900`).
pub const SSDP_MULTICAST_ADDR: &str = "239.255.255.250:1900";
/// Standard mDNS multicast address (`224.0.0.251:5353`).
pub const MDNS_MULTICAST_ADDR: &str = "224.0.0.251:5353";
/// Default mDNS service type for Chromecast receivers.
pub const MDNS_SERVICE_CHROMECAST: &str = "_googlecast._tcp.local";
/// Default mDNS service type for AirPlay receivers.
pub const MDNS_SERVICE_AIRPLAY: &str = "_airplay._tcp.local";
/// Default SSDP search target for DLNA/UPnP MediaRenderer devices.
pub const SSDP_ST_MEDIA_RENDERER: &str = "urn:schemas-upnp-org:device:MediaRenderer:1";
/// Default SSDP search target for DIAL (Chromecast/Smart TV) devices.
pub const SSDP_ST_DIAL: &str = "urn:dial-multiscreen-org:service:dial:1";

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_PTR: u16 = 12;
const DNS_TYPE_TXT: u16 = 16;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_TYPE_SRV: u16 = 33;
const DNS_CLASS_IN: u16 = 1;
const MAX_DNS_COMPRESSION_HOPS: usize = 16;
const MAX_DNS_NAME_OCTETS: usize = 255;
const MAX_MDNS_RESOURCE_RECORDS: usize = 256;
const MAX_DISCOVERED_DEVICES: usize = 256;
const MAX_SSDP_PACKET_BYTES: usize = 16_384;
const MAX_LAN_METADATA_BYTES: usize = 256;
/// Default ephemeral discovery window TTL (15 seconds).
pub const DEFAULT_DISCOVERY_TTL_MS: u64 = 15_000;
/// Maximum finite playback seek / start position (99:59:59, valid DLNA `REL_TIME`).
pub const MAX_MEDIA_SEEK_SEC: f64 = 359_999.0;

#[derive(Debug, Error, PartialEq)]
pub enum CastError {
    #[error("Discovery session is inactive; call begin_user_discovery_session() first")]
    DiscoveryInactive,
    #[error("Device '{0}' was not found in discovered receivers")]
    DeviceNotFound(String),
    #[error("No active cast receiver connected")]
    NoActiveSession,
    #[error("Receiver IP {0} is not a private/local LAN address (refusing non-LAN cast target)")]
    NonLocalReceiverIp(IpAddr),
    #[error("Unsupported or unsafe media URL '{0}' (only http:// and https:// URLs are permitted)")]
    InvalidMediaUrl(String),
    #[error("Invalid playback parameter: {0}")]
    InvalidParameter(String),
    #[error("Malformed SSDP packet: {0}")]
    MalformedSsdp(String),
    #[error("Malformed mDNS packet: {0}")]
    MalformedMdns(String),
    #[error("Socket I/O error: {0}")]
    SocketIo(String),
}

/// Local casting protocols supported by Singularity Browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CastProtocol {
    Chromecast,
    DlnaUpnp,
    AirPlay,
}

impl CastProtocol {
    pub fn default_port(&self) -> u16 {
        match self {
            Self::Chromecast => 8009,
            Self::DlnaUpnp => 1400,
            Self::AirPlay => 7000,
        }
    }
}

/// Discovered local network casting receiver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastDevice {
    pub id: String,
    pub friendly_name: String,
    pub protocol: CastProtocol,
    pub ip_addr: IpAddr,
    pub port: u16,
    pub model_name: Option<String>,
    pub location_url: Option<String>,
    pub service_type: Option<String>,
    pub discovered_at_ms: u64,
}

/// Playback session state tracked by `OptInCastController`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CastSessionState {
    Idle,
    Connecting {
        device_id: String,
    },
    Playing {
        device_id: String,
        media_url: String,
        title: String,
        position_sec: f64,
        volume: f32,
    },
    Paused {
        device_id: String,
        media_url: String,
        title: String,
        position_sec: f64,
        volume: f32,
    },
    Stopped {
        device_id: String,
    },
    Error(String),
}

/// Media playback control command issued to the active local cast receiver.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CastPlaybackCommand {
    LoadMedia {
        url: String,
        title: String,
        content_type: String,
        start_position_sec: f64,
    },
    Play,
    Pause,
    Seek(f64),
    SetVolume(f32),
    Stop,
}

/// Protocol-specific wire command serialized for the selected receiver transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastWireCommand {
    pub protocol: CastProtocol,
    pub target_ip: IpAddr,
    pub target_port: u16,
    pub endpoint_hint: String,
    pub payload: String,
}

/// Single-host LAN firewall exception descriptor for Mullvad Kill-Switch integration.
///
/// Strictly scoped to a single receiver IP (`/32` IPv4 or `/128` IPv6) with `allow_multicast = false`
/// so enabling casting never opens the entire LAN subnet or leaks background multicast traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MullvadLanException {
    pub device_id: String,
    pub protocol: CastProtocol,
    pub target_ip: IpAddr,
    pub target_port: u16,
    /// Strict single-host CIDR (`x.x.x.x/32` or `xxxx::xxxx/128`).
    pub single_host_cidr: String,
    /// Always `false`: exception permits unicast to the chosen receiver only.
    pub allow_multicast: bool,
}

/// Parsed question entry from an mDNS query packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdnsQuestion {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub unicast_response: bool,
}

struct ActiveDiscoveryHandle {
    /// Ephemeral non-blocking IPv4 UDP probe socket; dropped immediately on `end_discovery_session()`.
    ephemeral_socket: Option<UdpSocket>,
    /// Optional ephemeral non-blocking IPv6 UDP probe socket for dual-stack probing.
    ephemeral_socket_v6: Option<UdpSocket>,
    started_at_ms: u64,
    ttl_ms: u64,
    queries_emitted: u32,
}

/// Opt-in local media casting controller guaranteeing zero passive mDNS/SSDP sockets at rest.
pub struct OptInCastController {
    discovery: Option<ActiveDiscoveryHandle>,
    discovered_devices: BTreeMap<String, CastDevice>,
    active_device_id: Option<String>,
    session_state: CastSessionState,
    current_volume: f32,
}

impl Default for OptInCastController {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for OptInCastController {
    fn drop(&mut self) {
        self.end_discovery_session();
    }
}

impl OptInCastController {
    /// Creates a new controller in completely silent resting state:
    /// `is_discovery_active() == false` and zero open sockets.
    pub fn new() -> Self {
        Self {
            discovery: None,
            discovered_devices: BTreeMap::new(),
            active_device_id: None,
            session_state: CastSessionState::Idle,
            current_volume: 1.0,
        }
    }

    /// Returns `true` ONLY during an explicit user-triggered discovery session.
    /// Always `false` at rest.
    pub fn is_discovery_active(&self) -> bool {
        self.discovery.is_some()
    }

    /// Returns the number of live UDP discovery sockets currently held by this controller
    /// (guaranteed `0` at rest and immediately `0` after `end_discovery_session()`).
    pub fn active_socket_count(&self) -> usize {
        self.discovery
            .as_ref()
            .map(|d| {
                usize::from(d.ephemeral_socket.is_some())
                    + usize::from(d.ephemeral_socket_v6.is_some())
            })
            .unwrap_or(0)
    }

    pub fn session_state(&self) -> &CastSessionState {
        &self.session_state
    }

    pub fn discovered_devices(&self) -> Vec<&CastDevice> {
        self.discovered_devices.values().collect()
    }

    pub fn active_device(&self) -> Option<&CastDevice> {
        self.active_device_id
            .as_deref()
            .and_then(|id| self.discovered_devices.get(id))
    }

    /// Closes the discovery session if its TTL has elapsed as of `now_ms`.
    pub fn expire_discovery_if_stale(&mut self, now_ms: u64) -> bool {
        let expired = self
            .discovery
            .as_ref()
            .is_some_and(|d| now_ms.saturating_sub(d.started_at_ms) >= d.ttl_ms);
        if expired {
            self.end_discovery_session();
        }
        expired
    }

    /// Explicitly opens a short-lived user-initiated discovery session (SSDP + mDNS).
    /// Binds ephemeral non-blocking UDP sockets (`0.0.0.0:0`, and `[::]:0` when IPv6 is
    /// available) with a bounded TTL (`DEFAULT_DISCOVERY_TTL_MS`) and no persistent listener.
    pub fn begin_user_discovery_session(&mut self, now_ms: u64) -> Result<Vec<Vec<u8>>, CastError> {
        self.expire_discovery_if_stale(now_ms);
        let probes = vec![
            build_ssdp_msearch_request(SSDP_ST_MEDIA_RENDERER, 2),
            build_ssdp_msearch_request(SSDP_ST_DIAL, 2),
            build_mdns_ptr_query(MDNS_SERVICE_CHROMECAST)?,
            build_mdns_ptr_query(MDNS_SERVICE_AIRPLAY)?,
        ];

        if self.discovery.is_none() {
            let socket = UdpSocket::bind("0.0.0.0:0")
                .map_err(|e| CastError::SocketIo(e.to_string()))?;
            socket
                .set_nonblocking(true)
                .map_err(|e| CastError::SocketIo(e.to_string()))?;
            let socket_v6 = match UdpSocket::bind("[::]:0") {
                Ok(s6) => {
                    s6.set_nonblocking(true)
                        .map_err(|e| CastError::SocketIo(e.to_string()))?;
                    Some(s6)
                }
                Err(_) => None,
            };
            self.discovery = Some(ActiveDiscoveryHandle {
                ephemeral_socket: Some(socket),
                ephemeral_socket_v6: socket_v6,
                started_at_ms: now_ms,
                ttl_ms: DEFAULT_DISCOVERY_TTL_MS,
                queries_emitted: 0,
            });
        }

        if let Some(handle) = self.discovery.as_mut() {
            handle.queries_emitted = handle.queries_emitted.saturating_add(probes.len() as u32);
        }
        Ok(probes)
    }

    /// Returns the timestamp when the current discovery session began, if active.
    pub fn discovery_started_at_ms(&self) -> Option<u64> {
        self.discovery.as_ref().map(|d| d.started_at_ms)
    }

    /// Immediately closes any active discovery sockets and returns the controller to silent resting state.
    pub fn end_discovery_session(&mut self) {
        if let Some(mut handle) = self.discovery.take() {
            handle.ephemeral_socket.take();
            handle.ephemeral_socket_v6.take();
        }
    }

    /// Removes an inactive discovered receiver pin (e.g. after explicit user reset/DHCP change).
    pub fn forget_discovered_device(&mut self, device_id: &str) -> bool {
        if self.active_device_id.as_deref() == Some(device_id) {
            return false;
        }
        self.discovered_devices.remove(device_id).is_some()
    }

    fn insert_discovered_device(&mut self, mut device: CastDevice) -> bool {
        device.ip_addr = normalize_ip_addr(device.ip_addr);
        if let Some(existing) = self.discovered_devices.get(&device.id) {
            // Active devices are strictly immutable mid-session: unsolicited UDP SSDP/mDNS
            // packets can never alter IP, port, protocol, location_url, or metadata.
            if self.active_device_id.as_deref() == Some(device.id.as_str()) {
                return false;
            }
            // Inactive records pin (ip, port, protocol, location_url) to defeat pre-connect
            // SSDP/mDNS hijacking; only identical endpoint/protocol refreshes are accepted.
            if normalize_ip_addr(existing.ip_addr) != device.ip_addr
                || existing.port != device.port
                || existing.protocol != device.protocol
                || existing.location_url != device.location_url
            {
                return false;
            }
        } else if self.discovered_devices.len() >= MAX_DISCOVERED_DEVICES {
            let evict_key = self
                .discovered_devices
                .iter()
                .filter(|(id, _)| self.active_device_id.as_deref() != Some(id.as_str()))
                .min_by_key(|(_, dev)| dev.discovered_at_ms)
                .map(|(id, _)| id.clone());
            if let Some(key) = evict_key {
                self.discovered_devices.remove(&key);
            } else {
                return false;
            }
        }
        self.discovered_devices.insert(device.id.clone(), device);
        true
    }

    /// Parses and registers an SSDP `M-SEARCH` response ONLY while discovery is explicitly active.
    pub fn ingest_ssdp_packet(
        &mut self,
        raw: &[u8],
        source_ip: IpAddr,
        now_ms: u64,
    ) -> Result<CastDevice, CastError> {
        self.expire_discovery_if_stale(now_ms);
        if !self.is_discovery_active() {
            return Err(CastError::DiscoveryInactive);
        }
        let mut device = parse_ssdp_response(raw, source_ip, now_ms)?;
        device.ip_addr = normalize_ip_addr(device.ip_addr);
        if !is_local_lan_ip(device.ip_addr) {
            return Err(CastError::NonLocalReceiverIp(device.ip_addr));
        }
        if !self.insert_discovered_device(device.clone()) {
            return Err(CastError::InvalidParameter(
                "Rejected SSDP update attempting to mutate active or pinned receiver record".into(),
            ));
        }
        Ok(device)
    }

    /// Parses and registers mDNS response records ONLY while discovery is explicitly active.
    pub fn ingest_mdns_packet(
        &mut self,
        raw: &[u8],
        source_ip: IpAddr,
        now_ms: u64,
    ) -> Result<Vec<CastDevice>, CastError> {
        self.expire_discovery_if_stale(now_ms);
        if !self.is_discovery_active() {
            return Err(CastError::DiscoveryInactive);
        }
        let devices = parse_mdns_response(raw, source_ip, now_ms)?;
        let mut accepted = Vec::new();
        for mut device in devices {
            device.ip_addr = normalize_ip_addr(device.ip_addr);
            if is_local_lan_ip(device.ip_addr) && self.insert_discovered_device(device.clone()) {
                accepted.push(device);
            }
        }
        Ok(accepted)
    }

    /// Selects a discovered local LAN receiver, closes the discovery session immediately,
    /// and prepares an active unicast cast session.
    pub fn connect_device(&mut self, device_id: &str) -> Result<MullvadLanException, CastError> {
        let device = self
            .discovered_devices
            .get(device_id)
            .ok_or_else(|| CastError::DeviceNotFound(device_id.to_string()))?
            .clone();

        let exception = mullvad_lan_exception_for_device(&device)
            .ok_or(CastError::NonLocalReceiverIp(device.ip_addr))?;

        // Close discovery sockets as soon as the user picks a receiver
        self.end_discovery_session();
        self.active_device_id = Some(device.id.clone());
        self.session_state = CastSessionState::Connecting {
            device_id: device.id,
        };
        Ok(exception)
    }

    /// Disconnects the current receiver and revokes any targeted Mullvad LAN exception.
    pub fn disconnect(&mut self) {
        self.active_device_id = None;
        self.session_state = CastSessionState::Idle;
    }

    /// Returns the targeted single-host Mullvad Kill-Switch LAN exception for the currently
    /// selected receiver, or `None` when no local LAN receiver is active.
    pub fn mullvad_lan_exception_target(&self) -> Option<MullvadLanException> {
        let device = self.active_device()?;
        mullvad_lan_exception_for_device(device)
    }

    /// Applies a `CastPlaybackCommand` to the active session and renders the protocol wire payload.
    ///
    /// Note: this crate formats wire payloads only (no TLS or CastV2 transport authentication).
    /// Transports MUST call [`validate_media_url_with_resolver`] or [`resolve_and_validate_media_url`]
    /// and pin the validated IP address before transmitting `LOAD` commands.
    pub fn send_command(
        &mut self,
        command: CastPlaybackCommand,
    ) -> Result<CastWireCommand, CastError> {
        if self.active_device().is_none() {
            return Err(CastError::NoActiveSession);
        }

        match &command {
            CastPlaybackCommand::LoadMedia {
                url,
                title,
                start_position_sec,
                ..
            } => {
                validate_media_url(url)?;
                if !start_position_sec.is_finite() || *start_position_sec < 0.0 {
                    return Err(CastError::InvalidParameter(
                        "start_position_sec must be finite and >= 0.0".into(),
                    ));
                }
                let device_id = self.active_device_id.clone().unwrap_or_default();
                self.session_state = CastSessionState::Playing {
                    device_id,
                    media_url: url.clone(),
                    title: title.clone(),
                    position_sec: *start_position_sec,
                    volume: self.current_volume,
                };
            }
            CastPlaybackCommand::Play => match &self.session_state {
                CastSessionState::Playing { .. } => {}
                CastSessionState::Paused { .. } => {
                    if let CastSessionState::Paused {
                        device_id,
                        media_url,
                        title,
                        position_sec,
                        volume,
                    } = std::mem::replace(&mut self.session_state, CastSessionState::Idle)
                    {
                        self.session_state = CastSessionState::Playing {
                            device_id,
                            media_url,
                            title,
                            position_sec,
                            volume,
                        };
                    }
                }
                _ => {
                    return Err(CastError::InvalidParameter(
                        "Cannot Play before LoadMedia".into(),
                    ));
                }
            },
            CastPlaybackCommand::Pause => match &self.session_state {
                CastSessionState::Paused { .. } => {}
                CastSessionState::Playing { .. } => {
                    if let CastSessionState::Playing {
                        device_id,
                        media_url,
                        title,
                        position_sec,
                        volume,
                    } = std::mem::replace(&mut self.session_state, CastSessionState::Idle)
                    {
                        self.session_state = CastSessionState::Paused {
                            device_id,
                            media_url,
                            title,
                            position_sec,
                            volume,
                        };
                    }
                }
                _ => {
                    return Err(CastError::InvalidParameter(
                        "Cannot Pause before LoadMedia".into(),
                    ));
                }
            },
            CastPlaybackCommand::Seek(pos) => {
                if !pos.is_finite() || *pos < 0.0 {
                    return Err(CastError::InvalidParameter(
                        "Seek position must be finite and >= 0.0".into(),
                    ));
                }
                match &mut self.session_state {
                    CastSessionState::Playing { position_sec, .. }
                    | CastSessionState::Paused { position_sec, .. } => {
                        *position_sec = *pos;
                    }
                    _ => {
                        return Err(CastError::InvalidParameter(
                            "Cannot Seek without loaded media".into(),
                        ));
                    }
                }
            }
            CastPlaybackCommand::SetVolume(vol) => {
                if !vol.is_finite() {
                    return Err(CastError::InvalidParameter(
                        "Volume must be a finite float".into(),
                    ));
                }
                let clamped = vol.clamp(0.0, 1.0);
                self.current_volume = clamped;
                match &mut self.session_state {
                    CastSessionState::Playing { volume, .. }
                    | CastSessionState::Paused { volume, .. } => {
                        *volume = clamped;
                    }
                    _ => {}
                }
            }
            CastPlaybackCommand::Stop => {
                let device_id = self.active_device_id.clone().unwrap_or_default();
                self.session_state = CastSessionState::Stopped { device_id };
            }
        }

        let device = self.active_device().ok_or(CastError::NoActiveSession)?;
        Ok(build_protocol_wire_command(device, &command))
    }
}

/// Returns `true` iff `ip` is a local unicast LAN address (RFC 1918 IPv4,
/// IPv6 ULA `fc00::/7`, or IPv6 link-local `fe80::/10`) and NOT multicast/broadcast/unspecified/public
/// or IPv4 link-local/cloud metadata (`169.254.0.0/16`, including `169.254.169.254`).
pub fn is_local_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && v4.is_private()
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() || v6.is_loopback() {
                return false;
            }
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_local_lan_ip(IpAddr::V4(mapped_v4));
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xFE00) == 0xFC00;
            let is_link_local = (seg0 & 0xFFC0) == 0xFE80;
            is_ula || is_link_local
        }
    }
}

/// Builds a strict single-host (`/32` or `/128`) Mullvad Kill-Switch LAN exception for `device`,
/// returning `None` if `device.ip_addr` is not a genuine local LAN unicast IP or is an unscoped
/// IPv6 link-local (`fe80::/10`) address (which lacks an interface zone ID in `IpAddr`).
pub fn mullvad_lan_exception_for_device(device: &CastDevice) -> Option<MullvadLanException> {
    let normalized_ip = normalize_ip_addr(device.ip_addr);
    if !is_local_lan_ip(normalized_ip) {
        return None;
    }
    let single_host_cidr = match normalized_ip {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => {
            if (v6.segments()[0] & 0xFFC0) == 0xFE80 {
                return None;
            }
            format!("{v6}/128")
        }
    };
    Some(MullvadLanException {
        device_id: device.id.clone(),
        protocol: device.protocol,
        target_ip: normalized_ip,
        target_port: device.port,
        single_host_cidr,
        allow_multicast: false,
    })
}

/// Builds an RFC/UPnP SSDP `M-SEARCH` UDP request datagram for `search_target`.
pub fn build_ssdp_msearch_request(search_target: &str, mx_secs: u8) -> Vec<u8> {
    let mx = mx_secs.clamp(1, 5);
    let clean_target: std::borrow::Cow<'_, str> =
        if search_target.chars().any(|c| c.is_control()) {
            std::borrow::Cow::Owned(
                search_target
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect(),
            )
        } else {
            std::borrow::Cow::Borrowed(search_target)
        };
    format!(
        "M-SEARCH * HTTP/1.1\r\n\
         HOST: {SSDP_MULTICAST_ADDR}\r\n\
         MAN: \"ssdp:discover\"\r\n\
         MX: {mx}\r\n\
         ST: {clean_target}\r\n\
         USER-AGENT: Singularity/3.0 UPnP/1.1\r\n\
         \r\n"
    )
    .into_bytes()
}

#[inline]
fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    let hb = haystack.as_bytes();
    let pb = prefix.as_bytes();
    hb.len() >= pb.len() && hb[..pb.len()].eq_ignore_ascii_case(pb)
}

#[inline]
fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    let hb = haystack.as_bytes();
    let sb = suffix.as_bytes();
    hb.len() >= sb.len() && hb[hb.len() - sb.len()..].eq_ignore_ascii_case(sb)
}

#[inline]
fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    if nb.len() > hb.len() {
        return false;
    }
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

#[inline]
fn any_hint_contains_ascii_ci(hints: [Option<&str>; 3], needles: &[&str]) -> bool {
    for h in hints.into_iter().flatten() {
        for &needle in needles {
            if contains_ignore_ascii_case(h, needle) {
                return true;
            }
        }
    }
    false
}

fn is_valid_ssdp_start_line(status_line: &str) -> bool {
    if status_line.eq_ignore_ascii_case("NOTIFY * HTTP/1.1") {
        return true;
    }
    for prefix in ["HTTP/1.1 200", "HTTP/1.0 200"] {
        if starts_with_ignore_ascii_case(status_line, prefix) {
            return status_line
                .as_bytes()
                .get(prefix.len())
                .is_none_or(|b| matches!(b, b' ' | b'\t'));
        }
    }
    false
}

fn sanitize_lan_text(raw: &str, max_bytes: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= max_bytes && !trimmed.chars().any(|c| c.is_control()) {
        return trimmed.to_owned();
    }
    let mut out = String::with_capacity(trimmed.len().min(max_bytes));
    for ch in trimmed.chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

/// Parses an SSDP `HTTP/1.1 200 OK` or `NOTIFY * HTTP/1.1` UPnP/DIAL response into a `CastDevice`.
pub fn parse_ssdp_response(
    raw: &[u8],
    source_ip: IpAddr,
    now_ms: u64,
) -> Result<CastDevice, CastError> {
    if raw.len() > MAX_SSDP_PACKET_BYTES {
        return Err(CastError::MalformedSsdp(
            "SSDP response exceeds maximum allowed size".into(),
        ));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| CastError::MalformedSsdp("Response is not valid UTF-8".into()))?;
    let mut lines = text.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| CastError::MalformedSsdp("Empty SSDP response".into()))?
        .trim();

    if !is_valid_ssdp_start_line(status_line) {
        return Err(CastError::MalformedSsdp(format!(
            "Unsupported SSDP start line: '{status_line}'"
        )));
    }

    let mut location: Option<&str> = None;
    let mut st_hdr: Option<&str> = None;
    let mut nt_hdr: Option<&str> = None;
    let mut nts_hdr: Option<&str> = None;
    let mut usn: Option<&str> = None;
    let mut server: Option<&str> = None;
    let mut friendly_hdr: Option<&str> = None;
    let mut model_hdr: Option<&str> = None;

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("location") {
                if location.replace(val).is_some() {
                    return Err(CastError::MalformedSsdp(
                        "Duplicate SSDP LOCATION header".into(),
                    ));
                }
            } else if key.eq_ignore_ascii_case("st") {
                if st_hdr.replace(val).is_some() {
                    return Err(CastError::MalformedSsdp("Duplicate SSDP ST header".into()));
                }
            } else if key.eq_ignore_ascii_case("nt") {
                if nt_hdr.replace(val).is_some() {
                    return Err(CastError::MalformedSsdp("Duplicate SSDP NT header".into()));
                }
            } else if key.eq_ignore_ascii_case("nts") {
                if nts_hdr.replace(val).is_some() {
                    return Err(CastError::MalformedSsdp("Duplicate SSDP NTS header".into()));
                }
            } else if key.eq_ignore_ascii_case("usn") {
                if usn.replace(val).is_some() {
                    return Err(CastError::MalformedSsdp("Duplicate SSDP USN header".into()));
                }
            } else if key.eq_ignore_ascii_case("server") {
                server = Some(val);
            } else if key.eq_ignore_ascii_case("friendlyname.dlna.org") {
                friendly_hdr = Some(val);
            } else if key.eq_ignore_ascii_case("modelname.dlna.org") {
                model_hdr = Some(val);
            }
        }
    }

    if nts_hdr.is_some_and(|v| v.eq_ignore_ascii_case("ssdp:byebye")) {
        return Err(CastError::MalformedSsdp(
            "Ignoring SSDP ssdp:byebye departure notification".into(),
        ));
    }

    let st = st_hdr.or(nt_hdr);

    if location.is_none() && usn.is_none() && st.is_none() {
        return Err(CastError::MalformedSsdp(
            "Missing required LOCATION / USN / ST headers".into(),
        ));
    }

    let hints = [st, server, usn];
    let protocol = if any_hint_contains_ascii_ci(
        hints,
        &["dial-multiscreen", "googlecast", "eureka", "chromecast"],
    ) {
        CastProtocol::Chromecast
    } else if any_hint_contains_ascii_ci(hints, &["airplay", "raop"]) {
        CastProtocol::AirPlay
    } else {
        CastProtocol::DlnaUpnp
    };

    let (ip_addr, port, validated_location) = match location {
        Some(loc) => {
            if loc.len() > MAX_LAN_METADATA_BYTES {
                return Err(CastError::MalformedSsdp(
                    "SSDP LOCATION exceeds maximum allowed length".into(),
                ));
            }
            if loc.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(CastError::MalformedSsdp(
                    "SSDP LOCATION contains control or whitespace characters".into(),
                ));
            }
            let (loc_ip, loc_port) = extract_ip_and_port_from_http_url(loc).ok_or_else(|| {
                CastError::MalformedSsdp(format!(
                    "SSDP LOCATION '{loc}' must be a valid http(s) literal IP URL"
                ))
            })?;
            if loc_port == 0 {
                return Err(CastError::MalformedSsdp(
                    "SSDP LOCATION port must be non-zero".into(),
                ));
            }
            if normalize_ip_addr(loc_ip) != normalize_ip_addr(source_ip) {
                return Err(CastError::MalformedSsdp(format!(
                    "SSDP LOCATION IP {loc_ip} does not match packet source IP {source_ip}"
                )));
            }
            (source_ip, loc_port, Some(loc.to_string()))
        }
        None => (source_ip, protocol.default_port(), None),
    };

    let id = usn
        .map(|u| sanitize_lan_text(u.split("::").next().unwrap_or(u), MAX_LAN_METADATA_BYTES))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("ssdp-{ip_addr}-{port}"));

    let friendly_name = friendly_hdr
        .map(|s| sanitize_lan_text(s, MAX_LAN_METADATA_BYTES))
        .filter(|s| !s.is_empty())
        .or_else(|| {
            server
                .map(|s| {
                    sanitize_lan_text(
                        s.split_whitespace().last().unwrap_or("UPnP Receiver"),
                        MAX_LAN_METADATA_BYTES,
                    )
                })
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| format!("{protocol:?} ({ip_addr})"));

    let model_name = model_hdr
        .or(server)
        .map(|s| sanitize_lan_text(s, MAX_LAN_METADATA_BYTES))
        .filter(|s| !s.is_empty());

    Ok(CastDevice {
        id,
        friendly_name,
        protocol,
        ip_addr,
        port,
        model_name,
        location_url: validated_location,
        service_type: st
            .map(|s| sanitize_lan_text(s, MAX_LAN_METADATA_BYTES))
            .filter(|s| !s.is_empty()),
        discovered_at_ms: now_ms,
    })
}

/// Builds an RFC 6762 mDNS PTR query packet for a service name (e.g., `_googlecast._tcp.local`).
pub fn build_mdns_ptr_query(service_name: &str) -> Result<Vec<u8>, CastError> {
    let trimmed = service_name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(CastError::MalformedMdns("Empty service name".into()));
    }

    let mut pkt = Vec::with_capacity(64);
    // 12-byte DNS header: ID=0, Flags=0 (standard query), QDCOUNT=1, AN/NS/AR=0
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    let mut total_octets = 0usize;
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(CastError::MalformedMdns(format!(
                "Invalid DNS label '{label}' in '{service_name}'"
            )));
        }
        total_octets = total_octets.saturating_add(label.len() + 1);
        if total_octets >= MAX_DNS_NAME_OCTETS {
            return Err(CastError::MalformedMdns(
                "DNS name exceeds maximum 255 octets (RFC 1035)".into(),
            ));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00); // Root label terminator

    pkt.extend_from_slice(&DNS_TYPE_PTR.to_be_bytes());
    // Request unicast-response bit (QU = 0x8000 | IN) to minimize LAN multicast chatter
    let qu_in = 0x8000u16 | DNS_CLASS_IN;
    pkt.extend_from_slice(&qu_in.to_be_bytes());
    Ok(pkt)
}

/// Parses the Question section of an mDNS query packet.
pub fn parse_mdns_query(raw: &[u8]) -> Result<Vec<MdnsQuestion>, CastError> {
    if raw.len() < 12 {
        return Err(CastError::MalformedMdns(
            "Packet shorter than 12-byte DNS header".into(),
        ));
    }
    let qdcount = u16::from_be_bytes([raw[4], raw[5]]) as usize;
    if qdcount > MAX_MDNS_RESOURCE_RECORDS {
        return Err(CastError::MalformedMdns(format!(
            "mDNS query exceeds maximum allowed question count ({MAX_MDNS_RESOURCE_RECORDS})"
        )));
    }
    let mut offset = 12usize;
    let mut questions = Vec::with_capacity(qdcount.min(32));

    for _ in 0..qdcount {
        let (qname, next_off) = read_dns_name(raw, offset)?;
        offset = next_off;
        if raw.len().saturating_sub(offset) < 4 {
            return Err(CastError::MalformedMdns("Truncated mDNS question".into()));
        }
        let qtype = u16::from_be_bytes([raw[offset], raw[offset + 1]]);
        let raw_qclass = u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]);
        offset += 4;
        questions.push(MdnsQuestion {
            qname,
            qtype,
            qclass: raw_qclass & 0x7FFF,
            unicast_response: (raw_qclass & 0x8000) != 0,
        });
    }
    Ok(questions)
}

#[derive(Default)]
struct MdnsTxtFields {
    id: Option<String>,
    deviceid: Option<String>,
    fn_name: Option<String>,
    md: Option<String>,
    model: Option<String>,
}

/// Parses an RFC 6762 mDNS response packet (`PTR`, `SRV`, `TXT`, `A`, `AAAA`) into discovered
/// Chromecast / AirPlay `CastDevice` entries, with full DNS compression pointer loop protection.
pub fn parse_mdns_response(
    raw: &[u8],
    source_ip: IpAddr,
    now_ms: u64,
) -> Result<Vec<CastDevice>, CastError> {
    if raw.len() < 12 {
        return Err(CastError::MalformedMdns(
            "Packet shorter than 12-byte DNS header".into(),
        ));
    }
    let qdcount = u16::from_be_bytes([raw[4], raw[5]]) as usize;
    let ancount = u16::from_be_bytes([raw[6], raw[7]]) as usize;
    let nscount = u16::from_be_bytes([raw[8], raw[9]]) as usize;
    let arcount = u16::from_be_bytes([raw[10], raw[11]]) as usize;

    if qdcount > MAX_MDNS_RESOURCE_RECORDS {
        return Err(CastError::MalformedMdns(format!(
            "mDNS response exceeds maximum allowed question count ({MAX_MDNS_RESOURCE_RECORDS})"
        )));
    }

    let mut offset = 12usize;
    for _ in 0..qdcount {
        let next_off = skip_dns_name(raw, offset)?;
        offset = next_off.checked_add(4).ok_or_else(|| {
            CastError::MalformedMdns("Offset overflow in DNS question".into())
        })?;
        if offset > raw.len() {
            return Err(CastError::MalformedMdns("Truncated DNS question".into()));
        }
    }

    let total_rrs = ancount
        .saturating_add(nscount)
        .saturating_add(arcount);
    if total_rrs > MAX_MDNS_RESOURCE_RECORDS {
        return Err(CastError::MalformedMdns(format!(
            "mDNS response exceeds maximum allowed resource records ({MAX_MDNS_RESOURCE_RECORDS})"
        )));
    }

    // Maps assembled across Answer + Authority + Additional records
    let mut ptr_instances: Vec<(String, String)> = Vec::new(); // (service_type, instance_name)
    let mut srv_map: BTreeMap<String, (u16, String)> = BTreeMap::new(); // instance -> (port, target_host)
    let mut txt_map: BTreeMap<String, MdnsTxtFields> = BTreeMap::new();
    let mut host_ips: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    let mut rr_name_buf = String::with_capacity(64);

    for _ in 0..total_rrs {
        if offset >= raw.len() {
            break;
        }
        rr_name_buf.clear();
        let next_off = read_dns_name_into(raw, offset, &mut rr_name_buf)?;
        offset = next_off;
        if raw.len().saturating_sub(offset) < 10 {
            return Err(CastError::MalformedMdns("Truncated DNS resource record header".into()));
        }
        let rtype = u16::from_be_bytes([raw[offset], raw[offset + 1]]);
        let rdlength = u16::from_be_bytes([raw[offset + 8], raw[offset + 9]]) as usize;
        offset += 10;

        let rdata_end = offset
            .checked_add(rdlength)
            .ok_or_else(|| CastError::MalformedMdns("RDLENGTH overflow".into()))?;
        if rdata_end > raw.len() {
            return Err(CastError::MalformedMdns("Truncated DNS RDATA".into()));
        }

        match rtype {
            DNS_TYPE_PTR => {
                if rdlength == 0 {
                    return Err(CastError::MalformedMdns("Empty PTR RDATA".into()));
                }
                rr_name_buf.make_ascii_lowercase();
                let (target, name_end) = read_dns_name(raw, offset)?;
                if name_end > rdata_end {
                    return Err(CastError::MalformedMdns("PTR name overflows RDATA".into()));
                }
                ptr_instances.push((rr_name_buf.clone(), target));
            }
            DNS_TYPE_SRV => {
                if rdlength < 7 {
                    return Err(CastError::MalformedMdns("Invalid SRV RDATA length".into()));
                }
                rr_name_buf.make_ascii_lowercase();
                let port = u16::from_be_bytes([raw[offset + 4], raw[offset + 5]]);
                let (mut target_host, name_end) = read_dns_name(raw, offset + 6)?;
                if name_end > rdata_end {
                    return Err(CastError::MalformedMdns("SRV target overflows RDATA".into()));
                }
                target_host.make_ascii_lowercase();
                srv_map.insert(rr_name_buf.clone(), (port, target_host));
            }
            DNS_TYPE_TXT => {
                rr_name_buf.make_ascii_lowercase();
                if let Some(fields) = txt_map.get_mut(&rr_name_buf) {
                    parse_dns_txt_rdata_into(&raw[offset..rdata_end], fields);
                } else {
                    let mut fields = MdnsTxtFields::default();
                    parse_dns_txt_rdata_into(&raw[offset..rdata_end], &mut fields);
                    txt_map.insert(rr_name_buf.clone(), fields);
                }
            }
            DNS_TYPE_A if rdlength == 4 => {
                rr_name_buf.make_ascii_lowercase();
                let ip = IpAddr::V4(Ipv4Addr::new(
                    raw[offset],
                    raw[offset + 1],
                    raw[offset + 2],
                    raw[offset + 3],
                ));
                push_host_ip(&mut host_ips, &rr_name_buf, ip);
            }
            DNS_TYPE_AAAA if rdlength == 16 => {
                if let Ok(octets) = <[u8; 16]>::try_from(&raw[offset..rdata_end]) {
                    rr_name_buf.make_ascii_lowercase();
                    push_host_ip(&mut host_ips, &rr_name_buf, IpAddr::V6(Ipv6Addr::from(octets)));
                }
            }
            _ => {}
        }

        offset = rdata_end;
    }

    // If no explicit PTR records appeared, synthesize from SRV keys that match known services
    if ptr_instances.is_empty() {
        for instance_key in srv_map.keys() {
            if let Some(svc) = infer_service_from_instance(instance_key) {
                ptr_instances.push((svc.to_string(), instance_key.clone()));
            }
        }
    }

    let mut devices = Vec::with_capacity(ptr_instances.len());
    let norm_src = normalize_ip_addr(source_ip);
    for (service_type, instance_raw) in ptr_instances {
        let protocol = match classify_mdns_service(&service_type, &instance_raw) {
            Some(p) => p,
            None => continue,
        };
        let instance_key = instance_raw.to_ascii_lowercase();
        let (port, target_host) = match srv_map.get(&instance_key) {
            Some((p, host)) => (*p, host.as_str()),
            None => (protocol.default_port(), ""),
        };
        if port == 0 {
            continue;
        }

        let ip_addr = if !target_host.is_empty() {
            match host_ips.get(target_host) {
                Some(announced_ips) if !announced_ips.is_empty() => {
                    if !announced_ips
                        .iter()
                        .any(|ip| normalize_ip_addr(*ip) == norm_src)
                    {
                        continue;
                    }
                    source_ip
                }
                _ => source_ip,
            }
        } else {
            source_ip
        };

        let txt = txt_map.get(&instance_key);
        let id = txt
            .and_then(|m| m.id.as_ref().or(m.deviceid.as_ref()))
            .map(|s| sanitize_lan_text(s, MAX_LAN_METADATA_BYTES))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| sanitize_lan_text(&format!("mdns-{instance_key}"), MAX_LAN_METADATA_BYTES));

        let friendly_name = txt
            .and_then(|m| m.fn_name.as_ref())
            .map(|s| sanitize_lan_text(s, MAX_LAN_METADATA_BYTES))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                sanitize_lan_text(
                    instance_raw.split('.').next().unwrap_or(&instance_raw),
                    MAX_LAN_METADATA_BYTES,
                )
            });

        let model_name = txt
            .and_then(|m| m.md.as_ref().or(m.model.as_ref()))
            .map(|s| sanitize_lan_text(s, MAX_LAN_METADATA_BYTES))
            .filter(|s| !s.is_empty());

        devices.push(CastDevice {
            id,
            friendly_name,
            protocol,
            ip_addr,
            port,
            model_name,
            location_url: None,
            service_type: Some(sanitize_lan_text(&service_type, MAX_LAN_METADATA_BYTES)),
            discovered_at_ms: now_ms,
        });
    }

    Ok(devices)
}

fn push_host_ip(host_ips: &mut BTreeMap<String, Vec<IpAddr>>, key: &str, ip: IpAddr) {
    if let Some(ips) = host_ips.get_mut(key) {
        ips.push(ip);
    } else {
        host_ips.insert(key.to_owned(), vec![ip]);
    }
}

fn classify_mdns_service(service_type: &str, instance_name: &str) -> Option<CastProtocol> {
    if contains_ignore_ascii_case(service_type, "_googlecast")
        || contains_ignore_ascii_case(instance_name, "_googlecast")
    {
        Some(CastProtocol::Chromecast)
    } else if contains_ignore_ascii_case(service_type, "_airplay")
        || contains_ignore_ascii_case(service_type, "_raop")
        || contains_ignore_ascii_case(instance_name, "_airplay")
        || contains_ignore_ascii_case(instance_name, "_raop")
    {
        Some(CastProtocol::AirPlay)
    } else {
        None
    }
}

fn infer_service_from_instance(instance: &str) -> Option<&'static str> {
    if instance.contains("_googlecast._tcp.local") {
        Some(MDNS_SERVICE_CHROMECAST)
    } else if instance.contains("_airplay._tcp.local") {
        Some(MDNS_SERVICE_AIRPLAY)
    } else {
        None
    }
}

fn skip_dns_name(packet: &[u8], start_offset: usize) -> Result<usize, CastError> {
    parse_dns_name_inner(packet, start_offset, None)
}

fn read_dns_name(packet: &[u8], start_offset: usize) -> Result<(String, usize), CastError> {
    let mut out = String::with_capacity(64);
    let end_offset = read_dns_name_into(packet, start_offset, &mut out)?;
    Ok((out, end_offset))
}

fn read_dns_name_into(
    packet: &[u8],
    start_offset: usize,
    out: &mut String,
) -> Result<usize, CastError> {
    parse_dns_name_inner(packet, start_offset, Some(out))
}

fn parse_dns_name_inner(
    packet: &[u8],
    start_offset: usize,
    mut out: Option<&mut String>,
) -> Result<usize, CastError> {
    let mut offset = start_offset;
    let mut end_offset = start_offset;
    let mut jumped = false;
    let mut hops = 0usize;
    let mut total_octets = 0usize;
    let mut first_label = true;

    loop {
        if offset >= packet.len() {
            return Err(CastError::MalformedMdns("DNS name out of bounds".into()));
        }
        let len_byte = packet[offset];
        if len_byte == 0 {
            total_octets = total_octets.saturating_add(1);
            if total_octets > MAX_DNS_NAME_OCTETS {
                return Err(CastError::MalformedMdns(
                    "DNS name exceeds maximum 255 octets (RFC 1035)".into(),
                ));
            }
            if !jumped {
                end_offset = offset + 1;
            }
            break;
        }
        // RFC 1035 compression pointer (`11xxxxxx xxxxxxxx`)
        if (len_byte & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return Err(CastError::MalformedMdns(
                    "Truncated DNS compression pointer".into(),
                ));
            }
            hops += 1;
            if hops > MAX_DNS_COMPRESSION_HOPS {
                return Err(CastError::MalformedMdns(
                    "DNS compression pointer loop detected".into(),
                ));
            }
            let ptr = (u16::from(len_byte & 0x3F) << 8) | u16::from(packet[offset + 1]);
            let ptr_usize = ptr as usize;
            if ptr_usize >= packet.len() {
                return Err(CastError::MalformedMdns(
                    "DNS compression pointer target out of bounds".into(),
                ));
            }
            if !jumped {
                end_offset = offset + 2;
                jumped = true;
            }
            offset = ptr_usize;
        } else if (len_byte & 0xC0) != 0 {
            return Err(CastError::MalformedMdns(
                "Invalid DNS label length prefix bits".into(),
            ));
        } else {
            let label_len = len_byte as usize;
            total_octets = total_octets.saturating_add(label_len + 1);
            if total_octets > MAX_DNS_NAME_OCTETS {
                return Err(CastError::MalformedMdns(
                    "DNS name exceeds maximum 255 octets (RFC 1035)".into(),
                ));
            }
            let label_start = offset + 1;
            let label_end = label_start
                .checked_add(label_len)
                .ok_or_else(|| CastError::MalformedMdns("DNS label overflow".into()))?;
            if label_end > packet.len() {
                return Err(CastError::MalformedMdns("DNS label exceeds packet length".into()));
            }
            let label = std::str::from_utf8(&packet[label_start..label_end])
                .map_err(|_| CastError::MalformedMdns("Non-UTF-8 DNS label".into()))?;
            if let Some(buf) = out.as_deref_mut() {
                if !first_label {
                    buf.push('.');
                }
                buf.push_str(label);
                first_label = false;
            }
            offset = label_end;
            if !jumped {
                end_offset = offset;
            }
        }
    }

    Ok(end_offset)
}

fn parse_dns_txt_rdata_into(rdata: &[u8], fields: &mut MdnsTxtFields) {
    let mut i = 0usize;
    while i < rdata.len() {
        let len = rdata[i] as usize;
        i += 1;
        if len == 0 {
            continue;
        }
        if rdata.len().saturating_sub(i) < len {
            break;
        }
        if let Ok(entry) = std::str::from_utf8(&rdata[i..i + len]) {
            if let Some((k, v)) = entry.split_once('=') {
                if k.eq_ignore_ascii_case("id") {
                    fields.id = Some(v.to_string());
                } else if k.eq_ignore_ascii_case("deviceid") {
                    fields.deviceid = Some(v.to_string());
                } else if k.eq_ignore_ascii_case("fn") {
                    fields.fn_name = Some(v.to_string());
                } else if k.eq_ignore_ascii_case("md") {
                    fields.md = Some(v.to_string());
                } else if k.eq_ignore_ascii_case("model") {
                    fields.model = Some(v.to_string());
                }
            }
        }
        i += len;
    }
}

fn normalize_ip_addr(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn extract_ip_and_port_from_http_url(url: &str) -> Option<(IpAddr, u16)> {
    let (rest, default_port) = if url.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://")) {
        (&url[7..], 80u16)
    } else if url.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
        (&url[8..], 443u16)
    } else {
        return None;
    };
    let authority = rest.split(&['/', '?', '#'][..]).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (ip_str, after) = bracketed.split_once(']')?;
        if ip_str.contains('%') {
            return None;
        }
        let ip = IpAddr::V6(ip_str.parse::<Ipv6Addr>().ok()?);
        let port = if after.is_empty() {
            default_port
        } else {
            let p = after.strip_prefix(':')?.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            p
        };
        Some((ip, port))
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        let ip = IpAddr::V4(host.parse::<Ipv4Addr>().ok()?);
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        Some((ip, port))
    } else {
        let ip = IpAddr::V4(authority.parse::<Ipv4Addr>().ok()?);
        Some((ip, default_port))
    }
}

fn is_valid_media_port(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p >= 1)
}

fn parse_ipv4_number(part: &str) -> Option<u32> {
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
    } else if part.len() > 1 && part.starts_with('0') {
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

/// Parses canonical or WHATWG/`inet_aton` non-canonical IPv4 representations
/// (decimal `2130706433`, hex `0x7f000001`, octal `0177.0.0.1`, short-form `127.1`, `0`).
/// Returns `Some((ip, is_canonical))` where `is_canonical` is `true` only for standard
/// 4-octet decimal notation accepted by `Ipv4Addr::from_str`.
fn parse_extended_ipv4(host: &str) -> Option<(Ipv4Addr, bool)> {
    if host.is_empty() {
        return None;
    }
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return Some((v4, true));
    }
    let mut vals = [0u32; 4];
    let mut count = 0usize;
    for part in host.split('.') {
        if count == 4 || part.is_empty() {
            return None;
        }
        vals[count] = parse_ipv4_number(part)?;
        count += 1;
    }
    let ipv4_u32 = match count {
        1 => vals[0],
        2 if vals[0] <= 0xff && vals[1] <= 0x00ff_ffff => (vals[0] << 24) | vals[1],
        3 if vals[0] <= 0xff && vals[1] <= 0xff && vals[2] <= 0xffff => {
            (vals[0] << 24) | (vals[1] << 16) | vals[2]
        }
        4 if vals[0] <= 0xff && vals[1] <= 0xff && vals[2] <= 0xff && vals[3] <= 0xff => {
            (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
        }
        _ => return None,
    };
    Some((Ipv4Addr::from(ipv4_u32), false))
}

/// Returns `true` if `host`'s final label is numeric or `0x`-hex (WHATWG "ends in a number"),
/// which is never a valid public DNS TLD and indicates a malformed or obfuscated IPv4 literal.
fn host_ends_in_number(host: &str) -> bool {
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

fn is_forbidden_media_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    v4.is_loopback()
        || v4.is_unspecified()
        || a == 0                                // 0.0.0.0/8 ("this network")
        || v4.is_private()                       // RFC1918 (10/8, 172.16/12, 192.168/16)
        || v4.is_link_local()                    // 169.254/16 (incl. cloud metadata)
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 CGNAT
        || v4.is_multicast()
        || v4.is_broadcast()
        || a >= 240                              // 240.0.0.0/4 reserved
}

fn is_forbidden_media_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_forbidden_media_ipv4(v4);
    }
    let segs = v6.segments();
    let is_ipv4_compat = segs[0..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && segs[7] <= 1);
    let is_siit = segs[0..6] == [0, 0, 0, 0, 0xFFFF, 0];
    let embedded_v4 = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (segs[0] & 0xFE00) == 0xFC00 // fc00::/7 Unique Local
        || (segs[0] & 0xFFC0) == 0xFE80 // fe80::/10 Link-Local
        || (segs[0] & 0xFFC0) == 0xFEC0 // fec0::/10 Deprecated Site-Local
        || (is_ipv4_compat && is_forbidden_media_ipv4(embedded_v4))
        || is_siit
        || (segs[0] == 0x0064 && segs[1] == 0xFF9B && segs[2..6] == [0, 0, 0, 0]) // NAT64 64:ff9b::/96
        || (segs[0] == 0x0064 && segs[1] == 0xFF9B && segs[2] == 0x0001)          // NAT64 64:ff9b:1::/48
        || segs[0] == 0x2002                                                      // 6to4
        || (segs[0] == 0x2001 && segs[1] == 0x0000)                               // Teredo
}

fn is_forbidden_media_ip(ip: IpAddr) -> bool {
    match normalize_ip_addr(ip) {
        IpAddr::V4(v4) => is_forbidden_media_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_media_ipv6(v6),
    }
}

fn is_valid_public_dns_host(host: &str) -> bool {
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

fn parse_media_url_host_and_port(url: &str) -> Result<(String, u16), CastError> {
    let err = || CastError::InvalidMediaUrl(url.to_string());
    if url.len() <= 10
        || url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(err());
    }
    let (rest, default_port) =
        if url.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://")) {
            (&url[7..], 80u16)
        } else if url
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        {
            (&url[8..], 443u16)
        } else {
            return Err(err());
        };
    let authority = rest.split(&['/', '\\', '?', '#'][..]).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(err());
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (ip_str, after) = bracketed.split_once(']').ok_or_else(err)?;
        let port = if after.is_empty() {
            default_port
        } else {
            let p_str = after.strip_prefix(':').ok_or_else(err)?;
            if !is_valid_media_port(p_str) {
                return Err(err());
            }
            p_str.parse::<u16>().map_err(|_| err())?
        };
        // Reject Zone-IDs (e.g. `%eth0` / `%25eth0`) and any non-canonical IPv6 bracket literal
        if ip_str.contains('%') {
            return Err(err());
        }
        let v6 = ip_str.parse::<Ipv6Addr>().map_err(|_| err())?;
        return if is_forbidden_media_ipv6(v6) {
            Err(err())
        } else {
            Ok((v6.to_string(), port))
        };
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(err());
    }
    let (host, port) = if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.contains(':') || !is_valid_media_port(port_str) {
            return Err(err());
        }
        (h, port_str.parse::<u16>().map_err(|_| err())?)
    } else {
        (authority, default_port)
    };
    if !host.is_ascii() || host.contains('%') || host.starts_with('.') || host.contains("..") {
        return Err(err());
    }
    let host_clean = host.trim_end_matches('.');
    if host_clean.is_empty()
        || host_clean.eq_ignore_ascii_case("localhost")
        || ends_with_ignore_ascii_case(host_clean, ".localhost")
        || host_clean.eq_ignore_ascii_case("local")
        || ends_with_ignore_ascii_case(host_clean, ".local")
        || host_clean.eq_ignore_ascii_case("metadata.goog")
        || ends_with_ignore_ascii_case(host_clean, ".metadata.goog")
        || host_clean.eq_ignore_ascii_case("metadata.google.internal")
        || ends_with_ignore_ascii_case(host_clean, ".metadata.google.internal")
        || ends_with_ignore_ascii_case(host_clean, ".internal")
        || ends_with_ignore_ascii_case(host_clean, ".home.arpa")
        || ends_with_ignore_ascii_case(host_clean, ".lan")
    {
        return Err(err());
    }
    if let Some((v4, is_canonical)) = parse_extended_ipv4(host_clean) {
        return if !is_canonical || is_forbidden_media_ipv4(v4) {
            Err(err())
        } else {
            Ok((v4.to_string(), port))
        };
    }
    if host_ends_in_number(host_clean) || !is_valid_public_dns_host(host_clean) {
        return Err(err());
    }
    Ok((host_clean.to_string(), port))
}

fn validate_media_url(url: &str) -> Result<(), CastError> {
    parse_media_url_host_and_port(url).map(|_| ())
}

/// Validates a media URL syntactically AND verifies every resolved IP address returned by the
/// caller's DNS lookup is a globally routable public IP (mitigates DNS rebinding before `LOAD`).
pub fn validate_resolved_media_ips(url: &str, resolved_ips: &[IpAddr]) -> Result<(), CastError> {
    validate_media_url(url)?;
    if resolved_ips.is_empty() {
        return Err(CastError::InvalidMediaUrl(url.to_string()));
    }
    if resolved_ips.iter().any(|&ip| is_forbidden_media_ip(ip)) {
        return Err(CastError::InvalidMediaUrl(url.to_string()));
    }
    Ok(())
}

/// Transport-layer hook that validates `url`, invokes `resolver(host, port)`, rejects empty or
/// non-public answers (RFC1918, loopback, link-local, metadata, ULA, NAT64, 6to4, Teredo), and
/// returns the normalized public IPs to pin for the outbound `LOAD` connection.
pub fn validate_media_url_with_resolver<F>(
    url: &str,
    resolver: F,
) -> Result<Vec<IpAddr>, CastError>
where
    F: FnOnce(&str, u16) -> std::io::Result<Vec<IpAddr>>,
{
    let (host, port) = parse_media_url_host_and_port(url)?;
    if let Ok(literal_ip) = host.parse::<IpAddr>() {
        let norm = normalize_ip_addr(literal_ip);
        if is_forbidden_media_ip(norm) {
            return Err(CastError::InvalidMediaUrl(url.to_string()));
        }
        return Ok(vec![norm]);
    }
    let resolved = resolver(&host, port).map_err(|e| CastError::SocketIo(e.to_string()))?;
    validate_resolved_media_ips(url, &resolved)?;
    Ok(resolved.into_iter().map(normalize_ip_addr).collect())
}

/// Convenience transport-layer DNS resolver + anti-SSRF/anti-rebinding gate using
/// `std::net::ToSocketAddrs`. Callers should connect only to the returned pinned IPs.
pub fn resolve_and_validate_media_url(url: &str) -> Result<Vec<IpAddr>, CastError> {
    use std::net::ToSocketAddrs;
    validate_media_url_with_resolver(url, |host, port| {
        Ok((host, port).to_socket_addrs()?.map(|sa| sa.ip()).collect())
    })
}

#[derive(Serialize)]
struct ChromecastMediaMetadata<'a> {
    title: &'a str,
}

#[derive(Serialize)]
struct ChromecastMediaDescriptor<'a> {
    #[serde(rename = "contentId")]
    content_id: &'a str,
    #[serde(rename = "contentType")]
    content_type: &'a str,
    #[serde(rename = "streamType")]
    stream_type: &'static str,
    metadata: ChromecastMediaMetadata<'a>,
}

#[derive(Serialize)]
struct ChromecastLoadPayload<'a> {
    #[serde(rename = "type")]
    msg_type: &'static str,
    autoplay: bool,
    #[serde(rename = "currentTime")]
    current_time: f64,
    media: ChromecastMediaDescriptor<'a>,
}

#[derive(Serialize)]
struct ChromecastSeekPayload {
    #[serde(rename = "type")]
    msg_type: &'static str,
    #[serde(rename = "currentTime")]
    current_time: f64,
}

#[derive(Serialize)]
struct ChromecastVolumeLevel {
    level: f32,
}

#[derive(Serialize)]
struct ChromecastSetVolumePayload {
    #[serde(rename = "type")]
    msg_type: &'static str,
    volume: ChromecastVolumeLevel,
}

#[inline]
fn clamp_media_position_sec(pos: f64) -> f64 {
    if pos.is_finite() {
        pos.clamp(0.0, MAX_MEDIA_SEEK_SEC)
    } else {
        0.0
    }
}

fn build_protocol_wire_command(
    device: &CastDevice,
    command: &CastPlaybackCommand,
) -> CastWireCommand {
    let (endpoint_hint, payload) = match device.protocol {
        CastProtocol::Chromecast => match command {
            CastPlaybackCommand::LoadMedia {
                url,
                title,
                content_type,
                start_position_sec,
            } => (
                "urn:x-cast:com.google.cast.media",
                serde_json::to_string(&ChromecastLoadPayload {
                    msg_type: "LOAD",
                    autoplay: true,
                    current_time: clamp_media_position_sec(*start_position_sec),
                    media: ChromecastMediaDescriptor {
                        content_id: url,
                        content_type,
                        stream_type: "BUFFERED",
                        metadata: ChromecastMediaMetadata { title },
                    },
                })
                .unwrap_or_default(),
            ),
            CastPlaybackCommand::Play => (
                "urn:x-cast:com.google.cast.media",
                r#"{"type":"PLAY"}"#.to_string(),
            ),
            CastPlaybackCommand::Pause => (
                "urn:x-cast:com.google.cast.media",
                r#"{"type":"PAUSE"}"#.to_string(),
            ),
            CastPlaybackCommand::Seek(pos) => (
                "urn:x-cast:com.google.cast.media",
                serde_json::to_string(&ChromecastSeekPayload {
                    msg_type: "SEEK",
                    current_time: clamp_media_position_sec(*pos),
                })
                .unwrap_or_default(),
            ),
            CastPlaybackCommand::SetVolume(vol) => (
                "urn:x-cast:com.google.cast.receiver",
                serde_json::to_string(&ChromecastSetVolumePayload {
                    msg_type: "SET_VOLUME",
                    volume: ChromecastVolumeLevel {
                        level: vol.clamp(0.0, 1.0),
                    },
                })
                .unwrap_or_default(),
            ),
            CastPlaybackCommand::Stop => (
                "urn:x-cast:com.google.cast.media",
                r#"{"type":"STOP"}"#.to_string(),
            ),
        },
        CastProtocol::DlnaUpnp => match command {
            CastPlaybackCommand::LoadMedia { url, .. } => (
                "AVTransport#SetAVTransportURI",
                format!(
                    "<u:SetAVTransportURI xmlns:u=\"urn:schemas-upnp-org:service:AVTransport:1\">\
                     <InstanceID>0</InstanceID><CurrentURI>{}</CurrentURI>\
                     <CurrentURIMetaData></CurrentURIMetaData></u:SetAVTransportURI>",
                    escape_xml(url)
                ),
            ),
            CastPlaybackCommand::Play => (
                "AVTransport#Play",
                "<u:Play xmlns:u=\"urn:schemas-upnp-org:service:AVTransport:1\">\
                 <InstanceID>0</InstanceID><Speed>1</Speed></u:Play>"
                    .to_string(),
            ),
            CastPlaybackCommand::Pause => (
                "AVTransport#Pause",
                "<u:Pause xmlns:u=\"urn:schemas-upnp-org:service:AVTransport:1\">\
                 <InstanceID>0</InstanceID></u:Pause>"
                    .to_string(),
            ),
            CastPlaybackCommand::Seek(pos) => {
                let secs = clamp_media_position_sec(*pos).floor() as u64;
                let h = secs / 3600;
                let m = (secs % 3600) / 60;
                let s = secs % 60;
                (
                    "AVTransport#Seek",
                    format!(
                        "<u:Seek xmlns:u=\"urn:schemas-upnp-org:service:AVTransport:1\">\
                         <InstanceID>0</InstanceID><Unit>REL_TIME</Unit>\
                         <Target>{h:02}:{m:02}:{s:02}</Target></u:Seek>"
                    ),
                )
            }
            CastPlaybackCommand::SetVolume(vol) => {
                let safe_vol = if vol.is_finite() {
                    vol.clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let pct = (safe_vol * 100.0).round() as u8;
                (
                    "RenderingControl#SetVolume",
                    format!(
                        "<u:SetVolume xmlns:u=\"urn:schemas-upnp-org:service:RenderingControl:1\">\
                         <InstanceID>0</InstanceID><Channel>Master</Channel>\
                         <DesiredVolume>{pct}</DesiredVolume></u:SetVolume>"
                    ),
                )
            }
            CastPlaybackCommand::Stop => (
                "AVTransport#Stop",
                "<u:Stop xmlns:u=\"urn:schemas-upnp-org:service:AVTransport:1\">\
                 <InstanceID>0</InstanceID></u:Stop>"
                    .to_string(),
            ),
        },
        CastProtocol::AirPlay => match command {
            CastPlaybackCommand::LoadMedia {
                url,
                start_position_sec,
                ..
            } => {
                let safe_start = clamp_media_position_sec(*start_position_sec);
                (
                    "POST /play",
                    format!("Content-Location: {url}\r\nStart-Position: {safe_start}\r\n"),
                )
            }
            CastPlaybackCommand::Play => ("POST /rate?value=1.0", String::new()),
            CastPlaybackCommand::Pause => ("POST /rate?value=0.0", String::new()),
            CastPlaybackCommand::Seek(pos) => {
                let safe_pos = clamp_media_position_sec(*pos);
                ("POST /scrub", format!("position={safe_pos:.3}"))
            }
            CastPlaybackCommand::SetVolume(vol) => {
                let safe_vol = if vol.is_finite() {
                    vol.clamp(0.0, 1.0)
                } else {
                    0.0
                };
                ("POST /volume", format!("volume={safe_vol:.3}"))
            }
            CastPlaybackCommand::Stop => ("POST /stop", String::new()),
        },
    };
    CastWireCommand {
        protocol: device.protocol,
        target_ip: device.ip_addr,
        target_port: device.port,
        endpoint_hint: endpoint_hint.to_string(),
        payload,
    }
}

fn escape_xml(input: &str) -> std::borrow::Cow<'_, str> {
    if !input
        .bytes()
        .any(|b| matches!(b, b'&' | b'<' | b'>' | b'"' | b'\''))
    {
        return std::borrow::Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    std::borrow::Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_dns_labels(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.trim_end_matches('.').split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn push_rr(buf: &mut Vec<u8>, name: &str, rtype: u16, rdata: &[u8]) {
        buf.extend_from_slice(&encode_dns_labels(name));
        buf.extend_from_slice(&rtype.to_be_bytes());
        buf.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        buf.extend_from_slice(&120u32.to_be_bytes()); // TTL
        buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        buf.extend_from_slice(rdata);
    }

    fn build_synthetic_chromecast_mdns_response() -> Vec<u8> {
        let instance = "Chromecast-LivingRoom._googlecast._tcp.local";
        let host = "chromecast-living.local";

        let mut pkt = Vec::new();
        // Header: ID=0, Flags=0x8400 (response+AA), QD=0, AN=1, NS=0, AR=3
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0x8400u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&3u16.to_be_bytes());

        // AN1: PTR _googlecast._tcp.local -> Chromecast-LivingRoom._googlecast._tcp.local
        let ptr_rdata = encode_dns_labels(instance);
        push_rr(&mut pkt, MDNS_SERVICE_CHROMECAST, DNS_TYPE_PTR, &ptr_rdata);

        // AR1: SRV -> port 8009, target chromecast-living.local
        let mut srv_rdata = Vec::new();
        srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
        srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
        srv_rdata.extend_from_slice(&8009u16.to_be_bytes());
        srv_rdata.extend_from_slice(&encode_dns_labels(host));
        push_rr(&mut pkt, instance, DNS_TYPE_SRV, &srv_rdata);

        // AR2: TXT -> id=cc-abc123, fn=Living Room TV, md=Chromecast Ultra
        let mut txt_rdata = Vec::new();
        for kv in ["id=cc-abc123", "fn=Living Room TV", "md=Chromecast Ultra"] {
            txt_rdata.push(kv.len() as u8);
            txt_rdata.extend_from_slice(kv.as_bytes());
        }
        push_rr(&mut pkt, instance, DNS_TYPE_TXT, &txt_rdata);

        // AR3: A -> 192.168.1.42
        push_rr(&mut pkt, host, DNS_TYPE_A, &[192, 168, 1, 42]);

        pkt
    }

    #[test]
    fn zero_passive_sockets_at_rest_and_opt_in_discovery_lifecycle() {
        let mut ctrl = OptInCastController::new();
        assert!(!ctrl.is_discovery_active());
        assert_eq!(ctrl.active_socket_count(), 0);
        assert_eq!(ctrl.mullvad_lan_exception_target(), None);

        // Packet ingestion while discovery is inactive must be strictly rejected
        let ssdp_raw = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.20:1400/desc.xml\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\nUSN: uuid:speaker-1::urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n";
        assert_eq!(
            ctrl.ingest_ssdp_packet(ssdp_raw, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 1000),
            Err(CastError::DiscoveryInactive)
        );

        // Explicit user opt-in activates discovery and produces SSDP + mDNS probes
        let probes = ctrl.begin_user_discovery_session(1000).expect("Start discovery");
        assert!(ctrl.is_discovery_active());
        assert!((1..=2).contains(&ctrl.active_socket_count()));
        assert_eq!(probes.len(), 4);

        // Discovery auto-expires after DEFAULT_DISCOVERY_TTL_MS
        assert_eq!(
            ctrl.ingest_ssdp_packet(
                ssdp_raw,
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
                1000 + DEFAULT_DISCOVERY_TTL_MS
            ),
            Err(CastError::DiscoveryInactive)
        );
        assert!(!ctrl.is_discovery_active());
        assert_eq!(ctrl.active_socket_count(), 0);

        // Re-open and confirm manual close drops sockets immediately
        let _ = ctrl.begin_user_discovery_session(20_000).expect("Restart discovery");
        assert!(ctrl.is_discovery_active());
        ctrl.end_discovery_session();
        assert!(!ctrl.is_discovery_active());
        assert_eq!(ctrl.active_socket_count(), 0);
    }

    #[test]
    fn ssdp_msearch_builder_and_response_parser() {
        let req = build_ssdp_msearch_request(SSDP_ST_MEDIA_RENDERER, 3);
        let req_str = std::str::from_utf8(&req).unwrap();
        assert!(req_str.starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert!(req_str.contains("MAN: \"ssdp:discover\""));
        assert!(req_str.contains("ST: urn:schemas-upnp-org:device:MediaRenderer:1"));

        let dlna_resp = b"HTTP/1.1 200 OK\r\n\
            CACHE-CONTROL: max-age=1800\r\n\
            LOCATION: http://192.168.10.55:49152/description.xml\r\n\
            SERVER: Linux/5.15 UPnP/1.1 MiniDLNA/1.3\r\n\
            ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n\
            USN: uuid:4d696e69-444c-164e-9d41::urn:schemas-upnp-org:device:MediaRenderer:1\r\n\
            FRIENDLYNAME.DLNA.ORG: Studio HiFi Renderer\r\n\r\n";

        let dev = parse_ssdp_response(
            dlna_resp,
            IpAddr::V4(Ipv4Addr::new(192, 168, 10, 55)),
            2000,
        )
        .expect("Parse DLNA SSDP");

        assert_eq!(dev.protocol, CastProtocol::DlnaUpnp);
        assert_eq!(dev.friendly_name, "Studio HiFi Renderer");
        assert_eq!(dev.ip_addr, IpAddr::V4(Ipv4Addr::new(192, 168, 10, 55)));
        assert_eq!(dev.port, 49152);
        assert_eq!(dev.id, "uuid:4d696e69-444c-164e-9d41");

        // Malformed SSDP packet rejected cleanly
        assert!(matches!(
            parse_ssdp_response(b"GARBAGE", IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 2000),
            Err(CastError::MalformedSsdp(_))
        ));
    }

    #[test]
    fn mdns_query_builder_response_parser_and_pointer_loop_dos_protection() {
        let query = build_mdns_ptr_query(MDNS_SERVICE_CHROMECAST).expect("Build mDNS query");
        let questions = parse_mdns_query(&query).expect("Parse own mDNS query");
        assert_eq!(questions.len(), 1);
        assert_eq!(questions[0].qname, MDNS_SERVICE_CHROMECAST);
        assert_eq!(questions[0].qtype, DNS_TYPE_PTR);
        assert!(questions[0].unicast_response);

        let resp = build_synthetic_chromecast_mdns_response();
        let devices = parse_mdns_response(
            &resp,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
            5000,
        )
        .expect("Parse Chromecast mDNS response");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].protocol, CastProtocol::Chromecast);
        assert_eq!(devices[0].id, "cc-abc123");
        assert_eq!(devices[0].friendly_name, "Living Room TV");
        assert_eq!(devices[0].model_name.as_deref(), Some("Chromecast Ultra"));
        assert_eq!(devices[0].ip_addr, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)));
        assert_eq!(devices[0].port, 8009);

        // Malicious self-referential DNS compression pointer loop (0xC0 0x0C pointing to byte 12)
        let mut loop_pkt = vec![0u8; 12];
        loop_pkt[5] = 1; // QDCOUNT = 1
        loop_pkt.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x0C, 0x00, 0x01]);
        assert!(matches!(
            parse_mdns_query(&loop_pkt),
            Err(CastError::MalformedMdns(_))
        ));
    }

    #[test]
    fn playback_state_machine_and_single_host_mullvad_lan_exception() {
        let mut ctrl = OptInCastController::new();
        ctrl.begin_user_discovery_session(1000).unwrap();

        let resp = build_synthetic_chromecast_mdns_response();
        let discovered = ctrl
            .ingest_mdns_packet(&resp, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), 1100)
            .unwrap();
        assert_eq!(discovered.len(), 1);

        // Connect to chosen Chromecast -> closes discovery socket & produces strict /32 LAN exception
        let exc = ctrl.connect_device("cc-abc123").expect("Connect device");
        assert!(!ctrl.is_discovery_active());
        assert_eq!(ctrl.active_socket_count(), 0);
        assert_eq!(exc.target_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)));
        assert_eq!(exc.target_port, 8009);
        assert_eq!(exc.single_host_cidr, "192.168.1.42/32");
        assert!(!exc.allow_multicast);
        assert_eq!(ctrl.mullvad_lan_exception_target(), Some(exc));

        // LoadMedia -> Play -> Pause -> Seek -> SetVolume -> Stop
        let load_wire = ctrl
            .send_command(CastPlaybackCommand::LoadMedia {
                url: "https://media.example/stream.mp4".into(),
                title: "Singularity Demo".into(),
                content_type: "video/mp4".into(),
                start_position_sec: 12.5,
            })
            .expect("LoadMedia");
        assert!(load_wire.payload.contains("\"LOAD\""));

        ctrl.send_command(CastPlaybackCommand::Pause).expect("Pause");
        assert!(matches!(ctrl.session_state(), CastSessionState::Paused { .. }));

        ctrl.send_command(CastPlaybackCommand::Seek(95.0)).expect("Seek");
        ctrl.send_command(CastPlaybackCommand::SetVolume(0.75))
            .expect("SetVolume");
        ctrl.send_command(CastPlaybackCommand::Play).expect("Play");
        match ctrl.session_state() {
            CastSessionState::Playing {
                position_sec,
                volume,
                ..
            } => {
                assert_eq!(*position_sec, 95.0);
                assert_eq!(*volume, 0.75);
            }
            other => panic!("Expected Playing, got {other:?}"),
        }

        // Unsafe URL schemes must be rejected
        assert!(matches!(
            ctrl.send_command(CastPlaybackCommand::LoadMedia {
                url: "file:///etc/passwd".into(),
                title: "bad".into(),
                content_type: "text/plain".into(),
                start_position_sec: 0.0,
            }),
            Err(CastError::InvalidMediaUrl(_))
        ));

        ctrl.send_command(CastPlaybackCommand::Stop).expect("Stop");
        assert!(matches!(ctrl.session_state(), CastSessionState::Stopped { .. }));

        // Disconnect clears the Mullvad LAN exception immediately
        ctrl.disconnect();
        assert_eq!(ctrl.mullvad_lan_exception_target(), None);
        assert_eq!(ctrl.session_state(), &CastSessionState::Idle);

        // Non-LAN public IP must NEVER get a Mullvad LAN exception
        let public_dev = CastDevice {
            id: "evil-wan".into(),
            friendly_name: "External".into(),
            protocol: CastProtocol::Chromecast,
            ip_addr: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            port: 8009,
            model_name: None,
            location_url: None,
            service_type: None,
            discovered_at_ms: 0,
        };
        assert_eq!(mullvad_lan_exception_for_device(&public_dev), None);
    }

    #[test]
    fn airplay_mdns_and_dlna_airplay_wire_commands() {
        let instance = "Bedroom-AppleTV._airplay._tcp.local";
        let host = "bedroom-tv.local";
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0x8400u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&3u16.to_be_bytes());

        let ptr_rdata = encode_dns_labels(instance);
        push_rr(&mut pkt, MDNS_SERVICE_AIRPLAY, DNS_TYPE_PTR, &ptr_rdata);

        let mut srv_rdata = Vec::new();
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&7000u16.to_be_bytes());
        srv_rdata.extend_from_slice(&encode_dns_labels(host));
        push_rr(&mut pkt, instance, DNS_TYPE_SRV, &srv_rdata);

        let mut txt_rdata = Vec::new();
        for kv in ["deviceid=AA:BB:CC:DD:EE:FF", "model=AppleTV6,2"] {
            txt_rdata.push(kv.len() as u8);
            txt_rdata.extend_from_slice(kv.as_bytes());
        }
        push_rr(&mut pkt, instance, DNS_TYPE_TXT, &txt_rdata);
        push_rr(&mut pkt, host, DNS_TYPE_A, &[10, 0, 0, 88]);

        let mut ctrl = OptInCastController::new();
        ctrl.begin_user_discovery_session(10).unwrap();
        let found = ctrl
            .ingest_mdns_packet(&pkt, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 88)), 20)
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].protocol, CastProtocol::AirPlay);
        assert_eq!(found[0].id, "AA:BB:CC:DD:EE:FF");
        assert_eq!(found[0].model_name.as_deref(), Some("AppleTV6,2"));

        let exc = ctrl.connect_device("AA:BB:CC:DD:EE:FF").unwrap();
        assert_eq!(exc.single_host_cidr, "10.0.0.88/32");
        let airplay_wire = ctrl
            .send_command(CastPlaybackCommand::LoadMedia {
                url: "https://cdn.example/video.m3u8".into(),
                title: "Stream".into(),
                content_type: "application/x-mpegURL".into(),
                start_position_sec: 5.0,
            })
            .unwrap();
        assert_eq!(airplay_wire.endpoint_hint, "POST /play");
        assert!(airplay_wire.payload.contains("https://cdn.example/video.m3u8"));

        // DLNA SOAP command check
        ctrl.begin_user_discovery_session(30).unwrap();
        let ssdp = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.50.9:1400/desc.xml\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\nUSN: uuid:dlna-tv::urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n";
        ctrl.ingest_ssdp_packet(ssdp, IpAddr::V4(Ipv4Addr::new(192, 168, 50, 9)), 35)
            .unwrap();
        ctrl.connect_device("uuid:dlna-tv").unwrap();
        let dlna_wire = ctrl
            .send_command(CastPlaybackCommand::SetVolume(0.5))
            .unwrap();
        assert_eq!(dlna_wire.endpoint_hint, "RenderingControl#SetVolume");
        assert!(dlna_wire.payload.contains("<DesiredVolume>50</DesiredVolume>"));
    }

    #[test]
    fn security_mdns_255_octet_limit_ssdp_source_ip_and_metadata_exclusion() {
        // Cloud metadata / IPv4 APIPA must never be treated as a valid local LAN cast target
        assert!(!is_local_lan_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(!is_local_lan_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1))));
        assert!(!is_local_lan_ip(IpAddr::V6(
            "::ffff:169.254.169.254".parse().unwrap()
        )));
        assert!(is_local_lan_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));

        // Spoofed SSDP LOCATION pointing to another IP than source_ip must be rejected
        let spoofed_ssdp = b"HTTP/1.1 200 OK\r\nLOCATION: http://169.254.169.254:80/latest/meta-data/\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\nUSN: uuid:spoof::urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n";
        assert!(matches!(
            parse_ssdp_response(spoofed_ssdp, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 100),
            Err(CastError::MalformedSsdp(_))
        ));

        // mDNS name > 255 octets (RFC 1035 violation) must be rejected
        let mut oversized = vec![0u8; 12];
        oversized[5] = 1; // QDCOUNT = 1
        for _ in 0..5 {
            oversized.push(60);
            oversized.extend_from_slice(&[b'a'; 60]);
        }
        oversized.push(0);
        oversized.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01]);
        assert!(matches!(
            parse_mdns_query(&oversized),
            Err(CastError::MalformedMdns(_))
        ));

        // Discovered devices map must be strictly bounded to MAX_DISCOVERED_DEVICES
        let mut ctrl = OptInCastController::new();
        ctrl.begin_user_discovery_session(1000).unwrap();
        for idx in 0..(MAX_DISCOVERED_DEVICES + 10) {
            let ip = IpAddr::V4(Ipv4Addr::new(
                192,
                168,
                ((idx / 200) + 1) as u8,
                ((idx % 200) + 1) as u8,
            ));
            let pkt = format!(
                "HTTP/1.1 200 OK\r\nLOCATION: http://{ip}:1400/desc.xml\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\nUSN: uuid:dev-{idx}::urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n"
            );
            ctrl.ingest_ssdp_packet(pkt.as_bytes(), ip, 1000 + idx as u64)
                .unwrap();
        }
        assert_eq!(ctrl.discovered_devices().len(), MAX_DISCOVERED_DEVICES);
    }

    #[test]
    fn security_ssdp_location_ssrf_media_crlf_and_mdns_spoof_hijack_hardening() {
        let lan_src = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));

        // 1. SSDP LOCATION anti-SSRF: domain name, uppercase scheme with wrong IP, userinfo,
        //    dangerous scheme, control/whitespace, and port 0 MUST all be rejected
        for bad_loc in [
            "http://169.254.169.254.nip.io/latest/meta-data/",
            "http://attacker.example/desc.xml",
            "HTTP://169.254.169.254:80/desc.xml",
            "http://user@192.168.1.50:1400/desc.xml",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://192.168.1.50:0/desc.xml",
            "http://192.168.1.50:1400/desc.xml foo",
        ] {
            let pkt = format!(
                "HTTP/1.1 200 OK\r\nLOCATION: {bad_loc}\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\nUSN: uuid:bad-loc::urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n"
            );
            assert!(
                matches!(
                    parse_ssdp_response(pkt.as_bytes(), lan_src, 100),
                    Err(CastError::MalformedSsdp(_))
                ),
                "Expected SSDP LOCATION '{bad_loc}' to be rejected"
            );
        }

        // Valid uppercase scheme matching source_ip is accepted with validated_location preserved
        let valid_upper = b"HTTP/1.1 200 OK\r\nLOCATION: HTTP://192.168.1.50:1400/desc.xml\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\nUSN: uuid:ok-upper::urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n";
        let dev = parse_ssdp_response(valid_upper, lan_src, 100).expect("Valid uppercase HTTP URL");
        assert_eq!(dev.port, 1400);
        assert_eq!(
            dev.location_url.as_deref(),
            Some("HTTP://192.168.1.50:1400/desc.xml")
        );

        // 2. validate_media_url: CRLF with leading/trailing newlines, internal whitespace,
        //    userinfo, loopback, and cloud metadata SSRF MUST be rejected
        for bad_media in [
            "\r\nhttps://media.example/v.mp4\r\n",
            "https://media.example/v.mp4\r\nInjected: 1",
            "https://media.example/has space.mp4",
            "https://user:pass@media.example/v.mp4",
            "http://127.0.0.1:8008/setup/eureka_info",
            "http://localhost:8008/setup",
            "http://sub.localhost/video.mp4",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]:8008/setup",
            "http://[::ffff:127.0.0.1]/setup",
            "http://[fe80::1]/video.mp4",
        ] {
            assert!(
                matches!(validate_media_url(bad_media), Err(CastError::InvalidMediaUrl(_))),
                "Expected media URL '{bad_media:?}' to be rejected"
            );
        }
        assert!(validate_media_url("https://cdn.example/video.mp4").is_ok());

        // 3. mDNS IP spoofing & port 0 rejection + active device hijack protection
        let resp = build_synthetic_chromecast_mdns_response(); // A = 192.168.1.42, id = cc-abc123
        let spoofed_src = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99));
        let spoofed = parse_mdns_response(&resp, spoofed_src, 5000).expect("Parse packet");
        assert!(
            spoofed.is_empty(),
            "mDNS response announcing 192.168.1.42 from 192.168.1.99 must be dropped"
        );

        // Active device hijack attempt via SSDP from a different LAN IP reusing the same device id
        let mut ctrl = OptInCastController::new();
        ctrl.begin_user_discovery_session(1000).unwrap();
        let legit_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));
        ctrl.ingest_mdns_packet(&resp, legit_ip, 1001).unwrap();
        ctrl.connect_device("cc-abc123").unwrap();

        ctrl.begin_user_discovery_session(2000).unwrap();
        let hijack_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 200));
        let hijack_ssdp = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.200:8009/desc.xml\r\nST: urn:dial-multiscreen-org:service:dial:1\r\nUSN: cc-abc123::urn:dial-multiscreen-org:service:dial:1\r\n\r\n";
        let _ = ctrl.ingest_ssdp_packet(hijack_ssdp, hijack_ip, 2001);

        let active = ctrl.active_device().expect("Active device must still exist");
        assert_eq!(active.ip_addr, legit_ip);
        assert_eq!(
            ctrl.mullvad_lan_exception_target().unwrap().target_ip,
            legit_ip
        );
    }

    #[test]
    fn security_validate_media_url_blocks_backslash_obfuscated_ipv4_and_ipv6_zone_id() {
        for bad_media in [
            // Backslash authority confusion (Chromium/Chromecast normalizes '\' to '/')
            "http://127.0.0.1\\setup/eureka_info",
            "http://169.254.169.254\\latest/meta-data/",
            "http://localhost\\setup/eureka_info",
            // WHATWG / inet_aton non-canonical IPv4 literals (decimal, hex, octal, short-form, 0)
            "http://2130706433:8008/setup/eureka_info",
            "http://0x7f000001:8008/setup/eureka_info",
            "http://0177.0.0.1:8008/setup/eureka_info",
            "http://127.1:8008/setup/eureka_info",
            "http://2852039166/latest/meta-data/",
            "http://0:8008/setup",
            "http://0x08080808/video.mp4",
            "http://134744072/video.mp4",
            "http://010.010.010.010/video.mp4",
            "http://127.0.0.08/setup",
            // 0.0.0.0/8, RFC1918 private, CGNAT 100.64/10
            "http://0.1.2.3:8008/setup",
            "http://10.0.0.1/video.mp4",
            "http://172.16.0.1/video.mp4",
            "http://192.168.1.1/video.mp4",
            "http://100.64.0.1/video.mp4",
            // IPv6 Zone-ID, ULA, IPv4-mapped private/0.0.0.0/8
            "http://[fe80::1%25eth0]/video.mp4",
            "http://[fe80::1%eth0]/video.mp4",
            "http://[2606:4700:4700::1111%25eth0]/video.mp4",
            "http://[fc00::1]/video.mp4",
            "http://[::ffff:10.0.0.1]/video.mp4",
            "http://[::ffff:0.1.2.3]/video.mp4",
            // Invalid / empty / out-of-range ports and malformed brackets
            "http://cdn.example:/video.mp4",
            "http://cdn.example:0/video.mp4",
            "http://cdn.example:65536/video.mp4",
            "http://cdn.example:abc/video.mp4",
            "http://[2606:4700:4700::1111]:/video.mp4",
            "http://[2606:4700:4700::1111]:0/video.mp4",
            "http://[2606:4700:4700::1111]evil/video.mp4",
            "http://[2606:4700:4700::1111/video.mp4",
        ] {
            assert!(
                matches!(validate_media_url(bad_media), Err(CastError::InvalidMediaUrl(_))),
                "Expected SSRF/invalid media URL '{bad_media:?}' to be rejected"
            );
        }

        // Legitimate public media URLs (domain, domain+port, canonical public IPv4/IPv6) remain accepted
        for ok_media in [
            "https://cdn.example/video.mp4",
            "https://cdn.example:8443/live/stream.m3u8",
            "http://93.184.216.34:8080/video.mp4",
            "https://[2606:4700:4700::1111]:443/video.mp4",
        ] {
            assert!(
                validate_media_url(ok_media).is_ok(),
                "Expected legitimate media URL '{ok_media:?}' to be accepted"
            );
        }
    }

    #[test]
    fn regression_mdns_rdata_bounds_txt_empty_ssdp_byebye_and_ipv6_location() {
        // 1. build_mdns_ptr_query enforces RFC 1035 255-octet total name limit
        let too_long_name = format!(
            "{}.{}.{}.{}.{}",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60),
            "e".repeat(60)
        );
        assert!(matches!(
            build_mdns_ptr_query(&too_long_name),
            Err(CastError::MalformedMdns(_))
        ));

        // 2. PTR RDATA with rdlength=0 or truncated name overflowing into next RR must be rejected
        let mut bad_ptr = vec![0u8; 12];
        bad_ptr[7] = 2; // ANCOUNT = 2
        // RR1: PTR with rdlength = 0
        bad_ptr.extend_from_slice(&encode_dns_labels(MDNS_SERVICE_CHROMECAST));
        bad_ptr.extend_from_slice(&DNS_TYPE_PTR.to_be_bytes());
        bad_ptr.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        bad_ptr.extend_from_slice(&120u32.to_be_bytes());
        bad_ptr.extend_from_slice(&0u16.to_be_bytes()); // rdlength = 0
        // RR2: dummy record immediately following
        push_rr(&mut bad_ptr, "dummy.local", DNS_TYPE_A, &[192, 168, 1, 10]);
        assert!(matches!(
            parse_mdns_response(&bad_ptr, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 1),
            Err(CastError::MalformedMdns(_))
        ));

        // SRV whose target name overflows its declared RDLENGTH into the following RR
        let mut bad_srv = vec![0u8; 12];
        bad_srv[7] = 2; // ANCOUNT = 2
        bad_srv.extend_from_slice(&encode_dns_labels("TV._googlecast._tcp.local"));
        bad_srv.extend_from_slice(&DNS_TYPE_SRV.to_be_bytes());
        bad_srv.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        bad_srv.extend_from_slice(&120u32.to_be_bytes());
        bad_srv.extend_from_slice(&8u16.to_be_bytes()); // 6 bytes fixed + only 2 bytes of target
        bad_srv.extend_from_slice(&[0, 0, 0, 0, 0x1F, 0x49]); // prio/weight/port=8009
        bad_srv.extend_from_slice(&[0x05, b'a']); // claims 5-byte label, overflowing rdlength!
        bad_srv.extend_from_slice(&[b'b', b'c', b'd', b'e', 0x00]); // trailing bytes outside RDATA
        assert!(matches!(
            parse_mdns_response(&bad_srv, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 1),
            Err(CastError::MalformedMdns(_))
        ));

        // 3. TXT record with leading 0x00 empty string still parses subsequent id/fn/md entries
        let mut fields = MdnsTxtFields::default();
        let mut txt = vec![0x00u8];
        for kv in ["id=dev-1", "fn=Studio TV"] {
            txt.push(kv.len() as u8);
            txt.extend_from_slice(kv.as_bytes());
        }
        parse_dns_txt_rdata_into(&txt, &mut fields);
        assert_eq!(fields.id.as_deref(), Some("dev-1"));
        assert_eq!(fields.fn_name.as_deref(), Some("Studio TV"));

        // 4. SSDP NOTIFY with NTS: ssdp:byebye must not register a departing device
        let byebye = b"NOTIFY * HTTP/1.1\r\nNT: urn:schemas-upnp-org:device:MediaRenderer:1\r\nNTS: ssdp:byebye\r\nUSN: uuid:leaving-dev::urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n";
        assert!(matches!(
            parse_ssdp_response(byebye, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 100),
            Err(CastError::MalformedSsdp(_))
        ));

        // 5. build_ssdp_msearch_request strips CRLF control characters from search_target
        let req = build_ssdp_msearch_request("urn:test\r\nX-Injected: 1", 2);
        let req_str = std::str::from_utf8(&req).unwrap();
        assert!(!req_str.contains("\r\nX-Injected:"));

        // 6. extract_ip_and_port_from_http_url rejects unbracketed IPv6 and bracketed IPv4
        assert_eq!(
            extract_ip_and_port_from_http_url("http://fc00::1:1400/desc.xml"),
            None
        );
        assert_eq!(
            extract_ip_and_port_from_http_url("http://[192.168.1.50]:1400/desc.xml"),
            None
        );
        assert_eq!(
            extract_ip_and_port_from_http_url("http://[fc00::1]:1400/desc.xml"),
            Some(("fc00::1".parse().unwrap(), 1400))
        );
    }

    #[test]
    fn test_mdns_aaaa_ipv6_sanitized_lan_metadata_and_cloud_metadata_url_block() {
        // 1. mDNS AAAA IPv6 ULA receiver without .expect()
        let instance = "LivingRoom-IPv6._googlecast._tcp.local";
        let host = "living-v6.local";
        let ipv6: Ipv6Addr = "fd12:3456:789a::42".parse().unwrap();

        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0x8400u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&3u16.to_be_bytes());

        let ptr_rdata = encode_dns_labels(instance);
        push_rr(&mut pkt, MDNS_SERVICE_CHROMECAST, DNS_TYPE_PTR, &ptr_rdata);

        let mut srv_rdata = Vec::new();
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&8009u16.to_be_bytes());
        srv_rdata.extend_from_slice(&encode_dns_labels(host));
        push_rr(&mut pkt, instance, DNS_TYPE_SRV, &srv_rdata);

        let mut txt_rdata = Vec::new();
        for kv in ["id=v6-cast-1", "fn=OLED\x1b[31mTV\x00Name"] {
            txt_rdata.push(kv.len() as u8);
            txt_rdata.extend_from_slice(kv.as_bytes());
        }
        push_rr(&mut pkt, instance, DNS_TYPE_TXT, &txt_rdata);
        push_rr(&mut pkt, host, DNS_TYPE_AAAA, &ipv6.octets());

        let devices = parse_mdns_response(&pkt, IpAddr::V6(ipv6), 1234).expect("parse AAAA mDNS");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].ip_addr, IpAddr::V6(ipv6));
        assert!(!devices[0].friendly_name.chars().any(|c| c.is_control()));

        let exc = mullvad_lan_exception_for_device(&devices[0]).expect("ULA /128 exception");
        assert_eq!(exc.single_host_cidr, "fd12:3456:789a::42/128");
        assert!(!exc.allow_multicast);

        // 2. Cloud metadata hostname blocked in validate_media_url
        assert!(matches!(
            validate_media_url("http://metadata.google.internal/computeMetadata/v1/"),
            Err(CastError::InvalidMediaUrl(_))
        ));
    }

    #[test]
    fn test_wave1_cast_security_hardening() {
        // 1. Single-label hostnames and DNS rebinding IPs rejected
        for single in [
            "http://metadata/computeMetadata/v1/",
            "http://router/admin",
            "http://nas/video.mp4",
            "https://intranet/media.m3u8",
        ] {
            assert!(matches!(
                validate_media_url(single),
                Err(CastError::InvalidMediaUrl(_))
            ));
        }
        let rebind_res = validate_media_url_with_resolver("https://rebind.example/v.mp4", |_, _| {
            Ok(vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))])
        });
        assert!(matches!(rebind_res, Err(CastError::InvalidMediaUrl(_))));
        let pub_res = validate_media_url_with_resolver("https://cdn.example/v.mp4", |_, _| {
            Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
        });
        assert_eq!(pub_res.unwrap(), vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);

        // 2. Pinned inactive and active device anti-hijack
        let mut ctrl = OptInCastController::new();
        ctrl.begin_user_discovery_session(1000).unwrap();
        let legit_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        let legit_ssdp = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.50:1400/desc.xml\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\nUSN: uuid:pin-1::urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n";
        ctrl.ingest_ssdp_packet(legit_ssdp, legit_ip, 1001).unwrap();
        let spoof_inactive = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.99:1400/desc.xml\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\nUSN: uuid:pin-1::urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n";
        assert!(ctrl
            .ingest_ssdp_packet(spoof_inactive, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99)), 1002)
            .is_err());
        ctrl.connect_device("uuid:pin-1").unwrap();
        ctrl.begin_user_discovery_session(1100).unwrap();
        let mutate_active = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.50:8009/evil.xml\r\nST: urn:dial-multiscreen-org:service:dial:1\r\nUSN: uuid:pin-1::urn:dial-multiscreen-org:service:dial:1\r\n\r\n";
        assert!(ctrl.ingest_ssdp_packet(mutate_active, legit_ip, 1101).is_err());
        assert_eq!(ctrl.active_device().unwrap().port, 1400);
        assert_eq!(ctrl.active_device().unwrap().protocol, CastProtocol::DlnaUpnp);

        // 3. IPv4-mapped Mullvad CIDR normalized to /32 and unscoped fe80:: rejected
        let mapped_dev = CastDevice {
            id: "mapped".into(),
            friendly_name: "Mapped".into(),
            protocol: CastProtocol::DlnaUpnp,
            ip_addr: "::ffff:192.168.1.50".parse().unwrap(),
            port: 1400,
            model_name: None,
            location_url: None,
            service_type: None,
            discovered_at_ms: 0,
        };
        let exc = mullvad_lan_exception_for_device(&mapped_dev).unwrap();
        assert_eq!(exc.single_host_cidr, "192.168.1.50/32");
        assert_eq!(exc.target_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));
        let ll_dev = CastDevice {
            ip_addr: "fe80::1".parse().unwrap(),
            ..mapped_dev
        };
        assert!(mullvad_lan_exception_for_device(&ll_dev).is_none());

        // 4. SSDP status delimiter & duplicate header rejections
        assert!(matches!(
            parse_ssdp_response(b"HTTP/1.1 2000 ERROR\r\nLOCATION: http://192.168.1.50:1400/a\r\n\r\n", legit_ip, 1),
            Err(CastError::MalformedSsdp(_))
        ));
        let dup_nts = b"NOTIFY * HTTP/1.1\r\nNT: urn:schemas-upnp-org:device:MediaRenderer:1\r\nNTS: ssdp:byebye\r\nNTS: ssdp:alive\r\nUSN: uuid:x\r\n\r\n";
        assert!(matches!(
            parse_ssdp_response(dup_nts, legit_ip, 1),
            Err(CastError::MalformedSsdp(_))
        ));

        // 5. DLNA Seek clamping and AirPlay CRLF
        let dlna_dev = CastDevice {
            id: "d1".into(),
            friendly_name: "DLNA".into(),
            protocol: CastProtocol::DlnaUpnp,
            ip_addr: legit_ip,
            port: 1400,
            model_name: None,
            location_url: None,
            service_type: None,
            discovered_at_ms: 0,
        };
        let seek_wire = build_protocol_wire_command(&dlna_dev, &CastPlaybackCommand::Seek(f64::MAX));
        assert!(seek_wire.payload.contains("<Target>99:59:59</Target>"));
        let airplay_dev = CastDevice {
            protocol: CastProtocol::AirPlay,
            ..dlna_dev
        };
        let ap_wire = build_protocol_wire_command(
            &airplay_dev,
            &CastPlaybackCommand::LoadMedia {
                url: "https://cdn.example/v.m3u8".into(),
                title: "T".into(),
                content_type: "application/x-mpegURL".into(),
                start_position_sec: 1.0,
            },
        );
        assert!(ap_wire.payload.contains("\r\nStart-Position: 1\r\n"));
    }
}
