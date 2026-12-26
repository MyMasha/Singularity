//! End-to-End Encrypted Sync Transport Layer.
//!
//! Provides:
//! - `SealedSyncEnvelope`: Ed25519 device signature + XChaCha20-Poly1305 AEAD with canonical AAD
//!   `(chain_id, collection, device_id, seq)` + monotonic per-device anti-replay protection.
//! - `EncryptedFolderBackend`: Atomic `.singularity-delta.enc` filesystem synchronization backend.
//! - `LanSyncTransport`: Pure-Rust UDP discovery beacons and length-prefixed TCP envelope exchange.
//! - `SendTabPayload`: Encrypted instant tab handoff with optional media playback position.
//! - `DeviceRegistry` / `SyncDeviceInfo`: Member device registry with instant cryptographic revocation.
//! - Strict `respect_mullvad_killswitch` enforcement blocking all network sockets when engaged.

use crate::crdt::{CrdtDeltaPacket, SyncCollectionKind};
use crate::mnemonic::{hkdf_sha256_expand, hkdf_sha256_extract, SecretKey32, SyncMasterKeys};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    Key, Tag, XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;
use subtle::ConstantTimeEq;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

/// File suffix used by the Encrypted Folder synchronization backend.
pub const ENCRYPTED_DELTA_EXTENSION: &str = ".singularity-delta.enc";
/// 4-byte wire framing magic for legacy LAN discovery beacons and unencrypted test frames.
pub const LAN_FRAME_MAGIC: &[u8; 4] = b"SSYN";
/// 4-byte wire framing magic for X25519 + HKDF-SHA256 + XChaCha20-Poly1305 encrypted LAN TCP frames.
pub const LAN_ENCRYPTED_FRAME_MAGIC: &[u8; 4] = b"SSYE";
/// Maximum accepted envelope wire size over TCP/disk (16 MiB DoS cap).
pub const MAX_ENVELOPE_WIRE_BYTES: usize = 16 * 1024 * 1024;
/// Current sealed envelope format version.
pub const SEALED_ENVELOPE_VERSION: u8 = 1;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("Network sync operation blocked because Mullvad Kill-Switch is active and respect_mullvad_killswitch=true")]
    BlockedByMullvadKillSwitch,
    #[error("Envelope chain_id mismatch (belongs to a different sync chain)")]
    ChainIdMismatch,
    #[error("Envelope version {0} is unsupported")]
    UnsupportedVersion(u8),
    #[error("Sender device '{0}' has been revoked from this sync chain")]
    DeviceRevoked(String),
    #[error("Sender public key mismatch for registered device '{0}'")]
    DeviceKeyMismatch(String),
    #[error("Invalid Ed25519 public key or signature: {0}")]
    InvalidSignature(String),
    #[error("Replay attack detected for device '{device_id}' on stream '{stream}': seq {received_seq} <= last_seen {last_seen_seq}")]
    ReplayDetected {
        device_id: String,
        stream: String,
        received_seq: u64,
        last_seen_seq: u64,
    },
    #[error("Sequence number must be >= 1")]
    ZeroSequenceNumber,
    #[error("XChaCha20-Poly1305 AEAD encryption failed")]
    EncryptionFailed,
    #[error("XChaCha20-Poly1305 AEAD decryption/authentication failed (wrong key or tampered AAD/ciphertext)")]
    DecryptionFailed,
    #[error("Payload serialization error: {0}")]
    Serialization(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Malformed wire frame: {0}")]
    MalformedFrame(String),
    #[error("Invalid identifier or path component: {0}")]
    InvalidIdentifier(String),
}

/// Supported synchronization transport modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncTransportMode {
    /// Local network discovery & encrypted peer-to-peer exchange only (zero internet relays).
    P2pLanOnly,
    /// Prefer direct LAN P2P, falling back to an encrypted zero-knowledge relay.
    P2pWithRelay,
    /// Connect strictly to a user-controlled self-hosted blind relay URL.
    SelfHostedRelay,
    /// Pure filesystem sync via atomic `.singularity-delta.enc` files (e.g. Syncthing/Nextcloud/USB).
    EncryptedFolder,
}

/// Configuration for the sync transport layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncTransportConfig {
    pub mode: SyncTransportMode,
    pub encrypted_folder_path: Option<PathBuf>,
    pub self_hosted_relay_url: Option<String>,
    pub lan_discovery_port: u16,
    /// When `true` (default), all network sync sockets (LAN/Relay) are strictly halted while
    /// Mullvad Kill-Switch is active. Local `EncryptedFolder` disk I/O remains unaffected.
    pub respect_mullvad_killswitch: bool,
}

impl Default for SyncTransportConfig {
    fn default() -> Self {
        Self {
            mode: SyncTransportMode::P2pLanOnly,
            encrypted_folder_path: None,
            self_hosted_relay_url: None,
            lan_discovery_port: 47_821,
            respect_mullvad_killswitch: true,
        }
    }
}

/// Encrypted payload for instant tab handoff between member devices in the sync chain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SendTabPayload {
    pub payload_id: String,
    pub url: String,
    pub title: String,
    /// Optional media playback resume timestamp in seconds (e.g. video/podcast seek position).
    pub media_time_sec: Option<f64>,
    /// Target member `device_id`, or `"*"` to broadcast to all devices in the chain.
    pub target_device_id: String,
    pub sender_device_id: String,
    pub created_at_ms: u64,
}

/// Metadata for a member device enrolled in a sync chain, supporting revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncDeviceInfo {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub ed25519_pubkey_hex: String,
    pub enrolled_at_ms: u64,
    pub last_seen_ms: u64,
    pub revoked: bool,
    pub revoked_at_ms: Option<u64>,
}

/// Member device registry enforcing Ed25519 public key pinning and instant revocation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRegistry {
    devices: BTreeMap<String, SyncDeviceInfo>,
    #[serde(default)]
    revoked_pubkeys: BTreeSet<String>,
}

#[inline]
fn ct_ascii_to_lower(b: u8) -> u8 {
    let ge_a = ((u16::from(b).wrapping_sub(u16::from(b'A')) >> 15) as u8) ^ 1;
    let le_z = ((u16::from(b'Z').wrapping_sub(u16::from(b)) >> 15) as u8) ^ 1;
    b | ((ge_a & le_z) << 5)
}

fn ct_eq_ascii_ignore_case(a: &[u8], b: &[u8]) -> subtle::Choice {
    if a.len() != b.len() {
        return subtle::Choice::from(0u8);
    }
    let mut eq = subtle::Choice::from(1u8);
    for (&x, &y) in a.iter().zip(b.iter()) {
        eq &= ct_ascii_to_lower(x).ct_eq(&ct_ascii_to_lower(y));
    }
    eq
}

impl DeviceRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `pubkey_hex` (case-insensitive) belongs to any revoked device,
    /// evaluated in constant time across all known revoked public keys without heap allocations.
    pub fn is_pubkey_revoked(&self, pubkey_hex: &str) -> bool {
        let candidate = pubkey_hex.as_bytes();
        if candidate.is_empty() {
            return false;
        }
        let mut found = subtle::Choice::from(0u8);
        for revoked_pk in &self.revoked_pubkeys {
            found |= ct_eq_ascii_ignore_case(revoked_pk.as_bytes(), candidate);
        }
        for dev in self.devices.values().filter(|d| d.revoked) {
            found |= ct_eq_ascii_ignore_case(dev.ed25519_pubkey_hex.as_bytes(), candidate);
        }
        bool::from(found)
    }

    /// Returns `true` if at least one device or public key has been revoked on this registry.
    pub fn has_revoked_devices(&self) -> bool {
        !self.revoked_pubkeys.is_empty() || self.devices.values().any(|d| d.revoked)
    }

    /// Registers or updates a device entry. If the device or its public key was previously revoked,
    /// revocation is strictly preserved. Refuses to overwrite the pinned Ed25519 public key of an
    /// already-enrolled active device (prefer [`Self::try_register_device`] to observe errors).
    pub fn register_device(&mut self, info: SyncDeviceInfo) {
        let _ = self.try_register_device(info);
    }

    /// Registers or updates a device entry, returning [`TransportError::DeviceKeyMismatch`] if an
    /// already-enrolled active `device_id` presents a different Ed25519 public key.
    pub fn try_register_device(&mut self, mut info: SyncDeviceInfo) -> Result<(), TransportError> {
        let normalized_pk = info.ed25519_pubkey_hex.to_ascii_lowercase();
        if let Some(existing) = self.devices.get(&info.device_id) {
            if !existing.revoked
                && !existing.ed25519_pubkey_hex.is_empty()
                && !bool::from(ct_eq_ascii_ignore_case(
                    existing.ed25519_pubkey_hex.as_bytes(),
                    info.ed25519_pubkey_hex.as_bytes(),
                ))
            {
                return Err(TransportError::DeviceKeyMismatch(info.device_id));
            }
            if existing.revoked {
                info.revoked = true;
                info.revoked_at_ms = existing.revoked_at_ms;
            }
        }
        if self.is_pubkey_revoked(&normalized_pk) {
            info.revoked = true;
            if info.revoked_at_ms.is_none() {
                info.revoked_at_ms = Some(info.enrolled_at_ms);
            }
        }
        if info.revoked && !normalized_pk.is_empty() {
            self.revoked_pubkeys.insert(normalized_pk);
        }
        self.devices.insert(info.device_id.clone(), info);
        Ok(())
    }

    /// Permanently marks `device_id` (and its Ed25519 public key) as revoked so future envelopes
    /// from it are rejected immediately even if the sender changes `device_id`.
    pub fn revoke_device(&mut self, device_id: &str, revoked_at_ms: u64) -> bool {
        if let Some(dev) = self.devices.get_mut(device_id) {
            dev.revoked = true;
            dev.revoked_at_ms = Some(revoked_at_ms);
            if !dev.ed25519_pubkey_hex.is_empty() {
                self.revoked_pubkeys
                    .insert(dev.ed25519_pubkey_hex.to_ascii_lowercase());
            }
            true
        } else {
            false
        }
    }

    pub fn is_revoked(&self, device_id: &str) -> bool {
        self.devices
            .get(device_id)
            .map(|d| d.revoked)
            .unwrap_or(false)
    }

    pub fn get(&self, device_id: &str) -> Option<&SyncDeviceInfo> {
        self.devices.get(device_id)
    }

    pub fn active_devices(&self) -> Vec<&SyncDeviceInfo> {
        self.devices.values().filter(|d| !d.revoked).collect()
    }

    pub fn all_devices(&self) -> Vec<&SyncDeviceInfo> {
        self.devices.values().collect()
    }

    /// Validates that neither `device_id` nor `sender_pubkey_hex` is revoked, enforces pinned
    /// Ed25519 public key identity for enrolled devices, and blocks silent TOFU enrollment of
    /// unknown devices once a revocation has occurred on the chain.
    pub fn verify_authorized_sender(
        &self,
        device_id: &str,
        sender_pubkey_hex: &str,
    ) -> Result<(), TransportError> {
        if self.is_pubkey_revoked(sender_pubkey_hex) {
            return Err(TransportError::DeviceRevoked(device_id.to_string()));
        }
        if let Some(existing) = self.devices.get(device_id) {
            if existing.revoked {
                return Err(TransportError::DeviceRevoked(device_id.to_string()));
            }
            if !bool::from(ct_eq_ascii_ignore_case(
                existing.ed25519_pubkey_hex.as_bytes(),
                sender_pubkey_hex.as_bytes(),
            )) {
                return Err(TransportError::DeviceKeyMismatch(device_id.to_string()));
            }
        } else if self.has_revoked_devices() {
            // Once a device has been revoked without rotating chain master keys, unknown devices
            // cannot silently self-enroll via TOFU and must be explicitly pre-registered.
            return Err(TransportError::DeviceRevoked(device_id.to_string()));
        }
        Ok(())
    }

    /// Updates `last_seen_ms` for an enrolled active device.
    pub fn touch_last_seen(&mut self, device_id: &str, seen_ms: u64) {
        if let Some(dev) = self.devices.get_mut(device_id) {
            if seen_ms > dev.last_seen_ms {
                dev.last_seen_ms = seen_ms;
            }
        }
    }
}

mod replay_guard_entries_serde {
    use serde::ser::SerializeSeq;
    use serde::{Deserialize, Deserializer, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S>(
        map: &BTreeMap<String, BTreeMap<String, u64>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let total_len: usize = map.values().map(BTreeMap::len).sum();
        let mut seq = serializer.serialize_seq(Some(total_len))?;
        for (dev, streams) in map {
            for (stream, &s) in streams {
                seq.serialize_element(&(dev.as_str(), stream.as_str(), s))?;
            }
        }
        seq.end()
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<String, BTreeMap<String, u64>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let entries = Vec::<(String, String, u64)>::deserialize(deserializer)?;
        let mut map: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
        for (dev, stream, seq) in entries {
            let entry = map.entry(dev).or_default().entry(stream).or_insert(0);
            if seq > *entry {
                *entry = seq;
            }
        }
        Ok(map)
    }
}

const REPLAY_WINDOW_BITS: u64 = 128;

mod replay_guard_windows_serde {
    use serde::ser::SerializeSeq;
    use serde::{Deserialize, Deserializer, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S>(
        map: &BTreeMap<String, BTreeMap<String, u128>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let total_len: usize = map.values().map(BTreeMap::len).sum();
        let mut seq = serializer.serialize_seq(Some(total_len))?;
        for (dev, streams) in map {
            for (stream, &mask) in streams {
                seq.serialize_element(&(dev.as_str(), stream.as_str(), format!("{mask:032x}")))?;
            }
        }
        seq.end()
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<String, BTreeMap<String, u128>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let entries = Vec::<(String, String, String)>::deserialize(deserializer)?;
        let mut map: BTreeMap<String, BTreeMap<String, u128>> = BTreeMap::new();
        for (dev, stream, mask_hex) in entries {
            let mask = u128::from_str_radix(&mask_hex, 16)
                .map_err(|e| serde::de::Error::custom(format!("invalid replay window hex: {e}")))?;
            let entry = map.entry(dev).or_default().entry(stream).or_insert(0);
            *entry |= mask;
        }
        Ok(map)
    }
}

/// Sliding-window anti-replay tracker preventing replay attacks per `(device_id, stream)` while
/// tolerating out-of-order incremental delivery within the trailing 128-sequence window.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayGuard {
    #[serde(with = "replay_guard_entries_serde")]
    last_seen: BTreeMap<String, BTreeMap<String, u64>>,
    #[serde(default, with = "replay_guard_windows_serde")]
    seen_windows: BTreeMap<String, BTreeMap<String, u128>>,
}

impl ReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn last_seen_seq(&self, device_id: &str, stream: &str) -> u64 {
        self.last_seen
            .get(device_id)
            .and_then(|streams| streams.get(stream))
            .copied()
            .unwrap_or(0)
    }

    fn window_for(&self, device_id: &str, stream: &str) -> u128 {
        if let Some(&mask) = self
            .seen_windows
            .get(device_id)
            .and_then(|streams| streams.get(stream))
        {
            return mask;
        }
        // Legacy snapshots without `seen_windows` treated all seqs <= last_seen as accepted.
        if self.last_seen_seq(device_id, stream) > 0 {
            u128::MAX
        } else {
            0
        }
    }

    /// Returns `true` if `seq` has already been accepted or has fallen behind the sliding window.
    pub fn is_seen(&self, device_id: &str, stream: &str, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        let last = self.last_seen_seq(device_id, stream);
        if last == 0 || seq > last {
            return false;
        }
        let diff = last - seq;
        if diff >= REPLAY_WINDOW_BITS {
            return true;
        }
        (self.window_for(device_id, stream) & (1u128 << diff)) != 0
    }

    /// Checks whether `seq` is valid and unseen (either newer than `last_seen` or an unfilled slot
    /// inside the trailing 128-sequence sliding window).
    pub fn check(&self, device_id: &str, stream: &str, seq: u64) -> Result<(), TransportError> {
        if seq == 0 {
            return Err(TransportError::ZeroSequenceNumber);
        }
        if self.is_seen(device_id, stream, seq) {
            return Err(TransportError::ReplayDetected {
                device_id: device_id.to_string(),
                stream: stream.to_string(),
                received_seq: seq,
                last_seen_seq: self.last_seen_seq(device_id, stream),
            });
        }
        Ok(())
    }

    /// Records `seq` as accepted. Must only be called AFTER signature & AEAD verification succeed.
    pub fn commit(&mut self, device_id: &str, stream: &str, seq: u64) {
        if seq == 0 {
            return;
        }
        let current_last = self.last_seen_seq(device_id, stream);
        let current_window = self.window_for(device_id, stream);
        let (new_last, new_window) = if current_last == 0 {
            (seq, 1u128)
        } else if seq > current_last {
            let shift = seq - current_last;
            let shifted = if shift >= REPLAY_WINDOW_BITS {
                1u128
            } else {
                (current_window << shift) | 1u128
            };
            (seq, shifted)
        } else {
            let diff = current_last - seq;
            if diff >= REPLAY_WINDOW_BITS {
                return;
            }
            (current_last, current_window | (1u128 << diff))
        };

        self.last_seen
            .entry(device_id.to_string())
            .or_default()
            .insert(stream.to_string(), new_last);
        self.seen_windows
            .entry(device_id.to_string())
            .or_default()
            .insert(stream.to_string(), new_window);
    }
}

/// Discriminator describing what encrypted inner payload a `SealedSyncEnvelope` carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvelopePayloadKind {
    CrdtDelta,
    SendTab,
}

impl EnvelopePayloadKind {
    fn tag_byte(&self) -> u8 {
        match self {
            Self::CrdtDelta => 0x01,
            Self::SendTab => 0x02,
        }
    }
}

/// Decrypted inner payload carried inside a `SealedSyncEnvelope`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SyncEnvelopePayload {
    CrdtDelta(CrdtDeltaPacket),
    SendTab(SendTabPayload),
}

impl SyncEnvelopePayload {
    pub fn kind(&self) -> EnvelopePayloadKind {
        match self {
            Self::CrdtDelta(_) => EnvelopePayloadKind::CrdtDelta,
            Self::SendTab(_) => EnvelopePayloadKind::SendTab,
        }
    }
}

/// Authenticated, Ed25519-signed, XChaCha20-Poly1305 encrypted synchronization envelope.
///
/// Security properties:
/// - **Confidentiality + Integrity**: `XChaCha20-Poly1305` (192-bit random `OsRng` nonce) with
///   canonical Associated Authenticated Data (AAD) binding `(chain_id, collection, device_id, seq)`.
/// - **Sender Authenticity**: `Ed25519` signature by the emitting device over all header fields,
///   AAD, nonce, and ciphertext.
/// - **Anti-Replay**: Monotonic `seq` checked via `ReplayGuard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedSyncEnvelope {
    pub version: u8,
    pub chain_id: String,
    pub collection: SyncCollectionKind,
    pub payload_kind: EnvelopePayloadKind,
    pub device_id: String,
    pub sender_pubkey_hex: String,
    pub seq: u64,
    pub xnonce_base64: String,
    pub ciphertext_base64: String,
    pub signature_base64: String,
}

pub(crate) fn collection_replay_stream_str(collection: SyncCollectionKind) -> &'static str {
    match collection {
        SyncCollectionKind::Bookmarks => "crdt:bookmarks",
        SyncCollectionKind::History => "crdt:history",
        SyncCollectionKind::OpenTabs => "crdt:open_tabs",
        SyncCollectionKind::TabGroupsAndWorkspaces => "crdt:tab_groups_and_workspaces",
        SyncCollectionKind::VaultCredentials => "crdt:vault_credentials",
        SyncCollectionKind::Extensions => "crdt:extensions",
        SyncCollectionKind::Settings => "crdt:settings",
        SyncCollectionKind::ThemesAndBoosts => "crdt:themes_and_boosts",
        SyncCollectionKind::KeybindsAndChains => "crdt:keybinds_and_chains",
        SyncCollectionKind::ZoomAndSitePrefs => "crdt:zoom_and_site_prefs",
    }
}

fn decode_fixed_b64<const N: usize, const TMP: usize>(s: &str) -> Result<[u8; N], Option<String>> {
    if s.len() > TMP {
        return Err(None);
    }
    let mut tmp = [0u8; TMP];
    let n = BASE64
        .decode_slice(s, &mut tmp)
        .map_err(|e| Some(e.to_string()))?;
    if n != N {
        return Err(None);
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&tmp[..N]);
    Ok(out)
}

pub(crate) fn decode_24_b64(s: &str) -> Result<[u8; 24], TransportError> {
    decode_fixed_b64::<24, 36>(s).map_err(|_| TransportError::DecryptionFailed)
}

fn decode_64_b64_sig(s: &str) -> Result<[u8; 64], TransportError> {
    decode_fixed_b64::<64, 96>(s).map_err(|msg| {
        TransportError::InvalidSignature(msg.unwrap_or_else(|| "signature must be 64 bytes".into()))
    })
}

pub(crate) fn decode_b64_zeroizing(s: &str) -> Result<Zeroizing<Vec<u8>>, TransportError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(
        (s.len() / 4).saturating_mul(3).saturating_add(3),
    ));
    BASE64
        .decode_vec(s, &mut buf)
        .map_err(|_| TransportError::DecryptionFailed)?;
    Ok(buf)
}

impl SealedSyncEnvelope {
    /// Selects the appropriate domain-separated AEAD key from `SyncMasterKeys`:
    /// `VaultCredentials` uses the isolated `vault_subkey`; all other collections use `content_encryption_key`.
    pub fn key_for_collection(
        master_keys: &SyncMasterKeys,
        collection: SyncCollectionKind,
    ) -> &SecretKey32 {
        match collection {
            SyncCollectionKind::VaultCredentials => master_keys.vault_subkey(),
            _ => master_keys.content_encryption_key(),
        }
    }

    /// Seals `payload` with XChaCha20-Poly1305 + AAD `(chain_id, collection, device_id, seq)`
    /// and signs the complete envelope using the sender device's Ed25519 signing key.
    pub fn seal(
        master_keys: &SyncMasterKeys,
        sender_signing_key: &SigningKey,
        device_id: &str,
        collection: SyncCollectionKind,
        seq: u64,
        payload: &SyncEnvelopePayload,
    ) -> Result<Self, TransportError> {
        let key = Self::key_for_collection(master_keys, collection);
        Self::seal_with_key(
            &master_keys.chain_id,
            key,
            sender_signing_key,
            device_id,
            collection,
            seq,
            payload,
        )
    }

    /// Seals `payload` using an explicit 256-bit `SecretKey32` and Ed25519 `SigningKey`.
    pub fn seal_with_key(
        chain_id: &str,
        aead_key: &SecretKey32,
        sender_signing_key: &SigningKey,
        device_id: &str,
        collection: SyncCollectionKind,
        seq: u64,
        payload: &SyncEnvelopePayload,
    ) -> Result<Self, TransportError> {
        if seq == 0 {
            return Err(TransportError::ZeroSequenceNumber);
        }
        validate_identifier(device_id)?;
        validate_identifier(chain_id)?;

        let payload_kind = payload.kind();
        let mut nonce_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut nonce_bytes);

        let aad = build_canonical_aad(chain_id, collection, device_id, seq);
        let sender_pubkey_hex = hex::encode(sender_signing_key.verifying_key().as_bytes());

        // Single Zeroizing buffer layout: [signature transcript prefix + 4-byte ct_len][ciphertext || tag]
        let prefix_cap = 64 + aad.len() + sender_pubkey_hex.len() + 24;
        let mut buf = Zeroizing::new(Vec::with_capacity(prefix_cap + 512));
        let ct_offset = write_signature_transcript_prefix(
            &mut buf,
            SEALED_ENVELOPE_VERSION,
            payload_kind,
            &aad,
            &sender_pubkey_hex,
            &nonce_bytes,
        );
        serde_json::to_writer(&mut *buf, payload)
            .map_err(|e| TransportError::Serialization(e.to_string()))?;

        let cipher = XChaCha20Poly1305::new(Key::from_slice(aead_key.as_bytes()));
        let tag = cipher
            .encrypt_in_place_detached(
                XNonce::from_slice(&nonce_bytes),
                &aad,
                &mut buf[ct_offset..],
            )
            .map_err(|_| TransportError::EncryptionFailed)?;
        buf.extend_from_slice(tag.as_slice());

        let ct_len = buf.len() - ct_offset;
        let ct_len_u32 = u32::try_from(ct_len).map_err(|_| TransportError::EncryptionFailed)?;
        buf[ct_offset - 4..ct_offset].copy_from_slice(&ct_len_u32.to_be_bytes());

        let signature: Signature = sender_signing_key.sign(&buf);

        Ok(Self {
            version: SEALED_ENVELOPE_VERSION,
            chain_id: chain_id.to_string(),
            collection,
            payload_kind,
            device_id: device_id.to_string(),
            sender_pubkey_hex,
            seq,
            xnonce_base64: BASE64.encode(nonce_bytes),
            ciphertext_base64: BASE64.encode(&buf[ct_offset..]),
            signature_base64: BASE64.encode(signature.to_bytes()),
        })
    }

    fn replay_stream_str(&self) -> &'static str {
        match self.payload_kind {
            EnvelopePayloadKind::CrdtDelta => collection_replay_stream_str(self.collection),
            EnvelopePayloadKind::SendTab => "send_tab",
        }
    }

    /// Stream key used by `ReplayGuard` for monotonic anti-replay tracking.
    pub fn replay_stream_key(&self) -> String {
        self.replay_stream_str().to_string()
    }

    /// Verifies chain membership, device revocation, monotonic anti-replay, Ed25519 signature,
    /// and XChaCha20-Poly1305 AEAD tag + AAD, returning the decrypted `SyncEnvelopePayload`
    /// and advancing `replay_guard`.
    pub fn unseal(
        &self,
        master_keys: &SyncMasterKeys,
        registry: &DeviceRegistry,
        replay_guard: &mut ReplayGuard,
    ) -> Result<SyncEnvelopePayload, TransportError> {
        let key = Self::key_for_collection(master_keys, self.collection);
        self.unseal_with_key(&master_keys.chain_id, key, registry, replay_guard)
    }

    /// Unseals using an explicit `chain_id` and 256-bit `SecretKey32`, advancing `replay_guard`.
    pub fn unseal_with_key(
        &self,
        expected_chain_id: &str,
        aead_key: &SecretKey32,
        registry: &DeviceRegistry,
        replay_guard: &mut ReplayGuard,
    ) -> Result<SyncEnvelopePayload, TransportError> {
        let payload = self.unseal_with_key_without_commit(
            expected_chain_id,
            aead_key,
            registry,
            replay_guard,
        )?;
        // 6. Advance monotonic replay watermark only after full cryptographic verification
        self.commit_replay_guard(replay_guard);
        Ok(payload)
    }

    /// Verifies chain membership, device revocation, monotonic anti-replay, Ed25519 signature,
    /// and XChaCha20-Poly1305 AEAD tag + AAD without committing `replay_guard` yet.
    ///
    /// Callers that accept and apply the decrypted payload MUST subsequently call
    /// [`Self::commit_replay_guard`]. Callers that intentionally skip the envelope (e.g., for
    /// a locally disabled collection) can omit the commit so the envelope remains ingestible
    /// if the collection is later re-enabled.
    pub fn unseal_without_commit(
        &self,
        master_keys: &SyncMasterKeys,
        registry: &DeviceRegistry,
        replay_guard: &ReplayGuard,
    ) -> Result<SyncEnvelopePayload, TransportError> {
        let key = Self::key_for_collection(master_keys, self.collection);
        self.unseal_with_key_without_commit(&master_keys.chain_id, key, registry, replay_guard)
    }

    /// Unseals using an explicit `chain_id` and 256-bit `SecretKey32` without committing `replay_guard`.
    pub fn unseal_with_key_without_commit(
        &self,
        expected_chain_id: &str,
        aead_key: &SecretKey32,
        registry: &DeviceRegistry,
        replay_guard: &ReplayGuard,
    ) -> Result<SyncEnvelopePayload, TransportError> {
        if self.version != SEALED_ENVELOPE_VERSION {
            return Err(TransportError::UnsupportedVersion(self.version));
        }
        if !bool::from(
            self.chain_id
                .as_bytes()
                .ct_eq(expected_chain_id.as_bytes()),
        ) {
            return Err(TransportError::ChainIdMismatch);
        }
        validate_identifier(&self.device_id)?;

        // 1. Check device authorization & revocation
        registry.verify_authorized_sender(&self.device_id, &self.sender_pubkey_hex)?;

        // 2. Pre-check monotonic anti-replay sequence (0 heap allocations)
        let stream_key = self.replay_stream_str();
        replay_guard.check(&self.device_id, stream_key, self.seq)?;

        // 3. Decode cryptographic fields into stack arrays / pre-sized zeroizing buffer
        let mut pubkey_arr = [0u8; 32];
        hex::decode_to_slice(&self.sender_pubkey_hex, &mut pubkey_arr)
            .map_err(|_| TransportError::InvalidSignature("public key must be 32 bytes".into()))?;
        let verifying_key = VerifyingKey::from_bytes(&pubkey_arr)
            .map_err(|e| TransportError::InvalidSignature(e.to_string()))?;

        let sig_arr = decode_64_b64_sig(&self.signature_base64)?;
        let signature = Signature::from_bytes(&sig_arr);

        let nonce_arr = decode_24_b64(&self.xnonce_base64)?;

        // 4. Build zero-copy signature transcript + decoded ciphertext in a single Zeroizing buffer
        let aad = build_canonical_aad(&self.chain_id, self.collection, &self.device_id, self.seq);
        let decoded_ct_cap = (self.ciphertext_base64.len() / 4)
            .saturating_mul(3)
            .saturating_add(3);
        let prefix_cap = 64 + aad.len() + self.sender_pubkey_hex.len() + 24;
        let mut buf = Zeroizing::new(Vec::with_capacity(prefix_cap.saturating_add(decoded_ct_cap)));
        let ct_offset = write_signature_transcript_prefix(
            &mut buf,
            self.version,
            self.payload_kind,
            &aad,
            &self.sender_pubkey_hex,
            &nonce_arr,
        );
        BASE64
            .decode_vec(&self.ciphertext_base64, &mut buf)
            .map_err(|_| TransportError::DecryptionFailed)?;
        let ct_len = buf.len() - ct_offset;
        let ct_len_u32 = u32::try_from(ct_len).map_err(|_| TransportError::DecryptionFailed)?;
        buf[ct_offset - 4..ct_offset].copy_from_slice(&ct_len_u32.to_be_bytes());

        // Verify Ed25519 signature over canonical transcript BEFORE decrypting
        verifying_key
            .verify(&buf, &signature)
            .map_err(|e| TransportError::InvalidSignature(e.to_string()))?;

        // 5. Authenticate & decrypt XChaCha20-Poly1305 ciphertext in place with canonical AAD
        if ct_len < 16 {
            return Err(TransportError::DecryptionFailed);
        }
        let ct_end = buf.len() - 16;
        let mut tag_bytes = [0u8; 16];
        tag_bytes.copy_from_slice(&buf[ct_end..]);
        let cipher = XChaCha20Poly1305::new(Key::from_slice(aead_key.as_bytes()));
        cipher
            .decrypt_in_place_detached(
                XNonce::from_slice(&nonce_arr),
                &aad,
                &mut buf[ct_offset..ct_end],
                Tag::from_slice(&tag_bytes),
            )
            .map_err(|_| TransportError::DecryptionFailed)?;

        let payload: SyncEnvelopePayload = serde_json::from_slice(&buf[ct_offset..ct_end])
            .map_err(|e| TransportError::Serialization(e.to_string()))?;

        if payload.kind() != self.payload_kind {
            return Err(TransportError::DecryptionFailed);
        }

        // Enforce strict binding between authenticated envelope headers (collection + device_id,
        // which select the HKDF key domain such as `vault_subkey` and AAD) and inner payload fields.
        match &payload {
            SyncEnvelopePayload::CrdtDelta(delta) => {
                if delta.collection != self.collection || delta.origin_device_id != self.device_id {
                    return Err(TransportError::DecryptionFailed);
                }
            }
            SyncEnvelopePayload::SendTab(tab) => {
                if self.collection != SyncCollectionKind::OpenTabs
                    || tab.sender_device_id != self.device_id
                {
                    return Err(TransportError::DecryptionFailed);
                }
            }
        }

        Ok(payload)
    }

    /// Commits this envelope's sequence number into `replay_guard`.
    /// Must only be called AFTER [`Self::unseal_without_commit`] /
    /// [`Self::unseal_with_key_without_commit`] succeeded and the payload was accepted.
    pub fn commit_replay_guard(&self, replay_guard: &mut ReplayGuard) {
        replay_guard.commit(&self.device_id, self.replay_stream_str(), self.seq);
    }
}

/// Builds the length-prefixed canonical AAD binding `(chain_id, collection, device_id, seq)`.
pub fn build_canonical_aad(
    chain_id: &str,
    collection: SyncCollectionKind,
    device_id: &str,
    seq: u64,
) -> Vec<u8> {
    let col = collection.as_str();
    let mut aad = Vec::with_capacity(32 + chain_id.len() + col.len() + device_id.len());
    aad.extend_from_slice(b"SINGULARITY-SYNC-AAD-V1");
    append_len_prefixed(&mut aad, chain_id.as_bytes());
    append_len_prefixed(&mut aad, col.as_bytes());
    append_len_prefixed(&mut aad, device_id.as_bytes());
    aad.extend_from_slice(&seq.to_be_bytes());
    aad
}

/// Writes the Ed25519 signature transcript prefix into `buf`, reserving 4 zero bytes for the
/// big-endian ciphertext length immediately before returning `ct_offset`.
fn write_signature_transcript_prefix(
    buf: &mut Vec<u8>,
    version: u8,
    payload_kind: EnvelopePayloadKind,
    aad: &[u8],
    sender_pubkey_hex: &str,
    nonce_24: &[u8; 24],
) -> usize {
    buf.extend_from_slice(b"SINGULARITY-SYNC-SIG-V1");
    buf.push(version);
    buf.push(payload_kind.tag_byte());
    append_len_prefixed(buf, aad);
    append_len_prefixed(buf, sender_pubkey_hex.as_bytes());
    buf.extend_from_slice(nonce_24);
    buf.extend_from_slice(&[0u8; 4]);
    buf.len()
}

#[cfg(test)]
fn build_signature_transcript(
    version: u8,
    payload_kind: EnvelopePayloadKind,
    aad: &[u8],
    sender_pubkey_hex: &str,
    nonce_24: &[u8; 24],
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(64 + aad.len() + sender_pubkey_hex.len() + 24 + ciphertext.len());
    out.extend_from_slice(b"SINGULARITY-SYNC-SIG-V1");
    out.push(version);
    out.push(payload_kind.tag_byte());
    append_len_prefixed(&mut out, aad);
    append_len_prefixed(&mut out, sender_pubkey_hex.as_bytes());
    out.extend_from_slice(nonce_24);
    append_len_prefixed(&mut out, ciphertext);
    out
}

fn append_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn validate_identifier(id: &str) -> Result<(), TransportError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(TransportError::InvalidIdentifier(id.to_string()));
    }
    Ok(())
}

/// Atomic filesystem synchronization backend reading and writing `.singularity-delta.enc` files.
///
/// Ideal for zero-knowledge synchronization over local drives, USB, Syncthing, Nextcloud, or SMB
/// without ever exposing plaintext metadata or relying on a cloud vendor account.
pub struct EncryptedFolderBackend {
    root_dir: PathBuf,
}

impl EncryptedFolderBackend {
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
        }
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Atomically writes a `SealedSyncEnvelope` to a `.singularity-delta.enc` file via
    /// write-to-temp + `sync_all()` + atomic rename.
    pub fn write_envelope_atomic(
        &self,
        envelope: &SealedSyncEnvelope,
    ) -> Result<PathBuf, TransportError> {
        validate_identifier(&envelope.chain_id)?;
        validate_identifier(&envelope.device_id)?;
        fs::create_dir_all(&self.root_dir)?;

        let chain_prefix = envelope
            .chain_id
            .get(..12)
            .unwrap_or(envelope.chain_id.as_str());
        let kind_tag = match envelope.payload_kind {
            EnvelopePayloadKind::CrdtDelta => envelope.collection.as_str(),
            EnvelopePayloadKind::SendTab => "send_tab",
        };
        let final_name = format!(
            "{chain_prefix}_{}_{kind_tag}_{:020}{ENCRYPTED_DELTA_EXTENSION}",
            envelope.device_id, envelope.seq
        );
        let final_path = self.root_dir.join(&final_name);

        let mut rand_suffix = [0u8; 8];
        OsRng.fill_bytes(&mut rand_suffix);
        let tmp_name = format!(".{final_name}.tmp.{}", hex::encode(rand_suffix));
        let tmp_path = self.root_dir.join(&tmp_name);

        {
            let mut open_opts = OpenOptions::new();
            open_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open_opts.mode(0o600);
            }
            let mut file = open_opts.open(&tmp_path)?;
            let write_res: Result<(), TransportError> = (|| {
                let mut writer = BufWriter::new(&mut file);
                serde_json::to_writer(&mut writer, envelope)
                    .map_err(|e| TransportError::Serialization(e.to_string()))?;
                writer.flush()?;
                drop(writer);
                file.sync_all()?;
                Ok(())
            })();
            if let Err(e) = write_res {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        }

        if let Err(e) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(TransportError::Io(e));
        }
        Ok(final_path)
    }

    /// Returns `true` if `root_dir` exists and contains at least one non-hidden
    /// `*.singularity-delta.enc` file (stopping on the first match without sorting or `stat`).
    pub(crate) fn has_any_envelope_files(&self) -> Result<bool, TransportError> {
        let entries = match fs::read_dir(&self.root_dir) {
            Ok(iter) => iter,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(TransportError::Io(e)),
        };
        for entry in entries {
            let Ok(entry) = entry else {
                continue;
            };
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if !name.starts_with('.') && name.ends_with(ENCRYPTED_DELTA_EXTENSION) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns sorted candidate `*.singularity-delta.enc` file paths (filtering filenames before
    /// any `symlink_metadata` syscall).
    pub(crate) fn sorted_envelope_paths(&self) -> Result<Vec<PathBuf>, TransportError> {
        if !self.root_dir.exists() {
            return Ok(Vec::new());
        }
        let mut paths: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(&self.root_dir)? {
            let Ok(entry) = entry else {
                continue;
            };
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if name.starts_with('.') || !name.ends_with(ENCRYPTED_DELTA_EXTENSION) {
                continue;
            }
            paths.push(entry.path());
        }
        paths.sort();
        Ok(paths)
    }

    /// Reads and deserializes a single regular `.singularity-delta.enc` file using a reusable
    /// scratch buffer, performing a single `symlink_metadata` check and enforcing
    /// `MAX_ENVELOPE_WIRE_BYTES`.
    pub(crate) fn read_envelope_file(
        path: &Path,
        scratch: &mut Vec<u8>,
    ) -> Option<SealedSyncEnvelope> {
        let meta = fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return None;
        }
        let file = File::open(path).ok()?;
        scratch.clear();
        let est = meta.len().min(64 * 1024) as usize;
        if scratch.capacity() < est {
            scratch.reserve(est);
        }
        file.take(MAX_ENVELOPE_WIRE_BYTES as u64 + 1)
            .read_to_end(scratch)
            .ok()?;
        if scratch.len() > MAX_ENVELOPE_WIRE_BYTES {
            return None;
        }
        serde_json::from_slice::<SealedSyncEnvelope>(scratch).ok()
    }

    /// Scans the directory and reads all `*.singularity-delta.enc` envelopes in deterministic order.
    ///
    /// Symlinks, non-regular files, oversized files, and individually corrupted JSON files are
    /// skipped rather than aborting synchronization of the remaining valid envelopes.
    pub fn read_all_envelopes(&self) -> Result<Vec<SealedSyncEnvelope>, TransportError> {
        let paths = self.sorted_envelope_paths()?;
        let mut envelopes = Vec::with_capacity(paths.len());
        let mut scratch = Vec::with_capacity(4096);
        for path in &paths {
            if let Some(env) = Self::read_envelope_file(path, &mut scratch) {
                envelopes.push(env);
            }
        }
        Ok(envelopes)
    }
}

const CANONICAL_KIND_TAG_STREAMS: [(&str, &str); 11] = [
    ("_bookmarks", "crdt:bookmarks"),
    ("_history", "crdt:history"),
    ("_open_tabs", "crdt:open_tabs"),
    ("_tab_groups_and_workspaces", "crdt:tab_groups_and_workspaces"),
    ("_vault_credentials", "crdt:vault_credentials"),
    ("_extensions", "crdt:extensions"),
    ("_settings", "crdt:settings"),
    ("_themes_and_boosts", "crdt:themes_and_boosts"),
    ("_keybinds_and_chains", "crdt:keybinds_and_chains"),
    ("_zoom_and_site_prefs", "crdt:zoom_and_site_prefs"),
    ("_send_tab", "send_tab"),
];

/// Strictly parses a canonical envelope filename generated by
/// [`EncryptedFolderBackend::write_envelope_atomic`]:
/// `{chain_prefix_12}_{device_id}_{kind_tag}_{seq:020}.singularity-delta.enc`.
///
/// Splits the suffix `_{kind_tag}_{seq:020}` against known tags so `device_id` may contain `_`.
/// Returns `Some((device_id, replay_stream_str, seq))` only if the filename strictly matches
/// `expected_chain_prefix` and the canonical schema.
pub(crate) fn parse_canonical_envelope_filename<'a>(
    file_name: &'a str,
    expected_chain_prefix: &str,
) -> Option<(&'a str, &'static str, u64)> {
    if expected_chain_prefix.is_empty() {
        return None;
    }
    let stem = file_name.strip_suffix(ENCRYPTED_DELTA_EXTENSION)?;
    let (before_seq, seq_str) = stem.rsplit_once('_')?;
    if seq_str.len() != 20 || !seq_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = seq_str.parse::<u64>().ok()?;
    let rest = before_seq
        .strip_prefix(expected_chain_prefix)?
        .strip_prefix('_')?;
    for &(suffix, replay_stream) in &CANONICAL_KIND_TAG_STREAMS {
        if let Some(device_id) = rest.strip_suffix(suffix) {
            if !device_id.is_empty()
                && device_id.len() <= 128
                && device_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Some((device_id, replay_stream, seq));
            }
        }
    }
    None
}

/// UDP LAN discovery beacon identifying a peer on the same sync chain (carries zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanDiscoveryBeacon {
    pub protocol_version: u8,
    pub chain_id: String,
    pub device_id: String,
    pub device_name: String,
    pub tcp_port: u16,
    pub x25519_pubkey_hex: String,
}

/// Waits until `listener` becomes readable (pending incoming TCP connection) or `timeout` expires,
/// using OS-level `WSAPoll` / `poll` instead of busy-sleep polling.
fn wait_listener_readable(listener: &TcpListener, timeout: Duration) -> std::io::Result<bool> {
    let timeout_ms = timeout.as_millis().clamp(1, i32::MAX as u128) as i32;
    #[cfg(windows)]
    {
        use std::os::windows::io::{AsRawSocket, RawSocket};
        #[repr(C)]
        struct WsaPollFd {
            fd: RawSocket,
            events: i16,
            revents: i16,
        }
        const POLLRDNORM: i16 = 0x0100;
        #[link(name = "ws2_32")]
        extern "system" {
            fn WSAPoll(fd_array: *mut WsaPollFd, fds: u32, timeout: i32) -> i32;
        }
        let mut pfd = WsaPollFd {
            fd: listener.as_raw_socket(),
            events: POLLRDNORM,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid, initialized mutable `WsaPollFd` alive for the call duration.
        let rc = unsafe { WSAPoll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                return Ok(true);
            }
            return Err(err);
        }
        Ok(rc > 0)
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::{AsRawFd, RawFd};
        #[cfg(target_os = "macos")]
        type NfdsT = u32;
        #[cfg(not(target_os = "macos"))]
        type NfdsT = usize;
        #[repr(C)]
        struct PollFd {
            fd: RawFd,
            events: i16,
            revents: i16,
        }
        const POLLIN: i16 = 0x0001;
        extern "C" {
            fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: i32) -> i32;
        }
        let mut pfd = PollFd {
            fd: listener.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid, initialized mutable `PollFd` alive for the call duration.
        let rc = unsafe { poll(&mut pfd, 1 as NfdsT, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                return Ok(true);
            }
            return Err(err);
        }
        Ok(rc > 0)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (listener, timeout_ms);
        std::thread::sleep(Duration::from_millis(10).min(timeout));
        Ok(true)
    }
}

/// Pure-Rust UDP discovery and framed TCP exchange transport for local P2P synchronization.
///
/// Strictly honors `respect_mullvad_killswitch`: when enabled and the kill-switch is engaged,
/// zero sockets are opened or transmitted.
pub struct LanSyncTransport;

impl LanSyncTransport {
    /// Checks whether network transport is permitted under the Mullvad kill-switch policy.
    pub fn ensure_network_allowed(
        respect_mullvad_killswitch: bool,
        mullvad_killswitch_active: bool,
    ) -> Result<(), TransportError> {
        if respect_mullvad_killswitch && mullvad_killswitch_active {
            return Err(TransportError::BlockedByMullvadKillSwitch);
        }
        Ok(())
    }

    /// Encodes a `LanDiscoveryBeacon` into a compact UDP datagram payload in a single allocation.
    pub fn encode_beacon(beacon: &LanDiscoveryBeacon) -> Result<Vec<u8>, TransportError> {
        let mut frame = Vec::with_capacity(256);
        frame.extend_from_slice(LAN_FRAME_MAGIC);
        serde_json::to_writer(&mut frame, beacon)
            .map_err(|e| TransportError::Serialization(e.to_string()))?;
        Ok(frame)
    }

    /// Decodes and validates a `LanDiscoveryBeacon` from a received UDP datagram.
    pub fn decode_beacon(datagram: &[u8]) -> Result<LanDiscoveryBeacon, TransportError> {
        if datagram.len() < 5 || datagram.len() > 65_535 || &datagram[..4] != LAN_FRAME_MAGIC {
            return Err(TransportError::MalformedFrame(
                "Invalid LAN discovery beacon magic".into(),
            ));
        }
        let beacon: LanDiscoveryBeacon = serde_json::from_slice(&datagram[4..])
            .map_err(|e| TransportError::Serialization(e.to_string()))?;
        if beacon.protocol_version != SEALED_ENVELOPE_VERSION {
            return Err(TransportError::UnsupportedVersion(beacon.protocol_version));
        }
        if beacon.tcp_port == 0 {
            return Err(TransportError::MalformedFrame(
                "LAN discovery beacon tcp_port must be non-zero".into(),
            ));
        }
        validate_identifier(&beacon.chain_id)?;
        validate_identifier(&beacon.device_id)?;
        if beacon.x25519_pubkey_hex.len() != 64
            || !beacon
                .x25519_pubkey_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err(TransportError::MalformedFrame(
                "LAN discovery beacon x25519_pubkey_hex must be 64 ASCII hex characters".into(),
            ));
        }
        Ok(beacon)
    }

    /// Sends a single UDP discovery beacon to `target_addr` (broadcast or unicast peer).
    pub fn send_udp_beacon(
        target_addr: SocketAddr,
        beacon: &LanDiscoveryBeacon,
        respect_mullvad_killswitch: bool,
        mullvad_killswitch_active: bool,
    ) -> Result<usize, TransportError> {
        Self::ensure_network_allowed(respect_mullvad_killswitch, mullvad_killswitch_active)?;
        let payload = Self::encode_beacon(beacon)?;
        let bind_addr = if target_addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = UdpSocket::bind(bind_addr)?;
        if let std::net::IpAddr::V4(v4) = target_addr.ip() {
            if v4.is_unspecified() || v4.is_broadcast() || v4.octets()[3] == 255 {
                socket.set_broadcast(true)?;
            }
        }
        let sent = socket.send_to(&payload, target_addr)?;
        Ok(sent)
    }

    /// Receives a single UDP discovery beacon from an already-bound `UdpSocket`.
    pub fn receive_udp_beacon(
        socket: &UdpSocket,
        timeout: Duration,
        respect_mullvad_killswitch: bool,
        mullvad_killswitch_active: bool,
    ) -> Result<(LanDiscoveryBeacon, SocketAddr), TransportError> {
        Self::ensure_network_allowed(respect_mullvad_killswitch, mullvad_killswitch_active)?;
        socket.set_read_timeout(Some(timeout))?;
        let mut buf = [0u8; 4096];
        let (len, peer) = socket.recv_from(&mut buf)?;
        let beacon = Self::decode_beacon(&buf[..len])?;
        Ok((beacon, peer))
    }

    /// Derives a 32-byte XChaCha20-Poly1305 wire encryption key via HKDF-SHA256 bound to
    /// `(xnonce, shared_secret, ephemeral_pubkey, recipient_pubkey)`.
    fn derive_lan_wire_key(
        shared_secret: &[u8; 32],
        ephemeral_pub: &[u8; 32],
        recipient_pub: &[u8; 32],
        xnonce: &[u8; 24],
    ) -> Result<Zeroizing<[u8; 32]>, TransportError> {
        if bool::from(shared_secret.ct_eq(&[0u8; 32])) {
            return Err(TransportError::DecryptionFailed);
        }
        let prk = Zeroizing::new(hkdf_sha256_extract(xnonce, shared_secret));
        let mut info = [0u8; 28 + 32 + 32];
        info[..28].copy_from_slice(b"singularity-sync-lan-wire-v1");
        info[28..60].copy_from_slice(ephemeral_pub);
        info[60..92].copy_from_slice(recipient_pub);
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf_sha256_expand(&prk, &info, key.as_mut())
            .map_err(|_| TransportError::EncryptionFailed)?;
        Ok(key)
    }

    fn build_lan_wire_aad(
        ephemeral_pub: &[u8; 32],
        recipient_pub: &[u8; 32],
        xnonce: &[u8; 24],
    ) -> [u8; 22 + 32 + 32 + 24] {
        let mut aad = [0u8; 22 + 32 + 32 + 24];
        aad[..22].copy_from_slice(b"singularity-lan-tcp-v1");
        aad[22..54].copy_from_slice(ephemeral_pub);
        aad[54..86].copy_from_slice(recipient_pub);
        aad[86..110].copy_from_slice(xnonce);
        aad
    }

    /// Encodes a `SealedSyncEnvelope` into an authenticated, confidentiality-protected LAN TCP frame
    /// (`SSYE || u32_be(body_len) || ephemeral_x25519_pub(32) || xnonce(24) || ciphertext || tag(16)`)
    /// so `chain_id`, `device_id`, `collection`, and `seq` are NEVER exposed in cleartext on the LAN.
    pub fn encode_encrypted_tcp_frame(
        envelope: &SealedSyncEnvelope,
        recipient_x25519_pub: &X25519PublicKey,
    ) -> Result<Vec<u8>, TransportError> {
        let mut plaintext = Zeroizing::new(
            serde_json::to_vec(envelope)
                .map_err(|e| TransportError::Serialization(e.to_string()))?,
        );
        if plaintext.len() > MAX_ENVELOPE_WIRE_BYTES {
            return Err(TransportError::MalformedFrame(
                "Envelope exceeds maximum TCP frame size".into(),
            ));
        }

        let mut eph_seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(eph_seed.as_mut());
        let eph_secret = X25519StaticSecret::from(*eph_seed);
        drop(eph_seed);
        let eph_pub = X25519PublicKey::from(&eph_secret);
        let shared = eph_secret.diffie_hellman(recipient_x25519_pub);

        let mut xnonce_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut xnonce_bytes);
        let wire_key = Self::derive_lan_wire_key(
            shared.as_bytes(),
            eph_pub.as_bytes(),
            recipient_x25519_pub.as_bytes(),
            &xnonce_bytes,
        )?;
        let aad =
            Self::build_lan_wire_aad(eph_pub.as_bytes(), recipient_x25519_pub.as_bytes(), &xnonce_bytes);

        let cipher = XChaCha20Poly1305::new(Key::from_slice(wire_key.as_ref()));
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(&xnonce_bytes), &aad, &mut plaintext[..])
            .map_err(|_| TransportError::EncryptionFailed)?;

        let body_len = 32usize
            .saturating_add(24)
            .saturating_add(plaintext.len())
            .saturating_add(16);
        let mut frame = Vec::with_capacity(8usize.saturating_add(body_len));
        frame.extend_from_slice(LAN_ENCRYPTED_FRAME_MAGIC);
        frame.extend_from_slice(&(body_len as u32).to_be_bytes());
        frame.extend_from_slice(eph_pub.as_bytes());
        frame.extend_from_slice(&xnonce_bytes);
        frame.extend_from_slice(&plaintext[..]);
        frame.extend_from_slice(tag.as_slice());
        Ok(frame)
    }

    /// Decrypts the body of an `SSYE` encrypted LAN TCP frame using `local_x25519_secret`.
    pub fn decode_encrypted_tcp_body(
        body: &[u8],
        local_x25519_secret: &X25519StaticSecret,
    ) -> Result<SealedSyncEnvelope, TransportError> {
        const HEADER_OVERHEAD: usize = 32 + 24 + 16;
        if body.len() <= HEADER_OVERHEAD || body.len() > MAX_ENVELOPE_WIRE_BYTES + HEADER_OVERHEAD {
            return Err(TransportError::MalformedFrame(format!(
                "Invalid encrypted LAN TCP frame body length: {}",
                body.len()
            )));
        }
        let mut eph_pub_bytes = [0u8; 32];
        eph_pub_bytes.copy_from_slice(&body[..32]);
        let mut xnonce_bytes = [0u8; 24];
        xnonce_bytes.copy_from_slice(&body[32..56]);
        let ct_end = body.len() - 16;
        let tag = Tag::from_slice(&body[ct_end..]);
        let mut buffer = Zeroizing::new(body[56..ct_end].to_vec());

        let eph_pub = X25519PublicKey::from(eph_pub_bytes);
        let local_pub = X25519PublicKey::from(local_x25519_secret);
        let shared = local_x25519_secret.diffie_hellman(&eph_pub);
        let wire_key = Self::derive_lan_wire_key(
            shared.as_bytes(),
            eph_pub.as_bytes(),
            local_pub.as_bytes(),
            &xnonce_bytes,
        )?;
        let aad =
            Self::build_lan_wire_aad(eph_pub.as_bytes(), local_pub.as_bytes(), &xnonce_bytes);

        let cipher = XChaCha20Poly1305::new(Key::from_slice(wire_key.as_ref()));
        cipher
            .decrypt_in_place_detached(XNonce::from_slice(&xnonce_bytes), &aad, &mut buffer[..], tag)
            .map_err(|_| TransportError::DecryptionFailed)?;

        let envelope: SealedSyncEnvelope = serde_json::from_slice(&buffer[..])
            .map_err(|e| TransportError::Serialization(e.to_string()))?;
        Ok(envelope)
    }

    /// Sends a `SealedSyncEnvelope` over an X25519 + HKDF-SHA256 + XChaCha20-Poly1305 encrypted
    /// TCP frame to `peer_addr` so zero envelope metadata is sent in cleartext on the LAN.
    pub fn send_encrypted_envelope_tcp(
        peer_addr: SocketAddr,
        envelope: &SealedSyncEnvelope,
        recipient_x25519_pub: &X25519PublicKey,
        timeout: Duration,
        respect_mullvad_killswitch: bool,
        mullvad_killswitch_active: bool,
    ) -> Result<(), TransportError> {
        Self::ensure_network_allowed(respect_mullvad_killswitch, mullvad_killswitch_active)?;
        let frame = Self::encode_encrypted_tcp_frame(envelope, recipient_x25519_pub)?;
        let mut stream = TcpStream::connect_timeout(&peer_addr, timeout)?;
        stream.set_write_timeout(Some(timeout))?;
        stream.write_all(&frame)?;
        stream.flush()?;
        Ok(())
    }

    /// Sends a `SealedSyncEnvelope` over a length-prefixed TCP frame to `peer_addr`.
    pub fn send_envelope_tcp(
        peer_addr: SocketAddr,
        envelope: &SealedSyncEnvelope,
        timeout: Duration,
        respect_mullvad_killswitch: bool,
        mullvad_killswitch_active: bool,
    ) -> Result<(), TransportError> {
        Self::ensure_network_allowed(respect_mullvad_killswitch, mullvad_killswitch_active)?;
        let est_cap = 8usize
            .saturating_add(256)
            .saturating_add(envelope.ciphertext_base64.len());
        let mut frame = Vec::with_capacity(est_cap.min(MAX_ENVELOPE_WIRE_BYTES + 8));
        frame.extend_from_slice(&[0u8; 8]);
        serde_json::to_writer(&mut frame, envelope)
            .map_err(|e| TransportError::Serialization(e.to_string()))?;
        let body_len = frame.len() - 8;
        if body_len > MAX_ENVELOPE_WIRE_BYTES {
            return Err(TransportError::MalformedFrame(
                "Envelope exceeds maximum TCP frame size".into(),
            ));
        }
        frame[0..4].copy_from_slice(LAN_FRAME_MAGIC);
        frame[4..8].copy_from_slice(&(body_len as u32).to_be_bytes());

        let mut stream = TcpStream::connect_timeout(&peer_addr, timeout)?;
        stream.set_write_timeout(Some(timeout))?;
        stream.write_all(&frame)?;
        stream.flush()?;
        Ok(())
    }

    /// Accepts one TCP connection with a bounded non-blocking `accept()` deadline (preventing
    /// indefinite hangs when no peer connects) and reads one framed payload within the same overall
    /// `Instant` deadline (defending against Slowloris and unauthenticated header OOM).
    fn accept_and_read_frame_tcp(
        listener: &TcpListener,
        expected_magic: &[u8; 4],
        max_body_bytes: usize,
        timeout: Duration,
        respect_mullvad_killswitch: bool,
        mullvad_killswitch_active: bool,
    ) -> Result<(Vec<u8>, SocketAddr), TransportError> {
        Self::ensure_network_allowed(respect_mullvad_killswitch, mullvad_killswitch_active)?;
        if timeout.is_zero() {
            return Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "LAN TCP frame read timeout must be > 0",
            )));
        }
        let deadline = std::time::Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| {
                TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "LAN TCP frame read timeout overflows Instant",
                ))
            })?;

        struct BlockingRestoreGuard<'a>(&'a TcpListener);
        impl Drop for BlockingRestoreGuard<'_> {
            fn drop(&mut self) {
                let _ = self.0.set_nonblocking(false);
            }
        }

        listener.set_nonblocking(true)?;
        let _restore_blocking = BlockingRestoreGuard(listener);

        let (mut stream, peer) = loop {
            match listener.accept() {
                Ok((s, addr)) => break (s, addr),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let now = std::time::Instant::now();
                    if now >= deadline {
                        return Err(TransportError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "Timed out waiting for LAN TCP peer connection",
                        )));
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    if !wait_listener_readable(listener, remaining)? {
                        return Err(TransportError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "Timed out waiting for LAN TCP peer connection",
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(TransportError::Io(e)),
            }
        };
        drop(_restore_blocking);
        stream.set_nonblocking(false)?;

        let remaining_until = |msg: &'static str| -> Result<(std::time::Instant, Duration), TransportError> {
            let now = std::time::Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            if now >= deadline || remaining.is_zero() {
                return Err(TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    msg,
                )));
            }
            Ok((now, remaining))
        };

        let mut header = [0u8; 8];
        let mut header_read = 0usize;
        while header_read < header.len() {
            let (_, remaining) =
                remaining_until("LAN TCP frame header read exceeded overall deadline")?;
            stream.set_read_timeout(Some(remaining))?;
            let n = match stream.read(&mut header[header_read..]) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(TransportError::Io(e)),
            };
            if n == 0 {
                return Err(TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "Peer closed LAN TCP stream before completing frame header",
                )));
            }
            header_read += n;
        }
        if &header[..4] != expected_magic {
            return Err(TransportError::MalformedFrame(
                "Invalid LAN TCP frame magic".into(),
            ));
        }
        let body_len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
        if body_len == 0 || body_len > max_body_bytes {
            return Err(TransportError::MalformedFrame(format!(
                "Invalid TCP frame length: {body_len}"
            )));
        }

        // Grow incrementally from a bounded 4 KiB initial buffer using a 16 KiB stack read chunk
        // so unauthenticated headers cannot trigger OOM and hot loops avoid resize/truncate overhead.
        let mut body = Vec::with_capacity(body_len.min(4096));
        let mut chunk = [0u8; 16 * 1024];
        let mut last_timeout_update: Option<std::time::Instant> = None;
        while body.len() < body_len {
            let (now, remaining) =
                remaining_until("LAN TCP frame read exceeded overall deadline")?;
            let should_update_timeout = match last_timeout_update {
                None => true,
                Some(last) => {
                    now.saturating_duration_since(last) >= Duration::from_millis(50)
                        || remaining <= Duration::from_millis(200)
                }
            };
            if should_update_timeout {
                stream.set_read_timeout(Some(remaining))?;
                last_timeout_update = Some(now);
            }
            let to_read = (body_len - body.len()).min(chunk.len());
            let n = match stream.read(&mut chunk[..to_read]) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(TransportError::Io(e)),
            };
            if n == 0 {
                return Err(TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "Peer closed LAN TCP stream before completing frame",
                )));
            }
            body.extend_from_slice(&chunk[..n]);
        }

        Ok((body, peer))
    }

    /// Accepts one TCP connection on `listener`, decrypts an X25519 + HKDF-SHA256 +
    /// XChaCha20-Poly1305 encrypted `SSYE` frame, and returns the authenticated `SealedSyncEnvelope`.
    pub fn receive_encrypted_envelope_tcp(
        listener: &TcpListener,
        local_x25519_secret: &X25519StaticSecret,
        timeout: Duration,
        respect_mullvad_killswitch: bool,
        mullvad_killswitch_active: bool,
    ) -> Result<(SealedSyncEnvelope, SocketAddr), TransportError> {
        const ENCRYPTED_OVERHEAD: usize = 32 + 24 + 16;
        let (body, peer) = Self::accept_and_read_frame_tcp(
            listener,
            LAN_ENCRYPTED_FRAME_MAGIC,
            MAX_ENVELOPE_WIRE_BYTES + ENCRYPTED_OVERHEAD,
            timeout,
            respect_mullvad_killswitch,
            mullvad_killswitch_active,
        )?;
        let envelope = Self::decode_encrypted_tcp_body(&body, local_x25519_secret)?;
        Ok((envelope, peer))
    }

    /// Accepts one TCP connection on `listener` and reads a single framed `SealedSyncEnvelope`.
    /// Enforces a single overall `Instant` deadline across both `accept()` and frame read
    /// (defending against indefinite accept hangs and Slowloris) and grows the receive buffer
    /// incrementally instead of pre-allocating `body_len` from an unauthenticated 8-byte header.
    pub fn receive_envelope_tcp(
        listener: &TcpListener,
        timeout: Duration,
        respect_mullvad_killswitch: bool,
        mullvad_killswitch_active: bool,
    ) -> Result<(SealedSyncEnvelope, SocketAddr), TransportError> {
        let (body, peer) = Self::accept_and_read_frame_tcp(
            listener,
            LAN_FRAME_MAGIC,
            MAX_ENVELOPE_WIRE_BYTES,
            timeout,
            respect_mullvad_killswitch,
            mullvad_killswitch_active,
        )?;
        let envelope: SealedSyncEnvelope = serde_json::from_slice(&body)
            .map_err(|e| TransportError::Serialization(e.to_string()))?;
        Ok((envelope, peer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn receive_envelope_tcp_rejects_truncated_large_header_and_slowloris_trickle() {
        // 1. Advertising MAX_ENVELOPE_WIRE_BYTES (16 MiB) and immediately closing must return UnexpectedEof
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(LAN_FRAME_MAGIC).unwrap();
            s.write_all(&(MAX_ENVELOPE_WIRE_BYTES as u32).to_be_bytes())
                .unwrap();
            // Close immediately without sending body bytes
        });
        let err = LanSyncTransport::receive_envelope_tcp(&listener, Duration::from_secs(1), true, false)
            .expect_err("truncated 16 MiB header must fail");
        client.join().unwrap();
        assert!(matches!(
            err,
            TransportError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::UnexpectedEof
        ));

        // 2. Slowloris trickle sending 1 byte every 50ms must fail overall deadline (150ms)
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let slow_client = thread::spawn(move || {
            let mut s = TcpStream::connect(addr2).unwrap();
            let _ = s.write_all(LAN_FRAME_MAGIC);
            let _ = s.write_all(&(1024u32).to_be_bytes());
            for _ in 0..10 {
                thread::sleep(Duration::from_millis(50));
                if s.write_all(b"{").is_err() {
                    break;
                }
            }
        });
        let err2 = LanSyncTransport::receive_envelope_tcp(
            &listener2,
            Duration::from_millis(150),
            true,
            false,
        )
        .expect_err("slowloris trickle must exceed overall deadline");
        let _ = slow_client.join();
        assert!(matches!(
            err2,
            TransportError::Io(ref io_err)
                if matches!(
                    io_err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                )
        ));
    }

    #[test]
    fn zero_copy_signature_transcript_matches_reference_byte_for_byte() {
        use crate::crdt::CrdtDocument;
        use crate::mnemonic::SyncMnemonic;
        use serde_json::json;

        let mnemonic = SyncMnemonic::generate();
        let master_keys = mnemonic.derive_master_keys();
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let sk = SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key();

        let mut doc = CrdtDocument::new(SyncCollectionKind::VaultCredentials);
        doc.upsert("dev_sig_1", "cred-1", json!({"pw": "s3cr3t"}), 1_234);
        let delta_payload = SyncEnvelopePayload::CrdtDelta(doc.export_full_delta("dev_sig_1"));

        let tab_payload = SyncEnvelopePayload::SendTab(SendTabPayload {
            payload_id: "tab-01".to_string(),
            url: "https://singularity.example/test".to_string(),
            title: "Test Tab".to_string(),
            media_time_sec: Some(42.25),
            target_device_id: "*".to_string(),
            sender_device_id: "dev_sig_1".to_string(),
            created_at_ms: 5_678,
        });

        let cases = [
            (SyncCollectionKind::VaultCredentials, 1u64, delta_payload),
            (SyncCollectionKind::OpenTabs, 2u64, tab_payload),
        ];

        for (collection, seq, payload) in cases {
            let env = SealedSyncEnvelope::seal(
                &master_keys,
                &sk,
                "dev_sig_1",
                collection,
                seq,
                &payload,
            )
            .expect("seal envelope");

            let aad = build_canonical_aad(&env.chain_id, env.collection, &env.device_id, env.seq);
            let nonce = decode_24_b64(&env.xnonce_base64).unwrap();
            let ciphertext = decode_b64_zeroizing(&env.ciphertext_base64).unwrap();
            let sig_bytes = decode_64_b64_sig(&env.signature_base64).unwrap();
            let sig = Signature::from_bytes(&sig_bytes);

            let reference = build_signature_transcript(
                env.version,
                env.payload_kind,
                &aad,
                &env.sender_pubkey_hex,
                &nonce,
                &ciphertext,
            );

            let mut inplace = Vec::new();
            let ct_offset = write_signature_transcript_prefix(
                &mut inplace,
                env.version,
                env.payload_kind,
                &aad,
                &env.sender_pubkey_hex,
                &nonce,
            );
            inplace.extend_from_slice(&ciphertext);
            let ct_len = (inplace.len() - ct_offset) as u32;
            inplace[ct_offset - 4..ct_offset].copy_from_slice(&ct_len.to_be_bytes());

            assert_eq!(inplace, reference);
            vk.verify(&reference, &sig)
                .expect("Ed25519 signature must match reference transcript byte-for-byte");

            // Roundtrip unseal must recover exact payload
            let registry = DeviceRegistry::new();
            let mut replay_guard = ReplayGuard::new();
            let unsealed = env
                .unseal(&master_keys, &registry, &mut replay_guard)
                .expect("unseal must succeed");
            assert_eq!(unsealed, payload);
        }

        // Valid signature over a ciphertext shorter than 16-byte Poly1305 tag must fail with DecryptionFailed
        let short_ct = [0xAAu8; 10];
        let nonce = [0x11u8; 24];
        let aad = build_canonical_aad(&master_keys.chain_id, SyncCollectionKind::Bookmarks, "dev_sig_1", 9);
        let pubkey_hex = hex::encode(vk.as_bytes());
        let transcript = build_signature_transcript(
            SEALED_ENVELOPE_VERSION,
            EnvelopePayloadKind::CrdtDelta,
            &aad,
            &pubkey_hex,
            &nonce,
            &short_ct,
        );
        let sig = sk.sign(&transcript);
        let short_env = SealedSyncEnvelope {
            version: SEALED_ENVELOPE_VERSION,
            chain_id: master_keys.chain_id.clone(),
            collection: SyncCollectionKind::Bookmarks,
            payload_kind: EnvelopePayloadKind::CrdtDelta,
            device_id: "dev_sig_1".to_string(),
            sender_pubkey_hex: pubkey_hex,
            seq: 9,
            xnonce_base64: BASE64.encode(nonce),
            ciphertext_base64: BASE64.encode(short_ct),
            signature_base64: BASE64.encode(sig.to_bytes()),
        };
        let registry = DeviceRegistry::new();
        let mut replay_guard = ReplayGuard::new();
        assert!(matches!(
            short_env.unseal(&master_keys, &registry, &mut replay_guard),
            Err(TransportError::DecryptionFailed)
        ));
    }

    #[test]
    fn receive_envelope_tcp_512kib_fragmented_1kib_chunks() {
        use crate::crdt::CrdtDocument;
        use crate::mnemonic::SyncMnemonic;
        use serde_json::json;

        let mnemonic = SyncMnemonic::generate();
        let master_keys = mnemonic.derive_master_keys();
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let sk = SigningKey::from_bytes(&seed);

        // Build a CRDT delta whose sealed JSON wire size is >= 512 KiB
        let mut doc = CrdtDocument::new(SyncCollectionKind::Bookmarks);
        let large_blob = "X".repeat(420 * 1024);
        doc.upsert("dev-frag", "large-bm", json!({"blob": large_blob}), 10_000);
        let payload = SyncEnvelopePayload::CrdtDelta(doc.export_full_delta("dev-frag"));
        let env = SealedSyncEnvelope::seal(
            &master_keys,
            &sk,
            "dev-frag",
            SyncCollectionKind::Bookmarks,
            1,
            &payload,
        )
        .expect("seal 512 KiB envelope");

        let wire_body = serde_json::to_vec(&env).unwrap();
        assert!(
            wire_body.len() >= 512 * 1024,
            "expected >= 512 KiB wire envelope, got {} bytes",
            wire_body.len()
        );
        assert!(wire_body.len() <= MAX_ENVELOPE_WIRE_BYTES);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let wire_body_clone = wire_body.clone();
        let sender = thread::spawn(move || {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream.write_all(LAN_FRAME_MAGIC).unwrap();
            stream
                .write_all(&(wire_body_clone.len() as u32).to_be_bytes())
                .unwrap();
            for chunk in wire_body_clone.chunks(1024) {
                stream.write_all(chunk).unwrap();
            }
            stream.flush().unwrap();
        });

        let (received, _peer) = LanSyncTransport::receive_envelope_tcp(
            &listener,
            Duration::from_secs(5),
            true,
            false,
        )
        .expect("receive 512 KiB fragmented envelope");
        sender.join().unwrap();

        assert_eq!(received, env);
        let registry = DeviceRegistry::new();
        let mut replay_guard = ReplayGuard::new();
        let unsealed = received
            .unseal(&master_keys, &registry, &mut replay_guard)
            .expect("unseal received 512 KiB envelope");
        assert_eq!(unsealed, payload);
    }

    #[test]
    fn parse_canonical_envelope_filename_all_collections_and_edge_cases() {
        let chain_prefix = "0123456789ab";
        let device_id = "dev_with_under_scores_settings_1";

        for kind in SyncCollectionKind::ALL {
            let name = format!(
                "{chain_prefix}_{device_id}_{}_{:020}{ENCRYPTED_DELTA_EXTENSION}",
                kind.as_str(),
                42u64
            );
            assert_eq!(
                parse_canonical_envelope_filename(&name, chain_prefix),
                Some((device_id, collection_replay_stream_str(kind), 42))
            );
        }

        let send_tab_name = format!(
            "{chain_prefix}_{device_id}_send_tab_{:020}{ENCRYPTED_DELTA_EXTENSION}",
            u64::MAX
        );
        assert_eq!(
            parse_canonical_envelope_filename(&send_tab_name, chain_prefix),
            Some((device_id, "send_tab", u64::MAX))
        );

        // Edge cases that must return None (non-canonical)
        assert_eq!(
            parse_canonical_envelope_filename("000_corrupt.singularity-delta.enc", chain_prefix),
            None
        );
        assert_eq!(
            parse_canonical_envelope_filename(
                &format!("ffffffffffff_{device_id}_bookmarks_{:020}{ENCRYPTED_DELTA_EXTENSION}", 1),
                chain_prefix
            ),
            None
        );
        assert_eq!(
            parse_canonical_envelope_filename(
                &format!("{chain_prefix}_{device_id}_bookmarks_1{ENCRYPTED_DELTA_EXTENSION}"),
                chain_prefix
            ),
            None
        );
        assert_eq!(
            parse_canonical_envelope_filename(
                &format!("{chain_prefix}__bookmarks_{:020}{ENCRYPTED_DELTA_EXTENSION}", 1),
                chain_prefix
            ),
            None
        );
        assert_eq!(
            parse_canonical_envelope_filename(
                &format!("{chain_prefix}_{device_id}_unknown_tag_{:020}{ENCRYPTED_DELTA_EXTENSION}", 1),
                chain_prefix
            ),
            None
        );
        assert_eq!(
            parse_canonical_envelope_filename(
                &format!("{chain_prefix}_{device_id}_bookmarks_99999999999999999999{ENCRYPTED_DELTA_EXTENSION}"),
                chain_prefix
            ),
            None
        );
    }

    #[test]
    fn unseal_rejects_invalid_device_id_and_tcp_rejects_overflowing_timeout() {
        use crate::mnemonic::SyncMnemonic;

        let mnemonic = SyncMnemonic::generate();
        let master_keys = mnemonic.derive_master_keys();
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let sk = SigningKey::from_bytes(&seed);

        let bad_env = SealedSyncEnvelope {
            version: SEALED_ENVELOPE_VERSION,
            chain_id: master_keys.chain_id.clone(),
            collection: SyncCollectionKind::Bookmarks,
            payload_kind: EnvelopePayloadKind::CrdtDelta,
            device_id: "../../evil".to_string(),
            sender_pubkey_hex: hex::encode(sk.verifying_key().as_bytes()),
            seq: 1,
            xnonce_base64: BASE64.encode([0u8; 24]),
            ciphertext_base64: BASE64.encode([0u8; 32]),
            signature_base64: BASE64.encode([0u8; 64]),
        };
        let registry = DeviceRegistry::new();
        let mut replay_guard = ReplayGuard::new();
        assert!(matches!(
            bad_env.unseal(&master_keys, &registry, &mut replay_guard),
            Err(TransportError::InvalidIdentifier(_))
        ));

        // Duration::MAX must return InvalidInput error instead of panicking on Instant + Duration
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let err = LanSyncTransport::receive_envelope_tcp(&listener, Duration::MAX, true, false)
            .expect_err("overflowing timeout must return error");
        assert!(matches!(
            err,
            TransportError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::InvalidInput
        ));

        // IPv6 UDP beacon send/receive roundtrip (when IPv6 loopback is available)
        if let Ok(udp6) = UdpSocket::bind("[::1]:0") {
            let addr6 = udp6.local_addr().unwrap();
            let beacon = LanDiscoveryBeacon {
                protocol_version: SEALED_ENVELOPE_VERSION,
                chain_id: master_keys.chain_id.clone(),
                device_id: "dev-v6".to_string(),
                device_name: "IPv6Peer".to_string(),
                tcp_port: 47821,
                x25519_pubkey_hex: hex::encode(master_keys.p2p_x25519_public().as_bytes()),
            };
            LanSyncTransport::send_udp_beacon(addr6, &beacon, true, false)
                .expect("IPv6 UDP beacon send must succeed");
            let (decoded, _) =
                LanSyncTransport::receive_udp_beacon(&udp6, Duration::from_secs(2), true, false)
                    .expect("IPv6 UDP beacon receive must succeed");
            assert_eq!(decoded, beacon);
        }
    }

    #[test]
    fn encrypted_lan_tcp_hides_metadata_on_wire_and_receive_times_out_without_peer() {
        use crate::crdt::CrdtDocument;
        use crate::mnemonic::SyncMnemonic;
        use serde_json::json;

        let mnemonic = SyncMnemonic::generate();
        let master_keys = mnemonic.derive_master_keys();
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let sk = SigningKey::from_bytes(&seed);

        let mut doc = CrdtDocument::new(SyncCollectionKind::Bookmarks);
        doc.upsert(
            "secret-device-alpha-99",
            "bm-1",
            json!({"title": "Singularity", "url": "https://mullvad.net"}),
            12_345,
        );
        let payload = SyncEnvelopePayload::CrdtDelta(doc.export_full_delta("secret-device-alpha-99"));
        let env = SealedSyncEnvelope::seal(
            &master_keys,
            &sk,
            "secret-device-alpha-99",
            SyncCollectionKind::Bookmarks,
            777_001,
            &payload,
        )
        .expect("seal envelope");

        // 1. Capture raw wire bytes and verify zero cleartext metadata leakage
        let peer_pub = master_keys.p2p_x25519_public();
        let peer_secret = master_keys.p2p_x25519_secret();
        let wire_frame = LanSyncTransport::encode_encrypted_tcp_frame(&env, &peer_pub)
            .expect("encode encrypted LAN TCP frame");
        assert_eq!(&wire_frame[..4], LAN_ENCRYPTED_FRAME_MAGIC);
        let wire_lossy = String::from_utf8_lossy(&wire_frame);
        assert!(
            !wire_lossy.contains(&master_keys.chain_id),
            "wire bytes must NOT contain cleartext chain_id"
        );
        assert!(
            !wire_lossy.contains("secret-device-alpha-99"),
            "wire bytes must NOT contain cleartext device_id"
        );
        assert!(
            !wire_lossy.contains("Bookmarks"),
            "wire bytes must NOT contain cleartext collection"
        );
        assert!(
            !wire_lossy.contains("777001"),
            "wire bytes must NOT contain cleartext seq"
        );

        // 2. Full encrypted TCP roundtrip over loopback
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let env_clone = env.clone();
        let sender = thread::spawn(move || {
            LanSyncTransport::send_encrypted_envelope_tcp(
                addr,
                &env_clone,
                &peer_pub,
                Duration::from_secs(2),
                true,
                false,
            )
            .expect("send encrypted TCP envelope");
        });
        let (received, _peer) = LanSyncTransport::receive_encrypted_envelope_tcp(
            &listener,
            &peer_secret,
            Duration::from_secs(2),
            true,
            false,
        )
        .expect("receive encrypted TCP envelope");
        sender.join().unwrap();
        assert_eq!(received, env);

        // Wrong X25519 key must fail decryption
        let wrong_keys = SyncMnemonic::generate().derive_master_keys();
        assert!(matches!(
            LanSyncTransport::decode_encrypted_tcp_body(
                &wire_frame[8..],
                &wrong_keys.p2p_x25519_secret()
            ),
            Err(TransportError::DecryptionFailed)
        ));

        // 3. No peer connects -> both receive_envelope_tcp and receive_encrypted_envelope_tcp
        // MUST time out cleanly instead of hanging indefinitely in accept()!
        let idle_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let start = std::time::Instant::now();
        let err_plain = LanSyncTransport::receive_envelope_tcp(
            &idle_listener,
            Duration::from_millis(80),
            true,
            false,
        )
        .expect_err("receive_envelope_tcp must time out when no peer connects");
        let elapsed = start.elapsed();
        assert!(matches!(
            err_plain,
            TransportError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::TimedOut
        ));
        assert!(
            elapsed < Duration::from_secs(2),
            "receive_envelope_tcp took too long to time out: {:?}",
            elapsed
        );

        let err_enc = LanSyncTransport::receive_encrypted_envelope_tcp(
            &idle_listener,
            &peer_secret,
            Duration::from_millis(80),
            true,
            false,
        )
        .expect_err("receive_encrypted_envelope_tcp must time out when no peer connects");
        assert!(matches!(
            err_enc,
            TransportError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::TimedOut
        ));
    }
}
