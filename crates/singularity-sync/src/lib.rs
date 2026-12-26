//! `singularity-sync` — Zero-Knowledge, End-to-End Encrypted P2P Browser Synchronization.
//!
//! Zero third-party accounts, zero cloud telemetry:
//! - 24-word BIP-39-style mnemonic (256-bit `OsRng` entropy + SHA-256 checksum) +
//!   daily rotating 25th anti-replay word (Brave Sync v2 model)
//! - RFC 5869 HKDF-SHA256 domain-separated key hierarchy (`chain_id`, `Ed25519` identity,
//!   `XChaCha20-Poly1305` content key, isolated Vault subkey, `X25519` P2P key)
//! - Deterministic LWW-Element-Set + Vector Clock CRDT across 10 independently toggleable collections
//! - `SealedSyncEnvelope` (Ed25519 device signature + XChaCha20-Poly1305 with canonical AAD + anti-replay)
//! - Atomic Encrypted Folder (`.singularity-delta.enc`) & LAN UDP/TCP transports respecting Mullvad Kill-Switch
//! - End-to-end encrypted `SendTabPayload` (instant tab & media timestamp handoff)

pub mod crdt;
pub mod mnemonic;
pub mod transport;

pub use crdt::{
    CrdtDeltaPacket, CrdtDocument, CrdtError, CrdtOperation, CrdtOperationKind, LwwAddRecord,
    LwwElementState, LwwTimestamp, SyncCollectionKind, SyncCollectionPrefs, VectorClock,
};
pub use mnemonic::{
    compute_daily_25th_word, format_utc_date, hkdf_sha256_expand, hkdf_sha256_extract,
    lookup_word_index, utc_day_number, MnemonicError, SecretKey32, SyncMasterKeys, SyncMnemonic,
    ENROLLMENT_WORD_COUNT, PERMANENT_WORD_COUNT,
};
pub use transport::{
    build_canonical_aad, DeviceRegistry, EncryptedFolderBackend, EnvelopePayloadKind,
    LanDiscoveryBeacon, LanSyncTransport, ReplayGuard, SealedSyncEnvelope, SendTabPayload,
    SyncDeviceInfo, SyncEnvelopePayload, SyncTransportConfig, SyncTransportMode, TransportError,
    ENCRYPTED_DELTA_EXTENSION, LAN_FRAME_MAGIC, MAX_ENVELOPE_WIRE_BYTES, SEALED_ENVELOPE_VERSION,
};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    Key, XChaCha20Poly1305, XNonce,
};
use transport::{
    collection_replay_stream_str, decode_24_b64, decode_b64_zeroizing,
    parse_canonical_envelope_filename,
};
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Current format version for persisted `SingularitySyncEngine` security state snapshots.
pub const PERSISTED_SYNC_STATE_VERSION: u8 = 1;
/// Maximum number of queued `SendTabPayload` handoffs retained in memory.
pub const MAX_RECEIVED_TABS: usize = 256;
/// Maximum raw JSON payload size before XChaCha20-Poly1305 + base64 encoding (11 MiB raw ->
/// ~14.7 MiB sealed wire JSON, safely below the 16 MiB `MAX_ENVELOPE_WIRE_BYTES` load cap).
const MAX_STATE_SNAPSHOT_RAW_BYTES: usize = 11 * 1024 * 1024;
/// Maximum consecutive poll passes allowed to skip an unverified canonical envelope filename.
const MAX_UNVERIFIED_FILENAME_SKIPS: u8 = 3;
const MAX_UNVERIFIED_SKIP_TRACKED_FILES: usize = 4_096;
const STATE_PERSIST_DEBOUNCE: Duration = Duration::from_millis(250);
const STATE_SNAPSHOT_HKDF_DOMAIN: &[u8] = b"singularity-sync/v1/local-state-snapshot";

#[derive(Debug, Error)]
pub enum SyncError {
    #[error(transparent)]
    Mnemonic(#[from] MnemonicError),
    #[error(transparent)]
    Crdt(#[from] CrdtError),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("Collection {0:?} is disabled in local sync preferences")]
    CollectionDisabled(SyncCollectionKind),
}

/// Result returned when ingesting a verified `SealedSyncEnvelope` into `SingularitySyncEngine`.
#[derive(Debug, Clone, PartialEq)]
pub enum IngestOutcome {
    /// CRDT delta merged; carries the collection and count of newly applied operations.
    DeltaMerged {
        collection: SyncCollectionKind,
        newly_applied_ops: usize,
    },
    /// Encrypted `SendTabPayload` delivered to this device.
    TabReceived(SendTabPayload),
    /// Envelope belonged to this device itself or targeted a different `SendTab` recipient.
    IgnoredSelfOrOtherTarget,
    /// Envelope was cryptographically valid, but the target collection is locally toggled off.
    SkippedDisabledCollection(SyncCollectionKind),
}

/// Summary of an Encrypted Folder pull synchronization pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderSyncReport {
    pub envelopes_scanned: usize,
    pub envelopes_applied: usize,
    pub envelopes_skipped_duplicate_or_self: usize,
    pub tabs_received: usize,
}

/// Serializable local security & CRDT state for `SingularitySyncEngine` preserving device identity,
/// Ed25519 signing key seed, `DeviceRegistry` (including revocations), `ReplayGuard` watermarks,
/// monotonic `send_seq_by_stream` counters, and replicated CRDT `documents` across restarts.
///
/// Redacts the Ed25519 signing key seed (and CRDT payloads) in `Debug` output and zeroizes secrets
/// from RAM on `Drop`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PersistedSyncState {
    pub version: u8,
    pub chain_id: String,
    pub local_device_id: String,
    pub local_device_name: String,
    pub local_signing_key_seed_hex: String,
    pub collection_prefs: SyncCollectionPrefs,
    pub transport_config: SyncTransportConfig,
    pub device_registry: DeviceRegistry,
    pub replay_guard: ReplayGuard,
    pub send_seq_by_stream: BTreeMap<String, u64>,
    #[serde(default)]
    pub documents: BTreeMap<SyncCollectionKind, CrdtDocument>,
    #[serde(default)]
    pub folder_pushed_clocks: BTreeMap<PathBuf, BTreeMap<SyncCollectionKind, VectorClock>>,
}

impl fmt::Debug for PersistedSyncState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersistedSyncState")
            .field("version", &self.version)
            .field("chain_id", &self.chain_id)
            .field("local_device_id", &self.local_device_id)
            .field("local_device_name", &self.local_device_name)
            .field("local_signing_key_seed_hex", &"[REDACTED]")
            .field("collection_prefs", &self.collection_prefs)
            .field("transport_config", &self.transport_config)
            .field("device_registry", &self.device_registry)
            .field("replay_guard", &self.replay_guard)
            .field("send_seq_by_stream", &self.send_seq_by_stream)
            .field("documents", &self.documents)
            .field("folder_pushed_clocks", &self.folder_pushed_clocks)
            .finish()
    }
}

impl Drop for PersistedSyncState {
    fn drop(&mut self) {
        self.local_signing_key_seed_hex.zeroize();
    }
}

/// XChaCha20-Poly1305 authenticated encrypted snapshot of [`PersistedSyncState`], keyed via a
/// domain-separated HKDF subkey derived from `SyncMasterKeys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedSyncStateSnapshot {
    pub version: u8,
    pub chain_id: String,
    pub xnonce_base64: String,
    pub ciphertext_base64: String,
}

fn build_state_snapshot_aad(version: u8, chain_id: &str, xnonce: &[u8; 24]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + chain_id.len());
    aad.extend_from_slice(b"SINGULARITY-SYNC-STATE-SNAPSHOT-V1");
    aad.push(version);
    aad.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(chain_id.as_bytes());
    aad.extend_from_slice(xnonce);
    aad
}

/// Fixed, exhaustively typed storage for all 10 `SyncCollectionKind` CRDT documents,
/// eliminating runtime map lookup panics and `BTreeMap` traversal overhead.
struct DocumentTable {
    bookmarks: CrdtDocument,
    history: CrdtDocument,
    open_tabs: CrdtDocument,
    tab_groups_and_workspaces: CrdtDocument,
    vault_credentials: CrdtDocument,
    extensions: CrdtDocument,
    settings: CrdtDocument,
    themes_and_boosts: CrdtDocument,
    keybinds_and_chains: CrdtDocument,
    zoom_and_site_prefs: CrdtDocument,
}

impl DocumentTable {
    fn new() -> Self {
        Self {
            bookmarks: CrdtDocument::new(SyncCollectionKind::Bookmarks),
            history: CrdtDocument::new(SyncCollectionKind::History),
            open_tabs: CrdtDocument::new(SyncCollectionKind::OpenTabs),
            tab_groups_and_workspaces: CrdtDocument::new(
                SyncCollectionKind::TabGroupsAndWorkspaces,
            ),
            vault_credentials: CrdtDocument::new(SyncCollectionKind::VaultCredentials),
            extensions: CrdtDocument::new(SyncCollectionKind::Extensions),
            settings: CrdtDocument::new(SyncCollectionKind::Settings),
            themes_and_boosts: CrdtDocument::new(SyncCollectionKind::ThemesAndBoosts),
            keybinds_and_chains: CrdtDocument::new(SyncCollectionKind::KeybindsAndChains),
            zoom_and_site_prefs: CrdtDocument::new(SyncCollectionKind::ZoomAndSitePrefs),
        }
    }

    fn from_btree_map(
        mut map: BTreeMap<SyncCollectionKind, CrdtDocument>,
    ) -> Result<Self, CrdtError> {
        let mut take_doc = |kind: SyncCollectionKind| -> Result<CrdtDocument, CrdtError> {
            match map.remove(&kind) {
                Some(doc) if doc.collection == kind => Ok(doc),
                Some(doc) => Err(CrdtError::CollectionMismatch {
                    expected: kind,
                    actual: doc.collection,
                }),
                None => Ok(CrdtDocument::new(kind)),
            }
        };
        Ok(Self {
            bookmarks: take_doc(SyncCollectionKind::Bookmarks)?,
            history: take_doc(SyncCollectionKind::History)?,
            open_tabs: take_doc(SyncCollectionKind::OpenTabs)?,
            tab_groups_and_workspaces: take_doc(SyncCollectionKind::TabGroupsAndWorkspaces)?,
            vault_credentials: take_doc(SyncCollectionKind::VaultCredentials)?,
            extensions: take_doc(SyncCollectionKind::Extensions)?,
            settings: take_doc(SyncCollectionKind::Settings)?,
            themes_and_boosts: take_doc(SyncCollectionKind::ThemesAndBoosts)?,
            keybinds_and_chains: take_doc(SyncCollectionKind::KeybindsAndChains)?,
            zoom_and_site_prefs: take_doc(SyncCollectionKind::ZoomAndSitePrefs)?,
        })
    }

    fn to_btree_map(&self) -> BTreeMap<SyncCollectionKind, CrdtDocument> {
        let mut map = BTreeMap::new();
        for kind in SyncCollectionKind::ALL {
            map.insert(kind, self.get(kind).clone());
        }
        map
    }

    #[inline]
    fn get(&self, kind: SyncCollectionKind) -> &CrdtDocument {
        match kind {
            SyncCollectionKind::Bookmarks => &self.bookmarks,
            SyncCollectionKind::History => &self.history,
            SyncCollectionKind::OpenTabs => &self.open_tabs,
            SyncCollectionKind::TabGroupsAndWorkspaces => &self.tab_groups_and_workspaces,
            SyncCollectionKind::VaultCredentials => &self.vault_credentials,
            SyncCollectionKind::Extensions => &self.extensions,
            SyncCollectionKind::Settings => &self.settings,
            SyncCollectionKind::ThemesAndBoosts => &self.themes_and_boosts,
            SyncCollectionKind::KeybindsAndChains => &self.keybinds_and_chains,
            SyncCollectionKind::ZoomAndSitePrefs => &self.zoom_and_site_prefs,
        }
    }

    #[inline]
    fn get_mut(&mut self, kind: SyncCollectionKind) -> &mut CrdtDocument {
        match kind {
            SyncCollectionKind::Bookmarks => &mut self.bookmarks,
            SyncCollectionKind::History => &mut self.history,
            SyncCollectionKind::OpenTabs => &mut self.open_tabs,
            SyncCollectionKind::TabGroupsAndWorkspaces => &mut self.tab_groups_and_workspaces,
            SyncCollectionKind::VaultCredentials => &mut self.vault_credentials,
            SyncCollectionKind::Extensions => &mut self.extensions,
            SyncCollectionKind::Settings => &mut self.settings,
            SyncCollectionKind::ThemesAndBoosts => &mut self.themes_and_boosts,
            SyncCollectionKind::KeybindsAndChains => &mut self.keybinds_and_chains,
            SyncCollectionKind::ZoomAndSitePrefs => &mut self.zoom_and_site_prefs,
        }
    }
}

struct DocumentTableSerializeRef<'a>(&'a DocumentTable);

impl Serialize for DocumentTableSerializeRef<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(SyncCollectionKind::ALL.len()))?;
        for kind in SyncCollectionKind::ALL {
            map.serialize_entry(&kind, self.0.get(kind))?;
        }
        map.end()
    }
}

/// Unified Zero-Knowledge P2P / E2EE Synchronization Engine for Singularity Browser.
pub struct SingularitySyncEngine {
    mnemonic: SyncMnemonic,
    master_keys: SyncMasterKeys,
    local_device_id: String,
    local_device_name: String,
    local_signing_key: SigningKey,
    collection_prefs: SyncCollectionPrefs,
    transport_config: SyncTransportConfig,
    documents: DocumentTable,
    device_registry: DeviceRegistry,
    replay_guard: ReplayGuard,
    send_seq_by_stream: BTreeMap<String, u64>,
    received_tabs: Vec<SendTabPayload>,
    mullvad_killswitch_active: bool,
    state_snapshot_path: Option<PathBuf>,
    state_dirty: bool,
    last_crdt_persist: Option<Instant>,
    last_persist_error: Option<String>,
    folder_pushed_clocks: BTreeMap<PathBuf, BTreeMap<SyncCollectionKind, VectorClock>>,
    unverified_skip_streak: BTreeMap<PathBuf, u8>,
}

impl Drop for SingularitySyncEngine {
    fn drop(&mut self) {
        if self.state_dirty {
            if let Err(e) = self.flush_state_snapshot() {
                eprintln!("singularity-sync: failed to flush state snapshot on drop: {e}");
            }
        }
    }
}

impl SingularitySyncEngine {
    /// Creates a brand-new sync chain with fresh 256-bit `OsRng` entropy and enrolls this device.
    /// Returns `(engine, permanent_24_word_phrase, daily_25_word_enrollment_phrase)`.
    pub fn create_new_chain(
        device_name: impl Into<String>,
        platform: impl Into<String>,
        now_unix_secs: u64,
    ) -> (Self, String, String) {
        let mnemonic = SyncMnemonic::generate();
        let phrase_24 = mnemonic.to_24_word_phrase();
        let phrase_25 = mnemonic.to_25_word_phrase(now_unix_secs);
        let engine = Self::from_mnemonic(
            mnemonic,
            device_name,
            platform,
            now_unix_secs.saturating_mul(1000),
        );
        (engine, phrase_24, phrase_25)
    }

    /// Joins an existing sync chain by validating a time-bound 25-word enrollment phrase
    /// (verifying both the SHA-256 checksum and the daily rotating 25th anti-replay word).
    pub fn join_from_25_words(
        phrase_25: &str,
        now_unix_secs: u64,
        device_name: impl Into<String>,
        platform: impl Into<String>,
    ) -> Result<Self, SyncError> {
        let mnemonic = SyncMnemonic::from_25_words(phrase_25, now_unix_secs)?;
        Ok(Self::from_mnemonic(
            mnemonic,
            device_name,
            platform,
            now_unix_secs.saturating_mul(1000),
        ))
    }

    /// Joins/recovers a sync chain directly from its permanent 24-word backup phrase.
    pub fn join_from_24_words(
        phrase_24: &str,
        now_unix_secs: u64,
        device_name: impl Into<String>,
        platform: impl Into<String>,
    ) -> Result<Self, SyncError> {
        let mnemonic = SyncMnemonic::from_24_words(phrase_24)?;
        Ok(Self::from_mnemonic(
            mnemonic,
            device_name,
            platform,
            now_unix_secs.saturating_mul(1000),
        ))
    }

    /// Constructs an engine from a validated `SyncMnemonic`.
    pub fn from_mnemonic(
        mnemonic: SyncMnemonic,
        device_name: impl Into<String>,
        platform: impl Into<String>,
        now_ms: u64,
    ) -> Self {
        let master_keys = mnemonic.derive_master_keys();
        let mut dev_seed = [0u8; 32];
        OsRng.fill_bytes(&mut dev_seed);
        let local_signing_key = SigningKey::from_bytes(&dev_seed);
        dev_seed.zeroize();

        let mut id_bytes = [0u8; 8];
        OsRng.fill_bytes(&mut id_bytes);
        let local_device_id = format!("dev-{}", hex::encode(id_bytes));
        let local_device_name = device_name.into();
        let pubkey_hex = hex::encode(local_signing_key.verifying_key().as_bytes());

        let mut device_registry = DeviceRegistry::new();
        device_registry.register_device(SyncDeviceInfo {
            device_id: local_device_id.clone(),
            device_name: local_device_name.clone(),
            platform: platform.into(),
            ed25519_pubkey_hex: pubkey_hex,
            enrolled_at_ms: now_ms,
            last_seen_ms: now_ms,
            revoked: false,
            revoked_at_ms: None,
        });

        let documents = DocumentTable::new();

        Self {
            mnemonic,
            master_keys,
            local_device_id,
            local_device_name,
            local_signing_key,
            collection_prefs: SyncCollectionPrefs::all_enabled(),
            transport_config: SyncTransportConfig::default(),
            documents,
            device_registry,
            replay_guard: ReplayGuard::new(),
            send_seq_by_stream: BTreeMap::new(),
            received_tabs: Vec::new(),
            mullvad_killswitch_active: false,
            state_snapshot_path: None,
            state_dirty: false,
            last_crdt_persist: None,
            last_persist_error: None,
            folder_pushed_clocks: BTreeMap::new(),
            unverified_skip_streak: BTreeMap::new(),
        }
    }

    /// Exports the local security & CRDT state (`local_device_id`, Ed25519 signing key seed,
    /// `device_registry`, `replay_guard`, `send_seq_by_stream`, and `documents`) for persistence
    /// across restarts.
    pub fn export_persisted_state(&self) -> PersistedSyncState {
        let mut seed_bytes = self.local_signing_key.to_bytes();
        let seed_hex = hex::encode(seed_bytes);
        seed_bytes.zeroize();
        PersistedSyncState {
            version: PERSISTED_SYNC_STATE_VERSION,
            chain_id: self.master_keys.chain_id.clone(),
            local_device_id: self.local_device_id.clone(),
            local_device_name: self.local_device_name.clone(),
            local_signing_key_seed_hex: seed_hex,
            collection_prefs: self.collection_prefs.clone(),
            transport_config: self.transport_config.clone(),
            device_registry: self.device_registry.clone(),
            replay_guard: self.replay_guard.clone(),
            send_seq_by_stream: self.send_seq_by_stream.clone(),
            documents: self.documents.to_btree_map(),
            folder_pushed_clocks: self.folder_pushed_clocks.clone(),
        }
    }

    /// Restores a `SingularitySyncEngine` from a validated `SyncMnemonic` and [`PersistedSyncState`],
    /// preserving the device's Ed25519 identity, revocation list, anti-replay watermarks, and
    /// monotonic stream sequence counters.
    pub fn restore_from_persisted_state(
        mnemonic: SyncMnemonic,
        state: &PersistedSyncState,
    ) -> Result<Self, SyncError> {
        Self::restore_from_persisted_state_owned(mnemonic, state.clone())
    }

    pub fn restore_from_persisted_state_owned(
        mnemonic: SyncMnemonic,
        mut state: PersistedSyncState,
    ) -> Result<Self, SyncError> {
        if state.version != PERSISTED_SYNC_STATE_VERSION {
            return Err(SyncError::Transport(TransportError::UnsupportedVersion(
                state.version,
            )));
        }
        let master_keys = mnemonic.derive_master_keys();
        if !bool::from(
            state
                .chain_id
                .as_bytes()
                .ct_eq(master_keys.chain_id.as_bytes()),
        ) {
            return Err(SyncError::Transport(TransportError::ChainIdMismatch));
        }
        if state.local_device_id.is_empty()
            || state.local_device_id.len() > 128
            || !state
                .local_device_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(SyncError::Transport(TransportError::InvalidIdentifier(
                state.local_device_id.clone(),
            )));
        }

        let mut seed_arr = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(&state.local_signing_key_seed_hex, seed_arr.as_mut()).map_err(
            |_| {
                TransportError::InvalidSignature(
                    "persisted Ed25519 signing seed must be 32 bytes".into(),
                )
            },
        )?;
        let local_signing_key = SigningKey::from_bytes(&seed_arr);
        let pubkey_hex = hex::encode(local_signing_key.verifying_key().as_bytes());

        if let Some(existing) = state.device_registry.get(&state.local_device_id) {
            if !bool::from(
                existing
                    .ed25519_pubkey_hex
                    .as_bytes()
                    .ct_eq(pubkey_hex.as_bytes()),
            ) {
                return Err(SyncError::Transport(TransportError::DeviceKeyMismatch(
                    state.local_device_id.clone(),
                )));
            }
        }

        let mut documents = DocumentTable::from_btree_map(std::mem::take(&mut state.documents))?;
        for kind in SyncCollectionKind::ALL {
            documents.get_mut(kind).compact_op_log();
        }

        Ok(Self {
            mnemonic,
            master_keys,
            local_device_id: std::mem::take(&mut state.local_device_id),
            local_device_name: std::mem::take(&mut state.local_device_name),
            local_signing_key,
            collection_prefs: std::mem::replace(
                &mut state.collection_prefs,
                SyncCollectionPrefs::none_enabled(),
            ),
            transport_config: std::mem::take(&mut state.transport_config),
            documents,
            device_registry: std::mem::take(&mut state.device_registry),
            replay_guard: std::mem::take(&mut state.replay_guard),
            send_seq_by_stream: std::mem::take(&mut state.send_seq_by_stream),
            received_tabs: Vec::new(),
            mullvad_killswitch_active: false,
            state_snapshot_path: None,
            state_dirty: false,
            last_crdt_persist: None,
            last_persist_error: None,
            folder_pushed_clocks: std::mem::take(&mut state.folder_pushed_clocks),
            unverified_skip_streak: BTreeMap::new(),
        })
    }

    /// Seals the current local sync security & CRDT state into an authenticated XChaCha20-Poly1305 snapshot.
    pub fn seal_state_snapshot(&self) -> Result<SealedSyncStateSnapshot, SyncError> {
        #[derive(Serialize)]
        struct PersistedSyncStateRef<'a> {
            version: u8,
            chain_id: &'a str,
            local_device_id: &'a str,
            local_device_name: &'a str,
            local_signing_key_seed_hex: &'a str,
            collection_prefs: &'a SyncCollectionPrefs,
            transport_config: &'a SyncTransportConfig,
            device_registry: &'a DeviceRegistry,
            replay_guard: &'a ReplayGuard,
            send_seq_by_stream: &'a BTreeMap<String, u64>,
            documents: DocumentTableSerializeRef<'a>,
            folder_pushed_clocks: &'a BTreeMap<PathBuf, BTreeMap<SyncCollectionKind, VectorClock>>,
        }

        let seed_bytes = Zeroizing::new(self.local_signing_key.to_bytes());
        let seed_hex = Zeroizing::new(hex::encode(*seed_bytes));
        drop(seed_bytes);

        let state_ref = PersistedSyncStateRef {
            version: PERSISTED_SYNC_STATE_VERSION,
            chain_id: &self.master_keys.chain_id,
            local_device_id: &self.local_device_id,
            local_device_name: &self.local_device_name,
            local_signing_key_seed_hex: &seed_hex,
            collection_prefs: &self.collection_prefs,
            transport_config: &self.transport_config,
            device_registry: &self.device_registry,
            replay_guard: &self.replay_guard,
            send_seq_by_stream: &self.send_seq_by_stream,
            documents: DocumentTableSerializeRef(&self.documents),
            folder_pushed_clocks: &self.folder_pushed_clocks,
        };

        let mut buf = Zeroizing::new(Vec::with_capacity(1024));
        serde_json::to_writer(&mut *buf, &state_ref)
            .map_err(|e| TransportError::Serialization(e.to_string()))?;
        drop(seed_hex);
        if buf.len() > MAX_STATE_SNAPSHOT_RAW_BYTES {
            return Err(SyncError::Transport(TransportError::MalformedFrame(format!(
                "state snapshot raw size {} exceeds safe budget {}",
                buf.len(),
                MAX_STATE_SNAPSHOT_RAW_BYTES
            ))));
        }

        let state_key = self
            .master_keys
            .derive_custom_subkey(STATE_SNAPSHOT_HKDF_DOMAIN);
        let mut xnonce = [0u8; 24];
        OsRng.fill_bytes(&mut xnonce);
        let aad = build_state_snapshot_aad(
            PERSISTED_SYNC_STATE_VERSION,
            &self.master_keys.chain_id,
            &xnonce,
        );
        let cipher = XChaCha20Poly1305::new(Key::from_slice(state_key.as_bytes()));
        cipher
            .encrypt_in_place(XNonce::from_slice(&xnonce), &aad, &mut *buf)
            .map_err(|_| TransportError::EncryptionFailed)?;

        Ok(SealedSyncStateSnapshot {
            version: PERSISTED_SYNC_STATE_VERSION,
            chain_id: self.master_keys.chain_id.clone(),
            xnonce_base64: BASE64.encode(xnonce),
            ciphertext_base64: BASE64.encode(&*buf),
        })
    }

    /// Verifies and decrypts a [`SealedSyncStateSnapshot`] and restores the `SingularitySyncEngine`.
    pub fn restore_from_sealed_snapshot(
        mnemonic: SyncMnemonic,
        snapshot: &SealedSyncStateSnapshot,
    ) -> Result<Self, SyncError> {
        if snapshot.version != PERSISTED_SYNC_STATE_VERSION {
            return Err(SyncError::Transport(TransportError::UnsupportedVersion(
                snapshot.version,
            )));
        }
        let master_keys = mnemonic.derive_master_keys();
        if !bool::from(
            snapshot
                .chain_id
                .as_bytes()
                .ct_eq(master_keys.chain_id.as_bytes()),
        ) {
            return Err(SyncError::Transport(TransportError::ChainIdMismatch));
        }
        let xnonce = decode_24_b64(&snapshot.xnonce_base64)?;
        let mut buf = decode_b64_zeroizing(&snapshot.ciphertext_base64)?;

        let state_key = master_keys.derive_custom_subkey(STATE_SNAPSHOT_HKDF_DOMAIN);
        let aad = build_state_snapshot_aad(snapshot.version, &snapshot.chain_id, &xnonce);
        let cipher = XChaCha20Poly1305::new(Key::from_slice(state_key.as_bytes()));
        cipher
            .decrypt_in_place(XNonce::from_slice(&xnonce), &aad, &mut *buf)
            .map_err(|_| TransportError::DecryptionFailed)?;
        let state: PersistedSyncState = serde_json::from_slice(buf.as_slice())
            .map_err(|e| TransportError::Serialization(e.to_string()))?;
        Self::restore_from_persisted_state_owned(mnemonic, state)
    }

    /// Atomically persists an encrypted [`SealedSyncStateSnapshot`] to `path`
    /// (size-bounded pre-check + write-to-temp + `sync_all()` + atomic rename).
    pub fn save_state_snapshot_atomic(&self, path: &Path) -> Result<(), SyncError> {
        let snapshot = self.seal_state_snapshot()?;
        let encoded = serde_json::to_vec(&snapshot)
            .map_err(|e| TransportError::Serialization(e.to_string()))?;
        if encoded.len() > MAX_ENVELOPE_WIRE_BYTES {
            return Err(SyncError::Transport(TransportError::MalformedFrame(format!(
                "state snapshot wire size {} exceeds maximum {}",
                encoded.len(),
                MAX_ENVELOPE_WIRE_BYTES
            ))));
        }

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(TransportError::Io)?;

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| TransportError::InvalidIdentifier("invalid snapshot filename".into()))?;
        let mut rand_suffix = [0u8; 8];
        OsRng.fill_bytes(&mut rand_suffix);
        let tmp_path = parent.join(format!(".{file_name}.tmp.{}", hex::encode(rand_suffix)));

        {
            let mut open_opts = OpenOptions::new();
            open_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open_opts.mode(0o600);
            }
            let mut file = open_opts.open(&tmp_path).map_err(TransportError::Io)?;
            let write_res: Result<(), SyncError> = (|| {
                file.write_all(&encoded).map_err(TransportError::Io)?;
                file.flush().map_err(TransportError::Io)?;
                file.sync_all().map_err(TransportError::Io)?;
                Ok(())
            })();
            if let Err(e) = write_res {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        }
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(TransportError::Io(e).into());
        }
        Ok(())
    }

    /// Restores a `SingularitySyncEngine` from an encrypted state snapshot file on disk and binds
    /// automatic atomic persistence to `path` for all subsequent security state transitions.
    pub fn load_from_state_snapshot_file(
        mnemonic: SyncMnemonic,
        path: &Path,
    ) -> Result<Self, SyncError> {
        let meta = fs::symlink_metadata(path).map_err(TransportError::Io)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(SyncError::Transport(TransportError::InvalidIdentifier(
                "state snapshot path must be a regular file".into(),
            )));
        }
        let file = File::open(path).map_err(TransportError::Io)?;
        let mut bytes =
            Vec::with_capacity(meta.len().min(MAX_ENVELOPE_WIRE_BYTES as u64) as usize);
        file.take(MAX_ENVELOPE_WIRE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(TransportError::Io)?;
        if bytes.len() > MAX_ENVELOPE_WIRE_BYTES {
            return Err(SyncError::Transport(TransportError::MalformedFrame(
                "state snapshot exceeds maximum size".into(),
            )));
        }
        let snapshot: SealedSyncStateSnapshot = serde_json::from_slice(&bytes)
            .map_err(|e| TransportError::Serialization(e.to_string()))?;
        let mut engine = Self::restore_from_sealed_snapshot(mnemonic, &snapshot)?;
        engine.state_snapshot_path = Some(path.to_path_buf());
        Ok(engine)
    }

    /// Restores from `state_path` if it exists, or initializes a fresh engine from `mnemonic` and
    /// immediately persists its initial encrypted state snapshot to `state_path`.
    pub fn from_mnemonic_or_restore(
        mnemonic: SyncMnemonic,
        device_name: impl Into<String>,
        platform: impl Into<String>,
        now_ms: u64,
        state_path: &Path,
    ) -> Result<Self, SyncError> {
        if fs::symlink_metadata(state_path).is_ok() {
            Self::load_from_state_snapshot_file(mnemonic, state_path)
        } else {
            let mut engine = Self::from_mnemonic(mnemonic, device_name, platform, now_ms);
            engine.set_state_snapshot_path(Some(state_path.to_path_buf()))?;
            Ok(engine)
        }
    }

    /// Configures automatic atomic persistence of `DeviceRegistry`, `ReplayGuard`, Ed25519 identity,
    /// and `send_seq_by_stream` on every critical state transition. Immediately saves when `Some`.
    pub fn set_state_snapshot_path(&mut self, path: Option<PathBuf>) -> Result<(), SyncError> {
        self.state_snapshot_path = path;
        self.persist_state_if_configured()
    }

    pub fn state_snapshot_path(&self) -> Option<&Path> {
        self.state_snapshot_path.as_deref()
    }

    fn persist_state_if_configured(&mut self) -> Result<(), SyncError> {
        if let Some(path) = self.state_snapshot_path.clone() {
            let mut save_res = self.save_state_snapshot_atomic(&path);
            if matches!(
                save_res,
                Err(SyncError::Transport(TransportError::MalformedFrame(_)))
            ) {
                // Reclaim stale tombstones and compact op logs before failing snapshot persistence.
                for keep_max in [1_024usize, 256, 0] {
                    for kind in SyncCollectionKind::ALL {
                        let doc = self.documents.get_mut(kind);
                        doc.gc_oldest_tombstones(keep_max);
                        doc.compact_op_log();
                    }
                    save_res = self.save_state_snapshot_atomic(&path);
                    if !matches!(
                        save_res,
                        Err(SyncError::Transport(TransportError::MalformedFrame(_)))
                    ) {
                        break;
                    }
                }
            }
            if let Err(e) = save_res {
                self.state_dirty = true;
                self.last_persist_error = Some(e.to_string());
                return Err(e);
            }
            self.state_dirty = false;
            self.last_persist_error = None;
            self.last_crdt_persist = Some(Instant::now());
        }
        Ok(())
    }

    fn record_persist_result(&mut self, res: Result<(), SyncError>) {
        match res {
            Ok(()) => self.last_persist_error = None,
            Err(e) => {
                self.state_dirty = true;
                self.last_persist_error = Some(e.to_string());
            }
        }
    }

    /// Returns the most recent state persistence error, if any mutator failed to flush to disk.
    pub fn last_persist_error(&self) -> Option<&str> {
        self.last_persist_error.as_deref()
    }

    /// Returns and clears the most recent state persistence error.
    pub fn take_last_persist_error(&mut self) -> Option<String> {
        self.last_persist_error.take()
    }

    /// Returns `true` if there are unflushed or failed state snapshot mutations in memory.
    pub fn has_unsaved_state(&self) -> bool {
        self.state_dirty
    }

    fn persist_state_debounced(&mut self) -> Result<(), SyncError> {
        if self.state_snapshot_path.is_none() {
            return Ok(());
        }
        self.state_dirty = true;
        let should_write = self
            .last_crdt_persist
            .is_none_or(|t| t.elapsed() >= STATE_PERSIST_DEBOUNCE);
        if should_write {
            self.persist_state_if_configured()?;
        }
        Ok(())
    }

    /// Flushes any pending debounced state snapshot changes to disk immediately.
    pub fn flush_state_snapshot(&mut self) -> Result<(), SyncError> {
        if self.state_dirty {
            self.persist_state_if_configured()?;
        }
        Ok(())
    }

    pub fn chain_id(&self) -> &str {
        &self.master_keys.chain_id
    }

    pub fn local_device_id(&self) -> &str {
        &self.local_device_id
    }

    pub fn local_device_pubkey_hex(&self) -> String {
        hex::encode(self.local_signing_key.verifying_key().as_bytes())
    }

    pub fn master_keys(&self) -> &SyncMasterKeys {
        &self.master_keys
    }

    pub fn current_25_word_phrase(&self, now_unix_secs: u64) -> String {
        self.mnemonic.to_25_word_phrase(now_unix_secs)
    }

    pub fn permanent_24_word_phrase(&self) -> String {
        self.mnemonic.to_24_word_phrase()
    }

    pub fn transport_config(&self) -> &SyncTransportConfig {
        &self.transport_config
    }

    pub fn set_transport_config(&mut self, config: SyncTransportConfig) {
        self.transport_config = config;
        let res = self.persist_state_if_configured();
        self.record_persist_result(res);
    }

    pub fn set_transport_config_persisted(
        &mut self,
        config: SyncTransportConfig,
    ) -> Result<(), SyncError> {
        self.transport_config = config;
        self.persist_state_if_configured()
    }

    pub fn set_mullvad_killswitch_active(&mut self, active: bool) {
        self.mullvad_killswitch_active = active;
    }

    pub fn is_mullvad_killswitch_active(&self) -> bool {
        self.mullvad_killswitch_active
    }

    pub fn set_collection_enabled(&mut self, kind: SyncCollectionKind, enabled: bool) {
        self.collection_prefs.set_enabled(kind, enabled);
        let res = self.persist_state_if_configured();
        self.record_persist_result(res);
    }

    pub fn set_collection_enabled_persisted(
        &mut self,
        kind: SyncCollectionKind,
        enabled: bool,
    ) -> Result<(), SyncError> {
        self.collection_prefs.set_enabled(kind, enabled);
        self.persist_state_if_configured()
    }

    pub fn is_collection_enabled(&self, kind: SyncCollectionKind) -> bool {
        self.collection_prefs.is_enabled(kind)
    }

    pub fn device_registry(&self) -> &DeviceRegistry {
        &self.device_registry
    }

    pub fn register_peer_device(&mut self, info: SyncDeviceInfo) {
        self.device_registry.register_device(info);
        let res = self.persist_state_if_configured();
        self.record_persist_result(res);
    }

    pub fn register_peer_device_persisted(
        &mut self,
        info: SyncDeviceInfo,
    ) -> Result<(), SyncError> {
        self.device_registry.try_register_device(info)?;
        self.persist_state_if_configured()
    }

    /// Revokes a member device so any future envelopes signed by it are rejected immediately.
    /// Automatically persists the updated encrypted state snapshot if configured; inspect
    /// [`Self::last_persist_error`] or prefer [`Self::revoke_device_persisted`] for durability.
    pub fn revoke_device(&mut self, device_id: &str, revoked_at_ms: u64) -> bool {
        let revoked = self.device_registry.revoke_device(device_id, revoked_at_ms);
        if revoked {
            let res = self.persist_state_if_configured();
            self.record_persist_result(res);
        }
        revoked
    }

    /// Revokes a member device and propagates any persistence I/O error if a state snapshot path is configured.
    pub fn revoke_device_persisted(
        &mut self,
        device_id: &str,
        revoked_at_ms: u64,
    ) -> Result<bool, SyncError> {
        let revoked = self.device_registry.revoke_device(device_id, revoked_at_ms);
        if revoked {
            self.persist_state_if_configured()?;
        }
        Ok(revoked)
    }

    /// Returns a read-only reference to the CRDT document for `collection`.
    pub fn document(&self, collection: SyncCollectionKind) -> &CrdtDocument {
        self.documents.get(collection)
    }

    /// Records a local CRDT upsert (add or update) for `collection`.
    pub fn upsert_item(
        &mut self,
        collection: SyncCollectionKind,
        item_id: impl Into<String>,
        value: serde_json::Value,
        now_ms: u64,
    ) -> CrdtOperation {
        let op = self
            .documents
            .get_mut(collection)
            .upsert(&self.local_device_id, item_id, value, now_ms);
        let res = self.persist_state_debounced();
        self.record_persist_result(res);
        op
    }

    /// Records a local CRDT delete (tombstone) for `collection`.
    pub fn delete_item(
        &mut self,
        collection: SyncCollectionKind,
        item_id: impl Into<String>,
        now_ms: u64,
    ) -> CrdtOperation {
        let op = self
            .documents
            .get_mut(collection)
            .delete(&self.local_device_id, item_id, now_ms);
        let res = self.persist_state_debounced();
        self.record_persist_result(res);
        op
    }

    fn try_next_send_seq(&mut self, stream: &str) -> Result<u64, SyncError> {
        if let Some(entry) = self.send_seq_by_stream.get_mut(stream) {
            let next = entry.checked_add(1).ok_or_else(|| {
                SyncError::Transport(TransportError::MalformedFrame(
                    "outbound sync sequence counter exhausted".into(),
                ))
            })?;
            *entry = next;
            Ok(next)
        } else {
            self.send_seq_by_stream.insert(stream.to_string(), 1);
            Ok(1)
        }
    }

    /// Seals the full CRDT delta for `collection` into an Ed25519-signed, XChaCha20-Poly1305 envelope.
    pub fn seal_collection_delta(
        &mut self,
        collection: SyncCollectionKind,
    ) -> Result<SealedSyncEnvelope, SyncError> {
        self.seal_collection_delta_since(collection, &VectorClock::new())
    }

    fn seal_delta_packet_inner(
        &mut self,
        collection: SyncCollectionKind,
        delta: CrdtDeltaPacket,
        persist: bool,
    ) -> Result<SealedSyncEnvelope, SyncError> {
        let stream = collection_replay_stream_str(collection);
        let seq = self.try_next_send_seq(stream)?;
        let envelope = SealedSyncEnvelope::seal(
            &self.master_keys,
            &self.local_signing_key,
            &self.local_device_id,
            collection,
            seq,
            &SyncEnvelopePayload::CrdtDelta(delta),
        )?;
        if persist {
            self.persist_state_if_configured()?;
        }
        Ok(envelope)
    }

    /// Seals only operations newer than `peer_clock` for `collection`.
    pub fn seal_collection_delta_since(
        &mut self,
        collection: SyncCollectionKind,
        peer_clock: &VectorClock,
    ) -> Result<SealedSyncEnvelope, SyncError> {
        if !self.collection_prefs.is_enabled(collection) {
            return Err(SyncError::CollectionDisabled(collection));
        }
        let delta = self
            .document(collection)
            .export_delta_since(&self.local_device_id, peer_clock);
        self.seal_delta_packet_inner(collection, delta, true)
    }

    /// Seals a `SendTabPayload` (instant tab & media timestamp handoff) into an E2EE envelope.
    pub fn create_send_tab_envelope(
        &mut self,
        url: impl Into<String>,
        title: impl Into<String>,
        media_time_sec: Option<f64>,
        target_device_id: impl Into<String>,
        now_ms: u64,
    ) -> Result<SealedSyncEnvelope, SyncError> {
        let mut rand_id = [0u8; 8];
        OsRng.fill_bytes(&mut rand_id);
        let tab = SendTabPayload {
            payload_id: format!("tab-{}", hex::encode(rand_id)),
            url: url.into(),
            title: title.into(),
            media_time_sec,
            target_device_id: target_device_id.into(),
            sender_device_id: self.local_device_id.clone(),
            created_at_ms: now_ms,
        };
        let seq = self.try_next_send_seq("send_tab")?;
        let envelope = SealedSyncEnvelope::seal(
            &self.master_keys,
            &self.local_signing_key,
            &self.local_device_id,
            SyncCollectionKind::OpenTabs,
            seq,
            &SyncEnvelopePayload::SendTab(tab),
        )?;
        self.persist_state_if_configured()?;
        Ok(envelope)
    }

    /// Verifies and ingests an incoming `SealedSyncEnvelope` (checking revocation, Ed25519 signature,
    /// XChaCha20-Poly1305 AEAD + AAD, and monotonic anti-replay).
    pub fn ingest_envelope(
        &mut self,
        envelope: &SealedSyncEnvelope,
        now_ms: u64,
    ) -> Result<IngestOutcome, SyncError> {
        self.ingest_envelope_inner(envelope, now_ms, true)
    }

    fn ingest_envelope_inner(
        &mut self,
        envelope: &SealedSyncEnvelope,
        now_ms: u64,
        persist: bool,
    ) -> Result<IngestOutcome, SyncError> {
        if envelope.device_id == self.local_device_id {
            return Ok(IngestOutcome::IgnoredSelfOrOtherTarget);
        }

        // Verify signature, AEAD, revocation, and anti-replay WITHOUT committing ReplayGuard
        // yet so disabled collections or rejected peers do not permanently advance the watermark.
        let payload = envelope.unseal_without_commit(
            &self.master_keys,
            &self.device_registry,
            &self.replay_guard,
        )?;

        // Enforce post-revocation auto-enroll policy before mutating local state.
        let needs_enroll = self.device_registry.get(&envelope.device_id).is_none();
        if needs_enroll
            && (self
                .device_registry
                .is_pubkey_revoked(&envelope.sender_pubkey_hex)
                || self.device_registry.has_revoked_devices())
        {
            return Err(SyncError::Transport(TransportError::DeviceRevoked(
                envelope.device_id.clone(),
            )));
        }

        // Validate payload headers and check disabled collections BEFORE advancing ReplayGuard
        // or persisting state.
        match &payload {
            SyncEnvelopePayload::CrdtDelta(delta) => {
                if delta.collection != envelope.collection
                    || delta.origin_device_id != envelope.device_id
                {
                    return Err(SyncError::Transport(TransportError::DecryptionFailed));
                }
                if !self.collection_prefs.is_enabled(delta.collection) {
                    return Ok(IngestOutcome::SkippedDisabledCollection(delta.collection));
                }
            }
            SyncEnvelopePayload::SendTab(tab) => {
                if envelope.collection != SyncCollectionKind::OpenTabs
                    || tab.sender_device_id != envelope.device_id
                {
                    return Err(SyncError::Transport(TransportError::DecryptionFailed));
                }
            }
        }

        let outcome = match payload {
            SyncEnvelopePayload::CrdtDelta(mut delta) => {
                // Reject poisoned op sequences and ops claiming this device's own ID or a revoked peer.
                delta.operations.retain(|op| {
                    op.device_seq >= 1
                        && op.device_seq < u64::MAX
                        && !op.device_id.is_empty()
                        && op.device_id != self.local_device_id
                        && !self.device_registry.is_revoked(&op.device_id)
                });
                let collection = delta.collection;
                let doc = self.documents.get_mut(collection);
                let newly_applied_ops = doc.merge_delta_owned(delta)?;
                IngestOutcome::DeltaMerged {
                    collection,
                    newly_applied_ops,
                }
            }
            SyncEnvelopePayload::SendTab(tab) => {
                if tab.target_device_id == "*" || tab.target_device_id == self.local_device_id {
                    if self.received_tabs.len() >= MAX_RECEIVED_TABS {
                        let excess = self.received_tabs.len() + 1 - MAX_RECEIVED_TABS;
                        self.received_tabs.drain(..excess);
                    }
                    self.received_tabs.push(tab.clone());
                    IngestOutcome::TabReceived(tab)
                } else {
                    IngestOutcome::IgnoredSelfOrOtherTarget
                }
            }
        };

        // Advance ReplayGuard and update DeviceRegistry only once the envelope is accepted.
        envelope.commit_replay_guard(&mut self.replay_guard);

        // Auto-enroll valid peer devices that proved knowledge of the chain AEAD key + signed validly.
        if needs_enroll {
            self.device_registry.register_device(SyncDeviceInfo {
                device_id: envelope.device_id.clone(),
                device_name: envelope.device_id.clone(),
                platform: "peer".to_string(),
                ed25519_pubkey_hex: envelope.sender_pubkey_hex.clone(),
                enrolled_at_ms: now_ms,
                last_seen_ms: now_ms,
                revoked: false,
                revoked_at_ms: None,
            });
        } else {
            self.device_registry
                .touch_last_seen(&envelope.device_id, now_ms);
        }

        // Persist updated CRDT documents, ReplayGuard watermark, and DeviceRegistry atomically.
        if persist {
            self.persist_state_if_configured()?;
        }

        Ok(outcome)
    }

    /// Drains and returns all received `SendTabPayload` items queued for this device.
    pub fn take_received_tabs(&mut self) -> Vec<SendTabPayload> {
        std::mem::take(&mut self.received_tabs)
    }

    /// Pushes encrypted deltas for all enabled non-empty collections to `folder_dir` atomically
    /// as `.singularity-delta.enc` files. Works completely offline even when Mullvad Kill-Switch is active.
    pub fn push_to_encrypted_folder(&mut self, folder_dir: &Path) -> Result<usize, SyncError> {
        let backend = EncryptedFolderBackend::new(folder_dir);
        let enabled = self.collection_prefs.enabled_collections();
        let empty_clock = VectorClock::new();
        let mut written = 0usize;
        let mut state_dirty = false;
        let mut loop_err: Option<SyncError> = None;

        // If the target folder was deleted or emptied since our last push, clear stale
        // per-folder watermarks so bootstrap writes full deltas cleanly.
        if self.folder_pushed_clocks.contains_key(folder_dir)
            && !backend.has_any_envelope_files()?
        {
            self.folder_pushed_clocks.remove(folder_dir);
            state_dirty = true;
        }

        for kind in enabled {
            let doc = self.document(kind);
            if doc.total_tracked_items() == 0 {
                continue;
            }
            let last_pushed_clock = self
                .folder_pushed_clocks
                .get(folder_dir)
                .and_then(|per_kind| per_kind.get(&kind))
                .unwrap_or(&empty_clock);
            if !doc.has_ops_since(last_pushed_clock) {
                continue;
            }
            let delta = doc.export_delta_since(&self.local_device_id, last_pushed_clock);
            match self.seal_delta_packet_inner(kind, delta, false) {
                Ok(env) => {
                    state_dirty = true;
                    if let Err(e) = backend.write_envelope_atomic(&env) {
                        loop_err = Some(e.into());
                        break;
                    }
                    let doc_clock = self.document(kind).vector_clock.clone();
                    if let Some(per_kind) = self.folder_pushed_clocks.get_mut(folder_dir) {
                        per_kind.insert(kind, doc_clock);
                    } else {
                        let mut per_kind = BTreeMap::new();
                        per_kind.insert(kind, doc_clock);
                        self.folder_pushed_clocks
                            .insert(folder_dir.to_path_buf(), per_kind);
                    }
                    written += 1;
                }
                Err(e) => {
                    loop_err = Some(e);
                    break;
                }
            }
        }

        if state_dirty {
            self.persist_state_if_configured()?;
        }
        if let Some(err) = loop_err {
            return Err(err);
        }
        Ok(written)
    }

    /// Pulls and merges all unseen `.singularity-delta.enc` envelopes from `folder_dir`.
    pub fn pull_from_encrypted_folder(
        &mut self,
        folder_dir: &Path,
        now_ms: u64,
    ) -> Result<FolderSyncReport, SyncError> {
        let backend = EncryptedFolderBackend::new(folder_dir);
        let paths = backend.sorted_envelope_paths()?;
        let mut report = FolderSyncReport::default();
        let mut state_dirty = false;
        let mut fatal_err: Option<SyncError> = None;
        let mut scratch = Vec::with_capacity(4096);

        for path in &paths {
            let mut skip_unverified = false;
            if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
                let chain_prefix = self
                    .master_keys
                    .chain_id
                    .get(..12)
                    .unwrap_or(self.master_keys.chain_id.as_str());
                if let Some((device_id, replay_stream, seq)) =
                    parse_canonical_envelope_filename(file_name, chain_prefix)
                {
                    let is_self = device_id == self.local_device_id;
                    let is_replayed = seq > 0
                        && self.replay_guard.is_seen(device_id, replay_stream, seq);
                    if is_self || is_replayed {
                        // Bound how often unauthenticated filenames can be skipped so a
                        // colliding filename cannot permanently suppress an unseen valid envelope.
                        let streak = self
                            .unverified_skip_streak
                            .get(path)
                            .copied()
                            .unwrap_or(0);
                        if streak < MAX_UNVERIFIED_FILENAME_SKIPS {
                            if self.unverified_skip_streak.len() >= MAX_UNVERIFIED_SKIP_TRACKED_FILES
                                && !self.unverified_skip_streak.contains_key(path)
                            {
                                self.unverified_skip_streak.clear();
                            }
                            self.unverified_skip_streak
                                .insert(path.clone(), streak.saturating_add(1));
                            skip_unverified = true;
                        } else {
                            self.unverified_skip_streak.remove(path);
                        }
                    }
                }
            }
            if skip_unverified {
                report.envelopes_scanned += 1;
                report.envelopes_skipped_duplicate_or_self += 1;
                continue;
            }

            let Some(env) = EncryptedFolderBackend::read_envelope_file(path, &mut scratch) else {
                continue;
            };
            report.envelopes_scanned += 1;
            if env.device_id == self.local_device_id {
                report.envelopes_skipped_duplicate_or_self += 1;
                continue;
            }
            match self.ingest_envelope_inner(&env, now_ms, false) {
                Ok(IngestOutcome::DeltaMerged { .. }) => {
                    state_dirty = true;
                    report.envelopes_applied += 1;
                }
                Ok(IngestOutcome::TabReceived(_)) => {
                    state_dirty = true;
                    report.envelopes_applied += 1;
                    report.tabs_received += 1;
                }
                Ok(IngestOutcome::IgnoredSelfOrOtherTarget) => {
                    state_dirty = true;
                    report.envelopes_skipped_duplicate_or_self += 1;
                }
                Ok(IngestOutcome::SkippedDisabledCollection(_)) => {
                    // ReplayGuard was intentionally not advanced; keep state_dirty unchanged.
                    report.envelopes_skipped_duplicate_or_self += 1;
                }
                Err(SyncError::Transport(TransportError::ReplayDetected { .. })) => {
                    // Already ingested from folder in an earlier poll pass
                    report.envelopes_skipped_duplicate_or_self += 1;
                }
                Err(
                    SyncError::Transport(TransportError::DeviceRevoked(_))
                    | SyncError::Transport(TransportError::DeviceKeyMismatch(_))
                    | SyncError::Transport(TransportError::InvalidSignature(_))
                    | SyncError::Transport(TransportError::DecryptionFailed)
                    | SyncError::Transport(TransportError::ChainIdMismatch)
                    | SyncError::Transport(TransportError::UnsupportedVersion(_))
                    | SyncError::Transport(TransportError::ZeroSequenceNumber)
                    | SyncError::Transport(TransportError::MalformedFrame(_))
                    | SyncError::Transport(TransportError::Serialization(_))
                    | SyncError::Transport(TransportError::InvalidIdentifier(_))
                    | SyncError::Crdt(_),
                ) => {
                    // Skip corrupted, tampered, foreign-chain, or revoked-device envelopes
                    // individually so one bad file cannot block valid peers in the folder.
                    report.envelopes_skipped_duplicate_or_self += 1;
                }
                Err(other) => {
                    fatal_err = Some(other);
                    break;
                }
            }
        }
        if state_dirty {
            self.persist_state_if_configured()?;
        }
        if let Some(err) = fatal_err {
            return Err(err);
        }
        Ok(report)
    }

    /// Builds a zero-secret LAN discovery beacon for this device.
    pub fn build_lan_beacon(&self, tcp_port: u16) -> LanDiscoveryBeacon {
        LanDiscoveryBeacon {
            protocol_version: SEALED_ENVELOPE_VERSION,
            chain_id: self.master_keys.chain_id.clone(),
            device_id: self.local_device_id.clone(),
            device_name: self.local_device_name.clone(),
            tcp_port,
            x25519_pubkey_hex: hex::encode(self.master_keys.p2p_x25519_public().as_bytes()),
        }
    }

    /// Sends a sealed envelope over LAN TCP encrypted with ephemeral-static X25519 + HKDF-SHA256
    /// + XChaCha20-Poly1305 while strictly respecting `respect_mullvad_killswitch`.
    pub fn send_envelope_over_lan(
        &self,
        peer_addr: SocketAddr,
        envelope: &SealedSyncEnvelope,
        timeout: Duration,
    ) -> Result<(), SyncError> {
        let peer_pub = self.master_keys.p2p_x25519_public();
        LanSyncTransport::send_encrypted_envelope_tcp(
            peer_addr,
            envelope,
            &peer_pub,
            timeout,
            self.transport_config.respect_mullvad_killswitch,
            self.mullvad_killswitch_active,
        )?;
        Ok(())
    }

    /// Sends a sealed envelope over LAN TCP using an explicit per-device recipient X25519 key.
    pub fn send_envelope_over_lan_to_key(
        &self,
        peer_addr: SocketAddr,
        recipient_x25519_pub: &x25519_dalek::PublicKey,
        envelope: &SealedSyncEnvelope,
        timeout: Duration,
    ) -> Result<(), SyncError> {
        LanSyncTransport::send_encrypted_envelope_tcp(
            peer_addr,
            envelope,
            recipient_x25519_pub,
            timeout,
            self.transport_config.respect_mullvad_killswitch,
            self.mullvad_killswitch_active,
        )?;
        Ok(())
    }

    /// Receives, decrypts, and ingests one sealed envelope over LAN TCP using an explicit
    /// per-device local X25519 secret key.
    pub fn receive_and_ingest_over_lan_with_key(
        &mut self,
        listener: &TcpListener,
        local_x25519_secret: &x25519_dalek::StaticSecret,
        timeout: Duration,
        now_ms: u64,
    ) -> Result<(IngestOutcome, SocketAddr), SyncError> {
        let (envelope, peer) = LanSyncTransport::receive_encrypted_envelope_tcp(
            listener,
            local_x25519_secret,
            timeout,
            self.transport_config.respect_mullvad_killswitch,
            self.mullvad_killswitch_active,
        )?;
        let outcome = self.ingest_envelope(&envelope, now_ms)?;
        Ok((outcome, peer))
    }

    /// Receives, decrypts (X25519 + HKDF-SHA256 + XChaCha20-Poly1305), and ingests one sealed
    /// envelope over LAN TCP while strictly respecting `respect_mullvad_killswitch`.
    pub fn receive_and_ingest_over_lan(
        &mut self,
        listener: &TcpListener,
        timeout: Duration,
        now_ms: u64,
    ) -> Result<(IngestOutcome, SocketAddr), SyncError> {
        let local_secret = self.master_keys.p2p_x25519_secret();
        let (envelope, peer) = LanSyncTransport::receive_encrypted_envelope_tcp(
            listener,
            &local_secret,
            timeout,
            self.transport_config.respect_mullvad_killswitch,
            self.mullvad_killswitch_active,
        )?;
        let outcome = self.ingest_envelope(&envelope, now_ms)?;
        Ok((outcome, peer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::net::UdpSocket;
    use std::thread;

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let mut r = [0u8; 8];
        OsRng.fill_bytes(&mut r);
        let dir = std::env::temp_dir().join(format!("singularity_sync_{label}_{}", hex::encode(r)));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn full_two_device_sync_join_and_crdt_convergence() {
        let now_sec = 1_795_651_200u64; // 2026-11-26 UTC
        let (mut laptop, _phrase_24, phrase_25) =
            SingularitySyncEngine::create_new_chain("ThinkPad-Linux", "linux", now_sec);

        // Phone joins using the daily 25-word phrase
        let mut phone =
            SingularitySyncEngine::join_from_25_words(&phrase_25, now_sec + 3600, "Pixel", "android")
                .expect("Join with valid 25-word phrase");
        assert_eq!(laptop.chain_id(), phone.chain_id());

        // Offline edits on both devices
        laptop.upsert_item(
            SyncCollectionKind::Bookmarks,
            "bm-rust",
            json!({"title": "Rust Lang", "url": "https://www.rust-lang.org"}),
            10_000,
        );
        laptop.upsert_item(
            SyncCollectionKind::Bookmarks,
            "bm-shared",
            json!({"title": "Old Title"}),
            10_005,
        );

        phone.upsert_item(
            SyncCollectionKind::Bookmarks,
            "bm-shared",
            json!({"title": "Newer Phone Title"}),
            10_050,
        );
        phone.upsert_item(
            SyncCollectionKind::VaultCredentials,
            "cred-1",
            json!({"site": "example.org", "user": "alice"}),
            10_060,
        );

        // Exchange sealed envelopes
        let env_laptop = laptop
            .seal_collection_delta(SyncCollectionKind::Bookmarks)
            .unwrap();
        let env_phone_bm = phone
            .seal_collection_delta(SyncCollectionKind::Bookmarks)
            .unwrap();
        let env_phone_vault = phone
            .seal_collection_delta(SyncCollectionKind::VaultCredentials)
            .unwrap();

        phone.ingest_envelope(&env_laptop, 10_100).unwrap();
        laptop.ingest_envelope(&env_phone_bm, 10_100).unwrap();
        laptop.ingest_envelope(&env_phone_vault, 10_100).unwrap();

        // Both devices converged identically
        assert_eq!(
            laptop.document(SyncCollectionKind::Bookmarks).active_items(),
            phone.document(SyncCollectionKind::Bookmarks).active_items()
        );
        assert_eq!(
            laptop.document(SyncCollectionKind::Bookmarks).get("bm-shared"),
            Some(&json!({"title": "Newer Phone Title"}))
        );
        assert_eq!(
            laptop
                .document(SyncCollectionKind::VaultCredentials)
                .get("cred-1"),
            Some(&json!({"site": "example.org", "user": "alice"}))
        );
    }

    #[test]
    fn envelope_rejects_tampered_aad_replay_and_revoked_devices() {
        let now_sec = 1_795_651_200u64;
        let (mut dev_a, phrase_24, _) =
            SingularitySyncEngine::create_new_chain("Desktop", "linux", now_sec);
        let mut dev_b =
            SingularitySyncEngine::join_from_24_words(&phrase_24, now_sec, "Laptop", "linux")
                .unwrap();

        dev_a.upsert_item(
            SyncCollectionKind::Settings,
            "doh_enabled",
            json!(true),
            20_000,
        );
        let env1 = dev_a
            .seal_collection_delta(SyncCollectionKind::Settings)
            .unwrap();

        // Tamper with seq (AAD + signed field) -> rejected
        let mut tampered_seq = env1.clone();
        tampered_seq.seq = 999;
        assert!(matches!(
            dev_b.ingest_envelope(&tampered_seq, 20_010),
            Err(SyncError::Transport(TransportError::InvalidSignature(_)))
        ));

        // Valid ingest succeeds
        let outcome = dev_b.ingest_envelope(&env1, 20_010).unwrap();
        assert!(matches!(
            outcome,
            IngestOutcome::DeltaMerged {
                collection: SyncCollectionKind::Settings,
                newly_applied_ops: 1
            }
        ));

        // Replaying the exact same envelope is rejected monotonically
        assert!(matches!(
            dev_b.ingest_envelope(&env1, 20_020),
            Err(SyncError::Transport(TransportError::ReplayDetected { .. }))
        ));

        // Revoking dev_a immediately blocks subsequent valid envelopes from dev_a
        assert!(dev_b.revoke_device(dev_a.local_device_id(), 20_030));
        dev_a.upsert_item(
            SyncCollectionKind::Settings,
            "theme",
            json!("obsidian"),
            20_040,
        );
        let env2 = dev_a
            .seal_collection_delta(SyncCollectionKind::Settings)
            .unwrap();
        assert!(matches!(
            dev_b.ingest_envelope(&env2, 20_050),
            Err(SyncError::Transport(TransportError::DeviceRevoked(_)))
        ));
    }

    #[test]
    fn encrypted_folder_backend_roundtrip_and_zero_plaintext_leakage() {
        let dir = unique_temp_dir("folder_backend");
        let now_sec = 1_795_651_200u64;

        let (mut dev_a, phrase_24, _) =
            SingularitySyncEngine::create_new_chain("Workstation", "linux", now_sec);
        let mut dev_b =
            SingularitySyncEngine::join_from_24_words(&phrase_24, now_sec, "Travel", "linux")
                .unwrap();

        let secret_marker = "SUPER_SECRET_VAULT_TOKEN_9942";
        dev_a.upsert_item(
            SyncCollectionKind::VaultCredentials,
            "secret-entry",
            json!({"token": secret_marker}),
            30_000,
        );
        dev_a.upsert_item(
            SyncCollectionKind::KeybindsAndChains,
            "cmd-close",
            json!({"keys": "Ctrl+W"}),
            30_001,
        );

        let pushed = dev_a.push_to_encrypted_folder(&dir).unwrap();
        assert_eq!(pushed, 2);

        // Verify files on disk have .singularity-delta.enc extension and zero plaintext leakage
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(entries.len(), 2);
        for path in &entries {
            assert!(path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .ends_with(ENCRYPTED_DELTA_EXTENSION));
            let raw = std::fs::read_to_string(path).unwrap();
            assert!(!raw.contains(secret_marker));
            assert!(!raw.contains("Ctrl+W"));
        }

        // Device B pulls from encrypted folder
        let report = dev_b.pull_from_encrypted_folder(&dir, 30_100).unwrap();
        assert_eq!(report.envelopes_scanned, 2);
        assert_eq!(report.envelopes_applied, 2);
        assert_eq!(
            dev_b
                .document(SyncCollectionKind::VaultCredentials)
                .get("secret-entry"),
            Some(&json!({"token": secret_marker}))
        );

        // Second pull is cleanly idempotent (replay guard skips already-seen files)
        let report2 = dev_b.pull_from_encrypted_folder(&dir, 30_200).unwrap();
        assert_eq!(report2.envelopes_applied, 0);
        assert_eq!(report2.envelopes_skipped_duplicate_or_self, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn send_tab_lan_tcp_udp_beacon_and_mullvad_killswitch_guard() {
        let now_sec = 1_795_651_200u64;
        let (mut sender, phrase_24, _) =
            SingularitySyncEngine::create_new_chain("Desktop", "linux", now_sec);
        let mut receiver =
            SingularitySyncEngine::join_from_24_words(&phrase_24, now_sec, "LivingRoom", "linux")
                .unwrap();

        let tab_env = sender
            .create_send_tab_envelope(
                "https://video.example/watch?v=42",
                "Deep Space Documentary",
                Some(1425.5),
                receiver.local_device_id(),
                40_000,
            )
            .unwrap();

        // Bind a real loopback TCP listener for LAN P2P exchange
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // When Mullvad kill-switch is active and respected, LAN send must be strictly blocked
        sender.set_mullvad_killswitch_active(true);
        assert!(matches!(
            sender.send_envelope_over_lan(addr, &tab_env, Duration::from_secs(2)),
            Err(SyncError::Transport(TransportError::BlockedByMullvadKillSwitch))
        ));

        // Disengaging kill-switch permits LAN P2P TCP delivery
        sender.set_mullvad_killswitch_active(false);
        let tab_env_clone = tab_env.clone();
        let handle = thread::spawn(move || {
            sender
                .send_envelope_over_lan(addr, &tab_env_clone, Duration::from_secs(2))
                .expect("LAN TCP send");
        });

        let (outcome, _peer) = receiver
            .receive_and_ingest_over_lan(&listener, Duration::from_secs(2), 40_100)
            .expect("LAN TCP receive");
        handle.join().unwrap();

        match outcome {
            IngestOutcome::TabReceived(tab) => {
                assert_eq!(tab.url, "https://video.example/watch?v=42");
                assert_eq!(tab.title, "Deep Space Documentary");
                assert_eq!(tab.media_time_sec, Some(1425.5));
            }
            other => panic!("Expected TabReceived, got {other:?}"),
        }
        assert_eq!(receiver.take_received_tabs().len(), 1);

        // Verify UDP LAN discovery beacon roundtrip & killswitch guard
        let udp_rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp_rx.local_addr().unwrap();
        let beacon = receiver.build_lan_beacon(addr.port());
        assert!(matches!(
            LanSyncTransport::send_udp_beacon(udp_addr, &beacon, true, true),
            Err(TransportError::BlockedByMullvadKillSwitch)
        ));
        LanSyncTransport::send_udp_beacon(udp_addr, &beacon, true, false).unwrap();
        let (decoded, _) =
            LanSyncTransport::receive_udp_beacon(&udp_rx, Duration::from_secs(2), true, false)
                .unwrap();
        assert_eq!(decoded, beacon);
    }

    #[test]
    fn revoked_device_cannot_bypass_via_new_device_id_or_auto_enroll() {
        let now_sec = 1_795_651_200u64;
        let (mut dev_a, phrase_24, _) =
            SingularitySyncEngine::create_new_chain("Desktop", "linux", now_sec);
        let mut dev_b =
            SingularitySyncEngine::join_from_24_words(&phrase_24, now_sec, "Laptop", "linux")
                .unwrap();

        dev_a.upsert_item(
            SyncCollectionKind::Settings,
            "k1",
            json!("v1"),
            20_000,
        );
        let env1 = dev_a
            .seal_collection_delta(SyncCollectionKind::Settings)
            .unwrap();
        dev_b.ingest_envelope(&env1, 20_010).unwrap();
        assert!(dev_b.revoke_device(dev_a.local_device_id(), 20_030));

        // 1. Same revoked Ed25519 pubkey attempting to re-enroll under a brand-new device_id
        let mut forged_doc = CrdtDocument::new(SyncCollectionKind::Settings);
        forged_doc.upsert("dev-a-reborn", "evil", json!(true), 20_040);
        let forged_delta = forged_doc.export_delta_since("dev-a-reborn", &VectorClock::new());
        let env_same_key_new_id = SealedSyncEnvelope::seal(
            dev_a.master_keys(),
            &dev_a.local_signing_key,
            "dev-a-reborn",
            SyncCollectionKind::Settings,
            1,
            &SyncEnvelopePayload::CrdtDelta(forged_delta),
        )
        .unwrap();
        assert!(matches!(
            dev_b.ingest_envelope(&env_same_key_new_id, 20_050),
            Err(SyncError::Transport(TransportError::DeviceRevoked(_)))
        ));
        assert!(dev_b.device_registry().get("dev-a-reborn").is_none());

        // 2. Uppercase hex variant of the revoked pubkey is also rejected
        let upper_pk = dev_a.local_device_pubkey_hex().to_ascii_uppercase();
        assert!(matches!(
            dev_b
                .device_registry()
                .verify_authorized_sender("dev-a-upper", &upper_pk),
            Err(TransportError::DeviceRevoked(_))
        ));

        // 3. Unknown device with a fresh Ed25519 key cannot silently TOFU auto-enroll after revocation
        let mut fresh_seed = [0u8; 32];
        OsRng.fill_bytes(&mut fresh_seed);
        let fresh_sk = SigningKey::from_bytes(&fresh_seed);
        fresh_seed.zeroize();
        let mut fresh_doc = CrdtDocument::new(SyncCollectionKind::Settings);
        fresh_doc.upsert("dev-a-fresh", "evil2", json!(true), 20_060);
        let fresh_delta = fresh_doc.export_delta_since("dev-a-fresh", &VectorClock::new());
        let env_fresh_key = SealedSyncEnvelope::seal(
            dev_a.master_keys(),
            &fresh_sk,
            "dev-a-fresh",
            SyncCollectionKind::Settings,
            1,
            &SyncEnvelopePayload::CrdtDelta(fresh_delta),
        )
        .unwrap();
        assert!(matches!(
            dev_b.ingest_envelope(&env_fresh_key, 20_070),
            Err(SyncError::Transport(TransportError::DeviceRevoked(_)))
        ));
        assert!(dev_b.device_registry().get("dev-a-fresh").is_none());
    }

    #[test]
    fn vault_subkey_isolation_rejects_collection_and_origin_mismatch() {
        let now_sec = 1_795_651_200u64;
        let (_dev_a, phrase_24, _) =
            SingularitySyncEngine::create_new_chain("Desktop", "linux", now_sec);
        let mut dev_b =
            SingularitySyncEngine::join_from_24_words(&phrase_24, now_sec, "Laptop", "linux")
                .unwrap();

        let mut rogue_seed = [0u8; 32];
        OsRng.fill_bytes(&mut rogue_seed);
        let rogue_sk = SigningKey::from_bytes(&rogue_seed);
        rogue_seed.zeroize();

        // Attacker holds only content_encryption_key (NOT vault_subkey) and seals a VaultCredentials
        // CRDT delta inside a Bookmarks envelope header.
        let mut vault_doc = CrdtDocument::new(SyncCollectionKind::VaultCredentials);
        vault_doc.upsert("dev-rogue", "cred-injected", json!({"pw": "evil"}), 50_000);
        let vault_delta = vault_doc.export_delta_since("dev-rogue", &VectorClock::new());

        let forged_env = SealedSyncEnvelope::seal_with_key(
            dev_b.chain_id(),
            dev_b.master_keys().content_encryption_key(),
            &rogue_sk,
            "dev-rogue",
            SyncCollectionKind::Bookmarks,
            1,
            &SyncEnvelopePayload::CrdtDelta(vault_delta),
        )
        .unwrap();

        assert!(matches!(
            dev_b.ingest_envelope(&forged_env, 50_010),
            Err(SyncError::Transport(TransportError::DecryptionFailed))
        ));
        assert!(dev_b
            .document(SyncCollectionKind::VaultCredentials)
            .active_items()
            .is_empty());

        // Spoofed origin_device_id inside a matching collection is also rejected.
        let mut bm_doc = CrdtDocument::new(SyncCollectionKind::Bookmarks);
        bm_doc.upsert("dev-victim", "bm-spoof", json!({"url": "https://evil.example"}), 50_020);
        let spoofed_delta = bm_doc.export_delta_since("dev-victim", &VectorClock::new());
        let spoofed_env = SealedSyncEnvelope::seal_with_key(
            dev_b.chain_id(),
            dev_b.master_keys().content_encryption_key(),
            &rogue_sk,
            "dev-rogue",
            SyncCollectionKind::Bookmarks,
            2,
            &SyncEnvelopePayload::CrdtDelta(spoofed_delta),
        )
        .unwrap();
        assert!(matches!(
            dev_b.ingest_envelope(&spoofed_env, 50_030),
            Err(SyncError::Transport(TransportError::DecryptionFailed))
        ));
    }

    #[test]
    fn encrypted_folder_skips_corrupted_and_revoked_envelopes_without_blocking_valid_peers() {
        let dir = unique_temp_dir("folder_resilience");
        let now_sec = 1_795_651_200u64;

        let (mut dev_revoked, phrase_24, _) =
            SingularitySyncEngine::create_new_chain("RevokedLaptop", "linux", now_sec);
        let mut dev_good =
            SingularitySyncEngine::join_from_24_words(&phrase_24, now_sec, "GoodDesktop", "linux")
                .unwrap();
        let mut dev_receiver =
            SingularitySyncEngine::join_from_24_words(&phrase_24, now_sec, "Receiver", "linux")
                .unwrap();

        // First enroll both dev_revoked and dev_good on receiver before any revocation event
        // (post-revocation silent TOFU enrollment is strictly forbidden by security policy),
        // then revoke dev_revoked.
        dev_revoked.upsert_item(
            SyncCollectionKind::Bookmarks,
            "bm-before-revoke",
            json!({"title": "Initial"}),
            10_000,
        );
        let initial_env = dev_revoked
            .seal_collection_delta(SyncCollectionKind::Bookmarks)
            .unwrap();
        dev_receiver.ingest_envelope(&initial_env, 10_010).unwrap();

        dev_good.upsert_item(
            SyncCollectionKind::Bookmarks,
            "bm-good-init",
            json!({"title": "Good Peer Enrolled"}),
            10_012,
        );
        let good_init_env = dev_good
            .seal_collection_delta(SyncCollectionKind::Bookmarks)
            .unwrap();
        dev_receiver.ingest_envelope(&good_init_env, 10_015).unwrap();

        assert!(dev_receiver.revoke_device(dev_revoked.local_device_id(), 10_020));

        // 1. Write a corrupted JSON file with an early sorting name
        std::fs::write(
            dir.join("000_corrupt.singularity-delta.enc"),
            b"{not valid json!!!",
        )
        .unwrap();

        // 2. Write a subsequent envelope from the revoked device
        dev_revoked.upsert_item(
            SyncCollectionKind::Bookmarks,
            "bm-evil",
            json!({"title": "Revoked"}),
            10_050,
        );
        dev_revoked.push_to_encrypted_folder(&dir).unwrap();

        // 3. Write a valid envelope from dev_good
        dev_good.upsert_item(
            SyncCollectionKind::Bookmarks,
            "bm-good",
            json!({"title": "Valid Peer Bookmark"}),
            10_060,
        );
        dev_good.push_to_encrypted_folder(&dir).unwrap();

        // Pull must skip the corrupted JSON and revoked device envelope and still merge dev_good
        let report = dev_receiver
            .pull_from_encrypted_folder(&dir, 10_100)
            .expect("pull must not abort on corrupted or revoked files");
        assert_eq!(report.envelopes_applied, 1);
        assert_eq!(
            dev_receiver
                .document(SyncCollectionKind::Bookmarks)
                .get("bm-good"),
            Some(&json!({"title": "Valid Peer Bookmark"}))
        );
        assert!(dev_receiver
            .document(SyncCollectionKind::Bookmarks)
            .get("bm-evil")
            .is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_state_snapshot_preserves_revocations_replay_guard_and_device_identity() {
        let dir = unique_temp_dir("state_snapshot");
        let state_b_path = dir.join("dev_b_state.enc");
        let state_a_path = dir.join("dev_a_state.enc");
        let now_sec = 1_795_651_200u64;

        let (mut dev_a, phrase_24, _) =
            SingularitySyncEngine::create_new_chain("Desktop", "linux", now_sec);
        dev_a
            .set_state_snapshot_path(Some(state_a_path.clone()))
            .unwrap();
        let mnemonic = SyncMnemonic::from_24_words(&phrase_24).unwrap();
        let mut dev_b = SingularitySyncEngine::from_mnemonic_or_restore(
            mnemonic.clone(),
            "Laptop",
            "linux",
            now_sec * 1000,
            &state_b_path,
        )
        .unwrap();

        let dev_a_id = dev_a.local_device_id().to_string();
        let dev_a_pk = dev_a.local_device_pubkey_hex();
        let dev_b_id = dev_b.local_device_id().to_string();

        // Exchange envelope #1 so dev_b records replay watermark seq=1 and enrolls dev_a
        dev_a.upsert_item(SyncCollectionKind::Settings, "k1", json!("v1"), 10_000);
        let env1 = dev_a
            .seal_collection_delta(SyncCollectionKind::Settings)
            .unwrap();
        assert_eq!(env1.seq, 1);
        dev_b.ingest_envelope(&env1, 10_010).unwrap();

        // Verify PersistedSyncState Debug redacts Ed25519 seed and snapshot on disk has no plaintext seed
        let exported = dev_a.export_persisted_state();
        let dbg_state = format!("{:?}", exported);
        assert!(dbg_state.contains("[REDACTED]"));
        assert!(!dbg_state.contains(&exported.local_signing_key_seed_hex));
        let disk_raw = std::fs::read_to_string(&state_a_path).unwrap();
        assert!(!disk_raw.contains(&exported.local_signing_key_seed_hex));

        // Simulate restart of BOTH dev_a and dev_b from their encrypted snapshots
        drop(dev_a);
        drop(dev_b);
        let mut dev_a_restarted =
            SingularitySyncEngine::load_from_state_snapshot_file(mnemonic.clone(), &state_a_path)
                .expect("restore dev_a");
        let mut dev_b_restarted =
            SingularitySyncEngine::load_from_state_snapshot_file(mnemonic.clone(), &state_b_path)
                .expect("restore dev_b");

        // Identity and monotonic sequence counter survived restart
        assert_eq!(dev_a_restarted.local_device_id(), dev_a_id);
        assert_eq!(dev_a_restarted.local_device_pubkey_hex(), dev_a_pk);
        assert_eq!(dev_b_restarted.local_device_id(), dev_b_id);

        // Replay of env1 MUST still be rejected after dev_b restart
        assert!(matches!(
            dev_b_restarted.ingest_envelope(&env1, 10_020),
            Err(SyncError::Transport(TransportError::ReplayDetected { .. }))
        ));

        // Next envelope from dev_a_restarted uses monotonic seq=2 with the same Ed25519 key and succeeds
        dev_a_restarted.upsert_item(SyncCollectionKind::Settings, "k2", json!("v2"), 10_030);
        let env2 = dev_a_restarted
            .seal_collection_delta(SyncCollectionKind::Settings)
            .unwrap();
        assert_eq!(env2.seq, 2);
        dev_b_restarted.ingest_envelope(&env2, 10_040).unwrap();

        // Revoke dev_a on dev_b, restart dev_b again, and confirm revocation persists across restart
        assert!(dev_b_restarted
            .revoke_device_persisted(&dev_a_id, 10_050)
            .unwrap());
        drop(dev_b_restarted);
        let mut dev_b_after_revoke =
            SingularitySyncEngine::load_from_state_snapshot_file(mnemonic.clone(), &state_b_path)
                .expect("restore dev_b after revoke");
        assert!(dev_b_after_revoke.device_registry().is_revoked(&dev_a_id));

        dev_a_restarted.upsert_item(SyncCollectionKind::Settings, "k3", json!("v3"), 10_060);
        let env3 = dev_a_restarted
            .seal_collection_delta(SyncCollectionKind::Settings)
            .unwrap();
        assert!(matches!(
            dev_b_after_revoke.ingest_envelope(&env3, 10_070),
            Err(SyncError::Transport(TransportError::DeviceRevoked(_)))
        ));

        // Wrong mnemonic must fail decryption/chain verification
        let wrong_mnemonic = SyncMnemonic::generate();
        assert!(SingularitySyncEngine::load_from_state_snapshot_file(
            wrong_mnemonic,
            &state_b_path
        )
        .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_crdt_documents_preserve_device_seq_and_converge_across_restart() {
        let dir = unique_temp_dir("crdt_restart_convergence");
        let state_a_path = dir.join("dev_a_state.enc");
        let state_b_path = dir.join("dev_b_state.enc");
        let now_sec = 1_795_651_200u64;

        let (mut dev_a, phrase_24, _) =
            SingularitySyncEngine::create_new_chain("DevA", "linux", now_sec);
        dev_a
            .set_state_snapshot_path(Some(state_a_path.clone()))
            .unwrap();
        let mnemonic = SyncMnemonic::from_24_words(&phrase_24).unwrap();

        let mut dev_b = SingularitySyncEngine::from_mnemonic_or_restore(
            mnemonic.clone(),
            "DevB",
            "linux",
            now_sec * 1000,
            &state_b_path,
        )
        .unwrap();
        let mut dev_c =
            SingularitySyncEngine::join_from_24_words(&phrase_24, now_sec, "DevC", "linux")
                .unwrap();

        // dev_a inserts "k1" (device_seq = 1) and syncs to dev_b
        let op1 = dev_a.upsert_item(SyncCollectionKind::Settings, "k1", json!("v1"), 10_000);
        assert_eq!(op1.device_seq, 1);
        let env1 = dev_a
            .seal_collection_delta(SyncCollectionKind::Settings)
            .unwrap();
        assert_eq!(
            dev_b.ingest_envelope(&env1, 10_010).unwrap(),
            IngestOutcome::DeltaMerged {
                collection: SyncCollectionKind::Settings,
                newly_applied_ops: 1,
            }
        );

        // Restart dev_a from its encrypted state snapshot file
        drop(dev_a);
        let mut dev_a_restarted =
            SingularitySyncEngine::load_from_state_snapshot_file(mnemonic.clone(), &state_a_path)
                .expect("restore dev_a");

        // dev_a_restarted preserves "k1" and allocates monotonic device_seq == 2 for "k2"
        assert_eq!(
            dev_a_restarted
                .document(SyncCollectionKind::Settings)
                .get("k1"),
            Some(&json!("v1"))
        );
        let op2 =
            dev_a_restarted.upsert_item(SyncCollectionKind::Settings, "k2", json!("v2"), 10_020);
        assert_eq!(op2.device_seq, 2);

        // Differential delta against dev_b's vector clock must contain "k2"
        let dev_b_clock = dev_b
            .document(SyncCollectionKind::Settings)
            .vector_clock
            .clone();
        let env2 = dev_a_restarted
            .seal_collection_delta_since(SyncCollectionKind::Settings, &dev_b_clock)
            .unwrap();
        assert_eq!(env2.seq, 2);

        // dev_b ingests env2 and applies exactly 1 newly observed op ("k2")
        assert_eq!(
            dev_b.ingest_envelope(&env2, 10_030).unwrap(),
            IngestOutcome::DeltaMerged {
                collection: SyncCollectionKind::Settings,
                newly_applied_ops: 1,
            }
        );
        assert_eq!(
            dev_b.document(SyncCollectionKind::Settings).get("k1"),
            Some(&json!("v1"))
        );
        assert_eq!(
            dev_b.document(SyncCollectionKind::Settings).get("k2"),
            Some(&json!("v2"))
        );

        // Restart dev_b as well and verify both merged documents and replay guard survive restart
        drop(dev_b);
        let mut dev_b_restarted =
            SingularitySyncEngine::load_from_state_snapshot_file(mnemonic.clone(), &state_b_path)
                .expect("restore dev_b");
        assert_eq!(
            dev_b_restarted
                .document(SyncCollectionKind::Settings)
                .get("k1"),
            Some(&json!("v1"))
        );
        assert_eq!(
            dev_b_restarted
                .document(SyncCollectionKind::Settings)
                .get("k2"),
            Some(&json!("v2"))
        );
        assert!(matches!(
            dev_b_restarted.ingest_envelope(&env2, 10_035),
            Err(SyncError::Transport(TransportError::ReplayDetected { .. }))
        ));

        // dev_c syncs from dev_b_restarted and converges on {"k1", "k2"}
        let env_b_to_c = dev_b_restarted
            .seal_collection_delta(SyncCollectionKind::Settings)
            .unwrap();
        dev_c.ingest_envelope(&env_b_to_c, 10_040).unwrap();
        let c_items = dev_c.document(SyncCollectionKind::Settings).active_items();
        assert_eq!(c_items.len(), 2);
        assert_eq!(c_items.get("k1"), Some(&json!("v1")));
        assert_eq!(c_items.get("k2"), Some(&json!("v2")));

        // Backwards compatibility: legacy PersistedSyncState JSON missing `documents` still restores
        let mut legacy_json = serde_json::to_value(dev_a_restarted.export_persisted_state()).unwrap();
        legacy_json.as_object_mut().unwrap().remove("documents");
        let legacy_state: PersistedSyncState = serde_json::from_value(legacy_json).unwrap();
        assert!(legacy_state.documents.is_empty());
        let restored_legacy =
            SingularitySyncEngine::restore_from_persisted_state(mnemonic, &legacy_state)
                .expect("legacy snapshot without documents must still restore");
        for kind in SyncCollectionKind::ALL {
            assert_eq!(restored_legacy.document(kind).collection, kind);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disabled_collection_does_not_advance_replay_guard_until_reenabled() {
        let dir = unique_temp_dir("disabled_collection_replay");
        let folder_dir = dir.join("folder");
        let state_b_path = dir.join("dev_b_state.enc");
        let now_sec = 1_795_651_200u64;

        let (mut dev_a, phrase_24, _) =
            SingularitySyncEngine::create_new_chain("DevA", "linux", now_sec);
        let mnemonic = SyncMnemonic::from_24_words(&phrase_24).unwrap();
        let mut dev_b = SingularitySyncEngine::from_mnemonic_or_restore(
            mnemonic.clone(),
            "DevB",
            "linux",
            now_sec * 1000,
            &state_b_path,
        )
        .unwrap();

        // Disable History on dev_b
        dev_b.set_collection_enabled(SyncCollectionKind::History, false);

        // Push a History entry from dev_a to the shared EncryptedFolderBackend
        dev_a.upsert_item(
            SyncCollectionKind::History,
            "hist-1",
            json!({"url": "https://singularity.example/docs", "title": "Docs"}),
            20_000,
        );
        let pushed = dev_a.push_to_encrypted_folder(&folder_dir).unwrap();
        assert_eq!(pushed, 1);

        // Tampered envelope targeting the disabled collection MUST still be rejected
        let envelopes = EncryptedFolderBackend::new(&folder_dir)
            .read_all_envelopes()
            .unwrap();
        assert_eq!(envelopes.len(), 1);
        let mut tampered = envelopes[0].clone();
        tampered.seq = 999;
        assert!(matches!(
            dev_b.ingest_envelope(&tampered, 20_005),
            Err(SyncError::Transport(TransportError::InvalidSignature(_)))
        ));

        // First pull on dev_b skips History without advancing ReplayGuard
        let report_disabled = dev_b
            .pull_from_encrypted_folder(&folder_dir, 20_010)
            .unwrap();
        assert_eq!(report_disabled.envelopes_scanned, 1);
        assert_eq!(report_disabled.envelopes_applied, 0);
        assert_eq!(report_disabled.envelopes_skipped_duplicate_or_self, 1);
        assert!(dev_b
            .document(SyncCollectionKind::History)
            .get("hist-1")
            .is_none());

        // Even across a restart of dev_b, ReplayGuard must not have committed the skipped History envelope
        drop(dev_b);
        let mut dev_b =
            SingularitySyncEngine::load_from_state_snapshot_file(mnemonic, &state_b_path)
                .expect("restore dev_b");
        assert!(!dev_b.is_collection_enabled(SyncCollectionKind::History));

        // Re-enable History on dev_b and pull again: envelope must now be applied cleanly
        dev_b.set_collection_enabled(SyncCollectionKind::History, true);
        let report_enabled = dev_b
            .pull_from_encrypted_folder(&folder_dir, 20_020)
            .unwrap();
        assert_eq!(report_enabled.envelopes_scanned, 1);
        assert_eq!(report_enabled.envelopes_applied, 1);
        assert_eq!(
            dev_b.document(SyncCollectionKind::History).get("hist-1"),
            Some(&json!({"url": "https://singularity.example/docs", "title": "Docs"}))
        );

        // Subsequent pull is now idempotent (ReplayGuard committed after acceptance)
        let report_replay = dev_b
            .pull_from_encrypted_folder(&folder_dir, 20_030)
            .unwrap();
        assert_eq!(report_replay.envelopes_applied, 0);
        assert_eq!(report_replay.envelopes_skipped_duplicate_or_self, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pull_from_encrypted_folder_prefilter_with_underscore_device_id_and_seq_plus_one() {
        let dir = unique_temp_dir("folder_prefilter_underscore");
        let now_sec = 1_795_651_200u64;

        let (peer_init, phrase_24, _) =
            SingularitySyncEngine::create_new_chain("PeerUnderscore", "linux", now_sec);
        let mnemonic = SyncMnemonic::from_24_words(&phrase_24).unwrap();

        // Give peer a device_id containing multiple underscores (including a collection-like suffix)
        let mut peer_state = peer_init.export_persisted_state();
        let peer_custom_id = "dev_peer_with_underscores_settings_42".to_string();
        peer_state.local_device_id = peer_custom_id.clone();
        peer_state.device_registry = DeviceRegistry::new();
        peer_state.device_registry.register_device(SyncDeviceInfo {
            device_id: peer_custom_id.clone(),
            device_name: "PeerUnderscore".to_string(),
            platform: "linux".to_string(),
            ed25519_pubkey_hex: peer_init.local_device_pubkey_hex(),
            enrolled_at_ms: now_sec * 1000,
            last_seen_ms: now_sec * 1000,
            revoked: false,
            revoked_at_ms: None,
        });
        let mut peer =
            SingularitySyncEngine::restore_from_persisted_state(mnemonic.clone(), &peer_state)
                .expect("restore peer with underscore device_id");
        assert_eq!(peer.local_device_id(), peer_custom_id);

        let mut receiver =
            SingularitySyncEngine::join_from_24_words(&phrase_24, now_sec, "Receiver", "linux")
                .unwrap();

        // Receiver also pushes a self envelope (to verify self pre-filter)
        receiver.upsert_item(
            SyncCollectionKind::Bookmarks,
            "self-bm",
            json!({"title": "Self"}),
            10_000,
        );
        receiver.push_to_encrypted_folder(&dir).unwrap();

        // Peer pushes seq=1 for TabGroupsAndWorkspaces (tag with underscores!) and a SendTab
        peer.upsert_item(
            SyncCollectionKind::TabGroupsAndWorkspaces,
            "ws-1",
            json!({"name": "Research"}),
            10_010,
        );
        let pushed_1 = peer.push_to_encrypted_folder(&dir).unwrap();
        assert_eq!(pushed_1, 1);

        let tab_env = peer
            .create_send_tab_envelope(
                "https://singularity.example/underscore",
                "Underscore Peer Tab",
                Some(12.5),
                receiver.local_device_id(),
                10_015,
            )
            .unwrap();
        let backend = EncryptedFolderBackend::new(&dir);
        let tab_path = backend.write_envelope_atomic(&tab_env).unwrap();

        // Also place a dotfile and non-delta file to ensure they are ignored before stat/read
        std::fs::write(dir.join(".tmp_ignore.singularity-delta.enc"), b"ignore").unwrap();
        std::fs::write(dir.join("README.txt"), b"ignore").unwrap();

        // First pull on receiver: 3 envelope files (1 self skipped + 1 delta applied + 1 tab applied)
        let r1 = receiver.pull_from_encrypted_folder(&dir, 10_050).unwrap();
        assert_eq!(r1.envelopes_scanned, 3);
        assert_eq!(r1.envelopes_applied, 2);
        assert_eq!(r1.tabs_received, 1);
        assert_eq!(r1.envelopes_skipped_duplicate_or_self, 1);
        assert_eq!(
            receiver
                .document(SyncCollectionKind::TabGroupsAndWorkspaces)
                .get("ws-1"),
            Some(&json!({"name": "Research"}))
        );

        // Overwrite already-ingested canonical seq=1 files and self file with unparseable bytes:
        // If pull_from_encrypted_folder tried to read/parse them, read_envelope_file would return None
        // and envelopes_scanned would drop to 0! Pre-filtering by canonical filename must skip I/O
        // and still report envelopes_scanned == 3, envelopes_skipped_duplicate_or_self == 3.
        let chain_prefix = &peer.chain_id()[..peer.chain_id().len().min(12)];
        let seq1_ws_path = dir.join(format!(
            "{chain_prefix}_{peer_custom_id}_tab_groups_and_workspaces_{:020}{ENCRYPTED_DELTA_EXTENSION}",
            1u64
        ));
        assert!(seq1_ws_path.exists());
        std::fs::write(&seq1_ws_path, b"NOT_JSON_SHOULD_NOT_BE_READ").unwrap();
        std::fs::write(&tab_path, b"NOT_JSON_SHOULD_NOT_BE_READ").unwrap();

        let r2 = receiver.pull_from_encrypted_folder(&dir, 10_060).unwrap();
        assert_eq!(r2.envelopes_scanned, 3);
        assert_eq!(r2.envelopes_applied, 0);
        assert_eq!(r2.envelopes_skipped_duplicate_or_self, 3);

        // Now peer pushes seq + 1 (seq=2) on TabGroupsAndWorkspaces
        peer.upsert_item(
            SyncCollectionKind::TabGroupsAndWorkspaces,
            "ws-2",
            json!({"name": "Engineering"}),
            10_070,
        );
        assert_eq!(peer.push_to_encrypted_folder(&dir).unwrap(), 1);

        let r3 = receiver.pull_from_encrypted_folder(&dir, 10_080).unwrap();
        assert_eq!(r3.envelopes_scanned, 4);
        assert_eq!(r3.envelopes_applied, 1);
        assert_eq!(r3.envelopes_skipped_duplicate_or_self, 3);
        assert_eq!(
            receiver
                .document(SyncCollectionKind::TabGroupsAndWorkspaces)
                .get("ws-2"),
            Some(&json!({"name": "Engineering"}))
        );

        // Non-canonical filename carrying valid seq=3 must follow the normal path and be ingested
        peer.upsert_item(
            SyncCollectionKind::TabGroupsAndWorkspaces,
            "ws-3",
            json!({"name": "NonCanonical"}),
            10_090,
        );
        let env3 = peer
            .seal_collection_delta(SyncCollectionKind::TabGroupsAndWorkspaces)
            .unwrap();
        assert_eq!(env3.seq, 3);
        std::fs::write(
            dir.join("zz_custom_non_canonical_name.singularity-delta.enc"),
            serde_json::to_vec(&env3).unwrap(),
        )
        .unwrap();

        let r4 = receiver.pull_from_encrypted_folder(&dir, 10_100).unwrap();
        assert_eq!(r4.envelopes_scanned, 5);
        assert_eq!(r4.envelopes_applied, 1);
        assert_eq!(r4.envelopes_skipped_duplicate_or_self, 4);
        assert_eq!(
            receiver
                .document(SyncCollectionKind::TabGroupsAndWorkspaces)
                .get("ws-3"),
            Some(&json!({"name": "NonCanonical"}))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt04_push_to_encrypted_folder_incremental_watermark_and_convergence() {
        let root = unique_temp_dir("opt04_incremental_push");
        let folder_dir = root.join("sync_folder");
        let state_a_path = root.join("dev_a_state.enc");
        let now_sec = 1_795_651_200u64;

        let (mut dev_a, phrase_24, _) =
            SingularitySyncEngine::create_new_chain("DevA", "linux", now_sec);
        dev_a
            .set_state_snapshot_path(Some(state_a_path.clone()))
            .unwrap();
        let mnemonic = SyncMnemonic::from_24_words(&phrase_24).unwrap();

        let mut synced_peer =
            SingularitySyncEngine::join_from_24_words(&phrase_24, now_sec, "SyncedPeer", "linux")
                .unwrap();

        // Populate 2 collections: Bookmarks (2 items) + Settings (1 item)
        dev_a.upsert_item(
            SyncCollectionKind::Bookmarks,
            "bm-1",
            json!({"title": "Rust", "url": "https://www.rust-lang.org"}),
            10_000,
        );
        dev_a.upsert_item(
            SyncCollectionKind::Bookmarks,
            "bm-2",
            json!({"title": "Singularity", "url": "https://singularity.example"}),
            10_001,
        );
        dev_a.upsert_item(
            SyncCollectionKind::Settings,
            "theme",
            json!("obsidian"),
            10_002,
        );

        // 1. Initial push writes 2 collections
        let written_1 = dev_a.push_to_encrypted_folder(&folder_dir).unwrap();
        assert_eq!(written_1, 2);

        let backend = EncryptedFolderBackend::new(&folder_dir);
        let paths_after_1 = backend.sorted_envelope_paths().unwrap();
        assert_eq!(paths_after_1.len(), 2);

        // Verify compact streaming JSON (no pretty-print newlines) and valid deserialization
        for path in &paths_after_1 {
            let raw = std::fs::read_to_string(path).unwrap();
            assert!(!raw.contains('\n'), "expected compact streaming JSON envelope");
        }

        // Synced peer pulls initial state
        let pull_1 = synced_peer
            .pull_from_encrypted_folder(&folder_dir, 10_010)
            .unwrap();
        assert_eq!(pull_1.envelopes_applied, 2);

        // 2. Second push with NO mutations writes 0 files and leaves folder unchanged
        let written_2 = dev_a.push_to_encrypted_folder(&folder_dir).unwrap();
        assert_eq!(written_2, 0);
        let paths_after_2 = backend.sorted_envelope_paths().unwrap();
        assert_eq!(paths_after_2, paths_after_1);

        // 3. Restart dev_a from encrypted snapshot: watermark survives restart so no-op push still writes 0
        drop(dev_a);
        let mut dev_a =
            SingularitySyncEngine::load_from_state_snapshot_file(mnemonic.clone(), &state_a_path)
                .expect("restore dev_a");
        assert_eq!(dev_a.push_to_encrypted_folder(&folder_dir).unwrap(), 0);
        assert_eq!(backend.sorted_envelope_paths().unwrap().len(), 2);

        // Legacy PersistedSyncState JSON missing `folder_pushed_clocks` still deserializes cleanly
        let mut legacy_json = serde_json::to_value(dev_a.export_persisted_state()).unwrap();
        legacy_json
            .as_object_mut()
            .unwrap()
            .remove("folder_pushed_clocks");
        let legacy_state: PersistedSyncState = serde_json::from_value(legacy_json).unwrap();
        assert!(legacy_state.folder_pushed_clocks.is_empty());
        assert!(
            SingularitySyncEngine::restore_from_persisted_state(mnemonic.clone(), &legacy_state)
                .is_ok()
        );

        // 4. Mutate ONLY Bookmarks (1 new upsert) -> push writes exactly 1 envelope containing ONLY the 1 new op
        dev_a.upsert_item(
            SyncCollectionKind::Bookmarks,
            "bm-3",
            json!({"title": "Incremental", "url": "https://inc.example"}),
            10_050,
        );
        let written_3 = dev_a.push_to_encrypted_folder(&folder_dir).unwrap();
        assert_eq!(written_3, 1);

        let paths_after_3 = backend.sorted_envelope_paths().unwrap();
        assert_eq!(paths_after_3.len(), 3);

        // Find the newly written seq=2 Bookmarks envelope and verify it carries ONLY the 1 new op ("bm-3")
        let envelopes = backend.read_all_envelopes().unwrap();
        let new_bm_env = envelopes
            .iter()
            .find(|e| e.collection == SyncCollectionKind::Bookmarks && e.seq == 2)
            .expect("expected seq=2 incremental Bookmarks envelope");
        let unsealed_payload = new_bm_env
            .unseal_without_commit(
                dev_a.master_keys(),
                dev_a.device_registry(),
                &ReplayGuard::new(),
            )
            .expect("unseal incremental envelope");
        match unsealed_payload {
            SyncEnvelopePayload::CrdtDelta(delta) => {
                assert_eq!(
                    delta.operations.len(),
                    1,
                    "incremental delta must contain only the 1 new operation"
                );
                assert_eq!(delta.operations[0].item_id(), "bm-3");
            }
            other => panic!("expected CrdtDelta, got {other:?}"),
        }

        // 5. Already-synced peer pulls ONLY the new envelope and converges
        let pull_2 = synced_peer
            .pull_from_encrypted_folder(&folder_dir, 10_060)
            .unwrap();
        assert_eq!(pull_2.envelopes_applied, 1);
        assert_eq!(pull_2.envelopes_skipped_duplicate_or_self, 2);

        // 6. Brand-new peer pulling from scratch converges to the EXACT same state
        let mut fresh_peer =
            SingularitySyncEngine::join_from_24_words(&phrase_24, now_sec, "FreshPeer", "linux")
                .unwrap();
        let pull_fresh = fresh_peer
            .pull_from_encrypted_folder(&folder_dir, 10_070)
            .unwrap();
        assert_eq!(pull_fresh.envelopes_applied, 3);

        for kind in [SyncCollectionKind::Bookmarks, SyncCollectionKind::Settings] {
            let expected = dev_a.document(kind).active_items();
            assert_eq!(synced_peer.document(kind).active_items(), expected);
            assert_eq!(fresh_peer.document(kind).active_items(), expected);
        }
        assert_eq!(
            fresh_peer.document(SyncCollectionKind::Bookmarks).active_items().len(),
            3
        );

        // 7. Edge case: deleting or emptying folder_dir resets watermarks so bootstrap writes full deltas
        std::fs::remove_dir_all(&folder_dir).unwrap();
        let written_after_delete = dev_a.push_to_encrypted_folder(&folder_dir).unwrap();
        assert_eq!(written_after_delete, 2);

        let mut peer_after_reset =
            SingularitySyncEngine::join_from_24_words(&phrase_24, now_sec, "ResetPeer", "linux")
                .unwrap();
        let pull_reset = peer_after_reset
            .pull_from_encrypted_folder(&folder_dir, 10_080)
            .unwrap();
        assert_eq!(pull_reset.envelopes_applied, 2);
        assert_eq!(
            peer_after_reset
                .document(SyncCollectionKind::Bookmarks)
                .active_items(),
            dev_a.document(SyncCollectionKind::Bookmarks).active_items()
        );
        assert_eq!(
            peer_after_reset
                .document(SyncCollectionKind::Settings)
                .active_items(),
            dev_a.document(SyncCollectionKind::Settings).active_items()
        );

        // Emptying folder_dir (leaving empty directory) also resets watermarks cleanly
        for path in backend.sorted_envelope_paths().unwrap() {
            std::fs::remove_file(path).unwrap();
        }
        assert_eq!(dev_a.push_to_encrypted_folder(&folder_dir).unwrap(), 2);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn huge_timestamp_saturates_and_failed_snapshot_save_cleans_up_temp_file() {
        let (engine, phrase_24, phrase_25) =
            SingularitySyncEngine::create_new_chain("ExtremeClock", "linux", u64::MAX);
        assert_eq!(
            engine
                .device_registry()
                .get(engine.local_device_id())
                .unwrap()
                .enrolled_at_ms,
            u64::MAX
        );
        let joined_24 =
            SingularitySyncEngine::join_from_24_words(&phrase_24, u64::MAX, "Peer24", "linux")
                .expect("join_from_24_words must not overflow");
        assert_eq!(joined_24.chain_id(), engine.chain_id());
        let joined_25 =
            SingularitySyncEngine::join_from_25_words(&phrase_25, u64::MAX, "Peer25", "linux")
                .expect("join_from_25_words must not overflow");
        assert_eq!(joined_25.chain_id(), engine.chain_id());

        // Saving snapshot onto an existing non-empty directory fails rename and must not leak .tmp.*
        let root = unique_temp_dir("snapshot_cleanup");
        let dir_target = root.join("not_a_file");
        std::fs::create_dir_all(&dir_target).unwrap();
        std::fs::write(dir_target.join("keep"), b"x").unwrap();
        assert!(engine.save_state_snapshot_atomic(&dir_target).is_err());
        let leaked_tmps: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leaked_tmps.is_empty(),
            "failed save_state_snapshot_atomic leaked temp files: {leaked_tmps:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sequence_exhaustion_fails_closed_without_repeating_u64_max() {
        let (mut engine, _, _) =
            SingularitySyncEngine::create_new_chain("SeqMax", "linux", 1_795_651_200);
        engine.upsert_item(SyncCollectionKind::Settings, "k", json!(1), 10_000);
        engine
            .send_seq_by_stream
            .insert("crdt:settings".to_string(), u64::MAX);
        assert!(matches!(
            engine.seal_collection_delta(SyncCollectionKind::Settings),
            Err(SyncError::Transport(TransportError::MalformedFrame(_)))
        ));
    }
}
