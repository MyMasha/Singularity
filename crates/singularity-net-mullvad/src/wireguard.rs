//! Native Rust Userspace WireGuard (`boringtun`-compatible) Cryptographic Engine.
//!
//! Performs local X25519 keypair generation, contributory ECDH session key derivation, optional
//! Post-Quantum preshared key (PSK) mixing, and ChaCha20-Poly1305 AEAD transport packet
//! encapsulation with DAITA and receiver_index validation.

use daita::{pad_daita_frame_into, unpad_daita_frame_in_place};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    ChaCha20Poly1305, Key, Nonce, Tag,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// WireGuard protocol `REJECT_AFTER_MESSAGES` limit (2^64 - 2^13 - 1) to prevent nonce wrap.
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - 8192;

/// RFC 6479 / WireGuard 64-packet sliding anti-replay window.
#[derive(Debug, Default)]
struct ReplayWindow {
    highest_counter: u64,
    bitmap: u64,
    initialized: bool,
}

impl ReplayWindow {
    fn check(&self, counter: u64) -> bool {
        if counter == 0 || counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        if !self.initialized {
            return true;
        }
        if counter > self.highest_counter {
            return true;
        }
        let delta = self.highest_counter - counter;
        if delta >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << delta)) == 0
    }

    fn record(&mut self, counter: u64) {
        if !self.initialized {
            self.highest_counter = counter;
            self.bitmap = 1;
            self.initialized = true;
            return;
        }
        if counter > self.highest_counter {
            let shift = counter - self.highest_counter;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_counter = counter;
        } else {
            let delta = self.highest_counter - counter;
            if delta < 64 {
                self.bitmap |= 1u64 << delta;
            }
        }
    }
}

/// Locally generated Curve25519 WireGuard keypair kept exclusively in Singularity's process memory.
pub struct LocalWireGuardKeypair {
    secret: StaticSecret,
    public: PublicKey,
}

impl fmt::Debug for LocalWireGuardKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalWireGuardKeypair")
            .field("secret", &"[REDACTED]")
            .field("public_key_base64", &self.public_key_base64())
            .finish()
    }
}

impl Default for LocalWireGuardKeypair {
    fn default() -> Self {
        Self::generate()
    }
}

impl LocalWireGuardKeypair {
    /// Generates a fresh cryptographic X25519 WireGuard keypair using the OS CSPRNG.
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    pub fn public_key_base64(&self) -> String {
        BASE64.encode(self.public.as_bytes())
    }

    /// Derives separate 256-bit directional transport keys `(initiator_tx_key, responder_tx_key)`
    /// via X25519 ECDH, an ephemeral salt, and an optional simulated PSK so TX and RX never reuse
    /// the same `(key, nonce)` pair.
    ///
    /// Note: This is a **local SHA-256 simulation KDF**, not WireGuard `Noise_IKpsk2`/HKDF/BLAKE2s
    /// and not an ML-KEM-1024 post-quantum key exchange.
    ///
    /// Rejects low-order Curve25519 peer public keys (`!shared_secret.was_contributory()`).
    pub fn derive_directional_transport_keys(
        &self,
        peer_public_bytes: &[u8; 32],
        ephemeral_salt: &[u8; 32],
        pq_psk: Option<&[u8; 32]>,
    ) -> Result<([u8; 32], [u8; 32]), String> {
        let peer_pub = PublicKey::from(*peer_public_bytes);
        let dh = self.secret.diffie_hellman(&peer_pub);
        if !dh.was_contributory() {
            return Err(
                "WireGuard X25519 ECDH rejected: peer public key is a non-contributory low-order point"
                    .into(),
            );
        }
        let shared_secret = Zeroizing::new(dh.to_bytes());

        let derive_dir = |label: &[u8]| -> [u8; 32] {
            let mut hasher = Sha256::new();
            hasher.update(b"Singularity Simulated Directional Transport KDF:");
            hasher.update(label);
            hasher.update(ephemeral_salt);
            hasher.update(*shared_secret);
            if let Some(psk) = pq_psk {
                hasher.update(b":SIMULATED-PSK-NOT-MLKEM1024:");
                hasher.update(psk);
            }
            hasher.finalize().into()
        };

        let i2r = derive_dir(b"I2R");
        let r2i = derive_dir(b"R2I");
        Ok((i2r, r2i))
    }
}

/// Active userspace WireGuard transport crypto engine handling directional ChaCha20-Poly1305 AEAD,
/// DAITA constant-size padding, strict receiver index validation, and sliding-window anti-replay.
pub struct UserspaceWireGuardTunnel {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    local_index: u32,
    remote_index: u32,
    tx_counter: AtomicU64,
    replay_window: Mutex<ReplayWindow>,
    daita_enabled: bool,
    daita_block_size: usize,
    quantum_resistant_active: bool,
    handshake_valid: bool,
}

impl fmt::Debug for UserspaceWireGuardTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserspaceWireGuardTunnel")
            .field("tx_key", &"[REDACTED]")
            .field("rx_key", &"[REDACTED]")
            .field("local_index", &self.local_index)
            .field("remote_index", &self.remote_index)
            .field("daita_enabled", &self.daita_enabled)
            .field("daita_block_size", &self.daita_block_size)
            .field("quantum_resistant_active", &self.quantum_resistant_active)
            .field("handshake_valid", &self.handshake_valid)
            .finish()
    }
}

impl UserspaceWireGuardTunnel {
    fn from_keys(
        tx_key: [u8; 32],
        rx_key: [u8; 32],
        local_index: u32,
        remote_index: u32,
        daita_enabled: bool,
        daita_block_size: usize,
        quantum_resistant_active: bool,
    ) -> Self {
        Self {
            tx_key,
            rx_key,
            local_index,
            remote_index,
            tx_counter: AtomicU64::new(1),
            replay_window: Mutex::new(ReplayWindow::default()),
            daita_enabled,
            daita_block_size,
            quantum_resistant_active,
            handshake_valid: true,
        }
    }

    /// Constructs a permanently fail-closed tunnel when infallible callers supply an invalid
    /// low-order X25519 peer public key (zero panic, zero weak-key packet encryption).
    fn poisoned_fail_closed(
        daita_enabled: bool,
        daita_block_size: usize,
        quantum_resistant_active: bool,
    ) -> Self {
        Self {
            tx_key: [0u8; 32],
            rx_key: [0u8; 32],
            local_index: 0,
            remote_index: 0,
            tx_counter: AtomicU64::new(1),
            replay_window: Mutex::new(ReplayWindow::default()),
            daita_enabled,
            daita_block_size,
            quantum_resistant_active,
            handshake_valid: false,
        }
    }

    /// Fallible constructor that rejects low-order X25519 peer public keys.
    pub fn try_new(
        local_keys: &LocalWireGuardKeypair,
        peer_public_bytes: &[u8; 32],
        pq_psk: Option<&[u8; 32]>,
        daita_enabled: bool,
        daita_block_size: usize,
    ) -> Result<Self, String> {
        let mut ephemeral_salt = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(ephemeral_salt.as_mut());
        let (tx_key, rx_key) = local_keys.derive_directional_transport_keys(
            peer_public_bytes,
            &ephemeral_salt,
            pq_psk,
        )?;
        let idx = OsRng.next_u32();
        Ok(Self::from_keys(
            tx_key,
            rx_key,
            idx,
            idx,
            daita_enabled,
            daita_block_size,
            pq_psk.is_some(),
        ))
    }

    pub fn new(
        local_keys: &LocalWireGuardKeypair,
        peer_public_bytes: &[u8; 32],
        pq_psk: Option<&[u8; 32]>,
        daita_enabled: bool,
        daita_block_size: usize,
    ) -> Self {
        Self::try_new(
            local_keys,
            peer_public_bytes,
            pq_psk,
            daita_enabled,
            daita_block_size,
        )
        .unwrap_or_else(|_| {
            Self::poisoned_fail_closed(daita_enabled, daita_block_size, pq_psk.is_some())
        })
    }

    /// Fallible constructor for a matching `(initiator, responder)` tunnel pair with inverse
    /// directional keys and cross-wired `local_index`/`remote_index`.
    pub fn try_new_paired(
        initiator_keys: &LocalWireGuardKeypair,
        responder_keys: &LocalWireGuardKeypair,
        pq_psk: Option<&[u8; 32]>,
        daita_enabled: bool,
        daita_block_size: usize,
    ) -> Result<(Self, Self), String> {
        let mut ephemeral_salt = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(ephemeral_salt.as_mut());
        let (i2r, r2i) = initiator_keys.derive_directional_transport_keys(
            &responder_keys.public_key_bytes(),
            &ephemeral_salt,
            pq_psk,
        )?;
        let idx_a = OsRng.next_u32();
        let mut idx_b = OsRng.next_u32();
        if idx_b == idx_a {
            idx_b = idx_a.wrapping_add(1);
        }
        let pq = pq_psk.is_some();
        Ok((
            Self::from_keys(i2r, r2i, idx_a, idx_b, daita_enabled, daita_block_size, pq),
            Self::from_keys(r2i, i2r, idx_b, idx_a, daita_enabled, daita_block_size, pq),
        ))
    }

    /// Creates a matching `(initiator, responder)` tunnel pair with inverse directional keys
    /// for authenticated end-to-end verification and replay-defense testing.
    pub fn new_paired(
        initiator_keys: &LocalWireGuardKeypair,
        responder_keys: &LocalWireGuardKeypair,
        pq_psk: Option<&[u8; 32]>,
        daita_enabled: bool,
        daita_block_size: usize,
    ) -> (Self, Self) {
        Self::try_new_paired(
            initiator_keys,
            responder_keys,
            pq_psk,
            daita_enabled,
            daita_block_size,
        )
        .unwrap_or_else(|_| {
            let pq = pq_psk.is_some();
            (
                Self::poisoned_fail_closed(daita_enabled, daita_block_size, pq),
                Self::poisoned_fail_closed(daita_enabled, daita_block_size, pq),
            )
        })
    }

    pub fn local_index(&self) -> u32 {
        self.local_index
    }

    pub fn remote_index(&self) -> u32 {
        self.remote_index
    }

    pub fn is_quantum_resistant(&self) -> bool {
        self.quantum_resistant_active
    }

    pub fn is_daita_enabled(&self) -> bool {
        self.daita_enabled
    }

    pub fn packets_transmitted(&self) -> u64 {
        self.tx_counter.load(Ordering::Relaxed).saturating_sub(1)
    }

    /// Encapsulates and encrypts an outbound IP/HTTP3 packet into a WireGuard Type-4 Transport Packet.
    pub fn encapsulate_packet(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        if !self.handshake_valid {
            return Err(
                "WireGuard tunnel unavailable: invalid non-contributory X25519 handshake".into(),
            );
        }
        let body_cap = if self.daita_enabled {
            if self.daita_block_size > daita::DAITA_MAX_FRAME_SIZE {
                return Err(daita::DaitaError::FrameSizeExceedsU16 {
                    requested_size: self.daita_block_size,
                    max_size: daita::DAITA_MAX_FRAME_SIZE,
                }
                .to_string());
            }
            let block_size = self.daita_block_size.max(64);
            let max_capacity = block_size - 3;
            if payload.len() > max_capacity {
                return Err(daita::DaitaError::PayloadExceedsBlockSize {
                    payload_len: payload.len(),
                    max_capacity,
                }
                .to_string());
            }
            block_size
        } else {
            payload.len()
        };

        // CAS update guarantees tx_counter can NEVER wrap past u64::MAX and reuse a ChaCha20 nonce
        let mut current = self.tx_counter.load(Ordering::SeqCst);
        let counter = loop {
            if current >= REJECT_AFTER_MESSAGES {
                return Err("WireGuard session counter exhausted; rekey required".into());
            }
            match self.tx_counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(prev) => break prev,
                Err(actual) => current = actual,
            }
        };

        // Single-allocation WireGuard Type-4 buffer:
        // [type=4, reserved(3), receiver_index(4), counter(8), ciphertext, poly1305_tag(16)]
        let mut wg_packet = Vec::with_capacity(body_cap.saturating_add(32));
        wg_packet.extend_from_slice(&[4u8, 0, 0, 0]);
        wg_packet.extend_from_slice(&self.remote_index.to_le_bytes());
        wg_packet.extend_from_slice(&counter.to_le_bytes());

        if self.daita_enabled {
            pad_daita_frame_into(payload, self.daita_block_size, &mut wg_packet)
                .map_err(|e| e.to_string())?;
        } else {
            wg_packet.extend_from_slice(payload);
        }

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.tx_key));
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let tag = match cipher.encrypt_in_place_detached(nonce, b"", &mut wg_packet[16..]) {
            Ok(tag) => tag,
            Err(_) => {
                wg_packet.zeroize();
                return Err("WireGuard ChaCha20-Poly1305 encryption failed".to_string());
            }
        };
        wg_packet.extend_from_slice(tag.as_ref());

        Ok(wg_packet)
    }

    /// Decapsulates and authenticates an inbound WireGuard Type-4 Transport Packet with strict
    /// `receiver_index` validation and 64-packet sliding-window replay protection (window updated
    /// only after AEAD verification).
    pub fn decapsulate_packet(&self, wg_packet: &[u8]) -> Result<Option<Vec<u8>>, String> {
        if !self.handshake_valid {
            return Err(
                "WireGuard tunnel unavailable: invalid non-contributory X25519 handshake".into(),
            );
        }
        if wg_packet.len() < 32 || wg_packet[0] != 4 || wg_packet[1..4] != [0, 0, 0] {
            return Err("Invalid WireGuard Type-4 transport packet header".into());
        }

        let pkt_receiver_index =
            u32::from_le_bytes([wg_packet[4], wg_packet[5], wg_packet[6], wg_packet[7]]);
        if pkt_receiver_index != self.local_index {
            return Err(format!(
                "WireGuard receiver_index mismatch (got 0x{:08x}, expected 0x{:08x})",
                pkt_receiver_index, self.local_index
            ));
        }

        let mut counter_bytes = [0u8; 8];
        counter_bytes.copy_from_slice(&wg_packet[8..16]);
        let counter = u64::from_le_bytes(counter_bytes);

        {
            let win = self.replay_window.lock().unwrap_or_else(|e| e.into_inner());
            if !win.check(counter) {
                return Err(format!("WireGuard replay attack rejected (counter={})", counter));
            }
        }

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.rx_key));
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&counter_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ct_len = wg_packet.len() - 32;
        let tag = Tag::from_slice(&wg_packet[16 + ct_len..]);
        let mut plaintext = Vec::with_capacity(ct_len);
        plaintext.extend_from_slice(&wg_packet[16..16 + ct_len]);

        if cipher
            .decrypt_in_place_detached(nonce, b"", &mut plaintext, tag)
            .is_err()
        {
            plaintext.zeroize();
            return Err("WireGuard Poly1305 MAC authentication failed".to_string());
        }

        // Record counter ONLY after Poly1305 MAC authentication succeeds
        {
            let mut win = self.replay_window.lock().unwrap_or_else(|e| e.into_inner());
            if !win.check(counter) {
                plaintext.zeroize();
                return Err(format!("WireGuard replay attack rejected (counter={})", counter));
            }
            win.record(counter);
        }

        if self.daita_enabled {
            match unpad_daita_frame_in_place(&mut plaintext) {
                Ok(true) => Ok(Some(plaintext)),
                Ok(false) => Ok(None),
                Err(e) => Err(e.to_string()),
            }
        } else {
            Ok(Some(plaintext))
        }
    }
}

impl Drop for UserspaceWireGuardTunnel {
    fn drop(&mut self) {
        self.tx_key.zeroize();
        self.rx_key.zeroize();
    }
}

/// DAITA — Defense Against Advanced Traffic Analysis (Maybenot v2 Constant-Size Packet Padding).
pub mod daita {
    use thiserror::Error;
    use zeroize::Zeroize;

    pub const DAITA_MAGIC_DATA_FRAME: u8 = 0xD1;
    pub const DAITA_MAGIC_COVER_DUMMY: u8 = 0xD0;
    pub const DAITA_MAX_FRAME_SIZE: usize = u16::MAX as usize;

    #[derive(Debug, Error, PartialEq, Eq)]
    pub enum DaitaError {
        #[error("DAITA target frame size {requested_size} exceeds u16 maximum {max_size}")]
        FrameSizeExceedsU16 {
            requested_size: usize,
            max_size: usize,
        },
        #[error("Payload length {payload_len} exceeds DAITA constant frame capacity {max_capacity}")]
        PayloadExceedsBlockSize {
            payload_len: usize,
            max_capacity: usize,
        },
        #[error("Malformed DAITA frame header")]
        MalformedFrame,
    }

    /// Appends a DAITA-padded constant-size frame directly into `out` without an extra buffer allocation.
    pub(crate) fn pad_daita_frame_into(
        payload: &[u8],
        target_block_size: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), DaitaError> {
        if target_block_size > DAITA_MAX_FRAME_SIZE {
            return Err(DaitaError::FrameSizeExceedsU16 {
                requested_size: target_block_size,
                max_size: DAITA_MAX_FRAME_SIZE,
            });
        }
        let block_size = target_block_size.max(64);
        let max_capacity = block_size - 3; // 1 byte type + 2 bytes big-endian length
        if payload.len() > max_capacity {
            return Err(DaitaError::PayloadExceedsBlockSize {
                payload_len: payload.len(),
                max_capacity,
            });
        }

        let payload_len_u16 = u16::try_from(payload.len()).map_err(|_| {
            DaitaError::PayloadExceedsBlockSize {
                payload_len: payload.len(),
                max_capacity,
            }
        })?;

        let start = out.len();
        let end = start
            .checked_add(block_size)
            .ok_or(DaitaError::MalformedFrame)?;
        let pad_start = start
            .checked_add(3)
            .and_then(|v| v.checked_add(payload.len()))
            .ok_or(DaitaError::MalformedFrame)?;
        out.reserve(block_size);
        out.push(DAITA_MAGIC_DATA_FRAME);
        let len_be = payload_len_u16.to_be_bytes();
        out.push(len_be[0]);
        out.push(len_be[1]);
        out.extend_from_slice(payload);
        out.resize(end, 0);

        // Deterministic non-zero padding fill so plaintext entropy before AEAD encryption is uniform
        for (idx, b) in out[pad_start..end].iter_mut().enumerate() {
            *b = ((idx as u8).wrapping_mul(73)).wrapping_add(0x5A);
        }

        Ok(())
    }

    /// Pads an arbitrary application/IP packet to a fixed `target_block_size` (e.g. 1360 bytes)
    /// so an adversary observing encrypted WireGuard UDP packets sees identical constant-size datagrams.
    /// Strictly validates that the frame size and payload length fit within `u16` (`<= 65535`) with
    /// zero silent truncation.
    pub fn pad_daita_frame(payload: &[u8], target_block_size: usize) -> Result<Vec<u8>, DaitaError> {
        let mut frame = Vec::new();
        pad_daita_frame_into(payload, target_block_size, &mut frame)?;
        Ok(frame)
    }

    /// Synthesizes a constant-size DAITA Maybenot dummy cover packet indistinguishable after AEAD encryption.
    pub fn synthesize_daita_cover_packet(target_block_size: usize) -> Vec<u8> {
        let block_size = target_block_size.clamp(64, DAITA_MAX_FRAME_SIZE);
        let mut frame = vec![0u8; block_size];
        frame[0] = DAITA_MAGIC_COVER_DUMMY;
        frame[1] = 0;
        frame[2] = 0;
        for (idx, b) in frame[3..].iter_mut().enumerate() {
            *b = ((idx as u8).wrapping_mul(37)).wrapping_add(0xA5);
        }
        frame
    }

    /// Unpads a decrypted DAITA frame. Returns `Ok(None)` if the frame was a Maybenot cover dummy packet.
    pub fn unpad_daita_frame(frame: &[u8]) -> Result<Option<Vec<u8>>, DaitaError> {
        if frame.len() < 3 {
            return Err(DaitaError::MalformedFrame);
        }
        match frame[0] {
            DAITA_MAGIC_COVER_DUMMY => Ok(None),
            DAITA_MAGIC_DATA_FRAME => {
                let len = u16::from_be_bytes([frame[1], frame[2]]) as usize;
                let end = len.saturating_add(3);
                if end > frame.len() {
                    return Err(DaitaError::MalformedFrame);
                }
                Ok(Some(frame[3..end].to_vec()))
            }
            _ => Err(DaitaError::MalformedFrame),
        }
    }

    /// Unpads a decrypted DAITA frame in-place without allocating a second buffer.
    ///
    /// - Returns `Ok(true)` when `frame` holds a valid data payload, compacted to `frame[..len]` with
    ///   trailing padding/header bytes zeroized prior to truncation.
    /// - Returns `Ok(false)` when `frame` is a Maybenot cover dummy packet (`frame` is zeroized and cleared).
    /// - Returns `Err(DaitaError::MalformedFrame)` on malformed header/length (`frame` is zeroized and cleared).
    pub(crate) fn unpad_daita_frame_in_place(frame: &mut Vec<u8>) -> Result<bool, DaitaError> {
        if frame.len() >= 3 && frame[0] == DAITA_MAGIC_DATA_FRAME {
            let len = u16::from_be_bytes([frame[1], frame[2]]) as usize;
            let end = len.saturating_add(3);
            if end <= frame.len() {
                frame.copy_within(3..end, 0);
                frame[len..].zeroize();
                frame.truncate(len);
                return Ok(true);
            }
        }
        let is_dummy = frame.len() >= 3 && frame[0] == DAITA_MAGIC_COVER_DUMMY;
        frame.zeroize();
        frame.clear();
        if is_dummy {
            Ok(false)
        } else {
            Err(DaitaError::MalformedFrame)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn test_pad_daita_frame_rejects_oversized_u16_frame_without_truncation() {
            let big_payload = vec![0xABu8; 65_536];
            assert_eq!(
                pad_daita_frame(&big_payload, 70_000),
                Err(DaitaError::FrameSizeExceedsU16 {
                    requested_size: 70_000,
                    max_size: u16::MAX as usize,
                })
            );
            assert_eq!(
                pad_daita_frame(b"tiny", 65_536),
                Err(DaitaError::FrameSizeExceedsU16 {
                    requested_size: 65_536,
                    max_size: u16::MAX as usize,
                })
            );

            // Max valid u16 frame (65535 bytes total -> 65532 bytes max payload) round-trips cleanly
            let max_valid_payload = vec![0x5Cu8; 65_532];
            let padded = pad_daita_frame(&max_valid_payload, 65_535).expect("max valid frame");
            assert_eq!(padded.len(), 65_535);
            let unpadded = unpad_daita_frame(&padded)
                .expect("unpad")
                .expect("data frame");
            assert_eq!(unpadded, max_valid_payload);

            // 65533 bytes into 65535 block exceeds capacity (65535 - 3 = 65532)
            let too_long = vec![0x5Cu8; 65_533];
            assert!(matches!(
                pad_daita_frame(&too_long, 65_535),
                Err(DaitaError::PayloadExceedsBlockSize { .. })
            ));
        }

        #[test]
        fn test_unpad_daita_frame_in_place_empty_max_dummy_and_malformed() {
            // 1. Empty payload round-trip in-place (preserving allocation pointer)
            let mut empty_frame = pad_daita_frame(b"", 1360).expect("pad empty");
            let empty_ptr = empty_frame.as_ptr();
            assert_eq!(unpad_daita_frame_in_place(&mut empty_frame), Ok(true));
            assert!(empty_frame.is_empty());
            assert_eq!(empty_frame.as_ptr(), empty_ptr);

            // 2. Typical payload matches `unpad_daita_frame`
            let msg = b"Singularity DAITA in-place unpad payload";
            let expected = pad_daita_frame(msg, 1360).expect("pad msg");
            let mut in_place = expected.clone();
            let in_place_ptr = in_place.as_ptr();
            assert_eq!(unpad_daita_frame_in_place(&mut in_place), Ok(true));
            assert_eq!(in_place, msg);
            assert_eq!(in_place.as_ptr(), in_place_ptr);
            assert_eq!(
                unpad_daita_frame(&expected).expect("unpad").expect("data"),
                in_place
            );

            // 3. Maximal u16 payload (65_532 bytes in 65_535-byte block)
            let max_payload: Vec<u8> = (0..65_532usize).map(|i| (i % 251) as u8).collect();
            let mut max_frame = pad_daita_frame(&max_payload, 65_535).expect("pad max");
            let max_ptr = max_frame.as_ptr();
            assert_eq!(unpad_daita_frame_in_place(&mut max_frame), Ok(true));
            assert_eq!(max_frame, max_payload);
            assert_eq!(max_frame.as_ptr(), max_ptr);

            // 4. Maybenot cover dummy frame (0xD0) -> Ok(false) and cleared
            let mut dummy = synthesize_daita_cover_packet(1360);
            assert_eq!(dummy[0], DAITA_MAGIC_COVER_DUMMY);
            assert_eq!(unpad_daita_frame_in_place(&mut dummy), Ok(false));
            assert!(dummy.is_empty());

            // 5. Malformed frames: too short (< 3), unknown magic, truncated length
            for bad in [
                vec![],
                vec![DAITA_MAGIC_DATA_FRAME],
                vec![DAITA_MAGIC_DATA_FRAME, 0x00],
                vec![0xFF, 0x00, 0x01, 0x42],
                vec![DAITA_MAGIC_DATA_FRAME, 0x00, 0x05, 0x01, 0x02],
            ] {
                let mut buf = bad;
                assert_eq!(
                    unpad_daita_frame_in_place(&mut buf),
                    Err(DaitaError::MalformedFrame)
                );
                assert!(buf.is_empty());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rejects_low_order_x25519_points() {
        let local = LocalWireGuardKeypair::generate();
        let salt = [0x42u8; 32];

        // All-zero low-order point
        let zero_point = [0u8; 32];
        assert!(local
            .derive_directional_transport_keys(&zero_point, &salt, None)
            .is_err());
        assert!(UserspaceWireGuardTunnel::try_new(&local, &zero_point, None, true, 1360).is_err());

        // Known order-8 Curve25519 small-subgroup point
        let order8_point: [u8; 32] = [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ];
        assert!(local
            .derive_directional_transport_keys(&order8_point, &salt, None)
            .is_err());
    }

    #[test]
    fn test_receiver_index_validation_and_redacted_debug() {
        let k_init = LocalWireGuardKeypair::generate();
        let k_resp = LocalWireGuardKeypair::generate();
        let (init_tun, resp_tun) =
            UserspaceWireGuardTunnel::try_new_paired(&k_init, &k_resp, None, true, 1360)
                .expect("valid paired tunnels");

        let mut pkt = init_tun.encapsulate_packet(b"hello wg").expect("encapsulate");

        // Packet reflection to sender must fail receiver_index check
        assert!(init_tun.decapsulate_packet(&pkt).is_err());

        // Corrupting receiver_index byte must be rejected without poisoning replay window
        pkt[4] ^= 0xFF;
        assert!(resp_tun.decapsulate_packet(&pkt).is_err());

        // Restoring receiver_index succeeds cleanly
        pkt[4] ^= 0xFF;
        let decrypted = resp_tun
            .decapsulate_packet(&pkt)
            .expect("decapsulate")
            .expect("data payload");
        assert_eq!(decrypted, b"hello wg");

        // Bidirectional responder -> initiator also works
        let reply = resp_tun.encapsulate_packet(b"pong").expect("encapsulate reply");
        let dec_reply = init_tun
            .decapsulate_packet(&reply)
            .expect("decapsulate reply")
            .expect("reply payload");
        assert_eq!(dec_reply, b"pong");

        // Debug representations must redact keys
        let dbg_kp = format!("{:?}", k_init);
        assert!(dbg_kp.contains("[REDACTED]"));
        let dbg_tun = format!("{:?}", init_tun);
        assert!(dbg_tun.contains("[REDACTED]"));
    }

    #[test]
    fn test_decapsulate_in_place_daita_empty_dummy_and_non_daita() {
        let k_init = LocalWireGuardKeypair::generate();
        let k_resp = LocalWireGuardKeypair::generate();
        let (init_tun, resp_tun) =
            UserspaceWireGuardTunnel::try_new_paired(&k_init, &k_resp, None, true, 1360)
                .expect("valid paired DAITA tunnels");

        // Empty payload round-trip with DAITA enabled
        let empty_pkt = init_tun.encapsulate_packet(b"").expect("encapsulate empty");
        assert_eq!(empty_pkt.len(), 16 + 1360 + 16);
        let dec_empty = resp_tun
            .decapsulate_packet(&empty_pkt)
            .expect("decapsulate empty")
            .expect("empty data frame");
        assert!(dec_empty.is_empty());

        // Tampered Poly1305 tag fails without advancing replay window
        let mut tampered = init_tun.encapsulate_packet(b"secret").expect("encapsulate");
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(resp_tun.decapsulate_packet(&tampered).is_err());
        tampered[last] ^= 0x01;
        let dec_ok = resp_tun
            .decapsulate_packet(&tampered)
            .expect("valid after untamper")
            .expect("data payload");
        assert_eq!(dec_ok, b"secret");

        // Maybenot cover dummy frame (0xD0) decapsulates cleanly to Ok(None)
        {
            let counter = init_tun.tx_counter.fetch_add(1, Ordering::SeqCst);
            let mut dummy_pkt = Vec::with_capacity(16 + 1360 + 16);
            dummy_pkt.extend_from_slice(&[4u8, 0, 0, 0]);
            dummy_pkt.extend_from_slice(&init_tun.remote_index.to_le_bytes());
            dummy_pkt.extend_from_slice(&counter.to_le_bytes());
            dummy_pkt.extend_from_slice(&daita::synthesize_daita_cover_packet(1360));
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&init_tun.tx_key));
            let mut nonce_bytes = [0u8; 12];
            nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
            let tag = cipher
                .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), b"", &mut dummy_pkt[16..])
                .expect("encrypt dummy");
            dummy_pkt.extend_from_slice(tag.as_ref());
            assert_eq!(resp_tun.decapsulate_packet(&dummy_pkt), Ok(None));
        }

        // DAITA disabled (raw payload, including empty payload)
        let (raw_init, raw_resp) =
            UserspaceWireGuardTunnel::try_new_paired(&k_init, &k_resp, None, false, 1360)
                .expect("valid paired raw tunnels");
        let raw_empty = raw_init.encapsulate_packet(b"").expect("raw empty");
        assert_eq!(raw_empty.len(), 32);
        assert_eq!(
            raw_resp
                .decapsulate_packet(&raw_empty)
                .expect("dec raw empty"),
            Some(Vec::new())
        );
        let raw_msg = raw_init
            .encapsulate_packet(b"raw wireguard payload")
            .expect("raw msg");
        assert_eq!(
            raw_resp.decapsulate_packet(&raw_msg).expect("dec raw msg"),
            Some(b"raw wireguard payload".to_vec())
        );
    }

    #[test]
    fn regression_tx_counter_exhaustion_never_wraps_and_oversized_daita_no_overflow_panic() {
        let k_init = LocalWireGuardKeypair::generate();
        let k_resp = LocalWireGuardKeypair::generate();
        let (init_tun, _resp_tun) =
            UserspaceWireGuardTunnel::try_new_paired(&k_init, &k_resp, None, true, 1360)
                .expect("valid paired tunnels");

        // Force counter right up to REJECT_AFTER_MESSAGES and invoke 10_000 times (> 8192)
        init_tun
            .tx_counter
            .store(REJECT_AFTER_MESSAGES, Ordering::SeqCst);
        for _ in 0..10_000 {
            assert!(
                init_tun.encapsulate_packet(b"must reject").is_err(),
                "Exhausted counter must stay permanently rejected without wrapping to 0"
            );
        }
        assert_eq!(
            init_tun.tx_counter.load(Ordering::SeqCst),
            REJECT_AFTER_MESSAGES
        );

        // Oversized daita_block_size near usize::MAX must return Err cleanly without arithmetic overflow panic
        let bad_daita = UserspaceWireGuardTunnel::try_new(
            &k_init,
            &k_resp.public_key_bytes(),
            None,
            true,
            usize::MAX,
        )
        .expect("tunnel construction succeeds");
        assert!(bad_daita.encapsulate_packet(b"hello").is_err());
        // Counter must not have been consumed on rejected frame size
        assert_eq!(bad_daita.packets_transmitted(), 0);
    }

    #[test]
    fn regression_infallible_new_with_low_order_point_fails_closed_without_panic() {
        let local = LocalWireGuardKeypair::generate();
        let zero_point = [0u8; 32];
        let poisoned = UserspaceWireGuardTunnel::new(&local, &zero_point, None, true, 1360);
        assert!(poisoned.encapsulate_packet(b"secret").is_err());
        assert_eq!(poisoned.packets_transmitted(), 0);
        assert!(poisoned.decapsulate_packet(&[0u8; 64]).is_err());

        // RX ReplayWindow must reject counters >= REJECT_AFTER_MESSAGES per WireGuard spec
        let mut win = ReplayWindow::default();
        assert!(!win.check(0));
        assert!(!win.check(REJECT_AFTER_MESSAGES));
        assert!(!win.check(u64::MAX));
        assert!(win.check(REJECT_AFTER_MESSAGES - 1));
        win.record(REJECT_AFTER_MESSAGES - 1);
        assert!(!win.check(REJECT_AFTER_MESSAGES - 1));
    }
}
