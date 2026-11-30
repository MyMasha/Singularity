//! DAITA — Defense Against Advanced Traffic Analysis (Maybenot v2 Constant-Size Packet Padding).
//!
//! Eliminates packet-size side-channels by framing and padding every WireGuard payload
//! to a uniform constant MTU block size (default `1360` bytes) and emitting indistinguishable
//! dummy cover frames during burst transitions.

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
    out.reserve(block_size);
    out.push(DAITA_MAGIC_DATA_FRAME);
    let len_be = payload_len_u16.to_be_bytes();
    out.push(len_be[0]);
    out.push(len_be[1]);
    out.extend_from_slice(payload);
    out.resize(start + block_size, 0);

    // Deterministic non-zero padding fill so plaintext entropy before AEAD encryption is uniform
    for (idx, b) in out[start + 3 + payload.len()..start + block_size]
        .iter_mut()
        .enumerate()
    {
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
            if 3 + len > frame.len() {
                return Err(DaitaError::MalformedFrame);
            }
            Ok(Some(frame[3..3 + len].to_vec()))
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
    if frame.len() < 3 {
        frame.zeroize();
        frame.clear();
        return Err(DaitaError::MalformedFrame);
    }
    match frame[0] {
        DAITA_MAGIC_COVER_DUMMY => {
            frame.zeroize();
            frame.clear();
            Ok(false)
        }
        DAITA_MAGIC_DATA_FRAME => {
            let len = u16::from_be_bytes([frame[1], frame[2]]) as usize;
            if 3 + len > frame.len() {
                frame.zeroize();
                frame.clear();
                return Err(DaitaError::MalformedFrame);
            }
            frame.copy_within(3..3 + len, 0);
            frame[len..].zeroize();
            frame.truncate(len);
            Ok(true)
        }
        _ => {
            frame.zeroize();
            frame.clear();
            Err(DaitaError::MalformedFrame)
        }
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
