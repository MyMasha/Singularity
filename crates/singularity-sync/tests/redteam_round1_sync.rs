//! Red-Team Round 1 Proof Tests for `singularity-sync` (RT12).
//!
//! Covers:
//! - `REDTEAM-12-03` (CRITICAL): Malicious peer `u64::MAX` vector clock poisoning cannot silence local replication.
//! - `REDTEAM-12-04` (HIGH): Malicious remote `(u64::MAX, u64::MAX)` HLC cannot permanently freeze local resurrection.
//! - `REDTEAM-12-07` (HIGH): Vault password rotation must purge superseded historical secrets from `op_log`.
//! - `REDTEAM-12-09`: `LanSyncTransport::decode_beacon` must reject invalid version, port, IDs, and X25519 pubkey.

use serde_json::json;
use singularity_sync::{
    CrdtDeltaPacket, CrdtDocument, CrdtOperation, CrdtOperationKind, LanDiscoveryBeacon,
    LanSyncTransport, LwwTimestamp, SyncCollectionKind, VectorClock, LAN_FRAME_MAGIC,
    SEALED_ENVELOPE_VERSION,
};

#[test]
fn rt_b_r1_peer_u64_max_vector_clock_cannot_silence_local_replication() {
    let mut local = CrdtDocument::new(SyncCollectionKind::Bookmarks);
    let mut honest_peer_clean = CrdtDocument::new(SyncCollectionKind::Bookmarks);
    let mut honest_peer_poisoned = CrdtDocument::new(SyncCollectionKind::Bookmarks);

    // Local device records an initial bookmark (seq = 1) and replicates it.
    let init_op = local.upsert(
        "dev-local",
        "bm-init",
        json!({"url": "https://init.example"}),
        1_000,
    );
    assert_eq!(init_op.device_seq, 1);

    let init_delta = local.export_full_delta("dev-local");
    honest_peer_clean.merge_delta(&init_delta).unwrap();
    honest_peer_poisoned.merge_delta(&init_delta).unwrap();

    // Malicious/corrupted peer advertises a delta packet whose vector_clock claims
    // `dev-local` is already at `u64::MAX` (with zero real ops from `dev-local`).
    let mut forged_clock = VectorClock::new();
    forged_clock.observe("dev-local", u64::MAX);
    forged_clock.observe("dev-evil", 1);

    let evil_delta = CrdtDeltaPacket {
        collection: SyncCollectionKind::Bookmarks,
        origin_device_id: "dev-evil".to_string(),
        vector_clock: forged_clock,
        operations: vec![CrdtOperation {
            device_id: "dev-evil".to_string(),
            device_seq: 1,
            kind: CrdtOperationKind::Upsert {
                item_id: "bm-evil".to_string(),
                value: json!({"url": "https://evil.example"}),
                timestamp: LwwTimestamp {
                    wall_time_ms: 1_500,
                    logical_counter: 0,
                    device_id: "dev-evil".to_string(),
                },
            },
        }],
    };

    local.merge_delta(&evil_delta).unwrap();
    honest_peer_poisoned.merge_delta(&evil_delta).unwrap();

    // Local device now performs two subsequent mutations.
    // Neither mutation may saturate at `u64::MAX` or collide in `op_log`.
    let op_after_1 = local.upsert(
        "dev-local",
        "bm-after-1",
        json!({"url": "https://after-1.example"}),
        2_000,
    );
    let op_after_2 = local.upsert(
        "dev-local",
        "bm-after-2",
        json!({"url": "https://after-2.example"}),
        3_000,
    );

    assert!(
        op_after_1.device_seq < u64::MAX,
        "peer vector_clock must not poison local device_seq to u64::MAX (got {})",
        op_after_1.device_seq
    );
    assert!(
        op_after_2.device_seq > op_after_1.device_seq,
        "subsequent local ops must receive strictly increasing device_seq ({} vs {})",
        op_after_1.device_seq,
        op_after_2.device_seq
    );

    // Replication to a clean peer (empty/normal clock) MUST deliver BOTH new bookmarks.
    let delta_for_clean = local.export_delta_since("dev-local", &honest_peer_clean.vector_clock);
    honest_peer_clean.merge_delta(&delta_for_clean).unwrap();
    assert_eq!(
        honest_peer_clean.get("bm-after-1"),
        Some(&json!({"url": "https://after-1.example"})),
        "clean peer missed bm-after-1 after peer u64::MAX vector_clock poisoning"
    );
    assert_eq!(
        honest_peer_clean.get("bm-after-2"),
        Some(&json!({"url": "https://after-2.example"})),
        "clean peer missed bm-after-2 due to u64::MAX op_log collision"
    );

    // Replication to an honest peer that ALSO observed the malicious packet MUST still deliver
    // both new local mutations rather than silencing `dev-local` permanently.
    let delta_for_poisoned =
        local.export_delta_since("dev-local", &honest_peer_poisoned.vector_clock);
    honest_peer_poisoned
        .merge_delta(&delta_for_poisoned)
        .unwrap();
    assert_eq!(
        honest_peer_poisoned.get("bm-after-1"),
        Some(&json!({"url": "https://after-1.example"})),
        "peer that saw evil_delta failed to receive bm-after-1"
    );
    assert_eq!(
        honest_peer_poisoned.get("bm-after-2"),
        Some(&json!({"url": "https://after-2.example"})),
        "peer that saw evil_delta failed to receive bm-after-2"
    );
}

#[test]
fn rt_b_r1_remote_u64_max_hlc_cannot_freeze_local_resurrection() {
    let mut doc = CrdtDocument::new(SyncCollectionKind::Bookmarks);

    // Seed an item locally first.
    doc.upsert(
        "dev-a",
        "bm-target",
        json!({"url": "https://initial.example"}),
        1_000,
    );

    // Malicious/corrupted peer injects a Delete carrying saturated HLC (u64::MAX, u64::MAX)
    // and a lexicographically larger device_id ("zzz-peer" > "dev-a").
    let poisoned_delete = CrdtOperation {
        device_id: "zzz-peer".to_string(),
        device_seq: 1,
        kind: CrdtOperationKind::Delete {
            item_id: "bm-target".to_string(),
            timestamp: LwwTimestamp {
                wall_time_ms: u64::MAX,
                logical_counter: u64::MAX,
                device_id: "zzz-peer".to_string(),
            },
        },
    };
    let mut poison_clock = VectorClock::new();
    poison_clock.observe("zzz-peer", 1);
    let poison_delta = CrdtDeltaPacket {
        collection: SyncCollectionKind::Bookmarks,
        origin_device_id: "zzz-peer".to_string(),
        vector_clock: poison_clock,
        operations: vec![poisoned_delete],
    };
    doc.merge_delta(&poison_delta).unwrap();

    // 1. Local resurrection of a completely separate item MUST NOT be frozen by saturated HLC state.
    doc.upsert(
        "dev-a",
        "bm-other",
        json!({"url": "https://other-v1.example"}),
        2_000,
    );
    let del_other = doc.delete("dev-a", "bm-other", 3_000);
    assert!(doc.is_tombstoned("bm-other"));

    let res_other = doc.upsert(
        "dev-a",
        "bm-other",
        json!({"url": "https://other-resurrected.example"}),
        4_000,
    );
    assert!(
        res_other.timestamp() > del_other.timestamp(),
        "local HLC must strictly advance after remote (u64::MAX, u64::MAX); got {:?} <= {:?}",
        res_other.timestamp(),
        del_other.timestamp()
    );
    assert!(
        !doc.is_tombstoned("bm-other"),
        "local delete+resurrect on unrelated item was permanently frozen by remote u64::MAX HLC"
    );
    assert_eq!(
        doc.get("bm-other"),
        Some(&json!({"url": "https://other-resurrected.example"}))
    );

    // 2. Local resurrection of the directly targeted item MUST ALSO succeed (remote u64::MAX HLC
    //    must not permanently freeze `bm-target` as an unresurrectable tombstone).
    doc.upsert(
        "dev-a",
        "bm-target",
        json!({"url": "https://target-resurrected.example"}),
        5_000,
    );
    assert!(
        !doc.is_tombstoned("bm-target"),
        "targeted item was permanently frozen by remote (u64::MAX, u64::MAX) tombstone"
    );
    assert_eq!(
        doc.get("bm-target"),
        Some(&json!({"url": "https://target-resurrected.example"}))
    );
}

#[test]
fn rt_b_r1_vault_password_rotation_purges_superseded_secret_from_op_log() {
    let old_secret_v1 = "COMPROMISED_OLD_PASSWORD_V1_9911";
    let rotated_secret_v2 = "ROTATED_PASSWORD_V2_7733";
    let rotated_secret_v3 = "FINAL_ROTATED_PASSWORD_V3_5544";
    let stale_late_secret = "STALE_OUT_OF_ORDER_SECRET_1122";

    let mut doc = CrdtDocument::new(SyncCollectionKind::VaultCredentials);

    // 1. Local password rotation via Upsert (without an intermediate Delete).
    let op_v1 = doc.upsert(
        "dev-1",
        "cred-bank",
        json!({"username": "alice", "password": old_secret_v1}),
        1_000,
    );
    doc.upsert(
        "dev-1",
        "cred-bank",
        json!({"username": "alice", "password": rotated_secret_v2}),
        2_000,
    );

    assert_eq!(
        doc.get("cred-bank"),
        Some(&json!({"username": "alice", "password": rotated_secret_v2}))
    );

    let exported_after_local_rotation =
        serde_json::to_string(&doc.export_full_delta("dev-1")).unwrap();
    let doc_json_after_local_rotation = serde_json::to_string(&doc).unwrap();
    assert!(
        !exported_after_local_rotation.contains(old_secret_v1),
        "superseded vault password v1 leaked into exported delta op_log after local rotation"
    );
    assert!(
        !doc_json_after_local_rotation.contains(old_secret_v1),
        "superseded vault password v1 remained persisted in document op_log after local rotation"
    );
    assert!(exported_after_local_rotation.contains(rotated_secret_v2));

    // 2. Remote rotation merged via `merge_delta` MUST purge v2 from `op_log` too.
    let mut remote = CrdtDocument::new(SyncCollectionKind::VaultCredentials);
    remote.upsert(
        "dev-2",
        "cred-bank",
        json!({"username": "alice", "password": rotated_secret_v3}),
        3_000,
    );
    let remote_delta = remote.export_full_delta("dev-2");
    doc.merge_delta(&remote_delta).unwrap();

    assert_eq!(
        doc.get("cred-bank"),
        Some(&json!({"username": "alice", "password": rotated_secret_v3}))
    );
    let exported_after_remote_rotation =
        serde_json::to_string(&doc.export_full_delta("dev-1")).unwrap();
    assert!(
        !exported_after_remote_rotation.contains(old_secret_v1),
        "old secret v1 must remain absent after remote rotation"
    );
    assert!(
        !exported_after_remote_rotation.contains(rotated_secret_v2),
        "superseded vault password v2 leaked into op_log after remote rotation merge_delta"
    );
    assert!(exported_after_remote_rotation.contains(rotated_secret_v3));

    // 3. Replaying or receiving a late out-of-order dominated Upsert MUST NOT re-insert an old secret.
    doc.apply_operation(op_v1);
    doc.apply_operation(CrdtOperation {
        device_id: "dev-3".to_string(),
        device_seq: 1,
        kind: CrdtOperationKind::Upsert {
            item_id: "cred-bank".to_string(),
            value: json!({"username": "alice", "password": stale_late_secret}),
            timestamp: LwwTimestamp {
                wall_time_ms: 500,
                logical_counter: 0,
                device_id: "dev-3".to_string(),
            },
        },
    });
    let exported_after_stale = serde_json::to_string(&doc.export_full_delta("dev-1")).unwrap();
    assert!(
        !exported_after_stale.contains(old_secret_v1),
        "replayed superseded v1 secret must not re-enter op_log"
    );
    assert!(
        !exported_after_stale.contains(stale_late_secret),
        "late out-of-order superseded secret must not be retained in op_log"
    );
    assert!(exported_after_stale.contains(rotated_secret_v3));
}

#[test]
fn rt_b_r1_lan_beacon_rejects_invalid_version_port_ids_and_pubkey() {
    let valid_pubkey = "ab".repeat(32); // 64 hex chars = 32 bytes
    let valid_beacon = LanDiscoveryBeacon {
        protocol_version: SEALED_ENVELOPE_VERSION,
        chain_id: "0123456789abcdef0123456789abcdef".to_string(),
        device_id: "dev-laptop_01".to_string(),
        device_name: "ThinkPad".to_string(),
        tcp_port: 47_821,
        x25519_pubkey_hex: valid_pubkey.clone(),
    };

    let make_raw_datagram = |beacon: &LanDiscoveryBeacon| -> Vec<u8> {
        let mut wire = Vec::new();
        wire.extend_from_slice(LAN_FRAME_MAGIC);
        wire.extend_from_slice(&serde_json::to_vec(beacon).expect("serialize beacon"));
        wire
    };

    // Baseline: valid beacon must decode cleanly.
    let decoded = LanSyncTransport::decode_beacon(&make_raw_datagram(&valid_beacon))
        .expect("valid LAN discovery beacon must decode");
    assert_eq!(decoded, valid_beacon);

    // 1. Invalid protocol_version (0, 2, 255)
    for bad_ver in [0u8, SEALED_ENVELOPE_VERSION.wrapping_add(1), 255u8] {
        let mut b = valid_beacon.clone();
        b.protocol_version = bad_ver;
        assert!(
            LanSyncTransport::decode_beacon(&make_raw_datagram(&b)).is_err(),
            "decode_beacon must reject unsupported protocol_version={bad_ver}"
        );
    }

    // 2. Invalid tcp_port (0)
    {
        let mut b = valid_beacon.clone();
        b.tcp_port = 0;
        assert!(
            LanSyncTransport::decode_beacon(&make_raw_datagram(&b)).is_err(),
            "decode_beacon must reject tcp_port=0"
        );
    }

    // 3. Invalid chain_id and device_id (empty, traversal/punctuation, oversized > 128)
    let long_id = "a".repeat(129);
    for bad_id in ["", "../evil", "bad/id", "has space", "id\r\n", long_id.as_str()] {
        let mut b_chain = valid_beacon.clone();
        b_chain.chain_id = bad_id.to_string();
        assert!(
            LanSyncTransport::decode_beacon(&make_raw_datagram(&b_chain)).is_err(),
            "decode_beacon must reject invalid chain_id={bad_id:?}"
        );

        let mut b_dev = valid_beacon.clone();
        b_dev.device_id = bad_id.to_string();
        assert!(
            LanSyncTransport::decode_beacon(&make_raw_datagram(&b_dev)).is_err(),
            "decode_beacon must reject invalid device_id={bad_id:?}"
        );
    }

    // 4. Invalid x25519_pubkey_hex (empty, wrong length, non-hex)
    let short_hex = "ab".repeat(31);
    let long_hex = "ab".repeat(33);
    let non_hex = "zz".repeat(32);
    for bad_pk in ["", "deadbeef", short_hex.as_str(), long_hex.as_str(), non_hex.as_str()] {
        let mut b = valid_beacon.clone();
        b.x25519_pubkey_hex = bad_pk.to_string();
        assert!(
            LanSyncTransport::decode_beacon(&make_raw_datagram(&b)).is_err(),
            "decode_beacon must reject invalid x25519_pubkey_hex={bad_pk:?}"
        );
    }
}
