//! Mandatory Golden Test Vectors `KAT-01` through `KAT-05` (`SPEC.md` §8.1).

use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_POINT, scalar::Scalar};
use ed25519_dalek::{Signer, SigningKey};
use hmnn_wire::*;
use humoco_proto::{
    compute_root_mig_auth_digest, derive_slot, encode_quarter, hash_encrypted_payload,
    hash_pubkey_sha3, AnchorManifest, CausalOutputProof, LockEntry, ServerEntry,
    HOP_ENCRYPTED_PAYLOAD_LEN,
};
use rand::{rngs::StdRng, SeedableRng};
use sha2::{Digest, Sha256};

fn det_key(seed_byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed_byte; 32])
}

fn build_sample_root_batch(home_cell_id: [u8; 32]) -> LockBatchRequest {
    let creator_sk = det_key(1);
    let sender_sk = det_key(2);
    let sender_pub = sender_sk.verifying_key().to_bytes();
    let recv_hash = hash_pubkey_sha3(&[0x33; 32]);
    let anchor_params = HmnnAnchorParams {
        network_id: home_cell_id,
        creator_root_pub: creator_sk.verifying_key().to_bytes(),
        retain_until_quarter: encode_quarter(2029, 4).unwrap(),
    };
    let anchor_id = anchor_params.anchor_id();
    let slot0 = derive_slot(&anchor_id, &[0x01; 32]);
    let payload = [0x5A; HOP_ENCRYPTED_PAYLOAD_LEN];
    let mut proof0 = CausalOutputProof {
        anchor_id,
        slot: slot0,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: [0x09; 32],
        sender_pubkey: sender_pub,
        receiver_pubkey_hash: recv_hash,
        change_pubkey_hash: None,
        encrypted_payload_hash: hash_encrypted_payload(&payload),
        causal_sig: [0; 64],
    };
    proof0.causal_sig = sender_sk.sign(&proof0.digest().unwrap()).to_bytes();
    let root_mig_sig = creator_sk
        .sign(&compute_root_mig_auth_digest(&anchor_id, &slot0, &sender_pub))
        .to_bytes();
    let entry0 = LockEntry {
        slot: slot0,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: [0x09; 32],
        sender_pubkey: sender_pub,
        receiver_pubkey_hash: recv_hash,
        change_pubkey_hash: None,
        causal_sig: proof0.causal_sig,
        root_mig_sig: Some(root_mig_sig),
        encrypted_payload: payload,
        pow_nonce: 0,
    };
    LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params,
            lock_entry: entry0,
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    }
}

#[test]
fn kat_01_anchor_params_and_domain_separation() {
    let admin_sk = det_key(11);
    let admin_pub = admin_sk.verifying_key().to_bytes();
    let lock_sk = det_key(12);
    let lock_pub = lock_sk.verifying_key().to_bytes();
    let creator_sk = det_key(13);
    let creator_root_pub = creator_sk.verifying_key().to_bytes();

    let network_id = admin_pub;
    let retain_until_quarter = encode_quarter(2040, 1).unwrap();
    assert_eq!(retain_until_quarter, 8160);

    let params = HmnnAnchorParams {
        network_id,
        creator_root_pub,
        retain_until_quarter,
    };
    let bytes = params.to_bytes();
    assert_eq!(bytes.len(), 66);
    assert_eq!(HmnnAnchorParams::from_bytes(&bytes).unwrap(), params);

    let mut manual = Sha256::new();
    manual.update(b"HUMOCO_HMNN_ANCHOR_V1\0");
    manual.update(network_id);
    manual.update(creator_root_pub);
    manual.update(8160u16.to_le_bytes());
    let expected_anchor_id: [u8; 32] = manual.finalize().into();
    assert_eq!(params.anchor_id(), expected_anchor_id);

    let msg = humoco_proto::format_lock_delegate_message(
        &admin_pub,
        &lock_pub,
        "https://sync.example",
        "https://sync.example",
        1_797_000_000,
    );
    let locator_sig = admin_sk.sign(msg.as_bytes()).to_bytes();
    let sync_manifest = AnchorManifest {
        server: ServerEntry {
            write_url: "https://sync.example".to_string(),
            read_url: "https://sync.example".to_string(),
            admin_pub,
            lock_pub,
            locator_issued_at: 1_797_000_000,
            locator_sig,
        },
        creator_root_pub,
        issued_at_ms: 1_797_000_000_000,
        retain_until_quarter,
    };
    assert_ne!(sync_manifest.anchor_id().unwrap(), params.anchor_id());
}

#[test]
fn kat_02_quorum_sig_bundle_commit_qc_and_equivocation() {
    let sks: Vec<SigningKey> = (10..17).map(det_key).collect();
    let mut pubs: Vec<[u8; 32]> = sks.iter().map(|s| s.verifying_key().to_bytes()).collect();
    pubs.sort();

    let ordered_sks: Vec<&SigningKey> = pubs
        .iter()
        .map(|pk| {
            sks.iter()
                .find(|s| &s.verifying_key().to_bytes() == pk)
                .unwrap()
        })
        .collect();

    let network_id = [0x42; 32];
    let epoch_id = 3u32;
    let slot = [0xAA; 32];
    let entry_hash_a = [0x10; 32];
    let entry_hash_b = [0x20; 32];

    let receipts: Vec<HmnnShardReceipt> = ordered_sks[..5]
        .iter()
        .enumerate()
        .map(|(i, sk)| {
            HmnnShardReceipt::sign(
                network_id,
                epoch_id,
                slot,
                entry_hash_a,
                1_797_000_000,
                i as u16,
                sk,
            )
        })
        .collect();

    let rec_bytes = receipts[0].to_bytes().unwrap();
    assert_eq!(rec_bytes.len(), 176);
    assert_eq!(HmnnShardReceipt::from_bytes(&rec_bytes).unwrap(), receipts[0]);
    let mut bad_rec = rec_bytes;
    bad_rec[110] = 1;
    assert_eq!(
        HmnnShardReceipt::from_bytes(&bad_rec),
        Err(HmnnWireError::InvalidTag(1))
    );

    let qc = CommitQc::from_receipts(&pubs, &receipts).unwrap();
    assert_eq!(qc.quorum_sigs.signer_bitmap, 0b0011_111);
    qc.verify_with_lock_pubkeys(&pubs).unwrap();

    let mut non_canon_qc = qc.clone();
    non_canon_qc.quorum_sigs.signer_bitmap = 0b1001_1111;
    non_canon_qc.quorum_sigs.sigs.push([0u8; 64]);
    assert_eq!(
        non_canon_qc.verify_with_lock_pubkeys(&pubs),
        Err(HmnnWireError::InvalidQuorumBundle(
            "signer_bitmap sets bit >= committee size"
        ))
    );

    let mut small_qc = qc.clone();
    small_qc.quorum_sigs.signer_bitmap = 0b0000_1111;
    small_qc.quorum_sigs.sigs.truncate(4);
    assert_eq!(
        small_qc.verify_with_lock_pubkeys(&pubs),
        Err(HmnnWireError::InvalidQuorumBundle(
            "insufficient signatures for 2/3 quorum"
        ))
    );

    let equiv_rec_b = HmnnShardReceipt::sign(
        network_id,
        epoch_id,
        slot,
        entry_hash_b,
        1_797_000_005,
        2,
        ordered_sks[2],
    );
    let proof = HmnnEquivocationProof::from_receipts(&equiv_rec_b, &receipts[2], pubs[2]).unwrap();
    let proof_bytes = proof.to_bytes();
    assert_eq!(proof_bytes.len(), 294);
    assert_eq!(HmnnEquivocationProof::from_bytes(&proof_bytes).unwrap(), proof);
    proof.verify().unwrap();
}

#[test]
fn kat_03_branch_allowance_50_50_conservation() {
    assert_eq!(required_create_weight(127, 1).unwrap(), 128);
    assert_eq!(required_create_weight(255, 4).unwrap(), 1024);
    assert_eq!(select_create_weight_class(128), Some(128));
    assert_eq!(select_postage_weight_class(12), Some(16));

    let mut current_avail = 127u8;
    for expected_child_avail in [63u8, 31, 15, 7, 3, 1] {
        let res = derive_child_allowance(current_avail, false, 0, 1).unwrap();
        assert_eq!(res.required_postage, 0);
        assert_eq!(res.stored_branch_allowance, current_avail - 1);
        let out0 = output_available_allowance(res.stored_branch_allowance, true, 0).unwrap();
        let out1 = output_available_allowance(res.stored_branch_allowance, true, 1).unwrap();
        assert_eq!(out0, expected_child_avail);
        assert_eq!(out1, expected_child_avail);
        current_avail = out0;
    }
    let leaf_spend = derive_child_allowance(2, true, 1, 1).unwrap();
    assert_eq!(leaf_spend.available_from_parent, 1);
    assert_eq!(leaf_spend.stored_branch_allowance, 0);
    assert_eq!(leaf_spend.required_postage, 0);

    let over_budget =
        derive_child_allowance(leaf_spend.stored_branch_allowance, false, 0, 2).unwrap();
    assert_eq!(over_budget.required_postage, 2);
    assert_eq!(over_budget.stored_branch_allowance, 0);
}

#[test]
fn kat_04_epoch_frozen_snapshot_256_bucket_digest() {
    let network_id = [0x55; 32];
    let epoch_id = 7u32;
    let slots = vec![
        SnapshotSlotDigestInput {
            bucket: 0x00,
            slot: [0x01; 32],
            state_tag: 2,
            branch_allowance: 127,
            entry_a_hash: [0xA1; 32],
            entry_b_hash: None,
            has_qc: true,
        },
        SnapshotSlotDigestInput {
            bucket: 0x42,
            slot: [0x02; 32],
            state_tag: 0,
            branch_allowance: 126,
            entry_a_hash: [0xB2; 32],
            entry_b_hash: None,
            has_qc: false,
        },
        SnapshotSlotDigestInput {
            bucket: 0x42,
            slot: [0x03; 32],
            state_tag: 1,
            branch_allowance: 63,
            entry_a_hash: [0xC1; 32],
            entry_b_hash: Some([0xC2; 32]),
            has_qc: false,
        },
        SnapshotSlotDigestInput {
            bucket: 0xFF,
            slot: [0x04; 32],
            state_tag: 2,
            branch_allowance: 0,
            entry_a_hash: [0xD4; 32],
            entry_b_hash: None,
            has_qc: true,
        },
    ];
    let acc = vec![
        AccountingDigestItem {
            slot: [0x01; 32],
            is_depth_zero: true,
            initial_allowance: 127,
            weight_units: 128,
        },
        AccountingDigestItem {
            slot: [0x04; 32],
            is_depth_zero: true,
            initial_allowance: 255,
            weight_units: 512,
        },
    ];

    let (b1, l1, a1, r1) = compute_snapshot_digests(&network_id, epoch_id, &slots, &acc);
    let mut rev_slots = slots.clone();
    rev_slots.reverse();
    let mut rev_acc = acc.clone();
    rev_acc.reverse();
    let (b2, l2, a2, r2) = compute_snapshot_digests(&network_id, epoch_id, &rev_slots, &rev_acc);

    assert_eq!(b1, b2);
    assert_eq!(l1, l2);
    assert_eq!(a1, a2);
    assert_eq!(r1, r2);
    assert_eq!(r1, compute_snapshot_root(&network_id, epoch_id, &l1, &a1));

    let mut modified_slots = slots;
    modified_slots[1].branch_allowance = 125;
    let (b3, l3, a3, r3) = compute_snapshot_digests(&network_id, epoch_id, &modified_slots, &acc);
    assert_ne!(b3[0x42], b1[0x42]);
    assert_eq!(b3[0x00], b1[0x00]);
    assert_eq!(a3, a1);
    assert_ne!(l3, l1);
    assert_ne!(r3, r1);
}

#[test]
fn kat_05a_delegation_cert_141b_and_share_cap() {
    let root_stamp_sk = det_key(99);
    let home_cell_id = [0x77; 32];
    let base_sk = Scalar::from(123456789u64);
    let base_pub = (base_sk * RISTRETTO_BASEPOINT_POINT).compress().to_bytes();
    let epoch_month = encode_epoch_month(2026, 12).unwrap();

    let cert = DelegationCert::create_signed(
        home_cell_id,
        3,
        10,
        epoch_month,
        epoch_month + 2,
        2_500,
        base_pub,
        &root_stamp_sk,
    )
    .unwrap();
    let cert_bytes = cert.to_bytes().unwrap();
    assert_eq!(cert_bytes.len(), 141);
    assert_eq!(DelegationCert::from_bytes(&cert_bytes).unwrap(), cert);
    cert.verify_with_root_key(&root_stamp_sk.verifying_key().to_bytes())
        .unwrap();

    assert_eq!(
        DelegationCert::create_signed(
            home_cell_id,
            3,
            10,
            epoch_month,
            epoch_month,
            2_501,
            base_pub,
            &root_stamp_sk,
        ),
        Err(HmnnWireError::InvalidStamp(
            "DelegationCert server_share_bps must be in 1..=2500"
        ))
    );
}

#[test]
fn kat_05b_blind_stamp_key_tweaking_and_foreign_create_rejected() {
    let mut rng = StdRng::seed_from_u64(0xCAFE_BABE);
    let root_stamp_sk = det_key(99);
    let root_stamp_pub = root_stamp_sk.verifying_key().to_bytes();
    let home_cell_id = [0x77; 32];
    let target_cell_id = [0x88; 32];
    let base_sk = Scalar::from(123456789u64);
    let base_pub = (base_sk * RISTRETTO_BASEPOINT_POINT).compress().to_bytes();
    let epoch_month = encode_epoch_month(2026, 12).unwrap();
    let now_utc = ymd_first_utc_secs(2026, 12).unwrap() + 86_400 * 14;

    let cert = DelegationCert::create_signed(
        home_cell_id,
        3,
        10,
        epoch_month,
        epoch_month + 2,
        2_500,
        base_pub,
        &root_stamp_sk,
    )
    .unwrap();
    let req = build_sample_root_batch(home_cell_id);
    let bundle_root = req.bundle_root().unwrap();

    let (commitments, nonces) =
        issuer_start_blind_session(&mut rng, StampPurpose::Create, epoch_month, 128);
    let p_attr = derive_tweaked_pubkey(&base_pub, StampPurpose::Create, epoch_month, 128).unwrap();
    let x_attr = derive_tweaked_secret(&base_sk, StampPurpose::Create, epoch_month, 128);
    assert_eq!(x_attr * RISTRETTO_BASEPOINT_POINT, p_attr);

    let msg_h = compute_stamp_message(
        &home_cell_id,
        &bundle_root,
        StampPurpose::Create,
        epoch_month,
        128,
    );
    let (blind_req, blind_state) =
        client_blind_message(&mut rng, &commitments, p_attr, msg_h).unwrap();
    let blind_resp = issuer_sign_blinded_clause(&mut rng, nonces, &x_attr, &blind_req).unwrap();
    let cell_stamp = client_unblind_stamp(&blind_state, &blind_resp).unwrap();
    assert_eq!(cell_stamp.len(), 96);

    let attachment = StampAttachment {
        purpose: StampPurpose::Create,
        epoch_month,
        weight_class: 128,
        cert,
        cell_stamp,
    };
    let home_dir_entry = AlliedCellEntry {
        cell_id: home_cell_id,
        root_stamp_pub,
        status: CellStatus::Active,
        tier_flags: 0,
        min_cert_seq: 1,
    };
    attachment
        .verify(&home_cell_id, &bundle_root, &home_dir_entry, now_utc)
        .unwrap();

    assert_eq!(
        attachment.verify(&target_cell_id, &bundle_root, &home_dir_entry, now_utc),
        Err(HmnnWireError::InvalidStamp(
            "CREATE stamp must be issued by target home cell"
        ))
    );
}

#[test]
fn kat_05c_peer_envelope_digest_and_nonzero_pow_rejected() {
    let peer_sk = det_key(50);
    let peer_pub = peer_sk.verifying_key().to_bytes();
    let now_utc = ymd_first_utc_secs(2026, 12).unwrap() + 86_400 * 14;
    let nonce = [0xAB; 16];
    let body = b"binary-body";
    let (pub_hex, ts_str, nonce_hex, sig_hex) =
        sign_peer_envelope(&peer_sk, "POST", "/v1/lock", now_utc, &nonce, body);
    assert_eq!(pub_hex, hex::encode(peer_pub));
    assert_eq!(ts_str, now_utc.to_string());
    let mut sig_bytes = [0u8; 64];
    hex::decode_to_slice(&sig_hex, &mut sig_bytes).unwrap();
    verify_peer_envelope(&peer_pub, "POST", "/v1/lock", now_utc, &nonce_hex, body, &sig_bytes)
        .unwrap();

    let mut bad_req = build_sample_root_batch([0x77; 32]);
    bad_req.items[0].lock_entry.pow_nonce = 1;
    assert_eq!(bad_req.validate(), Err(HmnnWireError::NonZeroPowNonce(1)));
}
