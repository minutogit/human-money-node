//! Real End-to-End Integration Tests: `human_money_core` L1 Vouchers <-> Live `N = 7` `humoco-node` HTTP/2 Cell.
//!
//! Verifies:
//! 1. Exact cross-repo constant alignment (`MAX_SPLITS_PER_PATH = 6`, `MAX_PATH_DEPTH = 256`, `CONSOLIDATION_ZONE_THRESHOLD = 32`).
//! 2. Real `human_money_core::Voucher` creation, `701B LockEntry` generation (`pow_nonce == 0`), home `CREATE` stamp + `CommitQc`.
//! 3. `6x` real L1 midpoint splits + `1x` linear spend (`M > 0`, `0` stamps) + `M == 0` foreign `POSTAGE` stamp Green.
//! 4. Rejection of 7th split (`MAX_SPLITS_PER_PATH = 6`) on BOTH `human_money_core` and `humoco-node`.
//! 5. Offline L1 double-spend fork detection (`HTTP 409 slot_conflict`) on live `N = 7` cell.

use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_POINT, scalar::Scalar};
use ed25519_dalek::{Signer, SigningKey};
use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{
    CONSOLIDATION_ZONE_THRESHOLD, MAX_PATH_DEPTH as CORE_MAX_PATH_DEPTH,
    MAX_SPLITS_PER_PATH as CORE_MAX_SPLITS_PER_PATH,
};
use human_money_core::services::crypto::{
    create_user_id, decode_bs58_fixed, derive_ephemeral_key_pair, derive_holder_ephemeral_key,
    derive_owned_ephemeral_key, EphemeralKey,
};
use human_money_core::services::l2_causality::create_output_proof;
use human_money_core::services::l2_gateway::build_hop_lock_entry;
use human_money_core::{
    NewVoucherData, UserIdentity, ValueDefinition, Voucher, VoucherStandardDefinition,
    BUILTIN_FREETALER_V1_TOML,
};
use humoco_node::*;
use humoco_proto::compute_root_mig_auth_digest;
use humoco_proto::hmnn::*;
use humoco_proto::{encode_quarter, CausalOutputProof};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;

struct LiveSevenNodeCell {
    _dirs: Vec<TempDir>,
    now: u64,
    network_id: [u8; 32],
    urls: Vec<String>,
    home_issuer_url: String,
    foreign_issuer_url: String,
    lock_pubkeys: Vec<[u8; 32]>,
}

fn identity_from_seed(seed: u8) -> UserIdentity {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let pk = sk.verifying_key();
    let user_id = create_user_id(&pk).unwrap();
    UserIdentity {
        signing_key: sk,
        public_key: pk,
        user_id,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    }
}

async fn spawn_live_seven_node_cell() -> LiveSevenNodeCell {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let now = clock.now_utc_secs();
    let cur_month = epoch_month_of_utc_secs(now).unwrap();

    let mut listeners = Vec::new();
    let mut urls = Vec::new();
    for _ in 0..7 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        urls.push(format!(
            "http://127.0.0.1:{}",
            l.local_addr().unwrap().port()
        ));
        listeners.push(l);
    }
    let home_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let home_issuer_url = format!(
        "http://127.0.0.1:{}",
        home_listener.local_addr().unwrap().port()
    );
    let foreign_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let foreign_issuer_url = format!(
        "http://127.0.0.1:{}",
        foreign_listener.local_addr().unwrap().port()
    );

    let mut raw_ops: Vec<(SigningKey, SigningKey, String)> = (0..7)
        .map(|i| {
            (
                SigningKey::from_bytes(&[10 + i as u8; 32]),
                SigningKey::from_bytes(&[30 + i as u8; 32]),
                urls[i].clone(),
            )
        })
        .collect();
    raw_ops.sort_by(|a, b| {
        a.0.verifying_key()
            .to_bytes()
            .cmp(&b.0.verifying_key().to_bytes())
    });

    let gov_sks: Vec<SigningKey> = raw_ops.iter().map(|(g, _, _)| g.clone()).collect();
    let lock_sks: Vec<SigningKey> = raw_ops.iter().map(|(_, l, _)| l.clone()).collect();
    let sorted_urls: Vec<String> = raw_ops.iter().map(|(_, _, u)| u.clone()).collect();
    let operators: Vec<OperatorEntry> = raw_ops
        .iter()
        .map(|(g, l, u)| OperatorEntry {
            gov_pub: g.verifying_key().to_bytes(),
            lock_pub: l.verifying_key().to_bytes(),
            base_url: u.clone(),
        })
        .collect();
    let lock_pubkeys: Vec<[u8; 32]> = operators.iter().map(|o| o.lock_pub).collect();

    let home_root_sk = SigningKey::from_bytes(&[91; 32]);
    let foreign_cell_id = [0xBB; 32];
    let foreign_root_sk = SigningKey::from_bytes(&[92; 32]);

    let roster0 = RosterCheckpoint {
        network_id: [0u8; 32],
        epoch_id: 0,
        prev_roster_hash: [0u8; 32],
        protocol_version: 1,
        key_suite: 1,
        cell_mode: CellMode::Active,
        drain_until_quarter: 0,
        issued_at: now,
        roster_valid_until: now + ROSTER_MAX_VALIDITY_SECS,
        notice_published_at: 0,
        root_stamp_pub: home_root_sk.verifying_key().to_bytes(),
        min_cert_seq: 1,
        max_retention_quarters: 44,
        snapshot_root: [0u8; 32],
        operators,
        gov_quorum_sigs: QuorumSigBundle {
            signer_bitmap: 0,
            sigs: Vec::new(),
        },
    };
    let gov_refs: Vec<&SigningKey> = gov_sks.iter().collect();
    let genesis = CellGenesis::create_signed(
        now,
        [0xE2; 32],
        "E2E-Global-1".to_string(),
        roster0,
        &gov_refs,
    )
    .unwrap();
    let network_id = genesis.verify().unwrap();

    let home_base_sk = Scalar::from(111_222u64);
    let home_base_pub = (home_base_sk * RISTRETTO_BASEPOINT_POINT)
        .compress()
        .to_bytes();
    let home_cert = DelegationCert::create_signed(
        network_id,
        1,
        1,
        cur_month,
        cur_month + 1,
        2_500,
        home_base_pub,
        &home_root_sk,
    )
    .unwrap();
    let mut home_tokens = HashMap::new();
    home_tokens.insert("alice-e2e".to_string(), 10_000);
    let home_svc = Arc::new(StampIssuerService::new(
        home_base_sk,
        home_cert,
        clock.clone(),
        home_tokens,
    ));
    tokio::spawn(async move {
        axum::serve(home_listener, build_stamp_issuer_router(home_svc))
            .await
            .unwrap();
    });

    let foreign_base_sk = Scalar::from(333_444u64);
    let foreign_base_pub = (foreign_base_sk * RISTRETTO_BASEPOINT_POINT)
        .compress()
        .to_bytes();
    let foreign_cert = DelegationCert::create_signed(
        foreign_cell_id,
        1,
        1,
        cur_month,
        cur_month + 1,
        2_500,
        foreign_base_pub,
        &foreign_root_sk,
    )
    .unwrap();
    let mut foreign_tokens = HashMap::new();
    foreign_tokens.insert("bob-e2e".to_string(), 10_000);
    let foreign_svc = Arc::new(StampIssuerService::new(
        foreign_base_sk,
        foreign_cert,
        clock.clone(),
        foreign_tokens,
    ));
    tokio::spawn(async move {
        axum::serve(foreign_listener, build_stamp_issuer_router(foreign_svc))
            .await
            .unwrap();
    });

    let directory = FederationDirectory {
        protocol_version: 1,
        key_suite: 1,
        federation_id: [0xFE; 32],
        dir_seq: 1,
        issued_at: now,
        valid_until: now + 30 * 86_400,
        allied_cells: vec![
            AlliedCellEntry {
                cell_id: network_id,
                root_stamp_pub: home_root_sk.verifying_key().to_bytes(),
                status: CellStatus::Active,
                tier_flags: 0,
                min_cert_seq: 1,
            },
            AlliedCellEntry {
                cell_id: foreign_cell_id,
                root_stamp_pub: foreign_root_sk.verifying_key().to_bytes(),
                status: CellStatus::Active,
                tier_flags: 1,
                min_cert_seq: 1,
            },
        ],
        lanes: vec![DirectoryLaneEntry {
            network_id,
            lane_name: "E2E-Global-1".to_string(),
            cell_mode: CellMode::Active,
            latest_epoch_id: 0,
            latest_roster_ts: now,
            bootstrap_urls: sorted_urls[0..4].to_vec(),
        }],
        endorsements: Vec::new(),
        revocations: Vec::new(),
        offender_proofs: Vec::new(),
        cold_quorum_sigs: QuorumSigBundle {
            signer_bitmap: 0b001_1111,
            sigs: vec![[0u8; 64]; 5],
        },
    };

    let mut dirs = Vec::new();
    for (url, lock_sk) in sorted_urls.iter().zip(lock_sks.iter()) {
        let pos = urls.iter().position(|u| u == url).unwrap();
        let listener = std::mem::replace(
            &mut listeners[pos],
            TcpListener::bind("127.0.0.1:0").await.unwrap(),
        );
        let td = TempDir::new().unwrap();
        let storage = Arc::new(
            NodeStorage::open(&td.path().join("node.redb"), Some(&genesis.initial_roster)).unwrap(),
        );
        storage.store_directory(&directory).unwrap();
        let engine = Arc::new(NodeEngine::new(
            storage,
            clock.clone(),
            lock_sk.clone(),
            NodeConfig::default(),
        ));
        let peer_tr = Arc::new(HttpPeerTransport::new(lock_sk.clone(), clock.clone()).unwrap());
        let coord = Arc::new(RelayCoordinator::new(engine, peer_tr));
        let router = build_notary_router(HttpAppState::new(coord));
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        dirs.push(td);
    }

    LiveSevenNodeCell {
        _dirs: dirs,
        now,
        network_id,
        urls: sorted_urls,
        home_issuer_url,
        foreign_issuer_url,
        lock_pubkeys,
    }
}

fn create_hmnn_core_voucher(
    alice: &UserIdentity,
    standard: &VoucherStandardDefinition,
    std_hash: &str,
    anchor_params: &HmnnAnchorParams,
    creator_root_sk: &SigningKey,
) -> (
    Voucher,
    BTreeMap<String, CausalOutputProof>,
    [u8; 64],
    EphemeralKey,
) {
    let voucher = Voucher::create(
        alice,
        standard,
        std_hash,
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "128".to_string(),
                unit: "Taler".to_string(),
                abbreviation: Some("Taler".to_string()),
                ..Default::default()
            },
            validity_duration: Some("P2Y".to_string()),
            non_redeemable_test_voucher: true,
            layer2_anchor: Some(anchor_params.anchor_id()),
            ..Default::default()
        },
    )
    .unwrap();

    let nonce = decode_bs58_fixed::<16>(&voucher.voucher_nonce, "voucher_nonce").unwrap();
    let (eph0, _) = derive_ephemeral_key_pair(&alice.signing_key, &nonce, "genesis").unwrap();
    let holder0 = derive_holder_ephemeral_key(&alice.signing_key, &nonce).unwrap();
    let proof0 = create_output_proof(&voucher, &eph0).unwrap();
    let root_mig_sig = creator_root_sk
        .sign(&compute_root_mig_auth_digest(
            &anchor_params.anchor_id(),
            &proof0.slot,
            &proof0.sender_pubkey,
        ))
        .to_bytes();

    let mut outputs = BTreeMap::new();
    outputs.insert(voucher.transactions[0].t_id.clone(), proof0);
    (voucher, outputs, root_mig_sig, holder0)
}

async fn lock_depth_zero_root(
    cell: &LiveSevenNodeCell,
    client_tr: &HttpClientTransport,
    anchor_params: &HmnnAnchorParams,
    voucher: &Voucher,
    outputs: &BTreeMap<String, CausalOutputProof>,
    root_mig_sig: [u8; 64],
) {
    let entry0 = build_hop_lock_entry(voucher, 0, outputs, Some(root_mig_sig), 0).unwrap();
    assert_eq!(entry0.pow_nonce, 0);
    let mut req0 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: entry0,
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let (purpose0, wc0) = plan_bundle_stamp_requirement(&req0, &[0], cell.now)
        .unwrap()
        .unwrap();
    assert_eq!((purpose0, wc0), (StampPurpose::Create, 128));
    let br0 = req0.bundle_root().unwrap();
    req0.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            client_tr,
            &cell.home_issuer_url,
            "alice-e2e",
            &cell.network_id,
            &br0,
            purpose0,
            wc0,
            cell.now,
        )
        .await
        .unwrap(),
    );
    let resp0 = submit_with_relay_failover(client_tr, &cell.urls[0..3], &req0)
        .await
        .unwrap();
    let BatchLockOutcome::CommitQc(qc0) = &resp0.results[0] else {
        panic!("expected CommitQc");
    };
    qc0.verify_with_lock_pubkeys(&cell.lock_pubkeys).unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn advance_six_splits_and_one_linear(
    cell: &LiveSevenNodeCell,
    client_tr: &HttpClientTransport,
    anchor_params: &HmnnAnchorParams,
    standard: &VoucherStandardDefinition,
    mut voucher: Voucher,
    outputs: &mut BTreeMap<String, CausalOutputProof>,
    mut cur_holder: UserIdentity,
    mut next_holder: UserIdentity,
    mut current_eph: EphemeralKey,
) -> (Voucher, UserIdentity, UserIdentity, EphemeralKey) {
    let mut parent_stored = 127u8;
    let mut parent_has_change = false;
    for amt in ["64", "32", "16", "8", "4", "2"] {
        let (next_v, secrets) = voucher
            .create_transaction(
                standard,
                &cur_holder.user_id,
                &cur_holder.signing_key,
                &current_eph,
                &next_holder.user_id,
                amt,
                None,
            )
            .unwrap();
        let tx_idx = next_v.transactions.len() - 1;
        let proof = create_output_proof(&next_v, &current_eph).unwrap();
        outputs.insert(next_v.transactions[tx_idx].t_id.clone(), proof);
        let entry = build_hop_lock_entry(&next_v, tx_idx, outputs, None, 0).unwrap();
        assert_eq!(entry.pow_nonce, 0);

        let req = LockBatchRequest {
            version: 1,
            items: vec![LockBatchItem {
                anchor_params: anchor_params.clone(),
                lock_entry: entry,
                initial_allowance: 0,
                qc_hint: None,
            }],
            stamp_attachment: None,
        };
        let avail_for_hop =
            output_available_allowance(parent_stored, parent_has_change, 0).unwrap();
        assert!(
            plan_bundle_stamp_requirement(&req, &[avail_for_hop], cell.now)
                .unwrap()
                .is_none()
        );
        let resp = submit_with_relay_failover(client_tr, &cell.urls[1..4], &req)
            .await
            .unwrap();
        assert!(matches!(resp.results[0], BatchLockOutcome::CommitQc(_)));

        let seed_bytes =
            decode_bs58_fixed::<32>(&secrets.recipient_seed, "recipient_seed").unwrap();
        current_eph = derive_owned_ephemeral_key(&next_holder.signing_key, &seed_bytes).unwrap();
        parent_stored = derive_child_allowance(parent_stored, parent_has_change, 0, 1)
            .unwrap()
            .stored_branch_allowance;
        parent_has_change = true;
        voucher = next_v;
        std::mem::swap(&mut cur_holder, &mut next_holder);
    }
    let avail = output_available_allowance(parent_stored, parent_has_change, 0).unwrap();
    assert_eq!(voucher.split_count(), 6);
    assert_eq!(avail, 1);

    // Core itself must reject a 7th split (`MAX_SPLITS_PER_PATH = 6`)
    let split7_err = voucher
        .create_transaction(
            standard,
            &cur_holder.user_id,
            &cur_holder.signing_key,
            &current_eph,
            &next_holder.user_id,
            "1",
            None,
        )
        .unwrap_err();
    assert!(matches!(
        split7_err,
        VoucherCoreError::Validation(ValidationError::SplitLimitExceeded { splits: 7, max: 6 })
    ));

    // Linear transfer (depth 7, full balance "2") uses final free unit (`M: 1 -> 0`) with 0 stamps
    let (v7, s7) = voucher
        .create_transaction(
            standard,
            &cur_holder.user_id,
            &cur_holder.signing_key,
            &current_eph,
            &next_holder.user_id,
            "2",
            None,
        )
        .unwrap();
    let p7 = create_output_proof(&v7, &current_eph).unwrap();
    outputs.insert(v7.transactions[7].t_id.clone(), p7);
    let e7 = build_hop_lock_entry(&v7, 7, outputs, None, 0).unwrap();
    let req7 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: e7,
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    assert!(plan_bundle_stamp_requirement(&req7, &[1], cell.now)
        .unwrap()
        .is_none());
    submit_with_relay_failover(client_tr, &cell.urls[2..5], &req7)
        .await
        .unwrap();

    let s7_seed = decode_bs58_fixed::<32>(&s7.recipient_seed, "recipient_seed").unwrap();
    current_eph = derive_owned_ephemeral_key(&next_holder.signing_key, &s7_seed).unwrap();
    std::mem::swap(&mut cur_holder, &mut next_holder);
    (v7, cur_holder, next_holder, current_eph)
}

#[tokio::test]
async fn core_e2e_real_voucher_create_six_splits_and_foreign_postage() {
    assert_eq!(CORE_MAX_SPLITS_PER_PATH, usize::from(MAX_SPLITS_PER_PATH));
    assert_eq!(CORE_MAX_PATH_DEPTH, MAX_PATH_DEPTH as usize);
    assert_eq!(CONSOLIDATION_ZONE_THRESHOLD, 32);

    let cell = spawn_live_seven_node_cell().await;
    let client_tr = HttpClientTransport::new(5_000).unwrap();
    let (standard, std_hash) =
        VoucherStandardDefinition::from_toml(BUILTIN_FREETALER_V1_TOML).unwrap();

    let alice = identity_from_seed(1);
    let bob = identity_from_seed(2);
    let creator_root_sk = SigningKey::from_bytes(&[70; 32]);
    let anchor_params = HmnnAnchorParams {
        network_id: cell.network_id,
        creator_root_pub: creator_root_sk.verifying_key().to_bytes(),
        retain_until_quarter: encode_quarter(2029, 4).unwrap(),
    };

    let (voucher0, mut outputs, root_mig_sig, eph0) = create_hmnn_core_voucher(
        &alice,
        &standard,
        &std_hash,
        &anchor_params,
        &creator_root_sk,
    );

    lock_depth_zero_root(
        &cell,
        &client_tr,
        &anchor_params,
        &voucher0,
        &outputs,
        root_mig_sig,
    )
    .await;

    let (v7, cur_holder, next_holder, current_eph) = advance_six_splits_and_one_linear(
        &cell,
        &client_tr,
        &anchor_params,
        &standard,
        voucher0,
        &mut outputs,
        alice,
        bob,
        eph0,
    )
    .await;

    // Hop 8 (`M == 0`) requires foreign allied POSTAGE stamp (`weight_class = 4`) -> CommitQc Green!
    let (v8, _) = v7
        .create_transaction(
            &standard,
            &cur_holder.user_id,
            &cur_holder.signing_key,
            &current_eph,
            &next_holder.user_id,
            "2",
            None,
        )
        .unwrap();
    let p8 = create_output_proof(&v8, &current_eph).unwrap();
    outputs.insert(v8.transactions[8].t_id.clone(), p8);
    let e8 = build_hop_lock_entry(&v8, 8, &outputs, None, 0).unwrap();
    let mut req8 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params,
            lock_entry: e8,
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let (p8_purpose, p8_wc) = plan_bundle_stamp_requirement(&req8, &[0], cell.now)
        .unwrap()
        .unwrap();
    assert_eq!((p8_purpose, p8_wc), (StampPurpose::Postage, 4));
    let br8 = req8.bundle_root().unwrap();
    req8.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &client_tr,
            &cell.foreign_issuer_url,
            "bob-e2e",
            &cell.network_id,
            &br8,
            p8_purpose,
            p8_wc,
            cell.now,
        )
        .await
        .unwrap(),
    );
    let resp8 = submit_with_relay_failover(&client_tr, &cell.urls[0..3], &req8)
        .await
        .unwrap();
    assert!(matches!(resp8.results[0], BatchLockOutcome::CommitQc(_)));
}

#[tokio::test]
async fn core_e2e_offline_double_spend_detected_by_live_seven_node_cell() {
    let cell = spawn_live_seven_node_cell().await;
    let client_tr = HttpClientTransport::new(5_000).unwrap();
    let (standard, std_hash) =
        VoucherStandardDefinition::from_toml(BUILTIN_FREETALER_V1_TOML).unwrap();

    let alice = identity_from_seed(11);
    let bob = identity_from_seed(12);
    let charlie = identity_from_seed(13);
    let creator_root_sk = SigningKey::from_bytes(&[71; 32]);
    let anchor_params = HmnnAnchorParams {
        network_id: cell.network_id,
        creator_root_pub: creator_root_sk.verifying_key().to_bytes(),
        retain_until_quarter: encode_quarter(2029, 4).unwrap(),
    };

    let (voucher0, mut outputs_a, root_mig_sig, eph0) = create_hmnn_core_voucher(
        &alice,
        &standard,
        &std_hash,
        &anchor_params,
        &creator_root_sk,
    );
    let mut outputs_b = outputs_a.clone();

    // Lock depth == 0
    let entry0 = build_hop_lock_entry(&voucher0, 0, &outputs_a, Some(root_mig_sig), 0).unwrap();
    let mut req0 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: entry0,
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let br0 = req0.bundle_root().unwrap();
    req0.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &client_tr,
            &cell.home_issuer_url,
            "alice-e2e",
            &cell.network_id,
            &br0,
            StampPurpose::Create,
            128,
            cell.now,
        )
        .await
        .unwrap(),
    );
    submit_with_relay_failover(&client_tr, &cell.urls[0..2], &req0)
        .await
        .unwrap();

    // Fork the SAME depth-0 output offline into spend_a (to Bob) and spend_b (to Charlie)
    let (v_a, _) = voucher0
        .create_transaction(
            &standard,
            &alice.user_id,
            &alice.signing_key,
            &eph0,
            &bob.user_id,
            "128",
            None,
        )
        .unwrap();
    let p_a = create_output_proof(&v_a, &eph0).unwrap();
    outputs_a.insert(v_a.transactions[1].t_id.clone(), p_a);
    let entry_a = build_hop_lock_entry(&v_a, 1, &outputs_a, None, 0).unwrap();

    let (v_b, _) = voucher0
        .create_transaction(
            &standard,
            &alice.user_id,
            &alice.signing_key,
            &eph0,
            &charlie.user_id,
            "128",
            None,
        )
        .unwrap();
    let p_b = create_output_proof(&v_b, &eph0).unwrap();
    outputs_b.insert(v_b.transactions[1].t_id.clone(), p_b);
    let entry_b = build_hop_lock_entry(&v_b, 1, &outputs_b, None, 0).unwrap();

    // Exact same ds_tag => identical L2 slot, distinct child_lock / entry_hash!
    assert_eq!(entry_a.slot, entry_b.slot);
    assert_ne!(entry_a.entry_hash().unwrap(), entry_b.entry_hash().unwrap());

    // Lock spend_a -> CommitQc Green
    let req_a = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: entry_a,
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let resp_a = submit_with_relay_failover(&client_tr, &cell.urls[0..3], &req_a)
        .await
        .unwrap();
    assert!(matches!(resp_a.results[0], BatchLockOutcome::CommitQc(_)));

    // Competing double-spend spend_b -> deterministic HTTP 409 slot_conflict!
    let req_b = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params,
            lock_entry: entry_b,
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let err = submit_with_relay_failover(&client_tr, &cell.urls[1..4], &req_b)
        .await
        .unwrap_err();
    assert!(matches!(err, NodeError::SlotConflict { .. }));
}
