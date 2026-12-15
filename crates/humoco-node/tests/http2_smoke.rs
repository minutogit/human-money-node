//! Real loopback HTTP/2 axum server smoke tests verifying all 10 blind notary routes
//! + separate `POST /v1/stamp/challenge` & `POST /v1/stamp/issue` over TCP (`SPEC.md` §6.3 & §6.5).

use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_POINT, scalar::Scalar};
use ed25519_dalek::{Signer, SigningKey};
use humoco_node::*;
use humoco_proto::hmnn::*;
use humoco_proto::{
    compute_root_mig_auth_digest, derive_slot, encode_quarter, hash_encrypted_payload,
    hash_pubkey_sha3, CausalOutputProof, LockEntry, HOP_ENCRYPTED_PAYLOAD_LEN,
};
use std::collections::HashMap;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;

struct LiveLoopbackCell {
    _dirs: Vec<TempDir>,
    clock: Arc<dyn Clock>,
    now: u64,
    network_id: [u8; 32],
    urls: Vec<String>,
    issuer_url: String,
    lock_sks: Vec<SigningKey>,
    engines: Vec<Arc<NodeEngine>>,
}

async fn spawn_loopback_cell() -> LiveLoopbackCell {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let now = clock.now_utc_secs();
    let cur_month = epoch_month_of_utc_secs(now).unwrap();

    let mut listeners = Vec::new();
    let mut urls = Vec::new();
    for _ in 0..4 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        urls.push(format!(
            "http://127.0.0.1:{}",
            l.local_addr().unwrap().port()
        ));
        listeners.push(l);
    }
    let issuer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer_url = format!(
        "http://127.0.0.1:{}",
        issuer_listener.local_addr().unwrap().port()
    );

    let mut raw_ops: Vec<(SigningKey, SigningKey, String)> = (0..4)
        .map(|i| {
            (
                SigningKey::from_bytes(&[40 + i as u8; 32]),
                SigningKey::from_bytes(&[60 + i as u8; 32]),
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

    let root_stamp_sk = SigningKey::from_bytes(&[95; 32]);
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
        root_stamp_pub: root_stamp_sk.verifying_key().to_bytes(),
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
        [0x77; 32],
        "Loopback-Cell".to_string(),
        roster0,
        &gov_refs,
    )
    .unwrap();
    let network_id = genesis.verify().unwrap();

    let base_sk = Scalar::from(424_242u64);
    let base_pub = (base_sk * RISTRETTO_BASEPOINT_POINT).compress().to_bytes();
    let cert = DelegationCert::create_signed(
        network_id,
        1,
        1,
        cur_month,
        cur_month + 1,
        2_500,
        base_pub,
        &root_stamp_sk,
    )
    .unwrap();
    let mut tokens = HashMap::new();
    tokens.insert("loopback-token".to_string(), 10_000);
    let issuer_svc = Arc::new(StampIssuerService::new(
        base_sk,
        cert,
        clock.clone(),
        tokens,
    ));
    tokio::spawn(async move {
        axum::serve(issuer_listener, build_stamp_issuer_router(issuer_svc))
            .await
            .unwrap();
    });

    let directory = FederationDirectory {
        protocol_version: 1,
        key_suite: 1,
        federation_id: [0xDD; 32],
        dir_seq: 1,
        issued_at: now,
        valid_until: now + 30 * 86_400,
        allied_cells: vec![AlliedCellEntry {
            cell_id: network_id,
            root_stamp_pub: root_stamp_sk.verifying_key().to_bytes(),
            status: CellStatus::Active,
            tier_flags: 0,
            min_cert_seq: 1,
        }],
        lanes: vec![DirectoryLaneEntry {
            network_id,
            lane_name: "Loopback-Cell".to_string(),
            cell_mode: CellMode::Active,
            latest_epoch_id: 0,
            latest_roster_ts: now,
            bootstrap_urls: sorted_urls.clone(),
        }],
        endorsements: Vec::new(),
        revocations: Vec::new(),
        offender_proofs: Vec::new(),
        cold_quorum_sigs: QuorumSigBundle {
            signer_bitmap: 0b111,
            sigs: vec![[0u8; 64]; 3],
        },
    };

    let mut dirs = Vec::new();
    let mut engines = Vec::new();
    for (url, lock_sk) in sorted_urls.iter().zip(lock_sks.iter()) {
        let pos = urls.iter().position(|u| u == url).unwrap();
        let listener = std::mem::replace(
            &mut listeners[pos],
            TcpListener::bind("127.0.0.1:0").await.unwrap(),
        );
        let td = TempDir::new().unwrap();
        let storage = Arc::new(
            NodeStorage::open(&td.path().join("db.redb"), Some(&genesis.initial_roster)).unwrap(),
        );
        storage.store_directory(&directory).unwrap();
        let engine = Arc::new(NodeEngine::new(
            storage,
            clock.clone(),
            lock_sk.clone(),
            NodeConfig::default(),
        ));
        let peer_tr = Arc::new(HttpPeerTransport::new(lock_sk.clone(), clock.clone()).unwrap());
        let coord = Arc::new(RelayCoordinator::new(engine.clone(), peer_tr));
        let router = build_notary_router(HttpAppState::new(coord));
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        dirs.push(td);
        engines.push(engine);
    }

    LiveLoopbackCell {
        _dirs: dirs,
        clock,
        now,
        network_id,
        urls: sorted_urls,
        issuer_url,
        lock_sks,
        engines,
    }
}

fn build_root_req(network_id: [u8; 32], seed: u8) -> ([u8; 32], LockBatchRequest) {
    let creator_sk = SigningKey::from_bytes(&[seed; 32]);
    let sender_sk = SigningKey::from_bytes(&[seed + 1; 32]);
    let sender_pub = sender_sk.verifying_key().to_bytes();
    let recv_hash = hash_pubkey_sha3(&[seed + 2; 32]);
    let anchor_params = HmnnAnchorParams {
        network_id,
        creator_root_pub: creator_sk.verifying_key().to_bytes(),
        retain_until_quarter: encode_quarter(2028, 4).unwrap(),
    };
    let anchor_id = anchor_params.anchor_id();
    let slot0 = derive_slot(&anchor_id, &[seed + 3; 32]);
    let payload = [0x55; HOP_ENCRYPTED_PAYLOAD_LEN];
    let mut proof0 = CausalOutputProof {
        anchor_id,
        slot: slot0,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: [seed + 3; 32],
        sender_pubkey: sender_pub,
        receiver_pubkey_hash: recv_hash,
        change_pubkey_hash: None,
        encrypted_payload_hash: hash_encrypted_payload(&payload),
        causal_sig: [0u8; 64],
    };
    proof0.causal_sig = sender_sk.sign(&proof0.digest().unwrap()).to_bytes();
    let root_mig_sig = creator_sk
        .sign(&compute_root_mig_auth_digest(
            &anchor_id,
            &slot0,
            &sender_pub,
        ))
        .to_bytes();
    let entry0 = LockEntry {
        slot: slot0,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: [seed + 3; 32],
        sender_pubkey: sender_pub,
        receiver_pubkey_hash: recv_hash,
        change_pubkey_hash: None,
        causal_sig: proof0.causal_sig,
        root_mig_sig: Some(root_mig_sig),
        encrypted_payload: payload,
        pow_nonce: 0,
    };
    (
        anchor_id,
        LockBatchRequest {
            version: 1,
            items: vec![LockBatchItem {
                anchor_params,
                lock_entry: entry0,
                initial_allowance: 127,
                qc_hint: None,
            }],
            stamp_attachment: None,
        },
    )
}

#[tokio::test]
async fn live_tcp_client_routes_and_stamp_issue() {
    let cell = spawn_loopback_cell().await;
    let client_tr = HttpClientTransport::new(5_000).unwrap();
    let chain = client_tr.get_roster_chain(&cell.urls[0], 0).await.unwrap();
    assert_eq!(chain.checkpoints.len(), 1);
    assert_eq!(chain.network_id, cell.network_id);

    let (anchor_id, mut req0) = build_root_req(cell.network_id, 1);
    let br0 = req0.bundle_root().unwrap();
    req0.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &client_tr,
            &cell.issuer_url,
            "loopback-token",
            &cell.network_id,
            &br0,
            StampPurpose::Create,
            128,
            cell.now,
        )
        .await
        .unwrap(),
    );
    let resp = submit_with_relay_failover(&client_tr, &cell.urls[0..2], &req0)
        .await
        .unwrap();
    assert!(matches!(resp.results[0], BatchLockOutcome::CommitQc(_)));

    let http = reqwest::Client::new();
    let lock_bytes = http
        .get(format!(
            "{}/v1/lock/{}",
            cell.urls[1],
            hex::encode(anchor_id)
        ))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let parsed = AnchorLocksResponse::from_bytes(&lock_bytes).unwrap();
    assert_eq!(parsed.slots.len(), 1);
    assert_eq!(parsed.slots[0].branch_allowance, 127);

    let dir_status = http
        .get(format!("{}/v1/directory", cell.urls[0]))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(dir_status, 200);

    let status_resp: NodeStatusResponse = http
        .get(format!("{}/v1/status", cell.urls[0]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status_resp.network_id, cell.network_id);
    assert_eq!(status_resp.active_slot_count, 1);

    let props_status = http
        .get(format!("{}/v1/governance/proposals", cell.urls[0]))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(props_status, 200);
}

#[tokio::test]
async fn live_tcp_s2s_delta_snapshot_pulse_and_auth_enforcement() {
    let cell = spawn_loopback_cell().await;
    let client_tr = HttpClientTransport::new(5_000).unwrap();
    let (_anchor_id, mut req0) = build_root_req(cell.network_id, 10);
    let br0 = req0.bundle_root().unwrap();
    req0.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &client_tr,
            &cell.issuer_url,
            "loopback-token",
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

    // Unauthenticated S2S delta call MUST fail closed with 403 UnauthorizedPeer
    let http = reqwest::Client::new();
    let unauth = http
        .get(format!("{}/v1/sync/delta?since_seq=0", cell.urls[1]))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 403);

    // Authenticated S2S endpoints via HttpPeerTransport
    let peer_tr = HttpPeerTransport::new(cell.lock_sks[0].clone(), cell.clock.clone()).unwrap();
    let delta_bytes = peer_tr.get_delta(&cell.urls[1], 0, 100).await.unwrap();
    let delta_page = DeltaPageResponse::from_bytes(&delta_bytes).unwrap();
    assert!(!delta_page.records.is_empty());

    let snap_bytes = peer_tr
        .get_snapshot(&cell.urls[1], 0, 0, None)
        .await
        .unwrap();
    let snap_page = SnapshotPageResponse::from_bytes(&snap_bytes).unwrap();
    assert_eq!(snap_page.records.len(), 1);

    let pulse = cell.engines[0].build_peer_pulse().unwrap();
    let pulse_resp = peer_tr.post_pulse(&cell.urls[1], &pulse).await.unwrap();
    assert_eq!(pulse_resp.epoch_id, 0);
}
