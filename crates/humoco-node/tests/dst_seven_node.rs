//! Deterministic 7-Node Simulation Testing (`N = 7, Q = 5`, `SPEC.md` §8.3).
//!
//! Uses `SimClock` (zero `thread::sleep`) and `tempfile::TempDir` RAII cleanup.

use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_POINT, scalar::Scalar};
use ed25519_dalek::{Signer, SigningKey};
use hmnn_wire::*;
use humoco_node::*;
use humoco_proto::{
    compute_root_mig_auth_digest, derive_slot, encode_quarter, hash_encrypted_payload,
    hash_pubkey_sha3, quarter_end_exclusive_secs, CausalOutputProof, LockEntry,
    HOP_ENCRYPTED_PAYLOAD_LEN,
};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tempfile::TempDir;

struct SimPeerTransport {
    nodes: Mutex<HashMap<String, Arc<NodeEngine>>>,
    partitioned_urls: Mutex<HashSet<String>>,
    /// Simulates a relay/peer that fails or times out (> 400ms client failover).
    offline_urls: Mutex<HashSet<String>>,
}

impl SimPeerTransport {
    fn new() -> Self {
        Self {
            nodes: Mutex::new(HashMap::new()),
            partitioned_urls: Mutex::new(HashSet::new()),
            offline_urls: Mutex::new(HashSet::new()),
        }
    }

    fn register(&self, url: String, engine: Arc<NodeEngine>) {
        self.nodes.lock().insert(url, engine);
    }

    fn set_partitioned(&self, url: &str, blocked: bool) {
        let mut set = self.partitioned_urls.lock();
        if blocked {
            set.insert(url.to_string());
        } else {
            set.remove(url);
        }
    }

    fn check_reachable(&self, url: &str) -> Result<Arc<NodeEngine>, NodeError> {
        if self.partitioned_urls.lock().contains(url) || self.offline_urls.lock().contains(url) {
            return Err(NodeError::Internal(format!("simulated timeout/partition to {url}")));
        }
        self.nodes
            .lock()
            .get(url)
            .cloned()
            .ok_or_else(|| NodeError::Internal(format!("unknown peer {url}")))
    }
}

impl PeerTransport for SimPeerTransport {
    fn post_lock<'a>(
        &'a self,
        peer_url: &'a str,
        raw_req: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move {
            let eng = self.check_reachable(peer_url)?;
            let req = LockBatchRequest::from_bytes(&raw_req)?;
            let resp = eng.process_lock_batch(&req, false)?;
            Ok(resp.to_bytes()?)
        })
    }

    fn get_delta<'a>(
        &'a self,
        peer_url: &'a str,
        since_seq: u64,
        limit: u16,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move {
            let eng = self.check_reachable(peer_url)?;
            let page = eng.query_delta_page(since_seq, usize::from(limit))?;
            Ok(page.to_bytes()?)
        })
    }

    fn get_snapshot<'a>(
        &'a self,
        peer_url: &'a str,
        epoch_id: u32,
        cursor: u64,
        bucket: Option<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move {
            let eng = self.check_reachable(peer_url)?;
            let page = eng.query_snapshot_page(epoch_id, cursor, bucket)?;
            Ok(page.to_bytes()?)
        })
    }

    fn post_pulse<'a>(
        &'a self,
        peer_url: &'a str,
        pulse: &'a PeerPulsePayload,
    ) -> BoxFuture<'a, Result<PeerPulsePayload, NodeError>> {
        Box::pin(async move {
            let eng = self.check_reachable(peer_url)?;
            eng.handle_peer_pulse(pulse)
        })
    }
}

#[allow(dead_code)]
struct DstCellCluster {
    _dirs: Vec<TempDir>,
    clock: Arc<SimClock>,
    network_id: [u8; 32],
    genesis: CellGenesis,
    gov_sks: Vec<SigningKey>,
    lock_sks: Vec<SigningKey>,
    root_stamp_sk: SigningKey,
    urls: Vec<String>,
    engines: Vec<Arc<NodeEngine>>,
    coordinators: Vec<Arc<RelayCoordinator>>,
    peer_transport: Arc<SimPeerTransport>,
    home_issuer: Arc<StampIssuerService>,
    home_issuer_url: String,
    foreign_cell_id: [u8; 32],
    foreign_issuer: Arc<StampIssuerService>,
    foreign_issuer_url: String,
    directory: FederationDirectory,
}

impl DstCellCluster {
    fn new(now_secs: u64) -> Self {
        let clock = Arc::new(SimClock::new(now_secs));
        let mut raw_ops: Vec<(SigningKey, SigningKey, String)> = (0..7)
            .map(|i| {
                let gov = SigningKey::from_bytes(&[10 + i as u8; 32]);
                let lock = SigningKey::from_bytes(&[30 + i as u8; 32]);
                let url = format!("https://node-{i}.cell-a.example");
                (gov, lock, url)
            })
            .collect();
        raw_ops.sort_by(|a, b| {
            a.0.verifying_key()
                .to_bytes()
                .cmp(&b.0.verifying_key().to_bytes())
        });

        let gov_sks: Vec<SigningKey> = raw_ops.iter().map(|(g, _, _)| g.clone()).collect();
        let lock_sks: Vec<SigningKey> = raw_ops.iter().map(|(_, l, _)| l.clone()).collect();
        let urls: Vec<String> = raw_ops.iter().map(|(_, _, u)| u.clone()).collect();
        let operators: Vec<OperatorEntry> = raw_ops
            .iter()
            .map(|(g, l, u)| OperatorEntry {
                gov_pub: g.verifying_key().to_bytes(),
                lock_pub: l.verifying_key().to_bytes(),
                base_url: u.clone(),
            })
            .collect();

        let root_stamp_sk = SigningKey::from_bytes(&[90; 32]);
        let roster0 = RosterCheckpoint {
            network_id: [0u8; 32],
            epoch_id: 0,
            prev_roster_hash: [0u8; 32],
            protocol_version: 1,
            key_suite: 1,
            cell_mode: CellMode::Active,
            drain_until_quarter: 0,
            issued_at: now_secs,
            roster_valid_until: now_secs + ROSTER_MAX_VALIDITY_SECS,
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
            now_secs,
            [0x55; 32],
            "Global-1".to_string(),
            roster0,
            &gov_refs,
        )
        .unwrap();
        let network_id = genesis.verify().unwrap();

        // Setup foreign allied cell B + FederationDirectory
        let foreign_cell_id = [0xBB; 32];
        let foreign_root_sk = SigningKey::from_bytes(&[91; 32]);
        let cur_month = epoch_month_of_utc_secs(now_secs).unwrap();

        let home_base_sk = Scalar::from(777_111u64);
        let home_base_pub = (home_base_sk * RISTRETTO_BASEPOINT_POINT)
            .compress()
            .to_bytes();
        let home_cert = DelegationCert::create_signed(
            network_id,
            1,
            1,
            cur_month,
            cur_month + 2,
            2_500,
            home_base_pub,
            &root_stamp_sk,
        )
        .unwrap();

        let foreign_base_sk = Scalar::from(888_222u64);
        let foreign_base_pub = (foreign_base_sk * RISTRETTO_BASEPOINT_POINT)
            .compress()
            .to_bytes();
        let foreign_cert = DelegationCert::create_signed(
            foreign_cell_id,
            1,
            1,
            cur_month,
            cur_month + 2,
            2_500,
            foreign_base_pub,
            &foreign_root_sk,
        )
        .unwrap();

        let mut home_tokens = HashMap::new();
        home_tokens.insert("alice-home-token".to_string(), 10_000);
        let home_issuer = Arc::new(StampIssuerService::new(
            home_base_sk,
            home_cert,
            clock.clone(),
            home_tokens,
        ));

        let mut foreign_tokens = HashMap::new();
        foreign_tokens.insert("bob-foreign-token".to_string(), 100_000);
        let foreign_issuer = Arc::new(StampIssuerService::new(
            foreign_base_sk,
            foreign_cert,
            clock.clone(),
            foreign_tokens,
        ));

        let directory = FederationDirectory {
            protocol_version: 1,
            key_suite: 1,
            federation_id: [0xFE; 32],
            dir_seq: 1,
            issued_at: now_secs,
            valid_until: now_secs + 30 * 86_400,
            allied_cells: vec![
                AlliedCellEntry {
                    cell_id: network_id,
                    root_stamp_pub: root_stamp_sk.verifying_key().to_bytes(),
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
                lane_name: "Global-1".to_string(),
                cell_mode: CellMode::Active,
                latest_epoch_id: 0,
                latest_roster_ts: now_secs,
                bootstrap_urls: urls[0..4].to_vec(),
            }],
            endorsements: Vec::new(),
            revocations: Vec::new(),
            offender_proofs: Vec::new(),
            cold_quorum_sigs: QuorumSigBundle {
                signer_bitmap: 0b0011_111,
                sigs: vec![[0u8; 64]; 5],
            },
        };

        let peer_transport = Arc::new(SimPeerTransport::new());
        let mut dirs = Vec::new();
        let mut engines = Vec::new();
        let mut coordinators = Vec::new();

        for i in 0..7 {
            let dir = TempDir::new().unwrap();
            let storage = Arc::new(
                NodeStorage::open(&dir.path().join("node.redb"), Some(&genesis.initial_roster))
                    .unwrap(),
            );
            storage.store_directory(&directory).unwrap();
            let engine = Arc::new(NodeEngine::new(
                storage,
                clock.clone(),
                lock_sks[i].clone(),
                NodeConfig::default(),
            ));
            peer_transport.register(urls[i].clone(), engine.clone());
            let coord = Arc::new(RelayCoordinator::new(engine.clone(), peer_transport.clone()));
            dirs.push(dir);
            engines.push(engine);
            coordinators.push(coord);
        }

        Self {
            _dirs: dirs,
            clock,
            network_id,
            genesis,
            gov_sks,
            lock_sks,
            root_stamp_sk,
            urls,
            engines,
            coordinators,
            peer_transport,
            home_issuer,
            home_issuer_url: "https://issuer.cell-a.example".to_string(),
            foreign_cell_id,
            foreign_issuer,
            foreign_issuer_url: "https://issuer.cell-b.example".to_string(),
            directory,
        }
    }

    fn client_transport(&self) -> InProcessClientTransport {
        let mut nodes = HashMap::new();
        for (u, c) in self.urls.iter().zip(self.coordinators.iter()) {
            nodes.insert(u.clone(), c.clone());
        }
        let mut issuers = HashMap::new();
        issuers.insert(self.home_issuer_url.clone(), self.home_issuer.clone());
        issuers.insert(self.foreign_issuer_url.clone(), self.foreign_issuer.clone());
        InProcessClientTransport { nodes, issuers }
    }
}

fn make_root_entry(
    network_id: [u8; 32],
    retain_q: u16,
    seed: u8,
    has_change: bool,
) -> (
    HmnnAnchorParams,
    LockEntry,
    SigningKey,
    Option<SigningKey>,
) {
    let creator_sk = SigningKey::from_bytes(&[seed; 32]);
    let sender_sk = SigningKey::from_bytes(&[seed.wrapping_add(1); 32]);
    let recv_sk = SigningKey::from_bytes(&[seed.wrapping_add(2); 32]);
    let chg_sk = SigningKey::from_bytes(&[seed.wrapping_add(3); 32]);

    let anchor_params = HmnnAnchorParams {
        network_id,
        creator_root_pub: creator_sk.verifying_key().to_bytes(),
        retain_until_quarter: retain_q,
    };
    let anchor_id = anchor_params.anchor_id();
    let slot = derive_slot(&anchor_id, &[seed; 32]);
    let sender_pub = sender_sk.verifying_key().to_bytes();
    let recv_hash = hash_pubkey_sha3(&recv_sk.verifying_key().to_bytes());
    let chg_hash = if has_change {
        Some(hash_pubkey_sha3(&chg_sk.verifying_key().to_bytes()))
    } else {
        None
    };
    let payload = [seed; HOP_ENCRYPTED_PAYLOAD_LEN];
    let mut proof = CausalOutputProof {
        anchor_id,
        slot,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: [seed; 32],
        sender_pubkey: sender_pub,
        receiver_pubkey_hash: recv_hash,
        change_pubkey_hash: chg_hash,
        encrypted_payload_hash: hash_encrypted_payload(&payload),
        causal_sig: [0u8; 64],
    };
    proof.causal_sig = sender_sk.sign(&proof.digest().unwrap()).to_bytes();
    let root_mig_sig = creator_sk
        .sign(&compute_root_mig_auth_digest(&anchor_id, &slot, &sender_pub))
        .to_bytes();
    let entry = LockEntry {
        slot,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: [seed; 32],
        sender_pubkey: sender_pub,
        receiver_pubkey_hash: recv_hash,
        change_pubkey_hash: chg_hash,
        causal_sig: proof.causal_sig,
        root_mig_sig: Some(root_mig_sig),
        encrypted_payload: payload,
        pow_nonce: 0,
    };
    (
        anchor_params,
        entry,
        recv_sk,
        if has_change { Some(chg_sk) } else { None },
    )
}

fn make_child_entry(
    anchor_params: &HmnnAnchorParams,
    parent_slot: [u8; 32],
    output_branch: u8,
    depth: u32,
    sender_sk: &SigningKey,
    next_seed: u8,
    has_change: bool,
) -> (LockEntry, SigningKey, Option<SigningKey>) {
    let anchor_id = anchor_params.anchor_id();
    let mut tag = [next_seed; 32];
    tag[0] = depth as u8;
    tag[1] = output_branch;
    let slot = derive_slot(&anchor_id, &tag);
    let recv_sk = SigningKey::from_bytes(&[next_seed; 32]);
    let chg_sk = SigningKey::from_bytes(&[next_seed.wrapping_add(1); 32]);
    let sender_pub = sender_sk.verifying_key().to_bytes();
    let recv_hash = hash_pubkey_sha3(&recv_sk.verifying_key().to_bytes());
    let chg_hash = if has_change {
        Some(hash_pubkey_sha3(&chg_sk.verifying_key().to_bytes()))
    } else {
        None
    };
    let payload = [next_seed; HOP_ENCRYPTED_PAYLOAD_LEN];
    let mut proof = CausalOutputProof {
        anchor_id,
        slot,
        parent_slot,
        output_branch,
        depth,
        child_lock: tag,
        sender_pubkey: sender_pub,
        receiver_pubkey_hash: recv_hash,
        change_pubkey_hash: chg_hash,
        encrypted_payload_hash: hash_encrypted_payload(&payload),
        causal_sig: [0u8; 64],
    };
    proof.causal_sig = sender_sk.sign(&proof.digest().unwrap()).to_bytes();
    let entry = LockEntry {
        slot,
        parent_slot,
        output_branch,
        depth,
        child_lock: tag,
        sender_pubkey: sender_pub,
        receiver_pubkey_hash: recv_hash,
        change_pubkey_hash: chg_hash,
        causal_sig: proof.causal_sig,
        root_mig_sig: None,
        encrypted_payload: payload,
        pow_nonce: 0,
    };
    (
        entry,
        recv_sk,
        if has_change { Some(chg_sk) } else { None },
    )
}

#[tokio::test]
async fn dst_create_everyday_spends_and_foreign_postage() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cluster = DstCellCluster::new(now);
    let ct = cluster.client_transport();
    let retain_q = encode_quarter(2028, 4).unwrap();
    let (anchor_params, root_entry, mut cur_sk, _) =
        make_root_entry(cluster.network_id, retain_q, 100, false);

    // 1. depth == 0 CREATE with home blind stamp
    let mut req0 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: root_entry.clone(),
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let (purpose, wc) = plan_bundle_stamp_requirement(&req0, &[0], now)
        .unwrap()
        .unwrap();
    assert_eq!((purpose, wc), (StampPurpose::Create, 128));
    let bundle_root0 = req0.bundle_root().unwrap();
    req0.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cluster.home_issuer_url,
            "alice-home-token",
            &cluster.network_id,
            &bundle_root0,
            purpose,
            wc,
            now,
        )
        .await
        .unwrap(),
    );
    let resp0 = submit_with_relay_failover(&ct, &cluster.urls[0..3], &req0)
        .await
        .unwrap();
    let BatchLockOutcome::CommitQc(qc0) = &resp0.results[0] else {
        panic!("expected CommitQc at depth 0");
    };
    qc0.verify_with_lock_pubkeys(&cluster.genesis.initial_roster.lock_pubkeys())
        .unwrap();

    // 2. 6 consecutive splits (127 -> 63 -> 31 -> 15 -> 7 -> 3 -> 1) + 1 free leaf spend -> 0 stamps!
    let mut parent_slot = root_entry.slot;
    let mut parent_avail = 127u8;
    for depth in 1..=7u32 {
        let do_split = depth <= 6;
        let (child, next_recv, _) = make_child_entry(
            &anchor_params,
            parent_slot,
            0,
            depth,
            &cur_sk,
            110 + depth as u8,
            do_split,
        );
        let req = LockBatchRequest {
            version: 1,
            items: vec![LockBatchItem {
                anchor_params: anchor_params.clone(),
                lock_entry: child.clone(),
                initial_allowance: 0,
                qc_hint: None,
            }],
            stamp_attachment: None,
        };
        assert!(plan_bundle_stamp_requirement(&req, &[parent_avail], now)
            .unwrap()
            .is_none());
        let resp = submit_with_relay_failover(&ct, &cluster.urls[1..4], &req)
            .await
            .unwrap();
        assert!(matches!(resp.results[0], BatchLockOutcome::CommitQc(_)));

        let stored = cluster.engines[1]
            .storage
            .get_slot(0, &child.slot)
            .unwrap()
            .unwrap();
        parent_avail = if do_split {
            output_available_allowance(stored.branch_allowance, true, 0).unwrap()
        } else {
            stored.branch_allowance
        };
        parent_slot = child.slot;
        cur_sk = next_recv;
    }
    assert_eq!(parent_avail, 0);

    // 3. depth == 8 has M == 0 -> needs foreign POSTAGE stamp from Cell B!
    let (paid_child, _, _) =
        make_child_entry(&anchor_params, parent_slot, 0, 8, &cur_sk, 150, false);
    let mut req_paid = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: paid_child,
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let (p_purpose, p_wc) = plan_bundle_stamp_requirement(&req_paid, &[0], now)
        .unwrap()
        .unwrap();
    assert_eq!((p_purpose, p_wc), (StampPurpose::Postage, 4));
    let br_paid = req_paid.bundle_root().unwrap();
    req_paid.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cluster.foreign_issuer_url,
            "bob-foreign-token",
            &cluster.network_id,
            &br_paid,
            p_purpose,
            p_wc,
            now,
        )
        .await
        .unwrap(),
    );
    let resp_paid = submit_with_relay_failover(&ct, &cluster.urls[2..5], &req_paid)
        .await
        .unwrap();
    assert!(matches!(resp_paid.results[0], BatchLockOutcome::CommitQc(_)));
}

#[tokio::test]
async fn dst_duplicate_anchor_root_and_seventh_split_rejected() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cluster = DstCellCluster::new(now);
    let ct = cluster.client_transport();
    let retain_q = encode_quarter(2028, 4).unwrap();
    let (anchor_params, root_entry, mut cur_sk, _) =
        make_root_entry(cluster.network_id, retain_q, 105, false);

    let mut req0 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: root_entry.clone(),
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let br0 = req0.bundle_root().unwrap();
    req0.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cluster.home_issuer_url,
            "alice-home-token",
            &cluster.network_id,
            &br0,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );
    submit_with_relay_failover(&ct, &cluster.urls[0..2], &req0)
        .await
        .unwrap();

    // Duplicate depth == 0 with a different slot for the SAME anchor_id -> 409 AnchorRootExists
    let creator_sk = SigningKey::from_bytes(&[105; 32]);
    let alt_sender_sk = SigningKey::from_bytes(&[106; 32]);
    let alt_sender_pub = alt_sender_sk.verifying_key().to_bytes();
    let alt_anchor_id = anchor_params.anchor_id();
    let alt_slot = derive_slot(&alt_anchor_id, &[106; 32]);
    let alt_payload = [106; HOP_ENCRYPTED_PAYLOAD_LEN];
    let mut alt_proof = CausalOutputProof {
        anchor_id: alt_anchor_id,
        slot: alt_slot,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: [106; 32],
        sender_pubkey: alt_sender_pub,
        receiver_pubkey_hash: hash_pubkey_sha3(&[107; 32]),
        change_pubkey_hash: None,
        encrypted_payload_hash: hash_encrypted_payload(&alt_payload),
        causal_sig: [0u8; 64],
    };
    alt_proof.causal_sig = alt_sender_sk.sign(&alt_proof.digest().unwrap()).to_bytes();
    let alt_root_sig = creator_sk
        .sign(&compute_root_mig_auth_digest(
            &alt_anchor_id,
            &alt_slot,
            &alt_sender_pub,
        ))
        .to_bytes();
    let dup_root = LockEntry {
        slot: alt_slot,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: [106; 32],
        sender_pubkey: alt_sender_pub,
        receiver_pubkey_hash: alt_proof.receiver_pubkey_hash,
        change_pubkey_hash: None,
        causal_sig: alt_proof.causal_sig,
        root_mig_sig: Some(alt_root_sig),
        encrypted_payload: alt_payload,
        pow_nonce: 0,
    };
    let mut dup_req = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: dup_root,
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let dup_br = dup_req.bundle_root().unwrap();
    dup_req.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cluster.home_issuer_url,
            "alice-home-token",
            &cluster.network_id,
            &dup_br,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );
    assert!(matches!(
        cluster.engines[0].process_lock_batch(&dup_req, false),
        Err(NodeError::AnchorRootExists)
    ));

    // Reach 6 splits then attempt a 7th split -> 422 SplitLimitExceeded
    let mut parent_slot = root_entry.slot;
    for depth in 1..=6u32 {
        let (child, next_recv, _) = make_child_entry(
            &anchor_params,
            parent_slot,
            0,
            depth,
            &cur_sk,
            120 + depth as u8,
            true,
        );
        let req = LockBatchRequest {
            version: 1,
            items: vec![LockBatchItem {
                anchor_params: anchor_params.clone(),
                lock_entry: child.clone(),
                initial_allowance: 0,
                qc_hint: None,
            }],
            stamp_attachment: None,
        };
        submit_with_relay_failover(&ct, &cluster.urls[0..2], &req)
            .await
            .unwrap();
        parent_slot = child.slot;
        cur_sk = next_recv;
    }

    let (seventh_split, _, _) =
        make_child_entry(&anchor_params, parent_slot, 0, 7, &cur_sk, 140, true);
    let req_7th = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params,
            lock_entry: seventh_split,
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let err = submit_with_relay_failover(&ct, &cluster.urls[0..2], &req_7th)
        .await
        .unwrap_err();
    assert!(matches!(err, NodeError::SplitLimitExceeded));
}

#[tokio::test]
async fn dst_partition_relay_failover_and_shadow_warmup_catchup() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cluster = DstCellCluster::new(now);
    let ct = cluster.client_transport();
    let retain_q = encode_quarter(2028, 4).unwrap();
    let (anchor_params, root_entry, _, _) = make_root_entry(cluster.network_id, retain_q, 200, false);

    // Partition nodes 5 and 6 (2 out of 7 offline -> Q = 5 still healthy!)
    cluster.peer_transport.set_partitioned(&cluster.urls[5], true);
    cluster.peer_transport.set_partitioned(&cluster.urls[6], true);

    let mut req0 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: root_entry.clone(),
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let br = req0.bundle_root().unwrap();
    req0.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cluster.home_issuer_url,
            "alice-home-token",
            &cluster.network_id,
            &br,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );

    // First relay node-5 is partitioned -> failover automatically succeeds via node-0!
    // (For client transport simulation, remove node-5 from in-process map temporarily or test peer failover)
    let mut ct_with_down = ct;
    ct_with_down.nodes.remove(&cluster.urls[5]);
    let resp = submit_with_relay_failover(
        &ct_with_down,
        &[cluster.urls[5].clone(), cluster.urls[0].clone()],
        &req0,
    )
    .await
    .unwrap();
    assert!(matches!(resp.results[0], BatchLockOutcome::CommitQc(_)));

    // Heal partition and run Shadow-Warm-Up on node 5 & node 6 -> both catch up with 0 gap!
    cluster.peer_transport.set_partitioned(&cluster.urls[5], false);
    cluster.peer_transport.set_partitioned(&cluster.urls[6], false);
    assert!(cluster.coordinators[5].sync_catchup_and_warmup().await.unwrap());
    assert!(cluster.coordinators[6].sync_catchup_and_warmup().await.unwrap());
    assert!(cluster.engines[5]
        .storage
        .get_slot(0, &root_entry.slot)
        .unwrap()
        .is_some());
    assert!(cluster.engines[6]
        .storage
        .get_slot(0, &root_entry.slot)
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn dst_malicious_relay_and_429_retry_preserves_stamp() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cluster = DstCellCluster::new(now);
    let ct = cluster.client_transport();
    let retain_q = encode_quarter(2028, 4).unwrap();
    let (anchor_params, root_entry, _, _) = make_root_entry(cluster.network_id, retain_q, 210, false);

    // 1. Foreign CREATE stamp forwarded by malicious relay MUST be rejected by siblings!
    let mut bad_req = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: root_entry.clone(),
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let br = bad_req.bundle_root().unwrap();
    bad_req.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cluster.foreign_issuer_url,
            "bob-foreign-token",
            &cluster.network_id,
            &br,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );
    let err = cluster.engines[1].process_lock_batch(&bad_req, false).unwrap_err();
    assert!(matches!(err, NodeError::CreateForeignCellForbidden));

    // 2. Exhaust foreign issuing-server sub-cap (25% of 5_000 = 1_250/day, burst 2_500)
    // First create root legitimately
    let mut good_root = bad_req.clone();
    good_root.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cluster.home_issuer_url,
            "alice-home-token",
            &cluster.network_id,
            &br,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );
    submit_with_relay_failover(&ct, &cluster.urls[0..2], &good_root)
        .await
        .unwrap();

    // Artificially pre-consume foreign issuer server 1 sub-cap on node 0
    cluster.engines[0]
        .gcra
        .lock()
        .try_consume(cluster.foreign_cell_id, 1, 2_500, 2_500, now * 1_000)
        .unwrap();

    // Spend child with M=0 on a 2nd anchor or simulate postage=4:
    // Use a second anchor and exhaust its allowance? Even simpler: directly test 429 retry
    // by advancing clock after 429 and reusing the EXACT SAME StampAttachment!
    let mut cur_slot = root_entry.slot;
    let mut cur_sk = SigningKey::from_bytes(&[212; 32]);
    // 6 splits -> M = 1 -> 1 linear -> M = 0
    for d in 1..=7u32 {
        let split = d <= 6;
        let (c, next_sk, _) = make_child_entry(
            &anchor_params,
            cur_slot,
            0,
            d,
            &cur_sk,
            220 + d as u8,
            split,
        );
        let r = LockBatchRequest {
            version: 1,
            items: vec![LockBatchItem {
                anchor_params: anchor_params.clone(),
                lock_entry: c.clone(),
                initial_allowance: 0,
                qc_hint: None,
            }],
            stamp_attachment: None,
        };
        submit_with_relay_failover(&ct, &cluster.urls[0..2], &r)
            .await
            .unwrap();
        cur_slot = c.slot;
        cur_sk = next_sk;
    }

    let (paid_c, _, _) = make_child_entry(&anchor_params, cur_slot, 0, 8, &cur_sk, 240, false);
    let mut paid_req = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params,
            lock_entry: paid_c,
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let paid_br = paid_req.bundle_root().unwrap();
    paid_req.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cluster.foreign_issuer_url,
            "bob-foreign-token",
            &cluster.network_id,
            &paid_br,
            StampPurpose::Postage,
            4,
            now,
        )
        .await
        .unwrap(),
    );

    // Hits 429 quota_exhausted on node 0
    let q_err = cluster.engines[0].process_lock_batch(&paid_req, false).unwrap_err();
    assert!(matches!(q_err, NodeError::QuotaExhausted { .. }));

    // Advance SimClock by 1 day -> exact SAME StampAttachment succeeds with 0 stamp loss!
    cluster.clock.advance_secs(86_400);
    let ok_resp = submit_with_relay_failover(&ct, &cluster.urls[0..2], &paid_req)
        .await
        .unwrap();
    assert!(matches!(ok_resp.results[0], BatchLockOutcome::CommitQc(_)));
}

#[tokio::test]
async fn dst_conflict_qc_e_healing_and_equivocation_removal() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cluster = DstCellCluster::new(now);
    let ct = cluster.client_transport();
    let retain_q = encode_quarter(2028, 4).unwrap();
    let (anchor_params, root_entry, recv_sk, _) =
        make_root_entry(cluster.network_id, retain_q, 60, false);

    let mut req0 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: root_entry.clone(),
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let br = req0.bundle_root().unwrap();
    req0.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cluster.home_issuer_url,
            "alice-home-token",
            &cluster.network_id,
            &br,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );
    submit_with_relay_failover(&ct, &cluster.urls[0..2], &req0)
        .await
        .unwrap();

    // Two conflicting depth=1 spends on the SAME slot!
    let (mut spend_a, recv_a_sk, _) =
        make_child_entry(&anchor_params, root_entry.slot, 0, 1, &recv_sk, 65, false);
    let (mut spend_b, _, _) =
        make_child_entry(&anchor_params, root_entry.slot, 0, 1, &recv_sk, 66, false);
    spend_b.slot = spend_a.slot; // same slot, different child_lock/receiver -> competing LockEntry!
    // Re-sign spend_b with matching slot
    let mut p_b = spend_b.causal_proof(anchor_params.anchor_id());
    p_b.causal_sig = recv_sk.sign(&p_b.digest().unwrap()).to_bytes();
    spend_b.causal_sig = p_b.causal_sig;

    // Submit spend_a on node 0 ONLY (FirstWrite) -> collect 5 sigs for spend_a -> CommitQc_a
    let req_a = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: spend_a.clone(),
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let req_b = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: spend_b.clone(),
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };

    // Node 0 sees spend_a first, then spend_b -> Conflict!
    let mut receipts_a = Vec::new();
    for i in 0..5 {
        let r = cluster.engines[i].process_lock_batch(&req_a, false).unwrap();
        if let BatchLockOutcome::Receipt(rec) = r.results[0].clone() {
            receipts_a.push(rec);
        }
    }
    let err_conflict = cluster.engines[0].process_lock_batch(&req_b, false).unwrap_err();
    assert!(matches!(err_conflict, NodeError::SlotConflict { .. }));

    // Child of unhealed Conflict MUST be rejected!
    let (child_of_conflict, _, _) =
        make_child_entry(&anchor_params, spend_a.slot, 0, 2, &recv_a_sk, 70, false);
    let req_child = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: child_of_conflict,
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    assert!(matches!(
        cluster.engines[0].process_lock_batch(&req_child, false),
        Err(NodeError::SlotConflict { .. })
    ));

    // Heal node 0 with CommitQc_a (`QC_E`-healing) -> child spend now succeeds, AND node 0 refuses spend_b!
    let qc_a = CommitQc::from_receipts(&cluster.genesis.initial_roster.lock_pubkeys(), &receipts_a)
        .unwrap();
    cluster.engines[0].apply_commit_qcs(&[qc_a]).unwrap();
    assert!(cluster.engines[0].process_lock_batch(&req_child, false).is_ok());
    assert!(matches!(
        cluster.engines[0].process_lock_batch(&req_b, false),
        Err(NodeError::SlotConflict { .. })
    ));
    let _ = &mut spend_a;
}

#[tokio::test]
async fn dst_vm_rollback_self_freeze_and_epoch_snapshot_recovery() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cluster = DstCellCluster::new(now);
    let ct = cluster.client_transport();
    let retain_q = encode_quarter(2028, 4).unwrap();
    let (anchor_params, root_entry, _, _) = make_root_entry(cluster.network_id, retain_q, 80, false);

    let mut req0 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params,
            lock_entry: root_entry,
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let br = req0.bundle_root().unwrap();
    req0.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cluster.home_issuer_url,
            "alice-home-token",
            &cluster.network_id,
            &br,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );
    submit_with_relay_failover(&ct, &cluster.urls[0..2], &req0)
        .await
        .unwrap();

    // Simulate VM rollback detection on node 6 (peers report higher write_seq = 99 for node 6)
    let fake_peer_view = VmRollbackStamp {
        epoch_id: 0,
        write_seq: 99,
        signing_state_hash: [0xAB; 32],
    };
    assert!(cluster.engines[6]
        .check_vm_rollback_against_peers(&[fake_peer_view])
        .unwrap());
    assert!(matches!(
        cluster.engines[6].process_lock_batch(&req0, false),
        Err(NodeError::SelfFreeze)
    ));

    // Run 3-step EpochFrozenSnapshot(0) across all 7 nodes -> identical snapshot_root + Node 6 unfrozen!
    let peers_except_0: Vec<Arc<RelayCoordinator>> = cluster.coordinators[1..].to_vec();
    let frozen_ep = cluster.coordinators[0]
        .run_epoch_snapshot_round(&peers_except_0)
        .await
        .unwrap();
    assert_eq!(frozen_ep, 0);

    let snap0 = cluster.engines[0]
        .storage
        .get_latest_frozen_snapshot()
        .unwrap()
        .unwrap();
    let snap6 = cluster.engines[6]
        .storage
        .get_latest_frozen_snapshot()
        .unwrap()
        .unwrap();
    assert_eq!(snap0.snapshot.snapshot_root, snap6.snapshot.snapshot_root);
    assert_eq!(snap0.bucket_digests, snap6.bucket_digests);
    assert!(!cluster.engines[6].query_status().unwrap().self_freeze);
}

#[tokio::test]
async fn dst_draining_48h_stall_and_purge_retention_cap() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cluster = DstCellCluster::new(now);
    let ct = cluster.client_transport();
    let retain_q = encode_quarter(2027, 1).unwrap();
    let (anchor_params, root_entry, recv_sk, _) =
        make_root_entry(cluster.network_id, retain_q, 90, false);

    // Commit depth == 0 before Draining
    let mut req0 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: root_entry.clone(),
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let br0 = req0.bundle_root().unwrap();
    req0.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cluster.home_issuer_url,
            "alice-home-token",
            &cluster.network_id,
            &br0,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );
    submit_with_relay_failover(&ct, &cluster.urls[0..2], &req0)
        .await
        .unwrap();

    // Advance clock > 48h + 15m without heartbeat -> H4 roster_stalled (`HTTP 503`)
    cluster.clock.advance_secs(ROSTER_STALL_TIMEOUT_SECS + LIVE_CLOCK_SKEW_SECS + 10);
    let (child1, _, _) = make_child_entry(&anchor_params, root_entry.slot, 0, 1, &recv_sk, 95, false);
    let req1 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: anchor_params.clone(),
            lock_entry: child1,
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    assert!(matches!(
        cluster.engines[0].process_lock_batch(&req1, false),
        Err(NodeError::RosterStalled)
    ));

    // H4 purge cap: even if local_utc > quarter_end + 31d, stale signed_roster_ts blocks purge!
    let q_end = quarter_end_exclusive_secs(retain_q).unwrap();
    cluster.clock.set_secs(q_end + 32 * 86_400);
    let meta_stalled = cluster.engines[0].storage.get_cell_meta().unwrap();
    assert_eq!(
        cluster.engines[0]
            .storage
            .purge_expired(cluster.clock.now_utc_secs(), meta_stalled.signed_roster_ts)
            .unwrap(),
        0
    );

    // Quorum heartbeat resumes writes (`roster_stalled` clears!)
    cluster.clock.set_secs(now + 3_600);
    for i in 0..5 {
        let mut p = cluster.engines[i].build_peer_pulse().unwrap();
        p.heartbeat_partial = cluster.engines[i].produce_heartbeat_partial().unwrap();
        for j in 0..7 {
            cluster.engines[j].handle_peer_pulse(&p).unwrap();
        }
    }
    assert!(!cluster.engines[0].query_status().unwrap().roster_stalled);
    assert!(cluster.engines[0].process_lock_batch(&req1, false).is_ok());

    // Transition Roster 0 -> Roster 1 in Draining mode -> depth == 0 rejected with 410 CellDraining
    let cur_roster = cluster.engines[0].storage.get_roster(0).unwrap().unwrap();
    let mut r1 = cur_roster.clone();
    r1.epoch_id = 1;
    r1.prev_roster_hash = cur_roster.roster_hash().unwrap();
    r1.cell_mode = CellMode::Draining;
    r1.drain_until_quarter = retain_q;
    r1.issued_at = cluster.clock.now_utc_secs();
    r1.roster_valid_until = r1.issued_at + ROSTER_MAX_VALIDITY_SECS;
    let r1_digest = r1.roster_hash().unwrap();
    let pairs: Vec<(usize, [u8; 64])> = (0..5)
        .map(|i| (i, cluster.gov_sks[i].sign(&r1_digest).to_bytes()))
        .collect();
    r1.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(7, pairs).unwrap();
    cluster.engines[0].storage.store_roster(&r1).unwrap();

    // Old Roster 0 heartbeat must NEVER be signed once Roster 1 is active!
    let hb_ep = cluster.engines[0]
        .produce_heartbeat_partial()
        .unwrap()
        .unwrap()
        .epoch_id;
    assert_eq!(hb_ep, 1);

    let (root2, e2, _, _) = make_root_entry(cluster.network_id, retain_q, 99, false);
    let req_drain = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: root2,
            lock_entry: e2,
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: req0.stamp_attachment,
    };
    assert!(matches!(
        cluster.engines[0].process_lock_batch(&req_drain, false),
        Err(NodeError::CellDraining)
    ));
}
