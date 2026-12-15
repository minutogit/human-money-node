//! Focused security regression tests for `/review` findings C1–C4, H1, H3–H5, M2, M5, and M6.

use axum::http::StatusCode;
use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_POINT, scalar::Scalar};
use ed25519_dalek::{Signer, SigningKey};
use humoco_node::*;
use humoco_proto::hmnn::*;
use humoco_proto::{
    compute_root_mig_auth_digest, derive_slot, encode_quarter, hash_encrypted_payload,
    hash_pubkey_sha3, CausalOutputProof, LockEntry, HOP_ENCRYPTED_PAYLOAD_LEN,
};
use redb::{Database, TableDefinition};
use std::collections::HashMap;
use std::sync::Arc;
use tempfile::TempDir;

struct TestCell {
    _dirs: Vec<TempDir>,
    clock: Arc<SimClock>,
    network_id: [u8; 32],
    gov_sks: Vec<SigningKey>,
    lock_sks: Vec<SigningKey>,
    _root_stamp_sk: SigningKey,
    urls: Vec<String>,
    engines: Vec<Arc<NodeEngine>>,
    coordinators: Vec<Arc<RelayCoordinator>>,
    home_issuer: Arc<StampIssuerService>,
    home_issuer_url: String,
    _foreign_cell_id: [u8; 32],
    foreign_issuer: Arc<StampIssuerService>,
    foreign_issuer_url: String,
    directory: FederationDirectory,
    peers: Arc<parking_lot::Mutex<HashMap<String, Arc<NodeEngine>>>>,
}

struct MapPeerTransport {
    peers: Arc<parking_lot::Mutex<HashMap<String, Arc<NodeEngine>>>>,
}

impl PeerTransport for MapPeerTransport {
    fn post_lock<'a>(
        &'a self,
        peer_url: &'a str,
        raw_req: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move {
            let eng = self
                .peers
                .lock()
                .get(peer_url)
                .cloned()
                .ok_or_else(|| NodeError::Internal(format!("unreachable {peer_url}")))?;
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
            let eng = self
                .peers
                .lock()
                .get(peer_url)
                .cloned()
                .ok_or_else(|| NodeError::Internal(format!("unreachable {peer_url}")))?;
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
            let eng = self
                .peers
                .lock()
                .get(peer_url)
                .cloned()
                .ok_or_else(|| NodeError::Internal(format!("unreachable {peer_url}")))?;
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
            let eng = self
                .peers
                .lock()
                .get(peer_url)
                .cloned()
                .ok_or_else(|| NodeError::Internal(format!("unreachable {peer_url}")))?;
            eng.handle_peer_pulse(pulse)
        })
    }
}

impl TestCell {
    fn new(now_secs: u64) -> Self {
        let clock = Arc::new(SimClock::new(now_secs));
        let mut raw_ops: Vec<(SigningKey, SigningKey, String)> = (0..7)
            .map(|i| {
                (
                    SigningKey::from_bytes(&[10 + i as u8; 32]),
                    SigningKey::from_bytes(&[30 + i as u8; 32]),
                    format!("https://sec-{i}.cell-a.example"),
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
        let urls: Vec<String> = raw_ops.iter().map(|(_, _, u)| u.clone()).collect();
        let operators: Vec<OperatorEntry> = raw_ops
            .into_iter()
            .map(|(g, l, u)| OperatorEntry {
                gov_pub: g.verifying_key().to_bytes(),
                lock_pub: l.verifying_key().to_bytes(),
                base_url: u,
            })
            .collect();

        let root_stamp_sk = SigningKey::from_bytes(&[90; 32]);
        let r0 = RosterCheckpoint {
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
        let genesis =
            CellGenesis::create_signed(now_secs, [0x11; 32], "SecCell".to_string(), r0, &gov_refs)
                .unwrap();
        let network_id = genesis.verify().unwrap();
        let cur_month = epoch_month_of_utc_secs(now_secs).unwrap();

        let home_base_sk = Scalar::from(42_101u64);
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
        let mut h_tokens = HashMap::new();
        h_tokens.insert("alice".to_string(), 100_000);
        let home_issuer = Arc::new(StampIssuerService::new(
            home_base_sk,
            home_cert,
            clock.clone(),
            h_tokens,
        ));

        let foreign_cell_id = [0xBB; 32];
        let foreign_root_sk = SigningKey::from_bytes(&[91; 32]);
        let foreign_base_sk = Scalar::from(52_202u64);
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
        let mut f_tokens = HashMap::new();
        f_tokens.insert("bob".to_string(), 100_000);
        let foreign_issuer = Arc::new(StampIssuerService::new(
            foreign_base_sk,
            foreign_cert,
            clock.clone(),
            f_tokens,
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
                lane_name: "SecCell".to_string(),
                cell_mode: CellMode::Active,
                latest_epoch_id: 0,
                latest_roster_ts: now_secs,
                bootstrap_urls: urls[0..4].to_vec(),
            }],
            endorsements: Vec::new(),
            revocations: Vec::new(),
            offender_proofs: Vec::new(),
            cold_quorum_sigs: QuorumSigBundle {
                signer_bitmap: 0b001_1111,
                sigs: vec![[0u8; 64]; 5],
            },
        };

        let peers = Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let tr = Arc::new(MapPeerTransport {
            peers: peers.clone(),
        });
        let mut dirs = Vec::new();
        let mut engines = Vec::new();
        let mut coordinators = Vec::new();
        for i in 0..7 {
            let dir = TempDir::new().unwrap();
            let st = Arc::new(
                NodeStorage::open(&dir.path().join("node.redb"), Some(&genesis.initial_roster))
                    .unwrap(),
            );
            st.store_directory(&directory).unwrap();
            let eng = Arc::new(NodeEngine::new(
                st,
                clock.clone(),
                lock_sks[i].clone(),
                NodeConfig::default(),
            ));
            peers.lock().insert(urls[i].clone(), eng.clone());
            let coord = Arc::new(RelayCoordinator::new(eng.clone(), tr.clone()));
            dirs.push(dir);
            engines.push(eng);
            coordinators.push(coord);
        }

        Self {
            _dirs: dirs,
            clock,
            network_id,
            gov_sks,
            lock_sks,
            _root_stamp_sk: root_stamp_sk,
            urls,
            engines,
            coordinators,
            home_issuer,
            home_issuer_url: "https://issuer.cell-a.example".to_string(),
            _foreign_cell_id: foreign_cell_id,
            foreign_issuer,
            foreign_issuer_url: "https://issuer.cell-b.example".to_string(),
            directory,
            peers,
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

fn make_root(
    network_id: [u8; 32],
    retain_q: u16,
    seed: u8,
    has_change: bool,
) -> (HmnnAnchorParams, LockEntry, SigningKey) {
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
    let root_sig = creator_sk
        .sign(&compute_root_mig_auth_digest(
            &anchor_id,
            &slot,
            &sender_pub,
        ))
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
        root_mig_sig: Some(root_sig),
        encrypted_payload: payload,
        pow_nonce: 0,
    };
    (anchor_params, entry, recv_sk)
}

fn make_child(
    anchor_params: &HmnnAnchorParams,
    parent_slot: [u8; 32],
    output_branch: u8,
    depth: u32,
    sender_sk: &SigningKey,
    seed: u8,
    has_change: bool,
) -> (LockEntry, SigningKey) {
    let anchor_id = anchor_params.anchor_id();
    let mut tag = [seed; 32];
    tag[0] = depth as u8;
    tag[1] = output_branch;
    let slot = derive_slot(&anchor_id, &tag);
    let recv_sk = SigningKey::from_bytes(&[seed; 32]);
    let chg_sk = SigningKey::from_bytes(&[seed.wrapping_add(1); 32]);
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
    (entry, recv_sk)
}

#[test]
fn sec_c1_unsigned_proposal_rejected_and_cannot_bypass_peer_auth() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cell = TestCell::new(now);
    let eng = &cell.engines[0];
    let cur = eng.storage.get_roster(0).unwrap().unwrap();

    let att_gov = SigningKey::from_bytes(&[201; 32]);
    let att_lock = SigningKey::from_bytes(&[202; 32]);
    let mut cand = cur.clone();
    cand.epoch_id = 1;
    cand.prev_roster_hash = cur.roster_hash().unwrap();
    cand.issued_at = now + 10;
    cand.roster_valid_until = cand.issued_at + ROSTER_MAX_VALIDITY_SECS;
    cand.operators[0].gov_pub = att_gov.verifying_key().to_bytes();
    cand.operators[0].lock_pub = att_lock.verifying_key().to_bytes();
    cand.operators.sort_by(|a, b| a.gov_pub.cmp(&b.gov_pub));

    // 1. Unsigned proposal MUST fail with InvalidSignature and leave list_proposals empty
    let unsigned = GovernanceProposal {
        epoch_id: 1,
        candidate_roster: cand.clone(),
        notice_published_at: 0,
        equivocations: Vec::new(),
        voluntary_exits: Vec::new(),
        swaps: Vec::new(),
    };
    assert!(matches!(
        eng.submit_proposal(unsigned),
        Err(NodeError::InvalidSignature(_))
    ));
    assert!(eng.list_proposals().is_empty());

    // 2. Non-committee signature on proposal also fails with InvalidSignature
    let d = cand.roster_hash().unwrap();
    let mut forged = cand.clone();
    forged.gov_quorum_sigs = QuorumSigBundle {
        signer_bitmap: 1,
        sigs: vec![att_gov.sign(&d).to_bytes()],
    };
    assert!(matches!(
        eng.submit_proposal(GovernanceProposal {
            epoch_id: 1,
            candidate_roster: forged,
            notice_published_at: 0,
            equivocations: Vec::new(),
            voluntary_exits: Vec::new(),
            swaps: Vec::new(),
        }),
        Err(NodeError::InvalidSignature(_))
    ));

    // Out-of-range signer_bitmap bit (>= committee size 7) MUST be rejected with InvalidWireFormat
    let mut oob_bitmap = cand.clone();
    oob_bitmap.gov_quorum_sigs = QuorumSigBundle {
        signer_bitmap: 1u64 << 7,
        sigs: vec![[0u8; 64]],
    };
    assert!(matches!(
        eng.submit_proposal(GovernanceProposal {
            epoch_id: 1,
            candidate_roster: oob_bitmap,
            notice_published_at: 0,
            equivocations: Vec::new(),
            voluntary_exits: Vec::new(),
            swaps: Vec::new(),
        }),
        Err(NodeError::InvalidWireFormat(_))
    ));

    // Non-zero operator index (idx = 1, bitmap = 0b10) with forged sig MUST be rejected
    let mut forged_idx1 = cand.clone();
    forged_idx1.gov_quorum_sigs = QuorumSigBundle {
        signer_bitmap: 0b10,
        sigs: vec![[0xEE; 64]],
    };
    assert!(matches!(
        eng.submit_proposal(GovernanceProposal {
            epoch_id: 1,
            candidate_roster: forged_idx1,
            notice_published_at: 0,
            equivocations: Vec::new(),
            voluntary_exits: Vec::new(),
            swaps: Vec::new(),
        }),
        Err(NodeError::InvalidSignature(_))
    ));

    // 3. Valid 1-cold-sig proposal admits candidate ONLY for allow_candidate == true (delta/snapshot), NEVER write/pulse routes!
    let mut valid_partial = cand;
    valid_partial.gov_quorum_sigs = QuorumSigBundle {
        signer_bitmap: 0b10,
        sigs: vec![cell.gov_sks[1].sign(&d).to_bytes()],
    };
    assert!(!eng
        .submit_proposal(GovernanceProposal {
            epoch_id: 1,
            candidate_roster: valid_partial,
            notice_published_at: 0,
            equivocations: Vec::new(),
            voluntary_exits: Vec::new(),
            swaps: Vec::new(),
        })
        .unwrap());

    let (pub_h, ts_h, nonce_h, sig_h) =
        sign_peer_envelope(&att_lock, "POST", "/v1/peer/pulse", now, &[0x11; 16], b"{}");
    assert!(matches!(
        eng.verify_peer_auth(
            &pub_h,
            &ts_h,
            &nonce_h,
            &sig_h,
            "POST",
            "/v1/peer/pulse",
            b"{}",
            false,
        ),
        Err(NodeError::UnauthorizedPeer(_))
    ));
    let (pub_r, ts_r, nonce_r, sig_r) = sign_peer_envelope(
        &att_lock,
        "GET",
        "/v1/sync/delta?since_seq=0&limit=10",
        now,
        &[0x12; 16],
        &[],
    );
    assert!(eng
        .verify_peer_auth(
            &pub_r,
            &ts_r,
            &nonce_r,
            &sig_r,
            "GET",
            "/v1/sync/delta?since_seq=0&limit=10",
            &[],
            true,
        )
        .is_ok());
}

#[test]
fn sec_c1b_proposal_merge_and_activation_prune_old_epoch() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cell = TestCell::new(now);
    let eng = &cell.engines[0];
    let cur = eng.storage.get_roster(0).unwrap().unwrap();

    // 1. Merging verified partial signatures for the SAME candidate hash activates at Q(7)=5 and prunes proposals
    let mut cand_merge = cur.clone();
    cand_merge.epoch_id = 1;
    cand_merge.prev_roster_hash = cur.roster_hash().unwrap();
    cand_merge.issued_at = now + 10;
    cand_merge.roster_valid_until = cand_merge.issued_at + ROSTER_MAX_VALIDITY_SECS;
    cand_merge.notice_published_at = now - 8 * 86_400;
    cand_merge.operators[0].gov_pub = SigningKey::from_bytes(&[203; 32])
        .verifying_key()
        .to_bytes();
    cand_merge.operators[0].lock_pub = SigningKey::from_bytes(&[204; 32])
        .verifying_key()
        .to_bytes();
    cand_merge
        .operators
        .sort_by(|a, b| a.gov_pub.cmp(&b.gov_pub));
    let dm = cand_merge.roster_hash().unwrap();

    let mut m_part1 = cand_merge.clone();
    m_part1.gov_quorum_sigs =
        QuorumSigBundle::from_indexed_sigs(7, vec![(1, cell.gov_sks[1].sign(&dm).to_bytes())])
            .unwrap();
    assert!(!eng
        .submit_proposal(GovernanceProposal {
            epoch_id: 1,
            candidate_roster: m_part1,
            notice_published_at: cand_merge.notice_published_at,
            equivocations: Vec::new(),
            voluntary_exits: Vec::new(),
            swaps: Vec::new(),
        })
        .unwrap());
    assert_eq!(eng.list_proposals().len(), 1);

    let mut m_part2 = cand_merge.clone();
    m_part2.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(
        7,
        (2..=5)
            .map(|i| (i, cell.gov_sks[i].sign(&dm).to_bytes()))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(eng
        .submit_proposal(GovernanceProposal {
            epoch_id: 1,
            candidate_roster: m_part2,
            notice_published_at: cand_merge.notice_published_at,
            equivocations: Vec::new(),
            voluntary_exits: Vec::new(),
            swaps: Vec::new(),
        })
        .unwrap());
    assert!(eng.list_proposals().is_empty());

    // 5. Immediate activation on epoch 2 clears prior partial epoch-2 proposal via props.retain
    let active_ep1 = eng.storage.get_roster(1).unwrap().unwrap();
    let mut cand_ep2 = active_ep1.clone();
    cand_ep2.epoch_id = 2;
    cand_ep2.prev_roster_hash = active_ep1.roster_hash().unwrap();
    cand_ep2.issued_at = now + 20;
    cand_ep2.roster_valid_until = cand_ep2.issued_at + ROSTER_MAX_VALIDITY_SECS;
    cand_ep2.notice_published_at = 0;
    let d2 = cand_ep2.roster_hash().unwrap();
    let signer_indices: Vec<(usize, &SigningKey)> = active_ep1
        .operators
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| {
            cell.gov_sks
                .iter()
                .find(|sk| sk.verifying_key().to_bytes() == op.gov_pub)
                .map(|sk| (idx, sk))
        })
        .collect();
    let mut ep2_part = cand_ep2.clone();
    ep2_part.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(
        7,
        vec![(
            signer_indices[0].0,
            signer_indices[0].1.sign(&d2).to_bytes(),
        )],
    )
    .unwrap();
    assert!(!eng
        .submit_proposal(GovernanceProposal {
            epoch_id: 2,
            candidate_roster: ep2_part,
            notice_published_at: 0,
            equivocations: Vec::new(),
            voluntary_exits: Vec::new(),
            swaps: Vec::new(),
        })
        .unwrap());
    assert_eq!(eng.list_proposals().len(), 1);

    let mut ep2_full = cand_ep2;
    ep2_full.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(
        7,
        signer_indices
            .iter()
            .take(5)
            .map(|(idx, sk)| (*idx, sk.sign(&d2).to_bytes()))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(eng
        .submit_proposal(GovernanceProposal {
            epoch_id: 2,
            candidate_roster: ep2_full,
            notice_published_at: 0,
            equivocations: Vec::new(),
            voluntary_exits: Vec::new(),
            swaps: Vec::new(),
        })
        .unwrap());
    assert!(eng.list_proposals().is_empty());
}

#[test]
fn sec_c2_forged_vm_stamp_and_spoofed_peer_pulse_cannot_self_freeze() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cell = TestCell::new(now);
    let victim = &cell.engines[0];
    let peer1 = &cell.engines[1];

    // Spoofed sender_lock_pub != authenticated peer_pub rejected
    let pulse_from_1 = peer1.build_peer_pulse().unwrap();
    assert!(matches!(
        victim.handle_authenticated_peer_pulse(cell.engines[2].lock_pub, &pulse_from_1),
        Err(NodeError::UnauthorizedPeer(_))
    ));

    // Byzantine peer 1 crafts forged high write_seq VM stamp claiming victim[0] rolled back
    let mut forged_pulse = pulse_from_1;
    let fake_victim_stamp = VmRollbackStamp::sign_with_key(
        &cell.network_id,
        0,
        9_999,
        [0xDE; 32],
        &cell.lock_sks[1], // WRONG key!
    );
    forged_pulse.observed_peer_stamps.push(ObservedPeerStamp {
        peer_lock_pub: victim.lock_pub,
        stamp: fake_victim_stamp.clone(),
    });
    victim
        .handle_authenticated_peer_pulse(peer1.lock_pub, &forged_pulse)
        .unwrap();
    assert!(!victim.query_status().unwrap().self_freeze);
    assert!(!victim
        .check_vm_rollback_against_peers(&[fake_victim_stamp])
        .unwrap());

    // Authentic self-signed stamp signed by victim's own lock_sk DOES trip Self-Freeze
    let authentic =
        VmRollbackStamp::sign_with_key(&cell.network_id, 0, 9_999, [0xDE; 32], &cell.lock_sks[0]);
    assert!(victim
        .check_vm_rollback_against_peers(&[authentic])
        .unwrap());
    assert!(victim.query_status().unwrap().self_freeze);
}

#[tokio::test]
async fn sec_c3_mismatched_qc_hint_on_finalized_cannot_brick_or_partial_commit() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cell = TestCell::new(now);
    let ct = cell.client_transport();
    let retain_q = encode_quarter(2028, 4).unwrap();

    // Finalize anchor A root
    let (params_a, root_a, recv_a) = make_root(cell.network_id, retain_q, 21, false);
    let mut req_a0 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params_a.clone(),
            lock_entry: root_a.clone(),
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let br_a = req_a0.bundle_root().unwrap();
    req_a0.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cell.home_issuer_url,
            "alice",
            &cell.network_id,
            &br_a,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );
    let resp_a0 = submit_with_relay_failover(&ct, &cell.urls[0..2], &req_a0)
        .await
        .unwrap();
    let BatchLockOutcome::CommitQc(qc_a0) = resp_a0.results[0].clone() else {
        panic!("expected CommitQc");
    };

    // Build 2-item batch: [item 0: brand-new anchor B root, item 1: forged entry on anchor A's slot + qc_a0]
    let (params_b, root_b, _) = make_root(cell.network_id, retain_q, 31, false);
    let (mut forged_on_a, _) = make_child(&params_a, root_a.slot, 0, 1, &recv_a, 25, false);
    forged_on_a.slot = root_a.slot;
    let mut p_f = forged_on_a.causal_proof(params_a.anchor_id());
    p_f.causal_sig = recv_a.sign(&p_f.digest().unwrap()).to_bytes();
    forged_on_a.causal_sig = p_f.causal_sig;

    let mut attack_req = LockBatchRequest {
        version: 1,
        items: vec![
            LockBatchItem {
                anchor_params: params_b,
                lock_entry: root_b.clone(),
                initial_allowance: 127,
                qc_hint: None,
            },
            LockBatchItem {
                anchor_params: params_a.clone(),
                lock_entry: forged_on_a,
                initial_allowance: 0,
                qc_hint: Some(qc_a0),
            },
        ],
        stamp_attachment: None,
    };
    let br_att = attack_req.bundle_root().unwrap();
    attack_req.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cell.home_issuer_url,
            "alice",
            &cell.network_id,
            &br_att,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );

    assert!(matches!(
        cell.engines[0].process_lock_batch(&attack_req, false),
        Err(NodeError::SlotConflict { .. })
    ));

    // Anchor A root MUST stay Finalized (NOT DualQcLocked!), and anchor B root MUST NOT have committed partially!
    let rec_a = cell.engines[0]
        .storage
        .get_slot(0, &root_a.slot)
        .unwrap()
        .unwrap();
    assert!(matches!(rec_a.state, SlotState::Finalized { .. }));
    assert!(cell.engines[0]
        .storage
        .get_slot(0, &root_b.slot)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn sec_c4_concurrent_double_spend_and_cross_epoch_first_write_no_equivocation() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cell = TestCell::new(now);
    let ct = cell.client_transport();
    let retain_q = encode_quarter(2028, 4).unwrap();
    let (params, root, recv_sk) = make_root(cell.network_id, retain_q, 41, false);

    let mut req0 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params.clone(),
            lock_entry: root.clone(),
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let br0 = req0.bundle_root().unwrap();
    req0.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cell.home_issuer_url,
            "alice",
            &cell.network_id,
            &br0,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );
    cell.engines[0].process_lock_batch(&req0, false).unwrap();

    // Part A: Race two competing depth=1 spends concurrently on engines[0] -> NO equivocating receipt pair!
    let (spend_a, _) = make_child(&params, root.slot, 0, 1, &recv_sk, 42, false);
    let (mut spend_b, _) = make_child(&params, root.slot, 0, 1, &recv_sk, 43, false);
    spend_b.slot = spend_a.slot;
    let mut pb = spend_b.causal_proof(params.anchor_id());
    pb.causal_sig = recv_sk.sign(&pb.digest().unwrap()).to_bytes();
    spend_b.causal_sig = pb.causal_sig;

    let req_a = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params.clone(),
            lock_entry: spend_a.clone(),
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let req_b = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params.clone(),
            lock_entry: spend_b,
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let e0 = cell.engines[0].clone();
    let e1 = cell.engines[0].clone();
    let ra = req_a.clone();
    let rb = req_b.clone();
    let (res_a, res_b) = std::thread::scope(|s| {
        let ha = s.spawn(|| e0.process_lock_batch(&ra, false));
        let hb = s.spawn(|| e1.process_lock_batch(&rb, false));
        (ha.join().unwrap(), hb.join().unwrap())
    });
    assert!(!(res_a.is_ok() && res_b.is_ok()));

    // Part B: Unfinalized FirstWrite(spend_c) in Epoch 0 -> advance snapshot epoch 0 -> 1 under same roster_epoch 0
    // Competing spend_d in Epoch 1 MUST return SlotConflict (NEVER sign a second conflicting FirstWrite receipt!)
    let (spend_c, _) = make_child(&params, root.slot, 0, 1, &recv_sk, 44, false);
    let (mut spend_d, _) = make_child(&params, root.slot, 0, 1, &recv_sk, 45, false);
    spend_d.slot = spend_c.slot;
    let mut pd = spend_d.causal_proof(params.anchor_id());
    pd.causal_sig = recv_sk.sign(&pd.digest().unwrap()).to_bytes();
    spend_d.causal_sig = pd.causal_sig;

    let req_c = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params.clone(),
            lock_entry: spend_c,
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let req_d = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params,
            lock_entry: spend_d,
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    assert!(matches!(
        cell.engines[0]
            .process_lock_batch(&req_c, false)
            .unwrap()
            .results[0],
        BatchLockOutcome::Receipt(_)
    ));
    assert_eq!(cell.engines[0].begin_epoch_freeze().unwrap(), 0);
    assert!(matches!(
        cell.engines[0].process_lock_batch(&req_d, false),
        Err(NodeError::SlotConflict { .. })
    ));
}

struct ByzantineSiblingTransport {
    inner: MapPeerTransport,
    wrong_qc_url: String,
    fake_conflict_url: String,
    bogus_qc: CommitQc,
}

impl PeerTransport for ByzantineSiblingTransport {
    fn post_lock<'a>(
        &'a self,
        peer_url: &'a str,
        raw_req: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move {
            if peer_url == self.wrong_qc_url {
                let resp = LockBatchResponse {
                    version: 1,
                    epoch_id: 0,
                    results: vec![BatchLockOutcome::CommitQc(self.bogus_qc.clone())],
                };
                return Ok(resp.to_bytes()?);
            }
            if peer_url == self.fake_conflict_url {
                return Err(NodeError::SlotConflict {
                    min_entry_hex: None,
                    max_entry_hex: None,
                });
            }
            self.inner.post_lock(peer_url, raw_req).await
        })
    }

    fn get_delta<'a>(
        &'a self,
        peer_url: &'a str,
        since_seq: u64,
        limit: u16,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        self.inner.get_delta(peer_url, since_seq, limit)
    }

    fn get_snapshot<'a>(
        &'a self,
        peer_url: &'a str,
        epoch_id: u32,
        cursor: u64,
        bucket: Option<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        self.inner.get_snapshot(peer_url, epoch_id, cursor, bucket)
    }

    fn post_pulse<'a>(
        &'a self,
        peer_url: &'a str,
        pulse: &'a PeerPulsePayload,
    ) -> BoxFuture<'a, Result<PeerPulsePayload, NodeError>> {
        self.inner.post_pulse(peer_url, pulse)
    }
}

#[tokio::test]
async fn sec_h1_byzantine_sibling_wrong_qc_and_fake_conflict_preserve_quorum() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cell = TestCell::new(now);
    let ct = cell.client_transport();
    let retain_q = encode_quarter(2028, 4).unwrap();

    // First create an unrelated finalized slot to obtain a valid CommitQc for wrong slot
    let (params0, root0, _) = make_root(cell.network_id, retain_q, 51, false);
    let mut req0 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params0,
            lock_entry: root0.clone(),
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let br0 = req0.bundle_root().unwrap();
    req0.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cell.home_issuer_url,
            "alice",
            &cell.network_id,
            &br0,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );
    let resp0 = submit_with_relay_failover(&ct, &cell.urls[0..2], &req0)
        .await
        .unwrap();
    let BatchLockOutcome::CommitQc(bogus_qc) = resp0.results[0].clone() else {
        panic!("expected CommitQc");
    };

    // Relay on engines[0] talks to Byz siblings 1 (wrong-slot QC) & 2 (fake 409) + 4 honest siblings (3,4,5,6 -> total 5 == Q!)
    let coord = RelayCoordinator::new(
        cell.engines[0].clone(),
        Arc::new(ByzantineSiblingTransport {
            inner: MapPeerTransport {
                peers: cell.peers.clone(),
            },
            wrong_qc_url: cell.urls[1].clone(),
            fake_conflict_url: cell.urls[2].clone(),
            bogus_qc,
        }),
    );

    let (params1, root1, _) = make_root(cell.network_id, retain_q, 52, false);
    let mut req1 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params1,
            lock_entry: root1.clone(),
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let br1 = req1.bundle_root().unwrap();
    req1.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cell.home_issuer_url,
            "alice",
            &cell.network_id,
            &br1,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );

    let res = coord.execute_quorum_lock(&req1).await.unwrap();
    let BatchLockOutcome::CommitQc(real_qc) = &res.results[0] else {
        panic!("expected real CommitQc");
    };
    assert_eq!(real_qc.slot, root1.slot);
    assert_eq!(real_qc.entry_hash, root1.entry_hash().unwrap());
}

#[tokio::test]
async fn sec_h3_multi_item_stamped_batch_and_post_grace_finalized_delta_sync() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cell = TestCell::new(now);
    let ct = cell.client_transport();
    let retain_q = encode_quarter(2028, 4).unwrap();
    let (params, root, mut cur_sk) = make_root(cell.network_id, retain_q, 61, false);

    let mut req0 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params.clone(),
            lock_entry: root.clone(),
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let br0 = req0.bundle_root().unwrap();
    req0.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cell.home_issuer_url,
            "alice",
            &cell.network_id,
            &br0,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );
    submit_with_relay_failover(&ct, &cell.urls[0..2], &req0)
        .await
        .unwrap();

    // Exhaust allowance (6 splits + 1 linear) using nodes 0..5 ONLY (Node 6 offline/lagging!)
    let mut parent_slot = root.slot;
    for d in 1..=7u32 {
        let (c, next_sk) = make_child(&params, parent_slot, 0, d, &cur_sk, 61 + d as u8, d <= 6);
        let r = LockBatchRequest {
            version: 1,
            items: vec![LockBatchItem {
                anchor_params: params.clone(),
                lock_entry: c.clone(),
                initial_allowance: 0,
                qc_hint: None,
            }],
            stamp_attachment: None,
        };
        submit_with_relay_failover(&ct, &cell.urls[0..2], &r)
            .await
            .unwrap();
        parent_slot = c.slot;
        cur_sk = next_sk;
    }

    // Submit a 3-item PAID batch with ONE shared multi-item StampAttachment onto node 0..5 -> finalized
    let mut paid_items = Vec::new();
    let mut last_slot = parent_slot;
    for idx in 0..3u32 {
        let (c, next_sk) = make_child(
            &params,
            last_slot,
            0,
            8 + idx,
            &cur_sk,
            75 + idx as u8,
            false,
        );
        last_slot = c.slot;
        cur_sk = next_sk;
        paid_items.push(LockBatchItem {
            anchor_params: params.clone(),
            lock_entry: c,
            initial_allowance: 0,
            qc_hint: None,
        });
    }
    let mut req3 = LockBatchRequest {
        version: 1,
        items: paid_items,
        stamp_attachment: None,
    };
    let br3 = req3.bundle_root().unwrap();
    req3.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cell.foreign_issuer_url,
            "bob",
            &cell.network_id,
            &br3,
            StampPurpose::Postage,
            4,
            now,
        )
        .await
        .unwrap(),
    );

    // 1. Apply ONLY to nodes 0..5 FIRST without finalizing (testing multi-item batch_id grouping on unfinalized node 0!)
    cell.engines[0].process_lock_batch(&req3, false).unwrap();
    let page_unfinalized = cell.engines[0].query_delta_page(0, 50).unwrap();

    // 2. Finalize on nodes 0..5 via execute_quorum_lock, advance clock +40 days (past +7d month grace!), then sync!
    submit_with_relay_failover(&ct, &cell.urls[0..2], &req3)
        .await
        .unwrap();
    cell.clock.advance_secs(40 * 86_400);
    let page_post_grace = cell.engines[0].query_delta_page(0, 50).unwrap();

    // Build fresh isolated lagging engine -> replays post-grace finalized multi-item delta page cleanly!
    let td_lag = TempDir::new().unwrap();
    let r0 = cell.engines[0].storage.get_roster(0).unwrap().unwrap();
    let st_lag = Arc::new(NodeStorage::open(&td_lag.path().join("lag.redb"), Some(&r0)).unwrap());
    st_lag.store_directory(&cell.directory).unwrap();
    let lag_eng = NodeEngine::new(
        st_lag,
        cell.clock.clone(),
        cell.lock_sks[6].clone(),
        NodeConfig::default(),
    );
    assert_ne!(page_unfinalized.records.len(), 0);
    lag_eng.apply_delta_page(&page_post_grace).unwrap();
    assert!(lag_eng.storage.get_slot(0, &last_slot).unwrap().is_some());
}

#[tokio::test]
async fn sec_h4_conflict_heal_recomputes_split_count_and_matches_snapshot_root() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cell = TestCell::new(now);
    let ct = cell.client_transport();
    let retain_q = encode_quarter(2028, 4).unwrap();
    let (params, root, recv_sk) = make_root(cell.network_id, retain_q, 81, false);

    let mut req0 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params.clone(),
            lock_entry: root.clone(),
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let br0 = req0.bundle_root().unwrap();
    req0.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            &ct,
            &cell.home_issuer_url,
            "alice",
            &cell.network_id,
            &br0,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );
    for i in 0..7 {
        cell.engines[i].process_lock_batch(&req0, false).unwrap();
    }

    // spend_a has_change = false (split count = 0); competing spend_b has_change = true (split count = 1)
    let (spend_a, _) = make_child(&params, root.slot, 0, 1, &recv_sk, 82, false);
    let (mut spend_b, _) = make_child(&params, root.slot, 0, 1, &recv_sk, 83, true);
    spend_b.slot = spend_a.slot;
    let mut pb = spend_b.causal_proof(params.anchor_id());
    pb.causal_sig = recv_sk.sign(&pb.digest().unwrap()).to_bytes();
    spend_b.causal_sig = pb.causal_sig;

    let req_a = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params.clone(),
            lock_entry: spend_a,
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let req_b = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params,
            lock_entry: spend_b.clone(),
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };

    // Node 0 sees spend_a first then spend_b -> Conflict storing spend_a's path_split_count = 0
    cell.engines[0].process_lock_batch(&req_a, false).unwrap();
    assert!(matches!(
        cell.engines[0].process_lock_batch(&req_b, false),
        Err(NodeError::SlotConflict { .. })
    ));

    // Nodes 1..=5 sign spend_b -> qc_b
    let mut recs_b = Vec::new();
    for i in 1..6 {
        let r = cell.engines[i].process_lock_batch(&req_b, false).unwrap();
        if let BatchLockOutcome::Receipt(rec) = r.results[0].clone() {
            recs_b.push(rec);
        }
    }
    let qc_b = CommitQc::from_receipts(
        &cell.engines[0]
            .storage
            .get_roster(0)
            .unwrap()
            .unwrap()
            .lock_pubkeys(),
        &recs_b,
    )
    .unwrap();

    // Healing Node 0 via apply_commit_qcs(&[qc_b]) MUST update path_split_count to 1!
    cell.engines[0]
        .apply_commit_qcs(std::slice::from_ref(&qc_b))
        .unwrap();
    cell.engines[1].apply_commit_qcs(&[qc_b]).unwrap();
    let rec0 = cell.engines[0]
        .storage
        .get_slot(0, &spend_b.slot)
        .unwrap()
        .unwrap();
    assert_eq!(rec0.path_split_count, 1);
    assert_eq!(rec0.branch_allowance, 126);

    let (_, _, _, r0, _, _) = cell.engines[0]
        .storage
        .compute_epoch_snapshot_digests(&cell.network_id, 0)
        .unwrap();
    let (_, _, _, r1, _, _) = cell.engines[1]
        .storage
        .compute_epoch_snapshot_digests(&cell.network_id, 0)
        .unwrap();
    assert_eq!(r0, r1);
}

#[tokio::test]
async fn sec_h5_old_snapshot_replay_cannot_clear_self_freeze() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cell = TestCell::new(now);

    // Finalize Snapshot Epoch 0 legitimately across all 7 nodes
    let peers_except_0 = cell.coordinators[1..].to_vec();
    let frozen0 = cell.coordinators[0]
        .run_epoch_snapshot_round(&peers_except_0)
        .await
        .unwrap();
    assert_eq!(frozen0, 0);

    // Positive control & boundary checks on check_vm_rollback_against_peers before fault injection:
    let st6 = cell.engines[6].storage.get_signing_state().unwrap();
    let own_stamp6 = st6.vm_stamp(&cell.network_id, &cell.lock_sks[6]);
    assert!(!cell.engines[6]
        .check_vm_rollback_against_peers(&[own_stamp6])
        .unwrap());
    assert!(!cell.engines[6].query_status().unwrap().self_freeze);

    let diff_epoch_same_seq = VmRollbackStamp::sign_with_key(
        &cell.network_id,
        st6.epoch_id + 1,
        st6.write_seq,
        [0xEF; 32],
        &cell.lock_sks[6],
    );
    assert!(!cell.engines[6]
        .check_vm_rollback_against_peers(&[diff_epoch_same_seq])
        .unwrap());
    assert!(!cell.engines[6].query_status().unwrap().self_freeze);

    // Same write_seq + same epoch_id + different hash triggers rollback freeze, then test same on Epoch 1 replay
    let equiv_seq_stamp = VmRollbackStamp::sign_with_key(
        &cell.network_id,
        st6.epoch_id,
        st6.write_seq,
        [0xEF; 32],
        &cell.lock_sks[6],
    );
    assert!(cell.engines[6]
        .check_vm_rollback_against_peers(&[equiv_seq_stamp])
        .unwrap());
    assert!(cell.engines[6].query_status().unwrap().self_freeze);

    // Higher write_seq in active Epoch 1 also confirms rollback remains latched!
    let fake_ep1 =
        VmRollbackStamp::sign_with_key(&cell.network_id, 1, 55, [0xEF; 32], &cell.lock_sks[6]);
    assert!(cell.engines[6]
        .check_vm_rollback_against_peers(&[fake_ep1])
        .unwrap());
    assert!(cell.engines[6].query_status().unwrap().self_freeze);

    // Replay Epoch 0 SnapshotPartialSig from peers 0..5 into Node 6 -> MUST NOT clear Self-Freeze!
    let snap0 = cell.engines[0]
        .storage
        .get_frozen_snapshot(0)
        .unwrap()
        .unwrap()
        .snapshot;
    let digest0 = snap0.signing_digest();
    for i in 0..5 {
        let mut pulse = cell.engines[i].build_peer_pulse().unwrap();
        pulse.snapshot_partial = Some(SnapshotPartialSig {
            epoch_id: 0,
            snapshot_root: snap0.snapshot_root,
            operator_idx: i as u16,
            sig: cell.lock_sks[i].sign(&digest0).to_bytes(),
        });
        cell.engines[6].handle_peer_pulse(&pulse).unwrap();
    }
    assert!(cell.engines[6].query_status().unwrap().self_freeze);
}

#[test]
fn sec_m2_corrupted_signing_state_latches_self_freeze_on_restart() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let td = TempDir::new().unwrap();
    let db_path = td.path().join("m2.redb");

    let gov = SigningKey::from_bytes(&[10; 32]);
    let lock = SigningKey::from_bytes(&[20; 32]);
    let mut r0 = RosterCheckpoint {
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
        root_stamp_pub: [1u8; 32],
        min_cert_seq: 1,
        max_retention_quarters: 44,
        snapshot_root: [0u8; 32],
        operators: vec![OperatorEntry {
            gov_pub: gov.verifying_key().to_bytes(),
            lock_pub: lock.verifying_key().to_bytes(),
            base_url: "https://op0.cell.example".to_string(),
        }],
        gov_quorum_sigs: QuorumSigBundle {
            signer_bitmap: 0,
            sigs: Vec::new(),
        },
    };
    let genesis =
        CellGenesis::create_signed(now, [1; 32], "M2".to_string(), r0.clone(), &[&gov]).unwrap();
    r0 = genesis.initial_roster;
    {
        let st = NodeStorage::open(&db_path, Some(&r0)).unwrap();
        assert!(!st.get_signing_state().unwrap().corrupt);
        assert!(!st.get_cell_meta().unwrap().self_freeze);
    }

    // Tamper SIGNING_STATE on disk with count = 999 while INGRESS_LOG has 0 entries
    {
        let db = Database::open(&db_path).unwrap();
        let wtx = db.begin_write().unwrap();
        {
            const TBL_SIG: TableDefinition<u8, &[u8]> = TableDefinition::new("SIGNING_STATE");
            let mut tbl = wtx.open_table(TBL_SIG).unwrap();
            let bogus = SigningState {
                epoch_id: 0,
                write_seq: 0,
                count: 999,
                xor_fingerprint: [0x55; 32],
                corrupt: false,
            };
            let b = serde_json::to_vec(&bogus).unwrap();
            tbl.insert(0u8, b.as_slice()).unwrap();
        }
        wtx.commit().unwrap();
    }

    // Reopening NodeStorage MUST detect mismatch and latch corrupt = true AND self_freeze = true!
    let reopened = NodeStorage::open(&db_path, None).unwrap();
    assert!(reopened.get_signing_state().unwrap().corrupt);
    assert!(reopened.get_cell_meta().unwrap().self_freeze);
}

#[test]
fn sec_m5_zero_rtt_rejects_expired_directory_and_prior_epoch_offender() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cell = TestCell::new(now);
    let r0 = cell.engines[0].storage.get_roster(0).unwrap().unwrap();
    let lock_pubs = r0.lock_pubkeys();

    // Advance to Epoch 1 roster while keeping same keys
    let mut r1 = r0.clone();
    r1.epoch_id = 1;
    r1.prev_roster_hash = r0.roster_hash().unwrap();
    r1.issued_at = now + 5;
    r1.roster_valid_until = now + 10 * 86_400;
    let d1 = r1.roster_hash().unwrap();
    let gpairs: Vec<(usize, [u8; 64])> = (0..5)
        .map(|i| (i, cell.gov_sks[i].sign(&d1).to_bytes()))
        .collect();
    r1.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(7, gpairs).unwrap();

    // Valid Tip-Only CommitQc at Epoch 1 signed by operators 0..5
    let slot = [0xAA; 32];
    let eh = [0xBB; 32];
    let recs: Vec<HmnnShardReceipt> = (0..5)
        .map(|i| {
            HmnnShardReceipt::sign(
                cell.network_id,
                1,
                slot,
                eh,
                now + 5,
                i as u16,
                &cell.lock_sks[i],
            )
        })
        .collect();
    let tip_qc = CommitQc::from_receipts(&lock_pubs, &recs).unwrap();

    // Baseline: fresh directory -> Green
    assert_eq!(
        verify_tip_only_zero_rtt(&tip_qc, &r1, &cell.directory, &[], now, now + 10),
        OfflineZeroRttVerdict::Green
    );

    // Expired directory -> Yellow
    let mut exp_dir = cell.directory.clone();
    exp_dir.valid_until = now + 1;
    assert_eq!(
        verify_tip_only_zero_rtt(&tip_qc, &r1, &exp_dir, &[], now, now + 10),
        OfflineZeroRttVerdict::Yellow
    );

    // Operator 0 equivocated in EPOCH 0 (< tip_qc.epoch_id = 1) -> MUST degrade to Yellow!
    let rec_a = HmnnShardReceipt::sign(
        cell.network_id,
        0,
        [0x01; 32],
        [0x10; 32],
        now,
        0,
        &cell.lock_sks[0],
    );
    let rec_b = HmnnShardReceipt::sign(
        cell.network_id,
        0,
        [0x01; 32],
        [0x20; 32],
        now,
        0,
        &cell.lock_sks[0],
    );
    let proof_ep0 = HmnnEquivocationProof::from_receipts(&rec_a, &rec_b, lock_pubs[0]).unwrap();
    let mut dir_with_old_offender = cell.directory.clone();
    dir_with_old_offender.offender_proofs.push(proof_ep0);
    assert_eq!(
        verify_tip_only_zero_rtt(&tip_qc, &r1, &dir_with_old_offender, &[], now, now + 10),
        OfflineZeroRttVerdict::Yellow
    );

    // Active HotKeyRevocation for operator 0 in Epoch 1 -> Yellow
    let mut hk = HotKeyRevocation {
        network_id: cell.network_id,
        epoch_id: 1,
        gov_pub: r1.operators[0].gov_pub,
        old_lock_pub: r1.operators[0].lock_pub,
        new_lock_pub: [0u8; 32],
        issued_at: now + 6,
        gov_sig: [0u8; 64],
    };
    hk.gov_sig = cell.gov_sks[0].sign(&hk.digest()).to_bytes();
    assert_eq!(
        verify_tip_only_zero_rtt(&tip_qc, &r1, &cell.directory, &[hk], now, now + 10),
        OfflineZeroRttVerdict::Yellow
    );
}

#[test]
fn sec_m6_issuer_session_cap_and_relocation_monotonicity() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cell = TestCell::new(now);
    let cur_month = epoch_month_of_utc_secs(now).unwrap();

    // Issuer enforces MAX_SESSIONS_PER_TOKEN = 16 -> 17th open challenge returns 429 TOO_MANY_REQUESTS
    for _ in 0..16 {
        cell.home_issuer
            .handle_challenge(StampChallengeRequest {
                auth_token: "alice".to_string(),
                purpose: StampPurpose::Create as u8,
                epoch_month: cur_month,
                weight_class: 128,
            })
            .unwrap();
    }
    let (status, body) = cell
        .home_issuer
        .handle_challenge(StampChallengeRequest {
            auth_token: "alice".to_string(),
            purpose: StampPurpose::Create as u8,
            epoch_month: cur_month,
            weight_class: 128,
        })
        .unwrap_err();
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body.error, "quota_exhausted");

    // apply_relocation rejects non-roster keypair and non-monotonic issued_at
    let stranger_gov = SigningKey::from_bytes(&[250; 32]);
    let stranger_del = LockDelegation::sign(
        &stranger_gov,
        cell.lock_sks[0].verifying_key().to_bytes(),
        "https://stranger.example".to_string(),
        now,
    )
    .unwrap();
    assert!(matches!(
        cell.engines[0].apply_relocation(stranger_del),
        Err(NodeError::UnauthorizedPeer(_))
    ));

    let del_100 = LockDelegation::sign(
        &cell.gov_sks[0],
        cell.lock_sks[0].verifying_key().to_bytes(),
        "https://new1.cell-a.example".to_string(),
        now + 100,
    )
    .unwrap();
    cell.engines[0].apply_relocation(del_100.clone()).unwrap();
    assert!(matches!(
        cell.engines[0].apply_relocation(del_100),
        Err(NodeError::InvalidWireFormat(_))
    ));
    let del_101 = LockDelegation::sign(
        &cell.gov_sks[0],
        cell.lock_sks[0].verifying_key().to_bytes(),
        "https://new2.cell-a.example".to_string(),
        now + 101,
    )
    .unwrap();
    cell.engines[0].apply_relocation(del_101).unwrap();
    let stored_rels = cell.engines[0].storage.get_cell_meta().unwrap().relocations;
    assert_eq!(stored_rels.len(), 1);
    assert_eq!(stored_rels[0].issued_at, now + 101);
    assert_eq!(stored_rels[0].new_base_url, "https://new2.cell-a.example");
}

async fn finalize_genesis_anchor(
    cell: &TestCell,
    ct: &InProcessClientTransport,
    retain_q: u16,
    seed: u8,
    now: u64,
) -> (HmnnAnchorParams, LockEntry, SigningKey) {
    let (params, root, recv_sk) = make_root(cell.network_id, retain_q, seed, false);
    let mut req = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params.clone(),
            lock_entry: root.clone(),
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let br = req.bundle_root().unwrap();
    req.stamp_attachment = Some(
        fetch_blind_stamp_attachment(
            ct,
            &cell.home_issuer_url,
            "alice",
            &cell.network_id,
            &br,
            StampPurpose::Create,
            128,
            now,
        )
        .await
        .unwrap(),
    );
    let resp = submit_with_relay_failover(ct, &cell.urls[0..2], &req)
        .await
        .unwrap();
    assert!(matches!(resp.results[0], BatchLockOutcome::CommitQc(_)));
    (params, root, recv_sk)
}

fn advance_roster(cell: &TestCell, epoch_id: u32, issued_at: u64, max_retention_quarters: u16) {
    let prev = cell.engines[0]
        .storage
        .get_roster(epoch_id - 1)
        .unwrap()
        .unwrap();
    let mut next = prev.clone();
    next.epoch_id = epoch_id;
    next.prev_roster_hash = prev.roster_hash().unwrap();
    next.issued_at = issued_at;
    next.roster_valid_until = issued_at + ROSTER_MAX_VALIDITY_SECS;
    next.max_retention_quarters = max_retention_quarters;
    let d = next.roster_hash().unwrap();
    let gpairs: Vec<(usize, [u8; 64])> = (0..5)
        .map(|i| (i, cell.gov_sks[i].sign(&d).to_bytes()))
        .collect();
    next.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(7, gpairs).unwrap();
    for eng in &cell.engines {
        eng.storage.store_roster(&next).unwrap();
    }
}

#[tokio::test]
async fn sec_retention_a1_child_spend_honors_purge_grace() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cell = TestCell::new(now);
    let ct = cell.client_transport();
    let q_2026_q4 = encode_quarter(2026, 4).unwrap();

    let (params, root, recv_sk) = finalize_genesis_anchor(&cell, &ct, q_2026_q4, 101, now).await;

    // Advance clock past 2026-Q4 end into the 30-day post-quarter purge grace window
    // and keep the cell roster heartbeat current so RosterStalled does not trigger.
    let purge_after = humoco_proto::bucket_purge_after_secs(q_2026_q4).unwrap();
    cell.clock.set_secs(purge_after - 10);
    advance_roster(&cell, 1, purge_after - 10, 44);

    // New genesis on already-expired quarter is rejected.
    let (params_new, root_new, _) = make_root(cell.network_id, q_2026_q4, 121, false);
    let req_new = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params_new,
            lock_entry: root_new,
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let err_exp = cell.engines[0]
        .process_lock_batch(&req_new, false)
        .unwrap_err();
    assert!(
        matches!(&err_exp, NodeError::InvalidWireFormat(msg) if msg.contains("already expired")),
        "unexpected error for expired genesis: {err_exp:?}"
    );

    // Existing depth == 1 child MUST succeed during the 30-day post-quarter purge grace window.
    let (child1, recv_child) = make_child(&params, root.slot, 0, 1, &recv_sk, 125, false);
    let req_child1 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params.clone(),
            lock_entry: child1.clone(),
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let resp_child1 = submit_with_relay_failover(&ct, &cell.urls[0..2], &req_child1)
        .await
        .unwrap();
    assert!(matches!(
        resp_child1.results[0],
        BatchLockOutcome::CommitQc(_)
    ));

    // Exact purge boundary removes even depth >= 1 grace.
    cell.clock.set_secs(purge_after);
    let (child2, _) = make_child(&params, child1.slot, 0, 2, &recv_child, 130, false);
    let req_after_purge = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params,
            lock_entry: child2,
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let err_purged = cell.engines[0]
        .process_lock_batch(&req_after_purge, false)
        .unwrap_err();
    assert!(
        matches!(&err_purged, NodeError::InvalidWireFormat(msg) if msg.contains("already expired")),
        "unexpected error at exact purge boundary: {err_purged:?}"
    );
}

#[tokio::test]
async fn sec_retention_a1_child_spend_survives_lowered_cell_cap() {
    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let cell = TestCell::new(now);
    let ct = cell.client_transport();
    let q_2029_q4 = encode_quarter(2029, 4).unwrap();

    let (params, root, recv_sk) = finalize_genesis_anchor(&cell, &ct, q_2029_q4, 106, now).await;

    // Lower active roster retention cap from 44 to 8 quarters (policy reduction).
    advance_roster(&cell, 1, now + 5, 8);

    // New genesis exceeding lowered cap fails closed.
    let (params_new, root_new, _) = make_root(cell.network_id, q_2029_q4, 111, false);
    let req_new = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params_new,
            lock_entry: root_new,
            initial_allowance: 127,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let err_cap = cell.engines[0]
        .process_lock_batch(&req_new, false)
        .unwrap_err();
    assert!(
        matches!(&err_cap, NodeError::InvalidWireFormat(msg) if msg.contains("exceeds retention horizon")),
        "unexpected error for new genesis above lowered cap: {err_cap:?}"
    );

    // Existing depth == 1 child on previously admitted long anchor MUST still succeed.
    let (child1, _) = make_child(&params, root.slot, 0, 1, &recv_sk, 115, false);
    let req_child1 = LockBatchRequest {
        version: 1,
        items: vec![LockBatchItem {
            anchor_params: params,
            lock_entry: child1,
            initial_allowance: 0,
            qc_hint: None,
        }],
        stamp_attachment: None,
    };
    let resp_child1 = submit_with_relay_failover(&ct, &cell.urls[0..2], &req_child1)
        .await
        .unwrap();
    assert!(matches!(
        resp_child1.results[0],
        BatchLockOutcome::CommitQc(_)
    ));
}
