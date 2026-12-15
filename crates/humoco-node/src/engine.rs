//! Core HMNN v2+ `NodeEngine`: 4-step independent sibling verification behind relay,
//! `QC_E`-healing, `HmnnEquivocationProof`, `H4` stall fence, `H5` VM-rollback `Self-Freeze`,
//! Shadow-Warm-Up, 3-step `EpochFrozenSnapshot`, and top-of-hour `RosterHeartbeat`.

use crate::clock::Clock;
use crate::error::NodeError;
use crate::gcra::ForeignPostageGcra;
use crate::storage::{
    CellPersistentMeta, CommitSlotMutation, NodeStorage, SlotState, StoredSlotRecord,
};
use ed25519_dalek::{Signer, SigningKey};
use humoco_proto::hmnn::{
    derive_child_allowance, duration_factor_with_grace, quorum_threshold, required_create_weight,
    AnchorLockSlotView, AnchorLocksResponse, BatchLockOutcome, CellMode, CommitQc,
    DeltaPageResponse, EpochFrozenSnapshot, GovernanceProposal, HeartbeatPartialSig,
    HmnnEquivocationProof, HmnnShardReceipt, HotKeyRevocation, LockBatchRequest, LockBatchResponse,
    LockDelegation, NodeStatusResponse, ObservedPeerStamp, PeerPulsePayload, QuorumSigBundle,
    RosterChainResponse, RosterCheckpoint, RosterHeartbeat, SnapshotPageResponse,
    SnapshotPartialSig, StampPurpose, VmRollbackStamp, WireSlotStateTag, LIVE_CLOCK_SKEW_SECS,
    MAX_ENTRIES_PER_ANCHOR, MAX_PATH_DEPTH, MAX_SPLITS_PER_PATH, PEER_AUTH_CLOCK_SKEW_SECS,
    PEER_NONCE_TTL_SECS, ROSTER_STALL_TIMEOUT_SECS,
};
use humoco_proto::{derive_slot, LockEntry};
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Configuration for `NodeEngine`.
#[derive(Clone, Debug, Default)]
pub struct NodeConfig {
    /// Optional out-of-protocol bilateral `cell_id -> custom_Q_day` GCRA overrides.
    pub custom_cell_rates: HashMap<[u8; 32], u64>,
    /// Start in Shadow-Warm-Up (`signing_ready = false`) until catch-up finishes.
    pub start_in_shadow_warmup: bool,
}

type HeartbeatPartialMap = HashMap<(u32, u64), HashMap<u16, [u8; 64]>>;
type SnapshotPartialMap = HashMap<(u32, [u8; 32]), HashMap<u16, [u8; 64]>>;

/// Core stateful engine for one HMNN v2+ operator node (`S = 1`).
pub struct NodeEngine {
    /// Persistent `redb` + RAM pre-index.
    pub storage: Arc<NodeStorage>,
    /// Injectable UTC clock.
    pub clock: Arc<dyn Clock>,
    /// Hot daily lock-signing & `RosterHeartbeat` key (`lock_sk`).
    pub lock_sk: SigningKey,
    /// Cached `lock_pub`.
    pub lock_pub: [u8; 32],
    /// Volatile 3-bucket GCRA rate limiter.
    pub gcra: Mutex<ForeignPostageGcra>,
    /// Serializes slot/anchor/epoch state mutations to prevent concurrent TOCTOU equivocation.
    write_lock: Mutex<()>,
    /// `true` when Shadow-Warm-Up finished and node signs new receipts.
    signing_ready: AtomicBool,
    /// `X-Hmnn-Nonce` replay window cache (`nonce_hex -> seen_at_secs`).
    nonce_cache: Mutex<HashMap<String, u64>>,
    /// Collected informal governance proposals.
    proposals: RwLock<Vec<GovernanceProposal>>,
    /// Partial `RosterHeartbeat` sigs collected for `(epoch_id, bucket_ts)`.
    hb_partials: Mutex<HeartbeatPartialMap>,
    /// Partial `EpochFrozenSnapshot` sigs collected for `(epoch_id, snapshot_root)`.
    snap_partials: Mutex<SnapshotPartialMap>,
    /// Highest VM rollback stamps observed for peers (`peer_lock_pub -> VmRollbackStamp`).
    observed_peer_stamps: Mutex<HashMap<[u8; 32], VmRollbackStamp>>,
    /// Collected verified `HmnnEquivocationProof`s.
    equivocations: Mutex<HashMap<[u8; 32], HmnnEquivocationProof>>,
}

impl NodeEngine {
    /// Constructs a `NodeEngine` over `storage`.
    pub fn new(
        storage: Arc<NodeStorage>,
        clock: Arc<dyn Clock>,
        lock_sk: SigningKey,
        cfg: NodeConfig,
    ) -> Self {
        let lock_pub = lock_sk.verifying_key().to_bytes();
        Self {
            storage,
            clock,
            lock_sk,
            lock_pub,
            gcra: Mutex::new(ForeignPostageGcra::new(cfg.custom_cell_rates)),
            write_lock: Mutex::new(()),
            signing_ready: AtomicBool::new(!cfg.start_in_shadow_warmup),
            nonce_cache: Mutex::new(HashMap::new()),
            proposals: RwLock::new(Vec::new()),
            hb_partials: Mutex::new(HashMap::new()),
            snap_partials: Mutex::new(HashMap::new()),
            observed_peer_stamps: Mutex::new(HashMap::new()),
            equivocations: Mutex::new(HashMap::new()),
        }
    }

    /// Returns whether the node is actively signing (`signing_ready == true`).
    pub fn is_signing_ready(&self) -> bool {
        self.signing_ready.load(Ordering::SeqCst)
    }

    /// Enters Shadow-Warm-Up Phase B (persists valid inbound `/v1/lock` writes without signing).
    pub fn enter_shadow_warmup(&self) {
        self.signing_ready.store(false, Ordering::SeqCst);
    }

    /// Completes Shadow-Warm-Up Phase C (`signing_ready = true`).
    pub fn finish_shadow_warmup(&self) {
        self.signing_ready.store(true, Ordering::SeqCst);
    }

    /// Checks `H4` `48h` `roster_stalled` write-fence (`SPEC.md` §3.4 & BLUEPRINT H4).
    pub fn is_roster_stalled(&self, meta: &CellPersistentMeta) -> bool {
        let now = self.clock.now_utc_secs();
        now > meta
            .signed_roster_ts
            .saturating_add(ROSTER_STALL_TIMEOUT_SECS)
            .saturating_add(LIVE_CLOCK_SKEW_SECS)
            || now.saturating_add(LIVE_CLOCK_SKEW_SECS) < meta.signed_roster_ts
    }

    fn ensure_write_allowed(&self, meta: &CellPersistentMeta) -> Result<(), NodeError> {
        if meta.self_freeze {
            return Err(NodeError::SelfFreeze);
        }
        if self.is_roster_stalled(meta) {
            return Err(NodeError::RosterStalled);
        }
        Ok(())
    }

    fn is_own_lock_key_revoked(&self, meta: &CellPersistentMeta, roster_epoch: u32) -> bool {
        meta.hot_key_revocations
            .iter()
            .any(|r| r.epoch_id == roster_epoch && r.old_lock_pub == self.lock_pub)
    }

    /// Verifies `X-Hmnn-*` timestamp (`±60s`), `120s` nonce replay window, and active roster membership.
    ///
    /// `allow_candidate` MUST only be `true` on read-only sync routes (`/v1/sync/delta`, `/v1/snapshot/{epoch}`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_peer_auth(
        &self,
        peer_pub_hex: &str,
        ts_str: &str,
        nonce_hex: &str,
        sig_hex: &str,
        method: &str,
        path_and_query: &str,
        raw_body: &[u8],
        allow_candidate: bool,
    ) -> Result<[u8; 32], NodeError> {
        let peer_pub = humoco_proto::decode_hex_fixed::<32>(peer_pub_hex)
            .map_err(|e| NodeError::UnauthorizedPeer(e.to_string()))?;
        let sig = humoco_proto::decode_hex_fixed::<64>(sig_hex)
            .map_err(|e| NodeError::UnauthorizedPeer(e.to_string()))?;
        let ts: u64 = ts_str
            .parse()
            .map_err(|_| NodeError::UnauthorizedPeer("invalid X-Hmnn-Timestamp".to_string()))?;
        let now = self.clock.now_utc_secs();
        if now.abs_diff(ts) > PEER_AUTH_CLOCK_SKEW_SECS {
            return Err(NodeError::UnauthorizedPeer(
                "X-Hmnn-Timestamp outside +-60s window".to_string(),
            ));
        }
        if nonce_hex.len() != 32 || !nonce_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(NodeError::UnauthorizedPeer(
                "X-Hmnn-Nonce must be 32 hex chars".to_string(),
            ));
        }

        let meta = self.storage.get_cell_meta()?;
        let active_roster = self
            .storage
            .get_roster(meta.active_roster_epoch)?
            .ok_or_else(|| NodeError::Internal("active roster missing".to_string()))?;

        // Check peer is in active roster (or authenticated candidate proposal for read-only sync) and not revoked.
        let revoked = meta
            .hot_key_revocations
            .iter()
            .any(|r| r.epoch_id == active_roster.epoch_id && r.old_lock_pub == peer_pub);
        if revoked {
            return Err(NodeError::UnauthorizedPeer(
                "peer lock_pub revoked via HotKeyRevocation".to_string(),
            ));
        }
        let known_active = active_roster
            .operators
            .iter()
            .any(|o| o.lock_pub == peer_pub);
        let known_candidate = allow_candidate
            && self.proposals.read().iter().any(|p| {
                p.candidate_roster
                    .operators
                    .iter()
                    .any(|o| o.lock_pub == peer_pub)
            });
        if !known_active && !known_candidate {
            return Err(NodeError::UnauthorizedPeer(
                "unknown X-Hmnn-Peer-Pub".to_string(),
            ));
        }

        humoco_proto::hmnn::verify_peer_envelope(
            &peer_pub,
            method,
            path_and_query,
            ts,
            nonce_hex,
            raw_body,
            &sig,
        )
        .map_err(|_| NodeError::UnauthorizedPeer("invalid X-Hmnn-Sig".to_string()))?;

        // Replay check within 120s
        let mut cache = self.nonce_cache.lock();
        cache.retain(|_, &mut seen_at| now.saturating_sub(seen_at) <= PEER_NONCE_TTL_SECS);
        if cache.contains_key(nonce_hex) {
            return Err(NodeError::NonceReplay);
        }
        cache.insert(nonce_hex.to_string(), now);
        Ok(peer_pub)
    }

    /// **Mandatory 4-Step Independent Sibling Verification Pipeline (`SPEC.md` §5.3).**
    ///
    /// Executed by every sibling behind `POST /v1/lock` and locally by the relay on `POST /v1/lock/quorum`.
    /// When `bypass_gcra == true` (used strictly by `GET /v1/sync/delta` catch-up / snapshot reconciliation),
    /// Steps 1–3 still enforce full cryptographic & `branch_allowance` validity while skipping Step 4 GCRA rejections.
    pub fn process_lock_batch(
        &self,
        req: &LockBatchRequest,
        bypass_gcra: bool,
    ) -> Result<LockBatchResponse, NodeError> {
        self.process_lock_batch_in_epoch(req, bypass_gcra, None)
    }

    fn process_lock_batch_in_epoch(
        &self,
        req: &LockBatchRequest,
        bypass_gcra: bool,
        target_epoch_override: Option<u32>,
    ) -> Result<LockBatchResponse, NodeError> {
        let _write_guard = self.write_lock.lock();
        let meta = self.storage.get_cell_meta()?;
        if !bypass_gcra {
            self.ensure_write_allowed(&meta)?;
        }
        let active_roster = self
            .storage
            .get_roster(meta.active_roster_epoch)?
            .ok_or_else(|| NodeError::Internal("active roster missing".to_string()))?;
        let now_secs = self.clock.now_utc_secs();
        let now_ms = self.clock.now_utc_ms();
        let epoch_id = target_epoch_override.unwrap_or(meta.active_snapshot_epoch);

        // =========================================================================
        // STEP 1 — Idempotency Short-Circuit (~5 µs):
        // If ALL entries in the batch already exist with identical `entry_hash`,
        // immediately return stored CommitQCs / receipts with 0 stamp CPU & 0 GCRA!
        // =========================================================================
        if let Some(idempotent_resp) = self.try_idempotency_short_circuit(
            req,
            &meta,
            &active_roster,
            epoch_id,
            now_secs,
            bypass_gcra,
        )? {
            return Ok(idempotent_resp);
        }

        // =========================================================================
        // STEP 2 — Structure & Fail-Fast Stamp/Cert Check (< 100 µs):
        // Validate `pow_nonce == 0`, ascending depth, `network_id`, `Draining`,
        // and verify `StampAttachment` against `FederationDirectory` + `bundle_root`
        // BEFORE reading parents or touching `redb`!
        // =========================================================================
        req.validate()?;
        let mut has_depth_zero = false;
        for item in &req.items {
            if item.anchor_params.network_id != meta.network_id {
                return Err(NodeError::InvalidWireFormat(
                    "anchor network_id mismatches local cell".to_string(),
                ));
            }
            if item.lock_entry.depth > MAX_PATH_DEPTH {
                return Err(NodeError::InvalidWireFormat(
                    "depth exceeds MAX_PATH_DEPTH (256)".to_string(),
                ));
            }
            if item.lock_entry.depth == 0 {
                has_depth_zero = true;
                if active_roster.cell_mode == CellMode::Draining {
                    return Err(NodeError::CellDraining);
                }
            }
            item.anchor_params
                .validate_retention(
                    now_secs,
                    None,
                    active_roster.max_retention_quarters,
                    item.lock_entry.depth == 0,
                )
                .map_err(|e| NodeError::InvalidWireFormat(e.to_string()))?;
        }

        if let Some(stamp) = &req.stamp_attachment {
            if has_depth_zero && stamp.purpose == StampPurpose::Postage {
                return Err(NodeError::InvalidStamp(
                    "POSTAGE stamp rejected on depth == 0 batch".to_string(),
                ));
            }
            if !has_depth_zero && stamp.purpose == StampPurpose::Create {
                return Err(NodeError::InvalidStamp(
                    "CREATE stamp rejected on depth >= 1 batch".to_string(),
                ));
            }
            if stamp.purpose == StampPurpose::Create && stamp.cert.issuer_cell_id != meta.network_id
            {
                return Err(NodeError::CreateForeignCellForbidden);
            }
            let dir = self.storage.get_directory()?.ok_or_else(|| {
                NodeError::InvalidDelegationCert("FederationDirectory missing".to_string())
            })?;
            if now_secs > dir.valid_until {
                return Err(NodeError::InvalidDelegationCert(
                    "FederationDirectory expired".to_string(),
                ));
            }
            let issuer_entry = dir
                .find_allied_cell(&stamp.cert.issuer_cell_id)
                .ok_or_else(|| {
                    NodeError::InvalidDelegationCert(
                        "issuer cell missing from directory".to_string(),
                    )
                })?;
            let bundle_root = req.bundle_root()?;
            stamp
                .verify(&meta.network_id, &bundle_root, issuer_entry, now_secs)
                .map_err(|e| {
                    let msg = e.to_string();
                    if msg.contains("DelegationCert") || msg.contains("directory") {
                        NodeError::InvalidDelegationCert(msg)
                    } else {
                        NodeError::InvalidStamp(msg)
                    }
                })?;
        } else if has_depth_zero {
            let all_depth0_covered_by_existing_or_qc = req
                .items
                .iter()
                .filter(|it| it.lock_entry.depth == 0)
                .all(|it| {
                    let eh = it.lock_entry.entry_hash().ok();
                    let already_stored = eh.is_some()
                        && self
                            .storage
                            .ram_lookup_in_epoch(epoch_id, &it.lock_entry.slot)
                            .map(|c| Some(c.entry_hash) == eh && !c.is_conflicted)
                            .unwrap_or(false);
                    let valid_delta_qc = bypass_gcra
                        && it.qc_hint.as_ref().is_some_and(|qc| {
                            qc.network_id == meta.network_id
                                && qc.slot == it.lock_entry.slot
                                && Some(qc.entry_hash) == eh
                                && self
                                    .storage
                                    .get_roster(qc.epoch_id)
                                    .ok()
                                    .flatten()
                                    .is_some_and(|r| {
                                        qc.verify_with_lock_pubkeys(&r.lock_pubkeys()).is_ok()
                                    })
                        });
                    already_stored || valid_delta_qc
                });
            if !all_depth0_covered_by_existing_or_qc {
                return Err(NodeError::StampRequired);
            }
        }

        // =========================================================================
        // STEP 3 — Chain, `branch_allowance` & Postage Verification:
        // Verify causal parent linkage (across `E` / `E+1` or earlier items in this batch),
        // conflict tombstones, 50/50 inheritance, `MAX_SPLITS_PER_PATH = 6`, `16_384` cap,
        // and check `weight_class >= total_postage` (or `W_create`).
        // =========================================================================
        let mut total_required_weight: u64 = 0;
        let mut unseen_unattested_weight: u64 = 0;
        let mut newly_inserted_postage: u64 = 0;

        // Track virtual items added earlier in this same batch so multi-hop batches work seamlessly.
        let mut batch_parents: HashMap<[u8; 32], (LockEntry, u8, u8)> = HashMap::new();
        let mut new_count_by_anchor: HashMap<[u8; 32], u32> = HashMap::new();
        let mut mutations: Vec<CommitSlotMutation> = Vec::new();
        let mut seen_slots_in_batch: HashSet<[u8; 32]> = HashSet::new();

        // Collect outputs in request order.
        enum PendingOutcome {
            AlreadyFinalized(CommitQc),
            AlreadyStored(HmnnShardReceipt),
            NewCommit {
                slot: [u8; 32],
                entry_hash: [u8; 32],
            },
        }
        let mut pending_outcomes: Vec<PendingOutcome> = Vec::with_capacity(req.items.len());

        let sign_allowed =
            self.is_signing_ready() && !self.is_own_lock_key_revoked(&meta, active_roster.epoch_id);
        let my_op_idx = active_roster.operator_index_by_lock_pub(&self.lock_pub);

        for item in &req.items {
            let anchor_id = item.anchor_params.anchor_id();
            let slot = item.lock_entry.slot;
            if !seen_slots_in_batch.insert(slot) {
                return Err(NodeError::InvalidWireFormat(
                    "duplicate slot inside single LockBatchRequest".to_string(),
                ));
            }
            let expected_slot = derive_slot_for_check(&anchor_id, &item.lock_entry)?;
            let _ = expected_slot; // `LockEntry` embeds `slot` directly; `derive_slot` uses L1 `ds_tag`.
            let entry_hash = item
                .lock_entry
                .entry_hash()
                .map_err(|e| NodeError::InvalidWireFormat(e.to_string()))?;

            // Resolve existing slot across active `epoch_id` and prior epochs (`H3` invariant across cutover!).
            let existing_with_ep = if let Some(rec) = self.storage.get_slot(epoch_id, &slot)? {
                Some((epoch_id, rec))
            } else {
                self.storage.get_latest_slot(&slot)?
            };
            let mut qc_hint_to_apply = item.qc_hint.clone();
            if let Some(qc) = &qc_hint_to_apply {
                let qc_roster = self.storage.get_roster(qc.epoch_id)?.ok_or_else(|| {
                    NodeError::InvalidSignature("unknown CommitQc epoch".to_string())
                })?;
                qc.verify_with_lock_pubkeys(&qc_roster.lock_pubkeys())?;
                if qc.network_id != meta.network_id
                    || qc.slot != slot
                    || qc.entry_hash != entry_hash
                {
                    qc_hint_to_apply = None;
                }
            }

            if let Some((existing_epoch_id, existing)) = existing_with_ep {
                let existing_primary = existing.primary_entry()?;
                let existing_hash = existing_primary
                    .entry_hash()
                    .map_err(|e| NodeError::InvalidWireFormat(e.to_string()))?;

                match &existing.state {
                    SlotState::Finalized { commit_qc, .. } => {
                        if commit_qc.entry_hash == entry_hash {
                            batch_parents.insert(
                                slot,
                                (
                                    existing_primary,
                                    existing.branch_allowance,
                                    existing.path_split_count,
                                ),
                            );
                            pending_outcomes
                                .push(PendingOutcome::AlreadyFinalized(commit_qc.clone()));
                            continue;
                        }
                        if let Some(competing_qc) = qc_hint_to_apply {
                            // Two valid conflicting CommitQCs -> DualQcLocked tombstone (commit tombstone ONLY, never earlier uncommitted batch items!).
                            let mut tombstone = existing.clone();
                            tombstone.state = SlotState::DualQcLocked {
                                entry_a_bytes: existing_primary
                                    .to_wire_bytes()
                                    .map_err(|e| NodeError::Internal(e.to_string()))?
                                    .to_vec(),
                                entry_b_bytes: item
                                    .lock_entry
                                    .to_wire_bytes()
                                    .map_err(|e| NodeError::Internal(e.to_string()))?
                                    .to_vec(),
                                qc_a: commit_qc.clone(),
                                qc_b: competing_qc,
                            };
                            self.storage
                                .commit_slot_mutations(vec![CommitSlotMutation {
                                    epoch_id: existing_epoch_id,
                                    slot,
                                    anchor_id,
                                    anchor_params_bytes: item.anchor_params.to_bytes().to_vec(),
                                    is_new_slot: false,
                                    is_depth_zero: false,
                                    is_foreign_postage: false,
                                    record: tombstone,
                                    stamp_attachment: None,
                                }])?;
                        }
                        return Err(NodeError::SlotConflict {
                            min_entry_hex: Some(hex::encode(
                                existing_primary
                                    .to_wire_bytes()
                                    .map_err(|e| NodeError::Internal(e.to_string()))?,
                            )),
                            max_entry_hex: Some(hex::encode(
                                item.lock_entry
                                    .to_wire_bytes()
                                    .map_err(|e| NodeError::Internal(e.to_string()))?,
                            )),
                        });
                    }
                    SlotState::Conflict {
                        min_entry_bytes,
                        max_entry_bytes,
                    } => {
                        if let Some(qc) = qc_hint_to_apply {
                            let (new_allow, new_splits, init_allow, w_units) = self
                                .recompute_slot_metadata_for_winner(
                                    &item.lock_entry,
                                    &item.anchor_params,
                                    &existing,
                                    if item.lock_entry.depth == 0 {
                                        Some(item.initial_allowance)
                                    } else {
                                        None
                                    },
                                    &batch_parents,
                                    now_secs,
                                )?;
                            let mut healed = existing.clone();
                            healed.branch_allowance = new_allow;
                            healed.path_split_count = new_splits;
                            healed.initial_allowance = init_allow;
                            healed.accounted_weight_units = w_units;
                            healed.state = SlotState::Finalized {
                                entry_bytes: item
                                    .lock_entry
                                    .to_wire_bytes()
                                    .map_err(|e| NodeError::Internal(e.to_string()))?
                                    .to_vec(),
                                commit_qc: qc.clone(),
                            };
                            mutations.push(CommitSlotMutation {
                                epoch_id: existing_epoch_id,
                                slot,
                                anchor_id,
                                anchor_params_bytes: item.anchor_params.to_bytes().to_vec(),
                                is_new_slot: false,
                                is_depth_zero: false,
                                is_foreign_postage: false,
                                record: healed,
                                stamp_attachment: None,
                            });
                            pending_outcomes.push(PendingOutcome::AlreadyFinalized(qc));
                            continue;
                        }
                        return Err(NodeError::SlotConflict {
                            min_entry_hex: Some(hex::encode(min_entry_bytes)),
                            max_entry_hex: Some(hex::encode(max_entry_bytes)),
                        });
                    }
                    SlotState::DualQcLocked {
                        entry_a_bytes,
                        entry_b_bytes,
                        ..
                    } => {
                        return Err(NodeError::SlotConflict {
                            min_entry_hex: Some(hex::encode(entry_a_bytes)),
                            max_entry_hex: Some(hex::encode(entry_b_bytes)),
                        });
                    }
                    SlotState::FirstWrite {
                        entry_bytes,
                        receipt,
                    } => {
                        if existing_hash == entry_hash {
                            // Account required weight if this batch also contains unseen entries
                            total_required_weight = total_required_weight
                                .saturating_add(u64::from(existing.accounted_weight_units));
                            batch_parents.insert(
                                slot,
                                (
                                    existing_primary,
                                    existing.branch_allowance,
                                    existing.path_split_count,
                                ),
                            );
                            if let Some(qc) = qc_hint_to_apply {
                                let mut healed = existing.clone();
                                healed.state = SlotState::Finalized {
                                    entry_bytes: entry_bytes.clone(),
                                    commit_qc: qc.clone(),
                                };
                                mutations.push(CommitSlotMutation {
                                    epoch_id: existing_epoch_id,
                                    slot,
                                    anchor_id,
                                    anchor_params_bytes: item.anchor_params.to_bytes().to_vec(),
                                    is_new_slot: false,
                                    is_depth_zero: false,
                                    is_foreign_postage: false,
                                    record: healed,
                                    stamp_attachment: None,
                                });
                                pending_outcomes.push(PendingOutcome::AlreadyFinalized(qc));
                                continue;
                            }
                            let rec = match receipt {
                                Some(r) => r.clone(),
                                None => {
                                    if !sign_allowed {
                                        return Err(NodeError::SelfFreeze);
                                    }
                                    let idx = my_op_idx.ok_or_else(|| {
                                        NodeError::UnauthorizedPeer(
                                            "not in active roster".to_string(),
                                        )
                                    })?;
                                    HmnnShardReceipt::sign(
                                        meta.network_id,
                                        active_roster.epoch_id,
                                        slot,
                                        entry_hash,
                                        now_secs,
                                        idx,
                                        &self.lock_sk,
                                    )
                                }
                            };
                            pending_outcomes.push(PendingOutcome::AlreadyStored(rec));
                            continue;
                        } else {
                            // Competing valid entry on un-QC'd slot! Verify before tombstoning in `existing_epoch_id`.
                            let _ = self.validate_entry_and_allowance(
                                item,
                                &anchor_id,
                                &meta,
                                &batch_parents,
                                &mut new_count_by_anchor,
                                now_secs,
                                false,
                            )?;
                            let item_wire = item
                                .lock_entry
                                .to_wire_bytes()
                                .map_err(|e| NodeError::Internal(e.to_string()))?
                                .to_vec();
                            let (min_bytes, max_bytes) = if existing_hash < entry_hash {
                                (entry_bytes.clone(), item_wire)
                            } else {
                                (item_wire, entry_bytes.clone())
                            };
                            let mut conflicted = existing.clone();
                            conflicted.state = SlotState::Conflict {
                                min_entry_bytes: min_bytes.clone(),
                                max_entry_bytes: max_bytes.clone(),
                            };
                            // Persist deterministic Conflict tombstone immediately!
                            self.storage
                                .commit_slot_mutations(vec![CommitSlotMutation {
                                    epoch_id: existing_epoch_id,
                                    slot,
                                    anchor_id,
                                    anchor_params_bytes: item.anchor_params.to_bytes().to_vec(),
                                    is_new_slot: false,
                                    is_depth_zero: false,
                                    is_foreign_postage: false,
                                    record: conflicted,
                                    stamp_attachment: None,
                                }])?;
                            return Err(NodeError::SlotConflict {
                                min_entry_hex: Some(hex::encode(min_bytes)),
                                max_entry_hex: Some(hex::encode(max_bytes)),
                            });
                        }
                    }
                }
            }

            // New slot in active epoch: validate causal chain, allowance, split limit, anchor limit
            let (stored_allowance, path_split_count, weight_units) = self
                .validate_entry_and_allowance(
                    item,
                    &anchor_id,
                    &meta,
                    &batch_parents,
                    &mut new_count_by_anchor,
                    now_secs,
                    true,
                )?;

            total_required_weight = total_required_weight.saturating_add(u64::from(weight_units));
            if !(bypass_gcra && qc_hint_to_apply.is_some()) {
                unseen_unattested_weight =
                    unseen_unattested_weight.saturating_add(u64::from(weight_units));
            }
            if item.lock_entry.depth >= 1 {
                newly_inserted_postage =
                    newly_inserted_postage.saturating_add(u64::from(weight_units));
            }

            batch_parents.insert(
                slot,
                (item.lock_entry.clone(), stored_allowance, path_split_count),
            );

            let receipt = if sign_allowed {
                let idx = my_op_idx.ok_or_else(|| {
                    NodeError::UnauthorizedPeer("not in active roster".to_string())
                })?;
                Some(HmnnShardReceipt::sign(
                    meta.network_id,
                    active_roster.epoch_id,
                    slot,
                    entry_hash,
                    now_secs,
                    idx,
                    &self.lock_sk,
                ))
            } else {
                None
            };

            let state = if let Some(qc) = qc_hint_to_apply {
                SlotState::Finalized {
                    entry_bytes: item
                        .lock_entry
                        .to_wire_bytes()
                        .map_err(|e| NodeError::Internal(e.to_string()))?
                        .to_vec(),
                    commit_qc: qc,
                }
            } else {
                SlotState::FirstWrite {
                    entry_bytes: item
                        .lock_entry
                        .to_wire_bytes()
                        .map_err(|e| NodeError::Internal(e.to_string()))?
                        .to_vec(),
                    receipt,
                }
            };

            let is_foreign_postage = item.lock_entry.depth >= 1
                && weight_units > 0
                && req
                    .stamp_attachment
                    .as_ref()
                    .map(|s| s.cert.issuer_cell_id != meta.network_id)
                    .unwrap_or(false);

            mutations.push(CommitSlotMutation {
                epoch_id,
                slot,
                anchor_id,
                anchor_params_bytes: item.anchor_params.to_bytes().to_vec(),
                is_new_slot: true,
                is_depth_zero: item.lock_entry.depth == 0,
                is_foreign_postage,
                record: StoredSlotRecord {
                    anchor_id,
                    branch_allowance: stored_allowance,
                    path_split_count,
                    initial_allowance: item.initial_allowance,
                    accounted_weight_units: weight_units,
                    state,
                },
                stamp_attachment: if item.lock_entry.depth == 0 || weight_units > 0 {
                    req.stamp_attachment.clone()
                } else {
                    None
                },
            });
            pending_outcomes.push(PendingOutcome::NewCommit { slot, entry_hash });
        }

        // Check total weight against StampAttachment weight_class
        if let Some(stamp) = &req.stamp_attachment {
            if total_required_weight > 0 && u64::from(stamp.weight_class) < total_required_weight {
                return Err(NodeError::InvalidStamp(format!(
                    "stamp weight_class {} < required weight {}",
                    stamp.weight_class, total_required_weight
                )));
            }
        } else if unseen_unattested_weight > 0 {
            return Err(NodeError::StampRequired);
        }

        // =========================================================================
        // STEP 4 — 3 GCRA Leaky Buckets & Atomic Commit:
        // Executed ONLY if `newly_inserted_postage > 0` AND foreign `issuer_cell_id`.
        // =========================================================================
        if !bypass_gcra && newly_inserted_postage > 0 {
            if let Some(stamp) = &req.stamp_attachment {
                if stamp.cert.issuer_cell_id != meta.network_id {
                    let mut gcra = self.gcra.lock();
                    gcra.try_consume(
                        stamp.cert.issuer_cell_id,
                        stamp.cert.server_id,
                        stamp.cert.server_share_bps,
                        newly_inserted_postage,
                        now_ms,
                    )
                    .map_err(|e| NodeError::QuotaExhausted {
                        retry_after_secs: e.retry_after_secs,
                        bucket: e.bucket,
                    })?;
                }
            }
        }

        // Collect response outcomes from committed mutations before committing.
        let mut results = Vec::with_capacity(pending_outcomes.len());
        let mut mut_by_slot: HashMap<[u8; 32], BatchLockOutcome> = HashMap::new();
        for m in &mutations {
            match &m.record.state {
                SlotState::Finalized { commit_qc, .. } => {
                    mut_by_slot.insert(m.slot, BatchLockOutcome::CommitQc(commit_qc.clone()));
                }
                SlotState::FirstWrite {
                    receipt: Some(rec), ..
                } => {
                    mut_by_slot.insert(m.slot, BatchLockOutcome::Receipt(rec.clone()));
                }
                _ => {}
            }
        }

        if !mutations.is_empty() {
            self.storage.commit_slot_mutations(mutations)?;
        }

        for po in pending_outcomes {
            match po {
                PendingOutcome::AlreadyFinalized(qc) => {
                    results.push(BatchLockOutcome::CommitQc(qc));
                }
                PendingOutcome::AlreadyStored(rec) => {
                    results.push(BatchLockOutcome::Receipt(rec));
                }
                PendingOutcome::NewCommit { slot, entry_hash } => {
                    if let Some(outcome) = mut_by_slot.remove(&slot) {
                        results.push(outcome);
                    } else {
                        // Shadow-Warm-Up stored entry without signing; return unsigned placeholder?
                        // Wait: callers during Shadow-Warm-Up do not collect receipts from shadow nodes.
                        results.push(BatchLockOutcome::Receipt(HmnnShardReceipt {
                            network_id: meta.network_id,
                            epoch_id: active_roster.epoch_id,
                            slot,
                            entry_hash,
                            timestamp: now_secs,
                            operator_idx: my_op_idx.unwrap_or(0),
                            reserved: 0,
                            sig: [0u8; 64],
                        }));
                    }
                }
            }
        }

        Ok(LockBatchResponse {
            version: 1,
            epoch_id: active_roster.epoch_id,
            results,
        })
    }

    fn try_idempotency_short_circuit(
        &self,
        req: &LockBatchRequest,
        meta: &CellPersistentMeta,
        active_roster: &RosterCheckpoint,
        epoch_id: u32,
        now_secs: u64,
        bypass_gcra: bool,
    ) -> Result<Option<LockBatchResponse>, NodeError> {
        if req.items.is_empty() {
            return Ok(None);
        }
        let mut all_match = true;
        for item in &req.items {
            if item.lock_entry.pow_nonce != 0 {
                return Err(NodeError::InvalidWireFormat(
                    "non-zero pow_nonce forbidden".to_string(),
                ));
            }
            let entry_hash = item
                .lock_entry
                .entry_hash()
                .map_err(|e| NodeError::InvalidWireFormat(e.to_string()))?;
            match self
                .storage
                .ram_lookup_in_epoch(epoch_id, &item.lock_entry.slot)
            {
                Some(cached) if cached.entry_hash == entry_hash && !cached.is_conflicted => {
                    // If a CommitQc hint arrived for an unfinalized slot, fall through to upgrade it.
                    if item.qc_hint.is_some() && !cached.is_finalized {
                        all_match = false;
                        break;
                    }
                }
                _ => {
                    all_match = false;
                    break;
                }
            }
        }
        if !all_match {
            return Ok(None);
        }

        let mut results = Vec::with_capacity(req.items.len());
        let sign_allowed = self.is_signing_ready()
            && !meta.self_freeze
            && !self.is_own_lock_key_revoked(meta, active_roster.epoch_id);
        let my_op_idx = active_roster.operator_index_by_lock_pub(&self.lock_pub);

        for item in &req.items {
            let Some(rec) = self.storage.get_slot(epoch_id, &item.lock_entry.slot)? else {
                return Ok(None);
            };
            match rec.state {
                SlotState::Finalized { commit_qc, .. } => {
                    results.push(BatchLockOutcome::CommitQc(commit_qc));
                }
                SlotState::FirstWrite {
                    receipt: Some(r), ..
                } => {
                    results.push(BatchLockOutcome::Receipt(r));
                }
                SlotState::FirstWrite { receipt: None, .. } => {
                    let eh = item
                        .lock_entry
                        .entry_hash()
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    if !sign_allowed {
                        if bypass_gcra || !self.is_signing_ready() {
                            results.push(BatchLockOutcome::Receipt(HmnnShardReceipt {
                                network_id: meta.network_id,
                                epoch_id: active_roster.epoch_id,
                                slot: item.lock_entry.slot,
                                entry_hash: eh,
                                timestamp: now_secs,
                                operator_idx: my_op_idx.unwrap_or(0),
                                reserved: 0,
                                sig: [0u8; 64],
                            }));
                            continue;
                        }
                        return Err(NodeError::SelfFreeze);
                    }
                    let idx = my_op_idx
                        .ok_or_else(|| NodeError::UnauthorizedPeer("not in roster".to_string()))?;
                    let r = HmnnShardReceipt::sign(
                        meta.network_id,
                        active_roster.epoch_id,
                        item.lock_entry.slot,
                        eh,
                        now_secs,
                        idx,
                        &self.lock_sk,
                    );
                    results.push(BatchLockOutcome::Receipt(r));
                }
                SlotState::Conflict { .. } | SlotState::DualQcLocked { .. } => return Ok(None),
            }
        }
        Ok(Some(LockBatchResponse {
            version: 1,
            epoch_id: active_roster.epoch_id,
            results,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_entry_and_allowance(
        &self,
        item: &humoco_proto::hmnn::LockBatchItem,
        anchor_id: &[u8; 32],
        meta: &CellPersistentMeta,
        batch_parents: &HashMap<[u8; 32], (LockEntry, u8, u8)>,
        new_count_by_anchor: &mut HashMap<[u8; 32], u32>,
        now_secs: u64,
        count_against_anchor_cap: bool,
    ) -> Result<(u8, u8, u16), NodeError> {
        let entry = &item.lock_entry;
        let t_q = duration_factor_with_grace(item.anchor_params.retain_until_quarter, now_secs)?;

        let existing_meta = self.storage.get_anchor_meta(anchor_id)?;
        if count_against_anchor_cap {
            let base_count = existing_meta.as_ref().map(|m| m.entry_count).unwrap_or(0);
            let added = new_count_by_anchor.entry(*anchor_id).or_insert(0);
            if base_count.saturating_add(*added) >= MAX_ENTRIES_PER_ANCHOR {
                return Err(NodeError::AnchorLimitExceeded);
            }
            *added += 1;
        }

        if entry.depth == 0 {
            if let Some(am) = &existing_meta {
                if let Some(root_slot) = am.root_slot {
                    if root_slot != entry.slot {
                        return Err(NodeError::AnchorRootExists);
                    }
                }
            }
            entry
                .verify_entry(anchor_id, &item.anchor_params.creator_root_pub, 0, None)
                .map_err(|e| NodeError::InvalidSignature(e.to_string()))?;
            let w_create = required_create_weight(item.initial_allowance, t_q)?;
            return Ok((item.initial_allowance, 0, w_create));
        }

        // depth >= 1: resolve parent across same-batch items OR storage (`slotE` / `slotE1`)
        let (parent_entry, parent_allowance, parent_splits) =
            if let Some(in_batch) = batch_parents.get(&entry.parent_slot) {
                in_batch.clone()
            } else {
                let (_ep, p_rec) = self
                    .storage
                    .get_latest_slot(&entry.parent_slot)?
                    .ok_or_else(|| {
                        NodeError::InvalidWireFormat("missing parent_slot on node".to_string())
                    })?;
                if p_rec.anchor_id != *anchor_id {
                    return Err(NodeError::InvalidWireFormat(
                        "parent_slot belongs to different anchor_id".to_string(),
                    ));
                }
                match &p_rec.state {
                    SlotState::Conflict {
                        min_entry_bytes,
                        max_entry_bytes,
                    } => {
                        return Err(NodeError::SlotConflict {
                            min_entry_hex: Some(hex::encode(min_entry_bytes)),
                            max_entry_hex: Some(hex::encode(max_entry_bytes)),
                        });
                    }
                    SlotState::DualQcLocked {
                        entry_a_bytes,
                        entry_b_bytes,
                        ..
                    } => {
                        return Err(NodeError::SlotConflict {
                            min_entry_hex: Some(hex::encode(entry_a_bytes)),
                            max_entry_hex: Some(hex::encode(entry_b_bytes)),
                        });
                    }
                    _ => {}
                }
                let p_entry = p_rec.primary_entry()?;
                (p_entry, p_rec.branch_allowance, p_rec.path_split_count)
            };

        entry
            .verify_entry(
                anchor_id,
                &item.anchor_params.creator_root_pub,
                0,
                Some(&parent_entry),
            )
            .map_err(|e| NodeError::InvalidSignature(e.to_string()))?;

        let next_splits =
            parent_splits.saturating_add(u8::from(entry.change_pubkey_hash.is_some()));
        if next_splits > MAX_SPLITS_PER_PATH {
            return Err(NodeError::SplitLimitExceeded);
        }

        let parent_has_change = parent_entry.change_pubkey_hash.is_some();
        let outcome = derive_child_allowance(
            parent_allowance,
            parent_has_change,
            entry.output_branch,
            t_q,
        )?;
        let _ = meta; // keeps signature tidy
        Ok((
            outcome.stored_branch_allowance,
            next_splits,
            outcome.required_postage,
        ))
    }

    fn recompute_slot_metadata_for_winner(
        &self,
        winner: &LockEntry,
        anchor_params: &humoco_proto::hmnn::HmnnAnchorParams,
        existing: &StoredSlotRecord,
        override_initial_allowance: Option<u8>,
        batch_parents: &HashMap<[u8; 32], (LockEntry, u8, u8)>,
        now_secs: u64,
    ) -> Result<(u8, u8, u8, u16), NodeError> {
        let t_q = duration_factor_with_grace(anchor_params.retain_until_quarter, now_secs)?;
        if winner.depth == 0 {
            let init_allow = override_initial_allowance.unwrap_or(existing.initial_allowance);
            let w_create = required_create_weight(init_allow, t_q)?;
            return Ok((init_allow, 0, init_allow, w_create));
        }
        let (parent_entry, parent_allowance, parent_splits) = if let Some(in_batch) =
            batch_parents.get(&winner.parent_slot)
        {
            in_batch.clone()
        } else {
            let (_ep, p_rec) = self
                .storage
                .get_latest_slot(&winner.parent_slot)?
                .ok_or_else(|| {
                    NodeError::Internal("parent_slot missing during Conflict healing".to_string())
                })?;
            (
                p_rec.primary_entry()?,
                p_rec.branch_allowance,
                p_rec.path_split_count,
            )
        };
        let next_splits =
            parent_splits.saturating_add(u8::from(winner.change_pubkey_hash.is_some()));
        let parent_has_change = parent_entry.change_pubkey_hash.is_some();
        let outcome = derive_child_allowance(
            parent_allowance,
            parent_has_change,
            winner.output_branch,
            t_q,
        )?;
        Ok((
            outcome.stored_branch_allowance,
            next_splits,
            0,
            outcome.required_postage,
        ))
    }

    /// Heals local slots with verified `CommitQc`s (`QC_E`-healing; never overwrites a different `CommitQc` silently).
    pub fn apply_commit_qcs(&self, qcs: &[CommitQc]) -> Result<(), NodeError> {
        let _write_guard = self.write_lock.lock();
        let meta = self.storage.get_cell_meta()?;
        let now_secs = self.clock.now_utc_secs();
        let empty_batch_parents = HashMap::new();
        let mut mutations = Vec::new();
        for qc in qcs {
            if qc.network_id != meta.network_id {
                continue;
            }
            let Some(roster) = self.storage.get_roster(qc.epoch_id)? else {
                continue;
            };
            if qc.verify_with_lock_pubkeys(&roster.lock_pubkeys()).is_err() {
                continue;
            }
            let Some((slot_epoch_id, mut rec)) = self.storage.get_latest_slot(&qc.slot)? else {
                continue;
            };
            let primary = rec.primary_entry()?;
            let primary_hash = primary
                .entry_hash()
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            match &rec.state {
                SlotState::FirstWrite { entry_bytes, .. } if primary_hash == qc.entry_hash => {
                    let am = self
                        .storage
                        .get_anchor_meta(&rec.anchor_id)?
                        .ok_or_else(|| NodeError::Internal("ANCHOR_META missing".to_string()))?;
                    rec.state = SlotState::Finalized {
                        entry_bytes: entry_bytes.clone(),
                        commit_qc: qc.clone(),
                    };
                    mutations.push(CommitSlotMutation {
                        epoch_id: slot_epoch_id,
                        slot: qc.slot,
                        anchor_id: rec.anchor_id,
                        anchor_params_bytes: am.anchor_params_bytes,
                        is_new_slot: false,
                        is_depth_zero: false,
                        is_foreign_postage: false,
                        record: rec,
                        stamp_attachment: None,
                    });
                }
                SlotState::Conflict {
                    min_entry_bytes,
                    max_entry_bytes,
                } => {
                    let min_e = LockEntry::from_wire_bytes(min_entry_bytes)
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    let max_e = LockEntry::from_wire_bytes(max_entry_bytes)
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    let (winner_entry, winner_bytes) =
                        if min_e.entry_hash().ok() == Some(qc.entry_hash) {
                            (min_e, min_entry_bytes.clone())
                        } else if max_e.entry_hash().ok() == Some(qc.entry_hash) {
                            (max_e, max_entry_bytes.clone())
                        } else {
                            continue;
                        };
                    let am = self
                        .storage
                        .get_anchor_meta(&rec.anchor_id)?
                        .ok_or_else(|| NodeError::Internal("ANCHOR_META missing".to_string()))?;
                    let anchor_params =
                        humoco_proto::hmnn::HmnnAnchorParams::from_bytes(&am.anchor_params_bytes)?;
                    let (new_allow, new_splits, init_allow, w_units) = self
                        .recompute_slot_metadata_for_winner(
                            &winner_entry,
                            &anchor_params,
                            &rec,
                            None,
                            &empty_batch_parents,
                            now_secs,
                        )?;
                    rec.branch_allowance = new_allow;
                    rec.path_split_count = new_splits;
                    rec.initial_allowance = init_allow;
                    rec.accounted_weight_units = w_units;
                    rec.state = SlotState::Finalized {
                        entry_bytes: winner_bytes,
                        commit_qc: qc.clone(),
                    };
                    mutations.push(CommitSlotMutation {
                        epoch_id: slot_epoch_id,
                        slot: qc.slot,
                        anchor_id: rec.anchor_id,
                        anchor_params_bytes: am.anchor_params_bytes,
                        is_new_slot: false,
                        is_depth_zero: false,
                        is_foreign_postage: false,
                        record: rec,
                        stamp_attachment: None,
                    });
                }
                _ => {}
            }
        }
        if !mutations.is_empty() {
            self.storage.commit_slot_mutations(mutations)?;
        }
        Ok(())
    }

    /// Applies an incoming `GET /v1/sync/delta` page (bypassing GCRA rejections cleanly per `SPEC.md` §5.3/§7.2).
    pub fn apply_delta_page(&self, page: &DeltaPageResponse) -> Result<(), NodeError> {
        let mut idx = 0usize;
        while idx < page.records.len() {
            let first = &page.records[idx];
            // H3: Group consecutive unfinalized records sharing the same `batch_id > 0` so multi-item
            // `bundle_root` reproduces verbatim against the shared `StampAttachment`.
            let mut end = idx + 1;
            if first.batch_id > 0 && first.commit_qc.is_none() {
                while end < page.records.len() {
                    let next = &page.records[end];
                    if next.batch_id == first.batch_id
                        && next.epoch_id == first.epoch_id
                        && next.commit_qc.is_none()
                    {
                        end += 1;
                    } else {
                        break;
                    }
                }
            }
            let slice = &page.records[idx..end];
            let items: Vec<humoco_proto::hmnn::LockBatchItem> = slice
                .iter()
                .map(|rec| humoco_proto::hmnn::LockBatchItem {
                    anchor_params: rec.anchor_params.clone(),
                    lock_entry: rec.lock_entry.clone(),
                    initial_allowance: rec.initial_allowance,
                    qc_hint: rec.commit_qc.clone(),
                })
                .collect();
            let stamp_attachment = slice.iter().find_map(|rec| rec.stamp_attachment.clone());
            let batch = LockBatchRequest {
                version: 1,
                items,
                stamp_attachment,
            };
            match self.process_lock_batch_in_epoch(&batch, true, Some(first.epoch_id)) {
                Ok(_) | Err(NodeError::SlotConflict { .. }) => {}
                Err(e) => return Err(e),
            }
            idx = end;
        }
        Ok(())
    }

    /// Reads `GET /v1/lock/{anchor_id}` binary response.
    pub fn query_anchor_locks(
        &self,
        anchor_id: &[u8; 32],
        min_depth: u32,
    ) -> Result<AnchorLocksResponse, NodeError> {
        let meta = self.storage.get_cell_meta()?;
        let rows = self.storage.get_anchor_slots(anchor_id, min_depth)?;
        let mut slots = Vec::with_capacity(rows.len());
        for (_, rec) in rows {
            let decode = |b: &[u8]| -> Result<LockEntry, NodeError> {
                LockEntry::from_wire_bytes(b).map_err(|e| NodeError::Internal(e.to_string()))
            };
            let view = match &rec.state {
                SlotState::FirstWrite { entry_bytes, .. } => AnchorLockSlotView {
                    state: WireSlotStateTag::FirstWrite,
                    branch_allowance: rec.branch_allowance,
                    entry_a: decode(entry_bytes)?,
                    entry_b: None,
                    commit_qc: None,
                },
                SlotState::Conflict {
                    min_entry_bytes,
                    max_entry_bytes,
                } => AnchorLockSlotView {
                    state: WireSlotStateTag::Conflict,
                    branch_allowance: rec.branch_allowance,
                    entry_a: decode(min_entry_bytes)?,
                    entry_b: Some(decode(max_entry_bytes)?),
                    commit_qc: None,
                },
                SlotState::Finalized {
                    entry_bytes,
                    commit_qc,
                } => AnchorLockSlotView {
                    state: WireSlotStateTag::Finalized,
                    branch_allowance: rec.branch_allowance,
                    entry_a: decode(entry_bytes)?,
                    entry_b: None,
                    commit_qc: Some(commit_qc.clone()),
                },
                SlotState::DualQcLocked {
                    entry_a_bytes,
                    entry_b_bytes,
                    ..
                } => AnchorLockSlotView {
                    state: WireSlotStateTag::DualQcLocked,
                    branch_allowance: rec.branch_allowance,
                    entry_a: decode(entry_a_bytes)?,
                    entry_b: Some(decode(entry_b_bytes)?),
                    commit_qc: None,
                },
            };
            slots.push(view);
        }
        Ok(AnchorLocksResponse {
            version: 1,
            epoch_id: meta.active_roster_epoch,
            slots,
        })
    }

    /// Reads `GET /v1/sync/delta?since_seq=<u64>` response.
    pub fn query_delta_page(
        &self,
        since_seq: u64,
        limit: usize,
    ) -> Result<DeltaPageResponse, NodeError> {
        let meta = self.storage.get_cell_meta()?;
        let sig_state = self.storage.get_signing_state()?;
        let (records, peer_head_seq, has_more) = self.storage.read_delta_page(since_seq, limit)?;
        let next_since_seq = records.last().map(|r| r.seq).unwrap_or(since_seq);
        Ok(DeltaPageResponse {
            version: 1,
            epoch_id: meta.active_roster_epoch,
            peer_head_seq,
            next_since_seq,
            has_more,
            vm_stamp: sig_state.vm_stamp(&meta.network_id, &self.lock_sk),
            records,
        })
    }

    /// Reads `GET /v1/snapshot/{epoch}` response.
    pub fn query_snapshot_page(
        &self,
        epoch_id: u32,
        cursor: u64,
        bucket_filter: Option<u8>,
    ) -> Result<SnapshotPageResponse, NodeError> {
        let (records, next_cursor, has_more) =
            self.storage
                .read_snapshot_page(epoch_id, cursor, bucket_filter)?;
        Ok(SnapshotPageResponse {
            version: 1,
            epoch_id,
            next_cursor,
            has_more,
            records,
        })
    }

    /// Reads `GET /v1/roster/chain?from=<epoch>`.
    pub fn query_roster_chain(&self, from_epoch: u32) -> Result<RosterChainResponse, NodeError> {
        let meta = self.storage.get_cell_meta()?;
        let (checkpoints, latest_heartbeat) = self.storage.get_roster_chain_from(from_epoch)?;
        Ok(RosterChainResponse {
            network_id: meta.network_id,
            current_epoch_id: meta.active_roster_epoch,
            checkpoints,
            latest_heartbeat,
            hot_key_revocations: meta.hot_key_revocations,
            relocations: meta.relocations,
        })
    }

    /// Reads `GET /v1/status`.
    pub fn query_status(&self) -> Result<NodeStatusResponse, NodeError> {
        let meta = self.storage.get_cell_meta()?;
        let roster = self
            .storage
            .get_roster(meta.active_roster_epoch)?
            .ok_or_else(|| NodeError::Internal("active roster missing".to_string()))?;
        let sig_state = self.storage.get_signing_state()?;
        let now_secs = self.clock.now_utc_secs();
        let now_ms = self.clock.now_utc_ms();
        let gcra_rem = self.gcra.lock().global_remaining_units(now_ms);
        let share_pct = if meta.total_committed_entries == 0 {
            0
        } else {
            ((meta.foreign_committed_entries * 100) / meta.total_committed_entries).min(100) as u8
        };
        let last_snap_depth0 = self
            .storage
            .get_latest_frozen_snapshot()?
            .map(|s| s.snapshot.finalized_depth0_count)
            .unwrap_or(0);
        Ok(NodeStatusResponse {
            network_id: meta.network_id,
            roster_epoch_id: meta.active_roster_epoch,
            snapshot_epoch_id: meta.active_snapshot_epoch,
            cell_mode: roster.cell_mode,
            signed_roster_ts: meta.signed_roster_ts,
            roster_stalled: self.is_roster_stalled(&meta),
            self_freeze: meta.self_freeze,
            signing_ready: self.is_signing_ready(),
            write_seq: sig_state.write_seq,
            active_slot_count: self.storage.active_slot_count(),
            gcra_global_remaining: gcra_rem,
            foreign_relay_share_pct: share_pct,
            last_snapshot_depth0_count: last_snap_depth0,
            last_gov_sig_age_secs: now_secs.saturating_sub(meta.last_gov_sig_ts),
        })
    }

    /// Step 1 of `EpochFrozenSnapshot(E)`: cut over new writes to `E + 1` (`slotE1`).
    pub fn begin_epoch_freeze(&self) -> Result<u32, NodeError> {
        let _write_guard = self.write_lock.lock();
        let mut frozen_epoch = 0u32;
        self.storage.update_cell_meta(|meta| {
            frozen_epoch = meta.active_snapshot_epoch;
            meta.active_snapshot_epoch = meta
                .active_snapshot_epoch
                .checked_add(1)
                .ok_or_else(|| NodeError::Internal("snapshot epoch overflow".to_string()))?;
            Ok(())
        })?;
        Ok(frozen_epoch)
    }

    /// Step 3 of `EpochFrozenSnapshot(E)`: computes deterministic 256-bucket digests & signs `signing_digest()`.
    pub fn sign_frozen_snapshot(
        &self,
        frozen_epoch_id: u32,
    ) -> Result<(EpochFrozenSnapshot, SnapshotPartialSig), NodeError> {
        let meta = self.storage.get_cell_meta()?;
        if frozen_epoch_id >= meta.active_snapshot_epoch {
            return Err(NodeError::InvalidWireFormat(
                "cannot sign non-frozen active snapshot epoch".to_string(),
            ));
        }
        let roster = self
            .storage
            .get_roster(meta.active_roster_epoch)?
            .ok_or_else(|| NodeError::Internal("active roster missing".to_string()))?;
        if self.is_own_lock_key_revoked(&meta, roster.epoch_id) {
            return Err(NodeError::UnauthorizedPeer(
                "revoked hot lock_pub cannot sign snapshot".to_string(),
            ));
        }
        let my_idx = roster
            .operator_index_by_lock_pub(&self.lock_pub)
            .ok_or_else(|| NodeError::UnauthorizedPeer("not in active roster".to_string()))?;

        let (buckets, locks_digest, acc_digest, root, d0_count, weight_units) = self
            .storage
            .compute_epoch_snapshot_digests(&meta.network_id, frozen_epoch_id)?;
        let snap = EpochFrozenSnapshot {
            network_id: meta.network_id,
            epoch_id: frozen_epoch_id,
            roster_epoch_id: roster.epoch_id,
            locks_digest,
            accounting_digest: acc_digest,
            snapshot_root: root,
            finalized_depth0_count: d0_count,
            finalized_weight_units: weight_units,
            lock_quorum_sigs: QuorumSigBundle {
                signer_bitmap: 0,
                sigs: Vec::new(),
            },
        };
        let digest = snap.signing_digest();
        let sig = self.lock_sk.sign(&digest).to_bytes();

        let partial = SnapshotPartialSig {
            epoch_id: frozen_epoch_id,
            snapshot_root: root,
            operator_idx: my_idx,
            sig,
        };

        // Record own partial sig
        self.snap_partials
            .lock()
            .entry((frozen_epoch_id, root))
            .or_default()
            .insert(my_idx, sig);

        let _ = buckets;
        Ok((snap, partial))
    }

    /// Produces a top-of-hour `RosterHeartbeat` partial signature strictly for `active_roster_epoch`
    /// (**never** signs for old rosters, `SPEC.md` §3.4).
    pub fn produce_heartbeat_partial(&self) -> Result<Option<HeartbeatPartialSig>, NodeError> {
        let meta = self.storage.get_cell_meta()?;
        if meta.self_freeze || !self.is_signing_ready() {
            return Ok(None);
        }
        let roster = self
            .storage
            .get_roster(meta.active_roster_epoch)?
            .ok_or_else(|| NodeError::Internal("active roster missing".to_string()))?;
        if self.is_own_lock_key_revoked(&meta, roster.epoch_id) {
            return Ok(None);
        }
        let Some(my_idx) = roster.operator_index_by_lock_pub(&self.lock_pub) else {
            return Ok(None);
        };
        let bucket_ts = RosterHeartbeat::bucket_ts_for(self.clock.now_utc_secs());
        if bucket_ts > roster.roster_valid_until {
            return Ok(None);
        }
        let roster_hash = roster.roster_hash()?;
        let digest = RosterHeartbeat::compute_digest(
            &meta.network_id,
            roster.epoch_id,
            &roster_hash,
            bucket_ts,
        );
        let sig = self.lock_sk.sign(&digest).to_bytes();
        self.hb_partials
            .lock()
            .entry((roster.epoch_id, bucket_ts))
            .or_default()
            .insert(my_idx, sig);
        Ok(Some(HeartbeatPartialSig {
            epoch_id: roster.epoch_id,
            bucket_ts,
            operator_idx: my_idx,
            sig,
        }))
    }

    /// Verifies authentic self-signed `VmRollbackStamp`s on restart (`H5`); latches `Self-Freeze` on VM rollback!
    pub fn check_vm_rollback_against_peers(
        &self,
        observed_for_me: &[VmRollbackStamp],
    ) -> Result<bool, NodeError> {
        let meta = self.storage.get_cell_meta()?;
        let local = self.storage.get_signing_state()?;
        let local_stamp = local.vm_stamp(&meta.network_id, &self.lock_sk);
        let mut rolled_back = false;
        for peer_view in observed_for_me {
            if !peer_view.verify(&meta.network_id, &self.lock_pub) {
                continue;
            }
            if peer_view.write_seq > local_stamp.write_seq
                || (peer_view.write_seq == local_stamp.write_seq
                    && peer_view.epoch_id == local_stamp.epoch_id
                    && peer_view.signing_state_hash != local_stamp.signing_state_hash)
            {
                rolled_back = true;
                break;
            }
        }
        if rolled_back {
            self.storage.update_cell_meta(|m| {
                m.self_freeze = true;
                Ok(())
            })?;
            self.enter_shadow_warmup();
        }
        Ok(rolled_back)
    }

    /// Builds a `PeerPulsePayload` for `POST /v1/peer/pulse`.
    pub fn build_peer_pulse(&self) -> Result<PeerPulsePayload, NodeError> {
        let meta = self.storage.get_cell_meta()?;
        let sig_state = self.storage.get_signing_state()?;
        let hb_partial = self.produce_heartbeat_partial()?;
        let observed: Vec<ObservedPeerStamp> = self
            .observed_peer_stamps
            .lock()
            .iter()
            .map(|(k, v)| ObservedPeerStamp {
                peer_lock_pub: *k,
                stamp: v.clone(),
            })
            .collect();
        let equivs: Vec<HmnnEquivocationProof> =
            self.equivocations.lock().values().cloned().collect();
        Ok(PeerPulsePayload {
            sender_lock_pub: self.lock_pub,
            epoch_id: meta.active_roster_epoch,
            vm_stamp: sig_state.vm_stamp(&meta.network_id, &self.lock_sk),
            heartbeat_partial: hb_partial,
            snapshot_partial: None,
            hot_key_revocations: meta.hot_key_revocations,
            equivocation_proofs: equivs,
            observed_peer_stamps: observed,
        })
    }

    /// Processes an HTTP-authenticated inbound `POST /v1/peer/pulse` payload (`C2`).
    pub fn handle_authenticated_peer_pulse(
        &self,
        authenticated_peer_pub: [u8; 32],
        pulse: &PeerPulsePayload,
    ) -> Result<PeerPulsePayload, NodeError> {
        if pulse.sender_lock_pub != authenticated_peer_pub {
            return Err(NodeError::UnauthorizedPeer(
                "PeerPulsePayload.sender_lock_pub mismatches X-Hmnn-Peer-Pub".to_string(),
            ));
        }
        self.handle_peer_pulse(pulse)
    }

    /// Processes an inbound `POST /v1/peer/pulse` payload and returns this node's response pulse.
    pub fn handle_peer_pulse(
        &self,
        pulse: &PeerPulsePayload,
    ) -> Result<PeerPulsePayload, NodeError> {
        let meta = self.storage.get_cell_meta()?;
        let roster = self
            .storage
            .get_roster(meta.active_roster_epoch)?
            .ok_or_else(|| NodeError::Internal("active roster missing".to_string()))?;

        // Track authentic peer VM stamp only for active non-revoked peers (`C2` + `H5`)
        let sender_in_roster = roster
            .operators
            .iter()
            .any(|o| o.lock_pub == pulse.sender_lock_pub);
        let sender_revoked = meta
            .hot_key_revocations
            .iter()
            .any(|r| r.epoch_id == roster.epoch_id && r.old_lock_pub == pulse.sender_lock_pub);
        if !sender_in_roster || sender_revoked {
            return Err(NodeError::UnauthorizedPeer(
                "pulse sender not in active non-revoked roster".to_string(),
            ));
        }
        if pulse
            .vm_stamp
            .verify(&meta.network_id, &pulse.sender_lock_pub)
        {
            let mut obs = self.observed_peer_stamps.lock();
            obs.entry(pulse.sender_lock_pub)
                .and_modify(|cur| {
                    if pulse.vm_stamp.write_seq >= cur.write_seq {
                        *cur = pulse.vm_stamp.clone();
                    }
                })
                .or_insert_with(|| pulse.vm_stamp.clone());
        }
        let my_echoed: Vec<VmRollbackStamp> = pulse
            .observed_peer_stamps
            .iter()
            .filter(|o| o.peer_lock_pub == self.lock_pub)
            .map(|o| o.stamp.clone())
            .collect();
        if !my_echoed.is_empty() {
            let _ = self.check_vm_rollback_against_peers(&my_echoed)?;
        }

        // Apply valid HotKeyRevocations immediately (`0d`)
        for rev in &pulse.hot_key_revocations {
            if let Some(r_roster) = self.storage.get_roster(rev.epoch_id)? {
                if rev.verify(&r_roster).is_ok() {
                    self.storage.update_cell_meta(|m| {
                        if !m.hot_key_revocations.contains(rev) {
                            m.hot_key_revocations.push(rev.clone());
                        }
                        Ok(())
                    })?;
                }
            }
        }

        // Verify & store EquivocationProofs (`M6`: check network_id, Roster_{eq.epoch_id} membership, and cap)
        for eq in &pulse.equivocation_proofs {
            if eq.network_id != meta.network_id {
                continue;
            }
            if let Some(eq_roster) = self.storage.get_roster(eq.epoch_id)? {
                if eq_roster
                    .operators
                    .iter()
                    .any(|o| o.lock_pub == eq.lock_pub)
                    && eq.verify().is_ok()
                {
                    let mut eq_map = self.equivocations.lock();
                    if eq_map.len() < 512 {
                        eq_map.insert(eq.proof_id(), eq.clone());
                    }
                }
            }
        }

        // Process RosterHeartbeat partial (STRICTLY for current active roster epoch!)
        let now = self.clock.now_utc_secs();
        if let Some(hb_p) = &pulse.heartbeat_partial {
            if hb_p.epoch_id == roster.epoch_id
                && hb_p.bucket_ts % 3_600 == 0
                && hb_p.bucket_ts <= roster.roster_valid_until
                && hb_p.bucket_ts <= now.saturating_add(LIVE_CLOCK_SKEW_SECS)
            {
                if let Some(op) = roster.operators.get(usize::from(hb_p.operator_idx)) {
                    let roster_hash = roster.roster_hash()?;
                    let digest = RosterHeartbeat::compute_digest(
                        &meta.network_id,
                        roster.epoch_id,
                        &roster_hash,
                        hb_p.bucket_ts,
                    );
                    if humoco_proto::verify_ed25519_strict(&op.lock_pub, &digest, &hb_p.sig)
                        && !meta
                            .hot_key_revocations
                            .iter()
                            .any(|r| r.epoch_id == roster.epoch_id && r.old_lock_pub == op.lock_pub)
                    {
                        let assembled = {
                            let mut map = self.hb_partials.lock();
                            map.retain(|&(ep, bts), _| {
                                ep == roster.epoch_id && bts.saturating_add(4 * 3_600) >= now
                            });
                            let bucket_map =
                                map.entry((hb_p.epoch_id, hb_p.bucket_ts)).or_default();
                            bucket_map.insert(hb_p.operator_idx, hb_p.sig);
                            let req_q = quorum_threshold(roster.operators.len())?;
                            if bucket_map.len() >= req_q {
                                let pairs = bucket_map
                                    .iter()
                                    .map(|(&idx, &sig)| (usize::from(idx), sig));
                                let bundle = QuorumSigBundle::from_indexed_sigs(
                                    roster.operators.len(),
                                    pairs,
                                )?;
                                Some(RosterHeartbeat {
                                    network_id: meta.network_id,
                                    epoch_id: roster.epoch_id,
                                    roster_hash,
                                    bucket_ts: hb_p.bucket_ts,
                                    lock_quorum_sigs: bundle,
                                })
                            } else {
                                None
                            }
                        };
                        if let Some(hb) = assembled {
                            hb.verify(&roster, now)?;
                            self.storage.store_heartbeat(&hb)?;
                        }
                    }
                }
            }
        }

        // Process EpochFrozenSnapshot partial (`H5`: ignore active or already-finalized epochs & revoked keys)
        if let Some(sp) = &pulse.snapshot_partial {
            if sp.epoch_id < meta.active_snapshot_epoch
                && self.storage.get_frozen_snapshot(sp.epoch_id)?.is_none()
            {
                if let Some(op) = roster.operators.get(usize::from(sp.operator_idx)) {
                    let is_revoked = meta
                        .hot_key_revocations
                        .iter()
                        .any(|r| r.epoch_id == roster.epoch_id && r.old_lock_pub == op.lock_pub);
                    if !is_revoked {
                        let (buckets, locks_d, acc_d, root, d0_count, w_units) = self
                            .storage
                            .compute_epoch_snapshot_digests(&meta.network_id, sp.epoch_id)?;
                        if root == sp.snapshot_root {
                            let mut snap = EpochFrozenSnapshot {
                                network_id: meta.network_id,
                                epoch_id: sp.epoch_id,
                                roster_epoch_id: roster.epoch_id,
                                locks_digest: locks_d,
                                accounting_digest: acc_d,
                                snapshot_root: root,
                                finalized_depth0_count: d0_count,
                                finalized_weight_units: w_units,
                                lock_quorum_sigs: QuorumSigBundle {
                                    signer_bitmap: 0,
                                    sigs: Vec::new(),
                                },
                            };
                            let signing_digest = snap.signing_digest();
                            if humoco_proto::verify_ed25519_strict(
                                &op.lock_pub,
                                &signing_digest,
                                &sp.sig,
                            ) {
                                let assembled_bundle = {
                                    let mut map = self.snap_partials.lock();
                                    map.retain(|&(ep, _), _| {
                                        ep == meta.active_snapshot_epoch.saturating_sub(1)
                                    });
                                    let s_map =
                                        map.entry((sp.epoch_id, sp.snapshot_root)).or_default();
                                    s_map.insert(sp.operator_idx, sp.sig);
                                    let req_q = quorum_threshold(roster.operators.len())?;
                                    if s_map.len() >= req_q {
                                        let pairs = s_map
                                            .iter()
                                            .map(|(&idx, &sig)| (usize::from(idx), sig));
                                        Some(QuorumSigBundle::from_indexed_sigs(
                                            roster.operators.len(),
                                            pairs,
                                        )?)
                                    } else {
                                        None
                                    }
                                };
                                if let Some(bundle) = assembled_bundle {
                                    snap.lock_quorum_sigs = bundle;
                                    snap.verify(&roster.lock_pubkeys())?;
                                    self.storage.store_frozen_snapshot(snap, buckets)?;
                                    if sp.epoch_id == meta.active_snapshot_epoch.saturating_sub(1) {
                                        self.storage.update_cell_meta(|m| {
                                            m.self_freeze = false;
                                            Ok(())
                                        })?;
                                        self.finish_shadow_warmup();
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        self.build_peer_pulse()
    }

    /// Returns stored governance proposals (`GET /v1/governance/proposals`).
    pub fn list_proposals(&self) -> Vec<GovernanceProposal> {
        self.proposals.read().clone()
    }

    /// Submits or merges a cold-signed governance proposal (`POST /v1/governance/proposals`, `C1`).
    ///
    /// Rejects unsigned proposals (`>= 1` valid `cur_roster` cold `gov_sk` signature required),
    /// merges strictly by `(epoch_id, candidate_roster_hash)`, and activates `Roster_{E+1}` once `>= Q(K)`.
    pub fn submit_proposal(&self, proposal: GovernanceProposal) -> Result<bool, NodeError> {
        const MAX_STORED_PROPOSALS: usize = 16;

        let meta = self.storage.get_cell_meta()?;
        let cur_roster = self
            .storage
            .get_roster(meta.active_roster_epoch)?
            .ok_or_else(|| NodeError::Internal("active roster missing".to_string()))?;
        let next_epoch = cur_roster
            .epoch_id
            .checked_add(1)
            .ok_or_else(|| NodeError::InvalidWireFormat("epoch_id overflow".to_string()))?;

        // Validate candidate body, epoch, network_id, and strict per-signer cold signatures upfront
        proposal.candidate_roster.validate_body()?;
        if proposal.candidate_roster.network_id != meta.network_id {
            return Err(NodeError::InvalidWireFormat(
                "proposal network_id mismatch".to_string(),
            ));
        }
        if proposal.epoch_id != next_epoch || proposal.candidate_roster.epoch_id != next_epoch {
            return Err(NodeError::InvalidWireFormat(
                "proposal epoch_id must equal active_roster_epoch + 1".to_string(),
            ));
        }

        let prev_govs = cur_roster.gov_pubkeys();
        let digest = proposal.candidate_roster.roster_hash()?;
        let sigs = &proposal.candidate_roster.gov_quorum_sigs;
        let popcount = sigs.signer_bitmap.count_ones() as usize;
        if popcount == 0 {
            return Err(NodeError::InvalidSignature(
                "governance proposal requires at least 1 valid cold gov_sk signature".to_string(),
            ));
        }
        if sigs.sigs.len() != popcount {
            return Err(NodeError::InvalidWireFormat(
                "proposal sigs length mismatches signer_bitmap popcount".to_string(),
            ));
        }
        if prev_govs.len() < humoco_proto::hmnn::MAX_CELL_OPERATORS {
            let valid_mask = (1u64 << prev_govs.len()) - 1;
            if (sigs.signer_bitmap & !valid_mask) != 0 {
                return Err(NodeError::InvalidWireFormat(
                    "proposal signer_bitmap sets bit >= committee size".to_string(),
                ));
            }
        }
        let mut sig_pos = 0usize;
        for (idx, pk) in prev_govs.iter().enumerate() {
            if (sigs.signer_bitmap & (1u64 << idx)) != 0 {
                if !humoco_proto::verify_ed25519_strict(pk, &digest, &sigs.sigs[sig_pos]) {
                    return Err(NodeError::InvalidSignature(
                        "invalid cold gov_sk signature on proposal".to_string(),
                    ));
                }
                sig_pos += 1;
            }
        }

        // Check if transition already reaches >= Q(K) and passes churn & notice rules
        if proposal
            .candidate_roster
            .verify_transition(
                &cur_roster,
                &proposal.equivocations,
                &proposal.voluntary_exits,
                &proposal.swaps,
            )
            .is_ok()
        {
            self.storage.store_roster(&proposal.candidate_roster)?;
            let mut props = self.proposals.write();
            props.retain(|p| p.epoch_id > proposal.candidate_roster.epoch_id);
            return Ok(true);
        }

        let mut props = self.proposals.write();
        if let Some(existing) = props.iter_mut().find(|p| {
            p.epoch_id == proposal.epoch_id && p.candidate_roster.roster_hash().ok() == Some(digest)
        }) {
            // Merge verified cold gov signatures for the SAME candidate_roster_hash
            let mut merged = Vec::new();
            let mut pos_e = 0usize;
            let mut pos_n = 0usize;
            let existing_sigs = &existing.candidate_roster.gov_quorum_sigs;
            let new_sigs = &proposal.candidate_roster.gov_quorum_sigs;
            for idx in 0..cur_roster.operators.len() {
                let bit = 1u64 << idx;
                let mut picked = None;
                if (existing_sigs.signer_bitmap & bit) != 0 {
                    if let Some(s) = existing_sigs.sigs.get(pos_e) {
                        picked = Some(*s);
                    }
                    pos_e += 1;
                }
                if (new_sigs.signer_bitmap & bit) != 0 {
                    if let Some(s) = new_sigs.sigs.get(pos_n) {
                        if picked.is_none() {
                            picked = Some(*s);
                        }
                    }
                    pos_n += 1;
                }
                if let Some(s) = picked {
                    merged.push((idx, s));
                }
            }
            existing.candidate_roster.gov_quorum_sigs =
                QuorumSigBundle::from_indexed_sigs(cur_roster.operators.len(), merged)?;
            if existing
                .candidate_roster
                .verify_transition(
                    &cur_roster,
                    &existing.equivocations,
                    &existing.voluntary_exits,
                    &existing.swaps,
                )
                .is_ok()
            {
                let activated = existing.candidate_roster.clone();
                self.storage.store_roster(&activated)?;
                props.retain(|p| p.epoch_id > activated.epoch_id);
                return Ok(true);
            }
        } else {
            if props.len() >= MAX_STORED_PROPOSALS {
                return Err(NodeError::InvalidWireFormat(
                    "stored governance proposal capacity exceeded".to_string(),
                ));
            }
            props.push(proposal);
        }
        Ok(false)
    }

    /// Applies an instant 0d `HotKeyRevocation`.
    pub fn apply_hot_key_revocation(&self, rev: HotKeyRevocation) -> Result<(), NodeError> {
        let roster = self
            .storage
            .get_roster(rev.epoch_id)?
            .ok_or_else(|| NodeError::InvalidWireFormat("unknown revocation epoch".to_string()))?;
        rev.verify(&roster)?;
        self.storage.update_cell_meta(|m| {
            if !m.hot_key_revocations.contains(&rev) {
                m.hot_key_revocations.push(rev);
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Applies a cold-signed host relocation (`HUMOCO-LOCK-DELEGATE-V1`) for an active roster operator (`M6`).
    pub fn apply_relocation(&self, del: LockDelegation) -> Result<(), NodeError> {
        del.verify()?;
        let meta = self.storage.get_cell_meta()?;
        let roster = self
            .storage
            .get_roster(meta.active_roster_epoch)?
            .ok_or_else(|| NodeError::Internal("active roster missing".to_string()))?;
        let active_match = roster
            .operators
            .iter()
            .any(|o| o.gov_pub == del.gov_pub && o.lock_pub == del.lock_pub);
        if !active_match {
            return Err(NodeError::UnauthorizedPeer(
                "relocation signer pair does not match active roster".to_string(),
            ));
        }
        self.storage.update_cell_meta(|m| {
            if let Some(existing) = m.relocations.iter().find(|r| r.gov_pub == del.gov_pub) {
                if del.issued_at <= existing.issued_at {
                    return Err(NodeError::InvalidWireFormat(
                        "relocation issued_at must be strictly monotonic".to_string(),
                    ));
                }
            }
            m.relocations.retain(|r| r.gov_pub != del.gov_pub);
            m.relocations.push(del);
            Ok(())
        })?;
        Ok(())
    }
}

fn derive_slot_for_check(_anchor_id: &[u8; 32], entry: &LockEntry) -> Result<[u8; 32], NodeError> {
    // Note: slot = SHA-256("HUMOCO_SYNC_SLOT_V1" || anchor_id || ds_tag), where ds_tag is private to L1 holders;
    // servers verify non-zero slot & causal signature binding `slot` in `CausalOutputProof`.
    if entry.slot == [0u8; 32] {
        return Err(NodeError::InvalidWireFormat(
            "slot must be non-zero".to_string(),
        ));
    }
    let _ = derive_slot;
    Ok(entry.slot)
}
