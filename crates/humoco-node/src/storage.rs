//! `redb` persistent storage kernel, SHA-256 `SigningState` with H5 VM-rollback stamp,
//! RAM pre-index (`locks[slot]`), `O(k)` retention purge, and 256-bucket snapshot builder (`SPEC.md` §7).

use crate::error::NodeError;
use humoco_proto::hmnn::{
    compute_snapshot_digests, AccountingDigestItem, CommitQc, DeltaRecord, EpochFrozenSnapshot,
    FederationDirectory, HmnnAnchorParams, HmnnShardReceipt, HotKeyRevocation, LockDelegation,
    RosterCheckpoint, RosterHeartbeat, SnapshotSlotDigestInput, SnapshotSlotRecord,
    StampAttachment, VmRollbackStamp, WireSlotStateTag, MAX_SNAPSHOT_PAGE_BYTES,
    PURGE_CLOCK_SKEW_SECS, SNAPSHOT_BUCKET_COUNT,
};
use humoco_proto::{bucket_purge_after_secs, LockEntry, LOCK_ENTRY_WIRE_LEN};
use parking_lot::RwLock;
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;

const TABLE_ROSTER_CHAIN: TableDefinition<u32, &[u8]> = TableDefinition::new("ROSTER_CHAIN");
const TABLE_CELL_STATE: TableDefinition<u8, &[u8]> = TableDefinition::new("CELL_STATE");
const TABLE_FEDERATION_DIR: TableDefinition<u8, &[u8]> = TableDefinition::new("FEDERATION_DIR");
/// Key: `epoch_id.to_be_bytes() [0..4] || slot [4..36]` (strict `slotE` / `slotE1` isolation).
const TABLE_SLOT_LOCKS: TableDefinition<&[u8; 36], &[u8]> = TableDefinition::new("SLOT_LOCKS");
/// Secondary index `anchor_id [0..32] || epoch_id_be [32..36] || slot [36..68]` -> `()`.
const TABLE_ANCHOR_SLOTS: TableDefinition<&[u8; 68], ()> = TableDefinition::new("ANCHOR_SLOTS");
const TABLE_ANCHOR_META: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("ANCHOR_META");
/// Key: `retain_until_quarter_be [0..2] || anchor_id [2..34]` -> `()`.
const TABLE_RETENTION_INDEX: TableDefinition<&[u8; 34], ()> =
    TableDefinition::new("RETENTION_INDEX");
const TABLE_INGRESS_LOG: TableDefinition<u64, &[u8]> = TableDefinition::new("INGRESS_LOG");
const TABLE_SNAPSHOT_ROOTS: TableDefinition<u32, &[u8]> = TableDefinition::new("SNAPSHOT_ROOTS");
const TABLE_SIGNING_STATE: TableDefinition<u8, &[u8]> = TableDefinition::new("SIGNING_STATE");

/// Persistent roster entry + latest `RosterHeartbeat` stored per `epoch_id`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredRosterRecord {
    /// Canonical `RosterCheckpoint` bytes.
    pub roster_bytes: Vec<u8>,
    /// Latest verified `2/3` `RosterHeartbeat`.
    pub latest_heartbeat: Option<RosterHeartbeat>,
}

/// Singleton persistent cell metadata (`CELL_STATE[0]`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CellPersistentMeta {
    /// Cell `network_id`.
    pub network_id: [u8; 32],
    /// Current governance `RosterCheckpoint` epoch.
    pub active_roster_epoch: u32,
    /// Current active snapshot write epoch (`slotE`).
    pub active_snapshot_epoch: u32,
    /// Highest verified `signed_roster_ts` (capped at `roster_valid_until`).
    pub signed_roster_ts: u64,
    /// Latched `H5` `Self-Freeze` flag.
    pub self_freeze: bool,
    /// Active hot-key revocations.
    pub hot_key_revocations: Vec<HotKeyRevocation>,
    /// Verified host/domain relocations (`HUMOCO-LOCK-DELEGATE-V1`).
    pub relocations: Vec<LockDelegation>,
    /// Timestamp of latest governance signature (`last_gov_sig_age` metric).
    pub last_gov_sig_ts: u64,
    /// Total committed entries (`foreign` + `local`) for `foreign_relay_share_pct`.
    pub total_committed_entries: u64,
    /// Total entries paid by foreign postage for `foreign_relay_share_pct`.
    pub foreign_committed_entries: u64,
}

/// Atomic integrity and VM-rollback state (`SIGNING_STATE[0]`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningState {
    /// Active snapshot epoch index.
    pub epoch_id: u32,
    /// Monotonic `INGRESS_LOG` write sequence.
    pub write_seq: u64,
    /// Total committed slot mutations.
    pub count: u64,
    /// SHA-256 XOR accumulator over `(epoch_id, slot, entry_hash)` commits.
    pub xor_fingerprint: [u8; 32],
    /// Latched corruption flag on restart mismatch.
    pub corrupt: bool,
}

impl SigningState {
    /// Computes the deterministic self-signed SHA-256 VM-rollback stamp (`SPEC.md` §7.2 & `H5`).
    pub fn vm_stamp(
        &self,
        network_id: &[u8; 32],
        lock_sk: &ed25519_dalek::SigningKey,
    ) -> VmRollbackStamp {
        let mut h = Sha256::new();
        h.update(b"HUMOCO_HMNN_SIGNING_STATE_V1");
        h.update(self.epoch_id.to_le_bytes());
        h.update(self.write_seq.to_le_bytes());
        h.update(self.count.to_le_bytes());
        h.update(self.xor_fingerprint);
        h.update([u8::from(self.corrupt)]);
        VmRollbackStamp::sign_with_key(
            network_id,
            self.epoch_id,
            self.write_seq,
            h.finalize().into(),
            lock_sk,
        )
    }

    fn fold_commit(&mut self, epoch_id: u32, slot: &[u8; 32], entry_hash: &[u8; 32]) {
        let mut h = Sha256::new();
        h.update(b"HUMOCO_HMNN_XOR_COMMIT_V1");
        h.update(epoch_id.to_le_bytes());
        h.update(slot);
        h.update(entry_hash);
        let term: [u8; 32] = h.finalize().into();
        for (dst, src) in self.xor_fingerprint.iter_mut().zip(term.iter()) {
            *dst ^= *src;
        }
        self.epoch_id = epoch_id;
        self.count = self.count.saturating_add(1);
    }
}

/// Slot state machine stored inside `SLOT_LOCKS` (`SPEC.md` §2.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotState {
    /// Accepted first valid `LockEntry` with optional local `HmnnShardReceipt`.
    FirstWrite {
        /// Canonical 701B `LockEntry` bytes.
        entry_bytes: Vec<u8>,
        /// Optional receipt signed by this operator (`None` during Shadow-Warm-Up).
        receipt: Option<HmnnShardReceipt>,
    },
    /// Competing valid `LockEntry`s ordered strictly `entry_hash_a < entry_hash_b`.
    Conflict {
        /// Canonical 701B lower-hash `LockEntry`.
        min_entry_bytes: Vec<u8>,
        /// Canonical 701B higher-hash `LockEntry`.
        max_entry_bytes: Vec<u8>,
    },
    /// Finalized via valid `CommitQc`.
    Finalized {
        /// Canonical 701B winning `LockEntry`.
        entry_bytes: Vec<u8>,
        /// Aggregated `2/3` `CommitQc`.
        commit_qc: CommitQc,
    },
    /// Permanently tombstoned by two conflicting `CommitQc`s (`> 1/3` Byzantine fault).
    DualQcLocked {
        /// First `CommitQc` winning entry.
        entry_a_bytes: Vec<u8>,
        /// Second competing `CommitQc` entry.
        entry_b_bytes: Vec<u8>,
        /// First `CommitQc`.
        qc_a: CommitQc,
        /// Second `CommitQc`.
        qc_b: CommitQc,
    },
}

/// Complete persistent slot record (`SLOT_LOCKS`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSlotRecord {
    /// Anchor ID (`HmnnAnchorParams::anchor_id()`).
    pub anchor_id: [u8; 32],
    /// Remaining Start-Guthaben (`+1B`, `0..=255`).
    pub branch_allowance: u8,
    /// Cumulative split count along path (`0..=6`).
    pub path_split_count: u8,
    /// Initial allowance (`127`/`255` at `depth == 0`, else `0`).
    pub initial_allowance: u8,
    /// Required postage/create weight accounted at commit.
    pub accounted_weight_units: u16,
    /// Current state machine status.
    pub state: SlotState,
}

impl StoredSlotRecord {
    /// Returns the primary `LockEntry` bytes and parsed `LockEntry`.
    pub fn primary_entry(&self) -> Result<LockEntry, NodeError> {
        let bytes = match &self.state {
            SlotState::FirstWrite { entry_bytes, .. } => entry_bytes,
            SlotState::Conflict {
                min_entry_bytes, ..
            } => min_entry_bytes,
            SlotState::Finalized { entry_bytes, .. } => entry_bytes,
            SlotState::DualQcLocked { entry_a_bytes, .. } => entry_a_bytes,
        };
        LockEntry::from_wire_bytes(bytes).map_err(|e| NodeError::Internal(e.to_string()))
    }
}

/// Per-anchor metadata (`ANCHOR_META`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAnchorMeta {
    /// 66B `HmnnAnchorParams`.
    pub anchor_params_bytes: Vec<u8>,
    /// Slot of the unique `depth == 0` entry (if created).
    pub root_slot: Option<[u8; 32]>,
    /// Total slots committed under this `anchor_id` (`<= 16_384`).
    pub entry_count: u32,
}

/// Finalized snapshot checkpoint + 256-bucket digests (`SNAPSHOT_ROOTS`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredFrozenSnapshot {
    /// Signed or locally computed `EpochFrozenSnapshot`.
    pub snapshot: EpochFrozenSnapshot,
    /// `256 x 32B` (`8 KiB`) bucket anti-entropy digests.
    pub bucket_digests: Vec<[u8; 32]>,
}

/// Entry cached in the RAM pre-index (`~5 µs` idempotency short-circuit & fast parent reads).
#[derive(Clone, Debug)]
pub struct CachedSlotInfo {
    /// Epoch in which this slot lives.
    pub epoch_id: u32,
    /// `anchor_id`.
    pub anchor_id: [u8; 32],
    /// Primary `entry_hash` (`min_entry` if `Conflict`).
    pub entry_hash: [u8; 32],
    /// `depth`.
    pub depth: u32,
    /// Stored `branch_allowance`.
    pub branch_allowance: u8,
    /// Stored `path_split_count`.
    pub path_split_count: u8,
    /// `has_change` flag.
    pub has_change: bool,
    /// `receiver_pubkey_hash`.
    pub receiver_pubkey_hash: [u8; 32],
    /// `change_pubkey_hash`.
    pub change_pubkey_hash: Option<[u8; 32]>,
    /// `true` iff `Conflict` or `DualQcLocked`.
    pub is_conflicted: bool,
    /// `true` iff `Finalized` with `CommitQc`.
    pub is_finalized: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredDeltaLogRecord {
    pub seq: u64,
    #[serde(default)]
    pub batch_id: u64,
    pub epoch_id: u32,
    pub anchor_params_bytes: Vec<u8>,
    pub lock_entry_bytes: Vec<u8>,
    pub initial_allowance: u8,
    pub branch_allowance: u8,
    pub stamp_attachment: Option<StampAttachment>,
    pub commit_qc: Option<CommitQc>,
}

/// Atomic commit unit prepared by `NodeEngine` after passing all 4 verification steps.
#[derive(Clone, Debug)]
pub struct CommitSlotMutation {
    /// Target `epoch_id`.
    pub epoch_id: u32,
    /// Slot key.
    pub slot: [u8; 32],
    /// Anchor ID.
    pub anchor_id: [u8; 32],
    /// 66B `HmnnAnchorParams`.
    pub anchor_params_bytes: Vec<u8>,
    /// `true` iff slot had no prior record in `epoch_id` (increments `anchor_meta.entry_count`).
    pub is_new_slot: bool,
    /// `true` iff `depth == 0`.
    pub is_depth_zero: bool,
    /// `true` iff paid by foreign cell postage.
    pub is_foreign_postage: bool,
    /// Updated `StoredSlotRecord`.
    pub record: StoredSlotRecord,
    /// Optional `StampAttachment` retained on unfinalized stamped delta records.
    pub stamp_attachment: Option<StampAttachment>,
}

fn slot_key(epoch_id: u32, slot: &[u8; 32]) -> [u8; 36] {
    let mut k = [0u8; 36];
    k[0..4].copy_from_slice(&epoch_id.to_be_bytes());
    k[4..36].copy_from_slice(slot);
    k
}

fn anchor_slot_key(anchor_id: &[u8; 32], epoch_id: u32, slot: &[u8; 32]) -> [u8; 68] {
    let mut k = [0u8; 68];
    k[0..32].copy_from_slice(anchor_id);
    k[32..36].copy_from_slice(&epoch_id.to_be_bytes());
    k[36..68].copy_from_slice(slot);
    k
}

fn retention_key(retain_until_quarter: u16, anchor_id: &[u8; 32]) -> [u8; 34] {
    let mut k = [0u8; 34];
    k[0..2].copy_from_slice(&retain_until_quarter.to_be_bytes());
    k[2..34].copy_from_slice(anchor_id);
    k
}

/// Computed Step-3 256-bucket digests (`8 KiB`), combined digests, and counters.
pub type ComputedSnapshotDigests = (
    [[u8; 32]; SNAPSHOT_BUCKET_COUNT],
    [u8; 32],
    [u8; 32],
    [u8; 32],
    u64,
    u64,
);

/// Persistent `redb` storage kernel with RAM slot pre-index.
pub struct NodeStorage {
    db: Database,
    /// Fast in-memory map `(epoch_id, slot) -> CachedSlotInfo` + latest slot lookup by `slot`.
    ram_by_epoch_slot: RwLock<HashMap<(u32, [u8; 32]), CachedSlotInfo>>,
    ram_latest_by_slot: RwLock<HashMap<[u8; 32], CachedSlotInfo>>,
}

impl NodeStorage {
    /// Opens or initializes `redb` database at `path` and warms the RAM pre-index.
    pub fn open(
        path: &Path,
        initial_genesis_roster: Option<&RosterCheckpoint>,
    ) -> Result<Self, NodeError> {
        let db = Database::create(path).map_err(|e| NodeError::Internal(e.to_string()))?;
        {
            let wtx = db
                .begin_write()
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            wtx.open_table(TABLE_ROSTER_CHAIN)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            wtx.open_table(TABLE_CELL_STATE)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            wtx.open_table(TABLE_FEDERATION_DIR)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            wtx.open_table(TABLE_SLOT_LOCKS)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            wtx.open_table(TABLE_ANCHOR_SLOTS)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            wtx.open_table(TABLE_ANCHOR_META)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            wtx.open_table(TABLE_RETENTION_INDEX)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            wtx.open_table(TABLE_INGRESS_LOG)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            wtx.open_table(TABLE_SNAPSHOT_ROOTS)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            wtx.open_table(TABLE_SIGNING_STATE)
                .map_err(|e| NodeError::Internal(e.to_string()))?;

            if let Some(roster0) = initial_genesis_roster {
                let mut cell_tbl = wtx
                    .open_table(TABLE_CELL_STATE)
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
                if cell_tbl
                    .get(0)
                    .map_err(|e| NodeError::Internal(e.to_string()))?
                    .is_none()
                {
                    let roster_bytes = roster0.to_bytes()?;
                    let mut roster_tbl = wtx
                        .open_table(TABLE_ROSTER_CHAIN)
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    let rec = StoredRosterRecord {
                        roster_bytes,
                        latest_heartbeat: None,
                    };
                    let rec_bytes =
                        serde_json::to_vec(&rec).map_err(|e| NodeError::Internal(e.to_string()))?;
                    roster_tbl
                        .insert(0, rec_bytes.as_slice())
                        .map_err(|e| NodeError::Internal(e.to_string()))?;

                    let meta = CellPersistentMeta {
                        network_id: roster0.network_id,
                        active_roster_epoch: 0,
                        active_snapshot_epoch: 0,
                        signed_roster_ts: roster0.issued_at,
                        self_freeze: false,
                        hot_key_revocations: Vec::new(),
                        relocations: Vec::new(),
                        last_gov_sig_ts: roster0.issued_at,
                        total_committed_entries: 0,
                        foreign_committed_entries: 0,
                    };
                    let meta_bytes = serde_json::to_vec(&meta)
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    cell_tbl
                        .insert(0, meta_bytes.as_slice())
                        .map_err(|e| NodeError::Internal(e.to_string()))?;

                    let mut sig_tbl = wtx
                        .open_table(TABLE_SIGNING_STATE)
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    let sig_bytes = serde_json::to_vec(&SigningState::default())
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    sig_tbl
                        .insert(0, sig_bytes.as_slice())
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                }
            }
            wtx.commit()
                .map_err(|e| NodeError::Internal(e.to_string()))?;
        }

        let storage = Self {
            db,
            ram_by_epoch_slot: RwLock::new(HashMap::new()),
            ram_latest_by_slot: RwLock::new(HashMap::new()),
        };
        storage.rebuild_ram_index_and_verify_signing_state()?;
        Ok(storage)
    }

    fn rebuild_ram_index_and_verify_signing_state(&self) -> Result<(), NodeError> {
        let mut integrity_failed = false;
        {
            let rtx = self
                .db
                .begin_read()
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let slot_tbl = rtx
                .open_table(TABLE_SLOT_LOCKS)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let mut by_ep = self.ram_by_epoch_slot.write();
            let mut by_slot = self.ram_latest_by_slot.write();
            by_ep.clear();
            by_slot.clear();

            for item in slot_tbl
                .iter()
                .map_err(|e| NodeError::Internal(e.to_string()))?
            {
                let (k_guard, v_guard) = item.map_err(|e| NodeError::Internal(e.to_string()))?;
                let k = k_guard.value();
                let epoch_id = u32::from_be_bytes([k[0], k[1], k[2], k[3]]);
                let mut slot = [0u8; 32];
                slot.copy_from_slice(&k[4..36]);
                let rec: StoredSlotRecord = serde_json::from_slice(v_guard.value())
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
                let info = cached_info_from_record(epoch_id, &rec)?;
                by_ep.insert((epoch_id, slot), info.clone());
                by_slot
                    .entry(slot)
                    .and_modify(|existing| {
                        if epoch_id >= existing.epoch_id {
                            *existing = info.clone();
                        }
                    })
                    .or_insert(info);
            }

            // M2: Verify persistent `SIGNING_STATE` against `INGRESS_LOG` on restart.
            let sig_tbl = rtx
                .open_table(TABLE_SIGNING_STATE)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            if let Some(sig_guard) = sig_tbl
                .get(0)
                .map_err(|e| NodeError::Internal(e.to_string()))?
            {
                let sig_state: SigningState = serde_json::from_slice(sig_guard.value())
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
                let log_tbl = rtx
                    .open_table(TABLE_INGRESS_LOG)
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
                let mut expected = SigningState::default();
                for item in log_tbl
                    .iter()
                    .map_err(|e| NodeError::Internal(e.to_string()))?
                {
                    let (_, v) = item.map_err(|e| NodeError::Internal(e.to_string()))?;
                    let rec: StoredDeltaLogRecord = serde_json::from_slice(v.value())
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    let entry = LockEntry::from_wire_bytes(&rec.lock_entry_bytes)
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    let entry_hash = entry
                        .entry_hash()
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    if rec.seq != expected.write_seq.saturating_add(1) {
                        integrity_failed = true;
                        break;
                    }
                    expected.write_seq = rec.seq;
                    expected.fold_commit(rec.epoch_id, &entry.slot, &entry_hash);
                }
                if sig_state.corrupt
                    || sig_state.write_seq != expected.write_seq
                    || sig_state.count != expected.count
                    || sig_state.xor_fingerprint != expected.xor_fingerprint
                    || (expected.count > 0 && sig_state.epoch_id != expected.epoch_id)
                {
                    integrity_failed = true;
                }
            }
        }

        if integrity_failed {
            let wtx = self
                .db
                .begin_write()
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            {
                let mut sig_tbl = wtx
                    .open_table(TABLE_SIGNING_STATE)
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
                let maybe_sig: Option<SigningState> = sig_tbl
                    .get(0)
                    .map_err(|e| NodeError::Internal(e.to_string()))?
                    .map(|g| serde_json::from_slice(g.value()))
                    .transpose()
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
                if let Some(mut sig_state) = maybe_sig {
                    sig_state.corrupt = true;
                    let b = serde_json::to_vec(&sig_state)
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    sig_tbl
                        .insert(0, b.as_slice())
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                }
                let mut cell_tbl = wtx
                    .open_table(TABLE_CELL_STATE)
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
                let maybe_meta: Option<CellPersistentMeta> = cell_tbl
                    .get(0)
                    .map_err(|e| NodeError::Internal(e.to_string()))?
                    .map(|g| serde_json::from_slice(g.value()))
                    .transpose()
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
                if let Some(mut cell_meta) = maybe_meta {
                    cell_meta.self_freeze = true;
                    let b = serde_json::to_vec(&cell_meta)
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    cell_tbl
                        .insert(0, b.as_slice())
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                }
            }
            wtx.commit()
                .map_err(|e| NodeError::Internal(e.to_string()))?;
        }
        Ok(())
    }

    /// Fast RAM pre-index check for `(epoch_id, slot)`.
    pub fn ram_lookup_in_epoch(&self, epoch_id: u32, slot: &[u8; 32]) -> Option<CachedSlotInfo> {
        self.ram_by_epoch_slot
            .read()
            .get(&(epoch_id, *slot))
            .cloned()
    }

    /// Fast RAM pre-index check for latest slot across active/frozen epochs (`depth >= 1` parent).
    pub fn ram_lookup_latest(&self, slot: &[u8; 32]) -> Option<CachedSlotInfo> {
        self.ram_latest_by_slot.read().get(slot).cloned()
    }

    /// Total active slots currently cached.
    pub fn active_slot_count(&self) -> u64 {
        self.ram_by_epoch_slot.read().len() as u64
    }

    /// Reads `CellPersistentMeta`.
    pub fn get_cell_meta(&self) -> Result<CellPersistentMeta, NodeError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let tbl = rtx
            .open_table(TABLE_CELL_STATE)
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let guard = tbl
            .get(0)
            .map_err(|e| NodeError::Internal(e.to_string()))?
            .ok_or_else(|| NodeError::Internal("CELL_STATE missing".to_string()))?;
        serde_json::from_slice(guard.value()).map_err(|e| NodeError::Internal(e.to_string()))
    }

    /// Updates `CellPersistentMeta` atomically.
    pub fn update_cell_meta(
        &self,
        f: impl FnOnce(&mut CellPersistentMeta) -> Result<(), NodeError>,
    ) -> Result<CellPersistentMeta, NodeError> {
        let wtx = self
            .db
            .begin_write()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let updated = {
            let mut tbl = wtx
                .open_table(TABLE_CELL_STATE)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let mut meta: CellPersistentMeta = {
                let guard = tbl
                    .get(0)
                    .map_err(|e| NodeError::Internal(e.to_string()))?
                    .ok_or_else(|| NodeError::Internal("CELL_STATE missing".to_string()))?;
                serde_json::from_slice(guard.value())
                    .map_err(|e| NodeError::Internal(e.to_string()))?
            };
            f(&mut meta)?;
            let bytes =
                serde_json::to_vec(&meta).map_err(|e| NodeError::Internal(e.to_string()))?;
            tbl.insert(0, bytes.as_slice())
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            meta
        };
        wtx.commit()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        Ok(updated)
    }

    /// Reads `SigningState`.
    pub fn get_signing_state(&self) -> Result<SigningState, NodeError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let tbl = rtx
            .open_table(TABLE_SIGNING_STATE)
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let guard = tbl
            .get(0)
            .map_err(|e| NodeError::Internal(e.to_string()))?
            .ok_or_else(|| NodeError::Internal("SIGNING_STATE missing".to_string()))?;
        serde_json::from_slice(guard.value()).map_err(|e| NodeError::Internal(e.to_string()))
    }

    /// Reads the `RosterCheckpoint` for `epoch_id`.
    pub fn get_roster(&self, epoch_id: u32) -> Result<Option<RosterCheckpoint>, NodeError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let tbl = rtx
            .open_table(TABLE_ROSTER_CHAIN)
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let Some(guard) = tbl
            .get(epoch_id)
            .map_err(|e| NodeError::Internal(e.to_string()))?
        else {
            return Ok(None);
        };
        let rec: StoredRosterRecord = serde_json::from_slice(guard.value())
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        Ok(Some(RosterCheckpoint::from_bytes(&rec.roster_bytes)?))
    }

    /// Reads the full `ROSTER_CHAIN` starting from `from_epoch`.
    pub fn get_roster_chain_from(
        &self,
        from_epoch: u32,
    ) -> Result<(Vec<RosterCheckpoint>, Option<RosterHeartbeat>), NodeError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let tbl = rtx
            .open_table(TABLE_ROSTER_CHAIN)
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let mut checkpoints = Vec::new();
        let mut latest_hb = None;
        for item in tbl
            .range(from_epoch..)
            .map_err(|e| NodeError::Internal(e.to_string()))?
        {
            let (_k, v) = item.map_err(|e| NodeError::Internal(e.to_string()))?;
            let rec: StoredRosterRecord = serde_json::from_slice(v.value())
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            checkpoints.push(RosterCheckpoint::from_bytes(&rec.roster_bytes)?);
            if rec.latest_heartbeat.is_some() {
                latest_hb = rec.latest_heartbeat;
            }
        }
        Ok((checkpoints, latest_hb))
    }

    /// Stores a validated `RosterCheckpoint` transition as active roster epoch.
    pub fn store_roster(&self, roster: &RosterCheckpoint) -> Result<(), NodeError> {
        let roster_bytes = roster.to_bytes()?;
        let wtx = self
            .db
            .begin_write()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        {
            let mut tbl = wtx
                .open_table(TABLE_ROSTER_CHAIN)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let rec = StoredRosterRecord {
                roster_bytes,
                latest_heartbeat: None,
            };
            let bytes = serde_json::to_vec(&rec).map_err(|e| NodeError::Internal(e.to_string()))?;
            tbl.insert(roster.epoch_id, bytes.as_slice())
                .map_err(|e| NodeError::Internal(e.to_string()))?;

            let mut cell_tbl = wtx
                .open_table(TABLE_CELL_STATE)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let mut meta: CellPersistentMeta = {
                let guard = cell_tbl
                    .get(0)
                    .map_err(|e| NodeError::Internal(e.to_string()))?
                    .ok_or_else(|| NodeError::Internal("CELL_STATE missing".to_string()))?;
                serde_json::from_slice(guard.value())
                    .map_err(|e| NodeError::Internal(e.to_string()))?
            };
            if roster.epoch_id > meta.active_roster_epoch {
                meta.active_roster_epoch = roster.epoch_id;
            }
            meta.signed_roster_ts = meta.signed_roster_ts.max(roster.issued_at);
            meta.last_gov_sig_ts = meta.last_gov_sig_ts.max(roster.issued_at);
            let meta_bytes =
                serde_json::to_vec(&meta).map_err(|e| NodeError::Internal(e.to_string()))?;
            cell_tbl
                .insert(0, meta_bytes.as_slice())
                .map_err(|e| NodeError::Internal(e.to_string()))?;
        }
        wtx.commit()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        Ok(())
    }

    /// Stores a verified `RosterHeartbeat` and advances `signed_roster_ts = max(ts, bucket_ts)`.
    pub fn store_heartbeat(&self, hb: &RosterHeartbeat) -> Result<(), NodeError> {
        let wtx = self
            .db
            .begin_write()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        {
            let mut tbl = wtx
                .open_table(TABLE_ROSTER_CHAIN)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let existing = tbl
                .get(hb.epoch_id)
                .map_err(|e| NodeError::Internal(e.to_string()))?
                .ok_or_else(|| NodeError::Internal("roster epoch missing".to_string()))?;
            let mut rec: StoredRosterRecord = serde_json::from_slice(existing.value())
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let should_replace = rec
                .latest_heartbeat
                .as_ref()
                .map(|old| hb.bucket_ts >= old.bucket_ts)
                .unwrap_or(true);
            if should_replace {
                rec.latest_heartbeat = Some(hb.clone());
                let bytes =
                    serde_json::to_vec(&rec).map_err(|e| NodeError::Internal(e.to_string()))?;
                drop(existing);
                tbl.insert(hb.epoch_id, bytes.as_slice())
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
            }

            let mut cell_tbl = wtx
                .open_table(TABLE_CELL_STATE)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let mut meta: CellPersistentMeta = {
                let g = cell_tbl
                    .get(0)
                    .map_err(|e| NodeError::Internal(e.to_string()))?
                    .ok_or_else(|| NodeError::Internal("CELL_STATE missing".to_string()))?;
                serde_json::from_slice(g.value()).map_err(|e| NodeError::Internal(e.to_string()))?
            };
            meta.signed_roster_ts = meta.signed_roster_ts.max(hb.bucket_ts);
            let meta_bytes =
                serde_json::to_vec(&meta).map_err(|e| NodeError::Internal(e.to_string()))?;
            cell_tbl
                .insert(0, meta_bytes.as_slice())
                .map_err(|e| NodeError::Internal(e.to_string()))?;
        }
        wtx.commit()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        Ok(())
    }

    /// Reads the stored `FederationDirectory` (if any).
    pub fn get_directory(&self) -> Result<Option<FederationDirectory>, NodeError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let tbl = rtx
            .open_table(TABLE_FEDERATION_DIR)
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let Some(guard) = tbl.get(0).map_err(|e| NodeError::Internal(e.to_string()))? else {
            return Ok(None);
        };
        Ok(Some(FederationDirectory::from_bytes(guard.value())?))
    }

    /// Stores a `FederationDirectory`.
    pub fn store_directory(&self, dir: &FederationDirectory) -> Result<(), NodeError> {
        let bytes = dir.to_bytes()?;
        let wtx = self
            .db
            .begin_write()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        {
            let mut tbl = wtx
                .open_table(TABLE_FEDERATION_DIR)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            tbl.insert(0, bytes.as_slice())
                .map_err(|e| NodeError::Internal(e.to_string()))?;
        }
        wtx.commit()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        Ok(())
    }

    /// Reads `StoredSlotRecord` for `(epoch_id, slot)`.
    pub fn get_slot(
        &self,
        epoch_id: u32,
        slot: &[u8; 32],
    ) -> Result<Option<StoredSlotRecord>, NodeError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let tbl = rtx
            .open_table(TABLE_SLOT_LOCKS)
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let key = slot_key(epoch_id, slot);
        let Some(guard) = tbl
            .get(&key)
            .map_err(|e| NodeError::Internal(e.to_string()))?
        else {
            return Ok(None);
        };
        serde_json::from_slice(guard.value())
            .map(Some)
            .map_err(|e| NodeError::Internal(e.to_string()))
    }

    /// Reads the latest `StoredSlotRecord` for `slot` across active/frozen epochs.
    pub fn get_latest_slot(
        &self,
        slot: &[u8; 32],
    ) -> Result<Option<(u32, StoredSlotRecord)>, NodeError> {
        let Some(cached) = self.ram_lookup_latest(slot) else {
            return Ok(None);
        };
        let rec = self.get_slot(cached.epoch_id, slot)?;
        Ok(rec.map(|r| (cached.epoch_id, r)))
    }

    /// Reads `StoredAnchorMeta` for `anchor_id`.
    pub fn get_anchor_meta(
        &self,
        anchor_id: &[u8; 32],
    ) -> Result<Option<StoredAnchorMeta>, NodeError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let tbl = rtx
            .open_table(TABLE_ANCHOR_META)
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let Some(guard) = tbl
            .get(anchor_id)
            .map_err(|e| NodeError::Internal(e.to_string()))?
        else {
            return Ok(None);
        };
        serde_json::from_slice(guard.value())
            .map(Some)
            .map_err(|e| NodeError::Internal(e.to_string()))
    }

    /// Returns all slots belonging to `anchor_id` with `depth >= min_depth` in `O(k)`.
    pub fn get_anchor_slots(
        &self,
        anchor_id: &[u8; 32],
        min_depth: u32,
    ) -> Result<Vec<(u32, StoredSlotRecord)>, NodeError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let idx_tbl = rtx
            .open_table(TABLE_ANCHOR_SLOTS)
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let slot_tbl = rtx
            .open_table(TABLE_SLOT_LOCKS)
            .map_err(|e| NodeError::Internal(e.to_string()))?;

        let start = anchor_slot_key(anchor_id, 0, &[0u8; 32]);
        let end = anchor_slot_key(anchor_id, u32::MAX, &[0xFFu8; 32]);
        let mut out = Vec::new();
        for item in idx_tbl
            .range::<&[u8; 68]>(&start..=&end)
            .map_err(|e| NodeError::Internal(e.to_string()))?
        {
            let (k_guard, _) = item.map_err(|e| NodeError::Internal(e.to_string()))?;
            let k = k_guard.value();
            let epoch_id = u32::from_be_bytes([k[32], k[33], k[34], k[35]]);
            let mut slot = [0u8; 32];
            slot.copy_from_slice(&k[36..68]);
            let sk = slot_key(epoch_id, &slot);
            if let Some(s_guard) = slot_tbl
                .get(&sk)
                .map_err(|e| NodeError::Internal(e.to_string()))?
            {
                let rec: StoredSlotRecord = serde_json::from_slice(s_guard.value())
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
                let entry = rec.primary_entry()?;
                if entry.depth >= min_depth {
                    out.push((epoch_id, rec));
                }
            }
        }
        Ok(out)
    }

    /// Group-commits a batch of slot mutations + `INGRESS_LOG` + `SIGNING_STATE` atomically (`fdatasync` via redb commit).
    pub fn commit_slot_mutations(
        &self,
        mutations: Vec<CommitSlotMutation>,
    ) -> Result<u64, NodeError> {
        if mutations.is_empty() {
            return Ok(self.get_signing_state()?.write_seq);
        }
        let wtx = self
            .db
            .begin_write()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let mut updated_ram: Vec<(u32, [u8; 32], CachedSlotInfo)> =
            Vec::with_capacity(mutations.len());

        let final_seq = {
            let mut slot_tbl = wtx
                .open_table(TABLE_SLOT_LOCKS)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let mut anchor_slots_tbl = wtx
                .open_table(TABLE_ANCHOR_SLOTS)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let mut anchor_meta_tbl = wtx
                .open_table(TABLE_ANCHOR_META)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let mut ret_tbl = wtx
                .open_table(TABLE_RETENTION_INDEX)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let mut log_tbl = wtx
                .open_table(TABLE_INGRESS_LOG)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let mut sig_tbl = wtx
                .open_table(TABLE_SIGNING_STATE)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let mut cell_tbl = wtx
                .open_table(TABLE_CELL_STATE)
                .map_err(|e| NodeError::Internal(e.to_string()))?;

            let mut sig_state: SigningState = {
                let g = sig_tbl
                    .get(0)
                    .map_err(|e| NodeError::Internal(e.to_string()))?
                    .ok_or_else(|| NodeError::Internal("SIGNING_STATE missing".to_string()))?;
                serde_json::from_slice(g.value()).map_err(|e| NodeError::Internal(e.to_string()))?
            };
            let mut cell_meta: CellPersistentMeta = {
                let g = cell_tbl
                    .get(0)
                    .map_err(|e| NodeError::Internal(e.to_string()))?
                    .ok_or_else(|| NodeError::Internal("CELL_STATE missing".to_string()))?;
                serde_json::from_slice(g.value()).map_err(|e| NodeError::Internal(e.to_string()))?
            };

            let batch_id = sig_state.write_seq.saturating_add(1);
            for m in mutations {
                let sk = slot_key(m.epoch_id, &m.slot);
                let rec_bytes = serde_json::to_vec(&m.record)
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
                slot_tbl
                    .insert(&sk, rec_bytes.as_slice())
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
                let ask = anchor_slot_key(&m.anchor_id, m.epoch_id, &m.slot);
                anchor_slots_tbl
                    .insert(&ask, ())
                    .map_err(|e| NodeError::Internal(e.to_string()))?;

                let mut anchor_meta: StoredAnchorMeta = match anchor_meta_tbl
                    .get(&m.anchor_id)
                    .map_err(|e| NodeError::Internal(e.to_string()))?
                {
                    Some(g) => serde_json::from_slice(g.value())
                        .map_err(|e| NodeError::Internal(e.to_string()))?,
                    None => {
                        let params = HmnnAnchorParams::from_bytes(&m.anchor_params_bytes)?;
                        let rk = retention_key(params.retain_until_quarter, &m.anchor_id);
                        ret_tbl
                            .insert(&rk, ())
                            .map_err(|e| NodeError::Internal(e.to_string()))?;
                        StoredAnchorMeta {
                            anchor_params_bytes: m.anchor_params_bytes.clone(),
                            root_slot: None,
                            entry_count: 0,
                        }
                    }
                };
                if m.is_new_slot {
                    anchor_meta.entry_count = anchor_meta.entry_count.saturating_add(1);
                    cell_meta.total_committed_entries =
                        cell_meta.total_committed_entries.saturating_add(1);
                    if m.is_foreign_postage {
                        cell_meta.foreign_committed_entries =
                            cell_meta.foreign_committed_entries.saturating_add(1);
                    }
                }
                if m.is_depth_zero && anchor_meta.root_slot.is_none() {
                    anchor_meta.root_slot = Some(m.slot);
                }
                let am_bytes = serde_json::to_vec(&anchor_meta)
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
                anchor_meta_tbl
                    .insert(&m.anchor_id, am_bytes.as_slice())
                    .map_err(|e| NodeError::Internal(e.to_string()))?;

                let primary_entry = m.record.primary_entry()?;
                let primary_hash = primary_entry
                    .entry_hash()
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
                sig_state.write_seq = sig_state.write_seq.saturating_add(1);
                sig_state.fold_commit(m.epoch_id, &m.slot, &primary_hash);

                let qc = match &m.record.state {
                    SlotState::Finalized { commit_qc, .. } => Some(commit_qc.clone()),
                    _ => None,
                };
                let delta_rec = StoredDeltaLogRecord {
                    seq: sig_state.write_seq,
                    batch_id,
                    epoch_id: m.epoch_id,
                    anchor_params_bytes: m.anchor_params_bytes,
                    lock_entry_bytes: primary_entry
                        .to_wire_bytes()
                        .map_err(|e| NodeError::Internal(e.to_string()))?
                        .to_vec(),
                    initial_allowance: m.record.initial_allowance,
                    branch_allowance: m.record.branch_allowance,
                    stamp_attachment: m.stamp_attachment,
                    commit_qc: qc,
                };
                let delta_bytes = serde_json::to_vec(&delta_rec)
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
                log_tbl
                    .insert(sig_state.write_seq, delta_bytes.as_slice())
                    .map_err(|e| NodeError::Internal(e.to_string()))?;

                let cached = cached_info_from_record(m.epoch_id, &m.record)?;
                updated_ram.push((m.epoch_id, m.slot, cached));
            }

            let sig_bytes =
                serde_json::to_vec(&sig_state).map_err(|e| NodeError::Internal(e.to_string()))?;
            sig_tbl
                .insert(0, sig_bytes.as_slice())
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let cell_bytes =
                serde_json::to_vec(&cell_meta).map_err(|e| NodeError::Internal(e.to_string()))?;
            cell_tbl
                .insert(0, cell_bytes.as_slice())
                .map_err(|e| NodeError::Internal(e.to_string()))?;

            sig_state.write_seq
        };

        wtx.commit()
            .map_err(|e| NodeError::Internal(e.to_string()))?;

        let mut by_ep = self.ram_by_epoch_slot.write();
        let mut by_slot = self.ram_latest_by_slot.write();
        for (ep, slot, info) in updated_ram {
            by_ep.insert((ep, slot), info.clone());
            by_slot
                .entry(slot)
                .and_modify(|existing| {
                    if ep >= existing.epoch_id {
                        *existing = info.clone();
                    }
                })
                .or_insert(info);
        }
        Ok(final_seq)
    }

    /// Reads monotonic `INGRESS_LOG` delta records with `seq > since_seq` (capped at `limit`).
    pub fn read_delta_page(
        &self,
        since_seq: u64,
        limit: usize,
    ) -> Result<(Vec<DeltaRecord>, u64, bool), NodeError> {
        let capped = limit.clamp(1, 500);
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let log_tbl = rtx
            .open_table(TABLE_INGRESS_LOG)
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let slot_tbl = rtx
            .open_table(TABLE_SLOT_LOCKS)
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let sig_tbl = rtx
            .open_table(TABLE_SIGNING_STATE)
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let sig_state: SigningState = {
            let g = sig_tbl
                .get(0)
                .map_err(|e| NodeError::Internal(e.to_string()))?
                .ok_or_else(|| NodeError::Internal("SIGNING_STATE missing".to_string()))?;
            serde_json::from_slice(g.value()).map_err(|e| NodeError::Internal(e.to_string()))?
        };

        let start = since_seq.saturating_add(1);
        let mut out = Vec::new();
        let mut has_more = false;
        for item in log_tbl
            .range(start..)
            .map_err(|e| NodeError::Internal(e.to_string()))?
        {
            if out.len() >= capped {
                has_more = true;
                break;
            }
            let (_, v) = item.map_err(|e| NodeError::Internal(e.to_string()))?;
            let stored: StoredDeltaLogRecord = serde_json::from_slice(v.value())
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let lock_entry = LockEntry::from_wire_bytes(&stored.lock_entry_bytes)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let entry_hash = lock_entry
                .entry_hash()
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            // H3: Upgrade finalized entries with live CommitQc from SLOT_LOCKS and omit expired/batch-bound stamps
            let mut commit_qc = stored.commit_qc;
            let mut stamp_attachment = stored.stamp_attachment;
            if commit_qc.is_none() {
                let sk = slot_key(stored.epoch_id, &lock_entry.slot);
                if let Some(guard) = slot_tbl
                    .get(&sk)
                    .map_err(|e| NodeError::Internal(e.to_string()))?
                {
                    let slot_rec: StoredSlotRecord = serde_json::from_slice(guard.value())
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    if let SlotState::Finalized {
                        commit_qc: live_qc, ..
                    } = slot_rec.state
                    {
                        if live_qc.entry_hash == entry_hash {
                            commit_qc = Some(live_qc);
                            stamp_attachment = None;
                        }
                    }
                }
            } else {
                stamp_attachment = None;
            }
            out.push(DeltaRecord {
                seq: stored.seq,
                batch_id: stored.batch_id,
                epoch_id: stored.epoch_id,
                anchor_params: HmnnAnchorParams::from_bytes(&stored.anchor_params_bytes)?,
                lock_entry,
                initial_allowance: stored.initial_allowance,
                branch_allowance: stored.branch_allowance,
                stamp_attachment,
                commit_qc,
            });
        }
        Ok((out, sig_state.write_seq, has_more))
    }

    /// Reads an MVCC snapshot page (`<= 48 KiB`) for `epoch_id` starting at slot index `cursor`.
    pub fn read_snapshot_page(
        &self,
        epoch_id: u32,
        cursor: u64,
        bucket_filter: Option<u8>,
    ) -> Result<(Vec<SnapshotSlotRecord>, u64, bool), NodeError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let slot_tbl = rtx
            .open_table(TABLE_SLOT_LOCKS)
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let anchor_tbl = rtx
            .open_table(TABLE_ANCHOR_META)
            .map_err(|e| NodeError::Internal(e.to_string()))?;

        let start = slot_key(epoch_id, &[0u8; 32]);
        let end = slot_key(epoch_id, &[0xFFu8; 32]);
        let mut records = Vec::new();
        let mut approx_bytes = 32usize;
        let mut idx = 0u64;
        let mut has_more = false;

        for item in slot_tbl
            .range::<&[u8; 36]>(&start..=&end)
            .map_err(|e| NodeError::Internal(e.to_string()))?
        {
            let (_, v) = item.map_err(|e| NodeError::Internal(e.to_string()))?;
            let rec: StoredSlotRecord = serde_json::from_slice(v.value())
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let bucket = rec.anchor_id[0];
            if let Some(bf) = bucket_filter {
                if bucket != bf {
                    continue;
                }
            }
            if idx < cursor {
                idx += 1;
                continue;
            }
            let am_guard = anchor_tbl
                .get(&rec.anchor_id)
                .map_err(|e| NodeError::Internal(e.to_string()))?
                .ok_or_else(|| NodeError::Internal("ANCHOR_META missing".to_string()))?;
            let am: StoredAnchorMeta = serde_json::from_slice(am_guard.value())
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let anchor_params = HmnnAnchorParams::from_bytes(&am.anchor_params_bytes)?;
            let view = snapshot_record_from_stored(bucket, anchor_params, &rec)?;
            let est = 820
                + if view.entry_b.is_some() { 701 } else { 0 }
                + view
                    .commit_qc
                    .as_ref()
                    .map(|q| 128 + q.quorum_sigs.sigs.len() * 64)
                    .unwrap_or(0);
            if !records.is_empty() && approx_bytes + est > MAX_SNAPSHOT_PAGE_BYTES - 512 {
                has_more = true;
                break;
            }
            approx_bytes += est;
            records.push(view);
            idx += 1;
        }
        let next_cursor = if has_more { idx } else { 0 };
        Ok((records, next_cursor, has_more))
    }

    /// Computes Step-3 256-bucket digests (`8 KiB`) and `snapshot_root` for `epoch_id`.
    pub fn compute_epoch_snapshot_digests(
        &self,
        network_id: &[u8; 32],
        epoch_id: u32,
    ) -> Result<ComputedSnapshotDigests, NodeError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let slot_tbl = rtx
            .open_table(TABLE_SLOT_LOCKS)
            .map_err(|e| NodeError::Internal(e.to_string()))?;

        let start = slot_key(epoch_id, &[0u8; 32]);
        let end = slot_key(epoch_id, &[0xFFu8; 32]);
        let mut slot_inputs = Vec::new();
        let mut acc_items = Vec::new();
        let mut depth0_count = 0u64;
        let mut weight_units = 0u64;

        for item in slot_tbl
            .range::<&[u8; 36]>(&start..=&end)
            .map_err(|e| NodeError::Internal(e.to_string()))?
        {
            let (k_guard, v_guard) = item.map_err(|e| NodeError::Internal(e.to_string()))?;
            let k = k_guard.value();
            let mut slot = [0u8; 32];
            slot.copy_from_slice(&k[4..36]);
            let rec: StoredSlotRecord = serde_json::from_slice(v_guard.value())
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let (state_tag, entry_a_hash, entry_b_hash, has_qc) = match &rec.state {
                SlotState::FirstWrite { entry_bytes, .. } => {
                    let h = LockEntry::from_wire_bytes(entry_bytes)
                        .and_then(|e| e.entry_hash())
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    (0u8, h, None, false)
                }
                SlotState::Conflict {
                    min_entry_bytes,
                    max_entry_bytes,
                } => {
                    let ha = LockEntry::from_wire_bytes(min_entry_bytes)
                        .and_then(|e| e.entry_hash())
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    let hb = LockEntry::from_wire_bytes(max_entry_bytes)
                        .and_then(|e| e.entry_hash())
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    (1u8, ha, Some(hb), false)
                }
                SlotState::Finalized { entry_bytes, .. } => {
                    let e = LockEntry::from_wire_bytes(entry_bytes)
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    let ha = e
                        .entry_hash()
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    if e.depth == 0 || rec.accounted_weight_units > 0 {
                        if e.depth == 0 {
                            depth0_count += 1;
                        }
                        weight_units += u64::from(rec.accounted_weight_units);
                        acc_items.push(AccountingDigestItem {
                            slot,
                            is_depth_zero: e.depth == 0,
                            initial_allowance: rec.initial_allowance,
                            weight_units: rec.accounted_weight_units,
                        });
                    }
                    (2u8, ha, None, true)
                }
                SlotState::DualQcLocked {
                    entry_a_bytes,
                    entry_b_bytes,
                    ..
                } => {
                    let ha = LockEntry::from_wire_bytes(entry_a_bytes)
                        .and_then(|e| e.entry_hash())
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    let hb = LockEntry::from_wire_bytes(entry_b_bytes)
                        .and_then(|e| e.entry_hash())
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    (3u8, ha, Some(hb), false)
                }
            };
            slot_inputs.push(SnapshotSlotDigestInput {
                bucket: rec.anchor_id[0],
                slot,
                state_tag,
                branch_allowance: rec.branch_allowance,
                entry_a_hash,
                entry_b_hash,
                has_qc,
            });
        }

        let (buckets, locks_digest, acc_digest, root) =
            compute_snapshot_digests(network_id, epoch_id, &slot_inputs, &acc_items);
        Ok((
            buckets,
            locks_digest,
            acc_digest,
            root,
            depth0_count,
            weight_units,
        ))
    }

    /// Stores a finalized `EpochFrozenSnapshot` and its `256` bucket digests.
    pub fn store_frozen_snapshot(
        &self,
        snapshot: EpochFrozenSnapshot,
        bucket_digests: [[u8; 32]; SNAPSHOT_BUCKET_COUNT],
    ) -> Result<(), NodeError> {
        let stored = StoredFrozenSnapshot {
            snapshot,
            bucket_digests: bucket_digests.to_vec(),
        };
        let bytes = serde_json::to_vec(&stored).map_err(|e| NodeError::Internal(e.to_string()))?;
        let wtx = self
            .db
            .begin_write()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        {
            let mut tbl = wtx
                .open_table(TABLE_SNAPSHOT_ROOTS)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            tbl.insert(stored.snapshot.epoch_id, bytes.as_slice())
                .map_err(|e| NodeError::Internal(e.to_string()))?;
        }
        wtx.commit()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        Ok(())
    }

    /// Reads a frozen snapshot by `epoch_id` if finalized (`H5`).
    pub fn get_frozen_snapshot(
        &self,
        epoch_id: u32,
    ) -> Result<Option<StoredFrozenSnapshot>, NodeError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let tbl = rtx
            .open_table(TABLE_SNAPSHOT_ROOTS)
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let Some(g) = tbl
            .get(epoch_id)
            .map_err(|e| NodeError::Internal(e.to_string()))?
        else {
            return Ok(None);
        };
        serde_json::from_slice(g.value())
            .map(Some)
            .map_err(|e| NodeError::Internal(e.to_string()))
    }

    /// Reads the latest finalized `EpochFrozenSnapshot` if any exists.
    pub fn get_latest_frozen_snapshot(&self) -> Result<Option<StoredFrozenSnapshot>, NodeError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let tbl = rtx
            .open_table(TABLE_SNAPSHOT_ROOTS)
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        let mut last = None;
        for item in tbl.iter().map_err(|e| NodeError::Internal(e.to_string()))? {
            let (_, v) = item.map_err(|e| NodeError::Internal(e.to_string()))?;
            last = Some(
                serde_json::from_slice::<StoredFrozenSnapshot>(v.value())
                    .map_err(|e| NodeError::Internal(e.to_string()))?,
            );
        }
        Ok(last)
    }

    /// Purges anchors whose `retain_until_quarter` has passed `min(local_utc, signed_roster_ts) > quarter_end + 30d + 1d` (`H4`).
    pub fn purge_expired(
        &self,
        local_utc_secs: u64,
        signed_roster_ts: u64,
    ) -> Result<usize, NodeError> {
        let effective_ts = local_utc_secs.min(signed_roster_ts);
        let wtx = self
            .db
            .begin_write()
            .map_err(|e| NodeError::Internal(e.to_string()))?;

        let mut purged_anchors = 0usize;
        let mut purged_keys: Vec<(u32, [u8; 32])> = Vec::new();
        {
            let mut ret_tbl = wtx
                .open_table(TABLE_RETENTION_INDEX)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let mut anchor_tbl = wtx
                .open_table(TABLE_ANCHOR_META)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let mut anchor_slots_tbl = wtx
                .open_table(TABLE_ANCHOR_SLOTS)
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let mut slot_tbl = wtx
                .open_table(TABLE_SLOT_LOCKS)
                .map_err(|e| NodeError::Internal(e.to_string()))?;

            let mut to_delete_ret: Vec<[u8; 34]> = Vec::new();
            for item in ret_tbl
                .iter()
                .map_err(|e| NodeError::Internal(e.to_string()))?
            {
                let (k_guard, _) = item.map_err(|e| NodeError::Internal(e.to_string()))?;
                let rk = *k_guard.value();
                let q = u16::from_be_bytes([rk[0], rk[1]]);
                let purge_after = bucket_purge_after_secs(q)
                    .map_err(|e| NodeError::Internal(e.to_string()))?
                    .saturating_add(PURGE_CLOCK_SKEW_SECS);
                if effective_ts > purge_after {
                    to_delete_ret.push(rk);
                } else {
                    break; // sorted ascending by retain_until_quarter!
                }
            }

            for rk in to_delete_ret {
                ret_tbl
                    .remove(&rk)
                    .map_err(|e| NodeError::Internal(e.to_string()))?;
                let mut anchor_id = [0u8; 32];
                anchor_id.copy_from_slice(&rk[2..34]);
                anchor_tbl
                    .remove(&anchor_id)
                    .map_err(|e| NodeError::Internal(e.to_string()))?;

                let start = anchor_slot_key(&anchor_id, 0, &[0u8; 32]);
                let end = anchor_slot_key(&anchor_id, u32::MAX, &[0xFFu8; 32]);
                let mut ask_to_remove = Vec::new();
                for item in anchor_slots_tbl
                    .range::<&[u8; 68]>(&start..=&end)
                    .map_err(|e| NodeError::Internal(e.to_string()))?
                {
                    let (k_guard, _) = item.map_err(|e| NodeError::Internal(e.to_string()))?;
                    ask_to_remove.push(*k_guard.value());
                }
                for ask in ask_to_remove {
                    anchor_slots_tbl
                        .remove(&ask)
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    let ep = u32::from_be_bytes([ask[32], ask[33], ask[34], ask[35]]);
                    let mut slot = [0u8; 32];
                    slot.copy_from_slice(&ask[36..68]);
                    slot_tbl
                        .remove(&slot_key(ep, &slot))
                        .map_err(|e| NodeError::Internal(e.to_string()))?;
                    purged_keys.push((ep, slot));
                }
                purged_anchors += 1;
            }
        }

        wtx.commit()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        if !purged_keys.is_empty() {
            let mut by_ep = self.ram_by_epoch_slot.write();
            let mut by_slot = self.ram_latest_by_slot.write();
            for (ep, slot) in purged_keys {
                by_ep.remove(&(ep, slot));
                by_slot.remove(&slot);
            }
        }
        Ok(purged_anchors)
    }
}

fn cached_info_from_record(
    epoch_id: u32,
    rec: &StoredSlotRecord,
) -> Result<CachedSlotInfo, NodeError> {
    let entry = rec.primary_entry()?;
    let entry_hash = entry
        .entry_hash()
        .map_err(|e| NodeError::Internal(e.to_string()))?;
    let is_conflicted = matches!(
        rec.state,
        SlotState::Conflict { .. } | SlotState::DualQcLocked { .. }
    );
    let is_finalized = matches!(rec.state, SlotState::Finalized { .. });
    Ok(CachedSlotInfo {
        epoch_id,
        anchor_id: rec.anchor_id,
        entry_hash,
        depth: entry.depth,
        branch_allowance: rec.branch_allowance,
        path_split_count: rec.path_split_count,
        has_change: entry.change_pubkey_hash.is_some(),
        receiver_pubkey_hash: entry.receiver_pubkey_hash,
        change_pubkey_hash: entry.change_pubkey_hash,
        is_conflicted,
        is_finalized,
    })
}

fn snapshot_record_from_stored(
    bucket: u8,
    anchor_params: HmnnAnchorParams,
    rec: &StoredSlotRecord,
) -> Result<SnapshotSlotRecord, NodeError> {
    let decode = |b: &[u8]| -> Result<LockEntry, NodeError> {
        if b.len() != LOCK_ENTRY_WIRE_LEN {
            return Err(NodeError::Internal("corrupt LockEntry length".to_string()));
        }
        LockEntry::from_wire_bytes(b).map_err(|e| NodeError::Internal(e.to_string()))
    };
    let (state, entry_a, entry_b, commit_qc) = match &rec.state {
        SlotState::FirstWrite { entry_bytes, .. } => (
            WireSlotStateTag::FirstWrite,
            decode(entry_bytes)?,
            None,
            None,
        ),
        SlotState::Conflict {
            min_entry_bytes,
            max_entry_bytes,
        } => (
            WireSlotStateTag::Conflict,
            decode(min_entry_bytes)?,
            Some(decode(max_entry_bytes)?),
            None,
        ),
        SlotState::Finalized {
            entry_bytes,
            commit_qc,
        } => (
            WireSlotStateTag::Finalized,
            decode(entry_bytes)?,
            None,
            Some(commit_qc.clone()),
        ),
        SlotState::DualQcLocked {
            entry_a_bytes,
            entry_b_bytes,
            qc_a: _,
            qc_b: _,
        } => (
            WireSlotStateTag::DualQcLocked,
            decode(entry_a_bytes)?,
            Some(decode(entry_b_bytes)?),
            None,
        ),
    };
    Ok(SnapshotSlotRecord {
        bucket,
        anchor_params,
        state,
        branch_allowance: rec.branch_allowance,
        path_split_count: rec.path_split_count,
        entry_a,
        entry_b,
        commit_qc,
    })
}
