//! 3-step `EpochFrozenSnapshot`, 256-bucket `8 KB` anti-entropy digests, and `VmRollbackStamp` (`SPEC.md` §7.1–§7.2).

use crate::codec::{Reader, Writer};
use crate::constants::{HMNN_SNAPSHOT_V1_DOMAIN, SNAPSHOT_BUCKET_COUNT};
use crate::error::HmnnWireError;
use crate::quorum::QuorumSigBundle;
use humoco_proto::serde_hex_32;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// External VM-rollback stamp embedded in `POST /v1/peer/pulse` and `DeltaPageResponse` (`SPEC.md` §7.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmRollbackStamp {
    /// Active snapshot epoch index.
    pub epoch_id: u32,
    /// Monotonic local `INGRESS_LOG` write sequence.
    pub write_seq: u64,
    /// SHA-256 fingerprint of `(epoch_id, write_seq, count, sha256_xor_fingerprint)`.
    #[serde(with = "serde_hex_32")]
    pub signing_state_hash: [u8; 32],
}

impl VmRollbackStamp {
    /// Encodes `4 + 8 + 32 = 44` bytes.
    pub fn encode_into(&self, writer: &mut Writer) {
        writer.write_u32(self.epoch_id);
        writer.write_u64(self.write_seq);
        writer.write_fixed(&self.signing_state_hash);
    }

    /// Decodes 44 bytes from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        Ok(Self {
            epoch_id: reader.read_u32()?,
            write_seq: reader.read_u64()?,
            signing_state_hash: reader.read_fixed::<32>()?,
        })
    }
}

/// Deterministic slot record projection hashed into `bucket_digest[b]` (`SPEC.md` §7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotSlotDigestInput {
    /// First byte of `anchor_id` (`0x00..=0xFF` bucket key).
    pub bucket: u8,
    /// Canonical 32-byte slot identifier.
    pub slot: [u8; 32],
    /// Slot state tag (`0 = FirstWrite`, `1 = Conflict`, `2 = Finalized`, `3 = DualQcLocked`).
    pub state_tag: u8,
    /// Stored `branch_allowance` (`0..=255`).
    pub branch_allowance: u8,
    /// Primary `entry_hash` (`min_entry` when `Conflict`).
    pub entry_a_hash: [u8; 32],
    /// Secondary `entry_hash` iff `Conflict` or `DualQcLocked`.
    pub entry_b_hash: Option<[u8; 32]>,
    /// `true` iff a `CommitQc` is stored for this slot.
    pub has_qc: bool,
}

/// Deterministic finalized depth-0 / postage accounting item hashed into `accounting_digest` (`SPEC.md` §7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountingDigestItem {
    /// Canonical slot identifier (for deterministic sorting).
    pub slot: [u8; 32],
    /// `depth == 0` flag (`true` for initial creation, `false` for postage spend).
    pub is_depth_zero: bool,
    /// Initial allowance (`127` or `255`) at `depth == 0`, else `0`.
    pub initial_allowance: u8,
    /// Required postage / creation weight accounted at commit.
    pub weight_units: u16,
}

/// Computes the 256 bucket digests (`8 KiB`), `locks_digest`, `accounting_digest`, and `snapshot_root` (`SPEC.md` §7.1).
pub fn compute_snapshot_digests(
    network_id: &[u8; 32],
    epoch_id: u32,
    slots: &[SnapshotSlotDigestInput],
    accounting_items: &[AccountingDigestItem],
) -> ([[u8; 32]; SNAPSHOT_BUCKET_COUNT], [u8; 32], [u8; 32], [u8; 32]) {
    let mut bucketed: Vec<Vec<&SnapshotSlotDigestInput>> = vec![Vec::new(); SNAPSHOT_BUCKET_COUNT];
    for s in slots {
        bucketed[usize::from(s.bucket)].push(s);
    }

    let mut bucket_digests = [[0u8; 32]; SNAPSHOT_BUCKET_COUNT];
    let epoch_le = epoch_id.to_le_bytes();
    for (b, items) in bucketed.iter_mut().enumerate() {
        items.sort_by(|a, c| (a.slot, a.entry_a_hash).cmp(&(c.slot, c.entry_a_hash)));
        let mut h = Sha256::new();
        h.update(HMNN_SNAPSHOT_V1_DOMAIN);
        h.update([0x01]);
        h.update(epoch_le);
        h.update([b as u8]);
        for rec in items.iter() {
            h.update(rec.slot);
            h.update([rec.state_tag]);
            h.update([rec.branch_allowance]);
            h.update(rec.entry_a_hash);
            if let Some(eb) = rec.entry_b_hash {
                h.update([1u8]);
                h.update(eb);
            } else {
                h.update([0u8]);
            }
            h.update([u8::from(rec.has_qc)]);
        }
        bucket_digests[b] = h.finalize().into();
    }

    let mut locks_h = Sha256::new();
    locks_h.update(HMNN_SNAPSHOT_V1_DOMAIN);
    locks_h.update([0x02]);
    locks_h.update(epoch_le);
    for bd in &bucket_digests {
        locks_h.update(bd);
    }
    let locks_digest: [u8; 32] = locks_h.finalize().into();

    let mut sorted_acc: Vec<&AccountingDigestItem> = accounting_items.iter().collect();
    sorted_acc.sort_by_key(|x| x.slot);
    let mut acc_h = Sha256::new();
    acc_h.update(HMNN_SNAPSHOT_V1_DOMAIN);
    acc_h.update([0x04]);
    acc_h.update(epoch_le);
    for item in sorted_acc {
        acc_h.update(item.slot);
        acc_h.update([u8::from(item.is_depth_zero)]);
        acc_h.update([item.initial_allowance]);
        acc_h.update(item.weight_units.to_le_bytes());
    }
    let accounting_digest: [u8; 32] = acc_h.finalize().into();

    let snapshot_root =
        compute_snapshot_root(network_id, epoch_id, &locks_digest, &accounting_digest);
    (
        bucket_digests,
        locks_digest,
        accounting_digest,
        snapshot_root,
    )
}

/// Computes `snapshot_root = SHA-256(b"HUMOCO_HMNN_SNAP_V1" || 0x05 || network_id || epoch_le || locks_digest || accounting_digest)`.
pub fn compute_snapshot_root(
    network_id: &[u8; 32],
    epoch_id: u32,
    locks_digest: &[u8; 32],
    accounting_digest: &[u8; 32],
) -> [u8; 32] {
    let mut root_h = Sha256::new();
    root_h.update(HMNN_SNAPSHOT_V1_DOMAIN);
    root_h.update([0x05]);
    root_h.update(network_id);
    root_h.update(epoch_id.to_le_bytes());
    root_h.update(locks_digest);
    root_h.update(accounting_digest);
    root_h.finalize().into()
}

/// Signed `EpochFrozenSnapshot` checkpoint (`SPEC.md` §7.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochFrozenSnapshot {
    /// Cell `network_id`.
    #[serde(with = "serde_hex_32")]
    pub network_id: [u8; 32],
    /// Frozen snapshot epoch index.
    pub epoch_id: u32,
    /// `RosterCheckpoint` epoch under which `lock_quorum_sigs` is verified.
    pub roster_epoch_id: u32,
    /// Digest over all 256 prefix buckets (`locks_digest`).
    #[serde(with = "serde_hex_32")]
    pub locks_digest: [u8; 32],
    /// Digest over finalized `depth == 0` and postage counters (`accounting_digest`).
    #[serde(with = "serde_hex_32")]
    pub accounting_digest: [u8; 32],
    /// Combined root signed by `>= Q(N)` `lock_sk`s.
    #[serde(with = "serde_hex_32")]
    pub snapshot_root: [u8; 32],
    /// Total finalized `depth == 0` entries in this epoch.
    pub finalized_depth0_count: u64,
    /// Total finalized allowance/postage units in this epoch.
    pub finalized_weight_units: u64,
    /// `>= Q(N)` `lock_pub` signatures over `snapshot_root`.
    pub lock_quorum_sigs: QuorumSigBundle,
}

impl EpochFrozenSnapshot {
    /// Verifies `snapshot_root` derivation and `>= Q(N)` `lock_pubkeys` signatures.
    pub fn verify(&self, lock_pubkeys: &[[u8; 32]]) -> Result<(), HmnnWireError> {
        let expected_root = compute_snapshot_root(
            &self.network_id,
            self.epoch_id,
            &self.locks_digest,
            &self.accounting_digest,
        );
        if self.snapshot_root != expected_root {
            return Err(HmnnWireError::InvalidQuorumBundle(
                "EpochFrozenSnapshot snapshot_root mismatch",
            ));
        }
        self.lock_quorum_sigs.verify(lock_pubkeys, &self.snapshot_root)
    }

    /// Encodes `EpochFrozenSnapshot` into `writer`.
    pub fn encode_into(&self, writer: &mut Writer) -> Result<(), HmnnWireError> {
        writer.write_fixed(&self.network_id);
        writer.write_u32(self.epoch_id);
        writer.write_u32(self.roster_epoch_id);
        writer.write_fixed(&self.locks_digest);
        writer.write_fixed(&self.accounting_digest);
        writer.write_fixed(&self.snapshot_root);
        writer.write_u64(self.finalized_depth0_count);
        writer.write_u64(self.finalized_weight_units);
        self.lock_quorum_sigs.encode_into(writer)
    }

    /// Decodes `EpochFrozenSnapshot` from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        Ok(Self {
            network_id: reader.read_fixed::<32>()?,
            epoch_id: reader.read_u32()?,
            roster_epoch_id: reader.read_u32()?,
            locks_digest: reader.read_fixed::<32>()?,
            accounting_digest: reader.read_fixed::<32>()?,
            snapshot_root: reader.read_fixed::<32>()?,
            finalized_depth0_count: reader.read_u64()?,
            finalized_weight_units: reader.read_u64()?,
            lock_quorum_sigs: QuorumSigBundle::decode_from(reader)?,
        })
    }
}
