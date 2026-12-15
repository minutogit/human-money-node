//! HTTP/2 binary hot-path framing, proxy-safe `X-Hmnn-*` peer authentication headers,
//! and JSON control/status DTOs (`SPEC.md` §6).

use crate::codec::{Reader, Writer};
use crate::constants::{
    ANCHOR_LOCKS_MAGIC, DEFAULT_INITIAL_ALLOWANCE, DELTA_PAGE_MAGIC, HMNN_ANCHOR_PARAMS_LEN,
    HMNN_PEER_HTTP_V1_DOMAIN, LARGE_INITIAL_ALLOWANCE, LOCK_BATCH_REQ_MAGIC,
    LOCK_BATCH_RESP_MAGIC, MAX_BATCH_ENTRIES, MAX_SNAPSHOT_PAGE_BYTES, SNAPSHOT_PAGE_MAGIC,
};
use crate::error::HmnnWireError;
use crate::governance::{
    CellMode, FederationDirectory, HotKeyRevocation, LockDelegation, RosterCheckpoint,
    RosterHeartbeat,
};
use crate::quorum::{CommitQc, HmnnAnchorParams, HmnnEquivocationProof, HmnnShardReceipt};
use crate::snapshot::VmRollbackStamp;
use crate::stamp::{StampAttachment, StampPurpose};
use ed25519_dalek::{Signer, SigningKey};
use humoco_proto::{
    serde_hex_32, serde_hex_64, verify_ed25519_strict, LockEntry, LOCK_ENTRY_WIRE_LEN,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// Single item inside `LockBatchRequest` (`SPEC.md` §6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockBatchItem {
    /// 66-byte anchor parameters (`network_id`, `creator_root_pub`, `retain_until_quarter`).
    pub anchor_params: HmnnAnchorParams,
    /// Canonical 701-byte `LockEntry` (`pow_nonce` MUST be `0`).
    pub lock_entry: LockEntry,
    /// `127` or `255` iff `lock_entry.depth == 0`; MUST be `0` if `depth >= 1`.
    pub initial_allowance: u8,
    /// Optional finalized `CommitQc` hint propagated on `POST /v1/lock`.
    pub qc_hint: Option<CommitQc>,
}

impl LockBatchItem {
    /// Validates structural invariants of this batch item.
    pub fn validate(&self) -> Result<(), HmnnWireError> {
        if self.lock_entry.pow_nonce != 0 {
            return Err(HmnnWireError::NonZeroPowNonce(self.lock_entry.pow_nonce));
        }
        if self.lock_entry.depth == 0 {
            if self.initial_allowance != DEFAULT_INITIAL_ALLOWANCE
                && self.initial_allowance != LARGE_INITIAL_ALLOWANCE
            {
                return Err(HmnnWireError::InvalidAllowance(
                    "depth 0 item requires initial_allowance 127 or 255",
                ));
            }
        } else if self.initial_allowance != 0 {
            return Err(HmnnWireError::InvalidAllowance(
                "depth >= 1 item must have initial_allowance == 0",
            ));
        }
        Ok(())
    }

    /// Encodes `LockBatchItem` into `writer`.
    pub fn encode_into(&self, writer: &mut Writer) -> Result<(), HmnnWireError> {
        self.validate()?;
        let wire = self
            .lock_entry
            .to_wire_bytes()
            .map_err(HmnnWireError::InvalidLockEntry)?;
        writer.write_fixed(&self.anchor_params.to_bytes());
        writer.write_fixed(&wire);
        writer.write_u8(self.initial_allowance);
        match &self.qc_hint {
            Some(qc) => {
                writer.write_u8(1);
                qc.encode_into(writer)?;
            }
            None => writer.write_u8(0),
        }
        Ok(())
    }

    /// Decodes `LockBatchItem` from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        let params_bytes = reader.read_fixed::<HMNN_ANCHOR_PARAMS_LEN>()?;
        let anchor_params = HmnnAnchorParams::from_bytes(&params_bytes)?;
        let entry_bytes = reader.read_fixed::<LOCK_ENTRY_WIRE_LEN>()?;
        let lock_entry =
            LockEntry::from_wire_bytes(&entry_bytes).map_err(HmnnWireError::InvalidLockEntry)?;
        let initial_allowance = reader.read_u8()?;
        let qc_hint = if reader.read_bool_u8()? {
            Some(CommitQc::decode_from(reader)?)
        } else {
            None
        };
        let item = Self {
            anchor_params,
            lock_entry,
            initial_allowance,
            qc_hint,
        };
        item.validate()?;
        Ok(item)
    }
}

/// Binary `1..=32` lock submission request (`POST /v1/lock/quorum` and `POST /v1/lock`, `SPEC.md` §6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockBatchRequest {
    /// Wire format version (`1`).
    pub version: u8,
    /// `1..=32` entries; items sharing an `anchor_id` MUST be in strictly ascending `depth` order.
    pub items: Vec<LockBatchItem>,
    /// Optional shared bundle `StampAttachment`.
    pub stamp_attachment: Option<StampAttachment>,
}

impl LockBatchRequest {
    /// Validates item count (`1..=32`), ascending `depth` per `anchor_id`, and `pow_nonce == 0`.
    pub fn validate(&self) -> Result<(), HmnnWireError> {
        if self.version != 1 {
            return Err(HmnnWireError::UnsupportedVersion(u16::from(self.version)));
        }
        if self.items.is_empty() || self.items.len() > MAX_BATCH_ENTRIES {
            return Err(HmnnWireError::InvalidBatch(
                "LockBatchRequest requires 1..=32 items",
            ));
        }
        let mut last_depth_by_anchor: HashMap<[u8; 32], u32> = HashMap::new();
        for item in &self.items {
            item.validate()?;
            let anchor_id = item.anchor_params.anchor_id();
            if let Some(&prev_depth) = last_depth_by_anchor.get(&anchor_id) {
                if item.lock_entry.depth <= prev_depth {
                    return Err(HmnnWireError::InvalidBatch(
                        "items sharing anchor_id must be in strictly ascending depth order",
                    ));
                }
            }
            last_depth_by_anchor.insert(anchor_id, item.lock_entry.depth);
        }
        Ok(())
    }

    /// Computes canonical `bundle_root` over `self.items` in exact wire order.
    pub fn bundle_root(&self) -> Result<[u8; 32], HmnnWireError> {
        let mut pairs = Vec::with_capacity(self.items.len());
        for item in &self.items {
            let entry_hash = item
                .lock_entry
                .entry_hash()
                .map_err(HmnnWireError::InvalidLockEntry)?;
            let init_allow = if item.lock_entry.depth == 0 {
                Some(item.initial_allowance)
            } else {
                None
            };
            pairs.push((entry_hash, init_allow));
        }
        crate::stamp::compute_bundle_root(&pairs)
    }

    /// Encodes `LockBatchRequest` into canonical `application/octet-stream` bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, HmnnWireError> {
        self.validate()?;
        let mut w = Writer::with_capacity(6 + self.items.len() * 780 + 300);
        w.write_fixed(&LOCK_BATCH_REQ_MAGIC);
        w.write_u8(self.version);
        w.write_u8(self.items.len() as u8);
        for item in &self.items {
            item.encode_into(&mut w)?;
        }
        match &self.stamp_attachment {
            Some(st) => {
                w.write_u8(1);
                st.encode_into(&mut w)?;
            }
            None => w.write_u8(0),
        }
        Ok(w.into_vec())
    }

    /// Strictly decodes `LockBatchRequest` from raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        let mut r = Reader::new(bytes);
        let magic = r.read_fixed::<4>()?;
        if magic != LOCK_BATCH_REQ_MAGIC {
            return Err(HmnnWireError::InvalidMagic);
        }
        let version = r.read_u8()?;
        if version != 1 {
            return Err(HmnnWireError::UnsupportedVersion(u16::from(version)));
        }
        let count = usize::from(r.read_u8()?);
        if count == 0 || count > MAX_BATCH_ENTRIES {
            return Err(HmnnWireError::InvalidBatch(
                "LockBatchRequest item_count must be 1..=32",
            ));
        }
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            items.push(LockBatchItem::decode_from(&mut r)?);
        }
        let stamp_attachment = if r.read_bool_u8()? {
            Some(StampAttachment::decode_from(&mut r)?)
        } else {
            None
        };
        r.finish()?;
        let req = Self {
            version,
            items,
            stamp_attachment,
        };
        req.validate()?;
        Ok(req)
    }
}

/// Binary result element returned per item in `LockBatchResponse`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchLockOutcome {
    /// Finalized quorum certificate (`POST /v1/lock/quorum` or already-finalized `/v1/lock`).
    CommitQc(CommitQc),
    /// Single-operator shard receipt (`POST /v1/lock`).
    Receipt(HmnnShardReceipt),
}

/// Binary response for `POST /v1/lock/quorum` and `POST /v1/lock` (`SPEC.md` §6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockBatchResponse {
    /// Wire format version (`1`).
    pub version: u8,
    /// Current server `epoch_id`.
    pub epoch_id: u32,
    /// Ordered outcomes matching request `items`.
    pub results: Vec<BatchLockOutcome>,
}

impl LockBatchResponse {
    /// Encodes `LockBatchResponse` into canonical bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, HmnnWireError> {
        if self.version != 1 {
            return Err(HmnnWireError::UnsupportedVersion(u16::from(self.version)));
        }
        if self.results.is_empty() || self.results.len() > MAX_BATCH_ENTRIES {
            return Err(HmnnWireError::InvalidBatch(
                "LockBatchResponse requires 1..=32 results",
            ));
        }
        let mut w = Writer::with_capacity(10 + self.results.len() * 256);
        w.write_fixed(&LOCK_BATCH_RESP_MAGIC);
        w.write_u8(self.version);
        w.write_u32(self.epoch_id);
        w.write_u8(self.results.len() as u8);
        for res in &self.results {
            match res {
                BatchLockOutcome::CommitQc(qc) => {
                    w.write_u8(1);
                    qc.encode_into(&mut w)?;
                }
                BatchLockOutcome::Receipt(rec) => {
                    w.write_u8(0);
                    w.write_fixed(&rec.to_bytes()?);
                }
            }
        }
        Ok(w.into_vec())
    }

    /// Strictly decodes `LockBatchResponse`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        let mut r = Reader::new(bytes);
        if r.read_fixed::<4>()? != LOCK_BATCH_RESP_MAGIC {
            return Err(HmnnWireError::InvalidMagic);
        }
        let version = r.read_u8()?;
        if version != 1 {
            return Err(HmnnWireError::UnsupportedVersion(u16::from(version)));
        }
        let epoch_id = r.read_u32()?;
        let count = usize::from(r.read_u8()?);
        if count == 0 || count > MAX_BATCH_ENTRIES {
            return Err(HmnnWireError::InvalidBatch(
                "LockBatchResponse item_count must be 1..=32",
            ));
        }
        let mut results = Vec::with_capacity(count);
        for _ in 0..count {
            match r.read_u8()? {
                0 => results.push(BatchLockOutcome::Receipt(HmnnShardReceipt::decode_from(&mut r)?)),
                1 => results.push(BatchLockOutcome::CommitQc(CommitQc::decode_from(&mut r)?)),
                other => return Err(HmnnWireError::InvalidTag(other)),
            }
        }
        r.finish()?;
        Ok(Self {
            version,
            epoch_id,
            results,
        })
    }
}

/// Slot state tag used in `AnchorLocksResponse` (`GET /v1/lock/{anchor_id}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WireSlotStateTag {
    /// Single `FirstWrite` entry stored.
    FirstWrite = 0,
    /// Two conflicting entries (`min_entry`, `max_entry`).
    Conflict = 1,
    /// Finalized via `CommitQc`.
    Finalized = 2,
    /// Tombstoned by two conflicting `CommitQc`s (`DualQcLocked`).
    DualQcLocked = 3,
}

impl WireSlotStateTag {
    /// Decodes a canonical `u8` tag (`0..=3`).
    pub fn from_u8(v: u8) -> Result<Self, HmnnWireError> {
        match v {
            0 => Ok(Self::FirstWrite),
            1 => Ok(Self::Conflict),
            2 => Ok(Self::Finalized),
            3 => Ok(Self::DualQcLocked),
            other => Err(HmnnWireError::InvalidTag(other)),
        }
    }
}

/// Stored slot view returned by `GET /v1/lock/{anchor_id}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorLockSlotView {
    /// Slot state tag.
    pub state: WireSlotStateTag,
    /// Remaining `branch_allowance` stored on disk.
    pub branch_allowance: u8,
    /// Primary `LockEntry` (`min_entry` in `Conflict` / `DualQcLocked`).
    pub entry_a: LockEntry,
    /// Secondary `LockEntry` iff `Conflict` or `DualQcLocked`.
    pub entry_b: Option<LockEntry>,
    /// `CommitQc` iff `Finalized`.
    pub commit_qc: Option<CommitQc>,
}

/// Binary response for `GET /v1/lock/{anchor_id}` (`SPEC.md` §6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorLocksResponse {
    /// Wire format version (`1`).
    pub version: u8,
    /// Current active server `epoch_id`.
    pub epoch_id: u32,
    /// Matching slot records.
    pub slots: Vec<AnchorLockSlotView>,
}

impl AnchorLocksResponse {
    /// Encodes `AnchorLocksResponse` into canonical bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, HmnnWireError> {
        if self.version != 1 {
            return Err(HmnnWireError::UnsupportedVersion(u16::from(self.version)));
        }
        let count = u16::try_from(self.slots.len())
            .map_err(|_| HmnnWireError::InvalidBatch("slot count exceeds u16"))?;
        let mut w = Writer::with_capacity(11 + self.slots.len() * 768);
        w.write_fixed(&ANCHOR_LOCKS_MAGIC);
        w.write_u8(self.version);
        w.write_u32(self.epoch_id);
        w.write_u16(count);
        for s in &self.slots {
            w.write_u8(s.state as u8);
            w.write_u8(s.branch_allowance);
            w.write_fixed(
                &s.entry_a
                    .to_wire_bytes()
                    .map_err(HmnnWireError::InvalidLockEntry)?,
            );
            match &s.entry_b {
                Some(b) => {
                    w.write_u8(1);
                    w.write_fixed(&b.to_wire_bytes().map_err(HmnnWireError::InvalidLockEntry)?);
                }
                None => w.write_u8(0),
            }
            match &s.commit_qc {
                Some(qc) => {
                    w.write_u8(1);
                    qc.encode_into(&mut w)?;
                }
                None => w.write_u8(0),
            }
        }
        Ok(w.into_vec())
    }

    /// Strictly decodes `AnchorLocksResponse`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        let mut r = Reader::new(bytes);
        if r.read_fixed::<4>()? != ANCHOR_LOCKS_MAGIC {
            return Err(HmnnWireError::InvalidMagic);
        }
        let version = r.read_u8()?;
        if version != 1 {
            return Err(HmnnWireError::UnsupportedVersion(u16::from(version)));
        }
        let epoch_id = r.read_u32()?;
        let count = usize::from(r.read_u16()?);
        let mut slots = Vec::with_capacity(count);
        for _ in 0..count {
            let state = WireSlotStateTag::from_u8(r.read_u8()?)?;
            let branch_allowance = r.read_u8()?;
            let entry_a = LockEntry::from_wire_bytes(&r.read_fixed::<LOCK_ENTRY_WIRE_LEN>()?)
                .map_err(HmnnWireError::InvalidLockEntry)?;
            let entry_b = if r.read_bool_u8()? {
                Some(
                    LockEntry::from_wire_bytes(&r.read_fixed::<LOCK_ENTRY_WIRE_LEN>()?)
                        .map_err(HmnnWireError::InvalidLockEntry)?,
                )
            } else {
                None
            };
            let commit_qc = if r.read_bool_u8()? {
                Some(CommitQc::decode_from(&mut r)?)
            } else {
                None
            };
            slots.push(AnchorLockSlotView {
                state,
                branch_allowance,
                entry_a,
                entry_b,
                commit_qc,
            });
        }
        r.finish()?;
        Ok(Self {
            version,
            epoch_id,
            slots,
        })
    }
}

/// Single entry in `DeltaPageResponse` (`GET /v1/sync/delta`, `SPEC.md` §6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaRecord {
    /// Monotonic `INGRESS_LOG` sequence number.
    pub seq: u64,
    /// Snapshot epoch in which this write landed.
    pub epoch_id: u32,
    /// 66-byte anchor params.
    pub anchor_params: HmnnAnchorParams,
    /// 701-byte `LockEntry`.
    pub lock_entry: LockEntry,
    /// `127`/`255` at `depth == 0`, else `0`.
    pub initial_allowance: u8,
    /// Deterministic `branch_allowance` stored at commit.
    pub branch_allowance: u8,
    /// Preserved `StampAttachment` for unfinalized stamped entries.
    pub stamp_attachment: Option<StampAttachment>,
    /// Attached `CommitQc` once finalized.
    pub commit_qc: Option<CommitQc>,
}

/// Binary response for `GET /v1/sync/delta?since_seq=<u64>` (`SPEC.md` §6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaPageResponse {
    /// Wire format version (`1`).
    pub version: u8,
    /// Current server `epoch_id`.
    pub epoch_id: u32,
    /// Highest `INGRESS_LOG` sequence currently committed on the peer.
    pub peer_head_seq: u64,
    /// Next `since_seq` cursor to request.
    pub next_since_seq: u64,
    /// `true` iff more records exist beyond this page.
    pub has_more: bool,
    /// Peer's current VM-rollback stamp (`H5`).
    pub vm_stamp: VmRollbackStamp,
    /// Ordered delta records.
    pub records: Vec<DeltaRecord>,
}

impl DeltaPageResponse {
    /// Encodes `DeltaPageResponse` into canonical bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, HmnnWireError> {
        if self.version != 1 {
            return Err(HmnnWireError::UnsupportedVersion(u16::from(self.version)));
        }
        let count = u16::try_from(self.records.len())
            .map_err(|_| HmnnWireError::InvalidBatch("delta record count exceeds u16"))?;
        let mut w = Writer::with_capacity(72 + self.records.len() * 820);
        w.write_fixed(&DELTA_PAGE_MAGIC);
        w.write_u8(self.version);
        w.write_u32(self.epoch_id);
        w.write_u64(self.peer_head_seq);
        w.write_u64(self.next_since_seq);
        w.write_u8(u8::from(self.has_more));
        self.vm_stamp.encode_into(&mut w);
        w.write_u16(count);
        for rec in &self.records {
            w.write_u64(rec.seq);
            w.write_u32(rec.epoch_id);
            w.write_fixed(&rec.anchor_params.to_bytes());
            w.write_fixed(
                &rec.lock_entry
                    .to_wire_bytes()
                    .map_err(HmnnWireError::InvalidLockEntry)?,
            );
            w.write_u8(rec.initial_allowance);
            w.write_u8(rec.branch_allowance);
            match &rec.stamp_attachment {
                Some(st) => {
                    w.write_u8(1);
                    st.encode_into(&mut w)?;
                }
                None => w.write_u8(0),
            }
            match &rec.commit_qc {
                Some(qc) => {
                    w.write_u8(1);
                    qc.encode_into(&mut w)?;
                }
                None => w.write_u8(0),
            }
        }
        Ok(w.into_vec())
    }

    /// Strictly decodes `DeltaPageResponse`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        let mut r = Reader::new(bytes);
        if r.read_fixed::<4>()? != DELTA_PAGE_MAGIC {
            return Err(HmnnWireError::InvalidMagic);
        }
        let version = r.read_u8()?;
        if version != 1 {
            return Err(HmnnWireError::UnsupportedVersion(u16::from(version)));
        }
        let epoch_id = r.read_u32()?;
        let peer_head_seq = r.read_u64()?;
        let next_since_seq = r.read_u64()?;
        let has_more = r.read_bool_u8()?;
        let vm_stamp = VmRollbackStamp::decode_from(&mut r)?;
        let count = usize::from(r.read_u16()?);
        let mut records = Vec::with_capacity(count);
        for _ in 0..count {
            let seq = r.read_u64()?;
            let rec_epoch_id = r.read_u32()?;
            let anchor_params =
                HmnnAnchorParams::from_bytes(&r.read_fixed::<HMNN_ANCHOR_PARAMS_LEN>()?)?;
            let lock_entry = LockEntry::from_wire_bytes(&r.read_fixed::<LOCK_ENTRY_WIRE_LEN>()?)
                .map_err(HmnnWireError::InvalidLockEntry)?;
            if lock_entry.pow_nonce != 0 {
                return Err(HmnnWireError::NonZeroPowNonce(lock_entry.pow_nonce));
            }
            let initial_allowance = r.read_u8()?;
            let branch_allowance = r.read_u8()?;
            let stamp_attachment = if r.read_bool_u8()? {
                Some(StampAttachment::decode_from(&mut r)?)
            } else {
                None
            };
            let commit_qc = if r.read_bool_u8()? {
                Some(CommitQc::decode_from(&mut r)?)
            } else {
                None
            };
            records.push(DeltaRecord {
                seq,
                epoch_id: rec_epoch_id,
                anchor_params,
                lock_entry,
                initial_allowance,
                branch_allowance,
                stamp_attachment,
                commit_qc,
            });
        }
        r.finish()?;
        Ok(Self {
            version,
            epoch_id,
            peer_head_seq,
            next_since_seq,
            has_more,
            vm_stamp,
            records,
        })
    }
}

/// Binary MVCC snapshot page item returned by `GET /v1/snapshot/{epoch}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotSlotRecord {
    /// Prefix bucket `anchor_id[0]`.
    pub bucket: u8,
    /// Anchor params.
    pub anchor_params: HmnnAnchorParams,
    /// Slot state tag.
    pub state: WireSlotStateTag,
    /// Stored `branch_allowance`.
    pub branch_allowance: u8,
    /// Stored `path_split_count`.
    pub path_split_count: u8,
    /// Primary `LockEntry`.
    pub entry_a: LockEntry,
    /// Secondary `LockEntry` iff `Conflict` or `DualQcLocked`.
    pub entry_b: Option<LockEntry>,
    /// Finalized `CommitQc` iff `Finalized`.
    pub commit_qc: Option<CommitQc>,
}

/// Binary response for `GET /v1/snapshot/{epoch}?cursor=<u64>[&bucket=<00..ff>]` (`<= 48 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotPageResponse {
    /// Wire format version (`1`).
    pub version: u8,
    /// Snapshot epoch index.
    pub epoch_id: u32,
    /// Next cursor (`0` when `has_more == false`).
    pub next_cursor: u64,
    /// `true` iff additional pages remain.
    pub has_more: bool,
    /// Snapshot slot records (total encoded payload `<= 49_152` bytes).
    pub records: Vec<SnapshotSlotRecord>,
}

impl SnapshotPageResponse {
    /// Encodes `SnapshotPageResponse`, enforcing `<= 48 KiB` (`MAX_SNAPSHOT_PAGE_BYTES`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, HmnnWireError> {
        if self.version != 1 {
            return Err(HmnnWireError::UnsupportedVersion(u16::from(self.version)));
        }
        let count = u16::try_from(self.records.len())
            .map_err(|_| HmnnWireError::InvalidBatch("snapshot record count exceeds u16"))?;
        let mut w = Writer::with_capacity(20 + self.records.len() * 800);
        w.write_fixed(&SNAPSHOT_PAGE_MAGIC);
        w.write_u8(self.version);
        w.write_u32(self.epoch_id);
        w.write_u64(self.next_cursor);
        w.write_u8(u8::from(self.has_more));
        w.write_u16(count);
        for rec in &self.records {
            w.write_u8(rec.bucket);
            w.write_fixed(&rec.anchor_params.to_bytes());
            w.write_u8(rec.state as u8);
            w.write_u8(rec.branch_allowance);
            w.write_u8(rec.path_split_count);
            w.write_fixed(
                &rec.entry_a
                    .to_wire_bytes()
                    .map_err(HmnnWireError::InvalidLockEntry)?,
            );
            match &rec.entry_b {
                Some(b) => {
                    w.write_u8(1);
                    w.write_fixed(&b.to_wire_bytes().map_err(HmnnWireError::InvalidLockEntry)?);
                }
                None => w.write_u8(0),
            }
            match &rec.commit_qc {
                Some(qc) => {
                    w.write_u8(1);
                    qc.encode_into(&mut w)?;
                }
                None => w.write_u8(0),
            }
        }
        let out = w.into_vec();
        if out.len() > MAX_SNAPSHOT_PAGE_BYTES {
            return Err(HmnnWireError::InvalidBatch(
                "SnapshotPageResponse exceeds MAX_SNAPSHOT_PAGE_BYTES (48 KiB)",
            ));
        }
        Ok(out)
    }

    /// Strictly decodes `SnapshotPageResponse`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        if bytes.len() > MAX_SNAPSHOT_PAGE_BYTES {
            return Err(HmnnWireError::InvalidBatch(
                "SnapshotPageResponse exceeds MAX_SNAPSHOT_PAGE_BYTES (48 KiB)",
            ));
        }
        let mut r = Reader::new(bytes);
        if r.read_fixed::<4>()? != SNAPSHOT_PAGE_MAGIC {
            return Err(HmnnWireError::InvalidMagic);
        }
        let version = r.read_u8()?;
        if version != 1 {
            return Err(HmnnWireError::UnsupportedVersion(u16::from(version)));
        }
        let epoch_id = r.read_u32()?;
        let next_cursor = r.read_u64()?;
        let has_more = r.read_bool_u8()?;
        let count = usize::from(r.read_u16()?);
        let mut records = Vec::with_capacity(count);
        for _ in 0..count {
            let bucket = r.read_u8()?;
            let anchor_params =
                HmnnAnchorParams::from_bytes(&r.read_fixed::<HMNN_ANCHOR_PARAMS_LEN>()?)?;
            let state = WireSlotStateTag::from_u8(r.read_u8()?)?;
            let branch_allowance = r.read_u8()?;
            let path_split_count = r.read_u8()?;
            let entry_a = LockEntry::from_wire_bytes(&r.read_fixed::<LOCK_ENTRY_WIRE_LEN>()?)
                .map_err(HmnnWireError::InvalidLockEntry)?;
            let entry_b = if r.read_bool_u8()? {
                Some(
                    LockEntry::from_wire_bytes(&r.read_fixed::<LOCK_ENTRY_WIRE_LEN>()?)
                        .map_err(HmnnWireError::InvalidLockEntry)?,
                )
            } else {
                None
            };
            let commit_qc = if r.read_bool_u8()? {
                Some(CommitQc::decode_from(&mut r)?)
            } else {
                None
            };
            records.push(SnapshotSlotRecord {
                bucket,
                anchor_params,
                state,
                branch_allowance,
                path_split_count,
                entry_a,
                entry_b,
                commit_qc,
            });
        }
        r.finish()?;
        Ok(Self {
            version,
            epoch_id,
            next_cursor,
            has_more,
            records,
        })
    }
}

/// Computes `PeerEnvelopeDigest` (`SPEC.md` §6.2):
/// `SHA-256(b"HUMOCO-HMNN-PEER-V1\n" || METHOD || "\n" || PATH_AND_QUERY || "\n" || TIMESTAMP_ASCII || "\n" || NONCE_HEX || "\n" || SHA256_HEX(raw_body))`.
pub fn compute_peer_envelope_digest(
    method: &str,
    path_and_query: &str,
    timestamp: u64,
    nonce_hex: &str,
    raw_body: &[u8],
) -> [u8; 32] {
    let body_hash_hex = hex::encode(Sha256::digest(raw_body));
    let mut hasher = Sha256::new();
    hasher.update(HMNN_PEER_HTTP_V1_DOMAIN);
    hasher.update(b"\n");
    hasher.update(method.as_bytes());
    hasher.update(b"\n");
    hasher.update(path_and_query.as_bytes());
    hasher.update(b"\n");
    hasher.update(timestamp.to_string().as_bytes());
    hasher.update(b"\n");
    hasher.update(nonce_hex.as_bytes());
    hasher.update(b"\n");
    hasher.update(body_hash_hex.as_bytes());
    hasher.finalize().into()
}

/// Signs `X-Hmnn-*` peer HTTP envelope headers using `lock_sk`.
pub fn sign_peer_envelope(
    lock_sk: &SigningKey,
    method: &str,
    path_and_query: &str,
    timestamp: u64,
    nonce: &[u8; 16],
    raw_body: &[u8],
) -> (String, String, String, String) {
    let peer_pub_hex = hex::encode(lock_sk.verifying_key().to_bytes());
    let nonce_hex = hex::encode(nonce);
    let digest =
        compute_peer_envelope_digest(method, path_and_query, timestamp, &nonce_hex, raw_body);
    let sig_hex = hex::encode(lock_sk.sign(&digest).to_bytes());
    (peer_pub_hex, timestamp.to_string(), nonce_hex, sig_hex)
}

/// Verifies `X-Hmnn-*` peer HTTP envelope signature strictly against `peer_pub`.
pub fn verify_peer_envelope(
    peer_pub: &[u8; 32],
    method: &str,
    path_and_query: &str,
    timestamp: u64,
    nonce_hex: &str,
    raw_body: &[u8],
    sig: &[u8; 64],
) -> Result<(), HmnnWireError> {
    let digest =
        compute_peer_envelope_digest(method, path_and_query, timestamp, nonce_hex, raw_body);
    if !verify_ed25519_strict(peer_pub, &digest, sig) {
        return Err(HmnnWireError::InvalidSignature);
    }
    Ok(())
}

// --- JSON DTOs for Control / Ops / Governance / Stamp Endpoints ---

/// Response for `GET /v1/roster/chain?from=<epoch>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterChainResponse {
    /// Cell `network_id` (64-hex).
    #[serde(with = "serde_hex_32")]
    pub network_id: [u8; 32],
    /// Current active `epoch_id`.
    pub current_epoch_id: u32,
    /// `RosterCheckpoint` chain starting from `from`.
    pub checkpoints: Vec<RosterCheckpoint>,
    /// Latest assembled `2/3` `RosterHeartbeat` if available.
    pub latest_heartbeat: Option<RosterHeartbeat>,
    /// Active hot-key revocations.
    pub hot_key_revocations: Vec<HotKeyRevocation>,
    /// Cold-signed `HUMOCO-LOCK-DELEGATE-V1` host relocations.
    pub relocations: Vec<LockDelegation>,
}

/// Response for `GET /v1/directory`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryResponse {
    /// Canonical binary `FederationDirectory` encoded as lowercase hex.
    pub directory_hex: String,
    /// Parsed `FederationDirectory` view for convenience.
    pub directory: FederationDirectory,
}

/// Request/response payload for `POST /v1/peer/pulse`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerPulsePayload {
    /// Sender's hot `lock_pub`.
    #[serde(with = "serde_hex_32")]
    pub sender_lock_pub: [u8; 32],
    /// Sender's current active `epoch_id`.
    pub epoch_id: u32,
    /// Sender's VM-rollback stamp (`H5`).
    pub vm_stamp: VmRollbackStamp,
    /// Optional top-of-hour `RosterHeartbeat` partial signature `(bucket_ts, sig)`.
    pub heartbeat_partial: Option<HeartbeatPartialSig>,
    /// Optional `EpochFrozenSnapshot` partial signature.
    pub snapshot_partial: Option<SnapshotPartialSig>,
    /// Instant push of `HotKeyRevocation`s.
    pub hot_key_revocations: Vec<HotKeyRevocation>,
    /// Instant push of `HmnnEquivocationProof`s.
    pub equivocation_proofs: Vec<HmnnEquivocationProof>,
    /// Known highest VM stamps observed for peers (`peer_lock_pub -> VmRollbackStamp`).
    pub observed_peer_stamps: Vec<ObservedPeerStamp>,
}

/// Single-operator partial signature for `RosterHeartbeat`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatPartialSig {
    /// Roster epoch being attested (MUST equal active `epoch_id`).
    pub epoch_id: u32,
    /// Top-of-hour UTC second (`bucket_ts % 3600 == 0`).
    pub bucket_ts: u64,
    /// Operator index in `Roster_{epoch_id}`.
    pub operator_idx: u16,
    /// Ed25519 signature over `HeartbeatDigest`.
    #[serde(with = "serde_hex_64")]
    pub sig: [u8; 64],
}

/// Single-operator partial signature for `EpochFrozenSnapshot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPartialSig {
    /// Frozen snapshot epoch.
    pub epoch_id: u32,
    /// Combined `snapshot_root`.
    #[serde(with = "serde_hex_32")]
    pub snapshot_root: [u8; 32],
    /// Operator index in `Roster`.
    pub operator_idx: u16,
    /// Ed25519 signature over `snapshot_root`.
    #[serde(with = "serde_hex_64")]
    pub sig: [u8; 64],
}

/// Peer VM stamp echo used for external VM rollback detection (`H5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedPeerStamp {
    /// Peer `lock_pub`.
    #[serde(with = "serde_hex_32")]
    pub peer_lock_pub: [u8; 32],
    /// Highest stamp observed for `peer_lock_pub`.
    pub stamp: VmRollbackStamp,
}

/// Read-only operator status (`GET /v1/status`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatusResponse {
    /// Cell `network_id`.
    #[serde(with = "serde_hex_32")]
    pub network_id: [u8; 32],
    /// Current `RosterCheckpoint` epoch.
    pub roster_epoch_id: u32,
    /// Current active snapshot epoch (`slotE`).
    pub snapshot_epoch_id: u32,
    /// Cell operational lifecycle mode.
    pub cell_mode: CellMode,
    /// Current `signed_roster_ts`.
    pub signed_roster_ts: u64,
    /// `true` if `H4` `48h` write-fence tripped (`HTTP 503`).
    pub roster_stalled: bool,
    /// `true` if `H5` VM-rollback `Self-Freeze` latched (`HTTP 503`).
    pub self_freeze: bool,
    /// `true` if node finished Shadow-Warm-Up and is actively signing receipts.
    pub signing_ready: bool,
    /// Local `INGRESS_LOG` head `write_seq`.
    pub write_seq: u64,
    /// Total active slots stored across active/frozen epochs.
    pub active_slot_count: u64,
    /// Global foreign GCRA bucket remaining units.
    pub gcra_global_remaining: u64,
    /// Percentage (`0..=100`) of entries received via foreign postage vs total.
    pub foreign_relay_share_pct: u8,
    /// Finalized depth-0 count in latest `EpochFrozenSnapshot` (if any).
    pub last_snapshot_depth0_count: u64,
    /// Age in seconds since last governance signature (`last_gov_sig_age`).
    pub last_gov_sig_age_secs: u64,
}

/// Governance proposal entry (`GET/POST /v1/governance/proposals`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceProposal {
    /// Target `epoch_id`.
    pub epoch_id: u32,
    /// Candidate `RosterCheckpoint` (may hold `< Q` sigs while collecting).
    pub candidate_roster: RosterCheckpoint,
    /// Unix UTC timestamp when notice timer started.
    pub notice_published_at: u64,
    /// Attached `HmnnEquivocationProof`s supporting 0d removals.
    pub equivocations: Vec<HmnnEquivocationProof>,
    /// Voluntary exit `gov_pub`s.
    pub voluntary_exits: Vec<[u8; 32]>,
    /// Voluntary `SwapGovKey` records.
    pub swaps: Vec<SwapGovKeyWrapper>,
}

/// Serde-friendly wrapper around `SwapGovKey`.
pub type SwapGovKeyWrapper = crate::governance::SwapGovKey;

/// Request for `POST /v1/stamp/challenge` (Round 1 of home blind stamp issuance).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StampChallengeRequest {
    /// Typ A/B/C member or prepaid token.
    pub auth_token: String,
    /// `0 = POSTAGE` or `1 = CREATE`.
    pub purpose: u8,
    /// UTC `epoch_month`.
    pub epoch_month: u16,
    /// Weight class (`POSTAGE`: `4/16/64/128`, `CREATE`: `128/256/512/1024`).
    pub weight_class: u16,
}

/// Response from `POST /v1/stamp/challenge`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StampChallengeResponse {
    /// Single-use session ID (32 lowercase hex).
    pub session_id: String,
    /// Four compressed Ristretto255 commitment points (64 lowercase hex each).
    pub commitments: [String; 4],
    /// Hex-encoded 141-byte `DelegationCert` so the client knows `server_base_pub`.
    pub delegation_cert: String,
}

/// Request for `POST /v1/stamp/issue` (`SPEC.md` §6.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StampIssueRequest {
    /// Typ A/B/C member or prepaid token.
    pub auth_token: String,
    /// `0 = POSTAGE` or `1 = CREATE`.
    pub purpose: u8,
    /// UTC `epoch_month`.
    pub epoch_month: u16,
    /// Weight class.
    pub weight_class: u16,
    /// Lowercase hex-encoded 144-byte `BlindedClauseRequest`.
    pub blinded_msg: String,
}

/// Response from `POST /v1/stamp/issue` (`SPEC.md` §6.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StampIssueResponse {
    /// Lowercase hex-encoded 141-byte `DelegationCert`.
    pub delegation_cert: String,
    /// Lowercase hex-encoded 33-byte `BlindedClauseResponse`.
    pub blind_sig: String,
}

/// Standard JSON error payload (`SPEC.md` §6.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmnnErrorBody {
    /// Normative machine-readable error code (`invalid_wire_format`, `quota_exhausted`, etc.).
    pub error: String,
    /// Human-readable detail.
    pub message: String,
    /// Optional retry delay in seconds (set on `429 quota_exhausted`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<u64>,
    /// Optional conflict entries encoded as hex (set on `409 slot_conflict`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_entry_hex: Option<String>,
    /// Optional competing conflict entry encoded as hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_entry_hex: Option<String>,
}

/// Validates a `StampPurpose` and `weight_class` pair from raw JSON integers.
pub fn parse_purpose_and_weight(
    purpose: u8,
    weight_class: u16,
) -> Result<StampPurpose, HmnnWireError> {
    let p = StampPurpose::from_u8(purpose)?;
    if !p.is_valid_weight_class(weight_class) {
        return Err(HmnnWireError::InvalidStamp(
            "weight_class invalid for StampPurpose",
        ));
    }
    Ok(p)
}
