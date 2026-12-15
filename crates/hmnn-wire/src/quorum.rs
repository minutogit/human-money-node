//! Anchor commitment (`66B HmnnAnchorParams`), `QuorumSigBundle`, `HmnnShardReceipt`,
//! `CommitQc`, and `HmnnEquivocationProof` (`SPEC.md` §1.4 & §2).

use crate::codec::{Reader, Writer};
use crate::constants::{
    quorum_threshold, HMNN_ANCHOR_PARAMS_LEN, HMNN_ANCHOR_V1_DOMAIN, HMNN_EQUIVOCATION_PROOF_LEN,
    HMNN_EQUIVOCATION_V1_DOMAIN, HMNN_SHARD_RECEIPT_LEN, HMNN_SHARD_RECEIPT_V1_DOMAIN,
    MAX_CELL_OPERATORS, MAX_HMNN_RETENTION_QUARTERS,
};
use crate::error::HmnnWireError;
use ed25519_dalek::{Signer, SigningKey};
use humoco_proto::{
    decode_quarter, quarter_of_timestamp_ms, retention_covers, serde_hex_32, serde_hex_64,
    verify_ed25519_strict,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Fixed 66-byte HMNN v2+ anchor commitment hashed into `Voucher.layer2_anchor` (`SPEC.md` §2.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmnnAnchorParams {
    /// Immutable cell identifier (`SHA-256` of `CellGenesis`).
    #[serde(with = "serde_hex_32")]
    pub network_id: [u8; 32],
    /// Unlinkable Ed25519 public key authorizing `depth == 0` `root_mig_sig`.
    #[serde(with = "serde_hex_32")]
    pub creator_root_pub: [u8; 32],
    /// Encoded `YYYY-QN` quarter (`humoco_proto::encode_quarter`).
    pub retain_until_quarter: u16,
}

impl HmnnAnchorParams {
    /// Encodes the exact 66-byte canonical representation.
    pub fn to_bytes(&self) -> [u8; HMNN_ANCHOR_PARAMS_LEN] {
        let mut out = [0u8; HMNN_ANCHOR_PARAMS_LEN];
        out[0..32].copy_from_slice(&self.network_id);
        out[32..64].copy_from_slice(&self.creator_root_pub);
        out[64..66].copy_from_slice(&self.retain_until_quarter.to_le_bytes());
        out
    }

    /// Strictly decodes 66 bytes into `HmnnAnchorParams`, validating `retain_until_quarter`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        if bytes.len() != HMNN_ANCHOR_PARAMS_LEN {
            return Err(HmnnWireError::InvalidBatch(
                "HmnnAnchorParams must be 66 bytes",
            ));
        }
        let mut network_id = [0u8; 32];
        network_id.copy_from_slice(&bytes[0..32]);
        let mut creator_root_pub = [0u8; 32];
        creator_root_pub.copy_from_slice(&bytes[32..64]);
        let retain_until_quarter = u16::from_le_bytes([bytes[64], bytes[65]]);
        decode_quarter(retain_until_quarter)
            .map_err(|_| HmnnWireError::InvalidRetention("invalid retain_until_quarter"))?;
        Ok(Self {
            network_id,
            creator_root_pub,
            retain_until_quarter,
        })
    }

    /// Computes `anchor_id = SHA-256(b"HUMOCO_HMNN_ANCHOR_V1\0" || HmnnAnchorParams[0..66])`.
    pub fn anchor_id(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(HMNN_ANCHOR_V1_DOMAIN);
        hasher.update(self.to_bytes());
        hasher.finalize().into()
    }

    /// Validates retention bounds against `now_utc_secs`, optional `voucher_deletable_at_ms`, and `cell_max_quarters`.
    pub fn validate_retention(
        &self,
        now_utc_secs: u64,
        voucher_deletable_at_ms: Option<u64>,
        cell_max_quarters: u16,
    ) -> Result<(), HmnnWireError> {
        decode_quarter(self.retain_until_quarter)
            .map_err(|_| HmnnWireError::InvalidRetention("invalid retain_until_quarter"))?;
        let now_ms = now_utc_secs
            .checked_mul(1_000)
            .ok_or(HmnnWireError::InvalidRetention("timestamp overflow"))?;
        let current_q = quarter_of_timestamp_ms(now_ms)
            .ok_or(HmnnWireError::InvalidRetention("invalid current UTC timestamp"))?;
        let cap = MAX_HMNN_RETENTION_QUARTERS.min(cell_max_quarters);
        let max_q = current_q
            .checked_add(cap)
            .ok_or(HmnnWireError::InvalidRetention("quarter cap overflow"))?;
        if self.retain_until_quarter > max_q {
            return Err(HmnnWireError::InvalidRetention(
                "retain_until_quarter exceeds retention horizon cap",
            ));
        }
        if let Some(del_ms) = voucher_deletable_at_ms {
            if !retention_covers(del_ms, self.retain_until_quarter) {
                return Err(HmnnWireError::InvalidRetention(
                    "retain_until_quarter does not cover voucher deletable_at",
                ));
            }
        }
        Ok(())
    }
}

/// Compact 64-bit bitmask quorum signature bundle (`SPEC.md` §1.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumSigBundle {
    /// Bit `i` is set iff operator `i` signed (`0 <= i < N <= 64`).
    pub signer_bitmap: u64,
    /// Signatures ordered strictly by ascending set bit index `i`.
    #[serde(with = "serde_sigs_vec")]
    pub sigs: Vec<[u8; 64]>,
}

mod serde_sigs_vec {
    use humoco_proto::decode_hex_fixed;
    use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(sigs: &[[u8; 64]], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            let hexes: Vec<String> = sigs.iter().map(hex::encode).collect();
            hexes.serialize(serializer)
        } else {
            let vecs: Vec<&[u8]> = sigs.iter().map(|s| s.as_slice()).collect();
            vecs.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<[u8; 64]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let hexes = Vec::<String>::deserialize(deserializer)?;
            hexes
                .into_iter()
                .map(|h| decode_hex_fixed::<64>(&h).map_err(D::Error::custom))
                .collect()
        } else {
            let vecs = Vec::<Vec<u8>>::deserialize(deserializer)?;
            vecs.into_iter()
                .map(|v| {
                    v.try_into()
                        .map_err(|_| D::Error::custom("expected 64-byte signature"))
                })
                .collect()
        }
    }
}

impl QuorumSigBundle {
    /// Builds a canonical `QuorumSigBundle` from `(operator_idx, sig)` pairs.
    pub fn from_indexed_sigs(
        committee_size: usize,
        pairs: impl IntoIterator<Item = (usize, [u8; 64])>,
    ) -> Result<Self, HmnnWireError> {
        if committee_size == 0 || committee_size > MAX_CELL_OPERATORS {
            return Err(HmnnWireError::InvalidCommitteeSize(committee_size));
        }
        let mut sorted: BTreeMap<usize, [u8; 64]> = BTreeMap::new();
        for (idx, sig) in pairs {
            if idx >= committee_size {
                return Err(HmnnWireError::InvalidQuorumBundle(
                    "operator index out of range",
                ));
            }
            sorted.insert(idx, sig);
        }
        let mut bitmap = 0u64;
        let mut sigs = Vec::with_capacity(sorted.len());
        for (idx, sig) in sorted {
            bitmap |= 1u64 << idx;
            sigs.push(sig);
        }
        Ok(Self {
            signer_bitmap: bitmap,
            sigs,
        })
    }

    /// Encodes `signer_bitmap: u64 LE || sigs` into `writer`.
    pub fn encode_into(&self, writer: &mut Writer) -> Result<(), HmnnWireError> {
        if self.sigs.len() != self.signer_bitmap.count_ones() as usize {
            return Err(HmnnWireError::InvalidQuorumBundle(
                "sig count does not match signer_bitmap popcount",
            ));
        }
        if self.sigs.len() > MAX_CELL_OPERATORS {
            return Err(HmnnWireError::InvalidCommitteeSize(self.sigs.len()));
        }
        writer.write_u64(self.signer_bitmap);
        for sig in &self.sigs {
            writer.write_fixed(sig);
        }
        Ok(())
    }

    /// Decodes `QuorumSigBundle` from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        let signer_bitmap = reader.read_u64()?;
        let count = signer_bitmap.count_ones() as usize;
        if count > MAX_CELL_OPERATORS {
            return Err(HmnnWireError::InvalidCommitteeSize(count));
        }
        let mut sigs = Vec::with_capacity(count);
        for _ in 0..count {
            sigs.push(reader.read_fixed::<64>()?);
        }
        Ok(Self {
            signer_bitmap,
            sigs,
        })
    }

    /// Verifies canonical bitmask, quorum count `>= Q(N)`, and every strict Ed25519 signature.
    pub fn verify(&self, pubkeys: &[[u8; 32]], digest: &[u8; 32]) -> Result<(), HmnnWireError> {
        let n = pubkeys.len();
        let req = quorum_threshold(n)?;
        if n < MAX_CELL_OPERATORS {
            let valid_mask = (1u64 << n) - 1;
            if (self.signer_bitmap & !valid_mask) != 0 {
                return Err(HmnnWireError::InvalidQuorumBundle(
                    "signer_bitmap sets bit >= committee size",
                ));
            }
        }
        let count = self.signer_bitmap.count_ones() as usize;
        if self.sigs.len() != count {
            return Err(HmnnWireError::InvalidQuorumBundle(
                "sigs length mismatches signer_bitmap popcount",
            ));
        }
        if count < req {
            return Err(HmnnWireError::InvalidQuorumBundle(
                "insufficient signatures for 2/3 quorum",
            ));
        }

        let mut sig_pos = 0usize;
        for (i, pk) in pubkeys.iter().enumerate() {
            if (self.signer_bitmap & (1u64 << i)) != 0 {
                if !verify_ed25519_strict(pk, digest, &self.sigs[sig_pos]) {
                    return Err(HmnnWireError::InvalidSignature);
                }
                sig_pos += 1;
            }
        }
        Ok(())
    }
}

/// Fixed 176-byte single-operator shard receipt (`SPEC.md` §2.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmnnShardReceipt {
    /// Cell identifier (`network_id`).
    #[serde(with = "serde_hex_32")]
    pub network_id: [u8; 32],
    /// Active `RosterCheckpoint` epoch index.
    pub epoch_id: u32,
    /// Canonical slot (`SHA-256(HUMOCO_SYNC_SLOT_V1 || anchor_id || ds_tag)`).
    #[serde(with = "serde_hex_32")]
    pub slot: [u8; 32],
    /// Canonical `LockEntry::entry_hash()` (excludes `pow_nonce`).
    #[serde(with = "serde_hex_32")]
    pub entry_hash: [u8; 32],
    /// Server UTC timestamp when signed (metadata outside `ReceiptDigest`).
    pub timestamp: u64,
    /// Operator index in `Roster_{epoch_id}` (`0..N-1`).
    pub operator_idx: u16,
    /// Reserved alignment field; MUST be `0`.
    pub reserved: u16,
    /// Ed25519 signature by `lock_sk` over `ReceiptDigest`.
    #[serde(with = "serde_hex_64")]
    pub sig: [u8; 64],
}

impl HmnnShardReceipt {
    /// Computes `ReceiptDigest = SHA-256(b"HUMOCO_HMNN_RECEIPT_V1" || network_id || epoch_id_le || slot || entry_hash)`.
    pub fn compute_digest(
        network_id: &[u8; 32],
        epoch_id: u32,
        slot: &[u8; 32],
        entry_hash: &[u8; 32],
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(HMNN_SHARD_RECEIPT_V1_DOMAIN);
        hasher.update(network_id);
        hasher.update(epoch_id.to_le_bytes());
        hasher.update(slot);
        hasher.update(entry_hash);
        hasher.finalize().into()
    }

    /// Computes this receipt's `ReceiptDigest`.
    pub fn receipt_digest(&self) -> [u8; 32] {
        Self::compute_digest(&self.network_id, self.epoch_id, &self.slot, &self.entry_hash)
    }

    /// Signs a new `HmnnShardReceipt` using the operator's hot `lock_sk`.
    pub fn sign(
        network_id: [u8; 32],
        epoch_id: u32,
        slot: [u8; 32],
        entry_hash: [u8; 32],
        timestamp: u64,
        operator_idx: u16,
        lock_sk: &SigningKey,
    ) -> Self {
        let digest = Self::compute_digest(&network_id, epoch_id, &slot, &entry_hash);
        let sig = lock_sk.sign(&digest).to_bytes();
        Self {
            network_id,
            epoch_id,
            slot,
            entry_hash,
            timestamp,
            operator_idx,
            reserved: 0,
            sig,
        }
    }

    /// Verifies `reserved == 0` and strict Ed25519 signature against `lock_pub`.
    pub fn verify(&self, lock_pub: &[u8; 32]) -> Result<(), HmnnWireError> {
        if self.reserved != 0 {
            return Err(HmnnWireError::InvalidTag(1));
        }
        let digest = self.receipt_digest();
        if !verify_ed25519_strict(lock_pub, &digest, &self.sig) {
            return Err(HmnnWireError::InvalidSignature);
        }
        Ok(())
    }

    /// Encodes into the fixed 176-byte binary format.
    pub fn to_bytes(&self) -> Result<[u8; HMNN_SHARD_RECEIPT_LEN], HmnnWireError> {
        if self.reserved != 0 {
            return Err(HmnnWireError::InvalidTag(1));
        }
        let mut out = [0u8; HMNN_SHARD_RECEIPT_LEN];
        out[0..32].copy_from_slice(&self.network_id);
        out[32..36].copy_from_slice(&self.epoch_id.to_le_bytes());
        out[36..68].copy_from_slice(&self.slot);
        out[68..100].copy_from_slice(&self.entry_hash);
        out[100..108].copy_from_slice(&self.timestamp.to_le_bytes());
        out[108..110].copy_from_slice(&self.operator_idx.to_le_bytes());
        out[110..112].copy_from_slice(&self.reserved.to_le_bytes());
        out[112..176].copy_from_slice(&self.sig);
        Ok(out)
    }

    /// Strictly decodes 176 bytes into `HmnnShardReceipt`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        if bytes.len() != HMNN_SHARD_RECEIPT_LEN {
            return Err(HmnnWireError::InvalidBatch(
                "HmnnShardReceipt must be 176 bytes",
            ));
        }
        let mut r = Reader::new(bytes);
        let receipt = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(receipt)
    }

    /// Decodes `HmnnShardReceipt` from a `Reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        let network_id = reader.read_fixed::<32>()?;
        let epoch_id = reader.read_u32()?;
        let slot = reader.read_fixed::<32>()?;
        let entry_hash = reader.read_fixed::<32>()?;
        let timestamp = reader.read_u64()?;
        let operator_idx = reader.read_u16()?;
        let reserved = reader.read_u16()?;
        if reserved != 0 {
            return Err(HmnnWireError::InvalidTag(1));
        }
        let sig = reader.read_fixed::<64>()?;
        Ok(Self {
            network_id,
            epoch_id,
            slot,
            entry_hash,
            timestamp,
            operator_idx,
            reserved,
            sig,
        })
    }
}

/// Aggregated `2/3` Quorum Certificate for a finalized slot (`SPEC.md` §2.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitQc {
    /// Cell identifier (`network_id`).
    #[serde(with = "serde_hex_32")]
    pub network_id: [u8; 32],
    /// Roster epoch under which `quorum_sigs` was signed.
    pub epoch_id: u32,
    /// Canonical slot identifier.
    #[serde(with = "serde_hex_32")]
    pub slot: [u8; 32],
    /// Canonical `LockEntry::entry_hash()` committed by this quorum.
    #[serde(with = "serde_hex_32")]
    pub entry_hash: [u8; 32],
    /// `>= Q(N)` `lock_pub` signatures over `ReceiptDigest`.
    pub quorum_sigs: QuorumSigBundle,
}

impl CommitQc {
    /// Aggregates verified `HmnnShardReceipt`s matching `(network_id, epoch_id, slot, entry_hash)` into a `CommitQc`.
    pub fn from_receipts(
        lock_pubkeys: &[[u8; 32]],
        receipts: &[HmnnShardReceipt],
    ) -> Result<Self, HmnnWireError> {
        let first = receipts.first().ok_or(HmnnWireError::InvalidQuorumBundle(
            "cannot build CommitQc from empty receipts",
        ))?;
        let mut indexed = Vec::with_capacity(receipts.len());
        for rec in receipts {
            if rec.network_id != first.network_id
                || rec.epoch_id != first.epoch_id
                || rec.slot != first.slot
                || rec.entry_hash != first.entry_hash
            {
                return Err(HmnnWireError::InvalidQuorumBundle(
                    "receipt tuple mismatch in CommitQc aggregation",
                ));
            }
            let idx = usize::from(rec.operator_idx);
            let pk = lock_pubkeys.get(idx).ok_or(HmnnWireError::InvalidQuorumBundle(
                "operator_idx out of bounds",
            ))?;
            rec.verify(pk)?;
            indexed.push((idx, rec.sig));
        }
        let bundle = QuorumSigBundle::from_indexed_sigs(lock_pubkeys.len(), indexed)?;
        let qc = Self {
            network_id: first.network_id,
            epoch_id: first.epoch_id,
            slot: first.slot,
            entry_hash: first.entry_hash,
            quorum_sigs: bundle,
        };
        qc.verify_with_lock_pubkeys(lock_pubkeys)?;
        Ok(qc)
    }

    /// Computes the `ReceiptDigest` signed by `quorum_sigs`.
    pub fn receipt_digest(&self) -> [u8; 32] {
        HmnnShardReceipt::compute_digest(&self.network_id, self.epoch_id, &self.slot, &self.entry_hash)
    }

    /// Verifies `CommitQc` strictly against `lock_pubkeys` of `Roster_{epoch_id}`.
    pub fn verify_with_lock_pubkeys(&self, lock_pubkeys: &[[u8; 32]]) -> Result<(), HmnnWireError> {
        let digest = self.receipt_digest();
        self.quorum_sigs.verify(lock_pubkeys, &digest)
    }

    /// Encodes `CommitQc` into `writer`.
    pub fn encode_into(&self, writer: &mut Writer) -> Result<(), HmnnWireError> {
        writer.write_fixed(&self.network_id);
        writer.write_u32(self.epoch_id);
        writer.write_fixed(&self.slot);
        writer.write_fixed(&self.entry_hash);
        self.quorum_sigs.encode_into(writer)
    }

    /// Encodes `CommitQc` into canonical bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, HmnnWireError> {
        let mut w = Writer::with_capacity(108 + self.quorum_sigs.sigs.len() * 64);
        self.encode_into(&mut w)?;
        Ok(w.into_vec())
    }

    /// Decodes `CommitQc` from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        let network_id = reader.read_fixed::<32>()?;
        let epoch_id = reader.read_u32()?;
        let slot = reader.read_fixed::<32>()?;
        let entry_hash = reader.read_fixed::<32>()?;
        let quorum_sigs = QuorumSigBundle::decode_from(reader)?;
        Ok(Self {
            network_id,
            epoch_id,
            slot,
            entry_hash,
            quorum_sigs,
        })
    }

    /// Strictly decodes `CommitQc` from exact byte slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        let mut r = Reader::new(bytes);
        let qc = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(qc)
    }
}

/// Fixed 294-byte proof exposing an operator who signed two distinct `entry_hash`es for the same
/// `(network_id, epoch_id, slot)` (`SPEC.md` §2.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmnnEquivocationProof {
    /// Cell identifier (`network_id`).
    #[serde(with = "serde_hex_32")]
    pub network_id: [u8; 32],
    /// Epoch in which double-signing occurred.
    pub epoch_id: u32,
    /// Conflicting slot identifier.
    #[serde(with = "serde_hex_32")]
    pub slot: [u8; 32],
    /// Offending operator's hot `lock_pub`.
    #[serde(with = "serde_hex_32")]
    pub lock_pub: [u8; 32],
    /// First `entry_hash` (strictly `< entry_hash_b`).
    #[serde(with = "serde_hex_32")]
    pub entry_hash_a: [u8; 32],
    /// Valid Ed25519 signature over `ReceiptDigest(..., entry_hash_a)`.
    #[serde(with = "serde_hex_64")]
    pub sig_a: [u8; 64],
    /// Second `entry_hash` (strictly `> entry_hash_a`).
    #[serde(with = "serde_hex_32")]
    pub entry_hash_b: [u8; 32],
    /// Valid Ed25519 signature over `ReceiptDigest(..., entry_hash_b)`.
    #[serde(with = "serde_hex_64")]
    pub sig_b: [u8; 64],
    /// Operator index hint in `Roster_{epoch_id}`.
    pub operator_idx: u16,
}

impl HmnnEquivocationProof {
    /// Constructs a canonically ordered `HmnnEquivocationProof` from two conflicting receipts.
    pub fn from_receipts(
        a: &HmnnShardReceipt,
        b: &HmnnShardReceipt,
        lock_pub: [u8; 32],
    ) -> Result<Self, HmnnWireError> {
        if a.network_id != b.network_id || a.epoch_id != b.epoch_id || a.slot != b.slot {
            return Err(HmnnWireError::InvalidEquivocationProof(
                "receipts do not share (network_id, epoch_id, slot)",
            ));
        }
        if a.entry_hash == b.entry_hash {
            return Err(HmnnWireError::InvalidEquivocationProof(
                "receipts have identical entry_hash",
            ));
        }
        a.verify(&lock_pub)?;
        b.verify(&lock_pub)?;
        let (first, second) = if a.entry_hash < b.entry_hash {
            (a, b)
        } else {
            (b, a)
        };
        let proof = Self {
            network_id: first.network_id,
            epoch_id: first.epoch_id,
            slot: first.slot,
            lock_pub,
            entry_hash_a: first.entry_hash,
            sig_a: first.sig,
            entry_hash_b: second.entry_hash,
            sig_b: second.sig,
            operator_idx: first.operator_idx,
        };
        proof.verify()?;
        Ok(proof)
    }

    /// Computes canonical proof ID (`SHA-256(b"HUMOCO_HMNN_EQUIV_V1" || proof_bytes)`).
    pub fn proof_id(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(HMNN_EQUIVOCATION_V1_DOMAIN);
        hasher.update(self.to_bytes());
        hasher.finalize().into()
    }

    /// Verifies `entry_hash_a < entry_hash_b` and both strict Ed25519 signatures against `lock_pub`.
    pub fn verify(&self) -> Result<(), HmnnWireError> {
        if self.entry_hash_a >= self.entry_hash_b {
            return Err(HmnnWireError::InvalidEquivocationProof(
                "entry_hash_a must be strictly less than entry_hash_b",
            ));
        }
        let d_a = HmnnShardReceipt::compute_digest(
            &self.network_id,
            self.epoch_id,
            &self.slot,
            &self.entry_hash_a,
        );
        if !verify_ed25519_strict(&self.lock_pub, &d_a, &self.sig_a) {
            return Err(HmnnWireError::InvalidSignature);
        }
        let d_b = HmnnShardReceipt::compute_digest(
            &self.network_id,
            self.epoch_id,
            &self.slot,
            &self.entry_hash_b,
        );
        if !verify_ed25519_strict(&self.lock_pub, &d_b, &self.sig_b) {
            return Err(HmnnWireError::InvalidSignature);
        }
        Ok(())
    }

    /// Encodes into the fixed 294-byte binary format.
    pub fn to_bytes(&self) -> [u8; HMNN_EQUIVOCATION_PROOF_LEN] {
        let mut out = [0u8; HMNN_EQUIVOCATION_PROOF_LEN];
        out[0..32].copy_from_slice(&self.network_id);
        out[32..36].copy_from_slice(&self.epoch_id.to_le_bytes());
        out[36..68].copy_from_slice(&self.slot);
        out[68..100].copy_from_slice(&self.lock_pub);
        out[100..132].copy_from_slice(&self.entry_hash_a);
        out[132..196].copy_from_slice(&self.sig_a);
        out[196..228].copy_from_slice(&self.entry_hash_b);
        out[228..292].copy_from_slice(&self.sig_b);
        out[292..294].copy_from_slice(&self.operator_idx.to_le_bytes());
        out
    }

    /// Encodes into `writer`.
    pub fn encode_into(&self, writer: &mut Writer) {
        writer.write_fixed(&self.to_bytes());
    }

    /// Decodes from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        let bytes = reader.read_fixed::<HMNN_EQUIVOCATION_PROOF_LEN>()?;
        Self::from_bytes(&bytes)
    }

    /// Strictly decodes 294 bytes into `HmnnEquivocationProof`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        if bytes.len() != HMNN_EQUIVOCATION_PROOF_LEN {
            return Err(HmnnWireError::InvalidEquivocationProof(
                "HmnnEquivocationProof must be 294 bytes",
            ));
        }
        let mut network_id = [0u8; 32];
        network_id.copy_from_slice(&bytes[0..32]);
        let epoch_id = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mut slot = [0u8; 32];
        slot.copy_from_slice(&bytes[36..68]);
        let mut lock_pub = [0u8; 32];
        lock_pub.copy_from_slice(&bytes[68..100]);
        let mut entry_hash_a = [0u8; 32];
        entry_hash_a.copy_from_slice(&bytes[100..132]);
        let mut sig_a = [0u8; 64];
        sig_a.copy_from_slice(&bytes[132..196]);
        let mut entry_hash_b = [0u8; 32];
        entry_hash_b.copy_from_slice(&bytes[196..228]);
        let mut sig_b = [0u8; 64];
        sig_b.copy_from_slice(&bytes[228..292]);
        let operator_idx = u16::from_le_bytes([bytes[292], bytes[293]]);
        let proof = Self {
            network_id,
            epoch_id,
            slot,
            lock_pub,
            entry_hash_a,
            sig_a,
            entry_hash_b,
            sig_b,
            operator_idx,
        };
        if proof.entry_hash_a >= proof.entry_hash_b {
            return Err(HmnnWireError::InvalidEquivocationProof(
                "entry_hash_a must be strictly less than entry_hash_b",
            ));
        }
        Ok(proof)
    }
}
