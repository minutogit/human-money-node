//! Cell constitution, `RosterCheckpoint`, `RosterHeartbeat`, hot/cold emergency primitives,
//! `EndorsementCert`, and `FederationDirectory` (`SPEC.md` §3 & §4).

use crate::codec::{validate_canonical_str, validate_operator_url, Reader, Writer};
use crate::constants::{
    churn_cap, FED_CELL_ENTRY_LEN, HEARTBEAT_INTERVAL_SECS, HMNN_DIR_V1_DOMAIN,
    HMNN_ENDORSE_V1_DOMAIN, HMNN_GENESIS_V1_DOMAIN, HMNN_HEARTBEAT_V1_DOMAIN,
    HMNN_HOT_REVOKE_V1_DOMAIN, HMNN_KEY_SUITE_ED25519, HMNN_PROTOCOL_VERSION,
    HMNN_ROSTER_V1_DOMAIN, HMNN_SWAP_GOV_V1_DOMAIN, LIVE_CLOCK_SKEW_SECS, MAX_CELL_NAME_LEN,
    MAX_CELL_OPERATORS, MAX_DIRECTORY_BYTES, MAX_HMNN_RETENTION_QUARTERS,
    MIN_CELL_RETENTION_QUARTERS, REMOVAL_NOTICE_WINDOW_SECS, ROSTER_MAX_VALIDITY_SECS,
};
use crate::error::HmnnWireError;
use crate::quorum::{HmnnEquivocationProof, QuorumSigBundle};
use ed25519_dalek::{Signer, SigningKey};
use humoco_proto::{
    decode_quarter, format_lock_delegate_message, is_valid_locator_url, serde_hex_32, serde_hex_64,
    verify_ed25519_strict, MAX_SERVER_URL_LEN,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Cell operational lifecycle mode (`SPEC.md` §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CellMode {
    /// Cell accepts new `depth == 0` creations and normal spends.
    Active = 0,
    /// Cell rejects new `depth == 0` (`410 cell_draining`) and serves existing vouchers until expiry.
    Draining = 1,
}

impl CellMode {
    /// Decodes a canonical `u8` mode tag (`0` or `1`).
    pub fn from_u8(v: u8) -> Result<Self, HmnnWireError> {
        match v {
            0 => Ok(Self::Active),
            1 => Ok(Self::Draining),
            other => Err(HmnnWireError::InvalidTag(other)),
        }
    }
}

/// Operator identity and locator entry in `RosterCheckpoint` (`SPEC.md` §3.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorEntry {
    /// Cold offline governance verifying key.
    #[serde(with = "serde_hex_32")]
    pub gov_pub: [u8; 32],
    /// Hot daily lock-signing & `RosterHeartbeat` verifying key.
    #[serde(with = "serde_hex_32")]
    pub lock_pub: [u8; 32],
    /// Canonical HTTPS base URL without trailing slash (`<= 2048B`).
    pub base_url: String,
}

impl OperatorEntry {
    /// Validates structural and URL invariants for this operator entry.
    pub fn validate(&self) -> Result<(), HmnnWireError> {
        validate_operator_url(&self.base_url)?;
        if self.gov_pub == self.lock_pub {
            return Err(HmnnWireError::InvalidRoster(
                "gov_pub and lock_pub must be distinct keys",
            ));
        }
        Ok(())
    }

    /// Encodes `OperatorEntry` into `writer`.
    pub fn encode_into(&self, writer: &mut Writer) -> Result<(), HmnnWireError> {
        self.validate()?;
        writer.write_fixed(&self.gov_pub);
        writer.write_fixed(&self.lock_pub);
        writer.write_str(&self.base_url)
    }

    /// Decodes `OperatorEntry` from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        let gov_pub = reader.read_fixed::<32>()?;
        let lock_pub = reader.read_fixed::<32>()?;
        let base_url = reader.read_str(MAX_SERVER_URL_LEN)?;
        let entry = Self {
            gov_pub,
            lock_pub,
            base_url,
        };
        entry.validate()?;
        Ok(entry)
    }
}

/// Voluntary or emergency `gov_pub` rotation record (`SPEC.md` §3.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapGovKey {
    /// Cell identifier (`network_id`).
    #[serde(with = "serde_hex_32")]
    pub network_id: [u8; 32],
    /// Target `Roster_{E+1}` epoch where the new key takes effect.
    pub epoch_id: u32,
    /// Previous cold governance key being replaced.
    #[serde(with = "serde_hex_32")]
    pub old_gov_pub: [u8; 32],
    /// Replacement cold governance key.
    #[serde(with = "serde_hex_32")]
    pub new_gov_pub: [u8; 32],
    /// Unix UTC timestamp of signature.
    pub issued_at: u64,
    /// Signature by `old_gov_sk` over `SwapGovKey::digest()`.
    #[serde(with = "serde_hex_64")]
    pub old_gov_sig: [u8; 64],
}

impl SwapGovKey {
    /// Computes `SHA-256(b"HUMOCO_SWAP_GOV_KEY_V1" || network_id || epoch_id_le || old_gov_pub || new_gov_pub || issued_at_le)`.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(HMNN_SWAP_GOV_V1_DOMAIN);
        hasher.update(self.network_id);
        hasher.update(self.epoch_id.to_le_bytes());
        hasher.update(self.old_gov_pub);
        hasher.update(self.new_gov_pub);
        hasher.update(self.issued_at.to_le_bytes());
        hasher.finalize().into()
    }

    /// Signs a voluntary `SwapGovKey` with `old_gov_sk`.
    pub fn sign(
        network_id: [u8; 32],
        epoch_id: u32,
        old_gov_sk: &SigningKey,
        new_gov_pub: [u8; 32],
        issued_at: u64,
    ) -> Self {
        let old_gov_pub = old_gov_sk.verifying_key().to_bytes();
        let mut s = Self {
            network_id,
            epoch_id,
            old_gov_pub,
            new_gov_pub,
            issued_at,
            old_gov_sig: [0u8; 64],
        };
        let digest = s.digest();
        s.old_gov_sig = old_gov_sk.sign(&digest).to_bytes();
        s
    }

    /// Verifies `old_gov_sig` strictly against `old_gov_pub`.
    pub fn verify(&self) -> Result<(), HmnnWireError> {
        if self.old_gov_pub == self.new_gov_pub {
            return Err(HmnnWireError::InvalidRoster(
                "SwapGovKey new_gov_pub must differ from old_gov_pub",
            ));
        }
        let digest = self.digest();
        if !verify_ed25519_strict(&self.old_gov_pub, &digest, &self.old_gov_sig) {
            return Err(HmnnWireError::InvalidSignature);
        }
        Ok(())
    }
}

/// Verifiable operator committee checkpoint (`Roster_E`, `SPEC.md` §3.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterCheckpoint {
    /// Cell identifier (`network_id`).
    #[serde(with = "serde_hex_32")]
    pub network_id: [u8; 32],
    /// Monotonic governance epoch index (`0` at genesis).
    pub epoch_id: u32,
    /// `Roster_{E-1}.roster_hash()` (`[0; 32]` iff `epoch_id == 0`).
    #[serde(with = "serde_hex_32")]
    pub prev_roster_hash: [u8; 32],
    /// Wire protocol version (`1`).
    pub protocol_version: u16,
    /// Key suite (`1 = Ed25519`).
    pub key_suite: u8,
    /// Operational lifecycle mode (`Active` or `Draining`).
    pub cell_mode: CellMode,
    /// `0` iff `Active`; else valid encoded `YYYY-QN` quarter.
    pub drain_until_quarter: u16,
    /// Unix UTC issuance timestamp.
    pub issued_at: u64,
    /// Hard expiration timestamp (`<= issued_at + 180d`).
    pub roster_valid_until: u64,
    /// Public notice publication timestamp (`0` if no non-voluntary/non-equivocation removal).
    pub notice_published_at: u64,
    /// Static cold root key verifying `DelegationCert`s (`141B`).
    #[serde(with = "serde_hex_32")]
    pub root_stamp_pub: [u8; 32],
    /// Monotonic minimum accepted `DelegationCert.cert_seq` (`0d` emergency issuing-server kill).
    pub min_cert_seq: u32,
    /// Cell-specific retention horizon cap (`4..=44` quarters).
    pub max_retention_quarters: u16,
    /// Latest finalized `EpochFrozenSnapshot` root (`[0; 32]` at epoch 0).
    #[serde(with = "serde_hex_32")]
    pub snapshot_root: [u8; 32],
    /// Strictly ascending by `gov_pub`, distinct `lock_pub`, `1..=64`.
    pub operators: Vec<OperatorEntry>,
    /// Cold `>= Q(N_prev)` governance signatures from `Roster_{E-1}` (or self-signed at epoch 0).
    pub gov_quorum_sigs: QuorumSigBundle,
}

impl RosterCheckpoint {
    /// Validates structural bounds and sorting invariants without checking `gov_quorum_sigs`.
    pub fn validate_body(&self) -> Result<(), HmnnWireError> {
        if self.protocol_version != HMNN_PROTOCOL_VERSION {
            return Err(HmnnWireError::UnsupportedVersion(self.protocol_version));
        }
        if self.key_suite != HMNN_KEY_SUITE_ED25519 {
            return Err(HmnnWireError::UnsupportedKeySuite(self.key_suite));
        }
        if self.epoch_id == 0 && self.prev_roster_hash != [0u8; 32] {
            return Err(HmnnWireError::InvalidRoster(
                "epoch 0 must have zero prev_roster_hash",
            ));
        }
        if self.epoch_id > 0 && self.prev_roster_hash == [0u8; 32] {
            return Err(HmnnWireError::InvalidRoster(
                "epoch > 0 requires non-zero prev_roster_hash",
            ));
        }
        match self.cell_mode {
            CellMode::Active => {
                if self.drain_until_quarter != 0 {
                    return Err(HmnnWireError::InvalidRoster(
                        "Active cell must have drain_until_quarter == 0",
                    ));
                }
            }
            CellMode::Draining => {
                decode_quarter(self.drain_until_quarter).map_err(|_| {
                    HmnnWireError::InvalidRoster("Draining cell requires valid drain_until_quarter")
                })?;
            }
        }
        if self.roster_valid_until <= self.issued_at
            || self.roster_valid_until - self.issued_at > ROSTER_MAX_VALIDITY_SECS
        {
            return Err(HmnnWireError::InvalidRoster(
                "roster_valid_until must be within (issued_at, issued_at + 180d]",
            ));
        }
        if !(MIN_CELL_RETENTION_QUARTERS..=MAX_HMNN_RETENTION_QUARTERS)
            .contains(&self.max_retention_quarters)
        {
            return Err(HmnnWireError::InvalidRetention(
                "max_retention_quarters out of 4..=44 range",
            ));
        }
        if self.operators.is_empty() || self.operators.len() > MAX_CELL_OPERATORS {
            return Err(HmnnWireError::InvalidCommitteeSize(self.operators.len()));
        }

        let mut lock_pubs = BTreeSet::new();
        for (i, op) in self.operators.iter().enumerate() {
            op.validate()?;
            if i > 0 && op.gov_pub <= self.operators[i - 1].gov_pub {
                return Err(HmnnWireError::InvalidRoster(
                    "operators must be strictly sorted ascending by gov_pub",
                ));
            }
            if !lock_pubs.insert(op.lock_pub) {
                return Err(HmnnWireError::InvalidRoster(
                    "operators must have distinct lock_pub keys",
                ));
            }
        }
        Ok(())
    }

    /// Encodes the canonical body excluding `gov_quorum_sigs` using an explicit `network_id_override`.
    pub(crate) fn encode_body_with_network_id(
        &self,
        network_id_override: [u8; 32],
    ) -> Result<Vec<u8>, HmnnWireError> {
        self.validate_body()?;
        let mut w = Writer::with_capacity(256 + self.operators.len() * 128);
        w.write_fixed(&network_id_override);
        w.write_u32(self.epoch_id);
        w.write_fixed(&self.prev_roster_hash);
        w.write_u16(self.protocol_version);
        w.write_u8(self.key_suite);
        w.write_u8(self.cell_mode as u8);
        w.write_u16(self.drain_until_quarter);
        w.write_u64(self.issued_at);
        w.write_u64(self.roster_valid_until);
        w.write_u64(self.notice_published_at);
        w.write_fixed(&self.root_stamp_pub);
        w.write_u32(self.min_cert_seq);
        w.write_u16(self.max_retention_quarters);
        w.write_fixed(&self.snapshot_root);
        w.write_u8(self.operators.len() as u8);
        for op in &self.operators {
            op.encode_into(&mut w)?;
        }
        Ok(w.into_vec())
    }

    /// Computes `roster_hash = SHA-256(b"HUMOCO_HMNN_ROSTER_V1" || body_without_quorum_sigs)`.
    pub fn roster_hash(&self) -> Result<[u8; 32], HmnnWireError> {
        let body = self.encode_body_with_network_id(self.network_id)?;
        let mut hasher = Sha256::new();
        hasher.update(HMNN_ROSTER_V1_DOMAIN);
        hasher.update(&body);
        Ok(hasher.finalize().into())
    }

    /// Returns all operator cold `gov_pub` keys in canonical roster order.
    pub fn gov_pubkeys(&self) -> Vec<[u8; 32]> {
        self.operators.iter().map(|o| o.gov_pub).collect()
    }

    /// Returns all operator hot `lock_pub` keys in canonical roster order.
    pub fn lock_pubkeys(&self) -> Vec<[u8; 32]> {
        self.operators.iter().map(|o| o.lock_pub).collect()
    }

    /// Finds an operator index by its hot `lock_pub`.
    pub fn operator_index_by_lock_pub(&self, lock_pub: &[u8; 32]) -> Option<u16> {
        self.operators
            .iter()
            .position(|o| &o.lock_pub == lock_pub)
            .and_then(|idx| u16::try_from(idx).ok())
    }

    /// Verifies epoch 0 self-signed `gov_quorum_sigs` against `self.operators`.
    pub fn verify_self_signed(&self) -> Result<(), HmnnWireError> {
        if self.epoch_id != 0 {
            return Err(HmnnWireError::InvalidRoster(
                "verify_self_signed requires epoch_id == 0",
            ));
        }
        let digest = self.roster_hash()?;
        let pubkeys = self.gov_pubkeys();
        self.gov_quorum_sigs.verify(&pubkeys, &digest)
    }

    /// Verifies transition `Roster_E -> Roster_{E+1}` enforcing churn caps, notice windows,
    /// `SwapGovKey`, voluntary/equivocation `0d` removals, and `prev` `>= Q(K)` cold quorum sigs (`SPEC.md` §3.3).
    pub fn verify_transition(
        &self,
        prev: &RosterCheckpoint,
        valid_equivocations: &[HmnnEquivocationProof],
        voluntary_exits: &[[u8; 32]],
        swaps: &[SwapGovKey],
    ) -> Result<(), HmnnWireError> {
        self.validate_body()?;
        if self.network_id != prev.network_id {
            return Err(HmnnWireError::InvalidRoster("network_id mismatch"));
        }
        let expected_epoch = prev
            .epoch_id
            .checked_add(1)
            .ok_or(HmnnWireError::InvalidRoster("epoch_id overflow"))?;
        if self.epoch_id != expected_epoch {
            return Err(HmnnWireError::InvalidRoster("non-consecutive epoch_id"));
        }
        if self.prev_roster_hash != prev.roster_hash()? {
            return Err(HmnnWireError::InvalidRoster("prev_roster_hash mismatch"));
        }
        if self.min_cert_seq < prev.min_cert_seq {
            return Err(HmnnWireError::InvalidRoster(
                "min_cert_seq must be monotonic",
            ));
        }
        if prev.cell_mode == CellMode::Draining && self.cell_mode == CellMode::Active {
            return Err(HmnnWireError::InvalidRoster(
                "Draining cell cannot revert to Active",
            ));
        }

        // Verify valid SwapGovKey mappings so in-place swaps consume 0 churn slots.
        let mut swapped_old_to_new: Vec<([u8; 32], [u8; 32])> = Vec::new();
        for sw in swaps {
            if sw.network_id != self.network_id || sw.epoch_id != self.epoch_id {
                return Err(HmnnWireError::InvalidRoster(
                    "SwapGovKey network/epoch mismatch",
                ));
            }
            sw.verify()?;
            if !prev.operators.iter().any(|o| o.gov_pub == sw.old_gov_pub) {
                return Err(HmnnWireError::InvalidRoster(
                    "SwapGovKey old_gov_pub not in prev roster",
                ));
            }
            swapped_old_to_new.push((sw.old_gov_pub, sw.new_gov_pub));
        }

        // Collect equivocating gov_pubs (identified by lock_pub in prev roster).
        let mut equiv_gov_pubs = BTreeSet::new();
        for eq in valid_equivocations {
            if eq.network_id != self.network_id || eq.epoch_id > prev.epoch_id {
                continue;
            }
            eq.verify()?;
            if let Some(op) = prev.operators.iter().find(|o| o.lock_pub == eq.lock_pub) {
                equiv_gov_pubs.insert(op.gov_pub);
            }
        }

        let prev_govs: BTreeSet<[u8; 32]> = prev.operators.iter().map(|o| o.gov_pub).collect();
        let next_govs: BTreeSet<[u8; 32]> = self.operators.iter().map(|o| o.gov_pub).collect();
        let swapped_olds: BTreeSet<[u8; 32]> = swapped_old_to_new.iter().map(|(o, _)| *o).collect();
        let swapped_news: BTreeSet<[u8; 32]> = swapped_old_to_new.iter().map(|(_, n)| *n).collect();

        // Check swapped keys actually swapped into next_govs.
        for (old_k, new_k) in &swapped_old_to_new {
            if next_govs.contains(old_k) || !next_govs.contains(new_k) {
                return Err(HmnnWireError::InvalidRoster(
                    "SwapGovKey did not replace old_gov_pub with new_gov_pub",
                ));
            }
        }

        let mut removals = 0usize;
        let mut requires_7d_notice = false;
        for old_op in &prev.operators {
            if !next_govs.contains(&old_op.gov_pub) && !swapped_olds.contains(&old_op.gov_pub) {
                removals += 1;
                let is_voluntary = voluntary_exits.contains(&old_op.gov_pub);
                let is_equivocating = equiv_gov_pubs.contains(&old_op.gov_pub);
                if !is_voluntary && !is_equivocating {
                    requires_7d_notice = true;
                }
            }
        }

        let mut additions = 0usize;
        for new_op in &self.operators {
            if !prev_govs.contains(&new_op.gov_pub) && !swapped_news.contains(&new_op.gov_pub) {
                additions += 1;
            }
        }

        let cap = churn_cap(prev.operators.len())?;
        if removals > cap || additions > cap {
            return Err(HmnnWireError::InvalidRoster(
                "roster additions or removals exceed churn_cap(K)",
            ));
        }

        if requires_7d_notice {
            if self.notice_published_at == 0
                || self.issued_at
                    < self
                        .notice_published_at
                        .saturating_add(REMOVAL_NOTICE_WINDOW_SECS)
            {
                return Err(HmnnWireError::InvalidRoster(
                    "non-voluntary removal requires 7d public notice window",
                ));
            }
        }

        let digest = self.roster_hash()?;
        let prev_gov_pubs = prev.gov_pubkeys();
        self.gov_quorum_sigs.verify(&prev_gov_pubs, &digest)
    }

    /// Encodes full `RosterCheckpoint` including `gov_quorum_sigs`.
    pub fn encode_into(&self, writer: &mut Writer) -> Result<(), HmnnWireError> {
        let body = self.encode_body_with_network_id(self.network_id)?;
        writer.write_fixed(&body);
        self.gov_quorum_sigs.encode_into(writer)
    }

    /// Serializes `RosterCheckpoint` to canonical bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, HmnnWireError> {
        let mut w = Writer::with_capacity(512);
        self.encode_into(&mut w)?;
        Ok(w.into_vec())
    }

    /// Decodes `RosterCheckpoint` from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        let network_id = reader.read_fixed::<32>()?;
        let epoch_id = reader.read_u32()?;
        let prev_roster_hash = reader.read_fixed::<32>()?;
        let protocol_version = reader.read_u16()?;
        let key_suite = reader.read_u8()?;
        let cell_mode = CellMode::from_u8(reader.read_u8()?)?;
        let drain_until_quarter = reader.read_u16()?;
        let issued_at = reader.read_u64()?;
        let roster_valid_until = reader.read_u64()?;
        let notice_published_at = reader.read_u64()?;
        let root_stamp_pub = reader.read_fixed::<32>()?;
        let min_cert_seq = reader.read_u32()?;
        let max_retention_quarters = reader.read_u16()?;
        let snapshot_root = reader.read_fixed::<32>()?;
        let op_count = usize::from(reader.read_u8()?);
        if op_count == 0 || op_count > MAX_CELL_OPERATORS {
            return Err(HmnnWireError::InvalidCommitteeSize(op_count));
        }
        let mut operators = Vec::with_capacity(op_count);
        for _ in 0..op_count {
            operators.push(OperatorEntry::decode_from(reader)?);
        }
        let gov_quorum_sigs = QuorumSigBundle::decode_from(reader)?;
        let roster = Self {
            network_id,
            epoch_id,
            prev_roster_hash,
            protocol_version,
            key_suite,
            cell_mode,
            drain_until_quarter,
            issued_at,
            roster_valid_until,
            notice_published_at,
            root_stamp_pub,
            min_cert_seq,
            max_retention_quarters,
            snapshot_root,
            operators,
            gov_quorum_sigs,
        };
        roster.validate_body()?;
        Ok(roster)
    }

    /// Strictly decodes `RosterCheckpoint` from exact bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        let mut r = Reader::new(bytes);
        let roster = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(roster)
    }
}

/// Cell genesis manifest deriving the immutable `network_id` (`SPEC.md` §3.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellGenesis {
    /// Wire protocol version (`1`).
    pub protocol_version: u16,
    /// Key suite (`1 = Ed25519`).
    pub key_suite: u8,
    /// Unix UTC creation timestamp.
    pub created_at: u64,
    /// 256-bit CSPRNG entropy.
    #[serde(with = "serde_hex_32")]
    pub genesis_nonce: [u8; 32],
    /// Human-readable cell name (`1..=64` UTF-8 bytes).
    pub cell_name: String,
    /// Self-signed `Roster_0`.
    pub initial_roster: RosterCheckpoint,
}

impl CellGenesis {
    /// Computes deterministic `network_id = SHA-256(b"HUMOCO_HMNN_GENESIS_V1" || genesis_bytes_without_sigs)`.
    pub fn compute_network_id(&self) -> Result<[u8; 32], HmnnWireError> {
        if self.protocol_version != HMNN_PROTOCOL_VERSION {
            return Err(HmnnWireError::UnsupportedVersion(self.protocol_version));
        }
        if self.key_suite != HMNN_KEY_SUITE_ED25519 {
            return Err(HmnnWireError::UnsupportedKeySuite(self.key_suite));
        }
        if self.cell_name.is_empty() || self.cell_name.len() > MAX_CELL_NAME_LEN {
            return Err(HmnnWireError::InvalidString);
        }
        validate_canonical_str(&self.cell_name)?;
        if self.initial_roster.epoch_id != 0 {
            return Err(HmnnWireError::InvalidRoster(
                "initial_roster must have epoch_id == 0",
            ));
        }
        let mut w = Writer::with_capacity(512);
        w.write_u16(self.protocol_version);
        w.write_u8(self.key_suite);
        w.write_u64(self.created_at);
        w.write_fixed(&self.genesis_nonce);
        w.write_str(&self.cell_name)?;
        let roster_body = self.initial_roster.encode_body_with_network_id([0u8; 32])?;
        w.write_fixed(&roster_body);

        let mut hasher = Sha256::new();
        hasher.update(HMNN_GENESIS_V1_DOMAIN);
        hasher.update(&w.into_vec());
        Ok(hasher.finalize().into())
    }

    /// Creates and self-signs a `CellGenesis` given operator cold `gov_sk`s.
    pub fn create_signed(
        created_at: u64,
        genesis_nonce: [u8; 32],
        cell_name: String,
        mut initial_roster: RosterCheckpoint,
        gov_sks: &[&SigningKey],
    ) -> Result<Self, HmnnWireError> {
        initial_roster.epoch_id = 0;
        initial_roster.prev_roster_hash = [0u8; 32];
        let mut genesis = Self {
            protocol_version: HMNN_PROTOCOL_VERSION,
            key_suite: HMNN_KEY_SUITE_ED25519,
            created_at,
            genesis_nonce,
            cell_name,
            initial_roster,
        };
        let network_id = genesis.compute_network_id()?;
        genesis.initial_roster.network_id = network_id;
        let digest = genesis.initial_roster.roster_hash()?;
        let mut pairs = Vec::with_capacity(gov_sks.len());
        for sk in gov_sks {
            let pk = sk.verifying_key().to_bytes();
            let idx = genesis
                .initial_roster
                .operators
                .iter()
                .position(|o| o.gov_pub == pk)
                .ok_or(HmnnWireError::InvalidRoster(
                    "signing gov_sk not in initial_roster",
                ))?;
            pairs.push((idx, sk.sign(&digest).to_bytes()));
        }
        genesis.initial_roster.gov_quorum_sigs =
            QuorumSigBundle::from_indexed_sigs(genesis.initial_roster.operators.len(), pairs)?;
        genesis.verify()?;
        Ok(genesis)
    }

    /// Verifies genesis `network_id` derivation and self-signed `initial_roster`.
    pub fn verify(&self) -> Result<[u8; 32], HmnnWireError> {
        let nid = self.compute_network_id()?;
        if self.initial_roster.network_id != nid {
            return Err(HmnnWireError::InvalidRoster(
                "initial_roster.network_id mismatches CellGenesis network_id",
            ));
        }
        self.initial_roster.verify_self_signed()?;
        Ok(nid)
    }

    /// Encodes `CellGenesis` into canonical bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, HmnnWireError> {
        self.verify()?;
        let mut w = Writer::with_capacity(640);
        w.write_u16(self.protocol_version);
        w.write_u8(self.key_suite);
        w.write_u64(self.created_at);
        w.write_fixed(&self.genesis_nonce);
        w.write_str(&self.cell_name)?;
        self.initial_roster.encode_into(&mut w)?;
        Ok(w.into_vec())
    }

    /// Strictly decodes `CellGenesis` from exact bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        let mut r = Reader::new(bytes);
        let protocol_version = r.read_u16()?;
        let key_suite = r.read_u8()?;
        let created_at = r.read_u64()?;
        let genesis_nonce = r.read_fixed::<32>()?;
        let cell_name = r.read_str(MAX_CELL_NAME_LEN)?;
        let initial_roster = RosterCheckpoint::decode_from(&mut r)?;
        r.finish()?;
        let g = Self {
            protocol_version,
            key_suite,
            created_at,
            genesis_nonce,
            cell_name,
            initial_roster,
        };
        g.verify()?;
        Ok(g)
    }
}

/// Deterministic top-of-hour `RosterHeartbeat` extending `signed_roster_ts` (`SPEC.md` §3.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterHeartbeat {
    /// Cell identifier (`network_id`).
    #[serde(with = "serde_hex_32")]
    pub network_id: [u8; 32],
    /// Current active `Roster_E` epoch index.
    pub epoch_id: u32,
    /// `Roster_E.roster_hash()`.
    #[serde(with = "serde_hex_32")]
    pub roster_hash: [u8; 32],
    /// Deterministic top-of-hour UTC second (`bucket_ts % 3600 == 0`).
    pub bucket_ts: u64,
    /// `>= Q(N)` hot `lock_sk` signatures over `HeartbeatDigest`.
    pub lock_quorum_sigs: QuorumSigBundle,
}

impl RosterHeartbeat {
    /// Computes the deterministic top-of-hour bucket timestamp `floor(now / 3600) * 3600`.
    pub fn bucket_ts_for(now_utc_secs: u64) -> u64 {
        (now_utc_secs / HEARTBEAT_INTERVAL_SECS) * HEARTBEAT_INTERVAL_SECS
    }

    /// Computes `HeartbeatDigest = SHA-256(b"HUMOCO_HMNN_HB_V1" || network_id || epoch_id_le || roster_hash || bucket_ts_le)`.
    pub fn compute_digest(
        network_id: &[u8; 32],
        epoch_id: u32,
        roster_hash: &[u8; 32],
        bucket_ts: u64,
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(HMNN_HEARTBEAT_V1_DOMAIN);
        hasher.update(network_id);
        hasher.update(epoch_id.to_le_bytes());
        hasher.update(roster_hash);
        hasher.update(bucket_ts.to_le_bytes());
        hasher.finalize().into()
    }

    /// Returns this heartbeat's `HeartbeatDigest`.
    pub fn digest(&self) -> [u8; 32] {
        Self::compute_digest(
            &self.network_id,
            self.epoch_id,
            &self.roster_hash,
            self.bucket_ts,
        )
    }

    /// Verifies top-of-hour alignment, `roster_valid_until`, `local_utc + 900s`, and `>= Q(N)` `lock_sk` signatures.
    pub fn verify(
        &self,
        roster: &RosterCheckpoint,
        local_utc_secs: u64,
    ) -> Result<(), HmnnWireError> {
        if self.network_id != roster.network_id || self.epoch_id != roster.epoch_id {
            return Err(HmnnWireError::InvalidHeartbeat(
                "heartbeat network_id or epoch_id mismatch",
            ));
        }
        if self.roster_hash != roster.roster_hash()? {
            return Err(HmnnWireError::InvalidHeartbeat("roster_hash mismatch"));
        }
        if self.bucket_ts % HEARTBEAT_INTERVAL_SECS != 0 {
            return Err(HmnnWireError::InvalidHeartbeat(
                "bucket_ts must align to full UTC hour",
            ));
        }
        if self.bucket_ts > roster.roster_valid_until {
            return Err(HmnnWireError::InvalidHeartbeat(
                "bucket_ts exceeds roster_valid_until",
            ));
        }
        if self.bucket_ts > local_utc_secs.saturating_add(LIVE_CLOCK_SKEW_SECS) {
            return Err(HmnnWireError::InvalidHeartbeat(
                "bucket_ts exceeds local_utc + 15m skew",
            ));
        }
        let digest = self.digest();
        let pubkeys = roster.lock_pubkeys();
        self.lock_quorum_sigs.verify(&pubkeys, &digest)
    }
}

/// Immediate 0-day hot `lock_pub` kill message signed by cold `gov_sk` (`SPEC.md` §3.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotKeyRevocation {
    /// Cell identifier (`network_id`).
    #[serde(with = "serde_hex_32")]
    pub network_id: [u8; 32],
    /// Epoch in which `old_lock_pub` is active.
    pub epoch_id: u32,
    /// Operator's cold `gov_pub`.
    #[serde(with = "serde_hex_32")]
    pub gov_pub: [u8; 32],
    /// Revoked hot `lock_pub`.
    #[serde(with = "serde_hex_32")]
    pub old_lock_pub: [u8; 32],
    /// Optional standby replacement `lock_pub` (`[0; 32]` if none; activates after next snapshot).
    #[serde(with = "serde_hex_32")]
    pub new_lock_pub: [u8; 32],
    /// Unix UTC issuance timestamp.
    pub issued_at: u64,
    /// Cold `gov_sk` signature over `HotKeyRevocation::digest()`.
    #[serde(with = "serde_hex_64")]
    pub gov_sig: [u8; 64],
}

impl HotKeyRevocation {
    /// Computes `SHA-256(b"HUMOCO_HOT_KEY_REVOKE_V1" || network_id || epoch_id_le || gov_pub || old_lock_pub || new_lock_pub || issued_at_le)`.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(HMNN_HOT_REVOKE_V1_DOMAIN);
        hasher.update(self.network_id);
        hasher.update(self.epoch_id.to_le_bytes());
        hasher.update(self.gov_pub);
        hasher.update(self.old_lock_pub);
        hasher.update(self.new_lock_pub);
        hasher.update(self.issued_at.to_le_bytes());
        hasher.finalize().into()
    }

    /// Signs a `HotKeyRevocation` with the operator's cold `gov_sk`.
    pub fn sign(
        network_id: [u8; 32],
        epoch_id: u32,
        gov_sk: &SigningKey,
        old_lock_pub: [u8; 32],
        new_lock_pub: [u8; 32],
        issued_at: u64,
    ) -> Self {
        let mut r = Self {
            network_id,
            epoch_id,
            gov_pub: gov_sk.verifying_key().to_bytes(),
            old_lock_pub,
            new_lock_pub,
            issued_at,
            gov_sig: [0u8; 64],
        };
        let digest = r.digest();
        r.gov_sig = gov_sk.sign(&digest).to_bytes();
        r
    }

    /// Verifies signature and checks that `(gov_pub, old_lock_pub)` matches an operator in `roster`.
    pub fn verify(&self, roster: &RosterCheckpoint) -> Result<(), HmnnWireError> {
        if self.network_id != roster.network_id || self.epoch_id != roster.epoch_id {
            return Err(HmnnWireError::InvalidRoster(
                "HotKeyRevocation network/epoch mismatch",
            ));
        }
        let found = roster
            .operators
            .iter()
            .any(|o| o.gov_pub == self.gov_pub && o.lock_pub == self.old_lock_pub);
        if !found {
            return Err(HmnnWireError::InvalidRoster(
                "HotKeyRevocation operator keys not found in roster",
            ));
        }
        if self.new_lock_pub != [0u8; 32] && self.new_lock_pub == self.old_lock_pub {
            return Err(HmnnWireError::InvalidRoster(
                "new_lock_pub must differ from old_lock_pub",
            ));
        }
        let digest = self.digest();
        if !verify_ed25519_strict(&self.gov_pub, &digest, &self.gov_sig) {
            return Err(HmnnWireError::InvalidSignature);
        }
        Ok(())
    }
}

/// Cold-signed operator host/domain relocation notice (`HUMOCO-LOCK-DELEGATE-V1`, `SPEC.md` §3.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockDelegation {
    /// Operator's cold `gov_pub`.
    #[serde(with = "serde_hex_32")]
    pub gov_pub: [u8; 32],
    /// Operator's hot `lock_pub`.
    #[serde(with = "serde_hex_32")]
    pub lock_pub: [u8; 32],
    /// Replacement HTTPS base URL without trailing slash.
    pub new_base_url: String,
    /// Unix UTC timestamp.
    pub issued_at: u64,
    /// Cold `gov_sk` signature over the canonical 5-line `HUMOCO-LOCK-DELEGATE-V1` text payload.
    #[serde(with = "serde_hex_64")]
    pub gov_sig: [u8; 64],
}

impl LockDelegation {
    /// Formats the canonical `HUMOCO-LOCK-DELEGATE-V1` message reusing `humoco_proto::format_lock_delegate_message`.
    pub fn canonical_message(&self) -> String {
        format_lock_delegate_message(
            &self.gov_pub,
            &self.lock_pub,
            &self.new_base_url,
            &self.new_base_url,
            self.issued_at,
        )
    }

    /// Signs a relocation notice with `gov_sk`.
    pub fn sign(
        gov_sk: &SigningKey,
        lock_pub: [u8; 32],
        new_base_url: String,
        issued_at: u64,
    ) -> Result<Self, HmnnWireError> {
        validate_operator_url(&new_base_url)?;
        let mut d = Self {
            gov_pub: gov_sk.verifying_key().to_bytes(),
            lock_pub,
            new_base_url,
            issued_at,
            gov_sig: [0u8; 64],
        };
        let msg = d.canonical_message();
        d.gov_sig = gov_sk.sign(msg.as_bytes()).to_bytes();
        Ok(d)
    }

    /// Verifies URL validity and `gov_sig` strictly against `gov_pub`.
    pub fn verify(&self) -> Result<(), HmnnWireError> {
        validate_operator_url(&self.new_base_url)?;
        let msg = self.canonical_message();
        if !verify_ed25519_strict(&self.gov_pub, msg.as_bytes(), &self.gov_sig) {
            return Err(HmnnWireError::InvalidSignature);
        }
        Ok(())
    }
}

/// Target role in `EndorsementCert` (`SPEC.md` §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EndorsementRole {
    /// HMNN v2+ notary cell (`target_min_n >= 7` required for stranger-Green).
    NotaryCell = 0,
    /// Phase 1 / 1.5 `humoco-sync` server (never eligible for stranger-Green).
    SyncServer = 1,
    /// Federation root capable of issuing child endorsements (`max_depth` strictly decreasing).
    Federation = 2,
}

impl EndorsementRole {
    /// Decodes a canonical `u8` endorsement role.
    pub fn from_u8(v: u8) -> Result<Self, HmnnWireError> {
        match v {
            0 => Ok(Self::NotaryCell),
            1 => Ok(Self::SyncServer),
            2 => Ok(Self::Federation),
            other => Err(HmnnWireError::InvalidTag(other)),
        }
    }
}

/// Shared Phase 1.5 + Phase 2 `2/3` endorsement certificate (`SPEC.md` §4.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndorsementCert {
    /// Protocol version (`1`).
    pub protocol_version: u16,
    /// Key suite (`1 = Ed25519`).
    pub key_suite: u8,
    /// Issuer federation or hub ID.
    #[serde(with = "serde_hex_32")]
    pub issuer_id: [u8; 32],
    /// Target cell ID or sync server pubkey/anchor ID.
    #[serde(with = "serde_hex_32")]
    pub target_id: [u8; 32],
    /// Target role (`0 = NotaryCell`, `1 = SyncServer`, `2 = Federation`).
    pub target_role: EndorsementRole,
    /// Minimum accepted roster epoch on target (`0` for `SyncServer`).
    pub target_min_epoch_id: u32,
    /// Minimum committee size (`>= 7` required for automatic stranger-Green).
    pub target_min_n: u16,
    /// Strictly decreasing delegation depth (`0` for non-`Federation` targets).
    pub max_depth: u8,
    /// Issuance Unix UTC seconds.
    pub issued_at: u64,
    /// Expiration Unix UTC seconds.
    pub valid_until: u64,
    /// Cold quorum signatures from issuer federation/hub.
    pub cold_quorum_sigs: QuorumSigBundle,
}

impl EndorsementCert {
    /// Encodes the unsigned body of `EndorsementCert`.
    pub fn encode_body(&self) -> Result<Vec<u8>, HmnnWireError> {
        if self.protocol_version != HMNN_PROTOCOL_VERSION {
            return Err(HmnnWireError::UnsupportedVersion(self.protocol_version));
        }
        if self.key_suite != HMNN_KEY_SUITE_ED25519 {
            return Err(HmnnWireError::UnsupportedKeySuite(self.key_suite));
        }
        if self.target_role != EndorsementRole::Federation && self.max_depth != 0 {
            return Err(HmnnWireError::InvalidEndorsement(
                "max_depth must be 0 when target_role != Federation",
            ));
        }
        if self.valid_until <= self.issued_at {
            return Err(HmnnWireError::InvalidEndorsement(
                "valid_until must be > issued_at",
            ));
        }
        let mut w = Writer::with_capacity(96);
        w.write_u16(self.protocol_version);
        w.write_u8(self.key_suite);
        w.write_fixed(&self.issuer_id);
        w.write_fixed(&self.target_id);
        w.write_u8(self.target_role as u8);
        w.write_u32(self.target_min_epoch_id);
        w.write_u16(self.target_min_n);
        w.write_u8(self.max_depth);
        w.write_u64(self.issued_at);
        w.write_u64(self.valid_until);
        Ok(w.into_vec())
    }

    /// Computes `endorsement_id = SHA-256(b"HUMOCO_ENDORSE_V1" || body_without_sigs)`.
    pub fn endorsement_id(&self) -> Result<[u8; 32], HmnnWireError> {
        let body = self.encode_body()?;
        let mut hasher = Sha256::new();
        hasher.update(HMNN_ENDORSE_V1_DOMAIN);
        hasher.update(&body);
        Ok(hasher.finalize().into())
    }

    /// Verifies signatures against `issuer_gov_pubkeys` and checks automatic stranger-Green eligibility.
    pub fn verify(&self, issuer_gov_pubkeys: &[[u8; 32]]) -> Result<(), HmnnWireError> {
        let id = self.endorsement_id()?;
        self.cold_quorum_sigs.verify(issuer_gov_pubkeys, &id)
    }

    /// Returns true iff this certificate satisfies automatic stranger-Green policy (`target_role == NotaryCell && target_min_n >= 7`).
    pub fn allows_stranger_green(&self, now_utc_secs: u64) -> bool {
        self.target_role == EndorsementRole::NotaryCell
            && usize::from(self.target_min_n) >= crate::constants::MIN_PROD_CELL_OPERATORS
            && now_utc_secs <= self.valid_until
    }

    /// Encodes `EndorsementCert` into `writer`.
    pub fn encode_into(&self, writer: &mut Writer) -> Result<(), HmnnWireError> {
        let body = self.encode_body()?;
        writer.write_fixed(&body);
        self.cold_quorum_sigs.encode_into(writer)
    }

    /// Decodes `EndorsementCert` from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        let protocol_version = reader.read_u16()?;
        let key_suite = reader.read_u8()?;
        let issuer_id = reader.read_fixed::<32>()?;
        let target_id = reader.read_fixed::<32>()?;
        let target_role = EndorsementRole::from_u8(reader.read_u8()?)?;
        let target_min_epoch_id = reader.read_u32()?;
        let target_min_n = reader.read_u16()?;
        let max_depth = reader.read_u8()?;
        let issued_at = reader.read_u64()?;
        let valid_until = reader.read_u64()?;
        let cold_quorum_sigs = QuorumSigBundle::decode_from(reader)?;
        let cert = Self {
            protocol_version,
            key_suite,
            issuer_id,
            target_id,
            target_role,
            target_min_epoch_id,
            target_min_n,
            max_depth,
            issued_at,
            valid_until,
            cold_quorum_sigs,
        };
        let _ = cert.encode_body()?;
        Ok(cert)
    }
}

/// Cold-signed revocation of an `EndorsementCert` (`SPEC.md` §4.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndorsementRevocation {
    /// Hash ID of the revoked `EndorsementCert`.
    #[serde(with = "serde_hex_32")]
    pub endorsement_id: [u8; 32],
    /// Unix UTC revocation timestamp.
    pub revoked_at: u64,
    /// Cold quorum signatures over `SHA-256(b"HUMOCO_ENDORSE_V1" || 0x01 || endorsement_id || revoked_at_le)`.
    pub cold_quorum_sigs: QuorumSigBundle,
}

impl EndorsementRevocation {
    /// Computes the revocation digest.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(HMNN_ENDORSE_V1_DOMAIN);
        hasher.update([0x01]);
        hasher.update(self.endorsement_id);
        hasher.update(self.revoked_at.to_le_bytes());
        hasher.finalize().into()
    }

    /// Verifies quorum signatures against `issuer_gov_pubkeys`.
    pub fn verify(&self, issuer_gov_pubkeys: &[[u8; 32]]) -> Result<(), HmnnWireError> {
        let digest = self.digest();
        self.cold_quorum_sigs.verify(issuer_gov_pubkeys, &digest)
    }

    /// Encodes `EndorsementRevocation` into `writer`.
    pub fn encode_into(&self, writer: &mut Writer) -> Result<(), HmnnWireError> {
        writer.write_fixed(&self.endorsement_id);
        writer.write_u64(self.revoked_at);
        self.cold_quorum_sigs.encode_into(writer)
    }

    /// Decodes `EndorsementRevocation` from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        let endorsement_id = reader.read_fixed::<32>()?;
        let revoked_at = reader.read_u64()?;
        let cold_quorum_sigs = QuorumSigBundle::decode_from(reader)?;
        Ok(Self {
            endorsement_id,
            revoked_at,
            cold_quorum_sigs,
        })
    }
}

/// Allied cell status in `FederationDirectory` (`SPEC.md` §4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CellStatus {
    /// Revoked cell (`0`): blind stamps rejected.
    Revoked = 0,
    /// Active cell (`1`): blind `POSTAGE` stamps accepted (Green).
    Active = 1,
    /// Throttled cell (`2`): temporarily throttled.
    Throttled = 2,
}

impl CellStatus {
    /// Decodes a canonical `u8` status byte (`0`, `1`, `2`).
    pub fn from_u8(v: u8) -> Result<Self, HmnnWireError> {
        match v {
            0 => Ok(Self::Revoked),
            1 => Ok(Self::Active),
            2 => Ok(Self::Throttled),
            other => Err(HmnnWireError::InvalidTag(other)),
        }
    }
}

/// Fixed 70-byte allied cell entry in `FederationDirectory` (`SPEC.md` §4.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlliedCellEntry {
    /// Unique cell identifier (`network_id`).
    #[serde(with = "serde_hex_32")]
    pub cell_id: [u8; 32],
    /// Static cold Ed25519 key verifying `DelegationCert`s (`141B`).
    #[serde(with = "serde_hex_32")]
    pub root_stamp_pub: [u8; 32],
    /// Cell status (`0 = Revoked`, `1 = Active`, `2 = Throttled`).
    pub status: CellStatus,
    /// Operating type metadata (`0 = Typ A`, `1 = Typ B`, `2 = Typ C`).
    pub tier_flags: u8,
    /// Monotonic minimum accepted `DelegationCert.cert_seq` (`0d` emergency kill).
    pub min_cert_seq: u32,
}

impl AlliedCellEntry {
    /// Encodes the exact 70-byte packed layout.
    pub fn to_bytes(&self) -> [u8; FED_CELL_ENTRY_LEN] {
        let mut out = [0u8; FED_CELL_ENTRY_LEN];
        out[0..32].copy_from_slice(&self.cell_id);
        out[32..64].copy_from_slice(&self.root_stamp_pub);
        out[64] = self.status as u8;
        out[65] = self.tier_flags;
        out[66..70].copy_from_slice(&self.min_cert_seq.to_le_bytes());
        out
    }

    /// Strictly decodes 70 bytes into `AlliedCellEntry`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        if bytes.len() != FED_CELL_ENTRY_LEN {
            return Err(HmnnWireError::InvalidDirectory(
                "AlliedCellEntry must be 70 bytes",
            ));
        }
        let mut cell_id = [0u8; 32];
        cell_id.copy_from_slice(&bytes[0..32]);
        let mut root_stamp_pub = [0u8; 32];
        root_stamp_pub.copy_from_slice(&bytes[32..64]);
        let status = CellStatus::from_u8(bytes[64])?;
        let tier_flags = bytes[65];
        let min_cert_seq = u32::from_le_bytes([bytes[66], bytes[67], bytes[68], bytes[69]]);
        Ok(Self {
            cell_id,
            root_stamp_pub,
            status,
            tier_flags,
            min_cert_seq,
        })
    }
}

/// Open cell lane descriptor inside `FederationDirectory` (`SPEC.md` §4.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryLaneEntry {
    /// Cell `network_id`.
    #[serde(with = "serde_hex_32")]
    pub network_id: [u8; 32],
    /// Human-readable lane name (e.g., `"Global-1"`).
    pub lane_name: String,
    /// `Active` (open for CSPRNG selection) or `Draining`.
    pub cell_mode: CellMode,
    /// Latest known `Roster_E` epoch index.
    pub latest_epoch_id: u32,
    /// Latest known `signed_roster_ts`.
    pub latest_roster_ts: u64,
    /// Up to 4 diverse operator HTTPS bootstrap URLs.
    pub bootstrap_urls: Vec<String>,
}

impl DirectoryLaneEntry {
    /// Validates lane metadata and bootstrap URLs.
    pub fn validate(&self) -> Result<(), HmnnWireError> {
        if self.lane_name.is_empty() || self.lane_name.len() > MAX_CELL_NAME_LEN {
            return Err(HmnnWireError::InvalidDirectory("invalid lane_name length"));
        }
        validate_canonical_str(&self.lane_name)?;
        if self.bootstrap_urls.is_empty() || self.bootstrap_urls.len() > 4 {
            return Err(HmnnWireError::InvalidDirectory(
                "bootstrap_urls must have 1..=4 entries",
            ));
        }
        for url in &self.bootstrap_urls {
            validate_canonical_str(url)?;
            if url.ends_with('/') || !is_valid_locator_url(url) {
                return Err(HmnnWireError::InvalidLocatorUrl);
            }
        }
        Ok(())
    }

    /// Encodes `DirectoryLaneEntry` into `writer`.
    pub fn encode_into(&self, writer: &mut Writer) -> Result<(), HmnnWireError> {
        self.validate()?;
        writer.write_fixed(&self.network_id);
        writer.write_str(&self.lane_name)?;
        writer.write_u8(self.cell_mode as u8);
        writer.write_u32(self.latest_epoch_id);
        writer.write_u64(self.latest_roster_ts);
        writer.write_u8(self.bootstrap_urls.len() as u8);
        for url in &self.bootstrap_urls {
            writer.write_str(url)?;
        }
        Ok(())
    }

    /// Decodes `DirectoryLaneEntry` from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        let network_id = reader.read_fixed::<32>()?;
        let lane_name = reader.read_str(MAX_CELL_NAME_LEN)?;
        let cell_mode = CellMode::from_u8(reader.read_u8()?)?;
        let latest_epoch_id = reader.read_u32()?;
        let latest_roster_ts = reader.read_u64()?;
        let url_count = usize::from(reader.read_u8()?);
        if url_count == 0 || url_count > 4 {
            return Err(HmnnWireError::InvalidDirectory(
                "bootstrap_urls count must be 1..=4",
            ));
        }
        let mut bootstrap_urls = Vec::with_capacity(url_count);
        for _ in 0..url_count {
            bootstrap_urls.push(reader.read_str(MAX_SERVER_URL_LEN)?);
        }
        let entry = Self {
            network_id,
            lane_name,
            cell_mode,
            latest_epoch_id,
            latest_roster_ts,
            bootstrap_urls,
        };
        entry.validate()?;
        Ok(entry)
    }
}

/// Compact `<= 64 KiB` signed federation directory (`SPEC.md` §4.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationDirectory {
    /// Protocol version (`1`).
    pub protocol_version: u16,
    /// Key suite (`1 = Ed25519`).
    pub key_suite: u8,
    /// Federation identifier.
    #[serde(with = "serde_hex_32")]
    pub federation_id: [u8; 32],
    /// Monotonic directory sequence number.
    pub dir_seq: u64,
    /// Unix UTC issuance timestamp.
    pub issued_at: u64,
    /// Unix UTC expiration timestamp.
    pub valid_until: u64,
    /// Allied cell entries (`70B` each).
    pub allied_cells: Vec<AlliedCellEntry>,
    /// Available lanes (`Active` lanes chosen strictly by CSPRNG on client).
    pub lanes: Vec<DirectoryLaneEntry>,
    /// Active endorsements.
    pub endorsements: Vec<EndorsementCert>,
    /// Endorsement revocations.
    pub revocations: Vec<EndorsementRevocation>,
    /// Verified server equivocation proofs (`ADR-10`).
    pub offender_proofs: Vec<HmnnEquivocationProof>,
    /// `>= Q` cold federation governance signatures.
    pub cold_quorum_sigs: QuorumSigBundle,
}

impl FederationDirectory {
    /// Looks up an `AlliedCellEntry` by `cell_id`.
    pub fn find_allied_cell(&self, cell_id: &[u8; 32]) -> Option<&AlliedCellEntry> {
        self.allied_cells.iter().find(|c| &c.cell_id == cell_id)
    }

    /// Encodes the body without `cold_quorum_sigs`.
    pub fn encode_body(&self) -> Result<Vec<u8>, HmnnWireError> {
        if self.protocol_version != HMNN_PROTOCOL_VERSION {
            return Err(HmnnWireError::UnsupportedVersion(self.protocol_version));
        }
        if self.key_suite != HMNN_KEY_SUITE_ED25519 {
            return Err(HmnnWireError::UnsupportedKeySuite(self.key_suite));
        }
        if self.valid_until <= self.issued_at {
            return Err(HmnnWireError::InvalidDirectory(
                "valid_until must be > issued_at",
            ));
        }
        let mut w = Writer::with_capacity(512);
        w.write_u16(self.protocol_version);
        w.write_u8(self.key_suite);
        w.write_fixed(&self.federation_id);
        w.write_u64(self.dir_seq);
        w.write_u64(self.issued_at);
        w.write_u64(self.valid_until);

        let cell_count = u16::try_from(self.allied_cells.len())
            .map_err(|_| HmnnWireError::InvalidDirectory("too many allied cells"))?;
        w.write_u16(cell_count);
        for c in &self.allied_cells {
            w.write_fixed(&c.to_bytes());
        }

        let lane_count = u16::try_from(self.lanes.len())
            .map_err(|_| HmnnWireError::InvalidDirectory("too many lanes"))?;
        w.write_u16(lane_count);
        for l in &self.lanes {
            l.encode_into(&mut w)?;
        }

        let end_count = u16::try_from(self.endorsements.len())
            .map_err(|_| HmnnWireError::InvalidDirectory("too many endorsements"))?;
        w.write_u16(end_count);
        for e in &self.endorsements {
            e.encode_into(&mut w)?;
        }

        let rev_count = u16::try_from(self.revocations.len())
            .map_err(|_| HmnnWireError::InvalidDirectory("too many revocations"))?;
        w.write_u16(rev_count);
        for r in &self.revocations {
            r.encode_into(&mut w)?;
        }

        let off_count = u16::try_from(self.offender_proofs.len())
            .map_err(|_| HmnnWireError::InvalidDirectory("too many offender proofs"))?;
        w.write_u16(off_count);
        for p in &self.offender_proofs {
            p.verify()?;
            p.encode_into(&mut w);
        }
        Ok(w.into_vec())
    }

    /// Computes `SHA-256(b"HUMOCO_FED_DIR_V1" || body)`.
    pub fn digest(&self) -> Result<[u8; 32], HmnnWireError> {
        let body = self.encode_body()?;
        let mut hasher = Sha256::new();
        hasher.update(HMNN_DIR_V1_DOMAIN);
        hasher.update(&body);
        Ok(hasher.finalize().into())
    }

    /// Serializes `FederationDirectory`, enforcing `<= 65_536` bytes (`MAX_DIRECTORY_BYTES`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, HmnnWireError> {
        let body = self.encode_body()?;
        let mut w = Writer::with_capacity(body.len() + 8 + self.cold_quorum_sigs.sigs.len() * 64);
        w.write_fixed(&body);
        self.cold_quorum_sigs.encode_into(&mut w)?;
        let out = w.into_vec();
        if out.len() > MAX_DIRECTORY_BYTES {
            return Err(HmnnWireError::InvalidDirectory(
                "FederationDirectory exceeds MAX_DIRECTORY_BYTES (64 KiB)",
            ));
        }
        Ok(out)
    }

    /// Strictly decodes `FederationDirectory`, enforcing `<= 65_536` bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        if bytes.len() > MAX_DIRECTORY_BYTES {
            return Err(HmnnWireError::InvalidDirectory(
                "FederationDirectory exceeds MAX_DIRECTORY_BYTES (64 KiB)",
            ));
        }
        let mut r = Reader::new(bytes);
        let protocol_version = r.read_u16()?;
        if protocol_version != HMNN_PROTOCOL_VERSION {
            return Err(HmnnWireError::UnsupportedVersion(protocol_version));
        }
        let key_suite = r.read_u8()?;
        if key_suite != HMNN_KEY_SUITE_ED25519 {
            return Err(HmnnWireError::UnsupportedKeySuite(key_suite));
        }
        let federation_id = r.read_fixed::<32>()?;
        let dir_seq = r.read_u64()?;
        let issued_at = r.read_u64()?;
        let valid_until = r.read_u64()?;
        if valid_until <= issued_at {
            return Err(HmnnWireError::InvalidDirectory(
                "valid_until must be > issued_at",
            ));
        }

        let cell_count = usize::from(r.read_u16()?);
        let mut allied_cells = Vec::with_capacity(cell_count);
        for _ in 0..cell_count {
            let chunk = r.read_fixed::<FED_CELL_ENTRY_LEN>()?;
            allied_cells.push(AlliedCellEntry::from_bytes(&chunk)?);
        }

        let lane_count = usize::from(r.read_u16()?);
        let mut lanes = Vec::with_capacity(lane_count);
        for _ in 0..lane_count {
            lanes.push(DirectoryLaneEntry::decode_from(&mut r)?);
        }

        let end_count = usize::from(r.read_u16()?);
        let mut endorsements = Vec::with_capacity(end_count);
        for _ in 0..end_count {
            endorsements.push(EndorsementCert::decode_from(&mut r)?);
        }

        let rev_count = usize::from(r.read_u16()?);
        let mut revocations = Vec::with_capacity(rev_count);
        for _ in 0..rev_count {
            revocations.push(EndorsementRevocation::decode_from(&mut r)?);
        }

        let off_count = usize::from(r.read_u16()?);
        let mut offender_proofs = Vec::with_capacity(off_count);
        for _ in 0..off_count {
            let p = HmnnEquivocationProof::decode_from(&mut r)?;
            p.verify()?;
            offender_proofs.push(p);
        }

        let cold_quorum_sigs = QuorumSigBundle::decode_from(&mut r)?;
        r.finish()?;
        Ok(Self {
            protocol_version,
            key_suite,
            federation_id,
            dir_seq,
            issued_at,
            valid_until,
            allied_cells,
            lanes,
            endorsements,
            revocations,
            offender_proofs,
            cold_quorum_sigs,
        })
    }

    /// Verifies directory signatures against `federation_gov_pubkeys`.
    pub fn verify(&self, federation_gov_pubkeys: &[[u8; 32]]) -> Result<(), HmnnWireError> {
        let digest = self.digest()?;
        self.cold_quorum_sigs.verify(federation_gov_pubkeys, &digest)
    }
}
