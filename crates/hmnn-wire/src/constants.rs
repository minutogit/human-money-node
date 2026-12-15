//! Normative HMNN v2+ protocol constants, domain-tag registry, and quorum formulas (`SPEC.md` §1.2–§1.4).

use crate::error::HmnnWireError;

/// Initial HMNN v2+ wire and protocol version.
pub const HMNN_PROTOCOL_VERSION: u16 = 1;

/// Cryptographic suite identifier `1`: Ed25519 (`ed25519_dalek::VerifyingKey::verify_strict`).
pub const HMNN_KEY_SUITE_ED25519: u8 = 1;

/// Hard committee ceiling (`N == K <= 64`, zero sub-sampling).
pub const MAX_CELL_OPERATORS: usize = 64;

/// Recommended minimum committee size for starter/friend cells (`Q = 3`, tolerates 1 fault).
pub const MIN_START_CELL_OPERATORS: usize = 4;

/// Recommended minimum committee size for production and automatic stranger-Green (`Q = 5`, tolerates 2 faults).
pub const MIN_PROD_CELL_OPERATORS: usize = 7;

/// Hard cap on membership churn per epoch (`churn_cap(K) = max(1, min(4, floor((K - 1) / 3)))`).
pub const MAX_CHURN_PER_EPOCH: usize = 4;

/// Public announcement notice window (7 days) before non-voluntary/non-equivocation removals.
pub const REMOVAL_NOTICE_WINDOW_SECS: u64 = 7 * 86_400;

/// Maximum validity span (180 days) of a signed `RosterCheckpoint`.
pub const ROSTER_MAX_VALIDITY_SECS: u64 = 180 * 86_400;

/// Deterministic top-of-hour `RosterHeartbeat` cadence (1 hour).
pub const HEARTBEAT_INTERVAL_SECS: u64 = 3_600;

/// Periodic `POST /v1/peer/pulse` cadence (15 minutes).
pub const PEER_PULSE_INTERVAL_SECS: u64 = 900;

/// Decoupled H4 write-fence timeout (`48h` without quorum heartbeat).
pub const ROSTER_STALL_TIMEOUT_SECS: u64 = 48 * 3_600;

/// Routine hot `EpochFrozenSnapshot` cadence (30 days).
pub const SNAPSHOT_EPOCH_INTERVAL_SECS: u64 = 30 * 86_400;

/// Step-2 delta reconciliation window (`60s`) before signing `EpochFrozenSnapshot`.
pub const FREEZE_CATCHUP_WINDOW_SECS: u64 = 60;

/// Live clock tolerance (`15m`) for heartbeats, stall checks, and `0-RTT` bounds.
pub const LIVE_CLOCK_SKEW_SECS: u64 = 900;

/// Envelope replay window (`±60s`) for `X-Hmnn-*` server-to-server HTTP headers.
pub const PEER_AUTH_CLOCK_SKEW_SECS: u64 = 60;

/// Nonce replay cache TTL (`120s`) for `X-Hmnn-Nonce`.
pub const PEER_NONCE_TTL_SECS: u64 = 120;

/// Extra safety margin (`1d`) added to `RETENTION_PURGE_GRACE_SECS` (`30d`) for physical purge.
pub const PURGE_CLOCK_SKEW_SECS: u64 = 86_400;

/// Maximum HMNN retention horizon in quarters (`44` = 11 years: 10y max voucher + 1y rounding/buffer).
pub const MAX_HMNN_RETENTION_QUARTERS: u16 = 44;

/// Minimum configurable cell-level retention cap in quarters.
pub const MIN_CELL_RETENTION_QUARTERS: u16 = 4;

/// Maximum local revocation/offender/roster age (`24h`) for offline `0-RTT` Green checkout.
pub const OFFLINE_ZERO_RTT_FRESHNESS_SECS: u64 = 86_400;

/// Mobile hedging / relay failover timeout (`400 ms`) before trying 2nd/3rd node.
pub const CLIENT_FAILOVER_TIMEOUT_MS: u64 = 400;

/// Maximum `LockEntry` items per `POST /v1/lock/quorum` or `POST /v1/lock` batch.
pub const MAX_BATCH_ENTRIES: usize = 32;

/// Server-enforced maximum L1 causal hop depth.
pub const MAX_PATH_DEPTH: u32 = 256;

/// Unified L1/L2 maximum splits per branch (`2^6 = 64` leaves).
pub const MAX_SPLITS_PER_PATH: u8 = 6;

/// Hard emergency cap on total entries under a single `anchor_id`.
pub const MAX_ENTRIES_PER_ANCHOR: u32 = 16_384;

/// Default `initial_allowance` at `depth == 0` (`128` total covered entries/states).
pub const DEFAULT_INITIAL_ALLOWANCE: u8 = 127;

/// Large `initial_allowance` option at `depth == 0` (`256` total covered entries/states).
pub const LARGE_INITIAL_ALLOWANCE: u8 = 255;

/// UTC quarter rollover grace (`7d`) for `T(q) = min(T(now_q), T(now_q - 1))`.
pub const QUARTER_GRACE_SECS: u64 = 7 * 86_400;

/// Previous UTC `epoch_month` grace window (`+7d`) for valid `cell_stamp`s.
pub const STAMP_PREV_MONTH_GRACE_SECS: u64 = 7 * 86_400;

/// Next UTC `epoch_month` clock tolerance (`+24h`) for valid `cell_stamp`s.
pub const STAMP_NEXT_MONTH_SKEW_SECS: u64 = 86_400;

/// Fixed binary length of `HmnnAnchorParams` (`32 + 32 + 2`).
pub const HMNN_ANCHOR_PARAMS_LEN: usize = 66;

/// Fixed binary length of `HmnnShardReceipt`.
pub const HMNN_SHARD_RECEIPT_LEN: usize = 176;

/// Fixed binary length of `HmnnEquivocationProof`.
pub const HMNN_EQUIVOCATION_PROOF_LEN: usize = 294;

/// Fixed packed binary length of `DelegationCert` (note: ~139B in plan summary; exact packed sum is 141B).
pub const DELEGATION_CERT_LEN: usize = 141;

/// Fixed binary length of `AlliedCellEntry` inside `FederationDirectory`.
pub const FED_CELL_ENTRY_LEN: usize = 70;

/// Fixed byte length of a ROS-safe 4-clause Blind Schnorr `cell_stamp` (`R' [32B] || s' [32B] || salt [32B]`).
pub const BLIND_SCHNORR_STAMP_LEN: usize = 96;

/// Hard cap on `DelegationCert.server_share_bps` (`2_500` = 25%).
pub const MAX_SERVER_SHARE_BPS: u16 = 2_500;

/// Default foreign partner-cell GCRA leaky bucket rate (units/day).
pub const Q_CELL_DAY: u64 = 5_000;

/// Default foreign partner-cell GCRA burst capacity (`2 * Q_CELL_DAY`).
pub const Q_CELL_BURST: u64 = 10_000;

/// Global foreign-postage GCRA leaky bucket ceiling (units/day).
pub const Q_GLOBAL_DAY: u64 = 50_000;

/// Global foreign-postage GCRA burst capacity (`2 * Q_GLOBAL_DAY`).
pub const Q_GLOBAL_BURST: u64 = 100_000;

/// Volatile LRU capacity for per-issuing-server GCRA sub-buckets.
pub const SUB_BUCKET_LRU_CAP: usize = 10_000;

/// Zero Proof-of-Work protocol-wide (`LockEntry.pow_nonce == 0`).
pub const HMNN_POW_BITS: u32 = 0;

/// Maximum raw payload per `GET /v1/snapshot/{epoch}` page (`48 KiB`).
pub const MAX_SNAPSHOT_PAGE_BYTES: usize = 49_152;

/// Maximum serialized size of `FederationDirectory` (`64 KiB`).
pub const MAX_DIRECTORY_BYTES: usize = 65_536;

/// Maximum byte length of a `CellGenesis.cell_name` or `DirectoryLaneEntry.lane_name`.
pub const MAX_CELL_NAME_LEN: usize = 64;

/// Number of fixed prefix buckets (`anchor_id[0]`) in `EpochFrozenSnapshot`.
pub const SNAPSHOT_BUCKET_COUNT: usize = 256;

/// 4-byte wire magic for `LockBatchRequest`.
pub const LOCK_BATCH_REQ_MAGIC: [u8; 4] = *b"HMLB";

/// 4-byte wire magic for `LockBatchResponse`.
pub const LOCK_BATCH_RESP_MAGIC: [u8; 4] = *b"HMLR";

/// 4-byte wire magic for `AnchorLocksResponse`.
pub const ANCHOR_LOCKS_MAGIC: [u8; 4] = *b"HMAL";

/// 4-byte wire magic for `DeltaPageResponse`.
pub const DELTA_PAGE_MAGIC: [u8; 4] = *b"HMDL";

/// 4-byte wire magic for `SnapshotPageResponse`.
pub const SNAPSHOT_PAGE_MAGIC: [u8; 4] = *b"HMSP";

/// Allowed `POSTAGE` stamp weight classes (`SPEC.md` §5.2).
pub const POSTAGE_WEIGHT_CLASSES: [u16; 4] = [4, 16, 64, 128];

/// Allowed `CREATE` stamp weight classes (`SPEC.md` §5.2).
pub const CREATE_WEIGHT_CLASSES: [u16; 4] = [128, 256, 512, 1024];

/// Epoch month base year (`(year - 2020) * 12 + (month - 1)`).
pub const EPOCH_MONTH_BASE_YEAR: u16 = 2020;

// --- Normative Domain-Tag Registry (`SPEC.md` §1.3) ---

/// Domain tag (`22B` with trailing NUL) for `anchor_id = SHA-256(tag || HmnnAnchorParams[66B])`.
pub const HMNN_ANCHOR_V1_DOMAIN: &[u8] = b"HUMOCO_HMNN_ANCHOR_V1\0";

/// Reserved domain tag (`22B` with trailing NUL) for post-quantum anchors.
pub const HMNN_ANCHOR_V2_DOMAIN: &[u8] = b"HUMOCO_HMNN_ANCHOR_V2\0";

/// Domain tag (`22B`) for `network_id = SHA-256(tag || CellGenesis_bytes_without_quorum_sigs)`.
pub const HMNN_GENESIS_V1_DOMAIN: &[u8] = b"HUMOCO_HMNN_GENESIS_V1";

/// Domain tag (`22B`) for `HmnnShardReceipt` signature preimage.
pub const HMNN_SHARD_RECEIPT_V1_DOMAIN: &[u8] = b"HUMOCO_HMNN_RECEIPT_V1";

/// Domain tag (`20B`) for canonical ordering / ID of `HmnnEquivocationProof`.
pub const HMNN_EQUIVOCATION_V1_DOMAIN: &[u8] = b"HUMOCO_HMNN_EQUIV_V1";

/// Domain tag (`21B`) for `RosterCheckpoint` signature preimage & `roster_hash`.
pub const HMNN_ROSTER_V1_DOMAIN: &[u8] = b"HUMOCO_HMNN_ROSTER_V1";

/// Domain tag (`17B`) for `RosterHeartbeat` deterministic top-of-hour digest.
pub const HMNN_HEARTBEAT_V1_DOMAIN: &[u8] = b"HUMOCO_HMNN_HB_V1";

/// Domain tag (`24B`) for `HotKeyRevocation` cold `gov_sk` signature.
pub const HMNN_HOT_REVOKE_V1_DOMAIN: &[u8] = b"HUMOCO_HOT_KEY_REVOKE_V1";

/// Domain tag (`22B`) for `SwapGovKey` signature preimage.
pub const HMNN_SWAP_GOV_V1_DOMAIN: &[u8] = b"HUMOCO_SWAP_GOV_KEY_V1";

/// Domain tag (`23B`) for cold-signed relocation text payload (`HUMOCO-LOCK-DELEGATE-V1`).
pub const HMNN_LOCK_DELEGATE_V1: &[u8] = b"HUMOCO-LOCK-DELEGATE-V1";

/// Domain tag (`14B`) for `DelegationCert` (`141B`) `root_stamp_sk` signature preimage.
pub const HMNN_CERT_V1_DOMAIN: &[u8] = b"HUMOCO_CERT_V1";

/// Domain tag (`21B`) for Ristretto255 attribute key tweak (`HashToScalar`).
pub const HMNN_STAMP_TWEAK_V1_DOMAIN: &[u8] = b"HUMOCO_STAMP_TWEAK_V1";

/// Domain tag (`21B`) for `bundle_root = SHA-256(tag || count: u8 || item_hash_1..k)`.
pub const HMNN_BUNDLE_ROOT_V1_DOMAIN: &[u8] = b"HUMOCO_BUNDLE_ROOT_V1";

/// Domain tag (`19B`) for blind message `H` (`SHA-256(tag || target_cell_id || ...)`).
pub const HMNN_STAMP_MSG_V1_DOMAIN: &[u8] = b"HUMOCO_STAMP_MSG_V1";

/// Domain tag (`19B`) for `EpochFrozenSnapshot` 2-part digest & `snapshot_root`.
pub const HMNN_SNAPSHOT_V1_DOMAIN: &[u8] = b"HUMOCO_HMNN_SNAP_V1";

/// Domain tag (`17B`) for shared Phase 1.5 + Phase 2 `2/3` endorsement & revocation signature.
pub const HMNN_ENDORSE_V1_DOMAIN: &[u8] = b"HUMOCO_ENDORSE_V1";

/// Domain tag (`17B`) for `FederationDirectory` root signature.
pub const HMNN_DIR_V1_DOMAIN: &[u8] = b"HUMOCO_FED_DIR_V1";

/// Domain tag (`19B`) for `X-Hmnn-*` proxy-safe server-to-server HTTP envelope signature.
pub const HMNN_PEER_HTTP_V1_DOMAIN: &[u8] = b"HUMOCO-HMNN-PEER-V1";

/// Internal domain tag for ROS-safe 4-clause Blind Schnorr challenge hashing.
pub const HMNN_CBS_CHAL_V1_DOMAIN: &[u8] = b"HUMOCO_CBS_CHAL_V1";

/// Computes the unified `2/3` quorum threshold `Q(N)` for `N in 1..=64` (`SPEC.md` §1.1).
pub fn quorum_threshold(n: usize) -> Result<usize, HmnnWireError> {
    if n == 0 || n > MAX_CELL_OPERATORS {
        return Err(HmnnWireError::InvalidCommitteeSize(n));
    }
    if n <= 2 {
        Ok(n)
    } else {
        Ok((2 * n) / 3 + 1)
    }
}

/// Computes the per-epoch membership churn cap `max(1, min(4, floor((K - 1) / 3)))` (`SPEC.md` §1.2).
pub fn churn_cap(prev_n: usize) -> Result<usize, HmnnWireError> {
    if prev_n == 0 || prev_n > MAX_CELL_OPERATORS {
        return Err(HmnnWireError::InvalidCommitteeSize(prev_n));
    }
    Ok(((prev_n - 1) / 3).clamp(1, MAX_CHURN_PER_EPOCH))
}
