//! Normative HTTP error mapping (`SPEC.md` §6.6) for `humoco-node`.

use humoco_proto::hmnn::{HmnnErrorBody, HmnnWireError};
use thiserror::Error;

/// Unified server and engine error mapped deterministically to §6.6 HTTP status codes.
#[derive(Clone, Debug, Error)]
pub enum NodeError {
    /// `400 Bad Request` (`invalid_wire_format`)
    #[error("invalid wire format: {0}")]
    InvalidWireFormat(String),

    /// `403 Forbidden` (`unauthorized_peer`)
    #[error("unauthorized peer: {0}")]
    UnauthorizedPeer(String),

    /// `409 Conflict` (`slot_conflict`)
    #[error("slot conflict")]
    SlotConflict {
        /// Canonical lower `entry_hash` `LockEntry` bytes (`701B`).
        min_entry_hex: Option<String>,
        /// Canonical higher `entry_hash` `LockEntry` bytes (`701B`).
        max_entry_hex: Option<String>,
    },

    /// `409 Conflict` (`anchor_root_exists`)
    #[error("depth 0 root already exists for anchor_id")]
    AnchorRootExists,

    /// `409 Conflict` (`nonce_replay`)
    #[error("X-Hmnn-Nonce replay detected")]
    NonceReplay,

    /// `410 Gone` (`cell_draining`)
    #[error("cell is in Draining mode and rejects new depth 0 entries")]
    CellDraining,

    /// `422 Unprocessable` (`stamp_required`)
    #[error("blind cell_stamp attachment required")]
    StampRequired,

    /// `422 Unprocessable` (`postage_account_required`) — `branch_allowance == 0` without home/allied issuer access
    #[error(
        "voucher free transfer allowance exhausted; a federated cell account with POSTAGE stamps (weight {required_weight}) is required for cell {}",
        hex::encode(target_cell_id)
    )]
    PostageAccountRequired {
        /// Target cell network ID where POSTAGE stamps are required.
        target_cell_id: [u8; 32],
        /// Minimum POSTAGE weight class needed for this batch.
        required_weight: u16,
    },

    /// `422 Unprocessable` (`invalid_stamp`)
    #[error("invalid cell_stamp: {0}")]
    InvalidStamp(String),

    /// `422 Unprocessable` (`invalid_delegation_cert`)
    #[error("invalid DelegationCert: {0}")]
    InvalidDelegationCert(String),

    /// `422 Unprocessable` (`create_foreign_cell_forbidden`)
    #[error("CREATE stamps from foreign cells are forbidden")]
    CreateForeignCellForbidden,

    /// `422 Unprocessable` (`split_limit_exceeded`)
    #[error("path_split_count exceeds MAX_SPLITS_PER_PATH (6)")]
    SplitLimitExceeded,

    /// `422 Unprocessable` (`anchor_limit_exceeded`)
    #[error("anchor entry count exceeds MAX_ENTRIES_PER_ANCHOR (16384)")]
    AnchorLimitExceeded,

    /// `422 Unprocessable` (`invalid_signature`)
    #[error("invalid cryptographic signature: {0}")]
    InvalidSignature(String),

    /// `429 Too Many Requests` (`quota_exhausted`)
    #[error("foreign GCRA quota exhausted on bucket {bucket}")]
    QuotaExhausted {
        /// Retry delay in seconds (`Retry-After`).
        retry_after_secs: u64,
        /// Exhausted bucket identifier.
        bucket: &'static str,
    },

    /// `503 Service Unavailable` (`roster_stalled`)
    #[error("roster stalled beyond 48h write-fence")]
    RosterStalled,

    /// `503 Service Unavailable` (`self_freeze`)
    #[error("node latched in Self-Freeze due to VM rollback or storage corruption")]
    SelfFreeze,

    /// `500 Internal Server Error`
    #[error("storage or internal error: {0}")]
    Internal(String),
}

impl NodeError {
    /// Returns `(http_status_u16, HmnnErrorBody)` matching `SPEC.md` §6.6.
    pub fn to_http_parts(&self) -> (u16, HmnnErrorBody) {
        match self {
            Self::InvalidWireFormat(msg) => (
                400,
                HmnnErrorBody {
                    error: "invalid_wire_format".to_string(),
                    message: msg.clone(),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::UnauthorizedPeer(msg) => (
                403,
                HmnnErrorBody {
                    error: "unauthorized_peer".to_string(),
                    message: msg.clone(),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::SlotConflict {
                min_entry_hex,
                max_entry_hex,
            } => (
                409,
                HmnnErrorBody {
                    error: "slot_conflict".to_string(),
                    message: "competing LockEntry exists on slot".to_string(),
                    retry_after: None,
                    min_entry_hex: min_entry_hex.clone(),
                    max_entry_hex: max_entry_hex.clone(),
                },
            ),
            Self::AnchorRootExists => (
                409,
                HmnnErrorBody {
                    error: "anchor_root_exists".to_string(),
                    message: "max 1 depth == 0 entry allowed per anchor_id".to_string(),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::NonceReplay => (
                409,
                HmnnErrorBody {
                    error: "nonce_replay".to_string(),
                    message: "reused X-Hmnn-Nonce within 120s window".to_string(),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::CellDraining => (
                410,
                HmnnErrorBody {
                    error: "cell_draining".to_string(),
                    message: "cell is draining and rejects new depth 0 anchors".to_string(),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::StampRequired => (
                422,
                HmnnErrorBody {
                    error: "stamp_required".to_string(),
                    message: "valid StampAttachment required".to_string(),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::PostageAccountRequired {
                target_cell_id,
                required_weight,
            } => (
                422,
                HmnnErrorBody {
                    error: "postage_account_required".to_string(),
                    message: format!(
                        "voucher free transfer allowance exhausted; a federated cell account with POSTAGE stamps (weight {required_weight}) is required for cell {}",
                        hex::encode(target_cell_id)
                    ),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::InvalidStamp(msg) => (
                422,
                HmnnErrorBody {
                    error: "invalid_stamp".to_string(),
                    message: msg.clone(),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::InvalidDelegationCert(msg) => (
                422,
                HmnnErrorBody {
                    error: "invalid_delegation_cert".to_string(),
                    message: msg.clone(),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::CreateForeignCellForbidden => (
                422,
                HmnnErrorBody {
                    error: "create_foreign_cell_forbidden".to_string(),
                    message: "CREATE stamps must originate from the target home cell".to_string(),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::SplitLimitExceeded => (
                422,
                HmnnErrorBody {
                    error: "split_limit_exceeded".to_string(),
                    message: "branch exceeded MAX_SPLITS_PER_PATH (6)".to_string(),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::AnchorLimitExceeded => (
                422,
                HmnnErrorBody {
                    error: "anchor_limit_exceeded".to_string(),
                    message: "anchor exceeded MAX_ENTRIES_PER_ANCHOR (16384)".to_string(),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::InvalidSignature(msg) => (
                422,
                HmnnErrorBody {
                    error: "invalid_signature".to_string(),
                    message: msg.clone(),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::QuotaExhausted {
                retry_after_secs,
                bucket,
            } => (
                429,
                HmnnErrorBody {
                    error: "quota_exhausted".to_string(),
                    message: format!("foreign GCRA leaky bucket exhausted ({bucket})"),
                    retry_after: Some(*retry_after_secs),
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::RosterStalled => (
                503,
                HmnnErrorBody {
                    error: "roster_stalled".to_string(),
                    message: "quorum heartbeat stalled > 48h; read-only mode".to_string(),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::SelfFreeze => (
                503,
                HmnnErrorBody {
                    error: "self_freeze".to_string(),
                    message: "node frozen pending EpochFrozenSnapshot reconciliation".to_string(),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
            Self::Internal(msg) => (
                500,
                HmnnErrorBody {
                    error: "internal_error".to_string(),
                    message: msg.clone(),
                    retry_after: None,
                    min_entry_hex: None,
                    max_entry_hex: None,
                },
            ),
        }
    }

    /// Reconstructs a structured `NodeError` from an HTTP error status and `HmnnErrorBody` (`L1`).
    pub fn from_http_parts(status: u16, body: HmnnErrorBody, default_bucket: &'static str) -> Self {
        match (status, body.error.as_str()) {
            (400, _) => Self::InvalidWireFormat(body.message),
            (403, _) => Self::UnauthorizedPeer(body.message),
            (409, "anchor_root_exists") => Self::AnchorRootExists,
            (409, "nonce_replay") => Self::NonceReplay,
            (409, _) => Self::SlotConflict {
                min_entry_hex: body.min_entry_hex,
                max_entry_hex: body.max_entry_hex,
            },
            (410, _) => Self::CellDraining,
            (422, "stamp_required") => Self::StampRequired,
            (422, "invalid_delegation_cert") => Self::InvalidDelegationCert(body.message),
            (422, "create_foreign_cell_forbidden") => Self::CreateForeignCellForbidden,
            (422, "split_limit_exceeded") => Self::SplitLimitExceeded,
            (422, "anchor_limit_exceeded") => Self::AnchorLimitExceeded,
            (422, "invalid_signature") => Self::InvalidSignature(body.message),
            (422, _) => Self::InvalidStamp(body.message),
            (429, _) => Self::QuotaExhausted {
                retry_after_secs: body.retry_after.unwrap_or(1),
                bucket: default_bucket,
            },
            (503, "self_freeze") => Self::SelfFreeze,
            (503, _) => Self::RosterStalled,
            _ => Self::Internal(format!("HTTP {status}: {}", body.message)),
        }
    }
}

impl From<HmnnWireError> for NodeError {
    fn from(err: HmnnWireError) -> Self {
        match err {
            HmnnWireError::InvalidSignature => Self::InvalidSignature(err.to_string()),
            HmnnWireError::InvalidStamp(msg) => Self::InvalidStamp(msg.to_string()),
            other => Self::InvalidWireFormat(other.to_string()),
        }
    }
}
