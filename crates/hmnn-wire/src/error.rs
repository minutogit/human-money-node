//! Fail-closed wire parsing and verification error types for HMNN v2+.

use thiserror::Error;

/// Errors returned by HMNN v2+ binary codecs, cryptographic verifiers, and rule evaluators.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum HmnnWireError {
    /// Unexpected end of binary input while decoding.
    #[error("unexpected end of input")]
    UnexpectedEof,

    /// Unparsed trailing bytes remained after decoding a canonical message.
    #[error("trailing unparsed bytes ({0} remaining)")]
    TrailingBytes(usize),

    /// Invalid magic header bytes.
    #[error("invalid wire magic header")]
    InvalidMagic,

    /// Unsupported protocol or record version.
    #[error("unsupported protocol or wire version: {0}")]
    UnsupportedVersion(u16),

    /// Unsupported cryptographic key suite.
    #[error("unsupported key suite: {0}")]
    UnsupportedKeySuite(u8),

    /// Invalid canonical boolean or enum tag byte.
    #[error("invalid canonical tag/flag byte: {0}")]
    InvalidTag(u8),

    /// Invalid UTF-8 string or forbidden control/NUL byte.
    #[error("invalid or non-canonical UTF-8 string")]
    InvalidString,

    /// Invalid locator URL (`https://` or loopback `http://` required).
    #[error("invalid locator URL")]
    InvalidLocatorUrl,

    /// Committee size out of valid `1..=64` range.
    #[error("invalid committee size {0} (must be 1..=64)")]
    InvalidCommitteeSize(usize),

    /// Non-canonical `QuorumSigBundle` bitmap (unused high bits set, count mismatch, or below quorum).
    #[error("invalid quorum signature bundle: {0}")]
    InvalidQuorumBundle(&'static str),

    /// Ed25519 strict signature verification failed.
    #[error("invalid Ed25519 signature")]
    InvalidSignature,

    /// `LockEntry` wire decode or structural validation failed.
    #[error("invalid LockEntry: {0}")]
    InvalidLockEntry(&'static str),

    /// Proof-of-work nonce must be zero in HMNN v2+.
    #[error("non-zero pow_nonce ({0}) forbidden in HMNN v2+")]
    NonZeroPowNonce(u64),

    /// Retention quarter invalid, expired, or exceeds `MAX_HMNN_RETENTION_QUARTERS`.
    #[error("invalid retention quarter: {0}")]
    InvalidRetention(&'static str),

    /// Governance roster or transition rule violated.
    #[error("invalid roster transition: {0}")]
    InvalidRoster(&'static str),

    /// Heartbeat timestamp invalid, not top-of-hour, or outside clock/validity bounds.
    #[error("invalid roster heartbeat: {0}")]
    InvalidHeartbeat(&'static str),

    /// `FederationDirectory` exceeds `MAX_DIRECTORY_BYTES` or fails validation.
    #[error("invalid federation directory: {0}")]
    InvalidDirectory(&'static str),

    /// Invalid `EndorsementCert` or `EndorsementRevocation`.
    #[error("invalid endorsement: {0}")]
    InvalidEndorsement(&'static str),

    /// Invalid `HmnnEquivocationProof`.
    #[error("invalid equivocation proof: {0}")]
    InvalidEquivocationProof(&'static str),

    /// Invalid `branch_allowance`, `initial_allowance`, or split rule.
    #[error("invalid branch_allowance rule: {0}")]
    InvalidAllowance(&'static str),

    /// Invalid `DelegationCert`, `cell_stamp`, `epoch_month`, or `weight_class`.
    #[error("invalid cell stamp or delegation cert: {0}")]
    InvalidStamp(&'static str),

    /// Invalid `LockBatchRequest` / `DeltaPageResponse` / HTTP wire frame.
    #[error("invalid batch or wire frame: {0}")]
    InvalidBatch(&'static str),
}
