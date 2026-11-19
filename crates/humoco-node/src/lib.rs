//! **FROZEN (`NODE-004`):** Preserved as architectural reference; active Layer-2 uses `humoco-sync` Sync-Locks.
//! Future reactivation must converge onto `humoco-proto`'s canonical `LockEntry` / `CausalOutputProof` / `LockReceipt`
//! per `docs/adrs/001-layer2-anchor-extensibility-hmnn.md` rather than re-attaching the legacy BLAKE3 ingress.

#![forbid(unsafe_code)]

pub mod alert;
pub mod api;
pub mod cli;
pub mod config;
pub mod control;
pub mod daemon;
pub mod error;
pub mod identity;
pub mod ingress;
pub mod miner;
pub mod network;
pub mod storage;

pub use api::{
    build_router, collect_peer_attestations, prometheus_metrics, AppState, AttestationDto,
    ErrorResponse, HmcSyncRow, NodeStatusResponse, PeerAttestationQuery,
    PowChallengeResponse, SyncRequest, SyncResponse,
};
pub use cli::Cli;
pub use config::NodeConfig;
pub use control::{
    parse_account_tag, ControlClient, ControlRequest, ControlResponse, ControlServer, PeerStatusDto,
};
pub use daemon::{BoundAddrs, NodeDaemon, ShardReadinessManager, ShardStatus};
pub use error::NodeError;
pub use identity::NodeIdentity;
pub use ingress::{IngressError, IngressTier, PowEngine, PowError, TierController};
pub use miner::{compute_target_work, BackgroundMiner, MiningState};
pub use network::{
    read_frame, write_frame, BoxFuture, DefaultRequestHandler, NodeRequestHandler, PeerInfo,
    PeerManager, PeerStatus, QuicTransport, RequestHandler,
};
pub use storage::{DualTierEngine, FlushOp, PersistenceServiceClass, RedbStorage, StorageError};
