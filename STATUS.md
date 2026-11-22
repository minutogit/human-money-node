---
project: human-money-node
version: "0.1.3"
phase: "frozen"
health: "frozen"
last_updated: "2026-11-22"
blocks: []
blocked_by: []
priority_tasks:
  - id: "NODE-004"
    title: "Freeze human-money-node Architecture in Favor of humoco-sync LockChannel"
    status: "completed"
    priority: "high"
    depends_on: ["CORE-020", "APP-070"]
    description: "Marked `human-money-node` officially Frozen (`NODE-002` cancelled). All `human-money-core` and `human-money-app` Layer-2 clients migrated to voucher-pinned `humoco-sync` Sync-Lock Committees per `../docs/concepts/sync_double_spend_schutz_plan.md`. Existing simulation/daemon code and tests remain preserved on disk for architectural reference."
  - id: "NODE-003"
    title: "14/20 Unoccupied Live Proofs, 1-RTT Offline-Buyer Checkout & Signed MissingLocks Anchor"
    status: "completed"
    priority: "high"
    depends_on: ["NODE-001"]
    description: "Added 14/20 `LiveSlotOccupancy::Unoccupied` quorum signing on `/v1/verify-current` (and QUIC `LiveStateRequest` fallback), combined 1-RTT `POST /v1/checkout` endpoint for offline buyers, and `anchor_lock` attachment on `L2Verdict::MissingLocks`."
  - id: "NODE-001"
    title: "Core Integration (l2_gateway.rs to Node Ingress API)"
    status: "completed"
    priority: "high"
    depends_on: []
    description: "Integrated human-money-core client flow with human-money-node ingress API: aligned `hmc.rs` domain tag to canonical `HMC_TX_AUTH_V4_DOMAIN`, exposed 5s-cached public `GET /v1/regional-mesh-view`, delegated stateless PoW evaluation directly to canonical `humoco-proto`, and permitted past `created_at_ms` timestamps for offline spends and retries."
  - id: "NODE-002"
    title: "Multi-Node Testnet Deployment & Stress Testing"
    status: "cancelled"
    priority: "medium"
    depends_on: []
    description: "Cancelled due to ecosystem architecture pivot (`NODE-004`): double-spend protection now operates via `humoco-sync` LockChannel committees rather than a dedicated node mesh."
---

# Human Money Node — Status

## Current Focus
- **❄️ FROZEN FOR LAUNCH (`NODE-004`) — Strategic Worldwide Upgrade Path:** `human-money-node` is frozen for launch while online Layer-2 double-spend protection launches via voucher-pinned `LockCommittee` Sync-Locks on `humoco-sync` servers (see [`../docs/concepts/sync_double_spend_schutz_plan.md`](../docs/concepts/sync_double_spend_schutz_plan.md)).
- Rather than abandoned, HMNN is deliberately preserved as a mature **optional strategic upgrade path** for effortless **worldwide** double-spend protection if an independent operator base establishes itself later ([`../docs/adrs/001-layer2-anchor-extensibility-hmnn.md`](../docs/adrs/001-layer2-anchor-extensibility-hmnn.md)): a reactivated node network must adopt `humoco-proto`'s canonical 605-byte `LockEntry`, `CausalOutputProof`, and `LockReceipt` primitives over a distinct opaque `Voucher.layer2_anchor` domain tag.
- Existing code in `crates/humoco-sim-core` and `crates/humoco-node` remains intact on disk as architectural reference.

## Recent Milestones
- [x] **Phase 0**: Mathematical foundation & simulation core (70+ unit/integration tests)
- [x] **Phase 1**: Node scaffolding, CLI (`humoco init`, `keygen`, `run`), structured tracing
- [x] **Phase 2**: `redb` ACID storage engine, async RAM-to-disk flush & crash recovery
- [x] **Phase 3**: Quinn QUIC P2P transport & Dunbar gossip
- [x] **Phase 4**: Axum client ingress & PoS/Wallet lock API (< 5ms response time)
- [x] **Phase 5**: Unix domain control socket & observability
- [x] **Phase 6**: E2E cluster test suite & partition-resilience benchmarks
- [x] **Phase 7 (`NODE-001` & `NODE-003`)**: HMC v4 domain alignment, public regional mesh view, 14/20 `Unoccupied` live proofs, 1-RTT offline-buyer checkout & signed missing-locks anchor
