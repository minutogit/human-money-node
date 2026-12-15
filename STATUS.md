---
project: human-money-node
version: "2.0.0-alpha.1"
phase: "phase-2-implementation"
health: "active"
last_updated: "2026-12-15"
blocks: []
blocked_by: []
priority_tasks:
  - id: "NODE-005"
    title: "Implement HMNN v2+ Cells & Federation Core, Blind Stamps, 7-Node DST & Core E2E"
    status: "completed"
    priority: "high"
    depends_on: ["NODE-004"]
    description: "Unfroze Phase-2 implementation (`NODE-004` freeze explicitly lifted 2026-12-15): implemented `#![forbid(unsafe_code)]` pure-Rust `humoco-node` (`redb`, HTTP/2 axum, `branch_allowance`, ROS-safe Ristretto255 blind `cell_stamp`, 3 GCRA leaky buckets, 3-step `EpochFrozenSnapshot`, 7-node DST, loopback TCP tests, and `human_money_core` <-> live `N=7` E2E tests) converging onto `humoco_proto::hmnn` + `701B LockEntry`."
  - id: "NODE-004"
    title: "Freeze v1 Prototype & Reset Branch for HMNN v2+ Phase-2 Foundation"
    status: "completed"
    priority: "high"
    depends_on: ["CORE-020", "APP-070"]
    description: "Archived the legacy v1 (`65,536`-shard / QUIC F2F) prototype into Git branch `v1-archive` and reset `dev` to a clean orphan foundation hosting the canonical `2.0.0-blueprint` Cells & Federation specification (`docs/HMNN_V2_BLUEPRINT.md`, aligned with HuMoCo Meta-Repo `ADR-001` and strict `N = 1` Launch Phase-1 boundary)."
  - id: "NODE-002"
    title: "Multi-Node Testnet Deployment & Stress Testing (Legacy v1)"
    status: "cancelled"
    priority: "medium"
    depends_on: []
    description: "Cancelled (`NODE-004`): v1 architecture superseded by `humoco-sync` Launch Sync-Locks (Phase 1 / 1.5) and the Phase-2 HMNN v2+ Cells & Federation blueprint."
---

# Human Money Node — Status

## Current Focus
- **Phase-2 Implementation Active (`2.0.0-alpha.1`, `NODE-005`):** Implementing the HMNN v2+ Cells & Federation protocol (`docs/SPEC.md`, `docs/HMNN_V2_BLUEPRINT.md`) including `branch_allowance` 50/50 inheritance, ROS-safe blind `cell_stamp` + `141B DelegationCert`, 3 GCRA leaky buckets (`0` PoW), 10 blind HTTP/2 notary routes + `POST /v1/stamp/issue`, `redb` kernel, 3-step `EpochFrozenSnapshot`, and 7-node DST.
- **Canonical Specifications:** [`docs/SPEC.md`](docs/SPEC.md) · [`docs/HMNN_V2_BLUEPRINT.md`](docs/HMNN_V2_BLUEPRINT.md) · [`docs/adrs/001-layer2-anchor-extensibility-hmnn.md`](../docs/adrs/001-layer2-anchor-extensibility-hmnn.md)
- **v1 Reference Archive:** Preserved strictly in Git branch `v1-archive`.
