---
project: human-money-node
version: "2.0.0-blueprint"
phase: "frozen"
health: "frozen"
last_updated: "2026-12-14"
blocks: []
blocked_by: []
priority_tasks:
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
- **❄️ FROZEN FOR LAUNCH (`NODE-004`) — Clean Phase-2 Foundation (`2.0.0-blueprint`):** Online Layer-2 double-spend protection launches via static `humoco-sync` Sync-Locks (Phase 1) and federated `ADR-08`/`ADR-10` regional hubs (Phase 1.5).
- **Canonical Blueprint:** [`docs/HMNN_V2_BLUEPRINT.md`](docs/HMNN_V2_BLUEPRINT.md) (Cells & Federation model, aligned with HuMoCo Meta-Repo `docs/adrs/001-layer2-anchor-extensibility-hmnn.md`): unsharded `S = 1`, pure client-driven HTTPS (zero P2P QUIC gossip), `key_suite: u8` (`1 = Ed25519` + post-quantum reserve), and canonical `701B LockEntry` wire adoption via `humoco-proto`.
- **v1 Reference Archive:** Preserved strictly in Git branch `v1-archive`.
