---
project: human-money-node
version: "2.0.0-blueprint"
phase: "frozen"
health: "frozen"
last_updated: "2026-12-12"
blocks: []
blocked_by: []
priority_tasks:
  - id: "NODE-004"
    title: "Freeze v1 Prototype & Reset Branch for HMNN v2+ Phase-2 Foundation"
    status: "completed"
    priority: "high"
    depends_on: ["CORE-020", "APP-070"]
    description: "Archived the legacy v1 (`65,536`-shard / QUIC F2F) prototype into `v1-archive` / `../human-money-node-v1-archive-2026-12-12.zip` and reset `dev` to a clean orphan foundation aligned with `../docs/plans/HMNN_V2_BLUEPRINT.md` and `../docs/adrs/001-layer2-anchor-extensibility-hmnn.md`."
  - id: "NODE-002"
    title: "Multi-Node Testnet Deployment & Stress Testing (Legacy v1)"
    status: "cancelled"
    priority: "medium"
    depends_on: []
    description: "Cancelled (`NODE-004`): v1 architecture superseded by `humoco-sync` Launch Sync-Locks and the Phase-2 HMNN v2+ blueprint."
---

# Human Money Node — Status

## Current Focus
- **❄️ FROZEN FOR LAUNCH (`NODE-004`) — Clean Phase-2 Foundation:** Online Layer-2 double-spend protection launches via static `humoco-sync` Sync-Locks (Phase 1) and federated `ADR-08`/`ADR-10` regional hubs (Phase 1.5).
- **Phase-2 Blueprint:** Any future implementation here MUST follow [`../docs/plans/HMNN_V2_BLUEPRINT.md`](../docs/plans/HMNN_V2_BLUEPRINT.md) and [`../docs/adrs/001-layer2-anchor-extensibility-hmnn.md`](../docs/adrs/001-layer2-anchor-extensibility-hmnn.md) (`S = 1`, pure HTTPS, `701B LockEntry` via `../humoco-proto`).
- **v1 Reference Archive:** Preserved in local branch `v1-archive` and `../human-money-node-v1-archive-2026-12-12.zip`.
