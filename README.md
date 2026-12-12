# Human Money Node (`HMNN v2+`) — Clean Phase-2 Foundation

> **❄️ Project Status: Frozen Pending Phase-2 Reactivation (`NODE-004`)**  
> Layer-2 double-spend protection launches via static pubkey-pinned `humoco-sync` Sync-Locks (**Phase 1**) and federated `ADR-08`/`ADR-10` regional hubs (**Phase 1.5**).

This `dev` branch starts cleanly from commit #1 for the future **HMNN v2+ Cells & Federation Architecture** (`S = 1`, pure HTTPS, `Ed25519`-only, `humoco-proto`'s canonical `701B LockEntry` kernel):

- **Target Blueprint:** [`../docs/plans/HMNN_V2_BLUEPRINT.md`](../docs/plans/HMNN_V2_BLUEPRINT.md)
- **Layer-2 Extensibility Contract:** [`../docs/adrs/001-layer2-anchor-extensibility-hmnn.md`](../docs/adrs/001-layer2-anchor-extensibility-hmnn.md)
- **Archived v1 Prototype (`65,536` HRW shards / QUIC F2F mesh):** Preserved locally in branch `v1-archive` and in the meta-repository archive `../human-money-node-v1-archive-2026-12-12.zip`. Do **not** reintroduce the frozen v1 BLAKE3 / `14/20` wire format.
