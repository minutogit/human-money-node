# HuMoCo Layer 2 (`human-money-node`) — Agent Context & Frozen Guardrails

> **❄️ FROZEN PENDING PHASE-2 REACTIVATION (`NODE-004` / `ADR-001`):**
> - Do **NOT** implement HMNN v2 code here until the reactivation gate in [`../docs/adrs/001-layer2-anchor-extensibility-hmnn.md`](../docs/adrs/001-layer2-anchor-extensibility-hmnn.md) §5 is met.
> - When reactivated, build cleanly from scratch in `dev` per [`../docs/plans/HMNN_V2_BLUEPRINT.md`](../docs/plans/HMNN_V2_BLUEPRINT.md) (`S = 1`, client-driven HTTPS, `#![forbid(unsafe_code)]`, pure Rust on `../humoco-proto`'s `701B LockEntry`).
> - Never reintroduce the archived v1 BLAKE3 / `65,536`-shard / QUIC F2F-gossip protocol (archived in `v1-archive` and `../human-money-node-v1-archive-2026-12-12.zip`).

## Language & Pre-Launch Policies
- **User / Maintainer chat:** Always reply in **German** (plain everyday explanation first).
- **Code, docs & git commits:** Idiomatic **English**.
- **KISS & Zero-Compat:** Keep the codebase minimal, `#![forbid(unsafe_code)]`, and follow the 5-layer verification stack in `../docs/plans/HMNN_V2_BLUEPRINT.md` §6.2 upon reactivation.
