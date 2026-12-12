# HuMoCo Layer 2 (`human-money-node`) — Agent Context & Frozen Guardrails

> **❄️ FROZEN PENDING PHASE-2 REACTIVATION (`NODE-004` / Meta-Repo `ADR-001`):**
> - Do **NOT** implement HMNN v2 code here until the reactivation gate in HuMoCo Meta-Repo `docs/adrs/001-layer2-anchor-extensibility-hmnn.md` §5 is met.
> - When reactivated, build cleanly from scratch in `dev` (`2.0.0-blueprint`) per [`docs/HMNN_V2_BLUEPRINT.md`](docs/HMNN_V2_BLUEPRINT.md): unsharded `S = 1`, client-driven HTTPS (zero P2P QUIC gossip), `key_suite: u8` (`1 = Ed25519` + post-quantum reserve), `#![forbid(unsafe_code)]`, pure Rust on `humoco-proto`'s canonical `701B LockEntry`.
> - Never reintroduce the archived v1 BLAKE3 / `65,536`-shard / QUIC F2F-gossip protocol (archived strictly in Git branch `v1-archive`).

## Language & Pre-Launch Policies
- **User / Maintainer chat:** Always reply in **German** (plain everyday explanation first).
- **Code, English docs & git commits:** Idiomatic **English** (canonical [`docs/HMNN_V2_BLUEPRINT.md`](docs/HMNN_V2_BLUEPRINT.md) stays German).
- **KISS & Zero-Compat:** Keep the codebase minimal, `#![forbid(unsafe_code)]`, and follow the mandatory 5-layer verification stack in [`docs/HMNN_V2_BLUEPRINT.md`](docs/HMNN_V2_BLUEPRINT.md) §6.2 upon reactivation.
