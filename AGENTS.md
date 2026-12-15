# HuMoCo Layer 2 (`human-money-node`) — Agent Context & Guardrails

> **Phase-2 Implementation Active (`2.0.0-alpha.1`, `NODE-005`):**
> - Built cleanly in `dev` per [`docs/SPEC.md`](docs/SPEC.md) and [`docs/HMNN_V2_BLUEPRINT.md`](docs/HMNN_V2_BLUEPRINT.md): unsharded `S = 1`, client-driven HTTP/2 over Port 443 (zero P2P QUIC gossip), `key_suite: u8` (`1 = Ed25519` + post-quantum reserve), `#![forbid(unsafe_code)]`, pure Rust on `humoco-proto`'s canonical `701B LockEntry` (`pow_nonce == 0`), `branch_allowance` 50/50 split inheritance, ROS-safe Ristretto255 blind `cell_stamp`s + `DelegationCert`, 3 volatile GCRA leaky buckets, and 3-step `EpochFrozenSnapshot`.
> - Never reintroduce the archived v1 BLAKE3 / `65,536`-shard / QUIC F2F-gossip / `PROVISIONAL` / PoW protocol (archived strictly in Git branch `v1-archive`).

## Language & Pre-Launch Policies
- **User / Maintainer chat:** Always reply in **German** (plain everyday explanation first).
- **Code, English docs & git commits:** Idiomatic **English** (canonical [`docs/HMNN_V2_BLUEPRINT.md`](docs/HMNN_V2_BLUEPRINT.md) stays German).
- **KISS & Zero-Compat:** Keep the codebase minimal, `#![forbid(unsafe_code)]`, and verify via DST + targeted `cargo mutants` + fuzzing per [`docs/HMNN_V2_BLUEPRINT.md`](docs/HMNN_V2_BLUEPRINT.md) §6.2.
