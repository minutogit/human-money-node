# HuMoCo Layer 2 (`human-money-node`) — Agent Context & Frozen Guardrails

> **❄️ FROZEN FOR LAUNCH (`NODE-004`) — STRATEGIC WORLDWIDE UPGRADE PATH (`ADR-001`):**
> - `human-money-node` (HMNN) is **frozen for launch**: online launch L2 uses voucher-pinned `humoco-sync` Sync-Lock committees via live [`../humoco-proto`](../humoco-proto).
> - HMNN is **deliberately preserved** (not abandoned) as a mature **optional strategic upgrade path** for effortless **worldwide** double-spend protection if enough independent operators emerge later ([`../docs/adrs/001-layer2-anchor-extensibility-hmnn.md`](../docs/adrs/001-layer2-anchor-extensibility-hmnn.md)). Any reactivation MUST adopt canonical `humoco-proto` `LockEntry`/`CausalOutputProof`/`LockReceipt` primitives over a distinct `Voucher.layer2_anchor` domain tag — NEVER re-attach its legacy BLAKE3 / `14/20` format to `human-money-core` or `human-money-app`.
> - **Read-Only Default Rule:** Treat this repository as read-only reference by default. Do **NOT** modify code, revive `NODE-002`, run `prompts/AUDIT_LOOP.md`, or run `scripts/sync-humoco-proto.sh --pull` unless the maintainer explicitly lifts `NODE-004` or approves an exception.

## Language & Pre-Launch Policies

- **User / Maintainer chat:** Always reply in **German**.
- **Code, Rustdoc (`///`), docs & git commits:** Idiomatic **English**.
- **Pre-Launch Zero Backwards Compatibility:** If explicitly reactivated before launch, make clean breaks (*Subtraction before Construction*, no `v1`/`v2` switches, fallback parsers, or migration shims; scope discipline on unrelated legacy code).

## Disambiguation: `crates/humoco-proto` vs. `../humoco-proto`

- `crates/humoco-proto` (`v0.1.0`, BLAKE3) is a **frozen vendored legacy snapshot** belonging solely to this workspace.
- [`../humoco-proto`](../humoco-proto) is the **live canonical Sync-Lock crate** (`SHA-256`, `LockCommittee`, `AnchorManifest`) used by `human-money-core`, `humoco-sync`, and `human-money-app`.

## Core Paradigm & Anti-Hallucination Guardrails

1. **NO Blockchain, 100% Blind Collision Lock Registry:** No blocks, global ledger, token staking, gas fees, balances, accounts, or user identities (`parent_lock -> child_lock` only). Legacy `L2LockEntry`/`L2Verdict` types reside locally in `crates/humoco-node/src/api/hmc.rs` (no longer in `human-money-core`).
2. **Smart Client, Dumb Server:** Clients custody L1 `ProofChain` vouchers (`human-money-core`); nodes perform `< 1 us` RAM collision checks + strict **Durable-before-Vote (`DEC-029`)** atomic `redb` commits (`< 20 ms` SLA) and purge locks at `root.valid_until + 30s`.
3. **Cryptographic Identity vs. Shard Tickets:** `NodePubKey` (Ed25519) anchors TLS and F2F trust; `HrwRoutingId = Argon2d(NodePubKey || Nonce || T0)` governs HRW sharding (`Score = BLAKE3(HrwRoutingId || Shard_ID)`) with a 24h incubation wall (ticket maturation, NOT a committee tenure).
4. **Deterministic Convergence & No Financial Deposits:** Resolve conflicts by confirmation class first (`class2 > class1 > class0`), then `min(H_canon)` tie-break (`DEC-064`/`DEC-022`), quarantining minority locks in `TABLE_PROVISIONAL_HMC_LOCKS`. Sub-quorum `N = 1..19` runs `PROVISIONAL` ($Q = \lfloor 2N/3 \rfloor + 1$); $N \ge 20$ runs `FINAL` `14/20` HRW shards. Equivocation slashing (`HUMOCO_V1_EQUIVOCATION`) bans `NodePubKey`, invalidates `HrwRoutingId`, and severs F2F edges — zero deposits/staking.
5. **2-Tier Network & Local Autonomy:**
   - *Tier 1 HTTP (`8080`):* Public client ingress (`POST /v1/lock`, `/v1/verify-current`, `/v1/checkout`, `/v1/status`, `/v1/regional-mesh-view`, `/v1/pow-challenge`, `/healthz`, etc.; `f2f_<hex>` tokens strictly separate from `NodePubKey`). `1-of-20` read randomization (`INV-0310`).
   - *Tier 2 QUIC (`9090`):* F2F-only gossip (hourly heartbeats + priority `EquivocationProof` — **locks are NEVER gossiped**); Shard-Direct RPC restricted to `known_network_nodes`; subjective per-edge tracking, first-party fraud evidence only, non-authoritative telemetry (`INV-1701`).
6. **4-Fold Epoch Disambiguation:** (a) 24h `HrwRoutingId` ticket incubation ≠ committee tenure; (b) `epoch_day` calendar slots ≠ shard epochs (quotas use continuous physical-time EMA); (c) hourly Dunbar heartbeats detect offline nodes (no 24h wait); (d) living-mesh committees have no predecessor baton-passing (`DEC-053`). Never hoard or chain old Quorum Certificates (`compute_shard_digest_at` syncs objective lock state only).

## Iron-Clad Engineering Rules (If Reactivated)

- `#![forbid(unsafe_code)]`: strictly safe stdlib parsing (`from_le_bytes`, `try_from`, `checked_*`), no `.unwrap()`/`.expect()` on untrusted input, no RAM guards across `redb` `.await`/disk I/O (`DEC-029`), no raw `SystemTime::now()` on consensus path (`P2pClock` median time).
- Idempotency & Collisions: identical `lock_id` → `200 OK`, diverging on same parent → `409 Conflict`, new → `201 Created`.
- Length-prefixed BLAKE3 tags (`HUMOCO_V1_*`), bounded streaming allocations (`<= 64 KiB` pre-alloc), stateless Hashcash (`HUMOCO_V1_POW_STATELESS`) before Ed25519/disk, real QUIC integration verification (`crates/humoco-node/tests/`).
- Canonical terminology: [`docs/TRANSLATION_GLOSSARY.md`](docs/TRANSLATION_GLOSSARY.md). Control socket defaults to `<data_dir>/humoco.sock`.

## Workspace Map & Reference Commands

```text
human-money-node/
├── Cargo.toml                 # Workspace manifest (4 member crates)
├── AGENTS.md                  # THIS FILE (Frozen context & guardrails)
├── STATUS.md / ROADMAP.md     # Status (Frozen NODE-004) & archived Phases 0–7 plan
├── crates/
│   ├── humoco-sim-core/       # Deterministic state machine, RamIndex, crypto, wire, quota
│   ├── humoco-node/           # Daemon: api, alert, cli, config, control, daemon, identity, ingress, miner, network, storage
│   ├── humoco-proto/          # Frozen legacy v0.1.0 BLAKE3 snapshot (NOT synced with ../humoco-proto)
│   └── clap_complete/         # Vendored shell-completion dependency
├── docs/                      # Specifications 00–20, 99, INVARIANT_REGISTRY.md & TRANSLATION_GLOSSARY.md
└── prompts/                   # Archived quality review loop (AUDIT_LOOP.md / AUDIT_STATE.md)
```

Read-only verification commands (if needed):
```bash
cargo test --workspace --lib
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```
