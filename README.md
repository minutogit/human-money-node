# Human Money Node (`HMNN v2+`) — Cells & Federation Blueprint

> **❄️ Project Status: Planning & Frozen Pending Phase-2 Reactivation (`NODE-004` / Meta-Repo `ADR-001`)**  
> No HMNN v2 runtime code is implemented yet. Layer-2 double-spend protection launches via static pubkey-pinned `humoco-sync` Sync-Locks (**Phase 1**) and federated regional hubs (**Phase 1.5**).

This `dev` branch hosts the standalone specification and clean Phase-2 foundation for the future **HMNN v2+ Cells & Federation Architecture** (`2.0.0-blueprint`).

---

## 3-Stage Evolution Roadmap

1. **Phase 1 (Launch `v1.0` — Live):** Static, pubkey-pinned `humoco-sync` Sync-Locks (**strictly `N = 1`** cooperative protection server per voucher, PHP >= 8.1 shared hosting + Rust daemon; zero committees/quorums/rotation).
2. **Phase 1.5 (Zero-Daemon Intermediate Step):** Mutual `ADR-08`/`ADR-10` hub endorsements between regional `humoco-sync` servers and `0-RTT` offline-POS Green via buyer-carried receipts (`32B` `recipient_nonce` in offline POS QR).
3. **Phase 2 (`HMNN v2+` Cells & Federation — This Repository):** Activated once real-world demand for borderless stranger-to-stranger checkout and an independent Rust operator base (`>= 10–25` operators per cell) exist. Simple Mode uses a seamless international default cell (*"Global-1"*), backed by open parallel cells and federations. Strictly **no Rank-1/Rank-2 cross-backend fallback** between Sync-Locks and a cell; Layer 1 + SST V5 remains ultimate truth above both.

---

## Architecture Overview: The 5 Building Blocks

* **A. Cell & Governance (`Roster_E`, Unified `2/3` BFT):**
  * Decentralized 32-byte `Cell-ID` (`network_id`, hash of genesis charter); unified `2/3` BFT rule from `N = 1` (`N >= 4` / `3/4` start minimum, `N >= 7` / `5/7` production & stranger-Green minimum, healthy target `10–25` operators, hard ceiling `<= 64`).
  * Bounded churn `max(1, min(4, floor((K - 1) / 3)))` with separate add/remove caps and public objection cooldown (bypassed for `EquivocationProof` or voluntary exits).
  * Strict separation of hot `lock_sk` and cold `gov_sk`: automatic hot-key `RosterHeartbeat` bounded by `roster_valid_until <= 180d`, instant cold-signed `HotKeyRevocation` (0 cooldown), `SwapGovKey`, `cell_mode` (`Active | Draining`), cold-signed `HUMOCO-LOCK-DELEGATE-V1` relocation mirrored by all `N` peers, and 3-wave staggered rollouts.
* **B. Data Plane & Operations (`S = 1`, Pure HTTPS):**
  * **Zero P2P QUIC mesh or gossip (0 changes in `humoco-sync`):** 100% HTTPS-only with a thin **1-node cell entry relay** (`POST /v1/lock/quorum` on top of `POST /v1/lock`: validates & stores locally first, serves cached `CommitQc` with 0 peer calls, single-flight fans out to `N - 1` `Roster_E` peers; mobile app hedges to a 2nd random node after ~400 ms, uses a distinct random entry node per voucher, and queries `2–3` random nodes in the background for revocations/rosters/directory).
  * `target_seq` per-peer-cursor HTTPS catch-up on intact restarts; external VM-rollback stamp (`(epoch_id, write_seq, signing_state_hash)`) verified against `>= Q - 1` peers on every restart (`Self-Freeze` on rollback); monthly/on-demand hot `SnapshotEpoch`; standalone `HmnnEquivocationProof` safety; `Tip-Only 0-RTT` offline checkout; `CSPRNG` parallel-cell selection beyond `~10–30 TB` / `300–1,000` sustained TPS; read-only `GET /v1/status` + ~50-LoC push alerts.
* **C. Access & Anti-Spam (`AccessPass` + Path-Split Counter):**
  * Client-key-bound `AccessPass` (`Friends` / `VIP`, `expires_at <= 30–90d`, mandatory `vip_quota_per_month`) supporting both subscription passes (`quota = 100..1,000`) and privacy batches (`quota = 1`) without ticket theft in transit.
  * Max. 1 `depth == 0` per `anchor_id`, hourly `Free` budget, `<= 18–20`-bit checkout PoW cap (`22–24` bits `depth == 0` only), integer Byte-Years + inclusive budget (`32–64` hops + `3` splits), and a per-path split counter (`6–8` splits/path + `16,384` emergency cap) reusing plaintext `hasChange` in the `701B LockEntry`.
* **D. Organic Trust & Federation (`FederationDirectory` + `2/3` Endorsements):**
  * Decentralized `< 10 KB` `2/3`-signed `FederationDirectory` (`GET /v1/directory`), served by every cell node (fetched from `2–3` random nodes in the background) and transferable via QR.
  * Vouchers always anchor strictly to their lock cell (never a federation). Cold-signed `2/3` endorsements (`target_min_epoch_id`, `target_min_n`, strictly decreasing `max_depth`, `EquivocationProof` overrides every endorsement; automatic stranger-Green restricted to `N >= 7` BFT cells).
* **E. Legal-Safe Economics (Outside Blind Core):**
  * **Model A (Association/Start Cells):** €0 inter-operator money flow; each association pays its own server and receives `1/N` monthly Byte-Year quota.
  * **Model B (Commercial World Cells):** Single commercial seller + fixed quarterly B2B hosting invoices (plus orderly `Draining` reserves & anti-freeloader checks).
  * **Model C (Individual Censorship-Resistant Cells):** Direct split wallet access packages (including HuMoCo vouchers).

---

## Wire, Crypto & Verification Baseline

* **Crypto & Post-Quantum Reserve:** `key_suite: u8` (`1 = Ed25519` today; future `2 = Hybrid Ed25519 + ML-DSA-44` in-place upgrade reserve on checkpoints, endorsements, and directory, plus `HUMOCO_HMNN_ANCHOR_V2\0` for future vouchers).
* **Canonical Wire Convergence:** Pure Rust, `#![forbid(unsafe_code)]`, `wasm32`-clean, adopting `humoco-proto`'s canonical `701B LockEntry` + B1 `CausalOutputProof` + `XChaCha20-Poly1305` AEAD additively in `humoco-proto/src/hmnn.rs` (zero byte changes to Layer 1 or Sync-Locks).
* **5-Layer Verification Stack (Mandatory at Reactivation):** Closed combinatorics & hardware physics → Calibrated TLA+ / exhaustive model checking (`calib_*` counterexamples) → Discrete-event simulation → Game theory & Sybil economics → Deterministic Simulation Testing (DST), `cargo mutants`, and fuzzing from day one.

---

## Documentation & Archive References

* **Canonical Blueprint (German):** [`docs/HMNN_V2_BLUEPRINT.md`](docs/HMNN_V2_BLUEPRINT.md)
* **Layer-2 Extensibility Contract:** HuMoCo Meta-Repo `docs/adrs/001-layer2-anchor-extensibility-hmnn.md`
* **Archived v1 Prototype (`65,536` HRW shards / QUIC F2F mesh):** Preserved strictly in Git branch `v1-archive` for historical reference. Do **not** reintroduce the archived v1 BLAKE3 / `14/20` wire format.
