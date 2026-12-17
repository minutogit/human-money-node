# Human Money Node (`humoco-node`, HMNN v2+)

**Version:** `2.0.0-alpha.1` · **Phase:** Active Phase-2 Implementation (`NODE-005`) · **Safety:** `#![forbid(unsafe_code)]` · **License:** `MIT OR Apache-2.0`

**Human Money Node** implements the **Notary Network (*Notar-Netz*)** — cooperative **notary cells with trust-based alliances** for worldwide, stranger-to-stranger double-spend protection in the **Human Money (HuMoCo)** ecosystem. It uses **zero blockchain, zero global consensus, zero Proof-of-Work, and `0 €` protocol clearing**, while remaining 100% blind to voucher contents.

> **Why Cooperate? (Permanent Coexistence with `humoco-sync`):**  
> Free `0 €` voucher creation and transfers always work on Offline Layer 1 (`human-money-core`) and Launch v1.0 [`humoco-sync`](https://github.com/Human-Money-Project/humoco-sync) (`N = 1` Online-Postfach). Groups, associations, or service providers who want stronger worldwide stranger-protection can form shared notary cells (**Typ A** non-profit, **Typ B** commercial, **Typ C** private friend) and link into multiple independent trust-based alliances — permanently coexisting with `humoco-sync` on equal footing, strictly separated per voucher.

---

## Core Architecture (`crates/humoco-node`)

Built directly on [`humoco-proto::hmnn`](https://github.com/Human-Money-Project/humoco-proto) and the canonical `701B LockEntry` + B1 `CausalOutputProof` wire format:

* **Pure HTTP/2 Blind Notary Cells (`S = 1` Entry Relay):** No P2P QUIC mesh or gossip. Clients talk over 1-RTT HTTPS (`10` blind HTTP/2 notary routes + `POST /v1/stamp/issue`); a single cell entry node fans out to `Roster_E` peers (`2/3` `CommitQc` quorum) with `redb` persistence and 3-step `EpochFrozenSnapshot` recovery.
* **`95–99%` Stamp-Free Everyday Transfers (`branch_allowance`):** Vouchers inherit `branch_allowance` via 50/50 split inheritance plus `T(q)` 7-day grace, keeping almost all everyday payments globally stamp-free without per-transaction friction.
* **Blind `cell_stamp` & `0` PoW (`1–5%` Minting/Postage):** Rare `POSTAGE` (`M == 0`) minting or quota resets use ROS-safe 4-clause Ristretto255 Blind Schnorr `cell_stamp`s + `141B DelegationCert`s, bounded by **3 volatile GCRA leaky buckets**, per-partner daily caps, and alliance reputation (free-riders are handled socially, with zero Proof-of-Work).
* **Trust-Based Alliances & Post-Quantum Reserve:** Decentralized `< 10 KB` `FederationDirectory` endorsements and `key_suite: u8` reserve for future hybrid PQ upgrades.

---

## Crate Layout (`crates/humoco-node/src/`)

```text
human-money-node/
├── Cargo.toml                         # Workspace referencing crates/humoco-node
├── crates/humoco-node/
│   ├── Cargo.toml                     # humoco-node v2.0.0-alpha.1 (links ../../humoco-proto)
│   └── src/
│       ├── lib.rs & main.rs           # Crate root & CLI entry point
│       ├── http_api.rs                # 10 blind HTTP/2 notary routes + /v1/stamp/issue
│       ├── relay.rs & client.rs       # S = 1 entry relay fan-out & HTTP/2 client
│       ├── engine.rs                  # Quorum commit, epoch, roster & snapshot state machine
│       ├── stamp_issuer.rs            # ROS-safe Ristretto255 Blind Schnorr issuer
│       ├── gcra.rs                    # 3 volatile GCRA leaky buckets (0 PoW)
│       ├── storage.rs                 # redb kernel & 256-bucket EpochFrozenSnapshot
│       ├── clock.rs & error.rs        # Deterministic clock abstraction & typed errors
│       └── ...                        # Verified by 7-node DST & human_money_core E2E tests
└── docs/
    ├── SPEC.md                        # Canonical HMNN v2+ implementation specification
    └── HMNN_V2_BLUEPRINT.md           # Architectural design blueprint (German)
```

---

## Getting Started & Verification

`humoco-node` links sibling [`humoco-proto`](https://github.com/Human-Money-Project/humoco-proto) (and [`human-money-core`](https://github.com/Human-Money-Project/human-money-core) for E2E dev-tests) via relative path:

```bash
git clone https://github.com/Human-Money-Project/humoco-proto.git
git clone https://github.com/Human-Money-Project/human-money-core.git
git clone https://github.com/Human-Money-Project/human-money-node.git
cd human-money-node

cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

---

## Documentation & Archive References

* **Implementation Specification:** [`docs/SPEC.md`](docs/SPEC.md)
* **Architecture Blueprint (DE):** [`docs/HMNN_V2_BLUEPRINT.md`](docs/HMNN_V2_BLUEPRINT.md)
* **Project Status:** [`STATUS.md`](STATUS.md) (`NODE-005`)
* **Ecosystem Peers:** [`human-money-app`](https://github.com/Human-Money-Project/human-money-app) · [`human-money-core`](https://github.com/Human-Money-Project/human-money-core) · [`humoco-proto`](https://github.com/Human-Money-Project/humoco-proto) · [`humoco-sync`](https://github.com/Human-Money-Project/humoco-sync) · [`humoco-web-of-trust`](https://github.com/Human-Money-Project/humoco-web-of-trust)
* **Archived v1 Prototype (`65,536` HRW shards / QUIC F2F mesh):** Preserved strictly on Git branch `v1-archive` for historical reference. Do **not** reintroduce the archived v1 BLAKE3 / `14/20` wire format.

## License

Dual-licensed under **MIT OR Apache-2.0** (see `crates/humoco-node/Cargo.toml` and `LICENSE`).
