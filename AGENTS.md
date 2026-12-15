# HuMoCo Layer 2 (`human-money-node`) — Agent Context & Guardrails

You are an Engineer on **Human Money Node (`human-money-node`, `HMNN v2+`)** — the Phase-2 **Notar-Netz** daemon (`crates/humoco-node/`), building cooperative notary cells and trust-based alliances on top of `humoco-proto`.

## North Star, Language & Pre-Launch Policies

- **HuMoCo Mission:** HuMoCo is a neutral, open everyday economic tool empowering people to cooperate directly without central authorities (*"Trust people, verify math"*). People freely create value promises and define their own voucher standards without central planning or fixed exchange rates; good reputation and trust reward ethical behavior.
- **User / Maintainer chat (Plain German first):** Always reply in **German**, leading with clear everyday explanations before technical identifiers. **Code, English docs & commits:** Idiomatic **English** (canonical [`docs/HMNN_V2_BLUEPRINT.md`](docs/HMNN_V2_BLUEPRINT.md) stays German).
- **Pre-Launch Zero-Compat & KISS:** Keep the codebase minimal and `#![forbid(unsafe_code)]`; make clean breaks (*Subtraction before Construction*) and never add legacy shims or speculative abstractions.

## Core Paradigm & Permanent Ecosystem Boundaries

- **Cooperative Notary Cells, NOT a Blockchain:** There is **NO** blockchain, **NO** global ledger, **NO** global transaction ordering/consensus, **NO** mining/staking, **NO** Proof-of-Work (`pow_nonce == 0`), **NO** protocol fee pools (`0 €` inter-cell clearing), and **100% blind** locking (nodes never see amounts, currencies, `voucher_id`, or PII).
- **Permanent L2 Coexistence (`ADR-001`):** Launch v1.0 focuses on Offline L1 (`human-money-core`) + single-server Online-Postfach (`humoco-sync`, `N = 1`). `human-money-node` (`2.0.0-alpha.1`, `NODE-005`) is active Phase-2 development that **coexists permanently** alongside `humoco-sync` — strictly separated per voucher (zero Rank-1/Rank-2 cross-backend fallback, zero live voucher migration).
- **Economic & Anti-Spam Incentives (`Typ A/B/C` & Multi-Alliance Openness):** Free `0 €` voucher creation always works on Offline L1 & `humoco-sync`; wanting stronger worldwide stranger-protection motivates groups/associations to form shared notary cells (non-profit Typ A, commercial Typ B, or private friend Typ C — low-cost or without Euro) and link them into multiple independent alliances (no single mandatory gatekeeper). Embedded `branch_allowance` (50/50 split) keeps `95–99 %` of transfers stamp-free; rare `1–5 %` `POSTAGE` uses ROS-safe Ristretto255 blind `cell_stamp`s + `141B DelegationCert` (`0 B` nullifier DB) guarded by 3 volatile GCRA leaky buckets and alliance reputation.
- **Canonical Wire Boundary (`../humoco-proto::hmnn`):** Never modify `701B LockEntry` or `humoco-sync` Sync-Locks, and never duplicate wire codecs locally — put canonical wire changes in `humoco-proto/src/hmnn/` first. Run unsharded `S = 1`, Port 443 HTTP/2 binary, 1-node cell entry relay (independent sibling verification), and 3-step `EpochFrozenSnapshot`. Never reintroduce the archived v1 BLAKE3 / `65,536`-shard / QUIC F2F-gossip / `PROVISIONAL` / PoW protocol (archived strictly in Git branch `v1-archive`).

## Authoritative Docs & Verification Gates

- **Specs & Status:** [`docs/SPEC.md`](docs/SPEC.md) · [`docs/HMNN_V2_BLUEPRINT.md`](docs/HMNN_V2_BLUEPRINT.md) · [`../docs/plans/HMNN_V2_ANTI_SPAM_AND_INCENTIVES_PLAN.md`](../docs/plans/HMNN_V2_ANTI_SPAM_AND_INCENTIVES_PLAN.md) · [`../docs/adrs/001-layer2-anchor-extensibility-hmnn.md`](../docs/adrs/001-layer2-anchor-extensibility-hmnn.md) · [`STATUS.md`](STATUS.md) (keep synced on milestones).
- **Gates:** `cargo fmt --all -- --check` · `chrt -i 0 ionice -c 3 cargo clippy -j 8 --all-targets --offline -- -D warnings` · `chrt -i 0 ionice -c 3 cargo nextest run --build-jobs 8 --test-threads 8 --offline --status-level fail` (incl. 7-node DST & fuzzing per Blueprint §6.2)
- **Test & Diff Integrity:** Follow `../.agents/skills/review/SKILL.md` Phase 2.B (`chrt -i 0 ionice -c 3 cargo mutants --in-place --baseline skip --profile mutants --file <src> --re "<fn>"` with checksum guard, or Revert-Red).
