# HuMoCo Human Money Node Protocol Specification (`HMNN v2+` / `2.0.0-alpha.1`)

> **Status:** Normative Phase-2 Technical Specification (active Phase-2 implementation under `NODE-005` / `PROTO-012` per HuMoCo Meta-Repo [`ADR-001`](../../docs/adrs/001-layer2-anchor-extensibility-hmnn.md); coexisting permanently alongside Launch `v1.0` `humoco-sync` `N = 1`).  
> **Companion Documents:** [`HMNN_V2_BLUEPRINT.md`](HMNN_V2_BLUEPRINT.md) (German architecture & verification dossier) · [`ADR-001`](../../docs/adrs/001-layer2-anchor-extensibility-hmnn.md) (Layer-2 anchor extensibility contract).  
> **Scope Boundary:** Layer 1 (`Voucher.layer2_anchor`), static `N = 1` `humoco-sync` Sync-Locks (`humoco-sync/SPEC.md`), and `humoco-proto`'s canonical `701B LockEntry` remain **100 % byte-identical**. All HMNN v2+ wire types live additively in `humoco-proto/src/hmnn/` under `#![forbid(unsafe_code)]`, pure Rust, and `wasm32-unknown-unknown` portability.

---

## 1. Global Encoding Rules, Fail-Closed Limits, Domain-Tag Registry & Quorum Signatures

### 1.1 Canonical Encoding & Fail-Closed Parsing Rules

1. **Integer Endianness:** Every fixed-width binary integer (`u8`, `u16`, `u32`, `u64`, `i64`) MUST be serialized in **little-endian** byte order (`to_le_bytes()`), matching `humoco-proto/src/causal.rs` and `crypto.rs`.
2. **Length-Prefixed Variable Fields:**
   - Binary variable byte slices (`bytes`) are encoded as `len: u16 LE || raw_bytes` (or `u32 LE` where explicitly specified for pages/batches).
   - Binary UTF-8 strings (`str`) are encoded as `len: u16 LE || utf8_bytes`, validated as valid UTF-8 with no NUL bytes (`\0`) or ASCII control characters (`0x00..=0x1F`, `0x7F`).
   - Trailing unparsed bytes or non-canonical booleans/tags (`flag > 1`, unknown enum discriminants, non-zero padding) MUST fail closed with `400 Bad Request` / `DecodeError`.
3. **Hex & Base64url Text Encodings (JSON / Headers):**
   - Fixed 32-byte hashes/pubkeys and 64-byte signatures in JSON or HTTP headers use **lowercase hexadecimal** (`64` or `128` hex chars).
   - Binary HTTP bodies (`application/octet-stream`) carry raw packed binary bytes (zero Base64/JSON wrapping on the hot path).
4. **Locator URL Policy (`is_valid_locator_url`):**
   - Matches `humoco-proto/src/crypto.rs`: `1..=2048` bytes (`MAX_SERVER_URL_LEN`), `https://` with non-empty host (or `http://` strictly for loopback hosts `127.0.0.1`, `localhost`, `[::1]`), zero whitespace, zero control chars, and zero embedded credentials (`@`).
5. **Cryptographic Primitives (`key_suite: u8`):**
   - `key_suite = 1` (**Ed25519**): 32-byte verifying key, 64-byte signature, verified strictly via `ed25519_dalek::VerifyingKey::verify_strict` (cofactorless strict validation rejecting small-order/non-canonical signatures).
   - `key_suite = 2..=255` (Post-Quantum Reserve): e.g., `2 = Hybrid Ed25519 + ML-DSA-44` reserved on `RosterCheckpoint`, `EndorsementCert`, and `FederationDirectory`. Unrecognized `key_suite` values MUST fail closed unless explicitly negotiated via `protocol_version` and `HUMOCO_HMNN_ANCHOR_V2\0`.
   - Hashing uses **SHA-256** (`sha2::Sha256`) for all HMNN v2 digests (`BLAKE3` from archived `v1-archive` is strictly forbidden; Proof-of-Work is **`0`**, `LockEntry.pow_nonce == 0`).
6. **Unified `2/3` Quorum Threshold Formula:**
   - For active committee size $N \in [1, 64]$ ($K == N$, zero sub-sampling $d = 0$):
     $$Q(N) = \begin{cases} N & \text{if } N \le 2 \\ \lfloor 2N / 3 \rfloor + 1 & \text{if } N \ge 3 \end{cases}$$
   - Common examples: `(1 -> 1)`, `(2 -> 2)`, `(3 -> 3)`, `(4 -> 3)` start minimum, `(5 -> 4)`, `(7 -> 5)` production & stranger-Green minimum, `(10 -> 7)`, `(20 -> 14)`, `(64 -> 43)` hard ceiling.

### 1.2 Normative Protocol Constants

| Constant | Value | Meaning |
|---|---:|---|
| `HMNN_PROTOCOL_VERSION` | `1` | Initial HMNN v2+ wire/protocol version |
| `MAX_CELL_OPERATORS` | `64` | Hard committee cap (`N == K <= 64`) |
| `MIN_START_CELL_OPERATORS` | `4` | Recommended start minimum (`Q = 3`, tolerates 1 fault) |
| `MIN_PROD_CELL_OPERATORS` | `7` | Production & automatic stranger-Green minimum (`Q = 5`, tolerates 2 faults) |
| `MAX_CHURN_PER_EPOCH` | `4` | `churn_cap(K) = max(1, min(4, floor((K - 1) / 3)))` |
| `REMOVAL_NOTICE_WINDOW_SECS` | `604_800` (`7d`) | Public announcement notice before non-equivocation/non-voluntary removal (`0s` on `HmnnEquivocationProof` or voluntary exit) |
| `ROSTER_MAX_VALIDITY_SECS` | `15_552_000` (`180d`) | Hard ceiling `roster_valid_until <= issued_at + 180d` |
| `HEARTBEAT_INTERVAL_SECS` | `3_600` (`1h`) | Deterministic top-of-hour `RosterHeartbeat` cadence (`floor(now / 3600) * 3600`) |
| `PEER_PULSE_INTERVAL_SECS` | `900` (`15m`) | Periodic `POST /v1/peer/pulse` cadence (plus immediate push on events) |
| `ROSTER_STALL_TIMEOUT_SECS` | `172_800` (`48h`) | Decoupled H4 write-fence (`local_utc > signed_roster_ts + 48h + 15m` → `HTTP 503`) |
| `SNAPSHOT_EPOCH_INTERVAL_SECS` | `2_592_000` (`30d`) | Routine hot `EpochFrozenSnapshot` cadence (also runnable on-demand) |
| `FREEZE_CATCHUP_WINDOW_SECS` | `60` | Step-2 delta reconciliation window before signing `EpochFrozenSnapshot` |
| `LIVE_CLOCK_SKEW_SECS` | `900` (`15m`) | Clock tolerance for live heartbeats, stall checks & `0-RTT` bounds |
| `PEER_AUTH_CLOCK_SKEW_SECS` | `60` (`±60s`) | Envelope replay window for `X-Hmnn-*` server-to-server headers (nonce TTL `120s`) |
| `PURGE_CLOCK_SKEW_SECS` | `86_400` (`1d`) | Extra safety margin added to `RETENTION_PURGE_GRACE_SECS` (`30d`) for physical purge |
| `RETENTION_PURGE_GRACE_SECS` | `2_592_000` (`30d`) | Reused from `humoco-proto/src/retention.rs` (`quarter_end + 30d + 1d`) |
| `MAX_HMNN_RETENTION_QUARTERS` | `44` (`11y`) | `retain_until_quarter <= current_quarter + 44` (10y max voucher + 1y rounding/buffer) |
| `OFFLINE_ZERO_RTT_FRESHNESS_SECS` | `86_400` (`24h`) | Max local revocation/offender/roster age for offline `0-RTT` Green checkout |
| `CLIENT_FAILOVER_TIMEOUT_MS` | `400` | Mobile hedging / failover timeout before trying 2nd/3rd node |
| `MAX_BATCH_ENTRIES` | `32` | Max `LockEntry` items per `POST /v1/lock/quorum` or `POST /v1/lock` (`== MAX_VOUCHERS_PER_BUNDLE`) |
| `MAX_PATH_DEPTH` | `256` | Server-enforced max L1 causal hop depth |
| `MAX_SPLITS_PER_PATH` | `6` | Unified L1/L2 max splits per branch (`2^6 = 64` leaves; no extra split PoW) |
| `MAX_ENTRIES_PER_ANCHOR` | `16_384` | Hard emergency cap on total entries under one `anchor_id` |
| `DEFAULT_INITIAL_ALLOWANCE` | `127` | Default `initial_allowance` at `depth == 0` (`128` covered entries/states via `branch_allowance`) |
| `LARGE_INITIAL_ALLOWANCE` | `255` | Large `initial_allowance` option at `depth == 0` (`256` covered entries/states) |
| `QUARTER_GRACE_SECS` | `604_800` (`7d`) | Monotonic `T(q)` quarter-rollover reference (`T_raw(now_q)` identically matches `min(T_raw(now_q), T_raw(now_q - 1))`) |
| `STAMP_PREV_MONTH_GRACE_SECS` | `604_800` (`7d`) | Previous UTC `epoch_month` grace window for valid `cell_stamp`s |
| `STAMP_NEXT_MONTH_SKEW_SECS` | `86_400` (`24h`) | Next UTC `epoch_month` clock tolerance for valid `cell_stamp`s |
| `DELEGATION_CERT_LEN` | `141` | Fixed binary length of signed `DelegationCert` (packed LE) |
| `FED_CELL_ENTRY_LEN` | `70` | Fixed binary length of `AlliedCellEntry` in `FederationDirectory` |
| `MAX_SERVER_SHARE_BPS` | `2_500` (`25 %`) | Hard cap on `DelegationCert.server_share_bps` per issuing server |
| `Q_CELL_DAY` | `5_000` | Default foreign partner-cell GCRA leaky bucket rate (units/day; burst `10_000`) |
| `Q_GLOBAL_DAY` | `50_000` | Global foreign-postage GCRA leaky bucket ceiling (units/day; burst `100_000`) |
| `SUB_BUCKET_LRU_CAP` | `10_000` | Volatile LRU capacity for per-issuing-server GCRA sub-buckets (`~160 KB` RAM) |
| `HMNN_POW_BITS` | `0` | **Zero Proof-of-Work** protocol-wide (`LockEntry.pow_nonce == 0`) |
| `MAX_SNAPSHOT_PAGE_BYTES` | `49_152` (`48 KiB`) | Max raw payload per `GET /v1/snapshot/{epoch}` page |
| `MAX_DIRECTORY_BYTES` | `65_536` (`64 KiB`) | Max serialized size of `FederationDirectory` (fits `500 × 70B = 35 KB` cells + lanes/endorsements) |

### 1.3 Domain-Tag Registry

#### Reused verbatim from `humoco-proto/src/crypto.rs` & `causal.rs`

| Domain Tag | Exact Bytes | Usage |
|---|---|---|
| `SYNC_SLOT_DOMAIN` | `b"HUMOCO_SYNC_SLOT_V1"` (`19B`) | `slot = SHA-256(tag \|\| anchor_id \|\| ds_tag)` |
| `ROOT_MIG_AUTH_DOMAIN` | `b"HUMOCO_ROOT_MIG_AUTH_V1"` (`23B`) | `depth == 0` `root_mig_sig` digest (`anchor_id \|\| root_slot \|\| genesis_pubkey`) |
| `CAUSAL_OUTPUT_DOMAIN` | `b"HUMOCO_CAUSAL_OUTPUT_V1"` (`23B`) | `CausalOutputProof` B1 digest (`285B`) |
| `LOCK_ENTRY_DOMAIN` | `b"HUMOCO_LOCK_ENTRY_V1"` (`20B`) | `entry_hash = SHA-256(tag \|\| wire_bytes[0..693])` |

#### New HMNN v2+ Domain Tags (`humoco-proto/src/hmnn/`)

| Constant | Exact Bytes | Signed / Hashed Input |
|---|---|---|
| `HMNN_ANCHOR_V1_DOMAIN` | `b"HUMOCO_HMNN_ANCHOR_V1\0"` (`22B`) | `anchor_id = SHA-256(tag \|\| HmnnAnchorParams[66B])` |
| `HMNN_ANCHOR_V2_DOMAIN` | `b"HUMOCO_HMNN_ANCHOR_V2\0"` (`22B`) | Post-quantum anchor domain reserve (2030s) |
| `HMNN_GENESIS_V1_DOMAIN` | `b"HUMOCO_HMNN_GENESIS_V1"` (`22B`) | `network_id = SHA-256(tag \|\| CellGenesis canonical bytes)` |
| `HMNN_SHARD_RECEIPT_V1_DOMAIN` | `b"HUMOCO_HMNN_RECEIPT_V1"` (`22B`) | `HmnnShardReceipt` signature preimage |
| `HMNN_EQUIVOCATION_V1_DOMAIN` | `b"HUMOCO_HMNN_EQUIV_V1"` (`20B`) | Canonical ordering / ID of `HmnnEquivocationProof` |
| `HMNN_ROSTER_V1_DOMAIN` | `b"HUMOCO_HMNN_ROSTER_V1"` (`21B`) | `RosterCheckpoint` signature preimage & `roster_hash` |
| `HMNN_HEARTBEAT_V1_DOMAIN` | `b"HUMOCO_HMNN_HB_V1"` (`17B`) | `RosterHeartbeat` deterministic top-of-hour digest |
| `HMNN_HOT_REVOKE_V1_DOMAIN` | `b"HUMOCO_HOT_KEY_REVOKE_V1"` (`24B`) | `HotKeyRevocation` cold `gov_sk` signature |
| `HMNN_SWAP_GOV_V1_DOMAIN` | `b"HUMOCO_SWAP_GOV_KEY_V1"` (`22B`) | `SwapGovKey` signature preimage |
| `HMNN_LOCK_DELEGATE_V1` | `b"HUMOCO-LOCK-DELEGATE-V1"` (`23B`) | Cold-signed relocation text payload (same newline format as `humoco-proto`) |
| `HMNN_CERT_V1_DOMAIN` | `b"HUMOCO_CERT_V1"` (`14B`) | `DelegationCert` (`141B`) `root_stamp_sk` signature preimage |
| `HMNN_STAMP_TWEAK_V1_DOMAIN` | `b"HUMOCO_STAMP_TWEAK_V1"` (`21B`) | Ristretto255 attribute tweak `t = HashToScalar(tag \|\| P \|\| purpose \|\| epoch_month \|\| weight_class)` |
| `HMNN_BUNDLE_ROOT_V1_DOMAIN` | `b"HUMOCO_BUNDLE_ROOT_V1"` (`21B`) | `bundle_root = SHA-256(tag \|\| count: u8 \|\| item_hash_1..k)` |
| `HMNN_STAMP_MSG_V1_DOMAIN` | `b"HUMOCO_STAMP_MSG_V1"` (`19B`) | Blind message `H = SHA-256(tag \|\| target_cell_id \|\| bundle_root \|\| purpose \|\| epoch_month \|\| weight_class)` |
| `HMNN_SNAPSHOT_V1_DOMAIN` | `b"HUMOCO_HMNN_SNAP_V1"` (`19B`) | `EpochFrozenSnapshot` 2-part digest & `snapshot_root` |
| `HMNN_ENDORSE_V1_DOMAIN` | `b"HUMOCO_ENDORSE_V1"` (`17B`) | Shared Phase 1.5 + Phase 2 `2/3` endorsement & revocation signature |
| `HMNN_DIR_V1_DOMAIN` | `b"HUMOCO_FED_DIR_V1"` (`17B`) | `FederationDirectory` root signature |
| `HMNN_PEER_HTTP_V1_DOMAIN` | `b"HUMOCO-HMNN-PEER-V1"` (`19B`) | `X-Hmnn-*` proxy-safe server-to-server HTTP envelope signature |

### 1.4 Canonical `64`-Bit Quorum Signature Bundle (`QuorumSigBundle`)

Because `N == K <= 64`, every multi-signature certificate (`CommitQc`, `RosterCheckpoint`, `RosterHeartbeat`, `EpochFrozenSnapshot`, `EndorsementCert`, `FederationDirectory`) uses a single compact bitmask format:

```text
QuorumSigBundle {
    signer_bitmap: u64,              // LE bitmask; bit i set iff operator[i] in Roster signed
    sigs:          Vec<[u8; 64]>,    // Strictly ordered by ascending bit index i (count == popcount(signer_bitmap))
}
```

**Verification rules (fail-closed):**
1. `signer_bitmap` MUST have **zero** bits set at index `>= N` (`signer_bitmap & !((1u64 << N) - 1) == 0` for `N < 64`).
2. `sigs.len()` MUST equal `signer_bitmap.count_ones() as usize`, and MUST satisfy `sigs.len() >= Q(N)`.
3. For each set bit `i` in ascending bit order, verify `sigs[pos]` strictly against `roster.operators[i]`'s designated key (`lock_pub` for operational certs, `gov_pub` for governance certs) over the exact 32-byte message digest.
4. For `key_suite == 1` (`Ed25519`), total binary size for `CommitQc` at `N = 20, Q = 14` is `8 + 14 * 64 = 904 B` (batch-verified in `< 0.7 ms`); at `N = 64, Q = 43` it is `8 + 43 * 64 = 2_760 B` (`< 2 ms`).

---

## 2. Anchor (`66B HmnnAnchorParams`) & Lock Kernel

### 2.1 `HmnnAnchorParams` & `anchor_id` Derivation

`Voucher.layer2_anchor: Option<[u8; 32]>` remains opaque to Layer 1 (`ADR-001` §1):

```text
HmnnAnchorParams (66 bytes fixed):
  [0..32]   network_id:           [u8; 32]   // Cell-ID (SHA-256 of CellGenesis)
  [32..64]  creator_root_pub:     [u8; 32]   // Unlinkable Ed25519 public key (replaces Static ServerEntry)
  [64..66]  retain_until_quarter: u16 LE     // Encoded YYYY-QN per humoco-proto/src/retention.rs

anchor_id = SHA-256(b"HUMOCO_HMNN_ANCHOR_V1\0" || HmnnAnchorParams[0..66])
```

**Admission invariants for `HmnnAnchorParams`:**
1. `params.network_id == local_cell.network_id`.
2. `humoco_proto::decode_quarter(params.retain_until_quarter)` succeeds, covers `voucher.init.deletable_at`, and `params.retain_until_quarter <= current_quarter + min(MAX_HMNN_RETENTION_QUARTERS, Roster_E.max_retention_quarters)`.
3. At `depth == 0`, the entry's `root_mig_sig` MUST pass `humoco_proto::verify_root_mig_auth(&anchor_id, &slot, &sender_pubkey, &params.creator_root_pub, &sig)`.
4. **Max 1 `depth == 0` entry per `anchor_id`:** Nodes maintain an `anchor_roots[anchor_id]` index and reject any second distinct `depth == 0` entry for the same `anchor_id` with `409 Conflict` (`anchor_root_exists`), preventing `creator_root_sk` from spawning multiple root trees under one `CREATE` stamp.

### 2.2 Zero-Change Adoption of `701B LockEntry` & Deterministic Allowance Tracking

Every submission carries canonical `701B LockEntry` records (`humoco-proto/src/causal.rs`, magic `"HMLK"`, version `1`):
- `entry_identity = wire_bytes[0..693]` (excludes trailing `pow_nonce: u64 LE` at `bytes[693..701]`, which MUST be `0` in HMNN v2+ since PoW is `0`).
- `entry_hash = SHA-256(b"HUMOCO_LOCK_ENTRY_V1" || wire_bytes[0..693])`.
- `has_change = wire_bytes[170]` (`0` or `1`, governing `change_pubkey_hash`).

**Full deterministic entry validation on ingress:**
1. Parse `LockEntry::from_wire_bytes` (strict canonical padding/flags; `pow_nonce == 0`).
2. Verify `depth <= MAX_PATH_DEPTH` (`256`), `slot == derive_slot(&anchor_id, &ds_tag)`, and `CausalOutputProof` B1 signature (`SHA-256(encrypted_payload)` + `causal_sig`).
3. If `depth == 0`: validate `HmnnAnchorParams`, `verify_root_mig_auth`, `cell_mode == Active` (reject `410 cell_draining` if `Draining`), `anchor_roots` uniqueness, `initial_allowance ∈ {127, 255}`, and home-cell `CREATE` stamp (`purpose == 1`, `issuer_cell_id == local_cell.network_id`, `weight_class >= (initial_allowance + 1) * T(q)` per §5.1).
4. If `depth >= 1`: verify `parent_slot` exists on the node (either already stored locally or earlier in the same ascending-`depth` `1..=32` request batch!), is **not** in `Conflict` state (unless parent was healed via `CommitQc`), verify parent output ownership (`output_branch == 0` matches `parent.receiver_pubkey_hash`; `output_branch == 1` matches `parent.change_pubkey_hash.unwrap()`), verify `depth == parent.depth + 1`, and deterministically derive `branch_allowance` and `required_postage` from `parent.branch_allowance` per §5.1.
5. **Path-split & anchor caps (`1B` `path_split_count` per slot):**
   - At `depth == 0`: `path_split_count = 0`.
   - At `depth >= 1`: `path_split_count = parent.path_split_count + u8::from(has_change == 1)`.
   - Reject with `422 split_limit_exceeded` if `path_split_count > MAX_SPLITS_PER_PATH` (`6`).
   - Reject with `422 anchor_limit_exceeded` if `anchor_entry_count >= MAX_ENTRIES_PER_ANCHOR` (`16_384`).

### 2.3 `HmnnShardReceipt`, `CommitQc` & Tip-Only `0-RTT` Verification

```text
HmnnShardReceipt (176 bytes fixed):
  [0..32]    network_id:    [u8; 32]
  [32..36]   epoch_id:      u32 LE
  [36..68]   slot:          [u8; 32]
  [68..100]  entry_hash:    [u8; 32]   // Canonical LockEntry::entry_hash() (excludes pow_nonce)
  [100..108] timestamp:     u64 LE     // Server UTC seconds when receipt was signed
  [108..110] operator_idx:  u16 LE     // Index in Roster_{epoch_id} (0..N-1)
  [110..112] reserved:      u16 LE     // MUST be 0
  [112..176] sig:           [u8; 64]   // Ed25519(lock_sk, ReceiptDigest)

ReceiptDigest = SHA-256(
    b"HUMOCO_HMNN_RECEIPT_V1" || network_id || epoch_id_le || slot || entry_hash
)
```

*(Note: `timestamp`, `operator_idx`, and `reserved` are metadata outside `ReceiptDigest` so all `N` nodes sign the identical 122-byte preimage hashed into `ReceiptDigest`, enabling `CommitQc` aggregation into a single `QuorumSigBundle`!)*

```text
CommitQc (variable: 108 + 64 * Q..N bytes):
  network_id:    [u8; 32]
  epoch_id:      u32 LE
  slot:          [u8; 32]
  entry_hash:    [u8; 32]
  quorum_sigs:   QuorumSigBundle      // >= Q(N) valid lock_pub signatures from Roster_{epoch_id}
```

**Tip-Only `0-RTT` Offline Checkout Rule:**
- A buyer carrying an offline payment presents the voucher + **1 `Tip-Only CommitQc`** for the buyer's immediately preceding input `slot` (or current locked tip) plus any missing `RosterCheckpoint` chain steps (`~3 KB`/epoch).
- Offline POS verifies: (a) `CommitQc` matches `slot` and `entry_hash` under `Roster_{epoch_id}`, (b) `Roster_{epoch_id}` connects cryptographically to a locally trusted/endorsed cell root (`roster_valid_until` unexpired), and (c) local revocation/offender state age is `<= OFFLINE_ZERO_RTT_FRESHNESS_SECS` (`24h`). If stale (`> 24h`) or expired `roster_valid_until`, POS degrades honestly to **`Yellow`** (never hard-blocks valid L1 math).

### 2.4 Slot State Machine, `QC_E`-Healing & `HmnnEquivocationProof`

Each `(epoch_table, slot)` holds one of three states:
1. `FirstWrite(entry_bytes_701, receipt_or_none)` — accepted first valid entry.
2. `Conflict(min_entry_701, max_entry_701)` — two distinct valid `entry_hash` values observed for an un-QC'd slot, ordered deterministically by `entry_hash_a < entry_hash_b`. Child spends (`depth + 1`) are **rejected (`409 conflict`)** until healed by a valid `CommitQc` matching one of the entries (or a valid `CommitQc` for any valid `entry_hash` on that slot).
3. `Finalized(entry_bytes_701, commit_qc)` — healed or finalized via valid `CommitQc`.

**`QC_E`-Healing Safety Invariant (TLA+ Run 0 Verified):**
- If a node in Epoch `E` transitions a slot via `CommitQc_E` (`Finalized`), it serves `CommitQc_E` on all retries and queries and **MUST NEVER sign a second `HmnnShardReceipt` (`FirstWrite`) for any different `entry_hash` on `(network_id, epoch_id, slot)`** in the same Epoch `E`.
- If two conflicting `CommitQc`s ever exist (possible only if `> 1/3` operators are Byzantine, i.e., `DualQcLocked`), the slot stays permanently tombstoned as `DualQcLocked` and `HmnnEquivocationProof`s expose all double-signing operators.

```text
HmnnEquivocationProof (fixed 294 bytes):
  network_id:    [u8; 32]
  epoch_id:      u32 LE
  slot:          [u8; 32]
  lock_pub:      [u8; 32]     // Offending server hot lock_pub (verified against Roster_{epoch_id})
  entry_hash_a:  [u8; 32]     // Strictly entry_hash_a < entry_hash_b
  sig_a:         [u8; 64]     // Valid Ed25519 sig over ReceiptDigest(..., entry_hash_a)
  entry_hash_b:  [u8; 32]
  sig_b:         [u8; 64]     // Valid Ed25519 sig over ReceiptDigest(..., entry_hash_b)
  operator_idx:  u16 LE       // Hint index in Roster_{epoch_id}
```

Standalone from `humoco-proto`'s `EquivocationProof` (which binds `LockReceipt` hash chains). Validated by `humoco-wot` `ServerOffenderList` (`ADR-10`) and processed by all honest nodes for `0`-day immediate removal.

---

## 3. Cell Constitution, Governance & Client Freshness

### 3.1 `CellGenesis` & Immutable `network_id`

```text
CellGenesis (canonical binary):
  protocol_version:        u16 LE          // 1
  key_suite:               u8              // 1 (Ed25519)
  created_at:              u64 LE          // Unix UTC seconds
  genesis_nonce:           [u8; 32]        // 256-bit CSPRNG entropy
  cell_name:               String          // 1..=64 UTF-8 bytes (e.g., "Global-1")
  initial_roster:          RosterCheckpoint // epoch_id == 0, prev_roster_hash == [0; 32]

network_id = SHA-256(b"HUMOCO_HMNN_GENESIS_V1" || CellGenesis_canonical_bytes_without_quorum_sigs)
```

### 3.2 `RosterCheckpoint` (`Roster_E`) & Clean Key Separation

Every operator entry (`OperatorEntry`) inside `RosterCheckpoint` separates cold governance from hot lock-signing, while cell-level blind stamps are rooted at a static cold `root_stamp_pub` authorizing short-lived server `DelegationCert`s (`<= 25 %` daily share each):

```text
OperatorEntry (canonical binary, sorted ascending by gov_pub):
  gov_pub:          [u8; 32]      // Cold offline governance verifying key
  lock_pub:         [u8; 32]      // Hot daily lock-signing & RosterHeartbeat key
  base_url:         String        // Canonical HTTPS URL (no trailing slash, <= 2048B)

RosterCheckpoint (canonical binary):
  network_id:             [u8; 32]
  epoch_id:               u32 LE
  prev_roster_hash:       [u8; 32]        // [0; 32] iff epoch_id == 0
  protocol_version:       u16 LE          // 1
  key_suite:              u8              // 1 (Ed25519)
  cell_mode:              u8              // 0 = Active, 1 = Draining
  drain_until_quarter:    u16 LE          // 0 iff cell_mode == Active; else valid YYYY-QN
  issued_at:              u64 LE          // Unix UTC seconds
  roster_valid_until:     u64 LE          // <= issued_at + 15_552_000 (180d)
  notice_published_at:    u64 LE          // When proposal entered 7d notice window (0 if none needed)
  root_stamp_pub:         [u8; 32]        // Static cold Ed25519 key / multisig signing DelegationCerts
  min_cert_seq:           u32 LE          // Monotonic emergency revocation floor for DelegationCert.cert_seq
  max_retention_quarters: u16 LE          // 4..=44 (cell cap <= MAX_HMNN_RETENTION_QUARTERS)
  snapshot_root:          [u8; 32]        // Latest EpochFrozenSnapshot root ([0; 32] at epoch 0)
  operators:              Vec<OperatorEntry> // 1 <= len <= 64, strictly ascending gov_pub, distinct lock_pub
  gov_quorum_sigs:        QuorumSigBundle // Signed by >= Q(N_prev) cold gov_sks from Roster_{E-1} (or Roster_0 self-signed)

roster_hash = SHA-256(b"HUMOCO_HMNN_ROSTER_V1" || RosterCheckpoint_bytes_without_gov_quorum_sigs)
```

### 3.3 Governance Rules, Churn Caps & Hot/Cold Emergency Primitives

1. **Churn Caps (`Roster_E -> Roster_{E+1}`):**
   - `cap = max(1, min(4, floor((K - 1) / 3)))` (`K = N_prev`).
   - Removals and additions are tracked separately, each capped at `<= cap` per epoch (organic growth `N = 1 -> 2 -> 3 -> 4` allowed at `1` seat/epoch).
   - **No single-operator veto:** Regular non-voluntary removals require `>= Q(K)` cold `gov_sk` signatures AND `issued_at >= notice_published_at + 7d` (`604_800s`) public announcement in `GET /v1/governance/proposals` (triggering webhook alerts across all operators). There is **no protocol veto**; if an outage was benign, `>= 1/3 + 1` cold signers simply withhold/retract support.
   - **Immediate (`0d`) emergency/voluntary paths:** Voluntary exits and `HmnnEquivocationProof`-backed removals apply with `0d` notice cooldown; previously issued user `cell_stamp`s remain usable via the `+7d` month grace and unaffected cell issuing servers (`75 %+` capacity).
2. **`HotKeyRevocation` (0-Day Instant `lock_pub` Kill):**
   ```text
   HotKeyRevocation:
     network_id:   [u8; 32]
     epoch_id:     u32 LE
     gov_pub:      [u8; 32]
     old_lock_pub: [u8; 32]
     new_lock_pub: [u8; 32]     // Optional standby key ([0; 32] if none; activates only after next EpochFrozenSnapshot)
     issued_at:    u64 LE
     gov_sig:      [u8; 64]     // Cold gov_sk over SHA-256(b"HUMOCO_HOT_KEY_REVOKE_V1" || fields)
   ```
   Disables `old_lock_pub` for new receipts and heartbeats **immediately (`0s` cooldown, 0 peer vote)** while leaving live `cell_stamp` / `DelegationCert` issuance untouched!
3. **Issuing Server Revocation (`min_cert_seq`):**
   - A compromised home stamp-issuing server (`<= 25 %` daily share) is halted immediately (`0d`) without touching `lock_pub` or live `CommitQc`s by raising `min_cert_seq` in `FederationDirectory` (and `RosterCheckpoint`), invalidating older `DelegationCert`s (`cert_seq < min_cert_seq`). Remaining issuing servers continue seamlessly.
4. **`SwapGovKey`:**
   - Voluntary in-place key swap inside `Roster_{E+1}` signed by `old_gov_sk` (`0d` notice, `0` churn slots consumed): `SHA-256(b"HUMOCO_SWAP_GOV_KEY_V1" || network_id || epoch_id || old_gov_pub || new_gov_pub || issued_at)`.
   - Lost-key emergency swap uses `>= Q(K)` other `gov_sk` signatures + mandatory `7d` announcement notice (no veto).
5. **Domain / Host Relocation (`HUMOCO-LOCK-DELEGATE-V1`):**
   - Cold-signed by operator `gov_sk` using the canonical 5-line text payload from `humoco-proto`:
     `HUMOCO-LOCK-DELEGATE-V1\n<gov_pub_hex>\n<lock_pub_hex>\n<new_base_url>\n<new_base_url>\n<issued_at>`.
   - Mirrored by all `N` peers in `GET /v1/roster/chain` and `POST /v1/peer/pulse` with `0` churn slots consumed.

### 3.4 Deterministic Top-of-Hour `RosterHeartbeat` & Client Freshness Cascade

```text
RosterHeartbeat:
  network_id:       [u8; 32]
  epoch_id:         u32 LE
  roster_hash:      [u8; 32]
  bucket_ts:        u64 LE          // MUST satisfy bucket_ts % 3600 == 0
  lock_quorum_sigs: QuorumSigBundle // >= Q(N) hot lock_sk signatures over HeartbeatDigest

HeartbeatDigest = SHA-256(
    b"HUMOCO_HMNN_HB_V1" || network_id || epoch_id_le || roster_hash || bucket_ts_le
)
```

**Hard protocol rules for `RosterHeartbeat`:**
1. Every server signs at `bucket_ts = floor(now / 3600) * 3600` once per hour (`1h`) and immediately upon startup, pushing partial signatures via `POST /v1/peer/pulse`.
2. **No Old-Epoch Signing Rule:** As soon as `Roster_{E+1}` is active on an honest server, it **MUST NEVER** sign a `RosterHeartbeat` for `Roster_E` (`epoch_id < current_epoch_id`). Old rosters dry out immediately.
3. Honest servers reject and never store any heartbeat with `bucket_ts > local_utc + 900` (`LIVE_CLOCK_SKEW_SECS = 15m`) or `bucket_ts > roster_valid_until`.
4. Valid `RosterHeartbeat` updates `signed_roster_ts = max(signed_roster_ts, bucket_ts)` (capped at `roster_valid_until`).

**Tiered Client Freshness Cascade (`GET /v1/roster/chain?from=<epoch>`):**
1. *Normal operation:* Client queries **`3` random nodes** from its known `Roster_E` (**`2` random nodes** when `N == 4`) to cross-check `epoch_id`, revocations, and `signed_roster_ts` (preventing single-node eclipse).
2. *Long-offline fallback:* If the `3` sampled nodes fail or report stale/retired status, client checks: (a) remaining nodes from `Roster_old` (following cold-signed `HUMOCO-LOCK-DELEGATE-V1` relocations), then (b) `GET /v1/directory` (`FederationDirectory`), or (c) compact `Roster` chain carried by the payment counterparty (`Tip-Only 0-RTT` bundle).
3. *Fail-closed fallback:* If no valid unbroken chain with fresh `<= 24h` revocation status is obtained, checkout degrades honestly to **Offline Yellow** (never silent Green).

---

## 4. Shared `2/3` Endorsement & `FederationDirectory` Wire Format (Phase 1.5 + Phase 2)

Designed once to serve **both** Phase 1.5 (`1/1` Sync-Server / Hub federations) and Phase 2 (`HMNN v2+` cells & federations).

### 4.1 Universal `2/3` Endorsement & Revocation (`EndorsementCert`)

```text
EndorsementCert (canonical binary):
  protocol_version:    u16 LE     // 1
  key_suite:           u8         // 1 (Ed25519)
  issuer_id:           [u8; 32]   // Federation/Hub network_id or Pubkey
  target_id:           [u8; 32]   // Target Cell-ID (network_id) or Sync-Server anchor_id/lock_pub
  target_role:         u8         // 0 = NotaryCell (HMNN), 1 = SyncServer (humoco-sync), 2 = Federation
  target_min_epoch_id: u32 LE     // Minimum accepted Roster epoch on target (0 for SyncServer)
  target_min_n:        u16 LE     // Minimum committee size (must be >= 7 for automatic stranger-Green)
  max_depth:           u8         // Strictly decreasing: child.max_depth <= parent.max_depth - 1; 0 for target_role != 2
  issued_at:           u64 LE
  valid_until:         u64 LE     // <= issued_at + 60d (0-RTT Green) or <= 180d (long-lived)
  cold_quorum_sigs:    QuorumSigBundle // >= Q cold gov_sk signatures (1/1 for single hub in Phase 1.5)

endorsement_id = SHA-256(b"HUMOCO_ENDORSE_V1" || EndorsementCert_bytes_without_sigs)
```

`EndorsementRevocation` signs `(b"HUMOCO_ENDORSE_V1" || 0x01 || endorsement_id || revoked_at)` with `>= Q` cold `gov_sk`s.

**Mandatory Client Policy:**
- Automatic stranger-Green applies **exclusively** to `target_role == 0` (`NotaryCell`) with `target_min_n >= 7`, max `1` federation hop (`max_depth` strictly decreasing, cycle-free), and **NEVER** for `N = 1` `SyncServer`s (`target_role == 1`).
- **`HmnnEquivocationProof` / `ServerOffenderList` (`ADR-10`) ALWAYS overrides every `EndorsementCert`.**

### 4.2 `FederationDirectory` (`<= 64 KiB`, `GET /v1/directory`, `70B` Allied Cell Entries)

For every recognized allied cell, `FederationDirectory` stores **1 compact `70`-byte entry** anchored to a single static cold root key (`root_stamp_pub`) — zero per-issuing-server global key lists (`500` allied cells = **`35 KB`**):

```text
AlliedCellEntry (70 bytes fixed):
  [0..32]   cell_id:         [u8; 32]   // Unique Cell-ID (network_id)
  [32..64]  root_stamp_pub:  [u8; 32]   // Static Ed25519 cell root key / multisig verifying DelegationCerts
  [64]      status:          u8         // 1 = ACTIVE (Green), 2 = THROTTLED, 0 = REVOKED
  [65]      tier_flags:      u8         // Cell operating type metadata (Bit/Enum: Typ A / B / C)
  [66..70]  min_cert_seq:    u32 LE     // Monotonic minimum accepted DelegationCert.cert_seq (0d emergency kill)

DirectoryLaneEntry:
  network_id:       [u8; 32]
  lane_name:        String        // e.g. "Global-1", "Global-2"
  cell_mode:        u8            // 0 = Active (open for CSPRNG creation), 1 = Draining
  latest_epoch_id:  u32 LE
  latest_roster_ts: u64 LE
  bootstrap_urls:   Vec<String>   // Up to 4 diverse operator HTTPS URLs

FederationDirectory (canonical binary, total serialized size <= 65_536 bytes):
  protocol_version:   u16 LE
  key_suite:          u8
  federation_id:      [u8; 32]
  dir_seq:            u64 LE      // Monotonic directory sequence
  issued_at:          u64 LE
  valid_until:        u64 LE
  allied_cells:       Vec<AlliedCellEntry>   // 70 B each
  lanes:              Vec<DirectoryLaneEntry>
  endorsements:       Vec<EndorsementCert>
  revocations:        Vec<EndorsementRevocation>
  offender_proofs:    Vec<HmnnEquivocationProof>
  cold_quorum_sigs:   QuorumSigBundle // >= Q cold gov_sk sigs over SHA-256(b"HUMOCO_FED_DIR_V1" || body)
```

Served by every cell node (and transferable via QR). App chooses open `Active` lanes for new voucher creation **strictly by CSPRNG** (never deterministic hash, preventing user fingerprinting).

---

## 5. Built-In Start-Guthaben (`branch_allowance`), Blind `cell_stamp`, 3 GCRA Buckets & `0` PoW

*(Normative multi-cell cost, incentive & anti-spam rules from `docs/plans/HMNN_V2_ANTI_SPAM_AND_INCENTIVES_PLAN.md`; **0 Proof-of-Work** protocol-wide and **0 bytes** nullifier DB on target cells.)*

### 5.1 Built-In Start-Guthaben (`branch_allowance`), `T(q)` & 50/50 Split Conservation

1. **Duration Factor `T(q)` with `7d` Quarter Grace:**
   - Given UTC quarter delta $\Delta q = \max(0, \text{retain\_until\_quarter} - \text{now\_q})$:
     $$T_{\text{raw}}(\Delta q) = \begin{cases} 1 & \text{if } \Delta q \le 12\ (\le 3\text{y}) \\ 2 & \text{if } 13 \le \Delta q \le 24\ (\le 6\text{y}) \\ 3 & \text{if } 25 \le \Delta q \le 36\ (\le 9\text{y}) \\ 4 & \text{if } 37 \le \Delta q \le 44\ (> 9\text{y}) \end{cases}$$
   - Because $T_{\text{raw}}$ is monotonically non-decreasing in $\Delta q$ (`delta_q(now_q) <= delta_q(now_q - 1)`), $\min(T_{\text{raw}}(\text{now\_q}), T_{\text{raw}}(\text{now\_q} - 1)) \equiv T_{\text{raw}}(\text{now\_q})$ identically (`humoco-proto/src/hmnn/allowance.rs`); a lagging client still in `now_q - 1` naturally supplies `T(now_q - 1) >= T(now_q)`, which satisfies `weight_class >= required` without any special-case branch.
2. **Creation Rule (`depth == 0`, Home Cell ONLY):**
   - Client selects `initial_allowance ∈ {127, 255}` (`+1B` in `LockBatchItem`, `0B` in `701B LockEntry`).
   - Required creation weight: $W_{\text{create}} = (\text{initial\_allowance} + 1) \times T(q) \in \{128, 256, 512, 1024\}$.
   - Entry node and every sibling MUST reject (`422 create_foreign_cell_forbidden`) unless `stamp.purpose == 1 (CREATE)`, `stamp.issuer_cell_id == local_cell.network_id`, and `stamp.weight_class >= W_create`.
   - Root slot stores `branch_allowance = initial_allowance` (`+1B` in `SLOT_LOCKS_{E}`).
3. **Deterministic Inheritance at `depth >= 1` (Model A, `0B` Wire Overhead):**
   - Let $M = \text{parent.branch\_allowance}$ (`u8`).
   - **Linear spend (`has_change == 0`):**
     - If $M > 0$: `required_postage = 0`, output `0` stores `branch_allowance = M - 1`.
     - If $M == 0$: `required_postage = T(expiry_q)`, output `0` stores `branch_allowance = 0`.
   - **Split spend (`has_change == 1`, Model A — 1 `LockEntry` with 2 outputs):**
     - If $M > 0$: `required_postage = 0`, **output `0` stores $\lfloor M / 2 \rfloor$ ($= \lceil (M - 1) / 2 \rceil$)**, and **output `1` stores $\lfloor (M - 1) / 2 \rfloor$** (e.g., `127 → 63 / 63 → 31 / 31 → ... → 1 / 1`, absorbing `1` unit for the split entry itself).
     - If $M == 0$: `required_postage = T(expiry_q)`, both outputs store `branch_allowance = 0`.
   - **Strict Conservation & Saboteur Isolation Invariant:** Across any valid DAG path up to `MAX_SPLITS_PER_PATH = 6` splits × `MAX_PATH_DEPTH = 256` hops:
     $$\sum(\text{allowance-covered entries}) + \sum(\text{leaf } \text{branch\_allowance}) = \text{initial\_allowance} + 1$$
     A malicious co-holder on one `1 €` branch can exhaust at most its own split budget (`<= 63` entries), leaving all `63` peer branches `100 %` intact with zero victim-billing on the voucher creator.

### 5.2 Blind `cell_stamp`, `141B DelegationCert`, Key-Tweaking & Weight Classes

Required **only** when `depth == 0` (`CREATE`) or when a `LockBatchRequest` contains one or more entries with `required_postage > 0` (`branch_allowance == 0`, ~`1–5 %` of everyday spends):

```text
DelegationCert (141 bytes fixed LE):
  [0]       version:           u8         // 1
  [1..33]   issuer_cell_id:    [u8; 32]   // Home cell network_id
  [33..35]  server_id:         u16 LE     // Issuing server ID inside home cell
  [35..39]  cert_seq:          u32 LE     // Monotonic cert sequence (>= FederationDirectory.min_cert_seq)
  [39..41]  valid_from_month:  u16 LE     // Encoded (year - 2020) * 12 + (month - 1)
  [41..43]  valid_until_month: u16 LE     // Inclusive YYYY-MM (1..=3 months, pre-rolled from day 25)
  [43..45]  server_share_bps:  u16 LE     // Max share of Q_cell_day (MUST satisfy <= 2_500 = 25 %)
  [45..77]  server_base_pub:   [u8; 32]   // Single Ristretto255 base pubkey P (or RSABSSA root metadata)
  [77..141] root_sig:          [u8; 64]   // Ed25519(root_stamp_sk, SHA-256(b"HUMOCO_CERT_V1" || bytes[0..77]))
```

1. **Deterministic Attribute Key-Tweaking (Ristretto255):**
   - `t = HashToScalar(b"HUMOCO_STAMP_TWEAK_V1" || server_base_pub || purpose || epoch_month_le || weight_class_le)`
   - Issuing server signs with $x_{\text{attr}} = x + t \pmod{\ell}$; target/sibling servers derive $P_{\text{attr}} = P + t \cdot G$ offline in `~20 µs`.
   - `purpose`: `0 = POSTAGE` (`weight_class ∈ {4, 16, 64, 128}` — any `ACTIVE` allied cell); `1 = CREATE` (`weight_class ∈ {128, 256, 512, 1024}` — **home cell ONLY**).
2. **Blind Bundle Message `H`:**
   - For each batch item `i` (`1..=item_count`): if `depth == 0`, `item_hash_i = SHA-256(entry_hash_i || initial_allowance_i)`; if `depth >= 1`, `item_hash_i = entry_hash_i`.
   - `bundle_root = SHA-256(b"HUMOCO_BUNDLE_ROOT_V1" || item_count: u8 || item_hash_1 || ... || item_hash_k)`
   - `H = SHA-256(b"HUMOCO_STAMP_MSG_V1" || target_cell_id || bundle_root || purpose || epoch_month_le || weight_class_le)`
   - Home cell learns **neither** `target_cell_id` **nor** `anchor_id` / amounts (`100 %` blind). Target cell learns **no** user/account identity (`0 B` nullifier DB because `cell_stamp` is cryptographically bound to `(target_cell_id, bundle_root)`).
3. **Mandatory ROS-Hardened Blind Signature:**
   - Unhardened 3-round Blind Schnorr is forbidden (`>= 256` parallel-session ROS attack).
   - **Primary (compact, Ristretto255):** **ROS-safe Blind Schnorr** (*Clause-Blind-Schnorr / Kastner–Loss–Xu 2022* with 2 parallel commitment bases): `~96–128 B` signature, `~0.1 ms` verify.
   - **Stateless Alternative:** **RFC 9474 `RSABSSA`** (RSA-2048 blind signatures): `256 B` signature, `~40 µs` verify, 100 % stateless on issuing server (with the 4 weight-class key hashes committed in the cert).
4. **Bundle `StampAttachment` (`~242–274 B` when present):**
   ```text
   StampAttachment:
     purpose:          u8              // 0 = POSTAGE, 1 = CREATE
     epoch_month:      u16 LE          // Encoded (year - 2020) * 12 + (month - 1)
     weight_class:     u16 LE          // POSTAGE: {4,16,64,128}; CREATE: {128,256,512,1024}
     cert:             DelegationCert  // 141 bytes packed
     cell_stamp:       Bytes           // 96..=256 bytes (ROS-safe Blind Schnorr or RSABSSA sig over H)
   ```
   Validity of `epoch_month`: current UTC month, OR previous month within `STAMP_PREV_MONTH_GRACE_SECS` (`+7d`), OR next month within `STAMP_NEXT_MONTH_SKEW_SECS` (`+24h`). Issuing servers pre-roll next-month `DelegationCert`s starting UTC day `25`.

### 5.3 Mandatory Sibling Verification Order Behind Relay & 3 Continuous GCRA Leaky Buckets (`0` PoW)

1. **Relay Forwarding Duty & Independent Sibling Verification (`POST /v1/lock/quorum` → `POST /v1/lock`):**
   - Entry relay forwards `(LockBatchRequest, optional StampAttachment)` **1:1 unmodified** to all `N - 1` sibling servers (`POST /v1/lock`). Siblings **NEVER** trust relay pre-validation and independently execute this exact 4-step pipeline:
     1. **Step 1 — Idempotency Short-Circuit (`~5 µs`):** Check `locks[slot]` for every item in the batch. If **all** entries already exist with identical `entry_hash`, immediately return stored receipts / `CommitQc`s (**`0` stamp crypto CPU, `0` leaky-bucket debit**).
     2. **Step 2 — Structure & Fail-Fast Stamp/Cert Check (`< 100 µs`, when `depth == 0` or `StampAttachment` present):** Validate `purpose` (`CREATE` only at `depth == 0` and `issuer_cell_id == local_cell.network_id`; `POSTAGE` rejected on `depth == 0`), `epoch_month` (`+7d` / `+24h` grace), `FederationDirectory` status (`ACTIVE`), `DelegationCert` signature + `cert_seq >= min_cert_seq` + `valid_from_month..=valid_until_month` + `server_share_bps <= 2500`, compute `P_attr`, and verify `cell_stamp` against `H`.
     3. **Step 3 — Chain, `branch_allowance` & Postage Check:** Verify L1 causal proofs, 50/50 inheritance, unified `MAX_SPLITS_PER_PATH = 6`, `MAX_PATH_DEPTH = 256`, compute `total_postage = sum(required_postage)` and `newly_inserted_postage` (summing only *unseen* entries), and assert `weight_class >= total_postage` (or `>= W_create` at `depth == 0`).
     4. **Step 4 — 3 GCRA Leaky Buckets & Atomic Commit:** Executed **if and only if** `newly_inserted_postage > 0` **and** `issuer_cell_id != local_cell.network_id`:
        - **Bucket 1 (Partner Cell):** Continuous GCRA leaky bucket per foreign `issuer_cell_id`: default rate `Q_cell_day = 5_000` units/day (`burst = 10_000`; `~8 KB` RAM for `500` cells; optional bilateral local config `cell_id -> custom_Q_day` strictly out-of-protocol).
        - **Bucket 2 (Issuing Server Sub-Cap):** `(issuer_cell_id, server_id)` LRU cache (`10_000` entries, `~160 KB` RAM): rate `floor(Q_cell_day * server_share_bps / 10_000)` (`<= 1_250`/day, burst `<= 2_500`). Isolates compromised issuing servers to `<= 25 %`, leaving `>= 75 %` for honest siblings.
        - **Bucket 3 (Global Foreign Cap):** Global foreign postage bucket (`16 B` RAM): `Q_global_day = 50_000` units/day (`burst = 100_000`).
        - On insufficient bucket capacity: write **nothing** and return `HTTP 429 quota_exhausted` + `Retry-After` (the `cell_stamp` stays **valid and reusable** across retries and month grace because there is no nullifier!).
        - On sufficient capacity: debit `newly_inserted_postage` from all 3 buckets, atomically commit entries + `branch_allowance` (`+1B`) to `redb`, and return `HmnnShardReceipt`.
2. **Zero IP Bans & Zero Proof-of-Work (`0` PoW):**
   - Malformed headers/frames (`!= 701B` entries, trailing garbage) are rejected in nanoseconds before any cryptographic or DB work; nodes MUST NOT IP-ban community Wi-Fi or mobile CGNAT endpoints.
   - **Zero Proof-of-Work (`HMNN_POW_BITS = 0`):** Clients never grind hashes (`pow_nonce = 0`), denying GPUs/ASICs any economic advantage and preserving mobile battery life. Free/anonymous creation stays exclusively on Layer 1 offline and Phase 1 `humoco-sync`.

---

## 6. HTTP/2 Port 443 API (10 Blind Notary Routes + 1 Home Blind Stamp Endpoint)

### 6.1 Transport & Common Response Metadata

- **Single Port (`443`), HTTP/2 (optional HTTP/3):** No dedicated S2S port and no QUIC P2P mesh. Peers maintain persistent HTTP/2 Keep-Alive pools to the `N - 1` `Roster_E` base URLs.
- **Every response** (binary or JSON) includes `X-Hmnn-Epoch: <u32>` (and `X-Hmnn-Network: <64-hex>` on error/status replies) so clients detect epoch transitions immediately.
- **Content-Type separation:**
  - Hot path (`POST /v1/lock/quorum`, `POST /v1/lock`, `GET /v1/lock/{anchor_id}`, `GET /v1/sync/delta`, `GET /v1/snapshot/{epoch}`): `application/octet-stream` (raw packed binary).
  - Control/ops (`GET /v1/roster/chain`, `GET /v1/directory`, `GET /v1/status`, `GET/POST /v1/governance/proposals`, `POST /v1/peer/pulse`): `application/json` (served from RAM-cached `Arc<Bytes>` on public read endpoints).

### 6.2 Proxy-Safe Peer Authentication Headers (`X-Hmnn-*`)

Used **only** on server-to-server routes (`POST /v1/lock`, `GET /v1/sync/delta`, `GET /v1/snapshot/{epoch}`, `POST /v1/peer/pulse`)—never inside `LockEntry`:

- `X-Hmnn-Peer-Pub`: 64 lowercase hex (`lock_pub` in `Roster_E`, or in `Roster_{E+1}` candidate list for sync catch-up).
- `X-Hmnn-Timestamp`: Unix UTC seconds (`|now - ts| <= 60s`).
- `X-Hmnn-Nonce`: 32 lowercase hex (16 random bytes; single-use within `120s`, `409` on replay).
- `X-Hmnn-Sig`: 128 lowercase hex (`Ed25519(lock_sk, PeerEnvelopeDigest)`):
  ```text
  PeerEnvelopeDigest = SHA-256(
      b"HUMOCO-HMNN-PEER-V1\n" || METHOD || "\n" || PATH_AND_QUERY || "\n"
      || TIMESTAMP_ASCII || "\n" || NONCE_HEX || "\n" || SHA256_HEX(raw_body)
  )
  ```

*(Cleanly passes through Nginx/Caddy reverse proxies without mTLS complications.)*

### 6.3 Complete Notary Route Table (Exactly 10 Routes)

| # | Scope | Method & Path | Body / Response |
|---:|---|---|---|
| 1 | Client↔Notary | `POST /v1/lock/quorum` | Binary batch (`1..=32` entries) → Binary `CommitQc` list + `epoch_id` |
| 2 | Client↔Notary | `GET /v1/lock/{anchor_id}` | Binary snapshot of stored `LockEntry`s & `CommitQc`s for `anchor_id` (isolated `<= 25%` worker pool) |
| 3 | Client↔Notary | `GET /v1/roster/chain?from=<epoch>` | RAM-cached JSON: missing `Roster_E` checkpoints from `<epoch>`, latest `2/3` `RosterHeartbeat`, active `HotKeyRevocation`, `HUMOCO-LOCK-DELEGATE-V1` relocations |
| 4 | Client↔Notary | `GET /v1/directory` | RAM-cached JSON/base64 or binary wrapper of `<= 64 KiB` `FederationDirectory` (`70B`/allied cell) |
| 5 | Server↔Server | `POST /v1/lock` | Binary (`X-Hmnn-*` auth): forwards `(LockBatchRequest, optional StampAttachment)` **1:1 unmodified** + async `CommitQc` push → Binary receipts / `CommitQc`s (each sibling verifies Steps 1–4 independently!) |
| 6 | Server↔Server | `GET /v1/sync/delta?since_seq=<u64>` | Binary (`X-Hmnn-*` auth): monotonic ingress log slice (`branch_allowance` + `StampAttachment`/`CommitQc`s) and VM-rollback stamps |
| 7 | Server↔Server | `GET /v1/snapshot/{epoch}?cursor=<u64>[&bucket=<00..ff>]` | Binary (`X-Hmnn-*` auth, `<= 2–4` concurrent peers): `<= 48 KiB` MVCC page of `EpochFrozenSnapshot(epoch)` |
| 8 | Server↔Server | `POST /v1/peer/pulse` | JSON (`X-Hmnn-*` auth): ~15m + instant push carrying `heartbeat_sig`, `vm_rollback_stamp`, `snapshot_sig`, `HotKeyRevocation`, `equivocation_proofs` |
| 9 | Ops | `GET /v1/status` | RAM-cached read-only JSON (`cell_mode`, `epoch_id`, `signed_roster_ts`, peer buffer, GCRA leaky-bucket utilization, `foreign_relay_share_pct`, snapshot counts, `live_ingress_ratio`) |
| 10 | Governance | `GET/POST /v1/governance/proposals` | JSON informal collector for pending cold-signed `Roster_{E+1}` signatures & `7d` notice timer |

*(Home cell blind stamp endpoint outside the blind lock kernel: `POST /v1/stamp/issue` on Typ A/B/C issuing portals/servers holding `server_base_sk` + `DelegationCert`, §6.5.)*

### 6.4 Binary Hot-Path Wire Framing

#### Route 1 & 5: `POST /v1/lock/quorum` and `POST /v1/lock` (`application/octet-stream`)
- **Request Binary Layout:**
  ```text
  LockBatchRequest:
    magic:            [u8; 4]   = *b"HMLB"
    version:          u8        = 1
    item_count:       u8        // 1..=32 (MAX_BATCH_ENTRIES)
    items:            [LockBatchItem; item_count]
    has_stamp:        u8        // 0 (everyday depth >= 1 with branch_allowance > 0) or 1
    stamp_attachment: [StampAttachment] // Present iff has_stamp == 1 (~242..274 B)

  LockBatchItem:
    anchor_params:     HmnnAnchorParams // 66 bytes
    lock_entry:        [u8; 701]        // Canonical 701B LockEntry ("HMLK" v1, pow_nonce == 0)
    initial_allowance: u8               // 127 or 255 iff depth == 0; MUST be 0 if depth >= 1
    has_qc_hint:       u8               // 0 or 1 (used on POST /v1/lock when propagating finalized CommitQc)
    qc_hint:           [CommitQc]       // Present iff has_qc_hint == 1 (server-to-server only)
  ```
  **Batch ordering & relay invariants:** All items sharing the same `anchor_id` MUST appear in strictly ascending `depth` order (`400 Bad Request` otherwise). Relay servers on `POST /v1/lock/quorum` MUST forward `LockBatchRequest` (`items` + optional `StampAttachment`) **1:1 unmodified** via `POST /v1/lock` to all `N - 1` siblings, each executing Steps 1–4 (§5.3) independently.
- **Success Response (`200 OK`, `application/octet-stream`):**
  ```text
  LockBatchResponse:
    magic:      [u8; 4] = *b"HMLR"
    version:    u8      = 1
    epoch_id:   u32 LE
    item_count: u8      // Matches request item_count
    results:    [CommitQc | HmnnShardReceipt; item_count] // CommitQc for /v1/lock/quorum; HmnnShardReceipt for /v1/lock
  ```

#### Route 2: `GET /v1/lock/{anchor_id}` (`application/octet-stream`)
- Optional query: `?min_depth=<u32>` (defaults to `0`).
- Response (`200 OK`): `magic "HMAL" (4B) || version (1B) || epoch_id (u32 LE) || count (u16 LE) || [slot_state_flag (u8: 0=FirstWrite, 1=Conflict, 2=Finalized) || entry_a (701B) || optional_entry_b (701B) || optional_commit_qc]*`.

#### Route 6: `GET /v1/sync/delta?since_seq=<u64>` (`application/octet-stream`)
- Query: `since_seq: u64` (exclusive or next-expected monotonic peer `write_seq`), optional `&limit=<u16>` (capped at `500`).
- Response (`200 OK`):
  ```text
  DeltaPageResponse:
    magic:             [u8; 4] = *b"HMDL"
    version:           u8      = 1
    epoch_id:          u32 LE
    peer_head_seq:     u64 LE
    next_since_seq:    u64 LE
    has_more:          u8      // 0 or 1
    vm_stamp:          (epoch_id: u32 LE, write_seq: u64 LE, signing_state_hash: [u8; 32])
    record_count:      u16 LE
    records:           [DeltaRecord; record_count]
  ```
  Each `DeltaRecord` encodes `(seq: u64 LE, anchor_params: [u8; 66], lock_entry: [u8; 701], initial_allowance: u8, branch_allowance: u8, optional_stamp_attachment, optional_commit_qc)`. Unfinalized `depth == 0` / stamped batches preserve their `StampAttachment`; finalized entries carry valid `CommitQc`.

### 6.5 Home-Cell Blind Stamp Issuing Standard (`POST /v1/stamp/issue`)

Hosted on reachable home-cell issuing servers or Typ A/B/C association/shop portals holding `server_base_sk` + `DelegationCert` (zero user accounts and zero billing state ever touch blind notary lock kernels!):
- **Endpoint:** `POST /v1/stamp/issue` (`HTTPS`, `~50 ms` 1-step blind stamp).
- **Request JSON:**
  ```json
  {
    "auth_token": "<typ_a_b_c_member_or_prepaid_token>",
    "purpose": 0,
    "epoch_month": 82,
    "weight_class": 16,
    "blinded_msg": "<hex>"
  }
  ```
  (`purpose` `0 = POSTAGE` with `weight_class ∈ {4, 16, 64, 128}`; `1 = CREATE` with `weight_class ∈ {128, 256, 512, 1024}`. Server knows **neither** `target_cell_id` **nor** `anchor_id` / amounts.)
- **Response JSON (`200 OK`):**
  ```json
  {
    "delegation_cert": "<282-hex-141B-DelegationCert>",
    "blind_sig": "<hex>"
  }
  ```
  Client unblinds `cell_stamp`, pairs it with `delegation_cert`, and keeps the resulting `StampAttachment` reusable for the entire UTC month (`+7d` grace) even across `429` backoffs or relay failovers (`DeviceState` only if pending retry). If one home issuing server is offline, the app fails over seamlessly to any other active home issuing server (`6–24` available).

### 6.6 Normative HTTP Error Codes

| HTTP Status | `error` Code | Trigger & Required Body Fields |
|---|---|---|
| `400 Bad Request` | `invalid_wire_format` | Non-canonical `LockEntry`, non-zero `pow_nonce`, unsorted batch depth, wrong `network_id`, invalid URL/header |
| `403 Forbidden` | `unauthorized_peer` | Unknown or unauthenticated `X-Hmnn-Peer-Pub` / expired `±60s` timestamp |
| `409 Conflict` | `slot_conflict` | Competing valid `LockEntry` on slot (`min_entry`, `max_entry`, optional `commit_qc`) |
| `409 Conflict` | `anchor_root_exists` | Second distinct `depth == 0` for same `anchor_id` |
| `409 Conflict` | `nonce_replay` | Reused `X-Hmnn-Nonce` within `120s` |
| `410 Gone` | `cell_draining` | `depth == 0` rejected because `cell_mode == Draining` |
| `422 Unprocessable` | `stamp_required` / `invalid_stamp` / `invalid_delegation_cert` / `create_foreign_cell_forbidden` / `split_limit_exceeded` / `anchor_limit_exceeded` / `invalid_signature` | Missing `StampAttachment` (`depth == 0` or `required_postage > 0`), invalid `cell_stamp` / expired `DelegationCert` / `cert_seq < min_cert_seq`, foreign `CREATE` stamp, or `MAX_SPLITS_PER_PATH = 6` / `16_384` cap violation |
| `429 Too Many Requests` | `quota_exhausted` | One of the 3 GCRA foreign leaky buckets (`Q_cell_day`, issuing-server `25 %` sub-cap, `Q_global_day`) exceeded; includes `Retry-After` (nothing written, **`cell_stamp` remains valid & reusable**) |
| `503 Service Unavailable` | `roster_stalled` / `self_freeze` | H4 write-fence (`> 48h` without quorum) or H5 VM-rollback `Self-Freeze`; read endpoints stay online |

---

## 7. 3-Step `EpochFrozenSnapshot`, 256-Bucket Anti-Entropy (`8 KB`), `redb` Schema & Shadow-Warm-Up

### 7.1 3-Step `EpochFrozenSnapshot(E)` Execution

Snapshot Epoch `E` rotates monthly (`30 days`) or on-demand (e.g., to unfreeze a node recovering from `Self-Freeze` or onboard a new operator), decoupled from cold `Roster` governance:

1. **Step 1 — Write Cutover (`T_freeze`):**
   - Nodes stop admitting new writes into `SLOT_LOCKS_{E}` and route all new writes into `SLOT_LOCKS_{E+1}`.
   - If a `depth >= 1` child in Epoch `E+1` references a parent only in `SLOT_LOCKS_{E}`, reads resolve seamlessly across `E` and `E+1`.
2. **Step 2 — `60s` Delta Reconciliation & `Heal-Before-Sign`:**
   - During `[T_freeze, T_freeze + 60s]`, peers pull final deltas from all reachable `N - 1` neighbors (`GET /v1/sync/delta`) and run `Heal-Before-Sign`: any slot in `Conflict` that has a valid `CommitQc` from any peer is promoted to `Finalized`. Unhealed `Conflict` slots remain tombstoned deterministically as `Conflict(min_entry, max_entry)`.
3. **Step 3 — Deterministic 256-Bucket Anti-Entropy & 2-Part Streaming Digest (`0 B` Nullifier DB):**
   - Active slots in `SLOT_LOCKS_{E}` are partitioned into **256 fixed prefix buckets** by `anchor_id[0]` (`0x00..=0xFF`).
   - Within each bucket `b`, records are iterated in ascending lexicographic `(slot, entry_hash)` order:
     - `bucket_digest[b] = SHA-256(b"HUMOCO_HMNN_SNAP_V1" || 0x01 || epoch_le || b || slot_records...)` (where each record contributes `slot[32B] || state_tag[1B] || branch_allowance[1B] || entry_a_hash[32B] || optional_entry_b_hash[32B] || qc_flag[1B]`).
     - The `256 × 32 B = 8_192 B` (`8 KiB`) bucket array allows mismatched nodes to pinpoint and re-sync **only differing prefix buckets** via `GET /v1/snapshot/{epoch}?bucket=<hex2>` without re-transferring terabytes!
   - Two streaming digests combine into `snapshot_root` (zero `passes_digest`, zero nullifier tables):
     1. `locks_digest = SHA-256(b"HUMOCO_HMNN_SNAP_V1" || 0x02 || epoch_le || bucket_digest[0..256])`
     2. `accounting_digest = SHA-256(b"HUMOCO_HMNN_SNAP_V1" || 0x04 || epoch_le || sorted_depth0_and_postage_counters)`
        iterating deterministically over `CommitQc`-finalized entries from Epoch `E` (bit-identical across all `N` nodes and surfaced in `GET /v1/status`).
     3. `snapshot_root = SHA-256(b"HUMOCO_HMNN_SNAP_V1" || 0x05 || network_id || epoch_le || locks_digest || accounting_digest)`
   - Nodes sign `snapshot_root` with hot `lock_sk` via `POST /v1/peer/pulse`; once `>= Q(N)` signatures assemble, `EpochFrozenSnapshot(E)` is finalized.

### 7.2 Shadow-Warm-Up (Zero-Downtime Restart Under Sustained Load) & H5 VM-Rollback Defense

On every restart:
1. Verify local `SigningState(write_seq, count, XOR_fingerprint)` in `redb` against stored entries (upgraded from `v1-archive`'s BLAKE3 to SHA-256).
2. Query `>= Q - 1` neighbors via `GET /v1/sync/delta` / `POST /v1/peer/pulse` for the highest stamp `(epoch_id, write_seq, signing_state_hash)` observed for `self.lock_pub`.
   - If any neighbor holds a strictly higher `write_seq` (or mismatched `signing_state_hash` at same `write_seq`) than local disk: an external VM snapshot rollback occurred → **latch `Self-Freeze` immediately** (`HTTP 503`, zero receipts signed) until the next `EpochFrozenSnapshot(E)` reconciles state cleanly.
3. **Shadow-Warm-Up (Intact Disk under Live Load):**
   - *Phase A (Delta Catch-up):* Pull parallel `GET /v1/sync/delta` from `>= Q - 1` peers until lag `< 1 s` (catches up cleanly bypassing leaky-bucket rejection; volatile GCRA RAM buckets stay fresh without DB/median hydration).
   - *Phase B (Shadow Live Ingress):* Enable inbound `POST /v1/lock` **shadow storage only** (persist valid incoming entries & `CommitQc`s durably, **without** signing `HmnnShardReceipt`s yet), then run one final delta pass up to the exact cutover sequence.
   - *Phase C (Active Cutover):* Flip `signing_ready = true` at exact zero-gap continuity with zero write pause!

### 7.3 `redb` Storage Schema & `O(k)` Retention Purge

| `redb` Table | Key | Value | Notes |
|---|---|---|---|
| `ROSTER_CHAIN` | `epoch_id: u32` | Canonical `RosterCheckpoint` + latest `RosterHeartbeat` | Unbroken proof chain from `epoch 0` |
| `CELL_STATE` | `u8` singleton key | `active_epoch`, `signed_roster_ts`, `self_freeze`, `delegations`, `revocations` | Atomic commit metadata |
| `FEDERATION_DIR` | `u8` singleton key | Latest validated `FederationDirectory` (`~35 KB` at `500` cells) | `70B` `AlliedCellEntry` records (`status`, `root_stamp_pub`, `min_cert_seq`) |
| `SLOT_LOCKS_{E}` | `slot: [u8; 32]` | `SlotRecord` (`FirstWrite`/`Conflict`/`Finalized`/`DualQcLocked` + `branch_allowance: u8` + `path_split_count: u8`) | Isolated active vs. frozen epoch tables (`slotE` / `slotE1`), `+1B branch_allowance` |
| `ANCHOR_META` | `anchor_id: [u8; 32]` | `root_slot`, `retain_until_quarter`, `entry_count: u16` | Enforces 1 root/anchor & `16_384` cap |
| `RETENTION_INDEX` | `(retain_until_quarter: u16, anchor_id: [u8; 32])` | `()` | Enables `O(k)` expiry scan without full table sweep |
| `INGRESS_LOG` | `write_seq: u64` | Compact delta log entry + `branch_allowance` + optional `StampAttachment` | Monotonic cursor for `GET /v1/sync/delta` |
| `SNAPSHOT_ROOTS` | `epoch_id: u32` | `EpochFrozenSnapshot` + `256 × 32B` bucket digests + accounting totals | Immutable frozen checkpoints |
| `SIGNING_STATE` | `u8` (`0`) | `(epoch_id, write_seq, count, sha256_xor_fingerprint, corrupt)` | `v1-archive` latch upgraded to SHA-256 + H5 VM stamp |

*(Zero `SPENT_PASSES` nullifier tables on disk! Volatile RAM adds only `~200 KB` total for 500 partner cells + 10k server LRU sub-buckets + 16B global foreign cap.)*

**Retention Purge Rule (H4 Invariant):**
A bucket/anchor and all its slots may be physically purged from RAM and `redb` **if and only if**:
$$\min(\text{local\_utc},\ \text{signed\_roster\_ts}) > \text{quarter\_end\_exclusive}(\text{retain\_until\_quarter}) + 30\text{d} + 1\text{d}$$
*(Zero fallback to raw `local_utc`; if `roster_stalled`, expired anchors simply stay safely retained until quorum resumes.)*

---

## 8. Golden Test Vectors (KATs), Extended `TLA+` Verification & Acceptance Checklist

### 8.1 Mandatory Known-Answer Tests (Day 1 in `humoco-proto/src/hmnn/`)

Before implementing daemon networking, `humoco-proto/src/hmnn/` MUST lock deterministic KAT golden vectors across Rust native and `wasm32-unknown-unknown`:
1. **`KAT-01` (`HmnnAnchorParams` & `anchor_id`):** Fixed `network_id`, `creator_root_pub`, `retain_until_quarter = 8160` (`2040-Q1`) → verify exact 66-byte serialization, `anchor_id` under `HUMOCO_HMNN_ANCHOR_V1\0`, and non-collision with `HUMOCO_ANCHOR_MANIFEST_V1\0`.
2. **`KAT-02` (`QuorumSigBundle` & `CommitQc`):** `N = 7`, `Q = 5`, deterministic Ed25519 keys sorted ascending; verify `signer_bitmap` bitmask (`0b0011_111` vs non-canonical high bits `0b1000_0000` rejected!), strict signature check, and `HmnnEquivocationProof` detection on two distinct `entry_hash` receipts.
3. **`KAT-03` (`branch_allowance` 50/50 Inheritance & Conservation):** Exhaustive tree check across `initial_allowance ∈ {127, 255}`, `MAX_SPLITS_PER_PATH = 6` (`floor(M/2)` / `floor((M-1)/2)`), `MAX_PATH_DEPTH = 256`, proving `sum(covered) + sum(leaf) == initial_allowance + 1` and verifying that exhausting a `1 €` saboteur branch (`63` splits/hops) leaves sibling branches untouched.
4. **`KAT-04` (`EpochFrozenSnapshot` 256-Bucket Digest):** Fixed 4 slots (including `branch_allowance`) across 3 `anchor_id[0]` buckets (`0x00`, `0x42`, `0xFF`) and 2 `depth == 0` `CommitQc` anchors → verify bit-identical `locks_digest`, `accounting_digest`, and `snapshot_root` (no `passes_digest`).
5. **`KAT-05` (`DelegationCert`, Key-Tweaking, `bundle_root`, Blind Stamp & `PeerEnvelopeDigest`):** Fixed `root_stamp_sk`, `DelegationCert` (`141B` packed), `HUMOCO_STAMP_TWEAK_V1`, `HUMOCO_BUNDLE_ROOT_V1`, `HUMOCO_STAMP_MSG_V1`, ROS-safe Blind-Schnorr (`Ristretto255`) and `RSABSSA` signatures, `X-Hmnn-*` `PeerEnvelopeDigest`, plus rejecting `CREATE` stamps from foreign cells and confirming `pow_nonce == 0`.

### 8.2 Extended `TLA+` Model Checking Gate (`Run 0..=4` Extensions)

Extend the existing exhaustive `K = 7, Q = 5, f = 2` TLA+ model (`HMNN_V2_BLUEPRINT.md` §2.4) and verify all invariants + calibrated failure counterexamples (`calib_*`) before writing daemon code:
1. Organic growth from `N = 1..=4` via `max(1, min(4, floor((K - 1) / 3)))` and separate add/remove caps + `7d` notice without single-operator veto.
2. Instant `0d` `HotKeyRevocation`, `DelegationCert` `min_cert_seq` revocation, and voluntary / `HmnnEquivocationProof` removals.
3. Top-of-hour `RosterHeartbeat` capped by `roster_valid_until`, **never** signed for `Roster_E` once `Roster_{E+1}` is active, and decoupled `48h` `ROSTER_STALL_TIMEOUT` (`roster_stalled` resumable upon `>= Q` recovery).
4. External VM-rollback stamp triggering `Self-Freeze` on Epoch `E` and clean re-entry at `EpochFrozenSnapshot(E)` (with `256`-bucket reconciliation & `QC_E`-healing).
5. Shadow-Warm-Up zero-gap cutover, `Tip-Only 0-RTT CommitQc` offline POS safety within `24h` freshness, and `branch_allowance` conservation across split/conflict healing.

### 8.3 Deterministic Simulation Testing (DST), Stage Rollout & Day-1 Acceptance Checklist

- **2-Stage Implementation Gate (`docs/plans/HMNN_V2_ANTI_SPAM_AND_INCENTIVES_PLAN.md` §6.2):** Stage 1 implements `+1B` `branch_allowance` & pure 50/50 split inheritance + property tests; Stage 2 adds `70B` `FederationDirectory` entries, `DelegationCert`, ROS-safe Blind-Schnorr / `RSABSSA`, `POST /v1/stamp/issue`, mandatory 4-step sibling verification behind relay, 3 GCRA leaky buckets, and wallet retry/failover handling.
- **7-Node DST Harness:** Single-binary deterministic simulator running `N = 7, Q = 5` nodes over simulated HTTP/2 with fault injection (network partitions, `±15m` clock drift, packet delays triggering `400 ms` client failover, crash-restarts under sustained load with Shadow-Warm-Up, VM snapshot rollbacks triggering `Self-Freeze`, `2` Byzantine equivocating or dishonest relay nodes, `epoch_month` `+7d` rollover with `429` backoffs preserving `cell_stamp`, and `Draining` retirement).
- **Zero-Regression & Security Gates:** `#![forbid(unsafe_code)]`, `cargo clippy --all-targets -- -D warnings`, `cargo fuzz` on binary parsers (`LockBatchRequest`, `DeltaPageResponse`, `RosterCheckpoint`, `FederationDirectory`), single-job `cargo mutants` on consensus/quota/snapshot paths (`0 missed` meaningful mutants), and clean `human-money-core` / `human-money-app` / `humoco-wot` cross-crate KAT parity (`0` changes in `humoco-sync`).
