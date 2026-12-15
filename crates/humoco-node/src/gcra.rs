//! Three volatile continuous GCRA daily leaky buckets (`SPEC.md` §5.3).
//!
//! Zero DB persistence, zero IP bans, zero PoW:
//! 1. Partner cell bucket (`Q_cell_day = 5_000`, burst `10_000`, or local B2B `custom_Q_day`).
//! 2. Issuing server sub-bucket LRU (`10_000` entries, `floor(Q_cell_day * server_share_bps / 10_000)`).
//! 3. Global foreign postage bucket (`Q_global_day = 50_000`, burst `100_000`).

use humoco_proto::hmnn::{
    MAX_SERVER_SHARE_BPS, Q_CELL_DAY, Q_GLOBAL_BURST, Q_GLOBAL_DAY, SUB_BUCKET_LRU_CAP,
};
use std::collections::{HashMap, VecDeque};

const MS_PER_DAY: u128 = 86_400_000;

/// Error returned when any of the 3 GCRA buckets lacks capacity (`HTTP 429 quota_exhausted`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcraQuotaError {
    /// Suggested retry delay in whole seconds (`>= 1`).
    pub retry_after_secs: u64,
    /// Name of the exhausted bucket (`partner_cell`, `issuing_server_subcap`, or `global_foreign`).
    pub bucket: &'static str,
}

#[derive(Clone, Copy, Debug, Default)]
struct GcraState {
    /// Theoretical Arrival Time (in milliseconds).
    tat_ms: u64,
    /// Last access sequence for O(1) amortized LRU eviction.
    last_touch: u64,
}

/// Evaluates continuous GCRA without mutating state, returning `Ok(new_tat_ms)` or `Err(wait_ms)`.
fn eval_gcra(
    tat_ms: u64,
    now_ms: u64,
    rate_per_day: u64,
    burst_units: u64,
    units: u64,
) -> Result<u64, u64> {
    if units == 0 {
        return Ok(tat_ms);
    }
    if rate_per_day == 0 || units > burst_units {
        return Err(86_400_000);
    }
    let cost_ms = ((u128::from(units) * MS_PER_DAY) / u128::from(rate_per_day)).max(1);
    let burst_ms = (u128::from(burst_units) * MS_PER_DAY) / u128::from(rate_per_day);
    let base_tat = u128::from(tat_ms).max(u128::from(now_ms));
    let new_tat = base_tat.saturating_add(cost_ms);
    let allow_at = new_tat.saturating_sub(burst_ms);
    if u128::from(now_ms) < allow_at {
        let wait_ms = (allow_at - u128::from(now_ms)).max(1_000);
        Err(u64::try_from(wait_ms).unwrap_or(86_400_000))
    } else {
        Ok(u64::try_from(new_tat).unwrap_or(u64::MAX))
    }
}

/// Three continuous GCRA daily leaky buckets (`~200 KB` total volatile RAM).
#[derive(Debug)]
pub struct ForeignPostageGcra {
    /// Optional out-of-protocol bilateral hosting override: `cell_id -> custom_Q_day`.
    custom_cell_rates: HashMap<[u8; 32], u64>,
    /// Bucket 1: Per partner cell GCRA state.
    cell_buckets: HashMap<[u8; 32], GcraState>,
    /// Bucket 2: Bounded `(issuer_cell_id, server_id)` LRU map (`<= SUB_BUCKET_LRU_CAP`).
    server_sub_buckets: HashMap<([u8; 32], u16), GcraState>,
    server_lru_queue: VecDeque<(([u8; 32], u16), u64)>,
    lru_cap: usize,
    touch_counter: u64,
    /// Bucket 3: Global foreign postage GCRA state.
    global_bucket: GcraState,
}

impl Default for ForeignPostageGcra {
    fn default() -> Self {
        Self::new(HashMap::new())
    }
}

impl ForeignPostageGcra {
    /// Creates a new GCRA meter with optional bilateral `custom_Q_day` overrides.
    pub fn new(custom_cell_rates: HashMap<[u8; 32], u64>) -> Self {
        Self {
            custom_cell_rates,
            cell_buckets: HashMap::new(),
            server_sub_buckets: HashMap::new(),
            server_lru_queue: VecDeque::new(),
            lru_cap: SUB_BUCKET_LRU_CAP,
            touch_counter: 0,
            global_bucket: GcraState::default(),
        }
    }

    /// Returns the effective daily rate and burst for `issuer_cell_id`.
    pub fn cell_rate_and_burst(&self, issuer_cell_id: &[u8; 32]) -> (u64, u64) {
        let rate = self
            .custom_cell_rates
            .get(issuer_cell_id)
            .copied()
            .unwrap_or(Q_CELL_DAY);
        (rate, rate.saturating_mul(2))
    }

    /// Atomically checks and consumes `units` across all 3 GCRA buckets.
    ///
    /// On failure, **none** of the 3 buckets are modified.
    pub fn try_consume(
        &mut self,
        issuer_cell_id: [u8; 32],
        server_id: u16,
        server_share_bps: u16,
        units: u64,
        now_ms: u64,
    ) -> Result<(), GcraQuotaError> {
        if units == 0 {
            return Ok(());
        }
        let share_bps = u64::from(server_share_bps.min(MAX_SERVER_SHARE_BPS));
        let (cell_rate, cell_burst) = self.cell_rate_and_burst(&issuer_cell_id);
        let sub_rate = (cell_rate.saturating_mul(share_bps)) / 10_000;
        let sub_burst = sub_rate.saturating_mul(2);

        let cell_tat = self
            .cell_buckets
            .get(&issuer_cell_id)
            .map(|s| s.tat_ms)
            .unwrap_or(0);
        let new_cell_tat =
            eval_gcra(cell_tat, now_ms, cell_rate, cell_burst, units).map_err(|wait_ms| {
                GcraQuotaError {
                    retry_after_secs: wait_ms.div_ceil(1_000).max(1),
                    bucket: "partner_cell",
                }
            })?;

        let sub_key = (issuer_cell_id, server_id);
        let sub_tat = self
            .server_sub_buckets
            .get(&sub_key)
            .map(|s| s.tat_ms)
            .unwrap_or(0);
        let new_sub_tat =
            eval_gcra(sub_tat, now_ms, sub_rate, sub_burst, units).map_err(|wait_ms| {
                GcraQuotaError {
                    retry_after_secs: wait_ms.div_ceil(1_000).max(1),
                    bucket: "issuing_server_subcap",
                }
            })?;

        let new_global_tat = eval_gcra(
            self.global_bucket.tat_ms,
            now_ms,
            Q_GLOBAL_DAY,
            Q_GLOBAL_BURST,
            units,
        )
        .map_err(|wait_ms| GcraQuotaError {
            retry_after_secs: wait_ms.div_ceil(1_000).max(1),
            bucket: "global_foreign",
        })?;

        // All 3 buckets passed — commit all updates atomically.
        self.touch_counter = self.touch_counter.saturating_add(1);
        let touch = self.touch_counter;

        self.cell_buckets.insert(
            issuer_cell_id,
            GcraState {
                tat_ms: new_cell_tat,
                last_touch: touch,
            },
        );
        self.insert_sub_bucket(
            sub_key,
            GcraState {
                tat_ms: new_sub_tat,
                last_touch: touch,
            },
        );
        self.global_bucket = GcraState {
            tat_ms: new_global_tat,
            last_touch: touch,
        };
        Ok(())
    }

    fn insert_sub_bucket(&mut self, key: ([u8; 32], u16), state: GcraState) {
        self.server_sub_buckets.insert(key, state);
        self.server_lru_queue.push_back((key, state.last_touch));
        while self.server_sub_buckets.len() > self.lru_cap {
            if let Some((evict_key, touch_at_push)) = self.server_lru_queue.pop_front() {
                if let Some(cur) = self.server_sub_buckets.get(&evict_key) {
                    if cur.last_touch == touch_at_push {
                        self.server_sub_buckets.remove(&evict_key);
                    }
                }
            } else {
                break;
            }
        }
    }

    /// Estimates currently available global foreign postage units for `GET /v1/status`.
    pub fn global_remaining_units(&self, now_ms: u64) -> u64 {
        let debt_ms = self.global_bucket.tat_ms.saturating_sub(now_ms);
        let debt_units =
            u64::try_from((u128::from(debt_ms) * u128::from(Q_GLOBAL_DAY)) / MS_PER_DAY)
                .unwrap_or(Q_GLOBAL_BURST);
        Q_GLOBAL_BURST.saturating_sub(debt_units)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gcra_atomicity_on_subcap_and_global_exhaustion() {
        let mut gcra = ForeignPostageGcra::default();
        let cell_b = [0xBB; 32];
        let now_ms = 1_797_000_000_000;

        // Server 1 has 25% share -> sub_rate = 1_250/day, sub_burst = 2_500
        // Consume 2_500 via server 1 (in batches of 128) -> succeeds
        let mut consumed = 0u64;
        while consumed + 128 <= 2_500 {
            gcra.try_consume(cell_b, 1, 2_500, 128, now_ms).unwrap();
            consumed += 128;
        }
        let rem = 2_500 - consumed;
        if rem > 0 {
            gcra.try_consume(cell_b, 1, 2_500, rem, now_ms).unwrap();
        }
        let before_fail_global = gcra.global_remaining_units(now_ms);

        // Next 1 unit on server 1 must fail on issuing_server_subcap WITHOUT mutating global or cell!
        let err = gcra.try_consume(cell_b, 1, 2_500, 1, now_ms).unwrap_err();
        assert_eq!(err.bucket, "issuing_server_subcap");
        assert!(err.retry_after_secs >= 1);
        assert_eq!(gcra.global_remaining_units(now_ms), before_fail_global);

        // Sibling server 2 in the SAME cell B is completely unaffected (75% capacity free!)
        gcra.try_consume(cell_b, 2, 2_500, 128, now_ms).unwrap();
    }

    #[test]
    fn test_gcra_custom_cell_rate_override() {
        let vip_cell = [0xAA; 32];
        let mut overrides = HashMap::new();
        overrides.insert(vip_cell, 20_000);
        let mut gcra = ForeignPostageGcra::new(overrides);
        let now_ms = 1_797_000_000_000;

        // Server subcap becomes 25% of 20_000 = 5_000/day, burst 10_000
        gcra.try_consume(vip_cell, 1, 2_500, 5_000, now_ms).unwrap();
        gcra.try_consume(vip_cell, 1, 2_500, 5_000, now_ms).unwrap();
        let err = gcra.try_consume(vip_cell, 1, 2_500, 1, now_ms).unwrap_err();
        assert_eq!(err.bucket, "issuing_server_subcap");
    }

    #[test]
    fn test_gcra_burst_boundary_zero_rate_and_exact_retry_after() {
        let cell_b = [0xBC; 32];
        let zero_cell = [0x00; 32];
        let now_ms = 1_797_000_000_000;

        let mut overrides = HashMap::new();
        overrides.insert(zero_cell, 0);
        let mut gcra = ForeignPostageGcra::new(overrides);

        // rate_per_day == 0 rejected even when units <= burst_units (both 0)
        let err_zero = gcra
            .try_consume(zero_cell, 1, 2_500, 1, now_ms)
            .unwrap_err();
        assert_eq!(err_zero.bucket, "partner_cell");
        assert_eq!(err_zero.retry_after_secs, 86_400);

        // units > burst_units rejected immediately (2501 > 2500 for 25% of 5_000)
        let err_over = gcra
            .try_consume(cell_b, 1, 2_500, 2_501, now_ms)
            .unwrap_err();
        assert_eq!(err_over.bucket, "issuing_server_subcap");
        assert_eq!(err_over.retry_after_secs, 86_400);

        // Exact burst_units == 2500 allowed, then 1 more unit requires exact 69_120 ms -> 70s retry
        gcra.try_consume(cell_b, 1, 2_500, 2_500, now_ms).unwrap();
        let err_wait = gcra.try_consume(cell_b, 1, 2_500, 1, now_ms).unwrap_err();
        assert_eq!(err_wait.bucket, "issuing_server_subcap");
        assert_eq!(err_wait.retry_after_secs, 70);
    }

    #[test]
    fn test_gcra_sub_bucket_lru_eviction_preserves_recent_server() {
        let mut gcra = ForeignPostageGcra {
            lru_cap: 2,
            ..Default::default()
        };
        let cell_b = [0xCD; 32];
        let now_ms = 1_797_000_000_000;

        // Consume nearly all burst on server 1, touch server 2, re-touch server 1, then insert server 3
        gcra.try_consume(cell_b, 1, 2_500, 2_499, now_ms).unwrap();
        gcra.try_consume(cell_b, 2, 2_500, 1, now_ms).unwrap();
        gcra.try_consume(cell_b, 1, 2_500, 1, now_ms).unwrap();
        gcra.try_consume(cell_b, 3, 2_500, 1, now_ms).unwrap();

        assert_eq!(gcra.server_sub_buckets.len(), 2);
        assert!(gcra.server_sub_buckets.contains_key(&(cell_b, 1)));
        assert!(!gcra.server_sub_buckets.contains_key(&(cell_b, 2)));
        assert!(gcra.server_sub_buckets.contains_key(&(cell_b, 3)));
    }

    #[test]
    fn test_gcra_global_remaining_units_tracks_consumption_and_refill() {
        let mut gcra = ForeignPostageGcra::default();
        let cell_b = [0xDE; 32];
        let now_ms = 1_797_000_000_000;

        assert_eq!(gcra.global_remaining_units(now_ms), Q_GLOBAL_BURST);
        gcra.try_consume(cell_b, 1, 2_500, 2_500, now_ms).unwrap();
        assert_eq!(gcra.global_remaining_units(now_ms), Q_GLOBAL_BURST - 2_500);

        // 2_500 global units at 50_000/day = 4_320_000 ms debt -> after 2_160_000 ms (36m), half leaked
        assert_eq!(
            gcra.global_remaining_units(now_ms + 2_160_000),
            Q_GLOBAL_BURST - 1_250
        );
    }
}
