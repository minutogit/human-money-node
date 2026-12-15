//! Pure, I/O-free Start-Guthaben (`branch_allowance`), `T(q)` quarter grace,
//! and UTC `epoch_month` rules (`SPEC.md` §5.1–§5.2).

use crate::constants::{
    CREATE_WEIGHT_CLASSES, DEFAULT_INITIAL_ALLOWANCE, EPOCH_MONTH_BASE_YEAR,
    LARGE_INITIAL_ALLOWANCE, MAX_HMNN_RETENTION_QUARTERS, POSTAGE_WEIGHT_CLASSES,
    QUARTER_GRACE_SECS, STAMP_NEXT_MONTH_SKEW_SECS, STAMP_PREV_MONTH_GRACE_SECS,
};
use crate::error::HmnnWireError;
use humoco_proto::{decode_quarter, encode_quarter, quarter_end_exclusive_secs, quarter_of_timestamp_ms};

/// Deterministic inheritance result for a `depth >= 1` child spend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildAllowanceOutcome {
    /// Budget available to this child entry from its parent's output (`0..=255`).
    pub available_from_parent: u8,
    /// `branch_allowance` stored on the child's slot in `SLOT_LOCKS_{E}` (`0..=255`).
    pub stored_branch_allowance: u8,
    /// `0` if covered by `available_from_parent > 0`, otherwise `T(expiry_q)`.
    pub required_postage: u16,
}

/// Computes raw duration factor `T_raw(delta_q)` (`SPEC.md` §5.1).
///
/// - `0..=12` quarters (`<= 3y`): `1`
/// - `13..=24` quarters (`<= 6y`): `2`
/// - `25..=36` quarters (`<= 9y`): `3`
/// - `37..=44` quarters (`> 9y..=11y`): `4`
pub fn duration_factor_raw(
    retain_until_quarter: u16,
    now_quarter: u16,
) -> Result<u16, HmnnWireError> {
    decode_quarter(retain_until_quarter)
        .map_err(|_| HmnnWireError::InvalidRetention("invalid retain_until_quarter"))?;
    decode_quarter(now_quarter)
        .map_err(|_| HmnnWireError::InvalidRetention("invalid now_quarter"))?;
    let delta_q = retain_until_quarter.saturating_sub(now_quarter);
    match delta_q {
        0..=12 => Ok(1),
        13..=24 => Ok(2),
        25..=36 => Ok(3),
        37..=MAX_HMNN_RETENTION_QUARTERS => Ok(4),
        _ => Err(HmnnWireError::InvalidRetention(
            "retain_until_quarter exceeds MAX_HMNN_RETENTION_QUARTERS",
        )),
    }
}

/// Computes `T(q)` with `7d` (`QUARTER_GRACE_SECS`) UTC quarter rollover grace (`SPEC.md` §5.1).
///
/// During the first 7 days of a new UTC quarter, servers accept `min(T_raw(now_q), T_raw(now_q - 1))`
/// (capped to valid bounds so an extra quarter in `now_q - 1` never exceeds `44` unless `now_q` is also `<= 44`).
pub fn duration_factor_with_grace(
    retain_until_quarter: u16,
    now_utc_secs: u64,
) -> Result<u16, HmnnWireError> {
    let now_ms = now_utc_secs
        .checked_mul(1_000)
        .ok_or(HmnnWireError::InvalidRetention("timestamp overflow"))?;
    let now_q = quarter_of_timestamp_ms(now_ms)
        .ok_or(HmnnWireError::InvalidRetention("invalid UTC timestamp"))?;
    let t_now = duration_factor_raw(retain_until_quarter, now_q)?;
    let prev_q = now_q.saturating_sub(1);
    if let Ok(prev_end_secs) = quarter_end_exclusive_secs(prev_q) {
        if now_utc_secs >= prev_end_secs
            && now_utc_secs < prev_end_secs.saturating_add(QUARTER_GRACE_SECS)
        {
            if let Ok(t_prev) = duration_factor_raw(retain_until_quarter, prev_q) {
                return Ok(t_now.min(t_prev));
            }
        }
    }
    Ok(t_now)
}

/// Validates `initial_allowance ∈ {127, 255}` and returns `W_create = (initial_allowance + 1) * T(q)`.
pub fn required_create_weight(initial_allowance: u8, t_q: u16) -> Result<u16, HmnnWireError> {
    if initial_allowance != DEFAULT_INITIAL_ALLOWANCE && initial_allowance != LARGE_INITIAL_ALLOWANCE
    {
        return Err(HmnnWireError::InvalidAllowance(
            "initial_allowance must be 127 or 255",
        ));
    }
    if !(1..=4).contains(&t_q) {
        return Err(HmnnWireError::InvalidAllowance(
            "duration factor T(q) must be in 1..=4",
        ));
    }
    let count = u16::from(initial_allowance) + 1;
    count
        .checked_mul(t_q)
        .ok_or(HmnnWireError::InvalidAllowance("W_create overflow"))
}

/// Selects the smallest canonical `CREATE` weight class `{128, 256, 512, 1024}` covering `required`.
pub fn select_create_weight_class(required: u16) -> Option<u16> {
    CREATE_WEIGHT_CLASSES
        .into_iter()
        .find(|&wc| wc >= required)
}

/// Selects the smallest canonical `POSTAGE` weight class `{4, 16, 64, 128}` covering `required`.
pub fn select_postage_weight_class(required: u16) -> Option<u16> {
    POSTAGE_WEIGHT_CLASSES
        .into_iter()
        .find(|&wc| wc >= required)
}

/// Computes the available allowance `M` inherited by `output_branch` (`0` or `1`) from a parent
/// slot's stored `parent_branch_allowance` and `parent_has_change` flag (`SPEC.md` §5.1).
///
/// Conservation identity:
/// - If `!parent_has_change`: `output_branch == 0` gets `parent_branch_allowance`.
/// - If `parent_has_change`: `output 0` gets `ceil(M_rem / 2) = (M_rem + 1) / 2` and
///   `output 1` gets `floor(M_rem / 2) = M_rem / 2`, where `M_rem = parent_branch_allowance`.
///   Wait: when a parent had input budget `M_in > 0`, it stored `M_rem = M_in - 1`.
///   Therefore `ceil((M_in - 1) / 2) = floor(M_in / 2)` and `floor((M_in - 1) / 2) = M_rem / 2`!
pub fn output_available_allowance(
    parent_branch_allowance: u8,
    parent_has_change: bool,
    output_branch: u8,
) -> Result<u8, HmnnWireError> {
    if output_branch > 1 {
        return Err(HmnnWireError::InvalidAllowance("output_branch must be 0 or 1"));
    }
    if !parent_has_change {
        if output_branch != 0 {
            return Err(HmnnWireError::InvalidAllowance(
                "parent has no change output for output_branch 1",
            ));
        }
        return Ok(parent_branch_allowance);
    }
    let rem = u16::from(parent_branch_allowance);
    if output_branch == 0 {
        Ok(((rem + 1) / 2) as u8)
    } else {
        Ok((rem / 2) as u8)
    }
}

/// Deterministically evaluates a `depth >= 1` spend against its parent slot (`SPEC.md` §5.1).
pub fn derive_child_allowance(
    parent_branch_allowance: u8,
    parent_has_change: bool,
    output_branch: u8,
    expiry_t: u16,
) -> Result<ChildAllowanceOutcome, HmnnWireError> {
    if !(1..=4).contains(&expiry_t) {
        return Err(HmnnWireError::InvalidAllowance(
            "duration factor T(q) must be in 1..=4",
        ));
    }
    let available =
        output_available_allowance(parent_branch_allowance, parent_has_change, output_branch)?;
    if available > 0 {
        Ok(ChildAllowanceOutcome {
            available_from_parent: available,
            stored_branch_allowance: available - 1,
            required_postage: 0,
        })
    } else {
        Ok(ChildAllowanceOutcome {
            available_from_parent: 0,
            stored_branch_allowance: 0,
            required_postage: expiry_t,
        })
    }
}

/// Encodes `(year, month)` (`year >= 2020`, `month in 1..=12`) as `(year - 2020) * 12 + (month - 1)`.
pub fn encode_epoch_month(year: u16, month: u8) -> Result<u16, HmnnWireError> {
    if year < EPOCH_MONTH_BASE_YEAR || !(1..=12).contains(&month) {
        return Err(HmnnWireError::InvalidStamp("epoch_month out of range"));
    }
    let y_off = year - EPOCH_MONTH_BASE_YEAR;
    y_off
        .checked_mul(12)
        .and_then(|v| v.checked_add(u16::from(month - 1)))
        .ok_or(HmnnWireError::InvalidStamp("epoch_month overflow"))
}

/// Decodes an encoded `epoch_month` back into `(year, month)`.
pub fn decode_epoch_month(encoded: u16) -> Result<(u16, u8), HmnnWireError> {
    let year = EPOCH_MONTH_BASE_YEAR
        .checked_add(encoded / 12)
        .ok_or(HmnnWireError::InvalidStamp("epoch_month year overflow"))?;
    let month = (encoded % 12) as u8 + 1;
    Ok((year, month))
}

/// Converts UTC Unix seconds into Gregorian `(year, month, day_of_month)` (`1..=31`).
pub fn utc_secs_to_ymd(secs: u64) -> Result<(u16, u8, u8), HmnnWireError> {
    let days = i64::try_from(secs / 86_400)
        .map_err(|_| HmnnWireError::InvalidStamp("timestamp out of range"))?;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    Ok((
        u16::try_from(year).map_err(|_| HmnnWireError::InvalidStamp("year out of range"))?,
        u8::try_from(m).map_err(|_| HmnnWireError::InvalidStamp("month out of range"))?,
        u8::try_from(d).map_err(|_| HmnnWireError::InvalidStamp("day out of range"))?,
    ))
}

/// Converts Gregorian `(year, month, 1)` `00:00:00Z` to UTC Unix seconds.
pub fn ymd_first_utc_secs(year: u16, month: u8) -> Result<u64, HmnnWireError> {
    if !(1..=12).contains(&month) {
        return Err(HmnnWireError::InvalidStamp("invalid month"));
    }
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let m = i64::from(month);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400).map_err(|_| HmnnWireError::InvalidStamp("pre-epoch timestamp"))
}

/// Maps UTC Unix seconds to encoded `epoch_month`.
pub fn epoch_month_of_utc_secs(secs: u64) -> Result<u16, HmnnWireError> {
    let (y, m, _) = utc_secs_to_ymd(secs)?;
    encode_epoch_month(y, m)
}

/// Checks whether `stamp_epoch_month` is valid at `now_utc_secs` (`SPEC.md` §5.2):
/// current UTC month, OR previous month within `+7d`, OR next month within `+24h`.
pub fn is_valid_stamp_epoch_month(stamp_epoch_month: u16, now_utc_secs: u64) -> bool {
    let Ok(now_month) = epoch_month_of_utc_secs(now_utc_secs) else {
        return false;
    };
    if stamp_epoch_month == now_month {
        return true;
    }
    let Ok((now_y, now_m)) = decode_epoch_month(now_month) else {
        return false;
    };
    let Ok(month_start) = ymd_first_utc_secs(now_y, now_m) else {
        return false;
    };
    if now_month > 0 && stamp_epoch_month == now_month - 1 {
        return now_utc_secs < month_start.saturating_add(STAMP_PREV_MONTH_GRACE_SECS);
    }
    if stamp_epoch_month == now_month.saturating_add(1) {
        let (next_y, next_m) = if now_m == 12 {
            (now_y.saturating_add(1), 1)
        } else {
            (now_y, now_m + 1)
        };
        if let Ok(next_start) = ymd_first_utc_secs(next_y, next_m) {
            return now_utc_secs.saturating_add(STAMP_NEXT_MONTH_SKEW_SECS) >= next_start;
        }
    }
    false
}

/// Helper mapping `(year, quarter)` to `encode_quarter` without exposing extra error conversions.
pub fn utc_quarter_of_secs(secs: u64) -> Result<u16, HmnnWireError> {
    let (y, m, _) = utc_secs_to_ymd(secs)?;
    let q = (m - 1) / 3 + 1;
    encode_quarter(y, q).map_err(|_| HmnnWireError::InvalidRetention("quarter out of range"))
}
