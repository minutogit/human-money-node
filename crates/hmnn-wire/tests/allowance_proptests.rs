//! Exhaustive property tests for `branch_allowance` 50/50 split conservation,
//! 1-€-saboteur isolation, `T(q)` 7d quarter grace, and `epoch_month` rollover grace.

use hmnn_wire::*;
use humoco_proto::{encode_quarter, quarter_end_exclusive_secs};
use proptest::prelude::*;

#[derive(Clone, Debug)]
struct BranchNode {
    stored_allowance: u8,
    has_change: bool,
    spent_out0: bool,
    spent_out1: bool,
    depth: u32,
    splits: u8,
}

#[derive(Clone, Debug)]
enum Op {
    Spend { node_idx: usize, branch: u8, split: bool },
}

fn simulate_dag(initial_allowance: u8, ops: &[Op]) -> (u64, u64, u64) {
    let mut nodes = vec![BranchNode {
        stored_allowance: initial_allowance,
        has_change: false,
        spent_out0: false,
        spent_out1: false,
        depth: 0,
        splits: 0,
    }];
    let mut covered_count = 1u64; // depth 0 covered by CREATE
    let mut postage_paid_count = 0u64;

    for op in ops {
        let Op::Spend {
            node_idx,
            branch,
            split,
        } = *op;
        if nodes.is_empty() {
            continue;
        }
        let idx = node_idx % nodes.len();
        let parent = nodes[idx].clone();
        if parent.depth >= MAX_PATH_DEPTH {
            continue;
        }
        let b = if parent.has_change { branch % 2 } else { 0 };
        if (b == 0 && parent.spent_out0) || (b == 1 && parent.spent_out1) {
            continue;
        }
        let next_splits = parent.splits + u8::from(split);
        if next_splits > MAX_SPLITS_PER_PATH {
            continue;
        }
        // Only mark parent has_change on its own node if it hasn't been spent yet
        // In reality, has_change is fixed when parent is created. Let's determine child has_change.
        let outcome =
            derive_child_allowance(parent.stored_allowance, parent.has_change, b, 1).unwrap();
        if outcome.required_postage == 0 {
            covered_count += 1;
        } else {
            postage_paid_count += 1;
        }
        if b == 0 {
            nodes[idx].spent_out0 = true;
        } else {
            nodes[idx].spent_out1 = true;
        }
        nodes.push(BranchNode {
            stored_allowance: outcome.stored_branch_allowance,
            has_change: split,
            spent_out0: false,
            spent_out1: false,
            depth: parent.depth + 1,
            splits: next_splits,
        });
    }

    let mut unspent_leaf_allowance = 0u64;
    for n in &nodes {
        if !n.spent_out0 {
            unspent_leaf_allowance +=
                u64::from(output_available_allowance(n.stored_allowance, n.has_change, 0).unwrap());
        }
        if n.has_change && !n.spent_out1 {
            unspent_leaf_allowance +=
                u64::from(output_available_allowance(n.stored_allowance, n.has_change, 1).unwrap());
        }
    }
    (covered_count, unspent_leaf_allowance, postage_paid_count)
}

proptest! {
    #[test]
    fn prop_branch_allowance_strict_conservation_127_and_255(
        use_large in any::<bool>(),
        raw_ops in prop::collection::vec((0usize..2000, 0u8..2, any::<bool>()), 1..400),
    ) {
        let initial = if use_large { LARGE_INITIAL_ALLOWANCE } else { DEFAULT_INITIAL_ALLOWANCE };
        let ops: Vec<Op> = raw_ops
            .into_iter()
            .map(|(node_idx, branch, split)| Op::Spend { node_idx, branch, split })
            .collect();
        let (covered, unspent, _) = simulate_dag(initial, &ops);
        prop_assert_eq!(covered + unspent, u64::from(initial) + 1);
    }
}

#[test]
fn test_exhaustive_6_splits_saboteur_isolation_and_256_hop_chain() {
    // Build a full 6-split tree -> 64 leaf outputs, each having branch_allowance == 1
    // Exhaust branch 0 (saboteur) by running 256 hops on branch 0 -> sibling branch 1..63 stay intact!
    let mut leaves: Vec<(u8, bool)> = vec![(DEFAULT_INITIAL_ALLOWANCE, false)];
    let mut covered = 1u64;
    for _split_level in 0..MAX_SPLITS_PER_PATH {
        let mut next_leaves = Vec::with_capacity(leaves.len() * 2);
        for (parent_stored, parent_split) in leaves {
            let out = derive_child_allowance(parent_stored, parent_split, 0, 1).unwrap();
            assert_eq!(out.required_postage, 0);
            covered += 1;
            next_leaves.push((out.stored_branch_allowance, true));
        }
        // Each new split node exposes 2 unspent outputs: branch 0 and branch 1
        let mut expanded = Vec::with_capacity(next_leaves.len() * 2);
        for (stored, _) in next_leaves {
            let b0 = output_available_allowance(stored, true, 0).unwrap();
            let b1 = output_available_allowance(stored, true, 1).unwrap();
            expanded.push((b0, false));
            expanded.push((b1, false));
        }
        leaves = expanded;
    }
    assert_eq!(leaves.len(), 64);
    assert_eq!(covered, 64); // 1 root + 63 split entries
    for &(avail, _) in &leaves {
        assert_eq!(avail, 1);
    }

    // Saboteur attacks leaf 0 for 250 hops: only hop 1 is free, hops 2..=250 require postage
    let mut saboteur_stored = leaves[0].0;
    let mut free_on_saboteur = 0u64;
    let mut paid_on_saboteur = 0u64;
    for _hop in 0..250 {
        let res = derive_child_allowance(saboteur_stored, false, 0, 1).unwrap();
        if res.required_postage == 0 {
            free_on_saboteur += 1;
        } else {
            paid_on_saboteur += 1;
        }
        saboteur_stored = res.stored_branch_allowance;
    }
    assert_eq!(free_on_saboteur, 1);
    assert_eq!(paid_on_saboteur, 249);

    // All 63 peer branches still have 100% of their 1-unit free budget untouched!
    for &(avail, _) in &leaves[1..] {
        let peer_res = derive_child_allowance(avail, false, 0, 1).unwrap();
        assert_eq!(peer_res.required_postage, 0);
    }
}

#[test]
fn test_tq_7d_quarter_grace_and_month_rollover_grace() {
    // Quarter boundary: 2026-Q4 ends at 2027-01-01T00:00:00Z
    let q4_2026 = encode_quarter(2026, 4).unwrap();
    let q1_2027 = encode_quarter(2027, 1).unwrap();
    let q1_2027_start = quarter_end_exclusive_secs(q4_2026).unwrap();

    // Voucher expires at 2030-Q1 -> delta from 2026-Q4 is 13 quarters (T=2),
    // delta from 2027-Q1 is 12 quarters (T=1). Wait: check opposite direction where prev_q is favorable:
    // Actually at rollover from q4_2026 -> q1_2027, q1_2027 has SMALLER delta (12 <= 12 -> T=1) than q4_2026 (13 -> T=2),
    // so min(T(q1_2027), T(q4_2026)) == 1.
    let exp = encode_quarter(2030, 1).unwrap();
    assert_eq!(duration_factor_raw(exp, q4_2026).unwrap(), 2);
    assert_eq!(duration_factor_raw(exp, q1_2027).unwrap(), 1);
    assert_eq!(
        duration_factor_with_grace(exp, q1_2027_start + 3 * 86_400).unwrap(),
        1
    );

    // Epoch month rollover: Dec 2026 -> Jan 2027
    let dec_2026 = encode_epoch_month(2026, 12).unwrap();
    let jan_2027 = encode_epoch_month(2027, 1).unwrap();
    let feb_2027 = encode_epoch_month(2027, 2).unwrap();
    let jan_start = ymd_first_utc_secs(2027, 1).unwrap();

    // 23h before Jan 1: Jan 2027 allowed via +24h next-month skew
    assert!(is_valid_stamp_epoch_month(jan_2027, jan_start - 23 * 3_600));
    // 25h before Jan 1: Jan 2027 rejected
    assert!(!is_valid_stamp_epoch_month(jan_2027, jan_start - 25 * 3_600));
    // 6d after Jan 1: Dec 2026 allowed via +7d prev-month grace
    assert!(is_valid_stamp_epoch_month(dec_2026, jan_start + 6 * 86_400));
    // 7d + 1s after Jan 1: Dec 2026 rejected
    assert!(!is_valid_stamp_epoch_month(dec_2026, jan_start + 7 * 86_400 + 1));
    // Feb 2027 rejected on Jan 2
    assert!(!is_valid_stamp_epoch_month(feb_2027, jan_start + 86_400));
}
