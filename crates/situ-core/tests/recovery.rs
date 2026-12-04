use situ_core::{
    data::{Difference::*, compare},
    runtime::*,
    store,
};
use std::num::NonZeroUsize;
const ONE: NonZeroUsize = NonZeroUsize::MIN;
const TWO: NonZeroUsize = ONE.saturating_add(1);

#[test]
fn three_way_without_a_baseline_is_not_drift() {
    assert_eq!(compare(&1, None, Some(&2)), Unbaselined);
    assert_eq!(compare(&1, Some(&1), Some(&2)), LocalDrift);
    assert_eq!(compare(&1, Some(&2), Some(&3)), Conflict);
    assert_eq!(compare(&1, Some(&2), Some(&1)), Equal { repair_base: true });
    assert_eq!(compare(&1, None, None), Create);
}
#[test]
fn unknown_store_outcome_precedes_digest_checks() {
    for same in [true, false] {
        assert_eq!(
            store::recover(store::Outcome::Unknown, same),
            store::Recovery::BlockUnknown
        );
        assert_eq!(
            store::recover(store::Outcome::Committed, same),
            store::Recovery::RepairBaseline
        );
    }
}
#[test]
fn unknown_attempt_must_not_release_successors() {
    for target in [Target::Ok, Target::Skipped, Target::Blocked] {
        assert_eq!(
            recover(target, Previous::Unknown, true, TWO, Policy::OverlapSafe),
            Decision::BlockUnknown
        );
    }
    assert_eq!(
        recover(
            Target::Pending,
            Previous::Unknown,
            true,
            TWO,
            Policy::OverlapSafe
        ),
        Decision::AppendDispatch
    );
    assert_eq!(
        after_apply(Reply::Finished, TWO),
        AfterApply::Verifying { settled: false }
    );
}
#[test]
fn dedup_requires_same_identity_and_terminal_evidence() {
    for (same, count, expected) in [
        (true, ONE, Decision::ResendSameId),
        (true, TWO, Decision::BlockUnknown),
        (false, ONE, Decision::BlockUnknown),
    ] {
        assert_eq!(
            recover(
                Target::Pending,
                Previous::Unknown,
                same,
                count,
                Policy::DedupOpId
            ),
            expected
        );
    }
    assert_eq!(
        after_apply(Reply::Accepted, ONE),
        AfterApply::Verifying { settled: false }
    );
    assert_eq!(after_apply(Reply::Unconfirmed, ONE), AfterApply::KeepIntent);
    assert_eq!(
        after_apply(Reply::Finished, ONE),
        AfterApply::Verifying { settled: true }
    );
}
#[test]
fn settled_no_longer_means_replay() {
    assert_eq!(
        recover(Target::Pending, Previous::Settled, true, ONE, Policy::Block),
        Decision::Replan
    );
    assert_eq!(
        recover(Target::Ok, Previous::InFlight, true, ONE, Policy::Block),
        Decision::Wait
    );
}
