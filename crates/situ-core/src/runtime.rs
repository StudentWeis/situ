use std::num::NonZeroUsize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Ok,
    Pending,
    Activating,
    Skipped,
    Blocked,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Previous {
    NotCommitted,
    Settled,
    InFlight,
    #[default]
    Unknown,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Policy {
    #[default]
    Block,
    DedupOpId,
    OverlapSafe,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Converged,
    Wait,
    Retry,
    Replan,
    ResendSameId,
    AppendDispatch,
    BlockUnknown,
}

/// Previous evidence must cover *all* unresolved dispatches. A receipt for only
/// the latest operation does not establish that earlier operations have ended.
pub fn recover(
    target: Target,
    previous: Previous,
    same_digests: bool,
    count: NonZeroUsize,
    policy: Policy,
) -> Decision {
    use Decision::*;
    match (target, previous) {
        (Target::Skipped | Target::Blocked, _) => BlockUnknown,
        (_, Previous::InFlight) | (Target::Activating, _) => Wait,
        (Target::Ok, Previous::Settled | Previous::NotCommitted) => Converged,
        (Target::Pending, Previous::NotCommitted) if same_digests => Retry,
        (Target::Pending, Previous::NotCommitted | Previous::Settled) => Replan,
        (Target::Pending, Previous::Unknown) if same_digests => match policy {
            Policy::DedupOpId if count.get() == 1 => ResendSameId,
            Policy::OverlapSafe => AppendDispatch,
            _ => BlockUnknown,
        },
        (_, Previous::Unknown) => BlockUnknown,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Unconfirmed,
    Accepted,
    Finished,
}
#[derive(Debug, PartialEq, Eq)]
pub enum AfterApply {
    KeepIntent,
    Verifying { settled: bool },
}

/// Count includes this dispatch; a deduplicated resend retains its existing ID.
/// Finished on a deduplicating backend means the entire keyed operation ended.
pub fn after_apply(reply: Reply, dispatches: NonZeroUsize) -> AfterApply {
    match reply {
        Reply::Unconfirmed => AfterApply::KeepIntent,
        Reply::Accepted => AfterApply::Verifying { settled: false },
        Reply::Finished => AfterApply::Verifying {
            settled: dispatches.get() == 1,
        },
    }
}
