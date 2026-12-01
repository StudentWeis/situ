#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Committed,
    NotCommitted,
    Unknown,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Recovery {
    RepairBaseline,
    RetrySameId,
    Replan,
    BlockUnknown,
}

/// An unconfirmed write may still take effect even if authorization has changed.
pub fn recover(outcome: Outcome, same_prestate_target_action_auth: bool) -> Recovery {
    match outcome {
        Outcome::Unknown => Recovery::BlockUnknown,
        Outcome::Committed => Recovery::RepairBaseline,
        Outcome::NotCommitted if same_prestate_target_action_auth => Recovery::RetrySameId,
        Outcome::NotCommitted => Recovery::Replan,
    }
}
