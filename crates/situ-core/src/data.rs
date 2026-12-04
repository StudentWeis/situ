#[derive(Debug, PartialEq, Eq)]
pub enum Difference {
    Equal { repair_base: bool },
    Create,
    RepoUpdate,
    LocalDrift,
    Conflict,
    Unbaselined,
}

/// Classifies a declared atom. An explicit null value is not an absent atom.
pub fn compare<T: Eq>(repo: &T, base: Option<&T>, local: Option<&T>) -> Difference {
    use Difference::*;
    if Some(repo) == local {
        return Equal {
            repair_base: base != local,
        };
    }
    match (base, local) {
        (None, None) => Create,
        (None, Some(_)) => Unbaselined,
        (Some(b), _) if Some(b) == local => RepoUpdate,
        (Some(b), _) if b == repo => LocalDrift,
        _ => Conflict,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Removal {
    Freeze,
    Release,
    Delete,
    BlockDrift,
}

/// Called only for an atom that still has an owner and a baseline.
pub fn removal<T: Eq>(scope_active: bool, prune: bool, base: &T, local: Option<&T>) -> Removal {
    if !scope_active {
        Removal::Freeze
    } else if !prune || local.is_none() {
        Removal::Release
    } else if local == Some(base) {
        Removal::Delete
    } else {
        Removal::BlockDrift
    }
}
