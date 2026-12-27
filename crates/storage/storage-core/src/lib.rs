//! Storage core lifecycle validation and re-exports.
pub use storage_model::*;

/// Whether a replica may move from `from` to `to`.
///
/// Deletion always passes through `DeletePending`, including a copy that was
/// quarantined. A corrupt replica is still stored, and without that edge it
/// can be restored but never retired.
pub fn transition_allowed(from: &ReplicaState, to: &ReplicaState) -> bool {
    use ReplicaState::*;
    matches!(
        (from, to),
        (Planned, Writing)
            | (Writing, Verifying)
            | (Verifying, Verified)
            | (Writing, Degraded)
            | (Verifying, Degraded)
            | (Verified, Degraded)
            | (Verified, Unavailable)
            | (Unavailable, Verified)
            | (Degraded, Verified)
            | (Degraded, Unavailable)
            | (Degraded, Quarantined)
            | (Verified, Quarantined)
            | (Quarantined, Verified)
            | (Quarantined, DeletePending)
            | (Verified, DeletePending)
            | (Degraded, DeletePending)
            | (Unavailable, DeletePending)
            | (DeletePending, Deleted)
            | (Planned, Deleted)
    )
}

pub fn verification_transition_allowed(from: &VerificationStatus, to: &VerificationStatus) -> bool {
    use VerificationStatus::*;
    matches!(
        (from, to),
        (Pending, Verified) | (Pending, Failed) | (Failed, Pending)
    )
}

#[cfg(test)]
mod tests {
    use super::{
        ReplicaState, VerificationStatus, transition_allowed, verification_transition_allowed,
    };

    #[test]
    fn unavailable_replicas_can_recover_or_be_deleted() {
        assert!(transition_allowed(
            &ReplicaState::Unavailable,
            &ReplicaState::Verified
        ));
        assert!(transition_allowed(
            &ReplicaState::Unavailable,
            &ReplicaState::DeletePending
        ));
        assert!(!transition_allowed(
            &ReplicaState::Unavailable,
            &ReplicaState::Writing
        ));
    }

    #[test]
    fn a_quarantined_replica_can_be_restored_or_retired() {
        assert!(transition_allowed(
            &ReplicaState::Quarantined,
            &ReplicaState::Verified
        ));
        assert!(transition_allowed(
            &ReplicaState::Quarantined,
            &ReplicaState::DeletePending
        ));
        // Retirement still passes through DeletePending. Skipping it would
        // record a stored copy as gone before the deletion job committed.
        assert!(!transition_allowed(
            &ReplicaState::Quarantined,
            &ReplicaState::Deleted
        ));
        assert!(!transition_allowed(
            &ReplicaState::Quarantined,
            &ReplicaState::Writing
        ));
    }

    #[test]
    fn verification_failures_require_a_new_attempt_before_success() {
        assert!(verification_transition_allowed(
            &VerificationStatus::Pending,
            &VerificationStatus::Failed
        ));
        assert!(verification_transition_allowed(
            &VerificationStatus::Failed,
            &VerificationStatus::Pending
        ));
        assert!(!verification_transition_allowed(
            &VerificationStatus::Failed,
            &VerificationStatus::Verified
        ));
    }
}
