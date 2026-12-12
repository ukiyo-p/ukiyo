//! Storage core lifecycle validation and re-exports.
pub use storage_model::*;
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
