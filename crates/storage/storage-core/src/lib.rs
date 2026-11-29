//! Storage core lifecycle validation and re-exports.
pub use storage_model::*;
pub fn transition_allowed(from:&ReplicaState,to:&ReplicaState)->bool { use ReplicaState::*; matches!((from,to),(Planned,Writing)|(Writing,Verifying)|(Verifying,Verified)|(Writing,Degraded)|(Verifying,Degraded)|(Verified,Degraded)|(Verified,Unavailable)|(Unavailable,Verified)|(Degraded,Verified)|(Degraded,Unavailable)|(Degraded,Quarantined)|(Verified,Quarantined)|(Quarantined,Verified)|(Verified,DeletePending)|(Degraded,DeletePending)|(Unavailable,DeletePending)|(DeletePending,Deleted)|(Planned,Deleted)) }
