//! Typed model foundations for Ukiyo storage resilience.
use std::collections::BTreeSet;
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ResourceId(pub String);
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ReplicaId(pub String);
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct BlobId(pub String);
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum FailureDomainKind {
    Device,
    Enclosure,
    Site,
    Account,
    Provider,
    Region,
    Custom(String),
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct FailureDomain {
    pub kind: FailureDomainKind,
    pub value: String,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StorageClass {
    Hot,
    Warm,
    Cold,
    Archive,
    Ephemeral,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResourceHealth {
    Online,
    Degraded,
    Offline,
    Draining,
    Disabled,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageResource {
    pub id: ResourceId,
    pub class: StorageClass,
    pub health: ResourceHealth,
    pub capacity_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub domains: BTreeSet<FailureDomain>,
    pub capabilities: BTreeSet<String>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicaState {
    Planned,
    Writing,
    Verifying,
    Verified,
    Degraded,
    Unavailable,
    Quarantined,
    DeletePending,
    Deleted,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerificationStatus {
    Pending,
    Verified,
    Failed,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IntegrityStatus {
    Unknown,
    Healthy,
    Corrupt,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AvailabilityStatus {
    Unknown,
    Available,
    Unavailable,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Replica {
    pub id: ReplicaId,
    pub blob: BlobId,
    pub resource: ResourceId,
    pub state: ReplicaState,
    pub verification: VerificationStatus,
    pub integrity: IntegrityStatus,
    pub availability: AvailabilityStatus,
    pub verified_at_unix: Option<u64>,
    pub last_existence_check_unix: Option<u64>,
    pub last_read_unix: Option<u64>,
    pub last_write_unix: Option<u64>,
    pub size_bytes: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageSnapshot {
    pub resources: Vec<StorageResource>,
    pub replicas: Vec<Replica>,
}
impl Replica {
    /// True when this copy is verified, intact and readable: the facts a replica
    /// must show before it can count toward a durability requirement. Whether
    /// its resource is durable and allowed is a separate, resource-level check.
    pub fn is_verified(&self) -> bool {
        self.state == ReplicaState::Verified
            && self.verification == VerificationStatus::Verified
            && self.integrity == IntegrityStatus::Healthy
            && self.availability == AvailabilityStatus::Available
    }
}
impl StorageResource {
    pub fn free_bytes(&self) -> Option<u64> {
        self.capacity_bytes
            .zip(self.used_bytes)
            .map(|(c, u)| c.saturating_sub(u))
    }
    pub fn eligible_for_durability(&self) -> bool {
        self.health == ResourceHealth::Online && self.class != StorageClass::Ephemeral
    }
}
#[cfg(test)]
mod tests {
    use super::{
        AvailabilityStatus, BlobId, IntegrityStatus, Replica, ReplicaId, ReplicaState,
        ResourceHealth, ResourceId, StorageClass, StorageResource, VerificationStatus,
    };
    use std::collections::BTreeSet;
    fn resource() -> StorageResource {
        StorageResource {
            id: ResourceId("one".into()),
            class: StorageClass::Warm,
            health: ResourceHealth::Online,
            capacity_bytes: Some(100),
            used_bytes: Some(0),
            domains: BTreeSet::new(),
            capabilities: BTreeSet::new(),
        }
    }
    fn replica() -> Replica {
        Replica {
            id: ReplicaId("r".into()),
            blob: BlobId("b".into()),
            resource: ResourceId("one".into()),
            state: ReplicaState::Verified,
            verification: VerificationStatus::Verified,
            integrity: IntegrityStatus::Healthy,
            availability: AvailabilityStatus::Available,
            verified_at_unix: Some(1),
            last_existence_check_unix: Some(1),
            last_read_unix: None,
            last_write_unix: Some(1),
            size_bytes: 1,
        }
    }
    #[test]
    fn only_a_verified_healthy_available_replica_is_verified() {
        assert!(replica().is_verified());
        let mut r = replica();
        r.state = ReplicaState::Quarantined;
        assert!(!r.is_verified());
        let mut r = replica();
        r.verification = VerificationStatus::Pending;
        assert!(!r.is_verified());
        let mut r = replica();
        r.integrity = IntegrityStatus::Corrupt;
        assert!(!r.is_verified());
        let mut r = replica();
        r.availability = AvailabilityStatus::Unavailable;
        assert!(!r.is_verified());
    }
    #[test]
    fn ephemeral_resources_are_excluded_from_durability() {
        let mut cache = resource();
        cache.class = StorageClass::Ephemeral;
        assert!(!cache.eligible_for_durability());
    }
    #[test]
    fn every_durable_class_stays_eligible_while_online() {
        for class in [
            StorageClass::Hot,
            StorageClass::Warm,
            StorageClass::Cold,
            StorageClass::Archive,
        ] {
            let mut candidate = resource();
            candidate.class = class.clone();
            assert!(
                candidate.eligible_for_durability(),
                "{class:?} must count toward durability"
            );
        }
    }
    #[test]
    fn a_resource_that_is_not_online_stops_being_eligible() {
        for health in [
            ResourceHealth::Degraded,
            ResourceHealth::Offline,
            ResourceHealth::Draining,
            ResourceHealth::Disabled,
        ] {
            let mut lost = resource();
            lost.health = health.clone();
            assert!(
                !lost.eligible_for_durability(),
                "{health:?} must be excluded from durability"
            );
        }
    }
}
