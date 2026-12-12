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
