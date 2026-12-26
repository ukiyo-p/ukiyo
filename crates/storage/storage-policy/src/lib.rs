//! Pure validation and evaluation of storage durability policies.
use std::collections::{BTreeMap, BTreeSet};

use storage_model::{FailureDomainKind, Replica, StorageClass, StorageSnapshot};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoragePolicy {
    pub minimum_verified_replicas: usize,
    /// Each listed kind must be represented by at least one eligible replica.
    pub required_domain_kinds: Vec<FailureDomainKind>,
    pub allowed_classes: Option<Vec<StorageClass>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyError {
    DuplicateRequiredDomainKind(FailureDomainKind),
    EmptyAllowedClasses,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyStatus {
    Compliant,
    Deficit,
    Unsatisfiable { reasons: Vec<String> },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyReport {
    pub verified_replica_count: usize,
    pub replica_deficit: usize,
    /// Number of eligible replicas per failure-domain kind.
    pub domain_counts: Vec<(FailureDomainKind, usize)>,
    pub missing_domain_kinds: Vec<FailureDomainKind>,
    pub status: PolicyStatus,
}

/// Reject ambiguous or contradictory policy inputs before evaluating a snapshot.
pub fn validate(policy: &StoragePolicy) -> Result<(), PolicyError> {
    let mut seen = BTreeSet::new();
    for kind in &policy.required_domain_kinds {
        if !seen.insert(kind.clone()) {
            return Err(PolicyError::DuplicateRequiredDomainKind(kind.clone()));
        }
    }
    if policy.allowed_classes.as_ref().is_some_and(Vec::is_empty) {
        return Err(PolicyError::EmptyAllowedClasses);
    }
    Ok(())
}

/// Whether a replica's own facts make it count toward the verified minimum.
///
/// Resource eligibility is decided separately: a replica counts only when this
/// holds *and* its resource is online, non-ephemeral and within the policy's
/// allowed classes. Verification, integrity and availability are independent
/// facts, so all four must agree before a copy is trusted.
pub fn counts_toward_durability(replica: &Replica) -> bool {
    use storage_model::{AvailabilityStatus, IntegrityStatus, ReplicaState, VerificationStatus};

    replica.state == ReplicaState::Verified
        && replica.verification == VerificationStatus::Verified
        && replica.integrity == IntegrityStatus::Healthy
        && replica.availability == AvailabilityStatus::Available
}

/// Evaluate verified replicas without relaxing any requirement.
///
/// A counted replica is one durable location of one blob. Two verified copies
/// of the same blob on one resource are one replica: losing that resource
/// loses both, so counting both would report a requirement met by a single
/// failure domain. A different blob on that resource is a different object,
/// and collapsing it into the first blob's location would undercount the
/// snapshot. Placement already refuses a second copy of one blob on a resource
/// that holds one (`counted_existing` keeps one entry per resource for the
/// blob it is placing); this is the accounting that placement's comment says
/// it matches, applied per blob.
///
/// The report is for the whole snapshot. Callers that need one blob's
/// durability pass that blob's replicas only.
///
/// `Unsatisfiable` means the current eligible resource inventory cannot meet the
/// policy even if every resource held a verified replica. A `Deficit` means the
/// inventory could meet it, but the current snapshot does not yet do so.
pub fn evaluate(
    policy: &StoragePolicy,
    snapshot: &StorageSnapshot,
) -> Result<PolicyReport, PolicyError> {
    validate(policy)?;

    let eligible_resources: Vec<_> = snapshot
        .resources
        .iter()
        .filter(|resource| {
            resource.eligible_for_durability()
                && policy
                    .allowed_classes
                    .as_ref()
                    .is_none_or(|classes| classes.contains(&resource.class))
        })
        .collect();
    let eligible_resource_ids: BTreeSet<_> = eligible_resources
        .iter()
        .map(|resource| &resource.id)
        .collect();
    // One (blob, resource) pair is one location. The first copy that counts
    // represents it; a second copy of the same blob there adds no place to
    // recover that blob from. A different blob on the same resource is its
    // own location and still counts.
    let mut counted_locations = BTreeSet::new();
    let eligible_replicas: Vec<_> = snapshot
        .replicas
        .iter()
        .filter(|replica| {
            counts_toward_durability(replica)
                && eligible_resource_ids.contains(&replica.resource)
                && counted_locations.insert((&replica.blob, &replica.resource))
        })
        .collect();

    // Domain diversity is a property of the resources that hold a counted
    // copy, not of how many blobs sit on them. Two blobs on one site are
    // still one site.
    let mut counts = BTreeMap::<FailureDomainKind, usize>::new();
    let mut counted_domain_resources = BTreeSet::new();
    for replica in &eligible_replicas {
        if !counted_domain_resources.insert(&replica.resource) {
            continue;
        }
        if let Some(resource) = eligible_resources
            .iter()
            .find(|resource| resource.id == replica.resource)
        {
            for domain in &resource.domains {
                *counts.entry(domain.kind.clone()).or_default() += 1;
            }
        }
    }

    let missing = policy
        .required_domain_kinds
        .iter()
        .filter(|kind| counts.get(*kind).copied().unwrap_or(0) == 0)
        .cloned()
        .collect::<Vec<_>>();
    let verified_count = eligible_replicas.len();
    let replica_deficit = policy
        .minimum_verified_replicas
        .saturating_sub(verified_count);

    let available_kinds: BTreeSet<_> = eligible_resources
        .iter()
        .flat_map(|resource| resource.domains.iter().map(|domain| domain.kind.clone()))
        .collect();
    let mut unsatisfiable = Vec::new();
    if policy.minimum_verified_replicas > eligible_resources.len() {
        unsatisfiable.push(format!(
            "requires {} verified replicas but only {} eligible resources are configured",
            policy.minimum_verified_replicas,
            eligible_resources.len()
        ));
    }
    for kind in &policy.required_domain_kinds {
        if !available_kinds.contains(kind) {
            unsatisfiable.push(format!(
                "required failure-domain kind {kind:?} is absent from eligible resources"
            ));
        }
    }

    let status = if !unsatisfiable.is_empty() {
        PolicyStatus::Unsatisfiable {
            reasons: unsatisfiable,
        }
    } else if replica_deficit == 0 && missing.is_empty() {
        PolicyStatus::Compliant
    } else {
        PolicyStatus::Deficit
    };

    Ok(PolicyReport {
        verified_replica_count: verified_count,
        replica_deficit,
        domain_counts: counts.into_iter().collect(),
        missing_domain_kinds: missing,
        status,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use storage_model::{
        AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
        ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
        StorageSnapshot, VerificationStatus,
    };

    use super::{
        PolicyError, PolicyStatus, StoragePolicy, counts_toward_durability, evaluate, validate,
    };

    fn resource(id: &str, site: &str) -> StorageResource {
        StorageResource {
            id: ResourceId(id.into()),
            class: StorageClass::Warm,
            health: ResourceHealth::Online,
            capacity_bytes: Some(100),
            used_bytes: Some(0),
            domains: BTreeSet::from([FailureDomain {
                kind: FailureDomainKind::Site,
                value: site.into(),
            }]),
            capabilities: BTreeSet::new(),
        }
    }

    fn replica(id: &str, resource: &str) -> Replica {
        replica_of(id, "blob", resource)
    }

    fn replica_of(id: &str, blob: &str, resource: &str) -> Replica {
        Replica {
            id: ReplicaId(id.into()),
            blob: BlobId(blob.into()),
            resource: ResourceId(resource.into()),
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
    fn only_a_verified_healthy_available_replica_counts_toward_durability() {
        assert!(counts_toward_durability(&replica("r", "one")));

        let mut quarantined = replica("r", "one");
        quarantined.state = ReplicaState::Quarantined;
        assert!(!counts_toward_durability(&quarantined));

        let mut unverified = replica("r", "one");
        unverified.verification = VerificationStatus::Pending;
        assert!(!counts_toward_durability(&unverified));

        let mut corrupt = replica("r", "one");
        corrupt.integrity = IntegrityStatus::Corrupt;
        assert!(!counts_toward_durability(&corrupt));

        let mut unavailable = replica("r", "one");
        unavailable.availability = AvailabilityStatus::Unavailable;
        assert!(!counts_toward_durability(&unavailable));
    }

    fn policy(minimum_verified_replicas: usize) -> StoragePolicy {
        StoragePolicy {
            minimum_verified_replicas,
            required_domain_kinds: vec![FailureDomainKind::Site],
            allowed_classes: None,
        }
    }

    #[test]
    fn valid_policy_counts_only_verified_replicas_on_distinct_resources() {
        let snapshot = StorageSnapshot {
            resources: vec![resource("one", "north"), resource("two", "south")],
            replicas: vec![replica("r1", "one"), replica("r2", "two")],
        };

        let report = evaluate(&policy(2), &snapshot).unwrap();

        assert_eq!(report.verified_replica_count, 2);
        assert_eq!(report.replica_deficit, 0);
        assert_eq!(report.status, PolicyStatus::Compliant);
    }

    #[test]
    fn two_copies_of_one_blob_on_one_resource_count_as_one_replica() {
        let snapshot = StorageSnapshot {
            resources: vec![resource("one", "north"), resource("two", "south")],
            replicas: vec![replica("r1", "one"), replica("r1-again", "one")],
        };

        let report = evaluate(&policy(2), &snapshot).unwrap();

        assert_eq!(report.verified_replica_count, 1);
        assert_eq!(report.replica_deficit, 1);
        assert_eq!(report.status, PolicyStatus::Deficit);
        assert_eq!(
            report.domain_counts,
            vec![(FailureDomainKind::Site, 1)],
            "a second copy on the same resource is the same failure domain"
        );
    }

    #[test]
    fn distinct_blobs_on_one_resource_each_count() {
        let snapshot = StorageSnapshot {
            resources: vec![resource("one", "north"), resource("two", "south")],
            replicas: vec![
                replica_of("a1", "blob-a", "one"),
                replica_of("b1", "blob-b", "one"),
                replica_of("a2", "blob-a", "two"),
            ],
        };

        let report = evaluate(&policy(2), &snapshot).unwrap();

        assert_eq!(
            report.verified_replica_count, 3,
            "blob-b on resource one is its own location"
        );
        assert_eq!(report.replica_deficit, 0);
        assert_eq!(report.status, PolicyStatus::Compliant);
        assert_eq!(
            report.domain_counts,
            vec![(FailureDomainKind::Site, 2)],
            "a second blob on a resource adds a replica, not a new site"
        );
    }

    #[test]
    fn invalid_policy_reports_duplicate_domain_kinds() {
        let mut invalid = policy(1);
        invalid.required_domain_kinds.push(FailureDomainKind::Site);

        assert_eq!(
            validate(&invalid),
            Err(PolicyError::DuplicateRequiredDomainKind(
                FailureDomainKind::Site
            ))
        );
    }

    #[test]
    fn missing_replicas_are_a_deficit_when_inventory_can_satisfy_policy() {
        let snapshot = StorageSnapshot {
            resources: vec![resource("one", "north"), resource("two", "south")],
            replicas: vec![replica("r1", "one")],
        };

        let report = evaluate(&policy(2), &snapshot).unwrap();

        assert_eq!(report.replica_deficit, 1);
        assert_eq!(report.status, PolicyStatus::Deficit);
    }

    #[test]
    fn failed_verification_and_unavailable_replicas_do_not_count() {
        let mut failed = replica("failed", "one");
        failed.verification = VerificationStatus::Failed;
        let mut unavailable = replica("unavailable", "two");
        unavailable.availability = AvailabilityStatus::Unavailable;
        let snapshot = StorageSnapshot {
            resources: vec![resource("one", "north"), resource("two", "south")],
            replicas: vec![failed, unavailable],
        };

        let report = evaluate(&policy(1), &snapshot).unwrap();

        assert_eq!(report.verified_replica_count, 0);
        assert_eq!(report.replica_deficit, 1);
        assert_eq!(report.status, PolicyStatus::Deficit);
    }

    #[test]
    fn corrupt_replicas_do_not_count_toward_durability() {
        let mut corrupt = replica("corrupt", "one");
        corrupt.integrity = IntegrityStatus::Corrupt;
        let snapshot = StorageSnapshot {
            resources: vec![resource("one", "north")],
            replicas: vec![corrupt],
        };

        let report = evaluate(&policy(1), &snapshot).unwrap();

        assert_eq!(report.verified_replica_count, 0);
        assert_eq!(report.status, PolicyStatus::Deficit);
    }

    #[test]
    fn impossible_replica_and_domain_requirements_are_explicit() {
        let snapshot = StorageSnapshot {
            resources: vec![resource("one", "north")],
            replicas: Vec::new(),
        };
        let mut impossible = policy(2);
        impossible
            .required_domain_kinds
            .push(FailureDomainKind::Provider);

        let report = evaluate(&impossible, &snapshot).unwrap();

        assert!(matches!(report.status, PolicyStatus::Unsatisfiable { .. }));
        assert_eq!(report.replica_deficit, 2);
        assert_eq!(
            report.missing_domain_kinds,
            vec![FailureDomainKind::Site, FailureDomainKind::Provider]
        );
    }

    #[test]
    fn a_verified_replica_on_an_ephemeral_resource_does_not_count() {
        let mut cache = resource("cache", "north");
        cache.class = StorageClass::Ephemeral;
        let snapshot = StorageSnapshot {
            resources: vec![cache, resource("one", "north")],
            replicas: vec![replica("r1", "cache"), replica("r2", "one")],
        };

        let report = evaluate(&policy(1), &snapshot).unwrap();

        assert_eq!(report.verified_replica_count, 1);
        assert_eq!(
            report.domain_counts,
            vec![(FailureDomainKind::Site, 1)],
            "the ephemeral copy must not contribute domain diversity either"
        );
    }

    #[test]
    fn an_all_ephemeral_inventory_is_unsatisfiable_not_compliant() {
        let mut cache = resource("cache", "north");
        cache.class = StorageClass::Ephemeral;
        let snapshot = StorageSnapshot {
            resources: vec![cache],
            replicas: vec![replica("r1", "cache")],
        };

        let report = evaluate(&policy(1), &snapshot).unwrap();

        assert_eq!(report.verified_replica_count, 0);
        assert_eq!(report.replica_deficit, 1);
        assert!(matches!(report.status, PolicyStatus::Unsatisfiable { .. }));
    }

    #[test]
    fn losing_a_resource_raises_the_deficit_instead_of_relaxing_the_minimum() {
        let mut lost = resource("two", "south");
        lost.health = ResourceHealth::Offline;
        let snapshot = StorageSnapshot {
            resources: vec![resource("one", "north"), lost],
            replicas: vec![replica("r1", "one"), replica("r2", "two")],
        };

        let report = evaluate(&policy(2), &snapshot).unwrap();

        assert_eq!(report.verified_replica_count, 1);
        assert_eq!(report.replica_deficit, 1);
        assert!(matches!(report.status, PolicyStatus::Unsatisfiable { .. }));
    }
}
