//! Deterministic replication planning, and the commit that follows a verified copy.
//!
//! A plan is a pure function of the durability policy, the placement targets
//! offered for each blob and the current replica facts: identical inputs always
//! produce an identical plan, independent of map or set iteration order. A plan
//! only ever adds replicas, so nothing it schedules can reduce a verified
//! replica count. It stays advisory — the worker revalidates against fresh facts
//! before executing, and [`commit_verified_copy`] records a destination only
//! after the caller has read it back and matched it to its source.

use std::collections::BTreeMap;

use storage_model::{
    AvailabilityStatus, BlobId, IntegrityStatus, Replica, ReplicaId, ReplicaState, ResourceId,
    StorageResource, StorageSnapshot, VerificationStatus,
};
use storage_policy::{PolicyError, PolicyReport, PolicyStatus, StoragePolicy, evaluate, validate};

/// Operational limits a plan must respect (REQ-STO-010).
///
/// Work a limit holds back is reported as deferred rather than dropped, so a
/// budget never silently weakens the durability requirement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplicationLimits {
    /// Copies the worker may run at the same time.
    pub max_concurrent_jobs: usize,
    /// Total bytes one plan may schedule for copying.
    pub max_bytes_per_plan: u64,
}

/// The placement targets offered for one blob.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobPlacement {
    pub blob: BlobId,
    pub size_bytes: u64,
    /// Resources offered for new replicas. The planner deduplicates them and
    /// sorts them by resource ID before selecting, so plan reproducibility
    /// does not depend on the order placement returned them in. Placement owns
    /// their eligibility; the planner only decides how many of them the policy
    /// actually needs.
    pub targets: Vec<ResourceId>,
}

/// One replica the worker must create.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplicationJob {
    pub blob: BlobId,
    pub resource: ResourceId,
    pub size_bytes: u64,
    /// The unmet requirement this copy closes.
    pub reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplicationPlan {
    /// Copies the worker may start now, in execution order.
    pub jobs: Vec<ReplicationJob>,
    /// Copies the policy needs that a limit held back, with the limit that held
    /// them.
    pub deferred: Vec<(ReplicationJob, String)>,
    /// Blobs that already meet policy, for which no work is planned.
    pub converged: Vec<BlobId>,
    /// Blobs whose deficit the offered targets cannot close, and why.
    pub unschedulable: Vec<(BlobId, String)>,
    /// True when the plan schedules every replica the policy requires.
    pub satisfied: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlanError {
    /// The policy is ambiguous or contradictory.
    Policy(PolicyError),
    /// The same blob was offered twice, which would make the plan depend on the
    /// order placements were offered in.
    DuplicateBlob(BlobId),
}

impl From<PolicyError> for PlanError {
    fn from(error: PolicyError) -> Self {
        Self::Policy(error)
    }
}

/// What the caller observed after copying one planned replica and reading it back.
///
/// The copy itself is the caller's job. This crate only records the observation,
/// so a digest mismatch is a fact the caller reports rather than a byte the
/// planner has to fetch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CopyVerification {
    /// The destination bytes matched the source digest.
    Matched,
    /// The destination bytes did not match, or could not be read.
    Rejected { reason: String },
}

/// Why a planned copy was not recorded as a verified replica.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CommitError {
    /// The policy is ambiguous or contradictory.
    Policy(PolicyError),
    /// The plan named a resource the snapshot does not contain.
    MissingResource(ResourceId),
    /// The destination is offline, draining, or ephemeral, so a copy there
    /// would not count and must not be recorded as if it did.
    DestinationNotEligible(ResourceId),
    /// The destination has less free space than the copy needs.
    InsufficientCapacity {
        free_bytes: u64,
        required_bytes: u64,
    },
    /// The caller reported that the read-back failed. The snapshot is unchanged.
    VerificationFailed { reason: String },
    /// A replica with this id already exists for a different blob or resource.
    ReplicaIdTaken(ReplicaId),
}

impl From<PolicyError> for CommitError {
    fn from(error: PolicyError) -> Self {
        Self::Policy(error)
    }
}

/// What recording one verified copy changed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CommitOutcome {
    /// The destination now counts toward durability.
    Committed {
        snapshot: StorageSnapshot,
        replica: ReplicaId,
        /// Verified replicas of this blob after the commit.
        verified_replica_count: usize,
    },
    /// The destination was already a counted replica of this blob. Replaying a
    /// commit must not add a second copy or rewrite the facts already recorded.
    AlreadyCommitted {
        snapshot: StorageSnapshot,
        replica: ReplicaId,
    },
}

/// Record one planned copy as a verified replica, or refuse it.
///
/// Refuses unless `verification` is [`CopyVerification::Matched`]: a rejected
/// read-back, a missing resource, an ineligible destination and a shortfall of
/// free space all leave the caller's snapshot untouched. A matching read-back
/// adds exactly one replica, and only when that replica counts — policy is
/// re-evaluated with and without it, and a copy that would not raise the
/// verified count is not recorded. Committing a replica that already counts is
/// a no-op, so an interrupted commit can be replayed.
pub fn commit_verified_copy(
    policy: &StoragePolicy,
    snapshot: &StorageSnapshot,
    job: &ReplicationJob,
    replica_id: &ReplicaId,
    verification: &CopyVerification,
    observed_at_unix: u64,
) -> Result<CommitOutcome, CommitError> {
    if let CopyVerification::Rejected { reason } = verification {
        return Err(CommitError::VerificationFailed {
            reason: reason.clone(),
        });
    }

    if let Some(existing) = snapshot
        .replicas
        .iter()
        .find(|replica| &replica.id == replica_id)
    {
        if existing.blob != job.blob || existing.resource != job.resource {
            return Err(CommitError::ReplicaIdTaken(replica_id.clone()));
        }
        if storage_policy::counts_toward_durability(existing) {
            return Ok(CommitOutcome::AlreadyCommitted {
                snapshot: snapshot.clone(),
                replica: replica_id.clone(),
            });
        }
    }

    let Some(destination) = snapshot
        .resources
        .iter()
        .find(|resource| resource.id == job.resource)
    else {
        return Err(CommitError::MissingResource(job.resource.clone()));
    };
    if !destination.eligible_for_durability() {
        return Err(CommitError::DestinationNotEligible(job.resource.clone()));
    }
    if let Some(free_bytes) = destination.free_bytes()
        && free_bytes < job.size_bytes
    {
        return Err(CommitError::InsufficientCapacity {
            free_bytes,
            required_bytes: job.size_bytes,
        });
    }

    let mut candidate = snapshot.clone();
    let committed = verified_replica(job, replica_id, observed_at_unix);
    match candidate
        .replicas
        .iter_mut()
        .find(|replica| &replica.id == replica_id)
    {
        Some(existing) => *existing = committed,
        None => candidate.replicas.push(committed),
    }

    let after = evaluate(policy, &candidate)?;
    let without = StorageSnapshot {
        resources: candidate.resources.clone(),
        replicas: candidate
            .replicas
            .iter()
            .filter(|replica| &replica.id != replica_id)
            .cloned()
            .collect(),
    };
    let baseline = evaluate(policy, &without)?;
    if after.verified_replica_count != baseline.verified_replica_count + 1 {
        return Err(CommitError::DestinationNotEligible(job.resource.clone()));
    }

    Ok(CommitOutcome::Committed {
        replica: replica_id.clone(),
        verified_replica_count: after.verified_replica_count,
        snapshot: candidate,
    })
}

/// The replica a verified read-back establishes. Integrity and availability are
/// timestamped because both decay; a later scrub is what re-checks them.
fn verified_replica(job: &ReplicationJob, id: &ReplicaId, observed_at_unix: u64) -> Replica {
    Replica {
        id: id.clone(),
        blob: job.blob.clone(),
        resource: job.resource.clone(),
        state: ReplicaState::Verified,
        verification: VerificationStatus::Verified,
        integrity: IntegrityStatus::Healthy,
        availability: AvailabilityStatus::Available,
        verified_at_unix: Some(observed_at_unix),
        last_existence_check_unix: Some(observed_at_unix),
        last_read_unix: Some(observed_at_unix),
        last_write_unix: Some(observed_at_unix),
        size_bytes: job.size_bytes,
    }
}

/// Plan the replication work needed to bring every offered blob to policy.
///
/// Only replicas that are Verified, healthy and available on a durable resource
/// count toward the deficit (REQ-STO-002); a pending, corrupt or unavailable
/// copy never cancels work. Offered targets are deduplicated and any target
/// that already holds a counting replica is dropped, since a second copy there
/// adds no location to recover from. A target that cannot hold the copy is
/// dropped too: a resource with less free space than the copy needs is refused
/// by [`commit_verified_copy`], so scheduling it would plan work that can never
/// be recorded, and free space is accounted across the whole plan rather than
/// per blob. The remaining targets are taken in order
/// of how many unmet requirements a copy on them closes — the count deficit
/// and any unrepresented failure-domain kind — with ties going to the lower
/// resource ID, so one copy that closes both does not cost two jobs, and no
/// copy is scheduled that closes nothing. A deficit no target can close stays
/// visible instead of being absorbed. Limits are applied last, in the order
/// the work was recognized.
pub fn plan(
    policy: &StoragePolicy,
    limits: &ReplicationLimits,
    placements: &[BlobPlacement],
    snapshot: &StorageSnapshot,
) -> Result<ReplicationPlan, PlanError> {
    validate(policy)?;

    // A BTreeMap fixes the order blobs are planned in, whatever order they were
    // offered in.
    let mut offered: BTreeMap<&BlobId, &BlobPlacement> = BTreeMap::new();
    for placement in placements {
        if offered.insert(&placement.blob, placement).is_some() {
            return Err(PlanError::DuplicateBlob(placement.blob.clone()));
        }
    }

    let mut needed = Vec::new();
    let mut converged = Vec::new();
    let mut unschedulable = Vec::new();
    // Free space still available per resource, spent as copies are scheduled:
    // two blobs that both fit a resource on their own may not fit it together.
    let mut remaining_free: BTreeMap<ResourceId, Option<u64>> = snapshot
        .resources
        .iter()
        .map(|resource| (resource.id.clone(), resource.free_bytes()))
        .collect();
    for (blob, placement) in offered {
        let held: Vec<Replica> = snapshot
            .replicas
            .iter()
            .filter(|replica| &replica.blob == blob)
            .cloned()
            .collect();
        let mut report = report_for(policy, &snapshot.resources, &held)?;
        if report.status == PolicyStatus::Compliant {
            converged.push(blob.clone());
            continue;
        }
        if matches!(report.status, PolicyStatus::Unsatisfiable { .. }) {
            // Copies on the resources that exist cannot meet this policy, so
            // scheduling any would burn budget without closing the gap.
            unschedulable.push((blob.clone(), unmet(policy, &report)));
            continue;
        }

        let mut simulated = held;
        // A target offered twice is one target, and a target that already holds
        // a counting replica is not a new location for one: policy counts
        // replicas rather than distinct resources, so a second copy there would
        // raise the verified count while adding no durable place to recover
        // from. Sorting keeps the choice independent of the order placement
        // returned the targets in.
        let mut candidates = placement.targets.clone();
        candidates.sort();
        candidates.dedup();
        candidates
            .retain(|target| !holds_counting_replica(&simulated, &snapshot.resources, target));
        // A target with too little free space cannot hold this copy, so planning
        // it would schedule a job `commit_verified_copy` refuses.
        candidates.retain(|target| {
            remaining_free
                .get(target)
                .and_then(|free| *free)
                .is_none_or(|free| free >= placement.size_bytes)
        });
        while report.status != PolicyStatus::Compliant {
            // Take the target that closes the most unmet requirements, so a
            // copy that closes only the count deficit does not consume a job and
            // budget the policy does not need while a target that closes both
            // the count deficit and an unrepresented failure-domain kind waits
            // behind it. Ties go to the lower resource ID.
            let mut best: Option<(usize, ResourceId, PolicyReport)> = None;
            let mut viable = Vec::new();
            for target in &candidates {
                let mut trial = simulated.clone();
                trial.push(planned_replica(blob, target, placement.size_bytes));
                let next = report_for(policy, &snapshot.resources, &trial)?;
                let closed = requirements_closed(&report, &next);
                if closed == 0 {
                    // The target cannot hold a counting replica at all, or it
                    // raises the verified count while the only gap left is a
                    // failure-domain kind it does not carry.
                    continue;
                }
                viable.push(target.clone());
                if best
                    .as_ref()
                    .is_none_or(|(best_closed, _, _)| closed > *best_closed)
                {
                    best = Some((closed, target.clone(), next));
                }
            }
            candidates = viable;
            let Some((_, target, next)) = best else {
                break;
            };
            candidates.retain(|candidate| candidate != &target);
            needed.push(ReplicationJob {
                blob: blob.clone(),
                resource: target.clone(),
                size_bytes: placement.size_bytes,
                reason: unmet(policy, &report),
            });
            if let Some(free) = remaining_free.entry(target.clone()).or_default() {
                *free = free.saturating_sub(placement.size_bytes);
            }
            simulated.push(planned_replica(blob, &target, placement.size_bytes));
            report = next;
        }
        if report.status != PolicyStatus::Compliant {
            unschedulable.push((blob.clone(), unmet(policy, &report)));
        }
    }

    let (jobs, deferred) = within_limits(limits, needed);
    let satisfied = deferred.is_empty() && unschedulable.is_empty();
    Ok(ReplicationPlan {
        jobs,
        deferred,
        converged,
        unschedulable,
        satisfied,
    })
}

/// Split recognized work into what the limits allow now and what they defer.
fn within_limits(
    limits: &ReplicationLimits,
    needed: Vec<ReplicationJob>,
) -> (Vec<ReplicationJob>, Vec<(ReplicationJob, String)>) {
    let mut jobs = Vec::new();
    let mut deferred = Vec::new();
    let mut scheduled_bytes = 0u64;
    for job in needed {
        if jobs.len() >= limits.max_concurrent_jobs {
            deferred.push((
                job,
                format!(
                    "concurrency limit of {} jobs reached",
                    limits.max_concurrent_jobs
                ),
            ));
        } else if job.size_bytes > limits.max_bytes_per_plan.saturating_sub(scheduled_bytes) {
            // Compare against the remaining budget: a saturating sum would
            // clamp at u64::MAX and admit work past a maximal budget.
            deferred.push((
                job,
                format!("byte budget of {} reached", limits.max_bytes_per_plan),
            ));
        } else {
            scheduled_bytes += job.size_bytes;
            jobs.push(job);
        }
    }
    (jobs, deferred)
}

/// Policy evaluation scoped to one blob's replicas.
fn report_for(
    policy: &StoragePolicy,
    resources: &[StorageResource],
    replicas: &[Replica],
) -> Result<PolicyReport, PolicyError> {
    evaluate(
        policy,
        &StorageSnapshot {
            resources: resources.to_vec(),
            replicas: replicas.to_vec(),
        },
    )
}

/// Whether a replica already counts toward durability, by the same rule policy
/// evaluates: verified, healthy, available, and on a resource that is online
/// and not ephemeral.
fn counts_toward_durability(replica: &Replica, resources: &[StorageResource]) -> bool {
    replica.state == ReplicaState::Verified
        && replica.verification == VerificationStatus::Verified
        && replica.integrity == IntegrityStatus::Healthy
        && replica.availability == AvailabilityStatus::Available
        && resources
            .iter()
            .any(|resource| resource.id == replica.resource && resource.eligible_for_durability())
}

/// Whether the blob already holds a counting replica on this resource, which
/// makes a new copy there no new location to recover from. A copy there that
/// does not count (corrupt, unavailable, failed verification) leaves the
/// resource offered, since replacing it is real work.
fn holds_counting_replica(
    replicas: &[Replica],
    resources: &[StorageResource],
    resource: &ResourceId,
) -> bool {
    replicas.iter().any(|replica| {
        &replica.resource == resource && counts_toward_durability(replica, resources)
    })
}

/// How many requirements a simulated copy closes: the verified-count deficit
/// it shrinks, plus each failure-domain kind it represents that was missing
/// before.
///
/// Zero means the copy leaves every requirement exactly as unmet as it was —
/// the target cannot hold a counting replica at all, or it raises the verified
/// count while the only gap left is a failure-domain kind it does not carry.
/// Raising the verified count alone is not progress, and a target that closes
/// two requirements is worth more than one that closes a single requirement:
/// taking the single one first can cost a second job, or a deferral, when one
/// copy would have closed both.
fn requirements_closed(before: &PolicyReport, after: &PolicyReport) -> usize {
    let count = before.replica_deficit.saturating_sub(after.replica_deficit);
    let kinds = before
        .missing_domain_kinds
        .iter()
        .filter(|kind| !after.missing_domain_kinds.contains(kind))
        .count();
    count + kinds
}

/// The requirements a report leaves unmet, named rather than reduced to a
/// count.
fn unmet(policy: &StoragePolicy, report: &PolicyReport) -> String {
    let mut parts = Vec::new();
    if report.replica_deficit > 0 {
        parts.push(format!(
            "{} of {} verified replicas",
            report.verified_replica_count, policy.minimum_verified_replicas
        ));
    }
    if !report.missing_domain_kinds.is_empty() {
        let kinds = report
            .missing_domain_kinds
            .iter()
            .map(|kind| format!("{kind:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        parts.push(format!("unrepresented failure-domain kinds: {kinds}"));
    }
    if let PolicyStatus::Unsatisfiable { reasons } = &report.status {
        parts.extend(reasons.iter().cloned());
    }
    parts.join("; ")
}

/// The replica a scheduled copy is expected to produce. Used only to ask policy
/// whether one more copy is still needed; it is never written anywhere.
fn planned_replica(blob: &BlobId, resource: &ResourceId, size_bytes: u64) -> Replica {
    Replica {
        id: ReplicaId(format!("planned:{}", resource.0)),
        blob: blob.clone(),
        resource: resource.clone(),
        state: ReplicaState::Verified,
        verification: VerificationStatus::Verified,
        integrity: IntegrityStatus::Healthy,
        availability: AvailabilityStatus::Available,
        verified_at_unix: None,
        last_existence_check_unix: None,
        last_read_unix: None,
        last_write_unix: None,
        size_bytes,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use storage_model::{
        AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
        ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
        StorageSnapshot, VerificationStatus,
    };
    use storage_policy::{PolicyError, PolicyStatus, StoragePolicy, evaluate};

    use super::{
        BlobPlacement, CommitError, CommitOutcome, CopyVerification, PlanError, ReplicationJob,
        ReplicationLimits, commit_verified_copy, plan, planned_replica,
    };

    fn site(value: &str) -> FailureDomain {
        FailureDomain {
            kind: FailureDomainKind::Site,
            value: value.into(),
        }
    }

    fn provider(value: &str) -> FailureDomain {
        FailureDomain {
            kind: FailureDomainKind::Provider,
            value: value.into(),
        }
    }

    fn resource(id: &str, domains: impl IntoIterator<Item = FailureDomain>) -> StorageResource {
        StorageResource {
            id: ResourceId(id.into()),
            class: StorageClass::Warm,
            health: ResourceHealth::Online,
            capacity_bytes: Some(100),
            used_bytes: Some(0),
            domains: BTreeSet::from_iter(domains),
            capabilities: BTreeSet::new(),
        }
    }

    fn replica(id: &str, blob: &str, on: &str) -> Replica {
        Replica {
            id: ReplicaId(id.into()),
            blob: BlobId(blob.into()),
            resource: ResourceId(on.into()),
            state: ReplicaState::Verified,
            verification: VerificationStatus::Verified,
            integrity: IntegrityStatus::Healthy,
            availability: AvailabilityStatus::Available,
            verified_at_unix: Some(1),
            last_existence_check_unix: Some(1),
            last_read_unix: None,
            last_write_unix: Some(1),
            size_bytes: 10,
        }
    }

    fn policy(minimum_verified_replicas: usize) -> StoragePolicy {
        StoragePolicy {
            minimum_verified_replicas,
            required_domain_kinds: vec![FailureDomainKind::Site],
            allowed_classes: None,
        }
    }

    fn limits(max_concurrent_jobs: usize, max_bytes_per_plan: u64) -> ReplicationLimits {
        ReplicationLimits {
            max_concurrent_jobs,
            max_bytes_per_plan,
        }
    }

    fn placement(blob: &str, targets: &[&str]) -> BlobPlacement {
        BlobPlacement {
            blob: BlobId(blob.into()),
            size_bytes: 10,
            targets: targets.iter().map(|id| ResourceId((*id).into())).collect(),
        }
    }

    fn snapshot(resources: Vec<StorageResource>, replicas: Vec<Replica>) -> StorageSnapshot {
        StorageSnapshot {
            resources,
            replicas,
        }
    }

    fn three_sites() -> Vec<StorageResource> {
        vec![
            resource("one", [site("north")]),
            resource("two", [site("south")]),
            resource("three", [site("east")]),
        ]
    }

    #[test]
    fn plans_exactly_the_copies_the_verified_deficit_requires() {
        let snapshot = snapshot(three_sites(), vec![replica("r1", "a", "one")]);

        let plan = plan(
            &policy(2),
            &limits(10, u64::MAX),
            &[placement("a", &["two", "three"])],
            &snapshot,
        )
        .unwrap();

        let scheduled: Vec<_> = plan
            .jobs
            .iter()
            .map(|job| job.resource.0.as_str())
            .collect();
        assert_eq!(scheduled, vec!["three"]);
        assert_eq!(plan.jobs[0].reason, "1 of 2 verified replicas");
        assert!(plan.deferred.is_empty());
        assert!(plan.unschedulable.is_empty());
        assert!(plan.satisfied);
    }

    #[test]
    fn unverified_copies_neither_count_nor_cancel_work() {
        let mut corrupt = replica("r2", "a", "two");
        corrupt.integrity = IntegrityStatus::Corrupt;
        let mut failed = replica("r3", "a", "three");
        failed.verification = VerificationStatus::Failed;
        let snapshot = snapshot(
            vec![
                resource("one", [site("north")]),
                resource("two", [site("south")]),
                resource("three", [site("east")]),
                resource("four", [site("west")]),
            ],
            vec![replica("r1", "a", "one"), corrupt, failed],
        );

        let plan = plan(
            &policy(3),
            &limits(10, u64::MAX),
            &[placement("a", &["two", "three", "four"])],
            &snapshot,
        )
        .unwrap();

        let scheduled: Vec<_> = plan
            .jobs
            .iter()
            .map(|job| job.resource.0.as_str())
            .collect();
        assert_eq!(scheduled, vec!["four", "three"]);
        assert!(plan.satisfied);
    }

    #[test]
    fn converged_blobs_plan_no_work() {
        let snapshot = snapshot(
            three_sites(),
            vec![replica("r1", "a", "one"), replica("r2", "a", "two")],
        );

        let plan = plan(
            &policy(2),
            &limits(10, u64::MAX),
            &[placement("a", &["three"])],
            &snapshot,
        )
        .unwrap();

        assert!(plan.jobs.is_empty());
        assert!(plan.deferred.is_empty());
        assert_eq!(plan.converged, vec![BlobId("a".into())]);
        assert!(plan.satisfied);
    }

    #[test]
    fn surplus_verified_replicas_are_left_alone() {
        let snapshot = snapshot(
            three_sites(),
            vec![
                replica("r1", "a", "one"),
                replica("r2", "a", "two"),
                replica("r3", "a", "three"),
            ],
        );

        let plan = plan(
            &policy(1),
            &limits(10, u64::MAX),
            &[placement("a", &["one", "two", "three"])],
            &snapshot,
        )
        .unwrap();

        assert!(plan.jobs.is_empty());
        assert!(plan.deferred.is_empty());
        assert!(plan.unschedulable.is_empty());
        assert_eq!(plan.converged, vec![BlobId("a".into())]);
        assert!(plan.satisfied);
    }

    #[test]
    fn an_unrepresented_failure_domain_costs_one_extra_copy() {
        let mut required = policy(1);
        required
            .required_domain_kinds
            .push(FailureDomainKind::Provider);
        let snapshot = snapshot(
            vec![
                resource("one", [site("north")]),
                resource("two", [site("south"), provider("b2")]),
            ],
            vec![replica("r1", "a", "one")],
        );

        let plan = plan(
            &required,
            &limits(10, u64::MAX),
            &[placement("a", &["two"])],
            &snapshot,
        )
        .unwrap();

        assert_eq!(plan.jobs.len(), 1);
        assert_eq!(plan.jobs[0].resource, ResourceId("two".into()));
        assert_eq!(
            plan.jobs[0].reason,
            "unrepresented failure-domain kinds: Provider"
        );
        assert!(plan.satisfied);
    }

    #[test]
    fn a_target_that_closes_no_requirement_is_not_scheduled() {
        let mut required = policy(1);
        required
            .required_domain_kinds
            .push(FailureDomainKind::Provider);
        let snapshot = snapshot(
            vec![
                resource("one", [site("north")]),
                resource("two", [site("south")]),
                resource("three", [site("east"), provider("b2")]),
            ],
            vec![replica("r1", "a", "one")],
        );

        let plan = plan(
            &required,
            &limits(10, u64::MAX),
            &[placement("a", &["two", "three"])],
            &snapshot,
        )
        .unwrap();

        // "two" sorts first and raises the verified count from 1 to 2, but it
        // closes nothing: the only unmet requirement is the Provider domain
        // kind, which only "three" carries.
        let scheduled: Vec<_> = plan
            .jobs
            .iter()
            .map(|job| job.resource.0.as_str())
            .collect();
        assert_eq!(scheduled, vec!["three"]);
        assert_eq!(
            plan.jobs[0].reason,
            "unrepresented failure-domain kinds: Provider"
        );
        assert!(plan.unschedulable.is_empty());
        assert!(plan.satisfied);
    }

    #[test]
    fn a_target_that_closes_no_requirement_leaves_the_gap_visible() {
        let mut required = policy(1);
        required
            .required_domain_kinds
            .push(FailureDomainKind::Provider);
        let snapshot = snapshot(
            vec![
                resource("one", [site("north")]),
                resource("two", [site("south")]),
                resource("three", [site("east"), provider("b2")]),
            ],
            vec![replica("r1", "a", "one")],
        );

        let plan = plan(
            &required,
            &limits(10, u64::MAX),
            &[placement("a", &["two"])],
            &snapshot,
        )
        .unwrap();

        assert!(plan.jobs.is_empty());
        assert_eq!(
            plan.unschedulable,
            vec![(
                BlobId("a".into()),
                "unrepresented failure-domain kinds: Provider".into()
            )]
        );
        assert!(!plan.satisfied);
    }

    #[test]
    fn targets_that_cannot_hold_a_counting_replica_are_skipped() {
        let mut cache = resource("cache", [site("north")]);
        cache.class = StorageClass::Ephemeral;
        let snapshot = snapshot(vec![cache, resource("spare", [site("south")])], Vec::new());

        let plan = plan(
            &policy(1),
            &limits(10, u64::MAX),
            &[placement("a", &["cache", "ghost", "spare"])],
            &snapshot,
        )
        .unwrap();

        let scheduled: Vec<_> = plan
            .jobs
            .iter()
            .map(|job| job.resource.0.as_str())
            .collect();
        assert_eq!(scheduled, vec!["spare"]);
        assert!(plan.satisfied);
    }

    #[test]
    fn exhausted_targets_leave_the_deficit_visible() {
        let snapshot = snapshot(three_sites(), vec![replica("r1", "a", "one")]);

        let plan = plan(
            &policy(3),
            &limits(10, u64::MAX),
            &[placement("a", &["two"])],
            &snapshot,
        )
        .unwrap();

        assert_eq!(plan.jobs.len(), 1);
        assert_eq!(
            plan.unschedulable,
            vec![(BlobId("a".into()), "2 of 3 verified replicas".into())]
        );
        assert!(!plan.satisfied);
    }

    #[test]
    fn an_unsatisfiable_policy_plans_no_copies_and_names_why() {
        let snapshot = snapshot(three_sites(), vec![replica("r1", "a", "one")]);

        let plan = plan(
            &policy(9),
            &limits(10, u64::MAX),
            &[placement("a", &["two", "three"])],
            &snapshot,
        )
        .unwrap();

        assert!(plan.jobs.is_empty());
        assert_eq!(plan.unschedulable.len(), 1);
        assert!(
            plan.unschedulable[0].1.contains(
                "requires 9 verified replicas but only 3 eligible resources are configured"
            )
        );
        assert!(!plan.satisfied);
    }

    #[test]
    fn the_concurrency_limit_defers_the_remainder() {
        let snapshot = snapshot(
            vec![
                resource("one", [site("north")]),
                resource("two", [site("south")]),
                resource("three", [site("east")]),
                resource("four", [site("west")]),
            ],
            vec![replica("r1", "a", "one")],
        );

        let plan = plan(
            &policy(4),
            &limits(2, u64::MAX),
            &[placement("a", &["two", "three", "four"])],
            &snapshot,
        )
        .unwrap();

        assert_eq!(plan.jobs.len(), 2);
        assert_eq!(plan.deferred.len(), 1);
        assert_eq!(plan.deferred[0].0.resource, ResourceId("two".into()));
        assert_eq!(plan.deferred[0].1, "concurrency limit of 2 jobs reached");
        assert!(!plan.satisfied);
    }

    #[test]
    fn the_byte_budget_defers_the_remainder() {
        let snapshot = snapshot(
            vec![
                resource("one", [site("north")]),
                resource("two", [site("south")]),
                resource("three", [site("east")]),
                resource("four", [site("west")]),
            ],
            vec![replica("r1", "a", "one")],
        );

        let plan = plan(
            &policy(4),
            &limits(10, 25),
            &[placement("a", &["two", "three", "four"])],
            &snapshot,
        )
        .unwrap();

        assert_eq!(plan.jobs.len(), 2);
        assert_eq!(plan.deferred.len(), 1);
        assert_eq!(plan.deferred[0].1, "byte budget of 25 reached");
        assert!(!plan.satisfied);
    }

    #[test]
    fn a_maximum_byte_budget_cannot_admit_work_that_overflows_it() {
        // Capacity is left undeclared so the copy is refused by the budget
        // alone: the size here is far past any finite resource's free space.
        let mut resources = three_sites();
        for resource in &mut resources {
            resource.capacity_bytes = None;
            resource.used_bytes = None;
        }
        let snapshot = snapshot(resources, vec![replica("r1", "a", "one")]);
        let half_plus_one = (u64::MAX / 2) + 1;
        let mut offered = placement("a", &["two", "three"]);
        offered.size_bytes = half_plus_one;

        let plan = plan(&policy(3), &limits(10, u64::MAX), &[offered], &snapshot).unwrap();

        // Two copies sum to 2^64, one more than the budget: only one fits.
        assert_eq!(plan.jobs.len(), 1);
        assert_eq!(plan.deferred.len(), 1);
        assert_eq!(
            plan.deferred[0].1,
            format!("byte budget of {} reached", u64::MAX)
        );
        assert!(!plan.satisfied);
    }

    #[test]
    fn target_order_within_a_blob_does_not_change_the_plan() {
        let snapshot = snapshot(three_sites(), vec![replica("r1", "a", "one")]);
        let run = |targets: &[&str]| {
            plan(
                &policy(2),
                &limits(10, u64::MAX),
                &[placement("a", targets)],
                &snapshot,
            )
            .unwrap()
        };

        let plan_forward = run(&["two", "three"]);
        let plan_backward = run(&["three", "two"]);

        assert_eq!(plan_forward, plan_backward);
        assert_eq!(plan_forward.jobs[0].resource.0, "three");
    }

    #[test]
    fn offer_order_does_not_change_the_plan() {
        let mut resources = three_sites();
        let mut replicas = vec![replica("r1", "a", "one"), replica("r2", "b", "two")];
        let mut placements = vec![
            placement("a", &["two", "three"]),
            placement("b", &["one", "three"]),
        ];

        let forward = plan(
            &policy(2),
            &limits(10, u64::MAX),
            &placements,
            &snapshot(resources.clone(), replicas.clone()),
        )
        .unwrap();

        resources.reverse();
        replicas.reverse();
        placements.reverse();
        let backward = plan(
            &policy(2),
            &limits(10, u64::MAX),
            &placements,
            &snapshot(resources, replicas),
        )
        .unwrap();

        assert_eq!(forward, backward);
        let scheduled: Vec<_> = forward
            .jobs
            .iter()
            .map(|job| (job.blob.0.as_str(), job.resource.0.as_str()))
            .collect();
        assert_eq!(scheduled, vec![("a", "three"), ("b", "one")]);
    }

    #[test]
    fn a_blob_offered_twice_is_rejected() {
        let snapshot = snapshot(three_sites(), Vec::new());

        assert_eq!(
            plan(
                &policy(1),
                &limits(10, u64::MAX),
                &[placement("a", &["one"]), placement("a", &["two"])],
                &snapshot
            ),
            Err(PlanError::DuplicateBlob(BlobId("a".into())))
        );
    }

    #[test]
    fn an_ambiguous_policy_is_rejected_before_planning() {
        let mut invalid = policy(1);
        invalid.required_domain_kinds.push(FailureDomainKind::Site);
        let snapshot = snapshot(three_sites(), Vec::new());

        assert_eq!(
            plan(
                &invalid,
                &limits(10, u64::MAX),
                &[placement("a", &["one"])],
                &snapshot
            ),
            Err(PlanError::Policy(PolicyError::DuplicateRequiredDomainKind(
                FailureDomainKind::Site
            )))
        );
    }

    #[test]
    fn a_target_that_closes_two_requirements_is_taken_before_one_that_closes_one() {
        let mut required = policy(2);
        required
            .required_domain_kinds
            .push(FailureDomainKind::Provider);
        let snapshot = snapshot(
            vec![
                resource("one", [site("north")]),
                resource("two", [site("south")]),
                resource("three", [site("east"), provider("p1")]),
                resource("four", [site("west")]),
            ],
            vec![replica("r1", "a", "one")],
        );

        let plan = plan(
            &required,
            &limits(10, u64::MAX),
            &[placement("a", &["four", "three"])],
            &snapshot,
        )
        .unwrap();

        // "four" sorts first and closes only the count deficit. "three" closes
        // the count deficit and the Provider kind with the same single copy,
        // so one job is enough and no target is left behind.
        let scheduled: Vec<_> = plan
            .jobs
            .iter()
            .map(|job| job.resource.0.as_str())
            .collect();
        assert_eq!(scheduled, vec!["three"]);
        assert!(plan.deferred.is_empty());
        assert!(plan.unschedulable.is_empty());
        assert!(plan.satisfied);
    }

    #[test]
    fn the_gap_closing_target_is_not_deferred_behind_a_weaker_host() {
        let mut required = policy(2);
        required
            .required_domain_kinds
            .push(FailureDomainKind::Provider);
        let snapshot = snapshot(
            vec![
                resource("one", [site("north")]),
                resource("two", [site("south")]),
                resource("three", [site("east"), provider("p1")]),
                resource("four", [site("west")]),
            ],
            vec![replica("r1", "a", "one")],
        );

        let plan = plan(
            &required,
            &limits(1, u64::MAX),
            &[placement("a", &["four", "three"])],
            &snapshot,
        )
        .unwrap();

        // A concurrency limit of one has room for one copy, and the copy that
        // makes the blob compliant is the one that gets it.
        let scheduled: Vec<_> = plan
            .jobs
            .iter()
            .map(|job| job.resource.0.as_str())
            .collect();
        assert_eq!(scheduled, vec!["three"]);
        assert!(plan.deferred.is_empty());
        assert!(plan.satisfied);
    }

    #[test]
    fn targets_offered_twice_are_scheduled_once() {
        let snapshot = snapshot(three_sites(), vec![replica("r1", "a", "one")]);

        let plan = plan(
            &policy(2),
            &limits(10, u64::MAX),
            &[placement("a", &["two", "two"])],
            &snapshot,
        )
        .unwrap();

        let scheduled: Vec<_> = plan
            .jobs
            .iter()
            .map(|job| job.resource.0.as_str())
            .collect();
        assert_eq!(scheduled, vec!["two"]);
        assert!(plan.satisfied);
    }

    #[test]
    fn a_target_that_already_holds_a_counting_replica_is_not_scheduled() {
        let snapshot = snapshot(three_sites(), vec![replica("r1", "a", "one")]);

        let plan = plan(
            &policy(2),
            &limits(10, u64::MAX),
            &[placement("a", &["one"])],
            &snapshot,
        )
        .unwrap();

        // A copy on "one" would raise the verified count to two while the blob
        // still has a single place to recover from, so the plan reports the
        // gap instead of claiming compliance.
        assert!(plan.jobs.is_empty());
        assert_eq!(
            plan.unschedulable,
            vec![(BlobId("a".into()), "1 of 2 verified replicas".into())]
        );
        assert!(!plan.satisfied);
    }

    #[test]
    fn a_non_counting_replica_leaves_the_target_offered() {
        let mut corrupt = replica("r2", "a", "two");
        corrupt.integrity = IntegrityStatus::Corrupt;
        let snapshot = snapshot(three_sites(), vec![replica("r1", "a", "one"), corrupt]);

        let plan = plan(
            &policy(2),
            &limits(10, u64::MAX),
            &[placement("a", &["two"])],
            &snapshot,
        )
        .unwrap();

        // Replacing a corrupt copy is real work: the target is still offered
        // and the copy counts once it is verified.
        let scheduled: Vec<_> = plan
            .jobs
            .iter()
            .map(|job| job.resource.0.as_str())
            .collect();
        assert_eq!(scheduled, vec!["two"]);
        assert!(plan.unschedulable.is_empty());
        assert!(plan.satisfied);
    }

    fn job(blob: &str, resource: &str) -> ReplicationJob {
        ReplicationJob {
            blob: BlobId(blob.into()),
            resource: ResourceId(resource.into()),
            size_bytes: 10,
            reason: "1 of 2 verified replicas".into(),
        }
    }

    fn committed(snapshot: &StorageSnapshot) -> StorageSnapshot {
        match commit_verified_copy(
            &policy(2),
            snapshot,
            &job("a", "two"),
            &ReplicaId("r2".into()),
            &CopyVerification::Matched,
            20,
        )
        .unwrap()
        {
            CommitOutcome::Committed { snapshot, .. } => snapshot,
            other => panic!("expected a commit, got {other:?}"),
        }
    }

    #[test]
    fn a_matched_read_back_adds_one_counted_replica() {
        let snapshot = snapshot(three_sites(), vec![replica("r1", "a", "one")]);

        let outcome = commit_verified_copy(
            &policy(2),
            &snapshot,
            &job("a", "two"),
            &ReplicaId("r2".into()),
            &CopyVerification::Matched,
            20,
        )
        .unwrap();

        let CommitOutcome::Committed {
            snapshot: next,
            replica,
            verified_replica_count,
        } = outcome
        else {
            panic!("expected a commit, got {outcome:?}");
        };
        assert_eq!(replica, ReplicaId("r2".into()));
        assert_eq!(verified_replica_count, 2);
        assert_eq!(next.replicas.len(), 2);
        let added = next
            .replicas
            .iter()
            .find(|replica| replica.id.0 == "r2")
            .unwrap();
        assert_eq!(added.state, ReplicaState::Verified);
        assert_eq!(added.verification, VerificationStatus::Verified);
        assert_eq!(added.integrity, IntegrityStatus::Healthy);
        assert_eq!(added.verified_at_unix, Some(20));
        // The source is untouched: a commit adds a copy, it never rewrites one.
        assert_eq!(next.replicas[0], snapshot.replicas[0]);
    }

    #[test]
    fn a_rejected_read_back_records_nothing() {
        let snapshot = snapshot(three_sites(), vec![replica("r1", "a", "one")]);

        let error = commit_verified_copy(
            &policy(2),
            &snapshot,
            &job("a", "two"),
            &ReplicaId("r2".into()),
            &CopyVerification::Rejected {
                reason: "digest mismatch".into(),
            },
            20,
        )
        .unwrap_err();

        assert_eq!(
            error,
            CommitError::VerificationFailed {
                reason: "digest mismatch".into(),
            }
        );
    }

    #[test]
    fn a_copy_onto_an_ineligible_resource_is_not_recorded() {
        let mut resources = three_sites();
        resources[1].health = ResourceHealth::Draining;
        let snapshot = snapshot(resources, vec![replica("r1", "a", "one")]);

        let error = commit_verified_copy(
            &policy(2),
            &snapshot,
            &job("a", "two"),
            &ReplicaId("r2".into()),
            &CopyVerification::Matched,
            20,
        )
        .unwrap_err();

        assert_eq!(
            error,
            CommitError::DestinationNotEligible(ResourceId("two".into()))
        );
    }

    #[test]
    fn a_copy_the_destination_cannot_hold_is_not_recorded() {
        let mut resources = three_sites();
        resources[1].capacity_bytes = Some(4);
        resources[1].used_bytes = Some(0);
        let snapshot = snapshot(resources, vec![replica("r1", "a", "one")]);
        let mut oversized = job("a", "two");
        oversized.size_bytes = 10;

        let error = commit_verified_copy(
            &policy(2),
            &snapshot,
            &oversized,
            &ReplicaId("r2".into()),
            &CopyVerification::Matched,
            20,
        )
        .unwrap_err();

        assert_eq!(
            error,
            CommitError::InsufficientCapacity {
                free_bytes: 4,
                required_bytes: 10,
            }
        );
    }

    #[test]
    fn replaying_a_commit_does_not_add_a_second_replica() {
        let snapshot = snapshot(three_sites(), vec![replica("r1", "a", "one")]);
        let once = committed(&snapshot);

        let outcome = commit_verified_copy(
            &policy(2),
            &once,
            &job("a", "two"),
            &ReplicaId("r2".into()),
            &CopyVerification::Matched,
            99,
        )
        .unwrap();

        let CommitOutcome::AlreadyCommitted {
            snapshot: twice, ..
        } = outcome
        else {
            panic!("expected a replay, got {outcome:?}");
        };
        assert_eq!(twice.replicas.len(), once.replicas.len());
        // A replay leaves the recorded observation times alone.
        assert_eq!(twice, once);
    }

    #[test]
    fn a_commit_never_lowers_the_verified_count() {
        let snapshot = snapshot(three_sites(), vec![replica("r1", "a", "one")]);
        let before = storage_policy::evaluate(&policy(2), &snapshot)
            .unwrap()
            .verified_replica_count;

        let next = committed(&snapshot);
        let after = storage_policy::evaluate(&policy(2), &next)
            .unwrap()
            .verified_replica_count;

        assert!(after > before);
        assert_eq!(after, before + 1);
    }

    /// Execute a plan's scheduled jobs into a fresh snapshot: each job becomes
    /// the verified replica it would produce on the wire. The deferred and
    /// unschedulable work is deliberately excluded — the invariant under test
    /// is that `plan.satisfied` matches what the policy reports after only the
    /// jobs that actually run.
    fn after_execution(
        plan: &super::ReplicationPlan,
        snapshot: &StorageSnapshot,
    ) -> StorageSnapshot {
        let mut replicas = snapshot.replicas.clone();
        for job in &plan.jobs {
            replicas.push(planned_replica(&job.blob, &job.resource, job.size_bytes));
        }
        StorageSnapshot {
            resources: snapshot.resources.clone(),
            replicas,
        }
    }

    #[test]
    fn a_target_with_too_little_free_space_is_not_scheduled() {
        let mut resources = three_sites();
        resources[1].capacity_bytes = Some(4);
        resources[1].used_bytes = Some(0);
        let snapshot = snapshot(resources, vec![replica("r1", "a", "one")]);

        let plan = plan(
            &policy(2),
            &limits(10, u64::MAX),
            &[placement("a", &["two", "three"])],
            &snapshot,
        )
        .unwrap();

        // "two" sorts first and would close the count deficit, but it has room
        // for 4 bytes against a 10-byte copy, so `commit_verified_copy` would
        // refuse it. The plan takes "three" instead.
        let scheduled: Vec<_> = plan
            .jobs
            .iter()
            .map(|job| job.resource.0.as_str())
            .collect();
        assert_eq!(scheduled, vec!["three"]);
        assert!(plan.unschedulable.is_empty());
        assert!(plan.satisfied);
    }

    #[test]
    fn a_target_with_no_room_for_the_copy_leaves_the_deficit_visible() {
        let mut resources = three_sites();
        resources[1].capacity_bytes = Some(4);
        resources[1].used_bytes = Some(0);
        let snapshot = snapshot(resources, vec![replica("r1", "a", "one")]);

        let plan = plan(
            &policy(2),
            &limits(10, u64::MAX),
            &[placement("a", &["two"])],
            &snapshot,
        )
        .unwrap();

        // Nothing can hold the copy, so the gap is reported instead of a job
        // that could never be committed.
        assert!(plan.jobs.is_empty());
        assert_eq!(
            plan.unschedulable,
            vec![(BlobId("a".into()), "1 of 2 verified replicas".into())]
        );
        assert!(!plan.satisfied);
    }

    #[test]
    fn free_space_is_accounted_across_the_whole_plan() {
        let mut resources = three_sites();
        resources[2].capacity_bytes = Some(15);
        resources[2].used_bytes = Some(0);
        let snapshot = snapshot(
            resources,
            vec![replica("r1", "a", "one"), replica("r2", "b", "one")],
        );

        let plan = plan(
            &policy(2),
            &limits(10, u64::MAX),
            &[placement("a", &["three"]), placement("b", &["three"])],
            &snapshot,
        )
        .unwrap();

        // Two 10-byte copies need 20 bytes and "three" has 15, so the lower
        // blob id takes the room and the other's gap stays reported.
        let scheduled: Vec<_> = plan
            .jobs
            .iter()
            .map(|job| (job.blob.0.as_str(), job.resource.0.as_str()))
            .collect();
        assert_eq!(scheduled, vec![("a", "three")]);
        assert_eq!(
            plan.unschedulable,
            vec![(BlobId("b".into()), "1 of 2 verified replicas".into())]
        );
        assert!(!plan.satisfied);
    }

    #[test]
    fn unknown_capacity_is_not_treated_as_no_room() {
        let mut resources = three_sites();
        resources[1].capacity_bytes = None;
        resources[1].used_bytes = None;
        let snapshot = snapshot(resources, vec![replica("r1", "a", "one")]);

        let plan = plan(
            &policy(2),
            &limits(10, u64::MAX),
            &[placement("a", &["two"])],
            &snapshot,
        )
        .unwrap();

        // A resource that declares no capacity is not refused for it: placement
        // makes the same call, and `free_bytes` is `None`.
        assert_eq!(plan.jobs.len(), 1);
        assert_eq!(plan.jobs[0].resource, ResourceId("two".into()));
        assert!(plan.satisfied);
    }

    #[test]
    fn a_satisfied_plan_and_the_policy_agree_on_durability() {
        let snapshot = snapshot(three_sites(), vec![replica("r1", "a", "one")]);

        let plan = plan(
            &policy(2),
            &limits(10, u64::MAX),
            &[placement("a", &["two", "three"])],
            &snapshot,
        )
        .unwrap();

        let after = after_execution(&plan, &snapshot);
        let report = evaluate(&policy(2), &after).unwrap();

        assert!(plan.satisfied);
        assert_eq!(
            report.status,
            PolicyStatus::Compliant,
            "replication reported satisfied={} while the policy counted {} of 2 verified replicas",
            plan.satisfied,
            report.verified_replica_count,
        );
    }

    #[test]
    fn a_deferred_plan_and_the_policy_agree_on_durability() {
        let snapshot = snapshot(
            vec![
                resource("one", [site("north")]),
                resource("two", [site("south")]),
                resource("three", [site("east")]),
                resource("four", [site("west")]),
            ],
            vec![replica("r1", "a", "one")],
        );

        let plan = plan(
            &policy(4),
            &limits(2, u64::MAX),
            &[placement("a", &["two", "three", "four"])],
            &snapshot,
        )
        .unwrap();

        let after = after_execution(&plan, &snapshot);
        let report = evaluate(&policy(4), &after).unwrap();

        assert!(!plan.satisfied);
        assert_ne!(
            report.status,
            PolicyStatus::Compliant,
            "replication reported satisfied={} while the policy counted {} of 4 verified replicas",
            plan.satisfied,
            report.verified_replica_count,
        );
    }

    #[test]
    fn an_unschedulable_plan_and_the_policy_agree_on_durability() {
        let snapshot = snapshot(three_sites(), vec![replica("r1", "a", "one")]);

        let plan = plan(
            &policy(3),
            &limits(10, u64::MAX),
            &[placement("a", &["two"])],
            &snapshot,
        )
        .unwrap();

        let after = after_execution(&plan, &snapshot);
        let report = evaluate(&policy(3), &after).unwrap();

        assert!(!plan.satisfied);
        assert_ne!(
            report.status,
            PolicyStatus::Compliant,
            "replication reported satisfied={} while the policy counted {} of 3 verified replicas",
            plan.satisfied,
            report.verified_replica_count,
        );
    }

    #[test]
    fn a_converged_plan_and_the_policy_agree_on_durability() {
        let snapshot = snapshot(
            three_sites(),
            vec![replica("r1", "a", "one"), replica("r2", "a", "two")],
        );

        let plan = plan(
            &policy(2),
            &limits(10, u64::MAX),
            &[placement("a", &["three"])],
            &snapshot,
        )
        .unwrap();

        let after = after_execution(&plan, &snapshot);
        let report = evaluate(&policy(2), &after).unwrap();

        assert!(plan.satisfied);
        assert_eq!(
            report.status,
            PolicyStatus::Compliant,
            "replication reported satisfied={} while the policy counted {} of 2 verified replicas",
            plan.satisfied,
            report.verified_replica_count,
        );
    }
}
