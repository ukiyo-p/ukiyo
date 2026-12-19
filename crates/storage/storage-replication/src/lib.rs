//! Deterministic replication planning.
//!
//! A plan is a pure function of the durability policy, the placement targets
//! offered for each blob and the current replica facts: identical inputs always
//! produce an identical plan, independent of map or set iteration order. A plan
//! only ever adds replicas, so nothing it schedules can reduce a verified
//! replica count. It stays advisory — the worker revalidates against fresh facts
//! before executing, and verifies each destination before any source retirement.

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
    /// Resources offered for new replicas. The planner sorts them by resource
    /// ID before selecting, so plan reproducibility does not depend on the
    /// order placement returned them in. Placement owns their eligibility;
    /// the planner only decides how many of them the policy actually needs.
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

/// Plan the replication work needed to bring every offered blob to policy.
///
/// Only replicas that are Verified, healthy and available on a durable resource
/// count toward the deficit (REQ-STO-002); a pending, corrupt or unavailable
/// copy never cancels work. Offered targets are taken in order and a copy is
/// scheduled on one only while it closes a requirement the policy leaves unmet
/// (a verified-count deficit or an unrepresented failure-domain kind), so a
/// plan never schedules a copy the policy does not need, and a deficit no
/// target can close stays visible instead of being absorbed. Limits are applied
/// last, in the same order the work was recognized.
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
        // Sort targets by resource ID so plan reproducibility does not depend
        // on the order placement returned them in.
        let mut sorted_targets = placement.targets.clone();
        sorted_targets.sort();
        for target in &sorted_targets {
            if report.status == PolicyStatus::Compliant {
                break;
            }
            simulated.push(planned_replica(blob, target, placement.size_bytes));
            let next = report_for(policy, &snapshot.resources, &simulated)?;
            if !closes_requirement(&report, &next) {
                // The copy would leave every requirement exactly as unmet as it
                // was — the target cannot hold a counting replica at all, or it
                // raises the verified count while the only gap left is a
                // failure-domain kind it does not carry.
                simulated.pop();
                continue;
            }
            needed.push(ReplicationJob {
                blob: blob.clone(),
                resource: target.clone(),
                size_bytes: placement.size_bytes,
                reason: unmet(policy, &report),
            });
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
        } else if scheduled_bytes.saturating_add(job.size_bytes) > limits.max_bytes_per_plan {
            deferred.push((
                job,
                format!("byte budget of {} reached", limits.max_bytes_per_plan),
            ));
        } else {
            scheduled_bytes = scheduled_bytes.saturating_add(job.size_bytes);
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

/// Whether a simulated copy closes a requirement the policy leaves unmet: the
/// verified-count deficit shrinks, or a failure-domain kind that was
/// unrepresented is represented now.
///
/// Raising the verified count alone is not progress — with an unrepresented
/// domain kind as the only gap, a copy to a resource that does not carry it
/// leaves every requirement exactly where it was and would waste a job and its
/// bytes of the budget.
fn closes_requirement(before: &PolicyReport, after: &PolicyReport) -> bool {
    after.replica_deficit < before.replica_deficit
        || after.missing_domain_kinds.len() < before.missing_domain_kinds.len()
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
    use storage_policy::{PolicyError, StoragePolicy};

    use super::{BlobPlacement, PlanError, ReplicationLimits, plan};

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
}
