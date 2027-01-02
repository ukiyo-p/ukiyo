//! REQ-STO-006 across the stages that consume a durability requirement.
//!
//! Each test drives the real planner, repair, drain and scheduler entry points
//! and asserts the two halves of the invariant: the requirement on record does
//! not move, and the deficit stays visible across what the stage did.

use std::collections::BTreeSet;

use storage_integrity::{
    RepairCommit, RepairResult, ScrubObservation, ScrubOutcome, apply_gated_scrub, commit_repair,
    plan_repairs,
};
use storage_migration::{DrainError, mark_draining, plan_drain, retire_resource};
use storage_model::{
    AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
    ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
    StorageSnapshot, VerificationStatus,
};
use storage_policy::{PolicyStatus, StoragePolicy};
use storage_replication::{BlobPlacement, ReplicationLimits, plan};
use storage_requirement::{
    ChangeAuthorization, OutstandingRequirement, RequirementError, RequirementLedger,
};
use storage_scheduler::{ExecutionLimits, ExecutionState, Operation, OperationTarget, admit};

fn policy(minimum_verified_replicas: usize) -> StoragePolicy {
    StoragePolicy {
        minimum_verified_replicas,
        required_domain_kinds: vec![FailureDomainKind::Site],
        allowed_classes: None,
    }
}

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
    Replica {
        id: ReplicaId(id.into()),
        blob: BlobId("b1".into()),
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

fn snapshot_with(replicas: Vec<Replica>) -> StorageSnapshot {
    StorageSnapshot {
        resources: vec![
            resource("one", "north"),
            resource("two", "south"),
            resource("three", "west"),
        ],
        replicas,
    }
}

/// The ledger's view, reduced to what the invariant is about: which blobs are
/// owed, how much, and at which revision.
fn owed(ledger: &RequirementLedger, snapshot: &StorageSnapshot) -> Vec<(String, usize, u64)> {
    ledger
        .outstanding(snapshot)
        .iter()
        .map(|outstanding: &OutstandingRequirement| {
            (
                outstanding.blob.0.clone(),
                outstanding.replica_deficit,
                outstanding.revision,
            )
        })
        .collect()
}

#[test]
fn a_relaxed_policy_lies_to_the_planner_and_the_ledger_refuses_it() {
    let mut ledger = RequirementLedger::new();
    ledger.pin(BlobId("b1".into()), &policy(2)).unwrap();
    // One counted copy where the operator asked for two.
    let snapshot = snapshot_with(vec![replica("r1", "one")]);
    let limits = ReplicationLimits {
        max_concurrent_jobs: 4,
        max_bytes_per_plan: 1_000,
    };
    let placements = [BlobPlacement {
        blob: BlobId("b1".into()),
        size_bytes: 1,
        targets: vec![ResourceId("two".into()), ResourceId("three".into())],
    }];

    let honest = plan(
        &ledger.requirement(&BlobId("b1".into())).unwrap().policy(),
        &limits,
        &placements,
        &snapshot,
    )
    .unwrap();
    let relaxed = plan(&policy(1), &limits, &placements, &snapshot).unwrap();

    assert_eq!(honest.jobs.len(), 1, "the real requirement owes one copy");
    assert!(!honest.converged.contains(&BlobId("b1".into())));
    // The stage handed the weaker policy has no way to notice: it reports the
    // blob as already meeting policy and schedules nothing.
    assert!(relaxed.satisfied);
    assert!(relaxed.converged.contains(&BlobId("b1".into())));
    assert!(relaxed.jobs.is_empty());

    // The ledger does notice, and the copy the relaxed plan calls unnecessary
    // is still owed.
    assert!(matches!(
        ledger.evaluate_for(&BlobId("b1".into()), &policy(1), &snapshot),
        Err(RequirementError::SilentRelaxation { .. })
    ));
    assert_eq!(owed(&ledger, &snapshot), vec![("b1".into(), 1, 1)]);
}

#[test]
fn planning_and_a_scheduler_pause_leave_the_owed_work_owed() {
    let mut ledger = RequirementLedger::new();
    ledger.pin(BlobId("b1".into()), &policy(2)).unwrap();
    let snapshot = snapshot_with(vec![replica("r1", "one")]);
    let before = owed(&ledger, &snapshot);

    let plan = plan(
        &ledger.requirement(&BlobId("b1".into())).unwrap().policy(),
        &ReplicationLimits {
            max_concurrent_jobs: 4,
            max_bytes_per_plan: 1_000,
        },
        &[BlobPlacement {
            blob: BlobId("b1".into()),
            size_bytes: 1,
            targets: vec![ResourceId("two".into())],
        }],
        &snapshot,
    )
    .unwrap();

    let paused = ExecutionLimits {
        max_concurrent_operations: 1,
        max_concurrent_per_resource: 1,
        operation_budget: 4,
        minimum_residence_seconds: 0,
        paused: true,
    };
    let requested = plan
        .jobs
        .iter()
        .map(|job| Operation {
            id: format!("copy-{}", job.resource.0),
            target: OperationTarget {
                resource: job.resource.clone(),
                replica: ReplicaId(format!("{}:{}", job.blob.0, job.resource.0)),
            },
            last_write_unix: None,
        })
        .collect::<Vec<_>>();
    let admission = admit(10, &paused, &ExecutionState::default(), &requested).unwrap();

    assert!(admission.admitted.is_empty());
    assert_eq!(
        admission.outstanding(),
        vec!["copy-two"],
        "a pause holds work back, it does not cancel it"
    );
    assert_eq!(
        owed(&ledger, &snapshot),
        before,
        "nothing started, so nothing is owed less"
    );
    assert_eq!(
        ledger.requirement(&BlobId("b1".into())).unwrap().revision(),
        1
    );
    assert!(!ledger.is_met(&snapshot));
}

#[test]
fn a_withheld_quarantine_and_the_repair_that_follows_leave_the_bar_untouched() {
    let mut ledger = RequirementLedger::new();
    ledger.pin(BlobId("b1".into()), &policy(2)).unwrap();
    let requirement = ledger.requirement(&BlobId("b1".into())).unwrap().policy();
    let snapshot = snapshot_with(vec![replica("r1", "one"), replica("r2", "two")]);
    assert!(ledger.is_met(&snapshot));

    let gated = apply_gated_scrub(
        &requirement,
        &snapshot,
        &[ScrubObservation {
            replica: ReplicaId("r1".into()),
            outcome: ScrubOutcome::Corrupt,
            observed_at_unix: 2,
        }],
    )
    .unwrap();

    // Quarantining the copy that would leave the blob short is withheld, and the
    // shortfall is reported instead.
    assert!(gated.scrub.quarantined.is_empty());
    assert_eq!(gated.blob_deficits.len(), 1);
    assert_eq!(gated.blob_deficits[0].replica_deficit, 1);
    assert_eq!(
        owed(&ledger, &gated.scrub.snapshot),
        vec![("b1".into(), 1, 1)]
    );
    assert_eq!(
        ledger
            .requirement(&BlobId("b1".into()))
            .unwrap()
            .minimum_verified_replicas(),
        2,
        "a withheld quarantine must not lower the bar it was withheld for"
    );

    let repairs = plan_repairs(&gated.scrub.snapshot);
    let action = repairs
        .actions
        .iter()
        .find(|action| action.target == ReplicaId("r1".into()))
        .expect("r1 is restorable from r2");
    let restored =
        match commit_repair(&gated.scrub.snapshot, action, &RepairResult::Verified, 3).unwrap() {
            RepairCommit::Restored { snapshot, .. } => snapshot,
            other => panic!("expected a restored copy, got {other:?}"),
        };

    assert!(ledger.is_met(&restored));
    assert!(owed(&ledger, &restored).is_empty());
    assert_eq!(
        ledger.requirement(&BlobId("b1".into())).unwrap().revision(),
        1
    );
}

#[test]
fn a_drain_cannot_be_made_compliant_by_lowering_the_requirement() {
    let mut ledger = RequirementLedger::new();
    ledger.pin(BlobId("b1".into()), &policy(3)).unwrap();
    let requirement = ledger.requirement(&BlobId("b1".into())).unwrap().policy();
    let mut snapshot = snapshot_with(vec![replica("r1", "one"), replica("r2", "two")]);
    mark_draining(&mut snapshot, &ResourceId("one".into())).unwrap();
    let one = ResourceId("one".into());
    let three = ResourceId("three".into());

    // Two counted copies is all this blob can hold after the move, so the honest
    // requirement refuses the drain outright.
    let error = plan_drain(
        &requirement,
        &snapshot,
        &one,
        std::slice::from_ref(&three),
        60,
    )
    .unwrap_err();
    let report = match error {
        DrainError::DurabilityUnmet(report) => report,
        other => panic!("expected an unmet durability refusal, got {other:?}"),
    };
    assert_eq!(report.replica_deficit, 1);
    assert!(matches!(
        ledger
            .evaluate_for(&BlobId("b1".into()), &requirement, &snapshot)
            .unwrap()
            .status,
        PolicyStatus::Unsatisfiable { .. }
    ));

    // A caller that brings a lower requirement can get the drain to plan, but
    // cannot get a clean audit for it: the weaker policy is refused by name.
    assert!(
        plan_drain(
            &policy(2),
            &snapshot,
            &one,
            std::slice::from_ref(&three),
            60
        )
        .is_ok(),
        "a relaxed requirement lets the same drain plan, which is the hole this closes"
    );
    assert!(matches!(
        ledger.evaluate_for(&BlobId("b1".into()), &policy(2), &snapshot),
        Err(RequirementError::SilentRelaxation { relaxations, .. })
            if relaxations == vec!["minimum verified replicas 3 -> 2".to_string()]
    ));

    // The legitimate route: change it, with a reason, and the trail says so.
    ledger
        .change(
            &BlobId("b1".into()),
            &policy(2),
            1,
            &ChangeAuthorization::new("resource one is being decommissioned", "operator", 5)
                .unwrap(),
        )
        .unwrap();
    assert!(matches!(
        ledger
            .evaluate_for(&BlobId("b1".into()), &policy(2), &snapshot)
            .map(|report| report.status),
        Ok(PolicyStatus::Deficit)
    ));
    let record = &ledger.records()[1];
    assert_eq!(record.prior, policy(3));
    assert_eq!(record.next, policy(2));
    assert!(record.is_relaxation());
    assert_eq!(record.authorized_by, "operator");
    assert_eq!(record.reason, "resource one is being decommissioned");
    assert_eq!(
        ledger.requirement(&BlobId("b1".into())).unwrap().revision(),
        2
    );
    assert!(ledger.verify().is_ok());
}

#[test]
fn retiring_a_resource_reports_the_shortfall_instead_of_closing_it() {
    let mut ledger = RequirementLedger::new();
    ledger.pin(BlobId("b1".into()), &policy(3)).unwrap();
    let requirement = ledger.requirement(&BlobId("b1".into())).unwrap().policy();
    let mut snapshot = snapshot_with(vec![replica("r1", "one"), replica("r2", "two")]);
    assert_eq!(owed(&ledger, &snapshot), vec![("b1".into(), 1, 1)]);

    let three = ResourceId("three".into());
    mark_draining(&mut snapshot, &three).unwrap();
    let report = retire_resource(&requirement, &mut snapshot, &three).unwrap();

    // Retirement hands back the whole-snapshot report, which still carries the
    // deficit: taking a resource out of service cannot satisfy a blob by removing
    // somewhere it could have been copied to.
    assert_eq!(report.replica_deficit, 1);
    assert!(matches!(report.status, PolicyStatus::Unsatisfiable { .. }));
    assert_eq!(owed(&ledger, &snapshot), vec![("b1".into(), 1, 1)]);
    assert_eq!(
        ledger
            .requirement(&BlobId("b1".into()))
            .unwrap()
            .minimum_verified_replicas(),
        3,
        "retiring a resource cannot lower what the blob is held to"
    );
    assert!(ledger.verify().is_ok());
}

#[test]
fn a_refused_retirement_leaves_the_requirement_and_the_count_as_they_were() {
    let mut ledger = RequirementLedger::new();
    ledger.pin(BlobId("b1".into()), &policy(2)).unwrap();
    let requirement = ledger.requirement(&BlobId("b1".into())).unwrap().policy();
    let mut snapshot = snapshot_with(vec![replica("r1", "one"), replica("r2", "two")]);
    let one = ResourceId("one".into());
    mark_draining(&mut snapshot, &one).unwrap();
    let before = owed(&ledger, &snapshot);

    // The copy is still on the resource, so retirement is refused, and a refused
    // step changes neither the requirement nor what is owed.
    assert!(matches!(
        retire_resource(&requirement, &mut snapshot, &one),
        Err(DrainError::CopiesRemain { .. })
    ));
    assert_eq!(owed(&ledger, &snapshot), before);
    assert_eq!(
        ledger.requirement(&BlobId("b1".into())).unwrap().revision(),
        1
    );
}
