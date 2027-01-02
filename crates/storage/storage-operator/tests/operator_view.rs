//! #74 across the subsystems an operator has to reconcile by hand today.
//!
//! Each test drives the real ledger, scrub gate, repair planner, drain planner,
//! scheduler, replication planner and journal, then asks the view one of the
//! questions the issue lists: what is under-protected, what is already being
//! done about it, what may I start, and what must never leave the report.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use storage_integrity::{ScrubObservation, ScrubOutcome, apply_gated_scrub};
use storage_migration::{MigrationJob, MigrationPhase, mark_draining, plan_drain};
use storage_model::{
    AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
    ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
    StorageSnapshot, VerificationStatus,
};
use storage_operator::{
    AccessError, BlobStanding, CopyFinding, DrainStatus, Gap, Grant, GrantError, MigrationStatus,
    PendingWork, ProtectionStatus, RepairKind, Requester, StatusError, Subsystems,
    protection_status,
};
use storage_policy::StoragePolicy;
use storage_replication::{BlobPlacement, ReplicationLimits, plan};
use storage_requirement::RequirementLedger;
use storage_scheduler::{
    ExecutionLimits, ExecutionState, JobEvent, JobJournal, Operation, OperationTarget, admit,
};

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
        capacity_bytes: Some(1000),
        used_bytes: Some(0),
        domains: BTreeSet::from([FailureDomain {
            kind: FailureDomainKind::Site,
            value: site.into(),
        }]),
        capabilities: BTreeSet::new(),
    }
}

fn replica(id: &str, blob: &str, resource: &str) -> Replica {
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
        size_bytes: 10,
    }
}

fn snapshot_with(replicas: Vec<Replica>) -> StorageSnapshot {
    StorageSnapshot {
        resources: vec![
            resource("east", "alpha"),
            resource("north", "beta"),
            resource("south", "gamma"),
        ],
        replicas,
    }
}

/// A snapshot where `b1` holds three counted copies on three sites and `b2` only
/// two, against a requirement of three each.
fn ledger_for(blobs: &[&str]) -> RequirementLedger {
    ledger_min(blobs, 3)
}

fn ledger_min(blobs: &[&str], minimum_verified_replicas: usize) -> RequirementLedger {
    let mut ledger = RequirementLedger::new();
    for blob in blobs {
        ledger
            .pin(BlobId((*blob).into()), &policy(minimum_verified_replicas))
            .expect("pin");
    }
    ledger
}

fn view<'a>(sources: &Subsystems<'a>) -> Result<ProtectionStatus, StatusError> {
    protection_status(1_000, sources)
}

fn blob<'a>(status: &'a ProtectionStatus, id: &str) -> &'a storage_operator::BlobStatus {
    status
        .blobs
        .iter()
        .find(|entry| entry.blob.0 == id)
        .unwrap_or_else(|| panic!("no blob {id} in the view"))
}

fn is_short(status: &ProtectionStatus, id: &str, deficit: usize) -> bool {
    matches!(&blob(status, id).standing, BlobStanding::Short { deficit: found, .. } if *found == deficit)
}

// --- status aggregation from multiple subsystems ---------------------------

#[test]
fn a_short_blob_and_a_meeting_blob_are_reported_apart() {
    let snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
        replica("b1.e", "b1", "east"),
        replica("b2.n", "b2", "north"),
        replica("b2.s", "b2", "south"),
    ]);
    let ledger = ledger_for(&["b1", "b2"]);
    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[],
        journal: None,
        admission: None,
        replication: None,
    })
    .expect("view");

    assert_eq!(
        blob(&status, "b1").standing,
        BlobStanding::Meets {
            verified: 3,
            required: 3
        }
    );
    assert!(is_short(&status, "b2", 1));
    let unprotected: Vec<String> = status
        .unprotected()
        .iter()
        .map(|entry| entry.blob.0.clone())
        .collect();
    assert_eq!(unprotected, vec!["b2".to_string()]);
    assert_eq!(blob(&status, "b2").revision, Some(1));
    assert!(!status.is_protected());
}

#[test]
fn a_blob_with_copies_but_no_requirement_is_a_gap_not_a_pass() {
    let snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
    ]);
    let ledger = RequirementLedger::new();
    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[],
        journal: None,
        admission: None,
        replication: None,
    })
    .expect("view");

    assert_eq!(blob(&status, "b1").standing, BlobStanding::Unpinned);
    assert!(status.gaps.contains(&Gap::Unpinned {
        blob: BlobId("b1".into()),
        copies: 2
    }));
    // Nothing is protected when nothing is held to a requirement.
    assert!(!status.is_protected());
}

#[test]
fn a_scrub_that_withheld_a_quarantine_shows_the_replacement_it_owed() {
    // Two counted copies against a requirement of two: quarantining a third
    // corrupt copy would drop the blob below its policy, so the gate holds it.
    let snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
    ]);
    let mut ledger = RequirementLedger::new();
    ledger.pin(BlobId("b1".into()), &policy(2)).expect("pin");
    let scrub = apply_gated_scrub(
        &policy(2),
        &snapshot,
        &[
            ScrubObservation {
                replica: ReplicaId("b1.n".into()),
                outcome: ScrubOutcome::Corrupt,
                observed_at_unix: 900,
            },
            ScrubObservation {
                replica: ReplicaId("b1.s".into()),
                outcome: ScrubOutcome::Healthy,
                observed_at_unix: 900,
            },
        ],
    )
    .expect("gated scrub");
    assert_eq!(scrub.withheld.len(), 1, "the gate must withhold one copy");

    // The pass applied, not the snapshot taken before it: the view measures the
    // facts it is given and refuses a report whose findings are not in them.
    let status = view(&Subsystems {
        snapshot: &scrub.scrub.snapshot,
        ledger: &ledger,
        scrub: Some(&scrub),
        migrations: &[],
        drains: &[],
        journal: None,
        admission: None,
        replication: None,
    })
    .expect("view");

    let entry = blob(&status, "b1");
    assert!(is_short(&status, "b1", 1));
    assert_eq!(entry.scrub_owed, Some(1));
    let corrupt = entry
        .copies
        .iter()
        .find(|copy| copy.replica.0 == "b1.n")
        .expect("corrupt copy listed");
    assert!(corrupt.findings.contains(&CopyFinding::QuarantineWithheld));
    assert!(!corrupt.counted, "a corrupt copy must never count");
    assert_eq!(corrupt.state, ReplicaState::Verified);
}

#[test]
fn the_view_recomputes_standing_rather_than_trusting_a_plans_word() {
    // A replication plan that believes it converged cannot close a deficit the
    // snapshot still has: standing comes from the ledger and the copies.
    let snapshot = snapshot_with(vec![replica("b1.n", "b1", "north")]);
    let ledger = RequirementLedger::new();
    let mut ledger = ledger;
    ledger.pin(BlobId("b1".into()), &policy(3)).expect("pin");
    let plan = plan(
        &policy(3),
        &ReplicationLimits {
            max_concurrent_jobs: 8,
            max_bytes_per_plan: 1_000,
        },
        &[BlobPlacement {
            blob: BlobId("b1".into()),
            size_bytes: 10,
            targets: vec![],
        }],
        &snapshot,
    )
    .expect("plan");

    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[],
        journal: None,
        admission: None,
        replication: Some(&plan),
    })
    .expect("view");

    assert!(is_short(&status, "b1", 2));
    assert!(
        status
            .gaps
            .iter()
            .any(|gap| matches!(gap, Gap::Unschedulable { blob, .. } if blob.0 == "b1")),
        "an uncloseable deficit stays visible: {:?}",
        status.gaps
    );
}

// --- drain, retirement and migration progress ------------------------------

#[test]
fn a_drain_reports_what_is_left_to_move_and_whether_it_may_retire() {
    let mut snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
    ]);
    mark_draining(&mut snapshot, &ResourceId("north".into())).expect("mark");
    let drain = plan_drain(
        &policy(2),
        &snapshot,
        &ResourceId("north".into()),
        &[ResourceId("east".into())],
        60,
    )
    .expect("drain plan");
    let ledger = ledger_for(&[] as &[&str]);

    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[drain],
        journal: None,
        admission: None,
        replication: None,
    })
    .expect("view");

    let draining: &DrainStatus = &status.drains[0];
    assert_eq!(draining.resource, ResourceId("north".into()));
    assert_eq!(draining.health, ResourceHealth::Draining);
    assert_eq!(draining.migrations_planned, 1);
    assert_eq!(draining.migrations_pending, 1);
    assert_eq!(draining.copies_remaining, 1);
    assert!(!draining.ready_to_retire);

    // A sound copy parked on a draining resource is called out, because the
    // policy has already stopped counting it.
    assert_eq!(blob(&status, "b1").counted_on_unavailable_resource, 1);
}

#[test]
fn a_migration_in_draining_shows_the_deadline_the_source_must_wait_for() {
    let snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
    ]);
    let ledger = ledger_for(&["b1"]);
    let mut job = MigrationJob::new(
        "migrate-b1",
        storage_migration::MigrationPlan {
            blob: BlobId("b1".into()),
            source: ReplicaId("b1.n".into()),
            destination: ResourceId("east".into()),
            destination_replica: ReplicaId("b1.e".into()),
            drain_grace_seconds: 120,
        },
    );
    job.phase = MigrationPhase::Draining;
    job.retire_not_before_unix = Some(1_250);

    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[job],
        drains: &[],
        journal: None,
        admission: None,
        replication: None,
    })
    .expect("view");

    let migration: &MigrationStatus = &status.migrations[0];
    assert_eq!(migration.phase, MigrationPhase::Draining);
    assert_eq!(migration.drain_seconds_remaining, Some(250));
    assert_eq!(migration.drain_grace_seconds, 120);
    assert_eq!(migration.destination, ResourceId("east".into()));
}

#[test]
fn a_deleted_copy_on_a_drained_resource_does_not_block_retirement() {
    let mut snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
    ]);
    mark_draining(&mut snapshot, &ResourceId("north".into())).expect("mark");
    let drain = plan_drain(
        &policy(1),
        &snapshot,
        &ResourceId("north".into()),
        &[ResourceId("east".into())],
        60,
    )
    .expect("drain plan");
    for copy in &mut snapshot.replicas {
        if copy.id.0 == "b1.n" {
            copy.state = ReplicaState::Deleted;
        }
    }
    let ledger = ledger_for(&[] as &[&str]);

    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[drain],
        journal: None,
        admission: None,
        replication: None,
    })
    .expect("view");

    let draining: &DrainStatus = &status.drains[0];
    assert_eq!(draining.copies_remaining, 0);
    assert!(draining.ready_to_retire);
}

#[test]
fn a_draining_migration_with_no_deadline_is_not_reported_as_elapsed() {
    let snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
    ]);
    let ledger = ledger_for(&["b1"]);
    let mut job = MigrationJob::new(
        "migrate-b1",
        storage_migration::MigrationPlan {
            blob: BlobId("b1".into()),
            source: ReplicaId("b1.n".into()),
            destination: ResourceId("east".into()),
            destination_replica: ReplicaId("b1.e".into()),
            drain_grace_seconds: 120,
        },
    );
    job.phase = MigrationPhase::Draining;
    job.retire_not_before_unix = None;

    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[job],
        drains: &[],
        journal: None,
        admission: None,
        replication: None,
    })
    .expect("view");

    assert_eq!(status.migrations[0].drain_seconds_remaining, None);
    assert!(status.render().contains("drain deadline unknown"));
    assert!(!status.render().contains("drain holds 0s more"));
}

#[test]
fn a_stale_migration_is_refused_rather_than_left_out_of_the_report() {
    let snapshot = snapshot_with(vec![replica("b1.n", "b1", "north")]);
    let ledger = ledger_for(&["b1"]);
    let job = MigrationJob::new(
        "ghost",
        storage_migration::MigrationPlan {
            blob: BlobId("b9".into()),
            source: ReplicaId("b9.x".into()),
            destination: ResourceId("east".into()),
            destination_replica: ReplicaId("b9.e".into()),
            drain_grace_seconds: 60,
        },
    );
    let result = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[job],
        drains: &[],
        journal: None,
        admission: None,
        replication: None,
    });
    assert_eq!(
        result,
        Err(StatusError::StaleMigration {
            job: "ghost".into(),
            details: "the blob it names has no copies and no requirement"
        })
    );
}

// --- deficit-triggered repair ----------------------------------------------

#[test]
fn a_corrupt_copy_with_a_counted_sibling_yields_a_restore() {
    let mut snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
    ]);
    snapshot
        .replicas
        .iter_mut()
        .find(|r| r.id.0 == "b1.n")
        .expect("copy")
        .integrity = IntegrityStatus::Corrupt;
    let ledger = ledger_min(&["b1"], 2);

    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[],
        journal: None,
        admission: None,
        replication: None,
    })
    .expect("view");

    assert!(is_short(&status, "b1", 1));
    let restore = status
        .repairs
        .iter()
        .find(|directive| matches!(directive.kind, RepairKind::RestoreCopy { .. }))
        .expect("a restore directive for the corrupt copy");
    assert_eq!(restore.blob, BlobId("b1".into()));
    assert_eq!(
        restore.kind,
        RepairKind::RestoreCopy {
            target: ReplicaId("b1.n".into()),
            source: ReplicaId("b1.s".into()),
            resource: ResourceId("north".into()),
        }
    );
    // The blob is claimed by that restore, so it is not also unclaimed.
    assert!(
        !status
            .gaps
            .iter()
            .any(|gap| matches!(gap, Gap::Unclaimed { .. })),
        "{:?}",
        status.gaps
    );
}

#[test]
fn a_copy_with_no_eligible_resource_is_reported_as_beyond_repair() {
    let mut snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
    ]);
    snapshot
        .resources
        .iter_mut()
        .find(|r| r.id.0 == "north")
        .expect("resource")
        .health = ResourceHealth::Offline;
    snapshot
        .replicas
        .iter_mut()
        .find(|r| r.id.0 == "b1.n")
        .expect("copy")
        .integrity = IntegrityStatus::Corrupt;
    let ledger = ledger_min(&["b1"], 2);

    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[],
        journal: None,
        admission: None,
        replication: None,
    })
    .expect("view");

    let unrepairable: Vec<&Gap> = status
        .gaps
        .iter()
        .filter(|gap| matches!(gap, Gap::Unrepairable { .. }))
        .collect();
    assert_eq!(unrepairable.len(), 1, "{:?}", status.gaps);
    let Gap::Unrepairable { replica, reason } = unrepairable[0] else {
        unreachable!()
    };
    assert_eq!(replica, &ReplicaId("b1.n".into()));
    assert!(reason.text.contains("Offline"), "{}", reason.text);
    assert!(reason.text.contains("north"), "{}", reason.text);
    assert!(
        status
            .repairs
            .iter()
            .all(|directive| directive.blob.0 != "b1"
                || !matches!(directive.kind, RepairKind::RestoreCopy { .. })),
        "no restore is offered for a copy with nowhere to be restored onto"
    );
}

#[test]
fn a_short_blob_that_no_planned_work_names_is_unclaimed_until_a_plan_exists() {
    let snapshot = snapshot_with(vec![replica("b1.n", "b1", "north")]);
    let ledger = ledger_for(&["b1"]);
    let bare = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[],
        journal: None,
        admission: None,
        replication: None,
    })
    .expect("view");
    assert!(bare.gaps.contains(&Gap::Unclaimed {
        blob: BlobId("b1".into()),
        deficit: 2
    }));

    let planned = plan(
        &policy(3),
        &ReplicationLimits {
            max_concurrent_jobs: 8,
            max_bytes_per_plan: 1_000,
        },
        &[BlobPlacement {
            blob: BlobId("b1".into()),
            size_bytes: 10,
            targets: vec![ResourceId("east".into()), ResourceId("south".into())],
        }],
        &snapshot,
    )
    .expect("plan");
    assert_eq!(planned.jobs.len(), 2, "{:?}", planned.jobs);

    let with_plan = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[],
        journal: None,
        admission: None,
        replication: Some(&planned),
    })
    .expect("view");

    assert!(
        !with_plan
            .gaps
            .iter()
            .any(|gap| matches!(gap, Gap::Unclaimed { .. })),
        "{:?}",
        with_plan.gaps
    );
    let new_copies: usize = with_plan
        .repairs
        .iter()
        .filter(|directive| matches!(directive.kind, RepairKind::NewCopy { .. }))
        .count();
    assert_eq!(new_copies, 2);
}

#[test]
fn held_and_deferred_work_stays_visible_as_owed() {
    let snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
    ]);
    let ledger = ledger_for(&["b1"]);
    let limits = ExecutionLimits {
        max_concurrent_operations: 1,
        max_concurrent_per_resource: 1,
        operation_budget: 4,
        minimum_residence_seconds: 0,
        paused: true,
    };
    let requested = vec![Operation {
        id: "copy-b1-east".into(),
        target: OperationTarget {
            resource: ResourceId("east".into()),
            replica: ReplicaId("b1.e".into()),
        },
        last_write_unix: None,
    }];
    let admission =
        admit(1_000, &limits, &ExecutionState::default(), &requested).expect("admission");

    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[],
        journal: None,
        admission: Some(&admission),
        replication: None,
    })
    .expect("view");

    assert_eq!(
        status.work,
        vec![PendingWork::Deferred {
            operation: storage_operator::Disclosure {
                text: "copy-b1-east".into(),
                altered: false
            },
            reason: storage_operator::Disclosure {
                text: "the scheduler is paused".into(),
                altered: false
            }
        }]
    );
    assert!(matches!(
        admission.deferred[0].1,
        storage_scheduler::Deferral::Paused
    ));
}

#[test]
fn work_a_journal_records_survives_a_restart_in_the_report() {
    let snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
    ]);
    let ledger = ledger_for(&["b1"]);
    let path = journal_path("restart");
    let mut journal = JobJournal::open(&path).expect("open journal");
    journal
        .append(&path, "open-1", JobEvent::Started)
        .expect("append start");
    journal
        .append(
            &path,
            "begin-copy-b1-east",
            JobEvent::Checkpoint {
                name: "copy-b1-east".into(),
                completed: false,
            },
        )
        .expect("append");
    journal
        .append(
            &path,
            "fail-1",
            JobEvent::Failed {
                reason: "disk full".into(),
            },
        )
        .expect("append");

    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[],
        journal: Some(&journal),
        admission: None,
        replication: None,
    })
    .expect("view");

    assert!(status.work.contains(&PendingWork::InFlight {
        operation: storage_operator::Disclosure {
            text: "copy-b1-east".into(),
            altered: false
        }
    }));
    assert!(status.work.iter().any(|work| matches!(
        work,
        PendingWork::Failed { operation, reason }
            if operation.text == "fail-1" && reason.text == "disk full"
    )));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn an_aborted_migration_is_not_reported_as_in_flight_forever() {
    let snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
    ]);
    let ledger = ledger_for(&["b1"]);
    let mut job = MigrationJob::new(
        "migrate-b1",
        storage_migration::MigrationPlan {
            blob: BlobId("b1".into()),
            source: ReplicaId("b1.n".into()),
            destination: ResourceId("east".into()),
            destination_replica: ReplicaId("b1.e".into()),
            drain_grace_seconds: 120,
        },
    );
    job.phase = MigrationPhase::Aborted;
    job.abort_reason = Some("destination refused the write".into());

    let path = journal_path("aborted");
    let mut journal = JobJournal::open(&path).expect("open journal");
    journal
        .append(&path, "open-1", JobEvent::Started)
        .expect("append start");
    journal
        .append(
            &path,
            "migrate-b1:copy:begin",
            JobEvent::Checkpoint {
                name: "migrate-b1:copy".into(),
                completed: false,
            },
        )
        .expect("append");

    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[job],
        drains: &[],
        journal: Some(&journal),
        admission: None,
        replication: None,
    })
    .expect("view");

    assert!(
        !status
            .work
            .iter()
            .any(|work| matches!(work, PendingWork::InFlight { .. })),
        "{:?}",
        status.work
    );
    assert!(
        status
            .render()
            .contains("aborted: destination refused the write")
    );
    let _ = std::fs::remove_file(&path);
}

// --- access control --------------------------------------------------------

fn owed_work() -> ProtectionStatus {
    let mut snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
    ]);
    snapshot
        .replicas
        .iter_mut()
        .find(|r| r.id.0 == "b1.n")
        .expect("copy")
        .integrity = IntegrityStatus::Corrupt;
    let ledger = ledger_for(&["b1"]);
    view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[],
        journal: None,
        admission: None,
        replication: None,
    })
    .expect("view")
}

#[test]
fn only_an_operator_may_start_repair_and_the_refusal_names_the_principal() {
    let status = owed_work();
    assert!(!status.proposed_repairs().is_empty());

    let viewer = Requester::grant("ops-desk", Grant::Observe).expect("requester");
    let refusal = status
        .trigger_repairs(&viewer)
        .expect_err("an observer must not start work");
    assert_eq!(
        refusal,
        AccessError::NotAnOperator {
            principal: "ops-desk".into(),
            holds: "observe"
        }
    );

    let operator = Requester::grant("ops-desk", Grant::Repair).expect("requester");
    let started = status.trigger_repairs(&operator).expect("operator grant");
    assert_eq!(started, status.proposed_repairs().to_vec());

    // Asking changed nothing: the report holds proposals, and standing is
    // recomputed from the snapshot, so there is no field this could have written.
    assert_eq!(status, owed_work_again());
}

#[test]
fn an_unattributed_requester_is_refused_at_the_door() {
    assert_eq!(
        Requester::grant("   ", Grant::Repair),
        Err(GrantError::Anonymous)
    );
    assert_eq!(
        Requester::grant("", Grant::Observe),
        Err(GrantError::Anonymous)
    );
}

// --- what must never reach the report --------------------------------------

#[test]
fn a_capability_name_and_a_domain_value_are_never_surfaced() {
    let mut snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
    ]);
    snapshot
        .resources
        .iter_mut()
        .find(|r| r.id.0 == "north")
        .expect("resource")
        .capabilities = BTreeSet::from(["aws-kms-key-material-arn-miibSwSuIBADANBg".to_string()]);
    snapshot
        .resources
        .iter_mut()
        .find(|r| r.id.0 == "south")
        .expect("resource")
        .domains = BTreeSet::from([FailureDomain {
        kind: FailureDomainKind::Custom("kms-key-alias-archive-kek".into()),
        value: "arn:aws:kms:us-east-1:111122223333:key/mrk-0123456789abcdef".into(),
    }]);
    let ledger = ledger_for(&["b1"]);

    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[],
        journal: None,
        admission: None,
        replication: None,
    })
    .expect("view");

    let rendered = status.render();
    assert!(
        !rendered.to_ascii_lowercase().contains("kms"),
        "a key reference leaked into the report:\n{rendered}"
    );
    assert!(!rendered.contains("mrk-0123456789abcdef"));
    assert!(!rendered.contains("alias-archive-kek"));
    // The operator still learns the resource has a capability and a custom kind.
    assert!(rendered.contains("capabilities=1"), "{rendered}");
    assert!(rendered.contains("custom:"), "{rendered}");
    assert!(status.redaction.fields_withheld >= 1);
    assert!(!status.redaction.is_clean());
}

#[test]
fn a_scrub_whose_findings_were_never_applied_is_refused() {
    let snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
    ]);
    let ledger = ledger_min(&["b1"], 2);
    let scrub = apply_gated_scrub(
        &policy(2),
        &snapshot,
        &[ScrubObservation {
            replica: ReplicaId("b1.n".into()),
            outcome: ScrubOutcome::Corrupt,
            observed_at_unix: 900,
        }],
    )
    .expect("gated scrub");

    // The pre-scrub snapshot still calls b1.n healthy, so reporting it as both
    // counted and corrupt would be a view that contradicts itself.
    let result = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: Some(&scrub),
        migrations: &[],
        drains: &[],
        journal: None,
        admission: None,
        replication: None,
    });
    assert_eq!(
        result,
        Err(StatusError::ScrubNotApplied {
            replica: ReplicaId("b1.n".into())
        })
    );
}

fn scrubbed_north(outcome: ScrubOutcome) -> (StorageSnapshot, storage_integrity::GatedScrubReport) {
    let snapshot = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
    ]);
    let scrub = apply_gated_scrub(
        &policy(2),
        &snapshot,
        &[ScrubObservation {
            replica: ReplicaId("b1.n".into()),
            outcome,
            observed_at_unix: 900,
        }],
    )
    .expect("gated scrub");
    (snapshot, scrub)
}

fn view_against(
    snapshot: &StorageSnapshot,
    scrub: &storage_integrity::GatedScrubReport,
) -> Result<ProtectionStatus, StatusError> {
    let ledger = ledger_min(&["b1"], 2);
    view(&Subsystems {
        snapshot,
        ledger: &ledger,
        scrub: Some(scrub),
        migrations: &[],
        drains: &[],
        journal: None,
        admission: None,
        replication: None,
    })
}

#[test]
fn a_scrub_whose_corrupt_copy_was_since_repaired_still_renders() {
    let (_, scrub) = scrubbed_north(ScrubOutcome::Corrupt);
    let mut repaired = scrub.scrub.snapshot.clone();
    let north = &mut repaired.replicas[0];
    north.integrity = IntegrityStatus::Healthy;
    north.availability = AvailabilityStatus::Available;
    north.state = ReplicaState::Verified;
    north.verification = VerificationStatus::Verified;
    north.last_write_unix = Some(950);
    north.last_existence_check_unix = Some(950);

    let status = view_against(&repaired, &scrub).expect("a repaired copy is newer than the scrub");

    assert!(status.render().contains("b1"));
}

#[test]
fn a_scrub_whose_unreadable_finding_was_never_applied_is_refused() {
    let (snapshot, scrub) = scrubbed_north(ScrubOutcome::Unreadable {
        reason: "device timed out".into(),
    });

    assert_eq!(
        view_against(&snapshot, &scrub),
        Err(StatusError::ScrubNotApplied {
            replica: ReplicaId("b1.n".into())
        })
    );
}

#[test]
fn a_scrub_whose_unreadable_finding_was_applied_renders() {
    let (_, scrub) = scrubbed_north(ScrubOutcome::Unreadable {
        reason: "device timed out".into(),
    });

    let status = view_against(&scrub.scrub.snapshot, &scrub).expect("applied scrub renders");

    assert!(status.render().contains("device timed out"));
}

#[test]
fn a_key_in_a_subsystem_reason_is_replaced_and_counted() {
    let snapshot = snapshot_with(vec![replica("b1.n", "b1", "north")]);
    let ledger = ledger_for(&["b1"]);
    let plan = plan(
        &policy(3),
        &ReplicationLimits {
            max_concurrent_jobs: 8,
            max_bytes_per_plan: 1_000,
        },
        &[BlobPlacement {
            blob: BlobId("b1".into()),
            size_bytes: 10,
            targets: vec![ResourceId("east".into()), ResourceId("south".into())],
        }],
        &snapshot,
    )
    .expect("plan");
    let mut leaked = plan;
    for job in &mut leaked.jobs {
        job.reason = format!(
            "{} and the wrap key 9fd0cafe8b3d1f5a+abcdef1234567890=",
            job.reason
        );
    }

    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[],
        journal: None,
        admission: None,
        replication: Some(&leaked),
    })
    .expect("view");

    let rendered = status.render();
    assert!(
        !rendered.contains("9fd0cafe8b3d1f5a+abcdef1234567890"),
        "{rendered}"
    );
    assert!(rendered.contains("[redacted]"), "{rendered}");
    assert_eq!(status.redaction.fields_redacted, leaked.jobs.len());
}

#[test]
fn a_reason_cannot_write_a_repair_line_into_the_report() {
    let snapshot = snapshot_with(vec![replica("b1.n", "b1", "north")]);
    let ledger = ledger_for(&["b1"]);
    let mut job = MigrationJob::new(
        "forged\nrepair: new copy of blob b1 onto attacker (999 bytes)",
        storage_migration::MigrationPlan {
            blob: BlobId("b1".into()),
            source: ReplicaId("b1.n".into()),
            destination: ResourceId("east".into()),
            destination_replica: ReplicaId("b1.e".into()),
            drain_grace_seconds: 60,
        },
    );
    job.abort_reason = Some("operator said so\nrepair: restore b1.n on north from b1.x".into());

    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[job],
        drains: &[],
        journal: None,
        admission: None,
        replication: None,
    })
    .expect("view");

    let rendered = status.render();
    let repair_lines = rendered
        .lines()
        .filter(|line| line.starts_with("repair: "))
        .count();
    assert_eq!(
        repair_lines,
        status.repairs.len(),
        "a free-text field opened a repair line of its own:\n{rendered}"
    );
    let migration_lines = rendered
        .lines()
        .filter(|line| line.starts_with("migration "))
        .count();
    assert_eq!(migration_lines, status.migrations.len());
    assert!(status.repairs.is_empty());
    assert!(
        rendered.contains("\\n"),
        "the escape must stay visible: {rendered}"
    );
}

// --- determinism -----------------------------------------------------------

#[test]
fn the_same_facts_always_render_the_same_way() {
    let ordered = snapshot_with(vec![
        replica("b1.n", "b1", "north"),
        replica("b1.s", "b1", "south"),
        replica("b2.n", "b2", "north"),
    ]);
    let reversed = snapshot_with(vec![
        replica("b2.n", "b2", "north"),
        replica("b1.s", "b1", "south"),
        replica("b1.n", "b1", "north"),
    ]);
    let build = |snapshot: &StorageSnapshot| {
        let ledger = ledger_for(&["b1", "b2"]);
        view(&Subsystems {
            snapshot,
            ledger: &ledger,
            scrub: None,
            migrations: &[],
            drains: &[],
            journal: None,
            admission: None,
            replication: None,
        })
        .expect("view")
    };
    assert_eq!(build(&ordered).render(), build(&reversed).render());
    assert_eq!(build(&ordered), build(&reversed));
}

#[test]
fn a_policy_the_snapshot_cannot_satisfy_is_reported_not_hidden() {
    // One eligible resource, a requirement of three distinct sites: unsatisfiable
    // rather than merely short.
    let snapshot = StorageSnapshot {
        resources: vec![resource("only", "alpha")],
        replicas: vec![replica("b1.o", "b1", "only")],
    };
    let ledger = ledger_for(&["b1"]);
    let status = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[],
        journal: None,
        admission: None,
        replication: None,
    })
    .expect("view");

    let entry = blob(&status, "b1");
    match &entry.standing {
        BlobStanding::Unsatisfiable {
            verified,
            deficit,
            reasons,
            ..
        } => {
            assert!(!reasons.is_empty());
            assert_eq!(*verified, 1, "the counted copy is still reported");
            assert!(*deficit > 0, "the shortfall is still reported");
            assert!(
                status.render().contains(&format!("short by {deficit}")),
                "{}",
                status.render()
            );
            assert!(
                status.gaps.iter().any(|gap| matches!(
                    gap,
                    Gap::Unclaimed { blob, deficit: owed } if blob.0 == "b1" && owed == deficit
                )),
                "nothing in flight names this deficit: {:?}",
                status.gaps
            );
        }
        other => panic!("expected an unsatisfiable standing, got {other:?}"),
    }
    assert!(!status.is_protected());
}

#[test]
fn a_stale_replication_plan_onto_an_offline_resource_is_refused() {
    let planned_against = snapshot_with(vec![replica("b1.n", "b1", "north")]);
    let stale = plan(
        &policy(3),
        &ReplicationLimits {
            max_concurrent_jobs: 8,
            max_bytes_per_plan: 1_000,
        },
        &[BlobPlacement {
            blob: BlobId("b1".into()),
            size_bytes: 10,
            targets: vec![ResourceId("east".into()), ResourceId("south".into())],
        }],
        &planned_against,
    )
    .expect("plan");

    let mut snapshot = planned_against.clone();
    for resource in &mut snapshot.resources {
        if resource.id.0 == "east" {
            resource.health = ResourceHealth::Offline;
        }
    }
    let ledger = ledger_for(&["b1"]);

    let refused = view(&Subsystems {
        snapshot: &snapshot,
        ledger: &ledger,
        scrub: None,
        migrations: &[],
        drains: &[],
        journal: None,
        admission: None,
        replication: Some(&stale),
    });
    assert!(
        matches!(refused, Err(StatusError::StaleReplication { .. })),
        "{refused:?}"
    );
}

fn journal_path(tag: &str) -> PathBuf {
    static NONCE: AtomicUsize = AtomicUsize::new(0);
    let count = NONCE.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "ukiyo-operator-{tag}-{}-{count}",
        std::process::id()
    ))
}

fn owed_work_again() -> ProtectionStatus {
    owed_work()
}
