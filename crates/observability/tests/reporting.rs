//! The metric set the PRD's reporting goal and REQ-STO-006 require, reported
//! from the real domain types, plus the trace link that makes one interrupted
//! migration followable end to end.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use observability::{
    EventKind, FixedClock, IdKind, IdentifierError, Label, Level, Metric, Observer, Reading,
    Recorder, Refusal, TraceContext,
};
use storage_integrity::{
    BlobDeficit, GatedScrubReport, RepairAction, RepairPlan, ScrubReport, WithheldQuarantine,
};
use storage_migration::{MigrationJob, MigrationPhase, MigrationPlan, MigrationStep, StepOutcome};
use storage_model::{
    AvailabilityStatus, BlobId, FailureDomainKind, IntegrityStatus, ReplicaId, ReplicaState,
    ResourceId, StorageClass, StorageSnapshot, VerificationStatus,
};
use storage_policy::{PolicyReport, PolicyStatus};
use storage_scheduler::{JobEvent, JobJournal};

fn observer() -> Observer<Recorder> {
    Observer::with_clock(Recorder::new(), FixedClock::new(1_735_500_000))
}

fn trace() -> TraceContext {
    TraceContext::root("run-7").unwrap()
}

fn report(
    verified: usize,
    deficit: usize,
    missing: Vec<FailureDomainKind>,
    status: PolicyStatus,
) -> PolicyReport {
    PolicyReport {
        verified_replica_count: verified,
        replica_deficit: deficit,
        domain_counts: vec![(FailureDomainKind::Site, verified)],
        missing_domain_kinds: missing,
        status,
    }
}

fn empty_snapshot() -> StorageSnapshot {
    StorageSnapshot {
        resources: Vec::new(),
        replicas: Vec::new(),
    }
}

fn scrub(
    healthy: usize,
    corrupt: usize,
    unreadable: Vec<&str>,
    quarantined: usize,
    deferred: Vec<&str>,
) -> ScrubReport {
    ScrubReport {
        snapshot: empty_snapshot(),
        healthy: ids("h", healthy),
        corrupt: ids("c", corrupt),
        unreadable: unreadable
            .iter()
            .map(|reason| (ReplicaId("u-1".into()), (*reason).to_string()))
            .collect(),
        quarantined: ids("q", quarantined),
        deferred: deferred
            .iter()
            .map(|reason| (ReplicaId("d-1".into()), (*reason).to_string()))
            .collect(),
    }
}

fn ids(prefix: &str, count: usize) -> Vec<ReplicaId> {
    (0..count)
        .map(|index| ReplicaId(format!("{prefix}-{index}")))
        .collect()
}

fn plan() -> MigrationPlan {
    MigrationPlan {
        blob: BlobId("blob-7".into()),
        source: ReplicaId("r-source".into()),
        destination: ResourceId("res-two".into()),
        destination_replica: ReplicaId("r-dest".into()),
        drain_grace_seconds: 60,
    }
}

fn journal_path() -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("ukiyo-observability-{nonce}.log"))
}

#[test]
fn a_compliant_policy_still_reports_a_zero_deficit() {
    let mut observer = observer();
    observer
        .report_policy(&trace(), &report(3, 0, Vec::new(), PolicyStatus::Compliant))
        .unwrap();
    let record = &observer.sink().records()[0];
    assert_eq!(record.event(), EventKind::PolicyEvaluated);
    assert_eq!(
        record.reading(Metric::ReplicaDeficit),
        Some(Reading::Measured(0))
    );
    assert_eq!(
        record.reading(Metric::VerifiedReplicas),
        Some(Reading::Measured(3))
    );
    assert!(
        record.line().contains("[\"replica_deficit\",0]"),
        "a met requirement was indistinguishable from a gap: {}",
        record.line()
    );
}

#[test]
fn an_unmeasured_deficit_does_not_read_as_zero() {
    let mut observer = observer();
    let link = trace();
    observer
        .event(EventKind::PolicyEvaluated)
        .trace(&link)
        .measure(Metric::ReplicaDeficit, Reading::Unmeasured)
        .emit()
        .unwrap();
    let record = &observer.sink().records()[0];
    assert_eq!(
        record.reading(Metric::ReplicaDeficit).unwrap().value(),
        None
    );
    assert!(
        record
            .line()
            .contains("[\"replica_deficit\",\"unmeasured\"]")
    );
    assert!(!record.line().contains("[\"replica_deficit\",0]"));
}

#[test]
fn a_deficit_names_the_missing_domain_kind() {
    let mut observer = observer();
    observer
        .report_policy(
            &trace(),
            &report(1, 2, vec![FailureDomainKind::Site], PolicyStatus::Deficit),
        )
        .unwrap();
    let record = &observer.sink().records()[0];
    assert_eq!(record.level(), Level::Info);
    assert_eq!(
        record.labels().to_vec(),
        vec![
            Label::status_tag(&PolicyStatus::Deficit),
            Label::domain(&FailureDomainKind::Site).unwrap()
        ]
    );
    assert_eq!(
        record.reading(Metric::MissingDomainKinds),
        Some(Reading::Measured(1))
    );
}

#[test]
fn an_unsatisfiable_policy_reports_a_classified_cause_without_its_sentence() {
    let mut observer = observer();
    let reasons = vec![
        "requires 5 verified replicas but only 2 eligible resources are configured".to_string(),
    ];
    observer
        .report_policy(
            &trace(),
            &report(2, 3, Vec::new(), PolicyStatus::Unsatisfiable { reasons }),
        )
        .unwrap();
    let record = &observer.sink().records()[0];
    assert_eq!(record.level(), Level::Info);
    assert_eq!(
        record.reason(),
        Some(observability::ReasonCode::InventoryInsufficient)
    );
    assert!(!record.line().contains("eligible resources are configured"));
    assert!(!record.line().contains("requires 5"));
}

#[test]
fn scrub_results_are_counted_per_pass_and_a_path_stays_out() {
    let mut observer = observer();
    let report = scrub(
        2,
        1,
        vec!["unreadable: /srv/media/blob-7 is offline"],
        1,
        Vec::new(),
    );
    observer.report_scrub(&trace(), &report).unwrap();
    let record = &observer.sink().records()[0];
    assert_eq!(record.event(), EventKind::ScrubFinished);
    assert_eq!(
        record.reading(Metric::ScrubHealthy),
        Some(Reading::Measured(2))
    );
    assert_eq!(
        record.reading(Metric::ScrubCorrupt),
        Some(Reading::Measured(1))
    );
    assert_eq!(
        record.reading(Metric::ScrubUnreadable),
        Some(Reading::Measured(1))
    );
    assert_eq!(
        record.reading(Metric::ReplicasQuarantined),
        Some(Reading::Measured(1))
    );
    assert_eq!(record.token(IdKind::Replica), Some("u-1"));
    assert_eq!(record.reason(), Some(observability::ReasonCode::Unreadable));
    assert!(!record.line().contains("/srv/media"));
}

#[test]
fn a_gated_scrub_leaves_the_deficit_visible_as_three_records() {
    let mut observer = observer();
    let gated = GatedScrubReport {
        scrub: scrub(1, 1, Vec::new(), 0, Vec::new()),
        withheld: vec![WithheldQuarantine {
            replica: ReplicaId("c-0".into()),
            blob: BlobId("blob-7".into()),
        }],
        already_quarantined: Vec::new(),
        blob_deficits: vec![
            BlobDeficit {
                blob: BlobId("blob-7".into()),
                verified_replica_count: 1,
                replica_deficit: 2,
            },
            BlobDeficit {
                blob: BlobId("blob-8".into()),
                verified_replica_count: 0,
                replica_deficit: 1,
            },
        ],
        policy: report(1, 2, Vec::new(), PolicyStatus::Deficit),
    };
    observer.report_gated_scrub(&trace(), &gated).unwrap();
    let events: Vec<EventKind> = observer
        .sink()
        .records()
        .iter()
        .map(|record| record.event())
        .collect();
    assert_eq!(
        events,
        vec![
            EventKind::ScrubFinished,
            EventKind::PolicyEvaluated,
            EventKind::GatedScrubFinished,
        ]
    );
    let last = observer.sink().records().last().unwrap();
    assert_eq!(last.level(), Level::Warn, "a withheld quarantine is quiet");
    assert_eq!(
        last.reading(Metric::QuarantinesWithheld),
        Some(Reading::Measured(1))
    );
    assert_eq!(
        last.reading(Metric::BlobsInDeficit),
        Some(Reading::Measured(2))
    );
    assert_eq!(
        last.reading(Metric::ReplicaDeficit),
        Some(Reading::Measured(3))
    );
    assert_eq!(last.token(IdKind::Blob), Some("blob-7"));
}

#[test]
fn a_repair_plan_counts_actions_and_names_each_hopeless_copy() {
    let mut observer = observer();
    let plan = RepairPlan {
        actions: vec![RepairAction {
            blob: BlobId("blob-7".into()),
            target: ReplicaId("c-0".into()),
            source: ReplicaId("h-0".into()),
            resource: ResourceId("res-one".into()),
        }],
        unrepairable: vec![(
            ReplicaId("c-1".into()),
            "no counted copy survives: /srv/media/c-1".to_string(),
        )],
    };
    observer.report_repairs(&trace(), &plan).unwrap();
    let records = observer.sink().records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].event(), EventKind::RepairsPlanned);
    assert_eq!(
        records[0].reading(Metric::RepairActions),
        Some(Reading::Measured(1))
    );
    assert_eq!(
        records[0].reading(Metric::RepairUnrepairable),
        Some(Reading::Measured(1))
    );
    assert_eq!(records[1].event(), EventKind::RepairUnrepairable);
    assert_eq!(records[1].level(), Level::Warn);
    assert_eq!(records[1].token(IdKind::Replica), Some("c-1"));
    assert!(!records[1].line().contains("/srv/media"));
}

#[test]
fn job_outcomes_count_a_finished_job_and_a_checkpoint() {
    let path = journal_path();
    let mut journal = JobJournal::open(&path).unwrap();
    journal.append(&path, "start", JobEvent::Started).unwrap();
    journal
        .append(
            &path,
            "copy-1",
            JobEvent::Checkpoint {
                name: "migrate-1:copy".into(),
                completed: true,
            },
        )
        .unwrap();
    journal.append(&path, "done", JobEvent::Finished).unwrap();

    let mut observer = observer();
    observer.report_journal(&trace(), &journal).unwrap();
    let record = &observer.sink().records()[0];
    assert_eq!(record.event(), EventKind::JournalSummarized);
    assert_eq!(record.level(), Level::Info);
    assert_eq!(
        record.reading(Metric::JobsStarted),
        Some(Reading::Measured(1))
    );
    assert_eq!(
        record.reading(Metric::JobsFinished),
        Some(Reading::Measured(1))
    );
    assert_eq!(
        record.reading(Metric::JobsFailed),
        Some(Reading::Measured(0))
    );
    assert_eq!(
        record.reading(Metric::CheckpointsRecorded),
        Some(Reading::Measured(1))
    );
    assert_eq!(record.reason(), None);
    assert_eq!(record.token(IdKind::Event), Some("start"));
    fs::remove_file(path).unwrap();
}

#[test]
fn a_failed_job_is_an_error_record_whose_reason_text_is_dropped() {
    let path = journal_path();
    let mut journal = JobJournal::open(&path).unwrap();
    journal.append(&path, "start", JobEvent::Started).unwrap();
    journal
        .append(
            &path,
            "fail-1",
            JobEvent::Failed {
                reason: "destination resource res-two is offline".into(),
            },
        )
        .unwrap();

    let mut observer = observer();
    observer.report_journal(&trace(), &journal).unwrap();
    let record = &observer.sink().records()[0];
    assert_eq!(record.level(), Level::Error);
    assert_eq!(
        record.reading(Metric::JobsFailed),
        Some(Reading::Measured(1))
    );
    assert_eq!(
        record.reading(Metric::JobsFinished),
        Some(Reading::Measured(0))
    );
    assert_eq!(
        record.reason(),
        Some(observability::ReasonCode::ResourceUnavailable)
    );
    assert!(!record.line().contains("res-two is offline"));
    fs::remove_file(path).unwrap();
}

#[test]
fn a_migration_step_carries_the_span_that_dispatched_it() {
    let mut root = trace();
    let job_span = root.child().unwrap();
    let mut job = MigrationJob::new("migrate-1", plan());
    job.phase = MigrationPhase::Copying;
    let mut observer = observer();
    observer
        .report_migration_step(
            &job_span,
            &job,
            MigrationStep::Copy,
            &StepOutcome::Completed,
        )
        .unwrap();
    let record = &observer.sink().records()[0];
    let link = record.trace().expect("a step record must carry a trace");
    assert_eq!(link.trace_id(), "run-7");
    assert_eq!(link.span_id(), "run-7.s1");
    assert_eq!(link.parent_id(), Some("run-7"));
    assert_eq!(record.event(), EventKind::MigrationStepRecorded);
    assert_eq!(
        record.reading(Metric::MigrationStepsCompleted),
        Some(Reading::Measured(1))
    );
    assert_eq!(
        record.reading(Metric::MigrationStepsFailed),
        Some(Reading::Measured(0))
    );
    assert_eq!(record.token(IdKind::Job), Some("migrate-1"));
    assert_eq!(record.token(IdKind::Resource), Some("res-two"));
    assert!(record.line().contains("\"parent\":\"run-7\""));
}

#[test]
fn a_grandchild_span_takes_its_parents_id_not_the_roots() {
    let mut root = trace();
    let mut child = root.child().unwrap();
    let grandchild = child.child().unwrap();
    assert_eq!(child.span_id(), "run-7.s1");
    assert_eq!(grandchild.span_id(), "run-7.s1.s1");
    assert_eq!(grandchild.parent_id(), Some("run-7.s1"));
    assert_eq!(grandchild.trace_id(), "run-7");
    let sibling = child.child().unwrap();
    let second = root.child().unwrap();
    assert_eq!(sibling.span_id(), "run-7.s1.s2");
    assert_eq!(second.span_id(), "run-7.s2");
    let ids = [
        root.span_id(),
        child.span_id(),
        grandchild.span_id(),
        sibling.span_id(),
        second.span_id(),
    ];
    let unique: BTreeSet<&str> = ids.iter().copied().collect();
    assert_eq!(unique.len(), ids.len(), "span ids must stay distinct");
}

#[test]
fn a_failed_step_and_an_abort_reason_are_codes_not_sentences() {
    let link = trace();
    let mut job = MigrationJob::new("migrate-2", plan());
    job.phase = MigrationPhase::Aborted;
    job.abort_reason = Some("operator aborted the drain of /srv/vault-keys".to_string());
    let mut observer = observer();
    observer
        .report_migration_step(
            &link,
            &job,
            MigrationStep::Commit,
            &StepOutcome::Failed {
                reason: "the destination replica was not verified".into(),
            },
        )
        .unwrap();
    let record = &observer.sink().records()[0];
    assert_eq!(record.level(), Level::Warn);
    assert_eq!(
        record.reason(),
        Some(observability::ReasonCode::DestinationNotVerified)
    );
    assert!(!record.line().contains("/srv/vault-keys"));
    assert!(!record.line().contains("not verified\""));
    // The abort step is about the abort itself, so it carries that cause.
    observer
        .report_migration_step(&link, &job, MigrationStep::Abort, &StepOutcome::Completed)
        .unwrap();
    let abort = observer.sink().records()[1].clone();
    assert_eq!(abort.reason(), Some(observability::ReasonCode::Aborted));
    assert!(!abort.line().contains("/srv/vault-keys"));
    observer
        .report_migration_progress(&link, std::slice::from_ref(&job))
        .unwrap();
    let progress = observer.sink().records()[2].clone();
    assert_eq!(progress.level(), Level::Warn);
    assert_eq!(
        progress.reading(Metric::MigrationsAborted),
        Some(Reading::Measured(1))
    );
}

#[test]
fn migration_progress_splits_by_phase() {
    let mut retired = MigrationJob::new("m-1", plan());
    retired.phase = MigrationPhase::Retired;
    let mut copying = MigrationJob::new("m-2", plan());
    copying.phase = MigrationPhase::Copying;
    let mut aborted = MigrationJob::new("m-3", plan());
    aborted.phase = MigrationPhase::Aborted;
    let mut observer = observer();
    observer
        .report_migration_progress(&trace(), &[retired, copying, aborted])
        .unwrap();
    let record = &observer.sink().records()[0];
    assert_eq!(
        record.reading(Metric::MigrationsRetired),
        Some(Reading::Measured(1))
    );
    assert_eq!(
        record.reading(Metric::MigrationsInFlight),
        Some(Reading::Measured(1))
    );
    assert_eq!(
        record.reading(Metric::MigrationsAborted),
        Some(Reading::Measured(1))
    );
}

#[test]
fn every_metric_family_the_reporting_goal_asks_for_is_reachable() {
    let mut root = trace();
    let job_span = root.child().unwrap();
    let mut observer = observer();
    observer
        .report_policy(&root, &report(1, 2, Vec::new(), PolicyStatus::Deficit))
        .unwrap();
    observer
        .report_scrub(&root, &scrub(1, 1, Vec::new(), 0, Vec::new()))
        .unwrap();
    let path = journal_path();
    let mut journal = JobJournal::open(&path).unwrap();
    journal.append(&path, "start", JobEvent::Started).unwrap();
    journal.append(&path, "done", JobEvent::Finished).unwrap();
    observer.report_journal(&root, &journal).unwrap();
    let mut job = MigrationJob::new("m-1", plan());
    job.phase = MigrationPhase::Verifying;
    observer
        .report_migration_step(
            &job_span,
            &job,
            MigrationStep::Verify,
            &StepOutcome::Completed,
        )
        .unwrap();
    observer
        .report_migration_progress(&job_span, std::slice::from_ref(&job))
        .unwrap();
    fs::remove_file(path).unwrap();

    let names: BTreeSet<&str> = observer
        .sink()
        .records()
        .iter()
        .flat_map(|record| record.metrics())
        .map(|(metric, _)| metric.name())
        .collect();
    for required in [
        Metric::VerifiedReplicas,
        Metric::ReplicaDeficit,
        Metric::JobsStarted,
        Metric::JobsFinished,
        Metric::JobsFailed,
        Metric::ScrubHealthy,
        Metric::ScrubCorrupt,
        Metric::MigrationStepsCompleted,
        Metric::MigrationsInFlight,
    ] {
        assert!(
            names.contains(required.name()),
            "{} was never emitted",
            required.name()
        );
    }
}

#[test]
fn replica_and_resource_status_vocabularies_are_closed() {
    let labels = [
        Label::class(&StorageClass::Ephemeral),
        Label::state(&ReplicaState::Quarantined),
        Label::verification(&VerificationStatus::Failed),
        Label::integrity(&IntegrityStatus::Corrupt),
        Label::availability(&AvailabilityStatus::Unavailable),
        Label::health(&storage_model::ResourceHealth::Draining),
    ];
    let mut observer = observer();
    let link = trace();
    let mut draft = observer
        .event(EventKind::RepairsPlanned)
        .trace(&link)
        .measure(Metric::RepairActions, Reading::Measured(0));
    for label in labels {
        draft = draft.label(label);
    }
    draft.emit().unwrap();
    let record = &observer.sink().records()[0];
    let values: BTreeSet<&str> = record.labels().iter().map(|label| label.value()).collect();
    assert_eq!(
        values,
        [
            "ephemeral",
            "quarantined",
            "failed",
            "corrupt",
            "unavailable",
            "draining"
        ]
        .into_iter()
        .collect::<BTreeSet<&str>>()
    );
}

#[test]
fn a_clean_scrub_record_carries_counts_not_replica_names() {
    // The per-replica lists are counted, and only a replica the pass could not
    // resolve is named - so a passing scrub never enumerates the archive.
    let mut observer = observer();
    let report = scrub(2, 0, Vec::new(), 0, Vec::new());
    observer.report_scrub(&trace(), &report).unwrap();
    assert_eq!(observer.refusals(), 0);
    let record = &observer.sink().records()[0];
    assert_eq!(
        record.reading(Metric::ScrubHealthy),
        Some(Reading::Measured(2))
    );
    assert_eq!(record.token(IdKind::Replica), None);
}

#[test]
fn a_digest_shaped_replica_name_drops_the_record_it_would_have_qualified() {
    // `metadata-exposure.md` allows replica ids because they name a record. A
    // content digest is not a handle, so a crate that hands one over loses the
    // record instead of publishing a fingerprint of the payload.
    let digest = "9f2c6b4a71e0d8c5b3a6947e0d1c8b5a";
    let mut observer = observer();
    let report = ScrubReport {
        snapshot: empty_snapshot(),
        healthy: Vec::new(),
        corrupt: Vec::new(),
        unreadable: vec![(ReplicaId(digest.into()), "unreadable after unmount".into())],
        quarantined: Vec::new(),
        deferred: Vec::new(),
    };
    let error = observer.report_scrub(&trace(), &report).unwrap_err();
    assert_eq!(
        error,
        Refusal::Identifier {
            kind: IdKind::Replica,
            error: IdentifierError::DigestShaped,
        }
    );
    assert_eq!(observer.refusals(), 1);
    assert!(observer.into_sink().records().is_empty());
}

#[test]
fn a_gated_scrub_reports_the_policy_deficit_when_no_blob_deficit_was_listed() {
    let mut observer = observer();
    let gated = GatedScrubReport {
        scrub: scrub(2, 0, Vec::new(), 0, Vec::new()),
        withheld: Vec::new(),
        already_quarantined: Vec::new(),
        blob_deficits: Vec::new(),
        policy: report(1, 2, Vec::new(), PolicyStatus::Deficit),
    };
    observer.report_gated_scrub(&trace(), &gated).unwrap();
    let last = observer.sink().records().last().unwrap();
    assert_eq!(last.event(), EventKind::GatedScrubFinished);
    assert_eq!(
        last.reading(Metric::ReplicaDeficit),
        Some(Reading::Measured(2)),
        "the gated record read zero while the policy record showed a shortfall"
    );
}

#[test]
fn a_refused_scrub_record_does_not_suppress_the_policy_and_deficit_records() {
    let digest = "9f2c6b4a71e0d8c5b3a6947e0d1c8b5a";
    let mut observer = observer();
    let gated = GatedScrubReport {
        scrub: ScrubReport {
            snapshot: empty_snapshot(),
            healthy: Vec::new(),
            corrupt: Vec::new(),
            unreadable: vec![(ReplicaId(digest.into()), "unreadable after unmount".into())],
            quarantined: Vec::new(),
            deferred: Vec::new(),
        },
        withheld: Vec::new(),
        already_quarantined: Vec::new(),
        blob_deficits: Vec::new(),
        policy: report(1, 2, Vec::new(), PolicyStatus::Deficit),
    };
    let error = observer.report_gated_scrub(&trace(), &gated).unwrap_err();
    assert_eq!(
        error,
        Refusal::Identifier {
            kind: IdKind::Replica,
            error: IdentifierError::DigestShaped,
        }
    );
    assert_eq!(observer.refusals(), 1);
    let events: Vec<EventKind> = observer
        .sink()
        .records()
        .iter()
        .map(|record| record.event())
        .collect();
    assert_eq!(
        events,
        vec![EventKind::PolicyEvaluated, EventKind::GatedScrubFinished]
    );
}
