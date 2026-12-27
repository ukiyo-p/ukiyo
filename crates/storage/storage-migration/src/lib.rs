//! Copy, read-back verify, commit, drain and retire sequencing for migrations.
//!
//! The state machine is pure: callers perform the copy and the read-back, then
//! report what they observed, so failure and interruption are testable without
//! I/O. Two invariants hold on every path — a source is never retired before
//! its destination is verified and committed, and a refused step leaves the
//! snapshot exactly as it was.
//!
//! Reported failures abort the job; returned errors mean the step was refused
//! before it could weaken anything.
//!
//! [`MigrationJob`] moves one blob. Decommissioning a whole resource is the
//! same sequencing at resource scope — [`mark_draining`], [`plan_drain`] and
//! [`retire_resource`] — and every copy a drain plans is executed by its own
//! [`MigrationJob`].

mod drain;
mod reconcile;

pub use drain::{DrainError, DrainPlan, mark_draining, plan_drain, retire_resource};
pub use reconcile::{
    MissingPayload, ReconcileError, ReconcileReport, ResourceInventory, SizeMismatch,
    UntrackedPayload, reconcile,
};

use storage_core::transition_allowed;
use storage_model::{
    AvailabilityStatus, BlobId, IntegrityStatus, Replica, ReplicaId, ReplicaState, ResourceId,
    StorageSnapshot, VerificationStatus,
};
use storage_policy::{PolicyError, PolicyReport, StoragePolicy, evaluate};
use storage_scheduler::{JobEvent, JournalRecord};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MigrationPhase {
    Planned,
    Copying,
    Verifying,
    Draining,
    Retired,
    Aborted,
}

/// A journaled migration step. The names are part of the journal format: they
/// are written by `MigrationJob::journal_event` and read back by `resume`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MigrationStep {
    Copy,
    Verify,
    Commit,
    Retire,
    Abort,
}

impl MigrationStep {
    pub fn name(self) -> &'static str {
        match self {
            Self::Copy => "copy",
            Self::Verify => "verify",
            Self::Commit => "commit",
            Self::Retire => "retire",
            Self::Abort => "abort",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "copy" => Self::Copy,
            "verify" => Self::Verify,
            "commit" => Self::Commit,
            "retire" => Self::Retire,
            "abort" => Self::Abort,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationPlan {
    pub blob: BlobId,
    pub source: ReplicaId,
    pub destination: ResourceId,
    pub destination_replica: ReplicaId,
    /// How long the source stays intact after a commit, so readers and scrubs
    /// can settle on the new placement before it is removed.
    pub drain_grace_seconds: u64,
}

/// What a caller observed after performing a step's side effect.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StepOutcome {
    Completed,
    Failed { reason: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MigrationError {
    Policy(PolicyError),
    UnexpectedPhase {
        allowed: Vec<MigrationPhase>,
        found: MigrationPhase,
    },
    MissingReplica(ReplicaId),
    MissingResource(ResourceId),
    SourceNotMigratable(ReplicaId),
    DestinationNotEligible(ResourceId),
    InsufficientCapacity {
        free_bytes: u64,
        required_bytes: u64,
    },
    DestinationNotVerified,
    DestinationNotCounted {
        expected: usize,
        found: usize,
    },
    InvalidReplicaTransition {
        from: ReplicaState,
        to: ReplicaState,
    },
    DeficitWouldIncrease {
        before: usize,
        after: usize,
    },
    DomainCoverageWouldRegress {
        before: usize,
        after: usize,
    },
    GracePeriodActive {
        retire_not_before_unix: u64,
    },
    DrainDeadlineUnknown,
    UnknownCheckpoint {
        name: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationJob {
    pub id: String,
    pub plan: MigrationPlan,
    pub phase: MigrationPhase,
    pub destination_verified: bool,
    pub abort_reason: Option<String>,
    pub retire_not_before_unix: Option<u64>,
}

impl MigrationJob {
    pub fn new(id: impl Into<String>, plan: MigrationPlan) -> Self {
        Self {
            id: id.into(),
            plan,
            phase: MigrationPhase::Planned,
            destination_verified: false,
            abort_reason: None,
            retire_not_before_unix: None,
        }
    }

    /// Revalidate the plan against the current snapshot before any byte moves.
    pub fn start_copy(&mut self, snapshot: &StorageSnapshot) -> Result<(), MigrationError> {
        self.expect(&[MigrationPhase::Planned])?;
        let source_id = self.plan.source.clone();
        let destination_id = self.plan.destination.clone();
        let source = find_replica(snapshot, &source_id)?;
        if !migratable(source) {
            return Err(MigrationError::SourceNotMigratable(source_id));
        }
        let required_bytes = source.size_bytes;
        let Some(destination) = snapshot
            .resources
            .iter()
            .find(|resource| resource.id == destination_id)
        else {
            return Err(MigrationError::MissingResource(destination_id));
        };
        if !destination.eligible_for_durability() {
            return Err(MigrationError::DestinationNotEligible(destination_id));
        }
        if let Some(free_bytes) = destination.free_bytes()
            && free_bytes < required_bytes
        {
            return Err(MigrationError::InsufficientCapacity {
                free_bytes,
                required_bytes,
            });
        }
        self.phase = MigrationPhase::Copying;
        Ok(())
    }

    /// Record the result of copying the blob to the destination. A failure
    /// aborts the job and leaves every replica as it was.
    pub fn record_copy(&mut self, outcome: StepOutcome) -> Result<(), MigrationError> {
        self.expect(&[MigrationPhase::Copying])?;
        match outcome {
            StepOutcome::Completed => self.phase = MigrationPhase::Verifying,
            StepOutcome::Failed { reason } => self.abort(reason),
        }
        Ok(())
    }

    /// Record the result of reading the destination back and comparing it
    /// against the source.
    pub fn record_verification(&mut self, outcome: StepOutcome) -> Result<(), MigrationError> {
        self.expect(&[MigrationPhase::Verifying])?;
        match outcome {
            StepOutcome::Completed => self.destination_verified = true,
            StepOutcome::Failed { reason } => self.abort(reason),
        }
        Ok(())
    }

    /// Record the verified destination as the new placement and start the drain
    /// window. The caller's snapshot is replaced only after the policy has been
    /// re-evaluated against the change.
    pub fn commit(
        &mut self,
        policy: &StoragePolicy,
        snapshot: &mut StorageSnapshot,
        now_unix: u64,
    ) -> Result<PolicyReport, MigrationError> {
        self.expect(&[MigrationPhase::Verifying])?;
        if !self.destination_verified {
            return Err(MigrationError::DestinationNotVerified);
        }
        let before = evaluate(policy, snapshot).map_err(MigrationError::Policy)?;
        let source = find_replica(snapshot, &self.plan.source)?;

        let mut candidate = snapshot.clone();
        // Blobs are immutable, so the source size is the destination size.
        let committed = self.committed_replica(source.size_bytes, now_unix);
        match candidate
            .replicas
            .iter_mut()
            .find(|replica| replica.id == committed.id)
        {
            // An interrupted commit may already have recorded the placement;
            // replaying must not rewrite the facts it observed.
            Some(existing) if existing.state == ReplicaState::Verified => {}
            Some(existing) => {
                if !transition_allowed(&existing.state, &ReplicaState::Verified) {
                    return Err(MigrationError::InvalidReplicaTransition {
                        from: existing.state.clone(),
                        to: ReplicaState::Verified,
                    });
                }
                *existing = committed;
            }
            None => candidate.replicas.push(committed),
        }

        let after = evaluate(policy, &candidate).map_err(MigrationError::Policy)?;
        ensure_not_weakened(&before, &after)?;
        // Whether the destination is durability material is storage_policy's
        // call, so it is asserted by re-evaluating without that one replica: a
        // commit must add exactly one counted replica, and replaying an
        // interrupted commit must not add a second.
        let without_destination = without_replica(snapshot, &self.plan.destination_replica);
        let baseline = evaluate(policy, &without_destination).map_err(MigrationError::Policy)?;
        if after.verified_replica_count != baseline.verified_replica_count + 1 {
            return Err(MigrationError::DestinationNotCounted {
                expected: baseline.verified_replica_count + 1,
                found: after.verified_replica_count,
            });
        }

        *snapshot = candidate;
        self.phase = MigrationPhase::Draining;
        self.retire_not_before_unix = Some(now_unix.saturating_add(self.plan.drain_grace_seconds));
        Ok(after)
    }

    /// Remove the source, but only once the drain window has elapsed and the
    /// policy still holds without it. Replaying a finished retirement is a
    /// no-op.
    pub fn retire(
        &mut self,
        policy: &StoragePolicy,
        snapshot: &mut StorageSnapshot,
        now_unix: u64,
    ) -> Result<PolicyReport, MigrationError> {
        self.expect(&[MigrationPhase::Draining])?;
        let Some(retire_not_before_unix) = self.retire_not_before_unix else {
            return Err(MigrationError::DrainDeadlineUnknown);
        };
        if now_unix < retire_not_before_unix {
            return Err(MigrationError::GracePeriodActive {
                retire_not_before_unix,
            });
        }
        let before = evaluate(policy, snapshot).map_err(MigrationError::Policy)?;
        let source = find_replica(snapshot, &self.plan.source)?;
        if source.state == ReplicaState::Deleted {
            self.phase = MigrationPhase::Retired;
            return Ok(before);
        }

        let mut candidate = snapshot.clone();
        let mut retired = source.clone();
        for state in [ReplicaState::DeletePending, ReplicaState::Deleted] {
            if !transition_allowed(&retired.state, &state) {
                return Err(MigrationError::InvalidReplicaTransition {
                    from: retired.state.clone(),
                    to: state,
                });
            }
            retired.state = state;
        }
        let existing = find_replica_mut(&mut candidate, &self.plan.source)?;
        *existing = retired;

        let after = evaluate(policy, &candidate).map_err(MigrationError::Policy)?;
        ensure_not_weakened(&before, &after)?;
        *snapshot = candidate;
        self.phase = MigrationPhase::Retired;
        Ok(after)
    }

    /// Journal event ID and event for a step. `completed: false` marks the side
    /// effect as started, `true` as durably finished; the two carry different
    /// event IDs so appending both never trips the journal's conflict rule.
    pub fn journal_event(&self, step: MigrationStep, completed: bool) -> (String, JobEvent) {
        let name = format!("{}:{}", self.id, step.name());
        let event_id = if completed {
            name.clone()
        } else {
            format!("{name}:begin")
        };
        (event_id, JobEvent::Checkpoint { name, completed })
    }

    /// Rebuild a job from its journal. Records of other jobs are ignored. A
    /// step that was started but never completed leaves the job in that step's
    /// phase, so the caller repeats a side effect it cannot prove finished.
    pub fn resume(
        id: impl Into<String>,
        plan: MigrationPlan,
        records: &[JournalRecord],
    ) -> Result<Self, MigrationError> {
        let mut job = Self::new(id, plan);
        let prefix = format!("{}:", job.id);
        for record in records {
            let JobEvent::Checkpoint { name, completed } = &record.event else {
                continue;
            };
            let Some(step) = name.strip_prefix(&prefix) else {
                continue;
            };
            let Some(step) = MigrationStep::from_name(step) else {
                return Err(MigrationError::UnknownCheckpoint { name: name.clone() });
            };
            job.replay(step, *completed)?;
        }
        Ok(job)
    }

    /// The journal records that a commit happened, not when its drain window
    /// ends; a resumed job must have that deadline restored before retirement.
    pub fn restore_drain_deadline(
        &mut self,
        retire_not_before_unix: u64,
    ) -> Result<(), MigrationError> {
        self.expect(&[MigrationPhase::Draining])?;
        self.retire_not_before_unix = Some(retire_not_before_unix);
        Ok(())
    }

    fn replay(&mut self, step: MigrationStep, completed: bool) -> Result<(), MigrationError> {
        match (step, completed) {
            (MigrationStep::Copy, false) => {
                self.expect(&[MigrationPhase::Planned])?;
                self.phase = MigrationPhase::Copying;
            }
            (MigrationStep::Copy, true) => {
                self.expect(&[MigrationPhase::Copying])?;
                self.phase = MigrationPhase::Verifying;
            }
            (MigrationStep::Verify, false) => self.expect(&[MigrationPhase::Verifying])?,
            (MigrationStep::Verify, true) => {
                self.expect(&[MigrationPhase::Verifying])?;
                self.destination_verified = true;
            }
            (MigrationStep::Commit, false) => self.expect(&[MigrationPhase::Verifying])?,
            (MigrationStep::Commit, true) => {
                self.expect(&[MigrationPhase::Verifying])?;
                if !self.destination_verified {
                    return Err(MigrationError::DestinationNotVerified);
                }
                self.phase = MigrationPhase::Draining;
            }
            (MigrationStep::Retire, false) => self.expect(&[MigrationPhase::Draining])?,
            (MigrationStep::Retire, true) => {
                self.expect(&[MigrationPhase::Draining])?;
                self.phase = MigrationPhase::Retired;
            }
            (MigrationStep::Abort, _) => {
                self.expect(&[
                    MigrationPhase::Planned,
                    MigrationPhase::Copying,
                    MigrationPhase::Verifying,
                ])?;
                self.phase = MigrationPhase::Aborted;
            }
        }
        Ok(())
    }

    fn abort(&mut self, reason: String) {
        self.phase = MigrationPhase::Aborted;
        self.abort_reason = Some(reason);
    }

    fn expect(&self, allowed: &[MigrationPhase]) -> Result<(), MigrationError> {
        if allowed.contains(&self.phase) {
            Ok(())
        } else {
            Err(MigrationError::UnexpectedPhase {
                allowed: allowed.to_vec(),
                found: self.phase,
            })
        }
    }

    /// The destination replica as committed. A successful read-back establishes
    /// integrity and availability at commit time only; both decay, which is why
    /// they are timestamped and re-checked by scrubs.
    fn committed_replica(&self, size_bytes: u64, now_unix: u64) -> Replica {
        Replica {
            id: self.plan.destination_replica.clone(),
            blob: self.plan.blob.clone(),
            resource: self.plan.destination.clone(),
            state: ReplicaState::Verified,
            verification: VerificationStatus::Verified,
            integrity: IntegrityStatus::Healthy,
            availability: AvailabilityStatus::Available,
            verified_at_unix: Some(now_unix),
            last_existence_check_unix: Some(now_unix),
            last_read_unix: Some(now_unix),
            last_write_unix: Some(now_unix),
            size_bytes,
        }
    }
}

/// Refuse a snapshot change that weakens durability accounting. Retirement
/// legitimately lowers the verified count, so the policy-relative deficit and
/// the missing failure-domain kinds are what may never regress.
fn ensure_not_weakened(before: &PolicyReport, after: &PolicyReport) -> Result<(), MigrationError> {
    if after.replica_deficit > before.replica_deficit {
        return Err(MigrationError::DeficitWouldIncrease {
            before: before.replica_deficit,
            after: after.replica_deficit,
        });
    }
    if after.missing_domain_kinds.len() > before.missing_domain_kinds.len() {
        return Err(MigrationError::DomainCoverageWouldRegress {
            before: before.missing_domain_kinds.len(),
            after: after.missing_domain_kinds.len(),
        });
    }
    Ok(())
}

/// A source must itself be a fully accounted replica: copying a corrupt or
/// unreadable source would propagate the damage to the destination.
pub(crate) fn migratable(replica: &Replica) -> bool {
    replica.state == ReplicaState::Verified
        && replica.verification == VerificationStatus::Verified
        && replica.integrity == IntegrityStatus::Healthy
        && replica.availability == AvailabilityStatus::Available
}

fn find_replica<'a>(
    snapshot: &'a StorageSnapshot,
    id: &ReplicaId,
) -> Result<&'a Replica, MigrationError> {
    snapshot
        .replicas
        .iter()
        .find(|replica| &replica.id == id)
        .ok_or_else(|| MigrationError::MissingReplica(id.clone()))
}

fn find_replica_mut<'a>(
    snapshot: &'a mut StorageSnapshot,
    id: &ReplicaId,
) -> Result<&'a mut Replica, MigrationError> {
    snapshot
        .replicas
        .iter_mut()
        .find(|replica| &replica.id == id)
        .ok_or_else(|| MigrationError::MissingReplica(id.clone()))
}

fn without_replica(snapshot: &StorageSnapshot, id: &ReplicaId) -> StorageSnapshot {
    StorageSnapshot {
        resources: snapshot.resources.clone(),
        replicas: snapshot
            .replicas
            .iter()
            .filter(|replica| &replica.id != id)
            .cloned()
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use storage_model::{
        AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
        ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
        StorageSnapshot, VerificationStatus,
    };
    use storage_policy::StoragePolicy;
    use storage_scheduler::{JobEvent, JobJournal, JournalRecord};

    use super::{
        MigrationError, MigrationJob, MigrationPhase, MigrationPlan, MigrationStep, StepOutcome,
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

    fn verified_replica(id: &str, resource: &str) -> Replica {
        Replica {
            id: ReplicaId(id.into()),
            blob: BlobId("blob".into()),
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

    fn snapshot() -> StorageSnapshot {
        StorageSnapshot {
            resources: vec![resource("one", "north"), resource("two", "south")],
            replicas: vec![verified_replica("source", "one")],
        }
    }

    fn plan(drain_grace_seconds: u64) -> MigrationPlan {
        MigrationPlan {
            blob: BlobId("blob".into()),
            source: ReplicaId("source".into()),
            destination: ResourceId("two".into()),
            destination_replica: ReplicaId("destination".into()),
            drain_grace_seconds,
        }
    }

    fn policy(minimum_verified_replicas: usize) -> StoragePolicy {
        StoragePolicy {
            minimum_verified_replicas,
            required_domain_kinds: vec![FailureDomainKind::Site],
            allowed_classes: None,
        }
    }

    fn destination(snapshot: &StorageSnapshot) -> &Replica {
        snapshot
            .replicas
            .iter()
            .find(|replica| replica.id == ReplicaId("destination".into()))
            .unwrap()
    }

    fn record(
        sequence: u64,
        job: &MigrationJob,
        step: MigrationStep,
        completed: bool,
    ) -> JournalRecord {
        let (event_id, event) = job.journal_event(step, completed);
        JournalRecord {
            event_id,
            sequence,
            event,
        }
    }

    fn journal_path() -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("ukiyo-migration-{nonce}.log"))
    }

    /// Append the marker an executor writes before a step's side effect.
    fn journal_begin(
        journal: &mut JobJournal,
        path: &std::path::Path,
        job: &MigrationJob,
        step: MigrationStep,
    ) {
        let (event_id, event) = job.journal_event(step, false);
        journal.append(path, event_id, event).unwrap();
    }

    /// Append the marker an executor writes once a step's result is durable.
    fn journal_complete(
        journal: &mut JobJournal,
        path: &std::path::Path,
        job: &MigrationJob,
        step: MigrationStep,
    ) {
        let (event_id, event) = job.journal_event(step, true);
        journal.append(path, event_id, event).unwrap();
    }

    #[test]
    fn copies_verifies_commits_and_retires_after_the_drain_window() {
        let mut job = MigrationJob::new("m1", plan(60));
        let mut snapshot = snapshot();
        let policy = policy(1);

        job.start_copy(&snapshot).unwrap();
        job.record_copy(StepOutcome::Completed).unwrap();
        job.record_verification(StepOutcome::Completed).unwrap();

        let committed = job.commit(&policy, &mut snapshot, 1_000).unwrap();
        assert_eq!(committed.verified_replica_count, 2);
        assert_eq!(committed.replica_deficit, 0);
        assert_eq!(job.phase, MigrationPhase::Draining);
        assert_eq!(job.retire_not_before_unix, Some(1_060));
        assert_eq!(destination(&snapshot).state, ReplicaState::Verified);
        assert_eq!(
            find_source(&snapshot).state,
            ReplicaState::Verified,
            "the source must survive the commit"
        );

        assert_eq!(
            job.retire(&policy, &mut snapshot, 1_059),
            Err(MigrationError::GracePeriodActive {
                retire_not_before_unix: 1_060
            })
        );

        let retired = job.retire(&policy, &mut snapshot, 1_060).unwrap();
        assert_eq!(retired.verified_replica_count, 1);
        assert_eq!(retired.replica_deficit, 0);
        assert_eq!(job.phase, MigrationPhase::Retired);
        assert_eq!(find_source(&snapshot).state, ReplicaState::Deleted);
    }

    #[test]
    fn a_failed_copy_aborts_without_touching_the_snapshot() {
        let mut job = MigrationJob::new("m1", plan(60));
        let mut snapshot = snapshot();
        let before = snapshot.clone();

        job.start_copy(&snapshot).unwrap();
        job.record_copy(StepOutcome::Failed {
            reason: "destination write timed out".into(),
        })
        .unwrap();

        assert_eq!(job.phase, MigrationPhase::Aborted);
        assert_eq!(
            job.abort_reason.as_deref(),
            Some("destination write timed out")
        );
        assert_eq!(snapshot, before);
        assert!(matches!(
            job.commit(&policy(1), &mut snapshot, 1_000),
            Err(MigrationError::UnexpectedPhase {
                found: MigrationPhase::Aborted,
                ..
            })
        ));
        assert_eq!(snapshot, before);
    }

    #[test]
    fn a_failed_read_back_aborts_before_commit() {
        let mut job = MigrationJob::new("m1", plan(60));
        let snapshot = snapshot();
        let before = snapshot.clone();

        job.start_copy(&snapshot).unwrap();
        job.record_copy(StepOutcome::Completed).unwrap();
        job.record_verification(StepOutcome::Failed {
            reason: "digest mismatch".into(),
        })
        .unwrap();

        assert_eq!(job.phase, MigrationPhase::Aborted);
        assert_eq!(job.abort_reason.as_deref(), Some("digest mismatch"));
        assert_eq!(snapshot, before);
    }

    #[test]
    fn commit_requires_a_verified_destination() {
        let mut job = MigrationJob::new("m1", plan(60));
        let mut snapshot = snapshot();
        let before = snapshot.clone();

        job.start_copy(&snapshot).unwrap();
        job.record_copy(StepOutcome::Completed).unwrap();

        assert_eq!(
            job.commit(&policy(1), &mut snapshot, 1_000),
            Err(MigrationError::DestinationNotVerified)
        );
        assert_eq!(job.phase, MigrationPhase::Verifying);
        assert_eq!(snapshot, before);
    }

    #[test]
    fn a_placement_the_policy_will_not_count_is_never_committed() {
        let mut job = MigrationJob::new("m1", plan(60));
        let mut snapshot = snapshot();
        let before = snapshot.clone();
        let mut cold_only = policy(1);
        cold_only.allowed_classes = Some(vec![StorageClass::Cold]);

        job.start_copy(&snapshot).unwrap();
        job.record_copy(StepOutcome::Completed).unwrap();
        job.record_verification(StepOutcome::Completed).unwrap();

        assert_eq!(
            job.commit(&cold_only, &mut snapshot, 1_000),
            Err(MigrationError::DestinationNotCounted {
                expected: 1,
                found: 0
            })
        );
        assert_eq!(job.phase, MigrationPhase::Verifying);
        assert_eq!(snapshot, before);
    }

    #[test]
    fn retirement_is_refused_once_the_destination_stops_counting() {
        let mut job = MigrationJob::new("m1", plan(60));
        let mut snapshot = snapshot();
        let policy = policy(2);

        job.start_copy(&snapshot).unwrap();
        job.record_copy(StepOutcome::Completed).unwrap();
        job.record_verification(StepOutcome::Completed).unwrap();
        job.commit(&policy, &mut snapshot, 1_000).unwrap();

        destination_mut(&mut snapshot).integrity = IntegrityStatus::Corrupt;
        let before = snapshot.clone();

        assert_eq!(
            job.retire(&policy, &mut snapshot, 2_000),
            Err(MigrationError::DeficitWouldIncrease {
                before: 1,
                after: 2
            })
        );
        assert_eq!(job.phase, MigrationPhase::Draining);
        assert_eq!(snapshot, before);
        assert_eq!(find_source(&snapshot).state, ReplicaState::Verified);
    }

    #[test]
    fn a_source_that_is_not_fully_verified_cannot_seed_a_copy() {
        let mut job = MigrationJob::new("m1", plan(60));
        let mut snapshot = snapshot();
        snapshot.replicas[0].integrity = IntegrityStatus::Corrupt;

        assert_eq!(
            job.start_copy(&snapshot),
            Err(MigrationError::SourceNotMigratable(ReplicaId(
                "source".into()
            )))
        );
        assert_eq!(job.phase, MigrationPhase::Planned);

        snapshot.replicas[0].integrity = IntegrityStatus::Healthy;
        snapshot.resources[1].used_bytes = Some(95);
        assert_eq!(
            job.start_copy(&snapshot),
            Err(MigrationError::InsufficientCapacity {
                free_bytes: 5,
                required_bytes: 10
            })
        );
        assert_eq!(job.phase, MigrationPhase::Planned);
    }

    #[test]
    fn an_interrupted_commit_replays_without_duplicating_the_destination() {
        let path = journal_path();
        let mut journal = JobJournal::open(&path).unwrap();
        journal.append(&path, "started", JobEvent::Started).unwrap();

        let mut job = MigrationJob::new("m1", plan(60));
        let mut snapshot = snapshot();
        let policy = policy(1);

        job.start_copy(&snapshot).unwrap();
        journal_begin(&mut journal, &path, &job, MigrationStep::Copy);
        job.record_copy(StepOutcome::Completed).unwrap();
        journal_complete(&mut journal, &path, &job, MigrationStep::Copy);
        journal_begin(&mut journal, &path, &job, MigrationStep::Verify);
        job.record_verification(StepOutcome::Completed).unwrap();
        journal_complete(&mut journal, &path, &job, MigrationStep::Verify);
        // The commit lands in the snapshot, then the process dies before its
        // checkpoint is appended.
        journal_begin(&mut journal, &path, &job, MigrationStep::Commit);
        job.commit(&policy, &mut snapshot, 1_000).unwrap();
        let after_commit = snapshot.clone();

        let mut resumed = MigrationJob::resume("m1", plan(60), journal.records()).unwrap();
        assert_eq!(resumed.phase, MigrationPhase::Verifying);
        assert!(resumed.destination_verified);

        let replayed = resumed.commit(&policy, &mut snapshot, 1_500).unwrap();
        assert_eq!(replayed.verified_replica_count, 2);
        assert_eq!(resumed.phase, MigrationPhase::Draining);
        assert_eq!(
            snapshot.replicas, after_commit.replicas,
            "a replayed commit must not add a second destination replica"
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_resumed_drain_refuses_retirement_until_the_deadline_is_restored() {
        let path = journal_path();
        let mut journal = JobJournal::open(&path).unwrap();
        journal.append(&path, "started", JobEvent::Started).unwrap();

        let mut job = MigrationJob::new("m1", plan(60));
        let mut snapshot = snapshot();
        let policy = policy(1);
        job.start_copy(&snapshot).unwrap();
        journal_begin(&mut journal, &path, &job, MigrationStep::Copy);
        job.record_copy(StepOutcome::Completed).unwrap();
        journal_complete(&mut journal, &path, &job, MigrationStep::Copy);
        journal_begin(&mut journal, &path, &job, MigrationStep::Verify);
        job.record_verification(StepOutcome::Completed).unwrap();
        journal_complete(&mut journal, &path, &job, MigrationStep::Verify);
        journal_begin(&mut journal, &path, &job, MigrationStep::Commit);
        job.commit(&policy, &mut snapshot, 1_000).unwrap();
        journal_complete(&mut journal, &path, &job, MigrationStep::Commit);

        let mut resumed = MigrationJob::resume("m1", plan(60), journal.records()).unwrap();
        assert_eq!(resumed.phase, MigrationPhase::Draining);
        assert_eq!(resumed.retire_not_before_unix, None);
        assert_eq!(
            resumed.retire(&policy, &mut snapshot, 5_000),
            Err(MigrationError::DrainDeadlineUnknown)
        );

        resumed.restore_drain_deadline(1_060).unwrap();
        let retired = resumed.retire(&policy, &mut snapshot, 1_060).unwrap();
        assert_eq!(retired.verified_replica_count, 1);
        assert_eq!(resumed.phase, MigrationPhase::Retired);
        assert_eq!(find_source(&snapshot).state, ReplicaState::Deleted);

        journal_complete(&mut journal, &path, &resumed, MigrationStep::Retire);
        let replayed = MigrationJob::resume("m1", plan(60), journal.records()).unwrap();
        assert_eq!(replayed.phase, MigrationPhase::Retired);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn an_interrupted_copy_restarts_from_the_recorded_phase() {
        let job = MigrationJob::new("m1", plan(60));
        let records = vec![record(1, &job, MigrationStep::Copy, false)];

        let resumed = MigrationJob::resume("m1", plan(60), &records).unwrap();
        assert_eq!(resumed.phase, MigrationPhase::Copying);
        assert!(!resumed.destination_verified);
    }

    #[test]
    fn resume_ignores_other_jobs_and_rejects_unknown_steps() {
        let other = MigrationJob::new("other", plan(60));
        let teleport = JournalRecord {
            event_id: "m1:teleport".into(),
            sequence: 1,
            event: JobEvent::Checkpoint {
                name: "m1:teleport".into(),
                completed: true,
            },
        };

        assert_eq!(
            MigrationJob::resume(
                "m1",
                plan(60),
                &[record(1, &other, MigrationStep::Copy, false)]
            ),
            Ok(MigrationJob::new("m1", plan(60)))
        );
        assert_eq!(
            MigrationJob::resume("m1", plan(60), &[teleport]),
            Err(MigrationError::UnknownCheckpoint {
                name: "m1:teleport".into()
            })
        );
    }

    #[test]
    fn an_abort_checkpoint_after_a_commit_is_refused() {
        let job = MigrationJob::new("m1", plan(60));
        let records = vec![
            record(1, &job, MigrationStep::Copy, false),
            record(2, &job, MigrationStep::Copy, true),
            record(3, &job, MigrationStep::Verify, false),
            record(4, &job, MigrationStep::Verify, true),
            record(5, &job, MigrationStep::Commit, false),
            record(6, &job, MigrationStep::Commit, true),
            record(7, &job, MigrationStep::Abort, true),
        ];

        assert!(matches!(
            MigrationJob::resume("m1", plan(60), &records),
            Err(MigrationError::UnexpectedPhase {
                found: MigrationPhase::Draining,
                ..
            })
        ));
    }

    #[test]
    fn the_commit_lifecycle_path_is_allowed_by_the_core_model() {
        let mut state = ReplicaState::Planned;
        for next in [
            ReplicaState::Writing,
            ReplicaState::Verifying,
            ReplicaState::Verified,
        ] {
            assert!(storage_core::transition_allowed(&state, &next));
            state = next;
        }
        let mut retired = ReplicaState::Verified;
        for next in [ReplicaState::DeletePending, ReplicaState::Deleted] {
            assert!(storage_core::transition_allowed(&retired, &next));
            retired = next;
        }
    }

    fn find_source(snapshot: &StorageSnapshot) -> &Replica {
        snapshot
            .replicas
            .iter()
            .find(|replica| replica.id == ReplicaId("source".into()))
            .unwrap()
    }

    fn destination_mut(snapshot: &mut StorageSnapshot) -> &mut Replica {
        snapshot
            .replicas
            .iter_mut()
            .find(|replica| replica.id == ReplicaId("destination".into()))
            .unwrap()
    }
}
