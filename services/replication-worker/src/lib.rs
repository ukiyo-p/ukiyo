//! Executes replication plans as journaled copies, so replication converges to
//! the policy's verified replica count without ever lowering it.
//!
//! [`Worker::run`] is one pass. It asks [`storage_replication`] what the policy
//! is owed, asks [`storage_scheduler`] which of that work may start now, moves
//! the bytes between the backends the caller supplies, and records the copy with
//! [`storage_replication::commit_verified_copy`] only after reading it back and
//! matching it to its source.
//!
//! The journal is what makes a pass interruptible. A copy is recorded as started
//! before its first side effect and as finished once it has any outcome, so a
//! process death leaves the copy marked as owed rather than absent, and the next
//! pass repeats it. Every step of a copy is written so repeating it is harmless:
//! a payload that is already on the destination is accepted rather than
//! rewritten, and a commit that already landed is recorded as the same replica
//! again. Nothing here deletes, demoves or rewrites a replica the snapshot
//! already counts, which is why a pass can only raise the verified count.
//!
//! Placement stays outside the worker (ADR-0002): the caller offers the targets
//! a blob may be copied to, and this crate only decides how to execute the copies
//! the plan selects from them.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use storage_backend::{BackendError, BlobBackend, VerificationOutcome};
use storage_model::{BlobId, Replica, ReplicaId, ResourceId, StorageResource, StorageSnapshot};
use storage_policy::{
    PolicyError, PolicyReport, StoragePolicy, counts_toward_durability, evaluate,
};
use storage_replication::{
    BlobPlacement, CommitError, CommitOutcome, CopyVerification, PlanError, ReplicationJob,
    ReplicationLimits, commit_verified_copy, plan,
};
use storage_scheduler::{
    Deferral, ExecutionLimits, ExecutionState, JobEvent, JobJournal, JournalError, Operation,
    OperationTarget, ScheduleError, admit,
};

/// The record that opens a worker journal, written once before any copy. A pass
/// resuming an existing journal adds no second one, so a consumer reading a
/// journal finds this first and the copy records after it.
pub const STARTED_EVENT: &str = "replication-worker:started";

/// Where a resource keeps its payloads.
///
/// A handle is all the worker needs from a resource, because every claim it
/// makes is about what a freshly opened handle reads back — the same thing a
/// restarted process has to work from.
pub trait Stores {
    /// A backend handle over one resource's payloads.
    type Backend: BlobBackend;

    /// A fresh handle on `resource`'s payloads.
    fn backend(&self, resource: &ResourceId) -> Self::Backend;
}

/// The worker's standing configuration.
pub struct Worker<'a> {
    /// The durability requirement every pass converges toward.
    pub policy: &'a StoragePolicy,
    /// Limits the plan must respect (REQ-STO-010).
    pub replication: &'a ReplicationLimits,
    /// Limits on what may start in this pass (REQ-STO-010).
    pub execution: &'a ExecutionLimits,
    /// The blobs to replicate, and the targets offered for each.
    pub placements: &'a [BlobPlacement],
}

/// Why one planned copy was not recorded as a verified replica.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// No replica of the blob is verified, healthy and available on a resource
    /// that counts, so there is nothing trustworthy to copy from.
    NoTrustedSource { blob: BlobId },
    /// The copy is planned against `planned_bytes`, the size the snapshot records
    /// and the plan budgeted, but the source reads back a different length.
    /// Recording it would put a size in the ledger the payload does not have.
    SourceSizeDisagrees {
        blob: BlobId,
        source: ResourceId,
        planned_bytes: u64,
        read_bytes: u64,
    },
    /// Every trusted source refused the read.
    SourceUnreadable { reason: String },
    /// The destination could not take the payload or could not flush it.
    DestinationUnwritable { reason: String },
    /// The destination's bytes did not match the source, or could not be read
    /// back. The rejected payload is removed when nothing counts it, so a later
    /// pass can write the copy again.
    ReadBackRejected { reason: String },
    /// The read-back matched and the commit still refused the copy.
    CommitRefused { reason: String },
}

/// How one copy a pass took up ended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JobOutcome {
    /// Read back matching and recorded: the destination now counts toward
    /// durability.
    Committed {
        replica: ReplicaId,
        /// Verified replicas in the snapshot after this commit.
        verified_replica_count: usize,
    },
    /// The destination already held a counting copy of this blob under this
    /// replica identifier, so nothing was added. A replayed pass ends here.
    AlreadyCommitted { replica: ReplicaId },
    /// The copy was not recorded.
    Refused { reason: Refusal },
    /// A copy an earlier pass started that this pass's plan no longer asks for.
    /// Its journal record is closed and its bytes are left alone: the payload at
    /// that identifier may belong to a replica the archive came to count while
    /// the copy was interrupted.
    Abandoned { reason: String },
}

/// What one pass did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerReport {
    /// Every copy the pass took up, in plan order, with how it ended.
    pub executed: Vec<(String, JobOutcome)>,
    /// Copies the policy still wants that this pass did not start, each with the
    /// limit that held it back. Held work is owed, not cancelled: a later pass
    /// offers it again.
    pub deferred: Vec<(String, String)>,
    /// Blobs that already met policy, so no copy was planned for them.
    pub converged: Vec<BlobId>,
    /// Blobs whose deficit the offered targets cannot close, and why.
    pub unschedulable: Vec<(BlobId, String)>,
    /// The snapshot as policy sees it once the pass is over. Counts are for the
    /// whole snapshot, as [`evaluate`] reports them, not per blob.
    pub evaluated: PolicyReport,
    /// True when the pass scheduled everything the policy was owed, started all
    /// of it, and every copy ended with a counted replica.
    pub satisfied: bool,
}

impl WorkerReport {
    /// Copies this pass recorded as counting toward durability.
    pub fn committed(&self) -> usize {
        self.executed
            .iter()
            .filter(|(_, outcome)| matches!(outcome, JobOutcome::Committed { .. }))
            .count()
    }

    /// Copies this pass took up and did not record.
    pub fn refused(&self) -> usize {
        self.executed
            .iter()
            .filter(|(_, outcome)| matches!(outcome, JobOutcome::Refused { .. }))
            .count()
    }
}

/// Why a pass could not be run at all. Each case leaves the snapshot and the
/// journal exactly as they were.
#[derive(Debug)]
pub enum WorkerError {
    /// The policy is ambiguous or contradictory.
    Policy(PolicyError),
    /// The plan could not be built from the snapshot and the offered placements.
    Plan(PlanError),
    /// An operation could not be offered for admission.
    Schedule(ScheduleError),
    /// The journal could not be opened or appended to.
    Journal(JournalError),
}

impl fmt::Display for WorkerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(error) => write!(formatter, "{}", policy_reason(error)),
            Self::Plan(error) => write!(formatter, "{}", plan_reason(error)),
            Self::Schedule(error) => write!(formatter, "work could not be offered: {error:?}"),
            Self::Journal(error) => {
                write!(formatter, "the journal could not be written: {error:?}")
            }
        }
    }
}

impl std::error::Error for WorkerError {}

impl From<PolicyError> for WorkerError {
    fn from(error: PolicyError) -> Self {
        Self::Policy(error)
    }
}

impl From<PlanError> for WorkerError {
    fn from(error: PlanError) -> Self {
        Self::Plan(error)
    }
}

impl From<ScheduleError> for WorkerError {
    fn from(error: ScheduleError) -> Self {
        Self::Schedule(error)
    }
}

impl From<JournalError> for WorkerError {
    fn from(error: JournalError) -> Self {
        Self::Journal(error)
    }
}

/// The identity one planned copy carries in the journal and through admission:
/// this blob, at that resource. Stable across passes, so a copy a previous
/// process started is recognized as the same operation rather than new work.
pub fn job_id(job: &ReplicationJob) -> String {
    format!("copy:{}:{}", job.blob.0, job.resource.0)
}

/// The replica a committed copy establishes. Derived from the plan instead of
/// generated, so a copy resumed by a later pass lands on the same identifier and
/// cannot add a second one to the resource.
pub fn destination_replica(job: &ReplicationJob) -> ReplicaId {
    ReplicaId(format!("{}:{}", job.resource.0, job.blob.0))
}

/// The record that a copy has started. Written before the first side effect, so
/// an interruption leaves the copy marked as owed.
pub fn begin_event(id: &str) -> (String, JobEvent) {
    (
        format!("{id}:begin"),
        JobEvent::Checkpoint {
            name: id.to_string(),
            completed: false,
        },
    )
}

/// The record that a copy reached an outcome, whatever it was. Closing the
/// operation here is what keeps a refused copy from holding a concurrency or
/// budget slot open forever.
pub fn done_event(id: &str) -> (String, JobEvent) {
    (
        format!("{id}:done"),
        JobEvent::Checkpoint {
            name: id.to_string(),
            completed: true,
        },
    )
}

impl Worker<'_> {
    /// Run one pass against `snapshot`, updating it in place as copies are
    /// recorded, and return what the pass did.
    ///
    /// `now_unix` is supplied rather than read from a clock, so a pass is
    /// reproducible and a resumed pass decides at the instant its caller says it
    /// is. A copy that ends in a refusal leaves the snapshot unchanged.
    pub fn run<S: Stores>(
        &self,
        now_unix: u64,
        snapshot: &mut StorageSnapshot,
        stores: &S,
        journal_path: &Path,
    ) -> Result<WorkerReport, WorkerError> {
        let mut journal = JobJournal::open(journal_path)?;
        if journal.records().is_empty() {
            journal.append(journal_path, STARTED_EVENT, JobEvent::Started)?;
        }

        let replication = plan(self.policy, self.replication, self.placements, snapshot)?;
        let mut executed: Vec<(String, JobOutcome)> = Vec::new();
        let mut deferred: Vec<(String, String)> = replication
            .deferred
            .iter()
            .map(|(job, reason)| (job_id(job), reason.clone()))
            .collect();

        let requested: Vec<Operation> = replication
            .jobs
            .iter()
            .map(|job| Operation {
                id: job_id(job),
                target: OperationTarget {
                    resource: job.resource.clone(),
                    replica: destination_replica(job),
                },
                last_write_unix: last_write(snapshot, job),
            })
            .collect();

        // Admission state comes from the journal, so the limits that governed the
        // interrupted pass still govern this one, and a copy already started is
        // resumed rather than started twice.
        let state = ExecutionState::from_journal(&journal);
        let admission = admit(now_unix, self.execution, &state, &requested)?;
        let mut resumed: BTreeSet<&str> = BTreeSet::new();
        for (id, reason) in &admission.deferred {
            if matches!(reason, Deferral::AlreadyInFlight) {
                // The copy an earlier pass started and did not finish. It is the
                // same operation, so it spent its budget already and runs again
                // below rather than waiting for a pass that will never admit it.
                resumed.insert(id.as_str());
            } else {
                deferred.push((id.clone(), deferral_reason(reason)));
            }
        }

        // Every copy this pass could still be asked to account for: ones it is
        // starting now, and ones the plan's own limits held back. Anything an
        // earlier pass started outside this set is closed below.
        let mut taken: BTreeSet<String> = replication
            .deferred
            .iter()
            .map(|(job, _)| job_id(job))
            .collect();
        for job in &replication.jobs {
            let id = job_id(job);
            taken.insert(id.clone());
            if !admission.is_admitted(&id) && !resumed.contains(id.as_str()) {
                // Reported in `deferred` above, with the limit that held it back.
                continue;
            }
            executed.push((
                id,
                self.execute(job, now_unix, snapshot, stores, &mut journal, journal_path)?,
            ));
        }

        for interrupted in &state.in_flight {
            if taken.contains(&interrupted.id) {
                continue;
            }
            let (event_id, event) = done_event(&interrupted.id);
            journal.append(journal_path, event_id, event)?;
            executed.push((
                interrupted.id.clone(),
                JobOutcome::Abandoned {
                    reason: "the plan no longer asks for this copy".to_string(),
                },
            ));
        }

        let evaluated = evaluate(self.policy, snapshot)?;
        let satisfied = replication.satisfied
            && deferred.is_empty()
            && executed
                .iter()
                .all(|(_, outcome)| !matches!(outcome, JobOutcome::Refused { .. }));
        Ok(WorkerReport {
            executed,
            deferred,
            converged: replication.converged.clone(),
            unschedulable: replication.unschedulable.clone(),
            evaluated,
            satisfied,
        })
    }

    /// Move one planned copy, journalling its start before the first side effect
    /// and its outcome after, and record it only on a matching read-back.
    fn execute<S: Stores>(
        &self,
        job: &ReplicationJob,
        now_unix: u64,
        snapshot: &mut StorageSnapshot,
        stores: &S,
        journal: &mut JobJournal,
        journal_path: &Path,
    ) -> Result<JobOutcome, WorkerError> {
        let id = job_id(job);
        if !started(journal, &id) {
            let (event_id, event) = begin_event(&id);
            journal.append(journal_path, event_id, event)?;
        }

        let payload = match self.read_source(job, snapshot, stores) {
            Ok(payload) => payload,
            Err(reason) => return self.finish(journal, journal_path, &id, refused(reason)),
        };

        let mut destination = stores.backend(&job.resource);
        match destination.put(&job.blob, &payload) {
            Ok(()) => {}
            // The payload of an interrupted copy is already there. Blobs are
            // immutable, so it cannot be rewritten and does not need to be: the
            // read-back below decides whether it is the copy this job wants.
            Err(BackendError::AlreadyExists { .. }) => {}
            Err(error) => {
                return self.finish(
                    journal,
                    journal_path,
                    &id,
                    refused(Refusal::DestinationUnwritable {
                        reason: error.to_string(),
                    }),
                );
            }
        }
        if let Err(error) = destination.sync(&job.blob) {
            return self.finish(
                journal,
                journal_path,
                &id,
                refused(Refusal::DestinationUnwritable {
                    reason: error.to_string(),
                }),
            );
        }

        let verification = match destination.verify(&job.blob, &payload) {
            Ok(VerificationOutcome::Matched) => CopyVerification::Matched,
            Ok(VerificationOutcome::Mismatched) => CopyVerification::Rejected {
                reason: format!(
                    "{} holds a payload that does not match the source",
                    job.resource.0
                ),
            },
            Err(error) => CopyVerification::Rejected {
                reason: error.to_string(),
            },
        };
        if let CopyVerification::Rejected { reason } = &verification {
            // A copy the archive will not count is bytes no record points at, and
            // leaving it would block every later attempt at that identifier with
            // `AlreadyExists`. A payload something does count is not this job's
            // to remove, so it stays.
            let reason = if trusted_copy(snapshot, job) {
                format!("{reason}; the payload there is counted and was left alone")
            } else {
                match destination.delete(&job.blob) {
                    Ok(()) => reason.clone(),
                    Err(error) => {
                        format!("{reason}; the rejected payload could not be removed: {error}")
                    }
                }
            };
            return self.finish(
                journal,
                journal_path,
                &id,
                refused(Refusal::ReadBackRejected { reason }),
            );
        }

        let replica = destination_replica(job);
        match commit_verified_copy(
            self.policy,
            snapshot,
            job,
            &replica,
            &verification,
            now_unix,
        ) {
            Ok(CommitOutcome::Committed {
                snapshot: updated,
                replica,
                verified_replica_count,
            }) => {
                *snapshot = updated;
                self.finish(
                    journal,
                    journal_path,
                    &id,
                    JobOutcome::Committed {
                        replica,
                        verified_replica_count,
                    },
                )
            }
            Ok(CommitOutcome::AlreadyCommitted { replica, .. }) => self.finish(
                journal,
                journal_path,
                &id,
                JobOutcome::AlreadyCommitted { replica },
            ),
            Err(error) => self.finish(
                journal,
                journal_path,
                &id,
                refused(Refusal::CommitRefused {
                    reason: commit_reason(&error),
                }),
            ),
        }
    }

    /// Close a copy in the journal and hand back its outcome.
    fn finish(
        &self,
        journal: &mut JobJournal,
        journal_path: &Path,
        id: &str,
        outcome: JobOutcome,
    ) -> Result<JobOutcome, WorkerError> {
        let (event_id, event) = done_event(id);
        journal.append(journal_path, event_id, event)?;
        Ok(outcome)
    }

    /// The bytes to copy, from the copy the archive trusts most.
    ///
    /// Candidates are ordered by resource then replica identifier so a pass
    /// reads the same source every time it sees the same facts. A source that
    /// cannot be read, or that reads back a length the plan did not budget,
    /// moves on to the next one: neither is copied, because the commit would
    /// record the planned size rather than the one found, but another trusted
    /// copy may still hold the right bytes. When no candidate answers, the
    /// first length disagreement is reported rather than the last unreadable
    /// source, because it names a copy that is damaged rather than out of reach.
    fn read_source<S: Stores>(
        &self,
        job: &ReplicationJob,
        snapshot: &StorageSnapshot,
        stores: &S,
    ) -> Result<Vec<u8>, Refusal> {
        let mut candidates: Vec<&Replica> = snapshot
            .replicas
            .iter()
            .filter(|replica| replica.blob == job.blob && trusted(replica, &snapshot.resources))
            .collect();
        if candidates.is_empty() {
            return Err(Refusal::NoTrustedSource {
                blob: job.blob.clone(),
            });
        }
        candidates.sort_by(|left, right| {
            left.resource
                .cmp(&right.resource)
                .then_with(|| left.id.cmp(&right.id))
        });
        let mut unreadable: Option<String> = None;
        let mut disagreed: Option<(ResourceId, u64)> = None;
        for candidate in candidates {
            match stores.backend(&candidate.resource).get(&job.blob) {
                Ok(payload) => {
                    let read_bytes = payload.len() as u64;
                    if read_bytes != job.size_bytes {
                        disagreed =
                            disagreed.or_else(|| Some((candidate.resource.clone(), read_bytes)));
                        continue;
                    }
                    return Ok(payload);
                }
                Err(error) => {
                    unreadable = Some(format!("{}: {error}", candidate.resource.0));
                }
            }
        }
        if let Some((source, read_bytes)) = disagreed {
            return Err(Refusal::SourceSizeDisagrees {
                blob: job.blob.clone(),
                source,
                planned_bytes: job.size_bytes,
                read_bytes,
            });
        }
        Err(Refusal::SourceUnreadable {
            reason: unreadable.unwrap_or_else(|| "no source could be read".to_string()),
        })
    }
}

fn refused(reason: Refusal) -> JobOutcome {
    JobOutcome::Refused { reason }
}

/// Whether a replica is a copy the archive trusts: verified, healthy and
/// available, on a resource that still counts. The same rule policy evaluation
/// applies (REQ-STO-002), and the worker never widens it — not to choose a
/// source, and not to decide whether bytes on a destination are owed to
/// something else. Integrity and availability stay separate facts (REQ-STO-003)
/// that both have to hold.
fn trusted(replica: &Replica, resources: &[StorageResource]) -> bool {
    counts_toward_durability(replica)
        && resources
            .iter()
            .any(|resource| resource.id == replica.resource && resource.eligible_for_durability())
}

/// Whether this job's own destination replica — the counted record at
/// [`destination_replica`] — already stands on this resource, which makes the
/// payload there a durable replica rather than this job's discarded attempt.
///
/// A counted copy under any other identifier (a seeded or legacy record) is a
/// record of its own and does not own the bytes at `resource:blob`. Sparing
/// those would wedge the copy: every later pass would hit `AlreadyExists`, read
/// back the mismatch and refuse again, so the deficit would never close.
fn trusted_copy(snapshot: &StorageSnapshot, job: &ReplicationJob) -> bool {
    let id = destination_replica(job);
    snapshot.replicas.iter().any(|replica| {
        replica.id == id
            && replica.blob == job.blob
            && replica.resource == job.resource
            && trusted(replica, &snapshot.resources)
    })
}

/// The destination replica's own last write, so the residence window applies to
/// a copy that exists but did not count. A destination with no recorded replica
/// has never been written.
fn last_write(snapshot: &StorageSnapshot, job: &ReplicationJob) -> Option<u64> {
    let id = destination_replica(job);
    snapshot
        .replicas
        .iter()
        .find(|replica| replica.id == id)
        .and_then(|replica| replica.last_write_unix)
}

/// Whether this pass's journal records a copy as started and not yet finished,
/// which is the case for every copy a previous process began and lost.
fn started(journal: &JobJournal, id: &str) -> bool {
    journal.records().iter().any(|record| {
        matches!(&record.event, JobEvent::Checkpoint { name, completed }
            if name == id && !*completed)
    })
}

/// A policy that cannot be applied, named for an operator. None of the storage
/// error types implement Display, and a debug dump is not a report.
fn policy_reason(error: &PolicyError) -> String {
    match error {
        PolicyError::DuplicateRequiredDomainKind(kind) => {
            format!("the policy asks for the {kind:?} failure domain twice")
        }
        PolicyError::EmptyAllowedClasses => "the policy allows no storage class".to_string(),
    }
}

/// Why no plan could be built from the snapshot and the offered placements.
fn plan_reason(error: &PlanError) -> String {
    match error {
        PlanError::Policy(error) => policy_reason(error),
        PlanError::DuplicateBlob(blob) => {
            format!("blob {} was offered more than one placement", blob.0)
        }
    }
}

/// Why the commit refused a copy whose read-back matched, named for the report.
/// `storage_replication::CommitError` carries no Display of its own, and a debug
/// dump is not something an operator should have to decode.
fn commit_reason(error: &CommitError) -> String {
    match error {
        CommitError::Policy(error) => policy_reason(error),
        CommitError::MissingResource(resource) => {
            format!("the snapshot holds no resource {}", resource.0)
        }
        CommitError::DestinationNotEligible(resource) => {
            format!(
                "{} does not count toward durability, so the copy was not recorded",
                resource.0
            )
        }
        CommitError::InsufficientCapacity {
            free_bytes,
            required_bytes,
        } => format!(
            "the destination holds {free_bytes} free bytes and the copy needs {required_bytes}"
        ),
        CommitError::VerificationFailed { reason } => reason.clone(),
        CommitError::ReplicaIdTaken(replica) => format!(
            "replica {} already names a different blob or resource",
            replica.0
        ),
    }
}

/// The limit that held an operation back, named for the report.
fn deferral_reason(deferral: &Deferral) -> String {
    match deferral {
        Deferral::Paused => "the worker is paused".to_string(),
        Deferral::AlreadyInFlight => "the copy is already in flight".to_string(),
        Deferral::ReplicaBusy(replica) => {
            format!("replica {} is already being worked on", replica.0)
        }
        Deferral::MinimumResidence { eligible_at_unix } => {
            format!("the destination was written too recently, eligible at unix {eligible_at_unix}")
        }
        Deferral::ConcurrencyLimit { limit } => {
            format!("concurrency limit of {limit} operations reached")
        }
        Deferral::ResourceConcurrencyLimit { resource, limit } => {
            format!(
                "resource {} is at its limit of {limit} operations",
                resource.0
            )
        }
        Deferral::BudgetExhausted { budget } => {
            format!("operation budget of {budget} exhausted")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use storage_model::{
        AvailabilityStatus, BlobId, IntegrityStatus, Replica, ReplicaId, ReplicaState,
        ResourceHealth, ResourceId, StorageClass, StorageResource, StorageSnapshot,
        VerificationStatus,
    };
    use storage_replication::ReplicationJob;

    use super::{destination_replica, trusted_copy};

    fn resource(id: &str) -> StorageResource {
        StorageResource {
            id: ResourceId(id.into()),
            class: StorageClass::Warm,
            health: ResourceHealth::Online,
            capacity_bytes: Some(100),
            used_bytes: Some(0),
            domains: BTreeSet::new(),
            capabilities: BTreeSet::new(),
        }
    }

    fn counted_replica(id: &str, on: &str) -> Replica {
        Replica {
            id: ReplicaId(id.into()),
            blob: BlobId("object-1".into()),
            resource: ResourceId(on.into()),
            state: ReplicaState::Verified,
            verification: VerificationStatus::Verified,
            integrity: IntegrityStatus::Healthy,
            availability: AvailabilityStatus::Available,
            verified_at_unix: Some(1),
            last_existence_check_unix: Some(1),
            last_read_unix: Some(1),
            last_write_unix: Some(1),
            size_bytes: 10,
        }
    }

    fn copy_to(on: &str) -> ReplicationJob {
        ReplicationJob {
            blob: BlobId("object-1".into()),
            resource: ResourceId(on.into()),
            size_bytes: 10,
            reason: "1 of 2 verified replicas".into(),
        }
    }

    fn snapshot(replicas: Vec<Replica>) -> StorageSnapshot {
        StorageSnapshot {
            resources: vec![resource("two"), resource("three")],
            replicas,
        }
    }

    #[test]
    fn only_the_destinations_own_record_owns_the_payload_there() {
        let job = copy_to("three");

        let own = snapshot(vec![counted_replica(&destination_replica(&job).0, "three")]);
        assert!(
            trusted_copy(&own, &job),
            "the destination's own counted replica owns the payload there"
        );

        let legacy = snapshot(vec![counted_replica("legacy-three", "three")]);
        assert!(
            !trusted_copy(&legacy, &job),
            "a counted copy under another identifier is not a record of resource:blob"
        );

        let elsewhere = snapshot(vec![counted_replica(
            &destination_replica(&copy_to("two")).0,
            "two",
        )]);
        assert!(
            !trusted_copy(&elsewhere, &job),
            "a counted copy on another resource is not the destination's"
        );
    }

    #[test]
    fn a_destination_record_that_does_not_count_spares_nothing() {
        let job = copy_to("three");
        let mut corrupt = counted_replica(&destination_replica(&job).0, "three");
        corrupt.integrity = IntegrityStatus::Corrupt;

        assert!(!trusted_copy(&snapshot(vec![corrupt]), &job));
    }
}
