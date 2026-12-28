//! Executing replication plans as journaled, crash-recoverable copy jobs.
//!
//! [`plan`] is advisory: it names the copies a durability policy still needs. This
//! crate turns a plan into work that survives the process dying partway through
//! it, which is what the replication worker (`services/replication-worker`) does:
//!
//! * Every copy is admitted through [`admit`], so a concurrency limit, a
//!   per-resource limit, an operation budget and an explicit pause are applied
//!   before a byte moves. Work a limit holds back comes back deferred, named with
//!   the limit that held it, rather than dropped (REQ-STO-010).
//! * A copy's begin checkpoint is durable before its side effect and its
//!   completion checkpoint after it, so a restarted worker knows exactly which
//!   copies it cannot prove finished and repeats those (REQ-STO-005).
//! * A destination is recorded only through [`commit_verified_copy`], after the
//!   caller has read the bytes back and matched them, so only verified replicas
//!   count toward the policy (REQ-STO-002) while integrity and availability stay
//!   separate facts of the replica (REQ-STO-003).
//! * A run only ever adds copies, and the verified count a commit would produce is
//!   compared with the count before the snapshot changes, so a run cannot lower it.
//!
//! The worker moves no bytes itself. It names the source, the destination and the
//! replica identity a successful copy produces; the caller performs the copy and
//! reports what it read back. That seam is what makes an interruption testable
//! without a disk, keeps payload bytes out of the durability accounting, and lets
//! one worker drive both an in-memory store and a filesystem.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use storage_model::{BlobId, Replica, ReplicaId, ResourceId, StorageSnapshot};
use storage_policy::{
    PolicyError, PolicyReport, StoragePolicy, counts_toward_durability, evaluate, validate,
};
use storage_replication::{
    BlobPlacement, CommitError, CommitOutcome, CopyVerification, PlanError, ReplicationJob,
    ReplicationLimits, ReplicationPlan, commit_verified_copy, plan,
};
use storage_scheduler::{
    Deferral, ExecutionLimits, ExecutionState, InFlightOperation, JobEvent, JobJournal,
    JournalError, Operation, OperationTarget, ScheduleError, admit,
};

/// Journal event ID of the record that opens a worker run. No copy checkpoint can
/// collide with it, because a copy's ID always starts with `replicate:`.
const RUN_STARTED: &str = "replication-worker:started";

/// The identity a run gives the copy of one blob onto one resource.
///
/// Derived from those two facts alone, so the plan a restarted worker reproduces
/// names the same operation and a retried copy is never mistaken for a second one.
pub fn operation_id(blob: &BlobId, destination: &ResourceId) -> String {
    format!("replicate:{}:{}", blob.0, destination.0)
}

/// The replica a verified copy onto `destination` records.
///
/// Like [`operation_id`] it is a function of the blob and the destination, which is
/// what makes replaying an interrupted commit add nothing: the copy it would create
/// already exists under this name.
pub fn destination_replica(blob: &BlobId, destination: &ResourceId) -> ReplicaId {
    ReplicaId(format!("{}:{}", destination.0, blob.0))
}

/// Where the caller should read a copy's payload from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CopySource {
    /// A replica the policy already counts as verified, on the resource holding it.
    Verified {
        replica: ReplicaId,
        resource: ResourceId,
    },
    /// No counting replica of this blob exists yet, so the bytes come from outside
    /// the archive — the client's own copy of what it uploaded.
    External,
}

/// One copy the worker has handed to the caller to perform.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CopyRequest {
    /// The operation's identity, which is also its journal checkpoint name.
    pub id: String,
    pub blob: BlobId,
    pub size_bytes: u64,
    pub source: CopySource,
    pub destination: ResourceId,
    /// The replica a successful commit records.
    pub replica: ReplicaId,
}

/// What reporting one copy's read-back did to the archive.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Recorded {
    /// The destination is now a counted replica.
    Committed {
        replica: ReplicaId,
        /// Counted replicas of the whole snapshot after the commit.
        verified_replicas: usize,
    },
    /// The destination already counted, so replaying the commit changed nothing.
    Replayed {
        replica: ReplicaId,
        verified_replicas: usize,
    },
    /// The copy was refused and stays owed: the snapshot is exactly as it was, the
    /// begin checkpoint is still unreplied, and the reason is in the status.
    Withheld { reason: String },
}

/// Why a worker call could not be carried out.
#[derive(Debug)]
pub enum WorkerError {
    Policy(PolicyError),
    Plan(PlanError),
    Schedule(ScheduleError),
    Journal(JournalError),
    /// A copy was reported that this worker never handed out, or one it has already
    /// settled: a settled copy has no job to commit, so the report cannot be honored.
    UnknownOperation {
        id: String,
    },
    /// Recording a copy would have left fewer verified replicas than before it. The
    /// snapshot is untouched.
    VerifiedCountRegressed {
        before: usize,
        after: usize,
    },
}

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

/// The durability accounting a worker run leaves behind.
///
/// Every field is owed work or an outcome, never a summary: an operator reading
/// this can tell which copy is missing, why it has not landed, and what is holding
/// it back (REQ-STO-006).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconcileStatus {
    /// Counted replicas across the whole snapshot.
    pub verified_replicas: usize,
    /// How far the snapshot is below the policy minimum.
    pub replica_deficit: usize,
    /// Offered blobs that already meet policy.
    pub compliant: Vec<BlobId>,
    /// Offered blobs that do not, each with the verified replicas still missing.
    pub deficits: Vec<(BlobId, usize)>,
    /// Copies handed out and not yet settled.
    pub in_flight: Vec<String>,
    /// Copies the policy needs that a limit held back, each with the limit.
    pub deferred: Vec<(String, String)>,
    /// Copies refused on read-back or at commit, each with the reason. Still owed.
    pub withheld: Vec<(String, String)>,
    /// Blobs no offered target can bring to policy, with what stays unmet.
    pub unschedulable: Vec<(BlobId, String)>,
    /// Copies a journal records as started whose work the current facts no longer
    /// require, so nothing repeats them and nothing pretends they succeeded.
    pub abandoned: Vec<String>,
}

impl ReconcileStatus {
    /// True when every offered blob meets policy and the run owes no copy.
    ///
    /// [`ReconcileStatus::abandoned`] does not hold convergence back: the work it
    /// names is no longer needed, so no future run can settle it either.
    pub fn is_converged(&self) -> bool {
        self.deficits.is_empty()
            && self.in_flight.is_empty()
            && self.deferred.is_empty()
            && self.withheld.is_empty()
            && self.unschedulable.is_empty()
    }
}

/// One copy this process is performing: what to commit if it lands.
#[derive(Clone, Debug, Eq, PartialEq)]
struct LiveCopy {
    job: ReplicationJob,
    replica: ReplicaId,
}

/// Turns replication plans into journaled copies, resuming across a restart.
///
/// A worker is a run over one journal file. Opening the same path again is how a
/// restart joins the interrupted run: the checkpoints it finds decide which copies
/// are repeated, and the operation budget it finds is the budget the interrupted
/// run already spent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplicationWorker {
    policy: StoragePolicy,
    replication: ReplicationLimits,
    execution: ExecutionLimits,
    journal: JobJournal,
    journal_path: PathBuf,
    in_flight: Vec<LiveCopy>,
    withheld: Vec<(String, String)>,
    deferred: Vec<(String, String)>,
    unschedulable: Vec<(BlobId, String)>,
    abandoned: Vec<String>,
}

impl ReplicationWorker {
    /// Open the journal at `journal_path` and start, or resume, a run over it.
    pub fn open(
        policy: StoragePolicy,
        replication: ReplicationLimits,
        execution: ExecutionLimits,
        journal_path: impl AsRef<Path>,
    ) -> Result<Self, WorkerError> {
        validate(&policy)?;
        let journal_path = journal_path.as_ref().to_path_buf();
        let mut journal = JobJournal::open(&journal_path)?;
        if journal.records().is_empty() {
            journal.append(&journal_path, RUN_STARTED, JobEvent::Started)?;
        }
        Ok(Self {
            policy,
            replication,
            execution,
            journal,
            journal_path,
            in_flight: Vec::new(),
            withheld: Vec::new(),
            deferred: Vec::new(),
            unschedulable: Vec::new(),
            abandoned: Vec::new(),
        })
    }

    /// The durable record of this run, so an operator can read what was started.
    pub fn journal(&self) -> &JobJournal {
        &self.journal
    }

    /// Plan from the offered placements and submit what the plan recognizes.
    pub fn poll(
        &mut self,
        snapshot: &mut StorageSnapshot,
        placements: &[BlobPlacement],
        now_unix: u64,
    ) -> Result<Vec<CopyRequest>, WorkerError> {
        let round = plan(&self.policy, &self.replication, placements, snapshot)?;
        self.submit(snapshot, &round, now_unix)
    }

    /// Hand out the copies a plan recognized, and record what it held back.
    ///
    /// Copies inherited from the journal — started, never settled — are handed out
    /// first and without re-admission: their start is already durable, and a run
    /// that re-admitted them would spend a second budget unit on work already begun.
    /// The rest are offered to [`admit`] in the plan's own order, so priority is the
    /// planner's and not an artifact of map iteration.
    pub fn submit(
        &mut self,
        snapshot: &mut StorageSnapshot,
        round: &ReplicationPlan,
        now_unix: u64,
    ) -> Result<Vec<CopyRequest>, WorkerError> {
        let recovered = ExecutionState::from_journal(&self.journal);
        let recognized = recognized(round);

        let mut requests = Vec::new();
        for held in &recovered.in_flight {
            if self.find_live(&held.id).is_some() {
                continue;
            }
            let Some(job) = recognized.get(&held.id) else {
                if !self.abandoned.contains(&held.id) {
                    self.abandoned.push(held.id.clone());
                }
                continue;
            };
            let request = copy_request(&self.policy, snapshot, job, &held.id);
            // The begin checkpoint is what made this copy look unfinished, so it is
            // already durable; appending it again would be a no-op regardless.
            self.in_flight.push(LiveCopy {
                job: job.clone(),
                replica: request.replica.clone(),
            });
            requests.push(request);
        }

        let mut offered = Vec::new();
        let mut candidates = Vec::new();
        for job in &round.jobs {
            let id = operation_id(&job.blob, &job.resource);
            if self.find_live(&id).is_some() {
                continue;
            }
            offered.push(Operation {
                id: id.clone(),
                target: OperationTarget {
                    resource: job.resource.clone(),
                    replica: destination_replica(&job.blob, &job.resource),
                },
                last_write_unix: last_write_unix(snapshot, &job.blob, &job.resource),
            });
            candidates.push((id, job.clone()));
        }
        let state = ExecutionState {
            in_flight: self
                .in_flight
                .iter()
                .map(|live| InFlightOperation {
                    id: operation_id(&live.job.blob, &live.job.resource),
                    holds: Some(OperationTarget {
                        resource: live.job.resource.clone(),
                        replica: live.replica.clone(),
                    }),
                })
                .collect(),
            // Budget counts starts, and every start this run and the one it
            // interrupted recorded is in the journal.
            consumed_operations: recovered.consumed_operations,
        };
        let admission = admit(now_unix, &self.execution, &state, &offered)?;
        for id in &admission.admitted {
            let (_, job) = candidates
                .iter()
                .find(|(candidate, _)| candidate == id)
                .expect("admitted operations come from the offer");
            self.journal.append(
                &self.journal_path,
                checkpoint(id, false),
                JobEvent::Checkpoint {
                    name: id.clone(),
                    completed: false,
                },
            )?;
            let request = copy_request(&self.policy, snapshot, job, id);
            self.in_flight.push(LiveCopy {
                job: job.clone(),
                replica: request.replica.clone(),
            });
            requests.push(request);
        }

        let mut deferred = Vec::new();
        for (job, limit) in &round.deferred {
            let id = operation_id(&job.blob, &job.resource);
            // A copy this run has taken up is no longer held back by a limit: it
            // is being finished, not started.
            if self.find_live(&id).is_some() {
                continue;
            }
            deferred.push((id, limit.clone()));
        }
        for (id, reason) in &admission.deferred {
            deferred.push((id.clone(), describe(reason)));
        }
        self.deferred = deferred;
        self.unschedulable = round.unschedulable.clone();
        Ok(requests)
    }

    /// Report what the caller read back from one copy, and record it if it matched.
    ///
    /// A matching read-back is committed through [`commit_verified_copy`], which
    /// adds the replica only if it raises the counted total. A refused copy — the
    /// read-back did not match, the destination does not count, the commit was
    /// already recorded — leaves the snapshot untouched and keeps the copy owed: its
    /// begin checkpoint stays unreplied, its reason is reported here and in
    /// [`Self::status`], and a later run over the same journal repeats it. Retrying
    /// within one run is the caller's decision, which is why a withheld copy keeps
    /// its slot in the limits until it is settled.
    pub fn report(
        &mut self,
        snapshot: &mut StorageSnapshot,
        id: &str,
        verification: &CopyVerification,
        now_unix: u64,
    ) -> Result<Recorded, WorkerError> {
        let Some(index) = self.find_live(id) else {
            return Err(WorkerError::UnknownOperation { id: id.to_owned() });
        };
        let (job, replica) = (
            self.in_flight[index].job.clone(),
            self.in_flight[index].replica.clone(),
        );
        let before = evaluate(&self.policy, snapshot)?.verified_replica_count;
        match commit_verified_copy(
            &self.policy,
            snapshot,
            &job,
            &replica,
            verification,
            now_unix,
        ) {
            Ok(outcome) => {
                let candidate = match &outcome {
                    CommitOutcome::Committed { snapshot, .. }
                    | CommitOutcome::AlreadyCommitted { snapshot, .. } => snapshot,
                };
                let after = evaluate(&self.policy, candidate)?.verified_replica_count;
                if after < before {
                    return Err(WorkerError::VerifiedCountRegressed { before, after });
                }
                *snapshot = candidate.clone();
                self.journal.append(
                    &self.journal_path,
                    checkpoint(id, true),
                    JobEvent::Checkpoint {
                        name: id.to_owned(),
                        completed: true,
                    },
                )?;
                self.in_flight.remove(index);
                self.withheld.retain(|(withheld, _)| withheld != id);
                Ok(match outcome {
                    CommitOutcome::Committed { .. } => Recorded::Committed {
                        replica,
                        verified_replicas: after,
                    },
                    CommitOutcome::AlreadyCommitted { .. } => Recorded::Replayed {
                        replica,
                        verified_replicas: after,
                    },
                })
            }
            Err(error) => {
                let reason = refusal(&error);
                match self
                    .withheld
                    .iter_mut()
                    .find(|(existing, _)| existing.as_str() == id)
                {
                    Some(entry) => entry.1 = reason.clone(),
                    None => self.withheld.push((id.to_owned(), reason.clone())),
                }
                Ok(Recorded::Withheld { reason })
            }
        }
    }

    /// What the archive owes, read from the live snapshot.
    pub fn status(
        &self,
        snapshot: &StorageSnapshot,
        placements: &[BlobPlacement],
    ) -> Result<ReconcileStatus, WorkerError> {
        let report = evaluate(&self.policy, snapshot)?;
        let mut compliant = Vec::new();
        let mut deficits = Vec::new();
        let mut seen: BTreeSet<&BlobId> = BTreeSet::new();
        for placement in placements {
            if !seen.insert(&placement.blob) {
                continue;
            }
            let blob = blob_report(&self.policy, snapshot, &placement.blob)?;
            if blob.replica_deficit == 0 && blob.missing_domain_kinds.is_empty() {
                compliant.push(placement.blob.clone());
            } else {
                deficits.push((placement.blob.clone(), blob.replica_deficit));
            }
        }
        Ok(ReconcileStatus {
            verified_replicas: report.verified_replica_count,
            replica_deficit: report.replica_deficit,
            compliant,
            deficits,
            in_flight: self
                .in_flight
                .iter()
                .map(|live| operation_id(&live.job.blob, &live.job.resource))
                .collect(),
            deferred: self.deferred.clone(),
            withheld: self.withheld.clone(),
            unschedulable: self.unschedulable.clone(),
            abandoned: self.abandoned.clone(),
        })
    }

    fn find_live(&self, id: &str) -> Option<usize> {
        self.in_flight
            .iter()
            .position(|live| operation_id(&live.job.blob, &live.job.resource) == id)
    }
}

/// Every copy a plan recognized, whether it may start now or was held back.
fn recognized(round: &ReplicationPlan) -> BTreeMap<String, ReplicationJob> {
    let mut recognized = BTreeMap::new();
    for job in round
        .jobs
        .iter()
        .chain(round.deferred.iter().map(|(job, _)| job))
    {
        recognized.insert(operation_id(&job.blob, &job.resource), job.clone());
    }
    recognized
}

/// The copy request a claimed job amounts to, with the source read from the
/// snapshot rather than from the plan: the plan was made from facts that may be
/// older than the ones this run commits against.
fn copy_request(
    policy: &StoragePolicy,
    snapshot: &StorageSnapshot,
    job: &ReplicationJob,
    id: &str,
) -> CopyRequest {
    CopyRequest {
        id: id.to_owned(),
        blob: job.blob.clone(),
        size_bytes: job.size_bytes,
        source: copy_source(policy, snapshot, &job.blob),
        destination: job.resource.clone(),
        replica: destination_replica(&job.blob, &job.resource),
    }
}

/// The verified copy a new replica may be read from, or [`CopySource::External`].
///
/// Only replicas the policy counts are candidates: reading from a copy that failed
/// verification, is corrupt or sits on a draining resource would replicate the very
/// fault the worker exists to close. The lowest replica ID wins, so two workers over
/// one archive pick the same source.
fn copy_source(policy: &StoragePolicy, snapshot: &StorageSnapshot, blob: &BlobId) -> CopySource {
    match counting_replicas(policy, snapshot, blob).first() {
        Some(replica) => CopySource::Verified {
            replica: replica.id.clone(),
            resource: replica.resource.clone(),
        },
        None => CopySource::External,
    }
}

/// The replicas of one blob that count toward its durability, lowest ID first.
fn counting_replicas<'a>(
    policy: &StoragePolicy,
    snapshot: &'a StorageSnapshot,
    blob: &BlobId,
) -> Vec<&'a Replica> {
    let mut counting: Vec<&Replica> = snapshot
        .replicas
        .iter()
        .filter(|replica| {
            &replica.blob == blob
                && counts_toward_durability(replica)
                && snapshot.resources.iter().any(|resource| {
                    resource.id == replica.resource
                        && resource.eligible_for_durability()
                        && policy
                            .allowed_classes
                            .as_ref()
                            .is_none_or(|classes| classes.contains(&resource.class))
                })
        })
        .collect();
    counting.sort_by(|left, right| {
        left.id
            .cmp(&right.id)
            .then_with(|| left.resource.cmp(&right.resource))
    });
    counting
}

/// When this blob was last written to `destination`, whichever copy recorded it.
///
/// Feeds the scheduler's residence window, so a destination that was rewritten
/// moments ago is left alone instead of churned by repeated scheduling.
fn last_write_unix(
    snapshot: &StorageSnapshot,
    blob: &BlobId,
    destination: &ResourceId,
) -> Option<u64> {
    snapshot
        .replicas
        .iter()
        .filter(|replica| &replica.blob == blob && &replica.resource == destination)
        .filter_map(|replica| replica.last_write_unix)
        .max()
}

/// Policy for one blob's replicas, scoped the way planning scopes it: policy counts
/// replicas, not blobs, so a whole-snapshot report would read another blob's copies
/// as this blob's.
fn blob_report(
    policy: &StoragePolicy,
    snapshot: &StorageSnapshot,
    blob: &BlobId,
) -> Result<PolicyReport, PolicyError> {
    evaluate(
        policy,
        &StorageSnapshot {
            resources: snapshot.resources.clone(),
            replicas: snapshot
                .replicas
                .iter()
                .filter(|replica| &replica.blob == blob)
                .cloned()
                .collect(),
        },
    )
}

/// The journal event ID carrying a copy's checkpoint. A begin and a completion use
/// different IDs so appending both never trips the journal's conflict rule.
fn checkpoint(id: &str, completed: bool) -> String {
    if completed {
        id.to_owned()
    } else {
        format!("{id}:begin")
    }
}

/// Why a copy was not recorded, in the terms an operator acts on.
fn refusal(error: &CommitError) -> String {
    match error {
        CommitError::Policy(error) => format!("the policy cannot be evaluated: {error:?}"),
        CommitError::MissingResource(resource) => {
            format!("{} is not in the inventory", resource.0)
        }
        CommitError::DestinationNotEligible(resource) => {
            format!("{} does not count toward durability", resource.0)
        }
        CommitError::InsufficientCapacity {
            free_bytes,
            required_bytes,
        } => format!(
            "the destination holds {free_bytes} free bytes and the copy needs {required_bytes}"
        ),
        CommitError::VerificationFailed { reason } => {
            format!("the copy was not verified: {reason}")
        }
        CommitError::ReplicaIdTaken(replica) => {
            format!("{} already names a different copy", replica.0)
        }
    }
}

/// The limit that held a copy back, named the way the planner names its own limits.
fn describe(deferral: &Deferral) -> String {
    match deferral {
        Deferral::Paused => "the worker is paused".to_owned(),
        Deferral::AlreadyInFlight => "a copy of this blob is already in flight".to_owned(),
        Deferral::ReplicaBusy(replica) => format!("replica {} is busy", replica.0),
        Deferral::MinimumResidence { eligible_at_unix } => {
            format!("the destination is inside its residence window until {eligible_at_unix}")
        }
        Deferral::ConcurrencyLimit { limit } => format!("concurrency limit of {limit} reached"),
        Deferral::ResourceConcurrencyLimit { resource, limit } => {
            format!(
                "{} is at its limit of {limit} concurrent copies",
                resource.0
            )
        }
        Deferral::BudgetExhausted { budget } => format!("operation budget of {budget} spent"),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use storage_model::{
        AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
        ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
        StorageSnapshot, VerificationStatus,
    };
    use storage_replication::{
        BlobPlacement, CopyVerification, ReplicationLimits, ReplicationPlan,
    };
    use storage_scheduler::{ExecutionLimits, JobEvent, JobJournal};

    use super::{
        CopySource, Recorded, ReplicationWorker, StoragePolicy, destination_replica, operation_id,
    };

    const NOW: u64 = 1_700_000_000;

    fn blob(id: &str) -> BlobId {
        BlobId(id.into())
    }

    fn resource_id(id: &str) -> ResourceId {
        ResourceId(id.into())
    }

    fn replica_id(id: &str) -> ReplicaId {
        ReplicaId(id.into())
    }

    /// A journal file that removes itself, so no test leaves one behind.
    struct TempJournal {
        path: PathBuf,
    }

    impl TempJournal {
        fn new(tag: &str) -> Self {
            static SEQUENCE: AtomicU64 = AtomicU64::new(0);
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
            Self {
                path: std::env::temp_dir()
                    .join(format!("ukiyo-worker-{tag}-{nonce}-{sequence}.log")),
            }
        }
    }

    impl Drop for TempJournal {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    fn site(value: &str) -> FailureDomain {
        FailureDomain {
            kind: FailureDomainKind::Site,
            value: value.into(),
        }
    }

    fn resource(id: &str, value: &str) -> StorageResource {
        StorageResource {
            id: resource_id(id),
            class: StorageClass::Warm,
            health: ResourceHealth::Online,
            capacity_bytes: Some(1024),
            used_bytes: Some(0),
            domains: BTreeSet::from([site(value)]),
            capabilities: BTreeSet::new(),
        }
    }

    fn replica(id: &str, blob_name: &str, on: &str) -> Replica {
        Replica {
            id: replica_id(id),
            blob: blob(blob_name),
            resource: resource_id(on),
            state: ReplicaState::Verified,
            verification: VerificationStatus::Verified,
            integrity: IntegrityStatus::Healthy,
            availability: AvailabilityStatus::Available,
            verified_at_unix: Some(1),
            last_existence_check_unix: Some(1),
            last_read_unix: Some(1),
            last_write_unix: Some(1),
            size_bytes: 16,
        }
    }

    fn snapshot(resources: Vec<StorageResource>, replicas: Vec<Replica>) -> StorageSnapshot {
        StorageSnapshot {
            resources,
            replicas,
        }
    }

    fn policy(minimum: usize) -> StoragePolicy {
        StoragePolicy {
            minimum_verified_replicas: minimum,
            required_domain_kinds: vec![FailureDomainKind::Site],
            allowed_classes: None,
        }
    }

    fn replication() -> ReplicationLimits {
        ReplicationLimits {
            max_concurrent_jobs: 10,
            max_bytes_per_plan: u64::MAX,
        }
    }

    fn execution(operation_budget: usize) -> ExecutionLimits {
        ExecutionLimits {
            max_concurrent_operations: 10,
            max_concurrent_per_resource: 10,
            operation_budget,
            minimum_residence_seconds: 0,
            paused: false,
        }
    }

    fn placement(name: &str, targets: &[&str]) -> BlobPlacement {
        BlobPlacement {
            blob: blob(name),
            size_bytes: 16,
            targets: targets.iter().map(|id| resource_id(id)).collect(),
        }
    }

    /// A fresh run over a journal of its own, so no test reads another's records.
    fn open_worker(tag: &str, minimum: usize, budget: usize) -> (TempJournal, ReplicationWorker) {
        let journal = TempJournal::new(tag);
        let worker = ReplicationWorker::open(
            policy(minimum),
            replication(),
            execution(budget),
            &journal.path,
        )
        .unwrap();
        (journal, worker)
    }

    #[test]
    fn identities_name_a_copy_by_its_blob_and_destination_only() {
        assert_eq!(
            operation_id(&blob("object-1"), &resource_id("two")),
            "replicate:object-1:two"
        );
        assert_eq!(
            destination_replica(&blob("object-1"), &resource_id("two")),
            replica_id("two:object-1")
        );
    }

    #[test]
    fn a_copy_is_read_from_the_lowest_counting_replica() {
        let archive = snapshot(
            vec![resource("one", "north"), resource("two", "south")],
            vec![
                replica("zeta:object-1", "object-1", "two"),
                replica("alpha:object-1", "object-1", "one"),
            ],
        );

        assert_eq!(
            super::copy_source(&policy(2), &archive, &blob("object-1")),
            CopySource::Verified {
                replica: replica_id("alpha:object-1"),
                resource: resource_id("one"),
            }
        );
    }

    #[test]
    fn an_unverified_or_unhealthy_copy_is_never_a_source() {
        let mut corrupt = replica("one:object-1", "object-1", "one");
        corrupt.integrity = IntegrityStatus::Corrupt;
        let archive = snapshot(
            vec![resource("one", "north"), resource("two", "south")],
            vec![corrupt],
        );

        assert_eq!(
            super::copy_source(&policy(2), &archive, &blob("object-1")),
            CopySource::External
        );
    }

    #[test]
    fn a_replica_on_a_resource_that_stopped_counting_is_never_a_source() {
        let archive = snapshot(
            vec![resource("one", "north"), resource("two", "south")],
            vec![replica("one:object-1", "object-1", "one")],
        );
        let mut draining = policy(2);
        draining.allowed_classes = Some(vec![StorageClass::Hot]);

        assert_eq!(
            super::copy_source(&draining, &archive, &blob("object-1")),
            CopySource::External
        );
    }

    #[test]
    fn an_archive_with_no_replica_at_all_is_seeded_from_the_client() {
        let archive = snapshot(
            vec![resource("one", "north"), resource("two", "south")],
            Vec::new(),
        );

        assert_eq!(
            super::copy_source(&policy(2), &archive, &blob("object-1")),
            CopySource::External
        );
    }

    #[test]
    fn a_held_back_copy_is_reported_with_the_limit_that_held_it() {
        let (_journal, mut worker) = open_worker("budget", 3, 1);
        let mut archive = snapshot(
            vec![
                resource("one", "north"),
                resource("two", "south"),
                resource("three", "east"),
            ],
            vec![replica("one:object-1", "object-1", "one")],
        );

        let placements = [placement("object-1", &["two", "three"])];
        let requests = worker.poll(&mut archive, &placements, NOW).unwrap();
        assert_eq!(requests.len(), 1);
        let status = worker.status(&archive, &placements).unwrap();
        assert_eq!(status.deferred.len(), 1);
        assert_eq!(status.deferred[0].1, "operation budget of 1 spent");
        assert_eq!(status.deficits[0].1, 2);
    }

    #[test]
    fn a_withheld_copy_stays_owed_and_names_why() {
        let (_journal, mut worker) = open_worker("withheld", 2, 10);
        let mut archive = snapshot(
            vec![resource("one", "north"), resource("two", "south")],
            vec![replica("one:object-1", "object-1", "one")],
        );
        let placements = [placement("object-1", &["two"])];
        let requests = worker.poll(&mut archive, &placements, NOW).unwrap();
        let request = &requests[0];

        let recorded = worker
            .report(
                &mut archive,
                &request.id,
                &CopyVerification::Rejected {
                    reason: "checksum mismatch".into(),
                },
                NOW,
            )
            .unwrap();
        assert_eq!(
            recorded,
            Recorded::Withheld {
                reason: "the copy was not verified: checksum mismatch".into()
            }
        );
        let status = worker.status(&archive, &placements).unwrap();
        assert_eq!(archive.replicas.len(), 1);
        assert_eq!(status.withheld.len(), 1);
        assert_eq!(status.in_flight, vec![request.id.clone()]);
        assert!(!status.is_converged());
        // The same copy is not handed out twice while it is owed.
        assert!(
            worker
                .poll(&mut archive, &placements, NOW)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn reporting_a_copy_that_was_never_handed_out_is_an_error() {
        let (_journal, mut worker) = open_worker("unknown", 2, 10);
        let mut archive = snapshot(
            vec![resource("one", "north"), resource("two", "south")],
            vec![replica("one:object-1", "object-1", "one")],
        );

        let error = worker
            .report(
                &mut archive,
                &operation_id(&blob("object-1"), &resource_id("two")),
                &CopyVerification::Matched,
                NOW,
            )
            .unwrap_err();
        assert!(matches!(error, super::WorkerError::UnknownOperation { .. }));
    }

    #[test]
    fn a_resumed_run_repeats_a_started_copy_without_spending_a_second_start() {
        let journal = TempJournal::new("resume");
        let placements = [placement("object-1", &["two"])];
        let mut archive = snapshot(
            vec![resource("one", "north"), resource("two", "south")],
            vec![replica("one:object-1", "object-1", "one")],
        );
        let id = operation_id(&blob("object-1"), &resource_id("two"));

        {
            let mut worker =
                ReplicationWorker::open(policy(2), replication(), execution(2), &journal.path)
                    .unwrap();
            let requests = worker.poll(&mut archive, &placements, NOW).unwrap();
            assert_eq!(requests.len(), 1);
            // The process dies here: the copy is journalled as started and the
            // archive still holds one counting replica.
        }

        let mut worker =
            ReplicationWorker::open(policy(2), replication(), execution(2), &journal.path).unwrap();
        let requests = worker.poll(&mut archive, &placements, NOW).unwrap();
        assert_eq!(requests[0].id, id);
        let started = worker
            .journal()
            .records()
            .iter()
            .filter(|record| {
                matches!(
                    record.event,
                    JobEvent::Checkpoint {
                        completed: false,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(started, 1);

        let recorded = worker
            .report(&mut archive, &id, &CopyVerification::Matched, NOW)
            .unwrap();
        assert!(matches!(recorded, Recorded::Committed { .. }));
        assert_eq!(archive.replicas.len(), 2);
    }

    #[test]
    fn a_started_copy_the_facts_no_longer_require_is_reported_not_repeated() {
        let journal = TempJournal::new("abandoned");
        let id = operation_id(&blob("object-1"), &resource_id("two"));
        let mut journal_file = JobJournal::open(&journal.path).unwrap();
        journal_file
            .append(
                &journal.path,
                "replication-worker:started",
                JobEvent::Started,
            )
            .unwrap();
        journal_file
            .append(
                &journal.path,
                format!("{id}:begin"),
                JobEvent::Checkpoint {
                    name: id.clone(),
                    completed: false,
                },
            )
            .unwrap();

        let mut worker =
            ReplicationWorker::open(policy(1), replication(), execution(10), &journal.path)
                .unwrap();
        let mut archive = snapshot(
            vec![resource("one", "north"), resource("two", "south")],
            vec![replica("one:object-1", "object-1", "one")],
        );
        let placements = [placement("object-1", &["two"])];
        assert!(
            worker
                .poll(&mut archive, &placements, NOW)
                .unwrap()
                .is_empty()
        );

        let status = worker.status(&archive, &placements).unwrap();
        assert_eq!(status.abandoned, vec![id]);
        assert!(status.is_converged());
    }

    #[test]
    fn an_empty_round_records_nothing_new() {
        let (_journal, mut worker) = open_worker("empty", 1, 10);
        let mut archive = snapshot(
            vec![resource("one", "north")],
            vec![replica("one:object-1", "object-1", "one")],
        );
        let placements = [placement("object-1", &["one"])];
        assert!(
            worker
                .poll(&mut archive, &placements, NOW)
                .unwrap()
                .is_empty()
        );
        let status = worker.status(&archive, &placements).unwrap();
        assert!(status.is_converged());
        assert_eq!(status.compliant, vec![blob("object-1")]);
    }

    #[test]
    fn a_paused_worker_starts_nothing_and_owes_everything() {
        let journal = TempJournal::new("paused");
        let mut archive = snapshot(
            vec![resource("one", "north"), resource("two", "south")],
            vec![replica("one:object-1", "object-1", "one")],
        );
        let mut limits = execution(10);
        limits.paused = true;
        let mut worker =
            ReplicationWorker::open(policy(2), replication(), limits, &journal.path).unwrap();
        let placements = [placement("object-1", &["two"])];

        assert!(
            worker
                .poll(&mut archive, &placements, NOW)
                .unwrap()
                .is_empty()
        );
        let status = worker.status(&archive, &placements).unwrap();
        assert_eq!(
            status.deferred,
            vec![(
                operation_id(&blob("object-1"), &resource_id("two")),
                "the worker is paused".into()
            )]
        );
        assert_eq!(archive.replicas.len(), 1);
    }

    #[test]
    fn submitting_a_plan_directly_uses_the_plan_the_worker_was_given() {
        let (_journal, mut worker) = open_worker("submit", 2, 10);
        let mut archive = snapshot(
            vec![resource("one", "north"), resource("two", "south")],
            vec![replica("one:object-1", "object-1", "one")],
        );
        let round = ReplicationPlan {
            jobs: vec![storage_replication::ReplicationJob {
                blob: blob("object-1"),
                resource: resource_id("two"),
                size_bytes: 16,
                reason: "1 of 2 verified replicas".into(),
            }],
            deferred: Vec::new(),
            converged: Vec::new(),
            unschedulable: Vec::new(),
            satisfied: true,
        };

        let requests = worker.submit(&mut archive, &round, NOW).unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].source,
            CopySource::Verified {
                replica: replica_id("one:object-1"),
                resource: resource_id("one"),
            }
        );
        assert_eq!(
            requests[0].replica,
            destination_replica(&blob("object-1"), &resource_id("two"))
        );
    }

    #[test]
    fn a_residence_window_defers_a_destination_that_was_just_rewritten() {
        let journal = TempJournal::new("residence");
        let mut archive = snapshot(
            vec![resource("one", "north"), resource("two", "south")],
            vec![replica("one:object-1", "object-1", "one")],
        );
        let mut recent = replica("two:object-1", "object-1", "two");
        recent.state = ReplicaState::Degraded;
        recent.integrity = IntegrityStatus::Corrupt;
        recent.last_write_unix = Some(NOW - 5);
        archive.replicas.push(recent);

        let mut limits = execution(10);
        limits.minimum_residence_seconds = 60;
        let mut worker =
            ReplicationWorker::open(policy(2), replication(), limits, &journal.path).unwrap();
        let placements = [placement("object-1", &["two"])];

        assert!(
            worker
                .poll(&mut archive, &placements, NOW)
                .unwrap()
                .is_empty()
        );
        let status = worker.status(&archive, &placements).unwrap();
        assert_eq!(
            status.deferred[0].1,
            format!(
                "the destination is inside its residence window until {}",
                NOW + 55
            )
        );
    }
}
