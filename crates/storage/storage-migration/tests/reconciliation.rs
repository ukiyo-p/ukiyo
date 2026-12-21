//! Executes copy-verify-commit-retire against a storage backend, and crashes it
//! at every stage.
//!
//! [`MigrationJob`] is a pure state machine: the caller moves the bytes and
//! reports what it observed. These tests are that caller. A run journals a
//! begin checkpoint before each step's side effect and a completion checkpoint
//! after it, so stopping a run at any point leaves exactly what a process death
//! leaves — the journal, the stores and the snapshot, with the job itself gone.
//!
//! What a resumed run has to prove is narrow and absolute: it repeats whatever
//! it cannot prove finished, it reaches the archive an uninterrupted run would
//! have produced, and at no point is a source retired before its destination is
//! verified and committed. The clock is a constant and no scenario draws a
//! random number, so every one is reproducible run for run.
//!
//! The interruption matrix runs over two stores: the simulated one, whose
//! faults arrive through a control plane and whose payloads live in memory, and
//! [`LocalFsBackend`], whose payloads are files a restart really has to read
//! back. Only what both can express is shared — the crash matrix and the
//! retirement scenarios. The simulator's call counters and injected faults have
//! no filesystem equivalent, and a filesystem's real states have no
//! control-plane equivalent, so each store keeps the scenarios only it can
//! express.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use local_fs::LocalFsBackend;
use simulated::{Fault, Operation, SimulatedBackend, SimulatedStore};
use storage_backend::{BackendError, BlobBackend, VerificationOutcome};
use storage_migration::{
    MigrationError, MigrationJob, MigrationPhase, MigrationPlan, MigrationStep, StepOutcome,
};
use storage_model::{
    AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
    ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
    StorageSnapshot, VerificationStatus,
};
use storage_policy::{PolicyStatus, StoragePolicy, evaluate};
use storage_scheduler::{JobEvent, JobJournal};

const PAYLOAD: &[u8] = b"encrypted archive object";
const BLOB: &str = "object-1";
const JOB_ID: &str = "migrate:one:object-1";
/// The clock every run passes to the state machine. Fixed, so a resumed run
/// commits and retires at the instants an uninterrupted run did.
const COMMITTED_AT_UNIX: u64 = 1_700_000_000;
const DRAIN_GRACE_SECONDS: u64 = 60;
const RETIRE_AT_UNIX: u64 = COMMITTED_AT_UNIX + DRAIN_GRACE_SECONDS;

/// Where a run stops. `Before` dies once the step's begin checkpoint is durable
/// and before its side effect; `After` dies once the side effect landed and
/// before the completion checkpoint that would have recorded it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Crash {
    Before(MigrationStep),
    After(MigrationStep),
}

/// Every point a migration can be interrupted at.
const CRASHES: [Crash; 8] = [
    Crash::Before(MigrationStep::Copy),
    Crash::After(MigrationStep::Copy),
    Crash::Before(MigrationStep::Verify),
    Crash::After(MigrationStep::Verify),
    Crash::Before(MigrationStep::Commit),
    Crash::After(MigrationStep::Commit),
    Crash::Before(MigrationStep::Retire),
    Crash::After(MigrationStep::Retire),
];

impl Crash {
    fn label(self) -> String {
        match self {
            Self::Before(step) => format!("crash before the {} step", step.name()),
            Self::After(step) => format!("crash after the {} step", step.name()),
        }
    }
}

/// How one run of a job ended.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Outcome {
    /// The source is retired, its bytes are removed and the journal is finished.
    Retired,
    /// A step reported a failure: the job is over, the uncommitted copy is
    /// discarded and the source is untouched.
    Aborted { reason: String },
    /// The run stopped at the crash point it was given.
    Crashed,
    /// The state machine refused a step, so nothing changed.
    Refused(MigrationError),
    /// The retirement is committed but the source bytes could not be removed,
    /// so they are left for the next run to collect.
    CleanupPending { reason: String },
}

/// What the executor needs from a resource: a backend handle. The simulator adds
/// call counters and a fault control plane, [`LocalFsBackend`] adds a directory
/// on a real filesystem. A handle is the only thing the two have in common, so a
/// handle is all this abstracts — and it is enough, because every claim the
/// executor makes is about what a freshly opened handle reads back.
trait Store {
    type Backend: BlobBackend;

    /// A fresh handle on this resource's payloads. Fresh is the point: it is
    /// what a process restart gets, and what makes a durable backend crashable.
    fn backend(&self) -> Self::Backend;
}

impl Store for SimulatedStore {
    type Backend = SimulatedBackend;

    fn backend(&self) -> SimulatedBackend {
        self.open()
    }
}

/// A resource whose payloads are files under one root directory.
///
/// Dropping the store removes its root, because a crash matrix builds one
/// archive per crash point and none of them should outlive the test.
struct DiskStore {
    root: PathBuf,
}

impl DiskStore {
    fn new(tag: &str) -> Self {
        Self {
            root: disk_root(tag),
        }
    }
}

impl Store for DiskStore {
    type Backend = LocalFsBackend;

    fn backend(&self) -> LocalFsBackend {
        LocalFsBackend::open(self.root.clone())
    }
}

impl Drop for DiskStore {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// One resource: its inventory entry and the store behind it.
struct Node<S> {
    resource: StorageResource,
    store: S,
}

/// What outlives a process: the inventory, the replicas recorded against it and
/// the stores holding the bytes. The journal is a path the caller supplies, so a
/// test can restart the same job or start another one over the same archive.
struct Archive<S> {
    nodes: BTreeMap<ResourceId, Node<S>>,
    snapshot: StorageSnapshot,
    policy: StoragePolicy,
}

impl<S: Store> Archive<S> {
    fn store(&self, resource: &ResourceId) -> &S {
        &self.nodes[resource].store
    }

    fn backend(&self, resource: &ResourceId) -> S::Backend {
        self.nodes[resource].store.backend()
    }

    /// Stores the payload on a resource and records the replica its read-back
    /// established.
    fn seed(&mut self, resource: &ResourceId) {
        self.backend(resource).put(&blob_id(), PAYLOAD).unwrap();
        self.snapshot.replicas.push(Replica {
            id: ReplicaId(format!("{}:{}", resource.0, BLOB)),
            blob: blob_id(),
            resource: resource.clone(),
            state: ReplicaState::Verified,
            verification: VerificationStatus::Verified,
            integrity: IntegrityStatus::Healthy,
            availability: AvailabilityStatus::Available,
            verified_at_unix: Some(1),
            last_existence_check_unix: Some(1),
            last_read_unix: Some(1),
            last_write_unix: Some(1),
            size_bytes: PAYLOAD.len() as u64,
        });
    }
}

fn blob_id() -> BlobId {
    BlobId(BLOB.into())
}

fn resource_id(id: &str) -> ResourceId {
    ResourceId(id.into())
}

fn replica_id(id: &str) -> ReplicaId {
    ReplicaId(id.into())
}

/// The three resources every scenario runs on: one per site, all online and
/// warm.
fn three_sites() -> Vec<StorageResource> {
    [("one", "north"), ("three", "east"), ("two", "south")]
        .into_iter()
        .map(|(id, site)| StorageResource {
            id: resource_id(id),
            class: StorageClass::Warm,
            health: ResourceHealth::Online,
            capacity_bytes: Some(1024),
            used_bytes: Some(0),
            domains: BTreeSet::from([FailureDomain {
                kind: FailureDomainKind::Site,
                value: site.into(),
            }]),
            capabilities: BTreeSet::new(),
        })
        .collect()
}

/// Three online warm resources, one per site, with the blob verified on `one`
/// and `three`. The policy asks for two, so the minimum holds before the
/// migration, while it runs, and after it — a crash that cost a counted copy
/// would show up as a deficit rather than pass quietly. `store` decides where
/// the bytes live, which is the only thing the two backends differ in.
fn seeded<S: Store>(store: impl Fn(&ResourceId) -> S) -> Archive<S> {
    let nodes: BTreeMap<ResourceId, Node<S>> = three_sites()
        .into_iter()
        .map(|resource| {
            let id = resource.id.clone();
            let store = store(&id);
            (id, Node { resource, store })
        })
        .collect();
    let resources: Vec<StorageResource> =
        nodes.values().map(|node| node.resource.clone()).collect();
    let mut archive = Archive {
        nodes,
        snapshot: StorageSnapshot {
            resources,
            replicas: Vec::new(),
        },
        policy: StoragePolicy {
            minimum_verified_replicas: 2,
            required_domain_kinds: vec![FailureDomainKind::Site],
            allowed_classes: None,
        },
    };
    for resource in ["one", "three"] {
        archive.seed(&resource_id(resource));
    }
    archive
}

/// The archive on the simulated store, whose payloads live in memory and whose
/// faults arrive through a control plane.
fn archive() -> Archive<SimulatedStore> {
    seeded(|_| SimulatedStore::new())
}

/// The same archive on a filesystem: one root directory per resource, so the
/// payloads a crash leaves behind are files, and the handle a resumed run opens
/// reads what the interrupted one actually published.
fn disk_archive(tag: &str) -> Archive<DiskStore> {
    seeded(|id| DiskStore::new(&format!("{tag}-{}", id.0)))
}

impl Archive<DiskStore> {
    /// The directory a resource's payloads live in, so a scenario can put the
    /// filesystem into the state a failure leaves rather than ask a backend to
    /// pretend it failed.
    fn root(&self, resource: &ResourceId) -> &Path {
        &self.nodes[resource].store.root
    }
}

/// Where a resource keeps a published payload: the local-fs adapter's documented
/// layout, `<root>/blobs/<encoded>.blob`. The encoding is the identity for
/// [`BLOB`], whose bytes are all in `[0-9a-z_-]`, so a scenario can name the file
/// a payload landed in without restating the adapter's rules.
fn payload_path(archive: &Archive<DiskStore>, resource: &ResourceId) -> PathBuf {
    archive
        .root(resource)
        .join("blobs")
        .join(format!("{BLOB}.blob"))
}

/// Moves the copy on `one` to `two`.
fn plan() -> MigrationPlan {
    MigrationPlan {
        blob: blob_id(),
        source: replica_id("one:object-1"),
        destination: resource_id("two"),
        destination_replica: replica_id("two:object-1"),
        drain_grace_seconds: DRAIN_GRACE_SECONDS,
    }
}

static JOURNAL_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A journal file of its own, so a test can restart one job or start another
/// over the same archive without either reading the other's records.
fn journal_path(tag: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sequence = JOURNAL_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("ukiyo-migration-{tag}-{nonce}-{sequence}.log"))
}

static ROOT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A directory of its own per store, so no resource sees another's payloads and
/// two runs of one test cannot collide. [`DiskStore`] removes it on drop.
fn disk_root(tag: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sequence = ROOT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("ukiyo-migration-{tag}-{nonce}-{sequence}"))
}

/// Runs one job lifetime: resume from the journal, perform each step's side
/// effect against the stores, and stop if `stop` is reached.
///
/// The step to perform is read from the resumed phase rather than tracked
/// separately, which is what makes a restart repeat a side effect it cannot
/// prove finished: a begin checkpoint with no completion leaves the job in that
/// step's phase, so the run does it again.
fn run<S: Store>(
    archive: &mut Archive<S>,
    path: &Path,
    job_id: &str,
    stop: Option<Crash>,
) -> Outcome {
    let plan = plan();
    let mut journal = match JobJournal::open(path) {
        Ok(journal) => journal,
        Err(error) => panic!("the journal at {} must open: {error:?}", path.display()),
    };
    if journal.records().is_empty() {
        journal
            .append(path, format!("{job_id}:started"), JobEvent::Started)
            .unwrap();
    }
    let mut job = match MigrationJob::resume(job_id, plan.clone(), journal.records()) {
        Ok(job) => job,
        Err(error) => return Outcome::Refused(error),
    };
    if job.phase == MigrationPhase::Aborted {
        return Outcome::Aborted {
            reason: job.abort_reason.clone().unwrap_or_default(),
        };
    }

    loop {
        let step = match job.phase {
            MigrationPhase::Planned | MigrationPhase::Copying => MigrationStep::Copy,
            MigrationPhase::Verifying if job.destination_verified => MigrationStep::Commit,
            MigrationPhase::Verifying => MigrationStep::Verify,
            MigrationPhase::Draining => MigrationStep::Retire,
            MigrationPhase::Retired => {
                journal
                    .append(path, format!("{job_id}:finished"), JobEvent::Finished)
                    .unwrap();
                return Outcome::Retired;
            }
            MigrationPhase::Aborted => unreachable!("an aborted job returns before the loop"),
        };
        let crash_before = matches!(stop, Some(Crash::Before(before)) if before == step);
        let crash_after = matches!(stop, Some(Crash::After(after)) if after == step);

        if job.phase == MigrationPhase::Planned {
            // Revalidate the plan against the live snapshot before a step is
            // journalled, so a plan the facts no longer support is refused
            // before anything is written or recorded. Only a job that has not
            // started does this: a resumed copy repeats the side effect, not the
            // validation that already authorized it.
            if let Err(error) = job.start_copy(&archive.snapshot) {
                return Outcome::Refused(error);
            }
        }

        checkpoint(path, &mut journal, &job, step, false);
        if crash_before {
            return Outcome::Crashed;
        }

        match step {
            MigrationStep::Copy => {
                let outcome = copy(archive, &plan);
                if crash_after {
                    return Outcome::Crashed;
                }
                if let Err(error) = job.record_copy(outcome) {
                    return Outcome::Refused(error);
                }
                if job.phase == MigrationPhase::Aborted {
                    return abort(archive, path, &mut journal, &job);
                }
            }
            MigrationStep::Verify => {
                let outcome = verify(archive, &plan);
                if crash_after {
                    return Outcome::Crashed;
                }
                if let Err(error) = job.record_verification(outcome) {
                    return Outcome::Refused(error);
                }
                if job.phase == MigrationPhase::Aborted {
                    return abort(archive, path, &mut journal, &job);
                }
            }
            MigrationStep::Commit => {
                match job.commit(&archive.policy, &mut archive.snapshot, COMMITTED_AT_UNIX) {
                    Ok(_) => {}
                    Err(error) => return Outcome::Refused(error),
                }
                if crash_after {
                    return Outcome::Crashed;
                }
            }
            MigrationStep::Retire => {
                if job.retire_not_before_unix.is_none() {
                    let Some(deadline) = drain_deadline(&archive.snapshot, &plan) else {
                        return Outcome::Refused(MigrationError::DrainDeadlineUnknown);
                    };
                    if let Err(error) = job.restore_drain_deadline(deadline) {
                        return Outcome::Refused(error);
                    }
                }
                match job.retire(&archive.policy, &mut archive.snapshot, RETIRE_AT_UNIX) {
                    Ok(_) => {}
                    Err(error) => return Outcome::Refused(error),
                }
                // The snapshot that authorizes the removal is committed first, so
                // a crash between the two leaves bytes nothing counts — garbage a
                // later run collects — instead of a counted replica whose bytes
                // are gone.
                if let Err(error) = delete_source(archive, &plan) {
                    return Outcome::CleanupPending {
                        reason: error.to_string(),
                    };
                }
                if crash_after {
                    return Outcome::Crashed;
                }
            }
            MigrationStep::Abort => unreachable!("an aborted job returns before the loop"),
        }
        checkpoint(path, &mut journal, &job, step, true);
    }
}

/// Appends one of the job's own checkpoints, using the identifiers the state
/// machine defines so a resume folds them back into the same step.
fn checkpoint(
    path: &Path,
    journal: &mut JobJournal,
    job: &MigrationJob,
    step: MigrationStep,
    completed: bool,
) {
    let (event_id, event) = job.journal_event(step, completed);
    journal.append(path, event_id, event).unwrap();
}

/// Reads the source and writes it to the destination.
///
/// A payload already stored under the destination identifier is left alone:
/// blobs are immutable, so it is either the copy a crashed run made or something
/// that does not belong there, and the read-back in the verify step is what
/// tells those apart. A copy step gets bytes to the destination; only
/// verification makes them a replica.
fn copy<S: Store>(archive: &Archive<S>, plan: &MigrationPlan) -> StepOutcome {
    let Some(source) = source_resource(&archive.snapshot, plan) else {
        return StepOutcome::Failed {
            reason: format!("source replica {} is not in the snapshot", plan.source.0),
        };
    };
    let expected = match archive.backend(&source).get(&plan.blob) {
        Ok(bytes) => bytes,
        Err(error) => {
            return StepOutcome::Failed {
                reason: format!("source read: {error}"),
            };
        }
    };
    let mut destination = archive.backend(&plan.destination);
    match destination.put(&plan.blob, &expected) {
        Ok(()) | Err(BackendError::AlreadyExists { .. }) => {}
        Err(error) => {
            return StepOutcome::Failed {
                reason: format!("copy: {error}"),
            };
        }
    }
    match destination.sync(&plan.blob) {
        Ok(()) => StepOutcome::Completed,
        Err(error) => StepOutcome::Failed {
            reason: format!("sync: {error}"),
        },
    }
}

/// Reads the destination back and compares it with the source. This is the only
/// step that establishes the copy is the payload the source held, so it is what
/// a commit is allowed to trust.
fn verify<S: Store>(archive: &Archive<S>, plan: &MigrationPlan) -> StepOutcome {
    let Some(source) = source_resource(&archive.snapshot, plan) else {
        return StepOutcome::Failed {
            reason: format!("source replica {} is not in the snapshot", plan.source.0),
        };
    };
    let expected = match archive.backend(&source).get(&plan.blob) {
        Ok(bytes) => bytes,
        Err(error) => {
            return StepOutcome::Failed {
                reason: format!("source read: {error}"),
            };
        }
    };
    match archive
        .backend(&plan.destination)
        .verify(&plan.blob, &expected)
    {
        Ok(VerificationOutcome::Matched) => StepOutcome::Completed,
        Ok(VerificationOutcome::Mismatched) => StepOutcome::Failed {
            reason: "destination read-back differs from the source".into(),
        },
        Err(error) => StepOutcome::Failed {
            reason: format!("read-back: {error}"),
        },
    }
}

/// Removes the source payload. Deleting an absent blob succeeds, so this
/// replays whether or not an earlier run reached it.
fn delete_source<S: Store>(archive: &Archive<S>, plan: &MigrationPlan) -> Result<(), BackendError> {
    match source_resource(&archive.snapshot, plan) {
        Some(source) => archive.backend(&source).delete(&plan.blob),
        None => Ok(()),
    }
}

/// The resource a plan's source replica is recorded on. A plan names the
/// replica; the snapshot is what knows where it lives.
fn source_resource(snapshot: &StorageSnapshot, plan: &MigrationPlan) -> Option<ResourceId> {
    snapshot
        .replicas
        .iter()
        .find(|replica| replica.id == plan.source)
        .map(|replica| replica.resource.clone())
}

/// The instant the drain window ends, derived from the committed replica's own
/// verification timestamp. The journal records that a commit happened, not when
/// its window ends, and the snapshot already carries the answer — so a resumed
/// job needs no extra durable record to know when it may retire its source.
fn drain_deadline(snapshot: &StorageSnapshot, plan: &MigrationPlan) -> Option<u64> {
    snapshot
        .replicas
        .iter()
        .find(|replica| {
            replica.id == plan.destination_replica && replica.state == ReplicaState::Verified
        })
        .and_then(|replica| replica.verified_at_unix)
        .map(|verified_at| verified_at.saturating_add(plan.drain_grace_seconds))
}

/// Ends a job whose step reported a failure. The decision is journalled before
/// the uncommitted copy is removed, so a crash in between leaves bytes nothing
/// counts rather than a job that could be resumed into committing them.
fn abort<S: Store>(
    archive: &Archive<S>,
    path: &Path,
    journal: &mut JobJournal,
    job: &MigrationJob,
) -> Outcome {
    let reason = job.abort_reason.clone().unwrap_or_default();
    let (event_id, event) = job.journal_event(MigrationStep::Abort, true);
    journal.append(path, event_id, event).unwrap();
    journal
        .append(
            path,
            format!("{}:failed", job.id),
            JobEvent::Failed {
                reason: reason.clone(),
            },
        )
        .unwrap();
    let _ = archive
        .backend(&job.plan.destination)
        .delete(&job.plan.blob);
    Outcome::Aborted { reason }
}

fn replica<'a, S>(archive: &'a Archive<S>, id: &ReplicaId) -> &'a Replica {
    archive
        .snapshot
        .replicas
        .iter()
        .find(|replica| &replica.id == id)
        .unwrap_or_else(|| panic!("replica {} is not in the snapshot", id.0))
}

fn counted(replica: &Replica) -> bool {
    !matches!(
        replica.state,
        ReplicaState::Deleted | ReplicaState::DeletePending
    )
}

/// Which resources hold which payloads, so two runs can be compared by what
/// they left stored rather than by the order they stored it in.
fn holdings<S: Store>(archive: &Archive<S>) -> Vec<String> {
    archive
        .nodes
        .iter()
        .flat_map(|(id, node)| {
            node.store
                .backend()
                .list()
                .unwrap()
                .into_iter()
                .map(|stored| format!("{}/{}", id.0, stored.blob.0))
        })
        .collect()
}

/// Payloads a resource holds that no counted replica explains: garbage an
/// interrupted run left behind, which costs nothing but should not survive the
/// run that follows it.
fn orphans<S: Store>(archive: &Archive<S>) -> Vec<String> {
    let mut found = Vec::new();
    for (id, node) in &archive.nodes {
        for stored in node.store.backend().list().unwrap() {
            let explained = archive.snapshot.replicas.iter().any(|replica| {
                &replica.resource == id && replica.blob == stored.blob && counted(replica)
            });
            if !explained {
                found.push(format!("{}/{}", id.0, stored.blob.0));
            }
        }
    }
    found
}

/// What every interruption must leave true: the payload is still readable
/// somewhere, every replica the snapshot counts has its bytes, and the
/// durability minimum still holds.
fn assert_no_data_loss<S: Store>(archive: &Archive<S>, context: &str) {
    let blob = blob_id();
    assert!(
        archive
            .nodes
            .values()
            .any(|node| node.store.backend().get(&blob).as_deref() == Ok(PAYLOAD)),
        "{context}: the payload must be readable from at least one resource"
    );
    for replica in &archive.snapshot.replicas {
        if !counted(replica) {
            continue;
        }
        assert_eq!(
            archive
                .backend(&replica.resource)
                .get(&replica.blob)
                .as_deref(),
            Ok(PAYLOAD),
            "{context}: replica {} is counted but its bytes are not readable",
            replica.id.0
        );
    }
    let report = evaluate(&archive.policy, &archive.snapshot).unwrap();
    assert_eq!(
        report.status,
        PolicyStatus::Compliant,
        "{context}: an interrupted migration must not put the archive into deficit"
    );
}

/// No retirement the migration performed may precede its commit: if the source
/// bytes are gone, the snapshot must have stopped counting the source and the
/// destination must be committed and holding the payload.
fn assert_retirement_follows_commit<S: Store>(archive: &Archive<S>, context: &str) {
    let plan = plan();
    let source = replica(archive, &plan.source);
    if archive.backend(&source.resource).get(&plan.blob).is_ok() {
        return;
    }
    assert!(
        !counted(source),
        "{context}: the source's bytes are gone while the snapshot still counts {}",
        source.id.0
    );
    let destination = replica(archive, &plan.destination_replica);
    assert_eq!(
        destination.state,
        ReplicaState::Verified,
        "{context}: a retired source requires a committed destination"
    );
    assert_eq!(
        archive
            .backend(&plan.destination)
            .get(&plan.blob)
            .as_deref(),
        Ok(PAYLOAD),
        "{context}: the committed destination must hold the payload"
    );
}

fn remove(path: &Path) {
    let _ = fs::remove_file(path);
}

#[test]
fn an_uninterrupted_migration_moves_the_bytes_and_retires_the_source() {
    let mut archive = archive();
    let path = journal_path("uninterrupted");
    let plan = plan();

    assert_eq!(run(&mut archive, &path, JOB_ID, None), Outcome::Retired);

    let source = source_resource(&archive.snapshot, &plan).unwrap();
    assert_eq!(
        archive
            .backend(&plan.destination)
            .get(&plan.blob)
            .as_deref(),
        Ok(PAYLOAD)
    );
    assert_eq!(
        archive.backend(&source).get(&plan.blob),
        Err(BackendError::NotFound {
            blob: plan.blob.clone()
        }),
        "the source payload is removed once the retirement is committed"
    );
    assert_eq!(
        holdings(&archive),
        vec!["three/object-1".to_owned(), "two/object-1".to_owned()]
    );
    assert!(orphans(&archive).is_empty());

    assert_eq!(replica(&archive, &plan.source).state, ReplicaState::Deleted);
    let destination = replica(&archive, &plan.destination_replica);
    assert_eq!(destination.state, ReplicaState::Verified);
    assert_eq!(destination.verified_at_unix, Some(COMMITTED_AT_UNIX));
    let report = evaluate(&archive.policy, &archive.snapshot).unwrap();
    assert_eq!(report.verified_replica_count, 2);
    assert_eq!(report.replica_deficit, 0);
    assert_eq!(report.status, PolicyStatus::Compliant);

    // Each side effect happened exactly once: one write, one read-back, one
    // removal.
    assert_eq!(
        archive.store(&plan.destination).stats(Operation::Put).calls,
        1
    );
    assert_eq!(
        archive
            .store(&plan.destination)
            .stats(Operation::Verify)
            .calls,
        1
    );
    assert_eq!(archive.store(&source).stats(Operation::Delete).calls, 1);

    let journal = JobJournal::open(&path).unwrap();
    assert_eq!(
        journal.records().last().map(|record| &record.event),
        Some(&JobEvent::Finished)
    );
    assert_eq!(
        journal.records().len(),
        10,
        "started, four steps journalled begin and complete, finished"
    );
    remove(&path);
}

/// The interruption argument, stated once: stop a run at each of the eight
/// points, and require that a resume reaches the archive an uninterrupted run
/// produces — the same inventory, the same payloads stored, and nothing stored
/// that no counted replica explains.
///
/// Generic over the store so the same eight claims are made over payloads in
/// memory and over payloads on a filesystem. `backend` names the store in every
/// assertion, because a failure here is a statement about one backend.
fn assert_every_crash_point_resumes<S, F>(make: F, backend: &str)
where
    S: Store,
    F: Fn(&str) -> Archive<S>,
{
    let mut reference = make("reference");
    let reference_path = journal_path(&format!("{backend}-reference"));
    assert_eq!(
        run(&mut reference, &reference_path, JOB_ID, None),
        Outcome::Retired
    );

    for crash in CRASHES {
        let context = format!("{backend}: {}", crash.label());
        let mut archive = make("crash");
        let path = journal_path(&format!("{backend}-crash"));

        assert_eq!(
            run(&mut archive, &path, JOB_ID, Some(crash)),
            Outcome::Crashed,
            "{context}: the run must stop where it was asked to"
        );
        assert_no_data_loss(&archive, &context);
        assert_retirement_follows_commit(&archive, &context);

        assert_eq!(
            run(&mut archive, &path, JOB_ID, None),
            Outcome::Retired,
            "{context}: a resumed run must finish the migration"
        );
        assert_eq!(
            archive.snapshot, reference.snapshot,
            "{context}: the resumed inventory must match the uninterrupted one"
        );
        assert_eq!(
            holdings(&archive),
            holdings(&reference),
            "{context}: the resumed stores must hold the same payloads"
        );
        assert!(
            orphans(&archive).is_empty(),
            "{context}: the resumed run left {:?} stored that nothing counts",
            orphans(&archive)
        );
        remove(&path);
    }
    remove(&reference_path);
}

#[test]
fn every_crash_point_resumes_to_the_archive_an_uninterrupted_run_produces() {
    assert_every_crash_point_resumes(|_| archive(), "simulated");
}

/// The same eight interruptions with the payloads on a filesystem, where a
/// resumed run reads back what the interrupted one actually published rather
/// than what a store in the same process still holds.
#[test]
fn every_crash_point_resumes_over_files_to_the_archive_an_uninterrupted_run_produces() {
    assert_every_crash_point_resumes(disk_archive, "local-fs");
}

#[test]
fn a_plan_the_snapshot_no_longer_supports_is_refused_before_any_write() {
    let seeded = holdings(&archive());
    let mut archive = archive();
    let path = journal_path("stale-plan");
    let plan = plan();

    // The source copy is found corrupt between planning and execution. Copying
    // it would propagate the damage to a second resource, so the run has to
    // refuse on the facts it re-reads rather than on the plan it was handed.
    let source = archive
        .snapshot
        .replicas
        .iter_mut()
        .find(|replica| replica.id == plan.source)
        .unwrap();
    source.integrity = IntegrityStatus::Corrupt;
    let before = archive.snapshot.clone();

    assert_eq!(
        run(&mut archive, &path, JOB_ID, None),
        Outcome::Refused(MigrationError::SourceNotMigratable(plan.source.clone()))
    );

    assert_eq!(archive.snapshot, before);
    assert_eq!(holdings(&archive), seeded);
    assert_eq!(
        archive.store(&plan.destination).stats(Operation::Put).calls,
        0,
        "a refused plan must not reach the destination resource"
    );
    assert_eq!(
        JobJournal::open(&path).unwrap().records().len(),
        1,
        "the journal holds the start of the job and no step it never authorized"
    );
    remove(&path);
}

#[test]
fn a_copy_that_landed_damaged_is_discarded_and_never_committed() {
    let seeded = holdings(&archive());
    let mut archive = archive();
    let path = journal_path("damaged");
    let plan = plan();
    let before = archive.snapshot.clone();

    assert_eq!(
        run(
            &mut archive,
            &path,
            JOB_ID,
            Some(Crash::After(MigrationStep::Copy))
        ),
        Outcome::Crashed
    );
    // The write was interrupted, so fewer bytes reached the destination than
    // the source held.
    archive
        .store(&plan.destination)
        .corrupt(&plan.blob, b"encrypted arch")
        .unwrap();

    match run(&mut archive, &path, JOB_ID, None) {
        Outcome::Aborted { reason } => assert!(
            reason.contains("read-back"),
            "the abort must name the failed read-back, and said {reason}"
        ),
        other => panic!("a damaged copy must abort the job, and got {other:?}"),
    }

    assert_eq!(
        archive.snapshot, before,
        "an aborted migration must not change the inventory"
    );
    assert_eq!(
        holdings(&archive),
        seeded,
        "an aborted migration must leave the stores as they were"
    );
    assert!(
        archive
            .snapshot
            .replicas
            .iter()
            .all(|replica| replica.id != plan.destination_replica),
        "a copy that failed its read-back must not be recorded as a replica"
    );
    assert_no_data_loss(&archive, "damaged copy");

    let journal = JobJournal::open(&path).unwrap();
    assert!(
        matches!(
            journal.records().last().map(|record| &record.event),
            Some(JobEvent::Failed { .. })
        ),
        "the journal must record why the job ended"
    );
    remove(&path);
}

#[test]
fn an_unavailable_destination_aborts_the_job_and_a_fresh_one_completes_after_it_returns() {
    let seeded = holdings(&archive());
    let mut archive = archive();
    let path = journal_path("outage");
    let plan = plan();
    let before = archive.snapshot.clone();
    archive
        .store(&plan.destination)
        .inject(Fault::outage(Operation::Put, "resource offline"));

    match run(&mut archive, &path, JOB_ID, None) {
        Outcome::Aborted { reason } => {
            assert_eq!(reason, "copy: backend unavailable: resource offline")
        }
        other => panic!("an unreachable destination must abort the copy, and got {other:?}"),
    }

    assert_eq!(archive.snapshot, before);
    assert_eq!(holdings(&archive), seeded, "a refused write stored nothing");
    assert_eq!(
        archive
            .store(&plan.destination)
            .stats(Operation::Put)
            .failures,
        1
    );
    assert_eq!(
        archive.store(&plan.destination).stats(Operation::Put).calls,
        0,
        "a fault rejects before the store is touched"
    );

    // The abort is terminal for that job: the journal carries the decision, so
    // restarting the same identifier cannot resurrect it into committing.
    match run(&mut archive, &path, JOB_ID, None) {
        Outcome::Aborted { .. } => {}
        other => panic!("an aborted job must stay aborted, and got {other:?}"),
    }

    // With the resource back, a new job over the same archive completes and
    // leaves exactly one copy on the destination.
    archive.store(&plan.destination).clear_faults();
    let retry = journal_path("outage-retry");
    assert_eq!(
        run(&mut archive, &retry, "migrate:retry:one:object-1", None),
        Outcome::Retired
    );
    assert_eq!(
        holdings(&archive),
        vec!["three/object-1".to_owned(), "two/object-1".to_owned()]
    );
    assert_eq!(
        evaluate(&archive.policy, &archive.snapshot)
            .unwrap()
            .verified_replica_count,
        2
    );
    assert!(orphans(&archive).is_empty());
    remove(&path);
    remove(&retry);
}

#[test]
fn a_source_that_vanishes_during_the_drain_window_still_retires() {
    let mut archive = archive();
    let path = journal_path("lost-source");
    let plan = plan();

    assert_eq!(
        run(
            &mut archive,
            &path,
            JOB_ID,
            Some(Crash::After(MigrationStep::Commit))
        ),
        Outcome::Crashed
    );
    // The resource holding the source loses the payload during the drain
    // window. The commit already made the destination a counted copy, so the
    // archive is still compliant and the retirement is still safe — the copy
    // that vanished was no longer the only one.
    let source = source_resource(&archive.snapshot, &plan).unwrap();
    archive.store(&source).lose(&plan.blob).unwrap();

    assert_eq!(run(&mut archive, &path, JOB_ID, None), Outcome::Retired);

    assert_eq!(
        archive
            .backend(&plan.destination)
            .get(&plan.blob)
            .as_deref(),
        Ok(PAYLOAD)
    );
    assert_no_data_loss(&archive, "lost source");
    assert_eq!(
        evaluate(&archive.policy, &archive.snapshot)
            .unwrap()
            .verified_replica_count,
        2
    );
    assert!(orphans(&archive).is_empty());
    assert_eq!(
        archive.store(&source).stats(Operation::Delete).calls,
        1,
        "removing a payload that is already gone must still succeed"
    );
    remove(&path);
}

#[test]
fn a_refused_source_delete_leaves_the_retirement_committed_and_converges_on_retry() {
    let mut archive = archive();
    let path = journal_path("read-only");
    let plan = plan();

    assert_eq!(
        run(
            &mut archive,
            &path,
            JOB_ID,
            Some(Crash::Before(MigrationStep::Retire))
        ),
        Outcome::Crashed
    );
    let source = source_resource(&archive.snapshot, &plan).unwrap();
    archive
        .store(&source)
        .inject(Fault::outage(Operation::Delete, "read-only mount"));

    match run(&mut archive, &path, JOB_ID, None) {
        Outcome::CleanupPending { reason } => {
            assert_eq!(reason, "backend unavailable: read-only mount")
        }
        other => panic!("a refused removal must report pending cleanup, and got {other:?}"),
    }

    // The retirement itself is committed: the snapshot stopped counting the
    // source and the policy still holds, so what remains is bytes nothing
    // counts rather than a half-finished migration.
    assert_eq!(replica(&archive, &plan.source).state, ReplicaState::Deleted);
    assert_eq!(
        evaluate(&archive.policy, &archive.snapshot)
            .unwrap()
            .verified_replica_count,
        2
    );
    assert_eq!(
        orphans(&archive),
        vec![format!("one/{BLOB}")],
        "the source payload the delete could not remove is garbage, not a replica"
    );
    let journal = JobJournal::open(&path).unwrap();
    assert!(
        !matches!(
            journal.records().last().map(|record| &record.event),
            Some(JobEvent::Finished)
        ),
        "a run that could not remove its source is not finished"
    );

    archive.store(&source).clear_faults();
    assert_eq!(run(&mut archive, &path, JOB_ID, None), Outcome::Retired);

    assert!(
        orphans(&archive).is_empty(),
        "the retry must collect what the refused delete left behind"
    );
    assert_eq!(
        holdings(&archive),
        vec!["three/object-1".to_owned(), "two/object-1".to_owned()]
    );
    assert_eq!(archive.store(&source).stats(Operation::Delete).failures, 1);
    assert_eq!(archive.store(&source).stats(Operation::Delete).calls, 1);
    let journal = JobJournal::open(&path).unwrap();
    assert_eq!(
        journal.records().last().map(|record| &record.event),
        Some(&JobEvent::Finished)
    );
    remove(&path);
}

#[test]
fn a_resumed_drain_derives_its_deadline_from_the_committed_replica() {
    let mut archive = archive();
    let path = journal_path("deadline");
    let plan = plan();

    assert_eq!(
        run(
            &mut archive,
            &path,
            JOB_ID,
            Some(Crash::Before(MigrationStep::Retire))
        ),
        Outcome::Crashed
    );

    let journal = JobJournal::open(&path).unwrap();
    let mut job = MigrationJob::resume(JOB_ID, plan.clone(), journal.records()).unwrap();
    assert_eq!(job.phase, MigrationPhase::Draining);
    assert_eq!(
        job.retire_not_before_unix, None,
        "the journal records that a commit happened, not when its window ends"
    );
    assert_eq!(
        job.retire(&archive.policy, &mut archive.snapshot, RETIRE_AT_UNIX),
        Err(MigrationError::DrainDeadlineUnknown)
    );

    let deadline = drain_deadline(&archive.snapshot, &plan)
        .expect("the committed replica carries the instant it was verified");
    job.restore_drain_deadline(deadline).unwrap();
    assert_eq!(
        job.retire(&archive.policy, &mut archive.snapshot, RETIRE_AT_UNIX - 1),
        Err(MigrationError::GracePeriodActive {
            retire_not_before_unix: RETIRE_AT_UNIX
        }),
        "the derived deadline must be the one the original commit set"
    );
    assert!(
        job.retire(&archive.policy, &mut archive.snapshot, RETIRE_AT_UNIX)
            .is_ok()
    );
    assert_eq!(replica(&archive, &plan.source).state, ReplicaState::Deleted);
    remove(&path);
}

#[test]
fn a_slow_resource_is_accounted_and_does_not_change_the_outcome() {
    let mut archive = archive();
    let path = journal_path("latency");
    let plan = plan();
    for node in archive.nodes.values() {
        for operation in [
            Operation::Put,
            Operation::Get,
            Operation::Verify,
            Operation::Sync,
            Operation::Delete,
        ] {
            node.store
                .set_latency(operation, Duration::from_millis(250));
        }
    }

    assert_eq!(
        run(
            &mut archive,
            &path,
            JOB_ID,
            Some(Crash::After(MigrationStep::Verify))
        ),
        Outcome::Crashed
    );
    assert_eq!(run(&mut archive, &path, JOB_ID, None), Outcome::Retired);

    let destination = archive.store(&plan.destination);
    assert_eq!(
        destination.stats(Operation::Put).accounted_latency,
        Duration::from_millis(250),
        "the payload is written once, however long the resource takes"
    );
    assert_eq!(
        destination.stats(Operation::Verify).accounted_latency,
        Duration::from_millis(500),
        "the resumed run repeats the read-back it could not prove finished"
    );
    assert!(orphans(&archive).is_empty());
    remove(&path);
}

// The scenarios only a filesystem can express. The adapter has no control plane
// to inject a fault through, so each one puts the disk into the state a real
// failure leaves — a file that is gone, a path that is no longer a file — and
// lets the job discover it on the handle it opens next.

#[test]
fn an_uninterrupted_migration_on_disk_publishes_what_a_reopened_handle_reads() {
    let mut archive = disk_archive("uninterrupted");
    let path = journal_path("disk-uninterrupted");
    let plan = plan();

    assert_eq!(run(&mut archive, &path, JOB_ID, None), Outcome::Retired);

    // `Archive::backend` opens a fresh handle on every call, so reading through
    // it is what a process restart does: it sees the published file, not a
    // buffer the interrupted process was holding.
    let source = source_resource(&archive.snapshot, &plan).unwrap();
    assert_eq!(
        archive
            .backend(&plan.destination)
            .get(&plan.blob)
            .as_deref(),
        Ok(PAYLOAD)
    );
    assert!(
        payload_path(&archive, &plan.destination).is_file(),
        "the committed copy must be a published payload, not an in-flight write"
    );
    assert_eq!(
        archive.backend(&source).get(&plan.blob),
        Err(BackendError::NotFound {
            blob: plan.blob.clone()
        }),
        "the source payload is removed once the retirement is committed"
    );
    assert_eq!(
        holdings(&archive),
        vec!["three/object-1".to_owned(), "two/object-1".to_owned()]
    );
    assert!(orphans(&archive).is_empty());
    assert_eq!(
        evaluate(&archive.policy, &archive.snapshot)
            .unwrap()
            .verified_replica_count,
        2
    );
    assert_eq!(
        JobJournal::open(&path)
            .unwrap()
            .records()
            .last()
            .map(|record| &record.event),
        Some(&JobEvent::Finished)
    );
    remove(&path);
}

#[test]
fn a_source_that_vanishes_from_disk_during_the_drain_window_still_retires() {
    let mut archive = disk_archive("lost-source");
    let path = journal_path("disk-lost-source");
    let plan = plan();

    assert_eq!(
        run(
            &mut archive,
            &path,
            JOB_ID,
            Some(Crash::After(MigrationStep::Commit))
        ),
        Outcome::Crashed
    );
    // The resource holding the source loses the file: a disk that dropped it,
    // not a delete this run performed. The commit already made the destination a
    // counted copy, so the archive is still compliant and the retirement is
    // still safe — the copy that vanished was not the only one.
    let source = source_resource(&archive.snapshot, &plan).unwrap();
    fs::remove_file(payload_path(&archive, &source)).unwrap();

    assert_eq!(run(&mut archive, &path, JOB_ID, None), Outcome::Retired);

    assert_eq!(
        archive
            .backend(&plan.destination)
            .get(&plan.blob)
            .as_deref(),
        Ok(PAYLOAD)
    );
    assert_no_data_loss(&archive, "source lost on disk");
    assert_eq!(
        evaluate(&archive.policy, &archive.snapshot)
            .unwrap()
            .verified_replica_count,
        2
    );
    assert!(orphans(&archive).is_empty());
    // Removing a payload that is already gone succeeds, which is what lets a
    // resumed cleanup replay: the adapter answers Ok rather than NotFound.
    assert_eq!(
        archive.backend(&source).get(&plan.blob),
        Err(BackendError::NotFound {
            blob: plan.blob.clone()
        })
    );
    remove(&path);
}

#[test]
fn a_source_delete_the_filesystem_refuses_leaves_the_retirement_committed_and_converges_on_retry() {
    let mut archive = disk_archive("refused-delete");
    let path = journal_path("disk-refused-delete");
    let plan = plan();

    assert_eq!(
        run(
            &mut archive,
            &path,
            JOB_ID,
            Some(Crash::Before(MigrationStep::Retire))
        ),
        Outcome::Crashed
    );
    // The retirement is authorized but its cleanup cannot run: a directory
    // holding someone else's file now occupies the payload's path, which is what
    // a read-only mount or a busy file looks like to `remove_file`. No permission
    // bit is involved, so the scenario behaves the same for root and for an
    // unprivileged user, on the runner and locally.
    let source = source_resource(&archive.snapshot, &plan).unwrap();
    let blocked = payload_path(&archive, &source);
    fs::remove_file(&blocked).unwrap();
    fs::create_dir(&blocked).unwrap();
    fs::write(blocked.join("held-open"), b"not ours to remove").unwrap();

    match run(&mut archive, &path, JOB_ID, None) {
        Outcome::CleanupPending { reason } => assert!(
            reason.contains("cannot delete the payload"),
            "a refused removal must report the operation the resource could not \
             serve, and said {reason}"
        ),
        other => panic!("a refused removal must report pending cleanup, and got {other:?}"),
    }

    // The retirement itself is committed: the snapshot stopped counting the
    // source and the durability minimum still holds. What is left at the source
    // is not a replica and not an orphan the inventory can see — a directory
    // wearing a payload's name is not a stored blob, so no read path reports it.
    assert_eq!(replica(&archive, &plan.source).state, ReplicaState::Deleted);
    assert_eq!(
        evaluate(&archive.policy, &archive.snapshot)
            .unwrap()
            .verified_replica_count,
        2
    );
    assert_no_data_loss(&archive, "refused source delete");
    assert!(
        orphans(&archive).is_empty(),
        "the obstruction is inert, and the inventory reported {:?}",
        orphans(&archive)
    );
    assert!(
        !matches!(
            JobJournal::open(&path)
                .unwrap()
                .records()
                .last()
                .map(|record| &record.event),
            Some(JobEvent::Finished)
        ),
        "a run that could not remove its source is not finished"
    );

    // With the path clearable again the retry collects it and the job finishes.
    fs::remove_dir_all(&blocked).unwrap();
    assert_eq!(run(&mut archive, &path, JOB_ID, None), Outcome::Retired);

    assert!(orphans(&archive).is_empty());
    assert_eq!(
        holdings(&archive),
        vec!["three/object-1".to_owned(), "two/object-1".to_owned()]
    );
    assert_eq!(
        JobJournal::open(&path)
            .unwrap()
            .records()
            .last()
            .map(|record| &record.event),
        Some(&JobEvent::Finished)
    );
    remove(&path);
}
