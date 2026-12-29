//! Runs the replication worker over both backends the repo ships, and over the
//! states an interrupted pass leaves behind.
//!
//! What these tests hold the worker to is narrow and absolute: a pass may only
//! add a copy the policy is owed, it may only add one it has read back and
//! matched, it may never lower the verified replica count, and a copy a pass
//! started and lost is finished by a later pass exactly once. Where a claim is
//! about the bytes rather than about the ledger, it is checked against the store,
//! because a replica record the payload does not support is the failure these
//! tests exist to catch.
//!
//! The crash scenarios write the journal a killed process would have written and
//! leave the payloads its side effects produced, then hand the archive to a fresh
//! pass: `JobJournal::append` syncs every record, so an interruption really does
//! leave a prefix of the records a completed pass would have written. The clock is
//! a constant and no scenario draws a random number, so every one is reproducible
//! run for run.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use local_fs::LocalFsBackend;
use replication_worker::{
    JobOutcome, Refusal, STARTED_EVENT, Stores, Worker, WorkerReport, begin_event,
    destination_replica, done_event, job_id,
};
use simulated::{Fault, Operation, SimulatedBackend, SimulatedStore};
use storage_backend::{BlobBackend, VerificationOutcome};
use storage_model::{
    AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
    ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
    StorageSnapshot, VerificationStatus,
};
use storage_policy::{PolicyStatus, StoragePolicy, evaluate};
use storage_replication::{BlobPlacement, ReplicationJob, ReplicationLimits};
use storage_scheduler::{ExecutionLimits, ExecutionState, JobEvent, JobJournal};

const PAYLOAD: &[u8] = b"encrypted archive object";
const BLOB: &str = "object-1";
/// The instant every pass reports acting at. Fixed, so a resumed pass commits at
/// the timestamp the interrupted one would have used.
const NOW: u64 = 1_700_000_000;

/// Where a resource keeps its payloads: the simulated store holds them in memory
/// behind a fault control plane, the filesystem holds them as files a reopened
/// handle really has to read back.
trait Store {
    type Backend: BlobBackend;

    fn backend(&self) -> Self::Backend;
}

impl Store for SimulatedStore {
    type Backend = SimulatedBackend;

    fn backend(&self) -> SimulatedBackend {
        self.open()
    }
}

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

/// Every resource of a scenario and the store behind it. Kept apart from the
/// snapshot because a pass reads payloads while it updates replica facts.
struct Cluster<S>(BTreeMap<ResourceId, S>);

impl<S: Store> Cluster<S> {
    fn store(&self, resource: &ResourceId) -> &S {
        &self.0[resource]
    }
}

impl<S: Store> Stores for Cluster<S> {
    type Backend = S::Backend;

    fn backend(&self, resource: &ResourceId) -> S::Backend {
        self.0[resource].backend()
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

/// Three online warm resources, one per site, each able to hold the payload many
/// times over.
fn three_sites() -> Vec<StorageResource> {
    [("one", "north"), ("three", "east"), ("two", "south")]
        .into_iter()
        .map(|(id, site)| StorageResource {
            id: resource_id(id),
            class: StorageClass::Warm,
            health: ResourceHealth::Online,
            capacity_bytes: Some(4096),
            used_bytes: Some(0),
            domains: BTreeSet::from([FailureDomain {
                kind: FailureDomainKind::Site,
                value: site.into(),
            }]),
            capabilities: BTreeSet::new(),
        })
        .collect()
}

fn empty_snapshot() -> StorageSnapshot {
    StorageSnapshot {
        resources: three_sites(),
        replicas: Vec::new(),
    }
}

/// Two verified copies, each on its own site.
fn policy() -> StoragePolicy {
    StoragePolicy {
        minimum_verified_replicas: 2,
        required_domain_kinds: vec![FailureDomainKind::Site],
        allowed_classes: None,
    }
}

fn replication() -> ReplicationLimits {
    ReplicationLimits {
        max_concurrent_jobs: 4,
        max_bytes_per_plan: 4096,
    }
}

fn execution() -> ExecutionLimits {
    ExecutionLimits {
        max_concurrent_operations: 4,
        max_concurrent_per_resource: 2,
        operation_budget: 8,
        minimum_residence_seconds: 0,
        paused: false,
    }
}

/// The blob the scenarios replicate, offered at all three resources. Placement
/// owns that offering; the worker only decides how to execute what the plan
/// selects from it.
fn placements() -> Vec<BlobPlacement> {
    vec![BlobPlacement {
        blob: blob_id(),
        size_bytes: PAYLOAD.len() as u64,
        targets: vec![resource_id("one"), resource_id("two"), resource_id("three")],
    }]
}

/// One unrestricted pass.
fn run<S: Store>(
    cluster: &Cluster<S>,
    snapshot: &mut StorageSnapshot,
    path: &Path,
) -> WorkerReport {
    let policy = policy();
    let replication = replication();
    let execution = execution();
    let placements = placements();
    Worker {
        policy: &policy,
        replication: &replication,
        execution: &execution,
        placements: &placements,
    }
    .run(NOW, snapshot, cluster, path)
    .expect("a pass over a valid policy and snapshot always runs")
}

/// The copy the scenarios' plan schedules: `object-1` onto `three`, the lowest
/// identifier offered that does not already hold a counting copy. Tests name it,
/// so a claim about the archive is a claim about a specific resource rather than
/// about whichever one the plan happened to prefer.
fn planned_copy(resource: &str) -> ReplicationJob {
    ReplicationJob {
        blob: blob_id(),
        resource: resource_id(resource),
        size_bytes: PAYLOAD.len() as u64,
        reason: "1 of 2 verified replicas".to_string(),
    }
}

/// The replica a committed copy establishes, as the snapshot records it at `NOW`.
fn counted_replica(resource: &str) -> Replica {
    Replica {
        id: replica_id(&format!("{resource}:{BLOB}")),
        blob: blob_id(),
        resource: resource_id(resource),
        state: ReplicaState::Verified,
        verification: VerificationStatus::Verified,
        integrity: IntegrityStatus::Healthy,
        availability: AvailabilityStatus::Available,
        verified_at_unix: Some(NOW),
        last_existence_check_unix: Some(NOW),
        last_read_unix: Some(NOW),
        last_write_unix: Some(NOW),
        size_bytes: PAYLOAD.len() as u64,
    }
}

/// A copy that predates every pass in these scenarios.
fn seeded_replica(resource: &str) -> Replica {
    Replica {
        verified_at_unix: Some(1),
        last_existence_check_unix: Some(1),
        last_read_unix: Some(1),
        last_write_unix: Some(1),
        ..counted_replica(resource)
    }
}

/// Stores the payload on a resource and records the replica its read-back
/// established, which is the state a finished copy leaves behind.
fn seed<S: Store>(snapshot: &mut StorageSnapshot, cluster: &Cluster<S>, resource: &str) {
    let mut backend = cluster.store(&resource_id(resource)).backend();
    backend.put(&blob_id(), PAYLOAD).unwrap();
    snapshot.replicas.push(seeded_replica(resource));
}

/// What policy counts in the snapshot right now.
fn verified(snapshot: &StorageSnapshot) -> usize {
    evaluate(&policy(), snapshot)
        .unwrap()
        .verified_replica_count
}

/// Every payload a resource holds, with its length.
fn stored<S: Store>(cluster: &Cluster<S>, resource: &str) -> Vec<(String, u64)> {
    cluster
        .store(&resource_id(resource))
        .backend()
        .list()
        .unwrap()
        .into_iter()
        .map(|blob| (blob.blob.0, blob.size_bytes))
        .collect()
}

fn holds<S: Store>(cluster: &Cluster<S>, resource: &str) -> bool {
    !stored(cluster, resource).is_empty()
}

static PATH_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn unique_path(kind: &str, tag: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sequence = PATH_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("ukiyo-replication-{kind}-{tag}-{nonce}-{sequence}"))
}

fn journal_path(tag: &str) -> PathBuf {
    unique_path("journal", tag)
}

fn disk_root(tag: &str) -> PathBuf {
    unique_path("root", tag)
}

/// A journal left exactly as an interruption leaves it: opened, the copy started,
/// and either finished or not.
fn interrupted_journal(path: &Path, copy: &str, completed: bool) {
    let mut journal = JobJournal::open(path).unwrap();
    journal
        .append(path, STARTED_EVENT, JobEvent::Started)
        .expect("a fresh journal opens with a start record");
    let (event_id, event) = if completed {
        done_event(copy)
    } else {
        begin_event(copy)
    };
    journal.append(path, event_id, event).unwrap();
}

/// The operations a journal still counts as in flight, so a test can prove a pass
/// closed what it took up instead of leaving it open forever.
fn in_flight(path: &Path) -> Vec<String> {
    ExecutionState::from_journal(&JobJournal::open(path).unwrap())
        .in_flight
        .into_iter()
        .map(|operation| operation.id)
        .collect()
}

/// The archive every scenario that owes one copy starts from: `object-1` verified
/// on `one`, nothing on `two` or `three`, and one copy short.
fn owed<S: Store>(store: impl Fn(&ResourceId) -> S) -> (Cluster<S>, StorageSnapshot) {
    let nodes: BTreeMap<ResourceId, S> = three_sites()
        .into_iter()
        .map(|resource| {
            let id = resource.id.clone();
            let store = store(&id);
            (id, store)
        })
        .collect();
    let cluster = Cluster(nodes);
    let mut snapshot = empty_snapshot();
    seed(&mut snapshot, &cluster, "one");
    assert_eq!(verified(&snapshot), 1, "the scenario starts one copy short");
    (cluster, snapshot)
}

#[test]
fn a_deficit_is_closed_by_the_copy_that_reads_back_matching() {
    let (cluster, mut snapshot) = owed(|_| SimulatedStore::new());
    let path = journal_path("deficit");

    let report = run(&cluster, &mut snapshot, &path);

    assert_eq!(
        report.executed,
        vec![(
            job_id(&planned_copy("three")),
            JobOutcome::Committed {
                replica: destination_replica(&planned_copy("three")),
                verified_replica_count: 2,
            }
        )],
        "the one copy the policy was owed is the one copy the pass took up"
    );
    assert_eq!(
        snapshot.replicas,
        vec![seeded_replica("one"), counted_replica("three")],
        "the commit added the counted copy and rewrote nothing else"
    );
    assert_eq!(
        stored(&cluster, "three"),
        vec![(BLOB.to_string(), PAYLOAD.len() as u64)],
        "the replica the ledger records is a payload the resource actually holds"
    );
    assert_eq!(verified(&snapshot), 2);
    assert!(report.satisfied, "nothing is left owed after the pass");
    assert!(report.deferred.is_empty());
    assert!(report.unschedulable.is_empty());
    assert_eq!(report.committed(), 1);
    assert_eq!(report.refused(), 0);
    assert_eq!(
        report.evaluated.status,
        PolicyStatus::Compliant,
        "policy agrees the archive met its requirement"
    );
    assert!(
        in_flight(&path).is_empty(),
        "a finished pass leaves no operation holding a slot open"
    );
}

#[test]
fn a_second_pass_over_a_converged_archive_starts_nothing() {
    let (cluster, mut snapshot) = owed(|_| SimulatedStore::new());
    let path = journal_path("repeat");
    run(&cluster, &mut snapshot, &path);

    let report = run(&cluster, &mut snapshot, &path);

    assert!(report.executed.is_empty());
    assert!(report.deferred.is_empty());
    assert_eq!(report.converged, vec![blob_id()]);
    assert_eq!(verified(&snapshot), 2, "a repeat pass adds no second copy");
    assert_eq!(stored(&cluster, "three").len(), 1);
    assert!(report.satisfied);
}

#[test]
fn a_refused_write_leaves_the_count_and_owes_the_copy_to_the_next_pass() {
    let (cluster, mut snapshot) = owed(|_| SimulatedStore::new());
    let path = journal_path("refused-write");
    cluster
        .store(&resource_id("three"))
        .inject(Fault::outage(Operation::Put, "read-only"));

    let report = run(&cluster, &mut snapshot, &path);

    assert_eq!(report.executed.len(), 1);
    assert_eq!(report.executed[0].0, job_id(&planned_copy("three")));
    assert!(
        matches!(
            report.executed[0].1,
            JobOutcome::Refused {
                reason: Refusal::DestinationUnwritable { .. }
            }
        ),
        "a destination that refuses the write is reported, not retried forever"
    );
    assert_eq!(
        verified(&snapshot),
        1,
        "a refusal cannot lose a copy it has"
    );
    assert!(!holds(&cluster, "three"));
    assert!(!report.satisfied);
    assert_eq!(report.refused(), 1);
    assert!(
        in_flight(&path).is_empty(),
        "a refusal closes its operation instead of blocking later passes"
    );

    cluster.store(&resource_id("three")).clear_faults();
    let report = run(&cluster, &mut snapshot, &path);

    assert_eq!(verified(&snapshot), 2);
    assert!(
        report.satisfied,
        "the copy was owed all along, not cancelled"
    );
}

#[test]
fn faults_on_every_target_never_cost_a_counted_copy() {
    let (cluster, mut snapshot) = owed(|_| SimulatedStore::new());
    let path = journal_path("all-faults");
    for resource in ["two", "three"] {
        cluster
            .store(&resource_id(resource))
            .inject(Fault::outage(Operation::Put, "offline"));
    }

    for pass in 1..=3 {
        let before = verified(&snapshot);
        let report = run(&cluster, &mut snapshot, &path);
        assert_eq!(
            verified(&snapshot),
            before,
            "pass {pass} neither added nor lost a counted copy"
        );
        assert_eq!(report.refused(), report.executed.len());
        assert_eq!(report.committed(), 0);
        assert_eq!(snapshot.replicas, vec![seeded_replica("one")]);
        assert!(!report.satisfied);
    }
}

#[test]
fn a_mismatched_destination_is_discarded_so_a_later_pass_can_copy_it() {
    fn scenario<S: Store>(cluster: &Cluster<S>, snapshot: &mut StorageSnapshot, path: &Path) {
        let mut foreign = cluster.store(&resource_id("three")).backend();
        foreign.put(&blob_id(), b"someone else's payload").unwrap();
        drop(foreign);

        let report = run(cluster, snapshot, path);
        assert_eq!(report.executed[0].0, job_id(&planned_copy("three")));
        assert!(
            matches!(
                report.executed[0].1,
                JobOutcome::Refused {
                    reason: Refusal::ReadBackRejected { .. }
                }
            ),
            "bytes that do not match the source are not a verified replica"
        );
        assert_eq!(verified(snapshot), 1);
        assert!(
            !holds(cluster, "three"),
            "a rejected copy is bytes no record points at, and they are removed"
        );

        let report = run(cluster, snapshot, path);
        assert_eq!(
            report.executed.len(),
            1,
            "the pass after the discard is able to write the copy again"
        );
        assert!(matches!(report.executed[0].1, JobOutcome::Committed { .. }));
        assert_eq!(verified(snapshot), 2);
        assert_eq!(
            stored(cluster, "three"),
            vec![(BLOB.to_string(), PAYLOAD.len() as u64)],
            "the payload that counts is the source's bytes"
        );
        assert_eq!(
            cluster
                .store(&resource_id("three"))
                .backend()
                .verify(&blob_id(), PAYLOAD)
                .unwrap(),
            VerificationOutcome::Matched
        );
        assert!(report.satisfied);
    }

    let (cluster, mut snapshot) = owed(|_| SimulatedStore::new());
    scenario(&cluster, &mut snapshot, &journal_path("mismatch-simulated"));

    let (cluster, mut snapshot) = owed(|id| DiskStore::new(&format!("mismatch-{}", id.0)));
    scenario(&cluster, &mut snapshot, &journal_path("mismatch-disk"));
}

#[test]
fn an_untrusted_copy_is_never_a_source() {
    fn scenario<S: Store>(cluster: &Cluster<S>, snapshot: &mut StorageSnapshot, path: &Path) {
        snapshot.replicas[0].integrity = IntegrityStatus::Corrupt;

        let report = run(cluster, snapshot, path);

        assert_eq!(
            report.executed.len(),
            2,
            "the archive is two copies short, and every copy it was owed was taken up"
        );
        assert!(
            report.executed.iter().all(|(_, outcome)| matches!(
                outcome,
                JobOutcome::Refused {
                    reason: Refusal::NoTrustedSource { blob }
                } if blob == &blob_id()
            )),
            "corruption is a separate fact from existence, so there is nothing to copy"
        );
        assert_eq!(verified(snapshot), 0, "a corrupt copy counts as nothing");
        assert_eq!(snapshot.replicas.len(), 1, "and the pass added none");
        for resource in ["two", "three"] {
            assert!(
                !holds(cluster, resource),
                "{resource} was not written from a copy the archive does not trust"
            );
        }
        assert!(!report.satisfied);
    }

    let (cluster, mut snapshot) = owed(|_| SimulatedStore::new());
    scenario(
        &cluster,
        &mut snapshot,
        &journal_path("untrusted-simulated"),
    );

    let (cluster, mut snapshot) = owed(|id| DiskStore::new(&format!("untrusted-{}", id.0)));
    scenario(&cluster, &mut snapshot, &journal_path("untrusted-disk"));
}

#[test]
fn an_unreadable_source_moves_to_the_next_trusted_copy() {
    let nodes: BTreeMap<ResourceId, SimulatedStore> = three_sites()
        .into_iter()
        .map(|resource| {
            let id = resource.id.clone();
            (id, SimulatedStore::new())
        })
        .collect();
    let cluster = Cluster(nodes);
    let mut snapshot = empty_snapshot();
    seed(&mut snapshot, &cluster, "one");
    seed(&mut snapshot, &cluster, "two");
    let policy = StoragePolicy {
        minimum_verified_replicas: 3,
        required_domain_kinds: vec![FailureDomainKind::Site],
        allowed_classes: None,
    };
    cluster
        .store(&resource_id("one"))
        .inject(Fault::outage(Operation::Get, "unreachable"));
    let replication = replication();
    let execution = execution();
    let placements = placements();
    let path = journal_path("source-fallback");

    let report = Worker {
        policy: &policy,
        replication: &replication,
        execution: &execution,
        placements: &placements,
    }
    .run(NOW, &mut snapshot, &cluster, &path)
    .unwrap();

    assert!(matches!(report.executed[0].1, JobOutcome::Committed { .. }));
    assert_eq!(verified(&snapshot), 3);
    assert_eq!(
        cluster
            .store(&resource_id("one"))
            .stats(Operation::Get)
            .failures,
        1,
        "the first source was tried and refused"
    );
    assert_eq!(
        cluster
            .store(&resource_id("two"))
            .stats(Operation::Get)
            .calls,
        1,
        "the copy that counts was read from the source that answered"
    );
    assert_eq!(
        stored(&cluster, "one"),
        vec![(BLOB.to_string(), PAYLOAD.len() as u64)],
        "a source that refused a read keeps its payload"
    );
}

#[test]
fn a_truncated_source_moves_to_the_next_trusted_copy() {
    let nodes: BTreeMap<ResourceId, SimulatedStore> = three_sites()
        .into_iter()
        .map(|resource| {
            let id = resource.id.clone();
            (id, SimulatedStore::new())
        })
        .collect();
    let cluster = Cluster(nodes);
    let mut snapshot = empty_snapshot();
    seed(&mut snapshot, &cluster, "one");
    seed(&mut snapshot, &cluster, "two");
    let policy = StoragePolicy {
        minimum_verified_replicas: 3,
        required_domain_kinds: vec![FailureDomainKind::Site],
        allowed_classes: None,
    };
    cluster
        .store(&resource_id("one"))
        .corrupt(&blob_id(), &PAYLOAD[..PAYLOAD.len() - 4])
        .expect("the first source holds the payload the pass will read");
    let replication = replication();
    let execution = execution();
    let placements = placements();
    let path = journal_path("source-truncated");

    let report = Worker {
        policy: &policy,
        replication: &replication,
        execution: &execution,
        placements: &placements,
    }
    .run(NOW, &mut snapshot, &cluster, &path)
    .unwrap();

    assert!(matches!(report.executed[0].1, JobOutcome::Committed { .. }));
    assert_eq!(verified(&snapshot), 3);
    assert_eq!(
        cluster
            .store(&resource_id("two"))
            .stats(Operation::Get)
            .calls,
        1,
        "the copy that counts was read from the source holding the planned length"
    );
    assert_eq!(
        stored(&cluster, "one"),
        vec![(BLOB.to_string(), (PAYLOAD.len() - 4) as u64)],
        "the damaged source keeps its bytes; they were read, not rewritten"
    );
}

#[test]
fn a_refusal_names_the_source_whose_length_disagreed() {
    let nodes: BTreeMap<ResourceId, SimulatedStore> = three_sites()
        .into_iter()
        .map(|resource| {
            let id = resource.id.clone();
            (id, SimulatedStore::new())
        })
        .collect();
    let cluster = Cluster(nodes);
    let mut snapshot = empty_snapshot();
    seed(&mut snapshot, &cluster, "one");
    seed(&mut snapshot, &cluster, "two");
    let policy = StoragePolicy {
        minimum_verified_replicas: 3,
        required_domain_kinds: vec![FailureDomainKind::Site],
        allowed_classes: None,
    };
    for resource in ["one", "two"] {
        cluster
            .store(&resource_id(resource))
            .corrupt(&blob_id(), &PAYLOAD[..PAYLOAD.len() - 4])
            .expect("every source holds a payload the pass will read");
    }
    let replication = replication();
    let execution = execution();
    let placements = placements();
    let path = journal_path("source-truncated-everywhere");

    let report = Worker {
        policy: &policy,
        replication: &replication,
        execution: &execution,
        placements: &placements,
    }
    .run(NOW, &mut snapshot, &cluster, &path)
    .unwrap();

    assert_eq!(
        report.executed[0].1,
        JobOutcome::Refused {
            reason: Refusal::SourceSizeDisagrees {
                blob: blob_id(),
                source: resource_id("one"),
                planned_bytes: PAYLOAD.len() as u64,
                read_bytes: (PAYLOAD.len() - 4) as u64,
            }
        },
        "the refusal names the first source that disagreed, so the operator can find it"
    );
    assert_eq!(verified(&snapshot), 2, "no copy was recorded");
    assert!(
        !holds(&cluster, "three"),
        "a pass that could not read the planned bytes wrote nothing"
    );
}

#[test]
fn a_limit_holds_a_copy_back_without_cancelling_it() {
    let (cluster, mut snapshot) = owed(|_| SimulatedStore::new());
    let path = journal_path("paused");
    let policy = policy();
    let replication = replication();
    let placements = placements();
    let paused = Worker {
        policy: &policy,
        replication: &replication,
        execution: &ExecutionLimits {
            paused: true,
            ..execution()
        },
        placements: &placements,
    };

    let report = paused.run(NOW, &mut snapshot, &cluster, &path).unwrap();
    assert!(report.executed.is_empty());
    assert_eq!(
        report.deferred,
        vec![(
            job_id(&planned_copy("three")),
            "the worker is paused".to_string()
        )],
        "the copy the policy owes is reported as held back, not as done"
    );
    assert_eq!(verified(&snapshot), 1);
    assert!(!report.satisfied);

    let report = run(&cluster, &mut snapshot, &path);
    assert_eq!(
        verified(&snapshot),
        2,
        "the next pass runs what was held back"
    );
    assert!(report.satisfied);
}

#[test]
fn an_exhausted_budget_defers_a_copy_and_owes_it_still() {
    let (cluster, mut snapshot) = owed(|_| SimulatedStore::new());
    let path = journal_path("budget");
    let policy = policy();
    let replication = replication();
    let placements = placements();
    let starved = Worker {
        policy: &policy,
        replication: &replication,
        execution: &ExecutionLimits {
            operation_budget: 0,
            ..execution()
        },
        placements: &placements,
    };

    let report = starved.run(NOW, &mut snapshot, &cluster, &path).unwrap();
    assert!(report.executed.is_empty());
    assert_eq!(
        report.deferred,
        vec![(
            job_id(&planned_copy("three")),
            "operation budget of 0 exhausted".to_string()
        )]
    );
    assert!(in_flight(&path).is_empty(), "nothing was started");
    assert!(!holds(&cluster, "three"));

    let report = run(&cluster, &mut snapshot, &path);
    assert_eq!(verified(&snapshot), 2);
    assert_eq!(report.committed(), 1);
}

#[test]
fn a_copy_interrupted_before_it_wrote_anything_is_repeated() {
    fn scenario<S: Store>(cluster: &Cluster<S>, snapshot: &mut StorageSnapshot, path: &Path) {
        let copy = job_id(&planned_copy("three"));
        interrupted_journal(path, &copy, false);

        let report = run(cluster, snapshot, path);

        assert_eq!(
            report.executed,
            vec![(
                copy.clone(),
                JobOutcome::Committed {
                    replica: destination_replica(&planned_copy("three")),
                    verified_replica_count: 2,
                }
            )],
            "the pass resumed the copy its journal could not prove finished"
        );
        assert_eq!(verified(snapshot), 2);
        assert_eq!(
            stored(cluster, "three"),
            vec![(BLOB.to_string(), PAYLOAD.len() as u64)]
        );
        assert!(in_flight(path).is_empty());
        assert!(report.satisfied);
    }

    let (cluster, mut snapshot) = owed(|_| SimulatedStore::new());
    scenario(
        &cluster,
        &mut snapshot,
        &journal_path("crash-nothing-simulated"),
    );

    let (cluster, mut snapshot) = owed(|id| DiskStore::new(&format!("crash-nothing-{}", id.0)));
    scenario(&cluster, &mut snapshot, &journal_path("crash-nothing-disk"));
}

#[test]
fn a_copy_interrupted_after_the_payload_landed_adds_no_second_copy() {
    fn scenario<S: Store>(cluster: &Cluster<S>, snapshot: &mut StorageSnapshot, path: &Path) {
        let copy = job_id(&planned_copy("three"));
        let mut written = cluster.store(&resource_id("three")).backend();
        written.put(&blob_id(), PAYLOAD).unwrap();
        drop(written);
        interrupted_journal(path, &copy, false);

        let report = run(cluster, snapshot, path);

        assert_eq!(
            report.executed,
            vec![(
                copy.clone(),
                JobOutcome::Committed {
                    replica: destination_replica(&planned_copy("three")),
                    verified_replica_count: 2,
                }
            )],
            "the payload already there is the copy, not an obstacle to it"
        );
        assert_eq!(verified(snapshot), 2);
        assert_eq!(
            snapshot
                .replicas
                .iter()
                .filter(|replica| replica.resource == resource_id("three"))
                .count(),
            1,
            "one interrupted copy is one replica, however many passes finish it"
        );
        assert_eq!(
            stored(cluster, "three"),
            vec![(BLOB.to_string(), PAYLOAD.len() as u64)],
            "the payload the interrupted pass wrote was neither rewritten nor doubled"
        );
        assert_eq!(
            snapshot.replicas,
            vec![seeded_replica("one"), counted_replica("three")]
        );
        assert!(report.satisfied);
    }

    let (cluster, mut snapshot) = owed(|_| SimulatedStore::new());
    scenario(
        &cluster,
        &mut snapshot,
        &journal_path("crash-written-simulated"),
    );

    let (cluster, mut snapshot) = owed(|id| DiskStore::new(&format!("crash-written-{}", id.0)));
    scenario(&cluster, &mut snapshot, &journal_path("crash-written-disk"));
}

#[test]
fn a_copy_the_archive_outgrew_is_closed_without_touching_its_bytes() {
    let (cluster, mut snapshot) = owed(|_| SimulatedStore::new());
    let path = journal_path("outgrown");
    // The copy landed and counted while the pass was alive, and the process died
    // before it could record that it had finished.
    seed(&mut snapshot, &cluster, "three");
    let copy = job_id(&planned_copy("three"));
    interrupted_journal(&path, &copy, false);
    let bytes = stored(&cluster, "three");
    let replicas = snapshot.replicas.clone();

    let report = run(&cluster, &mut snapshot, &path);

    assert_eq!(
        report.executed,
        vec![(
            copy.clone(),
            JobOutcome::Abandoned {
                reason: "the plan no longer asks for this copy".to_string()
            }
        )],
        "a copy the plan no longer wants is closed, not run again"
    );
    assert_eq!(verified(&snapshot), 2);
    assert_eq!(
        stored(&cluster, "three"),
        bytes,
        "the payload a counted replica depends on was left where it is"
    );
    assert_eq!(snapshot.replicas, replicas);
    assert!(
        in_flight(&path).is_empty(),
        "the abandoned copy stops holding a budget slot open"
    );
    assert!(report.satisfied);
}

#[test]
fn a_copy_is_journalled_as_started_before_its_side_effect_and_finished_after() {
    let (cluster, mut snapshot) = owed(|_| SimulatedStore::new());
    let path = journal_path("records");

    let report = run(&cluster, &mut snapshot, &path);
    let copy = report.executed[0].0.clone();
    assert_eq!(
        destination_replica(&planned_copy("three")).0,
        "three:object-1"
    );

    let records: Vec<String> = JobJournal::open(&path)
        .unwrap()
        .records()
        .iter()
        .map(|record| record.event_id.clone())
        .collect();
    assert_eq!(
        records,
        vec![
            STARTED_EVENT.to_string(),
            format!("{copy}:begin"),
            format!("{copy}:done")
        ],
        "the copy's own records bracket its side effects, and nothing else was written"
    );
}
