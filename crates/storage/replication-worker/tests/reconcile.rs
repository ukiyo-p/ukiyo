//! Runs the replication worker against storage backends, and interrupts it.
//!
//! [`ReplicationWorker`] moves no bytes: it names a source, a destination and the
//! replica a verified copy produces, and the caller performs the copy and reports
//! what it read back. These tests are that caller. Every copy is written through a
//! real backend and read back through a handle that did not write it, so a replica
//! recorded as verified is a claim about bytes that survived the round trip, not
//! about what the planner hoped for.
//!
//! Two stores carry the same scenarios. The simulated one serves payloads from
//! memory and takes faults through a control plane; [`LocalFsBackend`] writes files
//! to disk, so the payload an interrupted run published is what the resumed run
//! finds. The clock is a constant and no scenario draws a random number, so every
//! run is reproducible.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use local_fs::LocalFsBackend;
use replication_worker::{
    CopyRequest, CopySource, ReconcileStatus, Recorded, ReplicationWorker, destination_replica,
    operation_id,
};
use simulated::{Fault, Operation, SimulatedBackend, SimulatedStore};
use storage_backend::{BackendError, BlobBackend, VerificationOutcome};
use storage_model::{
    AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
    ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
    StorageSnapshot, VerificationStatus,
};
use storage_policy::{StoragePolicy, counts_toward_durability, evaluate};
use storage_replication::{BlobPlacement, CopyVerification, ReplicationLimits};
use storage_scheduler::{ExecutionLimits, JobEvent, JobJournal};

const PAYLOAD: &[u8] = b"encrypted family photo";
const WRONG: &[u8] = b"not the payload the client uploaded";
const BLOB: &str = "object-1";
/// The clock every run passes to the worker. Fixed, so a resumed run records its
/// commits at the same instants an uninterrupted one did.
const NOW: u64 = 1_700_000_000;
/// The durability target the convergence scenarios run under.
const MINIMUM: usize = 2;

/// The backend a resource serves through. A handle is opened fresh each time it is
/// asked for, because a fresh handle is what a restarted process gets.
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

/// A resource whose payloads are files under one root directory.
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

struct Node<S> {
    resource: StorageResource,
    store: S,
}

/// What outlives a process: the inventory, the replicas recorded against it, the
/// stores holding the bytes, and the journal the worker runs over.
struct Archive<S> {
    nodes: BTreeMap<ResourceId, Node<S>>,
    snapshot: StorageSnapshot,
    policy: StoragePolicy,
    replication: ReplicationLimits,
    execution: ExecutionLimits,
    journal: PathBuf,
    /// Removes the journal file when the scenario ends.
    _cleanup: Journal,
}

impl<S: Store> Archive<S> {
    fn backend(&self, resource: &ResourceId) -> S::Backend {
        self.nodes[resource].store.backend()
    }

    /// Stores the payload on a resource and records the verified replica that
    /// established it.
    fn seed(&mut self, resource: &ResourceId) {
        self.backend(resource).put(&blob_id(), PAYLOAD).unwrap();
        let replica = destination_replica(&blob_id(), resource);
        self.snapshot
            .replicas
            .push(verified_replica(&replica, resource, PAYLOAD.len() as u64));
    }

    /// Replicas the policy counts, which is what every scenario measures.
    fn counted(&self) -> usize {
        evaluate(&self.policy, &self.snapshot)
            .unwrap()
            .verified_replica_count
    }

    /// Where the counted copies sit, so a duplicate on one resource is a visible
    /// extra row rather than a bigger number.
    fn counted_places(&self) -> Vec<(BlobId, ResourceId)> {
        let mut places: Vec<(BlobId, ResourceId)> = self
            .snapshot
            .replicas
            .iter()
            .filter(|replica| {
                counts_toward_durability(replica)
                    && self
                        .nodes
                        .get(&replica.resource)
                        .is_some_and(|node| node.resource.eligible_for_durability())
            })
            .map(|replica| (replica.blob.clone(), replica.resource.clone()))
            .collect();
        places.sort();
        places
    }

    /// The three sites every scenario runs on, with the policy asking for `minimum`
    /// verified copies across them.
    fn require(&mut self, minimum: usize) {
        self.policy.minimum_verified_replicas = minimum;
    }
}

impl Archive<DiskStore> {
    /// Where a resource keeps a published payload: the local-fs adapter's documented
    /// layout.
    fn payload_path(&self, resource: &ResourceId) -> PathBuf {
        self.nodes[resource]
            .store
            .root
            .join("blobs")
            .join(format!("{BLOB}.blob"))
    }
}

fn blob_id() -> BlobId {
    BlobId(BLOB.into())
}

fn resource_id(id: &str) -> ResourceId {
    ResourceId(id.into())
}

fn site(value: &str) -> FailureDomain {
    FailureDomain {
        kind: FailureDomainKind::Site,
        value: value.into(),
    }
}

fn verified_replica(id: &ReplicaId, resource: &ResourceId, size_bytes: u64) -> Replica {
    Replica {
        id: id.clone(),
        blob: blob_id(),
        resource: resource.clone(),
        state: ReplicaState::Verified,
        verification: VerificationStatus::Verified,
        integrity: IntegrityStatus::Healthy,
        availability: AvailabilityStatus::Available,
        verified_at_unix: Some(NOW),
        last_existence_check_unix: Some(NOW),
        last_read_unix: Some(NOW),
        last_write_unix: Some(NOW),
        size_bytes,
    }
}

/// Three online warm resources, one per site. Listed out of identifier order on
/// purpose: the planner sorts them, so which copy it starts with is its rule and not
/// the order this vector happens to be in.
fn inventory() -> Vec<StorageResource> {
    [("one", "north"), ("three", "east"), ("two", "south")]
        .into_iter()
        .map(|(id, value)| StorageResource {
            id: resource_id(id),
            class: StorageClass::Warm,
            health: ResourceHealth::Online,
            capacity_bytes: Some(1024),
            used_bytes: Some(0),
            domains: BTreeSet::from([site(value)]),
            capabilities: BTreeSet::new(),
        })
        .collect()
}

fn archive<S: Store>(tag: &str, store: impl Fn(&ResourceId) -> S) -> Archive<S> {
    let nodes: BTreeMap<ResourceId, Node<S>> = inventory()
        .into_iter()
        .map(|resource| {
            let id = resource.id.clone();
            let store = store(&id);
            (id, Node { resource, store })
        })
        .collect();
    let resources: Vec<StorageResource> =
        nodes.values().map(|node| node.resource.clone()).collect();
    let journal = journal_path(tag);
    Archive {
        nodes,
        snapshot: StorageSnapshot {
            resources,
            replicas: Vec::new(),
        },
        policy: StoragePolicy {
            minimum_verified_replicas: MINIMUM,
            required_domain_kinds: vec![FailureDomainKind::Site],
            allowed_classes: None,
        },
        replication: ReplicationLimits {
            max_concurrent_jobs: 10,
            max_bytes_per_plan: u64::MAX,
        },
        execution: ExecutionLimits {
            max_concurrent_operations: 10,
            max_concurrent_per_resource: 10,
            operation_budget: 10,
            minimum_residence_seconds: 0,
            paused: false,
        },
        _cleanup: Journal(journal.clone()),
        journal,
    }
}

/// The simulated archive with `BLOB` verified on `one`, so one copy is owed.
fn simulated(tag: &str) -> Archive<SimulatedStore> {
    let mut archive: Archive<SimulatedStore> = archive(tag, |_| SimulatedStore::new());
    archive.seed(&resource_id("one"));
    archive
}

/// The same archive on a filesystem: one root directory per resource, so the
/// payloads a crash leaves behind are files.
fn disk(tag: &str) -> Archive<DiskStore> {
    let mut archive: Archive<DiskStore> =
        archive(tag, |id| DiskStore::new(&format!("{tag}-{}", id.0)));
    archive.seed(&resource_id("one"));
    archive
}

/// The two resources the blob is not on yet.
fn placements() -> Vec<BlobPlacement> {
    vec![BlobPlacement {
        blob: blob_id(),
        size_bytes: PAYLOAD.len() as u64,
        targets: vec![resource_id("two"), resource_id("three")],
    }]
}

/// The copy the planner schedules first: of the two offered resources it takes the
/// lower identifier, and `three` sorts before `two`.
fn first_target() -> ResourceId {
    resource_id("three")
}

static JOURNAL_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A journal file of its own per scenario, so one run never reads another's records.
fn journal_path(tag: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sequence = JOURNAL_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("ukiyo-worker-{tag}-{nonce}-{sequence}.log"))
}

static ROOT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A directory of its own per store, so no resource sees another's payloads.
/// [`DiskStore`] removes it on drop.
fn disk_root(tag: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sequence = ROOT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("ukiyo-worker-{tag}-{nonce}-{sequence}"))
}

/// Removes a journal file once its scenario is done with it.
struct Journal(PathBuf);

impl Drop for Journal {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// What one worker run amounts to.
struct Run {
    /// Copies the run settled, whether committed or replayed.
    settled: usize,
    /// Copies the run reported and could not record, each with why.
    withheld: Vec<(String, String)>,
    /// The lowest counted total observed at any point in the run.
    low_water: usize,
    /// What the archive owed when the run ended.
    status: ReconcileStatus,
}

impl Run {
    fn converged(&self) -> bool {
        self.status.is_converged()
    }
}

/// Performs one copy the worker handed out and reports what the destination read
/// back.
///
/// The read is through a handle the copy did not write with, so a payload the
/// destination never published cannot pass. A name the destination already holds is
/// not a failure: blobs are immutable, so an interrupted run can only have published
/// the same bytes, and the verification that follows is what proves it.
fn perform<S: Store>(archive: &mut Archive<S>, request: &CopyRequest) -> CopyVerification {
    let payload = match &request.source {
        CopySource::Verified { resource, .. } => match archive.backend(resource).get(&request.blob)
        {
            Ok(bytes) => bytes,
            Err(error) => return refused(&error),
        },
        // Nothing verified exists to read from, so the caller supplies the bytes it
        // uploaded. Reaching here is the seeding case, never a way past a corrupt
        // copy: an unverified replica is not offered as a source.
        CopySource::External => PAYLOAD.to_vec(),
    };
    let mut destination = archive.backend(&request.destination);
    if let Err(error) = destination.put(&request.blob, &payload)
        && !matches!(error, BackendError::AlreadyExists { .. })
    {
        return refused(&error);
    }
    if let Err(error) = destination.sync(&request.blob) {
        return refused(&error);
    }
    match destination.verify(&request.blob, &payload) {
        Ok(VerificationOutcome::Matched) => CopyVerification::Matched,
        Ok(VerificationOutcome::Mismatched) => CopyVerification::Rejected {
            reason: "the destination holds different bytes".to_owned(),
        },
        Err(error) => refused(&error),
    }
}

fn refused(error: &BackendError) -> CopyVerification {
    CopyVerification::Rejected {
        reason: error.to_string(),
    }
}

/// One worker lifetime: open the journal, hand out copies, perform them, and stop if
/// the run was told to stop.
///
/// `stop_after` abandons the run once that many copies have settled, which is what a
/// process death leaves: the next copy's begin checkpoint is durable, its side effect
/// may or may not have happened, and nothing the worker held in memory survives.
fn run<S: Store>(
    archive: &mut Archive<S>,
    placements: &[BlobPlacement],
    stop_after: Option<usize>,
) -> Run {
    let mut worker = ReplicationWorker::open(
        archive.policy.clone(),
        archive.replication.clone(),
        archive.execution.clone(),
        &archive.journal,
    )
    .expect("the journal must open");
    let mut low_water = archive.counted();
    let mut settled = 0;
    let mut withheld = Vec::new();

    loop {
        let requests = worker
            .poll(&mut archive.snapshot, placements, NOW)
            .expect("planning the round must succeed");
        if requests.is_empty() {
            break;
        }
        for request in requests {
            if stop_after.is_some_and(|stop| settled >= stop) {
                return Run {
                    settled,
                    withheld,
                    low_water,
                    status: worker
                        .status(&archive.snapshot, placements)
                        .expect("the policy must be evaluable"),
                };
            }
            let verification = perform(archive, &request);
            let recorded = worker
                .report(&mut archive.snapshot, &request.id, &verification, NOW)
                .expect("the worker handed this copy out, so it must take the report");
            match recorded {
                Recorded::Committed { .. } | Recorded::Replayed { .. } => settled += 1,
                Recorded::Withheld { reason } => withheld.push((request.id.clone(), reason)),
            }
            low_water = low_water.min(archive.counted());
        }
    }

    // Read the accounting after the round that had nothing left to hand out, because
    // what a plan held back is a fact about the last decision, not the one before it.
    let status = worker
        .status(&archive.snapshot, placements)
        .expect("the policy must be evaluable");

    Run {
        settled,
        withheld,
        low_water,
        status,
    }
}

/// Finishes an interrupted run the way an operator would: start another worker over
/// the same journal.
fn resume<S: Store>(archive: &mut Archive<S>, placements: &[BlobPlacement]) -> Run {
    run(archive, placements, None)
}

/// The checkpoints a run left in its journal, in the order they were written, read
/// back the way a restart reads them.
fn checkpoints(path: &Path) -> Vec<(String, bool)> {
    let journal = JobJournal::open(path).expect("the journal must replay");
    journal
        .records()
        .iter()
        .filter_map(|record| match &record.event {
            JobEvent::Checkpoint { name, completed } => Some((name.clone(), *completed)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_deficit_converges_to_the_policy_minimum() {
    let mut archive = simulated("converge");
    let before = archive.counted();
    assert_eq!(before, 1);

    let result = run(&mut archive, &placements(), None);

    assert_eq!(result.settled, 1);
    assert!(result.withheld.is_empty());
    assert!(result.converged());
    assert_eq!(result.status.deficits, Vec::new());
    assert_eq!(result.status.compliant, vec![blob_id()]);
    assert_eq!(archive.counted(), MINIMUM);
    assert_eq!(
        archive.counted_places(),
        vec![(blob_id(), resource_id("one")), (blob_id(), first_target()),]
    );
    let owed = operation_id(&blob_id(), &first_target());
    assert_eq!(
        checkpoints(&archive.journal),
        vec![(owed.clone(), false), (owed, true)],
        "a copy is journalled as started before its side effect and settled after it"
    );
}

#[test]
fn a_verified_copy_carries_integrity_and_availability_as_separate_facts() {
    let mut archive = simulated("facts");
    let destination = first_target();

    run(&mut archive, &placements(), None);

    let committed = archive
        .snapshot
        .replicas
        .iter()
        .find(|replica| replica.resource == destination)
        .expect("the copy must be recorded");
    assert_eq!(committed.id, destination_replica(&blob_id(), &destination));
    // REQ-STO-002 and REQ-STO-003: the copy counts because it was verified, and its
    // integrity and availability are their own facts, timestamped so a later scrub
    // is what re-checks them.
    assert_eq!(committed.state, ReplicaState::Verified);
    assert_eq!(committed.verification, VerificationStatus::Verified);
    assert_eq!(committed.integrity, IntegrityStatus::Healthy);
    assert_eq!(committed.size_bytes as usize, PAYLOAD.len());
    assert_eq!(committed.verified_at_unix, Some(NOW));
    assert_eq!(committed.last_existence_check_unix, Some(NOW));
    assert_eq!(
        archive.backend(&destination).get(&blob_id()).unwrap(),
        PAYLOAD
    );
}

#[test]
fn the_same_convergence_on_a_filesystem_leaves_real_payloads_behind() {
    let mut archive = disk("converge");
    let destination = first_target();

    let result = run(&mut archive, &placements(), None);

    assert!(result.converged());
    assert_eq!(archive.counted(), MINIMUM);
    assert!(archive.payload_path(&resource_id("one")).is_file());
    assert!(archive.payload_path(&destination).is_file());
    assert_eq!(
        fs::read(archive.payload_path(&destination)).unwrap(),
        PAYLOAD
    );
    // Only what the policy needed was written: the third resource is untouched.
    assert!(!archive.payload_path(&resource_id("two")).exists());
}

#[test]
fn an_outage_leaves_the_deficit_visible_and_never_lowers_the_verified_count() {
    let mut archive = simulated("outage");
    let destination = first_target();
    archive
        .nodes
        .get_mut(&destination)
        .unwrap()
        .store
        .inject(Fault::outage(Operation::Put, "read-only mount"));

    let result = run(&mut archive, &placements(), None);

    assert_eq!(result.low_water, 1);
    assert_eq!(archive.counted(), 1);
    assert_eq!(result.withheld.len(), 1);
    assert!(result.withheld[0].1.contains("read-only mount"));
    assert_eq!(result.withheld[0].0, operation_id(&blob_id(), &destination));
    let status = &result.status;
    assert!(!status.is_converged());
    assert_eq!(status.deficits, vec![(blob_id(), 1)]);
    // The copy is owed, not forgotten: it is still in flight and still counted
    // against the limits, and the requirement was not quietly lowered.
    assert_eq!(status.in_flight, vec![result.withheld[0].0.clone()]);
    assert_eq!(
        checkpoints(&archive.journal),
        vec![(result.withheld[0].0.clone(), false)],
        "a copy that was not recorded keeps its begin checkpoint unreplied"
    );

    // A later worker over the same journal repeats it and reaches what an
    // uninterrupted run would have produced.
    archive.nodes[&destination].store.clear_faults();
    let resumed = resume(&mut archive, &placements());
    assert!(resumed.converged());
    assert_eq!(archive.counted(), MINIMUM);
}

#[test]
fn a_destination_holding_other_bytes_is_never_recorded_as_verified() {
    let mut archive = simulated("mismatch");
    let destination = first_target();
    // A payload left by some earlier, unrelated write under the same blob name.
    archive
        .backend(&destination)
        .put(&blob_id(), WRONG)
        .unwrap();

    let result = run(&mut archive, &placements(), None);

    assert_eq!(result.low_water, 1);
    assert_eq!(archive.counted(), 1);
    assert_eq!(result.withheld.len(), 1);
    assert!(result.withheld[0].1.contains("different bytes"));
    assert_eq!(
        archive.backend(&destination).get(&blob_id()).unwrap(),
        WRONG,
        "a withheld copy must not overwrite what the destination holds"
    );
    assert!(!result.converged());
}

#[test]
fn a_corrupt_copy_is_never_read_as_a_source() {
    let mut archive: Archive<SimulatedStore> = archive("corrupt-source", |_| SimulatedStore::new());
    // The only copy of the blob is corrupt and failed verification, so the policy
    // counts nothing and the worker has no verified source to read from.
    let source = resource_id("one");
    archive.backend(&source).put(&blob_id(), WRONG).unwrap();
    let mut corrupt = verified_replica(
        &destination_replica(&blob_id(), &source),
        &source,
        PAYLOAD.len() as u64,
    );
    corrupt.integrity = IntegrityStatus::Corrupt;
    corrupt.verification = VerificationStatus::Failed;
    archive.snapshot.replicas.push(corrupt);
    assert_eq!(archive.counted(), 0);

    let result = run(&mut archive, &placements(), None);

    assert!(result.converged());
    assert_eq!(archive.counted(), MINIMUM);
    // What landed is the client's payload, not the bytes the corrupt copy held.
    for resource in ["three", "two"] {
        assert_eq!(
            archive
                .backend(&resource_id(resource))
                .get(&blob_id())
                .unwrap(),
            PAYLOAD,
            "{resource} must hold the payload the client uploaded"
        );
    }
}

#[test]
fn a_requirement_no_resource_meets_is_named_instead_of_dropped() {
    let mut archive = simulated("unsatisfiable");
    // The archive has sites and nothing else, so requiring a provider spread cannot
    // be met by any copy — and must not be met by quietly forgetting it.
    archive.policy.required_domain_kinds =
        vec![FailureDomainKind::Site, FailureDomainKind::Provider];

    let result = run(&mut archive, &placements(), None);

    assert_eq!(result.settled, 0);
    assert_eq!(archive.counted(), 1);
    assert!(result.withheld.is_empty());
    assert_eq!(result.status.deficits, vec![(blob_id(), 1)]);
    assert!(!result.converged());
    assert_eq!(result.status.unschedulable.len(), 1);
    assert!(
        result.status.unschedulable[0]
            .1
            .contains("required failure-domain kind Provider is absent"),
        "the unmet requirement must be named: {:?}",
        result.status.unschedulable
    );
}

#[test]
fn every_crash_point_leaves_the_archive_the_uninterrupted_run_would_produce() {
    // Two copies are owed, so a run can be cut off before the first, between the two,
    // or after both.
    for stop in 0..=2 {
        let mut archive = disk(&format!("disk-crash-{stop}"));
        archive.require(3);
        assert_recoverable(&mut archive, stop, "on a filesystem");

        let mut archive = simulated(&format!("sim-crash-{stop}"));
        archive.require(3);
        assert_recoverable(&mut archive, stop, "on a simulated store");
    }
}

/// Cuts a run after `stop` settled copies, finishes it with a new worker over the
/// same journal, and requires the archive an uninterrupted run produces.
fn assert_recoverable<S: Store>(archive: &mut Archive<S>, stop: usize, where_as: &str) {
    let stopped = run(archive, &placements(), Some(stop));
    if stop < 2 {
        assert!(
            !stopped.converged(),
            "a run {where_as} cut off after {stop} settled copies cannot report itself finished: {:?}",
            stopped.status
        );
    }

    let resumed = resume(archive, &placements());
    assert!(
        resumed.converged(),
        "a run {where_as} cut off after {stop} settled copies must still converge: {:?}",
        resumed.status
    );
    assert_eq!(archive.counted(), 3, "a run {where_as} cut off at {stop}");
    // No duplicated or lost replicas: exactly one counting copy per resource, on the
    // resources the policy needs.
    assert_eq!(
        archive.counted_places(),
        vec![
            (blob_id(), resource_id("one")),
            (blob_id(), resource_id("three")),
            (blob_id(), resource_id("two")),
        ],
        "a run {where_as}"
    );
}

#[test]
fn a_copy_whose_bytes_landed_but_was_never_committed_is_not_recorded_twice() {
    let mut archive = simulated("replay");
    let destination = first_target();
    let id = operation_id(&blob_id(), &destination);

    // A run that died before performing the copy: its begin checkpoint is durable and
    // nothing else is.
    let stopped = run(&mut archive, &placements(), Some(0));
    assert_eq!(stopped.settled, 0);
    assert_eq!(archive.counted(), 1);
    assert!(
        archive
            .snapshot
            .replicas
            .iter()
            .all(|replica| replica.resource != destination)
    );
    // The side effect then happens — the payload is on the destination — while no
    // process is left to record it.
    archive
        .backend(&destination)
        .put(&blob_id(), PAYLOAD)
        .unwrap();

    let resumed = resume(&mut archive, &placements());
    assert!(resumed.converged());
    assert_eq!(resumed.status.in_flight, Vec::<String>::new());
    assert_eq!(archive.counted(), MINIMUM);
    assert_eq!(
        archive
            .snapshot
            .replicas
            .iter()
            .filter(|replica| replica.id == destination_replica(&blob_id(), &destination))
            .count(),
        1,
        "replaying the commit must not add a second copy under {id}"
    );
}

#[test]
fn a_spent_budget_holds_work_back_instead_of_dropping_it() {
    let mut archive = simulated("budget");
    archive.execution.operation_budget = 0;

    let result = run(&mut archive, &placements(), None);

    assert_eq!(result.settled, 0);
    assert_eq!(archive.counted(), 1);
    assert_eq!(
        result.status.deferred,
        vec![(
            operation_id(&blob_id(), &first_target()),
            "operation budget of 0 spent".to_owned()
        )]
    );
    assert_eq!(result.status.deficits, vec![(blob_id(), 1)]);
    assert!(!result.converged());
}

#[test]
fn a_second_run_over_an_archive_that_meets_policy_has_nothing_to_do() {
    let mut archive = simulated("idempotent");
    run(&mut archive, &placements(), None);

    let again = run(&mut archive, &placements(), None);

    assert_eq!(again.settled, 0);
    assert!(again.converged());
    assert!(
        again.status.abandoned.is_empty(),
        "a settled copy must not be left looking unfinished: {:?}",
        again.status.abandoned
    );
    assert_eq!(again.status.compliant, vec![blob_id()]);
    assert_eq!(archive.counted(), MINIMUM);
    // Only the copies the policy needed were ever written.
    assert_eq!(archive.counted_places().len(), MINIMUM);
}
