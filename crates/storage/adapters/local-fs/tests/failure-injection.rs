//! Drives a placement plan onto real filesystem resources, and damages them.
//!
//! The simulated adapter's fault suite (`adapters/simulated/tests/placement.rs`)
//! proves the resilience layer accounts an offline, damaged or lost copy as a
//! visible deficit. Its faults arrive through a control plane, though, and its
//! payloads live in memory. `local-fs` is the only backend here that persists,
//! so this runs the same scenarios against files on a real disk, where the
//! damage is what an operator actually meets: a resource whose blob directory
//! cannot be written, a payload overwritten behind the backend's back, a
//! payload truncated where it lies, a payload whose file is simply gone, and
//! the remains of a write interrupted halfway through.
//!
//! What has to hold is the same on both backends, and it is the durability
//! requirement rather than the I/O result: a real on-disk fault takes the copy
//! out of the verified total and raises a deficit. No damaged, truncated,
//! absent or half-written file may be read as a counted replica, because that
//! is how a requirement gets silently relaxed (REQ-STO-006). The converse holds
//! too — an interrupted write may not manufacture a replica that no read-back
//! established.
//!
//! Clocks are fixed and every test gets its own roots, so each scenario is
//! reproducible run for run.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use local_fs::LocalFsBackend;
use storage_backend::{BackendError, BlobBackend, VerificationOutcome};
use storage_core::transition_allowed;
use storage_model::{
    AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
    ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
    StorageSnapshot, VerificationStatus,
};
use storage_placement::{PlacementPlan, PlacementRequest, plan};
use storage_policy::{PolicyStatus, StoragePolicy, evaluate};

const PAYLOAD: &[u8] = b"encrypted archive object";
const OBSERVED_AT_UNIX: u64 = 1_700_000_000;
/// The object every scenario stores. Its bytes are all in `[0-9a-z_-]`, so the
/// adapter's filename encoding is the identity and a test can name the file the
/// payload lands in without repeating the encoding rules.
const BLOB: &str = "object-1";
/// What an interrupted `put` would have left behind: the adapter's temporary
/// suffix on a process id and counter that are not this process's, so no write
/// this test performs can collide with it or clean it up.
const TORN_FILE: &str = "object-1.999999.0.tmp";

/// One filesystem resource: its inventory entry and the directory behind it.
struct Node {
    resource: StorageResource,
    root: PathBuf,
}

impl Node {
    fn backend(&self) -> LocalFsBackend {
        LocalFsBackend::open(self.root.clone())
    }

    /// The published payload's file.
    fn payload_file(&self) -> PathBuf {
        self.root.join("blobs").join(format!("{BLOB}.blob"))
    }

    /// Takes the resource out of service the way a disk does: a regular file
    /// where the blob directory has to be. Every operation reports `Unavailable`
    /// rather than `NotFound`, which is the distinction a caller reads as "this
    /// resource is down" instead of "this replica is missing". No permission
    /// bit is involved, so the scenario behaves the same for any user.
    fn block_writes(&self) {
        fs::create_dir_all(&self.root).unwrap();
        fs::write(self.root.join("blobs"), b"not a directory").unwrap();
    }

    /// Returns the resource to service. Nothing was ever stored under it, so
    /// there is nothing to put back.
    fn unblock_writes(&self) {
        fs::remove_file(self.root.join("blobs")).unwrap();
    }

    /// Damages the stored payload behind the backend's back, the way bit rot or
    /// another process writing to the same disk does.
    fn damage(&self, bytes: &[u8]) {
        fs::write(self.payload_file(), bytes).unwrap();
    }

    /// Removes the payload's file without deleting the blob, the way a replica
    /// disappears with its resource.
    fn lose_payload(&self) {
        fs::remove_file(self.payload_file()).unwrap();
    }

    /// Leaves the remains of an interrupted write in the blob directory.
    fn leave_torn_write(&self, bytes: &[u8]) {
        fs::create_dir_all(self.root.join("blobs")).unwrap();
        fs::write(self.root.join("blobs").join(TORN_FILE), bytes).unwrap();
    }

    /// Every name in the blob directory, published payloads and leftovers alike.
    fn names_on_disk(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.root.join("blobs"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

static ROOT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A root of its own per resource, so no scenario sees another's files.
fn root(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sequence = ROOT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("ukiyo-failure-injection-{name}-{nonce}-{sequence}"))
}

/// Three online warm resources, one per site, ordered by identifier.
fn inventory(name: &str) -> BTreeMap<ResourceId, Node> {
    [("one", "north"), ("three", "east"), ("two", "south")]
        .into_iter()
        .map(|(id, site)| {
            let resource = StorageResource {
                id: ResourceId(id.into()),
                class: StorageClass::Warm,
                health: ResourceHealth::Online,
                capacity_bytes: Some(1024),
                used_bytes: Some(0),
                domains: BTreeSet::from([FailureDomain {
                    kind: FailureDomainKind::Site,
                    value: site.into(),
                }]),
                capabilities: BTreeSet::new(),
            };
            (
                resource.id.clone(),
                Node {
                    resource,
                    root: root(&format!("{name}-{}", id)),
                },
            )
        })
        .collect()
}

fn blob_id() -> BlobId {
    BlobId(BLOB.into())
}

fn resource_id(id: &str) -> ResourceId {
    ResourceId(id.into())
}

fn policy() -> StoragePolicy {
    StoragePolicy {
        minimum_verified_replicas: 2,
        required_domain_kinds: vec![FailureDomainKind::Site],
        allowed_classes: None,
    }
}

fn request() -> PlacementRequest {
    PlacementRequest {
        blob_size_bytes: PAYLOAD.len() as u64,
        existing_resource_ids: Vec::new(),
        target_replica_count: 2,
    }
}

fn resources(nodes: &BTreeMap<ResourceId, Node>) -> Vec<StorageResource> {
    nodes.values().map(|node| node.resource.clone()).collect()
}

fn snapshot(nodes: &BTreeMap<ResourceId, Node>, replicas: Vec<Replica>) -> StorageSnapshot {
    StorageSnapshot {
        resources: resources(nodes),
        replicas,
    }
}

/// Moves a replica through the lifecycle, refusing a move the model forbids.
fn advance(replica: &mut Replica, to: ReplicaState) {
    assert!(
        transition_allowed(&replica.state, &to),
        "{:?} -> {:?} is not a lifecycle transition",
        replica.state,
        to
    );
    replica.state = to;
}

/// Copies one planned replica onto its resource's disk and records what the
/// read-back established.
///
/// A copy that never landed stays `Degraded` with its verification `Pending`:
/// nothing is known about bytes that are not there, and inventing a fact the
/// read-back did not produce is exactly what the accounting rules forbid.
fn copy(nodes: &BTreeMap<ResourceId, Node>, resource: &ResourceId) -> Replica {
    let node = nodes
        .get(resource)
        .expect("a plan selects resources from the inventory it was given");
    let mut backend = node.backend();
    let blob = blob_id();
    let mut replica = Replica {
        id: ReplicaId(format!("{}:{}", blob.0, resource.0)),
        blob: blob.clone(),
        resource: resource.clone(),
        state: ReplicaState::Planned,
        verification: VerificationStatus::Pending,
        integrity: IntegrityStatus::Unknown,
        availability: AvailabilityStatus::Unknown,
        verified_at_unix: None,
        last_existence_check_unix: None,
        last_read_unix: None,
        last_write_unix: None,
        size_bytes: PAYLOAD.len() as u64,
    };

    advance(&mut replica, ReplicaState::Writing);
    if let Err(error) = backend.put(&blob, PAYLOAD) {
        assert!(
            matches!(error, BackendError::Unavailable { .. }),
            "a resource that cannot serve a write must report Unavailable, got {error}"
        );
        advance(&mut replica, ReplicaState::Degraded);
        return replica;
    }
    replica.last_write_unix = Some(OBSERVED_AT_UNIX);

    advance(&mut replica, ReplicaState::Verifying);
    match backend.verify(&blob, PAYLOAD) {
        Ok(VerificationOutcome::Matched) => {
            replica.verification = VerificationStatus::Verified;
            replica.integrity = IntegrityStatus::Healthy;
            replica.availability = AvailabilityStatus::Available;
            replica.verified_at_unix = Some(OBSERVED_AT_UNIX);
            advance(&mut replica, ReplicaState::Verified);
        }
        Ok(VerificationOutcome::Mismatched) => {
            replica.verification = VerificationStatus::Failed;
            replica.integrity = IntegrityStatus::Corrupt;
            replica.availability = AvailabilityStatus::Available;
            advance(&mut replica, ReplicaState::Degraded);
        }
        Err(_) => {
            replica.verification = VerificationStatus::Failed;
            replica.availability = AvailabilityStatus::Unavailable;
            advance(&mut replica, ReplicaState::Degraded);
        }
    }
    replica.last_read_unix = Some(OBSERVED_AT_UNIX);
    replica
}

/// Copies a plan onto every resource it selected, in plan order.
fn execute(nodes: &BTreeMap<ResourceId, Node>, plan: &PlacementPlan) -> Vec<Replica> {
    plan.selected
        .iter()
        .map(|candidate| copy(nodes, &candidate.resource))
        .collect()
}

/// Re-reads a stored replica from disk and records only the facts that
/// read-back establishes now: integrity and availability.
///
/// The lifecycle move a corrupt or unreadable finding justifies is
/// `storage_integrity`'s decision (#14), so the state is left as it stands;
/// `storage_policy::evaluate` counts only replicas that are Healthy and
/// Available either way.
fn recheck(nodes: &BTreeMap<ResourceId, Node>, replica: &mut Replica) {
    let backend = nodes[&replica.resource].backend();
    replica.last_existence_check_unix = Some(OBSERVED_AT_UNIX);
    match backend.verify(&replica.blob, PAYLOAD) {
        Ok(VerificationOutcome::Matched) => {
            replica.integrity = IntegrityStatus::Healthy;
            replica.availability = AvailabilityStatus::Available;
        }
        Ok(VerificationOutcome::Mismatched) => {
            replica.integrity = IntegrityStatus::Corrupt;
            replica.availability = AvailabilityStatus::Available;
        }
        Err(_) => replica.availability = AvailabilityStatus::Unavailable,
    }
    replica.last_read_unix = Some(OBSERVED_AT_UNIX);
}

fn replica_on<'a>(replicas: &'a mut [Replica], id: &str) -> &'a mut Replica {
    replicas
        .iter_mut()
        .find(|replica| replica.resource == resource_id(id))
        .expect("the plan selected this resource")
}

/// The archive with both planned copies verified on disk, which is the state
/// every damage scenario starts from.
fn compliant_archive(name: &str) -> (BTreeMap<ResourceId, Node>, Vec<Replica>) {
    let nodes = inventory(name);
    let plan = plan(&policy(), &request(), &resources(&nodes)).unwrap();
    assert_eq!(
        plan.selected
            .iter()
            .map(|candidate| candidate.resource.0.clone())
            .collect::<Vec<String>>(),
        vec!["one", "three"]
    );
    let replicas = execute(&nodes, &plan);
    let report = evaluate(&policy(), &snapshot(&nodes, replicas.clone())).unwrap();
    assert_eq!(report.status, PolicyStatus::Compliant);
    (nodes, replicas)
}

fn cleanup(nodes: &BTreeMap<ResourceId, Node>) {
    for node in nodes.values() {
        let _ = fs::remove_dir_all(&node.root);
    }
}

#[test]
fn copies_land_on_disk_and_survive_reopening_the_resource() {
    let nodes = inventory("baseline");
    let plan = plan(&policy(), &request(), &resources(&nodes)).unwrap();

    let replicas = execute(&nodes, &plan);
    let report = evaluate(&policy(), &snapshot(&nodes, replicas)).unwrap();

    assert_eq!(report.verified_replica_count, 2);
    assert_eq!(report.replica_deficit, 0);
    assert_eq!(report.status, PolicyStatus::Compliant);
    for id in ["one", "three"] {
        let node = &nodes[&resource_id(id)];
        assert!(node.payload_file().is_file(), "{id} holds no payload file");
        assert_eq!(node.names_on_disk(), vec![format!("{BLOB}.blob")]);
        // The guarantee the in-memory simulator cannot make: a handle opened
        // afterwards, as a restarted process would, reads the payload back.
        assert!(node.backend().capabilities().durable_reopen);
        assert_eq!(
            node.backend().get(&blob_id()).unwrap(),
            PAYLOAD,
            "{id} must serve the payload to a freshly opened handle"
        );
    }
    assert!(
        !nodes[&resource_id("two")].root.join("blobs").exists(),
        "the plan did not select this resource, so nothing was written under it"
    );
    cleanup(&nodes);
}

#[test]
fn an_unusable_resource_turns_a_satisfied_plan_into_a_visible_deficit() {
    let nodes = inventory("offline");
    nodes[&resource_id("three")].block_writes();
    let plan = plan(&policy(), &request(), &resources(&nodes)).unwrap();
    assert!(
        plan.satisfied,
        "the planner judges the inventory, which still looks sufficient"
    );

    let replicas = execute(&nodes, &plan);
    let report = evaluate(&policy(), &snapshot(&nodes, replicas.clone())).unwrap();
    let refused = replicas
        .iter()
        .find(|replica| replica.resource == resource_id("three"))
        .expect("the plan selected this resource");

    assert_eq!(report.verified_replica_count, 1);
    assert_eq!(report.replica_deficit, 1);
    assert_eq!(report.status, PolicyStatus::Deficit);
    assert_eq!(refused.state, ReplicaState::Degraded);
    assert_eq!(
        refused.verification,
        VerificationStatus::Pending,
        "a copy that never landed has no read-back to report"
    );
    assert!(
        matches!(
            nodes[&resource_id("three")].backend().list(),
            Err(BackendError::Unavailable { .. })
        ),
        "a resource that cannot serve must say so rather than report an empty \
         inventory, which a caller would read as a resource holding nothing"
    );
    assert!(
        !nodes[&resource_id("three")].payload_file().exists(),
        "a refused copy must not have written anything"
    );
    cleanup(&nodes);
}

#[test]
fn a_resource_that_returns_to_service_lets_the_next_attempt_complete() {
    let nodes = inventory("restored");
    nodes[&resource_id("three")].block_writes();
    let plan = plan(&policy(), &request(), &resources(&nodes)).unwrap();

    let mut replicas = execute(&nodes, &plan);
    assert_eq!(
        replica_on(&mut replicas, "three").state,
        ReplicaState::Degraded
    );
    assert_eq!(
        evaluate(&policy(), &snapshot(&nodes, replicas.clone()))
            .unwrap()
            .status,
        PolicyStatus::Deficit
    );

    nodes[&resource_id("three")].unblock_writes();
    *replica_on(&mut replicas, "three") = copy(&nodes, &resource_id("three"));
    let report = evaluate(&policy(), &snapshot(&nodes, replicas)).unwrap();

    assert_eq!(report.status, PolicyStatus::Compliant);
    assert_eq!(report.verified_replica_count, 2);
    assert_eq!(report.replica_deficit, 0);
    assert_eq!(
        nodes[&resource_id("three")].names_on_disk(),
        vec![format!("{BLOB}.blob")],
        "the retry leaves the payload and nothing else behind"
    );
    cleanup(&nodes);
}

#[test]
fn damage_on_disk_takes_a_counted_copy_out_of_the_durability_total() {
    let (nodes, mut replicas) = compliant_archive("corrupt");

    nodes[&resource_id("three")].damage(b"bit rot");
    recheck(&nodes, replica_on(&mut replicas, "three"));

    let damaged = replicas
        .iter()
        .find(|replica| replica.resource == resource_id("three"))
        .expect("the plan selected this resource");
    assert_eq!(damaged.integrity, IntegrityStatus::Corrupt);
    assert_eq!(damaged.availability, AvailabilityStatus::Available);
    assert_eq!(damaged.state, ReplicaState::Verified);
    let report = evaluate(&policy(), &snapshot(&nodes, replicas)).unwrap();
    assert_eq!(report.verified_replica_count, 1);
    assert_eq!(report.replica_deficit, 1);
    assert_eq!(report.status, PolicyStatus::Deficit);
    cleanup(&nodes);
}

#[test]
fn a_payload_truncated_on_disk_fails_verification_instead_of_reading_short() {
    let (nodes, mut replicas) = compliant_archive("truncated");

    // Half the payload, as a write cut short by a full disk or a machine death
    // leaves it. Reading it back must not pass for reading the object.
    nodes[&resource_id("three")].damage(&PAYLOAD[..PAYLOAD.len() / 2]);
    let node = &nodes[&resource_id("three")];
    assert_eq!(
        node.backend().get(&blob_id()).unwrap().len(),
        PAYLOAD.len() / 2,
        "the backend serves what is on disk, so the short read is observable"
    );
    assert_eq!(
        node.backend().verify(&blob_id(), PAYLOAD).unwrap(),
        VerificationOutcome::Mismatched,
        "a partial payload is a verification failure, never a short success"
    );
    assert_eq!(
        node.backend().list().unwrap()[0].size_bytes,
        PAYLOAD.len() as u64 / 2,
        "list reports the size actually stored, which is what a scrub compares"
    );

    recheck(&nodes, replica_on(&mut replicas, "three"));

    let truncated = replicas
        .iter()
        .find(|replica| replica.resource == resource_id("three"))
        .expect("the plan selected this resource");
    assert_eq!(truncated.integrity, IntegrityStatus::Corrupt);
    assert_eq!(truncated.availability, AvailabilityStatus::Available);
    let report = evaluate(&policy(), &snapshot(&nodes, replicas)).unwrap();
    assert_eq!(report.verified_replica_count, 1);
    assert_eq!(report.status, PolicyStatus::Deficit);
    cleanup(&nodes);
}

#[test]
fn a_payload_lost_with_its_file_reads_back_as_unavailable_and_stays_integrity_healthy() {
    let (nodes, mut replicas) = compliant_archive("lost");

    nodes[&resource_id("three")].lose_payload();
    recheck(&nodes, replica_on(&mut replicas, "three"));

    let lost = replicas
        .iter()
        .find(|replica| replica.resource == resource_id("three"))
        .expect("the plan selected this resource");
    assert_eq!(lost.availability, AvailabilityStatus::Unavailable);
    assert_eq!(
        lost.integrity,
        IntegrityStatus::Healthy,
        "an unreadable copy is not a corrupt one: nothing was read to compare"
    );
    let report = evaluate(&policy(), &snapshot(&nodes, replicas)).unwrap();
    assert_eq!(report.verified_replica_count, 1);
    assert_eq!(report.status, PolicyStatus::Deficit);

    // Cleanup still replays against the file that is already gone, which is
    // what lets a journaled job resume past a lost replica.
    assert_eq!(
        nodes[&resource_id("three")].backend().delete(&blob_id()),
        Ok(())
    );
    cleanup(&nodes);
}

#[test]
fn an_interrupted_write_neither_manufactures_nor_costs_a_replica() {
    let (nodes, mut replicas) = compliant_archive("torn");
    let two = resource_id("two");

    // What a copy onto `two` looks like if the process died mid-`put`: the
    // blob directory exists and holds part of a payload under a temporary
    // name, with no published file.
    nodes[&two].leave_torn_write(&PAYLOAD[..PAYLOAD.len() / 2]);
    assert_eq!(
        nodes[&two].backend().get(&blob_id()),
        Err(BackendError::NotFound { blob: blob_id() }),
        "no read path may accept a temporary file as the payload"
    );
    assert_eq!(nodes[&two].backend().list().unwrap(), Vec::new());

    // A replica the inventory already records as verified on that resource.
    let mut claimed = Replica {
        id: ReplicaId(format!("{BLOB}:two")),
        blob: blob_id(),
        resource: two.clone(),
        state: ReplicaState::Verified,
        verification: VerificationStatus::Verified,
        integrity: IntegrityStatus::Healthy,
        availability: AvailabilityStatus::Available,
        verified_at_unix: Some(OBSERVED_AT_UNIX),
        last_existence_check_unix: Some(OBSERVED_AT_UNIX),
        last_read_unix: Some(OBSERVED_AT_UNIX),
        last_write_unix: Some(OBSERVED_AT_UNIX),
        size_bytes: PAYLOAD.len() as u64,
    };
    // The records claim a third copy on `two`; the disk holds half of one. The
    // count must not move in either direction: a half-written file is not a
    // replica, and its presence must not cost the two that are.
    recheck(&nodes, &mut claimed);
    assert_eq!(claimed.availability, AvailabilityStatus::Unavailable);
    let mut claiming = replicas.clone();
    claiming.push(claimed);
    let reported = evaluate(&policy(), &snapshot(&nodes, claiming)).unwrap();
    assert_eq!(
        reported.verified_replica_count, 2,
        "a torn file must neither be counted as a replica nor cost the two real ones"
    );
    assert_eq!(reported.status, PolicyStatus::Compliant);

    // The retry publishes over the leftover and converges on the archive an
    // uninterrupted run produces. The temporary file this test planted is not
    // the adapter's to remove, so it stays — inert, and still unlisted.
    replicas.push(copy(&nodes, &two));
    let report = evaluate(&policy(), &snapshot(&nodes, replicas)).unwrap();
    assert_eq!(report.verified_replica_count, 3);
    assert_eq!(report.status, PolicyStatus::Compliant);
    assert_eq!(
        nodes[&two].names_on_disk(),
        vec![TORN_FILE.to_owned(), format!("{BLOB}.blob")],
        "the leftover survives the retry but is never a published payload"
    );
    assert_eq!(
        nodes[&two].backend().list().unwrap().len(),
        1,
        "list reports the published payload only"
    );
    cleanup(&nodes);
}

#[test]
fn a_damaged_copy_neither_loses_the_object_nor_substitutes_for_it() {
    let (nodes, mut replicas) = compliant_archive("substitute");
    nodes[&resource_id("three")].damage(b"bit rot");
    recheck(&nodes, replica_on(&mut replicas, "three"));

    let report = evaluate(&policy(), &snapshot(&nodes, replicas)).unwrap();
    assert_eq!(report.status, PolicyStatus::Deficit);

    // No silent data loss: the object is still readable in full from the
    // healthy copy, and a freshly opened handle over the same directory sees
    // the same damage, so a restart cannot return the corrupt copy to the
    // durability total.
    assert_eq!(
        nodes[&resource_id("one")]
            .backend()
            .get(&blob_id())
            .unwrap(),
        PAYLOAD
    );
    assert_eq!(
        nodes[&resource_id("three")]
            .backend()
            .get(&blob_id())
            .unwrap(),
        b"bit rot",
        "the damaged resource serves the damaged bytes"
    );
    // Which is exactly why a copy is only counted after a read-back: a caller
    // that skipped verification would hand a reader the wrong bytes and report
    // the archive as compliant.
    assert_eq!(
        nodes[&resource_id("three")]
            .backend()
            .verify(&blob_id(), PAYLOAD)
            .unwrap(),
        VerificationOutcome::Mismatched
    );
    cleanup(&nodes);
}
