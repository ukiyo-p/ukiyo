//! Reconciles a snapshot against what the resources actually hold.
//!
//! Every scenario uses a real backend — the simulator or `local-fs` — and the
//! report is read off `BlobBackend::list`, so what is compared is what a restarted
//! process would find on its resources. The snapshot is never mutated: a listing
//! establishes existence and size, not integrity, so a finding names what a
//! scrub or an operator has to look at rather than quietly repairing it.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use local_fs::LocalFsBackend;
use simulated::SimulatedStore;
use storage_backend::{BlobBackend, StoredBlob};
use storage_migration::{ReconcileError, ResourceInventory, reconcile};
use storage_model::{
    AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
    ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
    StorageSnapshot, VerificationStatus,
};

const PAYLOAD: &[u8] = b"encrypted archive object";

static ROOT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn resource(id: &str, site: &str) -> StorageResource {
    StorageResource {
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
    }
}

fn replica(id: &str, blob: &str, on: &str) -> Replica {
    Replica {
        id: ReplicaId(id.into()),
        blob: BlobId(blob.into()),
        resource: ResourceId(on.into()),
        state: ReplicaState::Verified,
        verification: VerificationStatus::Verified,
        integrity: IntegrityStatus::Healthy,
        availability: AvailabilityStatus::Available,
        verified_at_unix: Some(1),
        last_existence_check_unix: Some(1),
        last_read_unix: None,
        last_write_unix: Some(1),
        size_bytes: PAYLOAD.len() as u64,
    }
}

/// One resource and the store behind it, so a scenario can damage a store and
/// then ask a freshly opened handle what it lists.
trait Store {
    type Backend: BlobBackend;

    fn backend(&self) -> Self::Backend;
}

struct DiskStore {
    root: PathBuf,
}

impl DiskStore {
    fn new(tag: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = ROOT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        Self {
            root: std::env::temp_dir().join(format!("ukiyo-reconcile-{tag}-{nonce}-{sequence}")),
        }
    }
}

impl Drop for DiskStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Store for DiskStore {
    type Backend = LocalFsBackend;

    fn backend(&self) -> LocalFsBackend {
        LocalFsBackend::open(self.root.clone())
    }
}

impl Store for SimulatedStore {
    type Backend = simulated::SimulatedBackend;

    fn backend(&self) -> simulated::SimulatedBackend {
        self.open()
    }
}

/// A snapshot recording one verified copy of `blob-a` on each of two resources,
/// and the inventories a caller collects from those resources' backends.
fn snapshot() -> StorageSnapshot {
    StorageSnapshot {
        resources: vec![resource("one", "north"), resource("two", "south")],
        replicas: vec![
            replica("one:a", "blob-a", "one"),
            replica("two:a", "blob-a", "two"),
        ],
    }
}

fn inventories<S: Store>(nodes: &[(&str, &S)]) -> Vec<ResourceInventory> {
    nodes
        .iter()
        .map(|(id, store)| ResourceInventory {
            resource: ResourceId((*id).into()),
            stored: store.backend().list().unwrap(),
        })
        .collect()
}

/// Both resources hold the payload their recorded copy describes.
fn seeded<S: Store>(make: impl Fn(&str) -> S) -> Vec<(&'static str, S)> {
    let one = make("one");
    let two = make("two");
    for store in [&one, &two] {
        store
            .backend()
            .put(&BlobId("blob-a".into()), PAYLOAD)
            .unwrap();
    }
    vec![("one", one), ("two", two)]
}

#[test]
fn a_simulated_archive_that_holds_what_it_records_reconciles_clean() {
    let nodes = seeded(|_| SimulatedStore::new());
    let listed: Vec<(&str, &SimulatedStore)> = nodes.iter().map(|(id, s)| (*id, s)).collect();

    let report = reconcile(&snapshot(), &inventories(&listed)).unwrap();

    assert!(report.is_consistent());
    assert!(report.unobserved.is_empty());
    nodes
        .iter()
        .for_each(|(_, store)| assert_eq!(store.stats(simulated::Operation::List).calls, 1));
}

#[test]
fn a_payload_a_resource_lost_is_reported_missing_and_the_snapshot_is_untouched() {
    let nodes = seeded(|_| SimulatedStore::new());
    let snapshot = snapshot();
    let before = snapshot.clone();
    nodes[1]
        .1
        .lose(&BlobId("blob-a".into()))
        .expect("the payload was stored");
    let listed: Vec<(&str, &SimulatedStore)> = nodes.iter().map(|(id, s)| (*id, s)).collect();

    let report = reconcile(&snapshot, &inventories(&listed)).unwrap();

    assert_eq!(report.missing.len(), 1);
    assert_eq!(report.missing[0].replica, ReplicaId("two:a".into()));
    assert_eq!(report.missing[0].resource, ResourceId("two".into()));
    assert_eq!(
        snapshot, before,
        "reconciling reports what it found and changes nothing"
    );
}

#[test]
fn a_payload_overwritten_at_another_size_is_reported_with_both_sizes() {
    let nodes = seeded(DiskStore::new);
    let short = &PAYLOAD[..PAYLOAD.len() - 4];
    std::fs::write(nodes[1].1.root.join("blobs").join("blob-a.blob"), short).unwrap();
    let listed: Vec<(&str, &DiskStore)> = nodes.iter().map(|(id, s)| (*id, s)).collect();

    let report = reconcile(&snapshot(), &inventories(&listed)).unwrap();

    assert_eq!(report.size_mismatch.len(), 1);
    assert_eq!(report.size_mismatch[0].recorded_bytes, PAYLOAD.len() as u64);
    assert_eq!(report.size_mismatch[0].stored_bytes, short.len() as u64);
    assert!(report.missing.is_empty());
}

#[test]
fn a_payload_no_replica_accounts_for_is_reported_untracked() {
    let nodes = seeded(DiskStore::new);
    nodes[0]
        .1
        .backend()
        .put(&BlobId("blob-orphan".into()), b"left behind")
        .unwrap();
    let listed: Vec<(&str, &DiskStore)> = nodes.iter().map(|(id, s)| (*id, s)).collect();

    let report = reconcile(&snapshot(), &inventories(&listed)).unwrap();

    assert_eq!(
        report.untracked,
        vec![storage_migration::UntrackedPayload {
            resource: ResourceId("one".into()),
            blob: BlobId("blob-orphan".into()),
            size_bytes: 11,
        }]
    );
    assert!(report.missing.is_empty());
}

#[test]
fn a_resource_left_out_of_the_sweep_is_reported_unobserved() {
    let nodes = seeded(|_| SimulatedStore::new());
    let listed: Vec<(&str, &SimulatedStore)> = vec![("one", &nodes[0].1)];

    let report = reconcile(&snapshot(), &inventories(&listed)).unwrap();

    assert!(report.is_consistent());
    assert_eq!(report.unobserved, vec![ResourceId("two".into())]);
    assert!(
        report.missing.is_empty(),
        "nothing was read from two, so its copy cannot be called missing"
    );
}

#[test]
fn an_inventory_naming_a_resource_the_snapshot_lacks_is_refused_before_any_comparison() {
    let store = SimulatedStore::new();
    store
        .backend()
        .put(&BlobId("blob-a".into()), PAYLOAD)
        .unwrap();

    assert_eq!(
        reconcile(
            &snapshot(),
            &[ResourceInventory {
                resource: ResourceId("three".into()),
                stored: store.backend().list().unwrap(),
            }]
        ),
        Err(ReconcileError::UnknownResource(ResourceId("three".into())))
    );
}

/// A copy committed to deletion explains its payload while it is still there and
/// is not reported missing once it is gone.
#[test]
fn a_copy_leaving_service_is_neither_missing_nor_orphaned() {
    let nodes = seeded(DiskStore::new);
    let mut snapshot = snapshot();
    snapshot.replicas[1].state = ReplicaState::DeletePending;
    let listed: Vec<(&str, &DiskStore)> = nodes.iter().map(|(id, s)| (*id, s)).collect();
    assert!(
        reconcile(&snapshot, &inventories(&listed))
            .unwrap()
            .is_consistent()
    );

    nodes[1]
        .1
        .backend()
        .delete(&BlobId("blob-a".into()))
        .unwrap();
    let report = reconcile(&snapshot, &inventories(&listed)).unwrap();

    assert!(report.is_consistent());
    assert!(report.untracked.is_empty());
    assert_eq!(
        nodes[1].1.backend().list().unwrap(),
        Vec::<StoredBlob>::new()
    );
}
