//! What the ledger does when a cleanup pass is interrupted.
//!
//! A deletion that cannot be replayed is a deletion that cannot be trusted, so these
//! cases restart the janitor from disk — a new `Janitor` over the same ledger directory,
//! which is all a restarted process is — and assert that the work owed is finished, the
//! work proven is not repeated, and a journal that cannot be read stops the open rather
//! than shortening the ledger.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use archive_core::{AlbumId, ObjectEntry, ObjectId};
use janitor::{
    CleanupError, DeletionOrigin, DeletionRequest, Janitor, LedgerError, Permission, Pin, Refusal,
    RequestId, RetentionPolicy,
};
use simulated::{Fault, Operation, SimulatedStore};
use storage_backend::{BackendError, BlobBackend};
use storage_model::{
    AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
    ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
    StorageSnapshot, VerificationStatus,
};
use storage_policy::StoragePolicy;
use storage_scheduler::{JobEvent, JobJournal};

const WINDOW: u64 = 60;
const T0: u64 = 1_700_000_000;

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn unique_dir(tag: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("ukiyo-janitor-recovery-{tag}-{nonce}-{sequence}"))
}

fn durability() -> StoragePolicy {
    StoragePolicy {
        minimum_verified_replicas: 2,
        required_domain_kinds: vec![FailureDomainKind::Site],
        allowed_classes: None,
    }
}

fn blob(name: &str) -> BlobId {
    BlobId(name.into())
}

fn object(body: &str) -> ObjectId {
    ObjectId::new(body).expect("test object id")
}

fn request(body: &str, target: &str) -> DeletionRequest {
    DeletionRequest {
        id: RequestId::new(body).expect("test request id"),
        object: object(target),
        origin: DeletionOrigin::CleanupPass,
        requested_at_unix: T0,
    }
}

fn ledger_dir(root: &Path) -> PathBuf {
    root.join("ledger")
}

fn journal_path(root: &Path, body: &str) -> PathBuf {
    ledger_dir(root).join(format!("ukiyo-janitor-{body}.log"))
}

fn entry(body: &str, blobs: &[&str]) -> ObjectEntry {
    ObjectEntry {
        id: object(body),
        album: AlbumId::new("album").expect("test album id"),
        content: blob(blobs[0]),
        authorized_metadata: blobs.iter().skip(1).map(|name| blob(name)).collect(),
    }
}

fn copy(name: &str, resource_id: &str) -> Replica {
    Replica {
        id: ReplicaId(format!("{resource_id}:{name}")),
        blob: blob(name),
        resource: ResourceId(resource_id.into()),
        state: ReplicaState::Verified,
        verification: VerificationStatus::Verified,
        integrity: IntegrityStatus::Healthy,
        availability: AvailabilityStatus::Available,
        verified_at_unix: Some(T0),
        last_existence_check_unix: Some(T0),
        last_read_unix: None,
        last_write_unix: Some(T0),
        size_bytes: 16,
    }
}

/// A store, a catalog, and the replicas backing it. The store outlives any single
/// janitor, so a test can end one run and start another against the same payloads.
struct Recovery {
    root: PathBuf,
    catalog: Vec<ObjectEntry>,
    snapshot: StorageSnapshot,
    store: SimulatedStore,
}

impl Recovery {
    fn new(tag: &str, objects: &[(&str, &[&str])]) -> Self {
        let root = unique_dir(tag);
        std::fs::create_dir_all(ledger_dir(&root)).expect("create the ledger directory");
        let store = SimulatedStore::new();
        let mut catalog = Vec::new();
        let mut replicas = Vec::new();
        let mut stored = BTreeSet::new();
        for (body, blobs) in objects {
            let mut backend = store.open();
            for name in *blobs {
                if stored.insert(name.to_string()) {
                    backend
                        .put(&blob(name), &[7u8; 16])
                        .expect("store a payload");
                    replicas.push(copy(name, "one"));
                    replicas.push(copy(name, "two"));
                }
            }
            catalog.push(entry(body, blobs));
        }
        let snapshot = StorageSnapshot {
            resources: vec![resource("one", "north"), resource("two", "south")],
            replicas,
        };
        Self {
            root,
            catalog,
            snapshot,
            store,
        }
    }

    /// Start a run. Repeated calls are what a restart looks like.
    fn restart(&self, retention: RetentionPolicy) -> Janitor {
        self.try_restart(retention).expect("open the ledger")
    }

    /// The same, keeping the failure: a ledger that cannot be read must stop the run.
    fn try_restart(&self, retention: RetentionPolicy) -> Result<Janitor, CleanupError> {
        Janitor::open(retention, durability(), ledger_dir(&self.root))
    }

    fn is_stored(&self, name: &str) -> bool {
        self.store.open().get(&blob(name)).is_ok()
    }

    fn states(&self, name: &str) -> Vec<ReplicaState> {
        self.snapshot
            .replicas
            .iter()
            .filter(|replica| replica.blob == blob(name))
            .map(|replica| replica.state.clone())
            .collect()
    }
}

impl Drop for Recovery {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn resource(id: &str, site: &str) -> StorageResource {
    StorageResource {
        id: ResourceId(id.into()),
        class: StorageClass::Warm,
        health: ResourceHealth::Online,
        capacity_bytes: Some(1_000),
        used_bytes: Some(0),
        domains: BTreeSet::from([FailureDomain {
            kind: FailureDomainKind::Site,
            value: site.into(),
        }]),
        capabilities: BTreeSet::new(),
    }
}

/// Append one raw line to a journal, the way a torn or hand-edited file would.
fn append_record(path: &Path, event_id: &str, payload: &str) {
    let existing = std::fs::read_to_string(path).expect("read the journal");
    let sequence = existing.lines().count() + 1;
    let mut file = OpenOptions::new().append(true).open(path).expect("open");
    writeln!(file, "1\t{sequence}\t{event_id}\tcheckpoint\t{payload}\t1").expect("append");
}

/// Criterion: every permitted deletion is replayable after an interruption. A blob whose
/// delete failed is repeated; a blob already proven gone is not.
#[test]
fn an_interrupted_purge_resumes_the_work_it_owed_and_skips_the_work_it_proved() {
    let mut recovery = Recovery::new(
        "interrupted",
        &[("holiday", &["holiday.jpg", "holiday.json"])],
    );
    recovery
        .store
        .inject(Fault::outage(Operation::Delete, "provider down").on_blob(blob("holiday.json")));
    let mut janitor = recovery.restart(RetentionPolicy::new(WINDOW));
    janitor
        .release(
            &request("req-1", "holiday"),
            &recovery.catalog,
            &recovery.snapshot,
        )
        .expect("release");

    let error = janitor
        .purge(
            &object("holiday"),
            &mut recovery.store.open(),
            &recovery.catalog,
            &mut recovery.snapshot,
            T0 + WINDOW,
        )
        .expect_err("a provider that refuses a delete stops the purge");
    assert!(
        matches!(
            error,
            CleanupError::Backend(BackendError::Unavailable { .. })
        ),
        "{error}"
    );
    // The blob that went is recorded, the one that did not is not, and the refusal to
    // record a finished job leaves the release owed rather than complete.
    assert!(!recovery.is_stored("holiday.jpg"), "the first blob went");
    assert!(recovery.is_stored("holiday.json"), "the second is held");
    assert_eq!(
        recovery.states("holiday.jpg"),
        vec![ReplicaState::Deleted, ReplicaState::Deleted]
    );
    assert_eq!(
        recovery.states("holiday.json"),
        vec![ReplicaState::Verified, ReplicaState::Verified]
    );

    // A restart sees exactly that: one release, one blob already purged.
    let janitor = recovery.restart(RetentionPolicy::new(WINDOW));
    let pending = janitor.pending().collect::<Vec<_>>();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0].purged_blobs(),
        vec![blob("holiday.jpg")],
        "a replay must know what it already did"
    );
    assert!(!pending[0].is_complete());
    assert!(
        !pending[0].is_restorable(T0 + WINDOW),
        "the window has closed, so the promise is spent"
    );

    // With the provider healthy again, the same request finishes.
    recovery.store.clear_faults();
    let mut janitor = recovery.restart(RetentionPolicy::new(WINDOW));
    let report = janitor
        .purge(
            &object("holiday"),
            &mut recovery.store.open(),
            &recovery.catalog,
            &mut recovery.snapshot,
            T0 + WINDOW + 1,
        )
        .expect("resume the purge");
    assert_eq!(
        report.summary.blobs,
        vec![blob("holiday.jpg"), blob("holiday.json")]
    );
    assert_eq!(
        report.summary.replicas_retired, 4,
        "the resumed report counts the whole deletion, not only this call"
    );
    assert!(!recovery.is_stored("holiday.json"));
    assert_eq!(janitor.pending().count(), 0);
    assert_eq!(janitor.purge_log().count(), 1);
    assert_eq!(
        janitor
            .purge_log()
            .next()
            .expect("a completed purge is logged")
            .blobs
            .len(),
        2
    );

    let written = std::fs::read_to_string(journal_path(&recovery.root, "req-1")).expect("journal");
    // The first blob was deleted once and recorded twice (attempt, completion); the
    // second was attempted before the interruption and completed after it.
    assert_eq!(written.matches("purge-attempt").count(), 2, "{written}");
    assert_eq!(written.matches("purged").count(), 2, "{written}");
}

/// A resumed pass and one that never stopped must agree, or the ledger is a rumour.
#[test]
fn a_resumed_run_reports_the_deletion_the_uninterrupted_run_would_have_made() {
    let interrupted = {
        let mut recovery =
            Recovery::new("resumed", &[("holiday", &["holiday.jpg", "holiday.json"])]);
        recovery
            .store
            .inject(Fault::transient(Operation::Delete, 1, "one refused call"));
        let mut janitor = recovery.restart(RetentionPolicy::new(WINDOW));
        janitor
            .release(
                &request("req-1", "holiday"),
                &recovery.catalog,
                &recovery.snapshot,
            )
            .expect("release");
        let _ = janitor.purge(
            &object("holiday"),
            &mut recovery.store.open(),
            &recovery.catalog,
            &mut recovery.snapshot,
            T0 + WINDOW,
        );
        let mut janitor = recovery.restart(RetentionPolicy::new(WINDOW));
        janitor
            .purge(
                &object("holiday"),
                &mut recovery.store.open(),
                &recovery.catalog,
                &mut recovery.snapshot,
                T0 + WINDOW + 5,
            )
            .expect("resume")
    };
    let whole = {
        let mut recovery = Recovery::new("whole", &[("holiday", &["holiday.jpg", "holiday.json"])]);
        let mut janitor = recovery.restart(RetentionPolicy::new(WINDOW));
        janitor
            .release(
                &request("req-1", "holiday"),
                &recovery.catalog,
                &recovery.snapshot,
            )
            .expect("release");
        janitor
            .purge(
                &object("holiday"),
                &mut recovery.store.open(),
                &recovery.catalog,
                &mut recovery.snapshot,
                T0 + WINDOW + 5,
            )
            .expect("purge")
    };

    assert_eq!(
        interrupted.summary.blobs, whole.summary.blobs,
        "the same content is named gone"
    );
    assert_eq!(
        interrupted.summary.replicas_retired,
        whole.summary.replicas_retired
    );
    assert_eq!(
        interrupted.summary.bytes_released,
        whole.summary.bytes_released
    );
    assert_eq!(
        interrupted.summary.bytes_released, 64,
        "four copies of sixteen bytes, counted once each"
    );
}

/// A release that survives on disk is still withdrawable by the next process.
#[test]
fn a_replayed_release_is_still_restorable_inside_its_window() {
    let recovery = Recovery::new("restore", &[("holiday", &["holiday.jpg"])]);
    recovery
        .restart(RetentionPolicy::new(WINDOW))
        .release(
            &request("req-1", "holiday"),
            &recovery.catalog,
            &recovery.snapshot,
        )
        .expect("release in one process");

    let mut janitor = recovery.restart(RetentionPolicy::new(WINDOW));
    let pending = janitor.pending().collect::<Vec<_>>();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].request.as_str(), "req-1");
    assert_eq!(pending[0].permission, Permission::Unrequired { blobs: 1 });
    assert_eq!(janitor.due(T0 + WINDOW - 1).len(), 0, "not purgeable yet");

    janitor
        .restore(&object("holiday"), T0 + WINDOW - 1)
        .expect("the next process can still undo it");
    assert_eq!(janitor.pending().count(), 0);
    assert!(recovery.is_stored("holiday.jpg"));

    let lapsed = janitor
        .restore(&object("holiday"), T0 + WINDOW)
        .expect_err("it was already restored");
    assert_eq!(*refusal(&lapsed), Refusal::NotReleased(object("holiday")));
    let reopened = recovery.restart(RetentionPolicy::new(WINDOW));
    assert_eq!(reopened.pending().count(), 0);
    assert_eq!(reopened.purge_log().count(), 0);
}

fn refusal(error: &CleanupError) -> &Refusal {
    error.refusal().expect("a policy refusal")
}

/// A request whose journal never recorded a decision released nothing, and its identifier
/// is still usable.
#[test]
fn a_request_that_never_recorded_its_decision_releases_nothing() {
    let recovery = Recovery::new("orphan", &[("holiday", &["holiday.jpg"])]);
    let path = journal_path(&recovery.root, "abandoned");
    let mut journal = JobJournal::open(&path).expect("open a journal");
    journal
        .append(&path, "abandoned:started", JobEvent::Started)
        .expect("record a start");
    drop(journal);

    let janitor = recovery.restart(RetentionPolicy::new(WINDOW));
    assert_eq!(
        janitor.interrupted(),
        vec![RequestId::new("abandoned").expect("test id")],
        "the half-written request has to be visible"
    );
    assert_eq!(janitor.pending().count(), 0, "nothing was released");
    assert!(recovery.is_stored("holiday.jpg"));

    // The same identifier completes on the next attempt rather than colliding with the
    // abandoned start record.
    let mut janitor = recovery.restart(RetentionPolicy::new(WINDOW));
    janitor
        .release(
            &request("abandoned", "holiday"),
            &recovery.catalog,
            &recovery.snapshot,
        )
        .expect("complete the request");
    assert_eq!(janitor.pending().count(), 1);
    assert!(janitor.interrupted().is_empty());
    let written = std::fs::read_to_string(path).expect("journal");
    assert_eq!(
        written.matches("\tstarted\n").count(),
        1,
        "the abandoned start is reused, not rewritten: {written}"
    );
    assert_eq!(
        written.lines().count(),
        2,
        "start, then decision: {written}"
    );
    assert!(written.contains("u1:obj:holiday"), "{written}");
}

/// A ledger that cannot be read fails the open: a janitor that quietly forgot one
/// deletion would release content its operator believes is accounted for.
#[test]
fn a_record_that_cannot_be_read_fails_the_open() {
    let recovery = Recovery::new("garbage", &[("holiday", &["holiday.jpg"])]);
    recovery
        .restart(RetentionPolicy::new(WINDOW))
        .release(
            &request("req-1", "holiday"),
            &recovery.catalog,
            &recovery.snapshot,
        )
        .expect("release");

    append_record(
        &journal_path(&recovery.root, "req-1"),
        "req-1:extra",
        "7/janitor",
    );

    let error = recovery
        .try_restart(RetentionPolicy::new(WINDOW))
        .expect_err("the ledger is unreadable");
    assert!(
        matches!(
            &error,
            CleanupError::Ledger(LedgerError::UnknownRecord { event_id, .. })
                if event_id == "req-1:extra"
        ),
        "{error}"
    );

    // Nothing may be destroyed by a janitor that could not load its own ledger.
    assert!(recovery.is_stored("holiday.jpg"));
}

/// A record is attributed by what it says, not by the file it sits in: a moved or renamed
/// journal cannot attach one object's deletion to another.
#[test]
fn a_journal_renamed_onto_another_request_is_not_read_as_that_request() {
    let recovery = Recovery::new("renamed", &[("holiday", &["holiday.jpg"])]);
    recovery
        .restart(RetentionPolicy::new(WINDOW))
        .release(
            &request("req-1", "holiday"),
            &recovery.catalog,
            &recovery.snapshot,
        )
        .expect("release");
    std::fs::rename(
        journal_path(&recovery.root, "req-1"),
        journal_path(&recovery.root, "req-2"),
    )
    .expect("rename the journal");

    let error = recovery
        .try_restart(RetentionPolicy::new(WINDOW))
        .expect_err("the payload names req-1");
    assert!(
        matches!(
            &error,
            CleanupError::Ledger(LedgerError::MismatchedRequest { ledger, found })
                if ledger.as_str() == "req-2" && found.as_str() == "req-1"
        ),
        "{error}"
    );
}

/// Deleting what is already gone succeeds, which is what makes a repeated purge safe.
#[test]
fn purging_content_the_provider_already_lost_still_completes_the_step() {
    let mut recovery = Recovery::new("lost", &[("holiday", &["holiday.jpg"])]);
    let mut janitor = recovery.restart(RetentionPolicy::new(WINDOW));
    janitor
        .release(
            &request("req-1", "holiday"),
            &recovery.catalog,
            &recovery.snapshot,
        )
        .expect("release");
    recovery
        .store
        .lose(&blob("holiday.jpg"))
        .expect("drop the payload out from under the ledger");

    let report = janitor
        .purge(
            &object("holiday"),
            &mut recovery.store.open(),
            &recovery.catalog,
            &mut recovery.snapshot,
            T0 + WINDOW,
        )
        .expect("a purge of absent content completes rather than faulting");
    assert_eq!(report.summary.replicas_retired, 2);
    assert_eq!(janitor.pending().count(), 0);

    // A second pass has nothing to do and says so by having nothing to report.
    let pass = janitor
        .cleanup_pass(
            &mut recovery.store.open(),
            &recovery.catalog,
            &mut recovery.snapshot,
            T0 + WINDOW + 1,
        )
        .expect("the ledger is consistent");
    assert_eq!(pass.purged, Vec::new());
    assert_eq!(pass.refused, Vec::new());
    assert_eq!(janitor.purge_log().count(), 1);
}

/// A pin is re-read on every run, so a policy the operator changes between passes binds a
/// release that was made before it existed.
#[test]
fn a_restarted_janitor_applies_the_policy_as_of_now() {
    let mut recovery = Recovery::new("repin", &[("holiday", &["holiday.jpg"])]);
    recovery
        .restart(RetentionPolicy::new(WINDOW))
        .release(
            &request("req-1", "holiday"),
            &recovery.catalog,
            &recovery.snapshot,
        )
        .expect("release under an unpinned policy");

    let mut janitor =
        recovery.restart(RetentionPolicy::new(WINDOW).pinning(Pin::Blob(blob("holiday.jpg"))));
    let error = janitor
        .purge(
            &object("holiday"),
            &mut recovery.store.open(),
            &recovery.catalog,
            &mut recovery.snapshot,
            T0 + WINDOW,
        )
        .expect_err("the new policy pins the blob");
    assert_eq!(
        error.refusal(),
        Some(&Refusal::Pinned {
            object: object("holiday"),
            pin: Pin::Blob(blob("holiday.jpg")),
        }),
        "{error}"
    );
    assert!(recovery.is_stored("holiday.jpg"));
}
