//! What the retention policy permits, what it refuses, and what the janitor leaves
//! behind either way.
//!
//! These are the acceptance criteria of #87, run against the real filesystem adapter so
//! "restorable" and "deleted" mean what a caller would find on a provider rather than
//! what an in-memory model reports.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use archive_core::{AlbumId, ObjectEntry, ObjectId};
use janitor::{
    CleanupError, DeletionOrigin, DeletionRequest, Janitor, Permission, Pin, Refusal, RequestId,
    RetentionPolicy,
};
use local_fs::LocalFsBackend;
use storage_backend::{BackendError, BlobBackend};
use storage_model::{
    AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
    ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
    StorageSnapshot, VerificationStatus,
};
use storage_policy::{PolicyStatus, StoragePolicy, evaluate};

/// How long released content is held before it may be purged.
const WINDOW: u64 = 60;
/// A fixed clock, so a window's arithmetic is asserted rather than raced.
const T0: u64 = 1_700_000_000;

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn unique_dir(tag: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("ukiyo-janitor-{tag}-{nonce}-{sequence}"))
}

/// Two counted copies, each in its own site: enough to satisfy the policy, and enough
/// that removing both is visible in the accounting.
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

fn payload(name: &str) -> Vec<u8> {
    format!("{name} payload").into_bytes()
}

fn object(body: &str) -> ObjectId {
    ObjectId::new(body).expect("test object id")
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

fn copy(name: &str, resource_id: &str, state: ReplicaState) -> Replica {
    Replica {
        id: ReplicaId(format!("{resource_id}:{name}")),
        blob: blob(name),
        resource: ResourceId(resource_id.into()),
        state,
        verification: VerificationStatus::Verified,
        integrity: IntegrityStatus::Healthy,
        availability: AvailabilityStatus::Available,
        verified_at_unix: Some(T0),
        last_existence_check_unix: Some(T0),
        last_read_unix: None,
        last_write_unix: Some(T0),
        size_bytes: payload(name).len() as u64,
    }
}

fn request(body: &str, target: &str, origin: DeletionOrigin) -> DeletionRequest {
    DeletionRequest {
        id: RequestId::new(body).expect("test request id"),
        object: object(target),
        origin,
        requested_at_unix: T0,
    }
}

fn request_at(body: &str, target: &str, origin: DeletionOrigin, at_unix: u64) -> DeletionRequest {
    DeletionRequest {
        requested_at_unix: at_unix,
        ..request(body, target, origin)
    }
}

fn refusal(error: &CleanupError) -> &Refusal {
    error
        .refusal()
        .unwrap_or_else(|| panic!("expected a policy refusal, found {error}"))
}

/// An archive with a catalog, the replicas backing it, and payloads on disk.
struct Archive {
    root: PathBuf,
    catalog: Vec<ObjectEntry>,
    snapshot: StorageSnapshot,
    backend: LocalFsBackend,
}

impl Archive {
    /// `objects` names each entry and the blobs its content is made of. A blob named by
    /// two entries is stored once, which is what a deduplicating upload does.
    fn new(tag: &str, objects: &[(&str, &[&str])]) -> Self {
        let root = unique_dir(tag);
        let mut backend = LocalFsBackend::open(root.join("store"));
        let mut catalog = Vec::new();
        let mut replicas = Vec::new();
        let mut stored = BTreeSet::new();
        for (body, blobs) in objects {
            for name in *blobs {
                if stored.insert(name.to_string()) {
                    backend.put(&blob(name), &payload(name)).expect("store");
                    replicas.push(copy(name, "one", ReplicaState::Verified));
                    replicas.push(copy(name, "two", ReplicaState::Verified));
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
            backend,
        }
    }

    fn ledger(&self) -> PathBuf {
        self.root.join("ledger")
    }

    fn open_ledger(&self, retention: RetentionPolicy) -> Janitor {
        Janitor::open(retention, durability(), self.ledger()).expect("open a ledger")
    }

    /// Add an entry after the fact: the way a new upload deduplicates onto content the
    /// archive already holds.
    fn add_entry(&mut self, body: &str, blobs: &[&str]) {
        for name in blobs {
            if self
                .snapshot
                .replicas
                .iter()
                .any(|replica| replica.blob == blob(name))
            {
                continue;
            }
            self.snapshot
                .replicas
                .push(copy(name, "one", ReplicaState::Verified));
            self.snapshot
                .replicas
                .push(copy(name, "two", ReplicaState::Verified));
        }
        self.catalog.push(entry(body, blobs));
    }

    fn counted(&self, name: &str) -> usize {
        let scoped = StorageSnapshot {
            resources: self.snapshot.resources.clone(),
            replicas: self
                .snapshot
                .replicas
                .iter()
                .filter(|replica| replica.blob == blob(name))
                .cloned()
                .collect(),
        };
        evaluate(&durability(), &scoped)
            .expect("policy")
            .verified_replica_count
    }

    fn states(&self, name: &str) -> Vec<ReplicaState> {
        self.snapshot
            .replicas
            .iter()
            .filter(|replica| replica.blob == blob(name))
            .map(|replica| replica.state.clone())
            .collect()
    }

    fn is_stored(&self, name: &str) -> bool {
        self.backend.get(&blob(name)).is_ok()
    }

    fn journal(&self, request: &str) -> String {
        std::fs::read_to_string(self.ledger().join(format!("ukiyo-janitor-{request}.log")))
            .expect("a deletion without a journal is not a deletion")
    }
}

impl Drop for Archive {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn entry(body: &str, blobs: &[&str]) -> ObjectEntry {
    ObjectEntry {
        id: object(body),
        album: AlbumId::new("album").expect("test album id"),
        content: blob(blobs[0]),
        authorized_metadata: blobs.iter().skip(1).map(|name| blob(name)).collect(),
    }
}

/// Criterion: a permitted deletion is refused before its window closes, then purged and
/// recorded.
#[test]
fn a_permitted_deletion_releases_then_purges_and_records_both() {
    let mut archive = Archive::new(
        "permitted",
        &[("holiday", &["holiday.jpg", "holiday.json"])],
    );
    let mut janitor = archive.open_ledger(RetentionPolicy::new(WINDOW));

    let release = janitor
        .release(
            &request("req-1", "holiday", DeletionOrigin::UserRequest),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("an unreferenced object is deletable");
    assert_eq!(release.restorable_until_unix, T0 + WINDOW);
    assert_eq!(
        release.blobs,
        vec![blob("holiday.jpg"), blob("holiday.json")]
    );
    assert_eq!(
        release.permission,
        Permission::Unrequired { blobs: 2 },
        "the record has to say which decision allowed it"
    );
    assert!(release.is_restorable(T0 + WINDOW - 1));
    assert!(!release.is_restorable(T0 + WINDOW));

    let early = janitor
        .purge(
            &object("holiday"),
            &mut archive.backend,
            &archive.catalog,
            &mut archive.snapshot,
            T0 + WINDOW - 1,
        )
        .expect_err("a window that has not closed cannot be purged");
    assert_eq!(
        refusal(&early),
        &Refusal::WindowActive {
            object: object("holiday"),
            restorable_until_unix: T0 + WINDOW,
            now_unix: T0 + WINDOW - 1,
        }
    );
    assert!(
        archive.is_stored("holiday.jpg"),
        "asking early must not destroy anything: {early}"
    );

    let report = janitor
        .purge(
            &object("holiday"),
            &mut archive.backend,
            &archive.catalog,
            &mut archive.snapshot,
            T0 + WINDOW,
        )
        .expect("purge once the window closes");

    assert_eq!(
        report.summary.blobs,
        vec![blob("holiday.jpg"), blob("holiday.json")]
    );
    assert_eq!(report.summary.replicas_retired, 4);
    assert_eq!(
        report.summary.bytes_released,
        payload("holiday.jpg").len() as u64 * 2 + payload("holiday.json").len() as u64 * 2
    );
    assert_eq!(report.summary.purged_at_unix, T0 + WINDOW);
    assert!(
        matches!(report.policy_before.status, PolicyStatus::Compliant),
        "{:?}",
        report.policy_before
    );
    for name in ["holiday.jpg", "holiday.json"] {
        assert_eq!(
            archive.backend.get(&blob(name)),
            Err(BackendError::NotFound { blob: blob(name) }),
            "{name} must be gone from the backend"
        );
        assert_eq!(
            archive.states(name),
            vec![ReplicaState::Deleted, ReplicaState::Deleted]
        );
    }

    assert_eq!(janitor.pending().count(), 0);
    let logged = janitor.purge_log().collect::<Vec<_>>();
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0].object, object("holiday"));
    assert_eq!(logged[0].blobs.len(), 2);

    let journal = archive.journal("req-1");
    assert!(journal.contains("holiday.jpg"), "{journal}");
    assert!(journal.contains("unrequired"), "{journal}");
    assert_eq!(journal.matches("purged").count(), 2, "{journal}");
    assert!(
        journal.contains("user"),
        "the origin is recorded: {journal}"
    );
}

/// Criterion: deletion never removes the last verified replica of content the durability
/// policy still requires — checked at release, and again at purge against a catalog that
/// changed in the window.
#[test]
fn the_last_verified_replica_of_required_content_is_never_removed() {
    let shared = Archive::new(
        "shared",
        &[
            ("holiday", &["holiday.jpg", "holiday.json"]),
            ("reprint", &["holiday.jpg"]),
        ],
    );
    let mut janitor = shared.open_ledger(RetentionPolicy::new(WINDOW));
    let error = janitor
        .release(
            &request("req-1", "holiday", DeletionOrigin::UserRequest),
            &shared.catalog,
            &shared.snapshot,
        )
        .expect_err("reprint reaches the same content, so it is not holiday's to delete");
    assert_eq!(
        refusal(&error),
        &Refusal::RequiredContent {
            blob: blob("holiday.jpg"),
            required_by: object("reprint"),
            protected_until: None,
            counted_replicas: 2,
            replica_deficit: 0,
        }
    );
    assert_eq!(janitor.pending().count(), 0, "a refusal releases nothing");

    // The same guard runs at purge time: an upload that deduplicated onto released
    // content makes it required again after the decision was made.
    let mut dedup = Archive::new("dedup", &[("holiday", &["holiday.jpg"])]);
    let mut janitor = dedup.open_ledger(RetentionPolicy::new(WINDOW));
    janitor
        .release(
            &request("req-2", "holiday", DeletionOrigin::UserRequest),
            &dedup.catalog,
            &dedup.snapshot,
        )
        .expect("nothing else reaches it when the release is made");
    dedup.add_entry("thumbnail", &["holiday.jpg"]);
    let error = janitor
        .purge(
            &object("holiday"),
            &mut dedup.backend,
            &dedup.catalog,
            &mut dedup.snapshot,
            T0 + WINDOW,
        )
        .expect_err("a new referent stops a purge permitted an hour earlier");
    assert_eq!(
        refusal(&error),
        &Refusal::RequiredContent {
            blob: blob("holiday.jpg"),
            required_by: object("thumbnail"),
            protected_until: None,
            counted_replicas: 2,
            replica_deficit: 0,
        }
    );
    assert!(
        dedup.is_stored("holiday.jpg"),
        "the refusal must not have removed anything: {error}"
    );
    assert_eq!(
        dedup.states("holiday.jpg"),
        vec![ReplicaState::Verified, ReplicaState::Verified]
    );
    assert_eq!(
        janitor.due(T0 + WINDOW).len(),
        1,
        "the release stands and the work stays owed"
    );
}

/// Criterion: content deleted inside the retention window can be restored — because a
/// release removes nothing, so restoring is not a recovery operation.
#[test]
fn restoring_inside_the_window_returns_the_content_whole() {
    let archive = Archive::new("restore", &[("holiday", &["holiday.jpg", "holiday.json"])]);
    let mut janitor = archive.open_ledger(RetentionPolicy::new(WINDOW));
    let counted_before = evaluate(&durability(), &archive.snapshot).expect("policy");

    janitor
        .release(
            &request("req-1", "holiday", DeletionOrigin::UserRequest),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("release");

    // While the window waits, the archive is exactly as durable as it was.
    let counted_during = evaluate(&durability(), &archive.snapshot).expect("policy");
    assert_eq!(
        counted_during.verified_replica_count,
        counted_before.verified_replica_count
    );
    assert_eq!(janitor.pending().next().expect("pending").blobs.len(), 2);

    let restored = janitor
        .restore(&object("holiday"), T0 + WINDOW - 1)
        .expect("restore inside the window");
    assert_eq!(restored.intact_blobs, 2);
    assert_eq!(restored.restorable_until_unix, T0 + WINDOW);
    assert_eq!(janitor.pending().count(), 0);
    assert_eq!(janitor.purge_log().count(), 0, "nothing was deleted");

    for name in ["holiday.jpg", "holiday.json"] {
        assert_eq!(
            archive.backend.get(&blob(name)).expect("bytes"),
            payload(name),
            "{name} is still readable after the restore"
        );
        assert_eq!(
            archive.states(name),
            vec![ReplicaState::Verified, ReplicaState::Verified],
            "{name} never stopped counting"
        );
        assert_eq!(archive.counted(name), 2);
    }

    // Released again under a fresh request, the promise starts over rather than resuming.
    let again = janitor
        .release(
            &request("req-2", "holiday", DeletionOrigin::CleanupPass),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("release again");
    assert_eq!(again.restorable_until_unix, T0 + WINDOW);
    assert_eq!(again.request.as_str(), "req-2");
    let lapsed = janitor
        .restore(&object("holiday"), T0 + WINDOW)
        .expect_err("the renewed window has closed");
    assert_eq!(
        refusal(&lapsed),
        &Refusal::RestorationLapsed {
            object: object("holiday"),
            restorable_until_unix: T0 + WINDOW,
            now_unix: T0 + WINDOW,
        }
    );
    assert!(archive.journal("req-1").contains("restore"));
}

/// Retrying a request whose release was restored must not revive the release: the journal
/// says it was withdrawn, so a phantom in-memory release would block every later pass.
#[test]
fn retrying_a_restored_request_is_refused_and_leaves_no_release() {
    let archive = Archive::new("retry-restored", &[("holiday", &["holiday.jpg"])]);
    let mut janitor = archive.open_ledger(RetentionPolicy::new(WINDOW));
    let first = request("req-1", "holiday", DeletionOrigin::UserRequest);
    janitor
        .release(&first, &archive.catalog, &archive.snapshot)
        .expect("release");
    janitor
        .restore(&object("holiday"), T0 + WINDOW - 1)
        .expect("restore inside the window");

    let retry = janitor
        .release(&first, &archive.catalog, &archive.snapshot)
        .expect_err("a closed request cannot be replayed");
    assert_eq!(
        refusal(&retry),
        &Refusal::RequestClosed {
            request: first.id.clone(),
            object: object("holiday"),
        }
    );
    assert_eq!(janitor.pending().count(), 0, "no phantom release");
}

/// Criterion: the window is a deadline, and the refusal names the instant it passed.
#[test]
fn a_restore_after_the_window_is_refused_with_the_instant_it_lapsed() {
    let archive = Archive::new("lapsed", &[("holiday", &["holiday.jpg"])]);
    let mut janitor = archive.open_ledger(RetentionPolicy::new(WINDOW));
    janitor
        .release(
            &request("req-1", "holiday", DeletionOrigin::UserRequest),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("release");

    let error = janitor
        .restore(&object("holiday"), T0 + WINDOW)
        .expect_err("the window has closed at its own instant");
    assert_eq!(
        refusal(&error),
        &Refusal::RestorationLapsed {
            object: object("holiday"),
            restorable_until_unix: T0 + WINDOW,
            now_unix: T0 + WINDOW,
        }
    );
    assert_eq!(
        janitor.pending().count(),
        1,
        "the refusal leaves the purge owed"
    );

    let never = janitor
        .restore(&object("gone"), T0)
        .expect_err("nothing was released for an unknown object");
    assert_eq!(refusal(&never), &Refusal::NotReleased(object("gone")));
}

/// Criterion: the policy states what may never be deleted, and a pin added while content
/// waits out its window still holds at purge time — the only stage that destroys anything.
#[test]
fn pinned_content_survives_both_stages_of_a_deletion() {
    let mut archive = Archive::new(
        "pinned",
        &[("holiday", &["holiday.jpg"]), ("keep", &["keep.jpg"])],
    );

    // A release made while nothing is pinned at all.
    let mut janitor = archive.open_ledger(RetentionPolicy::new(WINDOW));
    let release = janitor
        .release(
            &request("req-1", "holiday", DeletionOrigin::UserRequest),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("holiday is deletable before anything names it");
    assert_eq!(release.permission, Permission::Unrequired { blobs: 1 });
    drop(janitor);

    // The next pass runs under a policy that now pins the blob. The decision survives, and
    // so does the payload: a pin is re-read at purge, not only at release.
    let mut janitor =
        archive.open_ledger(RetentionPolicy::new(WINDOW).pinning(Pin::Blob(blob("holiday.jpg"))));
    assert_eq!(
        janitor.pending().count(),
        1,
        "an earlier decision is not forgotten by a policy change"
    );
    let error = janitor
        .purge(
            &object("holiday"),
            &mut archive.backend,
            &archive.catalog,
            &mut archive.snapshot,
            T0 + WINDOW,
        )
        .expect_err("a pin added during the window has to hold");
    assert_eq!(
        refusal(&error),
        &Refusal::Pinned {
            object: object("holiday"),
            pin: Pin::Blob(blob("holiday.jpg")),
        }
    );
    assert!(
        archive.is_stored("holiday.jpg"),
        "a pin must not cost the payload"
    );

    // An object pin is absolute from the first look, so no window ever opens.
    let mut janitor =
        archive.open_ledger(RetentionPolicy::new(WINDOW).pinning(Pin::Object(object("keep"))));
    let error = janitor
        .release(
            &request("req-2", "keep", DeletionOrigin::Operator),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect_err("a pinned object cannot be released");
    assert_eq!(
        refusal(&error),
        &Refusal::Pinned {
            object: object("keep"),
            pin: Pin::Object(object("keep")),
        }
    );
    assert_eq!(
        janitor.pending().count(),
        1,
        "a refusal releases nothing new"
    );
    janitor
        .release(
            &request("req-3", "holiday", DeletionOrigin::CleanupPass),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect_err("its window is already open under req-1");
    assert!(
        archive.is_stored("keep.jpg"),
        "a pinned object never opened a window, so its content stands"
    );
    drop(janitor);

    // With nothing pinning it, the pass that follows does remove the content.
    let mut janitor = archive.open_ledger(RetentionPolicy::new(WINDOW));
    let pass = janitor
        .cleanup_pass(
            &mut archive.backend,
            &archive.catalog,
            &mut archive.snapshot,
            T0 + WINDOW,
        )
        .expect("the pin was the only thing holding it");
    assert_eq!(pass.purged.len(), 1);
    assert_eq!(pass.refused, Vec::new());
    assert!(!archive.is_stored("holiday.jpg"));
}

/// A pass that has nothing to refuse removes everything due, in object order.
#[test]
fn a_cleanup_pass_purges_everything_due() {
    let mut archive = Archive::new(
        "pass",
        &[
            ("holiday", &["holiday.jpg"]),
            ("third", &["third.jpg", "third.json"]),
        ],
    );
    let mut janitor = archive.open_ledger(RetentionPolicy::new(WINDOW));
    janitor
        .release(
            &request("req-1", "third", DeletionOrigin::CleanupPass),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("release third");
    janitor
        .release(
            &request("req-2", "holiday", DeletionOrigin::UserRequest),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("release holiday");

    let pass = janitor
        .cleanup_pass(
            &mut archive.backend,
            &archive.catalog,
            &mut archive.snapshot,
            T0 + WINDOW,
        )
        .expect("a pass runs to completion");
    assert_eq!(pass.refused, Vec::new());
    assert_eq!(pass.purged.len(), 2);
    assert_eq!(
        pass.purged
            .iter()
            .map(|report| report.summary.object.to_string())
            .collect::<Vec<_>>(),
        vec![object("holiday").to_string(), object("third").to_string()],
        "a pass proceeds in object order, not request order"
    );
    assert!(janitor.pending().count() == 0 && janitor.purge_log().count() == 2);
    for name in ["holiday.jpg", "third.jpg", "third.json"] {
        assert!(!archive.is_stored(name), "{name} is due and gone");
    }
}

/// A refusal is an outcome, not a fault: the pass records it and carries on.
#[test]
fn a_pass_refuses_one_object_and_purges_the_next() {
    let mut archive = Archive::new(
        "refusing-pass",
        &[("holiday", &["holiday.jpg"]), ("keep", &["keep.jpg"])],
    );
    let mut janitor = archive.open_ledger(RetentionPolicy::new(WINDOW));
    janitor
        .release(
            &request("req-1", "holiday", DeletionOrigin::UserRequest),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("release holiday");
    janitor
        .release(
            &request("req-2", "keep", DeletionOrigin::RetentionExpiry),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("release keep");
    // Deduplication makes `holiday.jpg` required again while its window waits;
    // `keep.jpg` stays unreachable.
    archive.add_entry("reprint", &["holiday.jpg"]);

    let pass = janitor
        .cleanup_pass(
            &mut archive.backend,
            &archive.catalog,
            &mut archive.snapshot,
            T0 + WINDOW,
        )
        .expect("a refusal is an outcome, not a fault");
    assert_eq!(pass.purged.len(), 1, "keep went, holiday stayed");
    assert_eq!(pass.purged[0].summary.object, object("keep"));
    assert_eq!(pass.refused.len(), 1);
    assert_eq!(pass.refused[0].0, object("holiday"));
    assert_eq!(
        pass.refused[0].1,
        Refusal::RequiredContent {
            blob: blob("holiday.jpg"),
            required_by: object("reprint"),
            protected_until: None,
            counted_replicas: 2,
            replica_deficit: 0,
        }
    );
    assert!(archive.is_stored("holiday.jpg"));
    assert_eq!(
        janitor.pending().count(),
        1,
        "the refusal leaves the work owed"
    );
}

/// Retrying one request must not open a second window or write a second decision.
#[test]
fn a_repeated_request_reuses_the_decision_it_already_made() {
    let archive = Archive::new("retry", &[("holiday", &["holiday.jpg"])]);
    let mut janitor = archive.open_ledger(RetentionPolicy::new(WINDOW));
    let first = janitor
        .release(
            &request("req-1", "holiday", DeletionOrigin::UserRequest),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("release");

    // Same identifier, same object: a retry, reported as the original decision even
    // though the caller gave a different reason this time.
    let repeated = janitor
        .release(
            &request("req-1", "holiday", DeletionOrigin::CleanupPass),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("a retry is not an error");
    assert_eq!(repeated, first);
    assert_eq!(janitor.pending().count(), 1);

    // A second identifier for the same object is refused, and says when the first closes.
    let clash = janitor
        .release(
            &request("req-2", "holiday", DeletionOrigin::UserRequest),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect_err("one object has one window");
    assert_eq!(
        refusal(&clash),
        &Refusal::AlreadyReleased {
            object: object("holiday"),
            restorable_until_unix: T0 + WINDOW,
        }
    );

    // One identifier cannot describe two objects' deletions.
    let mismatch = janitor
        .release(
            &request("req-1", "somewhere-else", DeletionOrigin::UserRequest),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect_err("that journal belongs to holiday");
    assert_eq!(
        refusal(&mismatch),
        &Refusal::RequestIdMismatch {
            request: RequestId::new("req-1").expect("test id"),
            known: object("holiday"),
        }
    );

    assert_eq!(
        archive.journal("req-1").matches("\tcheckpoint\t").count(),
        1
    );
    assert_eq!(
        archive.journal("req-1").lines().count(),
        2,
        "one start and one decision, however many times the request is replayed"
    );
}

/// A deletion must be for content the archive actually holds.
#[test]
fn an_unknown_object_is_refused_rather_than_treated_as_already_deleted() {
    let archive = Archive::new("unknown", &[("holiday", &["holiday.jpg"])]);
    let mut janitor = archive.open_ledger(RetentionPolicy::new(WINDOW));
    let error = janitor
        .release(
            &request("req-1", "typo", DeletionOrigin::UserRequest),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect_err("nothing is named typo");
    assert_eq!(refusal(&error), &Refusal::UnknownObject(object("typo")));
    assert_eq!(janitor.pending().count(), 0);
    assert!(!archive.ledger().join("ukiyo-janitor-req-1.log").exists());
}

/// An object pin added after a sharing entry was released still protects the blob they
/// share: the pin is on what the entry answers for, not on its release state.
#[test]
fn a_pin_on_an_entry_that_shares_the_blob_stops_the_other_purge() {
    let mut archive = Archive::new("pin-sharer", &[("holiday", &["holiday.jpg"])]);
    let mut janitor = archive.open_ledger(RetentionPolicy::new(WINDOW));
    janitor
        .release(
            &request("req-1", "holiday", DeletionOrigin::UserRequest),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("first release");
    archive.add_entry("reprint", &["holiday.jpg"]);
    janitor
        .release(
            &request_at(
                "req-2",
                "reprint",
                DeletionOrigin::RetentionExpiry,
                T0 + WINDOW + 1,
            ),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("the first window had lapsed");
    drop(janitor);

    let mut pinned =
        archive.open_ledger(RetentionPolicy::new(WINDOW).pinning(Pin::Object(object("reprint"))));
    let error = pinned
        .purge(
            &object("holiday"),
            &mut archive.backend,
            &archive.catalog,
            &mut archive.snapshot,
            T0 + WINDOW * 3,
        )
        .expect_err("reprint is pinned, and it shares this blob");
    assert_eq!(
        refusal(&error),
        &Refusal::RequiredContent {
            blob: blob("holiday.jpg"),
            required_by: object("reprint"),
            protected_until: None,
            counted_replicas: 2,
            replica_deficit: 0,
        }
    );
    assert!(archive.is_stored("holiday.jpg"));
}

/// A request id that itself begins with the ledger prefix still names its own journal.
#[test]
fn a_request_id_that_repeats_the_ledger_prefix_reopens_its_ledger() {
    let mut archive = Archive::new("prefixed-id", &[("holiday", &["holiday.jpg"])]);
    let mut janitor = archive.open_ledger(RetentionPolicy::new(WINDOW));
    janitor
        .release(
            &request("ukiyo-janitor-req", "holiday", DeletionOrigin::UserRequest),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("release");
    drop(janitor);

    let reopened = archive.open_ledger(RetentionPolicy::new(WINDOW));
    let pending = reopened.pending().next().expect("replayed release");
    assert_eq!(pending.request.as_str(), "ukiyo-janitor-req");
    let _ = &mut archive;
}

/// Two releases that share one blob resolve in window order rather than deadlocking, and
/// the later one records that it resolved a sharing rather than found none.
#[test]
fn shared_content_waits_for_the_later_window_and_then_goes() {
    let mut archive = Archive::new("shared-order", &[("holiday", &["holiday.jpg"])]);
    let mut janitor = archive.open_ledger(RetentionPolicy::new(WINDOW));
    janitor
        .release(
            &request("req-1", "holiday", DeletionOrigin::UserRequest),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("first release");
    // A deduplicated entry appears inside the first window, so it is protected: purging
    // `holiday` now would strand `reprint` while `reprint` is still restorable.
    archive.add_entry("reprint", &["holiday.jpg"]);
    let early = janitor
        .release(
            &request_at("req-2", "reprint", DeletionOrigin::RetentionExpiry, T0 + 10),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect_err("holiday is answerable for its content until T0 + 60");
    assert_eq!(
        refusal(&early),
        &Refusal::RequiredContent {
            blob: blob("holiday.jpg"),
            required_by: object("holiday"),
            protected_until: Some(T0 + WINDOW),
            counted_replicas: 2,
            replica_deficit: 0,
        }
    );

    // Once holiday's window has closed, reprint can be released: whatever shares its
    // content is doomed too, and that has to be recorded as a resolved sharing.
    let second = janitor
        .release(
            &request_at(
                "req-3",
                "reprint",
                DeletionOrigin::RetentionExpiry,
                T0 + WINDOW + 1,
            ),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("the first window had lapsed");
    assert_eq!(
        second.permission,
        Permission::LapsedSharing {
            blobs: 1,
            shared: 1
        },
        "the record says the sharing was resolved, not absent"
    );
    assert_eq!(second.restorable_until_unix, T0 + WINDOW * 2 + 1);

    // Purging the earlier release is still refused while the later window is open.
    let error = janitor
        .purge(
            &object("holiday"),
            &mut archive.backend,
            &archive.catalog,
            &mut archive.snapshot,
            T0 + WINDOW + 2,
        )
        .expect_err("reprint is still restorable");
    assert_eq!(
        refusal(&error),
        &Refusal::RequiredContent {
            blob: blob("holiday.jpg"),
            required_by: object("reprint"),
            protected_until: Some(T0 + WINDOW * 2 + 1),
            counted_replicas: 2,
            replica_deficit: 0,
        }
    );

    // With both windows closed, one pass removes the shared content exactly once.
    let pass = janitor
        .cleanup_pass(
            &mut archive.backend,
            &archive.catalog,
            &mut archive.snapshot,
            T0 + WINDOW * 2 + 1,
        )
        .expect("both windows have closed");
    assert_eq!(pass.purged.len(), 2, "{:?}", pass.refused);
    assert_eq!(pass.refused, Vec::new());
    assert_eq!(archive.counted("holiday.jpg"), 0);
    assert_eq!(
        archive.backend.get(&blob("holiday.jpg")),
        Err(BackendError::NotFound {
            blob: blob("holiday.jpg")
        })
    );
    // The second release retired no copies of its own: the first pass had already
    // removed the shared payload, and a purge that repeats a delete says so.
    assert_eq!(pass.purged[1].summary.replicas_retired, 0);
}

/// A copy the lifecycle model will not carry to `Deleted` stops the purge before any
/// payload is removed, rather than half-deleting content.
#[test]
fn a_copy_that_cannot_be_retired_stops_the_purge_before_anything_is_lost() {
    let mut archive = Archive::new("stuck", &[("holiday", &["holiday.jpg", "holiday.json"])]);
    // `holiday.json` has a copy still being written by a replication job.
    for replica in archive
        .snapshot
        .replicas
        .iter_mut()
        .filter(|replica| replica.blob == blob("holiday.json"))
    {
        replica.state = ReplicaState::Planned;
    }
    let mut janitor = archive.open_ledger(RetentionPolicy::new(WINDOW));
    janitor
        .release(
            &request("req-1", "holiday", DeletionOrigin::UserRequest),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("release");

    let error = janitor
        .purge(
            &object("holiday"),
            &mut archive.backend,
            &archive.catalog,
            &mut archive.snapshot,
            T0 + WINDOW,
        )
        .expect_err("a planned copy cannot be retired");
    assert_eq!(
        refusal(&error),
        &Refusal::IllegalTransition {
            replica: ReplicaId("one:holiday.json".into()),
            from: ReplicaState::Planned,
            to: ReplicaState::DeletePending,
        }
    );
    for name in ["holiday.jpg", "holiday.json"] {
        assert!(
            archive.is_stored(name),
            "{name} must survive a refused purge"
        );
    }
    assert_eq!(
        archive.states("holiday.jpg"),
        vec![ReplicaState::Verified, ReplicaState::Verified],
        "the refusal leaves the snapshot exactly as it was"
    );
}

/// Removing content changes the archive's total, and the report shows it rather than
/// leaving an operator to infer it.
#[test]
fn a_purge_reports_the_durability_consequence_of_removing_content() {
    let mut archive = Archive::new(
        "report",
        &[("holiday", &["holiday.jpg"]), ("keep", &["keep.jpg"])],
    );
    let mut janitor = archive.open_ledger(RetentionPolicy::new(WINDOW));
    janitor
        .release(
            &request("req-1", "holiday", DeletionOrigin::UserRequest),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("release");
    janitor
        .release(
            &request("req-2", "keep", DeletionOrigin::CleanupPass),
            &archive.catalog,
            &archive.snapshot,
        )
        .expect("release");

    let report = janitor
        .purge(
            &object("holiday"),
            &mut archive.backend,
            &archive.catalog,
            &mut archive.snapshot,
            T0 + WINDOW,
        )
        .expect("purge");
    assert_eq!(
        report.policy_before.verified_replica_count - report.policy.verified_replica_count,
        2,
        "the pass removed exactly the copies it said it did"
    );
    assert_eq!(archive.counted("keep.jpg"), 2, "what remains is untouched");
    assert_eq!(
        report.summary.bytes_released,
        payload("holiday.jpg").len() as u64 * 2
    );
    assert_eq!(
        janitor.pending().count(),
        1,
        "the other release is still waiting"
    );
}
