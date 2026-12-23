//! Conformance suite shared by every [`BlobBackend`] adapter.
//!
//! Each contract rule is one public function taking the backend under test, so
//! an adapter is checked against the same observable behaviour without
//! rewriting a single assertion. A rule that fails names the backend and the
//! rule it broke. See `tests/storage-contract/README.md` for how to plug a
//! backend in.

pub mod reference;

use storage_backend::{BackendError, BlobBackend, StoredBlob, VerificationOutcome};
use storage_model::BlobId;

/// The backend under test and a factory for fresh instances over the same
/// storage.
pub struct Conformance<'a> {
    /// Backend name used in failure messages, for example `local-fs`.
    pub name: &'a str,
    /// Builds a backend instance. Calling it twice must return two handles over
    /// the same underlying storage, so the reopen rule can be checked.
    pub make: Box<dyn Fn() -> Box<dyn BlobBackend> + 'a>,
}

impl Conformance<'_> {
    /// Unwraps a backend result, reporting an unexpected error as a violation
    /// of `rule` by this backend.
    pub fn expect_ok<T>(&self, rule: &str, result: Result<T, BackendError>) -> T {
        result.unwrap_or_else(|error| panic!("{}: {rule} failed with {error}", self.name))
    }
}

fn blob(rule: &str) -> BlobId {
    BlobId(format!("conformance-{rule}"))
}

/// `get` returns exactly the bytes `put` stored.
pub fn put_then_get_roundtrips(conformance: &Conformance<'_>) {
    let rule = "put_then_get_roundtrips";
    let mut backend = (conformance.make)();
    let blob = blob("roundtrip");
    let payload = b"ukiyo payload".to_vec();
    conformance.expect_ok(rule, backend.put(&blob, &payload));
    assert_eq!(
        conformance.expect_ok(rule, backend.get(&blob)),
        payload,
        "{}: {rule} must return the stored bytes unchanged",
        conformance.name
    );
}

/// A zero-length payload is a stored blob, not an absent one.
pub fn empty_payloads_roundtrip(conformance: &Conformance<'_>) {
    let rule = "empty_payloads_roundtrip";
    let mut backend = (conformance.make)();
    let blob = blob("empty");
    conformance.expect_ok(rule, backend.put(&blob, &[]));
    assert_eq!(
        conformance.expect_ok(rule, backend.get(&blob)),
        Vec::<u8>::new(),
        "{}: {rule} must read an empty payload back as empty",
        conformance.name
    );
    assert_eq!(
        conformance.expect_ok(rule, backend.list()),
        vec![StoredBlob {
            blob,
            size_bytes: 0
        }],
        "{}: {rule} must list an empty payload with size 0",
        conformance.name
    );
}

/// Blobs are immutable: a second `put` reports [`BackendError::AlreadyExists`]
/// and leaves the first payload in place.
pub fn put_is_create_only(conformance: &Conformance<'_>) {
    let rule = "put_is_create_only";
    let mut backend = (conformance.make)();
    let blob = blob("immutable");
    conformance.expect_ok(rule, backend.put(&blob, b"first"));
    assert_eq!(
        backend.put(&blob, b"second"),
        Err(BackendError::AlreadyExists { blob: blob.clone() }),
        "{}: {rule} must reject a second put instead of overwriting",
        conformance.name
    );
    assert_eq!(
        conformance.expect_ok(rule, backend.get(&blob)),
        b"first".to_vec(),
        "{}: {rule} must keep the originally stored payload",
        conformance.name
    );
}

/// Reading, verifying or syncing a blob that was never stored reports
/// [`BackendError::NotFound`].
pub fn absent_blobs_report_not_found(conformance: &Conformance<'_>) {
    let rule = "absent_blobs_report_not_found";
    let mut backend = (conformance.make)();
    let blob = blob("absent");
    assert_eq!(
        backend.get(&blob),
        Err(BackendError::NotFound { blob: blob.clone() }),
        "{}: {rule} must fail a get with NotFound",
        conformance.name
    );
    assert_eq!(
        backend.verify(&blob, b"anything"),
        Err(BackendError::NotFound { blob: blob.clone() }),
        "{}: {rule} must fail a verify with NotFound",
        conformance.name
    );
    assert_eq!(
        backend.sync(&blob),
        Err(BackendError::NotFound { blob }),
        "{}: {rule} must fail a sync with NotFound",
        conformance.name
    );
}

/// `verify` compares the stored payload and reports a difference as
/// [`VerificationOutcome::Mismatched`] rather than as an error.
pub fn verify_compares_the_stored_payload(conformance: &Conformance<'_>) {
    let rule = "verify_compares_the_stored_payload";
    let mut backend = (conformance.make)();
    let blob = blob("verify");
    conformance.expect_ok(rule, backend.put(&blob, b"correct"));
    assert_eq!(
        conformance.expect_ok(rule, backend.verify(&blob, b"correct")),
        VerificationOutcome::Matched,
        "{}: {rule} must match the stored bytes",
        conformance.name
    );
    assert_eq!(
        conformance.expect_ok(rule, backend.verify(&blob, b"corrupted")),
        VerificationOutcome::Mismatched,
        "{}: {rule} must report differing bytes as Mismatched",
        conformance.name
    );
}

/// A synced write is readable from a backend instance opened afterwards.
/// Backends that do not declare `durable_reopen` cannot promise this and are
/// skipped rather than passed by accident.
pub fn synced_writes_survive_a_reopen(conformance: &Conformance<'_>) {
    let rule = "synced_writes_survive_a_reopen";
    let blob = blob("durable");
    let payload = b"durable payload".to_vec();
    {
        let mut backend = (conformance.make)();
        if !backend.capabilities().durable_reopen {
            return;
        }
        conformance.expect_ok(rule, backend.put(&blob, &payload));
        conformance.expect_ok(rule, backend.sync(&blob));
    }
    let reopened = (conformance.make)();
    assert_eq!(
        conformance.expect_ok(rule, reopened.get(&blob)),
        payload,
        "{}: {rule} must read the payload back after reopening",
        conformance.name
    );
}

/// `delete` removes the blob and succeeds when it is already gone, so cleanup
/// can be replayed after an interruption.
pub fn delete_removes_and_replays(conformance: &Conformance<'_>) {
    let rule = "delete_removes_and_replays";
    let mut backend = (conformance.make)();
    let blob = blob("delete");
    conformance.expect_ok(rule, backend.put(&blob, b"payload"));
    conformance.expect_ok(rule, backend.delete(&blob));
    assert_eq!(
        backend.get(&blob),
        Err(BackendError::NotFound { blob: blob.clone() }),
        "{}: {rule} must make the blob unreadable",
        conformance.name
    );
    assert_eq!(
        backend.delete(&blob),
        Ok(()),
        "{}: {rule} must succeed on an already deleted blob",
        conformance.name
    );
}

/// A deleted blob leaves no trace: it drops out of `list`, and its identifier
/// can be stored again. `list` is how reconciliation compares two backends, so a
/// tombstone would be read as a copy that is still there. And cleanup is what an
/// interrupted migration replays before it retries a copy, so an identifier that
/// stayed refused as [`BackendError::AlreadyExists`] would make the retry
/// impossible.
pub fn delete_leaves_no_trace(conformance: &Conformance<'_>) {
    let rule = "delete_leaves_no_trace";
    let mut backend = (conformance.make)();
    let kept = blob("trace-kept");
    let gone = blob("trace-gone");
    conformance.expect_ok(rule, backend.put(&kept, b"kept"));
    conformance.expect_ok(rule, backend.put(&gone, b"gone"));
    conformance.expect_ok(rule, backend.delete(&gone));
    assert_eq!(
        conformance.expect_ok(rule, backend.list()),
        vec![StoredBlob {
            blob: kept,
            size_bytes: 4
        }],
        "{}: {rule} must drop a deleted blob from the listing, not keep a tombstone",
        conformance.name
    );
    conformance.expect_ok(rule, backend.put(&gone, b"stored again"));
    assert_eq!(
        conformance.expect_ok(rule, backend.get(&gone)),
        b"stored again".to_vec(),
        "{}: {rule} must let a deleted identifier be stored again",
        conformance.name
    );
}

/// `list` reports every stored blob with its size, in ascending identifier
/// order, so reconciliation can compare two backends deterministically.
pub fn list_reports_sizes_in_ascending_order(conformance: &Conformance<'_>) {
    let rule = "list_reports_sizes_in_ascending_order";
    let mut backend = (conformance.make)();
    let late = blob("list-late");
    let early = blob("list-early");
    conformance.expect_ok(rule, backend.put(&late, b"aaaa"));
    conformance.expect_ok(rule, backend.put(&early, b"bb"));
    assert_eq!(
        conformance.expect_ok(rule, backend.list()),
        vec![
            StoredBlob {
                blob: early,
                size_bytes: 2
            },
            StoredBlob {
                blob: late,
                size_bytes: 4
            }
        ],
        "{}: {rule} must list every blob with its size, sorted",
        conformance.name
    );
}
