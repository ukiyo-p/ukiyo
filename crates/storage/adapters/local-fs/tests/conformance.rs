//! Runs the backend conformance suite against the local filesystem adapter.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use local_fs::LocalFsBackend;
use storage_contract::Conformance;

static ROOT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A backend over a root of its own, so no rule sees another rule's blobs, plus
/// the root to remove afterwards. `make` returns a fresh handle over that same
/// root every time it is called, which is what the reopen rule checks.
fn adapter() -> (Conformance<'static>, PathBuf) {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sequence = ROOT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("ukiyo-local-fs-conformance-{nonce}-{sequence}"));
    let shared = root.clone();
    let conformance = Conformance {
        name: "local-fs",
        make: Box::new(move || Box::new(LocalFsBackend::open(shared.clone()))),
    };
    (conformance, root)
}

#[test]
fn put_then_get_roundtrips() {
    let (conformance, root) = adapter();
    storage_contract::put_then_get_roundtrips(&conformance);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn empty_payloads_roundtrip() {
    let (conformance, root) = adapter();
    storage_contract::empty_payloads_roundtrip(&conformance);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn put_is_create_only() {
    let (conformance, root) = adapter();
    storage_contract::put_is_create_only(&conformance);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn absent_blobs_report_not_found() {
    let (conformance, root) = adapter();
    storage_contract::absent_blobs_report_not_found(&conformance);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn verify_compares_the_stored_payload() {
    let (conformance, root) = adapter();
    storage_contract::verify_compares_the_stored_payload(&conformance);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn synced_writes_survive_a_reopen() {
    let (conformance, root) = adapter();
    storage_contract::synced_writes_survive_a_reopen(&conformance);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn delete_removes_and_replays() {
    let (conformance, root) = adapter();
    storage_contract::delete_removes_and_replays(&conformance);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn delete_leaves_no_trace() {
    let (conformance, root) = adapter();
    storage_contract::delete_leaves_no_trace(&conformance);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn list_reports_sizes_in_ascending_order() {
    let (conformance, root) = adapter();
    storage_contract::list_reports_sizes_in_ascending_order(&conformance);
    let _ = fs::remove_dir_all(&root);
}
