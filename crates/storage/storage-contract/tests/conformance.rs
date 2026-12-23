//! Runs the backend conformance suite against the in-memory reference backend.

use storage_contract::Conformance;
use storage_contract::reference::InMemoryBackend;

fn reference() -> Conformance<'static> {
    Conformance {
        name: "in-memory-reference",
        make: Box::new(|| Box::new(InMemoryBackend::new())),
    }
}

#[test]
fn put_then_get_roundtrips() {
    storage_contract::put_then_get_roundtrips(&reference());
}

#[test]
fn empty_payloads_roundtrip() {
    storage_contract::empty_payloads_roundtrip(&reference());
}

#[test]
fn put_is_create_only() {
    storage_contract::put_is_create_only(&reference());
}

#[test]
fn absent_blobs_report_not_found() {
    storage_contract::absent_blobs_report_not_found(&reference());
}

#[test]
fn verify_compares_the_stored_payload() {
    storage_contract::verify_compares_the_stored_payload(&reference());
}

#[test]
fn synced_writes_survive_a_reopen() {
    storage_contract::synced_writes_survive_a_reopen(&reference());
}

#[test]
fn delete_removes_and_replays() {
    storage_contract::delete_removes_and_replays(&reference());
}

#[test]
fn delete_leaves_no_trace() {
    storage_contract::delete_leaves_no_trace(&reference());
}

#[test]
fn list_reports_sizes_in_ascending_order() {
    storage_contract::list_reports_sizes_in_ascending_order(&reference());
}
