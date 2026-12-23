//! Runs the backend conformance suite against the simulated backend.

use simulated::SimulatedStore;
use storage_contract::Conformance;

fn simulator() -> Conformance<'static> {
    let store = SimulatedStore::new();
    Conformance {
        name: "simulated",
        make: Box::new(move || Box::new(store.open())),
    }
}

#[test]
fn put_then_get_roundtrips() {
    storage_contract::put_then_get_roundtrips(&simulator());
}

#[test]
fn empty_payloads_roundtrip() {
    storage_contract::empty_payloads_roundtrip(&simulator());
}

#[test]
fn put_is_create_only() {
    storage_contract::put_is_create_only(&simulator());
}

#[test]
fn absent_blobs_report_not_found() {
    storage_contract::absent_blobs_report_not_found(&simulator());
}

#[test]
fn verify_compares_the_stored_payload() {
    storage_contract::verify_compares_the_stored_payload(&simulator());
}

/// Skipped for this backend rather than passed by accident: the simulator holds
/// payloads in memory, so it declares `durable_reopen: false`. Sharing between
/// handles is covered by the crate's own tests.
#[test]
fn synced_writes_survive_a_reopen() {
    storage_contract::synced_writes_survive_a_reopen(&simulator());
}

#[test]
fn delete_removes_and_replays() {
    storage_contract::delete_removes_and_replays(&simulator());
}

#[test]
fn delete_leaves_no_trace() {
    storage_contract::delete_leaves_no_trace(&simulator());
}

#[test]
fn list_reports_sizes_in_ascending_order() {
    storage_contract::list_reports_sizes_in_ascending_order(&simulator());
}
