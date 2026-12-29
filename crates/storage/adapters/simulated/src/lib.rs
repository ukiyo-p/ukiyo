//! Simulated blob backend with deterministic fault and latency injection.
//!
//! The simulator holds payloads in memory behind the same [`BlobBackend`]
//! surface a real adapter implements, and adds a control plane: an injected
//! fault makes chosen operations fail on demand, and a per-operation latency
//! figure is accounted rather than slept, so a test that models a slow, damaged
//! or unreachable resource stays deterministic and finishes in milliseconds.
//!
//! Nothing here touches a filesystem, a network or a provider. Handles over one
//! [`SimulatedStore`] share its payloads, faults and counters, so a test can
//! damage a store or take it offline from outside the handle that observes the
//! consequence — which is what makes reconciliation, scrub and repair paths
//! testable before any real backend exists.
//!
//! Two limits are deliberate. A store is single-threaded (`Rc<RefCell<_>>`),
//! matching the rest of the workspace, where no contract type is `Send`. And
//! [`BackendCapabilities::durable_reopen`] stays false: payloads live only in
//! memory, so a simulated replica must never be counted as durable. A synced
//! payload is readable from a handle opened afterwards because handles share
//! one store, which is sharing, not a durability promise.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

use storage_backend::{
    BackendCapabilities, BackendError, BlobBackend, StoredBlob, VerificationOutcome,
};
use storage_model::BlobId;

/// A backend operation a fault or a latency figure can be attached to.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Operation {
    Put,
    Get,
    Verify,
    Sync,
    Delete,
    List,
}

/// An operation-level failure the simulator injects.
///
/// A fault is matched before the store is touched, so an operation it rejects
/// changes nothing: no payload is written and no served call is counted. The
/// rejection is reported as [`BackendError::Unavailable`], which is how a real
/// adapter reports an unreachable, read-only or full resource — a full disk is
/// modelled with a fault on [`Operation::Put`] rather than with capacity
/// accounting, because capacity is a resource attribute placement already
/// checks (ADR-0002).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Fault {
    /// Operation this fault rejects.
    pub operation: Operation,
    /// Restricts the fault to one blob; `None` matches every blob.
    pub blob: Option<BlobId>,
    /// How many matching calls still fail. `None` keeps failing until
    /// [`SimulatedStore::clear_faults`].
    pub remaining: Option<usize>,
    /// Reason reported inside [`BackendError::Unavailable`].
    pub reason: String,
}

impl Fault {
    /// Fails every matching call until the faults are cleared: an outage, a
    /// read-only mount, a revoked credential.
    pub fn outage(operation: Operation, reason: impl Into<String>) -> Self {
        Self {
            operation,
            blob: None,
            remaining: None,
            reason: reason.into(),
        }
    }

    /// Fails the next `times` matching calls and then clears itself, so a test
    /// can model a transient failure that a retry survives.
    pub fn transient(operation: Operation, times: usize, reason: impl Into<String>) -> Self {
        Self {
            operation,
            blob: None,
            remaining: Some(times),
            reason: reason.into(),
        }
    }

    /// Restricts this fault to one blob.
    pub fn on_blob(mut self, blob: BlobId) -> Self {
        self.blob = Some(blob);
        self
    }

    fn matches(&self, operation: Operation, blob: Option<&BlobId>) -> bool {
        self.operation == operation && self.blob.as_ref().is_none_or(|target| Some(target) == blob)
    }
}

/// What one store has done for a single operation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OperationStats {
    /// Per-call delay the store is configured with.
    pub configured_latency: Duration,
    /// Calls that reached the store, including the ones it refused as
    /// [`BackendError::AlreadyExists`] or [`BackendError::NotFound`].
    pub calls: u64,
    /// Calls a fault rejected before they reached the store.
    pub failures: u64,
    /// `calls` × `configured_latency`: the delay this store accounted for. It
    /// is never slept, so a slow resource costs a test nothing. A product past
    /// [`Duration::MAX`] stops there: a long run is still a reading.
    pub accounted_latency: Duration,
}

#[derive(Clone, Debug, Default)]
struct StoreState {
    payloads: BTreeMap<String, Vec<u8>>,
    faults: Vec<Fault>,
    latency: BTreeMap<Operation, Duration>,
    calls: BTreeMap<Operation, u64>,
    failures: BTreeMap<Operation, u64>,
}

/// Shared simulated storage: payloads plus the fault and latency programme.
///
/// Cloning a store yields another handle over the same state, not a copy of it.
#[derive(Clone, Debug, Default)]
pub struct SimulatedStore {
    state: Rc<RefCell<StoreState>>,
}

impl SimulatedStore {
    /// An empty store, with no faults and no latency configured.
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens a backend handle over this store.
    pub fn open(&self) -> SimulatedBackend {
        SimulatedBackend {
            state: Rc::clone(&self.state),
        }
    }

    /// Adds a fault. Faults are matched in injection order, so when several
    /// match an operation the first injected reports its reason. A fault with no
    /// remaining calls has nothing left to fail and is not stored.
    pub fn inject(&self, fault: Fault) {
        if fault.remaining == Some(0) {
            return;
        }
        self.state.borrow_mut().faults.push(fault);
    }

    /// Removes every fault, so the store serves all operations again. Payloads
    /// and counters are kept.
    pub fn clear_faults(&self) {
        self.state.borrow_mut().faults.clear();
    }

    /// Sets the delay one call to `operation` accounts for.
    pub fn set_latency(&self, operation: Operation, delay: Duration) {
        self.state.borrow_mut().latency.insert(operation, delay);
    }

    /// Calls, failures and accounted latency for one operation.
    pub fn stats(&self, operation: Operation) -> OperationStats {
        let state = self.state.borrow();
        let configured_latency = state.latency.get(&operation).copied().unwrap_or_default();
        let calls = state.calls.get(&operation).copied().unwrap_or_default();
        OperationStats {
            configured_latency,
            calls,
            failures: state.failures.get(&operation).copied().unwrap_or_default(),
            // `Duration::saturating_mul` takes a `u32`. Casting `calls` wraps a
            // count past `u32::MAX` (4_294_967_296 calls becomes 0), so the
            // reading is no longer the product the field documents. Fold the
            // full `u64` count and stop at `Duration::MAX`.
            accounted_latency: accounted_latency(configured_latency, calls),
        }
    }

    /// Overwrites a stored payload without going through `put`, modelling the
    /// silent damage immutability cannot prevent. Reports
    /// [`BackendError::NotFound`] when the blob is not stored, so a test naming
    /// the wrong blob fails instead of passing quietly.
    pub fn corrupt(&self, blob: &BlobId, bytes: &[u8]) -> Result<(), BackendError> {
        let mut state = self.state.borrow_mut();
        match state.payloads.get_mut(&blob.0) {
            Some(payload) => {
                *payload = bytes.to_vec();
                Ok(())
            }
            None => Err(BackendError::NotFound { blob: blob.clone() }),
        }
    }

    /// Drops a stored payload that nothing deleted, modelling a replica lost
    /// with its resource. Reports [`BackendError::NotFound`] when the blob is
    /// not stored.
    pub fn lose(&self, blob: &BlobId) -> Result<(), BackendError> {
        match self.state.borrow_mut().payloads.remove(&blob.0) {
            Some(_) => Ok(()),
            None => Err(BackendError::NotFound { blob: blob.clone() }),
        }
    }
}

/// Reports the first fault matching this operation, spends one of its remaining
/// calls, and counts the rejection.
fn reject(
    state: &mut StoreState,
    operation: Operation,
    blob: Option<&BlobId>,
) -> Option<BackendError> {
    let index = state
        .faults
        .iter()
        .position(|fault| fault.matches(operation, blob))?;
    let mut fault = state.faults.remove(index);
    *state.failures.entry(operation).or_default() += 1;
    let error = BackendError::Unavailable {
        reason: fault.reason.clone(),
    };
    match fault.remaining {
        Some(remaining) if remaining > 1 => {
            fault.remaining = Some(remaining - 1);
            state.faults.insert(index, fault);
        }
        // Spent: the fault clears itself, which is what makes a retry succeed.
        Some(_) => {}
        None => state.faults.insert(index, fault),
    }
    Some(error)
}

/// Counts one call the store served, whatever it decided about it.
fn serve(state: &mut StoreState, operation: Operation) {
    *state.calls.entry(operation).or_default() += 1;
}

/// `calls` × `per_call`, saturating at [`Duration::MAX`].
///
/// [`Duration::saturating_mul`] multiplies by a `u32`. A count past that width
/// cannot be passed through it: the cast wraps, and `u32::MAX + 1` calls would
/// account as zero. The total is a reading, so a product past
/// [`Duration::MAX`] stops there.
///
/// The product is taken in `u128` nanoseconds in one step, so it costs the
/// same whatever the count: a tiny delay with a count past `u32::MAX` answers
/// instead of folding the count down.
fn accounted_latency(per_call: Duration, calls: u64) -> Duration {
    const NANOS_PER_SEC: u128 = 1_000_000_000;
    let product = per_call.as_nanos().saturating_mul(u128::from(calls));
    let cap = (Duration::MAX.as_secs() as u128)
        .saturating_mul(NANOS_PER_SEC)
        .saturating_add(u128::from(Duration::MAX.subsec_nanos()));
    if product >= cap {
        return Duration::MAX;
    }
    Duration::new(
        (product / NANOS_PER_SEC) as u64,
        (product % NANOS_PER_SEC) as u32,
    )
}

/// A backend handle over one [`SimulatedStore`].
///
/// Handles share everything — payloads, faults, latency and counters — so a
/// second handle is how a test models another process reaching the same
/// resource.
#[derive(Clone, Debug)]
pub struct SimulatedBackend {
    state: Rc<RefCell<StoreState>>,
}

impl BlobBackend for SimulatedBackend {
    fn put(&mut self, blob: &BlobId, bytes: &[u8]) -> Result<(), BackendError> {
        let mut state = self.state.borrow_mut();
        if let Some(error) = reject(&mut state, Operation::Put, Some(blob)) {
            return Err(error);
        }
        serve(&mut state, Operation::Put);
        if state.payloads.contains_key(&blob.0) {
            return Err(BackendError::AlreadyExists { blob: blob.clone() });
        }
        state.payloads.insert(blob.0.clone(), bytes.to_vec());
        Ok(())
    }

    fn get(&self, blob: &BlobId) -> Result<Vec<u8>, BackendError> {
        let mut state = self.state.borrow_mut();
        if let Some(error) = reject(&mut state, Operation::Get, Some(blob)) {
            return Err(error);
        }
        serve(&mut state, Operation::Get);
        state
            .payloads
            .get(&blob.0)
            .cloned()
            .ok_or_else(|| BackendError::NotFound { blob: blob.clone() })
    }

    fn verify(&self, blob: &BlobId, expected: &[u8]) -> Result<VerificationOutcome, BackendError> {
        let mut state = self.state.borrow_mut();
        if let Some(error) = reject(&mut state, Operation::Verify, Some(blob)) {
            return Err(error);
        }
        serve(&mut state, Operation::Verify);
        let stored = state
            .payloads
            .get(&blob.0)
            .ok_or_else(|| BackendError::NotFound { blob: blob.clone() })?;
        Ok(if stored.as_slice() == expected {
            VerificationOutcome::Matched
        } else {
            VerificationOutcome::Mismatched
        })
    }

    fn sync(&mut self, blob: &BlobId) -> Result<(), BackendError> {
        let mut state = self.state.borrow_mut();
        if let Some(error) = reject(&mut state, Operation::Sync, Some(blob)) {
            return Err(error);
        }
        serve(&mut state, Operation::Sync);
        if state.payloads.contains_key(&blob.0) {
            Ok(())
        } else {
            Err(BackendError::NotFound { blob: blob.clone() })
        }
    }

    fn delete(&mut self, blob: &BlobId) -> Result<(), BackendError> {
        let mut state = self.state.borrow_mut();
        if let Some(error) = reject(&mut state, Operation::Delete, Some(blob)) {
            return Err(error);
        }
        serve(&mut state, Operation::Delete);
        state.payloads.remove(&blob.0);
        Ok(())
    }

    fn list(&self) -> Result<Vec<StoredBlob>, BackendError> {
        let mut state = self.state.borrow_mut();
        if let Some(error) = reject(&mut state, Operation::List, None) {
            return Err(error);
        }
        serve(&mut state, Operation::List);
        Ok(state
            .payloads
            .iter()
            .map(|(key, payload)| StoredBlob {
                blob: BlobId(key.clone()),
                size_bytes: payload.len() as u64,
            })
            .collect())
    }

    fn capabilities(&self) -> BackendCapabilities {
        // The payloads are in memory, so nothing here survives the process.
        BackendCapabilities {
            durable_reopen: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use storage_backend::{BackendError, BlobBackend, VerificationOutcome};
    use storage_model::BlobId;

    use super::{Fault, Operation, OperationStats, SimulatedStore, accounted_latency};

    fn blob(name: &str) -> BlobId {
        BlobId(name.into())
    }

    fn stats(calls: u64, failures: u64) -> OperationStats {
        OperationStats {
            configured_latency: Duration::ZERO,
            calls,
            failures,
            accounted_latency: Duration::ZERO,
        }
    }

    #[test]
    fn payloads_roundtrip_and_are_listed_in_order() {
        let store = SimulatedStore::new();
        let mut backend = store.open();
        backend.put(&blob("late"), b"aaaa").unwrap();
        backend.put(&blob("early"), b"bb").unwrap();

        assert_eq!(backend.get(&blob("late")).unwrap(), b"aaaa".to_vec());
        assert_eq!(
            backend.list().unwrap(),
            vec![
                storage_backend::StoredBlob {
                    blob: blob("early"),
                    size_bytes: 2
                },
                storage_backend::StoredBlob {
                    blob: blob("late"),
                    size_bytes: 4
                }
            ]
        );
        assert_eq!(store.stats(Operation::Put), stats(2, 0));
    }

    #[test]
    fn handles_over_one_store_share_what_was_written() {
        let store = SimulatedStore::new();
        let mut first = store.open();
        first.put(&blob("shared"), b"payload").unwrap();

        let second = store.open();

        assert_eq!(second.get(&blob("shared")).unwrap(), b"payload".to_vec());
        assert!(
            !second.capabilities().durable_reopen,
            "an in-memory store must not claim its writes survive a reopen"
        );
    }

    #[test]
    fn an_injected_outage_fails_the_operation_and_changes_nothing() {
        let store = SimulatedStore::new();
        let mut backend = store.open();
        backend.put(&blob("kept"), b"payload").unwrap();
        store.inject(Fault::outage(Operation::Put, "resource offline"));

        assert_eq!(
            backend.put(&blob("refused"), b"other"),
            Err(BackendError::Unavailable {
                reason: "resource offline".into()
            })
        );
        assert_eq!(
            backend.get(&blob("refused")),
            Err(BackendError::NotFound {
                blob: blob("refused")
            }),
            "a rejected put must not have written anything"
        );
        assert_eq!(backend.get(&blob("kept")).unwrap(), b"payload".to_vec());
        assert_eq!(store.stats(Operation::Put), stats(1, 1));
        assert_eq!(store.stats(Operation::Get), stats(2, 0));
    }

    #[test]
    fn a_transient_fault_clears_itself_so_a_retry_succeeds() {
        let store = SimulatedStore::new();
        let mut backend = store.open();
        store.inject(Fault::transient(Operation::Put, 2, "connection reset"));

        for _ in 0..2 {
            assert_eq!(
                backend.put(&blob("retry"), b"payload"),
                Err(BackendError::Unavailable {
                    reason: "connection reset".into()
                })
            );
        }

        assert_eq!(backend.put(&blob("retry"), b"payload"), Ok(()));
        assert_eq!(store.stats(Operation::Put), stats(1, 2));
    }

    #[test]
    fn a_blob_scoped_fault_leaves_other_blobs_serving() {
        let store = SimulatedStore::new();
        let mut backend = store.open();
        backend.put(&blob("healthy"), b"payload").unwrap();
        store.inject(Fault::outage(Operation::Get, "sector error").on_blob(blob("damaged")));

        assert_eq!(
            backend.get(&blob("damaged")),
            Err(BackendError::Unavailable {
                reason: "sector error".into()
            })
        );
        assert_eq!(backend.get(&blob("healthy")).unwrap(), b"payload".to_vec());
    }

    #[test]
    fn an_operation_scoped_fault_leaves_other_operations_serving() {
        let store = SimulatedStore::new();
        let mut backend = store.open();
        backend.put(&blob("stored"), b"payload").unwrap();
        store.inject(Fault::outage(Operation::Delete, "read-only mount"));

        assert_eq!(
            backend.delete(&blob("stored")),
            Err(BackendError::Unavailable {
                reason: "read-only mount".into()
            })
        );
        assert_eq!(
            backend.get(&blob("stored")).unwrap(),
            b"payload".to_vec(),
            "the blob a delete could not remove must still be readable"
        );
        assert_eq!(backend.list().unwrap().len(), 1);
    }

    #[test]
    fn faults_are_matched_in_injection_order() {
        let store = SimulatedStore::new();
        let mut backend = store.open();
        store.inject(Fault::transient(Operation::Put, 1, "first"));
        store.inject(Fault::outage(Operation::Put, "second"));

        assert_eq!(
            backend.put(&blob("a"), b"payload"),
            Err(BackendError::Unavailable {
                reason: "first".into()
            })
        );
        assert_eq!(
            backend.put(&blob("a"), b"payload"),
            Err(BackendError::Unavailable {
                reason: "second".into()
            }),
            "once the transient fault is spent the outage is what matches"
        );
    }

    #[test]
    fn clearing_faults_restores_service_and_keeps_the_payloads() {
        let store = SimulatedStore::new();
        let mut backend = store.open();
        backend.put(&blob("kept"), b"payload").unwrap();
        store.inject(Fault::outage(Operation::Get, "outage"));
        assert!(backend.get(&blob("kept")).is_err());

        store.clear_faults();

        assert_eq!(backend.get(&blob("kept")).unwrap(), b"payload".to_vec());
    }

    #[test]
    fn a_fault_with_no_remaining_calls_is_not_stored() {
        let store = SimulatedStore::new();
        let mut backend = store.open();
        store.inject(Fault::transient(
            Operation::Put,
            0,
            "spent before it started",
        ));

        assert_eq!(backend.put(&blob("a"), b"payload"), Ok(()));
        assert_eq!(store.stats(Operation::Put).failures, 0);
    }

    #[test]
    fn configured_latency_is_accounted_per_call_and_never_slept() {
        let store = SimulatedStore::new();
        let mut backend = store.open();
        store.set_latency(Operation::Put, Duration::from_millis(250));
        store.set_latency(Operation::Sync, Duration::from_millis(40));

        backend.put(&blob("a"), b"payload").unwrap();
        backend.put(&blob("b"), b"payload").unwrap();
        backend.sync(&blob("a")).unwrap();

        assert_eq!(
            store.stats(Operation::Put),
            OperationStats {
                configured_latency: Duration::from_millis(250),
                calls: 2,
                failures: 0,
                accounted_latency: Duration::from_millis(500)
            }
        );
        assert_eq!(
            store.stats(Operation::Sync).accounted_latency,
            Duration::from_millis(40)
        );
        assert_eq!(
            store.stats(Operation::Get).accounted_latency,
            Duration::ZERO,
            "an operation with no configured latency accounts none"
        );
    }

    #[test]
    fn a_call_count_past_u32_max_is_still_multiplied() {
        let store = SimulatedStore::new();
        store.set_latency(Operation::Get, Duration::from_secs(1));
        // One more call than `u32::MAX`. `calls as u32` wraps that to 0, so
        // the old reading was `Duration::ZERO` for a run that took 2^32 seconds.
        let calls = u64::from(u32::MAX) + 1;
        store.state.borrow_mut().calls.insert(Operation::Get, calls);

        let stats = store.stats(Operation::Get);

        assert_eq!(stats.calls, calls);
        assert_eq!(stats.accounted_latency, Duration::from_secs(calls));
    }

    #[test]
    fn a_zero_per_call_delay_accounts_nothing_however_many_calls() {
        // The full representable count: folding it without the zero check is
        // 2^32 passes, which is how this reading hangs instead of answering.
        assert_eq!(
            accounted_latency(Duration::ZERO, u64::MAX),
            Duration::ZERO,
            "a zero delay is zero however many calls are counted"
        );
    }

    #[test]
    fn a_tiny_delay_with_a_full_count_answers_in_one_step() {
        // 1ns × (2^64 - 1) is a representable total of about 584 years, but
        // folding the count a `u32` at a time is 2^32 passes, so this reading
        // hangs rather than answers.
        assert_eq!(
            accounted_latency(Duration::from_nanos(1), u64::MAX),
            Duration::new(18_446_744_073, 709_551_615),
            "every call at 1ns is one nanosecond of accounted latency"
        );
        assert_eq!(
            accounted_latency(Duration::from_secs(1), u64::MAX),
            Duration::from_secs(u64::MAX),
            "one second per call for the full count is inside the range"
        );
        assert_eq!(
            accounted_latency(Duration::MAX, 2),
            Duration::MAX,
            "a product past the representable range stops at the maximum"
        );
    }

    #[test]
    fn a_product_past_duration_max_saturates() {
        let store = SimulatedStore::new();
        store.set_latency(Operation::Put, Duration::MAX);
        store.state.borrow_mut().calls.insert(Operation::Put, 2);

        assert_eq!(store.stats(Operation::Put).accounted_latency, Duration::MAX);
    }

    #[test]
    fn a_rejected_call_accounts_no_latency() {
        let store = SimulatedStore::new();
        let mut backend = store.open();
        store.set_latency(Operation::Put, Duration::from_millis(250));
        store.inject(Fault::outage(Operation::Put, "outage"));

        assert!(backend.put(&blob("a"), b"payload").is_err());

        assert_eq!(
            store.stats(Operation::Put),
            OperationStats {
                configured_latency: Duration::from_millis(250),
                calls: 0,
                failures: 1,
                accounted_latency: Duration::ZERO
            }
        );
    }

    #[test]
    fn a_refused_write_still_counts_as_a_served_call() {
        let store = SimulatedStore::new();
        let mut backend = store.open();
        backend.put(&blob("a"), b"first").unwrap();

        assert_eq!(
            backend.put(&blob("a"), b"second"),
            Err(BackendError::AlreadyExists { blob: blob("a") })
        );
        assert_eq!(store.stats(Operation::Put), stats(2, 0));
        assert_eq!(backend.get(&blob("a")).unwrap(), b"first".to_vec());
    }

    #[test]
    fn corruption_makes_verify_report_a_mismatch() {
        let store = SimulatedStore::new();
        let mut backend = store.open();
        backend.put(&blob("a"), b"payload").unwrap();
        assert_eq!(
            backend.verify(&blob("a"), b"payload").unwrap(),
            VerificationOutcome::Matched
        );

        store.corrupt(&blob("a"), b"rotted!").unwrap();

        assert_eq!(
            backend.verify(&blob("a"), b"payload").unwrap(),
            VerificationOutcome::Mismatched,
            "silent damage is a verification result, not an I/O failure"
        );
        assert_eq!(backend.get(&blob("a")).unwrap(), b"rotted!".to_vec());
    }

    #[test]
    fn a_lost_payload_reads_back_as_not_found() {
        let store = SimulatedStore::new();
        let mut backend = store.open();
        backend.put(&blob("a"), b"payload").unwrap();

        store.lose(&blob("a")).unwrap();

        assert_eq!(
            backend.get(&blob("a")),
            Err(BackendError::NotFound { blob: blob("a") })
        );
        assert!(backend.list().unwrap().is_empty());
    }

    #[test]
    fn damaging_an_absent_blob_is_refused_rather_than_ignored() {
        let store = SimulatedStore::new();

        assert_eq!(
            store.corrupt(&blob("absent"), b"damage"),
            Err(BackendError::NotFound {
                blob: blob("absent")
            })
        );
        assert_eq!(
            store.lose(&blob("absent")),
            Err(BackendError::NotFound {
                blob: blob("absent")
            })
        );
    }

    #[test]
    fn deleting_a_lost_blob_still_replays() {
        let store = SimulatedStore::new();
        let mut backend = store.open();
        backend.put(&blob("a"), b"payload").unwrap();
        store.lose(&blob("a")).unwrap();

        assert_eq!(
            backend.delete(&blob("a")),
            Ok(()),
            "cleanup must stay replayable after a replica was lost"
        );
    }
}
