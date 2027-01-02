//! Runs the backend conformance suite against the S3-compatible adapter.
//!
//! The suite needs a real S3-compatible service, so without a configured
//! provider every rule prints a skip line and passes: `cargo test --workspace`
//! stays green on a fork or a runner with no object store, exactly as
//! `.github/workflows/cargo-test.yml` requires. Run it against one locally with
//! `scripts/local-s3.sh`, which is the one command the README documents.
//!
//! Each rule runs under a prefix of its own, so no rule can see another's blobs
//! even while they run in parallel in one bucket — several rules assert on exact
//! `list` results.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use s3_adapter::{S3Backend, S3Config};
use storage_backend::BlobBackend;
use storage_contract::Conformance;

static RUN_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Differs between processes, so a repeated run never reuses the prefix a
/// failed earlier run left behind.
fn process_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!("{}-{nanos}", std::process::id())
}

/// One rule's run: a factory over a prefix of its own, and that prefix so the
/// blobs can be removed afterwards.
struct Run {
    conformance: Conformance<'static>,
    config: S3Config,
}

/// Remove every object this rule wrote, so a repeated run starts from an
/// empty prefix and the bucket does not accumulate test payloads. Running on
/// drop means a rule that panics still cleans up.
impl Drop for Run {
    fn drop(&mut self) {
        let Ok(mut backend) = S3Backend::connect(&self.config) else {
            return;
        };
        let Ok(stored) = backend.list() else {
            return;
        };
        for entry in stored {
            let _ = backend.delete(&entry.blob);
        }
    }
}

/// Configure one rule's run, or report why it cannot run here. A store that is
/// configured but cannot be reached or cannot serve a listing is a failure, not
/// a skip: a run that tested nothing must never look like a pass.
fn run(rule: &str) -> Option<Run> {
    let Ok(mut config) = S3Config::from_env() else {
        eprintln!("s3 conformance: {rule} skipped - no storage provider configured");
        return None;
    };
    let nonce = RUN_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    config.prefix = format!(
        "{}/conformance-{rule}-{}-{nonce}",
        config.prefix,
        process_token()
    );
    // The suite itself is the evidence for durable reopen on this gateway.
    config.durable_reopen = true;

    let backend = S3Backend::connect(&config)
        .unwrap_or_else(|error| panic!("s3 conformance: {rule} cannot connect: {error}"));
    if let Err(error) = backend.list() {
        panic!(
            "s3 conformance: {rule} cannot list bucket {}: {error}",
            config.bucket
        );
    }

    let make = config.clone();
    Some(Run {
        conformance: Conformance {
            name: "s3",
            make: Box::new(move || {
                Box::new(
                    S3Backend::connect(&make)
                        // A client that cannot even be built is a broken
                        // environment, not a contract violation.
                        .expect("cannot build an S3 backend from the configured environment"),
                ) as Box<dyn BlobBackend>
            }),
        },
        config,
    })
}

/// One rule, run and then cleaned up. A skip is a printed reason, not a failure.
macro_rules! conformance_rule {
    ($test:ident, $rule:literal, $call:path) => {
        #[test]
        fn $test() {
            let Some(run) = run($rule) else { return };
            $call(&run.conformance);
        }
    };
}

conformance_rule!(
    put_then_get_roundtrips,
    "put-then-get",
    storage_contract::put_then_get_roundtrips
);
conformance_rule!(
    empty_payloads_roundtrip,
    "empty",
    storage_contract::empty_payloads_roundtrip
);
conformance_rule!(
    put_is_create_only,
    "create-only",
    storage_contract::put_is_create_only
);
conformance_rule!(
    absent_blobs_report_not_found,
    "absent",
    storage_contract::absent_blobs_report_not_found
);
conformance_rule!(
    verify_compares_the_stored_payload,
    "verify",
    storage_contract::verify_compares_the_stored_payload
);
conformance_rule!(
    synced_writes_survive_a_reopen,
    "durable-reopen",
    storage_contract::synced_writes_survive_a_reopen
);
conformance_rule!(
    delete_removes_and_replays,
    "delete-replay",
    storage_contract::delete_removes_and_replays
);
conformance_rule!(
    delete_leaves_no_trace,
    "no-trace",
    storage_contract::delete_leaves_no_trace
);
conformance_rule!(
    list_reports_sizes_in_ascending_order,
    "list-order",
    storage_contract::list_reports_sizes_in_ascending_order
);
