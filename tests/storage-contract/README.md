---
format: OKF-1
id: ukiyo-storage-contract-tests
version: 1
status: proposed
created: 2026-11-29
updated: 2026-12-29T17:50:00Z
author: AI-generated (Grok)
generator: Grok Build
human_reviewed: false
reviewer: null
review_date: null
---

# Storage contract tests

Backend adapter conformance tests.

The suite lives in `crates/storage/storage-contract`: one public function per
contract rule, parameterized by a backend factory, plus an in-memory reference
backend that satisfies the contract by construction. The rules are
backend-agnostic, so an adapter plugs in without rewriting a single assertion.
A failing test names the backend and the rule it broke.

## Rules

| Rule | Contract |
|---|---|
| `put_then_get_roundtrips` | `get` returns exactly the bytes `put` stored |
| `empty_payloads_roundtrip` | A zero-length payload is stored and listed with size 0 |
| `put_is_create_only` | A second `put` reports `AlreadyExists` and keeps the first payload |
| `absent_blobs_report_not_found` | `get`, `verify` and `sync` on an unstored blob report `NotFound` |
| `verify_compares_the_stored_payload` | A differing payload is `Mismatched`, not an error |
| `synced_writes_survive_a_reopen` | A synced write is readable from a reopened backend |
| `delete_removes_and_replays` | `delete` removes the blob and succeeds when it is already gone |
| `delete_leaves_no_trace` | A deleted blob drops out of `list` and its identifier can be stored again |
| `list_reports_sizes_in_ascending_order` | `list` reports every blob with its size, sorted by identifier |

## Adding a backend

1. Implement `storage_backend::BlobBackend` for the adapter.
2. Add `storage_contract` to the adapter crate's `[dev-dependencies]`.
3. Add `crates/storage/adapters/<name>/tests/conformance.rs` with one `#[test]`
   per rule, all calling the same functions against your factory:

   ```rust
   use storage_contract::Conformance;

   fn adapter() -> Conformance<'static> {
       Conformance {
           name: "local-fs",
           make: Box::new(|| Box::new(LocalFsBackend::open(root()))),
       }
   }

   #[test]
   fn put_then_get_roundtrips() {
       storage_contract::put_then_get_roundtrips(&adapter());
   }
   ```

   `make` must return a fresh handle over the **same** storage on every call, so
   `synced_writes_survive_a_reopen` can reopen it. Give each test run its own
   temporary root so rules do not see each other's blobs.
4. Declare capabilities honestly. A backend that cannot promise synced writes
   survive a reopen sets `durable_reopen: false`; that rule is then skipped for
   it rather than passed by accident. Do not set the flag to make a test green.

## Running

```sh
cargo fmt --all --check
cargo test --workspace
```

`.github/workflows/cargo-test.yml` runs both commands on every pull request and
on pushes to `main`, so the suite — including each adapter's
`tests/conformance.rs` — is required before merge.

### Provider conformance

With no provider configured, the S3 adapter's rules skip and pass in the command
above. They execute for real in the `s3-conformance` job of the same workflow,
which runs `crates/storage/adapters/s3/scripts/local-s3.sh`: it starts a pinned,
checksum-verified SeaweedFS S3 gateway on the runner's loopback, creates a
throwaway bucket with credentials generated for that run, and runs all nine rules
against it. A second step fails the job if any rule printed a skip line or fewer
than nine passed, so a silent skip cannot look green. The endpoint, bucket and
credentials exist only inside the job; no repository secret is involved.

Reproduce it locally, with no Docker and no provider account:

```sh
bash crates/storage/adapters/s3/scripts/local-s3.sh
```

Make the `s3-conformance` job a required status check in the branch protection
rules so it gates merges.
