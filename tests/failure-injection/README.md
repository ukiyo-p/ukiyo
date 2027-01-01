---
format: OKF-1
id: ukiyo-failure-injection-tests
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

# Failure injection

Fault scenarios: what the storage stack does when a resource refuses a write,
damages a payload, loses one, or dies part way through an operation.

The scenarios live next to the code they exercise, because a fault is either a
backend's own or a job's own:

| Suite | Backend | Faults |
|---|---|---|
| `crates/storage/adapters/simulated/tests/placement.rs` | simulated | a resource offline for `put`, a transient fault a retry survives, silent damage, a payload lost with its store, latency accounted across the copy path |
| `crates/storage/adapters/local-fs/tests/failure-injection.rs` | local-fs | a resource whose blob directory cannot be written, a resource that returns to service, a payload overwritten on disk, a payload truncated on disk, a payload whose file is gone, the remains of an interrupted `put` |
| `crates/storage/storage-migration/tests/reconciliation.rs` | simulated | a migration interrupted at each of its eight crash points and resumed from the job journal |

Every scenario asserts the durability consequence rather than only the I/O
result: a faulted copy leaves the verified total and raises a visible deficit,
and no damaged, truncated, absent or half-written file is ever counted as a
replica. That is REQ-STO-006 — deficits stay visible and requirements are never
silently relaxed. The interrupted-write scenario asserts the converse too, that
a partial file cannot manufacture a replica no read-back established.

The two backend suites are deliberately not one parameterized harness. The
simulator injects a fault through a control plane and holds payloads in memory;
`local-fs` has no control plane, so its faults are real files in a real
directory — a regular file where `blobs/` must be, a payload overwritten or
truncated in place, a temporary file an interrupted `put` left behind. What they
share is the assertion, which is about the archive and not about the mechanism.

## Adding a scenario

1. Pick the backend whose fault it is. A fault the simulator injects belongs in
   `adapters/simulated`; a fault that is a file on a disk belongs in
   `adapters/local-fs`.
2. Drive it through the layer that has to survive it — `storage_policy` for a
   counted copy, `storage_migration` for a job in flight — and assert the state
   of the archive afterwards, not just the error the backend returned.
3. Keep it deterministic: a fixed clock constant, no randomness, and a temporary
   root or store of its own per test.

## Running

```sh
cargo fmt --all --check
cargo test --workspace
```

`.github/workflows/cargo-test.yml` runs both commands on every pull request and
on every push to `main`, so these scenarios are required before merge.
