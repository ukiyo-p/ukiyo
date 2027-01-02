---
format: OKF-1
id: ukiyo-replication-worker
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

# Replication worker

Replication execution: one pass asks what the durability policy is owed, decides
what may start now, moves the bytes, and records a copy only after reading it back
and matching it to its source.

A pass is [`Worker::run`]. It is given the policy, the plan and execution limits,
and the placements placement has offered for each blob; it returns what it did.
Nothing here decides where a copy should go — that stays in
[`storage_placement`](../../crates/storage/storage-placement) and
[`storage_replication`](../../crates/storage/storage-replication) (ADR-0002).

## What a pass guarantees

- **It only ever adds.** A copy is recorded through
  [`commit_verified_copy`](../../crates/storage/storage-replication), which refuses
  a destination that does not count. The worker never deletes, demotes or rewrites
  a replica the snapshot already counts, so a pass cannot lower the verified replica
  count.
- **It copies only from a copy it trusts.** A source is verified, healthy and
  available on a resource that counts — the same rule policy evaluation applies
  (REQ-STO-002). Integrity and availability stay separate facts (REQ-STO-003) and
  both have to hold.
- **It records a copy it can prove.** A payload that reads back different is
  refused, and the rejected bytes are removed unless something counts them, so a
  later pass can write the copy again instead of colliding with them forever.
- **A limit holds work back, it never cancels it.** Work the plan or admission
  defers comes back named in the report, still owed (REQ-STO-006).

## The journal

Progress lives in a [`JobJournal`](../../crates/storage/storage-scheduler), which
is the source of truth across a process death. Per copy, two records: a start
written before the first side effect, and a completion written once the copy has an
outcome of any kind. A pass that dies between them leaves the copy marked as owed,
and the next pass repeats it — repeatably, because the identifier of the
destination replica is derived from the plan rather than generated, and a payload
that is already there is accepted rather than rewritten.

Recovering the journal also recovers the limits: concurrency, budget and the
residence window a pass may spend are rebuilt from its records, so a restart cannot
spend the same budget twice or run past a limit the interrupted pass was already at.

## Running it

```rust,ignore
let report = Worker {
    policy: &policy,
    replication: &replication_limits,
    execution: &execution_limits,
    placements: &placements,
}
.run(now_unix, &mut snapshot, &stores, journal_path)?;
```

`stores` is anything that can hand back a fresh backend handle for a resource, so a
pass runs unchanged over the [`local-fs`](../../crates/storage/adapters/local-fs)
and [`simulated`](../../crates/storage/adapters/simulated) adapters.

```sh
cargo test -p replication_worker
cargo test --workspace
```

`tests/convergence.rs` covers both adapters and the states an interruption leaves at
every side-effect boundary. Verification is a scheduled pass repeated until it
converges: `satisfied` says the archive needs nothing more from this pass.
