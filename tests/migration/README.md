---
format: OKF-1
id: ukiyo-migration-tests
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

# Migration tests

Safe migration and reconciliation testing.

The executable suite lives in
`crates/storage/storage-migration/tests/reconciliation.rs`, next to the state
machine it drives. `MigrationJob` is pure — the caller moves the bytes and
reports what it observed — so the suite supplies the caller: it reads a source
copy, writes it to a simulated destination resource, reads it back, journals
every step, and stops wherever a process could die. What survives a stop is the
journal, the stores and the snapshot; the job itself does not. Resuming from the
journal has to repeat whatever it cannot prove finished and end at the archive
an uninterrupted run would have produced.

## Scenarios

| Scenario | What it proves |
|---|---|
| uninterrupted copy-verify-commit-retire | each side effect happens exactly once, and the source is retired only after its drain window |
| crash before and after every step | all eight interruption points resume to the same inventory and the same stored payloads |
| stale plan | a source that degraded since planning is refused before anything is written or journalled |
| torn copy | a damaged payload fails the read-back, aborts the job and is discarded, never committed |
| destination unavailable | a refused write stores nothing and aborts the job; a fresh job completes once the resource returns |
| source lost during the drain window | retirement still converges, because the committed destination already carries the payload |
| source delete refused | the retirement stays committed and the next run collects the bytes it left behind |
| resumed drain deadline | the deadline is derived from the committed replica's own timestamp, so the journal need not carry it |
| slow resource | latency is accounted and never slept, so the scenarios stay deterministic |

## Invariants

Checked at every interruption point, not only at the end:

- The payload is readable from at least one resource.
- Every replica the snapshot counts has its bytes, and no resource holds bytes
  that no counted replica explains once a run finishes.
- If a source's bytes are gone, the snapshot stopped counting that source and
  its destination is committed and holding the payload.
- The policy's minimum verified replica count still holds — an interrupted
  migration shows up as a deficit rather than passing quietly.

## Running

```sh
cargo fmt --all --check
cargo test --workspace
```

`.github/workflows/cargo-test.yml` runs both on every pull request and on pushes
to `main`, so these scenarios are required before merge.
