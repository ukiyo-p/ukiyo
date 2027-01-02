---
format: OKF-1
id: ukiyo-janitor
version: 2
status: proposed
created: 2026-11-29
updated: 2026-12-30T15:42:17Z
author: AI-generated (Grok)
generator: Grok Build
human_reviewed: false
reviewer: null
review_date: null
---

# Janitor

Safe retention and cleanup; deletion requires policy checks.

Implemented in `services/janitor` (`janitor`) for #87. The crate is a retention
policy, a deletion decision, and the ledger that records what it did. It is pure over
a `StorageSnapshot`: an executor performs the backend calls and passes them in.

## Two stages

A deletion is only reversible before it happens, so the janitor separates the decision
from the destruction.

| Stage | Call | Destroys | Effect |
| --- | --- | --- | --- |
| Release | `Janitor::release` | nothing | records the decision, opens the restoration window |
| Restore | `Janitor::restore` | nothing | withdraws a release made inside its window |
| Purge | `Janitor::purge` | the payloads | moves copies `DeletePending → Deleted`, then `BlobBackend::delete` |

`RetentionPolicy { restoration_window_secs, never_delete }` states both things the
policy has to state: how long deleted content stays restorable, and what may never be
deleted. A window of zero seconds is refused at `Janitor::open` — with no window there
is nothing to restore, and a cleanup tool that purges on request is
`BlobBackend::delete` with extra steps. Content that must leave immediately is retired
through migration (#54), which is gated on a verified replacement instead of a window.

## The window

The window runs from `requested_at_unix` to `restorable_until_unix`, where
`restorable_until_unix = requested_at_unix + restoration_window_secs`. Every instant is
supplied by the caller; nothing here reads a clock, so the same inputs always give the
same decision.

Purge is refused before the window closes (`Refusal::WindowActive`) and restore is
refused at or after it closes (`Refusal::RestorationLapsed`). The close is inclusive for
purge and exclusive for restore, so the two can never both be permitted.

## Restore procedure

Inside the window, restore is one call:

```rust
janitor.restore(&object_id, now_unix)?;
```

1. The release is looked up in the ledger; an object with no open release is refused
   (`Refusal::NotReleased`), and one already purged is refused by name
   (`Refusal::AlreadyPurged`) rather than reported as missing.
2. The window is checked. Past its close the restore is refused, and recovery is then a
   backup matter (`docs/operations/backup-strategy.md`, drills in #32), not a janitor one.
3. The restore and the close of the request are appended to that request's journal.
4. The object returns to the catalog's care. Its copies were never touched: they kept
   their lifecycle state, so they kept counting toward the durability policy throughout.

That last step is the whole point of the window. A release removes no bytes, so a
restore is not a recovery operation — no read-back, no repair, no re-verification. It is
why this crate needs no `DeletePending → Verified` edge in
`docs/architecture/storage-resilience-core.md`'s lifecycle model (ADR-0003): an edge
like that would let a janitor hand back a durability credit it never earned.

## Limits

- **A restore is only possible inside the window, and only while nothing was purged.**
  After purge the payloads are gone from the provider; the ledger records when each blob
  went and which decision allowed it, but it cannot bring bytes back.
- **Content another entry can still reach is never deleted.** A blob is storage shared
  by whatever points at it, so deleting it takes it from every entry at once. An entry
  reaches a blob while it is live, and while it is released but still inside its own
  window; `Refusal::RequiredContent` names the entry and the instant its claim ends,
  with the blob's counted replicas and outstanding deficit. This is what keeps a cleanup
  pass from removing the last verified replica of content the durability policy still
  requires (REQ-STO-002).
- **Reference counting lives elsewhere.** The catalog records that an entry points at a
  blob, not how many entries do, so a shared blob is refused rather than reference
  counted. #16's exported inventory is where that accounting is headed.
- **A janitor cannot relax a durability requirement.** The `StoragePolicy` is fixed when
  the janitor is opened and exposed read-only; there is no setter, no per-request
  override, and no way to ask for a softer requirement. Changing a requirement belongs to
  the durability ledger (#59). The whole-snapshot report a purge returns
  (`PurgeReport::policy`) is deliberately a report and not a gate: removing content
  lowers the snapshot's counted total by design, and refusing on that would make an
  almost-empty archive undeletable forever.
- **A copy the lifecycle model will not retire stops the purge.** A replica still
  `Planned` is finished or aborted by the job that planned it, and `Refusal::IllegalTransition`
  names it. All blobs are checked before the first payload is removed, so a refusal
  leaves the snapshot exactly as it was.
- **Corruption is quarantine's job, not the janitor's** (#44, `storage_integrity`). The
  janitor deletes content a policy released; it never deletes a copy because a scrub
  found it damaged.
- **Deletion always passes through `DeletePending`.** Drain and retirement (#54) and the
  cleanup path agree on one sequence, so an operator reading a snapshot sees one shape of
  "on its way out" (#89).

## Journal

One journal per deletion request, named `ukiyo-janitor-<request-id>.log` under the ledger
directory, written through `storage_scheduler::JobJournal` (REQ-STO-005):

```
started → release → (purge attempt → purge) per blob → finished
                  ↘ restore → finished
```

A request identifier is validated to a filename- and event-id-safe charset for exactly
this reason: it is the file name, the event-id prefix, and the field that ties a record
to its ledger. Replaying a journal repeats a delete it cannot prove finished, skips one
it can, and treats a started-but-undeclared request as having released nothing
(`Janitor::interrupted`). A record that cannot be decoded, or that names a request or
content its own release never covered, fails `Janitor::open` rather than being skipped.

The deletion audit — object, blobs, origin, instants, and the decision that permitted it
(`Permission`) — is encoded length-prefix into the journal's one free-form field, so an
identifier containing a tab, a newline, or a slash round-trips instead of splitting into
fields the replay would misread.

## Tests

- `services/janitor/src/lib.rs` — policy validation, identifier rules, the record codec,
  retirement paths.
- `services/janitor/tests/retention.rs` — what the policy permits and refuses, against
  the local filesystem adapter.
- `services/janitor/tests/recovery.rs` — interrupted passes, restarted processes, and
  unreadable ledgers, against the simulated adapter's fault injection.

See also [PRD](../../docs/product/PRD.md) (accidental deletion, REQ-STO-002,
REQ-STO-005, REQ-STO-006), [threat model](../../docs/threat-model/threat-model.md)
("avoid single-copy destructive operations"), and
[storage resilience](../../docs/architecture/storage-resilience.md).
