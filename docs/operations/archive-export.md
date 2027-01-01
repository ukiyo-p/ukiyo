---
format: OKF-1
id: ukiyo-archive-export-format
version: 1
status: proposed
created: 2026-12-29
updated: 2026-12-29T14:30:00Z
author: AI-generated (Aeon agent)
generator: Aeon feature skill (Qwen Code harness)
human_reviewed: false
reviewer: null
review_date: null
---

# Archive Inventory and Recovery Export

Implements issue #16: an exportable account of what the archive holds and the
metadata needed to recover it after an infrastructure change. The code is
`crates/storage/storage-export` (crate `storage_export`); this document is the
format reference and the procedure that uses it.

An export answers two questions with no running services: **where are the
copies**, and **what was each one promised**. It is the input to steps 3, 5 and 8
of `recovery.md` — inventory surviving resources, restore metadata and reconcile,
reconcile state and resume repair.

## Record layout

One record per line, fields separated by a tab, terminated by a newline. Six
record kinds; a line whose first field is none of them fails the parse.

| Record | Fields |
|---|---|
| `ukiyo-export-1` | `generated_at_unix` |
| `R` | `resource_id` `class` `health` `capacity_bytes` `used_bytes` `capabilities` |
| `D` | `resource_id` `domain_kind` `domain_value` |
| `P` | `blob_id` `minimum_verified_replicas` `required_domain_kinds` `allowed_classes` |
| `C` | `replica_id` `blob_id` `resource_id` `state` `verification` `integrity` `availability` `verified_at` `last_existence_check` `last_read` `last_write` `size_bytes` |
| `T` | `record_count` |

`T` is the trailer and the last line. `record_count` is the number of `R`, `D`, `P`
and `C` records before it. A reader refuses a document that does not end in a
newline, has no trailer, has a count that disagrees with what it read, or has a
record after the trailer, so a file cut short at a line boundary cannot pass for a
complete inventory.

An empty field is an absent optional or an empty list. Lists are `;`-joined.
Enum values are the lowercase tags used by the code (`warm`, `online`,
`delete-pending`, `healthy`, …); a failure-domain kind is one of `device`,
`enclosure`, `site`, `account`, `provider`, `region`, or `custom:<name>`.
Records are written in identity order, so the same inventory always produces
byte-identical output.

`%` and `;` are percent-escaped inside a value. A literal tab, CR or LF is
**refused** rather than escaped, so a record cannot carry a second line, and no
value may exceed `MAX_LABEL_BYTES` (128 bytes). A reader rejects a value it could
never have been given: an unknown tag, a wrong field count, an unknown escape, a
duplicate identity, a copy naming a resource that is not listed, or a blob with
no recorded requirement.

## Durability requirements

`P` records carry the policy each blob was promised, verbatim from the export. On
restore, `verify_against` evaluates that requirement against the surviving
inventory and returns the deficit: a blob that has lost a copy is reported as
short, never as compliant. **Nothing in the restore path lowers a requirement.**
An inventory that can no longer satisfy one is reported `Unsatisfiable` with the
reason, which is REQ-STO-006 ("requirements never silently relaxed") applied to
the recovery path rather than the repair path.

A copy is confirmed only when the surviving inventory holds that replica identity,
on the resource the export names, at the size that was verified, and the copy
counts toward durability. Otherwise it is reported `Absent`, `ResourceAbsent`,
`Relocated`, `SizeChanged` or `NotDurable`. A copy whose size changed is not the
payload the export describes, so it is left out of the policy evaluation as well:
a blob whose every surviving copy has the wrong size is reported short, not
compliant.

## Key material

The PRD requires end-to-end encryption with client-side keys, and `backup-strategy.md`
names key envelopes among the things a copy must protect. An export is meant to be
readable by anyone who finds it, so:

- Every value is an identifier, an enum tag or an integer. There is no field for
  bytes, so there is no field for a plaintext payload, a wrapped key, or a nonce.
- The schema is closed and the parser refuses unknown record kinds, so a key cannot
  be added to an export by whoever writes one.
- Capabilities and failure-domain values are free text, so an export refuses one
  named for key material (`key`, `dek`, `kek`, `seed`, `secret`, `password`,
  `passphrase`, `private`, `pem`, `envelope`, `wrapped`, `credential`, as a whole
  word). The refusal error carries no value at all, so a rejected label cannot
  leak through a log line.
- Object content, object names, key envelopes and epochs are not part of this
  document at all; they belong to `crates/protocol` and issue #39.

**What this does not claim.** Identifiers are carried verbatim — recovery is
impossible otherwise — and a blob identifier that happens to be a random 32-byte
value looks like one to the format and is written. The guarantee is that an export
has no place to put key material and refuses labels that name it, not that it can
recognize a key by sight.

## Procedure

Write an export after each scrub or planning pass, from the snapshot the run
already produced:

```rust,ignore
let document = ExportDocument::new(now_unix, &snapshot, &requirements)?;
std::fs::write("inventory-2026-12-29.tsv", document.render()?)?;
```

Keep the file where the payloads are not: it is small, text, and safe to print. It
is not a backup of content and never restores an object by itself.

To recover after the incident:

1. Inventory what survived into a `StorageSnapshot` — resources, and any replica
   records still readable, or none if the metadata store is gone.
2. `ExportDocument::parse` the newest export. A parse failure means the export is
   not trustworthy; take an older one rather than working from a partial read.
3. `verify_against(&surviving)` for the report: `absent_resources` says which
   stores are gone, each `BlobRecovery` says which copies were confirmed and which
   were lost, and `evaluation.replica_deficit` says how far short of the promise
   the archive now is.
4. Re-verify each confirmed payload against the archive's own object identity
   before counting it. `Verified` in an export is the last recorded fact, not a
   fresh read.
5. Feed the rebuilt snapshot and the exported requirements back to the planner
   (`#43`) so repair runs against the original promise. Deficits are the work list.
6. Record in `recovery.md` which export was used and what remained short after the
   drill.

A restore drill is step 3 run on purpose: an export that cannot be turned into a
report describing the archive it came from is a broken export, and the tests in
`storage_export` are the drill for that case.

## Limits

The document carries the recorded size of each payload, not a content digest,
because `storage-model` records no digest to carry (see issue #17 for object
encryption and per-object identity). When the model gains one, it belongs in the
`C` record and the version tag changes with it.
