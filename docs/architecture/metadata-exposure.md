---
format: OKF-1
id: ukiyo-metadata-exposure
version: 2
status: accepted
created: 2026-12-19
updated: 2026-12-30T10:27:00Z
author: AI-generated (Aeon agent; v2 revision by Grok)
generator: Aeon feature skill (Qwen Code harness); v2 revision by Grok Build
human_reviewed: true
reviewer: macmiranda
review_date: 2026-12-30
---

# Metadata Exposure and Client/Server Boundaries

End-to-end encryption hides content, not the shape of the archive. This document states which operations stay on the client, what the design necessarily exposes to the server, to operators and to storage providers, and where the encryption guarantee stops. It exists because the PRD's Security requirement asks that metadata leakage be documented, and because a claim of end-to-end encryption is not honest without the second half.

Everything below describes the **design recorded in the accepted documents**, not shipped behaviour. `apps/*` and `services/*` are README stubs, `crates/crypto` and `crates/protocol` are scaffolds, and the primitives are still candidates (#37). Statements about the storage layer cite code that is on `main` at the revision named in **Verification**; statements about clients cite `security-architecture.md`, `ADR-0004-crypto-boundaries.md` and `overview.md`. Where the design has not decided something, **Open decisions** says so instead of guessing.

## Trust boundaries

Three boundaries matter, and they do not have the same adversary on each side.

**Client ↔ server.** The client holds key material and performs every cryptographic operation; the server holds ciphertext, key envelopes and authorized metadata. `ADR-0004` keeps the crypto crate independent of network, database and UI so that the boundary is a crate boundary and not a convention. The server is treated as a *storage and coordination* peer, not as a trusted confidant: it is expected to be correct and honest about durability, and is not relied on for confidentiality.

**Server ↔ storage resources and providers.** Each resource is an independent party that receives ciphertext and returns it. The server knows the whole replica inventory; a provider knows only the blobs placed on that resource. Failure-domain diversity (`storage_policy::StoragePolicy::required_domain_kinds`) is what bounds any single provider's view, and it is a durability control that doubles as a confidentiality control.

**Operator ↔ records.** Whoever can read the replica inventory, the policy reports and the job journals learns the shape of the archive without decrypting anything. Those records are sensitive metadata in their own right and need their own authorization; treating them as internal bookkeeping is how metadata leaks.

## Client-side and server-side operations

| Operation | Side | Basis |
| --- | --- | --- |
| Passphrase to account root key derivation | Client | candidate Argon2id, `security-architecture.md` |
| Account root material, device keys | Client only | `security-architecture.md` |
| Personal vault keys, shared album keys and epochs | Client only | `security-architecture.md` |
| Per-object random DEK generation | Client | PRD Security, #60 |
| Object encryption and decryption (AEAD) | Client | PRD Security, #17 |
| Key envelope wrapping and unwrapping | Client | `security-architecture.md`, #17 |
| Epoch key generation on membership change | Client, family owner's device only | `ADR-0004`; `security-architecture.md`: fresh epochs, never derived from keys a revoked member held |
| Authorization of a new member's device to receive keys | Client; the owner verifies the device fingerprint out of band | `ADR-0004`: the server only relays opaque envelopes |
| Ciphertext and envelope storage | Server | `overview.md` |
| Replica placement planning | Server | `storage_placement::plan`, advisory and revalidated before execution |
| Replication, migration, drain and retirement | Server | `storage_migration::MigrationJob`, copy-verify-commit-retire |
| Integrity scrub and repair | Server | `ADR-0003`, #14 |
| Scheduling, budgets and concurrency limits | Server | `storage_scheduler`, #15 |
| Replica inventory, policy evaluation and deficit reporting | Server | `storage_policy::evaluate` |
| Membership and epoch bookkeeping | Server | PRD: future-only revocation, #22, #23 |

Two rules follow from the split and are worth stating separately. **The server never needs plaintext, not even to verify a replica**: `storage_backend::BlobBackend::verify` compares stored bytes against an expected payload and returns `Matched` or `Mismatched`, so a scrubbing worker reads and compares ciphertext only. **The server never holds the keys that would make that ciphertext readable**, which is what makes a compromised operator a metadata threat rather than a plaintext threat.

## What client-side encryption hides

From the server, from operators and from every storage provider: the media bytes; the per-object DEKs; the account root material, device keys, vault keys and album epoch keys; the plaintext contents of key envelopes; and the passphrase. A provider additionally sees only the subset of blobs placed on its resource.

## What stays visible

| Metadata | Visible to | Why it is unavoidable in this design |
| --- | --- | --- |
| Blob identifiers and exact ciphertext sizes, for every stored object | Server, operators, each provider for its own blobs | `storage_backend::StoredBlob { blob, size_bytes }` and `list()` in ascending identifier order are part of the backend contract every adapter must satisfy, so reconciliation can compare two backends |
| Which resource holds which replica, and its lifecycle, verification, integrity and availability state | Server, operators | `storage_model::Replica` |
| Per-replica timestamps: verified, last read, last write, last existence check | Server, operators | `storage_model::Replica`; the resilience design tracks these separately on purpose |
| Resource identity, class, health, capacity, used bytes, capabilities | Server, operators, provider for its own resource | `storage_model::StorageResource` |
| Provider, account, site, region, enclosure and device of every resource | Server, operators | `storage_model::FailureDomainKind`; the failure-domain model is explicit by requirement (REQ-STO-008) |
| How well protected each object is: verified count, deficit, per-domain counts, missing domain kinds | Server, operators | `storage_policy::PolicyReport` |
| A durable history of job progress: started, per-step checkpoints, finished, failed with a reason string | Server, operators | `storage_scheduler::JobJournal`, append-only and replayed on reopen; `storage_migration` names checkpoints `<job>:<step>` over `copy`, `verify`, `commit`, `retire`, `abort` |
| Upload and download timing, rate and volume per account and device | Server, operators, provider | any client-server protocol; no batching or padding is designed |
| Membership relationships and epoch numbers | Server, operators | PRD requires future-only revocation, which the server must be able to enforce |
| Timing of epoch rotations, and the gap in uploads to affected albums between a member removal and the new epoch | Server, operators | `ADR-0004`: the server relays the envelopes an owner's device issues on each membership change, and uploads pause until the new epoch key exists |
| Aggregate archive growth | Server, operators, provider | capacity accounting drives placement |

Sizes and timestamps are the two entries that deserve emphasis. Sizes are contract-visible rather than incidentally visible: an adapter cannot satisfy `list()` without reporting them, and an authenticated encryption scheme adds a deterministic overhead, so an observer holding a candidate plaintext can confirm it by length alone. Timestamps turn the inventory into an activity record — when an object was written, when it was last read, when it was scrubbed — which is often enough to infer use even when content is not.

## Limits of the guarantee

Stated plainly, because each of these survives a correct implementation of everything above.

- **Revocation is prospective.** Cached and downloaded content cannot be recalled; removing a member stops future epochs, not what they already hold.
- **No traffic-analysis resistance.** Nothing in the design pads, batches or delays traffic, so sizes, timing and volume are exposed as listed. Any claim of resistance to correlation would be false today.
- **Length correlation is possible.** Exact ciphertext sizes plus deterministic AEAD overhead let an observer confirm a guessed plaintext without breaking the cipher.
- **A compromised client loses everything that client can decrypt.** Client-side key operations are the point of the design and also its concentration of risk; there is no server-side control that limits what an authorized client can export.
- **A compromised operator can serve a malicious client build.** The server is the distribution point for client software, and supply chain and malicious updates are still open in the threat model.
- **Recovery material is a confidentiality bypass** for whoever holds it, which is why recovery must be threat-modelled and drilled rather than assumed.
- **Durability multiplies ciphertext copies.** Replication is intended, and it moves the confidentiality burden onto the access controls of every resource rather than one.
- **Metadata outlives objects.** The inventory, the policy reports and the journals are durable records; deleting a blob does not by itself delete the fact that it existed, its size, where it lived or when it was read.
- **There is no anonymity.** The design does not hide who uses the archive from the operator, and does not claim to.

## Minimization rules for implementation

`overview.md` requires that observability exclude plaintext, secrets and sensitive metadata. Made concrete, so it can be reviewed against code:

- Logs and metrics may carry resource ids, blob ids, job ids, sizes, statuses, outcomes and durations. They must not carry plaintext, key material, key envelopes, passphrases, or user-visible titles and filenames.
- `storage_scheduler::JobEvent::Failed { reason }` is an unconstrained `String` written to a durable append-only file. Reasons must be composed from error enums and identifiers, never from payload bytes, user paths or formatted plaintext.
- Job and event identifiers must not embed plaintext object names. Blob ids are already server-visible, so referencing them is acceptable; titles are not.
- Do not store server-side what the client can recompute — thumbnails, derived indexes, previews — without an explicit decision recorded here first.
- Deleting an object must also age out or delete its metadata, and the export required by #16 must carry inventory and recovery metadata without secret key material.

## Resolved decisions

- **Who generates epoch keys, and how a new member's device is authorized to receive them** (#22, #39, #40): decided in [ADR-0004](../decisions/ADR-0004-crypto-boundaries.md). Only a family owner's device generates shared album and epoch keys, with a fresh independent key on every membership change. Before wrapping a key to a new member's device, the owner verifies that device's public-key fingerprint out of band. The server only relays opaque envelopes.

## Open decisions

Each of these changes the exposure table above, so none of them may be assumed resolved.

- Are filenames, titles, descriptions, album names and thumbnails client-encrypted or server-visible? (#18, #19, #20)
- Search: client-side scan, encrypted index, or server-visible index? (#20)
- Padding, batching or delay to blunt size and timing analysis: undesigned. Until it exists, traffic-analysis resistance must not be claimed.
- How much of the membership graph the server stores in clear. (#22)
- Envelope and metadata protocol versioning; `crates/protocol` is a scaffold. (#37, ADR-0004)
- Client-compromise detection, containment and response: no design exists.
- Retention and erasure of metadata after object deletion. (#16)

## Verification

Every row of the exposure table that cites `main` was read from the code at `88349dc` (`storage_backend`, `storage_model`, `storage_policy`, `storage_scheduler`, `storage_migration`) and should be re-read each time a storage crate lands, because a new field is a new exposure.

Every client-side row is a design statement until the issue that implements it closes: #37 for the primitives, #17 for client-side object encryption and versioned key wrapping, #39 and #40 for the key hierarchy and epoch rotation, #23 for revocation of removed members, #14 for integrity scrub and repair, #16 for the export, #32 for restore drills. Nothing in this document should be restated as implemented behaviour before then.
