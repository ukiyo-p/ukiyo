---
format: OKF-1
id: adr-0007-media-worker-placement
version: 1
status: accepted
created: 2026-12-30
updated: 2026-12-30T22:26:00Z
author: AI-generated (Qwen Code)
generator: Qwen Code 0.30.2
human_reviewed: true
reviewer: macmiranda
review_date: 2026-12-31
---

# ADR-0007: Media work placement under end-to-end encryption

- Status: see the `status` field in the OKF frontmatter, which is authoritative for this version.

## Context

`docs/architecture/overview.md` lists "media and storage workers" among the proposed components and states that "Clients perform sensitive key operations. Server/workers handle encrypted payloads and authorized metadata." `docs/product/PRD.md` (Security) requires client-side key operations, per-object random DEKs and no custom cryptography. `docs/architecture/metadata-exposure.md` closes most of the gap between those two sentences with rules that are already accepted: the server never needs plaintext, not even to verify a replica, and the server never holds the keys that would make that ciphertext readable.

What none of them settles is *where the media work goes*. Browsing (#73, #84), search (#20) and albums (#18, #22) each need previews, thumbnails, format validation and possibly an index derived from content, and every one of those needs decoded bytes, which a server-side component is not allowed to have. Left undecided, three issues will each assume a different answer. `services/media-worker/README.md` currently says "Media processing scaffold", which reads as though a server-side media processor were already designed.

Nothing runs media work today: every directory under `services/` is a README stub, and the implemented crates are the storage and crypto layers. This is cheap to record now and expensive to retrofit once clients cache the alternative.

## Decision

**Server-side components never obtain plaintext or key material. No exception is adopted.** Any media operation that requires decoding content is client-side work, done by a device that already holds the key. There is therefore no server-side media worker; `services/media-worker` is not a plaintext processor. Each responsibility #92 named gets one placement:

| Responsibility | Placement |
| --- | --- |
| Preview, thumbnail and transcoded derivative generation | Client, at upload time, by the device holding the key. A client may defer it to a resumable background queue. |
| Content-derived search index (OCR, perceptual hashes, embeddings, decoded EXIF) | Client. The index is written back as an ordinary encrypted object, so the derived data is as protected as the media it describes. |
| Metadata-only search index | Server, bounded strictly to the metadata `metadata-exposure.md` already records as visible. |
| Media format validation of decrypted payloads | Client, before upload. The server never decodes to check a file is a JPEG. |
| Integrity checking | Server, ciphertext only, through the accepted `BlobBackend::verify` path (ADR-0003, REQ-STO-002, REQ-STO-009). Media semantics play no part in it. |
| Where derivative ciphertext lives, and which key wraps it | Derivatives are ordinary blobs behind the same `BlobBackend` contract, each with its own per-object DEK (PRD Security, #17), wrapped under the same vault or album epoch key as its source object (ADR-0004, #39). |
| Which authorized metadata a media component may read | Client-side: everything, it holds the plaintext. Server-side: for a derivative, exactly the rows any other blob produces - identifier, ciphertext size, replica state, placement. No MIME type, dimensions, duration, camera model, GPS, and no derivative bytes. |

## Consequences

- A derivative is an object, so durability accounting reaches it unchanged: it is replicated, verified, scrubbed, exported and counted (REQ-STO-001 through REQ-STO-003, #16). It is not a cache. The storage layer must not treat it as freely regenerable, because the only component that can regenerate one is a client holding the key.
- Access control follows automatically. A derivative wrapped under its source's epoch key inherits the source's audience: a member removed at epoch N cannot obtain derivatives of anything added after N, and there is no separate derivative grant list to keep in sync (#22, #23).
- Derivatives can be absent, permanently. An upload from a device that generated none stays that way until some client holding the key does the work. Browsing clients must render that state rather than depend on a server-produced preview existing for every object.
- Transcoding cost moves onto the phone: CPU, battery and time. #84 has to survive an interrupted video transcode and resume it later.
- A server that cannot see a thumbnail cannot lay out a grid. #73 and #84 need decrypted derivative metadata for aspect ratios, so a page costs a fetch and decrypt unless the client caches it locally.
- The server-visible surface grows in one way, and it is a real cost: every derivative is a new blob whose size and timestamps are contract-visible, so an observer sees a second object whose length correlates with its source. `docs/architecture/metadata-exposure.md` should carry that row. Editing that certified document resets its `human_reviewed` status, so the edit belongs to a human, not this PR.
- `services/media-worker/README.md` stops describing an undecided scaffold and points here.

## Alternatives considered

- **Server-side derivative generation with transient plaintext** (the worker decrypts on the fly and discards). Rejected. It makes the server a plaintext holder, which is the boundary `metadata-exposure.md` exists to document and PRD Security requires; one compromised host would then leak content rather than metadata. It also presumes a key-escrow path that none of #17, #39 or #40 designs.
- **Server-side generation inside a trusted execution environment.** Rejected as not-yet-viable. It relocates the trust problem to attestation, which no accepted document in this repo specifies, and it is neither boring nor proven here; the threat model has no enclave assumption to review.
- **Derivatives wrapped under their own derivative key, separate from the source epoch.** Rejected. It needs its own rotation and grant story to stay consistent with future-only revocation, which duplicates ADR-0004 for a benefit nobody asked for.
- **A server-side plaintext content index.** Rejected. An index of text and perceptual fingerprints is the most revealing artifact the archive could hold, and it would be the one object every operator could read.
- **Metadata-only search, client work dropped entirely.** Rejected as a placement, kept as one half of the index decision above. PRD user stories ask for search, and the accepted visible-metadata set carries no text to search.

## Follow-up work this unblocks

Recorded as boundaries, without duplicating the issues that own the work:

- #20 can choose its index strategy knowing the boundary is fixed: server-side over already-visible metadata, client-side for anything content-derived.
- #73 and #84 may rely on derivatives existing as ordinary objects, must handle them being absent, and may not request a preview from the server.
- #17 and #39 need no derivative-specific wrapping path; derivatives reuse per-object DEKs and epoch wrapping.
- #18 and #22 inherit derivative access from epoch scoping with no new membership rule.
- #16 exports inventory and durability promises per object; derivatives join that export as objects, not as a new class needing its own column.
- #94 gains no schema requirement beyond what a source object already needs.

## Still open

Deliberately not decided here, because each is owned elsewhere:

- Whether filenames, titles, descriptions, album names and derivative labels are client-encrypted or server-visible. That stays an Open decision in `metadata-exposure.md`, owned by #18. This ADR fixes only where derivatives are made and which key wraps them, so either answer to the naming question is compatible with it.
- Whether derivatives deserve a weaker durability policy than their source. Per-class policy would change how REQ-STO-001 deficits are evaluated, so it is a new decision rather than a consequence of this one.
- Padding or batching to blunt derivative-size correlation, still undesigned (`metadata-exposure.md`, Open decisions).
- A human operator must approve this ADR before implementation work for #20, #73 or #84 is filed or started (#92's final criterion). `status` stays `proposed` and `human_reviewed` stays `false` until then; certification is a post-merge act, and CODEOWNERS requires that review of every change in this repository.
