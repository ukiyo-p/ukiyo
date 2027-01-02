---
format: OKF-1
id: ukiyo-media-worker
version: 3
status: proposed
created: 2026-11-29
updated: 2027-01-01T00:00:00Z
author: AI-generated (Qwen Code)
generator: Qwen Code 0.30.2
human_reviewed: false
reviewer: null
review_date: null
---

# Media worker

Not a server-side plaintext processor. No such component is planned.

[ADR-0007](../../docs/decisions/ADR-0007-media-worker-placement.md) places each media
responsibility this scaffold left undecided: preview, thumbnail and transcode generation,
content-derived and metadata-only indexing, format validation, integrity checking, and
where derivative ciphertext lives and which key wraps it. In short, anything that needs
decoded bytes runs on a client that holds the key, and a derivative is an ordinary
encrypted blob wrapped under its source object's epoch key.

The ADR is `accepted` and human-reviewed (reviewer macmiranda, 2026-12-31), so media
implementation work for #20, #73 and #84 is no longer gated on its approval. That work
happens in clients, not here.

This directory holds no code and should not gain any: the placement decision is that
server-side components never obtain plaintext or key material, and there is no
server-side media worker.
