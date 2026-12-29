---
format: OKF-1
id: adr-0002-storage-abstraction
version: 1
status: accepted
created: 2026-11-29
updated: 2026-12-29T17:50:00Z
author: AI-generated (Grok)
generator: Grok Build
human_reviewed: true
reviewer: macmiranda
review_date: 2026-12-29
---

# ADR-0002: Storage Abstraction

- Status: Proposed
- Decision: separate BlobBackend adapters from StorageResource and resilience policy. The first storage provider is an S3-compatible object store.
- Rationale: provider neutrality, dynamic placement and failure-domain modeling. An S3-compatible API is the first provider surface; it does not bind the archive to one vendor.
- Consequence: narrow adapters; policy and placement are not adapter responsibilities. Local filesystem and simulated backends stay development and test adapters. See ADR-0006.
