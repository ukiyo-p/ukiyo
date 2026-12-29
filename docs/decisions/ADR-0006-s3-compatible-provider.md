---
format: OKF-1
id: adr-0006-s3-compatible-provider
version: 1
status: accepted
created: 2026-12-29
updated: 2026-12-29T17:50:00Z
author: AI-generated (Grok)
generator: Grok Build
human_reviewed: true
reviewer: macmiranda
review_date: 2026-12-29
---

# ADR-0006: First storage provider is an S3-compatible object store

- Status: Proposed
- Decision: the first storage provider is an S3-compatible object store.
- Rationale: the archive needs a durable provider behind the existing `BlobBackend` contract, and an S3-compatible API is available from more than one operator. Naming the API, rather than one vendor, keeps the provider replaceable.
- Consequence: the first provider adapter targets S3-compatible object storage. Local filesystem and simulated backends remain development and test adapters. They do not count as that provider. A later provider must sit in an independent failure domain. Credentials stay outside the repository.
