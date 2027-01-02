---
format: OKF-1
id: adr-0006-s3-compatible-provider
version: 3
status: accepted
created: 2026-12-29
updated: 2027-01-01T13:39:55Z
author: AI-generated (Grok, Claude)
generator: Grok Build, Claude Code
human_reviewed: true
reviewer: macmiranda
review_date: 2027-01-01
---

# ADR-0006: First storage provider is an S3-compatible object store

- Status: see the `status` field in the OKF frontmatter, which is authoritative for this version.
- Decision: the first storage provider is an S3-compatible object store.
- Multiple backends: more than one S3-compatible backend may be in use at the same time, from different providers, with different guarantees and properties. A shared API does not make two backends equivalent, so nothing may assume that one backend's guarantees or properties hold for another.
- Rationale: the archive needs a durable provider behind the existing `BlobBackend` contract, and an S3-compatible API is available from more than one operator. Naming the API, rather than one vendor, keeps the provider replaceable.
- Consequence: the first provider adapter targets S3-compatible object storage. Local filesystem and simulated backends remain development and test adapters. They do not count as that provider. A later provider must sit in an independent failure domain. Credentials stay outside the repository.
