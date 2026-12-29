---
format: OKF-1
id: ukiyo-architecture-overview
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

# Architecture Overview

Proposed components: clients (mobile/web), Rust API (candidate Axum/Tokio), PostgreSQL, encrypted object storage, media and storage workers, shared crypto/protocol/archive/storage crates.

The first storage provider is an S3-compatible object store. Local filesystem and simulated backends are development and test adapters, not that provider.

Clients perform sensitive key operations. Server/workers handle encrypted payloads and authorized metadata. Adapters expose backend operations; resource and policy layers control placement.

Protocol serialization and crypto versions must be explicit and tested cross-client. Observability must exclude plaintext, secrets and sensitive metadata.
