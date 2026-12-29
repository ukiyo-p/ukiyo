---
format: OKF-1
id: ukiyo-readme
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

# Ukiyo

**Preserving the fleeting.**

Ukiyo is a privacy-first personal and family archive designed for encrypted media storage, verifiable replication, integrity checking, and safe migration across heterogeneous storage resources.

> Early-stage scaffold. This repository contains architecture and requirements foundations, not a production implementation.

## Principles
- Client-controlled encryption and key ownership.
- Storage durability and availability are distinct.
- Only verified replicas count toward protection requirements.
- Providers are replaceable adapters.
- Migrations follow copy, verify, commit, then retire.
- Revocation is prospective; cached/downloaded data cannot be remotely erased.
- Recovery must be tested.

## Layout
- apps: mobile and web clients
- services: API, workers and orchestration
- crates: shared Rust libraries
- docs: product, architecture, decisions, threat model and operations
- infrastructure: deployment
- tests: contract, failure-injection, migration and recovery

## Status
Requirements and architecture first. The first storage provider is an S3-compatible object store. Local filesystem and simulated backends remain development and test adapters.
