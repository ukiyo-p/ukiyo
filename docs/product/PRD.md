---
format: OKF-1
id: ukiyo-prd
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

# Product Requirements Document

## Vision
Preserve personal and family memories in a private archive that remains recoverable across device loss, provider failures, accidental deletion and infrastructure change.

## Goals
- Mobile and web browsing experience; automatic phone upload.
- Personal and shared albums; family multi-user access.
- End-to-end encryption and user-controlled keys.
- Future-only revocation for membership changes.
- Policy-based placement and replication across heterogeneous resources.
- Integrity verification, repair and recovery reporting.

## Non-goals (initial)
Public social network, custom crypto, erasure coding before replicated storage is proven, single-provider dependence, treating RAID as backup.

## User stories
- Upload, browse, search and organize media.
- Create personal/shared albums and manage family membership.
- Removed members cannot obtain future key epochs or content.
- Operators inspect protection status, repair replicas and migrate safely.
- Users recover archive access through documented recovery mechanisms.

## Security
Client-side key operations; per-object random DEKs; versioned key wrapping; fresh membership epochs; metadata leakage documented; no custom cryptography.

## Storage requirements
- REQ-STO-001: configurable replica and failure-domain requirements.
- REQ-STO-002: only verified replicas count.
- REQ-STO-003: replica integrity and availability tracked separately.
- REQ-STO-004: copy-verify-commit-retire migration.
- REQ-STO-005: idempotent, journaled, crash-recoverable jobs.
- REQ-STO-006: deficits visible; requirements never silently relaxed.
- REQ-STO-007: ephemeral resources excluded from durability accounting.
- REQ-STO-008: explicit failure-domain model.
- REQ-STO-009: integrity scrub and repair.
- REQ-STO-010: hysteresis, budgets and concurrency controls.
- REQ-STO-011: safe drain and retirement.
- REQ-STO-012: exportable inventory and recovery metadata.

The first storage provider is an S3-compatible object store. Local filesystem and simulated backends are development and test adapters. A later provider must use an independent failure domain.

## Initial acceptance
Local backend contract tests; simulated fault/latency backend; deterministic planning; failures never reduce verified replica count; interrupted migrations reconcile; corrupt copies quarantine; documented restore drills. The first provider adapter targets an S3-compatible object store.
