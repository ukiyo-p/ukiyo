---
format: OKF-1
id: adr-0003-replica-verification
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

# ADR-0003: Verified Replicas and Safe Migration

- Status: Proposed
- Decision: only verified replicas count; migration is copy-verify-commit-retire.
- Rationale: prevent unsafe deletion and incomplete copies.
- Consequence: verification and reconciliation are core capabilities.
