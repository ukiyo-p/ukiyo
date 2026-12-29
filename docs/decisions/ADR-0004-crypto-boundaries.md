---
format: OKF-1
id: adr-0004-crypto-boundaries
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

# ADR-0004: Crypto Boundaries

- Status: Proposed
- Decision: small shared crypto crate independent of network, DB and UI; established primitives and explicit protocol versions.
- Rationale: reduce review surface and improve client consistency.
- Consequence: crypto API and test-vector changes require careful review.
