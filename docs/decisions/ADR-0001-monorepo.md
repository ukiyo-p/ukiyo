---
format: OKF-1
id: adr-0001-monorepo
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

# ADR-0001: Monorepo

- Status: Proposed
- Decision: monorepo for clients, services, crates, infrastructure and documentation.
- Rationale: coordinated protocol changes, shared test vectors and cohesive review.
- Consequence: maintain clear boundaries; components can deploy independently.
