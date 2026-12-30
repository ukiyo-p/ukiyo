---
format: OKF-1
id: adr-0001-monorepo
version: 2
status: accepted
created: 2026-11-29
updated: 2026-12-30T12:27:00Z
author: AI-generated (Grok)
generator: Grok Build
human_reviewed: true
reviewer: macmiranda
review_date: 2026-12-30
---

# ADR-0001: Monorepo

- Status: see the `status` field in the OKF frontmatter, which is authoritative for this version.
- Decision: monorepo for clients, services, crates, infrastructure and documentation.
- Rationale: coordinated protocol changes, shared test vectors and cohesive review.
- Consequence: maintain clear boundaries; components can deploy independently.
