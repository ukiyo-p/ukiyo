---
format: OKF-1
id: adr-0005-storage-resilience-core
version: 2
status: accepted
created: 2026-11-29
updated: 2026-12-29T17:50:00Z
author: AI-generated (ChatGPT)
generator: OpenAI ChatGPT
human_reviewed: true
reviewer: macmiranda
review_date: 2026-12-29
---

# ADR-0005: Storage resilience core as pure policy and planning layer

## Decision proposal
Keep policy evaluation and placement planning pure and deterministic, independent of storage I/O and adapters. Treat replica verification as the threshold for durability accounting; treat availability separately.

## Rationale
Pure planning permits repeatable testing, explainable decisions and failure injection. A resource snapshot and policy can be evaluated without side effects.

## Consequences
Adapters and executors must revalidate plans before operations. The planner is not a guarantee of execution or optimal placement. Policy deficits remain visible.
