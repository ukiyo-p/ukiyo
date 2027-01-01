---
format: OKF-1
id: ukiyo-storage-resilience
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

# Storage Resilience

Separate backend adapters, schedulable resources, failure domains, classes, policy, planner, scheduler and execution.

Classes/roles: hot, warm, cold, archive and ephemeral. Replication is a protection role, not a storage class. Ephemeral resources do not count toward durability.

Model failure domains: device, enclosure, power, site, account, provider and region. Unknown characteristics remain unknown.

Policies express requirements and targets: verified replica minimums, failure-domain diversity, class/resource constraints, access, retention, repair and budget. Unmet requirements are reported, not relaxed.

Replica lifecycle: Planned -> Writing -> Verifying -> Verified. Also Degraded, Unavailable, Quarantined, DeletePending, Deleted. Verification and freshness govern durability accounting.

Migration: plan and journal; validate source; write destination; read-back verify; commit destination; reevaluate policy; retain source grace period; retire only when safe.

Scrub and validate ciphertext; quarantine corruption; repair from verified sources. Track verification, read, write and existence-check timestamps separately.

Scheduling safeguards: hysteresis, minimum residence, budget/concurrency limits, pause, dry-run, resource draining. The first storage provider is an S3-compatible object store. Local filesystem and simulated backends remain development and test adapters. Defer erasure coding and additional providers.
