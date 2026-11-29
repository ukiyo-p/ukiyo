---
format: OKF-1
id: ukiyo-storage-resilience-core
version: 2
status: proposed
created: 2026-11-29
updated: 2026-11-29T14:40:59Z
author: AI-generated (ChatGPT)
generator: OpenAI ChatGPT
human_reviewed: false
reviewer: null
review_date: null
---

# Storage Resilience Core — Design Proposal

## Scope
The core models resources and failure domains, evaluates resilience policy, and produces deterministic placement plans. Execution, provider APIs and background scheduling are deliberately separate.

## Concepts
- **Backend**: implementation of blob operations.
- **Resource**: configured backend instance, with capacity, capabilities and failure-domain attributes.
- **Failure domain**: a dimension where correlated failure may occur (device, enclosure, site, account, provider, region).
- **Replica**: a copy of an immutable blob with lifecycle state and verification record.
- **Policy**: minimum verified replicas, domain diversity, allowed resource/classes, and optional constraints.
- **Planner**: deterministic function of policy, resources and current replica facts; no I/O.

## Replica accounting
Only replicas in the Verified state count toward the policy's verified minimum. Verification is not a guarantee of current availability; availability and freshness remain separate facts. Ephemeral resources are excluded from durability candidates. Missing domain data is not treated as diversity.

## Lifecycle
Planned -> Writing -> Verifying -> Verified. Failure paths include Degraded, Unavailable and Quarantined; deletion passes DeletePending before Deleted. Transitions should be validated and recorded.

## Placement
Initial planner: deterministic greedy selection, stable ordering, reject candidates that violate allowlists, capacity, resource health or already represented domain requirements. No claims of globally optimal placement. A plan is advisory and must be revalidated before execution.

## Migration invariants
Never retire source before destination read-back verification and policy re-evaluation. Jobs are journaled, idempotent and recoverable. Cleanup must be conservative.

## Implementation sequence
1. Typed domain model and lifecycle validation.
2. Policy deficit evaluation.
3. Deterministic placement planner.
4. Backend contract and simulated backend.
5. Local filesystem adapter.
6. Reconciliation, failure injection and migration tests.

## Risks / open questions
Policy semantics and resource snapshots need evolution; this proposal intentionally avoids implementing cost optimization, erasure coding, provider-specific behavior, or distributed locking.

## OKF certification test
This small revision increments the OKF document version to exercise the producer-side validation and certification lifecycle.
