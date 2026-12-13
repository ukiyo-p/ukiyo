---
format: OKF-1
id: ukiyo-storage-resilience-core
version: 4
status: proposed
created: 2026-11-29
updated: 2026-12-13T12:07:49Z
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
- **Replica**: a copy of an immutable blob with a lifecycle state plus independent verification, integrity and availability statuses.
- **Policy**: minimum verified replicas, domain diversity, allowed resource/classes, and optional constraints.
- **Planner**: deterministic function of policy, resources and current replica facts; no I/O.

## Replica accounting
Only replicas whose lifecycle and verification statuses are Verified, whose integrity is Healthy, and whose availability is Available count toward the policy's verified minimum. Verification, integrity and availability are independent facts: a successful read-back does not establish current availability or rule out later corruption. Ephemeral resources are excluded from durability candidates. Missing domain data is not treated as diversity.

## Lifecycle
Planned -> Writing -> Verifying -> Verified. Failure paths include Degraded, Unavailable and Quarantined; deletion passes DeletePending before Deleted. Transitions should be validated and recorded.

## Placement
Initial planner: deterministic greedy selection, stable ordering, reject candidates that violate allowlists, capacity, resource health or already represented domain requirements. No claims of globally optimal placement. A plan is advisory and must be revalidated before execution.

## Migration invariants
Never retire source before destination read-back verification and policy re-evaluation. Jobs are journaled, idempotent and recoverable. Cleanup must be conservative.

## Job journal foundation
`storage_scheduler::JobJournal` stores versioned, newline-delimited job events in an append-only file. Each append is synchronized before it is reported successful; event IDs make retries idempotent, while reuse with different content is rejected. Reopening replays complete records in sequence and truncates a non-newline-terminated final record, which is treated as an interrupted append. Malformed complete records and invalid state transitions fail closed.

This is a single-process persistence primitive, not a job executor or distributed coordination mechanism. Callers must persist a checkpoint at safe retry boundaries and make external side effects independently idempotent. Cross-process locking, operation-specific reconciliation, and end-to-end failure-injection coverage remain follow-up work.

## Backend contract
`storage_backend::BlobBackend` is the entire adapter surface: `put`, `get`, `verify`, `sync`, `delete`, `list` and a `capabilities` declaration. Blobs are immutable, so `put` creates and reports `AlreadyExists` rather than overwriting. `verify` reads the payload back and returns Matched or Mismatched as a result, leaving errors for absent blobs and failed I/O, so corruption is recorded as `VerificationStatus::Failed` instead of surfacing as a failure. `delete` is idempotent so cleanup replays after an interrupted migration. `sync` is the durability barrier, and `capabilities().durable_reopen` states whether synced writes survive reopening the backend; callers must not count a replica as durable unless it does.

`storage_contract` holds the conformance suite: one function per rule, parameterized by a backend factory, so an adapter is checked against the same observable behaviour without rewriting tests. It ships an in-memory reference backend that validates the suite itself. That reference is not the fault and latency simulator, which remains follow-up work, and the local filesystem adapter is still to be implemented against this contract.

## Implementation sequence
1. Typed domain model and lifecycle validation.
2. Policy deficit evaluation.
3. Deterministic placement planner.
4. Backend contract and simulated backend.
5. Local filesystem adapter.
6. Reconciliation, failure injection and migration tests.

## Risks / open questions
Policy semantics and resource snapshots need evolution; this proposal intentionally avoids implementing cost optimization, erasure coding, provider-specific behavior, or distributed locking.
