---
format: OKF-1
id: ukiyo-storage-resilience-core
version: 5
status: accepted
created: 2026-11-29
updated: 2026-12-29T17:50:00Z
author: AI-generated (Grok)
generator: Grok Build
human_reviewed: true
reviewer: macmiranda
review_date: 2026-12-29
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

## Migration sequencing
`storage_migration::MigrationJob` sequences one blob move as copy, read-back verify, commit, drain, retire. It is pure: an executor performs the side effects and reports a `StepOutcome`, so failure and interruption are testable without I/O. A reported failure aborts the job; a returned `MigrationError` means the step was refused before it changed anything, and the snapshot is left exactly as it was.

Commit records the destination replica as Verified only after re-evaluating the policy with and without that replica: the placement must add exactly one counted replica, and neither the replica deficit nor the missing failure-domain kinds may regress. Replaying an interrupted commit is idempotent, because a destination already recorded as Verified is left as it stands instead of being rewritten with new observation times. Retirement requires the drain deadline to have passed and re-evaluates the policy against the snapshot without the source, so a destination that stopped counting — corrupt, unavailable, or on an excluded resource — blocks retirement and keeps the source intact. A source that is not itself fully verified cannot seed a copy.

Checkpoints reuse `storage_scheduler::JobJournal` under `<job>:<step>` event IDs, with a separate `:begin` marker for a side effect that has started. `resume` folds those records back into a phase; a step started but never completed leaves the job in that phase, so the caller repeats work it cannot prove finished. The journal carries no timestamps, so a resumed drain has no deadline and refuses retirement until the orchestrator restores one.

The executor that performs copies and read-backs, backend contracts, cross-job reconciliation, and budget or concurrency limits remain follow-up work.

## Job journal foundation
`storage_scheduler::JobJournal` stores versioned, newline-delimited job events in an append-only file. Each append is synchronized before it is reported successful; event IDs make retries idempotent, while reuse with different content is rejected. Reopening replays complete records in sequence and truncates a non-newline-terminated final record, which is treated as an interrupted append. Malformed complete records and invalid state transitions fail closed.

This is a single-process persistence primitive, not a job executor or distributed coordination mechanism. Callers must persist a checkpoint at safe retry boundaries and make external side effects independently idempotent. Cross-process locking, operation-specific reconciliation, and end-to-end failure-injection coverage remain follow-up work.

## Backend contract
`storage_backend::BlobBackend` is the entire adapter surface: `put`, `get`, `verify`, `sync`, `delete`, `list` and a `capabilities` declaration. Blobs are immutable, so `put` creates and reports `AlreadyExists` rather than overwriting. `verify` reads the payload back and returns Matched or Mismatched as a result, leaving errors for absent blobs and failed I/O, so corruption is recorded as `VerificationStatus::Failed` instead of surfacing as a failure. `delete` is idempotent so cleanup replays after an interrupted migration. `sync` is the durability barrier, and `capabilities().durable_reopen` states whether synced writes survive reopening the backend; callers must not count a replica as durable unless it does.

`storage_contract` holds the conformance suite: one function per rule, parameterized by a backend factory, so an adapter is checked against the same observable behaviour without rewriting tests. It ships an in-memory reference backend that validates the suite itself. That reference is not the fault and latency simulator. The simulated and local filesystem adapters implement this contract and remain development and test adapters.

## First storage provider
The first storage provider is an S3-compatible object store. The provider adapter speaks that API and stays behind `BlobBackend`. Local filesystem and simulated backends do not stand in for this provider. A later provider must occupy an independent failure domain. No single vendor is required beyond S3 compatibility.

## Implementation sequence
1. Typed domain model and lifecycle validation.
2. Policy deficit evaluation.
3. Deterministic placement planner.
4. Backend contract and simulated backend.
5. Local filesystem adapter.
6. S3-compatible object-store adapter as the first storage provider.
7. Reconciliation, failure injection and migration tests.

## Risks / open questions
Policy semantics and resource snapshots need evolution; this proposal intentionally avoids implementing cost optimization, erasure coding, provider-specific behavior, or distributed locking.
