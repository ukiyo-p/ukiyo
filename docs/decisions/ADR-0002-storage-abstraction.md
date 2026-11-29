# ADR-0002: Storage Abstraction

- Status: Proposed
- Decision: separate BlobBackend adapters from StorageResource and resilience policy.
- Rationale: provider neutrality, dynamic placement and failure-domain modeling.
- Consequence: narrow adapters; policy and placement are not adapter responsibilities.
