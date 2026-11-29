# ADR-0003: Verified Replicas and Safe Migration

- Status: Proposed
- Decision: only verified replicas count; migration is copy-verify-commit-retire.
- Rationale: prevent unsafe deletion and incomplete copies.
- Consequence: verification and reconciliation are core capabilities.
