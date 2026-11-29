# ADR-0004: Crypto Boundaries

- Status: Proposed
- Decision: small shared crypto crate independent of network, DB and UI; established primitives and explicit protocol versions.
- Rationale: reduce review surface and improve client consistency.
- Consequence: crypto API and test-vector changes require careful review.
