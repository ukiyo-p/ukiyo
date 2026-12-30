---
format: OKF-1
id: ukiyo-security-architecture
version: 2
status: proposed
created: 2026-11-29
updated: 2026-12-30T10:25:00Z
author: AI-generated (Grok)
generator: Grok Build
human_reviewed: false
reviewer: null
review_date: null
---

# Security Architecture (Draft)

Conceptual hierarchy: account root material and device keys; personal vault keys; shared album keys and epochs; random per-object DEKs; authenticated key envelopes. One ciphertext may be referenced by multiple authorized contexts.

Candidate established primitives (not finalized): Argon2id, HKDF, XChaCha20-Poly1305, Ed25519, X25519, SHA-256. Use vetted implementations; no custom cryptography. Crypto lives in a small shared crate independent of network, database and UI (`ADR-0004`).

Revocation is prospective. Only a family owner's device generates shared album keys and epoch keys (`ADR-0004`). On every membership change that device generates a fresh random epoch key independently; never derive new epochs from keys available to revoked members. Before wrapping an epoch key to a new member's device, the owner verifies that device's public-key fingerprint out of band; the server only relays opaque envelopes. After a member is removed, uploads to affected albums pause until the new epoch exists. Cached/downloaded content cannot be revoked.

Recovery must be threat-modelled and tested. E2EE does not hide all metadata (timing, sizes, relationships, network/provider information); document and minimize leakage.
