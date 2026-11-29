# Security Architecture (Draft)

Conceptual hierarchy: account root material and device keys; personal vault keys; shared album keys and epochs; random per-object DEKs; authenticated key envelopes. One ciphertext may be referenced by multiple authorized contexts.

Candidate established primitives (not finalized): Argon2id, HKDF, XChaCha20-Poly1305, Ed25519, X25519, SHA-256. Use vetted implementations; no custom cryptography.

Revocation is prospective. Generate fresh epoch keys independently; never derive new epochs from keys available to revoked members. Cached/downloaded content cannot be revoked.

Recovery must be threat-modelled and tested. E2EE does not hide all metadata (timing, sizes, relationships, network/provider information); document and minimize leakage.
