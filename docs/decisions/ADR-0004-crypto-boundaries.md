---
format: OKF-1
id: adr-0004-crypto-boundaries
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

# ADR-0004: Crypto Boundaries and Epoch Key Authority

## Context

Ukiyo encrypts personal and family media end-to-end. Clients hold key material; the server stores ciphertext, opaque key envelopes and authorized metadata. Shared albums need versioned epoch keys so membership changes revoke access prospectively (#22, #23, #39, #40). Until this revision, who generates those keys and how a new member's device is authorized to receive them was still open in `metadata-exposure.md`.

Owners are already the only role that can create shared albums and change membership (#22). Fresh epochs must never be derived from keys a revoked member held (`security-architecture.md`).

## Decision

1. **Crypto crate boundary (unchanged).** Keep a small shared crypto crate independent of network, database and UI. Prefer established primitives and explicit protocol versions so the review surface stays small and clients stay consistent.

2. **Owner-only shared album / epoch key generation.** Only a family owner's device generates shared album keys and epoch keys. No other member role, and no server process, creates those keys.

3. **Independent keys on every membership change.** On every membership change, the owner's device generates a fresh random epoch key, independently of any previous key. Do not derive a new epoch from material a revoked member held or could still hold.

4. **Out-of-band device authorization before wrapping.** Before wrapping an epoch key to a new member's device, the owner verifies that device's public-key fingerprint out of band — by scanning a QR code or through another channel outside the server. The server only relays opaque envelopes and is never trusted to vouch for device keys.

## Consequences

- Crypto API and test-vector changes require careful review.
- Epoch rotation waits for an owner device to come online. After a member is removed, uploads to the affected albums pause until the new epoch key exists, so no new content is encrypted under a key the removed member held.
- The server necessarily sees when epoch numbers advance (membership and epoch bookkeeping) and can observe the pause in uploads for affected albums; it still never sees plaintext keys or envelope contents.
- Device onboarding for shared albums requires an out-of-band fingerprint check; a purely server-mediated "trust this device" path is out of scope.

## Alternatives considered

- **Any member generates epoch keys.** Rejected: membership authority already sits with owners (#22); distributing key-generation authority would widen the trust surface without simplifying revocation.
- **Server-assisted device authorization** (server asserts or bonds device public keys). Rejected: the server is a storage and coordination peer, not a trusted confidant for device identity; opaque envelopes must not become an implicit endorsement of keys the server cannot verify out of band.
