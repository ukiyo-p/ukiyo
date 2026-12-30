---
format: OKF-1
id: adr-0004-crypto-boundaries
version: 2
status: accepted
created: 2026-11-29
updated: 2026-12-30T10:27:00Z
author: AI-generated (Grok)
generator: Grok Build
human_reviewed: true
reviewer: macmiranda
review_date: 2026-12-30
---

# ADR-0004: Crypto Boundaries and Epoch Key Authority

- Status: see the `status` field in the OKF frontmatter, which is authoritative for this version.

## Context

Ukiyo encrypts personal and family media end-to-end. Clients hold key material; the server stores ciphertext, opaque key envelopes and authorized metadata. Shared albums need versioned epoch keys so that removing a member revokes access prospectively (#22, #23, #39, #40). Until this revision, `metadata-exposure.md` left open who generates those keys and how a new member's device is authorized to receive them.

Owners are already the only role that can change membership: an owner creates shared albums and adds and manages members (#22). Fresh epochs must never be derived from keys a revoked member held (`security-architecture.md`).

## Decision

### Crypto boundaries (from version 1)

- Decision: small shared crypto crate independent of network, DB and UI; established primitives and explicit protocol versions.
- Rationale: reduce review surface and improve client consistency.

### Epoch key generation and device authorization (added in version 2)

1. **Owner-only shared album / epoch key generation.** Only a family owner's device generates shared album keys and epoch keys. No other member role, and no server process, creates those keys.

2. **Independent keys on every membership change.** On every membership change, the owner's device generates a fresh random epoch key, independently of any previous key.

3. **Out-of-band device authorization before wrapping.** Before wrapping a key to a new member's device, the owner verifies that device's public-key fingerprint out of band — by scanning a QR code or through another channel outside the server. The server only relays opaque envelopes and is never trusted to vouch for device keys.

## Consequences

- Crypto API and test-vector changes require careful review.
- Accepted cost: epoch rotation waits for an owner device to come online. After a member is removed, uploads to the affected albums pause until the new epoch key exists, so no new content is encrypted under a key the removed member held.
- The server sees when rotations happen, because it keeps membership and epoch bookkeeping and relays the envelopes. It can also observe the pause in uploads to affected albums. Keys and envelope contents stay hidden from it.
- Adding a member requires an out-of-band fingerprint check with the owner before that member's device can receive a key.

## Alternatives considered

- **Any member generates epoch keys.** Rejected. It would let rotation proceed while owners are offline, but it would give key-generation authority to members who cannot change membership (#22).
- **Server-assisted device authorization** (the server vouches for device public keys). Rejected. It would remove the out-of-band step, but a compromised server or operator could substitute its own device key and receive the epoch key.
