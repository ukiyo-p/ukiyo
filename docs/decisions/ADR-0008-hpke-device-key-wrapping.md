---
format: OKF-1
id: adr-0008-hpke-device-key-wrapping
version: 1
status: accepted
created: 2026-12-31
updated: 2026-12-31T11:14:05Z
author: AI-generated (Qwen Code)
generator: Qwen Code 0.30.2
human_reviewed: true
reviewer: macmiranda
review_date: 2026-12-31
---

# ADR-0008: HPKE for device key wrapping

- Status: see the `status` field in the OKF frontmatter, which is authoritative for this version.
- This record decides a primitive. It implements nothing: #116 states "This issue produces the decision, not the implementation", following the precedent set by #92 and recorded in [ADR-0007](ADR-0007-media-worker-placement.md).

## Context

`crates/crypto` (merged, #37) exposes exactly the primitives `docs/architecture/security-architecture.md` lists: Argon2id, HKDF-SHA256, XChaCha20-Poly1305, Ed25519, X25519, SHA-256. Its key-agreement surface is three functions - `generate_x25519_keypair`, `x25519_public_key`, `x25519_shared_secret` - and all three take and return plain `[u8; 32]` arrays. The crate documents its own limit: "Nothing sanitizes the bytes when a DEK is dropped. Zeroing key memory needs a zeroizing dependency this crate does not have." There is no ephemeral, single-use secret type anywhere in the workspace.

`crates/protocol` (merged, #106) already carries the two fields this decision needs: every frame header holds a `PROTOCOL_VERSION` and a separate `CryptoSuite`, and `KeyEnvelope` repeats the suite on the envelope itself, with `ProtocolError::UnsupportedCrypto` reserved for "this peer's key wrapping is not mine". The suite exists precisely so a wrapping change is expressible without a framing change.

PR #111 (`feat/key-hierarchy`, #39, open at the time of writing) is the first code that wraps a key to a device. It does so with static-static X25519: `WrappingKey::for_device` computes `x25519_shared_secret(grantor.agreement_secret, authorized.agreement_public)` and expands the result with HKDF (salt = both device identifiers in sorted order, info label carrying the wrapping version), and `WrappingKey::from_agreement` recomputes the same key on the receiving side. Its own documentation records the consequence: "**No forward secrecy yet.** Agreement is static-static, so a device's long-term agreement secret protects every envelope addressed to it." Its `KeyEnvelope::to_bytes` opens with a literal format byte `1` and `from_bytes` refuses any other value.

`docs/threat-model/threat-model.md` lists **Key compromise** as "explicitly still open ... there is no re-keying or containment path yet", and **Client compromise** as open with no design at all. Nothing in `docs/` mentions a quantum adversary, in any wording, as of `c1efbba` - so "harvest now, decrypt later" is currently an unrecorded assumption rather than a decision.

The ordering is what makes this worth settling now. #17 (client-side object encryption and versioned key wrapping) is the next issue to build on wrapping, and PR #111 reserves a format byte. `PROTOCOL_VERSION` is unstable until 1.0.0 (#117), so a wire change decided today is nearly free and the same change decided after 1.0.0 requires a recorded compatibility decision. Every client in #73 and #84 will otherwise ship the current scheme and keep it for the life of the archive.

## Compromise model in scope

| Scenario | In scope here | Outcome under this decision |
| --- | --- | --- |
| A grantor device's long-term agreement secret is stolen **after** it wrapped keys | Yes - this is the property being bought | Closed. The envelope is openable only with the grantor's *ephemeral* secret, which is erased and never transmitted. |
| A recipient device's long-term agreement secret is stolen | Yes, and not addressable by any KEM choice | Unchanged. A device must be able to open mail addressed to it years later; no scheme gives forward secrecy against the recipient's own compromise. Only re-keying the device reduces this, which is out of scope (#22, #40). |
| Server or catalog exfiltration today, cryptanalysis later, with no long-term secret ever stolen | Named, explicitly **deferred** | Not closed by HPKE over X25519. Every envelope carries its ephemeral public value in the clear; an adversary that can solve X25519 reads the shared secret without any key theft. See "Post-quantum" below. |
| Client compromise at decrypt time | No | Out of scope. The threat model records it as open; nothing about how a key was wrapped constrains what a live, authorized client can already read. |
| A removed member retaining data, or obtaining future content | No | Out of scope, and a different property. See "Distinct from future-only revocation". |

## Decision

### 1. Adopt HPKE (RFC 9180) in base mode for device key wrapping

Device-to-device key wrapping moves from static-static X25519 to HPKE, with these parameters and no others:

| Slot | Value | Reason |
| --- | --- | --- |
| Mode | `mode_base` (0x00) | See below on why not authenticated mode. |
| KEM | `KEM_X25519_HKDF_SHA256` (0x0020) | X25519 is already the agreed primitive (#37); no new curve, no new library family. |
| KDF | `KDF_HKDF_SHA256` (0x0001) | HKDF-SHA256 is already the expand step of the current scheme. |
| AEAD | `AEAD_EXPORT_ONLY` (0xFFFF) | The envelope keeps the AEAD it already uses. |

**Export-only, deliberately.** HPKE seals nothing here. The wrapping key is `Export(secret, context, 32)` from HPKE's key schedule, and the envelope payload stays XChaCha20-Poly1305 with its 24-byte nonce and its existing additional authenticated data (`ENVELOPE_LABEL` plus the recipient context). Adopting the full HPKE suite instead would swap the AEAD to ChaCha20Poly1305 with a 12-byte nonce - a change to the encryption of the key bytes, and to the golden vectors of #106, for no security gain in this construction. `info` is the recipient context (wrapping kind, identifier, wrapping version), so an exported key is cryptographically bound to the same context that the AAD already names, and a ciphertext produced for one context cannot be opened under another.

**Authenticated modes are rejected, and for the strongest reason available.** In `mode_auth` the shared secret also includes `DH(sk_s, pk_r)`: the sender's *long-term* key contributes to the derived secret. An adversary who later steals that long-term key can compute that term from the recorded ephemeral public value and recover the key - which is exactly the exposure this ADR exists to remove. PSK modes are rejected on the same shape of argument, plus the fact that they would require distributing and rotating a secret to a party (the server) that `metadata-exposure.md` already says is not trusted for confidentiality.

### 2. One fresh ephemeral keypair per envelope, never reused

The ephemeral secret is generated per envelope, used for one `SetupBaseS`, exported, and dropped. It is **not** reused across the several envelopes of one `KeyGrant` operation, even though the grant seals one secret for several authorized contexts. Reuse is safe against key recovery - unlike a signature nonce, a reused DH ephemeral leaks nothing about the secret - but the ephemeral public value travels inside every envelope, so reuse would hand any reader of the catalog a correlation handle linking a whole grant fan-out to one operation. One keypair is one CSPRNG draw and one scalar multiplication; there is no cost worth that leak.

### 3. Adopt zeroization

`crypto` gains a `zeroize` dependency and the secret-bearing types across `crypto` and the key hierarchy are given `ZeroizeOnDrop`: the HPKE ephemeral secret, `AccountRoot`, `DeviceKey` (both its signing and agreement secrets), `WrappingKey`, and `DataEncryptionKey`. This closes the gap `crypto` documents against itself today. Two limits are recorded rather than glossed:

- `WrappingKey` is `Clone` by design, because one epoch key is handed to every envelope of every object in an album. Each clone erases itself at its own drop, but a copy parked in a long-lived structure outlives any guarantee this gives. `AccountRoot` is already not `Clone` for the same reason, and stays that way.
- Zeroizing a buffer does not protect against swap, core dumps, or a crash-report snapshot. Pinning memory (`mlock`) is out of scope, and no document here claims otherwise.

### 4. Post-quantum hybridization is deferred, explicitly

ML-KEM is not adopted in this decision, and the reason is recorded with its cost, not waved away. HPKE over X25519 closes the *classical* harvest window and nothing else: an adversary who can break X25519 in 2040 reads envelopes recorded in 2026 without stealing a single key, because the ephemeral public value is in the ciphertext.

The cost of closing that window now is not small and not free to reverse. An X25519 `enc` is 32 bytes. An `ML-KEM-768` ciphertext is 1088 bytes and its public key 1184, so a hybrid `enc` is roughly 1120 bytes - about 1088 added bytes per envelope. Every object's DEK is wrapped once per authorized device, so a family archive of 100,000 objects across 10 devices pays about 1.09 GB of additional server-side envelope bytes, all of it in the catalog that #16 exports and #94 persists, and none of it recoverable by re-encryption without rewriting the archive. Against that: no accepted document in this repo states a quantum adversary as a threat to defend, `docs/` has never mentioned one, and the KEM is young enough that a parameter-format change would be a second wire break.

So: **defer, with a named re-entry trigger** - before `PROTOCOL_VERSION` and `CryptoSuite` are frozen at 1.0.0, or on any revision of `docs/threat-model/threat-model.md` that puts a cryptographically relevant quantum adversary in scope. If a harvest-now concern is real for this archive's audience, deferring past 1.0.0 is the wrong answer, and this ADR should be superseded rather than amended.

### 5. Wire consequences

| Surface | Consequence |
| --- | --- |
| `CryptoSuite` (#106) | HPKE wrapping is a **new suite value (2)**, not a `PROTOCOL_VERSION` bump. The suite field exists to say "this peer's key wrapping is not mine", and `ProtocolError::UnsupportedCrypto` already reports it apart from a malformed payload. Framing does not change, so `PROTOCOL_VERSION` stays `1`. |
| `KeyEnvelope::to_bytes` (PR #111's crate) | The leading format byte becomes `2` for an HPKE envelope, carrying the 32-byte ephemeral public value before the nonce. Format byte `1` (static-static) stays parseable. |
| `from_bytes` | Dual-format reads, and no silent downgrade: a reader that supports only suite 2 refuses suite 1 explicitly with `UnsupportedCrypto` rather than parsing it as something else. A writer never picks a format from what it can produce; it picks the highest suite the recipient's published identity supports. |
| Golden vectors (#106) | `crates/protocol/tests/golden_vectors.rs` keys its vectors by protocol version only. Suite 2 needs vectors keyed by **suite as well as version**, and a suite-1 vector set that keeps proving the old path still parses. That is implementation work, named below, not a consequence to leave implicit. |
| `ENVELOPE_LABEL` and the AAD | Unchanged. The AAD binds the recipient context; HPKE's `info` binds the same bytes into the exported key. Two bindings over the same context is intended, not redundant drift. |
| Versioned rotation | `WrappingVersion` keeps its current meaning (which epoch a key belongs to). A suite change is orthogonal to it: re-wrapping an existing envelope from suite 1 to suite 2 uses #111's `rewrap`, which moves the wrapping and never touches the object's ciphertext. |

`PROTOCOL_VERSION` is **unstable until software version 1.0.0 is released** (#117, recorded in `crates/protocol/src/lib.rs`). Before 1.0.0 a bump may change layout, field order or semantics with no backwards-compatibility promise, and while the version is unstable (`0.MINOR.PATCH`) a client is only guaranteed to work with a server at the same minor version. Compatibility guarantees begin at 1.0.0. Two things follow for this decision: a suite-2 rollout before 1.0.0 needs no migration story for the wild, because there is no promise to keep; and the decision must be recorded *before* 1.0.0, because after it a wire change requires an explicit bump plus a recorded compatibility decision.

## Distinct from future-only revocation

These are two different properties and the repo's documents use overlapping language for them, so the distinction is recorded here deliberately.

- **Future-only revocation** (#40, #23, #22, ADR-0004) is an *authorization* property: a member removed at epoch N cannot obtain keys for content added after N, because each epoch key is drawn fresh and independently, never derived from material the removed member holds.
- **Forward secrecy** (this ADR) is a *confidentiality-over-time* property: a long-term key stolen in 2031 does not reveal what was wrapped in 2026.

They are orthogonal in both directions. Adopting HPKE changes nothing about revocation: a removed member who holds an epoch key still opens everything wrapped under it, and no KEM choice affects that. Epoch rotation does not give forward secrecy: with static-static agreement, a stolen device secret opens every envelope ever addressed to or produced by that device regardless of how many epochs have turned. The one place they touch is that both ride on `WrappingKey` construction, so #111's constructors remain the only path to a wrapping key - HPKE adds a parameter to `for_device`/`from_agreement`, it does not add a way to hand in bytes.

## Consequences

- A wrapped key is protected by a secret that no longer exists after the envelope is written. That is the whole gain, and it is real for an archive measured in decades: the material at risk is every envelope a device ever produced.
- Wrapping cost per envelope rises to one keypair generation, one DH and one HKDF export on top of the AEAD already there. None of it is measurable next to encrypting media bytes.
- Each envelope grows by the 32-byte ephemeral public value. On a 20,000-object archive shared across 5 devices that is about 3.2 MB of additional server-side catalog bytes. It is ciphertext size, so `metadata-exposure.md` already records it as visible; it adds no new observable.
- Nothing about the server's role changes. It still relays and stores opaque envelopes and holds no key material, which is the boundary ADR-0004 and `metadata-exposure.md` exist to hold.
- The residual exposure is recipient-side and permanent: a stolen recipient device secret still opens that device's inbound envelopes. Any answer to that is device re-keying, which no issue in this repository designs.
- `crypto` must expose an ephemeral, single-use agreement secret and an HPKE-backed export path - the API PR #111 records as missing. This is the concrete dependency #17 has been waiting on: #17 cannot build versioned wrapping on a scheme this ADR proposes to replace.
- Two clients (#73, #84) and every server must ship an interoperable HPKE implementation. A vetted Rust crate exists (`hpke`, RustCrypto, 0.15.x at the time of writing, built on the x25519-dalek already in the tree), so this adds a dependency rather than any hand-rolled arithmetic, which is what the PRD's "no custom cryptography" and "no custom crypto" non-goal actually require.
- PR #111 is in review now. If it merges as written, format byte `1` is live and this decision lands as a suite bump on top of it, with dual reads - which is the shape the transition above already assumes. That is acceptable; reserving byte `2` and the suite value `2` in this ADR is what keeps it acceptable.

## Alternatives considered

- **Keep static-static X25519 as-is** (PR #111's current shape, documenting the limit). Rejected, not because the code is wrong - it says plainly that there is no forward secrecy - but because accepting the risk here is a permanent wire commitment. The archive's stated life is decades, the server holds every envelope, and one device secret would read a device's whole inbound history. The cost of avoiding that is 32 bytes and one dependency.
- **A custom ephemeral envelope: send an ephemeral public key, do `DH(eph, pk_recipient)`, then HKDF by hand.** Rejected on the PRD's non-goal "custom crypto" and on substance. This is the same construction HPKE specifies, minus the key-schedule domain separation, the `enc` serialization, the test vectors, and the review. Building it privately would make every client in #73 and #84 interoperate against a scheme nobody else has checked.
- **Full HPKE suite (ChaCha20Poly1305 AEAD inside HPKE) rather than export-only.** Rejected. It changes the cipher and nonce length that seals the key bytes and forces new golden vectors, while the archive's content cipher stays XChaCha20-Poly1305 anyway. Two AEADs in one envelope buys nothing here and costs a consistency argument.
- **Authenticated or PSK modes.** Rejected above, and the rejection is load-bearing: `mode_auth` folds the sender's long-term key into the shared secret, so it reintroduces exactly the later-compromise exposure that motivated the change.
- **Double Ratchet or MLS for post-compromise security.** Rejected as the wrong tool for this byte. Double Ratchet is a continuous two-party session; a key envelope is a one-shot wrap to a device that may not be online. MLS (TreeKEM) gives group post-compromise security, but it needs a group the server tracks and messages the server routes, which contradicts ADR-0004's rule that the server only relays opaque envelopes and is never vouched for device keys - and prospective epoch rotation already delivers the group property the PRD asks for. MLS may still be the right answer for a later revision; it is not the answer to "wrap this key to that device with forward secrecy".
- **Adopt a PQ KEM now instead of deferring.** Rejected for the size and maturity cost measured above, and because a PQ-only KEM would be strictly worse: a single-message KEM with no classical fallback means one parameter break is a total archive loss. If the re-entry trigger fires, the answer is a hybrid, and `CryptoSuite` is already the field that would say so.

## Follow-up work this unblocks

Recorded as boundaries, without duplicating the issues that own the work:

- **#17** (client-side object encryption and versioned key wrapping) builds its wrapping on suite 2 rather than inventing a second envelope format on top of #111's.
- **`crypto`** gains an ephemeral single-use agreement secret and an HPKE export path. PR #111 names this exact gap as the reason it cannot do per-message ephemeral keys.
- **#39 / PR #111** decides, in review, whether to merge static-static now with byte `2` and suite `2` reserved, or hold for suite 2. Either is compatible with this record; the reservation is why.
- A **zeroization change** across `AccountRoot`, `DeviceKey`, `WrappingKey`, `DataEncryptionKey` and the ephemeral secret (#3 above).
- **#106's vectors** gain suite-keyed golden vectors and a suite-2 set. Nothing in this ADR changes the existing suite-1 vectors.
- **#94 / #16** need no schema or export change: an envelope stays an opaque blob whose size grew.

## Edits this decision requires elsewhere, owned by a human

Per #92's precedent, this PR names these documents instead of editing them. Each is a certified OKF document, and editing one resets its `human_reviewed` status, which is a reviewer's call and not a bot's:

- `docs/architecture/security-architecture.md` - the primitive list is still headed "Candidate established primitives (not finalized)". HPKE belongs in it once approved.
- `docs/threat-model/threat-model.md` - the **Key compromise** area says there is no containment path. This ADR is the classical containment path, and the deferral paragraph above is the first written statement of the quantum assumption.
- `docs/architecture/metadata-exposure.md` - envelope size is already recorded as server-visible, so no new row is required; only the count of visible bytes changes.

## Still open

Deliberately not decided here:

- Whether to re-key a **device** whose long-term secret may be compromised. HPKE bounds what a stolen grantor secret reveals; it does nothing for a stolen recipient secret, and no issue in this repository designs device re-keying.
- Client compromise at decrypt time, which `threat-model.md` records as open and which no wrapping scheme touches.
- The exact crate boundary for HPKE: whether it lives inside `crypto` behind a wrapping API or in the key-hierarchy crate calling `crypto`. #17 owns that shape.
- Whether derivative envelopes (ADR-0007) deserve the same treatment as source-object envelopes. They are ordinary objects, so the default is yes, but nobody has asked.
- **A human operator must approve this ADR before any implementation issue is filed or started** (#116's final criterion). `status` stays `proposed` and `human_reviewed` stays `false` until that review happens; certification is a post-merge act by the bot, and `docs/OKF.md` reserves approval to `macmiranda`.

## Citations

- [PRD](../product/PRD.md) - Goals, Security, Non-goals (initial).
- [ADR-0004: Crypto Boundaries and Epoch Key Authority](ADR-0004-crypto-boundaries.md)
- [ADR-0007: Media work placement](ADR-0007-media-worker-placement.md) - the precedent for recording a decision without editing certified documents.
- [security-architecture.md](../architecture/security-architecture.md), [metadata-exposure.md](../architecture/metadata-exposure.md), [threat-model.md](../threat-model/threat-model.md)
- `crates/crypto/src/lib.rs`, `crates/protocol/src/lib.rs` on `main` at `c1efbba`; `crates/key-hierarchy/src/lib.rs` on `feat/key-hierarchy` (PR #111).
- [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/info/rfc9180)
