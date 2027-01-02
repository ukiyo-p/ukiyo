---
format: OKF-1
id: adr-0009-device-rekeying
version: 1
status: accepted
created: 2027-01-01
updated: 2027-01-01T11:09:00Z
author: AI-generated (Claude Code)
generator: Claude Code
human_reviewed: true
reviewer: macmiranda
review_date: 2027-01-02
---

# ADR-0009: Re-keying a device whose long-term secret may be compromised

- Status: see the `status` field in the OKF frontmatter, which is authoritative for this version.
- This record decides a containment model. It implements nothing: #122 states "This issue produces the decision, not the implementation", following the precedent of #92 ([ADR-0007](ADR-0007-media-worker-placement.md)) and #116 ([ADR-0008](ADR-0008-hpke-device-key-wrapping.md)).

## Context

[ADR-0008](ADR-0008-hpke-device-key-wrapping.md) gives the grantor side of key wrapping forward secrecy and then names what it leaves alone: "a stolen recipient device secret still opens that device's inbound envelopes. Any answer to that is device re-keying, which no issue in this repository designs." `docs/threat-model/threat-model.md` lists **Key compromise** as open with "no re-keying or containment path yet".

What a stolen device secret gives an adversary is fixed by the design already accepted:

- Every envelope addressed to the device opens with the device's agreement secret. Envelopes hold the wrapping keys (vault keys, album epoch keys) that protect content, so the adversary obtains those keys.
- The server stores every envelope and the ciphertext they protect ([ADR-0004](ADR-0004-crypto-boundaries.md), `metadata-exposure.md`). An adversary with the device secret and a catalog read, or any earlier copy, opens everything that device could open.
- The device's signing secret lets the adversary impersonate it until the rest of the account stops trusting that identity.

No KEM choice changes this. The only levers are: stop sending the device new secrets, stop new content from being protected by keys the device holds, and stop honouring its signatures.

Existing rules this decision must fit:

- Only an owner's device generates album keys and epoch keys, a fresh random key on every membership change, never derived from earlier material (ADR-0004 decisions 1 and 2).
- A device receives keys only after an owner-verified, out-of-band fingerprint check, and the server is never trusted to vouch for device keys (ADR-0004 decision 3).
- Revocation is prospective: cached or downloaded content cannot be revoked (`security-architecture.md`).
- `PROTOCOL_VERSION` is unstable until 1.0.0 (#117), so a wire addition decided now is nearly free and the same addition after 1.0.0 needs a recorded compatibility decision.

## Loss and compromise model in scope

| Scenario | Can the device help? | Treated as |
| --- | --- | --- |
| Agreement secret believed stolen or copied | No, and must be assumed hostile | Retirement, urgent |
| Device lost, sold or seized | No | Retirement, urgent |
| Device deliberately retired (upgrade, decommission) | Yes, while it still works | Retirement, routine |

**They are one operation.** The mechanism below never depends on the retiring device, so a routine retirement is the same operation done without urgency. A cooperating device may speed it up by handing over state, but a design that required its help would fail exactly in the two cases that matter. The reason tag (`lost`, `compromised`, `retired`) is recorded for audit and for the order in which albums are rotated, and changes nothing else.

Out of scope: client compromise at decrypt time, and compromise of an owner's account root (an account-level recovery problem, see "Recovery").

## Decision

### 1. Adopt device retirement as prospective containment, not restoration

Ukiyo adopts one operation, **retire device D**. Its guarantee is stated precisely, because the wrong reading is dangerous:

> After retirement completes for an album or vault at epoch N+1, nothing D held, and nothing derived from it, suffices to read content protected at epoch N+1 or later.

It does **not** make anything D could already read unreadable to an adversary holding D's secret and a copy of the stored envelopes. That exposure is permanent and is bounded only by how soon compromise is noticed. This matches revocation's existing honesty ("cached content cannot be revoked") and is recorded as an accepted limit in Consequences.

### 2. Retirement is three state changes, all done by devices that are not D

1. **Mark the identity retired.** A signed retirement statement names the account, the device identifier, the device identity version, a reason tag, and a strictly increasing retirement counter. Clients refuse to wrap anything to a retired identity and refuse its signatures made after the statement. The identity is tombstoned and is never re-enrolled.
2. **Rotate every key D could read.** For each vault and album whose current key D holds, an authorized holder generates a fresh key independent of every earlier one (the same `WrappingKey::random` rule ADR-0004 decision 2 already imposes on a membership change) and wraps it only to the remaining authorized devices. New content uses the new epoch. This is the existing rotation mechanism with a different trigger.
3. **Move content forward and purge.** Object keys of existing content are re-wrapped under the new epoch by an authorized device that holds the old key, using the re-wrap that never touches object ciphertext. The server is asked to delete the retired device's envelopes and superseded envelopes. Deletion is best-effort: a party that already copied them keeps them, and that is the permanent exposure above, not a defect of the procedure.

**A replacement is just enrolment.** New hardware gets a brand new device identity (new agreement and signing keys) and is authorized by the existing out-of-band fingerprint check (ADR-0004 decision 3). "Re-keying a device" never means swapping the key under an existing identity. Re-wrapping a retired device's envelopes to a replacement key without rotating the epoch key is rejected below: the adversary already holds that epoch key.

### 3. Who may authorize retirement, and how it is proved without the server

Authority follows what is being protected, and the server holds none of it.

| Key held by D | Who authorizes and acts | Proof |
| --- | --- | --- |
| Member's personal vault keys | Any other still-authorized device of the same account | Signature by that device, whose identity was authorized out of band |
| Album epoch keys of an album the account owns | An owner device (ADR-0004 decision 1) | Owner device signature, applied through the existing owner-bound rotation |
| Album epoch keys of an album someone else owns | The album's owner device only. The member's other device publishes a signed retirement notice; the server relays it; the owner's device verifies it against an identity that owner authorized | The notice signature, checked by the owner against the fingerprint from enrolment |

The server relays statements and can delay or drop them, but it cannot forge one, because every statement verifies against a device identity a human authorized out of band. A dropped notice is a denial of containment, not a breach, and it is the same availability cost ADR-0004 already accepts for rotation.

A non-owner cannot rotate an album they do not own, so retirement of a member's device leaves that album exposed until its owner acts. That limit is recorded, not designed away: giving members rotation authority is the alternative ADR-0004 rejected.

### 4. Interaction with WrappingVersion, CryptoSuite and the wire

- **`CryptoSuite` and the envelope format: no change.** The suite says how a key is wrapped, not to whom. Retirement uses suite 2 (ADR-0008) or suite 1 exactly as any grant does.
- **`WrappingVersion`: unchanged meaning.** Retirement advances it the way any rotation does, to exactly `highest + 1`. A retirement is a rotation trigger, not a new kind of version.
- **Wire addition: one signed message kind, `DeviceRetirement`.** It carries the fields in section 2.1 and is stored and relayed as opaque signed bytes. Added after 1.0.0 it would need an explicit bump and a recorded compatibility decision. Added before 1.0.0 (#117) it costs nothing in compatibility, which is the reason to settle it now.
- **Key-hierarchy rule.** The constructor that wraps a key to a device must take a device status and refuse a retired identity, so "never wrap to a retired device" is enforced by types, not by caller discipline. This is the only constructor change the decision requires.

### 5. Relationship to membership revocation and to ADR-0008

These are three distinct properties and must not be read as one:

| Property | Decision | Protects against |
| --- | --- | --- |
| Forward secrecy for the grantor | ADR-0008 | Later theft of a grantor's long-term key |
| Future-only membership revocation | ADR-0004, #40, #23 | A removed person reading new content |
| Device retirement | This ADR | A lost or stolen key holder reading new content |

Retirement and revocation share the rotation mechanism and nothing else. Removing a member does not retire that person's devices, which are not compromised. Retiring a member's device does not change membership: the member stays and receives the new epoch through another device. Rotation after retirement is needed even when the member stays, because what rotates is the set of devices trusted with the key, not the set of people.

HPKE does not address this exposure. An envelope opened by a stolen recipient secret is a correct decryption, so no suite choice in ADR-0008 changes the outcome.

### 6. Recovery (#76) is not answered here, and is constrained

Retirement needs at least one surviving authorized device. If the only device is lost, no retirement can be authorized and no key can be rotated: that case is recovery, owned by #76, not containment. This ADR does not introduce escrow to cover it.

It constrains #76 in one way. Any recovery secret that can unlock the archive is a key holder like a device, and must be retirable by the same operation. A recovery design whose secret cannot be retired reintroduces a permanent, unrotatable exposure.

## Property to prove before implementation ships

STRATEGY.md requires a formal argument for critical components. This ADR states the property the implementation's proof must establish, and does not claim the proof:

> Let D be retired at epoch N+1. The keys of epoch N+1 are drawn uniformly at random, independently of all earlier keys and of D's secrets, and are wrapped only to public keys of devices other than D. Then the advantage of an adversary holding D's secrets, all epoch N and earlier keys and every stored envelope, in distinguishing an epoch N+1 key from random is at most the advantage of breaking HPKE base mode (ADR-0008) against a non-D recipient.

Sketch: independence of the drawn key removes any derivation path from D's material. The only remaining channel is an envelope, and none of them is addressed to a key D holds. The implementation PR must supply the full argument and a test that a rotated key is not a function of the old one, and that a wrap to a retired identity is refused.

## Consequences

- Containment has a defined shape: prospective, bounded by detection time, never retroactive. Nothing in documentation should imply otherwise.
- Every retirement costs one rotation per affected vault or album plus re-wrapping object keys. Object ciphertext is untouched, so cost scales with key count, not media bytes.
- A retirement fans out to every album owner involved. An album whose owner is offline or unresponsive stays exposed until that owner acts, and uploads to it pause as after a member removal (ADR-0004 consequences).
- The server learns that a retirement happened and which identity, the same class of observable as membership changes. It learns no key material.
- Clients need a device-status list they verify locally. A stale list is a risk: a client that has not seen the statement may still wrap to a retired device. Statements are counter-ordered, so a client can detect a gap only when it sees a later one, which is why the counter is strictly increasing.
- The permanent exposure (everything D could read before retirement) is accepted. It is reduced only by noticing early and by the best-effort purge.

## Alternatives considered

- **No re-keying: accept and record the exposure.** Rejected. A device secret would open its whole inbound history and every future envelope, with no recourse short of abandoning the archive. The threat model calls this area open, and leaving it undecided lets #73 and #84 each invent behaviour that becomes a wire commitment.
- **Swap the device key under the same epoch keys (re-wrap every envelope to a replacement key).** Rejected. It protects nothing: the adversary already holds the epoch keys those envelopes carry, so it restores operational continuity while leaving the exposure fully open. It is kept only in the form of ordinary enrolment of a new identity.
- **Epoch-level rotation as a substitute for retirement.** Rejected as a substitute, adopted as a component. Rotating without excluding D from the authorized set would wrap the new key back to D, and rotating without a signed statement leaves other clients free to keep trusting D.
- **Server-held escrow or server-assisted re-keying.** Rejected. `metadata-exposure.md` and ADR-0004 both rule out a server that holds key material or vouches for device keys, and an escrow would be a single key whose compromise reads every archive.
- **Remote wipe.** Rejected. It depends on the holder of the compromised device cooperating, which is the one assumption this decision refuses to make.
- **Let non-owner members rotate their own albums.** Rejected for the reason ADR-0004 already gives: it hands key-generation authority to roles that cannot change membership.

## Follow-up work this unblocks

Recorded as boundaries, without duplicating the issues that own the work:

- **Key hierarchy (#39 / PR #111 and later)**: device status in the wrapping-key constructors, and rotation triggered by retirement.
- **Protocol (#106, #117)**: the `DeviceRetirement` message kind and its golden vectors, before 1.0.0.
- **Catalog (#94)**: storing and ordering retirement statements, and purging superseded envelopes.
- **Clients (#73, #84)**: a device list view, a retire action, and the notice flow for albums owned by others.
- **Recovery (#76)**: must treat a recovery secret as retirable (section 6).
- **Proof**: the formal argument for the property above, attached to the implementation PR.

## Edits this decision requires elsewhere, owned by a human

Per the #92 and #116 precedent, this PR names these documents and does not edit them. Each is certified, and editing one resets `human_reviewed`, which is a reviewer's call:

- `docs/threat-model/threat-model.md` - the **Key compromise** area says there is no containment path. This ADR is the proposed path, with its stated limit.
- `docs/architecture/security-architecture.md` - the key hierarchy paragraph gains device retirement once approved.
- [ADR-0008](ADR-0008-hpke-device-key-wrapping.md) - its "Still open" bullet on device re-keying would point here once approved.

## Still open

Deliberately not decided here:

- The number of retirement statements a client must have seen, and how a client that was offline for a long time resynchronizes its device list safely.
- Whether the server may auto-pause uploads to an album on receiving a retirement notice before its owner acts, as it does after a member removal.
- The exact encoding and storage of `DeviceRetirement`, owned by #106 and #94.
- **A human operator must approve this ADR before any implementation issue is filed or started** (#122's final criterion). `status` stays `proposed` and `human_reviewed` stays `false` until that review happens; `docs/OKF.md` reserves approval to `macmiranda`.

## Citations

- [PRD](../product/PRD.md) - Vision, Goals (user-controlled keys), User stories (documented recovery mechanisms), Security.
- [ADR-0004: Crypto Boundaries and Epoch Key Authority](ADR-0004-crypto-boundaries.md)
- [ADR-0007: Media work placement](ADR-0007-media-worker-placement.md) - the precedent for recording a decision without editing certified documents.
- [ADR-0008: HPKE for device key wrapping](ADR-0008-hpke-device-key-wrapping.md)
- [security-architecture.md](../architecture/security-architecture.md), [metadata-exposure.md](../architecture/metadata-exposure.md), [threat-model.md](../threat-model/threat-model.md)
- [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/info/rfc9180)
