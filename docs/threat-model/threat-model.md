---
format: OKF-1
id: ukiyo-threat-model
version: 2
status: accepted
created: 2026-11-29
updated: 2026-12-30T10:27:00Z
author: AI-generated (Aeon agent; v2 revision by Grok)
generator: Aeon feature skill (Qwen Code harness); v2 revision by Grok Build
human_reviewed: true
reviewer: macmiranda
review_date: 2026-12-30
---

# Initial Threat Model

Assets: encrypted media, keys, recovery material, membership data, metadata, replica inventory and integrity records.

Threats: device/disk failure, NAS/site loss, provider outage/account loss, accidental deletion, ransomware, compromised operator, unauthorized device/account access, silent corruption, application defects, migration mistakes and members retaining previously obtained data.

Goals: minimize plaintext exposure; avoid single-copy destructive operations; detect and repair corruption; diversify dependencies; enable auditable recovery; state limitations clearly.

## Review status

The initial model left six areas incomplete: supply chain, malicious updates, key compromise, metadata, client compromise and recovery flows. Each is marked explicitly below rather than left as one list, so a reader can tell what has been written down from what has not. "Documented" means a design document states the exposure and its limits. It does not mean the area has been reviewed by a human, and it does not mean any mitigation is implemented.

- **Metadata** — documented, pending human review. [metadata-exposure.md](../architecture/metadata-exposure.md) enumerates what stays visible to the server, to operators and to providers, which operations are client-side, and where the encryption guarantee stops. Its open decisions (filename and title encryption, search indexing, padding and batching, protocol versioning) are unresolved, so the metadata exposure of a shipped client is not yet bounded and no traffic-analysis resistance may be claimed.
- **Client compromise** — explicitly still open. No detection, containment or response design exists. Client-side key operations mean a compromised client can export everything it is authorized to decrypt, and nothing in the current design limits or records that.
- **Key compromise** — explicitly still open. `ADR-0004` fixes the crypto boundary, owner-only epoch key generation and out-of-band device authorization, but the primitives (#37), the key hierarchy and epoch rotation (#39, #40) and revocation of a removed member (#23) are unimplemented, so there is no re-keying or containment path yet.
- **Recovery flows** — explicitly still open. [recovery.md](../operations/recovery.md) is a draft playbook with no executed drill behind it; the export and recovery metadata (#16) and the restore drills that would validate it (#32) are both open.
- **Supply chain** — explicitly still open. The server is the distribution point for client software and no signing, pinning or provenance design exists.
- **Malicious updates** — explicitly still open, and coupled to the supply chain: a compromised operator can serve a client build that exfiltrates plaintext before encryption, which no server-side control can detect.

These areas are revisited as the implementation evolves.
