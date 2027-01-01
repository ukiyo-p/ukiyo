---
format: OKF-1
id: ukiyo-okf
version: 1
status: proposed
created: 2026-11-29
updated: 2026-12-29T17:50:00Z
author: AI-generated (Grok)
generator: Grok Build
human_reviewed: false
reviewer: null
review_date: null
---

# OKF — Ukiyo Open Knowledge Format

OKF is Ukiyo's document provenance and review metadata convention. Every substantive project document should carry this metadata block near the beginning.

```yaml
---
format: OKF-1
id: document-id
version: 1
status: draft | proposed | accepted | implemented | superseded
created: YYYY-MM-DD
updated: YYYY-MM-DDTHH:MM:SSZ
author: AI-generated (ChatGPT)
generator: OpenAI ChatGPT
human_reviewed: false
reviewer: null # expected: macmiranda when reviewed
review_date: null
---
```

Rules:
- AI-generated documents explicitly identify their generator.
- `human_reviewed: false` is the default; never imply review without it.
- Only macmiranda may approve project changes; CODEOWNERS requests this review.
- Keep review metadata honest and updated only following review.
- OKF applies to documentation, specifications, ADRs, plans and design notes; code provenance is handled by commit/PR metadata.
- OKF records provenance; it is not cryptographic attestation.

## Version and review lifecycle

### Producer requirements (pre-merge CI)

- Each substantive revision MUST increment integer `version` and set `updated` to a valid ISO 8601 timestamp including timezone (for example, `2026-11-29T14:40:59Z`).\n- When a version increments, `updated` MUST be later than the prior version's timestamp; same-day revisions are supported.
- A version increment invalidates prior review metadata. The revised document MUST set `status: proposed`, `human_reviewed: false`, `reviewer: null`, and `review_date: null`.
- Review metadata from an earlier version MUST NOT carry forward.
- Version decreases, missing versions, or non-integer versions are invalid.
- CI validates these producer rules before merge. It does not certify human review.

### Certification (post-merge automation)

- A merged PR reviewed and approved by the designated human reviewer is the certification event.
- Post-merge automation records `status: accepted`, `human_reviewed: true`, `reviewer: macmiranda`, and `review_date` (the merge date).
- Certification is applied to the OKF document versions included in that merged PR. It does not substitute for required PR review protections.
- Certification metadata is written by the Ukiyo Bot GitHub App after merge.
