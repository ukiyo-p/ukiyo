# OKF — Ukiyo Open Knowledge Format

OKF is Ukiyo's document provenance and review metadata convention. Every substantive project document should carry this metadata block near the beginning.

```yaml
---
format: OKF-1
id: document-id
version: 1
status: draft | proposed | accepted | implemented | superseded
created: YYYY-MM-DD
updated: YYYY-MM-DD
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

- Each substantive revision MUST increment integer `version` and update `updated`.
- A version increment invalidates prior review metadata. The revised document MUST set `status: proposed`, `human_reviewed: false`, `reviewer: null`, and `review_date: null`.
- Review metadata from an earlier version MUST NOT carry forward.
- A new version requires fresh human review before it is accepted. The merge of the version-bump PR alone does not automatically certify that new version.
- The automation MUST detect version changes between the PR base and head. If the version has increased, it resets/preserves pending-review metadata and MUST NOT mark the document accepted or reviewed. A subsequent PR approving the unchanged version can record review metadata.
- Version decreases, missing versions, or non-integer versions should be treated as invalid and must not be auto-reviewed.
