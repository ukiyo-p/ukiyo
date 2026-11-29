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
