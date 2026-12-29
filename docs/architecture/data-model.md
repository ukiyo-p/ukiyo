---
format: OKF-1
id: ukiyo-data-model
version: 1
status: accepted
created: 2026-11-29
updated: 2026-12-29T17:50:00Z
author: AI-generated (Grok)
generator: Grok Build
human_reviewed: true
reviewer: macmiranda
review_date: 2026-12-29
---

# Data Model Sketch

Conceptual entities: User, Device, Family, Membership, Vault, Album, Object, Replica, StorageResource, StoragePolicy, MigrationJob, ReplicationJob, IntegrityEvent, KeyEnvelope, MembershipEvent.

Provisional model: evolve after policy/state-machine tests. Use immutable encrypted object identities and explicit resource/failure-domain metadata.
