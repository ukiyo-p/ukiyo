//! Durability requirements that cannot be quietly relaxed (REQ-STO-006).
//!
//! Every storage stage is handed a durability requirement. The planner decides
//! how many copies to schedule from it, repair decides what to restore, a drain
//! asks whether the archive still meets it after the move, and the scheduler
//! decides what may start. [`storage_policy::StoragePolicy`] is a plain struct
//! with public fields, so any one of those stages can build a weaker copy on its
//! way through and report the snapshot as compliant — and nothing downstream can
//! tell a met requirement from a lowered one.
//!
//! This crate owns the requirement instead of the stages holding a copy of it. A
//! requirement is pinned to one blob by [`RequirementLedger::pin`], and from then
//! on the ledger is the only way to change it: [`RequirementLedger::change`]
//! demands a reason, an author, and the revision the change was computed against,
//! then writes an audit record carrying the prior value, the new value and the
//! reason. A stage handed a weaker policy than the one on record gets an explicit
//! error naming each axis it dropped ([`RequirementLedger::evaluate_for`]) rather
//! than a compliant-looking report.
//!
//! Satisfaction is never a fact a caller asserts. [`RequirementLedger::outstanding`]
//! recomputes every pinned blob's deficit from snapshot facts on each call, so a
//! deferred copy, a drained resource, a retired resource or a paused scheduler
//! leaves the same obligation visible: holding work back cannot close it, and
//! there is no field on which to write "satisfied".
//!
//! What this crate deliberately does not decide is *what* a requirement should
//! be, or where an audit record is stored durably. Records are returned as
//! ordered data for the caller to append to its own journal
//! ([`storage_scheduler::JobJournal`] is the existing one), and
//! [`RequirementLedger::replay`] rebuilds a ledger from records so a restored
//! trail can be checked for gaps before it is trusted.

use std::collections::{BTreeMap, BTreeSet};

use storage_model::{BlobId, FailureDomainKind, StorageClass, StorageSnapshot};
use storage_policy::{PolicyError, PolicyReport, PolicyStatus, StoragePolicy, evaluate, validate};

/// The revision a pinned requirement starts at.
const FIRST_REVISION: u64 = 1;

/// One blob's durability requirement, with no way to change it in place.
///
/// Every field is private on purpose: the only accessible
/// [`StoragePolicy`] is a clone ([`PinnedRequirement::policy`]), so mutating what
/// a caller holds cannot mutate the requirement the ledger remembers. A caller
/// that wants a different requirement must go through
/// [`RequirementLedger::change`] and be recorded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinnedRequirement {
    /// The blob this requirement is held against.
    blob: BlobId,
    /// Which change this reflects, incremented by every recorded change.
    revision: u64,
    /// The requirement itself, validated when it was pinned.
    policy: StoragePolicy,
}

impl PinnedRequirement {
    pub fn blob(&self) -> &BlobId {
        &self.blob
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn minimum_verified_replicas(&self) -> usize {
        self.policy.minimum_verified_replicas
    }

    pub fn required_domain_kinds(&self) -> &[FailureDomainKind] {
        &self.policy.required_domain_kinds
    }

    pub fn allowed_classes(&self) -> Option<&[StorageClass]> {
        self.policy.allowed_classes.as_deref()
    }

    /// A copy of the requirement, for the stages that evaluate against it.
    ///
    /// Handing out the policy rather than a reference is what keeps the
    /// requirement immutable here; [`RequirementLedger::evaluate_for`] is what
    /// keeps a mutated copy from passing as the real thing.
    pub fn policy(&self) -> StoragePolicy {
        self.policy.clone()
    }
}

/// Why a candidate requirement is not simply another name for the recorded one.
///
/// Comparison is by difficulty of satisfying the requirement, not by field
/// equality, and it is one-directional on purpose: an axis that got *easier*
/// makes the whole candidate a relaxation, however many axes got harder. A
/// change that both lowers a count and adds a failure domain still lets a
/// report claim compliance on fewer copies than the operator asked for, so it
/// must not be waved through as "stronger overall".
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequirementComparison {
    /// Every axis is unchanged.
    Identical,
    /// No axis got easier and at least one got harder.
    Stronger,
    /// At least one axis got easier, each named as the operator would read it.
    Relaxed(Vec<String>),
}

impl RequirementComparison {
    pub fn is_relaxed(&self) -> bool {
        matches!(self, RequirementComparison::Relaxed(_))
    }
}

/// Compare a candidate requirement against the one on record.
///
/// The axes are the three a snapshot can be measured against:
/// - `minimum_verified_replicas` — a lower number is easier to meet.
/// - `required_domain_kinds` — a dropped kind is easier to meet.
/// - `allowed_classes` — wider is easier to meet, because a copy the operator
///   excluded from durability accounting starts counting again. `None` means
///   every class counts, so it is the widest possible allowance.
pub fn compare(prior: &StoragePolicy, next: &StoragePolicy) -> RequirementComparison {
    let mut relaxed = Vec::new();
    let mut strengthened = false;

    if next.minimum_verified_replicas < prior.minimum_verified_replicas {
        relaxed.push(format!(
            "minimum verified replicas {} -> {}",
            prior.minimum_verified_replicas, next.minimum_verified_replicas
        ));
    } else if next.minimum_verified_replicas > prior.minimum_verified_replicas {
        strengthened = true;
    }

    let prior_kinds: BTreeSet<&FailureDomainKind> = prior.required_domain_kinds.iter().collect();
    let next_kinds: BTreeSet<&FailureDomainKind> = next.required_domain_kinds.iter().collect();
    for dropped in prior_kinds.difference(&next_kinds) {
        relaxed.push(format!(
            "required failure domain {dropped:?} is no longer required"
        ));
    }
    if !prior_kinds.is_superset(&next_kinds) {
        strengthened = true;
    }

    match (&prior.allowed_classes, &next.allowed_classes) {
        (Some(before), Some(after)) => {
            for class in after.iter().filter(|class| !before.contains(class)) {
                relaxed.push(format!(
                    "storage class {class:?} now counts toward durability"
                ));
            }
            if before.iter().any(|class| !after.contains(class)) {
                strengthened = true;
            }
        }
        // Dropping the allowance means every class counts again, which is the
        // easiest of the three ways to close a deficit.
        (Some(_), None) => {
            relaxed.push("the storage class allowance was removed, so every class counts".into());
        }
        // Going from "every class counts" to a list can only exclude resources,
        // and the excluded classes cannot be named from here.
        (None, Some(_)) => strengthened = true,
        (None, None) => {}
    }

    // Anything easier wins over anything harder: see the type's doc.
    if !relaxed.is_empty() {
        RequirementComparison::Relaxed(relaxed)
    } else if strengthened {
        RequirementComparison::Stronger
    } else {
        RequirementComparison::Identical
    }
}

/// Who authorized a requirement change, and why.
///
/// A blank reason is refused at construction, so an unexplained change cannot
/// reach the ledger at all.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChangeAuthorization {
    /// Why the requirement is changing, in the operator's words.
    reason: String,
    /// Who or what authorized it.
    authorized_by: String,
    /// When it was authorized, from the caller's clock.
    at_unix: u64,
}

impl ChangeAuthorization {
    pub fn new(
        reason: impl Into<String>,
        authorized_by: impl Into<String>,
        at_unix: u64,
    ) -> Result<Self, RequirementError> {
        let reason = reason.into();
        if reason.trim().is_empty() {
            return Err(RequirementError::BlankAuthorization("reason"));
        }
        let authorized_by = authorized_by.into();
        if authorized_by.trim().is_empty() {
            return Err(RequirementError::BlankAuthorization("authorized_by"));
        }
        Ok(Self {
            reason,
            authorized_by,
            at_unix,
        })
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub fn authorized_by(&self) -> &str {
        &self.authorized_by
    }

    pub fn at_unix(&self) -> u64 {
        self.at_unix
    }
}

/// Whether a record established a requirement or changed one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordOrigin {
    /// The first record for a blob: nothing came before it.
    Pinned,
    /// A change to a requirement that was already on record.
    Revised,
}

/// One entry in the requirement trail.
///
/// Records are ordered, append-only data: a caller writes them wherever it keeps
/// durable state and reads them back through [`RequirementLedger::replay`]. Each
/// record names the blob, both revisions it spans, the full prior and next
/// requirement, whether that was a relaxation, and who explained it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequirementRecord {
    pub blob: BlobId,
    pub origin: RecordOrigin,
    /// The revision the change was computed against; `0` for a pin.
    pub from_revision: u64,
    pub to_revision: u64,
    pub prior: StoragePolicy,
    pub next: StoragePolicy,
    pub comparison: RequirementComparison,
    pub reason: String,
    pub authorized_by: String,
    pub at_unix: u64,
}

impl RequirementRecord {
    /// Whether this record made the requirement easier to satisfy.
    pub fn is_relaxation(&self) -> bool {
        self.comparison.is_relaxed()
    }
}

/// A blob's obligation as of one evaluation, with the requirement it is held to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutstandingRequirement {
    pub blob: BlobId,
    /// The revision the requirement was at when this was computed.
    pub revision: u64,
    pub minimum_verified_replicas: usize,
    pub verified_replica_count: usize,
    pub replica_deficit: usize,
    pub missing_domain_kinds: Vec<FailureDomainKind>,
    pub status: PolicyStatus,
}

/// How a requirement could not be used as asked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequirementError {
    /// No requirement is pinned for that blob, so nothing can be evaluated against it.
    UnknownBlob(BlobId),
    /// The blob already has a requirement; changing it is [`RequirementLedger::change`].
    AlreadyPinned(BlobId),
    /// The candidate policy is not a valid policy, so nothing about it can be trusted.
    InvalidPolicy(PolicyError),
    /// An authorization field was empty, which is an unexplained change.
    BlankAuthorization(&'static str),
    /// The change was computed against a revision that is no longer current.
    StaleRevision {
        blob: BlobId,
        expected: u64,
        current: u64,
    },
    /// A stage asked to be measured against a weaker requirement than the one on
    /// record, with each axis it dropped.
    SilentRelaxation {
        blob: BlobId,
        relaxations: Vec<String>,
    },
    /// A change was requested that would not change anything. Recording it would
    /// move a revision that explains nothing.
    UnchangedRequirement(BlobId),
    /// A record trail cannot be replayed: `details` says which blob and why.
    BrokenTrail {
        blob: BlobId,
        revision: u64,
        details: String,
    },
}

/// The requirements a set of blobs is held to, and the trail of how they got there.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RequirementLedger {
    pinned: BTreeMap<BlobId, PinnedRequirement>,
    records: Vec<RequirementRecord>,
}

impl RequirementLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Establish the requirement for one blob.
    ///
    /// The policy is validated first, so a requirement that cannot be evaluated
    /// cannot be pinned and then reported as met. Pinning a blob that already
    /// has a requirement is refused rather than silently replaced: an
    /// unrecorded overwrite is exactly the relaxation this crate exists to catch.
    pub fn pin(
        &mut self,
        blob: BlobId,
        policy: &StoragePolicy,
    ) -> Result<&PinnedRequirement, RequirementError> {
        validate(policy).map_err(RequirementError::InvalidPolicy)?;
        if self.pinned.contains_key(&blob) {
            return Err(RequirementError::AlreadyPinned(blob));
        }
        let requirement = PinnedRequirement {
            blob: blob.clone(),
            revision: FIRST_REVISION,
            policy: policy.clone(),
        };
        self.records.push(RequirementRecord {
            blob: blob.clone(),
            origin: RecordOrigin::Pinned,
            from_revision: 0,
            to_revision: FIRST_REVISION,
            prior: policy.clone(),
            next: policy.clone(),
            comparison: RequirementComparison::Identical,
            reason: "requirement established".into(),
            authorized_by: "ledger".into(),
            at_unix: 0,
        });
        self.pinned.insert(blob.clone(), requirement);
        Ok(self.pinned.get(&blob).expect("just inserted"))
    }

    /// The requirement a blob is held to, at its current revision.
    pub fn requirement(&self, blob: &BlobId) -> Result<&PinnedRequirement, RequirementError> {
        self.pinned
            .get(blob)
            .ok_or_else(|| RequirementError::UnknownBlob(blob.clone()))
    }

    /// Every blob with a requirement, in blob order.
    pub fn blobs(&self) -> Vec<&BlobId> {
        self.pinned.keys().collect()
    }

    /// Change a requirement, recording it.
    ///
    /// `expected_revision` makes a lost update visible: a caller that computed a
    /// change against a revision someone else already changed gets
    /// [`RequirementError::StaleRevision`] instead of overwriting that change.
    /// The record is appended whatever the direction, because a relaxation the
    /// operator explained is precisely what REQ-STO-006 allows and a silent one
    /// forbids.
    pub fn change(
        &mut self,
        blob: &BlobId,
        next: &StoragePolicy,
        expected_revision: u64,
        authorization: &ChangeAuthorization,
    ) -> Result<&RequirementRecord, RequirementError> {
        validate(next).map_err(RequirementError::InvalidPolicy)?;
        let current = self.requirement(blob)?.clone();
        if current.revision != expected_revision {
            return Err(RequirementError::StaleRevision {
                blob: blob.clone(),
                expected: expected_revision,
                current: current.revision,
            });
        }
        let comparison = compare(&current.policy, next);
        if comparison == RequirementComparison::Identical {
            return Err(RequirementError::UnchangedRequirement(blob.clone()));
        }
        let record = RequirementRecord {
            blob: blob.clone(),
            origin: RecordOrigin::Revised,
            from_revision: current.revision,
            to_revision: current.revision + 1,
            prior: current.policy.clone(),
            next: next.clone(),
            comparison,
            reason: authorization.reason.clone(),
            authorized_by: authorization.authorized_by.clone(),
            at_unix: authorization.at_unix,
        };
        self.records.push(record);
        let stored = self
            .pinned
            .get_mut(blob)
            .expect("looked up above and never removed");
        stored.policy = next.clone();
        stored.revision += 1;
        Ok(self.records.last().expect("just pushed"))
    }

    /// Every record, oldest first.
    pub fn records(&self) -> &[RequirementRecord] {
        &self.records
    }

    /// Measure a blob against the requirement the ledger holds for it.
    pub fn evaluate(
        &self,
        blob: &BlobId,
        snapshot: &StorageSnapshot,
    ) -> Result<PolicyReport, RequirementError> {
        let requirement = self.requirement(blob)?;
        evaluate(&requirement.policy, &snapshot_for(snapshot, blob))
            .map_err(RequirementError::InvalidPolicy)
    }

    /// Measure a blob against the policy a stage was actually handed.
    ///
    /// This is the gate. A stage may be given a requirement that matches the
    /// record, or one that is harder than the record, and is evaluated against
    /// what it was given. A requirement that is easier than the record is refused
    /// with each dropped axis, so a relaxed policy cannot produce the compliant
    /// report a drain or a repair pass wants: the stage has to either meet the
    /// recorded requirement or change it through
    /// [`RequirementLedger::change`] first.
    pub fn evaluate_for(
        &self,
        blob: &BlobId,
        given: &StoragePolicy,
        snapshot: &StorageSnapshot,
    ) -> Result<PolicyReport, RequirementError> {
        validate(given).map_err(RequirementError::InvalidPolicy)?;
        let requirement = self.requirement(blob)?;
        if let RequirementComparison::Relaxed(relaxations) = compare(&requirement.policy, given) {
            return Err(RequirementError::SilentRelaxation {
                blob: blob.clone(),
                relaxations,
            });
        }
        evaluate(given, &snapshot_for(snapshot, blob)).map_err(RequirementError::InvalidPolicy)
    }

    /// Every pinned blob that does not currently meet its requirement.
    ///
    /// Recomputed from snapshot facts, in blob order, on each call. Nothing here
    /// consults a stage's opinion about whether work finished, which is what
    /// makes deferral and retirement incapable of closing an obligation: the
    /// deficit is a function of the copies that still count.
    pub fn outstanding(&self, snapshot: &StorageSnapshot) -> Vec<OutstandingRequirement> {
        let mut outstanding = Vec::new();
        for requirement in self.pinned.values() {
            let report = match evaluate(
                &requirement.policy,
                &snapshot_for(snapshot, &requirement.blob),
            ) {
                Ok(report) => report,
                // A pinned policy was validated when it was pinned, so an error
                // here would mean the ledger itself is corrupt. Treat it as
                // owed work rather than dropping the blob from the report.
                Err(_) => {
                    outstanding.push(OutstandingRequirement {
                        blob: requirement.blob.clone(),
                        revision: requirement.revision,
                        minimum_verified_replicas: requirement.policy.minimum_verified_replicas,
                        verified_replica_count: 0,
                        replica_deficit: requirement.policy.minimum_verified_replicas,
                        missing_domain_kinds: requirement.policy.required_domain_kinds.clone(),
                        status: PolicyStatus::Deficit,
                    });
                    continue;
                }
            };
            if report.status == PolicyStatus::Compliant {
                continue;
            }
            outstanding.push(OutstandingRequirement {
                blob: requirement.blob.clone(),
                revision: requirement.revision,
                minimum_verified_replicas: requirement.policy.minimum_verified_replicas,
                verified_replica_count: report.verified_replica_count,
                replica_deficit: report.replica_deficit,
                missing_domain_kinds: report.missing_domain_kinds.clone(),
                status: report.status,
            });
        }
        outstanding
    }

    /// Whether every pinned blob currently meets its requirement.
    pub fn is_met(&self, snapshot: &StorageSnapshot) -> bool {
        self.outstanding(snapshot).is_empty()
    }

    /// Rebuild a ledger from a record trail, refusing a trail that does not add up.
    ///
    /// A restored trail is not trusted because it exists: each blob must start at
    /// a pin, each change must name the revision it followed, and the values must
    /// chain. A gap, a repeated revision, or a prior that does not match the
    /// record before it is an error naming the blob and revision, because a trail
    /// with a hole in it is indistinguishable from a deleted relaxation. Each
    /// record's comparison is recomputed from its two policies as well, so a
    /// corrupted entry cannot relabel a relaxation as a strengthening.
    pub fn replay(records: &[RequirementRecord]) -> Result<Self, RequirementError> {
        let mut ledger = Self::new();
        for record in records {
            ledger.replay_one(record)?;
        }
        Ok(ledger)
    }

    fn replay_one(&mut self, record: &RequirementRecord) -> Result<(), RequirementError> {
        // The comparison is the record's own claim about its direction, and the
        // trail is the audit record of whether a requirement was relaxed. Take
        // the claim from the two policies instead of reading the stored one.
        if compare(&record.prior, &record.next) != record.comparison {
            return Err(RequirementError::BrokenTrail {
                blob: record.blob.clone(),
                revision: record.to_revision,
                details: "the recorded comparison is not what the two requirements compare to"
                    .into(),
            });
        }
        match record.origin {
            RecordOrigin::Pinned => {
                if self.pinned.contains_key(&record.blob) {
                    return Err(RequirementError::BrokenTrail {
                        blob: record.blob.clone(),
                        revision: record.to_revision,
                        details: "the blob is pinned twice".into(),
                    });
                }
                validate(&record.next).map_err(RequirementError::InvalidPolicy)?;
                if record.from_revision != 0 || record.to_revision != FIRST_REVISION {
                    return Err(RequirementError::BrokenTrail {
                        blob: record.blob.clone(),
                        revision: record.to_revision,
                        details: "a pin must run from revision 0 to revision 1".into(),
                    });
                }
                self.pinned.insert(
                    record.blob.clone(),
                    PinnedRequirement {
                        blob: record.blob.clone(),
                        revision: record.to_revision,
                        policy: record.next.clone(),
                    },
                );
                self.records.push(record.clone());
                Ok(())
            }
            RecordOrigin::Revised => {
                let current = self
                    .pinned
                    .get(&record.blob)
                    .ok_or_else(|| RequirementError::UnknownBlob(record.blob.clone()))?
                    .clone();
                if record.from_revision != current.revision {
                    return Err(RequirementError::BrokenTrail {
                        blob: record.blob.clone(),
                        revision: record.to_revision,
                        details: format!(
                            "the trail resumes at revision {}, not {}",
                            record.from_revision, current.revision
                        ),
                    });
                }
                if record.to_revision != current.revision + 1 {
                    return Err(RequirementError::BrokenTrail {
                        blob: record.blob.clone(),
                        revision: record.to_revision,
                        details: format!(
                            "revision {} follows revision {}, so a change is missing",
                            record.to_revision, current.revision
                        ),
                    });
                }
                if record.prior != current.policy {
                    return Err(RequirementError::BrokenTrail {
                        blob: record.blob.clone(),
                        revision: record.to_revision,
                        details: "the prior value is not what the trail before it produced".into(),
                    });
                }
                // `change` refuses to record a revision that changes nothing, so a
                // revised entry whose two policies are identical did not come from
                // the ledger.
                if record.comparison == RequirementComparison::Identical {
                    return Err(RequirementError::BrokenTrail {
                        blob: record.blob.clone(),
                        revision: record.to_revision,
                        details: "a revision that changes nothing is not a change".into(),
                    });
                }
                validate(&record.next).map_err(RequirementError::InvalidPolicy)?;
                self.pinned.insert(
                    record.blob.clone(),
                    PinnedRequirement {
                        blob: record.blob.clone(),
                        revision: record.to_revision,
                        policy: record.next.clone(),
                    },
                );
                self.records.push(record.clone());
                Ok(())
            }
        }
    }

    /// Check that the ledger's own trail still reproduces every requirement.
    ///
    /// Cheap enough to run on restore and in a test, and the assertion an
    /// operator wants after a restart: no requirement stands at a value the
    /// records do not account for.
    pub fn verify(&self) -> Result<(), RequirementError> {
        let replayed = RequirementLedger::replay(&self.records)?;
        if replayed.pinned == self.pinned {
            return Ok(());
        }
        for (blob, requirement) in &self.pinned {
            if replayed.pinned.get(blob) != Some(requirement) {
                return Err(RequirementError::BrokenTrail {
                    blob: blob.clone(),
                    revision: requirement.revision,
                    details: "the trail does not account for the requirement on record".into(),
                });
            }
        }
        // A record for a blob the ledger no longer holds has no requirement to
        // report against, so name the trail instead.
        if replayed.pinned.len() != self.pinned.len() {
            let last = self
                .records
                .last()
                .expect("a ledger that replayed a different count has records");
            return Err(RequirementError::BrokenTrail {
                blob: last.blob.clone(),
                revision: last.to_revision,
                details: "the trail covers more requirements than the ledger holds".into(),
            });
        }
        Ok(())
    }
}

/// The blob's own copies, as the snapshot that measures its durability.
///
/// `storage_policy::evaluate` reports for whatever snapshot it is given, and a
/// per-blob requirement must not be met by another blob's copies, so the
/// resources stay whole and the replicas are narrowed to this blob.
fn snapshot_for(snapshot: &StorageSnapshot, blob: &BlobId) -> StorageSnapshot {
    StorageSnapshot {
        resources: snapshot.resources.clone(),
        replicas: snapshot
            .replicas
            .iter()
            .filter(|replica| &replica.blob == blob)
            .cloned()
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use storage_model::{
        AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
        ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
        StorageSnapshot, VerificationStatus,
    };
    use storage_policy::{PolicyError, PolicyStatus, StoragePolicy};

    use super::{
        ChangeAuthorization, PinnedRequirement, RecordOrigin, RequirementComparison,
        RequirementError, RequirementLedger, compare,
    };

    fn policy(minimum_verified_replicas: usize) -> StoragePolicy {
        StoragePolicy {
            minimum_verified_replicas,
            required_domain_kinds: vec![FailureDomainKind::Site],
            allowed_classes: None,
        }
    }

    fn resource(id: &str, site: &str) -> StorageResource {
        StorageResource {
            id: ResourceId(id.into()),
            class: StorageClass::Warm,
            health: ResourceHealth::Online,
            capacity_bytes: Some(100),
            used_bytes: Some(0),
            domains: BTreeSet::from([FailureDomain {
                kind: FailureDomainKind::Site,
                value: site.into(),
            }]),
            capabilities: BTreeSet::new(),
        }
    }

    fn replica(id: &str, blob: &str, resource: &str) -> Replica {
        Replica {
            id: ReplicaId(id.into()),
            blob: BlobId(blob.into()),
            resource: ResourceId(resource.into()),
            state: ReplicaState::Verified,
            verification: VerificationStatus::Verified,
            integrity: IntegrityStatus::Healthy,
            availability: AvailabilityStatus::Available,
            verified_at_unix: Some(1),
            last_existence_check_unix: Some(1),
            last_read_unix: None,
            last_write_unix: Some(1),
            size_bytes: 1,
        }
    }

    fn snapshot_with(replicas: Vec<Replica>) -> StorageSnapshot {
        StorageSnapshot {
            resources: vec![
                resource("one", "north"),
                resource("two", "south"),
                resource("three", "west"),
            ],
            replicas,
        }
    }

    fn ledger_pinned(blob: &str, minimum: usize) -> RequirementLedger {
        let mut ledger = RequirementLedger::new();
        ledger
            .pin(BlobId(blob.into()), &policy(minimum))
            .expect("pin");
        ledger
    }

    fn authorization() -> ChangeAuthorization {
        ChangeAuthorization::new("operator approved fewer copies", "operator", 10).unwrap()
    }

    #[test]
    fn a_pinned_requirement_survives_mutating_the_copy_a_caller_holds() {
        let ledger = ledger_pinned("b1", 2);
        let requirement: &PinnedRequirement = ledger.requirement(&BlobId("b1".into())).unwrap();

        let mut tampered = requirement.policy();
        tampered.minimum_verified_replicas = 1;
        tampered.required_domain_kinds.clear();

        assert_eq!(requirement.minimum_verified_replicas(), 2);
        assert_eq!(requirement.revision(), 1);
        assert_eq!(
            requirement.required_domain_kinds(),
            vec![FailureDomainKind::Site]
        );
        assert_eq!(
            ledger.requirement(&BlobId("b1".into())).unwrap(),
            requirement
        );
    }

    #[test]
    fn an_invalid_policy_cannot_be_pinned() {
        let mut ledger = RequirementLedger::new();
        let mut contradictory = policy(2);
        contradictory
            .required_domain_kinds
            .push(FailureDomainKind::Site);

        assert_eq!(
            ledger.pin(BlobId("b1".into()), &contradictory),
            Err(RequirementError::InvalidPolicy(
                PolicyError::DuplicateRequiredDomainKind(FailureDomainKind::Site)
            ))
        );
        assert!(ledger.records().is_empty());
        assert!(ledger.blobs().is_empty());
    }

    #[test]
    fn a_blob_cannot_be_pinned_a_second_time() {
        let mut ledger = ledger_pinned("b1", 2);

        assert_eq!(
            ledger.pin(BlobId("b1".into()), &policy(1)),
            Err(RequirementError::AlreadyPinned(BlobId("b1".into())))
        );
        assert_eq!(
            ledger
                .requirement(&BlobId("b1".into()))
                .unwrap()
                .minimum_verified_replicas(),
            2
        );
    }

    #[test]
    fn an_unpinned_blob_cannot_be_measured() {
        let ledger = ledger_pinned("b1", 2);
        let snapshot = snapshot_with(vec![replica("r1", "absent", "one")]);

        assert_eq!(
            ledger.evaluate(&BlobId("absent".into()), &snapshot),
            Err(RequirementError::UnknownBlob(BlobId("absent".into())))
        );
        assert_eq!(
            ledger.evaluate_for(&BlobId("absent".into()), &policy(1), &snapshot),
            Err(RequirementError::UnknownBlob(BlobId("absent".into())))
        );
    }

    #[test]
    fn a_lower_minimum_is_refused_and_names_the_axis() {
        let ledger = ledger_pinned("b1", 2);
        let snapshot = snapshot_with(vec![replica("r1", "b1", "one"), replica("r2", "b1", "two")]);

        let error = ledger
            .evaluate_for(&BlobId("b1".into()), &policy(1), &snapshot)
            .unwrap_err();

        assert!(matches!(
            error,
            RequirementError::SilentRelaxation { relaxations, .. }
                if relaxations.len() == 1 && relaxations[0] == "minimum verified replicas 2 -> 1"
        ));
    }

    #[test]
    fn a_dropped_failure_domain_and_a_widened_class_allowance_are_both_refused() {
        let mut strict = policy(2);
        strict
            .required_domain_kinds
            .push(FailureDomainKind::Provider);
        strict.allowed_classes = Some(vec![StorageClass::Cold, StorageClass::Archive]);
        let mut ledger = RequirementLedger::new();
        ledger.pin(BlobId("b1".into()), &strict).unwrap();
        let snapshot = snapshot_with(Vec::new());

        let mut relaxed = strict.clone();
        relaxed.required_domain_kinds = vec![FailureDomainKind::Site];
        relaxed.allowed_classes = None;

        let relaxations = match ledger.evaluate_for(&BlobId("b1".into()), &relaxed, &snapshot) {
            Err(RequirementError::SilentRelaxation { relaxations, .. }) => relaxations,
            other => panic!("expected a refusal, got {other:?}"),
        };
        assert_eq!(relaxations.len(), 2, "{relaxations:?}");
        assert!(relaxations[0].contains("Provider"));
        assert!(relaxations[1].contains("allowance was removed"));
    }

    #[test]
    fn a_harder_requirement_is_measured_as_it_was_given() {
        let ledger = ledger_pinned("b1", 2);
        let snapshot = snapshot_with(vec![replica("r1", "b1", "one"), replica("r2", "b1", "two")]);

        let harder = ledger
            .evaluate_for(&BlobId("b1".into()), &policy(3), &snapshot)
            .unwrap();

        assert_eq!(harder.replica_deficit, 1);
        assert_eq!(harder.status, PolicyStatus::Deficit);
        // The requirement itself is untouched by being measured against a
        // harder one, and the blob's own copies are what count.
        assert_eq!(
            ledger.requirement(&BlobId("b1".into())).unwrap().revision(),
            1
        );
        assert!(ledger.is_met(&snapshot));
    }

    #[test]
    fn a_requirement_is_measured_against_this_blob_only() {
        let ledger = ledger_pinned("b1", 2);
        let snapshot = snapshot_with(vec![replica("r1", "b1", "one"), replica("r2", "b2", "two")]);

        let report = ledger.evaluate(&BlobId("b1".into()), &snapshot).unwrap();

        assert_eq!(report.verified_replica_count, 1);
        assert_eq!(report.replica_deficit, 1);
        let outstanding = ledger.outstanding(&snapshot);
        assert_eq!(outstanding.len(), 1);
        assert_eq!(outstanding[0].blob, BlobId("b1".into()));
        assert_eq!(outstanding[0].replica_deficit, 1);
        assert_eq!(outstanding[0].revision, 1);
    }

    #[test]
    fn a_requirement_change_without_a_reason_cannot_be_built() {
        assert_eq!(
            ChangeAuthorization::new("  ", "operator", 1),
            Err(RequirementError::BlankAuthorization("reason"))
        );
        assert_eq!(
            ChangeAuthorization::new("consolidating sites", "  ", 1),
            Err(RequirementError::BlankAuthorization("authorized_by"))
        );
    }

    #[test]
    fn an_authorized_relaxation_is_recorded_with_prior_new_and_reason() {
        let mut ledger = ledger_pinned("b1", 2);

        let record = ledger
            .change(&BlobId("b1".into()), &policy(1), 1, &authorization())
            .unwrap();

        assert_eq!(record.prior, policy(2));
        assert_eq!(record.next, policy(1));
        assert_eq!(record.reason, "operator approved fewer copies");
        assert_eq!(record.authorized_by, "operator");
        assert_eq!(record.at_unix, 10);
        assert_eq!(record.from_revision, 1);
        assert_eq!(record.to_revision, 2);
        assert_eq!(record.origin, RecordOrigin::Revised);
        assert!(record.is_relaxation());
        assert_eq!(
            ledger.requirement(&BlobId("b1".into())).unwrap().revision(),
            2
        );
        // The relaxed requirement is now the recorded one, so measuring against
        // it is no longer a relaxation.
        let snapshot = snapshot_with(vec![replica("r1", "b1", "one")]);
        assert!(ledger.is_met(&snapshot));
        assert!(ledger.verify().is_ok());
    }

    #[test]
    fn a_change_computed_against_a_stale_revision_is_refused() {
        let mut ledger = ledger_pinned("b1", 2);
        ledger
            .change(&BlobId("b1".into()), &policy(1), 1, &authorization())
            .unwrap();

        assert_eq!(
            ledger.change(
                &BlobId("b1".into()),
                &policy(3),
                1,
                &ChangeAuthorization::new("late writer", "operator", 11).unwrap()
            ),
            Err(RequirementError::StaleRevision {
                blob: BlobId("b1".into()),
                expected: 1,
                current: 2,
            })
        );
        assert_eq!(
            ledger
                .requirement(&BlobId("b1".into()))
                .unwrap()
                .minimum_verified_replicas(),
            1
        );
    }

    #[test]
    fn a_change_that_changes_nothing_is_refused() {
        let mut ledger = ledger_pinned("b1", 2);

        assert_eq!(
            ledger.change(&BlobId("b1".into()), &policy(2), 1, &authorization()),
            Err(RequirementError::UnchangedRequirement(BlobId("b1".into())))
        );
        assert_eq!(ledger.records().len(), 1);
    }

    #[test]
    fn an_invalid_replacement_requirement_is_refused_before_it_is_recorded() {
        let mut ledger = ledger_pinned("b1", 2);
        let mut contradictory = policy(2);
        contradictory.allowed_classes = Some(Vec::new());

        assert_eq!(
            ledger.change(&BlobId("b1".into()), &contradictory, 1, &authorization()),
            Err(RequirementError::InvalidPolicy(
                PolicyError::EmptyAllowedClasses
            ))
        );
        assert_eq!(ledger.records().len(), 1);
    }

    #[test]
    fn a_mixed_change_is_a_relaxation_because_something_got_easier() {
        let mut harder_elsewhere = policy(1);
        harder_elsewhere
            .required_domain_kinds
            .push(FailureDomainKind::Provider);

        assert_eq!(
            compare(&policy(2), &harder_elsewhere),
            RequirementComparison::Relaxed(vec!["minimum verified replicas 2 -> 1".into()])
        );
    }

    #[test]
    fn a_replay_reproduces_the_requirements_and_a_gap_does_not() {
        let mut ledger = ledger_pinned("b1", 3);
        ledger
            .change(&BlobId("b1".into()), &policy(2), 1, &authorization())
            .unwrap();
        ledger
            .change(
                &BlobId("b1".into()),
                &policy(1),
                2,
                &ChangeAuthorization::new("final", "operator", 12).unwrap(),
            )
            .unwrap();

        let replayed = RequirementLedger::replay(ledger.records()).unwrap();
        assert_eq!(replayed, ledger);
        assert_eq!(
            replayed.requirement(&BlobId("b1".into())).unwrap().policy(),
            policy(1)
        );

        let with_a_hole = [ledger.records()[0].clone(), ledger.records()[2].clone()];
        assert!(matches!(
            RequirementLedger::replay(&with_a_hole),
            Err(RequirementError::BrokenTrail { revision: 3, .. })
        ));
    }

    #[test]
    fn a_trail_whose_prior_does_not_chain_is_refused() {
        let mut ledger = ledger_pinned("b1", 3);
        ledger
            .change(&BlobId("b1".into()), &policy(2), 1, &authorization())
            .unwrap();

        let forged = ledger.records()[1].clone();
        let mut forged = forged;
        forged.prior = policy(9);

        assert!(matches!(
            RequirementLedger::replay(&[ledger.records()[0].clone(), forged]),
            Err(RequirementError::BrokenTrail { revision: 2, .. })
        ));
    }

    #[test]
    fn a_trail_that_relabels_a_relaxation_as_a_strengthening_is_refused() {
        let mut ledger = ledger_pinned("b1", 3);
        ledger
            .change(&BlobId("b1".into()), &policy(2), 1, &authorization())
            .unwrap();

        let mut relabelled = ledger.records()[1].clone();
        assert!(relabelled.is_relaxation());
        relabelled.comparison = RequirementComparison::Stronger;
        assert!(!relabelled.is_relaxation());

        assert!(matches!(
            RequirementLedger::replay(&[ledger.records()[0].clone(), relabelled]),
            Err(RequirementError::BrokenTrail { revision: 2, .. })
        ));
    }

    #[test]
    fn a_revised_record_that_changes_nothing_is_refused() {
        let mut ledger = ledger_pinned("b1", 2);
        ledger
            .change(&BlobId("b1".into()), &policy(1), 1, &authorization())
            .unwrap();

        let mut forged = ledger.records()[1].clone();
        forged.next = forged.prior.clone();
        forged.comparison = RequirementComparison::Identical;

        assert!(matches!(
            RequirementLedger::replay(&[ledger.records()[0].clone(), forged]),
            Err(RequirementError::BrokenTrail { revision: 2, .. })
        ));
    }

    #[test]
    fn a_replay_that_pins_the_same_blob_twice_is_refused() {
        let ledger = ledger_pinned("b1", 2);
        let pin = ledger.records()[0].clone();

        assert!(matches!(
            RequirementLedger::replay(&[pin.clone(), pin]),
            Err(RequirementError::BrokenTrail { revision: 1, .. })
        ));
    }

    #[test]
    fn a_change_recorded_as_a_relaxation_is_the_only_way_to_be_measured_against_it() {
        let mut ledger = ledger_pinned("b1", 2);
        let snapshot = snapshot_with(vec![replica("r1", "b1", "one")]);
        assert!(matches!(
            ledger.evaluate_for(&BlobId("b1".into()), &policy(1), &snapshot),
            Err(RequirementError::SilentRelaxation { .. })
        ));

        ledger
            .change(&BlobId("b1".into()), &policy(1), 1, &authorization())
            .unwrap();

        assert!(
            ledger
                .evaluate_for(&BlobId("b1".into()), &policy(1), &snapshot)
                .is_ok()
        );
        assert!(ledger.verify().is_ok());
    }
}
