//! Integrity boundary. Corrupt copies are quarantined; repair sources must be verified.
//!
//! Scrubbing and repair are pure functions over a [`StorageSnapshot`]: the
//! caller reads bytes and reports what it found, and this crate decides which
//! facts and lifecycle transitions those findings justify. A scrub can only
//! take a replica out of durability accounting, never put one back — restoring
//! a counted replica needs a verified read-back through [`commit_repair`].
//!
//! A finding whose lifecycle transition the model forbids is reported in
//! [`ScrubReport::deferred`] instead of being dropped or forced. The integrity
//! and availability facts still apply in that case, so a deferred quarantine
//! never leaves a damaged copy in the count.
//!
//! [`apply_gated_scrub`] is the same pass with the policy in the loop: a
//! corrupt copy is quarantined only when its blob still meets its durability
//! requirement without it, and the quarantine is otherwise withheld and
//! reported as the replacement the blob is owed.

use std::collections::{BTreeMap, BTreeSet};

use storage_core::{transition_allowed, verification_transition_allowed};
use storage_model::{
    AvailabilityStatus, BlobId, IntegrityStatus, Replica, ReplicaId, ReplicaState, ResourceId,
    StorageSnapshot, VerificationStatus,
};
use storage_policy::{
    PolicyError, PolicyReport, PolicyStatus, StoragePolicy, counts_toward_durability, evaluate,
};

/// What one read-back during a scrub established about a replica.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScrubOutcome {
    /// The stored bytes matched their digest.
    Healthy,
    /// The stored bytes did not match their digest.
    Corrupt,
    /// The replica could not be read at all, so its integrity stays as recorded.
    Unreadable { reason: String },
}

/// One replica's scrub finding, with the time the read-back completed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScrubObservation {
    pub replica: ReplicaId,
    pub outcome: ScrubOutcome,
    pub observed_at_unix: u64,
}

/// What a scrub pass changed, and what it could not change.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScrubReport {
    /// The snapshot with every accepted observation applied.
    pub snapshot: StorageSnapshot,
    /// Replicas whose bytes matched their digest.
    pub healthy: Vec<ReplicaId>,
    /// Replicas whose bytes did not match. None of these count any more.
    pub corrupt: Vec<ReplicaId>,
    /// Replicas that could not be read, with the caller's reason.
    pub unreadable: Vec<(ReplicaId, String)>,
    /// Corrupt replicas that reached the `Quarantined` state.
    pub quarantined: Vec<ReplicaId>,
    /// Replicas whose finding could not be recorded as a lifecycle transition,
    /// with the reason. Their integrity and availability facts still apply.
    pub deferred: Vec<(ReplicaId, String)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IntegrityError {
    /// An observation or a repair named a replica absent from the snapshot.
    UnknownReplica(ReplicaId),
    /// One pass was given two findings for the same replica.
    ConflictingObservations(ReplicaId),
    /// A repair was committed for a replica the scrub never marked corrupt.
    /// Clearing anything else would add an unproven copy to the count.
    NotCorrupt(ReplicaId),
    IllegalTransition {
        replica: ReplicaId,
        from: ReplicaState,
        to: ReplicaState,
    },
    IllegalVerificationTransition {
        replica: ReplicaId,
        from: VerificationStatus,
        to: VerificationStatus,
    },
    /// The policy a gated scrub was given is not a valid policy, so no
    /// quarantine can be judged against it.
    Policy(PolicyError),
}

/// Apply a scrub pass to a snapshot.
///
/// Findings are applied in the order given. An observation naming an unknown
/// replica, or a second observation for a replica already seen in the same
/// pass, fails the whole pass and leaves the caller's snapshot untouched: a
/// stale or self-contradictory view is not half-applied.
///
/// A scrub downgrades only. A clean read-back records that the bytes were
/// intact when they were read; it does not re-verify a copy or restore
/// availability, because that is what [`commit_repair`] and reconciliation are
/// for.
pub fn apply_scrub(
    snapshot: &StorageSnapshot,
    observations: &[ScrubObservation],
) -> Result<ScrubReport, IntegrityError> {
    let positions: BTreeMap<&ReplicaId, usize> = snapshot
        .replicas
        .iter()
        .enumerate()
        .map(|(index, replica)| (&replica.id, index))
        .collect();

    let mut next = snapshot.clone();
    let mut seen = BTreeSet::new();
    let mut healthy = Vec::new();
    let mut corrupt = Vec::new();
    let mut unreadable = Vec::new();
    let mut quarantined = Vec::new();
    let mut deferred = Vec::new();

    for observation in observations {
        if !seen.insert(&observation.replica) {
            return Err(IntegrityError::ConflictingObservations(
                observation.replica.clone(),
            ));
        }
        let index = *positions
            .get(&observation.replica)
            .ok_or_else(|| IntegrityError::UnknownReplica(observation.replica.clone()))?;
        let replica = &mut next.replicas[index];
        match &observation.outcome {
            ScrubOutcome::Healthy => {
                replica.integrity = IntegrityStatus::Healthy;
                replica.last_existence_check_unix = Some(observation.observed_at_unix);
                healthy.push(replica.id.clone());
            }
            ScrubOutcome::Corrupt => {
                replica.integrity = IntegrityStatus::Corrupt;
                corrupt.push(replica.id.clone());
                match reach_state(replica, ReplicaState::Quarantined) {
                    Ok(()) => quarantined.push(replica.id.clone()),
                    Err(reason) => deferred.push((replica.id.clone(), reason)),
                }
            }
            ScrubOutcome::Unreadable { reason } => {
                replica.availability = AvailabilityStatus::Unavailable;
                unreadable.push((replica.id.clone(), reason.clone()));
                if let Err(lifecycle) = reach_state(replica, ReplicaState::Unavailable) {
                    deferred.push((replica.id.clone(), lifecycle));
                }
            }
        }
    }

    Ok(ScrubReport {
        snapshot: next,
        healthy,
        corrupt,
        unreadable,
        quarantined,
        deferred,
    })
}

/// A corrupt copy the policy kept out of quarantine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WithheldQuarantine {
    pub replica: ReplicaId,
    pub blob: BlobId,
}

/// What one blob is owed after a policy-gated scrub pass.
///
/// Reported **once per blob**, however many of its copies the pass withheld, so
/// a consumer sizing replacement work can sum [`BlobDeficit::replica_deficit`]
/// across blobs without over-counting a blob that lost several copies in the
/// same pass: the shortfall after the pass is the same whether one copy or
/// three stopped counting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobDeficit {
    pub blob: BlobId,
    /// The blob's counted replicas once its withheld copies stopped counting.
    pub verified_replica_count: usize,
    /// How many more counted replicas the policy asks of that blob.
    pub replica_deficit: usize,
}

/// What one policy-gated scrub pass changed, and what the policy refused.
///
/// [`apply_scrub`] records what the read-backs found. This adds the
/// consequence an operator has to act on: which blobs a quarantine would push
/// below their policy requirement, so the deficit is visible instead of
/// discovered later.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatedScrubReport {
    /// The underlying scrub report.
    pub scrub: ScrubReport,
    /// Corrupt replicas the policy kept out of quarantine.
    pub withheld: Vec<WithheldQuarantine>,
    /// Copies that were already `Quarantined` before the pass, with the blob
    /// they belong to. They are damaged and uncounted like a withheld copy, but
    /// the policy did not withhold anything here: the operator had set the copy
    /// aside already, so it is not a stored copy the gate kept in place.
    pub already_quarantined: Vec<(ReplicaId, BlobId)>,
    /// One entry per blob that has a withheld copy or a copy already in
    /// quarantine, naming the replacement it is owed.
    pub blob_deficits: Vec<BlobDeficit>,
    /// The policy evaluated against the whole snapshot this pass produced.
    pub policy: PolicyReport,
}

/// Apply a scrub pass, quarantining a corrupt copy only when its blob still
/// meets the policy without it.
///
/// [`apply_scrub`] quarantines every corrupt copy. The PRD's initial
/// acceptance criteria (REQ-STO-009) additionally require that quarantine
/// never reduce an object's verified replica count below its policy: a healthy
/// verified copy must exist, or re-replication must be triggered first.
///
/// Both versions stop a corrupt copy from counting, so the gate is not about
/// durability arithmetic. It decides the lifecycle commitment: a `Quarantined`
/// copy is one an operator has set aside, and a drain refuses to migrate it
/// ([`storage_migration`]'s `UnmovableReplica`). When the blob is already at
/// its requirement, setting a copy aside would quietly turn "held aside for
/// inspection" into "this archive has one copy too few", so the pass
/// **withholds** the quarantine instead: the copy keeps the lifecycle state it
/// had before the scrub, stays corrupt and uncounted, and the blob's shortfall
/// is reported once per blob in [`GatedScrubReport::blob_deficits`] and
/// [`GatedScrubReport::policy`] as the replacement it is owed.
///
/// A copy that was **already** `Quarantined` before the pass is not withheld by
/// the gate: it is listed in [`GatedScrubReport::already_quarantined`] instead,
/// so a consumer reading `withheld` does not mistake a copy already set aside
/// for a stored one the policy kept in place. Such a copy still leaves its blob
/// short, so that blob's replacement is owed in [`GatedScrubReport::blob_deficits`].
///
/// A copy whose quarantine the model forbids is still reported in
/// [`ScrubReport::deferred`], never forced either way.
pub fn apply_gated_scrub(
    policy: &StoragePolicy,
    snapshot: &StorageSnapshot,
    observations: &[ScrubObservation],
) -> Result<GatedScrubReport, IntegrityError> {
    let mut scrub = apply_scrub(snapshot, observations)?;
    let mut withheld = Vec::new();
    let mut already_quarantined = Vec::new();

    for replica_id in &scrub.corrupt {
        let Some(scrubbed) = scrub
            .snapshot
            .replicas
            .iter()
            .find(|replica| &replica.id == replica_id)
            .cloned()
        else {
            continue;
        };
        if scrubbed.state != ReplicaState::Quarantined {
            continue;
        }
        let blob = blob_snapshot(&scrub.snapshot, &scrubbed.blob);
        let blob_report = evaluate(policy, &blob).map_err(IntegrityError::Policy)?;
        if blob_report.status == PolicyStatus::Compliant {
            continue;
        }
        let Some(before) = snapshot
            .replicas
            .iter()
            .find(|replica| &replica.id == replica_id)
        else {
            continue;
        };
        // A copy the operator had already set aside is not a quarantine this
        // policy refused: it is already quarantined, so reporting it as withheld
        // would claim it is a stored copy the policy kept in place.
        if before.state == ReplicaState::Quarantined {
            scrub.quarantined.retain(|id| id != replica_id);
            already_quarantined.push((replica_id.clone(), scrubbed.blob));
            continue;
        }
        if let Some(held) = scrub
            .snapshot
            .replicas
            .iter_mut()
            .find(|candidate| &candidate.id == replica_id)
        {
            held.state = before.state.clone();
        }
        scrub.quarantined.retain(|id| id != replica_id);
        withheld.push(WithheldQuarantine {
            replica: replica_id.clone(),
            blob: scrubbed.blob,
        });
    }

    let mut blob_deficits: Vec<BlobDeficit> = Vec::new();
    for withheld_copy in withheld
        .iter()
        .map(|held| &held.blob)
        .chain(already_quarantined.iter().map(|(_, blob)| blob))
    {
        if blob_deficits
            .iter()
            .any(|deficit| &deficit.blob == withheld_copy)
        {
            continue;
        }
        let blob = blob_snapshot(&scrub.snapshot, withheld_copy);
        let blob_report = evaluate(policy, &blob).map_err(IntegrityError::Policy)?;
        blob_deficits.push(BlobDeficit {
            blob: withheld_copy.clone(),
            verified_replica_count: blob_report.verified_replica_count,
            replica_deficit: blob_report.replica_deficit,
        });
    }

    let policy_report = evaluate(policy, &scrub.snapshot).map_err(IntegrityError::Policy)?;
    Ok(GatedScrubReport {
        scrub,
        withheld,
        already_quarantined,
        blob_deficits,
        policy: policy_report,
    })
}

/// The replicas of one blob, with the full resource inventory kept so resource
/// eligibility is judged on the same snapshot.
fn blob_snapshot(snapshot: &StorageSnapshot, blob: &BlobId) -> StorageSnapshot {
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

/// A corrupt replica and the counted copy it can be restored from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepairAction {
    pub blob: BlobId,
    /// The corrupt replica, restored in place on its own resource.
    pub target: ReplicaId,
    /// A counted replica of the same blob to copy from.
    pub source: ReplicaId,
    /// The resource holding `target`.
    pub resource: ResourceId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepairPlan {
    pub actions: Vec<RepairAction>,
    /// Corrupt replicas that cannot be restored, each with the reason.
    pub unrepairable: Vec<(ReplicaId, String)>,
}

/// Plan in-place restores for every corrupt replica in the snapshot.
///
/// A source must itself count toward durability on a durable resource: a copy
/// that is corrupt, unverified, unavailable, ephemeral or offline cannot vouch
/// for the bytes it would restore. Sources on another resource are preferred,
/// so a resource that damaged one copy is not assumed to hold the good one.
///
/// A restore reuses the corrupt copy's own allocation, so it needs no extra
/// capacity. Moving the replica to a different resource is a placement
/// decision, not an integrity one: when the corrupt replica's resource left the
/// durable pool, the copy is reported unrepairable here and re-placed there.
/// Class allowlists are likewise a policy concern, evaluated when the restored
/// replica is counted rather than when it is copied.
pub fn plan_repairs(snapshot: &StorageSnapshot) -> RepairPlan {
    let mut corrupt: Vec<&Replica> = snapshot
        .replicas
        .iter()
        .filter(|replica| replica.integrity == IntegrityStatus::Corrupt)
        .collect();
    corrupt.sort_by(|a, b| (&a.blob, &a.id).cmp(&(&b.blob, &b.id)));

    let mut actions = Vec::new();
    let mut unrepairable = Vec::new();
    for target in corrupt {
        if target.state != ReplicaState::Verified
            && !transition_allowed(&target.state, &ReplicaState::Verified)
        {
            unrepairable.push((
                target.id.clone(),
                format!(
                    "{:?} cannot transition back to Verified, so the copy cannot be restored",
                    target.state
                ),
            ));
            continue;
        }
        let Some(resource) = snapshot
            .resources
            .iter()
            .find(|resource| resource.id == target.resource)
        else {
            unrepairable.push((
                target.id.clone(),
                format!("resource {} is not in the snapshot", target.resource.0),
            ));
            continue;
        };
        if !resource.eligible_for_durability() {
            unrepairable.push((
                target.id.clone(),
                format!(
                    "resource {} is {:?} and {:?}, so restoring in place would not add a counted replica",
                    resource.id.0, resource.class, resource.health
                ),
            ));
            continue;
        }
        match restore_source(snapshot, target) {
            Some(source) => actions.push(RepairAction {
                blob: target.blob.clone(),
                target: target.id.clone(),
                source: source.id.clone(),
                resource: target.resource.clone(),
            }),
            None => unrepairable.push((
                target.id.clone(),
                format!(
                    "blob {} has no counted replica left to copy from",
                    target.blob.0
                ),
            )),
        }
    }

    RepairPlan {
        actions,
        unrepairable,
    }
}

/// What the executor's read-back established about one planned restore.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RepairResult {
    /// The restored bytes were read back and matched their digest.
    Verified,
    /// The copy or its read-back failed; the reason is carried through.
    Failed { reason: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RepairCommit {
    /// The replica counts toward durability again.
    Restored {
        snapshot: StorageSnapshot,
        replica: ReplicaId,
    },
    /// The replica is still corrupt and still does not count.
    StillCorrupt {
        snapshot: StorageSnapshot,
        replica: ReplicaId,
        reason: String,
    },
}

/// Record the outcome of executing one [`RepairAction`].
///
/// A failed read-back changes nothing: the replica keeps the facts the scrub
/// established and stays out of the count. A verified read-back restores
/// integrity and availability and walks the replica back to `Verified` through
/// only the lifecycle and verification transitions `storage_core` allows, so a
/// quarantined copy is re-verified rather than declared healthy.
///
/// The plan is revalidated against the snapshot passed here, which may be newer
/// than the one it was planned on: a replica that was deleted or retired in the
/// meantime is refused instead of resurrected. The read-back, not the source's
/// later state, is what makes the restored copy count, so a source that decayed
/// after the copy does not invalidate the restore. Committing an already
/// restored replica is a no-op that leaves its observation times as recorded,
/// which makes a replayed commit safe.
pub fn commit_repair(
    snapshot: &StorageSnapshot,
    action: &RepairAction,
    result: &RepairResult,
    observed_at_unix: u64,
) -> Result<RepairCommit, IntegrityError> {
    let mut next = snapshot.clone();
    let index = next
        .replicas
        .iter()
        .position(|replica| replica.id == action.target)
        .ok_or_else(|| IntegrityError::UnknownReplica(action.target.clone()))?;

    if let RepairResult::Failed { reason } = result {
        return Ok(RepairCommit::StillCorrupt {
            snapshot: next,
            replica: action.target.clone(),
            reason: reason.clone(),
        });
    }

    let replica = &mut next.replicas[index];
    let already_restored = replica.integrity == IntegrityStatus::Healthy
        && replica.state == ReplicaState::Verified
        && replica.verification == VerificationStatus::Verified;
    if already_restored {
        return Ok(RepairCommit::Restored {
            snapshot: next,
            replica: action.target.clone(),
        });
    }
    if replica.integrity != IntegrityStatus::Corrupt {
        return Err(IntegrityError::NotCorrupt(action.target.clone()));
    }

    reverify(replica)?;
    if replica.state != ReplicaState::Verified {
        if !transition_allowed(&replica.state, &ReplicaState::Verified) {
            return Err(IntegrityError::IllegalTransition {
                replica: replica.id.clone(),
                from: replica.state.clone(),
                to: ReplicaState::Verified,
            });
        }
        replica.state = ReplicaState::Verified;
    }
    replica.integrity = IntegrityStatus::Healthy;
    replica.availability = AvailabilityStatus::Available;
    replica.verified_at_unix = Some(observed_at_unix);
    replica.last_existence_check_unix = Some(observed_at_unix);
    replica.last_write_unix = Some(observed_at_unix);

    Ok(RepairCommit::Restored {
        snapshot: next,
        replica: action.target.clone(),
    })
}

/// The counted replica of the same blob to restore from, preferring one that
/// does not share the corrupt copy's resource.
fn restore_source<'a>(snapshot: &'a StorageSnapshot, target: &Replica) -> Option<&'a Replica> {
    snapshot
        .replicas
        .iter()
        .filter(|candidate| candidate.id != target.id && candidate.blob == target.blob)
        .filter(|candidate| counts_toward_durability(candidate))
        .filter(|candidate| {
            snapshot.resources.iter().any(|resource| {
                resource.id == candidate.resource && resource.eligible_for_durability()
            })
        })
        .min_by(|a, b| {
            (a.resource == target.resource, &a.id).cmp(&(b.resource == target.resource, &b.id))
        })
}

/// Move a replica to the state its finding implies, or explain why the model
/// forbids it. Already being there is not a transition and always succeeds.
fn reach_state(replica: &mut Replica, target: ReplicaState) -> Result<(), String> {
    if replica.state == target {
        return Ok(());
    }
    if !transition_allowed(&replica.state, &target) {
        return Err(format!(
            "{:?} to {target:?} is not an allowed lifecycle transition",
            replica.state
        ));
    }
    replica.state = target;
    Ok(())
}

/// Walk verification back to `Verified`. A verification that failed must pass
/// through a new attempt before it can succeed, which `storage_core` enforces
/// and the executor's read-back satisfies.
fn reverify(replica: &mut Replica) -> Result<(), IntegrityError> {
    if replica.verification == VerificationStatus::Verified {
        return Ok(());
    }
    for next in [VerificationStatus::Pending, VerificationStatus::Verified] {
        if replica.verification == next {
            continue;
        }
        if !verification_transition_allowed(&replica.verification, &next) {
            return Err(IntegrityError::IllegalVerificationTransition {
                replica: replica.id.clone(),
                from: replica.verification.clone(),
                to: next,
            });
        }
        replica.verification = next;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use storage_core::verification_transition_allowed;
    use storage_model::{
        AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
        ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
        StorageSnapshot, VerificationStatus,
    };
    use storage_policy::{PolicyStatus, StoragePolicy, counts_toward_durability, evaluate};

    use super::{
        IntegrityError, RepairAction, RepairCommit, RepairResult, ScrubObservation, ScrubOutcome,
        apply_gated_scrub, apply_scrub, commit_repair, plan_repairs,
    };

    fn id(value: &str) -> ReplicaId {
        ReplicaId(value.into())
    }

    fn resource(name: &str, site: &str) -> StorageResource {
        StorageResource {
            id: ResourceId(name.into()),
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

    fn replica(name: &str, blob: &str, resource: &str) -> Replica {
        Replica {
            id: ReplicaId(name.into()),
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
            size_bytes: 10,
        }
    }

    /// Two counted replicas of one blob, one per site.
    fn fixture() -> StorageSnapshot {
        StorageSnapshot {
            resources: vec![resource("north", "north"), resource("south", "south")],
            replicas: vec![
                replica("r1", "blob-a", "north"),
                replica("r2", "blob-a", "south"),
            ],
        }
    }

    fn policy(minimum_verified_replicas: usize) -> StoragePolicy {
        StoragePolicy {
            minimum_verified_replicas,
            required_domain_kinds: vec![FailureDomainKind::Site],
            allowed_classes: None,
        }
    }

    fn corrupt(name: &str, observed_at_unix: u64) -> ScrubObservation {
        ScrubObservation {
            replica: id(name),
            outcome: ScrubOutcome::Corrupt,
            observed_at_unix,
        }
    }

    fn healthy(name: &str, observed_at_unix: u64) -> ScrubObservation {
        ScrubObservation {
            replica: id(name),
            outcome: ScrubOutcome::Healthy,
            observed_at_unix,
        }
    }

    fn find<'a>(snapshot: &'a StorageSnapshot, name: &str) -> &'a Replica {
        snapshot
            .replicas
            .iter()
            .find(|replica| replica.id == id(name))
            .unwrap()
    }

    /// The fixture with one replica scrubbed corrupt.
    fn damaged(name: &str) -> StorageSnapshot {
        apply_scrub(&fixture(), &[corrupt(name, 10)])
            .unwrap()
            .snapshot
    }

    fn first_action(snapshot: &StorageSnapshot) -> RepairAction {
        plan_repairs(snapshot)
            .actions
            .into_iter()
            .next()
            .expect("a repair was planned")
    }

    fn restored(snapshot: &StorageSnapshot, action: &RepairAction, at: u64) -> StorageSnapshot {
        match commit_repair(snapshot, action, &RepairResult::Verified, at).unwrap() {
            RepairCommit::Restored { snapshot, .. } => snapshot,
            other => panic!("expected a restore, got {other:?}"),
        }
    }

    #[test]
    fn a_digest_mismatch_quarantines_the_replica_and_leaves_its_sibling_alone() {
        let report = apply_scrub(&fixture(), &[corrupt("r1", 10)]).unwrap();

        assert_eq!(report.corrupt, vec![id("r1")]);
        assert_eq!(report.quarantined, vec![id("r1")]);
        assert!(report.deferred.is_empty());
        assert_eq!(
            find(&report.snapshot, "r1").state,
            ReplicaState::Quarantined
        );
        assert_eq!(
            find(&report.snapshot, "r1").integrity,
            IntegrityStatus::Corrupt
        );
        assert_eq!(find(&report.snapshot, "r2").state, ReplicaState::Verified);
        assert_eq!(
            find(&report.snapshot, "r2").integrity,
            IntegrityStatus::Healthy
        );
    }

    #[test]
    fn a_quarantined_replica_stops_counting_and_the_deficit_is_reported() {
        let scrubbed = damaged("r1");

        assert!(!counts_toward_durability(find(&scrubbed, "r1")));
        let evaluation = evaluate(&policy(2), &scrubbed).unwrap();
        assert_eq!(evaluation.verified_replica_count, 1);
        assert_eq!(evaluation.replica_deficit, 1);
        assert_eq!(evaluation.status, PolicyStatus::Deficit);
    }

    #[test]
    fn a_clean_read_back_records_integrity_without_restoring_availability() {
        let mut snapshot = fixture();
        snapshot.replicas[0].availability = AvailabilityStatus::Unavailable;
        snapshot.replicas[0].state = ReplicaState::Unavailable;

        let report = apply_scrub(&snapshot, &[healthy("r1", 42)]).unwrap();

        assert_eq!(report.healthy, vec![id("r1")]);
        assert!(report.deferred.is_empty());
        let r1 = find(&report.snapshot, "r1");
        assert_eq!(r1.integrity, IntegrityStatus::Healthy);
        assert_eq!(r1.last_existence_check_unix, Some(42));
        assert_eq!(r1.availability, AvailabilityStatus::Unavailable);
        assert!(!counts_toward_durability(r1));
    }

    #[test]
    fn an_unreadable_replica_loses_availability_without_claiming_corruption() {
        let observation = ScrubObservation {
            replica: id("r1"),
            outcome: ScrubOutcome::Unreadable {
                reason: "read timed out".into(),
            },
            observed_at_unix: 7,
        };

        let report = apply_scrub(&fixture(), &[observation]).unwrap();

        assert_eq!(
            report.unreadable,
            vec![(id("r1"), "read timed out".to_owned())]
        );
        assert!(report.corrupt.is_empty());
        let r1 = find(&report.snapshot, "r1");
        assert_eq!(r1.availability, AvailabilityStatus::Unavailable);
        assert_eq!(r1.state, ReplicaState::Unavailable);
        assert_eq!(r1.integrity, IntegrityStatus::Healthy);
        assert!(!counts_toward_durability(r1));
    }

    #[test]
    fn a_forbidden_quarantine_is_deferred_and_still_excludes_the_replica() {
        let mut snapshot = fixture();
        snapshot.replicas[0].state = ReplicaState::Writing;

        let report = apply_scrub(&snapshot, &[corrupt("r1", 10)]).unwrap();

        assert!(report.quarantined.is_empty());
        assert_eq!(report.deferred.len(), 1);
        assert_eq!(report.deferred[0].0, id("r1"));
        assert!(report.deferred[0].1.contains("Quarantined"));
        let r1 = find(&report.snapshot, "r1");
        assert_eq!(r1.state, ReplicaState::Writing);
        assert_eq!(r1.integrity, IntegrityStatus::Corrupt);
        assert!(!counts_toward_durability(r1));
    }

    #[test]
    fn repair_copies_from_a_counted_replica_on_the_other_resource() {
        let scrubbed = damaged("r1");

        let plan = plan_repairs(&scrubbed);

        assert!(plan.unrepairable.is_empty());
        assert_eq!(
            plan.actions,
            vec![RepairAction {
                blob: BlobId("blob-a".into()),
                target: id("r1"),
                source: id("r2"),
                resource: ResourceId("north".into()),
            }]
        );
    }

    #[test]
    fn repair_is_refused_when_no_counted_copy_remains() {
        let report = apply_scrub(&fixture(), &[corrupt("r1", 10), corrupt("r2", 11)]).unwrap();

        let plan = plan_repairs(&report.snapshot);

        assert!(plan.actions.is_empty());
        assert_eq!(plan.unrepairable.len(), 2);
        assert!(plan.unrepairable[0].1.contains("no counted replica"));
        assert!(plan.unrepairable[1].1.contains("no counted replica"));
    }

    #[test]
    fn an_ephemeral_copy_cannot_vouch_for_a_restore() {
        let mut snapshot = fixture();
        snapshot.resources[1].class = StorageClass::Ephemeral;

        let report = apply_scrub(&snapshot, &[corrupt("r1", 10)]).unwrap();
        let plan = plan_repairs(&report.snapshot);

        assert!(plan.actions.is_empty());
        assert!(plan.unrepairable[0].1.contains("no counted replica"));
    }

    #[test]
    fn restoring_in_place_is_refused_once_the_resource_left_the_durable_pool() {
        let mut snapshot = fixture();
        snapshot.resources[0].health = ResourceHealth::Draining;

        let report = apply_scrub(&snapshot, &[corrupt("r1", 10)]).unwrap();
        let plan = plan_repairs(&report.snapshot);

        assert!(plan.actions.is_empty());
        assert!(plan.unrepairable[0].1.contains("Draining"));
    }

    #[test]
    fn a_deleted_copy_is_not_a_repair_target() {
        let mut snapshot = fixture();
        snapshot.replicas[0].integrity = IntegrityStatus::Corrupt;
        snapshot.replicas[0].state = ReplicaState::Deleted;

        let plan = plan_repairs(&snapshot);

        assert!(plan.actions.is_empty());
        assert!(plan.unrepairable[0].1.contains("Deleted"));
    }

    #[test]
    fn a_verified_read_back_returns_the_replica_to_the_counted_set() {
        let scrubbed = damaged("r1");
        let action = first_action(&scrubbed);

        let snapshot = restored(&scrubbed, &action, 99);

        let r1 = find(&snapshot, "r1");
        assert_eq!(r1.state, ReplicaState::Verified);
        assert_eq!(r1.integrity, IntegrityStatus::Healthy);
        assert_eq!(r1.verification, VerificationStatus::Verified);
        assert_eq!(r1.availability, AvailabilityStatus::Available);
        assert_eq!(r1.verified_at_unix, Some(99));
        assert_eq!(r1.last_write_unix, Some(99));
        assert!(counts_toward_durability(r1));
        assert_eq!(
            evaluate(&policy(2), &snapshot).unwrap().status,
            PolicyStatus::Compliant
        );
    }

    #[test]
    fn a_failed_read_back_leaves_the_replica_corrupt_and_uncounted() {
        let scrubbed = damaged("r1");
        let action = first_action(&scrubbed);

        let commit = commit_repair(
            &scrubbed,
            &action,
            &RepairResult::Failed {
                reason: "source read timed out".into(),
            },
            99,
        )
        .unwrap();

        match commit {
            RepairCommit::StillCorrupt {
                snapshot,
                replica,
                reason,
            } => {
                assert_eq!(replica, id("r1"));
                assert_eq!(reason, "source read timed out");
                assert_eq!(snapshot, scrubbed);
                assert!(!counts_toward_durability(find(&snapshot, "r1")));
            }
            other => panic!("expected the replica to stay corrupt, got {other:?}"),
        }
    }

    #[test]
    fn a_failed_verification_is_re_attempted_rather_than_overwritten() {
        let mut snapshot = fixture();
        snapshot.replicas[0].verification = VerificationStatus::Failed;
        snapshot.replicas[0].integrity = IntegrityStatus::Corrupt;
        snapshot.replicas[0].state = ReplicaState::Quarantined;
        let action = first_action(&snapshot);

        let restored = restored(&snapshot, &action, 5);

        assert_eq!(
            find(&restored, "r1").verification,
            VerificationStatus::Verified
        );
        assert!(verification_transition_allowed(
            &VerificationStatus::Failed,
            &VerificationStatus::Pending
        ));
        assert!(verification_transition_allowed(
            &VerificationStatus::Pending,
            &VerificationStatus::Verified
        ));
        assert!(!verification_transition_allowed(
            &VerificationStatus::Failed,
            &VerificationStatus::Verified
        ));
    }

    #[test]
    fn a_repair_commit_will_not_clear_a_replica_the_scrub_never_condemned() {
        let mut snapshot = fixture();
        snapshot.replicas[0].integrity = IntegrityStatus::Unknown;
        let action = RepairAction {
            blob: BlobId("blob-a".into()),
            target: id("r1"),
            source: id("r2"),
            resource: ResourceId("north".into()),
        };

        assert_eq!(
            commit_repair(&snapshot, &action, &RepairResult::Verified, 1).unwrap_err(),
            IntegrityError::NotCorrupt(id("r1"))
        );
        assert!(!counts_toward_durability(find(&snapshot, "r1")));
    }

    #[test]
    fn replaying_a_committed_repair_leaves_the_recorded_times_alone() {
        let scrubbed = damaged("r1");
        let action = first_action(&scrubbed);
        let first = restored(&scrubbed, &action, 99);

        let second = restored(&first, &action, 200);

        assert_eq!(second, first);
        assert_eq!(find(&second, "r1").verified_at_unix, Some(99));
    }

    #[test]
    fn a_stale_plan_is_refused_when_the_replica_was_retired_in_the_meantime() {
        let scrubbed = damaged("r1");
        let action = first_action(&scrubbed);
        let mut moved_on = scrubbed.clone();
        moved_on.replicas[0].state = ReplicaState::DeletePending;

        assert!(matches!(
            commit_repair(&moved_on, &action, &RepairResult::Verified, 1).unwrap_err(),
            IntegrityError::IllegalTransition { .. }
        ));
        assert_eq!(
            find(&moved_on, "r1").state,
            ReplicaState::DeletePending,
            "the caller's snapshot is never modified"
        );
    }

    #[test]
    fn conflicting_observations_for_one_replica_are_rejected() {
        assert_eq!(
            apply_scrub(&fixture(), &[corrupt("r1", 1), healthy("r1", 2)]).unwrap_err(),
            IntegrityError::ConflictingObservations(id("r1"))
        );
    }

    #[test]
    fn an_observation_for_an_unknown_replica_is_rejected() {
        assert_eq!(
            apply_scrub(&fixture(), &[corrupt("ghost", 1)]).unwrap_err(),
            IntegrityError::UnknownReplica(id("ghost"))
        );
    }

    #[test]
    fn a_corrupt_copy_is_quarantined_when_the_blob_still_meets_its_policy() {
        let snapshot = StorageSnapshot {
            resources: vec![
                resource("north", "north"),
                resource("south", "south"),
                resource("east", "east"),
            ],
            replicas: vec![
                replica("r1", "blob-a", "north"),
                replica("r2", "blob-a", "south"),
                replica("r3", "blob-a", "east"),
            ],
        };

        let gated = apply_gated_scrub(&policy(2), &snapshot, &[corrupt("r1", 10)]).unwrap();

        assert!(gated.withheld.is_empty());
        assert_eq!(gated.scrub.quarantined, vec![id("r1")]);
        assert_eq!(
            find(&gated.scrub.snapshot, "r1").state,
            ReplicaState::Quarantined
        );
        assert_eq!(gated.policy.verified_replica_count, 2);
        assert_eq!(gated.policy.status, PolicyStatus::Compliant);
    }

    #[test]
    fn quarantine_is_withheld_when_it_would_drop_the_blob_below_its_minimum() {
        let gated = apply_gated_scrub(&policy(2), &fixture(), &[corrupt("r1", 10)]).unwrap();

        assert_eq!(
            gated.withheld,
            vec![super::WithheldQuarantine {
                replica: id("r1"),
                blob: BlobId("blob-a".into()),
            }]
        );
        assert_eq!(
            gated.blob_deficits,
            vec![super::BlobDeficit {
                blob: BlobId("blob-a".into()),
                verified_replica_count: 1,
                replica_deficit: 1,
            }]
        );
        assert!(gated.scrub.quarantined.is_empty());
        let r1 = find(&gated.scrub.snapshot, "r1");
        assert_eq!(
            r1.state,
            ReplicaState::Verified,
            "the lifecycle state the copy had before the scrub is kept"
        );
        assert_eq!(r1.integrity, IntegrityStatus::Corrupt);
        assert!(
            !counts_toward_durability(r1),
            "a withheld copy is still damaged and never counts"
        );
        assert_eq!(gated.scrub.corrupt, vec![id("r1")]);
        assert_eq!(gated.policy.replica_deficit, 1);
        assert_eq!(gated.policy.status, PolicyStatus::Deficit);
    }

    #[test]
    fn a_withheld_quarantine_still_allows_the_copy_to_be_repaired() {
        let gated = apply_gated_scrub(&policy(2), &fixture(), &[corrupt("r1", 10)]).unwrap();
        let snapshot = gated.scrub.snapshot;

        let plan = plan_repairs(&snapshot);
        assert_eq!(plan.actions.len(), 1);
        assert_eq!(plan.actions[0].target, id("r1"));
        assert_eq!(plan.actions[0].source, id("r2"));

        let restored = restored(&snapshot, &plan.actions[0], 99);
        assert!(counts_toward_durability(find(&restored, "r1")));
        assert_eq!(
            evaluate(&policy(2), &restored).unwrap().status,
            PolicyStatus::Compliant
        );
    }

    #[test]
    fn withholding_one_copy_leaves_the_other_blobs_quarantine_undisturbed() {
        let snapshot = StorageSnapshot {
            resources: vec![
                resource("north", "north"),
                resource("south", "south"),
                resource("east", "east"),
            ],
            replicas: vec![
                replica("a1", "blob-a", "north"),
                replica("a2", "blob-a", "south"),
                replica("b1", "blob-b", "north"),
                replica("b2", "blob-b", "south"),
                replica("b3", "blob-b", "east"),
            ],
        };

        let gated = apply_gated_scrub(
            &policy(2),
            &snapshot,
            &[corrupt("a1", 10), corrupt("b1", 10)],
        )
        .unwrap();

        assert_eq!(
            gated.withheld,
            vec![super::WithheldQuarantine {
                replica: id("a1"),
                blob: BlobId("blob-a".into()),
            }],
            "blob-a is at its minimum, blob-b still has a spare copy"
        );
        assert_eq!(
            gated.blob_deficits,
            vec![super::BlobDeficit {
                blob: BlobId("blob-a".into()),
                verified_replica_count: 1,
                replica_deficit: 1,
            }]
        );
        assert_eq!(gated.scrub.quarantined, vec![id("b1")]);
        assert_eq!(
            find(&gated.scrub.snapshot, "a1").state,
            ReplicaState::Verified
        );
        assert_eq!(
            find(&gated.scrub.snapshot, "b1").state,
            ReplicaState::Quarantined
        );
    }

    #[test]
    fn a_blob_that_loses_two_copies_is_owed_one_deficit() {
        let snapshot = StorageSnapshot {
            resources: vec![
                resource("north", "north"),
                resource("south", "south"),
                resource("east", "east"),
            ],
            replicas: vec![
                replica("r1", "blob-a", "north"),
                replica("r2", "blob-a", "south"),
                replica("r3", "blob-a", "east"),
            ],
        };

        let gated = apply_gated_scrub(
            &policy(2),
            &snapshot,
            &[corrupt("r1", 10), corrupt("r2", 10)],
        )
        .unwrap();

        assert_eq!(
            gated.withheld,
            vec![
                super::WithheldQuarantine {
                    replica: id("r1"),
                    blob: BlobId("blob-a".into()),
                },
                super::WithheldQuarantine {
                    replica: id("r2"),
                    blob: BlobId("blob-a".into()),
                },
            ]
        );
        assert_eq!(
            gated.blob_deficits,
            vec![super::BlobDeficit {
                blob: BlobId("blob-a".into()),
                verified_replica_count: 1,
                replica_deficit: 1,
            }],
            "one shortfall is reported once, not once per withheld copy"
        );
        let summed: usize = gated
            .blob_deficits
            .iter()
            .map(|deficit| deficit.replica_deficit)
            .sum();
        assert_eq!(summed, gated.policy.replica_deficit);
    }

    #[test]
    fn a_copy_already_in_quarantine_is_not_reported_as_withheld() {
        let mut snapshot = fixture();
        snapshot.replicas[1].state = ReplicaState::Quarantined;

        let gated = apply_gated_scrub(&policy(2), &snapshot, &[corrupt("r2", 10)]).unwrap();

        assert!(
            gated.withheld.is_empty(),
            "the policy did not keep a copy already in quarantine out of it"
        );
        assert_eq!(
            gated.already_quarantined,
            vec![(id("r2"), BlobId("blob-a".into()))]
        );
        assert_eq!(
            find(&gated.scrub.snapshot, "r2").state,
            ReplicaState::Quarantined
        );
        assert_eq!(
            gated.blob_deficits,
            vec![super::BlobDeficit {
                blob: BlobId("blob-a".into()),
                verified_replica_count: 1,
                replica_deficit: 1,
            }],
            "a copy set aside already still leaves its blob short"
        );
    }

    #[test]
    fn a_forbidden_quarantine_is_not_reported_as_withheld() {
        let mut snapshot = fixture();
        snapshot.replicas[0].state = ReplicaState::Writing;

        let gated = apply_gated_scrub(&policy(2), &snapshot, &[corrupt("r1", 10)]).unwrap();

        assert!(gated.withheld.is_empty());
        assert!(gated.blob_deficits.is_empty());
        assert_eq!(gated.scrub.deferred.len(), 1);
        assert_eq!(
            find(&gated.scrub.snapshot, "r1").state,
            ReplicaState::Writing
        );
    }
}
