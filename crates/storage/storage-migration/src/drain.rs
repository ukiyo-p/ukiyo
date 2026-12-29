//! Resource-level drain and retirement sequencing.
//!
//! Decommissioning a resource is a migration of everything on it: the resource
//! stops taking placements, each copy moves elsewhere under copy-verify-commit,
//! and the resource leaves service only once nothing is left on it. These
//! functions are pure and advisory — an executor runs each copy through
//! [`crate::MigrationJob`], which revalidates against the live snapshot before
//! it changes anything.
//!
//! Three rules keep a drain from costing durability. A plan is refused unless
//! the end state it simulates satisfies the policy outright, so a resource whose
//! copies have nowhere compliant to go is never emptied in the first place. And
//! a copy that cannot seed a migration halts the plan instead of being skipped,
//! because skipping it would leave that blob with fewer copies than required.
//! A destination must also add failure-domain diversity rather than co-locating
//! a copy with its sibling, which the policy evaluation cannot see on its own.

use std::collections::BTreeSet;

use storage_model::{
    BlobId, FailureDomain, Replica, ReplicaId, ReplicaState, ResourceHealth, ResourceId,
    StorageResource, StorageSnapshot,
};
use storage_policy::{
    PolicyError, PolicyReport, PolicyStatus, StoragePolicy, counts_toward_durability, evaluate,
    validate,
};

use crate::{MigrationPlan, migratable};

/// Why a drain was refused. A refusal happens before any copy moves, so the
/// snapshot is left exactly as it was.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DrainError {
    Policy(PolicyError),
    MissingResource(ResourceId),
    MissingReplica(ReplicaId),
    /// The resource already left service; draining it would put it back.
    AlreadyRetired(ResourceId),
    /// Copies must stop being placed on a resource before they are moved off
    /// it, or a placement could land mid-drain.
    NotDraining(ResourceHealth),
    /// A copy that cannot seed a migration: in flight, degraded, quarantined or
    /// unreadable. Repair it or delete it deliberately before draining.
    UnmovableReplica(ReplicaId),
    /// Every candidate destination was refused, with the reason for each.
    NoDestination {
        replica: ReplicaId,
        rejected: Vec<(ResourceId, String)>,
    },
    /// The plan's end state would leave the policy unmet, so emptying the
    /// resource is refused rather than the requirement relaxed.
    DurabilityUnmet(PolicyReport),
    /// Copies are still on the resource, so it is not empty enough to retire.
    CopiesRemain {
        remaining: Vec<ReplicaId>,
    },
}

/// Every copy that must move off one resource, each paired with a destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DrainPlan {
    pub resource: ResourceId,
    /// Sorted by source replica, so equal inputs always produce equal plans.
    pub migrations: Vec<MigrationPlan>,
}

impl DrainPlan {
    /// The journal identity of one copy's migration. Deriving it from the drain
    /// and the source replica keeps checkpoint IDs stable across a restart, so
    /// [`crate::MigrationJob::resume`] folds the same records back into the same
    /// job, and two copies never collide inside one journal.
    pub fn job_id(&self, migration: &MigrationPlan) -> String {
        format!("drain:{}:{}", self.resource.0, migration.source.0)
    }

    /// The copies a restarted drain still has to move: those whose source has
    /// not reached `Deleted`. Finished copies drop out on their own, so a
    /// resumed drain reconciles from the snapshot without consulting a journal.
    pub fn pending(&self, snapshot: &StorageSnapshot) -> Vec<&MigrationPlan> {
        self.migrations
            .iter()
            .filter(|migration| {
                snapshot.replicas.iter().any(|replica| {
                    replica.id == migration.source && replica.state != ReplicaState::Deleted
                })
            })
            .collect()
    }
}

/// Stop a resource taking new placements, which is what makes the copies on it
/// visible as a deficit that the drain has to close.
///
/// Re-marking a draining resource is what a restarted drain does first, so it
/// is a no-op; a retired resource is refused rather than put back in service.
pub fn mark_draining(
    snapshot: &mut StorageSnapshot,
    resource: &ResourceId,
) -> Result<(), DrainError> {
    let target = find_resource_mut(snapshot, resource)?;
    match target.health {
        ResourceHealth::Disabled => Err(DrainError::AlreadyRetired(resource.clone())),
        ResourceHealth::Draining => Ok(()),
        _ => {
            target.health = ResourceHealth::Draining;
            Ok(())
        }
    }
}

/// Plan the move of every copy on `resource` onto `destinations`.
///
/// Destinations are an input, not a placement decision: the caller supplies the
/// candidate resources and this function only refuses the ones that would not
/// hold the copy. Candidates are tried in resource-ID order, so the plan does
/// not depend on the order they were supplied in.
///
/// The end state is simulated as the plan is built — each copy lands as a
/// verified replica and its source is deleted — so capacity and same-blob
/// collisions are accounted cumulatively instead of per copy in isolation, and
/// the policy is evaluated against the snapshot the drain would actually
/// produce. An empty resource needs no plan and is never refused: there is
/// nothing left to protect, so a deficit elsewhere in the archive is not this
/// resource's to close.
pub fn plan_drain(
    policy: &StoragePolicy,
    snapshot: &StorageSnapshot,
    resource: &ResourceId,
    destinations: &[ResourceId],
    drain_grace_seconds: u64,
) -> Result<DrainPlan, DrainError> {
    validate(policy).map_err(DrainError::Policy)?;
    let target = find_resource(snapshot, resource)?;
    if target.health != ResourceHealth::Draining {
        return Err(DrainError::NotDraining(target.health.clone()));
    }

    let mut sources = snapshot
        .replicas
        .iter()
        .filter(|replica| &replica.resource == resource)
        .filter(|replica| !already_leaving(replica))
        .collect::<Vec<_>>();
    sources.sort_by(|a, b| a.id.cmp(&b.id));

    let candidates: BTreeSet<&ResourceId> = destinations.iter().collect();
    let mut simulated = snapshot.clone();
    let mut migrations = Vec::new();
    for source in sources {
        if !migratable(source) {
            return Err(DrainError::UnmovableReplica(source.id.clone()));
        }
        let destination = choose_destination(policy, &simulated, source, resource, &candidates)?;
        let destination_replica = ReplicaId(format!("{}:{}", source.id.0, destination.0));
        apply_move(&mut simulated, source, &destination, &destination_replica)?;
        migrations.push(MigrationPlan {
            blob: source.blob.clone(),
            source: source.id.clone(),
            destination,
            destination_replica,
            drain_grace_seconds,
        });
    }

    if migrations.is_empty() {
        return Ok(DrainPlan {
            resource: resource.clone(),
            migrations,
        });
    }
    let report = evaluate(policy, &simulated).map_err(DrainError::Policy)?;
    if report.status != PolicyStatus::Compliant {
        return Err(DrainError::DurabilityUnmet(report));
    }
    Ok(DrainPlan {
        resource: resource.clone(),
        migrations,
    })
}

/// Take a drained resource out of service.
///
/// Retirement is refused while anything is still on the resource, including a
/// copy already committed to deletion: cleanup is conservative, and a resource
/// holding bytes is not decommissionable whatever its bookkeeping says. The
/// resource stays in the inventory as `Disabled` instead of being removed — a
/// draining resource is already excluded from durability accounting, so
/// disabling it changes no count, and keeping the record is what an inventory
/// export needs to explain where copies used to live.
///
/// Replaying a finished retirement is a no-op.
pub fn retire_resource(
    policy: &StoragePolicy,
    snapshot: &mut StorageSnapshot,
    resource: &ResourceId,
) -> Result<PolicyReport, DrainError> {
    match &find_resource(snapshot, resource)?.health {
        ResourceHealth::Disabled => {
            return evaluate(policy, snapshot).map_err(DrainError::Policy);
        }
        ResourceHealth::Draining => {}
        other => return Err(DrainError::NotDraining(other.clone())),
    }

    let mut remaining = snapshot
        .replicas
        .iter()
        .filter(|replica| &replica.resource == resource && replica.state != ReplicaState::Deleted)
        .map(|replica| replica.id.clone())
        .collect::<Vec<_>>();
    if !remaining.is_empty() {
        remaining.sort();
        return Err(DrainError::CopiesRemain { remaining });
    }

    let report = evaluate(policy, snapshot).map_err(DrainError::Policy)?;
    find_resource_mut(snapshot, resource)?.health = ResourceHealth::Disabled;
    Ok(report)
}

/// The first candidate that may hold this copy, or every reason none may.
fn choose_destination(
    policy: &StoragePolicy,
    simulated: &StorageSnapshot,
    source: &Replica,
    draining: &ResourceId,
    candidates: &BTreeSet<&ResourceId>,
) -> Result<ResourceId, DrainError> {
    let mut rejected = Vec::new();
    for id in candidates {
        // A destination the caller named but the snapshot does not know is
        // ambiguous input, not a candidate to step over.
        let resource = find_resource(simulated, id)?;
        match refusal(policy, simulated, source, draining, resource) {
            Some(reason) => rejected.push((resource.id.clone(), reason)),
            None => return Ok(resource.id.clone()),
        }
    }
    Err(DrainError::NoDestination {
        replica: source.id.clone(),
        rejected,
    })
}

fn refusal(
    policy: &StoragePolicy,
    simulated: &StorageSnapshot,
    source: &Replica,
    draining: &ResourceId,
    resource: &StorageResource,
) -> Option<String> {
    if &resource.id == draining {
        Some("the resource being drained".into())
    } else if !resource.eligible_for_durability() {
        Some("not eligible for durability".into())
    } else if policy
        .allowed_classes
        .as_ref()
        .is_some_and(|classes| !classes.contains(&resource.class))
    {
        Some("class excluded by policy".into())
    } else if holds_blob(simulated, resource, &source.blob) {
        Some("already holds this blob".into())
    } else if resource
        .free_bytes()
        .is_some_and(|free| free < source.size_bytes)
    {
        Some("insufficient known capacity".into())
    } else {
        domain_conflict(policy, simulated, source, resource)
    }
}

/// The failure domains this blob's other counted copies already occupy.
///
/// A domain is represented when an eligible copy of the same blob sits on a
/// resource that may hold it: the same test `storage_policy::evaluate` uses to
/// count a replica. The copy being moved is excluded, because its own domain is
/// the one the drain is emptying and it will not be there once the plan runs.
fn represented_domains(
    policy: &StoragePolicy,
    simulated: &StorageSnapshot,
    source: &Replica,
) -> BTreeSet<FailureDomain> {
    simulated
        .replicas
        .iter()
        .filter(|replica| replica.blob == source.blob && replica.id != source.id)
        .filter(|replica| counts_toward_durability(replica))
        .filter_map(|replica| {
            simulated
                .resources
                .iter()
                .find(|resource| resource.id == replica.resource)
        })
        .filter(|resource| resource.eligible_for_durability())
        .filter(|resource| {
            policy
                .allowed_classes
                .as_ref()
                .is_none_or(|classes| classes.contains(&resource.class))
        })
        .flat_map(|resource| resource.domains.iter().cloned())
        .collect()
}

/// A required failure-domain kind the destination is missing or duplicates.
///
/// `storage_policy::evaluate` counts a kind as represented once any eligible
/// copy carries it, so it cannot see two copies sharing one value: emptying a
/// resource into a single site would leave the archive dependent on that site
/// while the report still read `Compliant`. Placement refuses such a candidate
/// outright, and a drain that moved a copy there would weaken exactly what
/// placement protects. Missing domain data is not diversity here either.
fn domain_conflict(
    policy: &StoragePolicy,
    simulated: &StorageSnapshot,
    source: &Replica,
    resource: &StorageResource,
) -> Option<String> {
    let represented = represented_domains(policy, simulated, source);
    policy.required_domain_kinds.iter().find_map(|kind| {
        match resource.domains.iter().find(|domain| domain.kind == *kind) {
            None => Some(format!("missing required failure domain {kind:?}")),
            Some(declared) if represented.contains(declared) => Some(format!(
                "failure domain {kind:?}={} already represented",
                declared.value
            )),
            Some(_) => None,
        }
    })
}

/// A second copy of one blob on one resource adds no durability, so a resource
/// holding any copy that is not already deleted cannot take another.
fn holds_blob(simulated: &StorageSnapshot, resource: &StorageResource, blob: &BlobId) -> bool {
    simulated.replicas.iter().any(|replica| {
        replica.resource == resource.id && replica.blob == *blob && !already_leaving(replica)
    })
}

/// Record one move in the simulation. The source's own statuses carry over: a
/// copy may only be seeded from a fully accounted replica, so the simulated
/// destination is exactly as durable as the copy it replaces.
fn apply_move(
    simulated: &mut StorageSnapshot,
    source: &Replica,
    destination: &ResourceId,
    destination_replica: &ReplicaId,
) -> Result<(), DrainError> {
    let mut moved = source.clone();
    moved.id = destination_replica.clone();
    moved.resource = destination.clone();
    simulated.replicas.push(moved);

    find_replica_mut(simulated, &source.id)?.state = ReplicaState::Deleted;
    let target = find_resource_mut(simulated, destination)?;
    if let Some(used) = target.used_bytes {
        target.used_bytes = Some(used.saturating_add(source.size_bytes));
    }
    Ok(())
}

/// A copy on its way out needs no replacement: `Deleted` is finished, and
/// `DeletePending` was committed to deletion by a job that made its own
/// durability check. Retirement still waits for both to reach `Deleted`.
fn already_leaving(replica: &Replica) -> bool {
    matches!(
        replica.state,
        ReplicaState::Deleted | ReplicaState::DeletePending
    )
}

fn find_resource<'a>(
    snapshot: &'a StorageSnapshot,
    id: &ResourceId,
) -> Result<&'a StorageResource, DrainError> {
    snapshot
        .resources
        .iter()
        .find(|resource| &resource.id == id)
        .ok_or_else(|| DrainError::MissingResource(id.clone()))
}

fn find_resource_mut<'a>(
    snapshot: &'a mut StorageSnapshot,
    id: &ResourceId,
) -> Result<&'a mut StorageResource, DrainError> {
    snapshot
        .resources
        .iter_mut()
        .find(|resource| &resource.id == id)
        .ok_or_else(|| DrainError::MissingResource(id.clone()))
}

fn find_replica_mut<'a>(
    snapshot: &'a mut StorageSnapshot,
    id: &ReplicaId,
) -> Result<&'a mut Replica, DrainError> {
    snapshot
        .replicas
        .iter_mut()
        .find(|replica| &replica.id == id)
        .ok_or_else(|| DrainError::MissingReplica(id.clone()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use storage_model::{
        AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
        ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
        StorageSnapshot, VerificationStatus,
    };
    use storage_policy::{PolicyStatus, StoragePolicy, evaluate};

    use crate::{MigrationJob, MigrationPhase, StepOutcome};

    use super::{DrainError, mark_draining, plan_drain, retire_resource};

    fn id(value: &str) -> ResourceId {
        ResourceId(value.into())
    }

    fn replica_id(value: &str) -> ReplicaId {
        ReplicaId(value.into())
    }

    fn resource(name: &str, site: &str) -> StorageResource {
        StorageResource {
            id: id(name),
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

    fn resource_mut<'a>(snapshot: &'a mut StorageSnapshot, name: &str) -> &'a mut StorageResource {
        snapshot
            .resources
            .iter_mut()
            .find(|resource| resource.id == id(name))
            .unwrap()
    }

    fn replica_mut<'a>(snapshot: &'a mut StorageSnapshot, name: &str) -> &'a mut Replica {
        snapshot
            .replicas
            .iter_mut()
            .find(|replica| replica.id == replica_id(name))
            .unwrap()
    }

    fn health_of(snapshot: &StorageSnapshot, name: &str) -> ResourceHealth {
        snapshot
            .resources
            .iter()
            .find(|resource| resource.id == id(name))
            .unwrap()
            .health
            .clone()
    }

    fn verified(name: &str, blob: &str, on: &str) -> Replica {
        Replica {
            id: replica_id(name),
            blob: BlobId(blob.into()),
            resource: id(on),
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

    /// One copy of `blob-a` on the resource being drained, one elsewhere.
    fn snapshot() -> StorageSnapshot {
        StorageSnapshot {
            resources: vec![
                resource("one", "north"),
                resource("two", "south"),
                resource("three", "east"),
            ],
            replicas: vec![
                verified("one:a", "blob-a", "one"),
                verified("two:a", "blob-a", "two"),
            ],
        }
    }

    /// Two blobs, each with a copy on the drained resource and one elsewhere.
    fn two_blob_snapshot() -> StorageSnapshot {
        let mut snapshot = snapshot();
        snapshot.resources.push(resource("four", "west"));
        snapshot.replicas.push(verified("one:b", "blob-b", "one"));
        snapshot.replicas.push(verified("two:b", "blob-b", "two"));
        snapshot
    }

    /// The state a finished drain leaves behind: the source deleted, its copy
    /// verified on the destination, the drained resource still in inventory.
    fn drained_snapshot() -> StorageSnapshot {
        let mut snapshot = snapshot();
        resource_mut(&mut snapshot, "one").health = ResourceHealth::Draining;
        replica_mut(&mut snapshot, "one:a").state = ReplicaState::Deleted;
        snapshot
            .replicas
            .push(verified("one:a:three", "blob-a", "three"));
        snapshot
    }

    fn policy(minimum_verified_replicas: usize) -> StoragePolicy {
        StoragePolicy {
            minimum_verified_replicas,
            required_domain_kinds: vec![FailureDomainKind::Site],
            allowed_classes: None,
        }
    }

    fn drain(
        snapshot: &StorageSnapshot,
        destinations: &[ResourceId],
    ) -> Result<super::DrainPlan, DrainError> {
        plan_drain(&policy(2), snapshot, &id("one"), destinations, 60)
    }

    #[test]
    fn a_planned_drain_executes_copy_by_copy_and_retires_the_resource() {
        let mut snapshot = snapshot();
        mark_draining(&mut snapshot, &id("one")).unwrap();

        let plan = drain(&snapshot, &[id("three")]).unwrap();
        assert_eq!(plan.migrations.len(), 1);
        let migration = plan.migrations[0].clone();
        assert_eq!(migration.source, replica_id("one:a"));
        assert_eq!(migration.destination, id("three"));
        assert_eq!(migration.destination_replica, replica_id("one:a:three"));
        assert_eq!(migration.drain_grace_seconds, 60);

        let mut job = MigrationJob::new(plan.job_id(&migration), migration);
        job.start_copy(&snapshot).unwrap();
        job.record_copy(StepOutcome::Completed).unwrap();
        job.record_verification(StepOutcome::Completed).unwrap();
        let committed = job.commit(&policy(2), &mut snapshot, 1_000).unwrap();
        assert_eq!(committed.verified_replica_count, 2);
        assert_eq!(committed.status, PolicyStatus::Compliant);

        job.retire(&policy(2), &mut snapshot, 1_060).unwrap();
        assert_eq!(job.phase, MigrationPhase::Retired);
        assert!(plan.pending(&snapshot).is_empty());

        let retired = retire_resource(&policy(2), &mut snapshot, &id("one")).unwrap();
        assert_eq!(retired.verified_replica_count, 2);
        assert_eq!(retired.status, PolicyStatus::Compliant);
        assert_eq!(health_of(&snapshot, "one"), ResourceHealth::Disabled);
    }

    #[test]
    fn marking_a_resource_draining_exposes_the_deficit_the_drain_must_close() {
        let mut snapshot = snapshot();
        assert_eq!(
            evaluate(&policy(2), &snapshot).unwrap().status,
            PolicyStatus::Compliant
        );

        mark_draining(&mut snapshot, &id("one")).unwrap();

        let report = evaluate(&policy(2), &snapshot).unwrap();
        assert_eq!(report.verified_replica_count, 1);
        assert_eq!(report.replica_deficit, 1);
        assert_eq!(report.status, PolicyStatus::Deficit);
    }

    #[test]
    fn drain_targets_must_exist_and_not_already_be_retired() {
        let mut snapshot = snapshot();

        assert_eq!(
            mark_draining(&mut snapshot, &id("nowhere")),
            Err(DrainError::MissingResource(id("nowhere")))
        );

        mark_draining(&mut snapshot, &id("one")).unwrap();
        assert_eq!(
            mark_draining(&mut snapshot, &id("one")),
            Ok(()),
            "a restarted drain marks the same resource again"
        );

        resource_mut(&mut snapshot, "one").health = ResourceHealth::Disabled;
        assert_eq!(
            mark_draining(&mut snapshot, &id("one")),
            Err(DrainError::AlreadyRetired(id("one")))
        );
    }

    #[test]
    fn copies_are_not_moved_before_the_resource_stops_taking_placements() {
        let mut snapshot = snapshot();

        assert_eq!(
            drain(&snapshot, &[id("three")]),
            Err(DrainError::NotDraining(ResourceHealth::Online))
        );
        assert_eq!(
            retire_resource(&policy(2), &mut snapshot, &id("one")),
            Err(DrainError::NotDraining(ResourceHealth::Online))
        );
        assert_eq!(
            snapshot,
            StorageSnapshot {
                resources: vec![
                    resource("one", "north"),
                    resource("two", "south"),
                    resource("three", "east"),
                ],
                replicas: vec![
                    verified("one:a", "blob-a", "one"),
                    verified("two:a", "blob-a", "two"),
                ],
            }
        );
    }

    #[test]
    fn a_plan_does_not_depend_on_the_order_destinations_are_supplied_in() {
        let mut snapshot = two_blob_snapshot();
        mark_draining(&mut snapshot, &id("one")).unwrap();

        let forwards = drain(&snapshot, &[id("three"), id("four")]).unwrap();
        let backwards = drain(&snapshot, &[id("four"), id("three")]).unwrap();

        assert_eq!(forwards, backwards);
        assert_eq!(
            forwards
                .migrations
                .iter()
                .map(|migration| migration.source.clone())
                .collect::<Vec<_>>(),
            vec![replica_id("one:a"), replica_id("one:b")]
        );

        snapshot.replicas.reverse();
        assert_eq!(
            drain(&snapshot, &[id("three"), id("four")]).unwrap(),
            forwards,
            "the snapshot's replica order must not decide the plan's"
        );
    }

    #[test]
    fn every_refused_destination_is_reported_with_its_reason() {
        let mut snapshot = StorageSnapshot {
            resources: vec![
                resource("one", "north"),
                resource("cache", "north"),
                resource("cold", "south"),
                resource("full", "east"),
                resource("holder", "west"),
                resource("offline", "south"),
            ],
            replicas: vec![
                verified("one:a", "blob-a", "one"),
                verified("holder:a", "blob-a", "holder"),
            ],
        };
        resource_mut(&mut snapshot, "cache").class = StorageClass::Ephemeral;
        resource_mut(&mut snapshot, "cold").class = StorageClass::Cold;
        resource_mut(&mut snapshot, "full").used_bytes = Some(95);
        resource_mut(&mut snapshot, "offline").health = ResourceHealth::Offline;
        mark_draining(&mut snapshot, &id("one")).unwrap();

        let warm_only = StoragePolicy {
            minimum_verified_replicas: 1,
            required_domain_kinds: vec![FailureDomainKind::Site],
            allowed_classes: Some(vec![StorageClass::Warm]),
        };
        let destinations = [
            id("cache"),
            id("cold"),
            id("full"),
            id("holder"),
            id("offline"),
            id("one"),
        ];

        assert_eq!(
            plan_drain(&warm_only, &snapshot, &id("one"), &destinations, 60),
            Err(DrainError::NoDestination {
                replica: replica_id("one:a"),
                rejected: vec![
                    (id("cache"), "not eligible for durability".into()),
                    (id("cold"), "class excluded by policy".into()),
                    (id("full"), "insufficient known capacity".into()),
                    (id("holder"), "already holds this blob".into()),
                    (id("offline"), "not eligible for durability".into()),
                    (id("one"), "the resource being drained".into()),
                ],
            })
        );
    }

    #[test]
    fn a_destination_in_an_already_represented_domain_is_refused() {
        // `one` (north) is drained; `two` (south) holds the sibling copy of the
        // same blob. `same` is in south too, so moving the copy there would
        // leave both copies dependent on one site while the policy report still
        // read Compliant — placement refuses that candidate outright.
        let mut snapshot = StorageSnapshot {
            resources: vec![
                resource("one", "north"),
                resource("two", "south"),
                resource("same", "south"),
            ],
            replicas: vec![
                verified("one:a", "blob-a", "one"),
                verified("two:a", "blob-a", "two"),
            ],
        };
        mark_draining(&mut snapshot, &id("one")).unwrap();

        assert_eq!(
            drain(&snapshot, &[id("same")]),
            Err(DrainError::NoDestination {
                replica: replica_id("one:a"),
                rejected: vec![(
                    id("same"),
                    "failure domain Site=south already represented".into()
                )],
            })
        );
        assert_eq!(
            evaluate(&policy(2), &snapshot).unwrap().status,
            PolicyStatus::Deficit,
            "the draining copy no longer counts, so the drain has a deficit to close"
        );
    }

    #[test]
    fn a_destination_without_the_required_domain_does_not_count_as_diversity() {
        let mut snapshot = StorageSnapshot {
            resources: vec![
                resource("one", "north"),
                resource("two", "south"),
                resource("bare", "nowhere"),
            ],
            replicas: vec![
                verified("one:a", "blob-a", "one"),
                verified("two:a", "blob-a", "two"),
            ],
        };
        resource_mut(&mut snapshot, "bare").domains = BTreeSet::new();
        mark_draining(&mut snapshot, &id("one")).unwrap();

        assert_eq!(
            drain(&snapshot, &[id("bare")]),
            Err(DrainError::NoDestination {
                replica: replica_id("one:a"),
                rejected: vec![(id("bare"), "missing required failure domain Site".into())],
            })
        );
    }

    #[test]
    fn two_copies_of_one_blob_leaving_together_land_in_different_domains() {
        // Both copies sit on the drained resource, so each needs a new home.
        // The first takes the free domain; the second is pushed to the other
        // one instead of joining the copy that just moved.
        let mut snapshot = StorageSnapshot {
            resources: vec![
                resource("one", "north"),
                resource("two", "south"),
                resource("three", "east"),
            ],
            replicas: vec![
                verified("one:a", "blob-a", "one"),
                verified("one:b", "blob-a", "one"),
            ],
        };
        mark_draining(&mut snapshot, &id("one")).unwrap();

        let plan = drain(&snapshot, &[id("two"), id("three")]).unwrap();
        assert_eq!(
            plan.migrations
                .iter()
                .map(|migration| migration.destination.clone())
                .collect::<Vec<_>>(),
            vec![id("three"), id("two")],
            "the two copies take different sites rather than sharing one"
        );
    }

    #[test]
    fn a_domain_only_the_departing_copy_holds_is_free_for_the_destination() {
        // `same` is in north with the copy being moved, but that copy is the
        // one leaving: once the drain finishes nothing is left in north, so the
        // domain the source occupied is a legitimate home for its replacement.
        let mut snapshot = StorageSnapshot {
            resources: vec![
                resource("one", "north"),
                resource("two", "south"),
                resource("same", "north"),
            ],
            replicas: vec![
                verified("one:a", "blob-a", "one"),
                verified("two:a", "blob-a", "two"),
            ],
        };
        mark_draining(&mut snapshot, &id("one")).unwrap();

        let plan = drain(&snapshot, &[id("same")]).unwrap();
        assert_eq!(plan.migrations.len(), 1);
        assert_eq!(plan.migrations[0].destination, id("same"));
    }

    #[test]
    fn a_destination_the_snapshot_does_not_know_fails_closed() {
        let mut snapshot = snapshot();
        mark_draining(&mut snapshot, &id("one")).unwrap();

        assert_eq!(
            drain(&snapshot, &[id("nowhere")]),
            Err(DrainError::MissingResource(id("nowhere")))
        );
    }

    #[test]
    fn capacity_is_accounted_across_the_whole_plan() {
        let mut snapshot = two_blob_snapshot();
        resource_mut(&mut snapshot, "four").capacity_bytes = Some(15);
        mark_draining(&mut snapshot, &id("one")).unwrap();

        let plan = drain(&snapshot, &[id("three"), id("four")]).unwrap();

        assert_eq!(
            plan.migrations
                .iter()
                .map(|migration| migration.destination.clone())
                .collect::<Vec<_>>(),
            vec![id("four"), id("three")],
            "four is tried first and has room for the first copy only"
        );
    }

    #[test]
    fn a_copy_with_nowhere_compliant_to_go_blocks_the_drain() {
        let mut snapshot = snapshot();
        snapshot
            .replicas
            .retain(|replica| replica.id != replica_id("two:a"));
        mark_draining(&mut snapshot, &id("one")).unwrap();

        match drain(&snapshot, &[id("three")]) {
            Err(DrainError::DurabilityUnmet(report)) => {
                assert_eq!(report.verified_replica_count, 1);
                assert_eq!(report.replica_deficit, 1);
                assert_eq!(report.status, PolicyStatus::Deficit);
            }
            other => panic!("expected the plan to be refused, got {other:?}"),
        }
    }

    #[test]
    fn a_copy_that_cannot_seed_a_migration_halts_the_drain() {
        let mut snapshot = snapshot();
        mark_draining(&mut snapshot, &id("one")).unwrap();

        replica_mut(&mut snapshot, "one:a").integrity = IntegrityStatus::Corrupt;
        assert_eq!(
            drain(&snapshot, &[id("three")]),
            Err(DrainError::UnmovableReplica(replica_id("one:a")))
        );

        let corrupt = replica_mut(&mut snapshot, "one:a");
        corrupt.integrity = IntegrityStatus::Healthy;
        corrupt.state = ReplicaState::Writing;
        assert_eq!(
            drain(&snapshot, &[id("three")]),
            Err(DrainError::UnmovableReplica(replica_id("one:a")))
        );
    }

    #[test]
    fn an_empty_resource_can_be_drained_even_when_the_archive_is_deficient() {
        let mut snapshot = snapshot();
        snapshot
            .replicas
            .retain(|replica| replica.id != replica_id("one:a"));
        mark_draining(&mut snapshot, &id("one")).unwrap();
        assert_eq!(
            evaluate(&policy(2), &snapshot).unwrap().status,
            PolicyStatus::Deficit
        );

        let plan = drain(&snapshot, &[]).unwrap();
        assert!(plan.migrations.is_empty());

        let report = retire_resource(&policy(2), &mut snapshot, &id("one")).unwrap();
        assert_eq!(report.status, PolicyStatus::Deficit);
        assert_eq!(health_of(&snapshot, "one"), ResourceHealth::Disabled);
    }

    #[test]
    fn retirement_waits_for_every_copy_to_leave_the_resource() {
        let mut snapshot = two_blob_snapshot();
        mark_draining(&mut snapshot, &id("one")).unwrap();

        assert_eq!(
            retire_resource(&policy(2), &mut snapshot, &id("one")),
            Err(DrainError::CopiesRemain {
                remaining: vec![replica_id("one:a"), replica_id("one:b")],
            })
        );

        replica_mut(&mut snapshot, "one:b").state = ReplicaState::Deleted;
        assert_eq!(
            retire_resource(&policy(2), &mut snapshot, &id("one")),
            Err(DrainError::CopiesRemain {
                remaining: vec![replica_id("one:a")],
            })
        );

        replica_mut(&mut snapshot, "one:a").state = ReplicaState::DeletePending;
        assert_eq!(
            retire_resource(&policy(2), &mut snapshot, &id("one")),
            Err(DrainError::CopiesRemain {
                remaining: vec![replica_id("one:a")],
            }),
            "a copy committed to deletion is still on the resource"
        );
    }

    #[test]
    fn a_copy_committed_to_deletion_needs_no_replacement_but_still_blocks_retirement() {
        let mut snapshot = two_blob_snapshot();
        mark_draining(&mut snapshot, &id("one")).unwrap();
        replica_mut(&mut snapshot, "one:a").state = ReplicaState::Deleted;
        replica_mut(&mut snapshot, "one:b").state = ReplicaState::DeletePending;

        let plan = drain(&snapshot, &[id("three"), id("four")]).unwrap();
        assert!(
            plan.migrations.is_empty(),
            "neither copy has to be moved anywhere"
        );
        assert_eq!(
            retire_resource(&policy(2), &mut snapshot, &id("one")),
            Err(DrainError::CopiesRemain {
                remaining: vec![replica_id("one:b")],
            })
        );
    }

    #[test]
    fn retirement_disables_the_resource_and_replaying_it_changes_nothing() {
        let mut snapshot = drained_snapshot();

        let report = retire_resource(&policy(2), &mut snapshot, &id("one")).unwrap();
        assert_eq!(report.verified_replica_count, 2);
        assert_eq!(report.status, PolicyStatus::Compliant);
        assert_eq!(health_of(&snapshot, "one"), ResourceHealth::Disabled);

        let replayed = retire_resource(&policy(2), &mut snapshot, &id("one")).unwrap();
        assert_eq!(replayed, report);
    }

    #[test]
    fn a_restarted_drain_reports_only_the_copies_that_have_not_moved() {
        let mut snapshot = two_blob_snapshot();
        mark_draining(&mut snapshot, &id("one")).unwrap();
        let plan = drain(&snapshot, &[id("three"), id("four")]).unwrap();

        assert_eq!(plan.job_id(&plan.migrations[0]), "drain:one:one:a");
        assert_eq!(plan.job_id(&plan.migrations[1]), "drain:one:one:b");
        assert_eq!(plan.pending(&snapshot).len(), 2);

        replica_mut(&mut snapshot, "one:a").state = ReplicaState::Deleted;
        let pending = plan.pending(&snapshot);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].source, replica_id("one:b"));

        snapshot
            .replicas
            .retain(|replica| replica.id != replica_id("one:b"));
        assert!(
            plan.pending(&snapshot).is_empty(),
            "a copy cleanup already removed is not left to move"
        );
    }
}
