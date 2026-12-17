//! Executes a placement plan against simulated resources.
//!
//! A plan is advisory and has to be revalidated against fresh replica facts
//! (ADR-0005), so these tests do what an executor does: copy each selected
//! replica through its own resource's backend, read it back, record what the
//! read-back established, and let `storage_policy::evaluate` judge the snapshot
//! the writes actually produced. The same plan yields a compliant archive when
//! every copy lands, and a visible deficit when a resource is offline or a copy
//! is damaged — which is what checking placement with the simulator buys over
//! asserting a table of expected selections.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use simulated::{Fault, Operation, SimulatedStore};
use storage_backend::{BlobBackend, VerificationOutcome};
use storage_core::transition_allowed;
use storage_model::{
    AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
    ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
    StorageSnapshot, VerificationStatus,
};
use storage_placement::{PlacementPlan, PlacementRequest, plan};
use storage_policy::{PolicyStatus, StoragePolicy, evaluate};

const PAYLOAD: &[u8] = b"encrypted archive object";
const OBSERVED_AT_UNIX: u64 = 1_700_000_000;

/// One simulated resource: its inventory entry and the store behind it.
struct Node {
    resource: StorageResource,
    store: SimulatedStore,
}

/// Three online warm resources, one per site, ordered by identifier.
fn inventory() -> BTreeMap<ResourceId, Node> {
    [("one", "north"), ("three", "east"), ("two", "south")]
        .into_iter()
        .map(|(id, site)| {
            let resource = StorageResource {
                id: ResourceId(id.into()),
                class: StorageClass::Warm,
                health: ResourceHealth::Online,
                capacity_bytes: Some(1024),
                used_bytes: Some(0),
                domains: BTreeSet::from([FailureDomain {
                    kind: FailureDomainKind::Site,
                    value: site.into(),
                }]),
                capabilities: BTreeSet::new(),
            };
            (
                resource.id.clone(),
                Node {
                    resource,
                    store: SimulatedStore::new(),
                },
            )
        })
        .collect()
}

fn resource_id(id: &str) -> ResourceId {
    ResourceId(id.into())
}

fn policy() -> StoragePolicy {
    StoragePolicy {
        minimum_verified_replicas: 2,
        required_domain_kinds: vec![FailureDomainKind::Site],
        allowed_classes: None,
    }
}

fn request() -> PlacementRequest {
    PlacementRequest {
        blob_size_bytes: PAYLOAD.len() as u64,
        existing_resource_ids: Vec::new(),
        target_replica_count: 2,
    }
}

fn resources(nodes: &BTreeMap<ResourceId, Node>) -> Vec<StorageResource> {
    nodes.values().map(|node| node.resource.clone()).collect()
}

fn selected(plan: &PlacementPlan) -> Vec<String> {
    plan.selected
        .iter()
        .map(|candidate| candidate.resource.0.clone())
        .collect()
}

fn snapshot(nodes: &BTreeMap<ResourceId, Node>, replicas: Vec<Replica>) -> StorageSnapshot {
    StorageSnapshot {
        resources: resources(nodes),
        replicas,
    }
}

/// Moves a replica through the lifecycle, refusing a move the model forbids.
fn advance(replica: &mut Replica, to: ReplicaState) {
    assert!(
        transition_allowed(&replica.state, &to),
        "{:?} -> {:?} is not a lifecycle transition",
        replica.state,
        to
    );
    replica.state = to;
}

/// Copies one planned replica onto its resource and records what the read-back
/// established.
///
/// A copy that never landed stays `Degraded` with its verification `Pending`:
/// nothing is known about bytes that are not there, and inventing a fact the
/// read-back did not produce is exactly what the accounting rules forbid.
fn copy(nodes: &BTreeMap<ResourceId, Node>, blob: &BlobId, resource: &ResourceId) -> Replica {
    let node = nodes
        .get(resource)
        .expect("a plan selects resources from the inventory it was given");
    let mut backend = node.store.open();
    let mut replica = Replica {
        id: ReplicaId(format!("{}:{}", blob.0, resource.0)),
        blob: blob.clone(),
        resource: resource.clone(),
        state: ReplicaState::Planned,
        verification: VerificationStatus::Pending,
        integrity: IntegrityStatus::Unknown,
        availability: AvailabilityStatus::Unknown,
        verified_at_unix: None,
        last_existence_check_unix: None,
        last_read_unix: None,
        last_write_unix: None,
        size_bytes: PAYLOAD.len() as u64,
    };

    advance(&mut replica, ReplicaState::Writing);
    if backend.put(blob, PAYLOAD).is_err() {
        advance(&mut replica, ReplicaState::Degraded);
        return replica;
    }
    replica.last_write_unix = Some(OBSERVED_AT_UNIX);

    advance(&mut replica, ReplicaState::Verifying);
    match backend.verify(blob, PAYLOAD) {
        Ok(VerificationOutcome::Matched) => {
            replica.verification = VerificationStatus::Verified;
            replica.integrity = IntegrityStatus::Healthy;
            replica.availability = AvailabilityStatus::Available;
            replica.verified_at_unix = Some(OBSERVED_AT_UNIX);
            advance(&mut replica, ReplicaState::Verified);
        }
        Ok(VerificationOutcome::Mismatched) => {
            replica.verification = VerificationStatus::Failed;
            replica.integrity = IntegrityStatus::Corrupt;
            replica.availability = AvailabilityStatus::Available;
            advance(&mut replica, ReplicaState::Degraded);
        }
        Err(_) => {
            replica.verification = VerificationStatus::Failed;
            replica.availability = AvailabilityStatus::Unavailable;
            advance(&mut replica, ReplicaState::Degraded);
        }
    }
    replica.last_read_unix = Some(OBSERVED_AT_UNIX);
    replica
}

/// Copies a plan onto every resource it selected, in plan order.
fn execute(
    nodes: &BTreeMap<ResourceId, Node>,
    blob: &BlobId,
    plan: &PlacementPlan,
) -> Vec<Replica> {
    plan.selected
        .iter()
        .map(|candidate| copy(nodes, blob, &candidate.resource))
        .collect()
}

/// Re-reads a stored replica and records only the facts that read-back
/// establishes now: integrity and availability.
///
/// The lifecycle move a corrupt or unreadable finding justifies is
/// `storage_integrity`'s decision (#14), so the state is left as it stands;
/// `storage_policy::evaluate` counts only replicas that are Healthy and
/// Available either way.
fn recheck(nodes: &BTreeMap<ResourceId, Node>, replica: &mut Replica) {
    let backend = nodes[&replica.resource].store.open();
    replica.last_existence_check_unix = Some(OBSERVED_AT_UNIX);
    match backend.verify(&replica.blob, PAYLOAD) {
        Ok(VerificationOutcome::Matched) => {
            replica.integrity = IntegrityStatus::Healthy;
            replica.availability = AvailabilityStatus::Available;
        }
        Ok(VerificationOutcome::Mismatched) => {
            replica.integrity = IntegrityStatus::Corrupt;
            replica.availability = AvailabilityStatus::Available;
        }
        Err(_) => replica.availability = AvailabilityStatus::Unavailable,
    }
    replica.last_read_unix = Some(OBSERVED_AT_UNIX);
}

#[test]
fn a_plan_whose_copies_all_land_yields_a_compliant_archive() {
    let nodes = inventory();
    let blob = BlobId("object-1".into());
    let plan = plan(&policy(), &request(), &resources(&nodes)).unwrap();

    assert_eq!(selected(&plan), vec!["one", "three"]);
    assert!(plan.satisfied);

    let replicas = execute(&nodes, &blob, &plan);
    let report = evaluate(&policy(), &snapshot(&nodes, replicas)).unwrap();

    assert_eq!(report.verified_replica_count, 2);
    assert_eq!(report.replica_deficit, 0);
    assert_eq!(report.status, PolicyStatus::Compliant);
}

#[test]
fn an_offline_resource_turns_a_satisfied_plan_into_a_visible_deficit() {
    let nodes = inventory();
    let blob = BlobId("object-1".into());
    nodes[&resource_id("three")]
        .store
        .inject(Fault::outage(Operation::Put, "resource offline"));
    let plan = plan(&policy(), &request(), &resources(&nodes)).unwrap();
    assert!(
        plan.satisfied,
        "the planner judges the inventory, which still looks sufficient"
    );

    let replicas = execute(&nodes, &blob, &plan);
    let report = evaluate(&policy(), &snapshot(&nodes, replicas.clone())).unwrap();
    let refused = replicas
        .iter()
        .find(|replica| replica.resource == resource_id("three"))
        .expect("the plan selected this resource");

    assert_eq!(report.verified_replica_count, 1);
    assert_eq!(report.replica_deficit, 1);
    assert_eq!(report.status, PolicyStatus::Deficit);
    assert_eq!(refused.state, ReplicaState::Degraded);
    assert_eq!(refused.verification, VerificationStatus::Pending);
    assert_eq!(
        nodes[&resource_id("three")]
            .store
            .stats(Operation::Put)
            .failures,
        1
    );
    assert!(
        nodes[&resource_id("three")]
            .store
            .open()
            .list()
            .unwrap()
            .is_empty(),
        "a rejected copy must not have written anything"
    );
}

#[test]
fn a_transient_fault_is_survived_by_the_next_attempt() {
    let nodes = inventory();
    let blob = BlobId("object-1".into());
    let three = resource_id("three");
    nodes[&three]
        .store
        .inject(Fault::transient(Operation::Put, 1, "connection reset"));
    let plan = plan(&policy(), &request(), &resources(&nodes)).unwrap();

    let mut replicas = execute(&nodes, &blob, &plan);
    let attempt = replicas
        .iter()
        .position(|replica| replica.resource == three)
        .expect("the plan selected this resource");
    assert_eq!(replicas[attempt].state, ReplicaState::Degraded);

    replicas[attempt] = copy(&nodes, &blob, &three);
    let report = evaluate(&policy(), &snapshot(&nodes, replicas)).unwrap();

    assert_eq!(report.status, PolicyStatus::Compliant);
    assert_eq!(report.verified_replica_count, 2);
    assert_eq!(nodes[&three].store.stats(Operation::Put).failures, 1);
    assert_eq!(nodes[&three].store.stats(Operation::Put).calls, 1);
}

#[test]
fn silent_damage_takes_a_counted_copy_out_of_the_durability_total() {
    let nodes = inventory();
    let blob = BlobId("object-1".into());
    let three = resource_id("three");
    let plan = plan(&policy(), &request(), &resources(&nodes)).unwrap();
    let mut replicas = execute(&nodes, &blob, &plan);
    assert_eq!(
        evaluate(&policy(), &snapshot(&nodes, replicas.clone()))
            .unwrap()
            .status,
        PolicyStatus::Compliant
    );

    nodes[&three].store.corrupt(&blob, b"bit rot").unwrap();
    let damaged = replicas
        .iter_mut()
        .find(|replica| replica.resource == three)
        .expect("the plan selected this resource");
    recheck(&nodes, damaged);

    assert_eq!(damaged.integrity, IntegrityStatus::Corrupt);
    assert_eq!(damaged.state, ReplicaState::Verified);
    let report = evaluate(&policy(), &snapshot(&nodes, replicas)).unwrap();
    assert_eq!(report.verified_replica_count, 1);
    assert_eq!(report.status, PolicyStatus::Deficit);
}

#[test]
fn a_lost_copy_reads_back_as_unavailable_and_stays_integrity_healthy() {
    let nodes = inventory();
    let blob = BlobId("object-1".into());
    let three = resource_id("three");
    let plan = plan(&policy(), &request(), &resources(&nodes)).unwrap();
    let mut replicas = execute(&nodes, &blob, &plan);

    nodes[&three].store.lose(&blob).unwrap();
    let lost = replicas
        .iter_mut()
        .find(|replica| replica.resource == three)
        .expect("the plan selected this resource");
    recheck(&nodes, lost);

    assert_eq!(lost.availability, AvailabilityStatus::Unavailable);
    assert_eq!(
        lost.integrity,
        IntegrityStatus::Healthy,
        "an unreadable copy is not a corrupt one: nothing was read to compare"
    );
    let report = evaluate(&policy(), &snapshot(&nodes, replicas)).unwrap();
    assert_eq!(report.verified_replica_count, 1);
    assert_eq!(report.status, PolicyStatus::Deficit);
}

#[test]
fn configured_latency_is_accounted_across_the_copy_path() {
    let nodes = inventory();
    let blob = BlobId("object-1".into());
    for node in nodes.values() {
        node.store
            .set_latency(Operation::Put, Duration::from_millis(250));
        node.store
            .set_latency(Operation::Verify, Duration::from_millis(30));
    }
    let plan = plan(&policy(), &request(), &resources(&nodes)).unwrap();

    let replicas = execute(&nodes, &blob, &plan);
    let report = evaluate(&policy(), &snapshot(&nodes, replicas)).unwrap();

    assert_eq!(report.status, PolicyStatus::Compliant);
    for id in ["one", "three"] {
        let store = &nodes[&resource_id(id)].store;
        assert_eq!(store.stats(Operation::Put).calls, 1);
        assert_eq!(
            store.stats(Operation::Put).accounted_latency,
            Duration::from_millis(250)
        );
        assert_eq!(
            store.stats(Operation::Verify).accounted_latency,
            Duration::from_millis(30)
        );
    }
    assert_eq!(
        nodes[&resource_id("two")].store.stats(Operation::Put).calls,
        0,
        "the plan did not select this resource, so nothing was written to it"
    );
}
