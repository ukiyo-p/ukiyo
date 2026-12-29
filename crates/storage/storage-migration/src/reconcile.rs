//! Comparing a snapshot with the payloads each resource actually holds.
//!
//! A snapshot records what the archive believes; a backend's `list` reports what
//! a resource really stores. Reconciling the two is what makes drift between them
//! visible: a recorded copy whose payload the resource no longer lists, a listed
//! payload whose size differs from the size that was recorded, and a payload no
//! replica accounts for — the remains of a copy an interrupted migration never
//! finished or never cleaned up.
//!
//! Nothing here writes anything. A listing establishes existence and size, not
//! integrity, so a finding names what a scrub pass or an operator has to look at
//! next. The reverse is not true either: a resource the caller did not list is
//! reported as unobserved, never as empty, because a resource that was not read
//! has said nothing about what it holds.

use std::collections::{BTreeMap, BTreeSet};

use storage_backend::StoredBlob;
use storage_model::{BlobId, Replica, ReplicaId, ReplicaState, ResourceId, StorageSnapshot};

/// What one resource's backend reported about the payloads it holds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceInventory {
    pub resource: ResourceId,
    /// The payloads the backend listed, as [`storage_backend::BlobBackend::list`]
    /// returned them.
    pub stored: Vec<StoredBlob>,
}

/// Input a reconciliation cannot be decided on.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReconcileError {
    /// The same resource was listed twice, so there is no single answer to what
    /// it holds.
    DuplicateResource(ResourceId),
    /// A resource the snapshot does not contain, so its payloads cannot be
    /// matched against any recorded copy.
    UnknownResource(ResourceId),
}

/// A recorded copy whose payload the resource no longer lists.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MissingPayload {
    pub replica: ReplicaId,
    pub blob: BlobId,
    pub resource: ResourceId,
}

/// A listed payload whose size differs from the size the snapshot recorded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SizeMismatch {
    pub replica: ReplicaId,
    pub blob: BlobId,
    pub resource: ResourceId,
    pub recorded_bytes: u64,
    pub stored_bytes: u64,
}

/// A listed payload no replica accounts for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UntrackedPayload {
    pub resource: ResourceId,
    pub blob: BlobId,
    pub size_bytes: u64,
}

/// What reconciling a snapshot against the resources' listings found.
///
/// Every list is ordered by resource id, then blob id, then replica id, so equal
/// inputs always produce an equal report whatever order the snapshot recorded
/// its replicas in.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconcileReport {
    /// Recorded copies whose payload the resource does not list.
    pub missing: Vec<MissingPayload>,
    /// Recorded copies whose listed payload is a different size.
    pub size_mismatch: Vec<SizeMismatch>,
    /// Listed payloads no replica accounts for.
    pub untracked: Vec<UntrackedPayload>,
    /// Resources the caller did not list. Their replicas are neither confirmed
    /// nor reported missing: nothing was read from them.
    pub unobserved: Vec<ResourceId>,
}

impl ReconcileReport {
    /// True when every resource that was listed agreed with the snapshot.
    ///
    /// An unobserved resource is unknown rather than consistent, so a sweep is
    /// only complete once [`ReconcileReport::unobserved`] is empty.
    pub fn is_consistent(&self) -> bool {
        self.missing.is_empty() && self.size_mismatch.is_empty() && self.untracked.is_empty()
    }
}

/// Reconcile a snapshot against what the listed resources actually hold.
///
/// A copy the snapshot records (`Verified`, `Degraded`, `Quarantined` — anything
/// the lifecycle has not committed to deletion) must have its payload listed by
/// its resource, at the size that was recorded. Anything else is a finding.
///
/// A replica at `Deleted` is gone by definition and a replica at `DeletePending`
/// is committed to deletion, so neither is reported as a payload its resource
/// lost — and a payload a `DeletePending` replica still explains is not
/// untracked while its removal is carried out.
///
/// An inventory naming a resource the snapshot does not contain, or listing one
/// resource twice, is ambiguous input and fails the whole pass rather than being
/// stepped over.
pub fn reconcile(
    snapshot: &StorageSnapshot,
    inventories: &[ResourceInventory],
) -> Result<ReconcileReport, ReconcileError> {
    let known: BTreeSet<&ResourceId> = snapshot
        .resources
        .iter()
        .map(|resource| &resource.id)
        .collect();

    let mut listings: BTreeMap<&ResourceId, BTreeMap<&BlobId, u64>> = BTreeMap::new();
    for inventory in inventories {
        if !known.contains(&inventory.resource) {
            return Err(ReconcileError::UnknownResource(inventory.resource.clone()));
        }
        let payloads: BTreeMap<&BlobId, u64> = inventory
            .stored
            .iter()
            .map(|stored| (&stored.blob, stored.size_bytes))
            .collect();
        if listings.insert(&inventory.resource, payloads).is_some() {
            return Err(ReconcileError::DuplicateResource(
                inventory.resource.clone(),
            ));
        }
    }

    let mut missing = Vec::new();
    let mut size_mismatch = Vec::new();
    for replica in snapshot.replicas.iter().filter(|replica| recorded(replica)) {
        let Some(payloads) = listings.get(&replica.resource) else {
            continue;
        };
        match payloads.get(&replica.blob) {
            None => missing.push(MissingPayload {
                replica: replica.id.clone(),
                blob: replica.blob.clone(),
                resource: replica.resource.clone(),
            }),
            Some(&stored_bytes) if stored_bytes != replica.size_bytes => {
                size_mismatch.push(SizeMismatch {
                    replica: replica.id.clone(),
                    blob: replica.blob.clone(),
                    resource: replica.resource.clone(),
                    recorded_bytes: replica.size_bytes,
                    stored_bytes,
                })
            }
            Some(_) => {}
        }
    }
    missing.sort_by(|a, b| {
        (&a.resource, &a.blob, &a.replica).cmp(&(&b.resource, &b.blob, &b.replica))
    });
    size_mismatch.sort_by(|a, b| {
        (&a.resource, &a.blob, &a.replica).cmp(&(&b.resource, &b.blob, &b.replica))
    });

    let mut untracked = Vec::new();
    for (resource, payloads) in &listings {
        for (blob, size_bytes) in payloads {
            let explained = snapshot.replicas.iter().any(|replica| {
                &replica.resource == *resource
                    && &replica.blob == *blob
                    && replica.state != ReplicaState::Deleted
            });
            if !explained {
                untracked.push(UntrackedPayload {
                    resource: (*resource).clone(),
                    blob: (*blob).clone(),
                    size_bytes: *size_bytes,
                });
            }
        }
    }

    let mut unobserved: Vec<ResourceId> = snapshot
        .resources
        .iter()
        .map(|resource| &resource.id)
        .filter(|id| !listings.contains_key(*id))
        .cloned()
        .collect();
    unobserved.sort();

    Ok(ReconcileReport {
        missing,
        size_mismatch,
        untracked,
        unobserved,
    })
}

/// A copy the lifecycle has not committed to deletion.
fn recorded(replica: &Replica) -> bool {
    !matches!(
        replica.state,
        ReplicaState::Deleted | ReplicaState::DeletePending
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use storage_backend::StoredBlob;
    use storage_model::{
        AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
        ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
        StorageSnapshot, VerificationStatus,
    };

    use super::{ReconcileError, ResourceInventory, reconcile};

    fn resource(name: &str, site: &str) -> StorageResource {
        StorageResource {
            id: ResourceId(name.into()),
            class: StorageClass::Warm,
            health: ResourceHealth::Online,
            capacity_bytes: Some(1000),
            used_bytes: Some(0),
            domains: BTreeSet::from([FailureDomain {
                kind: FailureDomainKind::Site,
                value: site.into(),
            }]),
            capabilities: BTreeSet::new(),
        }
    }

    fn replica(name: &str, blob: &str, on: &str, size_bytes: u64) -> Replica {
        Replica {
            id: ReplicaId(name.into()),
            blob: BlobId(blob.into()),
            resource: ResourceId(on.into()),
            state: ReplicaState::Verified,
            verification: VerificationStatus::Verified,
            integrity: IntegrityStatus::Healthy,
            availability: AvailabilityStatus::Available,
            verified_at_unix: Some(1),
            last_existence_check_unix: Some(1),
            last_read_unix: None,
            last_write_unix: Some(1),
            size_bytes,
        }
    }

    fn snapshot() -> StorageSnapshot {
        StorageSnapshot {
            resources: vec![resource("one", "north"), resource("two", "south")],
            replicas: vec![
                replica("one:a", "blob-a", "one", 10),
                replica("two:a", "blob-a", "two", 10),
            ],
        }
    }

    fn stored(blob: &str, size_bytes: u64) -> StoredBlob {
        StoredBlob {
            blob: BlobId(blob.into()),
            size_bytes,
        }
    }

    fn inventory(resource: &str, payloads: Vec<StoredBlob>) -> ResourceInventory {
        ResourceInventory {
            resource: ResourceId(resource.into()),
            stored: payloads,
        }
    }

    /// What a healthy archive looks like: both resources list the one payload
    /// their recorded replica describes.
    fn listings() -> Vec<ResourceInventory> {
        vec![
            inventory("one", vec![stored("blob-a", 10)]),
            inventory("two", vec![stored("blob-a", 10)]),
        ]
    }

    #[test]
    fn a_snapshot_that_matches_its_listings_reconciles_clean() {
        let report = reconcile(&snapshot(), &listings()).unwrap();

        assert!(report.is_consistent());
        assert!(report.missing.is_empty());
        assert!(report.size_mismatch.is_empty());
        assert!(report.untracked.is_empty());
        assert!(report.unobserved.is_empty());
    }

    #[test]
    fn a_recorded_copy_its_resource_no_longer_lists_is_reported_missing() {
        let report = reconcile(
            &snapshot(),
            &[
                inventory("one", vec![stored("blob-a", 10)]),
                inventory("two", Vec::new()),
            ],
        )
        .unwrap();

        assert_eq!(report.missing.len(), 1);
        assert_eq!(report.missing[0].replica, ReplicaId("two:a".into()));
        assert_eq!(report.missing[0].blob, BlobId("blob-a".into()));
        assert_eq!(report.missing[0].resource, ResourceId("two".into()));
        assert!(!report.is_consistent());
    }

    #[test]
    fn a_resource_that_holds_nothing_is_not_the_same_as_one_not_listed() {
        let listed_empty = reconcile(
            &snapshot(),
            &[
                inventory("one", vec![stored("blob-a", 10)]),
                inventory("two", Vec::new()),
            ],
        )
        .unwrap();
        assert_eq!(
            listed_empty.missing.len(),
            1,
            "a resource that was listed and holds nothing has lost the copy"
        );
        assert!(listed_empty.unobserved.is_empty());

        let unlisted =
            reconcile(&snapshot(), &[inventory("one", vec![stored("blob-a", 10)])]).unwrap();
        assert_eq!(
            unlisted.unobserved,
            vec![ResourceId("two".into())],
            "a resource that was not read said nothing about its payloads"
        );
    }

    #[test]
    fn a_replica_on_an_unobserved_resource_is_neither_confirmed_nor_missing() {
        let report =
            reconcile(&snapshot(), &[inventory("one", vec![stored("blob-a", 10)])]).unwrap();

        assert!(
            report.missing.is_empty(),
            "nothing was read from two, so its copy cannot be called missing"
        );
        assert_eq!(report.unobserved, vec![ResourceId("two".into())]);
    }

    #[test]
    fn a_listed_payload_of_another_size_is_reported_with_both_sizes() {
        let report = reconcile(
            &snapshot(),
            &[
                inventory("one", vec![stored("blob-a", 10)]),
                inventory("two", vec![stored("blob-a", 7)]),
            ],
        )
        .unwrap();

        assert_eq!(
            report.size_mismatch,
            vec![super::SizeMismatch {
                replica: ReplicaId("two:a".into()),
                blob: BlobId("blob-a".into()),
                resource: ResourceId("two".into()),
                recorded_bytes: 10,
                stored_bytes: 7,
            }]
        );
        assert!(
            report.missing.is_empty(),
            "the payload is listed, so the copy is not reported missing as well"
        );
    }

    #[test]
    fn a_listed_payload_no_replica_accounts_for_is_reported_untracked() {
        let report = reconcile(
            &snapshot(),
            &[
                inventory("one", vec![stored("blob-a", 10)]),
                inventory("two", vec![stored("blob-a", 10), stored("blob-left", 4)]),
            ],
        )
        .unwrap();

        assert_eq!(
            report.untracked,
            vec![super::UntrackedPayload {
                resource: ResourceId("two".into()),
                blob: BlobId("blob-left".into()),
                size_bytes: 4,
            }]
        );
        assert!(!report.is_consistent());
    }

    #[test]
    fn a_copy_still_writing_is_reported_missing_while_it_has_no_payload() {
        let mut snapshot = snapshot();
        snapshot.replicas.push(replica("two:b", "blob-b", "two", 6));
        snapshot.replicas[2].state = ReplicaState::Writing;
        let report = reconcile(
            &snapshot,
            &[
                inventory("one", vec![stored("blob-a", 10)]),
                inventory("two", vec![stored("blob-a", 10)]),
            ],
        )
        .unwrap();

        assert_eq!(
            report.missing,
            vec![super::MissingPayload {
                replica: ReplicaId("two:b".into()),
                blob: BlobId("blob-b".into()),
                resource: ResourceId("two".into()),
            }]
        );
        assert!(report.untracked.is_empty());
    }

    #[test]
    fn a_deleted_copy_is_not_reported_missing_and_its_payload_is_not_untracked() {
        let mut snapshot = snapshot();
        snapshot.replicas.push(replica("two:b", "blob-b", "two", 6));
        snapshot.replicas[2].state = ReplicaState::Deleted;
        snapshot.replicas.push(replica("one:b", "blob-b", "one", 6));
        snapshot.replicas[3].state = ReplicaState::DeletePending;
        let report = reconcile(
            &snapshot,
            &[
                inventory("one", vec![stored("blob-a", 10), stored("blob-b", 6)]),
                inventory("two", vec![stored("blob-a", 10)]),
            ],
        )
        .unwrap();

        assert!(report.is_consistent());
        assert!(
            report.untracked.is_empty(),
            "a payload a DeletePending replica still explains is not untracked"
        );
    }

    #[test]
    fn an_inventory_naming_a_resource_the_snapshot_lacks_is_refused() {
        assert_eq!(
            reconcile(&snapshot(), &[inventory("three", Vec::new())]),
            Err(ReconcileError::UnknownResource(ResourceId("three".into())))
        );
    }

    #[test]
    fn the_same_resource_listed_twice_is_refused() {
        assert_eq!(
            reconcile(
                &snapshot(),
                &[
                    inventory("one", vec![stored("blob-a", 10)]),
                    inventory("one", Vec::new()),
                ]
            ),
            Err(ReconcileError::DuplicateResource(ResourceId("one".into())))
        );
    }

    #[test]
    fn the_report_does_not_depend_on_the_order_its_inputs_arrive_in() {
        let mut reordered = snapshot();
        reordered.replicas.reverse();

        let report = reconcile(&reordered, &[inventory("one", Vec::new())]).unwrap();
        assert_eq!(
            report.missing,
            vec![super::MissingPayload {
                replica: ReplicaId("one:a".into()),
                blob: BlobId("blob-a".into()),
                resource: ResourceId("one".into()),
            }]
        );
        assert_eq!(
            report.unobserved,
            vec![ResourceId("two".into())],
            "two was not listed, so it is unobserved"
        );

        let both = reconcile(
            &reordered,
            &[inventory("two", Vec::new()), inventory("one", Vec::new())],
        )
        .unwrap();
        let ids: Vec<_> = both.missing.iter().map(|found| &found.replica).collect();
        assert_eq!(
            ids,
            vec![&ReplicaId("one:a".into()), &ReplicaId("two:a".into())],
            "missing copies sort by resource, blob and replica id"
        );
    }

    #[test]
    fn an_empty_snapshot_with_no_records_has_nothing_untracked() {
        let empty = StorageSnapshot {
            resources: vec![resource("one", "north")],
            replicas: Vec::new(),
        };
        assert!(
            reconcile(&empty, &[inventory("one", Vec::new())])
                .unwrap()
                .is_consistent()
        );
        let stray = reconcile(&empty, &[inventory("one", vec![stored("blob-x", 3)])]).unwrap();
        assert_eq!(stray.untracked.len(), 1);
    }
}
