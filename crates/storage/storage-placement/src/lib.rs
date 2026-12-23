//! Deterministic, advisory placement planning.
use std::collections::BTreeSet;

use storage_model::{
    FailureDomain, FailureDomainKind, Replica, ResourceId, StorageClass, StorageResource,
};
use storage_policy::{PolicyError, StoragePolicy, validate};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementRequest {
    pub blob_size_bytes: u64,
    /// The blob's current replicas, with their observed state. A replica counts
    /// toward the requirement only when [`storage_policy::counts_toward_durability`]
    /// holds and its resource is durable and allowed, exactly as
    /// [`storage_policy::evaluate`] counts it.
    pub existing_replicas: Vec<Replica>,
    pub target_replica_count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementCandidate {
    pub resource: ResourceId,
    pub reason: String,
}

/// A configured requirement this plan could not meet.
///
/// Deficits are reported instead of relaxed: a plan that cannot honor the policy
/// stays unsatisfied and names what is missing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlacementDeficit {
    /// Fewer durable replicas could be planned than the policy requires.
    InsufficientReplicas { required: usize, planned: usize },
    /// No planned or existing replica represents a required failure-domain kind.
    UnrepresentedDomainKind(FailureDomainKind),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementPlan {
    pub selected: Vec<PlacementCandidate>,
    pub rejected: Vec<(ResourceId, String)>,
    pub deficits: Vec<PlacementDeficit>,
    pub satisfied: bool,
}

/// Shared by existing replicas and new placement candidates.
fn durability_rejection(
    policy: &StoragePolicy,
    resource: &StorageResource,
) -> Option<&'static str> {
    if !resource.eligible_for_durability() {
        Some(match resource.class {
            StorageClass::Ephemeral => "ephemeral resource excluded",
            _ => "resource not online",
        })
    } else if policy
        .allowed_classes
        .as_ref()
        .is_some_and(|classes| !classes.contains(&resource.class))
    {
        Some("class not allowed by policy")
    } else {
        None
    }
}

/// Why a resource cannot be selected next, given the domains already represented.
fn domain_conflict(
    policy: &StoragePolicy,
    resource: &StorageResource,
    represented: &BTreeSet<FailureDomain>,
) -> Option<String> {
    policy.required_domain_kinds.iter().find_map(|kind| {
        match resource.domains.iter().find(|domain| domain.kind == *kind) {
            // Missing domain data is not treated as diversity.
            None => Some(format!("missing required failure domain {kind:?}")),
            Some(declared) if represented.contains(declared) => Some(format!(
                "failure domain {kind:?}={} already represented",
                declared.value
            )),
            Some(_) => None,
        }
    })
}

/// The resources whose existing replica counts toward the policy.
///
/// One entry per distinct resource, so two copies on one resource are one
/// replica. A replica counts only when it is verified, healthy and available
/// ([`storage_policy::counts_toward_durability`]) on a resource the inventory lists as durable and
/// allowed by the policy: the rule [`storage_policy::evaluate`] counts verified
/// replicas by. Anything else (a corrupt, quarantined or unverified copy, one
/// on an ephemeral, draining or offline resource, on a class the policy
/// excludes, or on a resource the inventory no longer lists) must not reduce
/// what still has to be placed, or the plan would report a satisfied
/// requirement over a deficit the policy accounting shows.
fn counted_existing<'a>(
    policy: &StoragePolicy,
    req: &'a PlacementRequest,
    resources: &[StorageResource],
) -> BTreeSet<&'a ResourceId> {
    req.existing_replicas
        .iter()
        .filter(|replica| {
            storage_policy::counts_toward_durability(replica)
                && resources
                    .iter()
                    .find(|resource| resource.id == replica.resource)
                    .is_some_and(|resource| durability_rejection(policy, resource).is_none())
        })
        .map(|replica| &replica.resource)
        .collect()
}

/// Plan where new replicas of one blob should go.
///
/// Selection is deterministic and greedy: eligible resources are ordered by id
/// and taken in turn, skipping any that would co-locate a replica inside a
/// failure domain the policy requires to stay separate. Neither the request's
/// target nor a scarce inventory can lower the policy's minimum, and neither
/// can an existing replica that does not count toward durability. The plan is
/// advisory and must be revalidated against fresh replica facts before execution.
///
/// Each rejection reports the first applicable reason. Existing replicas take
/// precedence, followed by durability eligibility, allowed class and known
/// capacity. Only candidates that pass these checks reach domain selection,
/// where conflicts depend on the replicas already represented.
pub fn plan(
    policy: &StoragePolicy,
    req: &PlacementRequest,
    resources: &[StorageResource],
) -> Result<PlacementPlan, PolicyError> {
    validate(policy)?;

    let counted = counted_existing(policy, req, resources);
    let mut eligible = Vec::new();
    let mut rejected = Vec::new();
    let mut represented = BTreeSet::new();
    for resource in resources {
        let exclusion = durability_rejection(policy, resource);
        let reason = if req
            .existing_replicas
            .iter()
            .any(|replica| replica.resource == resource.id)
        {
            // Existing replicas need no additional free space.
            if counted.contains(&resource.id) {
                represented.extend(resource.domains.iter().cloned());
            }
            "already holds replica"
        } else if let Some(reason) = exclusion {
            reason
        } else if resource
            .free_bytes()
            .is_some_and(|free| free < req.blob_size_bytes)
        {
            "insufficient known capacity"
        } else {
            eligible.push(resource);
            continue;
        };
        rejected.push((resource.id.clone(), reason.into()));
    }
    eligible.sort_by(|a, b| a.id.0.cmp(&b.id.0));

    let required_replicas = req
        .target_replica_count
        .max(policy.minimum_verified_replicas);
    let to_place = required_replicas.saturating_sub(counted.len());

    let mut selected = Vec::new();
    for resource in eligible {
        if selected.len() == to_place {
            break;
        }
        match domain_conflict(policy, resource, &represented) {
            Some(reason) => rejected.push((resource.id.clone(), reason)),
            None => {
                represented.extend(resource.domains.iter().cloned());
                selected.push(PlacementCandidate {
                    resource: resource.id.clone(),
                    reason: "eligible; honors replica-count and domain-separation requirements"
                        .into(),
                });
            }
        }
    }

    let planned = counted.len() + selected.len();
    let mut deficits = Vec::new();
    if planned < required_replicas {
        deficits.push(PlacementDeficit::InsufficientReplicas {
            required: required_replicas,
            planned,
        });
    }
    for kind in &policy.required_domain_kinds {
        if !represented.iter().any(|domain| &domain.kind == kind) {
            deficits.push(PlacementDeficit::UnrepresentedDomainKind(kind.clone()));
        }
    }

    Ok(PlacementPlan {
        satisfied: deficits.is_empty(),
        rejected,
        selected,
        deficits,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use storage_model::{
        AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
        ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
        StorageSnapshot, VerificationStatus,
    };
    use storage_policy::{PolicyError, PolicyStatus, StoragePolicy, evaluate};

    use super::{PlacementDeficit, PlacementPlan, PlacementRequest, plan};

    fn online(id: &str, site: &str) -> StorageResource {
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

    fn policy(minimum_verified_replicas: usize) -> StoragePolicy {
        StoragePolicy {
            minimum_verified_replicas,
            required_domain_kinds: vec![FailureDomainKind::Site],
            allowed_classes: None,
        }
    }

    fn request(target_replica_count: usize) -> PlacementRequest {
        PlacementRequest {
            blob_size_bytes: 1,
            existing_replicas: Vec::new(),
            target_replica_count,
        }
    }

    fn selected(plan: &PlacementPlan) -> Vec<String> {
        plan.selected
            .iter()
            .map(|candidate| candidate.resource.0.clone())
            .collect()
    }

    fn rejected<'a>(plan: &'a PlacementPlan, id: &str) -> Option<&'a str> {
        plan.rejected
            .iter()
            .find(|(resource, _)| resource.0 == id)
            .map(|(_, reason)| reason.as_str())
    }

    fn replica_on(id: &str) -> Replica {
        Replica {
            id: ReplicaId(format!("replica-{id}")),
            blob: BlobId("blob".into()),
            resource: ResourceId(id.into()),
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

    fn replicas_on(ids: &[&str]) -> Vec<Replica> {
        ids.iter().map(|id| replica_on(id)).collect()
    }

    /// The snapshot a plan produces once every copy it adds is verified; the
    /// existing replicas are kept exactly as the request reported them.
    fn after_execution(
        req: &PlacementRequest,
        resources: &[StorageResource],
        plan: &PlacementPlan,
    ) -> StorageSnapshot {
        let mut replicas = req.existing_replicas.clone();
        replicas.extend(
            plan.selected
                .iter()
                .map(|candidate| replica_on(&candidate.resource.0)),
        );
        StorageSnapshot {
            resources: resources.to_vec(),
            replicas,
        }
    }

    #[test]
    fn sufficient_resources_are_selected_in_stable_order() {
        let resources = vec![
            online("three", "east"),
            online("one", "north"),
            online("two", "south"),
        ];

        let plan = plan(&policy(2), &request(2), &resources).unwrap();

        assert_eq!(selected(&plan), vec!["one", "three"]);
        assert!(plan.deficits.is_empty());
        assert!(plan.satisfied);
    }

    #[test]
    fn insufficient_resources_report_a_deficit_instead_of_relaxing_the_policy() {
        let resources = vec![online("one", "north")];

        let plan = plan(&policy(2), &request(2), &resources).unwrap();

        assert_eq!(selected(&plan), vec!["one"]);
        assert_eq!(
            plan.deficits,
            vec![PlacementDeficit::InsufficientReplicas {
                required: 2,
                planned: 1
            }]
        );
        assert!(!plan.satisfied);
    }

    #[test]
    fn candidates_inside_an_already_represented_domain_are_rejected() {
        let resources = vec![
            online("one", "north"),
            online("two", "north"),
            online("three", "north"),
        ];

        let plan = plan(&policy(2), &request(2), &resources).unwrap();

        assert_eq!(selected(&plan), vec!["one"]);
        assert_eq!(
            rejected(&plan, "two"),
            Some("failure domain Site=north already represented")
        );
        assert_eq!(
            plan.deficits,
            vec![PlacementDeficit::InsufficientReplicas {
                required: 2,
                planned: 1
            }]
        );
        assert!(!plan.satisfied);
    }

    #[test]
    fn ephemeral_resources_are_excluded_from_durability_assignments() {
        let mut ephemeral = online("ephemeral", "south");
        ephemeral.class = StorageClass::Ephemeral;
        let resources = vec![online("one", "north"), ephemeral];

        let plan = plan(&policy(2), &request(2), &resources).unwrap();

        assert_eq!(selected(&plan), vec!["one"]);
        assert_eq!(
            rejected(&plan, "ephemeral"),
            Some("ephemeral resource excluded")
        );
        assert_eq!(
            plan.deficits,
            vec![PlacementDeficit::InsufficientReplicas {
                required: 2,
                planned: 1
            }]
        );
    }

    #[test]
    fn replicas_on_ephemeral_resources_do_not_represent_a_required_domain() {
        let mut ephemeral = online("ephemeral", "north");
        ephemeral.class = StorageClass::Ephemeral;
        let mut req = request(2);
        req.existing_replicas = replicas_on(&["ephemeral"]);
        let resources = vec![ephemeral, online("one", "north")];

        let plan = plan(&policy(2), &req, &resources).unwrap();

        assert_eq!(selected(&plan), vec!["one"]);
        assert_eq!(
            plan.deficits,
            vec![PlacementDeficit::InsufficientReplicas {
                required: 2,
                planned: 1
            }],
            "an ephemeral copy is not a durable replica, so the second is still owed"
        );
        assert!(!plan.satisfied);
    }

    #[test]
    fn an_existing_replica_on_a_draining_resource_is_replaced_not_counted() {
        let mut draining = online("draining", "north");
        draining.health = ResourceHealth::Draining;
        let mut req = request(2);
        req.existing_replicas = replicas_on(&["draining"]);
        let resources = vec![draining, online("two", "south"), online("three", "east")];

        let plan = plan(&policy(2), &req, &resources).unwrap();

        assert_eq!(selected(&plan), vec!["three", "two"]);
        assert_eq!(rejected(&plan, "draining"), Some("already holds replica"));
        assert!(plan.deficits.is_empty());
        assert!(plan.satisfied);
    }

    #[test]
    fn an_existing_replica_on_an_excluded_class_does_not_count() {
        let mut cold_only = policy(1);
        cold_only.allowed_classes = Some(vec![StorageClass::Cold]);
        let mut cold = online("cold", "south");
        cold.class = StorageClass::Cold;
        let mut req = request(1);
        req.existing_replicas = replicas_on(&["warm"]);

        let plan = plan(&cold_only, &req, &[online("warm", "north"), cold]).unwrap();

        assert_eq!(selected(&plan), vec!["cold"]);
        assert_eq!(rejected(&plan, "warm"), Some("already holds replica"));
        assert!(plan.satisfied);
    }

    #[test]
    fn an_existing_replica_the_inventory_no_longer_lists_does_not_count() {
        let mut req = request(2);
        req.existing_replicas = replicas_on(&["gone"]);

        let plan = plan(&policy(2), &req, &[online("one", "north")]).unwrap();

        assert_eq!(selected(&plan), vec!["one"]);
        assert_eq!(
            plan.deficits,
            vec![PlacementDeficit::InsufficientReplicas {
                required: 2,
                planned: 1
            }]
        );
        assert!(!plan.satisfied);
    }

    #[test]
    fn the_same_resource_listed_twice_counts_as_one_replica() {
        let mut req = request(2);
        req.existing_replicas = replicas_on(&["one", "one"]);
        let resources = vec![online("one", "north"), online("two", "south")];

        let plan = plan(&policy(2), &req, &resources).unwrap();

        assert_eq!(selected(&plan), vec!["two"]);
        assert!(plan.deficits.is_empty());
        assert!(plan.satisfied);
    }

    /// A replica on the online resource `bad`, damaged by `damage`, plus one
    /// online spare: the plan must still owe a second verified copy.
    fn assert_damaged_replica_is_not_counted(damage: impl FnOnce(&mut Replica)) {
        let mut damaged = replica_on("bad");
        damage(&mut damaged);
        let mut req = request(2);
        req.existing_replicas = vec![damaged];
        let resources = vec![online("bad", "north"), online("one", "south")];

        let plan = plan(&policy(2), &req, &resources).unwrap();
        let report = evaluate(&policy(2), &after_execution(&req, &resources, &plan)).unwrap();

        assert_eq!(selected(&plan), vec!["one"]);
        assert_eq!(
            plan.deficits,
            vec![PlacementDeficit::InsufficientReplicas {
                required: 2,
                planned: 1
            }]
        );
        assert!(!plan.satisfied);
        assert_eq!(
            plan.satisfied,
            report.status == PolicyStatus::Compliant,
            "placement and policy accounting disagree"
        );
    }

    #[test]
    fn a_corrupt_replica_does_not_count() {
        assert_damaged_replica_is_not_counted(|replica| {
            replica.integrity = IntegrityStatus::Corrupt;
        });
    }

    #[test]
    fn a_quarantined_replica_does_not_count() {
        assert_damaged_replica_is_not_counted(|replica| {
            replica.state = ReplicaState::Quarantined;
        });
    }

    #[test]
    fn an_unverified_replica_does_not_count() {
        assert_damaged_replica_is_not_counted(|replica| {
            replica.state = ReplicaState::Verifying;
            replica.verification = VerificationStatus::Pending;
        });
    }

    #[test]
    fn an_unavailable_replica_does_not_count() {
        assert_damaged_replica_is_not_counted(|replica| {
            replica.availability = AvailabilityStatus::Unavailable;
        });
    }

    #[test]
    fn a_non_counting_replica_does_not_occupy_its_failure_domain() {
        let mut req = request(2);
        let mut corrupt = replica_on("bad");
        corrupt.integrity = IntegrityStatus::Corrupt;
        req.existing_replicas = vec![corrupt];
        let resources = vec![online("bad", "north"), online("one", "north")];

        let plan = plan(&policy(2), &req, &resources).unwrap();

        assert_eq!(selected(&plan), vec!["one"]);
    }

    #[test]
    fn a_plan_and_the_policy_accounting_agree_on_durability() {
        let mut cache = online("cache", "north");
        cache.class = StorageClass::Ephemeral;
        let mut req = request(2);
        req.existing_replicas = replicas_on(&["cache"]);
        let resources = vec![cache, online("one", "north")];

        let plan = plan(&policy(2), &req, &resources).unwrap();
        let report = evaluate(&policy(2), &after_execution(&req, &resources, &plan)).unwrap();

        assert_eq!(
            plan.satisfied,
            report.status == PolicyStatus::Compliant,
            "placement reported satisfied={} while the policy counted {} of 2 verified replicas",
            plan.satisfied,
            report.verified_replica_count
        );
        assert!(!plan.satisfied);
    }

    #[test]
    fn existing_durable_replicas_occupy_their_failure_domain() {
        let mut req = request(3);
        req.existing_replicas = replicas_on(&["one"]);
        let resources = vec![
            online("one", "north"),
            online("two", "north"),
            online("three", "south"),
        ];

        let plan = plan(&policy(3), &req, &resources).unwrap();

        assert_eq!(selected(&plan), vec!["three"]);
        assert_eq!(rejected(&plan, "one"), Some("already holds replica"));
        assert_eq!(
            rejected(&plan, "two"),
            Some("failure domain Site=north already represented")
        );
        assert_eq!(
            plan.deficits,
            vec![PlacementDeficit::InsufficientReplicas {
                required: 3,
                planned: 2
            }]
        );
    }

    #[test]
    fn policy_allowed_classes_are_enforced() {
        let mut cold_only = policy(1);
        cold_only.allowed_classes = Some(vec![StorageClass::Cold]);
        let mut cold = online("cold", "north");
        cold.class = StorageClass::Cold;
        let resources = vec![online("warm", "south"), cold];

        let plan = plan(&cold_only, &request(1), &resources).unwrap();

        assert_eq!(selected(&plan), vec!["cold"]);
        assert_eq!(rejected(&plan, "warm"), Some("class not allowed by policy"));
        assert!(plan.satisfied);
    }

    #[test]
    fn missing_domain_data_is_not_treated_as_diversity() {
        let mut undeclared = online("undeclared", "north");
        undeclared.domains = BTreeSet::new();
        let resources = vec![undeclared];

        let plan = plan(&policy(1), &request(1), &resources).unwrap();

        assert!(plan.selected.is_empty());
        assert_eq!(
            rejected(&plan, "undeclared"),
            Some("missing required failure domain Site")
        );
        assert_eq!(
            plan.deficits,
            vec![
                PlacementDeficit::InsufficientReplicas {
                    required: 1,
                    planned: 0
                },
                PlacementDeficit::UnrepresentedDomainKind(FailureDomainKind::Site)
            ]
        );
    }

    #[test]
    fn a_lower_request_target_does_not_relax_the_policy_minimum() {
        let resources = vec![
            online("one", "north"),
            online("two", "south"),
            online("three", "east"),
        ];

        let plan = plan(&policy(3), &request(1), &resources).unwrap();

        assert_eq!(selected(&plan), vec!["one", "three", "two"]);
        assert!(plan.satisfied);
    }

    #[test]
    fn unhealthy_and_over_capacity_resources_are_rejected() {
        let mut offline = online("offline", "north");
        offline.health = ResourceHealth::Offline;
        let mut full = online("full", "south");
        full.used_bytes = Some(100);
        let mut req = request(1);
        req.blob_size_bytes = 10;
        let resources = vec![offline, full, online("one", "east")];

        let plan = plan(&policy(1), &req, &resources).unwrap();

        assert_eq!(selected(&plan), vec!["one"]);
        assert_eq!(rejected(&plan, "offline"), Some("resource not online"));
        assert_eq!(rejected(&plan, "full"), Some("insufficient known capacity"));
        assert!(plan.satisfied);
    }

    #[test]
    fn degraded_resources_neither_occupy_domains_nor_accept_new_replicas() {
        let mut existing = online("existing", "north");
        existing.health = ResourceHealth::Degraded;
        let mut candidate = online("candidate", "south");
        candidate.health = ResourceHealth::Degraded;
        let mut req = request(2);
        req.existing_replicas.push(replica_on(&existing.id.0));

        let plan = plan(
            &policy(2),
            &req,
            &[existing, candidate, online("new", "north")],
        )
        .unwrap();

        assert_eq!(rejected(&plan, "existing"), Some("already holds replica"));
        assert_eq!(rejected(&plan, "candidate"), Some("resource not online"));
        assert_eq!(selected(&plan), vec!["new"]);
    }

    #[test]
    fn capacity_precedes_domain_conflicts_only_for_new_replicas() {
        let mut existing = online("existing", "north");
        existing.used_bytes = Some(100);
        let mut full = online("full", "north");
        full.used_bytes = Some(100);
        let mut req = request(2);
        req.existing_replicas.push(replica_on(&existing.id.0));

        let plan = plan(&policy(2), &req, &[existing, full, online("free", "north")]).unwrap();

        assert_eq!(rejected(&plan, "existing"), Some("already holds replica"));
        assert_eq!(rejected(&plan, "full"), Some("insufficient known capacity"));
        assert_eq!(
            rejected(&plan, "free"),
            Some("failure domain Site=north already represented")
        );
        assert!(plan.selected.is_empty());
    }

    #[test]
    fn an_invalid_policy_is_rejected_before_planning() {
        let mut invalid = policy(1);
        invalid.required_domain_kinds.push(FailureDomainKind::Site);

        assert_eq!(
            plan(&invalid, &request(1), &[]).unwrap_err(),
            PolicyError::DuplicateRequiredDomainKind(FailureDomainKind::Site)
        );
    }
}
