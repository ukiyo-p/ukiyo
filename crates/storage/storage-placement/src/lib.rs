//! Deterministic, advisory placement planning.
use std::collections::BTreeSet;

use storage_model::{FailureDomain, FailureDomainKind, ResourceId, StorageClass, StorageResource};
use storage_policy::{PolicyError, StoragePolicy, validate};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementRequest {
    pub blob_size_bytes: u64,
    pub existing_resource_ids: Vec<ResourceId>,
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

/// Plan where new replicas of one blob should go.
///
/// Selection is deterministic and greedy: eligible resources are ordered by id
/// and taken in turn, skipping any that would co-locate a replica inside a
/// failure domain the policy requires to stay separate. Neither the request's
/// target nor a scarce inventory can lower the policy's minimum. The plan is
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

    let mut eligible = Vec::new();
    let mut rejected = Vec::new();
    let mut represented = BTreeSet::new();
    for resource in resources {
        let exclusion = durability_rejection(policy, resource);
        let reason = if req.existing_resource_ids.contains(&resource.id) {
            // Existing replicas need no additional free space.
            if exclusion.is_none() {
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
    let to_place = required_replicas.saturating_sub(req.existing_resource_ids.len());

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

    let planned = req.existing_resource_ids.len() + selected.len();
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
        FailureDomain, FailureDomainKind, ResourceHealth, ResourceId, StorageClass, StorageResource,
    };
    use storage_policy::{PolicyError, StoragePolicy};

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
            existing_resource_ids: Vec::new(),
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
        req.existing_resource_ids = vec![ResourceId("ephemeral".into())];
        let resources = vec![ephemeral, online("one", "north")];

        let plan = plan(&policy(2), &req, &resources).unwrap();

        assert_eq!(selected(&plan), vec!["one"]);
        assert!(plan.deficits.is_empty());
        assert!(plan.satisfied);
    }

    #[test]
    fn existing_durable_replicas_occupy_their_failure_domain() {
        let mut req = request(3);
        req.existing_resource_ids = vec![ResourceId("one".into())];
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
        req.existing_resource_ids.push(existing.id.clone());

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
        req.existing_resource_ids.push(existing.id.clone());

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
