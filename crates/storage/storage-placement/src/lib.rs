//! Deterministic, advisory placement planning.
use storage_model::{ResourceHealth, ResourceId, StorageClass, StorageResource};
use storage_policy::StoragePolicy;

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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementPlan {
    pub selected: Vec<PlacementCandidate>,
    pub rejected: Vec<(ResourceId, String)>,
    pub satisfied: bool,
}

pub fn plan(
    _policy: &StoragePolicy,
    req: &PlacementRequest,
    resources: &[StorageResource],
) -> PlacementPlan {
    let mut candidates = Vec::new();
    let mut rejected = Vec::new();
    for resource in resources {
        let reason = if req.existing_resource_ids.contains(&resource.id) {
            Some("already holds replica")
        } else if resource.class == StorageClass::Ephemeral {
            Some("ephemeral resource excluded")
        } else if resource.health != ResourceHealth::Online {
            Some("resource not online")
        } else if resource
            .free_bytes()
            .is_some_and(|free| free < req.blob_size_bytes)
        {
            Some("insufficient known capacity")
        } else {
            None
        };
        if let Some(reason) = reason {
            rejected.push((resource.id.clone(), reason.into()));
        } else {
            candidates.push(PlacementCandidate {
                resource: resource.id.clone(),
                reason: "eligible; domain constraints not yet optimized".into(),
            });
        }
    }
    candidates.sort_by(|a, b| a.resource.0.cmp(&b.resource.0));
    let take = req
        .target_replica_count
        .saturating_sub(req.existing_resource_ids.len());
    let selected = candidates.into_iter().take(take).collect::<Vec<_>>();
    PlacementPlan {
        satisfied: selected.len() >= take,
        rejected,
        selected,
    }
}
