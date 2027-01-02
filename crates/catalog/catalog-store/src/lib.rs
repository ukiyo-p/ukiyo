//! The archive catalog's persistence boundary.
//!
//! One trait, [`CatalogStore`], owns durable catalog state for the entities defined
//! in `archive_core`. Two implementations must satisfy it — an in-memory one for
//! tests and local runs (`catalog_contract::reference`) and PostgreSQL for
//! deployments — and both are checked by the same rules in `catalog_contract`.
//!
//! The boundary deliberately speaks only in identifiers, enums and clock values,
//! which is what keeps a catalog row safe to persist, replicate and log:
//! - Content is named by [`storage_model::BlobId`] inside [`ObjectEntry`] and never
//!   inlined, so no call in this trait can carry plaintext media.
//! - Key material belongs to the crypto side (#17, #39) and is absent from the
//!   domain types, so no call can carry a key.
//! - Membership is recorded as an append-only [`MembershipEvent`] log and read back
//!   by replaying it ([`replay_membership`], [`latest_membership`]), so there is no
//!   mutable "who is in this family" row that could drift from its own history.
//!
//! Rules that both backends must enforce live here as functions — see
//! [`validate_membership_record`] and [`reachable_objects`] — so an adapter cannot
//! quietly define its own meaning for "immutable" or "can this user see it".
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use archive_core::{
    Album, AlbumId, Device, Family, FamilyId, Membership, MembershipChange, MembershipEvent,
    MembershipEventId, MembershipId, ObjectEntry, ObjectId, OwnerContext, User, UserId, Vault,
    VaultId,
};

/// Why a catalog operation could not be completed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CatalogError {
    /// A record of this identity is already stored, with the same content it was
    /// offered again. Writes are create-only, so a replay is reported rather
    /// than silently absorbed.
    AlreadyExists {
        /// Which catalog record was offered twice.
        table: &'static str,
        /// The identity that is already taken.
        id: String,
    },
    /// The record points at a catalog entity that is not stored.
    MissingReference {
        /// The record being written.
        table: &'static str,
        /// Which reference could not be resolved.
        reference: &'static str,
        /// The identity that is absent.
        id: String,
    },
    /// The write would change an object identity that is already written. A
    /// re-encryption or a re-file produces a new entry, never a rewrite
    /// (`docs/architecture/data-model.md`, "immutable encrypted object
    /// identities").
    IdentityImmutable {
        /// The object whose stored entry must not change.
        id: ObjectId,
    },
    /// A membership record was offered that its own event log does not justify.
    InconsistentHistory {
        /// The membership that was refused.
        membership: MembershipId,
        /// What the log is missing or contradicts.
        reason: &'static str,
    },
    /// A membership append carried no events, so there is no record to write.
    EmptyEventBatch,
    /// The backend has no schema to write to: its migrations have not been applied.
    NotMigrated,
    /// The backend could not answer, or stored something this crate cannot read.
    Backend {
        /// The backend's own description of the failure.
        reason: String,
    },
}

impl fmt::Display for CatalogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists { table, id } => {
                write!(formatter, "catalog {table} {id} is already stored")
            }
            Self::MissingReference {
                table,
                reference,
                id,
            } => write!(
                formatter,
                "catalog {table} references {reference} {id}, which is not stored"
            ),
            Self::IdentityImmutable { id } => {
                write!(formatter, "catalog object {id} is immutable once written")
            }
            Self::InconsistentHistory { membership, reason } => write!(
                formatter,
                "catalog membership {membership} was refused: {reason}"
            ),
            Self::EmptyEventBatch => {
                write!(formatter, "no membership events were offered to append")
            }
            Self::NotMigrated => write!(
                formatter,
                "the catalog database has no applied migrations — run catalog_migrate apply"
            ),
            Self::Backend { reason } => write!(formatter, "catalog backend: {reason}"),
        }
    }
}

impl std::error::Error for CatalogError {}

/// Durable catalog state: write the entities `archive_core` defines, read them back.
///
/// Every write is create-only. A backend must refuse a reference to an entity it
/// has never stored, refuse to change an [`ObjectEntry`] already written, and
/// refuse a [`Membership`] that its own events do not describe.
pub trait CatalogStore {
    /// Store one account identity.
    fn insert_user(&mut self, user: &User) -> Result<(), CatalogError>;

    /// Store one device, which must name a stored user.
    fn insert_device(&mut self, device: &Device) -> Result<(), CatalogError>;

    /// Store one family.
    fn insert_family(&mut self, family: &Family) -> Result<(), CatalogError>;

    /// Store one personal vault, which must name a stored owner.
    fn insert_vault(&mut self, vault: &Vault) -> Result<(), CatalogError>;

    /// Store one album, whose owner context must already be stored.
    fn insert_album(&mut self, album: &Album) -> Result<(), CatalogError>;

    /// Append one archived object entry. Re-offering an identity with different
    /// content fails with [`CatalogError::IdentityImmutable`]; re-offering the
    /// identical entry fails with [`CatalogError::AlreadyExists`].
    fn insert_object(&mut self, entry: &ObjectEntry) -> Result<(), CatalogError>;

    /// Append the events that record a membership change and return the record
    /// they now project to.
    ///
    /// A backend validates the log it would hold afterwards, not just the events
    /// in hand (see [`validate_appended_log`]), so a batch that would leave a
    /// membership with no opening grant, or a change after a revocation, is
    /// refused and nothing is written.
    fn append_membership_events(
        &mut self,
        events: &[MembershipEvent],
    ) -> Result<Membership, CatalogError>;

    /// The stored account, if any.
    fn user(&self, id: &UserId) -> Result<Option<User>, CatalogError>;

    /// The stored album, if any.
    fn album(&self, id: &AlbumId) -> Result<Option<Album>, CatalogError>;

    /// The stored object entry, if any.
    fn object(&self, id: &ObjectId) -> Result<Option<ObjectEntry>, CatalogError>;

    /// Every object in one album, in ascending object identity order.
    fn album_objects(&self, album: &AlbumId) -> Result<Vec<ObjectEntry>, CatalogError>;

    /// The personal vaults one user owns, in ascending identity order.
    fn vaults_of(&self, user: &UserId) -> Result<Vec<VaultId>, CatalogError>;

    /// The albums held in one owner context, in ascending identity order.
    fn albums_in(&self, owner: &OwnerContext) -> Result<Vec<AlbumId>, CatalogError>;

    /// Every event recorded about one user as a member, ordered by when it took
    /// effect and then by event identity.
    fn events_for_member(&self, user: &UserId) -> Result<Vec<MembershipEvent>, CatalogError>;

    /// Every event recorded in one family, in the same order as
    /// [`CatalogStore::events_for_member`].
    fn events_for_family(&self, family: &FamilyId) -> Result<Vec<MembershipEvent>, CatalogError>;

    /// Enumerate the catalog in ascending object identity order, resuming after
    /// `after`. Ordering by an immutable identity is what makes a page stable:
    /// writing more entries can never move or repeat an entry already returned,
    /// which is what the inventory export in #16 pages over.
    fn enumerate_objects(
        &self,
        after: Option<&ObjectId>,
        limit: usize,
    ) -> Result<Vec<ObjectEntry>, CatalogError>;
}

fn identity<T: fmt::Display>(id: &T) -> String {
    id.to_string()
}

fn sorted_events(events: &[MembershipEvent]) -> Vec<MembershipEvent> {
    let mut sorted = events.to_vec();
    sorted.sort_by(|first, second| {
        first
            .at_unix
            .cmp(&second.at_unix)
            .then_with(|| first.id.cmp(&second.id))
    });
    sorted
}

/// Rebuild a membership by replaying the events that describe it.
///
/// Returns `None` when the log does not form one legal record: no opening grant,
/// a grant after the first entry, an event for another membership, or a change
/// the domain refuses (a role change or revocation of a removed member).
pub fn replay_membership(events: &[MembershipEvent]) -> Option<Membership> {
    let ordered = sorted_events(events);
    let opening = ordered.first()?;
    let MembershipChange::Granted { role } = opening.change.clone() else {
        return None;
    };
    let (mut membership, _) = Membership::grant(
        opening.membership.clone(),
        opening.id.clone(),
        opening.user.clone(),
        opening.family.clone(),
        role,
        &opening.actor,
        opening.at_unix,
    );
    for event in ordered.iter().skip(1) {
        if event.membership != *membership.id()
            || event.user != *membership.user()
            || event.family != *membership.family()
        {
            return None;
        }
        match event.change.clone() {
            MembershipChange::RoleChanged { to, .. } => {
                membership
                    .change_role(event.id.clone(), to, &event.actor, event.at_unix)
                    .ok()?;
            }
            MembershipChange::Revoked { .. } => {
                membership
                    .revoke(event.id.clone(), &event.actor, event.at_unix)
                    .ok()?;
            }
            MembershipChange::Granted { .. } => return None,
        }
    }
    Some(membership)
}

/// The standing a user currently holds in a family, taking the most recently
/// written membership record. Returns `None` when no legal record exists.
///
/// A family can hold more than one record for the same pair — a revoked
/// membership stays for accounting, and a later grant starts a new one — so the
/// records are grouped by identity and the newest one wins.
pub fn latest_membership(events: &[MembershipEvent]) -> Option<Membership> {
    let mut groups: BTreeMap<MembershipId, Vec<MembershipEvent>> = BTreeMap::new();
    for event in events {
        groups
            .entry(event.membership.clone())
            .or_default()
            .push(event.clone());
    }
    let (_, group) = groups.into_iter().max_by_key(|(_, group)| {
        group
            .iter()
            .map(|event| (event.at_unix, event.id.clone()))
            .max()
    })?;
    replay_membership(&group)
}

/// Check a membership record against the events offered for it, the way every
/// backend must before appending them.
///
/// The record is only stored because its log justifies it: a backend that
/// accepted a `Membership` its events do not replay to would hold a state no
/// history produced.
pub fn validate_membership_record(
    membership: &Membership,
    events: &[MembershipEvent],
) -> Result<(), CatalogError> {
    let refused = |reason| CatalogError::InconsistentHistory {
        membership: membership.id().clone(),
        reason,
    };
    if events.is_empty() {
        return Err(refused(
            "a membership record must carry the event that created it",
        ));
    }
    if events
        .iter()
        .any(|event| event.membership != *membership.id())
    {
        return Err(refused("an event belongs to a different membership record"));
    }
    let mut ids: Vec<&MembershipEvent> = events.iter().collect();
    ids.sort_by(|first, second| first.id.cmp(&second.id));
    if ids.windows(2).any(|pair| pair[0].id == pair[1].id) {
        return Err(refused("two events share an identity"));
    }
    let replayed = replay_membership(events)
        .ok_or_else(|| refused("the event log does not replay to one legal membership record"))?;
    if replayed != *membership {
        return Err(refused(
            "the record does not match the history its events describe",
        ));
    }
    Ok(())
}

/// The record a membership's log projects to once `incoming` is appended to
/// `stored`, refusing the append when the joined log is not one legal record.
///
/// The whole log is checked, not only the batch in hand, so a backend cannot be
/// walked into an illegal state one legal-looking append at a time: a change
/// with no opening grant, a second grant over a live record, or any change after
/// a revocation all fail here before a byte is written.
pub fn validate_appended_log(
    stored: &[MembershipEvent],
    incoming: &[MembershipEvent],
) -> Result<Membership, CatalogError> {
    let first = incoming.first().ok_or(CatalogError::EmptyEventBatch)?;
    let refused = |reason| CatalogError::InconsistentHistory {
        membership: first.membership.clone(),
        reason,
    };
    if incoming.iter().any(|event| {
        event.membership != first.membership
            || event.user != first.user
            || event.family != first.family
    }) {
        return Err(refused(
            "a batch must describe exactly one membership record",
        ));
    }
    let mut seen: BTreeSet<&MembershipEventId> = BTreeSet::new();
    for event in incoming {
        let already_written =
            !seen.insert(&event.id) || stored.iter().any(|held| held.id == event.id);
        if already_written {
            return Err(CatalogError::AlreadyExists {
                table: "membership_event",
                id: identity(&event.id),
            });
        }
    }
    let mut joined = stored.to_vec();
    joined.extend_from_slice(incoming);
    replay_membership(&joined)
        .ok_or_else(|| refused("the event log does not replay to one legal membership record"))
}

/// Every membership this user currently holds, one per family, newest record
/// winning.
pub fn memberships_of<S: CatalogStore + ?Sized>(
    store: &S,
    user: &UserId,
) -> Result<Vec<Membership>, CatalogError> {
    let mut by_family: BTreeMap<FamilyId, Vec<MembershipEvent>> = BTreeMap::new();
    for event in store.events_for_member(user)? {
        by_family
            .entry(event.family.clone())
            .or_default()
            .push(event);
    }
    by_family
        .values()
        .filter_map(|events| latest_membership(events))
        .map(Ok)
        .collect()
}

/// Whether this user is currently a member of this family.
pub fn is_member_of<S: CatalogStore + ?Sized>(
    store: &S,
    user: &UserId,
    family: &FamilyId,
) -> Result<bool, CatalogError> {
    let events: Vec<MembershipEvent> = store
        .events_for_member(user)?
        .into_iter()
        .filter(|event| event.family == *family)
        .collect();
    Ok(latest_membership(&events).is_some_and(|member| member.is_active()))
}

/// The objects one user may reach: everything in their own vaults' albums, plus
/// everything in the albums of families they are currently a member of.
///
/// Both backends derive visibility from this one definition, in ascending object
/// identity order with no repeats, so an album reachable two ways is listed once.
pub fn reachable_objects<S: CatalogStore + ?Sized>(
    store: &S,
    user: &UserId,
) -> Result<Vec<ObjectEntry>, CatalogError> {
    let mut albums: Vec<AlbumId> = Vec::new();
    for vault in store.vaults_of(user)? {
        albums.extend(store.albums_in(&OwnerContext::Personal(vault))?);
    }
    for membership in memberships_of(store, user)? {
        if membership.is_active() {
            albums.extend(store.albums_in(&OwnerContext::Shared(membership.family().clone()))?);
        }
    }
    albums.sort();
    albums.dedup();
    let mut objects: Vec<ObjectEntry> = Vec::new();
    for album in albums {
        objects.extend(store.album_objects(&album)?);
    }
    objects.sort_by(|first, second| first.id.cmp(&second.id));
    objects.dedup_by(|first, second| first.id == second.id);
    Ok(objects)
}

#[cfg(test)]
mod tests {
    use super::{CatalogError, latest_membership, replay_membership, validate_membership_record};
    use archive_core::{
        FamilyId, Membership, MembershipEvent, MembershipEventId, MembershipId, MembershipRole,
        MembershipState, UserId,
    };

    fn user(tag: &str) -> UserId {
        UserId::new(tag).expect("test user id")
    }

    fn family(tag: &str) -> FamilyId {
        FamilyId::new(tag).expect("test family id")
    }

    fn record(tag: &str) -> MembershipId {
        MembershipId::new(tag).expect("test membership id")
    }

    fn event_of(tag: &str) -> MembershipEventId {
        MembershipEventId::new(tag).expect("test event id")
    }

    fn grant(member: &str, at_unix: u64) -> (Membership, MembershipEvent) {
        Membership::grant(
            record("m1"),
            event_of("e-grant"),
            user(member),
            family("kin"),
            MembershipRole::Member,
            &user("alice"),
            at_unix,
        )
    }

    #[test]
    fn a_grant_alone_replays_to_the_record_it_created() {
        let (membership, granted) = grant("bob", 1_700_000_000);
        assert_eq!(
            replay_membership(&[granted.clone()]),
            Some(membership.clone())
        );
        assert_eq!(validate_membership_record(&membership, &[granted]), Ok(()));
    }

    #[test]
    fn events_replay_whatever_order_they_arrive_in() {
        let (mut membership, granted) = grant("bob", 1_700_000_000);
        let promoted = membership
            .change_role(
                event_of("e-promote"),
                MembershipRole::Owner,
                &user("alice"),
                1_700_000_060,
            )
            .expect("promotion is legal");
        assert_eq!(
            replay_membership(&[promoted.clone(), granted.clone()]),
            Some(membership.clone())
        );
        assert_eq!(
            replay_membership(&[granted, promoted]),
            Some(membership.clone())
        );
        assert_eq!(membership.role(), &MembershipRole::Owner);
    }

    #[test]
    fn a_log_that_outgrew_the_record_is_refused() {
        let (mut membership, granted) = grant("bob", 1_700_000_000);
        let promoted = membership
            .change_role(
                event_of("e-promote"),
                MembershipRole::Owner,
                &user("alice"),
                1_700_000_060,
            )
            .expect("promotion is legal");
        let unadvanced = Membership::grant(
            record("m1"),
            event_of("e-grant"),
            user("bob"),
            family("kin"),
            MembershipRole::Member,
            &user("alice"),
            1_700_000_000,
        )
        .0;
        assert_eq!(
            validate_membership_record(&unadvanced, &[granted.clone(), promoted.clone()]),
            Err(CatalogError::InconsistentHistory {
                membership: record("m1"),
                reason: "the record does not match the history its events describe"
            }),
            "a record behind its own log is refused, not stored"
        );
        assert_eq!(
            validate_membership_record(&membership, &[granted.clone(), promoted.clone()]),
            Ok(())
        );
    }

    #[test]
    fn a_log_that_never_grants_describes_no_membership() {
        let promoted = MembershipEvent {
            id: event_of("e-promote"),
            change: archive_core::MembershipChange::RoleChanged {
                from: MembershipRole::Member,
                to: MembershipRole::Owner,
            },
            at_unix: 1_700_000_060,
            ..Membership::grant(
                record("m1"),
                event_of("e-grant"),
                user("bob"),
                family("kin"),
                MembershipRole::Member,
                &user("alice"),
                1_700_000_000,
            )
            .1
        };
        assert_eq!(replay_membership(&[promoted]), None);
    }

    #[test]
    fn a_second_grant_in_one_log_is_refused() {
        let (membership, granted) = grant("bob", 1_700_000_000);
        let again = MembershipEvent {
            id: event_of("e-grant-2"),
            ..granted.clone()
        };
        assert_eq!(replay_membership(&[granted.clone(), again.clone()]), None);
        assert_eq!(
            validate_membership_record(&membership, &[granted, again]),
            Err(CatalogError::InconsistentHistory {
                membership: record("m1"),
                reason: "the event log does not replay to one legal membership record"
            })
        );
    }

    #[test]
    fn an_empty_log_and_foreign_events_are_refused() {
        let (membership, granted) = grant("bob", 1_700_000_000);
        assert_eq!(
            validate_membership_record(&membership, &[]),
            Err(CatalogError::InconsistentHistory {
                membership: record("m1"),
                reason: "a membership record must carry the event that created it"
            })
        );
        let foreign = MembershipEvent {
            membership: record("other"),
            ..granted.clone()
        };
        assert_eq!(
            validate_membership_record(&membership, &[granted, foreign]),
            Err(CatalogError::InconsistentHistory {
                membership: record("m1"),
                reason: "an event belongs to a different membership record"
            })
        );
    }

    #[test]
    fn two_events_sharing_an_identity_are_refused() {
        let (membership, granted) = grant("bob", 1_700_000_000);
        let dupe = MembershipEvent {
            at_unix: 1_700_000_200,
            ..granted.clone()
        };
        assert_eq!(
            validate_membership_record(&membership, &[granted, dupe]),
            Err(CatalogError::InconsistentHistory {
                membership: record("m1"),
                reason: "two events share an identity"
            })
        );
    }

    #[test]
    fn an_append_is_judged_on_the_log_it_leaves_behind() {
        let (mut granted_record, granted) = grant("bob", 1_700_000_000);
        let promote = MembershipEvent {
            id: event_of("e-promote"),
            change: archive_core::MembershipChange::RoleChanged {
                from: MembershipRole::Member,
                to: MembershipRole::Owner,
            },
            at_unix: 1_700_000_060,
            ..granted.clone()
        };
        assert_eq!(
            super::validate_appended_log(&[], &[promote.clone()]),
            Err(CatalogError::InconsistentHistory {
                membership: record("m1"),
                reason: "the event log does not replay to one legal membership record"
            }),
            "a promotion with no stored grant leaves no legal log"
        );
        let promoted_event = granted_record
            .change_role(
                event_of("e-promote"),
                MembershipRole::Owner,
                &user("alice"),
                1_700_000_060,
            )
            .expect("promoting an active member is legal");
        assert_eq!(
            super::validate_appended_log(&[granted.clone()], &[promote.clone()]),
            Ok(granted_record.clone()),
            "the caller gets the joined log's record back, not the batch alone"
        );
        let revoke = MembershipEvent {
            id: event_of("e-revoke"),
            change: archive_core::MembershipChange::Revoked {
                from: MembershipRole::Owner,
            },
            at_unix: 1_700_000_120,
            ..granted.clone()
        };
        let mut revoked_record = granted_record;
        revoked_record
            .revoke(event_of("e-revoke"), &user("alice"), 1_700_000_120)
            .expect("revoking an active member is legal");
        assert_eq!(
            super::validate_appended_log(&[granted, promote], &[revoke]),
            Ok(revoked_record)
        );
        assert_eq!(
            super::validate_appended_log(&[], &[]),
            Err(CatalogError::EmptyEventBatch)
        );
        assert_eq!(promoted_event.membership, record("m1"));
    }

    #[test]
    fn an_event_identity_that_is_already_written_is_refused() {
        let (_, granted) = grant("bob", 1_700_000_000);
        assert_eq!(
            super::validate_appended_log(&[granted.clone()], &[granted.clone()]),
            Err(CatalogError::AlreadyExists {
                table: "membership_event",
                id: "u1:evt:e-grant".to_string()
            })
        );
        assert_eq!(
            super::validate_appended_log(&[], &[granted.clone(), granted]),
            Err(CatalogError::AlreadyExists {
                table: "membership_event",
                id: "u1:evt:e-grant".to_string()
            })
        );
    }

    #[test]
    fn the_newest_record_for_a_pair_wins_and_the_old_one_still_reads() {
        let (mut first, granted) = grant("bob", 1_700_000_000);
        let revoked = first
            .revoke(event_of("e-revoke"), &user("alice"), 1_700_000_060)
            .expect("revoking an active member is legal");
        let (second, regranted) = Membership::grant(
            record("m2"),
            event_of("e-grant-2"),
            user("bob"),
            family("kin"),
            MembershipRole::Member,
            &user("alice"),
            1_700_000_120,
        );
        let history = vec![granted.clone(), revoked.clone(), regranted];
        assert_eq!(latest_membership(&history), Some(second));
        let only_the_old_record: Vec<MembershipEvent> = vec![granted, revoked];
        assert_eq!(
            latest_membership(&only_the_old_record)
                .expect("the revoked record still reads back")
                .state(),
            &MembershipState::Removed,
            "a revoked record stays queryable for accounting"
        );
    }
}
