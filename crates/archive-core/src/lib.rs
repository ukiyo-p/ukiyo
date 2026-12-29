//! Catalog domain model for the Ukiyo archive.
//!
//! This crate owns the archive-side entities named in `docs/architecture/data-model.md`:
//! [`User`], [`Device`], [`Family`], [`Membership`] with [`MembershipRole`] and
//! [`MembershipState`], [`Vault`], [`Album`], the object catalog entry [`ObjectEntry`],
//! and [`MembershipEvent`]. Two neighbouring owners are deliberately absent:
//! - Stored content — `BlobId`, replicas, resources, policies — belongs to
//!   `storage_model`. A catalog entry points at content with a [`storage_model::BlobId`]
//!   and never copies storage state into the catalog.
//! - Key material — account root material, device keys, personal vault keys, shared
//!   album keys and epochs, per-object DEKs, key envelopes — belongs to the crypto
//!   side (#17, #39). Nothing here can hold a key: every field of every type below is
//!   an identifier, an enum, or a clock value, which is what makes a catalog record
//!   safe to persist, replicate and log.
//!
//! Whether album names, titles, filenames and thumbnails are client-encrypted or
//! server-visible is still an open decision
//! ([`docs/architecture/metadata-exposure.md`](https://github.com/ukiyo-p/ukiyo/blob/main/docs/architecture/metadata-exposure.md),
//! "Open decisions"). The catalog therefore refers to authorized metadata by stored
//! blob identity instead of naming attributes that would pre-empt that decision.
use std::fmt;
use storage_model::BlobId;
/// The identifier format version, written into every qualified identifier as `u1`.
///
/// A reader that cannot parse the version must refuse the identifier rather than
/// guess, so a format change cannot be mistaken for data.
pub const ID_SCHEMA_VERSION: u8 = 1;
/// The leading character of the version part of a qualified identifier.
const ID_VERSION_PREFIX: char = 'u';
/// Longest accepted identifier body. Bodies are opaque handles chosen by the client;
/// the bound keeps one malformed value from growing a catalog record without limit.
const MAX_ID_BODY_LEN: usize = 128;
/// Why an identifier was refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IdError {
    /// The body is empty.
    Empty,
    /// The body is longer than [`MAX_ID_BODY_LEN`], with its length.
    TooLong(usize),
    /// The body carries a character outside the accepted set.
    BadCharacter(char),
    /// The text is not a qualified identifier.
    Malformed,
    /// The text is qualified with a format version this crate cannot read.
    UnsupportedVersion(u8),
    /// The text names a different entity kind than the one asked for.
    WrongKind {
        /// The kind tag the caller asked for.
        expected: &'static str,
        /// The kind tag the text actually carries.
        found: String,
    },
}
/// Accepted bodies: URL- and JSON-safe, and free of the `:` used to qualify them.
fn validate_body(body: &str) -> Result<(), IdError> {
    if body.is_empty() {
        return Err(IdError::Empty);
    }
    if body.len() > MAX_ID_BODY_LEN {
        return Err(IdError::TooLong(body.len()));
    }
    for character in body.chars() {
        if !(character.is_ascii_alphanumeric() || character == '-' || character == '_') {
            return Err(IdError::BadCharacter(character));
        }
    }
    Ok(())
}
/// Defines one catalog identifier type: an opaque body plus a kind tag.
///
/// Each type is a distinct Rust type, so a `VaultId` cannot be passed where a
/// `FamilyId` is expected; the generated `parse` additionally refuses a qualified
/// identifier that names another kind, so the same rule holds across a
/// serialization boundary.
macro_rules! catalog_id {
    ($name:ident, $kind:literal, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
        pub struct $name {
            body: String,
        }
        impl $name {
            /// The wire tag that distinguishes this kind from every other one.
            pub const KIND: &'static str = $kind;
            /// Take a body generated elsewhere (a client, a database) as an identifier
            /// of this kind.
            pub fn new(body: impl Into<String>) -> Result<Self, IdError> {
                let body = body.into();
                validate_body(&body)?;
                Ok(Self { body })
            }
            /// Read back the qualified form written by [`std::fmt::Display`].
            pub fn parse(text: &str) -> Result<Self, IdError> {
                let parts: Vec<&str> = text.splitn(3, ':').collect();
                if parts.len() != 3 {
                    return Err(IdError::Malformed);
                }
                let version = parts[0];
                let kind = parts[1];
                let body = parts[2];
                let mut characters = version.chars();
                if characters.next() != Some(ID_VERSION_PREFIX) {
                    return Err(IdError::Malformed);
                }
                match characters.as_str().parse::<u8>() {
                    Ok(number) if number == ID_SCHEMA_VERSION => {}
                    Ok(number) => return Err(IdError::UnsupportedVersion(number)),
                    Err(_) => return Err(IdError::Malformed),
                }
                if kind != Self::KIND {
                    return Err(IdError::WrongKind {
                        expected: Self::KIND,
                        found: kind.to_string(),
                    });
                }
                validate_body(body)?;
                Ok(Self {
                    body: body.to_string(),
                })
            }
            /// The body, without the version and kind prefix.
            pub fn as_str(&self) -> &str {
                &self.body
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "{ID_VERSION_PREFIX}{ID_SCHEMA_VERSION}:{}:{}",
                    Self::KIND,
                    self.body
                )
            }
        }
    };
}
catalog_id!(
    UserId,
    "usr",
    "The catalog's identity for a person's account."
);
catalog_id!(
    DeviceId,
    "dev",
    "The catalog's identity for one of a user's devices."
);
catalog_id!(
    FamilyId,
    "fam",
    "The catalog's identity for a family — the unit that shares albums and admits members."
);
catalog_id!(
    VaultId,
    "vlt",
    "The catalog's identity for one user's personal vault."
);
catalog_id!(
    AlbumId,
    "alb",
    "The catalog's identity for an album, personal or shared."
);
catalog_id!(
    ObjectId,
    "obj",
    "The catalog's identity for an archived object. Distinct from the
    [`storage_model::BlobId`] it points at: one object is one entry, whatever number
    of replicas or migrations its content goes through."
);
catalog_id!(
    MembershipId,
    "mem",
    "The catalog's identity for one user's place in one family."
);
catalog_id!(
    MembershipEventId,
    "evt",
    "The catalog's identity for one recorded membership change."
);
/// A person's account. The catalog holds only its identity: authentication lives in
/// #72 and key material in #39, so nothing here can name a credential.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct User {
    /// Which account this record describes.
    pub id: UserId,
}
/// One device enrolled to a user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Device {
    /// This device's identity.
    pub id: DeviceId,
    /// Whose device it is. A device always belongs to exactly one user.
    pub owner: UserId,
}
/// A family: the context whose members share albums and receive epoch keys.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Family {
    /// This family's identity.
    pub id: FamilyId,
}
/// One user's personal (non-shared) storage context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Vault {
    /// This vault's identity.
    pub id: VaultId,
    /// The single user it belongs to.
    pub owner: UserId,
}
/// Who an album or an archived object belongs to.
///
/// An enum, because the PRD's two ownership cases are mutually exclusive: an album
/// is either in one user's vault or held by one family, never both and never neither.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum OwnerContext {
    /// A personal album inside one user's vault.
    Personal(VaultId),
    /// A shared album held by one family.
    Shared(FamilyId),
}
impl OwnerContext {
    /// The vault, when this context is a personal one.
    pub fn vault(&self) -> Option<&VaultId> {
        match self {
            OwnerContext::Personal(vault) => Some(vault),
            OwnerContext::Shared(_) => None,
        }
    }
    /// The family, when this context is a shared one.
    pub fn family(&self) -> Option<&FamilyId> {
        match self {
            OwnerContext::Shared(family) => Some(family),
            OwnerContext::Personal(_) => None,
        }
    }
    /// Whether members, rather than a single owner, may reach this context.
    pub fn is_shared(&self) -> bool {
        matches!(self, OwnerContext::Shared(_))
    }
}
/// A named collection of archived objects, owned by a vault or a family.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Album {
    /// This album's identity.
    pub id: AlbumId,
    /// Exactly one owner context: a personal vault or a family.
    pub owner: OwnerContext,
}
impl Album {
    /// Whether this album is reachable by family members.
    pub fn is_shared(&self) -> bool {
        self.owner.is_shared()
    }
}
/// What a member may do in a family.
///
/// Deliberately two roles: someone must be able to admit and remove members, and
/// everyone else only consumes what the family shares. A finer permission model is
/// #22's decision, not this crate's.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum MembershipRole {
    /// May change the family's membership.
    Owner,
    /// May reach the family's shared albums.
    Member,
}
/// Whether a membership still grants access.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum MembershipState {
    /// The member is in the family.
    Active,
    /// The member was removed; the record stays for accounting.
    Removed,
}
/// Why a membership change was refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MembershipError {
    /// A removed membership is a closed record: it cannot change again.
    Removed,
    /// The change would have left the membership exactly as it was.
    Unchanged,
}
/// One user's standing in one family.
///
/// Fields are private so the record can only move through
/// [`Membership::grant`], [`Membership::change_role`] and [`Membership::revoke`],
/// each of which emits the [`MembershipEvent`] that describes it. A removed
/// membership cannot be edited again, so "who left, when, and what they were"
/// survives as it happened.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Membership {
    id: MembershipId,
    user: UserId,
    family: FamilyId,
    role: MembershipRole,
    state: MembershipState,
    added_at_unix: u64,
    removed_at_unix: Option<u64>,
}
impl Membership {
    /// Admit `user` to `family`, returning the record and the event that records it.
    pub fn grant(
        id: MembershipId,
        event_id: MembershipEventId,
        user: UserId,
        family: FamilyId,
        role: MembershipRole,
        actor: &UserId,
        at_unix: u64,
    ) -> (Self, MembershipEvent) {
        let membership = Self {
            id: id.clone(),
            user: user.clone(),
            family: family.clone(),
            role: role.clone(),
            state: MembershipState::Active,
            added_at_unix: at_unix,
            removed_at_unix: None,
        };
        let event = membership.event(
            event_id,
            actor.clone(),
            at_unix,
            MembershipChange::Granted { role },
        );
        (membership, event)
    }
    /// Move the member to a different role.
    pub fn change_role(
        &mut self,
        event_id: MembershipEventId,
        role: MembershipRole,
        actor: &UserId,
        at_unix: u64,
    ) -> Result<MembershipEvent, MembershipError> {
        if self.state != MembershipState::Active {
            return Err(MembershipError::Removed);
        }
        if self.role == role {
            return Err(MembershipError::Unchanged);
        }
        let from = self.role.clone();
        self.role = role.clone();
        Ok(self.event(
            event_id,
            actor.clone(),
            at_unix,
            MembershipChange::RoleChanged { from, to: role },
        ))
    }
    /// Remove the member, recording the moment from which the family stops granting
    /// them fresh epochs.
    ///
    /// Revocation is prospective (PRD: "future-only revocation"): this ends what the
    /// member may receive from here on, and is no way to recall content they already
    /// hold. The prior role is recorded so a consumer can see what they could reach.
    pub fn revoke(
        &mut self,
        event_id: MembershipEventId,
        actor: &UserId,
        at_unix: u64,
    ) -> Result<MembershipEvent, MembershipError> {
        if self.state != MembershipState::Active {
            return Err(MembershipError::Removed);
        }
        let from = self.role.clone();
        self.state = MembershipState::Removed;
        self.removed_at_unix = Some(at_unix);
        Ok(self.event(
            event_id,
            actor.clone(),
            at_unix,
            MembershipChange::Revoked { from },
        ))
    }
    fn event(
        &self,
        id: MembershipEventId,
        actor: UserId,
        at_unix: u64,
        change: MembershipChange,
    ) -> MembershipEvent {
        MembershipEvent {
            id,
            membership: self.id.clone(),
            family: self.family.clone(),
            user: self.user.clone(),
            actor,
            at_unix,
            change,
        }
    }
    /// Which membership record this is.
    pub fn id(&self) -> &MembershipId {
        &self.id
    }
    /// The member.
    pub fn user(&self) -> &UserId {
        &self.user
    }
    /// The family they belong to.
    pub fn family(&self) -> &FamilyId {
        &self.family
    }
    /// Their current role.
    pub fn role(&self) -> &MembershipRole {
        &self.role
    }
    /// The record's current state.
    pub fn state(&self) -> &MembershipState {
        &self.state
    }
    /// Whether the member is still in the family.
    pub fn is_active(&self) -> bool {
        self.state == MembershipState::Active
    }
    /// When they were admitted.
    pub fn added_at_unix(&self) -> u64 {
        self.added_at_unix
    }
    /// When they were removed, if they have been.
    pub fn removed_at_unix(&self) -> Option<u64> {
        self.removed_at_unix
    }
}
/// One recorded change to a membership.
///
/// Every entry is an identifier, an enum, or a clock value, so the history of who
/// joined, was promoted, or left — which is sensitive metadata in its own right
/// (`docs/architecture/metadata-exposure.md`, "Operator ↔ records") — carries nothing
/// that has to be protected by anything other than ordinary access control.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MembershipEvent {
    /// This event's identity.
    pub id: MembershipEventId,
    /// The membership that changed.
    pub membership: MembershipId,
    /// The family the change concerns.
    pub family: FamilyId,
    /// The member whose standing changed.
    pub user: UserId,
    /// Who made the change.
    pub actor: UserId,
    /// When it took effect, in Unix seconds.
    pub at_unix: u64,
    /// What changed.
    pub change: MembershipChange,
}
/// The content of a membership change.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum MembershipChange {
    /// The member was admitted with this role.
    Granted {
        /// The role they were admitted with.
        role: MembershipRole,
    },
    /// The member's role moved.
    RoleChanged {
        /// The role before the change.
        from: MembershipRole,
        /// The role after the change.
        to: MembershipRole,
    },
    /// The member was removed from the moment the event was recorded.
    Revoked {
        /// The role they held when removed.
        from: MembershipRole,
    },
}
/// One archived object in the catalog.
///
/// The entry is the archive-side identity of an encrypted object plus the stored
/// content that realises it. Content is named by [`BlobId`] only: an entry cannot
/// carry plaintext, a key, or an envelope, and two entries can name the same blob
/// without either owning a copy of it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectEntry {
    /// This object's catalog identity. Immutable: re-encrypting content yields a new
    /// entry rather than rewriting this one.
    pub id: ObjectId,
    /// The album it is organized in.
    pub album: AlbumId,
    /// The stored blob holding the object's ciphertext.
    pub content: BlobId,
    /// Authorized metadata, each item a stored blob an authorized context may
    /// decrypt. Referenced rather than described: which of these fields is
    /// server-visible is an open decision.
    pub authorized_metadata: Vec<BlobId>,
}
impl ObjectEntry {
    /// Every blob this entry points at: its content first, then its metadata.
    pub fn content_refs(&self) -> impl Iterator<Item = &BlobId> {
        std::iter::once(&self.content).chain(self.authorized_metadata.iter())
    }
}
#[cfg(test)]
mod tests {
    use super::{
        Album, AlbumId, Device, DeviceId, Family, FamilyId, ID_SCHEMA_VERSION, IdError, Membership,
        MembershipChange, MembershipError, MembershipEventId, MembershipId, MembershipRole,
        MembershipState, ObjectEntry, ObjectId, OwnerContext, User, UserId, Vault, VaultId,
    };
    use storage_model::BlobId;
    fn user(tag: &str) -> UserId {
        UserId::new(tag).expect("test user id")
    }
    fn device(tag: &str) -> DeviceId {
        DeviceId::new(tag).expect("test device id")
    }
    fn vault(tag: &str) -> VaultId {
        VaultId::new(tag).expect("test vault id")
    }
    fn family(tag: &str) -> FamilyId {
        FamilyId::new(tag).expect("test family id")
    }
    fn album(tag: &str) -> AlbumId {
        AlbumId::new(tag).expect("test album id")
    }
    fn object(tag: &str) -> ObjectId {
        ObjectId::new(tag).expect("test object id")
    }
    fn membership(tag: &str) -> MembershipId {
        MembershipId::new(tag).expect("test membership id")
    }
    fn event(tag: &str) -> MembershipEventId {
        MembershipEventId::new(tag).expect("test event id")
    }
    fn blob(tag: &str) -> BlobId {
        BlobId(tag.into())
    }
    fn grant() -> Membership {
        Membership::grant(
            membership("m1"),
            event("e1"),
            user("alice"),
            family("kin"),
            MembershipRole::Member,
            &user("alice"),
            1_700_000_000,
        )
        .0
    }
    #[test]
    fn identifiers_survive_a_round_trip_through_their_qualified_form() {
        assert_eq!(user("alice").to_string(), "u1:usr:alice");
        assert_eq!(device("pixel").to_string(), "u1:dev:pixel");
        assert_eq!(family("kin").to_string(), "u1:fam:kin");
        assert_eq!(vault("mine").to_string(), "u1:vlt:mine");
        assert_eq!(album("trip").to_string(), "u1:alb:trip");
        assert_eq!(object("shot-1").to_string(), "u1:obj:shot-1");
        assert_eq!(membership("m1").to_string(), "u1:mem:m1");
        assert_eq!(event("e1").to_string(), "u1:evt:e1");
        let parsed = UserId::parse("u1:usr:alice").expect("parses back");
        assert_eq!(parsed.as_str(), "alice");
        assert_eq!(parsed, user("alice"));
        assert!(
            user("alice")
                .to_string()
                .starts_with(&format!("u{ID_SCHEMA_VERSION}:")),
            "the written form advertises the schema version parse() checks for"
        );
    }
    #[test]
    fn an_identifier_of_one_kind_is_refused_where_another_is_expected() {
        let as_text = user("alice").to_string();
        assert_eq!(
            AlbumId::parse(&as_text),
            Err(IdError::WrongKind {
                expected: "alb",
                found: "usr".into()
            })
        );
        assert_eq!(
            vault("mine").to_string(),
            "u1:vlt:mine",
            "a vault is not a family, and the tags say so"
        );
        assert_eq!(
            FamilyId::parse("u1:vlt:mine"),
            Err(IdError::WrongKind {
                expected: "fam",
                found: "vlt".into()
            })
        );
    }
    #[test]
    fn a_format_version_this_crate_does_not_know_is_refused_not_guessed() {
        assert_eq!(
            UserId::parse("u2:usr:alice"),
            Err(IdError::UnsupportedVersion(2)),
            "a newer catalog must not be read as this one"
        );
        assert_eq!(UserId::parse("usr:alice"), Err(IdError::Malformed));
        assert_eq!(UserId::parse(""), Err(IdError::Malformed));
        assert_eq!(UserId::parse("ux:usr:alice"), Err(IdError::Malformed));
    }
    #[test]
    fn an_identifier_body_must_survive_a_wire_format() {
        assert_eq!(UserId::new(""), Err(IdError::Empty));
        assert_eq!(UserId::new("a:b"), Err(IdError::BadCharacter(':')));
        assert_eq!(UserId::new("a b"), Err(IdError::BadCharacter(' ')));
        assert_eq!(UserId::new("../etc"), Err(IdError::BadCharacter('.')));
        let too_long = "x".repeat(129);
        assert_eq!(UserId::new(too_long.clone()), Err(IdError::TooLong(129)));
        assert!(UserId::new("Uk1yo-_9").is_ok());
    }
    #[test]
    fn an_album_has_exactly_one_owner_context() {
        let personal = Album {
            id: album("shots"),
            owner: OwnerContext::Personal(vault("mine")),
        };
        let shared = Album {
            id: album("kin"),
            owner: OwnerContext::Shared(family("kin")),
        };
        assert_eq!(personal.owner.vault(), Some(&vault("mine")));
        assert_eq!(personal.owner.family(), None);
        assert!(!personal.is_shared());
        assert_eq!(shared.owner.family(), Some(&family("kin")));
        assert_eq!(shared.owner.vault(), None);
        assert!(shared.is_shared());
    }
    #[test]
    fn a_vault_and_a_device_each_name_one_user() {
        let owner = user("alice");
        let vault = Vault {
            id: vault("mine"),
            owner: owner.clone(),
        };
        let device = Device {
            id: super::DeviceId::new("pixel").expect("device id"),
            owner: owner.clone(),
        };
        assert_eq!(vault.owner, owner);
        assert_eq!(device.owner, owner);
        assert_eq!(Family { id: family("kin") }.id.to_string(), "u1:fam:kin");
        assert_eq!(User { id: owner.clone() }.id, owner);
    }
    #[test]
    fn granting_a_membership_emits_who_when_and_what() {
        let (membership, event) = Membership::grant(
            MembershipId::new("m1").expect("membership id"),
            MembershipEventId::new("e1").expect("event id"),
            user("bob"),
            family("kin"),
            MembershipRole::Owner,
            &user("alice"),
            1_700_000_000,
        );
        assert_eq!(membership.state(), &MembershipState::Active);
        assert!(membership.is_active());
        assert_eq!(membership.removed_at_unix(), None);
        assert_eq!(event.membership, *membership.id());
        assert_eq!(event.user, user("bob"), "whose standing changed");
        assert_eq!(event.actor, user("alice"), "who changed it");
        assert_eq!(event.family, family("kin"));
        assert_eq!(event.at_unix, 1_700_000_000, "and when");
        assert_eq!(
            event.change,
            MembershipChange::Granted {
                role: MembershipRole::Owner
            }
        );
    }
    #[test]
    fn a_membership_record_only_moves_through_events() {
        let mut membership = grant();
        let promoted = membership
            .change_role(
                MembershipEventId::new("e2").expect("event id"),
                MembershipRole::Owner,
                &user("alice"),
                1_700_000_060,
            )
            .expect("promotion is a legal change");
        assert_eq!(
            promoted.change,
            MembershipChange::RoleChanged {
                from: MembershipRole::Member,
                to: MembershipRole::Owner
            }
        );
        assert_eq!(membership.role(), &MembershipRole::Owner);
        assert_eq!(
            membership.change_role(
                MembershipEventId::new("e3").expect("event id"),
                MembershipRole::Owner,
                &user("alice"),
                1_700_000_090,
            ),
            Err(MembershipError::Unchanged),
            "a change that changes nothing must not pollute the history"
        );
        let left = membership
            .revoke(
                MembershipEventId::new("e4").expect("event id"),
                &user("bob"),
                1_700_000_120,
            )
            .expect("an active member may leave");
        assert_eq!(
            left.change,
            MembershipChange::Revoked {
                from: MembershipRole::Owner
            }
        );
        assert_eq!(membership.removed_at_unix(), Some(1_700_000_120));
        assert_eq!(membership.added_at_unix(), 1_700_000_000);
    }
    #[test]
    fn a_removed_membership_is_a_closed_record() {
        let mut membership = grant();
        membership
            .revoke(
                MembershipEventId::new("e2").expect("event id"),
                &user("alice"),
                1_700_000_060,
            )
            .expect("an active member may be removed");
        assert!(!membership.is_active());
        assert_eq!(
            membership.revoke(
                MembershipEventId::new("e3").expect("event id"),
                &user("alice"),
                1_700_000_090,
            ),
            Err(MembershipError::Removed)
        );
        assert_eq!(
            membership.change_role(
                MembershipEventId::new("e4").expect("event id"),
                MembershipRole::Owner,
                &user("alice"),
                1_700_000_090,
            ),
            Err(MembershipError::Removed),
            "a revoked member cannot be re-promoted, only re-admitted as a new record"
        );
        assert_eq!(
            membership.role(),
            &MembershipRole::Member,
            "the record keeps the role they held when removed"
        );
    }
    #[test]
    fn a_catalog_entry_names_stored_content_and_carries_nothing_else() {
        let content = blob("blob-1");
        let entry = ObjectEntry {
            id: ObjectId::new("obj-1").expect("object id"),
            album: album("shots"),
            authorized_metadata: vec![blob("blob-2"), blob("blob-3")],
            content: content.clone(),
        };
        let refs: Vec<&BlobId> = entry.content_refs().collect();
        assert_eq!(
            refs,
            vec![&content, &blob("blob-2"), &blob("blob-3")],
            "content first, then each authorized metadata blob, all by identity"
        );
        let twin = ObjectEntry {
            id: ObjectId::new("obj-2").expect("object id"),
            album: album("kin"),
            authorized_metadata: Vec::new(),
            content: content.clone(),
        };
        assert_eq!(
            twin.content, entry.content,
            "two catalog entries may point at one stored blob without copying it"
        );
        assert!(twin.authorized_metadata.is_empty());
        assert_ne!(twin.id, entry.id, "each entry keeps its own identity");
    }
}
