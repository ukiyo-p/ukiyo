//! Conformance suite shared by every [`CatalogStore`] implementation.
//!
//! The shape follows `storage_contract`: each contract rule is one public function
//! taking the store under test, so the in-memory reference and the PostgreSQL
//! adapter are held to the same observable behaviour without rewriting a single
//! assertion. A rule that fails names the backend and the rule it broke.
//!
//! Every rule starts from [`seed`], which writes the same fixture — an owner with a
//! personal vault and album, a family with a shared album, and a user who is in
//! neither — so a rule can state exactly what it changed.
//!
//! See `tests/catalog-contract/README.md` for how to plug a backend in.
pub mod reference;

use archive_core::{
    Album, AlbumId, Device, DeviceId, Family, FamilyId, Membership, MembershipEvent,
    MembershipEventId, MembershipId, MembershipRole, ObjectEntry, ObjectId, OwnerContext, User,
    UserId, Vault, VaultId,
};
use catalog_store::{self, CatalogError, CatalogStore};
use storage_model::BlobId;

/// The store under test and a factory for fresh handles over the same catalog.
pub struct Conformance<'a> {
    /// Store name used in failure messages, for example `postgres`.
    pub name: &'a str,
    /// Builds a store handle. Calling it twice must return two handles over the
    /// same stored catalog, which is what the reopen rule checks.
    pub make: Box<dyn Fn() -> Box<dyn CatalogStore> + 'a>,
}

impl Conformance<'_> {
    /// A handle over the catalog under test.
    pub fn store(&self) -> Box<dyn CatalogStore> {
        (self.make)()
    }

    /// Unwraps a store result, reporting an unexpected error as a violation of
    /// `rule` by this backend.
    pub fn expect_ok<T>(&self, rule: &str, result: Result<T, CatalogError>) -> T {
        result.unwrap_or_else(|error| panic!("{}: {rule} failed with {error}", self.name))
    }

    /// Asserts that `rule` refuses the write with exactly `expected`.
    pub fn refused<T>(&self, rule: &str, result: Result<T, CatalogError>, expected: CatalogError) {
        match result {
            Err(actual) => assert_eq!(
                actual, expected,
                "{}: {rule} refused for the wrong reason",
                self.name
            ),
            Ok(_) => panic!(
                "{}: {rule} must refuse the write, but it accepted it",
                self.name
            ),
        }
    }
}

/// A create-only write against a seeded store, so one rule can drive several record
/// types through the same loop.
type Write = dyn FnOnce(&mut Box<dyn CatalogStore>) -> Result<(), CatalogError>;

fn user(tag: &str) -> UserId {
    UserId::new(tag).expect("conformance user id")
}

fn vault(tag: &str) -> VaultId {
    VaultId::new(tag).expect("conformance vault id")
}

fn family(tag: &str) -> FamilyId {
    FamilyId::new(tag).expect("conformance family id")
}

fn album(tag: &str) -> AlbumId {
    AlbumId::new(tag).expect("conformance album id")
}

fn object(tag: &str) -> ObjectId {
    ObjectId::new(tag).expect("conformance object id")
}

fn blob(tag: &str) -> BlobId {
    BlobId(format!("blb-{tag}"))
}

fn membership_event(tag: &str) -> MembershipEventId {
    MembershipEventId::new(tag).expect("conformance event id")
}

fn membership(tag: &str) -> MembershipId {
    MembershipId::new(tag).expect("conformance membership id")
}

/// The fixture every rule starts from.
pub struct Fixture {
    /// Owns [`Fixture::vault`] and [`Fixture::personal`].
    pub owner: UserId,
    /// Stores nothing and belongs to no family.
    pub outsider: UserId,
    /// Granted [`Fixture::membership`] when a rule does so.
    pub member: UserId,
    /// The owner's personal vault.
    pub vault: VaultId,
    /// The one family.
    pub family: FamilyId,
    /// An album inside [`Fixture::vault`].
    pub personal: AlbumId,
    /// An album held by [`Fixture::family`].
    pub shared: AlbumId,
    /// The identity the member's membership record carries.
    pub membership: MembershipId,
}

impl Fixture {
    fn new() -> Self {
        Self {
            owner: user("owner"),
            outsider: user("outsider"),
            member: user("member"),
            vault: vault("mine"),
            family: family("kin"),
            personal: album("personal-shots"),
            shared: album("shared-shots"),
            membership: membership("m1"),
        }
    }

    /// The owner's personal album.
    pub fn personal_album(&self) -> Album {
        Album {
            id: self.personal.clone(),
            owner: OwnerContext::Personal(self.vault.clone()),
        }
    }

    /// The family's shared album.
    pub fn shared_album(&self) -> Album {
        Album {
            id: self.shared.clone(),
            owner: OwnerContext::Shared(self.family.clone()),
        }
    }

    /// An object entry in one of the fixture's albums.
    pub fn entry(&self, tag: &str, album: &AlbumId, metadata: &[&str]) -> ObjectEntry {
        ObjectEntry {
            id: object(tag),
            album: album.clone(),
            content: blob(&format!("{tag}-content")),
            authorized_metadata: metadata.iter().map(|tag| blob(tag)).collect(),
        }
    }

    /// The opening grant for [`Fixture::member`].
    pub fn grant(&self) -> (Membership, MembershipEvent) {
        Membership::grant(
            self.membership.clone(),
            membership_event("e-granted"),
            self.member.clone(),
            self.family.clone(),
            MembershipRole::Member,
            &self.owner,
            1_700_000_000,
        )
    }
}

/// A store handle over a freshly written fixture, plus the fixture itself.
pub fn seed(conformance: &Conformance<'_>) -> (Box<dyn CatalogStore>, Fixture) {
    let rule = "seed";
    let fixture = Fixture::new();
    let mut store = conformance.store();
    for account in [&fixture.owner, &fixture.outsider, &fixture.member] {
        conformance.expect_ok(
            rule,
            store.insert_user(&User {
                id: account.clone(),
            }),
        );
    }
    conformance.expect_ok(
        rule,
        store.insert_family(&Family {
            id: fixture.family.clone(),
        }),
    );
    conformance.expect_ok(
        rule,
        store.insert_vault(&Vault {
            id: fixture.vault.clone(),
            owner: fixture.owner.clone(),
        }),
    );
    conformance.expect_ok(rule, store.insert_album(&fixture.personal_album()));
    conformance.expect_ok(rule, store.insert_album(&fixture.shared_album()));
    (store, fixture)
}

/// A record that was never written reads back as absent, not as an empty record.
pub fn absent_records_are_reported_as_absent(conformance: &Conformance<'_>) {
    let rule = "absent_records_are_reported_as_absent";
    let (store, fixture) = seed(conformance);
    assert_eq!(
        conformance.expect_ok(rule, store.user(&user("ghost"))),
        None,
        "{}: {rule} must report an unstored account as absent",
        conformance.name
    );
    assert_eq!(
        conformance.expect_ok(rule, store.album(&album("ghost"))),
        None
    );
    assert_eq!(
        conformance.expect_ok(rule, store.object(&object("ghost"))),
        None
    );
    assert_eq!(
        conformance.expect_ok(rule, store.album_objects(&album("ghost"))),
        Vec::new(),
        "listing an album that does not exist is an empty listing, not an error"
    );
    assert_eq!(
        conformance.expect_ok(rule, store.enumerate_objects(None, 10)),
        Vec::new()
    );
    assert_eq!(
        catalog_store::memberships_of(&*store, &fixture.member)
            .unwrap_or_else(|error| panic!("{}: {rule} failed with {error}", conformance.name)),
        Vec::new(),
        "a user with no recorded events holds no membership"
    );
}

/// Accounts, vaults and albums come back with the owner relationships they went in with.
pub fn records_round_trip_through_the_store(conformance: &Conformance<'_>) {
    let rule = "records_round_trip_through_the_store";
    let (mut store, fixture) = seed(conformance);
    assert_eq!(
        conformance.expect_ok(rule, store.user(&fixture.owner)),
        Some(User {
            id: fixture.owner.clone()
        })
    );
    assert_eq!(
        conformance.expect_ok(rule, store.album(&fixture.personal)),
        Some(fixture.personal_album())
    );
    assert_eq!(
        conformance.expect_ok(rule, store.album(&fixture.shared)),
        Some(fixture.shared_album())
    );
    assert_eq!(
        conformance.expect_ok(rule, store.vaults_of(&fixture.owner)),
        vec![fixture.vault.clone()]
    );
    assert_eq!(
        conformance.expect_ok(
            rule,
            store.albums_in(&OwnerContext::Personal(fixture.vault.clone()))
        ),
        vec![fixture.personal.clone()]
    );
    assert_eq!(
        conformance.expect_ok(
            rule,
            store.albums_in(&OwnerContext::Shared(fixture.family.clone()))
        ),
        vec![fixture.shared.clone()]
    );
    conformance.expect_ok(
        rule,
        store.insert_device(&Device {
            id: DeviceId::new("pixel").expect("device id"),
            owner: fixture.owner.clone(),
        }),
    );
    assert_eq!(
        conformance.expect_ok(rule, store.user(&fixture.owner)),
        Some(User { id: fixture.owner }),
        "{rule}: writing a device must not disturb the account it names"
    );
}

/// An object entry keeps its content reference and its metadata order.
pub fn object_entries_round_trip(conformance: &Conformance<'_>) {
    let rule = "object_entries_round_trip";
    let (mut store, fixture) = seed(conformance);
    let written = fixture.entry("shot-1", &fixture.personal, &["thumb", "caption"]);
    conformance.expect_ok(rule, store.insert_object(&written));
    let read = conformance.expect_ok(rule, store.object(&object("shot-1")));
    assert_eq!(
        read.as_ref(),
        Some(&written),
        "{}: {rule} must return the entry exactly as written",
        conformance.name
    );
    let read = read.expect("the entry was just written");
    assert_eq!(
        read.content_refs().collect::<Vec<_>>(),
        vec![&written.content, &blob("thumb"), &blob("caption")],
        "{rule}: authorized metadata is returned in the order it was written, \
         and the content reference is named first"
    );
}

/// What is stored is only ever identifiers: a reopened handle reads the same entry
/// back, so nothing that lived in the writing process was needed to serve the read.
pub fn stored_state_survives_a_reopened_handle(conformance: &Conformance<'_>) {
    let rule = "stored_state_survives_a_reopened_handle";
    let (mut store, fixture) = seed(conformance);
    let written = fixture.entry("shot-2", &fixture.personal, &["thumb"]);
    conformance.expect_ok(rule, store.insert_object(&written));
    drop(store);
    let reopened = conformance.store();
    assert_eq!(
        conformance
            .expect_ok(rule, reopened.object(&object("shot-2")))
            .as_ref(),
        Some(&written)
    );
    assert_eq!(
        conformance.expect_ok(rule, reopened.album_objects(&fixture.personal)),
        vec![written],
        "{rule}: the album listing must come from stored state too"
    );
}

/// A written object identity cannot be re-pointed at other content, another album,
/// or a different metadata set.
pub fn a_written_object_identity_cannot_be_changed(conformance: &Conformance<'_>) {
    let rule = "a_written_object_identity_cannot_be_changed";
    let (mut store, fixture) = seed(conformance);
    let written = fixture.entry("shot-3", &fixture.personal, &["thumb"]);
    conformance.expect_ok(rule, store.insert_object(&written));
    for (what, attempt) in [
        (
            "other content",
            ObjectEntry {
                content: blob("other-content"),
                ..written.clone()
            },
        ),
        (
            "another album",
            ObjectEntry {
                album: fixture.shared.clone(),
                ..written.clone()
            },
        ),
        (
            "no metadata",
            ObjectEntry {
                authorized_metadata: Vec::new(),
                ..written.clone()
            },
        ),
    ] {
        conformance.refused(
            rule,
            store.insert_object(&attempt),
            CatalogError::IdentityImmutable {
                id: object("shot-3"),
            },
        );
        assert_eq!(
            conformance
                .expect_ok(rule, store.object(&object("shot-3")))
                .as_ref(),
            Some(&written),
            "{}: {rule} must leave the stored entry untouched after refusing {what}",
            conformance.name
        );
    }
}

/// Re-offering the identical entry is reported as already stored, distinct from an
/// attempt to rewrite it.
pub fn replaying_the_same_entry_reports_already_exists(conformance: &Conformance<'_>) {
    let rule = "replaying_the_same_entry_reports_already_exists";
    let (mut store, fixture) = seed(conformance);
    let written = fixture.entry("shot-4", &fixture.personal, &["thumb"]);
    conformance.expect_ok(rule, store.insert_object(&written.clone()));
    conformance.refused(
        rule,
        store.insert_object(&written.clone()),
        CatalogError::AlreadyExists {
            table: "object",
            id: "u1:obj:shot-4".to_string(),
        },
    );
    for (table, id) in [
        ("user", "u1:usr:owner".to_string()),
        ("family", "u1:fam:kin".to_string()),
        ("vault", "u1:vlt:mine".to_string()),
        ("album", "u1:alb:personal-shots".to_string()),
    ] {
        let write: Box<Write> = match table {
            "user" => {
                let id = fixture.owner.clone();
                Box::new(move |store| store.insert_user(&User { id }))
            }
            "family" => {
                let id = fixture.family.clone();
                Box::new(move |store| store.insert_family(&Family { id }))
            }
            "vault" => {
                let vault = fixture.vault.clone();
                let owner = fixture.owner.clone();
                Box::new(move |store| store.insert_vault(&Vault { id: vault, owner }))
            }
            _ => {
                let personal = fixture.personal_album();
                Box::new(move |store| store.insert_album(&personal))
            }
        };
        conformance.refused(
            rule,
            write(&mut store),
            CatalogError::AlreadyExists {
                table,
                id: id.clone(),
            },
        );
    }
}

/// A record that points at something the catalog has never stored is refused, and
/// the reason names which reference is missing.
pub fn unknown_references_are_refused(conformance: &Conformance<'_>) {
    let rule = "unknown_references_are_refused";
    let (mut store, fixture) = seed(conformance);
    conformance.refused(
        rule,
        store.insert_object(&fixture.entry("orphan", &album("ghost"), &[])),
        CatalogError::MissingReference {
            table: "object",
            reference: "album",
            id: "u1:alb:ghost".to_string(),
        },
    );
    conformance.refused(
        rule,
        store.insert_album(&Album {
            id: album("homeless"),
            owner: OwnerContext::Personal(vault("ghost")),
        }),
        CatalogError::MissingReference {
            table: "album",
            reference: "vault",
            id: "u1:vlt:ghost".to_string(),
        },
    );
    conformance.refused(
        rule,
        store.insert_album(&Album {
            id: album("homeless"),
            owner: OwnerContext::Shared(family("ghost")),
        }),
        CatalogError::MissingReference {
            table: "album",
            reference: "family",
            id: "u1:fam:ghost".to_string(),
        },
    );
    conformance.refused(
        rule,
        store.insert_vault(&Vault {
            id: vault("nostalgia"),
            owner: user("ghost"),
        }),
        CatalogError::MissingReference {
            table: "vault",
            reference: "user",
            id: "u1:usr:ghost".to_string(),
        },
    );
    conformance.refused(
        rule,
        store.insert_device(&Device {
            id: DeviceId::new("ghost-phone").expect("device id"),
            owner: user("ghost"),
        }),
        CatalogError::MissingReference {
            table: "device",
            reference: "user",
            id: "u1:usr:ghost".to_string(),
        },
    );
    assert_eq!(
        conformance.expect_ok(rule, store.album(&album("homeless"))),
        None,
        "{}: {rule} must leave nothing half-written",
        conformance.name
    );
}

/// An album listing is ordered by object identity, whatever order the writes
/// arrived in.
pub fn album_objects_are_listed_in_a_stable_order(conformance: &Conformance<'_>) {
    let rule = "album_objects_are_listed_in_a_stable_order";
    let (mut store, fixture) = seed(conformance);
    for tag in ["cc", "aa", "bb"] {
        conformance.expect_ok(
            rule,
            store.insert_object(&fixture.entry(tag, &fixture.personal, &[])),
        );
    }
    assert_eq!(
        conformance
            .expect_ok(rule, store.album_objects(&fixture.personal))
            .iter()
            .map(|entry| entry.id.to_string())
            .collect::<Vec<_>>(),
        vec![
            "u1:obj:aa".to_string(),
            "u1:obj:bb".to_string(),
            "u1:obj:cc".to_string()
        ],
        "{}: {rule} must list by identity, not by arrival",
        conformance.name
    );
}

/// Enumeration pages over the catalog with no gaps, no repeats, and no page
/// disturbed by a write that happened after it was read.
pub fn enumeration_pages_without_gaps_or_repeats(conformance: &Conformance<'_>) {
    let rule = "enumeration_pages_without_gaps_or_repeats";
    let (mut store, fixture) = seed(conformance);
    for tag in ["obj-1", "obj-2", "obj-3"] {
        conformance.expect_ok(
            rule,
            store.insert_object(&fixture.entry(tag, &fixture.personal, &[])),
        );
    }
    let first_page = conformance.expect_ok(rule, store.enumerate_objects(None, 2));
    assert_eq!(
        first_page
            .iter()
            .map(|entry| entry.id.to_string())
            .collect::<Vec<_>>(),
        vec!["u1:obj:obj-1".to_string(), "u1:obj:obj-2".to_string()]
    );
    conformance.expect_ok(
        rule,
        store.insert_object(&fixture.entry("obj-0", &fixture.shared, &[])),
    );
    let second_page = conformance.expect_ok(
        rule,
        store.enumerate_objects(first_page.last().map(|entry| &entry.id), 2),
    );
    assert_eq!(
        second_page
            .iter()
            .map(|entry| entry.id.to_string())
            .collect::<Vec<_>>(),
        vec!["u1:obj:obj-3".to_string()],
        "{rule}: the page after a partially-read catalog must continue where it \
         stopped and must not repeat or lose an entry"
    );
    assert_eq!(
        conformance.expect_ok(rule, store.enumerate_objects(None, 0)),
        Vec::new(),
        "{rule}: a zero-length page reads nothing"
    );
    let whole = conformance.expect_ok(rule, store.enumerate_objects(None, 100));
    assert_eq!(whole.len(), 4, "{rule}: the export sees every entry");
}

/// Membership is read back from its event log, with the role and the moment it took
/// effect intact.
pub fn membership_is_resolved_from_its_event_log(conformance: &Conformance<'_>) {
    let rule = "membership_is_resolved_from_its_event_log";
    let (mut store, fixture) = seed(conformance);
    let (grant, granted) = fixture.grant();
    let projected = conformance.expect_ok(
        rule,
        store.append_membership_events(std::slice::from_ref(&granted)),
    );
    assert_eq!(
        projected, grant,
        "{}: {rule} must project the record the events describe",
        conformance.name
    );
    let resolved = catalog_store::memberships_of(&*store, &fixture.member)
        .unwrap_or_else(|error| panic!("{}: {rule} failed with {error}", conformance.name));
    assert_eq!(resolved, vec![grant.clone()]);
    assert!(
        catalog_store::is_member_of(&*store, &fixture.member, &fixture.family)
            .unwrap_or_else(|error| panic!("{}: {rule} failed with {error}", conformance.name)),
        "{rule}: the granted member is a member"
    );
    assert_eq!(
        conformance.expect_ok(rule, store.events_for_member(&fixture.member)),
        vec![granted.clone()],
        "{rule}: the event the store was given is the event it returns"
    );
    assert_eq!(
        conformance.expect_ok(rule, store.events_for_member(&fixture.outsider)),
        Vec::new()
    );
    assert!(!catalog_store::is_member_of(&*store, &fixture.outsider, &fixture.family).unwrap());
    assert_eq!(
        catalog_store::validate_membership_record(&grant, &[granted]),
        Ok(()),
        "{rule}: the record the backend projects must match the record the caller built"
    );
}

/// A revocation ends what the member may reach, and the revoked record stays
/// readable for accounting.
pub fn a_revoked_membership_stops_granting_access(conformance: &Conformance<'_>) {
    let rule = "a_revoked_membership_stops_granting_access";
    let (mut store, fixture) = seed(conformance);
    let (mut grant, granted) = fixture.grant();
    conformance.expect_ok(rule, store.append_membership_events(&[granted]));
    let revoked = grant
        .revoke(membership_event("e-revoked"), &fixture.owner, 1_700_000_600)
        .expect("revoking an active member is legal");
    let projected = conformance.expect_ok(
        rule,
        store.append_membership_events(std::slice::from_ref(&revoked)),
    );
    assert_eq!(projected, grant);
    assert_eq!(projected.removed_at_unix(), Some(1_700_000_600));
    assert!(
        !catalog_store::is_member_of(&*store, &fixture.member, &fixture.family).unwrap(),
        "{rule}: a revoked member must stop being resolved as a member"
    );
    assert_eq!(
        catalog_store::memberships_of(&*store, &fixture.member)
            .unwrap_or_else(|error| panic!("{}: {rule} failed with {error}", conformance.name)),
        vec![grant],
        "{rule}: the revoked record still reads back, with its history"
    );
    assert_eq!(
        conformance
            .expect_ok(rule, store.events_for_family(&fixture.family))
            .len(),
        2,
        "{rule}: the family keeps the whole log"
    );
}

/// An append that would leave a membership with no history, or a change after a
/// revocation, is refused and writes nothing.
pub fn a_log_that_would_not_replay_is_refused(conformance: &Conformance<'_>) {
    let rule = "a_log_that_would_not_replay_is_refused";
    let (mut store, fixture) = seed(conformance);
    let (grant, granted) = fixture.grant();
    let orphaned = MembershipEvent {
        id: membership_event("e-orphaned"),
        change: archive_core::MembershipChange::RoleChanged {
            from: MembershipRole::Member,
            to: MembershipRole::Owner,
        },
        at_unix: 1_700_000_100,
        ..granted.clone()
    };
    conformance.refused(
        rule,
        store.append_membership_events(&[orphaned]),
        CatalogError::InconsistentHistory {
            membership: fixture.membership.clone(),
            reason: "the event log does not replay to one legal membership record",
        },
    );
    conformance.refused(
        rule,
        store.append_membership_events(&[]),
        CatalogError::EmptyEventBatch,
    );
    assert_eq!(
        conformance.expect_ok(rule, store.events_for_member(&fixture.member)),
        Vec::new(),
        "{}: {rule} must write nothing when it refuses",
        conformance.name
    );
    conformance.expect_ok(rule, store.append_membership_events(&[granted.clone()]));
    conformance.refused(
        rule,
        store.append_membership_events(&[granted]),
        CatalogError::AlreadyExists {
            table: "membership_event",
            id: "u1:evt:e-granted".to_string(),
        },
    );
    let mut revoked_record = grant;
    let revoked = revoked_record
        .revoke(membership_event("e-revoked"), &fixture.owner, 1_700_000_600)
        .expect("revoking an active member is legal");
    conformance.expect_ok(rule, store.append_membership_events(&[revoked]));
    let after_revocation = MembershipEvent {
        id: membership_event("e-after-revocation"),
        change: archive_core::MembershipChange::RoleChanged {
            from: MembershipRole::Member,
            to: MembershipRole::Owner,
        },
        at_unix: 1_700_000_700,
        ..fixture.grant().1
    };
    conformance.refused(
        rule,
        store.append_membership_events(&[after_revocation]),
        CatalogError::InconsistentHistory {
            membership: fixture.membership.clone(),
            reason: "the event log does not replay to one legal membership record",
        },
    );
    assert_eq!(
        conformance
            .expect_ok(rule, store.events_for_member(&fixture.member))
            .len(),
        2,
        "{rule}: the refused append must not have been written"
    );
}

/// What a user may reach is their own vaults' albums plus the albums of families
/// they are currently a member of — and an outsider reaches nothing.
pub fn a_user_reaches_their_own_vault_and_shared_albums(conformance: &Conformance<'_>) {
    let rule = "a_user_reaches_their_own_vault_and_shared_albums";
    let (mut store, fixture) = seed(conformance);
    conformance.expect_ok(
        rule,
        store.insert_object(&fixture.entry("mine", &fixture.personal, &[])),
    );
    conformance.expect_ok(
        rule,
        store.insert_object(&fixture.entry("ours", &fixture.shared, &[])),
    );
    let ids = |entries: &[ObjectEntry]| {
        entries
            .iter()
            .map(|entry| entry.id.to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(&catalog_store::reachable_objects(&*store, &fixture.owner).unwrap()),
        vec!["u1:obj:mine".to_string()],
        "{rule}: the owner reaches their vault's album and nothing else"
    );
    assert!(
        catalog_store::reachable_objects(&*store, &fixture.outsider)
            .unwrap()
            .is_empty(),
        "{rule}: an outsider reaches nothing"
    );
    let (mut grant, granted) = fixture.grant();
    conformance.expect_ok(rule, store.append_membership_events(&[granted]));
    assert_eq!(
        ids(&catalog_store::reachable_objects(&*store, &fixture.member).unwrap()),
        vec!["u1:obj:ours".to_string()],
        "{rule}: an active member reaches the family's album"
    );
    grant
        .revoke(membership_event("e-revoked"), &fixture.owner, 1_700_000_600)
        .expect("revoking an active member is legal");
    let revoked = MembershipEvent {
        id: membership_event("e-revoked"),
        change: archive_core::MembershipChange::Revoked {
            from: MembershipRole::Member,
        },
        at_unix: 1_700_000_600,
        ..fixture.grant().1
    };
    conformance.expect_ok(rule, store.append_membership_events(&[revoked]));
    assert!(
        catalog_store::reachable_objects(&*store, &fixture.member)
            .unwrap()
            .is_empty(),
        "{rule}: a revoked member reaches the family's album no more"
    );
}

/// Nothing about a stored entry is invented on the way back out: the entry the
/// store returns is exactly the identifiers that were written.
pub fn stored_entries_carry_only_identifiers(conformance: &Conformance<'_>) {
    let rule = "stored_entries_carry_only_identifiers";
    let (mut store, fixture) = seed(conformance);
    let written = fixture.entry("shot-9", &fixture.personal, &["thumb", "caption"]);
    conformance.expect_ok(rule, store.insert_object(&written.clone()));
    let read = conformance
        .expect_ok(rule, store.object(&object("shot-9")))
        .expect("the entry was just written");
    assert_eq!(read, written, "{rule}: a read adds nothing to the entry");
    assert_eq!(
        read.authorized_metadata.len(),
        2,
        "{rule}: every metadata reference is kept and none is invented"
    );
    assert_eq!(
        read.content,
        blob("shot-9-content"),
        "{rule}: the entry names its content by stored identity only"
    );
    assert_eq!(
        catalog_store::reachable_objects(&*store, &fixture.owner)
            .unwrap()
            .as_slice(),
        &[written],
        "{rule}: the same entry is what visibility resolves to"
    );
}
