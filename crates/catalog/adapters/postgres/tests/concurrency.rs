//! Two writers for one membership's event log must not both win.
//!
//! `CatalogStore::append_membership_events` checks the joined log — what is stored
//! plus what is arriving — before it writes. When the stored side is read outside
//! the write transaction, two appends for one membership both validate against the
//! same snapshot and both commit, and the log left behind replays to no legal
//! membership record: the membership is unreadable from then on. These rules drive
//! that race against a live PostgreSQL, one membership per round.
//!
//! Without `UKIYO_POSTGRES_URL` the rules return early and print why to stderr, the
//! same way `tests/conformance.rs` does; CI sets the variable.

mod support;

use std::sync::{Arc, Barrier};
use std::thread;

use archive_core::{
    Album, AlbumId, Family, FamilyId, Membership, MembershipEvent, MembershipEventId, MembershipId,
    MembershipRole, ObjectEntry, ObjectId, OwnerContext, User, UserId, Vault, VaultId,
};
use catalog_postgres::PostgresCatalog;
use catalog_store::{CatalogError, CatalogStore};
use storage_model::BlobId;
use support::TestDatabase;

/// Rounds of the race. One collision is enough to leave a log that does not
/// replay; repeating keeps the rule from passing on a lucky interleaving.
const ROUNDS: usize = 24;

fn user(tag: &str) -> UserId {
    UserId::new(tag).expect("a user id")
}

fn family(tag: &str) -> FamilyId {
    FamilyId::new(tag).expect("a family id")
}

fn membership(tag: &str) -> MembershipId {
    MembershipId::new(tag).expect("a membership id")
}

fn event(tag: &str) -> MembershipEventId {
    MembershipEventId::new(tag).expect("an event id")
}

fn connect(url: &str) -> PostgresCatalog {
    PostgresCatalog::connect(url).expect("the test database accepts catalog connections")
}

/// A revocation of an active member, which is legal against the opening grant and
/// illegal after another revocation has landed.
fn revocation(record: &Membership, tag: &str, actor: &UserId) -> MembershipEvent {
    let mut revocable = record.clone();
    revocable
        .revoke(event(tag), actor, 1_700_000_100)
        .expect("revoking an active member is legal")
}

#[test]
fn a_racing_insert_with_other_content_is_reported_as_an_identity_rewrite() {
    let Some(database) = TestDatabase::migrated("concurrent_object_inserts") else {
        support::skipped_without_a_database(
            "a_racing_insert_with_other_content_is_reported_as_an_identity_rewrite",
        );
        return;
    };
    let owner = user("owner");
    let vault = VaultId::new("vault").expect("a vault id");
    let album = AlbumId::new("album").expect("an album id");
    let mut setup = connect(&database.url);
    setup
        .insert_user(&User { id: owner.clone() })
        .expect("the owner is stored");
    setup
        .insert_vault(&Vault {
            id: vault.clone(),
            owner,
        })
        .expect("the vault is stored");
    setup
        .insert_album(&Album {
            id: album.clone(),
            owner: OwnerContext::Personal(vault),
        })
        .expect("the album is stored");

    for round in 0..ROUNDS {
        let object = ObjectId::new(&format!("o-{round}")).expect("an object id");
        let sides = ["a", "b"].map(|side| ObjectEntry {
            id: object.clone(),
            album: album.clone(),
            content: BlobId(format!("blob-{round}-{side}")),
            authorized_metadata: Vec::new(),
        });
        let barrier = Arc::new(Barrier::new(sides.len()));
        let writers: Vec<_> = sides
            .into_iter()
            .map(|entry| {
                let url = database.url.clone();
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    let mut store = connect(&url);
                    barrier.wait();
                    store.insert_object(&entry)
                })
            })
            .collect();
        let outcomes: Vec<Result<(), CatalogError>> = writers
            .into_iter()
            .map(|writer| writer.join().expect("the writer thread finished"))
            .collect();

        assert_eq!(
            outcomes.iter().filter(|outcome| outcome.is_ok()).count(),
            1,
            "round {round}: exactly one insert of {object} wins, got {outcomes:?}"
        );
        assert!(
            outcomes.iter().any(|outcome| matches!(
                outcome,
                Err(CatalogError::IdentityImmutable { id }) if *id == object
            )),
            "round {round}: the loser offered other content, so the answer is an \
             identity rewrite and never AlreadyExists, got {outcomes:?}"
        );
    }
}

#[test]
fn two_appends_for_one_membership_never_leave_a_log_that_does_not_replay() {
    let Some(database) = TestDatabase::migrated("concurrent_membership_appends") else {
        support::skipped_without_a_database(
            "two_appends_for_one_membership_never_leave_a_log_that_does_not_replay",
        );
        return;
    };
    let owner = user("owner");
    let member = user("member");
    let kin = family("kin");
    let mut setup = connect(&database.url);
    setup
        .insert_user(&User { id: owner.clone() })
        .expect("the owner is stored");
    setup
        .insert_user(&User { id: member.clone() })
        .expect("the member is stored");
    setup
        .insert_family(&Family { id: kin.clone() })
        .expect("the family is stored");

    for round in 0..ROUNDS {
        let membership_id = membership(&format!("m-{round}"));
        let (record, granted) = Membership::grant(
            membership_id.clone(),
            event(&format!("e-grant-{round}")),
            member.clone(),
            kin.clone(),
            MembershipRole::Member,
            &owner,
            1_700_000_000,
        );
        setup
            .append_membership_events(&[granted])
            .expect("the opening grant is legal");

        // Both revocations are legal against the stored grant on their own, and
        // only the first of the two can stay legal once it is stored.
        let sides =
            ["a", "b"].map(|side| revocation(&record, &format!("e-revoke-{round}-{side}"), &owner));
        let barrier = Arc::new(Barrier::new(sides.len()));
        let writers: Vec<_> = sides
            .into_iter()
            .map(|revoked| {
                let url = database.url.clone();
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    let mut store = connect(&url);
                    barrier.wait();
                    store.append_membership_events(&[revoked])
                })
            })
            .collect();
        let outcomes: Vec<Result<Membership, CatalogError>> = writers
            .into_iter()
            .map(|writer| writer.join().expect("the writer thread finished"))
            .collect();

        let accepted = outcomes.iter().filter(|outcome| outcome.is_ok()).count();
        let contradicted = outcomes
            .iter()
            .filter(|outcome| {
                matches!(
                    outcome,
                    Err(CatalogError::InconsistentHistory { membership, .. })
                        if *membership == membership_id
                )
            })
            .count();
        assert_eq!(
            accepted, 1,
            "round {round}: two concurrent revocations of {membership_id} cannot both \
             commit, got {outcomes:?}"
        );
        assert_eq!(
            contradicted, 1,
            "round {round}: the refusal must be the joined log not replaying, got {outcomes:?}"
        );

        let stored: Vec<MembershipEvent> = setup
            .events_for_member(&member)
            .expect("the stored log reads back")
            .into_iter()
            .filter(|event| event.membership == membership_id)
            .collect();
        assert_eq!(
            stored.len(),
            2,
            "round {round}: the grant and exactly one revocation are stored for {membership_id}"
        );
        assert!(
            catalog_store::replay_membership(&stored).is_some(),
            "round {round}: the stored log for {membership_id} no longer replays"
        );
    }
}
