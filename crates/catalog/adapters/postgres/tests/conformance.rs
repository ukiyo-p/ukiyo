//! Runs the shared catalog conformance suite against a live PostgreSQL.
//!
//! Each rule gets a database of its own, created empty and migrated from nothing,
//! which is also what proves the schema builds from an empty database on every run.
//! Without `UKIYO_POSTGRES_URL` the rules return early and print why to stderr; CI
//! sets it, and there an unreachable server fails the run instead of skipping it.

mod support;

use catalog_contract::Conformance;
use catalog_postgres::PostgresCatalog;
use support::TestDatabase;

/// A migrated database for this rule, plus a suite handle factory over it.
///
/// `make` opens a new connection every call, so the reopened-handle rule reads
/// through a fresh session rather than the one that wrote.
fn postgres(rule: &str) -> Option<(TestDatabase, Conformance<'static>)> {
    let database = TestDatabase::migrated(rule)?;
    let url = database.url.clone();
    let conformance = Conformance {
        name: "postgres",
        make: Box::new(move || {
            Box::new(
                PostgresCatalog::connect(&url)
                    .expect("the test database accepts catalog connections"),
            )
        }),
    };
    Some((database, conformance))
}

macro_rules! conformance_rule {
    ($($name:ident),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let Some((_database, conformance)) = postgres(stringify!($name)) else {
                    support::skipped_without_a_database(stringify!($name));
                    return;
                };
                catalog_contract::$name(&conformance);
            }
        )*
    };
}

conformance_rule!(
    absent_records_are_reported_as_absent,
    records_round_trip_through_the_store,
    object_entries_round_trip,
    stored_state_survives_a_reopened_handle,
    a_written_object_identity_cannot_be_changed,
    replaying_the_same_entry_reports_already_exists,
    unknown_references_are_refused,
    album_objects_are_listed_in_a_stable_order,
    enumeration_pages_without_gaps_or_repeats,
    membership_is_resolved_from_its_event_log,
    a_revoked_membership_stops_granting_access,
    a_log_that_would_not_replay_is_refused,
    a_user_reaches_their_own_vault_and_shared_albums,
    stored_entries_carry_only_identifiers,
);

#[test]
fn connecting_to_an_unmigrated_database_is_refused() {
    let Some(database) = TestDatabase::unmigrated("unmigrated") else {
        support::skipped_without_a_database("connecting_to_an_unmigrated_database");
        return;
    };
    match PostgresCatalog::connect(&database.url) {
        Err(catalog_store::CatalogError::NotMigrated) => {}
        Err(other) => panic!("an unmigrated database must be reported as unmigrated, got {other}"),
        Ok(_) => panic!(
            "the adapter connected to a schema with no migrations, and would write \
             into it"
        ),
    }
}
