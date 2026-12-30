//! Runs the catalog conformance suite against the in-memory reference catalog.

use catalog_contract::{Conformance, reference::InMemoryCatalog};

fn reference() -> Conformance<'static> {
    let catalog = InMemoryCatalog::new();
    Conformance {
        name: "in-memory-reference",
        make: Box::new(move || Box::new(catalog.clone())),
    }
}

macro_rules! conformance_rule {
    ($($name:ident),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                catalog_contract::$name(&reference());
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
