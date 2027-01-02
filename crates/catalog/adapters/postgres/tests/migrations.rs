//! Proves what the migrations do to a database, and what the schema refuses.
//!
//! Runs forward from empty, backward, and forward again; then reads the schema back
//! through [`catalog_postgres::introspect`] to assert the guarantees the catalog makes
//! are the schema's own, not only the adapter's.

mod support;

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use catalog_postgres::introspect;
use catalog_postgres::migrate::{self, MigrationError};
use support::TestDatabase;

/// The types a catalog column may be. Every one of them holds an identifier, a
/// discriminator from a closed set, or a clock value — none can hold media bytes,
/// key bytes, or a serialized structure that could hide either.
const ALLOWED_TYPES: &[&str] = &["text", "smallint", "integer", "bigint", "boolean"];

#[test]
fn migrations_apply_forward_from_an_empty_database() {
    let Some(database) = TestDatabase::migrated("apply_forward") else {
        support::skipped_without_a_database("migrations_apply_forward_from_an_empty_database");
        return;
    };
    let on_disk = migrate::discover(&migrate::default_migrations_dir())
        .expect("the repository's migrations are well named");
    let expected: Vec<u32> = on_disk.iter().map(|migration| migration.version).collect();
    assert_eq!(
        migrate::applied(&database.url).expect("the ledger reads back"),
        expected,
        "every migration on disk is recorded, in order"
    );
    let again = migrate::apply(&database.url, &migrate::default_migrations_dir())
        .expect("applying twice is not an error");
    assert!(
        again.applied.is_empty(),
        "a second run applies nothing: {again:?}"
    );
}

#[test]
fn the_last_migration_reverses_and_applies_again() {
    let Some(database) = TestDatabase::migrated("reverse") else {
        support::skipped_without_a_database("the_last_migration_reverses_and_applies_again");
        return;
    };
    let reversed = migrate::reverse(&database.url, &migrate::default_migrations_dir())
        .expect("the newest migration declares itself reversible");
    assert_eq!(reversed, Some(2), "0002 was the head and is the one undone");
    let triggers = introspect::triggers(&database.url).expect("the schema reads back");
    assert!(
        triggers.is_empty(),
        "reversing 0002 removed its triggers, found {triggers:?}"
    );
    let applied = migrate::applied(&database.url).expect("the ledger reads back");
    assert_eq!(
        applied,
        vec![1],
        "the ledger dropped only the reversed version"
    );

    let again = migrate::apply(&database.url, &migrate::default_migrations_dir())
        .expect("the reversed migration applies again");
    assert_eq!(again.applied, vec![2]);
    assert_eq!(again.head, Some(2));
    let triggers = introspect::triggers(&database.url).expect("the schema reads back");
    assert!(
        triggers
            .iter()
            .any(|trigger| trigger.table == "object" && trigger.enabled),
        "the object immutability trigger is installed again, found {triggers:?}"
    );
}

#[test]
fn reversing_a_migration_that_declares_nothing_is_honest_about_it() {
    let Some(database) = TestDatabase::migrated("not_reversible") else {
        support::skipped_without_a_database("reversing_a_migration_without_a_reverse_script");
        return;
    };
    let directory = temporary_migrations_dir("no_down");
    let head = migrate::discover(&directory)
        .expect("the copied migrations are well named")
        .iter()
        .map(|migration| migration.version)
        .max()
        .expect("at least one migration");
    let without_down = directory.join("stripped");
    fs::create_dir_all(&without_down).expect("the stripped copy directory is created");
    for entry in fs::read_dir(&directory).expect("the copy is readable") {
        let path = entry.expect("an entry").path();
        if !path.is_file() {
            continue;
        }
        if path.to_string_lossy().ends_with(".down.sql") {
            continue;
        }
        let file_name = path.file_name().expect("a file name");
        let destination = without_down.join(file_name);
        fs::copy(&path, &destination).expect("the forward script is copied");
    }
    // Reset the database, then apply the copy whose migrations cannot be undone.
    migrate::reverse(&database.url, &migrate::default_migrations_dir()).expect("0002 reverses");
    migrate::reverse(&database.url, &migrate::default_migrations_dir()).expect("0001 reverses");
    let report = migrate::apply(&database.url, &without_down).expect("the copy applies");
    assert_eq!(report.head, Some(head));
    assert_eq!(
        migrate::reverse(&database.url, &without_down),
        Err(MigrationError::NotReversible {
            version: head,
            name: "object_identity_immutability".to_string(),
        }),
        "a migration with no .down.sql is refused by name, not silently skipped"
    );
    assert_eq!(
        migrate::applied(&database.url).expect("the ledger reads back"),
        vec![1, head],
        "the refusal left the schema exactly as it was"
    );
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn a_migration_that_fails_leaves_no_partial_schema_and_no_ledger_row() {
    let Some(database) = TestDatabase::migrated("failing_migration") else {
        support::skipped_without_a_database("a_migration_that_fails_is_not_recorded");
        return;
    };
    let directory = temporary_migrations_dir("broken");
    let broken = directory.join("0003_broken.up.sql");
    fs::write(
        &broken,
        "CREATE TABLE catalog.written_before_the_failure (id text);\nSELECT 1 / 0;\n",
    )
    .expect("the failing migration is written");

    let failure = migrate::apply(&database.url, &directory)
        .expect_err("a migration the database refuses must fail the run");
    assert!(
        matches!(failure, MigrationError::Backend { .. }),
        "the database's own reason is reported: {failure}"
    );
    assert_eq!(
        migrate::applied(&database.url).expect("the ledger reads back"),
        vec![1, 2],
        "the failed version was never recorded"
    );
    let tables: BTreeSet<String> = introspect::columns(&database.url)
        .expect("the schema reads back")
        .iter()
        .map(|column| column.table.clone())
        .collect();
    assert!(
        !tables.contains("written_before_the_failure"),
        "the transaction rolled the partial migration back, found tables {tables:?}"
    );
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn no_catalog_column_can_hold_plaintext_or_key_material() {
    let Some(database) = TestDatabase::migrated("column_types") else {
        support::skipped_without_a_database("no_catalog_column_can_hold_plaintext_or_key_material");
        return;
    };
    let columns = introspect::columns(&database.url).expect("the schema reads back");
    assert!(
        columns.len() > 15,
        "the catalog schema was found, only {columns:?}"
    );
    for column in &columns {
        assert!(
            ALLOWED_TYPES.contains(&column.data_type.as_str()),
            "{}.{} is a {} column: the catalog stores identifiers, closed-set \
             discriminators and clock values only, never bytes that could carry \
             plaintext media or key material",
            column.table,
            column.name,
            column.data_type
        );
    }
    // The references to stored content are bounded text, and nothing else.
    for column in columns
        .iter()
        .filter(|column| column.name.ends_with("blob") || column.name == "position")
    {
        assert!(
            ["text", "smallint"].contains(&column.data_type.as_str()),
            "{}.{} must stay a bounded reference or an ordinal",
            column.table,
            column.name
        );
    }
}

#[test]
fn identity_columns_advertise_the_catalog_version_they_were_written_with() {
    let Some(database) = TestDatabase::migrated("identifier_checks") else {
        support::skipped_without_a_database("identity_columns_advertise_the_catalog_version");
        return;
    };
    let checks = introspect::checks(&database.url).expect("the schema reads back");
    let guarded: BTreeSet<String> = checks
        .iter()
        .filter(|check| check.definition.contains("^u1:"))
        .map(|check| check.table.clone())
        .collect();
    for table in [
        "album",
        "device",
        "family",
        "membership_event",
        "object",
        "user",
        "vault",
    ] {
        assert!(
            guarded.contains(table),
            "catalog.{table} has no CHECK binding its identifiers to the qualified \
             u1 form the catalog writes, so a wrong-kind or unreadable identifier \
             would be accepted; guarded tables: {guarded:?}"
        );
    }
}

#[test]
fn identifier_columns_sort_by_byte_value_on_every_server() {
    let Some(database) = TestDatabase::migrated("identifier_collation") else {
        support::skipped_without_a_database("identifier_columns_sort_by_byte_value");
        return;
    };
    let columns = introspect::columns(&database.url).expect("the schema reads back");
    let identifiers: Vec<_> = columns
        .iter()
        .filter(|column| column.name == "id" || column.name.ends_with("_id"))
        .filter(|column| column.table != "schema_migrations")
        .collect();
    assert!(!identifiers.is_empty(), "no identifier columns were found");
    for column in identifiers {
        assert_eq!(
            column.collation.as_deref(),
            Some("C"),
            "catalog.{}.{} orders by the database locale, so a keyset cursor could \
             disagree with the order Rust gives the same identifiers",
            column.table,
            column.name
        );
    }
}

#[test]
fn the_schema_installs_the_object_immutability_guards() {
    let Some(database) = TestDatabase::migrated("triggers") else {
        support::skipped_without_a_database("the_schema_installs_the_object_immutability_guards");
        return;
    };
    let triggers = introspect::triggers(&database.url).expect("the schema reads back");
    for table in ["object", "object_metadata"] {
        let guard = triggers
            .iter()
            .find(|trigger| trigger.table == table && trigger.event == "update");
        let Some(guard) = guard else {
            panic!(
                "catalog.{table} has no UPDATE guard, so a writer outside the \
                    adapter could re-point a written identity; found {triggers:?}"
            );
        };
        assert!(guard.enabled, "catalog.{table}'s guard is disabled");
    }
}

#[test]
fn two_reverse_scripts_for_one_version_are_refused() {
    let directory = temporary_migrations_dir("duplicate_down");
    fs::write(
        directory.join("0001_catalog_identities_again.down.sql"),
        "SELECT 1;\n",
    )
    .expect("the second reverse script is written");
    let failure =
        migrate::discover(&directory).expect_err("a version with two reverse scripts is ambiguous");
    assert!(
        matches!(
            failure,
            MigrationError::MismatchedReverse { version: 1, .. }
        ),
        "the second reverse script is named in the refusal: {failure}"
    );
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn a_reverse_script_with_another_name_than_its_forward_script_is_refused() {
    let directory = temporary_migrations_dir("renamed_down");
    fs::rename(
        directory.join("0002_object_identity_immutability.down.sql"),
        directory.join("0002_something_else.down.sql"),
    )
    .expect("the reverse script is renamed");
    let failure = migrate::discover(&directory)
        .expect_err("a reverse that names a different migration cannot undo this one");
    assert!(
        matches!(
            failure,
            MigrationError::MismatchedReverse { version: 2, .. }
        ),
        "the mismatch is reported by version: {failure}"
    );
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn a_replaced_migration_is_refused_by_reverse_and_by_apply() {
    let Some(database) = TestDatabase::migrated("replaced_migration") else {
        support::skipped_without_a_database(
            "a_replaced_migration_is_refused_by_reverse_and_by_apply",
        );
        return;
    };
    let directory = temporary_migrations_dir("replaced");
    for suffix in ["up.sql", "down.sql"] {
        fs::rename(
            directory.join(format!("0002_object_identity_immutability.{suffix}")),
            directory.join(format!("0002_something_else.{suffix}")),
        )
        .expect("the migration is replaced by one of another name");
    }
    let expected = MigrationError::NameMismatch {
        version: 2,
        recorded: "object_identity_immutability".to_string(),
        on_disk: "something_else".to_string(),
    };

    assert_eq!(
        migrate::reverse(&database.url, &directory),
        Err(expected.clone())
    );
    assert_eq!(migrate::apply(&database.url, &directory), Err(expected));
    assert_eq!(
        migrate::applied(&database.url).expect("the ledger reads back"),
        vec![1, 2],
        "the refusals left the schema exactly as it was"
    );
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn metadata_cannot_be_added_to_an_object_written_earlier() {
    let Some(database) = TestDatabase::migrated("metadata_set_closed") else {
        support::skipped_without_a_database(
            "metadata_cannot_be_added_to_an_object_written_earlier",
        );
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let (client, connection) = tokio_postgres::connect(&database.url, tokio_postgres::NoTls)
            .await
            .expect("the test database accepts a connection");
        tokio::spawn(connection);
        client
            .batch_execute(
                "BEGIN; \
                 INSERT INTO catalog.\"user\" (id) VALUES ('u1:usr:a'); \
                 INSERT INTO catalog.vault (id, owner_id) VALUES ('u1:vlt:a', 'u1:usr:a'); \
                 INSERT INTO catalog.album (id, vault_id) VALUES ('u1:alb:a', 'u1:vlt:a'); \
                 INSERT INTO catalog.object (id, album_id, content_blob) \
                     VALUES ('u1:obj:a', 'u1:alb:a', 'blob-a'); \
                 INSERT INTO catalog.object_metadata (object_id, position, blob) \
                     VALUES ('u1:obj:a', 0, 'meta-0'); \
                 COMMIT;",
            )
            .await
            .expect("an object and its metadata are written in one transaction");

        let late = client
            .batch_execute(
                "INSERT INTO catalog.object_metadata (object_id, position, blob) \
                 VALUES ('u1:obj:a', 1, 'meta-1')",
            )
            .await
            .expect_err("a later transaction may not extend the metadata set");
        assert_eq!(
            late.code(),
            Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION),
            "the set is refused by the schema's own rule: {late}"
        );
    });
}

/// A copy of the repository's migrations, for tests that add or remove a file.
fn temporary_migrations_dir(what: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "ukiyo-migrations-{what}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&directory).expect("the temporary migrations directory is created");
    let source = migrate::default_migrations_dir();
    for entry in fs::read_dir(&source).expect("the repository migrations are readable") {
        let path = entry.expect("an entry").path();
        let destination = directory.join(path.file_name().expect("a file name"));
        fs::copy(&path, &destination).expect("the migration is copied");
    }
    directory
}
