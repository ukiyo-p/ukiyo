---
format: OKF-1
id: ukiyo-migrations
version: 2
status: proposed
created: 2026-11-29
updated: 2026-12-30T21:40:00Z
author: AI-generated (Grok)
generator: Grok Build
human_reviewed: false
reviewer: null
review_date: null
---

# Database migrations

The catalog schema lives in PostgreSQL and is built by the SQL files in this directory.
`catalog_postgres` reads them; nothing else creates catalog tables.

## Layout

One migration is a pair of files sharing a version and a name:

| File | Role |
|---|---|
| `0001_catalog_identities.up.sql` | Forward script. Required. |
| `0001_catalog_identities.down.sql` | Reverse script. Optional: its absence means the migration is not reversible, and reversing then says so by name rather than pretending to undo it. |

The name is `NNNN_name.up.sql`: a four-digit ordering number, an underscore, a lowercase
snake_case description, then the side. Anything else is refused before a statement runs,
as is a `.down.sql` with no `.up.sql`, or two forward scripts claiming one version.
Migrations run in ascending version order, one transaction each.

`catalog_postgres::migrate::discover` is what reads this directory, and its rules are
exercised by `crates/catalog/adapters/postgres/tests/migrations.rs`.

## What the runner owns

The runner — `catalog_postgres::migrate`, driven by the `catalog_migrate` binary — owns
exactly two objects, and creates them before the first migration:

- the `catalog` schema;
- `catalog.schema_migrations`, the ledger of applied versions with the moment each was applied.

A migration therefore does not create the schema; it owns the tables, functions and
triggers inside it. Each migration and its ledger row commit together, so a script that
fails partway leaves no partial schema and no ledger entry, and the run fails on it.

## Running them

Against the database named by `UKIYO_POSTGRES_URL`:

```sh
cargo run -p catalog_postgres --bin catalog_migrate -- apply    # forward, all of them
cargo run -p catalog_postgres --bin catalog_migrate -- status   # what the ledger holds
cargo run -p catalog_postgres --bin catalog_migrate -- reverse  # undo the newest one
```

`apply` is idempotent: the ledger decides what is already there, so a second run applies
nothing. `PostgresCatalog::connect` refuses a database with an empty ledger
(`CatalogError::NotMigrated`), so nothing writes into an unmigrated schema.

Locally, any PostgreSQL 13+ on the loopback interface or a unix socket will do — the
adapter connects without TLS:

```sh
UKIYO_POSTGRES_URL=postgres://ukiyo@127.0.0.1:5432/ukiyo \
    cargo run -p catalog_postgres --bin catalog_migrate -- apply
```

The same variable drives the persistence tests. With it set, `cargo test -p
catalog_postgres` creates a disposable database per test, migrates it from empty, and
drops it afterwards; unset, the rules return early and print why to stderr (`cargo test
-p catalog_postgres -- --nocapture`), so a workspace run on a machine with no database
still passes. `.github/workflows/cargo-test.yml` runs `apply` against a fresh service
container before the suite, so every run proves the migrations build from nothing, and a
script that fails to apply fails the build.

## Adding one

1. Take the next version number. Numbers are never reused or renumbered once merged: the
   ledger records versions, not file names.
2. Write `NNNN_description.up.sql`. It may create anything inside `catalog` and nothing
   outside it.
3. Write `NNNN_description.down.sql` when the change can be undone — dropping what the
   forward script created, in reverse dependency order. Leave it out only when the change
   genuinely cannot be reversed (a column that has held data, for example) and say why in
   a comment.
4. Keep the catalog's shape rules. Every column stays `text` or an integer: an identity
   in `archive_core`'s qualified form with a `CHECK` regex pinning its `u1:` version and
   kind tag, a discriminator from a closed `CHECK` set, or a clock value. No binary, JSON
   or structured column — the catalog must not be able to hold plaintext media or key
   material, and `tests/migrations.rs` asserts that over `information_schema`.
5. Run `apply` against an empty database, then `cargo test -p catalog_postgres`.

## What the schema guarantees on its own

The guarantees the catalog relies on are stated in the schema, not only in Rust, so they
hold for any other writer:

- `0001_catalog_identities` — identity formats, the one-owner-context rule for albums,
  referential integrity from every reference to a stored row, and a
  `catalog.membership_event` check admitting exactly the changes
  `archive_core::MembershipChange` has: a grant names the role it granted, a role change
  names two different roles, a revocation names the role it took away and no new one.
- `0002_object_identity_immutability` — triggers refusing any `UPDATE` of a written
  `catalog.object` or `catalog.object_metadata` row. Deleting stays allowed, because the
  janitor (#87) retires archive content and retirement is not a rewrite.
