//! Read-only introspection of a migrated catalog schema.
//!
//! The catalog's guarantees are meant to hold for every writer, so they are stated in
//! the schema itself. This module is how those guarantees are read back and audited:
//! `tests/migrations.rs` asserts over it that no catalog column can hold payload or
//! key bytes, that identity columns carry the versioned identifier form, and that the
//! object immutability triggers are installed. An operator can run the same queries
//! against a deployment.

use crate::Connection;

/// One column of the catalog schema.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Column {
    /// The table the column belongs to.
    pub table: String,
    /// The column's name.
    pub name: String,
    /// Its PostgreSQL type, as `information_schema` names it.
    pub data_type: String,
    /// Its ordinal position in the table.
    pub ordinal: i32,
    /// The collation it declares, `None` when it follows the database default.
    pub collation: Option<String>,
}

/// One check constraint of the catalog schema.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Check {
    /// The table the constraint guards.
    pub table: String,
    /// The constraint's definition, as PostgreSQL renders it.
    pub definition: String,
}

/// One trigger installed on a catalog table.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Trigger {
    /// The table the trigger fires on.
    pub table: String,
    /// The trigger's name.
    pub name: String,
    /// The event it fires on, as PostgreSQL reports it.
    pub event: String,
    /// Whether the trigger is enabled.
    pub enabled: bool,
}

const SELECT_COLUMNS: &str = "SELECT table_name, column_name, data_type, ordinal_position, collation_name \
     FROM information_schema.columns WHERE table_schema = 'catalog' \
     ORDER BY table_name, ordinal_position";
const SELECT_CHECKS: &str = "SELECT c.relname AS table_name, \
     pg_get_constraintdef(o.oid) AS definition \
     FROM pg_constraint o JOIN pg_class c ON c.oid = o.conrelid \
     JOIN pg_namespace n ON n.oid = c.relnamespace \
     WHERE n.nspname = 'catalog' AND o.contype = 'c' ORDER BY table_name, definition";
const SELECT_TRIGGERS: &str = "SELECT rel.relname AS table_name, trg.tgname AS name, \
     CASE WHEN trg.tgtype::integer & 16 > 0 THEN 'update' \
          WHEN trg.tgtype::integer & 8 > 0 THEN 'delete' \
          WHEN trg.tgtype::integer & 4 > 0 THEN 'insert' ELSE 'other' END AS event, \
     trg.tgenabled <> 'D' AS enabled \
     FROM pg_trigger trg JOIN pg_class rel ON rel.oid = trg.tgrelid \
     JOIN pg_namespace n ON n.oid = rel.relnamespace \
     WHERE n.nspname = 'catalog' AND NOT trg.tgisinternal \
     ORDER BY table_name, name";

fn reason(error: tokio_postgres::Error) -> String {
    format!("cannot read the catalog schema: {error}")
}

fn rows<T>(
    url: &str,
    statement: &str,
    read: impl Fn(&tokio_postgres::Row) -> T,
) -> Result<Vec<T>, String> {
    let database = Connection::open(url)?;
    database
        .rows(statement, &[])
        .map(|rows| rows.iter().map(read).collect())
        .map_err(reason)
}

/// Every column the catalog schema holds, table by table in declaration order.
pub fn columns(url: &str) -> Result<Vec<Column>, String> {
    rows(url, SELECT_COLUMNS, |row| Column {
        table: row.get("table_name"),
        name: row.get("column_name"),
        data_type: row.get("data_type"),
        ordinal: row.get("ordinal_position"),
        collation: row.get("collation_name"),
    })
}

/// Every check constraint the catalog schema holds.
pub fn checks(url: &str) -> Result<Vec<Check>, String> {
    rows(url, SELECT_CHECKS, |row| Check {
        table: row.get("table_name"),
        definition: row.get("definition"),
    })
}

/// Every non-internal trigger the catalog schema installs.
pub fn triggers(url: &str) -> Result<Vec<Trigger>, String> {
    rows(url, SELECT_TRIGGERS, |row| Trigger {
        table: row.get("table_name"),
        name: row.get("name"),
        event: row.get("event"),
        enabled: row.get("enabled"),
    })
}
