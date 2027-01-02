//! The PostgreSQL catalog adapter.
//!
//! [`PostgresCatalog`] implements [`catalog_store::CatalogStore`] against the schema
//! in `migrations/`, and is checked by the same `catalog_contract` rules as the
//! in-memory reference. Applying those migrations is [`migrate`]'s job, not this
//! struct's: connecting to a database whose ledger is empty fails with
//! [`CatalogError::NotMigrated`] rather than writing into an unmigrated schema.
//!
//! Two guarantees are held by the schema rather than only by this code, so they
//! survive any other caller:
//! - Every catalog column is text or an integer, and every identity column is
//!   checked against the qualified identifier form `archive_core` writes
//!   (`u1:usr:…`). There is no binary column to put plaintext or key material in,
//!   and an identifier of the wrong kind is refused by the database itself.
//!   `tests/schema.rs` asserts both over `information_schema`.
//! - A trigger refuses any `UPDATE` of a written `catalog.object` row, so object
//!   identity immutability holds even for a client that never calls this crate.
//!
//! Connections are made without TLS: this adapter is wired for a database on the
//! loopback interface or a unix socket — CI's disposable service and local
//! conformance runs. A database reachable over a network needs a TLS backend added
//! to `tokio-postgres` first, which is deliberately out of scope here.
//!
//! The workspace is synchronous, so the tokio runtime this adapter needs exists
//! only to drive `tokio-postgres`, and is owned per handle: no caller has to adopt
//! an async runtime to store a catalog record.

pub mod introspect;
pub mod migrate;

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use archive_core::{
    Album, AlbumId, Device, Family, FamilyId, Membership, MembershipChange, MembershipEvent,
    MembershipEventId, MembershipId, ObjectEntry, ObjectId, OwnerContext, User, UserId, Vault,
    VaultId,
};
use catalog_store::{CatalogError, CatalogStore};
use storage_model::BlobId;
use tokio::runtime::Runtime;
use tokio_postgres::{IsolationLevel, Row, error::SqlState, types::ToSql};

/// One runtime driving one connection.
struct Connection {
    runtime: Arc<Runtime>,
    client: tokio_postgres::Client,
}

const INSERT_USER: &str = r#"INSERT INTO catalog."user" (id) VALUES ($1)"#;
const SELECT_USER: &str = r#"SELECT id FROM catalog."user" WHERE id = $1"#;
const INSERT_DEVICE: &str = "INSERT INTO catalog.device (id, owner_id) VALUES ($1, $2)";
const INSERT_FAMILY: &str = "INSERT INTO catalog.family (id) VALUES ($1)";
const INSERT_VAULT: &str = "INSERT INTO catalog.vault (id, owner_id) VALUES ($1, $2)";
const INSERT_ALBUM: &str =
    "INSERT INTO catalog.album (id, vault_id, family_id) VALUES ($1, $2, $3)";
const INSERT_OBJECT: &str =
    "INSERT INTO catalog.object (id, album_id, content_blob) VALUES ($1, $2, $3)";
const INSERT_OBJECT_METADATA: &str =
    "INSERT INTO catalog.object_metadata (object_id, position, blob) VALUES ($1, $2, $3)";
const INSERT_MEMBERSHIP_EVENT: &str = "INSERT INTO catalog.membership_event \
     (id, membership_id, family_id, member_id, actor_id, at_unix, change_kind, role_from, role_to) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)";
const EVENT_COLUMNS: &str = "id, membership_id, family_id, member_id, actor_id, at_unix, \
     change_kind, role_from, role_to";
/// An object and its metadata in one statement, so a read sees the object row and its
/// metadata rows from the same snapshot: there is no moment between two queries for
/// a concurrent writer or the janitor to tear them apart.
const OBJECT_ENTRIES: &str = "SELECT o.id, o.album_id, o.content_blob, \
     COALESCE(array_agg(m.blob ORDER BY m.position) FILTER (WHERE m.blob IS NOT NULL), \
              ARRAY[]::text[]) AS metadata \
     FROM catalog.object o LEFT JOIN catalog.object_metadata m ON m.object_id = o.id";

/// [`OBJECT_ENTRIES`] narrowed by `filter` and ordered by object identity.
fn entries_query(filter: &str, tail: &str) -> String {
    format!("{OBJECT_ENTRIES} {filter} GROUP BY o.id ORDER BY o.id {tail}")
}
/// Serializes the appends of one membership's log for the rest of the transaction.
///
/// Membership is stored only as its event log, so there is no row to lock. Two
/// appends for one membership must not both validate against the same stored
/// snapshot: the joined log they would leave behind replays to no legal record,
/// and the membership is unreadable from then on. The lock is advisory and
/// transaction-scoped, so it is released by the commit or rollback that ends the
/// write and needs no row to exist.
const LOCK_MEMBERSHIP_LOG: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended('catalog.membership_event:' || $1, 0))";

/// The read of a membership log, by one column, in written-replay order.
fn events_query(column: &str) -> String {
    format!(
        "SELECT {EVENT_COLUMNS} FROM catalog.membership_event \
         WHERE {column} = $1 ORDER BY at_unix, id"
    )
}

fn backend<T: fmt::Display>(detail: T) -> CatalogError {
    CatalogError::Backend {
        reason: detail.to_string(),
    }
}

fn refused(error: tokio_postgres::Error) -> CatalogError {
    backend(error)
}

/// Maps a database failure onto the error the contract names for the record being
/// written.
///
/// A unique violation is the database agreeing that the identity is taken, and a
/// foreign-key violation is the database agreeing that a reference is unresolved, so
/// both backends answer a bad write the same way.
fn reject(
    table: &'static str,
    id: String,
    reference: &'static str,
    referenced: String,
) -> impl Fn(tokio_postgres::Error) -> CatalogError {
    move |error| match error.code() {
        Some(&SqlState::UNIQUE_VIOLATION) => CatalogError::AlreadyExists {
            table,
            id: id.clone(),
        },
        Some(&SqlState::FOREIGN_KEY_VIOLATION) => CatalogError::MissingReference {
            table,
            reference,
            id: referenced.clone(),
        },
        _ => backend(error),
    }
}

/// An identifier column, read back through the parser that owns its format.
trait Qualified: Sized {
    fn read(text: String) -> Result<Self, CatalogError>;
}

macro_rules! qualified {
    ($($name:ident => $kind:literal),* $(,)?) => {
        $(impl Qualified for $name {
            fn read(text: String) -> Result<Self, CatalogError> {
                Self::parse(&text).map_err(|error| {
                    backend(format!(
                        "stored {} identifier {text} is not readable: {error:?}",
                        $kind
                    ))
                })
            }
        })*
    };
}

qualified!(
    AlbumId => "album",
    FamilyId => "family",
    MembershipEventId => "event",
    MembershipId => "membership",
    ObjectId => "object",
    UserId => "user",
    VaultId => "vault",
);

fn seconds(stored: i64) -> Result<u64, CatalogError> {
    u64::try_from(stored).map_err(|_| backend(format!("stored clock value {stored} is negative")))
}

fn role_text(role: &archive_core::MembershipRole) -> &'static str {
    match role {
        archive_core::MembershipRole::Owner => "owner",
        archive_core::MembershipRole::Member => "member",
    }
}

fn role_at(stored: Option<&str>) -> Result<Option<archive_core::MembershipRole>, CatalogError> {
    match stored {
        None => Ok(None),
        Some("owner") => Ok(Some(archive_core::MembershipRole::Owner)),
        Some("member") => Ok(Some(archive_core::MembershipRole::Member)),
        Some(other) => Err(backend(format!("stored role {other} is unknown"))),
    }
}

fn event_from_row(row: &Row) -> Result<MembershipEvent, CatalogError> {
    let kind: String = row.get("change_kind");
    let from = role_at(row.get("role_from"))?;
    let to = role_at(row.get("role_to"))?;
    let change = match (kind.as_str(), from, to) {
        ("granted", None, Some(role)) => MembershipChange::Granted { role },
        ("role_changed", Some(from), Some(to)) => MembershipChange::RoleChanged { from, to },
        ("revoked", Some(from), None) => MembershipChange::Revoked { from },
        (kind, _, _) => return Err(backend(format!("stored change kind {kind} is unknown"))),
    };
    Ok(MembershipEvent {
        id: MembershipEventId::read(row.get("id"))?,
        membership: MembershipId::read(row.get("membership_id"))?,
        family: FamilyId::read(row.get("family_id"))?,
        user: UserId::read(row.get("member_id"))?,
        actor: UserId::read(row.get("actor_id"))?,
        at_unix: seconds(row.get("at_unix"))?,
        change,
    })
}

/// The columns `INSERT_MEMBERSHIP_EVENT` writes, in the order it writes them.
type EventRow = (
    String,
    String,
    String,
    String,
    String,
    i64,
    String,
    Option<String>,
    Option<String>,
);

fn event_row(event: &MembershipEvent) -> EventRow {
    let (kind, from, to) = match &event.change {
        MembershipChange::Granted { role } => ("granted", None, Some(role_text(role).to_string())),
        MembershipChange::RoleChanged { from, to } => (
            "role_changed",
            Some(role_text(from).to_string()),
            Some(role_text(to).to_string()),
        ),
        MembershipChange::Revoked { from } => ("revoked", Some(role_text(from).to_string()), None),
    };
    (
        event.id.to_string(),
        event.membership.to_string(),
        event.family.to_string(),
        event.user.to_string(),
        event.actor.to_string(),
        event.at_unix as i64,
        kind.to_string(),
        from,
        to,
    )
}

impl Connection {
    fn open(url: &str) -> Result<Self, String> {
        let runtime = Runtime::new()
            .map_err(|error| format!("cannot start the catalog database runtime: {error}"))?;
        let config = tokio_postgres::Config::from_str(url)
            .map_err(|error| format!("cannot parse the catalog database URL: {error}"))?;
        let (client, connection) = runtime
            .block_on(config.connect(tokio_postgres::NoTls))
            .map_err(|error| format!("cannot reach the catalog database: {error}"))?;
        runtime.spawn(connection);
        Ok(Self {
            runtime: Arc::new(runtime),
            client,
        })
    }

    fn rows(
        &self,
        statement: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, tokio_postgres::Error> {
        let runtime = self.runtime.clone();
        let client = &self.client;
        runtime.block_on(async move { client.query(statement, params).await })
    }

    fn row(
        &self,
        statement: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Option<Row>, tokio_postgres::Error> {
        self.rows(statement, params).map(|mut rows| rows.pop())
    }

    fn execute(
        &self,
        statement: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<u64, tokio_postgres::Error> {
        let runtime = self.runtime.clone();
        let client = &self.client;
        runtime.block_on(async move { client.execute(statement, params).await })
    }

    fn batch(&self, statement: &str) -> Result<(), tokio_postgres::Error> {
        let runtime = self.runtime.clone();
        let client = &self.client;
        runtime.block_on(async move { client.batch_execute(statement).await })
    }

    /// The stored entry with this identity, its metadata in written order.
    fn entry(&self, object_id: &str) -> Result<Option<ObjectEntry>, CatalogError> {
        let statement = entries_query("WHERE o.id = $1", "");
        self.row(&statement, &[&object_id])
            .map_err(refused)?
            .as_ref()
            .map(entry_from_row)
            .transpose()
    }

    fn entries(
        &self,
        statement: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<ObjectEntry>, CatalogError> {
        self.rows(statement, params)
            .map_err(refused)?
            .iter()
            .map(entry_from_row)
            .collect()
    }
}

fn entry_from_row(row: &Row) -> Result<ObjectEntry, CatalogError> {
    let metadata: Vec<String> = row.get("metadata");
    Ok(ObjectEntry {
        id: ObjectId::read(row.get("id"))?,
        album: AlbumId::read(row.get("album_id"))?,
        content: BlobId(row.get("content_blob")),
        authorized_metadata: metadata.into_iter().map(BlobId).collect(),
    })
}

/// The archive catalog stored in PostgreSQL.
pub struct PostgresCatalog {
    connection: Connection,
}

impl PostgresCatalog {
    /// Connect to a database whose catalog migrations are already applied.
    ///
    /// `url` is a PostgreSQL connection string, for example
    /// `postgres://ukiyo@127.0.0.1:55432/ukiyo`.
    pub fn connect(url: &str) -> Result<Self, CatalogError> {
        let connection = Connection::open(url).map_err(backend)?;
        let catalog = Self { connection };
        catalog.require_migrations()?;
        Ok(catalog)
    }

    fn require_migrations(&self) -> Result<(), CatalogError> {
        let applied = self.connection.rows(
            "SELECT version FROM catalog.schema_migrations ORDER BY version",
            &[],
        );
        match applied {
            Ok(rows) if rows.is_empty() => Err(CatalogError::NotMigrated),
            Ok(_) => Ok(()),
            Err(error)
                if matches!(
                    error.code(),
                    Some(&SqlState::UNDEFINED_TABLE) | Some(&SqlState::INVALID_SCHEMA_NAME)
                ) =>
            {
                Err(CatalogError::NotMigrated)
            }
            Err(error) => Err(refused(error)),
        }
    }

    /// The answer for an insert that lost the race for an identity: the same one the
    /// read-first path gives, judged against what the winner stored.
    fn refuse_raced_object(&self, entry: &ObjectEntry) -> Result<(), CatalogError> {
        let id = entry.id.to_string();
        match self.connection.entry(&id)? {
            Some(stored) if stored != *entry => Err(CatalogError::IdentityImmutable {
                id: entry.id.clone(),
            }),
            _ => Err(CatalogError::AlreadyExists {
                table: "object",
                id,
            }),
        }
    }

    fn events_matching(
        &self,
        column: &str,
        id: &str,
    ) -> Result<Vec<MembershipEvent>, CatalogError> {
        let statement = events_query(column);
        self.connection
            .rows(&statement, &[&id])
            .map_err(refused)?
            .iter()
            .map(event_from_row)
            .collect()
    }
}

impl CatalogStore for PostgresCatalog {
    fn insert_user(&mut self, user: &User) -> Result<(), CatalogError> {
        let id = user.id.to_string();
        self.connection
            .execute(INSERT_USER, &[&id])
            .map_err(reject("user", id.clone(), "user", id))
            .map(|_| ())
    }

    fn insert_device(&mut self, device: &Device) -> Result<(), CatalogError> {
        let id = device.id.to_string();
        let owner = device.owner.to_string();
        self.connection
            .execute(INSERT_DEVICE, &[&id, &owner])
            .map_err(reject("device", id, "user", owner))
            .map(|_| ())
    }

    fn insert_family(&mut self, family: &Family) -> Result<(), CatalogError> {
        let id = family.id.to_string();
        self.connection
            .execute(INSERT_FAMILY, &[&id])
            .map_err(reject("family", id.clone(), "family", id))
            .map(|_| ())
    }

    fn insert_vault(&mut self, vault: &Vault) -> Result<(), CatalogError> {
        let id = vault.id.to_string();
        let owner = vault.owner.to_string();
        self.connection
            .execute(INSERT_VAULT, &[&id, &owner])
            .map_err(reject("vault", id, "user", owner))
            .map(|_| ())
    }

    fn insert_album(&mut self, album: &Album) -> Result<(), CatalogError> {
        let id = album.id.to_string();
        let (vault, family, reference) = match &album.owner {
            OwnerContext::Personal(vault) => (Some(vault.to_string()), None, "vault"),
            OwnerContext::Shared(family) => (None, Some(family.to_string()), "family"),
        };
        let referenced = vault.clone().or_else(|| family.clone()).unwrap_or_default();
        self.connection
            .execute(INSERT_ALBUM, &[&id, &vault, &family])
            .map_err(reject("album", id, reference, referenced))
            .map(|_| ())
    }

    fn insert_object(&mut self, entry: &ObjectEntry) -> Result<(), CatalogError> {
        let id = entry.id.to_string();
        // Read first, so a re-offered identity is reported the way the contract
        // names it. The primary key and the immutability trigger are what keep it
        // true when another writer wins the race between the read and the write.
        if let Some(stored) = self.connection.entry(&id)? {
            return if stored == *entry {
                Err(CatalogError::AlreadyExists {
                    table: "object",
                    id,
                })
            } else {
                Err(CatalogError::IdentityImmutable {
                    id: entry.id.clone(),
                })
            };
        }
        let album = entry.album.to_string();
        let content = entry.content.0.clone();
        let metadata: Vec<String> = entry
            .authorized_metadata
            .iter()
            .map(|blob| blob.0.clone())
            .collect();
        if metadata.len() > i16::MAX as usize {
            return Err(backend(format!(
                "an entry carries {} authorized metadata references, more than the \
                 catalog can address by position",
                metadata.len()
            )));
        }
        let runtime = self.connection.runtime.clone();
        let client = &mut self.connection.client;
        let refused_write = reject("object", id.clone(), "album", album.clone());
        let written = runtime
            .block_on(async move {
                let transaction = client.transaction().await?;
                transaction
                    .execute(INSERT_OBJECT, &[&id, &album, &content])
                    .await?;
                for (index, blob) in metadata.iter().enumerate() {
                    // The schema addresses metadata by a smallint position; the
                    // over-long entry is refused above rather than truncated here.
                    debug_assert!(index <= i16::MAX as usize);
                    let position = index as i16;
                    transaction
                        .execute(INSERT_OBJECT_METADATA, &[&id, &position, blob])
                        .await?;
                }
                transaction.commit().await
            })
            .map_err(refused_write);
        match written {
            Err(CatalogError::AlreadyExists { .. }) => self.refuse_raced_object(entry),
            other => other,
        }
    }

    fn append_membership_events(
        &mut self,
        events: &[MembershipEvent],
    ) -> Result<Membership, CatalogError> {
        let subject = match events.first() {
            Some(first) => first.membership.to_string(),
            None => return Err(CatalogError::EmptyEventBatch),
        };
        let rows: Vec<EventRow> = events.iter().map(event_row).collect();
        let stored_query = events_query("membership_id");
        let runtime = self.connection.runtime.clone();
        let client = &mut self.connection.client;
        runtime.block_on(async move {
            // READ COMMITTED is set here rather than inherited from the server's
            // default: the stored log is read after the lock is taken, and only
            // a statement-level snapshot sees what the previous holder of the
            // lock committed. A REPEATABLE READ default would freeze the
            // snapshot at the first statement, before the lock.
            let transaction = client
                .build_transaction()
                .isolation_level(IsolationLevel::ReadCommitted)
                .start()
                .await
                .map_err(refused)?;
            // The joined log is validated inside the transaction and behind the
            // lock, so a second appender for the same membership validates
            // against what this one wrote rather than against the snapshot it
            // read before it: the log the archive keeps is the log that was
            // checked.
            transaction
                .execute(LOCK_MEMBERSHIP_LOG, &[&subject])
                .await
                .map_err(refused)?;
            let stored: Vec<MembershipEvent> = transaction
                .query(stored_query.as_str(), &[&subject])
                .await
                .map_err(refused)?
                .iter()
                .map(event_from_row)
                .collect::<Result<Vec<MembershipEvent>, CatalogError>>()?;
            let record = catalog_store::validate_appended_log(&stored, events)?;
            for row in rows {
                let (id, membership, family, member, actor, at_unix, kind, from, to) = row;
                transaction
                    .execute(
                        INSERT_MEMBERSHIP_EVENT,
                        &[
                            &id,
                            &membership,
                            &family,
                            &member,
                            &actor,
                            &at_unix,
                            &kind,
                            &from,
                            &to,
                        ],
                    )
                    .await
                    .map_err(|error| {
                        if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
                            CatalogError::AlreadyExists {
                                table: "membership_event",
                                id: id.clone(),
                            }
                        } else {
                            refused(error)
                        }
                    })?;
            }
            transaction.commit().await.map_err(refused)?;
            Ok(record)
        })
    }

    fn user(&self, id: &UserId) -> Result<Option<User>, CatalogError> {
        let id = id.to_string();
        self.connection
            .row(SELECT_USER, &[&id])
            .map_err(refused)?
            .map(|row| {
                Ok(User {
                    id: UserId::read(row.get("id"))?,
                })
            })
            .transpose()
    }

    fn album(&self, id: &AlbumId) -> Result<Option<Album>, CatalogError> {
        let id = id.to_string();
        let row = self
            .connection
            .row(
                "SELECT id, vault_id, family_id FROM catalog.album WHERE id = $1",
                &[&id],
            )
            .map_err(refused)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let vault: Option<String> = row.get("vault_id");
        let family: Option<String> = row.get("family_id");
        let owner = match (vault, family) {
            (Some(vault), None) => OwnerContext::Personal(VaultId::read(vault)?),
            (None, Some(family)) => OwnerContext::Shared(FamilyId::read(family)?),
            _ => {
                return Err(backend("an album row must name exactly one owner context"));
            }
        };
        Ok(Some(Album {
            id: AlbumId::read(row.get("id"))?,
            owner,
        }))
    }

    fn object(&self, id: &ObjectId) -> Result<Option<ObjectEntry>, CatalogError> {
        let id = id.to_string();
        self.connection.entry(&id)
    }

    fn album_objects(&self, album: &AlbumId) -> Result<Vec<ObjectEntry>, CatalogError> {
        let id = album.to_string();
        let statement = entries_query("WHERE o.album_id = $1", "");
        self.connection.entries(&statement, &[&id])
    }

    fn vaults_of(&self, user: &UserId) -> Result<Vec<VaultId>, CatalogError> {
        let id = user.to_string();
        self.connection
            .rows(
                "SELECT id FROM catalog.vault WHERE owner_id = $1 ORDER BY id",
                &[&id],
            )
            .map_err(refused)?
            .iter()
            .map(|row| VaultId::read(row.get("id")))
            .collect()
    }

    fn albums_in(&self, owner: &OwnerContext) -> Result<Vec<AlbumId>, CatalogError> {
        let (statement, id) = match owner {
            OwnerContext::Personal(vault) => (
                "SELECT id FROM catalog.album WHERE vault_id = $1 ORDER BY id",
                vault.to_string(),
            ),
            OwnerContext::Shared(family) => (
                "SELECT id FROM catalog.album WHERE family_id = $1 ORDER BY id",
                family.to_string(),
            ),
        };
        self.connection
            .rows(statement, &[&id])
            .map_err(refused)?
            .iter()
            .map(|row| AlbumId::read(row.get("id")))
            .collect()
    }

    fn events_for_member(&self, user: &UserId) -> Result<Vec<MembershipEvent>, CatalogError> {
        let id = user.to_string();
        self.events_matching("member_id", &id)
    }

    fn events_for_family(&self, family: &FamilyId) -> Result<Vec<MembershipEvent>, CatalogError> {
        let id = family.to_string();
        self.events_matching("family_id", &id)
    }

    fn enumerate_objects(
        &self,
        after: Option<&ObjectId>,
        limit: usize,
    ) -> Result<Vec<ObjectEntry>, CatalogError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        match after {
            None => {
                let statement = entries_query("", "LIMIT $1");
                self.connection.entries(&statement, &[&limit])
            }
            Some(id) => {
                let cursor = id.to_string();
                let statement = entries_query("WHERE o.id > $1", "LIMIT $2");
                self.connection.entries(&statement, &[&cursor, &limit])
            }
        }
    }
}
