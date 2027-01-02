//! The catalog's migration runner.
//!
//! Migrations are plain SQL files in the repository's `migrations/` directory, named
//! `NNNN_name.up.sql` with an optional `NNNN_name.down.sql` for the ones that can be
//! undone. The runner owns exactly two objects — the `catalog` schema and the
//! `catalog.schema_migrations` ledger — and every migration runs in its own
//! transaction, so a migration that fails halfway leaves the database exactly as it
//! was and the ledger says nothing about it.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::Connection;

/// Creates the schema and the ledger every run is recorded in.
const LEDGER_DDL: &str = "CREATE SCHEMA IF NOT EXISTS catalog; \
     CREATE TABLE IF NOT EXISTS catalog.schema_migrations ( \
         version integer PRIMARY KEY, \
         name text NOT NULL, \
         applied_at_unix bigint NOT NULL CHECK (applied_at_unix >= 0));";
const LEDGER_INSERT: &str =
    "INSERT INTO catalog.schema_migrations (version, name, applied_at_unix) VALUES ($1, $2, $3)";
const LEDGER_DELETE: &str = "DELETE FROM catalog.schema_migrations WHERE version = $1";
const LEDGER_SELECT: &str = "SELECT version, name FROM catalog.schema_migrations ORDER BY version";

/// One migration found on disk.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Migration {
    /// The ordering key: the leading number of the file name.
    pub version: u32,
    /// The descriptive part of the file name.
    pub name: String,
    /// The forward script, which must exist.
    pub up: PathBuf,
    /// The reverse script, when the migration declares itself reversible.
    pub down: Option<PathBuf>,
}

/// Why a migration could not be discovered, read, or applied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MigrationError {
    /// The migrations directory could not be read.
    Unreadable {
        /// The directory that was asked for.
        directory: PathBuf,
        /// What the operating system said.
        reason: String,
    },
    /// A file is not named `NNNN_name.up.sql` or `NNNN_name.down.sql`.
    UnexpectedName {
        /// The file that could not be interpreted.
        file: String,
    },
    /// A reverse script has no forward script of the same version.
    OrphanedReverse {
        /// The version whose `.down.sql` has no `.up.sql`.
        version: u32,
    },
    /// A reverse script and the forward script of its version have different names,
    /// so the reverse would undo something other than what was applied.
    MismatchedReverse {
        /// The version both files claim.
        version: u32,
        /// The forward script.
        up: String,
        /// The reverse script whose name differs.
        down: String,
    },
    /// Two forward scripts claim the same version.
    DuplicateVersion {
        /// The version claimed twice.
        version: u32,
        /// The first file to claim it.
        first: String,
        /// The file that claimed it again.
        second: String,
    },
    /// A migration file could not be read.
    UnreadableFile {
        /// The file that failed.
        file: PathBuf,
        /// What the operating system said.
        reason: String,
    },
    /// The applied migration has no reverse script.
    NotReversible {
        /// The version that cannot be undone.
        version: u32,
        /// The migration's name.
        name: String,
    },
    /// A migration is applied but no longer exists on disk.
    MissingFromDisk {
        /// The version recorded in the ledger.
        version: u32,
    },
    /// The ledger records a different name for a version than the file on disk
    /// carries, so the file is not the migration that was applied.
    NameMismatch {
        /// The version both claim.
        version: u32,
        /// The name the ledger recorded when the migration was applied.
        recorded: String,
        /// The name of the migration found on disk.
        on_disk: String,
    },
    /// The database refused the migration, which failed the transaction.
    Backend {
        /// What the database said.
        reason: String,
    },
}

impl fmt::Display for MigrationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { directory, reason } => {
                write!(formatter, "cannot read {directory:?}: {reason}")
            }
            Self::UnexpectedName { file } => write!(
                formatter,
                "{file} is not named NNNN_name.up.sql or NNNN_name.down.sql"
            ),
            Self::OrphanedReverse { version } => write!(
                formatter,
                "migration {version} has a .down.sql but no .up.sql"
            ),
            Self::MismatchedReverse { version, up, down } => write!(
                formatter,
                "migration {version}: {down} does not carry the name of {up}"
            ),
            Self::DuplicateVersion {
                version,
                first,
                second,
            } => write!(
                formatter,
                "version {version} is claimed by {first} and again by {second}"
            ),
            Self::UnreadableFile { file, reason } => {
                write!(formatter, "cannot read {file:?}: {reason}")
            }
            Self::NotReversible { version, name } => {
                write!(formatter, "migration {version} ({name}) has no .down.sql")
            }
            Self::MissingFromDisk { version } => write!(
                formatter,
                "version {version} is applied but no longer exists under migrations/"
            ),
            Self::NameMismatch {
                version,
                recorded,
                on_disk,
            } => write!(
                formatter,
                "version {version} was applied as {recorded} but migrations/ now holds {on_disk}"
            ),
            Self::Backend { reason } => write!(formatter, "catalog migration failed: {reason}"),
        }
    }
}

impl std::error::Error for MigrationError {}

/// Where the repository keeps its migrations, relative to this crate.
pub fn default_migrations_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../migrations")
}

/// Create an empty database, for a disposable test or CI schema.
///
/// `admin_url` names the server through an existing database (the runner's own
/// target is usually enough); `name` is created, not reused, so the caller is
/// asking for a catalog that has never existed.
pub fn create_database(admin_url: &str, name: &str) -> Result<(), String> {
    validate_identifier(name)?;
    let database = Connection::open(admin_url)?;
    database
        .batch(&format!("CREATE DATABASE {name}"))
        .map_err(|error| format!("cannot create database {name}: {error}"))
}

/// Drop a database and everything in it, terminating connections still using it.
pub fn drop_database(admin_url: &str, name: &str) -> Result<(), String> {
    validate_identifier(name)?;
    let database = Connection::open(admin_url)?;
    database
        .batch(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .map_err(|error| format!("cannot drop database {name}: {error}"))
}

/// Guards the two functions above, which interpolate a name into DDL: only the
/// lowercase identifier shape this repository generates for throwaway databases is
/// accepted, so a name can never smuggle a statement.
fn validate_identifier(name: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name.len() <= 63
        && name.starts_with(|character: char| character.is_ascii_lowercase())
        && name.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
        });
    if valid {
        Ok(())
    } else {
        Err(format!(
            "{name} is not a lowercase identifier this runner may create"
        ))
    }
}

/// The migrations on disk, in ascending version order.
///
/// Naming is validated here rather than trusted: a file that is not
/// `NNNN_name.up.sql`, a reverse script with no forward script, and two forward
/// scripts sharing a version are all refused before a statement is run. So is a
/// reverse script whose name differs from its forward script's, which also covers
/// two reverse scripts claiming one version: only one can carry the forward name.
pub fn discover(directory: &Path) -> Result<Vec<Migration>, MigrationError> {
    let unreadable = |reason: std::io::Error| MigrationError::Unreadable {
        directory: directory.to_path_buf(),
        reason: reason.to_string(),
    };
    let entries = fs::read_dir(directory).map_err(unreadable)?;
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|kind| kind == "sql"))
        .collect();
    files.sort();

    let mut parsed: Vec<(u32, bool, String, PathBuf)> = Vec::new();
    for path in files {
        let displayed = path.display().to_string();
        let stem = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or_else(|| MigrationError::UnexpectedName {
                file: displayed.clone(),
            })?;
        let (stem, side) = stem
            .rsplit_once('.')
            .ok_or_else(|| MigrationError::UnexpectedName {
                file: displayed.clone(),
            })?;
        let (digits, name) =
            stem.split_once('_')
                .ok_or_else(|| MigrationError::UnexpectedName {
                    file: displayed.clone(),
                })?;
        let version: u32 = digits.parse().map_err(|_| MigrationError::UnexpectedName {
            file: displayed.clone(),
        })?;
        if name.is_empty() {
            return Err(MigrationError::UnexpectedName { file: displayed });
        }
        match side {
            "up" => parsed.push((version, true, name.to_string(), path)),
            "down" => parsed.push((version, false, name.to_string(), path)),
            _ => return Err(MigrationError::UnexpectedName { file: displayed }),
        }
    }

    // Forward scripts are read before reverse ones: `NNNN_name.down.sql` sorts
    // ahead of `NNNN_name.up.sql`, and a reverse has nothing to attach to until the
    // forward it belongs to is known.
    let mut found: BTreeMap<u32, Migration> = BTreeMap::new();
    for (version, forward, name, path) in &parsed {
        if !forward {
            continue;
        }
        if let Some(existing) = found.insert(
            *version,
            Migration {
                version: *version,
                name: name.clone(),
                up: path.clone(),
                down: None,
            },
        ) {
            return Err(MigrationError::DuplicateVersion {
                version: *version,
                first: existing.up.display().to_string(),
                second: path.display().to_string(),
            });
        }
    }
    for (version, forward, name, path) in &parsed {
        if *forward {
            continue;
        }
        let migration = found
            .get_mut(version)
            .ok_or_else(|| MigrationError::OrphanedReverse { version: *version })?;
        if migration.name != *name {
            return Err(MigrationError::MismatchedReverse {
                version: *version,
                up: migration.up.display().to_string(),
                down: path.display().to_string(),
            });
        }
        migration.down = Some(path.clone());
    }
    Ok(found.into_values().collect())
}

/// What [`apply`] changed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
    /// The versions this run applied, in the order it applied them.
    pub applied: Vec<u32>,
    /// The highest version now applied, newest head of the schema.
    pub head: Option<u32>,
}

/// The versions already recorded in the ledger, ascending.
pub fn applied(url: &str) -> Result<Vec<u32>, MigrationError> {
    let database = Connection::open(url).map_err(|reason| MigrationError::Backend { reason })?;
    applied_of(&database)
}

fn applied_of(database: &Connection) -> Result<Vec<u32>, MigrationError> {
    Ok(ledger_of(database)?
        .into_iter()
        .map(|(version, _)| version)
        .collect())
}

/// The ledger's rows, ascending by version, each with the name it was applied under.
fn ledger_of(database: &Connection) -> Result<Vec<(u32, String)>, MigrationError> {
    let backend = |error: tokio_postgres::Error| MigrationError::Backend {
        reason: error.to_string(),
    };
    database
        .rows(LEDGER_SELECT, &[])
        .map_err(backend)?
        .iter()
        .map(|row| {
            let version = u32::try_from(row.get::<_, i32>("version")).map_err(|_| {
                MigrationError::Backend {
                    reason: "the ledger holds a negative version".to_string(),
                }
            })?;
            Ok((version, row.get::<_, String>("name")))
        })
        .collect()
}

/// Refuses a migration on disk that is not the one the ledger recorded under its
/// version. A version absent from disk is not judged here: `reverse` reports it.
fn check_ledger_names(
    ledger: &[(u32, String)],
    migrations: &[Migration],
) -> Result<(), MigrationError> {
    for (version, recorded) in ledger {
        let on_disk = migrations
            .iter()
            .find(|candidate| candidate.version == *version);
        if let Some(found) = on_disk.filter(|found| found.name != *recorded) {
            return Err(MigrationError::NameMismatch {
                version: *version,
                recorded: recorded.clone(),
                on_disk: found.name.clone(),
            });
        }
    }
    Ok(())
}

fn read_up(migration: &Migration) -> Result<String, MigrationError> {
    fs::read_to_string(&migration.up).map_err(|error| MigrationError::UnreadableFile {
        file: migration.up.clone(),
        reason: error.to_string(),
    })
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or_default()
}

/// Apply every migration the ledger does not already hold, from empty if nothing
/// has been applied.
///
/// Each migration runs in its own transaction together with its ledger row, so a
/// script that fails partway leaves no partial schema and no ledger entry behind.
pub fn apply(url: &str, directory: &Path) -> Result<Report, MigrationError> {
    let migrations = discover(directory)?;
    let mut database =
        Connection::open(url).map_err(|reason| MigrationError::Backend { reason })?;
    database
        .batch(LEDGER_DDL)
        .map_err(|error| MigrationError::Backend {
            reason: error.to_string(),
        })?;
    let ledger = ledger_of(&database)?;
    check_ledger_names(&ledger, &migrations)?;
    let already: Vec<u32> = ledger.iter().map(|(version, _)| *version).collect();
    let mut report = Report {
        applied: Vec::new(),
        head: already.iter().next_back().copied(),
    };
    for migration in migrations {
        if already.contains(&migration.version) {
            continue;
        }
        let sql = read_up(&migration)?;
        let version = i32::try_from(migration.version).map_err(|_| MigrationError::Backend {
            reason: format!(
                "migration version {} does not fit an integer",
                migration.version
            ),
        })?;
        let name = migration.name.clone();
        let applied_at = now_unix();
        let runtime = database.runtime.clone();
        let client = &mut database.client;
        runtime
            .block_on(async move {
                let transaction = client
                    .transaction()
                    .await
                    .map_err(|error| error.to_string())?;
                transaction
                    .batch_execute(&sql)
                    .await
                    .map_err(|error| error.to_string())?;
                transaction
                    .execute(LEDGER_INSERT, &[&version, &name, &applied_at])
                    .await
                    .map_err(|error| error.to_string())?;
                transaction
                    .commit()
                    .await
                    .map_err(|error| error.to_string())
            })
            .map_err(|reason| MigrationError::Backend { reason })?;
        report.applied.push(migration.version);
        report.head = Some(migration.version);
    }
    Ok(report)
}

/// Reverse the most recently applied migration, if it declares itself reversible.
///
/// Returns the version that was undone, or `None` when nothing is applied. The
/// reverse script and its ledger row are removed in one transaction.
pub fn reverse(url: &str, directory: &Path) -> Result<Option<u32>, MigrationError> {
    let migrations = discover(directory)?;
    let mut database =
        Connection::open(url).map_err(|reason| MigrationError::Backend { reason })?;
    let ledger = ledger_of(&database)?;
    check_ledger_names(&ledger, &migrations)?;
    let Some(highest) = ledger.last().map(|(version, _)| *version) else {
        return Ok(None);
    };
    let migration = migrations
        .iter()
        .find(|candidate| candidate.version == highest)
        .ok_or(MigrationError::MissingFromDisk { version: highest })?;
    let down = migration
        .down
        .clone()
        .ok_or_else(|| MigrationError::NotReversible {
            version: migration.version,
            name: migration.name.clone(),
        })?;
    let sql = fs::read_to_string(&down).map_err(|error| MigrationError::UnreadableFile {
        file: down,
        reason: error.to_string(),
    })?;
    let version = i32::try_from(highest).map_err(|_| MigrationError::Backend {
        reason: format!("migration version {highest} does not fit an integer"),
    })?;
    let runtime = database.runtime.clone();
    let client = &mut database.client;
    runtime
        .block_on(async move {
            let transaction = client
                .transaction()
                .await
                .map_err(|error| error.to_string())?;
            transaction
                .batch_execute(&sql)
                .await
                .map_err(|error| error.to_string())?;
            transaction
                .execute(LEDGER_DELETE, &[&version])
                .await
                .map_err(|error| error.to_string())?;
            transaction
                .commit()
                .await
                .map_err(|error| error.to_string())
        })
        .map_err(|reason| MigrationError::Backend { reason })?;
    Ok(Some(highest))
}
