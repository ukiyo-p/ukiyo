//! A disposable, migrated database per test.
//!
//! Each test gets a database of its own, created empty and migrated from nothing,
//! so no rule can see another rule's rows and every rule proves the schema builds
//! from an empty database. Set `UKIYO_POSTGRES_URL` to a server the tests may create
//! databases on — CI's service container does exactly that. Without it the rules
//! return early and print why to stderr (`cargo test -- --nocapture` to see it), so
//! `cargo test --workspace` still passes on a machine with no database. CI sets the
//! variable, and there an unreachable database is a hard failure rather than a skip.

use std::env;
use std::sync::atomic::{AtomicU64, Ordering};

use catalog_postgres::migrate;

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// The server URL the tests were pointed at, if any.
fn admin_url() -> Option<String> {
    env::var("UKIYO_POSTGRES_URL")
        .ok()
        .filter(|url| !url.is_empty())
}

/// A database created for one test and dropped when it goes out of scope.
pub struct TestDatabase {
    admin: String,
    name: String,
    /// The connection string for this database.
    pub url: String,
}

impl TestDatabase {
    /// A migrated database for `rule`, or `None` when no server is configured.
    ///
    /// A failure to reach the configured server is a hard error, not a skip: the
    /// suite must not go green because the database was unreachable.
    pub fn migrated(rule: &str) -> Option<Self> {
        let admin = admin_url()?;
        let database = Self::create(&admin, rule).expect("the test database is created");
        let report = migrate::apply(&database.url, &migrate::default_migrations_dir())
            .expect("the catalog migrations apply to an empty database");
        assert!(
            !report.applied.is_empty(),
            "a fresh database must have migrations applied by this call, got head {report:?}"
        );
        Some(database)
    }

    /// An empty database with no migrations at all.
    pub fn unmigrated(rule: &str) -> Option<Self> {
        let admin = admin_url()?;
        Some(Self::create(&admin, rule).expect("the test database is created"))
    }

    fn create(admin: &str, rule: &str) -> Result<Self, String> {
        let nonce = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let process = std::process::id();
        let slug: String = rule
            .chars()
            .map(|character| {
                if character.is_ascii_lowercase() || character.is_ascii_digit() {
                    character
                } else {
                    '_'
                }
            })
            .collect();
        let name: String = format!("ukiyo_catalog_test_{slug}_{process}_{nonce}")
            .to_lowercase()
            .chars()
            .take(60)
            .collect();
        migrate::create_database(admin, &name)?;
        Ok(Self {
            admin: admin.to_string(),
            url: swap_database(&admin, &name),
            name,
        })
    }
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        let _ = migrate::drop_database(&self.admin, &self.name);
    }
}

/// The admin URL with its database replaced, so a test can reach its own database
/// with the same credentials.
fn swap_database(admin: &str, name: &str) -> String {
    match admin.rfind('/') {
        Some(index) => format!("{}{name}", &admin[..index + 1]),
        None => format!("{admin}/{name}"),
    }
}

/// Print why the suite did not run, and say what to set.
pub fn skipped_without_a_database(rule: &str) {
    eprintln!(
        "skipping {rule}: UKIYO_POSTGRES_URL is not set, so no PostgreSQL server to \
         create a disposable database on. CI sets it; locally, point it at a server you \
         are willing to create databases on."
    );
}
