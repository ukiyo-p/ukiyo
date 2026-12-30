//! Applies, reverses, or reports the catalog migrations against one database.
//!
//! Usage:
//!
//! ```text
//! UKIYO_POSTGRES_URL=postgres://ukiyo@127.0.0.1:5432/ukiyo \
//!     cargo run -p catalog_postgres --bin catalog_migrate -- apply [migrations-dir]
//! ```
//!
//! CI runs `apply` against a disposable service container before the persistence
//! tests, so the suite always runs against a schema built from empty, and a script
//! that fails to apply fails the build.
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use catalog_postgres::migrate::{self, MigrationError};

fn main() -> ExitCode {
    let mut arguments = env::args().skip(1);
    let command = arguments.next();
    let Some(command) = command else {
        return usage();
    };
    let url = match env::var("UKIYO_POSTGRES_URL") {
        Ok(url) => url,
        Err(_) => {
            eprintln!("UKIYO_POSTGRES_URL must name the catalog database");
            return ExitCode::FAILURE;
        }
    };
    let directory = arguments
        .next()
        .map(PathBuf::from)
        .unwrap_or_else(migrate::default_migrations_dir);

    let outcome = match command.as_str() {
        "apply" => migrate::apply(&url, &directory).map(|report| {
            let applied = if report.applied.is_empty() {
                "nothing".to_string()
            } else {
                report
                    .applied
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let head = report
                .head
                .map_or_else(|| "none".to_string(), |version| version.to_string());
            println!("applied {applied}; schema head {head}");
        }),
        "reverse" => migrate::reverse(&url, &directory).map(|reversed| {
            let reversed = reversed.map_or_else(
                || "nothing (no migration applied)".to_string(),
                |version| version.to_string(),
            );
            let head = migrate::applied(&url)
                .map(|versions| {
                    versions
                        .last()
                        .map_or_else(|| "none".to_string(), |version| version.to_string())
                })
                .unwrap_or_else(|_| "unknown".to_string());
            println!("reversed {reversed}; schema head {head}");
        }),
        "status" => migrate::applied(&url).map(|versions| {
            println!(
                "applied versions: {}",
                if versions.is_empty() {
                    "none".to_string()
                } else {
                    versions
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                }
            );
        }),
        _ => return usage(),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => report(error),
    }
}

fn report(error: MigrationError) -> ExitCode {
    eprintln!("catalog migration failed: {error}");
    ExitCode::FAILURE
}

fn usage() -> ExitCode {
    eprintln!("usage: catalog_migrate apply|reverse|status [migrations-dir]");
    ExitCode::FAILURE
}
