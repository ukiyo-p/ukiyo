//! Fails the build when a new emission path walks around the chokepoint.
//!
//! A single component is only a chokepoint if nothing else can write. These
//! checks are the mechanical half of acceptance criterion 6: an ad-hoc `println!`
//! or a pulled-in logger in any other crate is a second emission path, and it is
//! caught here rather than in review.

use std::fs;
use std::path::{Path, PathBuf};

/// Text that would put an emission path outside the component.
const FORBIDDEN: &[&str] = &[
    "println!",
    "eprintln!",
    "print!",
    "eprint!",
    "dbg!",
    "stdout",
    "stderr",
    "tracing::",
    "log::info",
    "log::warn",
    "log::error",
    "log::debug",
    "log::trace",
];

/// Crates.io packages that would give a service its own log line format.
const FORBIDDEN_DEPENDENCIES: &[&str] = &["tracing", "log", "slog", "env_logger", "fern", "log4rs"];

/// Command-line tools an operator runs by hand or from CI. Their output is the
/// reply to that command, not service telemetry. Listed file by file, so a new
/// tool has to be added here on purpose.
const OPERATOR_TOOLS: &[&str] = &["crates/catalog/adapters/postgres/src/bin/catalog_migrate.rs"];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("the component sits two levels below the workspace root")
        .to_path_buf()
}

fn sources(root: &Path, extension: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if path.is_dir() {
                if name == "target" || name == ".git" || name == "node_modules" {
                    continue;
                }
                pending.push(path);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some(extension) {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

fn is_component(path: &Path) -> bool {
    path.to_string_lossy()
        .replace('\\', "/")
        .contains("crates/observability/")
}

fn is_operator_tool(path: &Path) -> bool {
    let path = path.to_string_lossy().replace('\\', "/");
    OPERATOR_TOOLS.iter().any(|tool| path.ends_with(tool))
}

fn is_test_harness(path: &Path) -> bool {
    path.to_string_lossy()
        .replace('\\', "/")
        .contains("/tests/")
}

#[test]
fn no_emission_path_outside_the_component_writes_text() {
    let mut violations = Vec::new();
    for file in sources(&repo_root(), "rs") {
        if is_component(&file) || is_test_harness(&file) || is_operator_tool(&file) {
            continue;
        }
        let text = fs::read_to_string(&file).expect("workspace source is not readable");
        for (number, line) in text.lines().enumerate() {
            let stripped = line.trim_start();
            if stripped.starts_with("//") {
                continue;
            }
            for needle in FORBIDDEN {
                if line.contains(needle) {
                    violations.push(format!(
                        "{}:{} mentions {needle}",
                        file.display(),
                        number + 1
                    ));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "emission paths outside crates/observability bypass the chokepoint:\n{}",
        violations.join("\n")
    );
}

#[test]
fn no_service_pulls_in_a_logger() {
    let mut violations = Vec::new();
    for manifest in sources(&repo_root(), "toml") {
        if is_component(&manifest) {
            continue;
        }
        let text = fs::read_to_string(&manifest).expect("manifest is not readable");
        for line in text.lines() {
            let key = line.split('=').next().unwrap_or_default().trim();
            if FORBIDDEN_DEPENDENCIES.contains(&key) {
                violations.push(format!(
                    "{} declares a {key} dependency",
                    manifest.display()
                ));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "a crate can format its own log lines:\n{}",
        violations.join("\n")
    );
}

#[test]
fn the_component_holds_exactly_one_stream_writer() {
    // The point of `Sink` is that a service hands validated records somewhere;
    // the crate owning two stream writers would own two formats again.
    let source = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"))
        .expect("the component's source is readable");
    assert_eq!(
        source.matches("std::io::stdout").count(),
        1,
        "exactly one writer may touch the process stream"
    );
    assert_eq!(
        source.matches("impl Sink for").count(),
        2,
        "StdoutSink and Recorder are the only sinks the crate ships"
    );
    assert_eq!(
        source.matches("fn line(&self) -> String").count(),
        1,
        "one formatter, on Record"
    );
}

#[test]
fn the_component_is_a_workspace_member() {
    let workspace = fs::read_to_string(repo_root().join("Cargo.toml")).unwrap();
    assert!(
        workspace.contains("\"crates/observability\""),
        "the component must be built and tested by cargo test --workspace"
    );
}
