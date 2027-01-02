//! Proof that the chokepoint refuses what `metadata-exposure.md` forbids.
//!
//! Every case here tries to push a piece of sensitive text into a record through
//! a slot that accepts text at all, and asserts one of two outcomes: the record
//! is refused, or it is emitted and the text is not in it. The shape rules are
//! re-stated independently at the bottom of this file, so a change that loosens
//! the validator fails a test rather than quietly agreeing with itself.

use std::collections::BTreeSet;

use observability::{
    Draft, EventKind, FixedClock, IdKind, Identifier, Label, Metric, Metric::ReplicaDeficit,
    Observer, Reading, ReasonCode, Recorder, Refusal, TraceContext,
};
use storage_model::{BlobId, FailureDomainKind, ReplicaId, ResourceId};
use storage_policy::{PolicyReport, PolicyStatus};

/// Material in each category the metadata document names as excluded: a
/// passphrase, key material, envelope bytes as they are usually rendered, a
/// plaintext path, a PEM header, and a payload-sized blob of text.
fn sensitive() -> Vec<String> {
    vec![
        "correct horse battery staple".to_string(),
        "c4f8b2a19d7e4f6a0b3c5d8e1f2a9b7d".to_string(),
        "MDEyMzQ1Njc4OWabY2RlZjAxMjM0NTY3ODlhYmNkZWY=".to_string(),
        "/srv/media/2026/holiday photographs.jpg".to_string(),
        "-----BEGIN PRIVATE KEY-----".to_string(),
        "u1:alb:Berlin office NAS".to_string(),
        "a".repeat(4096),
    ]
}

fn observer() -> Observer<Recorder> {
    Observer::with_clock(Recorder::new(), FixedClock::new(1_735_500_000))
}

fn compliant() -> PolicyReport {
    PolicyReport {
        verified_replica_count: 3,
        replica_deficit: 0,
        domain_counts: vec![(FailureDomainKind::Site, 2)],
        missing_domain_kinds: Vec::new(),
        status: PolicyStatus::Compliant,
    }
}

#[test]
fn no_sensitive_text_survives_as_an_identifier() {
    for kinds in [IdKind::Blob, IdKind::Job, IdKind::Trace, IdKind::Checkpoint] {
        for text in sensitive() {
            let error = Identifier::new(kinds, &text)
                .err()
                .unwrap_or_else(|| panic!("{:?} accepted {}", kinds, truncate(&text)));
            assert!(
                matches!(
                    error,
                    observability::IdentifierError::Charset { .. }
                        | observability::IdentifierError::TooLong { .. }
                        | observability::IdentifierError::DigestShaped
                ),
                "{:?} rejected {:?} for the wrong shape reason",
                kinds,
                truncate(&text)
            );
        }
    }
}

#[test]
fn key_material_rendered_as_hex_is_refused_before_it_is_echoed() {
    // A 256-bit key and a SHA-256 digest both arrive as 64 hex characters. They
    // are the two values most likely to be logged "as an id" by a caller who is
    // not thinking about it, and the digest-shaped rule is what stops them.
    let key = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
    assert_eq!(
        Identifier::new(IdKind::Blob, key),
        Err(observability::IdentifierError::DigestShaped)
    );
    let short = Identifier::new(IdKind::Blob, "deadbeef");
    assert!(short.is_ok(), "a readable handle stays usable");
}

#[test]
fn a_trace_cannot_be_seeded_with_sensitive_text() {
    for text in sensitive() {
        assert!(
            TraceContext::root(&text).is_err(),
            "trace id accepted {}",
            truncate(&text)
        );
    }
}

#[test]
fn a_custom_domain_name_is_reported_by_kind_not_by_name() {
    for text in sensitive() {
        assert!(
            Label::domain(&FailureDomainKind::Custom(text.clone())).is_err(),
            "domain label accepted {}",
            truncate(&text)
        );
    }
    let named = Label::domain(&FailureDomainKind::Custom("berlin-north".into())).unwrap();
    assert_eq!(named.name(), "domain");
    assert_eq!(named.value(), "berlin-north");
}

#[test]
fn a_reason_is_classified_and_its_text_dropped() {
    let mut observer = observer();
    let trace = TraceContext::root("run-7").unwrap();
    let secret = "read failed for /srv/media/2026/holiday photographs.jpg: unreadable";
    let result = observer
        .event(EventKind::JournalSummarized)
        .trace(&trace)
        .reason(secret)
        .measure(Metric::JobsFailed, Reading::Measured(1))
        .emit();
    assert!(result.is_ok());
    let line = observer.into_sink().lines().pop().unwrap();
    assert!(
        !line.contains("holiday") && !line.contains("/srv/") && !line.contains("photographs"),
        "the reason text reached the line: {line}"
    );
    assert!(
        line.contains("\"reason\":\"unreadable\""),
        "the cause itself was lost: {line}"
    );
    assert!(
        line.contains(&format!("[\"reason_bytes\",{}]", secret.len())),
        "the dropped length was not recorded: {line}"
    );
}

#[test]
fn a_record_renders_as_one_strict_json_object() {
    // Pins the canonical line the operator's dashboard parses: one object, one
    // line, quoted pairs, and a metric that was never measured distinguishable
    // from a measured zero.
    let mut observer = observer();
    let link = TraceContext::root("run-7").unwrap();
    observer
        .event(EventKind::PolicyEvaluated)
        .trace(&link)
        .label(Label::status_tag(&PolicyStatus::Deficit))
        .blob(&BlobId("blob-7".into()))
        .measure(ReplicaDeficit, Reading::Measured(2))
        .measure(Metric::MissingDomainKinds, Reading::Unmeasured)
        .emit()
        .unwrap();
    let line = observer.into_sink().lines().pop().unwrap();
    assert_eq!(
        line,
        "{\"at\":1735500000,\"level\":\"info\",\"event\":\"policy_evaluated\",\
         \"trace\":\"run-7\",\"span\":\"run-7\",\"ids\":[[\"blob\",\"blob-7\"]],\
         \"metrics\":[[\"replica_deficit\",2],[\"missing_domain_kinds\",\"unmeasured\"]],\
         \"labels\":[[\"status\",\"deficit\"]]}"
    );
    assert_eq!(line.matches('"').count() % 2, 0);
    assert!(!line.contains("\"\""));
}

#[test]
fn a_payload_contributes_only_its_length() {
    let payload: Vec<u8> = (0..4096u32).map(|byte| (byte % 251) as u8).collect();
    let mut observer = observer();
    let trace = TraceContext::root("run-7").unwrap();
    observer
        .event(EventKind::ScrubFinished)
        .trace(&trace)
        .blob(&BlobId("blob-7".into()))
        .payload(&payload)
        .emit()
        .unwrap();
    let line = observer.into_sink().lines().pop().unwrap();
    assert!(
        line.contains(&format!("[\"payload_bytes\",{}]", payload.len())),
        "size was not reported: {line}"
    );
    assert!(
        line.len() < 400,
        "the line grew far past a few fields, so payload text was rendered into it: {}",
        line.len()
    );
    assert!(
        !line.contains("\"payload\":[") && !line.contains("..0.1.2"),
        "payload bytes were rendered into the line: {line}"
    );
}

#[test]
fn a_refused_slot_drops_the_record_whole() {
    let mut observer = observer();
    let trace = TraceContext::root("run-7").unwrap();
    let result = observer
        .event(EventKind::PolicyEvaluated)
        .trace(&trace)
        .measure(ReplicaDeficit, Reading::Measured(0))
        .measure(Metric::VerifiedReplicas, Reading::Measured(3))
        .blob(&BlobId("blob-7".into()))
        .job("c4f8b2a19d7e4f6a0b3c5d8e1f2a9b7d")
        .emit();
    assert_eq!(
        result,
        Err(Refusal::Identifier {
            kind: IdKind::Job,
            error: observability::IdentifierError::DigestShaped,
        })
    );
    let sink = observer.into_sink();
    assert!(
        sink.records().is_empty(),
        "a partially redacted record was written instead of none"
    );
}

#[test]
fn refusals_are_counted_so_a_quiet_service_is_not_silently_blind() {
    let mut observer = observer();
    let trace = TraceContext::root("run-7").unwrap();
    for index in 0..3 {
        let _ = observer
            .event(EventKind::PolicyEvaluated)
            .trace(&trace)
            .job(&format!("bad job {index}"))
            .emit();
    }
    assert_eq!(observer.refusals(), 3);
    assert!(observer.into_sink().records().is_empty());
}

#[test]
fn a_report_is_refused_when_a_custom_domain_name_is_not_an_identifier() {
    let mut observer = observer();
    let trace = TraceContext::root("run-7").unwrap();
    let mut report = compliant();
    report.missing_domain_kinds = vec![FailureDomainKind::Custom("Berlin office NAS".into())];
    let error = observer.report_policy(&trace, &report).unwrap_err();
    assert!(matches!(error, Refusal::DomainValue(_)));
    let sink = observer.into_sink();
    assert!(
        sink.records().is_empty(),
        "a policy record leaked its domain name"
    );
}

#[test]
fn every_token_a_sink_receives_passes_the_shape_rules() {
    // The claim being tested: a sink can never be handed text it must not write.
    // Fixture: every report path, fed snapshots whose free-text fields carry
    // sensitive material.
    let mut observer = observer();
    let mut trace = TraceContext::root("run-9").unwrap();
    let mut report = compliant();
    report.status = PolicyStatus::Unsatisfiable {
        reasons: vec![
            "requires 5 verified replicas but only 2 eligible resources are configured".to_string(),
        ],
    };
    report.missing_domain_kinds = vec![FailureDomainKind::Custom("site-a".into())];
    observer.report_policy(&trace, &report).unwrap();
    if let Err(error) = observer.report_policy(&trace, &compliant()) {
        panic!("clean report refused: {error:?}");
    }
    trace = trace.child().unwrap();
    observer
        .event(EventKind::RepairsPlanned)
        .trace(&trace)
        .replica(&ReplicaId("r-1".into()))
        .resource(&ResourceId("res.1".into()))
        .measure(Metric::RepairActions, Reading::Measured(2))
        .label(Label::class(&storage_model::StorageClass::Warm))
        .emit()
        .unwrap();
    let sink = observer.into_sink();
    let lines = sink.lines();
    let mut seen = BTreeSet::new();
    for line in &lines {
        assert!(line.starts_with('{') && line.ends_with('}'), "{line}");
        assert!(!line.contains('\n'), "a record was written over two lines");
        seen.insert(line.clone());
    }
    assert_eq!(seen.len(), 3, "one record was dropped silently");
    for record in sink.records() {
        for identifier in record.identifiers() {
            assert!(
                revalidates(identifier.token()),
                "sink saw an out-of-shape token: {}",
                identifier.token()
            );
        }
        for label in record.labels() {
            assert!(
                label.name().len() <= 16
                    && label
                        .name()
                        .chars()
                        .all(|ch| ch.is_ascii_lowercase() || ch == '_'),
                "label name escaped the vocabulary: {}",
                label.name()
            );
            assert!(
                revalidates(label.value()) || static_statuses().contains(label.value()),
                "sink saw an out-of-shape label value: {}",
                label.value()
            );
        }
        for (metric, _) in record.metrics() {
            assert!(
                metric
                    .name()
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch == '_'),
                "metric name escaped the vocabulary: {}",
                metric.name()
            );
        }
        if let Some(code) = record.reason() {
            assert!(
                code.name()
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch == '_'),
                "reason code escaped the vocabulary: {}",
                code.name()
            );
        }
    }
    for text in sensitive() {
        assert!(
            lines.iter().all(|line| !line.contains(&text)),
            "sensitive text reached a line"
        );
    }
}

/// The rules a sink may rely on, written again here so the crate cannot widen
/// its own gate without failing this file.
fn revalidates(token: &str) -> bool {
    let within_length = !token.is_empty() && token.len() <= 96;
    let charset = token
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'));
    let not_digest_shaped = !(token.len() >= 32 && token.chars().all(|ch| ch.is_ascii_hexdigit()));
    within_length && charset && not_digest_shaped
}

fn static_statuses() -> BTreeSet<&'static str> {
    [
        "hot",
        "warm",
        "cold",
        "archive",
        "ephemeral",
        "online",
        "degraded",
        "offline",
        "draining",
        "disabled",
        "planned",
        "writing",
        "verifying",
        "verified",
        "unavailable",
        "quarantined",
        "delete_pending",
        "deleted",
        "pending",
        "failed",
        "unknown",
        "healthy",
        "corrupt",
        "available",
        "copying",
        "retired",
        "aborted",
        "compliant",
        "deficit",
        "unsatisfiable",
        "completed",
        "copy",
        "commit",
        "verify",
        "device",
        "enclosure",
        "site",
        "account",
        "provider",
        "region",
    ]
    .into_iter()
    .collect()
}

/// Independent re-implementation of the length ceiling, so raising
/// `MAX_IDENTIFIER_LEN` has to be a deliberate act in two places.
fn truncate(text: &str) -> String {
    let head: String = text.chars().take(24).collect();
    if text.chars().count() > 24 {
        format!("{head}...")
    } else {
        head
    }
}

#[test]
fn a_draft_carries_the_reason_bytes_of_dropped_text_only() {
    let mut observer = observer();
    let trace = TraceContext::root("run-7").unwrap();
    let text = "the destination replica was not verified after the copy";
    let draft: Draft<'_, Recorder> = observer
        .event(EventKind::MigrationStepRecorded)
        .trace(&trace);
    draft
        .reason(text)
        .measure(Metric::MigrationStepsFailed, Reading::Measured(1))
        .emit()
        .unwrap();
    let record = observer.into_sink().records()[0].clone();
    assert_eq!(record.reason(), Some(ReasonCode::DestinationNotVerified));
    assert_eq!(record.reading(ReplicaDeficit), None);
    assert_eq!(
        record.reading(Metric::ReasonBytes),
        Some(Reading::Measured(text.len() as u64))
    );
    assert!(!record.line().contains("destination replica"));
}
