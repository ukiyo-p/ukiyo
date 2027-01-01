//! Structured observability whose types cannot carry plaintext, secrets or
//! sensitive metadata.
//!
//! `docs/architecture/overview.md` demands that observability "exclude plaintext,
//! secrets and sensitive metadata", and `docs/architecture/metadata-exposure.md`
//! enumerates what an operator may legitimately see: resource ids, blob ids, job
//! ids, sizes, statuses, outcomes and durations. That list is a rule about
//! strings, and a rule about strings is normally enforced by reviewer attention.
//! Here it is enforced by the shape of the API.
//!
//! A record is assembled from four closed vocabularies and one validated token:
//!
//! - the **event**, the **metric** name and the **label** name are `&'static str`
//!   drawn from enums defined in this crate, so a caller cannot name a field
//!   after a user-visible title;
//! - an **identifier** is an [`Identifier`], refused unless it is a short token of
//!   `[A-Za-z0-9_.:-]` that does not look like a digest;
//! - a **reason** is a [`ReasonCode`] classified from the caller's text, which is
//!   then dropped, because `storage_scheduler::JobEvent::Failed` carries an
//!   unconstrained `String` into a durable record;
//! - a **payload** contributes its byte length and nothing else: no function here
//!   formats bytes into a record.
//!
//! Every emission path ends at the same chokepoint, [`Draft::emit`], which refuses
//! a record whole rather than writing one with a hole where a refused value
//! stood, and hands an already-built [`Record`] to a [`Sink`]. A sink therefore
//! cannot be the path that leaks, and [`Record::line`] is the only log formatter
//! in the workspace. `tests/redaction.rs` proves the vocabulary refuses the
//! sensitive categories; `tests/no_bypass.rs` fails the build when code outside
//! this crate writes to a stream or pulls in a logger, which is what keeps a new
//! emission path from walking around the chokepoint.
//!
//! The limit of the guarantee is stated plainly: refusing text by shape stops the
//! documented failure mode - a reason, path or digest reaching a log line because
//! a caller formatted it there. It cannot stop a caller who deliberately stores a
//! secret in a slot the vocabulary permits, such as a short alphanumeric job id.
//! That is a review question, not a type question.

use std::cell::Cell;
use std::io::Write as _;

use storage_integrity::{GatedScrubReport, RepairPlan, ScrubReport};
use storage_migration::{MigrationJob, MigrationPhase, MigrationStep, StepOutcome};
use storage_model::{
    AvailabilityStatus, BlobId, FailureDomainKind, IntegrityStatus, ReplicaId, ReplicaState,
    ResourceHealth, ResourceId, StorageClass, VerificationStatus,
};
use storage_policy::{PolicyReport, PolicyStatus};
use storage_scheduler::{JobEvent, JobJournal};

/// Longest token an [`Identifier`] may hold.
///
/// A payload, an envelope or a passphrase does not fit, so length is the first of
/// the three shape checks. Qualified catalog identifiers (`u1:alb:trip`) and
/// journal event identifiers (`<job>:<step>`) fit easily.
pub const MAX_IDENTIFIER_LEN: usize = 96;

/// Shortest all-hex token treated as a digest rather than an identifier.
///
/// A content digest is closer to the content it fingerprints than to a handle:
/// `metadata-exposure.md` allows blob ids precisely because they name a record
/// without describing its bytes. A bare 128-bit-or-longer run of hex in an
/// identifier slot is a payload fingerprint wearing the wrong hat, so it is
/// refused instead of echoed.
pub const MIN_DIGEST_SHAPED_LEN: usize = 32;

/// What a record is being said about. Closed: it names a field, and a field name
/// must not be text a caller invents at the call site.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum IdKind {
    Blob,
    Replica,
    Resource,
    Job,
    Event,
    Checkpoint,
    Trace,
    Span,
    ParentSpan,
}

impl IdKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Replica => "replica",
            Self::Resource => "resource",
            Self::Job => "job",
            Self::Event => "event",
            Self::Checkpoint => "checkpoint",
            Self::Trace => "trace",
            Self::Span => "span",
            Self::ParentSpan => "parent",
        }
    }
}

/// Why a token was refused as an [`Identifier`].
///
/// The variants carry positions and lengths, never the rejected text: an error
/// value is a string, and an error that quotes the offending input would become
/// the leak it was raised to prevent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentifierError {
    Empty,
    TooLong {
        length: usize,
    },
    /// Index of the first byte outside `[A-Za-z0-9_.:-]`.
    Charset {
        index: usize,
    },
    /// The token is all hex and at least [`MIN_DIGEST_SHAPED_LEN`] long.
    DigestShaped,
}

/// A token a record may carry, validated by [`Identifier::new`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Identifier {
    kind: IdKind,
    token: String,
}

impl Identifier {
    pub fn new(kind: IdKind, raw: &str) -> Result<Self, IdentifierError> {
        validate_token(raw)?;
        Ok(Self {
            kind,
            token: raw.to_string(),
        })
    }

    /// A blob handle. `BlobId` is an unvalidated `String` upstream, so it is
    /// checked here like any other text rather than trusted for being typed.
    pub fn blob(id: &BlobId) -> Result<Self, IdentifierError> {
        Self::new(IdKind::Blob, &id.0)
    }

    pub fn replica(id: &ReplicaId) -> Result<Self, IdentifierError> {
        Self::new(IdKind::Replica, &id.0)
    }

    pub fn resource(id: &ResourceId) -> Result<Self, IdentifierError> {
        Self::new(IdKind::Resource, &id.0)
    }

    pub fn kind(&self) -> IdKind {
        self.kind
    }

    pub fn token(&self) -> &str {
        &self.token
    }
}

fn validate_token(raw: &str) -> Result<(), IdentifierError> {
    if raw.is_empty() {
        return Err(IdentifierError::Empty);
    }
    if raw.len() > MAX_IDENTIFIER_LEN {
        return Err(IdentifierError::TooLong { length: raw.len() });
    }
    for (index, ch) in raw.char_indices() {
        if !(ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':')) {
            return Err(IdentifierError::Charset { index });
        }
    }
    if raw.len() >= MIN_DIGEST_SHAPED_LEN && raw.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(IdentifierError::DigestShaped);
    }
    Ok(())
}

/// What happened, from a closed set. No service invents its own event names, so a
/// log line and the query written against it cannot drift apart.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum EventKind {
    PolicyEvaluated,
    ScrubFinished,
    GatedScrubFinished,
    RepairsPlanned,
    RepairUnrepairable,
    JournalSummarized,
    MigrationStepRecorded,
    MigrationProgress,
}

impl EventKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::PolicyEvaluated => "policy_evaluated",
            Self::ScrubFinished => "scrub_finished",
            Self::GatedScrubFinished => "gated_scrub_finished",
            Self::RepairsPlanned => "repairs_planned",
            Self::RepairUnrepairable => "repair_unrepairable",
            Self::JournalSummarized => "journal_summarized",
            Self::MigrationStepRecorded => "migration_step_recorded",
            Self::MigrationProgress => "migration_progress",
        }
    }
}

/// How loud the record is.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// A number an operator is owed. Closed set: the PRD's reporting goal and
/// REQ-STO-006 name these quantities, and a metric whose name is free text is a
/// metric nobody can query.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Metric {
    /// Verified replicas that counted toward the policy.
    VerifiedReplicas,
    /// How many more verified replicas the policy asks for. Always present in a
    /// policy record, including when it is zero - see [`Reading`].
    ReplicaDeficit,
    /// Required failure-domain kinds with no counted copy.
    MissingDomainKinds,
    /// Blobs a gated pass left short of their requirement.
    BlobsInDeficit,
    ScrubHealthy,
    ScrubCorrupt,
    ScrubUnreadable,
    ReplicasQuarantined,
    ReplicasDeferred,
    QuarantinesWithheld,
    CopiesAlreadyQuarantined,
    RepairActions,
    RepairUnrepairable,
    JobsStarted,
    JobsFinished,
    JobsFailed,
    CheckpointsRecorded,
    MigrationStepsCompleted,
    MigrationStepsFailed,
    MigrationsRetired,
    MigrationsInFlight,
    MigrationsAborted,
    /// Bytes of a payload, and the only thing a payload ever contributes.
    PayloadBytes,
    /// Bytes of the text a [`ReasonCode`] was classified from, kept so a reader
    /// can tell a terse code from a swallowed sentence.
    ReasonBytes,
}

impl Metric {
    pub fn name(self) -> &'static str {
        match self {
            Self::VerifiedReplicas => "verified_replicas",
            Self::ReplicaDeficit => "replica_deficit",
            Self::MissingDomainKinds => "missing_domain_kinds",
            Self::BlobsInDeficit => "blobs_in_deficit",
            Self::ScrubHealthy => "scrub_healthy",
            Self::ScrubCorrupt => "scrub_corrupt",
            Self::ScrubUnreadable => "scrub_unreadable",
            Self::ReplicasQuarantined => "replicas_quarantined",
            Self::ReplicasDeferred => "replicas_deferred",
            Self::QuarantinesWithheld => "quarantines_withheld",
            Self::CopiesAlreadyQuarantined => "copies_already_quarantined",
            Self::RepairActions => "repair_actions",
            Self::RepairUnrepairable => "repair_unrepairable",
            Self::JobsStarted => "jobs_started",
            Self::JobsFinished => "jobs_finished",
            Self::JobsFailed => "jobs_failed",
            Self::CheckpointsRecorded => "checkpoints_recorded",
            Self::MigrationStepsCompleted => "migration_steps_completed",
            Self::MigrationStepsFailed => "migration_steps_failed",
            Self::MigrationsRetired => "migrations_retired",
            Self::MigrationsInFlight => "migrations_in_flight",
            Self::MigrationsAborted => "migrations_aborted",
            Self::PayloadBytes => "payload_bytes",
            Self::ReasonBytes => "reason_bytes",
        }
    }
}

/// A metric value that distinguishes "nothing is wrong" from "not measured",
/// which REQ-STO-006 requires: an absent deficit must never read as a met
/// requirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reading {
    Measured(u64),
    Unmeasured,
}

impl Reading {
    pub fn count(value: usize) -> Self {
        Self::Measured(value as u64)
    }

    pub fn value(self) -> Option<u64> {
        match self {
            Self::Measured(value) => Some(value),
            Self::Unmeasured => None,
        }
    }
}

/// A status attached to a record. The name is always static text; the value is
/// static for every built-in status and validated text for a custom failure
/// domain name - see [`Label::domain`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Label {
    name: &'static str,
    value: String,
}

impl Label {
    pub fn name(&self) -> &'static str {
        self.name
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    fn status(name: &'static str, value: &'static str) -> Self {
        Self {
            name,
            value: value.to_string(),
        }
    }

    pub fn class(class: &StorageClass) -> Self {
        Self::status(
            "class",
            match class {
                StorageClass::Hot => "hot",
                StorageClass::Warm => "warm",
                StorageClass::Cold => "cold",
                StorageClass::Archive => "archive",
                StorageClass::Ephemeral => "ephemeral",
            },
        )
    }

    pub fn health(health: &ResourceHealth) -> Self {
        Self::status(
            "health",
            match health {
                ResourceHealth::Online => "online",
                ResourceHealth::Degraded => "degraded",
                ResourceHealth::Offline => "offline",
                ResourceHealth::Draining => "draining",
                ResourceHealth::Disabled => "disabled",
            },
        )
    }

    pub fn state(state: &ReplicaState) -> Self {
        Self::status(
            "state",
            match state {
                ReplicaState::Planned => "planned",
                ReplicaState::Writing => "writing",
                ReplicaState::Verifying => "verifying",
                ReplicaState::Verified => "verified",
                ReplicaState::Degraded => "degraded",
                ReplicaState::Unavailable => "unavailable",
                ReplicaState::Quarantined => "quarantined",
                ReplicaState::DeletePending => "delete_pending",
                ReplicaState::Deleted => "deleted",
            },
        )
    }

    pub fn verification(verification: &VerificationStatus) -> Self {
        Self::status(
            "verification",
            match verification {
                VerificationStatus::Pending => "pending",
                VerificationStatus::Verified => "verified",
                VerificationStatus::Failed => "failed",
            },
        )
    }

    pub fn integrity(integrity: &IntegrityStatus) -> Self {
        Self::status(
            "integrity",
            match integrity {
                IntegrityStatus::Unknown => "unknown",
                IntegrityStatus::Healthy => "healthy",
                IntegrityStatus::Corrupt => "corrupt",
            },
        )
    }

    pub fn availability(availability: &AvailabilityStatus) -> Self {
        Self::status(
            "availability",
            match availability {
                AvailabilityStatus::Unknown => "unknown",
                AvailabilityStatus::Available => "available",
                AvailabilityStatus::Unavailable => "unavailable",
            },
        )
    }

    pub fn phase(phase: &MigrationPhase) -> Self {
        Self::status(
            "phase",
            match phase {
                MigrationPhase::Planned => "planned",
                MigrationPhase::Copying => "copying",
                MigrationPhase::Verifying => "verifying",
                MigrationPhase::Draining => "draining",
                MigrationPhase::Retired => "retired",
                MigrationPhase::Aborted => "aborted",
            },
        )
    }

    pub fn status_tag(status: &PolicyStatus) -> Self {
        Self::status(
            "status",
            match status {
                PolicyStatus::Compliant => "compliant",
                PolicyStatus::Deficit => "deficit",
                PolicyStatus::Unsatisfiable { .. } => "unsatisfiable",
            },
        )
    }

    pub fn outcome(outcome: &StepOutcome) -> Self {
        Self::status(
            "outcome",
            match outcome {
                StepOutcome::Completed => "completed",
                StepOutcome::Failed { .. } => "failed",
            },
        )
    }

    pub fn step(step: MigrationStep) -> Self {
        Self::status("step", step.name())
    }

    /// A required failure-domain kind. The six built-in kinds are static text.
    /// `Custom` holds a `String` chosen by whoever configured the resource, so it
    /// passes the same shape check as any other token: a site named
    /// `"Berlin office NAS"` is reported by kind, not by name.
    pub fn domain(kind: &FailureDomainKind) -> Result<Self, IdentifierError> {
        let value = match kind {
            FailureDomainKind::Device => "device".to_string(),
            FailureDomainKind::Enclosure => "enclosure".to_string(),
            FailureDomainKind::Site => "site".to_string(),
            FailureDomainKind::Account => "account".to_string(),
            FailureDomainKind::Provider => "provider".to_string(),
            FailureDomainKind::Region => "region".to_string(),
            FailureDomainKind::Custom(name) => Identifier::new(IdKind::Checkpoint, name)?
                .token()
                .to_string(),
        };
        Ok(Self {
            name: "domain",
            value,
        })
    }
}

/// The cause of a failure, classified from free text.
///
/// The original string is never kept: [`ReasonCode::classify`] reads it and
/// throws it away, and the record carries the code plus the length of what was
/// dropped.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ReasonCode {
    CapacityInsufficient,
    DestinationNotVerified,
    DeficitWouldIncrease,
    InventoryInsufficient,
    ResourceUnavailable,
    NotFound,
    Unreadable,
    QuarantineWithheld,
    TransitionIllegal,
    JournalConflict,
    PolicyInvalid,
    Aborted,
    Unspecified,
}

/// Cause phrases mapped onto [`ReasonCode`], first match wins. Ordered from the
/// most specific so a sentence that names both a policy and a deficit reports
/// the deficit, which is the thing an operator has to act on.
const REASON_NEEDLES: &[(&str, ReasonCode)] = &[
    ("capacity", ReasonCode::CapacityInsufficient),
    ("free bytes", ReasonCode::CapacityInsufficient),
    ("not verified", ReasonCode::DestinationNotVerified),
    ("deficit", ReasonCode::DeficitWouldIncrease),
    ("quarantin", ReasonCode::QuarantineWithheld),
    ("eligible resources", ReasonCode::InventoryInsufficient),
    ("unreadable", ReasonCode::Unreadable),
    ("offline", ReasonCode::ResourceUnavailable),
    ("unavailable", ReasonCode::ResourceUnavailable),
    ("unreachable", ReasonCode::ResourceUnavailable),
    ("unknown replica", ReasonCode::NotFound),
    ("unknown resource", ReasonCode::NotFound),
    ("not found", ReasonCode::NotFound),
    ("absent", ReasonCode::NotFound),
    ("transition", ReasonCode::TransitionIllegal),
    ("journal", ReasonCode::JournalConflict),
    ("event id", ReasonCode::JournalConflict),
    ("policy", ReasonCode::PolicyInvalid),
    ("abort", ReasonCode::Aborted),
];

impl ReasonCode {
    pub fn name(self) -> &'static str {
        match self {
            Self::CapacityInsufficient => "capacity_insufficient",
            Self::DestinationNotVerified => "destination_not_verified",
            Self::DeficitWouldIncrease => "deficit_would_increase",
            Self::InventoryInsufficient => "inventory_insufficient",
            Self::ResourceUnavailable => "resource_unavailable",
            Self::NotFound => "not_found",
            Self::Unreadable => "unreadable",
            Self::QuarantineWithheld => "quarantine_withheld",
            Self::TransitionIllegal => "transition_illegal",
            Self::JournalConflict => "journal_conflict",
            Self::PolicyInvalid => "policy_invalid",
            Self::Aborted => "aborted",
            Self::Unspecified => "unspecified",
        }
    }

    /// Map a caller's reason onto the vocabulary. An unknown reason degrades to
    /// `Unspecified` rather than to its own words.
    pub fn classify(text: &str) -> Self {
        let lower = text.to_ascii_lowercase();
        for (needle, code) in REASON_NEEDLES {
            if lower.contains(needle) {
                return *code;
            }
        }
        Self::Unspecified
    }
}

/// Why [`Draft::emit`] refused a record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Identifier {
        kind: IdKind,
        error: IdentifierError,
    },
    DomainValue(IdentifierError),
}

/// Links one record to the run it belongs to.
///
/// Span ids are derived from the parent span's own token plus a per-parent
/// counter, so a whole tree of spans is reproducible from one seed and needs no
/// random generator - which is also what lets a fault-injection scenario assert
/// on the trace ids it emitted.
#[derive(Clone, Debug)]
pub struct TraceContext {
    trace: Identifier,
    span: Identifier,
    parent: Option<Identifier>,
    children: u64,
}

impl PartialEq for TraceContext {
    fn eq(&self, other: &Self) -> bool {
        self.trace == other.trace && self.span == other.span && self.parent == other.parent
    }
}

impl Eq for TraceContext {}

impl TraceContext {
    /// The root span of one orchestrator run.
    pub fn root(run_id: &str) -> Result<Self, IdentifierError> {
        Ok(Self {
            trace: Identifier::new(IdKind::Trace, run_id)?,
            span: Identifier::new(IdKind::Span, run_id)?,
            parent: None,
            children: 0,
        })
    }

    /// A child span linked back to this one. Dispatching a job calls this and
    /// passes the result down, so the job's records carry the run's trace id and
    /// name the span that scheduled them, which is what makes one interrupted
    /// migration followable end to end.
    ///
    /// The id is built from this span's own token, so a grandchild is
    /// `run-7.s1.s1` rather than a second `run-7.s1` - two different spans can
    /// never share an id, however deep the tree goes.
    pub fn child(&mut self) -> Result<Self, IdentifierError> {
        self.children += 1;
        let token = format!("{}.s{}", self.span.token(), self.children);
        Ok(Self {
            trace: self.trace.clone(),
            span: Identifier::new(IdKind::Span, &token)?,
            parent: Some(self.span.clone()),
            children: 0,
        })
    }

    pub fn trace_id(&self) -> &str {
        self.trace.token()
    }

    pub fn span_id(&self) -> &str {
        self.span.token()
    }

    pub fn parent_id(&self) -> Option<&str> {
        self.parent.as_ref().map(|id| id.token.as_str())
    }
}

/// One validated emission. Built only by [`Draft::emit`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    event: EventKind,
    level: Level,
    at_unix: u64,
    trace: Option<TraceContext>,
    identifiers: Vec<Identifier>,
    metrics: Vec<(Metric, Reading)>,
    labels: Vec<Label>,
    reason: Option<ReasonCode>,
}

impl Record {
    pub fn event(&self) -> EventKind {
        self.event
    }

    pub fn level(&self) -> Level {
        self.level
    }

    pub fn at_unix(&self) -> u64 {
        self.at_unix
    }

    pub fn trace(&self) -> Option<&TraceContext> {
        self.trace.as_ref()
    }

    pub fn identifiers(&self) -> &[Identifier] {
        &self.identifiers
    }

    pub fn metrics(&self) -> &[(Metric, Reading)] {
        &self.metrics
    }

    pub fn labels(&self) -> &[Label] {
        &self.labels
    }

    pub fn reason(&self) -> Option<ReasonCode> {
        self.reason
    }

    pub fn reading(&self, metric: Metric) -> Option<Reading> {
        self.metrics
            .iter()
            .find(|(name, _)| *name == metric)
            .map(|(_, reading)| *reading)
    }

    pub fn token(&self, kind: IdKind) -> Option<&str> {
        self.identifiers
            .iter()
            .find(|id| id.kind() == kind)
            .map(|id| id.token())
    }

    /// The canonical single-line form. The only log formatter in the workspace.
    pub fn line(&self) -> String {
        let mut out = String::from("{\"at\":");
        out.push_str(&self.at_unix.to_string());
        push_key(&mut out, "level");
        push_quoted(&mut out, self.level.name());
        push_key(&mut out, "event");
        push_quoted(&mut out, self.event.name());
        if let Some(trace) = &self.trace {
            push_key(&mut out, "trace");
            push_quoted(&mut out, trace.trace_id());
            push_key(&mut out, "span");
            push_quoted(&mut out, trace.span_id());
            if let Some(parent) = trace.parent_id() {
                push_key(&mut out, "parent");
                push_quoted(&mut out, parent);
            }
        }
        if !self.identifiers.is_empty() {
            push_key(&mut out, "ids");
            out.push('[');
            for (index, id) in self.identifiers.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push('[');
                push_quoted(&mut out, id.kind().name());
                out.push(',');
                push_quoted(&mut out, id.token());
                out.push(']');
            }
            out.push(']');
        }
        if !self.metrics.is_empty() {
            push_key(&mut out, "metrics");
            out.push('[');
            for (index, (metric, reading)) in self.metrics.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push('[');
                push_quoted(&mut out, metric.name());
                out.push(',');
                match reading.value() {
                    Some(value) => out.push_str(&value.to_string()),
                    None => out.push_str("\"unmeasured\""),
                }
                out.push(']');
            }
            out.push(']');
        }
        if !self.labels.is_empty() {
            push_key(&mut out, "labels");
            out.push('[');
            for (index, label) in self.labels.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push('[');
                push_quoted(&mut out, label.name());
                out.push(',');
                push_quoted(&mut out, label.value());
                out.push(']');
            }
            out.push(']');
        }
        if let Some(code) = self.reason {
            push_key(&mut out, "reason");
            push_quoted(&mut out, code.name());
        }
        out.push('}');
        out
    }
}

fn push_key(out: &mut String, key: &str) {
    out.push_str(",\"");
    out.push_str(key);
    out.push_str("\":");
}

/// Append `"value"` with the escapes JSON requires.
///
/// Every value that reaches here is already either static text from a closed
/// enum or a validated token, so no escape is expected in practice; the branches
/// exist so a future vocabulary change cannot silently emit malformed JSON.
fn push_quoted(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if (other as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", other as u32)),
            other => out.push(other),
        }
    }
    out.push('"');
}

/// Where validated records go. A sink sees a [`Record`] and nothing else, so it
/// cannot be the path that leaks.
pub trait Sink {
    fn write(&mut self, record: &Record);
}

/// Time source for records, injectable so a scenario can pin the clock.
pub trait Clock {
    fn now_unix(&self) -> u64;
}

/// The wall clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or_default()
    }
}

/// A clock a test controls.
pub struct FixedClock {
    now: Cell<u64>,
}

impl FixedClock {
    pub fn new(now: u64) -> Self {
        Self {
            now: Cell::new(now),
        }
    }

    pub fn advance(&self, seconds: u64) {
        self.now.set(self.now.get() + seconds);
    }
}

impl Clock for FixedClock {
    fn now_unix(&self) -> u64 {
        self.now.get()
    }
}

/// Writes each record as one line to the process standard output: the only place
/// in the workspace that touches a stream, and it can only be handed a
/// [`Record`].
pub struct StdoutSink;

impl Sink for StdoutSink {
    fn write(&mut self, record: &Record) {
        let stdout = std::io::stdout();
        let mut handle = stdout.lock();
        let _ = handle.write_all(record.line().as_bytes());
        let _ = handle.write_all(b"\n");
        let _ = handle.flush();
    }
}

/// Keeps records in memory, for tests and for a service that wants to assert on
/// what it emitted.
#[derive(Default)]
pub struct Recorder {
    records: Vec<Record>,
}

impl Recorder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn records(&self) -> &[Record] {
        &self.records
    }

    pub fn lines(&self) -> Vec<String> {
        self.records.iter().map(Record::line).collect()
    }
}

impl Sink for Recorder {
    fn write(&mut self, record: &Record) {
        self.records.push(record.clone());
    }
}

/// The emitter. Every record it hands its sink has passed the chokepoint.
pub struct Observer<S> {
    sink: S,
    clock: Box<dyn Clock>,
    refusals: u64,
}

impl<S: Sink> Observer<S> {
    pub fn new(sink: S) -> Self {
        Self {
            sink,
            clock: Box::new(SystemClock),
            refusals: 0,
        }
    }

    pub fn with_clock(sink: S, clock: impl Clock + 'static) -> Self {
        Self {
            sink,
            clock: Box::new(clock),
            refusals: 0,
        }
    }

    pub fn sink(&self) -> &S {
        &self.sink
    }

    pub fn sink_mut(&mut self) -> &mut S {
        &mut self.sink
    }

    pub fn into_sink(self) -> S {
        self.sink
    }

    /// How many records this observer dropped at the chokepoint.
    pub fn refusals(&self) -> u64 {
        self.refusals
    }

    /// Start a record. Chain what it may say, then [`Draft::emit`].
    pub fn event(&mut self, kind: EventKind) -> Draft<'_, S> {
        Draft {
            observer: self,
            kind,
            level: Level::Info,
            trace: None,
            identifiers: Vec::new(),
            metrics: Vec::new(),
            labels: Vec::new(),
            reason: None,
            reason_bytes: None,
            payload_bytes: None,
            refusal: None,
        }
    }

    /// Report a policy evaluation.
    ///
    /// `verified_replicas` and `replica_deficit` are written on every call,
    /// including a compliant one, so a reader can tell "nothing is wrong" from
    /// "nobody looked" - the reporting half of REQ-STO-006.
    pub fn report_policy(
        &mut self,
        trace: &TraceContext,
        report: &PolicyReport,
    ) -> Result<(), Refusal> {
        let mut draft = self
            .event(EventKind::PolicyEvaluated)
            .trace(trace)
            .label(Label::status_tag(&report.status))
            .measure(
                Metric::VerifiedReplicas,
                Reading::count(report.verified_replica_count),
            )
            .measure(
                Metric::ReplicaDeficit,
                Reading::count(report.replica_deficit),
            )
            .measure(
                Metric::MissingDomainKinds,
                Reading::count(report.missing_domain_kinds.len()),
            );
        for kind in &report.missing_domain_kinds {
            draft = match Label::domain(kind) {
                Ok(label) => draft.label(label),
                Err(error) => draft.refused(Refusal::DomainValue(error)),
            };
        }
        if let PolicyStatus::Unsatisfiable { reasons } = &report.status {
            draft = draft.reason(&reasons.join(" "));
        }
        draft.emit()
    }

    /// Report what a scrub pass found and changed.
    pub fn report_scrub(
        &mut self,
        trace: &TraceContext,
        report: &ScrubReport,
    ) -> Result<(), Refusal> {
        let mut draft = self
            .event(EventKind::ScrubFinished)
            .trace(trace)
            .measure(Metric::ScrubHealthy, Reading::count(report.healthy.len()))
            .measure(Metric::ScrubCorrupt, Reading::count(report.corrupt.len()))
            .measure(
                Metric::ScrubUnreadable,
                Reading::count(report.unreadable.len()),
            )
            .measure(
                Metric::ReplicasQuarantined,
                Reading::count(report.quarantined.len()),
            )
            .measure(
                Metric::ReplicasDeferred,
                Reading::count(report.deferred.len()),
            );
        // The report's per-replica reasons are unconstrained strings, so one is
        // named and classified, and the rest are covered by the counts above.
        if let Some((replica, reason)) = report.unreadable.first().or(report.deferred.first()) {
            draft = draft.replica(replica).reason(reason);
        }
        draft.emit()
    }

    /// Report a policy-gated scrub pass, including the deficit it left visible.
    pub fn report_gated_scrub(
        &mut self,
        trace: &TraceContext,
        report: &GatedScrubReport,
    ) -> Result<(), Refusal> {
        let mut first_refusal = None;
        if let Err(error) = self.report_scrub(trace, &report.scrub) {
            first_refusal.get_or_insert(error);
        }
        if let Err(error) = self.report_policy(trace, &report.policy) {
            first_refusal.get_or_insert(error);
        }
        let blob_deficit: usize = report
            .blob_deficits
            .iter()
            .map(|deficit| deficit.replica_deficit)
            .sum();
        let total_deficit = blob_deficit.max(report.policy.replica_deficit);
        let mut draft = self
            .event(EventKind::GatedScrubFinished)
            .trace(trace)
            .level(if report.withheld.is_empty() {
                Level::Info
            } else {
                Level::Warn
            })
            .measure(
                Metric::QuarantinesWithheld,
                Reading::count(report.withheld.len()),
            )
            .measure(
                Metric::CopiesAlreadyQuarantined,
                Reading::count(report.already_quarantined.len()),
            )
            .measure(
                Metric::BlobsInDeficit,
                Reading::count(report.blob_deficits.len()),
            )
            .measure(Metric::ReplicaDeficit, Reading::count(total_deficit));
        if let Some(deficit) = report.blob_deficits.first() {
            draft = draft.blob(&deficit.blob);
        }
        if let Err(error) = draft.emit() {
            first_refusal.get_or_insert(error);
        }
        match first_refusal {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Report a repair plan, plus one record per copy that cannot be repaired.
    pub fn report_repairs(
        &mut self,
        trace: &TraceContext,
        plan: &RepairPlan,
    ) -> Result<(), Refusal> {
        self.event(EventKind::RepairsPlanned)
            .trace(trace)
            .measure(Metric::RepairActions, Reading::count(plan.actions.len()))
            .measure(
                Metric::RepairUnrepairable,
                Reading::count(plan.unrepairable.len()),
            )
            .emit()?;
        let mut refusal = None;
        for (replica, reason) in &plan.unrepairable {
            let result = self
                .event(EventKind::RepairUnrepairable)
                .trace(trace)
                .level(Level::Warn)
                .replica(replica)
                .reason(reason)
                .emit();
            if let Err(error) = result {
                refusal.get_or_insert(error);
            }
        }
        match refusal {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Report job outcomes from a replayed journal.
    pub fn report_journal(
        &mut self,
        trace: &TraceContext,
        journal: &JobJournal,
    ) -> Result<(), Refusal> {
        let mut started = 0usize;
        let mut finished = 0usize;
        let mut failed = 0usize;
        let mut checkpoints = 0usize;
        let mut first_failure: Option<&str> = None;
        for record in journal.records() {
            match &record.event {
                JobEvent::Started => started += 1,
                JobEvent::Finished => finished += 1,
                JobEvent::Failed { reason } => {
                    failed += 1;
                    if first_failure.is_none() {
                        first_failure = Some(reason);
                    }
                }
                JobEvent::Checkpoint { .. } => checkpoints += 1,
            }
        }
        let mut draft = self
            .event(EventKind::JournalSummarized)
            .trace(trace)
            .level(if failed > 0 {
                Level::Error
            } else {
                Level::Info
            })
            .measure(Metric::JobsStarted, Reading::count(started))
            .measure(Metric::JobsFinished, Reading::count(finished))
            .measure(Metric::JobsFailed, Reading::count(failed))
            .measure(Metric::CheckpointsRecorded, Reading::count(checkpoints));
        if let Some(reason) = first_failure {
            draft = draft.reason(reason);
        }
        if let Some(record) = journal.records().first() {
            draft = draft.event_id(&record.event_id);
        }
        draft.emit()
    }

    /// Report one journaled step of one migration.
    pub fn report_migration_step(
        &mut self,
        trace: &TraceContext,
        job: &MigrationJob,
        step: MigrationStep,
        outcome: &StepOutcome,
    ) -> Result<(), Refusal> {
        let mut draft = self
            .event(EventKind::MigrationStepRecorded)
            .trace(trace)
            .level(match outcome {
                StepOutcome::Completed => Level::Info,
                StepOutcome::Failed { .. } => Level::Warn,
            })
            .label(Label::step(step))
            .label(Label::outcome(outcome))
            .label(Label::phase(&job.phase))
            .job(&job.id)
            .blob(&job.plan.blob)
            .resource(&job.plan.destination)
            .measure(
                Metric::MigrationStepsCompleted,
                match outcome {
                    StepOutcome::Completed => Reading::Measured(1),
                    StepOutcome::Failed { .. } => Reading::Measured(0),
                },
            )
            .measure(
                Metric::MigrationStepsFailed,
                match outcome {
                    StepOutcome::Completed => Reading::Measured(0),
                    StepOutcome::Failed { .. } => Reading::Measured(1),
                },
            );
        // One cause per record: a step that failed is reported for that failure,
        // and only an abort step with nothing else to say carries the job's
        // abort reason.
        let cause = match outcome {
            StepOutcome::Failed { reason } => Some(reason.as_str()),
            StepOutcome::Completed if step == MigrationStep::Abort => job.abort_reason.as_deref(),
            StepOutcome::Completed => None,
        };
        if let Some(reason) = cause {
            draft = draft.reason(reason);
        }
        draft.emit()
    }

    /// Report how far a set of migration jobs has got.
    pub fn report_migration_progress(
        &mut self,
        trace: &TraceContext,
        jobs: &[MigrationJob],
    ) -> Result<(), Refusal> {
        let mut retired = 0usize;
        let mut aborted = 0usize;
        let mut in_flight = 0usize;
        for job in jobs {
            match job.phase {
                MigrationPhase::Retired => retired += 1,
                MigrationPhase::Aborted => aborted += 1,
                _ => in_flight += 1,
            }
        }
        self.event(EventKind::MigrationProgress)
            .trace(trace)
            .level(if aborted > 0 {
                Level::Warn
            } else {
                Level::Info
            })
            .measure(Metric::MigrationsRetired, Reading::count(retired))
            .measure(Metric::MigrationsInFlight, Reading::count(in_flight))
            .measure(Metric::MigrationsAborted, Reading::count(aborted))
            .emit()
    }
}

/// A record under construction. Nothing is written until [`Draft::emit`], and a
/// draft that carries anything unrepresentable is dropped whole rather than
/// emitted with a hole where the refused value stood.
pub struct Draft<'a, S: Sink> {
    observer: &'a mut Observer<S>,
    kind: EventKind,
    level: Level,
    trace: Option<TraceContext>,
    identifiers: Vec<Identifier>,
    metrics: Vec<(Metric, Reading)>,
    labels: Vec<Label>,
    reason: Option<ReasonCode>,
    reason_bytes: Option<usize>,
    payload_bytes: Option<u64>,
    refusal: Option<Refusal>,
}

impl<'a, S: Sink> Draft<'a, S> {
    pub fn level(mut self, level: Level) -> Self {
        self.level = level;
        self
    }

    pub fn trace(mut self, trace: &TraceContext) -> Self {
        self.trace = Some(trace.clone());
        self
    }

    pub fn identifier(mut self, identifier: Identifier) -> Self {
        self.identifiers.push(identifier);
        self
    }

    pub fn blob(self, id: &BlobId) -> Self {
        self.maybe(IdKind::Blob, Identifier::blob(id))
    }

    pub fn replica(self, id: &ReplicaId) -> Self {
        self.maybe(IdKind::Replica, Identifier::replica(id))
    }

    pub fn resource(self, id: &ResourceId) -> Self {
        self.maybe(IdKind::Resource, Identifier::resource(id))
    }

    pub fn job(self, id: &str) -> Self {
        self.maybe(IdKind::Job, Identifier::new(IdKind::Job, id))
    }

    pub fn event_id(self, id: &str) -> Self {
        self.maybe(IdKind::Event, Identifier::new(IdKind::Event, id))
    }

    pub fn checkpoint(self, name: &str) -> Self {
        self.maybe(
            IdKind::Checkpoint,
            Identifier::new(IdKind::Checkpoint, name),
        )
    }

    fn maybe(mut self, kind: IdKind, result: Result<Identifier, IdentifierError>) -> Self {
        match result {
            Ok(identifier) => {
                self.identifiers.push(identifier);
                self
            }
            Err(error) => self.refused(Refusal::Identifier { kind, error }),
        }
    }

    pub fn measure(mut self, metric: Metric, reading: Reading) -> Self {
        self.metrics.push((metric, reading));
        self
    }

    pub fn label(mut self, label: Label) -> Self {
        self.labels.push(label);
        self
    }

    /// Keep the cause's code, drop its text.
    ///
    /// A record states one cause, so the first one named wins: a later call is
    /// ignored rather than letting a job-level note overwrite the failure the
    /// event is actually about.
    pub fn reason(mut self, text: &str) -> Self {
        if self.reason.is_none() {
            self.reason = Some(ReasonCode::classify(text));
            self.reason_bytes = Some(text.len());
        }
        self
    }

    /// Keep a payload's size. No constructor in this crate formats its bytes into
    /// a record, which is the point: a length is already in the allowed set
    /// (`metadata-exposure.md`, "sizes"), the bytes are not.
    pub fn payload(mut self, bytes: &[u8]) -> Self {
        self.payload_bytes = Some(bytes.len() as u64);
        self
    }

    /// Note that something was refused. The first refusal is the one reported, so
    /// a caller debugging a dropped record learns which slot failed.
    fn refused(mut self, refusal: Refusal) -> Self {
        if self.refusal.is_none() {
            self.refusal = Some(refusal);
        }
        self
    }

    /// Pass the chokepoint. `Ok(())` means the record reached the sink; a
    /// `Refusal` means it was dropped and [`Observer::refusals`] counted it, so a
    /// service can alert on emissions it lost instead of silently going quiet.
    pub fn emit(self) -> Result<(), Refusal> {
        let observer = self.observer;
        if let Some(refusal) = self.refusal {
            observer.refusals += 1;
            return Err(refusal);
        }
        let mut metrics = self.metrics;
        if let Some(bytes) = self.reason_bytes {
            metrics.push((Metric::ReasonBytes, Reading::Measured(bytes as u64)));
        }
        if let Some(bytes) = self.payload_bytes {
            metrics.push((Metric::PayloadBytes, Reading::Measured(bytes)));
        }
        let record = Record {
            event: self.kind,
            level: self.level,
            at_unix: observer.clock.now_unix(),
            trace: self.trace,
            identifiers: self.identifiers,
            metrics,
            labels: self.labels,
            reason: self.reason,
        };
        observer.sink.write(&record);
        Ok(())
    }
}
