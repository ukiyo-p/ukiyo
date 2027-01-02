//! The operator's view of protection, and the only repair lever it exposes.
//!
//! The facts this view aggregates already exist, scattered across the crates
//! that produce them: a deficit lives in [`storage_requirement`], a withheld
//! quarantine in [`storage_integrity`], a drain deadline in
//! [`storage_migration`], a held-back copy in [`storage_scheduler`] and
//! [`storage_replication`]. Nothing on `main` puts them together, so an operator
//! asking "what is under-protected right now, and what is already being done
//! about it" has to read five subsystems and reconcile them by hand — and the
//! reconciliation is exactly where an answer can be wrong.
//!
//! So this crate reads, and never asserts. [`protection_status`] recomputes every
//! blob's standing from the snapshot rather than carrying any subsystem's
//! opinion about whether work finished, which is the same rule
//! [`storage_requirement`] pins its requirements by: satisfaction is not a field
//! anyone can write. The two things it adds are the ones no single crate owns —
//! a deficit that nothing currently in flight is expected to close
//! ([`Gap::Unclaimed`]) and an object with copies but no requirement on record
//! ([`Gap::Unpinned`]) — and both are findings precisely because no subsystem
//! can see them.
//!
//! Acting is deliberately narrow. [`ProtectionStatus::trigger_repairs`] hands an
//! operator the owed work as proposals and nothing else: it does not move a
//! replica, does not write to a journal, and does not record a repair as done.
//! An executor runs the work and the next [`protection_status`] call is what
//! says whether the archive caught up. Access is checked at that door, not at
//! each directive, so a viewer cannot half-use it: [`Grant::Observe`] reads the
//! whole report and gets an explicit refusal, with the principal named, when it
//! asks for work to start.
//!
//! The view also never repeats what it was handed. Every free-text field
//! reaches it through [`Gate`], which replaces key-shaped runs, cuts over-long
//! fields, and refuses a field that opens with a private-key block — recording
//! that it did so, because a redaction that leaves no trace is
//! indistinguishable from a subsystem that reported nothing. Resource
//! capability names and failure-domain *values* are not surfaced at all, only
//! counted: naming a capability is where an operator writes down which key a
//! resource holds, and the view needs neither to answer its questions.

use std::collections::{BTreeMap, BTreeSet};

use storage_integrity::{GatedScrubReport, plan_repairs};
use storage_migration::{DrainPlan, MigrationJob, MigrationPhase};
use storage_model::{
    AvailabilityStatus, BlobId, FailureDomainKind, IntegrityStatus, ReplicaId, ReplicaState,
    ResourceHealth, ResourceId, StorageClass, StorageSnapshot,
};
use storage_policy::{PolicyStatus, counts_toward_durability};
use storage_replication::ReplicationPlan;
use storage_requirement::RequirementLedger;
use storage_scheduler::{Admission, Deferral, ExecutionState, JobEvent, JobJournal};

/// How long one caller-supplied field may stay in the report.
const MAX_FIELD_CHARS: usize = 200;
/// Shortest run that can carry a key: shorter runs are ordinary identifiers.
const SECRET_MIN_CHARS: usize = 24;
/// A hex run this long is a digest or a key, never a word an operator needs.
const HEX_MIN_CHARS: usize = 32;
/// What a replaced run becomes. ASCII, so it survives every renderer.
const REDACTED: &str = "[redacted]";
/// What a field that opens a key block becomes.
const WITHHELD: &str = "[withheld: key material]";

/// Words that mean "this name points at a key". A capability label or a custom
/// failure-domain kind is where an operator writes down which key a resource
/// holds, so a name carrying one of these words is refused rather than repeated.
/// Matched on whole words only: `feedback` and `monkey` are not key material.
const KEY_NAME_WORDS: [&str; 11] = [
    "key",
    "kms",
    "kek",
    "dek",
    "secret",
    "token",
    "credential",
    "passphrase",
    "password",
    "seed",
    "mnemonic",
];

/// Whether a name is about key material rather than about a location.
fn names_key_material(label: &str) -> bool {
    label
        .to_ascii_lowercase()
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|part| {
            KEY_NAME_WORDS.contains(&part)
                || part
                    .strip_suffix('s')
                    .is_some_and(|stem| KEY_NAME_WORDS.contains(&stem))
        })
}

/// Escape control characters so one field cannot start a new report line.
fn escape_controls(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            other if other.is_control() => escaped.push(' '),
            other => escaped.push(other),
        }
    }
    escaped
}

/// An identifier as the rendered report may show it.
fn shown(id: &str) -> String {
    escape_controls(id)
}

/// How the report changed a field it was handed.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Redaction {
    /// Fields in which a key-shaped run was replaced.
    pub fields_redacted: usize,
    /// Fields cut to [`MAX_FIELD_CHARS`].
    pub fields_truncated: usize,
    /// Fields whose control characters were escaped, so a reason cannot forge a
    /// report line.
    pub fields_escaped: usize,
    /// Fields replaced in full because they opened a private-key block.
    pub fields_withheld: usize,
}

impl Redaction {
    /// Whether every field reached the report untouched.
    pub fn is_clean(&self) -> bool {
        self.fields_redacted == 0
            && self.fields_truncated == 0
            && self.fields_escaped == 0
            && self.fields_withheld == 0
    }
}

/// One free-text field as the report may show it.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Disclosure {
    pub text: String,
    /// Whether [`Gate`] changed this field from what it was given.
    pub altered: bool,
}

/// The disclosure gate, carrying its counters across one report.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Gate {
    redacted: usize,
    truncated: usize,
    escaped: usize,
    withheld: usize,
    forbidden_names: Vec<String>,
}

impl Gate {
    /// Register a name the report refuses to show, so a reason that quotes it is
    /// redacted as well as the field that carried it.
    fn forbid(&mut self, name: &str) {
        if !name.is_empty() && !self.forbidden_names.iter().any(|known| known == name) {
            self.forbidden_names.push(name.to_string());
        }
    }

    /// Vet one caller-supplied field.
    pub fn text(&mut self, raw: &str) -> Disclosure {
        let mut altered = false;

        if raw.to_ascii_lowercase().contains("-----begin") {
            self.withheld += 1;
            return Disclosure {
                text: WITHHELD.into(),
                altered: true,
            };
        }

        let escaped = escape_controls(raw);
        if escaped != raw {
            altered = true;
        }
        if altered {
            self.escaped += 1;
        }

        let mut named = escaped;
        let mut quoted_forbidden_name = false;
        for name in &self.forbidden_names {
            if named.contains(name.as_str()) {
                named = named.replace(name.as_str(), REDACTED);
                quoted_forbidden_name = true;
            }
        }
        if quoted_forbidden_name {
            altered = true;
            self.redacted += 1;
        }

        let vetted = self.replace_key_runs(&named, &mut altered);

        let chars: Vec<char> = vetted.chars().collect();
        let final_text = if chars.len() > MAX_FIELD_CHARS {
            altered = true;
            self.truncated += 1;
            chars[..MAX_FIELD_CHARS].iter().collect::<String>() + "..."
        } else {
            vetted
        };

        Disclosure {
            text: final_text,
            altered,
        }
    }

    /// Vet one *name* rather than one sentence.
    ///
    /// A name that is about key material is not shown at all. Unlike a reason, a
    /// refused name costs the operator nothing they needed: what it disclosed was
    /// which key is held where, and what it concealed was the answer to "which
    /// label did someone put here" — which `redaction` counts.
    pub fn label(&mut self, raw: &str) -> Disclosure {
        if names_key_material(raw) {
            self.withheld += 1;
            return Disclosure {
                text: WITHHELD.into(),
                altered: true,
            };
        }
        self.text(raw)
    }

    /// Replace every key-shaped run, splitting on anything that is not a
    /// base64-ish character so ordinary prose is left alone.
    fn replace_key_runs(&mut self, input: &str, altered: &mut bool) -> String {
        let mut out = String::with_capacity(input.len());
        let mut token = String::new();
        for ch in input.chars().chain(std::iter::once('\u{0}')) {
            if is_key_run_char(ch) {
                token.push(ch);
                continue;
            }
            if is_key_shaped(&token) {
                out.push_str(REDACTED);
                *altered = true;
                self.redacted += 1;
            } else {
                out.push_str(&token);
            }
            token.clear();
            if ch != '\u{0}' {
                out.push(ch);
            }
        }
        out
    }

    pub fn summary(&self) -> Redaction {
        Redaction {
            fields_redacted: self.redacted,
            fields_truncated: self.truncated,
            fields_escaped: self.escaped,
            fields_withheld: self.withheld,
        }
    }
}

/// One character of a key run: the base64 alphabet and the base64url alphabet
/// together, since a wrapping key or a JWT segment is written in either.
///
/// [`Gate::replace_key_runs`] gathers runs over exactly this set and
/// [`is_key_shaped`] classifies them over exactly this set. When the two
/// disagreed, a run was gathered that the classifier could never accept, so a
/// base64url secret passed through the gate unredacted.
fn is_key_run_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | '_' | '-')
}

/// Whether one run of characters looks like a key rather than a word.
///
/// Deliberately conservative: it needs a base64 or base64url run of length, in
/// one of four shapes - a digest of hex digits, a run carrying base64 padding or
/// delimiters, a run mixing both letter cases with a digit, which is what a
/// random base64url secret looks like, or a recognised access-key prefix. A
/// reason that says `resource-two` or `local-fs-1` passes untouched, because
/// redacting ordinary identifiers would hide the thing the operator has to act
/// on.
fn is_key_shaped(token: &str) -> bool {
    let chars: Vec<char> = token.chars().collect();
    if !chars.iter().all(|c| is_key_run_char(*c)) {
        return false;
    }
    if chars.len() >= SECRET_MIN_CHARS {
        let has_digit = chars.iter().any(|c| c.is_ascii_digit());
        let has_symbol = chars.iter().any(|c| matches!(c, '+' | '/' | '='));
        let all_hex = chars.iter().all(|c| c.is_ascii_hexdigit());
        let has_upper = chars.iter().any(|c| c.is_ascii_uppercase());
        let has_lower = chars.iter().any(|c| c.is_ascii_lowercase());
        if has_digit && (has_symbol || all_hex) {
            return true;
        }
        if all_hex && chars.len() >= HEX_MIN_CHARS {
            return true;
        }
        if has_digit && has_upper && has_lower {
            return true;
        }
    }
    let upper: String = chars.iter().collect::<String>().to_ascii_uppercase();
    if upper.starts_with("AGE-SECRET-KEY-") {
        return true;
    }
    if upper.starts_with("AKIA") && chars.len() >= 20 {
        return true;
    }
    token.split(['-', '_']).any(is_hex_digest)
}

/// A long hex digest, with or without a `0x` prefix, standing alone or as one
/// delimited part of a longer run such as `dek-<64 hex>`.
fn is_hex_digest(part: &str) -> bool {
    let digits = part
        .strip_prefix("0x")
        .or_else(|| part.strip_prefix("0X"))
        .unwrap_or(part);
    digits.len() >= HEX_MIN_CHARS && digits.chars().all(|c| c.is_ascii_hexdigit())
}

/// A failure-domain kind, with operator-supplied custom text vetted.
///
/// The kind is what a policy is short of; the *value* a resource carries for it
/// is a location the report never needs, so it is not represented here at all.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DomainKind {
    Device,
    Enclosure,
    Site,
    Account,
    Provider,
    Region,
    Custom(String),
}

impl DomainKind {
    fn vet(kind: &FailureDomainKind, gate: &mut Gate) -> Self {
        match kind {
            FailureDomainKind::Device => Self::Device,
            FailureDomainKind::Enclosure => Self::Enclosure,
            FailureDomainKind::Site => Self::Site,
            FailureDomainKind::Account => Self::Account,
            FailureDomainKind::Provider => Self::Provider,
            FailureDomainKind::Region => Self::Region,
            FailureDomainKind::Custom(value) => Self::Custom(gate.label(value).text),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Device => "device".into(),
            Self::Enclosure => "enclosure".into(),
            Self::Site => "site".into(),
            Self::Account => "account".into(),
            Self::Provider => "provider".into(),
            Self::Region => "region".into(),
            Self::Custom(value) => format!("custom:{value}"),
        }
    }
}

/// What a scrub pass established about one copy, beyond its state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CopyFinding {
    /// Corrupt, and the policy kept it out of quarantine because quarantining it
    /// would drop the blob below its requirement.
    QuarantineWithheld,
    /// The operator had already set this copy aside before the pass.
    QuarantinedBeforePass,
    /// The copy could not be read, with the caller's vetted reason.
    Unreadable(Disclosure),
    /// The finding could not be recorded as a lifecycle transition, with the
    /// vetted reason. The copy still stopped counting.
    TransitionDeferred(Disclosure),
}

/// One stored copy as the archive sees it right now.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CopyStatus {
    pub replica: ReplicaId,
    pub resource: ResourceId,
    pub state: ReplicaState,
    pub integrity: IntegrityStatus,
    pub availability: AvailabilityStatus,
    /// Whether this copy's own facts let it count toward durability. Whether a
    /// policy actually counts it also depends on its resource still being
    /// eligible — see [`BlobStatus::counted_on_unavailable_resource`].
    pub counted: bool,
    pub findings: Vec<CopyFinding>,
}

/// How one blob stands against the requirement pinned for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlobStanding {
    /// Every axis of the recorded requirement is satisfied.
    Meets { verified: usize, required: usize },
    /// Short, with how many counted copies are owed and which domain kinds are
    /// unrepresented.
    Short {
        verified: usize,
        required: usize,
        deficit: usize,
        missing_domain_kinds: Vec<DomainKind>,
    },
    /// The requirement cannot be met with what the archive has, with the
    /// subsystem's vetted reasons.
    Unsatisfiable {
        verified: usize,
        required: usize,
        deficit: usize,
        reasons: Vec<Disclosure>,
    },
    /// The blob has copies but no requirement on record, so nothing is holding it
    /// to a durability target.
    Unpinned,
}

/// One blob's protection status.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobStatus {
    pub blob: BlobId,
    /// The revision of the requirement this was measured against, if pinned.
    pub revision: Option<u64>,
    pub standing: BlobStanding,
    pub copies: Vec<CopyStatus>,
    /// The replacement the last gated scrub pass reported as owed for this blob,
    /// which can be larger than the current deficit while copies are in flight.
    pub scrub_owed: Option<usize>,
    /// Whether any counted copy of this blob sits on a resource that is draining
    /// or out of service, so a compliant number today is not a durable one.
    pub counted_on_unavailable_resource: usize,
}

/// One resource as the archive sees it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceStatus {
    pub resource: ResourceId,
    pub class: StorageClass,
    pub health: ResourceHealth,
    pub eligible_for_durability: bool,
    pub capacity_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub domain_kinds: Vec<DomainKind>,
    /// Counted, never named: a capability label is where an operator writes which
    /// key a resource holds.
    pub capabilities: usize,
    pub counted_copies: usize,
    pub damaged_copies: usize,
}

/// One drain or retirement in progress.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DrainStatus {
    pub resource: ResourceId,
    pub health: ResourceHealth,
    /// Copies still sitting on the resource.
    pub copies_remaining: usize,
    /// Migrations the plan contains.
    pub migrations_planned: usize,
    /// Migrations the plan still owes against this snapshot.
    pub migrations_pending: usize,
    /// Nothing is left to move and nothing remains on the resource, so it is
    /// safe to retire — which the archive does not assume has happened.
    pub ready_to_retire: bool,
}

/// One migration's progress.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationStatus {
    pub job: Disclosure,
    pub blob: BlobId,
    pub source: ReplicaId,
    pub destination: ResourceId,
    pub destination_replica: ReplicaId,
    pub phase: MigrationPhase,
    pub destination_verified: bool,
    /// How long the source stays intact before retirement, for a job in
    /// `Draining`; `None` once the deadline passed or the job left draining.
    pub drain_seconds_remaining: Option<u64>,
    /// The source must stay intact this long after a commit.
    pub drain_grace_seconds: u64,
    pub abort_reason: Option<Disclosure>,
}

/// Work that is owed and has not finished.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PendingWork {
    /// A journaled operation that started and never reported completion.
    InFlight { operation: Disclosure },
    /// A journaled operation that failed, with the vetted reason.
    Failed {
        operation: Disclosure,
        reason: Disclosure,
    },
    /// An operation the scheduler held back, with the limit that held it.
    Deferred {
        operation: Disclosure,
        reason: Disclosure,
    },
    /// A copy the replication planner recognised and a limit held back.
    HeldCopy {
        blob: BlobId,
        resource: ResourceId,
        reason: Disclosure,
    },
}

/// Something the view can see that no subsystem reports on its own.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gap {
    /// A blob with copies and no pinned requirement.
    Unpinned { blob: BlobId, copies: usize },
    /// A corrupt copy that cannot be restored in place, with the vetted reason.
    Unrepairable {
        replica: ReplicaId,
        reason: Disclosure,
    },
    /// A deficit the offered targets cannot close, with the vetted reason.
    Unschedulable { blob: BlobId, reason: Disclosure },
    /// A short blob that no restore action, planned copy or held copy names, so
    /// nothing currently in flight is expected to close it.
    Unclaimed { blob: BlobId, deficit: usize },
}

/// The repair an operator can ask to start.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RepairKind {
    /// Restore a corrupt copy in place from a counted copy of the same blob.
    RestoreCopy {
        target: ReplicaId,
        source: ReplicaId,
        resource: ResourceId,
    },
    /// Create an additional counted copy on a resource.
    NewCopy {
        resource: ResourceId,
        size_bytes: u64,
    },
}

/// One owed repair, named by the blob it serves.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepairDirective {
    pub blob: BlobId,
    pub kind: RepairKind,
    /// Why the archive owes it, in this crate's own words.
    pub because: Disclosure,
}

impl RepairKind {
    fn key(&self) -> (u8, String) {
        match self {
            Self::RestoreCopy { target, .. } => (0, target.0.clone()),
            Self::NewCopy { resource, .. } => (1, resource.0.clone()),
        }
    }
}

/// Why a view could not be built.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StatusError {
    /// A scrub report names a blob the snapshot has no copies of and no
    /// requirement for, so it describes a different archive.
    StaleScrubBlob { blob: BlobId },
    /// A scrub report names a replica absent from the snapshot.
    StaleScrubReplica { replica: ReplicaId },
    /// A scrub report found a copy corrupt or unreadable that the snapshot being
    /// measured still records as intact or available, and nothing has written to
    /// that copy since the pass.
    ///
    /// The view measures the snapshot and uses the report to annotate it, so a
    /// pass that was never applied would report one copy as both counted and
    /// corrupt-but-uncounted at once. Apply the findings to the snapshot you pass,
    /// or leave the report out.
    ScrubNotApplied { replica: ReplicaId },
    /// A migration job names a blob or source absent from the snapshot.
    StaleMigration { job: String, details: &'static str },
    /// A drain plan names a resource absent from the snapshot.
    StaleDrain { resource: ResourceId },
    /// A replication plan proposes a copy onto a resource the snapshot no longer
    /// lets count, or for a blob it does not know, so the plan was made against
    /// a different archive and would hide the gap it claims to close.
    StaleReplication { blob: BlobId, resource: ResourceId },
}

/// Everything the view reads. Each field is a subsystem's own output.
pub struct Subsystems<'a> {
    pub snapshot: &'a StorageSnapshot,
    pub ledger: &'a RequirementLedger,
    /// The last policy-gated scrub pass, if one has been recorded.
    pub scrub: Option<&'a GatedScrubReport>,
    /// Migration jobs the executor is running or has left behind.
    pub migrations: &'a [MigrationJob],
    /// Drain plans the archive is working through.
    pub drains: &'a [DrainPlan],
    /// The durable journal, so work that started before a restart stays visible.
    pub journal: Option<&'a JobJournal>,
    /// The last admission decision, if work was offered.
    pub admission: Option<&'a Admission>,
    /// The replication plan the worker is executing, if one exists.
    pub replication: Option<&'a ReplicationPlan>,
}

/// What a report says about the archive.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtectionStatus {
    pub generated_at_unix: u64,
    pub blobs: Vec<BlobStatus>,
    pub resources: Vec<ResourceStatus>,
    pub drains: Vec<DrainStatus>,
    pub migrations: Vec<MigrationStatus>,
    pub work: Vec<PendingWork>,
    pub gaps: Vec<Gap>,
    pub repairs: Vec<RepairDirective>,
    pub redaction: Redaction,
}

impl ProtectionStatus {
    /// Blobs that do not meet their requirement, including the ones with nothing
    /// pinned to meet.
    pub fn unprotected(&self) -> Vec<&BlobStatus> {
        self.blobs
            .iter()
            .filter(|blob| !matches!(blob.standing, BlobStanding::Meets { .. }))
            .collect()
    }

    /// Whether every blob in the view meets a requirement that exists for it.
    pub fn is_protected(&self) -> bool {
        self.unprotected().is_empty()
    }

    /// Copies whose own facts are sound enough to count, before any resource rule.
    ///
    /// A policy may count fewer than this: an intact copy sitting on a draining
    /// resource is sound here and uncounted there, which is what
    /// [`BlobStatus::counted_on_unavailable_resource`] exists to make visible.
    pub fn sound_copies(&self) -> usize {
        self.blobs
            .iter()
            .map(|blob| blob.copies.iter().filter(|copy| copy.counted).count())
            .sum()
    }

    /// The owed work, for a viewer that only wants to read it.
    pub fn proposed_repairs(&self) -> &[RepairDirective] {
        &self.repairs
    }

    /// Ask for the owed work to start.
    ///
    /// An [`Grant::Observe`] requester is refused by name. Nothing here executes,
    /// queues or records anything: the directives are the same list
    /// [`Self::proposed_repairs`] shows, so an operator and a viewer can see the
    /// same board, and only an executor running them changes the archive.
    pub fn trigger_repairs(&self, by: &Requester) -> Result<Vec<RepairDirective>, AccessError> {
        match by.grant {
            Grant::Repair => Ok(self.repairs.clone()),
            Grant::Observe => Err(AccessError::NotAnOperator {
                principal: by.principal.clone(),
                holds: "observe",
            }),
        }
    }

    /// The report as text, for a CLI, a log line, or a dashboard cell.
    ///
    /// Deterministic: the same facts in the same order every time, one line per
    /// item, so a diff of two reports is a diff of the archive.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "protection status at {}\n",
            self.generated_at_unix
        ));
        out.push_str(&format!(
            "blobs {} / sound copies {} / unprotected {}\n",
            self.blobs.len(),
            self.sound_copies(),
            self.unprotected().len()
        ));
        if !self.redaction.is_clean() {
            out.push_str(&format!(
                "redaction: {} redacted, {} truncated, {} escaped, {} withheld\n",
                self.redaction.fields_redacted,
                self.redaction.fields_truncated,
                self.redaction.fields_escaped,
                self.redaction.fields_withheld
            ));
        }
        for blob in &self.blobs {
            out.push_str(&format!("blob {}\n", shown(&blob.blob.0)));
            match &blob.standing {
                BlobStanding::Meets { verified, required } => out.push_str(&format!(
                    "  meets requirement: {verified}/{required} counted\n",
                )),
                BlobStanding::Short {
                    verified,
                    required,
                    deficit,
                    missing_domain_kinds,
                } => {
                    let kinds: Vec<String> =
                        missing_domain_kinds.iter().map(DomainKind::label).collect();
                    out.push_str(&format!(
                        "  short by {deficit}: {verified}/{required} counted, missing domains [{}]\n",
                        kinds.join(", ")
                    ));
                }
                BlobStanding::Unsatisfiable {
                    verified,
                    required,
                    deficit,
                    reasons,
                } => {
                    let text: Vec<String> = reasons.iter().map(|r| r.text.clone()).collect();
                    out.push_str(&format!(
                        "  unsatisfiable, short by {deficit}: {verified}/{required} counted: {}\n",
                        text.join("; ")
                    ));
                }
                BlobStanding::Unpinned => {
                    out.push_str("  no requirement pinned for this blob\n");
                }
            }
            if let Some(owed) = blob.scrub_owed {
                out.push_str(&format!(
                    "  last gated scrub owed {owed} replacement copy/copies\n"
                ));
            }
            if blob.counted_on_unavailable_resource > 0 {
                out.push_str(&format!(
                    "  {} counted copy/copies on a resource that is draining or out of service\n",
                    blob.counted_on_unavailable_resource
                ));
            }
            if let Some(revision) = blob.revision {
                out.push_str(&format!("  requirement revision {revision}\n"));
            }
            for copy in &blob.copies {
                out.push_str(&format!(
                    "  copy {} on {} {:?} {:?} {:?} {}\n",
                    shown(&copy.replica.0),
                    shown(&copy.resource.0),
                    copy.state,
                    copy.integrity,
                    copy.availability,
                    if copy.counted {
                        "counted"
                    } else {
                        "not counted"
                    }
                ));
                for finding in &copy.findings {
                    match finding {
                        CopyFinding::QuarantineWithheld => {
                            out.push_str("    quarantine withheld by policy\n");
                        }
                        CopyFinding::QuarantinedBeforePass => {
                            out.push_str("    quarantined before this pass\n");
                        }
                        CopyFinding::Unreadable(reason) => {
                            out.push_str(&format!("    unreadable: {}\n", reason.text));
                        }
                        CopyFinding::TransitionDeferred(reason) => {
                            out.push_str(&format!("    transition deferred: {}\n", reason.text));
                        }
                    }
                }
            }
        }
        for resource in &self.resources {
            out.push_str(&format!(
                "resource {} {:?} {:?} eligible={} free={} copies={} damaged={} domains=[{}] capabilities={}\n",
                shown(&resource.resource.0),
                resource.class,
                resource.health,
                resource.eligible_for_durability,
                resource
                    .free_bytes
                    .map(|free| free.to_string())
                    .unwrap_or_else(|| "unknown".into()),
                resource.counted_copies,
                resource.damaged_copies,
                resource
                    .domain_kinds
                    .iter()
                    .map(DomainKind::label)
                    .collect::<Vec<String>>()
                    .join(", "),
                resource.capabilities
            ));
        }
        for drain in &self.drains {
            out.push_str(&format!(
                "drain {} {:?} remaining={} planned={} pending={} ready_to_retire={}\n",
                shown(&drain.resource.0),
                drain.health,
                drain.copies_remaining,
                drain.migrations_planned,
                drain.migrations_pending,
                drain.ready_to_retire
            ));
        }
        for migration in &self.migrations {
            out.push_str(&format!(
                "migration {} blob={} phase={:?} destination={}/{} verified={} {}\n",
                migration.job.text,
                shown(&migration.blob.0),
                migration.phase,
                shown(&migration.destination.0),
                shown(&migration.destination_replica.0),
                migration.destination_verified,
                match (migration.drain_seconds_remaining, migration.phase) {
                    (Some(seconds), _) => format!("drain holds {seconds}s more"),
                    (None, MigrationPhase::Draining) => "drain deadline unknown".into(),
                    (None, _) => "not draining".into(),
                }
            ));
            if let Some(reason) = &migration.abort_reason {
                out.push_str(&format!("  aborted: {}\n", reason.text));
            }
        }
        for work in &self.work {
            match work {
                PendingWork::InFlight { operation } => {
                    out.push_str(&format!("work in flight: {}\n", operation.text));
                }
                PendingWork::Failed { operation, reason } => {
                    out.push_str(&format!(
                        "work failed: {} ({})\n",
                        operation.text, reason.text
                    ));
                }
                PendingWork::Deferred { operation, reason } => {
                    out.push_str(&format!(
                        "work deferred: {} ({})\n",
                        operation.text, reason.text
                    ));
                }
                PendingWork::HeldCopy {
                    blob,
                    resource,
                    reason,
                } => out.push_str(&format!(
                    "copy held back: blob {} onto {} ({})\n",
                    shown(&blob.0),
                    shown(&resource.0),
                    reason.text
                )),
            }
        }
        for gap in &self.gaps {
            match gap {
                Gap::Unpinned { blob, copies } => out.push_str(&format!(
                    "gap: blob {} has {copies} copy/copies and no requirement pinned\n",
                    shown(&blob.0)
                )),
                Gap::Unrepairable { replica, reason } => out.push_str(&format!(
                    "gap: copy {} cannot be repaired ({})\n",
                    shown(&replica.0),
                    reason.text
                )),
                Gap::Unschedulable { blob, reason } => out.push_str(&format!(
                    "gap: blob {} cannot be scheduled ({})\n",
                    shown(&blob.0),
                    reason.text
                )),
                Gap::Unclaimed { blob, deficit } => out.push_str(&format!(
                    "gap: blob {} is short {deficit} and no planned work names it\n",
                    shown(&blob.0)
                )),
            }
        }
        for directive in &self.repairs {
            match &directive.kind {
                RepairKind::RestoreCopy {
                    target,
                    source,
                    resource,
                } => out.push_str(&format!(
                    "repair: restore {} on {} from {} (blob {}) - {}\n",
                    shown(&target.0),
                    shown(&resource.0),
                    shown(&source.0),
                    shown(&directive.blob.0),
                    directive.because.text
                )),
                RepairKind::NewCopy {
                    resource,
                    size_bytes,
                } => out.push_str(&format!(
                    "repair: new copy of blob {} onto {} ({size_bytes} bytes) - {}\n",
                    shown(&directive.blob.0),
                    shown(&resource.0),
                    directive.because.text
                )),
            }
        }
        out
    }
}

/// What a requester may do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Grant {
    /// Read the report, start nothing.
    Observe,
    /// Read the report and ask for owed work to start.
    Repair,
}

/// Who is asking.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Requester {
    principal: String,
    grant: Grant,
}

/// Why a principal could not be recorded as a requester.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GrantError {
    /// Nothing to attribute the request to later.
    Anonymous,
}

impl Requester {
    /// Record a requester. A blank principal is refused at the door rather than
    /// stored, because an unattributed repair cannot be reviewed afterwards.
    pub fn grant(principal: &str, grant: Grant) -> Result<Self, GrantError> {
        if principal.trim().is_empty() {
            return Err(GrantError::Anonymous);
        }
        let mut gate = Gate::default();
        Ok(Self {
            principal: gate.text(principal).text,
            grant,
        })
    }

    pub fn principal(&self) -> &str {
        &self.principal
    }

    pub fn grant_held(&self) -> Grant {
        self.grant
    }
}

/// Why a request was refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccessError {
    /// This requester may read the report but not start work.
    NotAnOperator {
        principal: String,
        holds: &'static str,
    },
}

/// Whether the measured snapshot shows a scrub finding, or has moved on from it.
///
/// A finding is reflected when `damaged` holds for the replica in `measured`.
/// It has also been dealt with when a repair or reconciliation wrote to the
/// replica after the scrub: the scrub itself never touches those timestamps, so
/// a later one proves the snapshot is newer than the pass, not that the pass
/// was skipped.
fn finding_reflected(
    measured: &StorageSnapshot,
    scrubbed: &StorageSnapshot,
    replica: &ReplicaId,
    damaged: impl Fn(&storage_model::Replica) -> bool,
) -> bool {
    let find = |snapshot: &'_ StorageSnapshot| {
        snapshot
            .replicas
            .iter()
            .find(|candidate| &candidate.id == replica)
            .cloned()
    };
    let (Some(now), Some(then)) = (find(measured), find(scrubbed)) else {
        return false;
    };
    damaged(&now)
        || now.last_write_unix > then.last_write_unix
        || now.last_existence_check_unix > then.last_existence_check_unix
}

/// Build the operator's view.
///
/// `now_unix` is supplied by the caller, as every other crate in this workspace
/// does, so a report never reads a wall clock behind the operator's back and the
/// same facts always render the same way.
///
/// A scrub report, migration job or drain plan that names something absent from
/// the snapshot is a [`StatusError`] rather than a dropped entry: hiding an owed
/// replacement is worse than telling the operator their input is stale.
pub fn protection_status(
    now_unix: u64,
    sources: &Subsystems,
) -> Result<ProtectionStatus, StatusError> {
    let Subsystems {
        snapshot,
        ledger,
        scrub: scrub_report,
        migrations: migration_jobs,
        drains: drain_plans,
        journal: job_journal,
        admission,
        replication: replication_plan,
    } = *sources;

    let mut gate = Gate::default();
    for resource in &snapshot.resources {
        for capability in resource
            .capabilities
            .iter()
            .filter(|name| names_key_material(name))
        {
            gate.forbid(capability);
        }
        for domain in &resource.domains {
            if names_key_material(&domain.value) {
                gate.forbid(&domain.value);
            }
            if let FailureDomainKind::Custom(kind) = &domain.kind
                && names_key_material(kind)
            {
                gate.forbid(kind);
            }
        }
    }

    let mut blob_ids: BTreeSet<BlobId> = snapshot.replicas.iter().map(|r| r.blob.clone()).collect();
    blob_ids.extend(ledger.blobs().into_iter().cloned());
    let replica_ids: BTreeSet<ReplicaId> = snapshot.replicas.iter().map(|r| r.id.clone()).collect();
    let resource_ids: BTreeSet<ResourceId> =
        snapshot.resources.iter().map(|r| r.id.clone()).collect();

    let withheld: BTreeSet<ReplicaId> = scrub_report
        .map(|report| {
            report
                .withheld
                .iter()
                .map(|held| held.replica.clone())
                .collect()
        })
        .unwrap_or_default();
    let set_aside: BTreeSet<ReplicaId> = scrub_report
        .map(|report| {
            report
                .already_quarantined
                .iter()
                .map(|(id, _)| id.clone())
                .collect()
        })
        .unwrap_or_default();
    let unreadable: BTreeMap<ReplicaId, String> = scrub_report
        .map(|report| report.scrub.unreadable.clone().into_iter().collect())
        .unwrap_or_default();
    let deferred_findings: BTreeMap<ReplicaId, String> = scrub_report
        .map(|report| report.scrub.deferred.clone().into_iter().collect())
        .unwrap_or_default();
    let owed: BTreeMap<BlobId, usize> = scrub_report
        .map(|report| {
            report
                .blob_deficits
                .iter()
                .map(|deficit| (deficit.blob.clone(), deficit.replica_deficit))
                .collect()
        })
        .unwrap_or_default();

    if let Some(report) = scrub_report {
        for held in report.withheld.iter().map(|held| &held.blob) {
            if !blob_ids.contains(held) {
                return Err(StatusError::StaleScrubBlob { blob: held.clone() });
            }
        }
        for replica in report
            .withheld
            .iter()
            .map(|held| &held.replica)
            .chain(report.already_quarantined.iter().map(|(id, _)| id))
            .chain(report.scrub.unreadable.iter().map(|(id, _)| id))
            .chain(report.scrub.deferred.iter().map(|(id, _)| id))
        {
            if !replica_ids.contains(replica) {
                return Err(StatusError::StaleScrubReplica {
                    replica: replica.clone(),
                });
            }
        }
        for deficit in &report.blob_deficits {
            if !blob_ids.contains(&deficit.blob) {
                return Err(StatusError::StaleScrubBlob {
                    blob: deficit.blob.clone(),
                });
            }
        }
        for replica in &report.scrub.corrupt {
            if !finding_reflected(snapshot, &report.scrub.snapshot, replica, |candidate| {
                candidate.integrity == IntegrityStatus::Corrupt
            }) {
                return Err(StatusError::ScrubNotApplied {
                    replica: replica.clone(),
                });
            }
        }
        for (replica, _) in &report.scrub.unreadable {
            if !finding_reflected(snapshot, &report.scrub.snapshot, replica, |candidate| {
                candidate.availability == AvailabilityStatus::Unavailable
            }) {
                return Err(StatusError::ScrubNotApplied {
                    replica: replica.clone(),
                });
            }
        }
    }

    for job in migration_jobs {
        if !blob_ids.contains(&job.plan.blob) {
            return Err(StatusError::StaleMigration {
                job: job.id.clone(),
                details: "the blob it names has no copies and no requirement",
            });
        }
        if !replica_ids.contains(&job.plan.source) {
            return Err(StatusError::StaleMigration {
                job: job.id.clone(),
                details: "the source replica is not in the snapshot",
            });
        }
    }
    for plan in drain_plans {
        if !resource_ids.contains(&plan.resource) {
            return Err(StatusError::StaleDrain {
                resource: plan.resource.clone(),
            });
        }
    }

    if let Some(plan) = replication_plan {
        let planned = plan
            .jobs
            .iter()
            .chain(plan.deferred.iter().map(|(job, _)| job));
        for job in planned {
            let usable = snapshot
                .resources
                .iter()
                .any(|resource| resource.id == job.resource && resource.eligible_for_durability());
            if !usable || !blob_ids.contains(&job.blob) {
                return Err(StatusError::StaleReplication {
                    blob: job.blob.clone(),
                    resource: job.resource.clone(),
                });
            }
        }
    }

    let draining: BTreeSet<ResourceId> = snapshot
        .resources
        .iter()
        .filter(|resource| !resource.eligible_for_durability())
        .map(|resource| resource.id.clone())
        .collect();

    let mut blobs = Vec::new();
    for blob in &blob_ids {
        let pinned = ledger.requirement(blob).ok();
        let copies: Vec<CopyStatus> = {
            let mut copies: Vec<CopyStatus> = snapshot
                .replicas
                .iter()
                .filter(|replica| &replica.blob == blob)
                .map(|replica| {
                    let mut findings = Vec::new();
                    if withheld.contains(&replica.id) {
                        findings.push(CopyFinding::QuarantineWithheld);
                    }
                    if set_aside.contains(&replica.id) {
                        findings.push(CopyFinding::QuarantinedBeforePass);
                    }
                    if let Some(reason) = unreadable.get(&replica.id) {
                        findings.push(CopyFinding::Unreadable(gate.text(reason)));
                    }
                    if let Some(reason) = deferred_findings.get(&replica.id) {
                        findings.push(CopyFinding::TransitionDeferred(gate.text(reason)));
                    }
                    CopyStatus {
                        replica: replica.id.clone(),
                        resource: replica.resource.clone(),
                        state: replica.state.clone(),
                        integrity: replica.integrity.clone(),
                        availability: replica.availability.clone(),
                        counted: counts_toward_durability(replica),
                        findings,
                    }
                })
                .collect();
            copies.sort_by(|a, b| a.replica.cmp(&b.replica));
            copies
        };

        let standing = match pinned {
            None => BlobStanding::Unpinned,
            Some(requirement) => match ledger.evaluate(blob, snapshot) {
                Ok(report) => match report.status {
                    PolicyStatus::Compliant => BlobStanding::Meets {
                        verified: report.verified_replica_count,
                        required: requirement.minimum_verified_replicas(),
                    },
                    PolicyStatus::Deficit => BlobStanding::Short {
                        verified: report.verified_replica_count,
                        required: requirement.minimum_verified_replicas(),
                        deficit: report.replica_deficit,
                        missing_domain_kinds: report
                            .missing_domain_kinds
                            .iter()
                            .map(|kind| DomainKind::vet(kind, &mut gate))
                            .collect(),
                    },
                    PolicyStatus::Unsatisfiable { reasons } => BlobStanding::Unsatisfiable {
                        verified: report.verified_replica_count,
                        required: requirement.minimum_verified_replicas(),
                        deficit: report.replica_deficit,
                        reasons: reasons.iter().map(|reason| gate.text(reason)).collect(),
                    },
                },
                Err(_) => {
                    let verified = copies.iter().filter(|copy| copy.counted).count();
                    let required = requirement.minimum_verified_replicas();
                    BlobStanding::Unsatisfiable {
                        verified,
                        required,
                        deficit: required.saturating_sub(verified),
                        reasons: vec![gate.text("the recorded requirement could not be evaluated")],
                    }
                }
            },
        };

        let counted_on_unavailable_resource = copies
            .iter()
            .filter(|copy| copy.counted && draining.contains(&copy.resource))
            .count();

        blobs.push(BlobStatus {
            blob: blob.clone(),
            revision: pinned.map(|requirement| requirement.revision()),
            standing,
            copies,
            scrub_owed: owed.get(blob).copied(),
            counted_on_unavailable_resource,
        });
    }

    let resources: Vec<ResourceStatus> = {
        let mut resources: Vec<ResourceStatus> = snapshot
            .resources
            .iter()
            .map(|resource| {
                let mut domain_kinds: Vec<DomainKind> = resource
                    .domains
                    .iter()
                    .map(|domain| DomainKind::vet(&domain.kind, &mut gate))
                    .collect();
                domain_kinds.sort();
                domain_kinds.dedup();
                ResourceStatus {
                    resource: resource.id.clone(),
                    class: resource.class.clone(),
                    health: resource.health.clone(),
                    eligible_for_durability: resource.eligible_for_durability(),
                    capacity_bytes: resource.capacity_bytes,
                    used_bytes: resource.used_bytes,
                    free_bytes: resource.free_bytes(),
                    domain_kinds,
                    capabilities: resource.capabilities.len(),
                    counted_copies: snapshot
                        .replicas
                        .iter()
                        .filter(|replica| {
                            replica.resource == resource.id && counts_toward_durability(replica)
                        })
                        .count(),
                    damaged_copies: snapshot
                        .replicas
                        .iter()
                        .filter(|replica| {
                            replica.resource == resource.id
                                && replica.integrity == IntegrityStatus::Corrupt
                        })
                        .count(),
                }
            })
            .collect();
        resources.sort_by(|a, b| a.resource.cmp(&b.resource));
        resources
    };

    let drain_view: Vec<DrainStatus> = {
        let mut view: Vec<DrainStatus> = drain_plans
            .iter()
            .map(|plan| {
                let health = snapshot
                    .resources
                    .iter()
                    .find(|resource| resource.id == plan.resource)
                    .map(|resource| resource.health.clone())
                    .unwrap_or(ResourceHealth::Disabled);
                let copies_remaining = snapshot
                    .replicas
                    .iter()
                    .filter(|replica| {
                        replica.resource == plan.resource && replica.state != ReplicaState::Deleted
                    })
                    .count();
                let pending = plan.pending(snapshot).len();
                DrainStatus {
                    resource: plan.resource.clone(),
                    health,
                    copies_remaining,
                    migrations_planned: plan.migrations.len(),
                    migrations_pending: pending,
                    ready_to_retire: pending == 0 && copies_remaining == 0,
                }
            })
            .collect();
        view.sort_by(|a, b| a.resource.cmp(&b.resource));
        view
    };

    let migration_view: Vec<MigrationStatus> = {
        let mut view: Vec<MigrationStatus> = migration_jobs
            .iter()
            .map(|job| MigrationStatus {
                job: gate.text(&job.id),
                blob: job.plan.blob.clone(),
                source: job.plan.source.clone(),
                destination: job.plan.destination.clone(),
                destination_replica: job.plan.destination_replica.clone(),
                drain_seconds_remaining: job
                    .retire_not_before_unix
                    .filter(|_| job.phase == MigrationPhase::Draining)
                    .map(|deadline| deadline.saturating_sub(now_unix)),
                drain_grace_seconds: job.plan.drain_grace_seconds,
                destination_verified: job.destination_verified,
                phase: job.phase,
                abort_reason: job.abort_reason.as_ref().map(|reason| gate.text(reason)),
            })
            .collect();
        view.sort_by(|a, b| a.job.text.cmp(&b.job.text));
        view
    };

    let mut work = Vec::new();
    if let Some(journal) = job_journal {
        let state = ExecutionState::from_journal(journal);
        let finished_jobs: Vec<String> = migration_jobs
            .iter()
            .filter(|job| matches!(job.phase, MigrationPhase::Aborted | MigrationPhase::Retired))
            .map(|job| format!("{}:", job.id))
            .collect();
        let mut in_flight: Vec<Disclosure> = state
            .in_flight
            .iter()
            .filter(|operation| {
                !finished_jobs
                    .iter()
                    .any(|prefix| operation.id.starts_with(prefix.as_str()))
            })
            .map(|operation| gate.text(&operation.id))
            .collect();
        in_flight.sort_by(|a, b| a.text.cmp(&b.text));
        work.extend(
            in_flight
                .into_iter()
                .map(|operation| PendingWork::InFlight { operation }),
        );
        let mut failed: Vec<(Disclosure, Disclosure)> = journal
            .records()
            .iter()
            .filter_map(|record| match &record.event {
                JobEvent::Failed { reason } => {
                    Some((gate.text(&record.event_id), gate.text(reason)))
                }
                _ => None,
            })
            .collect();
        failed.sort_by(|a, b| a.0.text.cmp(&b.0.text));
        work.extend(
            failed
                .into_iter()
                .map(|(operation, reason)| PendingWork::Failed { operation, reason }),
        );
    }
    if let Some(decision) = admission {
        let mut deferred: Vec<(Disclosure, Disclosure)> = decision
            .deferred
            .iter()
            .map(|(id, held)| {
                (
                    gate.text(id),
                    Disclosure {
                        text: deferral_label(held, &mut gate),
                        altered: false,
                    },
                )
            })
            .collect();
        deferred.sort_by(|a, b| a.0.text.cmp(&b.0.text));
        work.extend(
            deferred
                .into_iter()
                .map(|(operation, reason)| PendingWork::Deferred { operation, reason }),
        );
    }
    if let Some(plan) = replication_plan {
        let mut held: Vec<(BlobId, ResourceId, Disclosure)> = plan
            .deferred
            .iter()
            .map(|(job, reason)| (job.blob.clone(), job.resource.clone(), gate.text(reason)))
            .collect();
        held.sort();
        work.extend(
            held.into_iter()
                .map(|(blob, resource, reason)| PendingWork::HeldCopy {
                    blob,
                    resource,
                    reason,
                }),
        );
    }

    let repair_plan = plan_repairs(snapshot);
    let mut repairs: Vec<RepairDirective> = repair_plan
        .actions
        .iter()
        .map(|action| RepairDirective {
            blob: action.blob.clone(),
            kind: RepairKind::RestoreCopy {
                target: action.target.clone(),
                source: action.source.clone(),
                resource: action.resource.clone(),
            },
            because: Disclosure {
                text: "a counted copy of this blob can be restored from a verified one".into(),
                altered: false,
            },
        })
        .collect();
    if let Some(plan) = replication_plan {
        repairs.extend(plan.jobs.iter().map(|job| RepairDirective {
            blob: job.blob.clone(),
            kind: RepairKind::NewCopy {
                resource: job.resource.clone(),
                size_bytes: job.size_bytes,
            },
            because: gate.text(&job.reason),
        }));
    }
    repairs.sort_by(|a, b| (&a.blob, a.kind.key()).cmp(&(&b.blob, b.kind.key())));

    let mut gaps: Vec<Gap> = Vec::new();
    for blob in &blobs {
        if matches!(blob.standing, BlobStanding::Unpinned) {
            gaps.push(Gap::Unpinned {
                blob: blob.blob.clone(),
                copies: blob.copies.len(),
            });
        }
    }
    for (replica, reason) in &repair_plan.unrepairable {
        gaps.push(Gap::Unrepairable {
            replica: replica.clone(),
            reason: gate.text(reason),
        });
    }
    let mut claimed: BTreeSet<BlobId> = repairs
        .iter()
        .map(|directive| directive.blob.clone())
        .collect();
    if let Some(plan) = replication_plan {
        for (blob, reason) in &plan.unschedulable {
            gaps.push(Gap::Unschedulable {
                blob: blob.clone(),
                reason: gate.text(reason),
            });
            claimed.insert(blob.clone());
        }
        claimed.extend(plan.deferred.iter().map(|(job, _)| job.blob.clone()));
    }
    for blob in &blobs {
        let owed = match &blob.standing {
            BlobStanding::Short { deficit, .. } | BlobStanding::Unsatisfiable { deficit, .. } => {
                *deficit
            }
            _ => 0,
        };
        if owed > 0 && !claimed.contains(&blob.blob) {
            gaps.push(Gap::Unclaimed {
                blob: blob.blob.clone(),
                deficit: owed,
            });
        }
    }
    gaps.sort_by_key(gap_key);

    Ok(ProtectionStatus {
        generated_at_unix: now_unix,
        blobs,
        resources,
        drains: drain_view,
        migrations: migration_view,
        work,
        gaps,
        repairs,
        redaction: gate.summary(),
    })
}

fn gap_key(gap: &Gap) -> (u8, String) {
    match gap {
        Gap::Unpinned { blob, .. } => (0, blob.0.clone()),
        Gap::Unrepairable { replica, .. } => (1, replica.0.clone()),
        Gap::Unschedulable { blob, .. } => (2, blob.0.clone()),
        Gap::Unclaimed { blob, .. } => (3, blob.0.clone()),
    }
}

/// The limit that held an operation, as an operator would read it.
fn deferral_label(deferral: &Deferral, gate: &mut Gate) -> String {
    match deferral {
        Deferral::Paused => "the scheduler is paused".into(),
        Deferral::AlreadyInFlight => "already in flight".into(),
        Deferral::ReplicaBusy(replica) => {
            format!("another operation holds {}", gate.text(&replica.0).text)
        }
        Deferral::MinimumResidence { eligible_at_unix } => {
            format!("residence guard until {eligible_at_unix}")
        }
        Deferral::ConcurrencyLimit { limit } => format!("global limit of {limit} reached"),
        Deferral::ResourceConcurrencyLimit { resource, limit } => format!(
            "resource {} is at its limit of {limit}",
            gate.text(&resource.0).text
        ),
        Deferral::BudgetExhausted { budget } => format!("budget of {budget} spent"),
    }
}

#[cfg(test)]
mod tests {
    use super::{Gate, MAX_FIELD_CHARS, REDACTED, is_key_shaped};

    fn vet(raw: &str) -> Gate {
        let mut gate = Gate::default();
        let disclosure = gate.text(raw);
        assert!(
            disclosure.text.chars().count() <= MAX_FIELD_CHARS + 3,
            "a vetted field must stay bounded: {}",
            disclosure.text.chars().count()
        );
        gate
    }

    #[test]
    fn a_base64_key_in_a_reason_is_replaced_and_counted() {
        let gate = vet("read-back failed after q3Wvx8K2mL+pR5tYhZcN0aBfgH1dJ== on disk");
        let summary = gate.summary();
        assert_eq!(summary.fields_redacted, 1);
        assert!(!summary.is_clean());
    }

    #[test]
    fn ordinary_identifiers_and_numbers_survive_the_gate() {
        let mut gate = Gate::default();
        for reason in [
            "resource-two is Offline and Warm, so restoring in place would not add a counted replica",
            "blob b1 has no counted replica left to copy from",
            "retry after 30s on local-fs-1",
            "deficit 2 of 3 verified copies",
        ] {
            let disclosure = gate.text(reason);
            assert_eq!(disclosure.text, reason, "vetting changed: {reason}");
            assert!(!disclosure.altered);
        }
        assert!(gate.summary().is_clean());
    }

    #[test]
    fn a_report_line_cannot_be_forged_through_a_reason() {
        let mut gate = Gate::default();
        let disclosure = gate.text("failed\nrepair: new copy of blob b9 onto evil (1 bytes)");
        assert!(!disclosure.text.contains('\n'), "{}", disclosure.text);
        assert!(disclosure.text.contains("\\n"));
        assert_eq!(gate.summary().fields_escaped, 1);
    }

    #[test]
    fn a_private_key_block_is_not_repeated_at_all() {
        let mut gate = Gate::default();
        let disclosure =
            gate.text("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----");
        assert!(!disclosure.text.contains("MIIEvQIBADANBg"));
        assert!(!disclosure.text.contains("BEGIN"));
        assert_eq!(gate.summary().fields_withheld, 1);
    }

    #[test]
    fn long_fields_are_cut_not_kept() {
        let filler = "x".repeat(400);
        let mut gate = Gate::default();
        let disclosure = gate.text(&format!("reason {filler}"));
        assert!(disclosure.text.ends_with("..."));
        assert!(disclosure.text.chars().count() <= 203);
        assert_eq!(gate.summary().fields_truncated, 1);
    }

    #[test]
    fn only_key_shaped_runs_are_flagged() {
        assert!(is_key_shaped("q3Wvx8K2mL+pR5tYhZcN0aBfgH1dJ"));
        assert!(is_key_shaped("q3Wvx8K2mL-pR5tYhZcN0aBfgH1dJ"));
        assert!(is_key_shaped("wq8Zf3TbYk9oV2mQxLpJ_nA7cR4sE1hU"));
        assert!(is_key_shaped("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
        assert!(is_key_shaped("0123456789abcdef0123456789abcdef"));
        assert!(is_key_shaped("AKIAIOSFODNN7EXAMPLE"));
        assert!(!is_key_shaped("storage-orchestrator"));
        assert!(!is_key_shaped("local-fs-1"));
        assert!(!is_key_shaped("us-east-1-availability-zone"));
        assert!(!is_key_shaped("STORAGE_REQUIREMENT_LEDGER"));
        assert!(!is_key_shaped("b1"));
        assert!(!is_key_shaped("aaaa"));
    }

    #[test]
    fn a_url_safe_secret_in_a_reason_is_replaced_and_counted() {
        let mut gate = Gate::default();
        let disclosure = gate
            .text("provider refused the wrapping key wq8Zf3TbYk9oV2mQxLpJ_nA7cR4sE1hU for blob b7");
        assert_eq!(
            disclosure.text,
            "provider refused the wrapping key [redacted] for blob b7"
        );
        assert_eq!(gate.summary().fields_redacted, 1);
    }

    #[test]
    fn a_bearer_token_is_replaced_segment_by_segment() {
        let token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1a-kiyoU2VjcmV0In0.\
                     Yh9xLp2Qr7sTv4Wz8Nc3Mb6Kd1Fg";
        let mut gate = Gate::default();
        let disclosure = gate.text(&format!("request carried bearer {token}"));
        assert_eq!(
            disclosure.text,
            "request carried bearer [redacted].[redacted].[redacted]"
        );
        assert_eq!(gate.summary().fields_redacted, 3);
    }

    #[test]
    fn delimited_and_prefixed_hex_keys_are_flagged() {
        let digest = "0123456789abcdef".repeat(4);
        assert!(is_key_shaped(&format!("dek-{digest}")));
        assert!(is_key_shaped(&format!("0x{digest}")));
        assert!(is_key_shaped(
            "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
        ));
        assert!(!is_key_shaped("123e4567-e89b-12d3-a456-426614174000"));
    }

    #[test]
    fn a_forbidden_name_quoted_in_a_reason_is_redacted() {
        let mut gate = Gate::default();
        gate.forbid("kms-prod-root");
        let disclosure = gate.text("no resource offers kms-prod-root for blob b1");
        assert_eq!(disclosure.text, "no resource offers [redacted] for blob b1");
        assert_eq!(gate.summary().fields_redacted, 1);
    }

    #[test]
    fn a_control_character_in_an_identifier_is_escaped_for_rendering() {
        assert_eq!(super::shown("b1\nrepair: evil"), "b1\\nrepair: evil");
    }

    #[test]
    fn a_redaction_marker_is_ascii() {
        assert!(REDACTED.bytes().all(|byte| byte.is_ascii()));
    }
}
